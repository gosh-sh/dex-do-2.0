//! Technical section 6.1, the sealed state, and section 18 item 12: a miner on
//! a file that stands for its disk and a stand-in for the AMD secure processor
//! behind its driver, whose key depends on a chip-and-measurement secret and the
//! key request with its TCB.
use super::*;
use crate::{
    key_mark::KeyMark,
    seal::{encoded_len, key_request, platform, Chip, Found, Step, Store, KEY_REQUEST_VERSION},
    ToolData,
};
use chacha20poly1305::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    XChaCha20Poly1305,
};
use futures_util::FutureExt as _;

const SLOT: usize = 2 << 20;
const TCB: [u8; 8] = [3, 0, 0, 0, 0, 0, 8, 115];
const NEW_TCB: [u8; 8] = [3, 0, 0, 0, 0, 0, 9, 115];

#[derive(Clone, Copy)]
struct Report {
    current: (u8, u8),
    committed: (u8, u8),
    committed_tcb: [u8; 8],
    launch_tcb: [u8; 8],
    launch_mit: [u8; 8],
    platform_info: [u8; 8],
    refuse_key: bool,
    refuse_report: bool,
    /// The answer to a key request has a message version that the driver does
    /// not take.
    wrong_response: bool,
    /// A key request fails before it reaches the firmware, for example when the
    /// device does not open: the driver keeps the guest's message key.
    key_error: bool,
}

/// Stands for one chip running one measurement: `secret` is what the real key
/// depends on besides the key request.
struct TestChip {
    secret: u8,
    report: Mutex<Report>,
    /// The key requests made.
    requests: AtomicUsize,
    /// The driver deleted the guest's message key: the device answers nothing
    /// until the VM restarts.
    no_vmpck: AtomicBool,
}

impl TestChip {
    fn new(secret: u8) -> Arc<Self> {
        let report = Mutex::new(Report {
            current: (1, 58),
            committed: (1, 58),
            committed_tcb: TCB,
            launch_tcb: TCB,
            launch_mit: [1, 0, 0, 0, 0, 0, 0, 0],
            platform_info: [0x25, 0, 0, 0, 0, 0, 0, 0],
            refuse_key: false,
            refuse_report: false,
            wrong_response: false,
            key_error: false,
        });
        Arc::new(Self {
            secret,
            report,
            requests: AtomicUsize::new(0),
            no_vmpck: AtomicBool::new(false),
        })
    }

    fn set(&self, change: impl FnOnce(&mut Report)) {
        change(&mut self.report.lock().unwrap());
    }
}

impl Chip for TestChip {
    fn report(&self) -> Option<Vec<u8>> {
        let fields = *self.report.lock().unwrap();
        if fields.refuse_report || self.no_vmpck.load(Ordering::SeqCst) {
            return None;
        }
        let mut report = vec![0; 0x4a0];
        report[0] = 5;
        (report[0x1ea], report[0x1e9]) = fields.current;
        (report[0x1ee], report[0x1ed]) = fields.committed;
        report[0x40..0x48].copy_from_slice(&fields.platform_info);
        report[0x1e0..0x1e8].copy_from_slice(&fields.committed_tcb);
        report[0x1f0..0x1f8].copy_from_slice(&fields.launch_tcb);
        report[0x1f8..0x200].copy_from_slice(&fields.launch_mit);
        Some(report)
    }

    /// The firmware answers a message version it does not know, here any but 1.58,
    /// with INVALID_PARAM, and the driver then deletes the message key, as for a
    /// response it does not take. In a message it refuses a `TCB_VERSION` above
    /// `LAUNCH_TCB` or, on firmware that is not committed, above `COMMITTED_TCB`.
    fn key(&self, platform: &[u8; 24]) -> std::io::Result<Option<Zeroizing<[u8; 32]>>> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let fields = *self.report.lock().unwrap();
        if fields.key_error {
            return Err(std::io::ErrorKind::Other.into());
        }
        if fields.current != (1, 58) || fields.wrong_response {
            self.no_vmpck.store(true, Ordering::SeqCst);
        }
        if self.no_vmpck.load(Ordering::SeqCst) {
            return Err(std::io::ErrorKind::Other.into());
        }
        let request = key_request(platform);
        let tcb = &request[24..];
        let above = |limit: [u8; 8]| tcb.iter().zip(limit).any(|(tcb, limit)| *tcb > limit);
        if fields.refuse_key || above(fields.launch_tcb) || above(fields.committed_tcb) {
            return Ok(None);
        }
        let key = Sha256::new()
            .chain_update([self.secret])
            .chain_update(request);
        Ok(Some(Zeroizing::new(key.finalize().into())))
    }
}

/// A firmware update, a host remedy and another host setting.
const PLATFORMS: [fn(&mut Report); 3] = [
    |report| (report.committed_tcb, report.launch_tcb) = (NEW_TCB, NEW_TCB),
    |report| report.launch_mit[0] = 3,
    |report| report.platform_info[0] = 0x24,
];

struct Disk {
    _directory: TempDir,
    path: std::path::PathBuf,
}

impl Disk {
    fn new() -> Self {
        Self::sized(2 * SLOT)
    }

    fn sized(len: usize) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("disk.raw");
        std::fs::write(&path, vec![0; len]).unwrap();
        Self {
            _directory: directory,
            path,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.path).unwrap()
    }

    fn restore(&self, bytes: &[u8]) {
        std::fs::write(&self.path, bytes).unwrap();
    }

    fn change(&self, at: usize, change: fn(u8) -> u8) {
        let mut bytes = self.bytes();
        bytes[at] = change(bytes[at]);
        self.restore(&bytes);
    }

    /// The `seq` and the `tcb`, `launch_mit` and `platform_info` of each slot,
    /// `None` without the magic.
    fn slots(&self) -> [Option<(u64, [u8; 24])>; 2] {
        let bytes = self.bytes();
        [0, SLOT].map(|at| {
            let header = &bytes[at..at + 44];
            header.starts_with(b"TMSTATE1").then(|| {
                let seq = u64::from_be_bytes(header[8..16].try_into().unwrap());
                (seq, header[16..40].try_into().unwrap())
            })
        })
    }

    fn seqs(&self) -> [Option<u64>; 2] {
        self.slots().map(|slot| slot.map(|(seq, _)| seq))
    }

    /// Opens the slot at `at` and seals it again with `seq`, as a host that
    /// knows the sealing key can.
    fn reseal(&self, chip: &TestChip, at: usize, seq: u64) {
        let mut disk = self.bytes();
        let (header, rest) = disk[at..].split_at_mut(68);
        let length = u32::from_be_bytes(header[40..44].try_into().unwrap()) as usize;
        let (state, rest) = rest.split_at_mut(length - 16);
        let platform = header[16..40].try_into().unwrap();
        let key = chip.key(&platform).unwrap().unwrap();
        let cipher = XChaCha20Poly1305::new(GenericArray::from_slice(&key[..]));
        let (header, nonce) = header.split_at_mut(44);
        let nonce = GenericArray::from_slice(nonce);
        let tag = GenericArray::from_slice(&rest[..16]);
        cipher
            .decrypt_in_place_detached(nonce, header, state, tag)
            .unwrap();
        header[8..16].copy_from_slice(&seq.to_be_bytes());
        let tag = cipher.encrypt_in_place_detached(nonce, header, state);
        rest[..16].copy_from_slice(&tag.unwrap());
        self.restore(&disk);
    }
}

/// The adapter of a granted endpoint, which activates without a network as
/// the bench adapter does.
#[derive(Default)]
struct Endpoint(super::bench::BenchPlugin);

#[async_trait]
impl ProviderPlugin for Endpoint {
    fn name(&self) -> &'static str {
        tee_miner_provider_openai::ADAPTER
    }
    fn stream_format(&self) -> tee_miner_provider_api::StreamFormat {
        self.0.stream_format()
    }
    fn probe_body(&self) -> Value {
        self.0.probe_body()
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        self.0.check_profile(profile)
    }
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        self.0.activate(net, profile, credential).await
    }
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: Value,
        stream: bool,
        operation: tee_miner_provider_api::OperationHandle,
    ) -> Result<Prepared, PluginError> {
        self.0
            .prepare(net, profile, session, model, body, stream, operation)
            .await
    }
    async fn spend(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        self.0.spend(net, profile, session).await
    }
}

struct Stand {
    key_mark: Arc<KeyMark>,
    /// For each key set, whether slot 0 was sealed when its certificate task
    /// began.
    tasks: Arc<Mutex<Vec<bool>>>,
}

impl Drop for Stand {
    fn drop(&mut self) {
        self.key_mark.shutdown();
    }
}

type Answer = (u16, Vec<u8>);

fn refused(answer: Answer, status: u16, code: &str) {
    let body = serde_json::from_slice::<Value>(&answer.1).unwrap_or(Value::Null);
    assert_eq!((answer.0, &body["error"]["code"]), (status, &json!(code)));
}

fn json_body(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

impl Stand {
    async fn start(disk: &Disk, chip: &Arc<TestChip>) -> Self {
        Self::with_tools(disk, chip, &["seller", "beta"]).await
    }

    async fn with_tools(disk: &Disk, chip: &Arc<TestChip>, tools: &[&str]) -> Self {
        let found = Store::start(std::slice::from_ref(&disk.path), chip.clone());
        Self::found(found, disk, tools).await
    }

    /// A start over the candidate `disks`, in the byte order of their names (section 3.5).
    async fn on(disks: &[&Disk], chip: &Arc<TestChip>) -> Self {
        let paths: Vec<_> = disks.iter().map(|disk| disk.path.clone()).collect();
        let found = Store::start(&paths, chip.clone());
        Self::found(found, disks[0], &["seller", "beta"]).await
    }

    async fn found(found: Found, disk: &Disk, tools: &[&str]) -> Self {
        let tools: Vec<String> = tools.iter().map(|tool| (*tool).to_owned()).collect();
        let tasks = Arc::<Mutex<Vec<bool>>>::default();
        let (record, path) = (tasks.clone(), disk.path.clone());
        let (key_mark, _failed) = KeyMark::new(found, move |seed, mut stop| {
            let profiles = json!({"v":1,"profiles":{"bench":{"plugin":"bench",
                "origins":{"api":"https://provider.invalid"},"params":{},
                "data_policy":"unspecified",
                "models":{"canonical":{"provider_model":"provider/model","reported":["provider/model"]}}}}});
            let miner = Miner::build(
                &json_body(profiles),
                tools.clone(),
                vec![
                    Box::new(super::bench::BenchPlugin::default()),
                    Box::new(Endpoint::default()),
                ],
                Arc::new(MockAttestor::default()),
                |profile, sign| Origins::with_client(profile, sign, reqwest::Client::new()),
                seed,
            )?;
            let certificates = Arc::new(crate::tls::CertificateState::new(miner.tls_identity()));
            let (record, path) = (record.clone(), path.clone());
            let maintain: futures_util::future::BoxFuture<'static, Result<(), String>> =
                Box::pin(async move {
                    let mut magic = Vec::new();
                    let disk = std::fs::File::open(path).unwrap();
                    std::io::Read::read_to_end(&mut std::io::Read::take(disk, 8), &mut magic)
                        .unwrap();
                    record.lock().unwrap().push(magic == b"TMSTATE1");
                    let _ = stop.wait_for(|stopped| *stopped).await;
                    Ok(())
                });
            Ok((miner, certificates, maintain))
        });
        Self { key_mark, tasks }
    }

    /// A call of the operator API or of the tool API of `api`.
    async fn call(&self, api: &str, method: Method, path: &str, body: Vec<u8>) -> Answer {
        let mut router = match api {
            "operator" => self.key_mark.clone().operator_router(),
            tool => self.key_mark.clone().tool_router(tool),
        };
        let request = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        let response = tower_service::Service::call(&mut router, request)
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX);
        (status, body.await.unwrap().to_vec())
    }

    async fn admitted(&self, critical_at: u64) {
        let chain_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let body = json_body(json!({"releases":[],"critical_at":critical_at,
            "transfer_critical_at":critical_at,"chain_time":chain_time,
            "valid_until":chain_time + 3600,"policy_selection":hex::encode([0x5eu8; 32])}));
        let answer = self.call("seller", Method::PUT, "/v1/tool/admitted", body);
        assert_eq!(answer.await.0, 200);
    }

    async fn status(&self) -> Value {
        let answer = self.call("operator", Method::GET, "/v1/status", vec![]);
        serde_json::from_slice(&answer.await.1).unwrap()
    }

    async fn sealed(&self) -> bool {
        self.status().await["sealed"].as_bool().unwrap()
    }

    async fn bind(&self, owner: &SigningKey) -> Answer {
        let request = owner_binding::signed_operator_request(owner, &self.status().await);
        let body = json_body(request);
        self.call("operator", Method::PUT, "/v1/operator", body)
            .await
    }

    async fn secret(&self, owner: &SigningKey, target: &str, seq: u64, value: &[u8]) -> Answer {
        let kind = match target {
            "bench" => "provider_credential",
            _ if target.starts_with("https://") => "provider_credential",
            _ => "tool_data",
        };
        let keys = self.status().await["key_manifest"].clone();
        let [sign, kem] = ["sign", "kem"].map(|key| decode32(keys[key].as_str().unwrap()));
        let request = secret_request(owner, sign, kem, kind, target, seq, value);
        let body = json_body(request);
        self.call("operator", Method::POST, "/v1/secrets", body)
            .await
    }

    async fn key(&self, purpose: &str) -> Answer {
        let path = format!("/v1/tool/keys/{purpose}");
        let body = json_body(json!({"value":"33".repeat(32)}));
        self.call("seller", Method::PUT, &path, body).await
    }

    async fn put(&self, tool: &str, state: &[u8]) -> Answer {
        let state = state.to_vec();
        self.call(tool, Method::PUT, "/v1/tool/state", state).await
    }

    async fn state(&self) -> Answer {
        self.call("seller", Method::GET, "/v1/tool/state", vec![])
            .await
    }

    async fn attest(&self, api: &str) -> Answer {
        let body = json_body(json!({"nonce":"07".repeat(32)}));
        self.call(api, Method::POST, "/v1/attest", body).await
    }

    fn miner(&self) -> Arc<Miner> {
        self.key_mark.current().expect("keys").miner.clone()
    }

    fn sign(&self) -> [u8; 32] {
        self.miner().keys.sign_public
    }

    /// The length of the sealed state.
    fn len(&self) -> usize {
        let miner = self.miner();
        let identity = miner.identity.read().unwrap();
        encoded_len(&miner, &identity)
    }

    /// Whether the start restored keys.
    fn restored(&self) -> bool {
        self.key_mark.current().is_some()
    }
}

/// A first start that seals its keys at the first body of section 10.13.
async fn sealed_stand(disk: &Disk, chip: &Arc<TestChip>) -> Stand {
    let stand = Stand::start(disk, chip).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert!(stand.sealed().await);
    stand
}

/// Lets the spawned tasks run.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// A cloud root disk is the only disk on the server. Re-enumerate it on restart.
#[tokio::test]
async fn t3_5_cloud_root_restores_the_signing_key() {
    let sys = tempfile::tempdir().unwrap();
    let dev = tempfile::tempdir().unwrap();
    let disk = Disk::new();
    let node = sys.path().join("sda");
    std::fs::create_dir_all(node.join("device")).unwrap();
    for flag in ["ro", "removable", "dev"] {
        std::fs::write(node.join(flag), "0").unwrap();
    }
    for n in [1, 14, 15, 16] {
        let partition = node.join(format!("sda{n}"));
        std::fs::create_dir(&partition).unwrap();
        std::fs::write(partition.join("partition"), n.to_string()).unwrap();
    }
    let mut image = disk.bytes();
    image[512..520].copy_from_slice(b"EFI PART");
    disk.restore(&image);
    std::fs::hard_link(&disk.path, dev.path().join("sda")).unwrap();
    let chip = TestChip::new(1);
    let boot = || {
        let disks: Vec<_> = tee_miner_provider_api::state_disk_candidates(sys.path())
            .unwrap()
            .into_iter()
            .map(|name| dev.path().join(name))
            .collect();
        Store::start(&disks, chip.clone())
    };
    let running = Stand::found(boot(), &disk, &["seller", "beta"]).await;
    running.admitted(5).await;
    assert!(running.sealed().await);
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(running.bind(&owner).await.0, 200);
    assert_eq!(running.secret(&owner, "bench", 1, b"key").await.0, 200);
    assert_eq!(running.put("seller", b"pending").await.0, 200);
    let key = running.sign();
    let before = running.status().await;
    drop(running);
    let next = Stand::found(boot(), &disk, &["seller", "beta"]).await;
    assert_eq!(next.sign(), key);
    let after = next.status().await;
    assert!(before["owner_binding"].is_object());
    assert_eq!(before["last_seq"], 1);
    for field in [
        "key_manifest",
        "owner_binding",
        "last_seq",
        "tool_data",
        "sealed",
    ] {
        assert_eq!(after[field], before[field], "{field}");
    }
    assert_eq!(next.state().await, (200, b"pending".to_vec()));
    settle().await;
    assert_eq!(next.status().await["profiles"]["bench"]["ready"], true);
    drop(next);
    disk.restore(&image);
    let fresh = Stand::found(boot(), &disk, &["seller", "beta"]).await;
    fresh.admitted(5).await;
    assert!(fresh.sealed().await);
    let after_reinstall = fresh.status().await;
    assert!(after_reinstall["owner_binding"].is_null());
    for name in ["sign", "kem", "tls_spki_sha256"] {
        assert_ne!(
            after_reinstall["key_manifest"][name], before["key_manifest"][name],
            "{name}"
        );
    }
}

/// Section 3.5: the candidates are the whole disks that the provider presents, on any bus, that are
/// neither removable nor read-only, and are not the
/// cloud-init medium, in the byte order of their kernel names; a loop disk is no disk the provider
/// presents, and a path of a multipath NVMe disk, which the kernel hides, is none either.
#[test]
fn t3_5_the_candidates_leave_out_removable_read_only_and_cloud_init_disks() {
    let (sys_block, dev) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    const BLANK: &[u8; 8] = &[0; 8];
    for (name, device, removable, ro, partition, head) in [
        ("vdb", true, 0, 0, false, BLANK),
        ("sda", true, 0, 0, false, BLANK),
        ("nvme0n1", true, 0, 0, false, BLANK),
        ("sdb", true, 1, 0, false, BLANK),
        ("vdc", true, 0, 1, false, BLANK),
        // The disk the VM boots from, with its EFI system partition.
        ("vda", true, 0, 0, true, BLANK),
        // A state disk whose sealed slot 0 the kernel parses as a partition table.
        ("vde", true, 0, 0, true, b"TMSTATE1"),
        // The cloud-init medium, even where it is neither removable nor read-only.
        ("sr0", true, 0, 0, false, BLANK),
        ("loop0", false, 0, 0, false, BLANK),
    ] {
        let disk = sys_block.path().join(name);
        std::fs::create_dir(&disk).unwrap();
        std::fs::write(disk.join("removable"), format!("{removable}\n")).unwrap();
        std::fs::write(disk.join("ro"), format!("{ro}\n")).unwrap();
        if device {
            std::fs::create_dir(disk.join("device")).unwrap();
        }
        if partition {
            std::fs::create_dir(disk.join(format!("{name}1"))).unwrap();
            std::fs::write(disk.join(format!("{name}1/partition")), "1\n").unwrap();
        }
        std::fs::write(disk.join("dev"), "259:0\n").unwrap();
        std::fs::write(dev.path().join(name), head).unwrap();
    }
    // The kernel lists a hidden path of a multipath NVMe disk with no device number and no node.
    let hidden = sys_block.path().join("nvme0c0n1");
    std::fs::create_dir_all(hidden.join("device")).unwrap();
    std::fs::write(hidden.join("removable"), "0\n").unwrap();
    std::fs::write(hidden.join("ro"), "0\n").unwrap();
    let candidates = tee_miner_provider_api::state_disk_candidates(sys_block.path()).unwrap();
    assert_eq!(candidates, ["nvme0n1", "sda", "vda", "vdb", "vde"]);
}

/// Section 3.5: of the candidates, the state disk is the one holding a slot that opens, the one
/// whose slot has the highest `seq` among several, whatever its name; the miner writes only to it.
#[tokio::test]
async fn t3_5_the_disk_whose_slot_has_the_highest_seq_is_the_state_disk() {
    let chip = TestChip::new(1);
    let (first, second) = (Disk::new(), Disk::new());
    let older = sealed_stand(&first, &chip).await.sign();
    let newer = sealed_stand(&second, &chip).await.sign();
    second.reseal(&chip, 0, 5);
    let before = first.bytes();
    let stand = Stand::on(&[&first, &second], &chip).await;
    assert_eq!(stand.sign(), newer);
    assert_eq!(stand.put("seller", b"state").await.0, 200);
    assert_eq!(second.seqs(), [Some(5), Some(6)]);
    assert!(first.bytes() == before, "only the state disk is written");
    drop(stand);
    first.reseal(&chip, 0, 9);
    assert_eq!(Stand::on(&[&first, &second], &chip).await.sign(), older);
}

/// Section 3.5: when no candidate holds a slot that opens, the state disk is the first candidate
/// by name, and section 6.1 applies to it: an empty disk is sealed on; a disk whose slot does not
/// open is kept, and nothing is written.
#[tokio::test]
async fn t3_5_without_a_slot_that_opens_the_first_candidate_is_the_state_disk() {
    let chip = TestChip::new(1);
    let (empty, foreign) = (Disk::new(), Disk::new());
    // A slot of another chip, which does not open on this one.
    sealed_stand(&foreign, &TestChip::new(2)).await;
    let kept = foreign.bytes();
    let stand = Stand::on(&[&empty, &foreign], &chip).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert!(stand.sealed().await);
    assert_eq!(empty.seqs(), [Some(1), None]);
    assert!(foreign.bytes() == kept);
    drop(stand);
    let other = Disk::new();
    let stand = Stand::on(&[&foreign, &other], &chip).await;
    stand.admitted(5).await;
    assert!(!stand.sealed().await);
    assert!(foreign.bytes() == kept);
    assert!(other.bytes().iter().all(|byte| *byte == 0));
}

/// Sections 3.5 and 6.1, Storage: a first candidate too small for slot 1 is the state disk when no
/// slot opens, and it is not used: the keys stay in memory and no disk is written.
#[tokio::test]
async fn t3_5_a_first_candidate_too_small_for_slot_1_keeps_the_keys_in_memory() {
    let chip = TestChip::new(1);
    let (small, large) = (Disk::sized(SLOT + 83), Disk::new());
    let stand = Stand::on(&[&small, &large], &chip).await;
    stand.admitted(5).await;
    assert!(!stand.sealed().await);
    assert!(small.bytes().iter().all(|byte| *byte == 0));
    assert!(large.bytes().iter().all(|byte| *byte == 0));
}

/// Sections 3.5 and 6.1, Start: a key request that fails on a candidate ends the start: no second
/// request on another candidate, nothing restored or sealed, and no candidate written.
#[tokio::test]
async fn t3_5_a_failed_key_request_on_a_candidate_ends_the_start() {
    let chip = TestChip::new(1);
    let (sealed, empty) = (Disk::new(), Disk::new());
    drop(sealed_stand(&sealed, &chip).await);
    let (kept, before) = (sealed.bytes(), chip.requests.load(Ordering::SeqCst));
    chip.set(|report| report.key_error = true);
    let stand = Stand::on(&[&sealed, &empty], &chip).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert!(!stand.sealed().await);
    assert_eq!(chip.requests.load(Ordering::SeqCst), before + 1);
    assert!(sealed.bytes() == kept);
    assert!(empty.bytes().iter().all(|byte| *byte == 0));
}

/// Sections 3.5 and 6.1, Start: a candidate that cannot be opened ends the start, also when the
/// next one holds a slot that opens: no key request, nothing restored or sealed, nothing written.
#[tokio::test]
async fn t3_5_a_candidate_that_cannot_be_opened_ends_the_start() {
    let chip = TestChip::new(1);
    let sealed = Disk::new();
    drop(sealed_stand(&sealed, &chip).await);
    let (kept, before) = (sealed.bytes(), chip.requests.load(Ordering::SeqCst));
    // A node of the miner user that does not open as a disk.
    let directory = tempfile::tempdir().unwrap();
    let paths = [directory.path().to_owned(), sealed.path.clone()];
    let found = Store::start(&paths, chip.clone());
    let stand = Stand::found(found, &sealed, &["seller", "beta"]).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert!(!stand.sealed().await);
    assert_eq!(chip.requests.load(Ordering::SeqCst), before);
    assert!(sealed.bytes() == kept);
}

/// Section 3.5: a disk whose node the miner user does not own, as that of a disk the provider
/// presents after the init handed the candidates over, is not a candidate in this launch: it is
/// skipped, not a failure, and the state disk is chosen among the others as before.
#[tokio::test]
async fn t3_5_a_disk_not_handed_to_the_miner_user_is_skipped() {
    let chip = TestChip::new(1);
    let (late, empty) = (Disk::new(), Disk::new());
    // Only root gives a node to another user; for any other user, the root directory is one.
    let late_path = if unsafe { libc::geteuid() } == 0 {
        std::os::unix::fs::chown(&late.path, Some(65534), Some(65534)).unwrap();
        late.path.clone()
    } else {
        std::path::PathBuf::from("/")
    };
    let found = Store::start(&[late_path, empty.path.clone()], chip.clone());
    let stand = Stand::found(found, &empty, &["seller", "beta"]).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert!(stand.sealed().await);
    assert_eq!(empty.seqs(), [Some(1), None]);
    assert!(late.bytes().iter().all(|byte| *byte == 0));
}

#[tokio::test]
async fn t6_1_a_restart_restores_every_sealed_item() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let (before, acme) = {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.bind(&owner).await.0, 200);
        assert_eq!(stand.secret(&owner, "bench", 1, b"key").await.0, 200);
        assert_eq!(stand.secret(&owner, "beta/blob", 2, b"blob").await.0, 200);
        assert_eq!(stand.key("wallet").await.0, 200);
        assert_eq!(stand.put("seller", b"own state").await.0, 200);
        (stand.status().await, stand.miner().acme_key.to_bytes())
    };
    let bytes = disk.bytes();
    {
        let stand = Stand::start(&disk, &chip).await;
        let after = stand.status().await;
        for field in [
            "key_manifest",
            "owner_binding",
            "bootstrap_nonce",
            "last_seq",
            "tool_data",
            "sealed",
        ] {
            assert_eq!(after[field], before[field], "{field}");
        }
        assert_eq!(stand.miner().acme_key.to_bytes(), acme);
        let blob = stand.call("beta", Method::GET, "/v1/tool/data/blob", vec![]);
        assert_eq!(blob.await, (200, b"blob".to_vec()));
        assert_eq!(stand.state().await, (200, b"own state".to_vec()));
        // `activate` runs again for the sealed credential.
        settle().await;
        assert_eq!(stand.status().await["profiles"]["bench"]["ready"], true);
        // Section 9.3: attested on neither API before a body.
        for api in ["seller", "operator"] {
            refused(stand.attest(api).await, 503, "not_ready");
        }
        stand.admitted(5).await;
        for api in ["seller", "operator"] {
            assert_eq!(stand.attest(api).await.0, 200);
        }
        assert_eq!(stand.status().await["key_manifest"], before["key_manifest"]);
        assert!(disk.bytes() == bytes, "a restore writes nothing");
        // The operator key and `last_seq` are restored.
        let stale = stand.secret(&owner, "beta/blob", 2, b"again").await;
        refused(stale, 409, "stale_seq");
        assert_eq!(stand.secret(&owner, "beta/blob", 3, b"new").await.0, 200);
    }
    // Keys that retire at once activate no restored credential.
    let miner = Stand::start(&disk, &chip).await.miner();
    miner.retire();
    settle().await;
    assert!(miner
        .profile("bench")
        .unwrap()
        .session
        .read()
        .unwrap()
        .is_none());
}

/// Section 6.1, what is sealed: an `activate` that fails at the restore is
/// called again at the next request of its profile; requests that arrive during
/// a call share it and wait for no secret.
#[tokio::test]
async fn t6_1_a_failed_activation_at_a_restore_is_made_again_at_the_next_request() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    // The plugin refuses it at the restore, and `key` is accepted later.
    let bytes = Zeroizing::new(b"\xff".to_vec());
    let credential = ("bench".into(), ToolData { bytes, seq: 1 });
    stand
        .miner()
        .identity
        .write()
        .unwrap()
        .credentials
        .extend([credential]);
    assert_eq!(stand.put("seller", b"state").await.0, 200);
    drop(stand);
    let stand = Stand::start(&disk, &chip).await;
    settle().await;
    let miner = stand.miner();
    let secret = miner.secret_transaction.lock().await;
    let infer = || {
        stand.call(
            "seller",
            Method::POST,
            "/v1/infer?profile=bench&model=canonical&context=00",
            vec![],
        )
    };
    refused(infer().await, 503, "not_ready");
    let profile = &miner.profile("bench").unwrap();
    let mut call = profile.restored.lock().await;
    let mut queued = [Box::pin(infer()), Box::pin(infer())];
    for request in &mut queued {
        assert!(request.as_mut().now_or_never().is_none());
    }
    *call = Some(Zeroizing::new(b"key".to_vec()));
    drop(call);
    for request in queued {
        refused(request.await, 503, "not_ready");
    }
    refused(infer().await, 400, "malformed");
    assert_eq!(stand.status().await["profiles"]["bench"]["ready"], true);
    assert!(profile.restored.lock().await.is_none());
    drop(secret);
    // A session that a newer credential got during the call stays.
    let session = || profile.session.read().unwrap().clone().unwrap();
    let newer = session();
    *profile.restored.lock().await = Some(Zeroizing::new(b"key".to_vec()));
    miner.activate_restored(profile).await;
    assert!(Arc::ptr_eq(&newer, &session()));
}

#[tokio::test]
async fn t6_1_slots_alternate_and_their_whole_header_is_authenticated() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let fields = platform(&chip.report().unwrap()).unwrap();
    assert_eq!(disk.slots(), [Some((1, fields)), None]);
    let slot = disk.bytes();
    disk.reseal(&chip, 0, 1);
    assert!(
        disk.bytes() == slot,
        "bytes 0 to 44 are the associated data"
    );
    assert_eq!(stand.put("seller", b"one").await.0, 200);
    assert_eq!(disk.seqs(), [Some(1), Some(2)]);
    assert_eq!(stand.put("seller", b"two").await.0, 200);
    assert_eq!(disk.seqs(), [Some(3), Some(2)]);
}

/// Section 6.1: a write has the `seq` one above the higher slot. Above the
/// greatest `seq` there is none, so the change is refused as a machine error
/// and nothing is written: a slot with an equal `seq` could restore the older one.
#[tokio::test]
async fn t6_1_a_slot_with_the_greatest_seq_has_no_successor() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    drop(sealed_stand(&disk, &chip).await);
    disk.reseal(&chip, 0, u64::MAX);
    let bytes = disk.bytes();
    let stand = Stand::start(&disk, &chip).await;
    refused(stand.put("seller", b"state").await, 500, "internal");
    assert!(!stand.sealed().await);
    assert!(disk.bytes() == bytes, "nothing is written");
}

#[tokio::test]
async fn t6_1_another_machine_or_measurement_keeps_new_keys_in_memory_only() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let old = sealed_stand(&disk, &chip).await.sign();
    let bytes = disk.bytes();
    let stand = Stand::start(&disk, &TestChip::new(2)).await;
    assert!(!stand.restored());
    for critical_at in [5, 6] {
        stand.admitted(critical_at).await;
        assert_ne!(stand.sign(), old);
        assert!(!stand.sealed().await);
        assert_eq!(stand.put("seller", b"memory").await.0, 200);
        assert!(disk.bytes() == bytes, "nothing is written");
    }
}

/// Section 6.1, what the host can do: erase the disk or give back an older
/// slot; a torn write of one slot keeps the other.
#[tokio::test]
async fn t6_1_an_erased_an_older_and_a_torn_disk() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let (old, older) = {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.put("seller", b"older").await.0, 200);
        let older = disk.bytes();
        assert_eq!(stand.put("seller", b"newer").await.0, 200);
        (stand.sign(), older)
    };
    let newer = disk.bytes();
    disk.restore(&older);
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.state().await, (200, b"older".to_vec()));
    // Every prefix of the write of "newer" into slot 0 leaves slot 1.
    for written in [8, 16, 44, 68, 69, 400] {
        disk.restore(&older);
        let mut torn = older.clone();
        torn[..written].copy_from_slice(&newer[..written]);
        disk.restore(&torn);
        let stand = Stand::start(&disk, &chip).await;
        assert_eq!(stand.state().await, (200, b"older".to_vec()), "{written}");
        assert_eq!(stand.sign(), old);
        // The next write takes the slot that does not open.
        assert_eq!(stand.put("seller", b"again").await.0, 200);
        assert_eq!(disk.seqs(), [Some(3), Some(2)]);
        assert!(disk.bytes()[SLOT..] == older[SLOT..]);
    }
    disk.restore(&vec![0; 2 * SLOT]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_ne!(stand.sign(), old);
    assert_eq!(disk.seqs(), [Some(1), None]);
}

/// One changed byte of the clear header, the nonce or the ciphertext keeps a
/// slot closed, a `tcb` that the firmware refuses included.
#[tokio::test]
async fn t6_1_an_edited_slot_does_not_open() {
    for at in [8, 15, 16, 22, 24, 32, 40, 43, 44, 68] {
        let (disk, chip) = (Disk::new(), TestChip::new(1));
        let old = {
            let stand = sealed_stand(&disk, &chip).await;
            assert_eq!(stand.put("seller", b"older").await.0, 200);
            assert_eq!(stand.put("seller", b"newer").await.0, 200);
            stand.sign()
        };
        disk.change(at, |byte| byte ^ 1);
        let stand = Stand::start(&disk, &chip).await;
        assert_eq!(stand.sign(), old);
        assert_eq!(stand.state().await, (200, b"older".to_vec()), "byte {at}");
        assert!(stand.sealed().await);
        drop(stand);
        // Without another slot, new keys stay in memory and nothing is written.
        disk.change(SLOT + at, |byte| byte ^ 1);
        let bytes = disk.bytes();
        let stand = Stand::start(&disk, &chip).await;
        assert!(!stand.restored(), "byte {at}");
        stand.admitted(5).await;
        assert_ne!(stand.sign(), old);
        assert!(!stand.sealed().await, "byte {at}");
        assert_eq!(stand.put("seller", b"memory").await.0, 200);
        assert!(disk.bytes() == bytes, "byte {at}: nothing is written");
    }
}

/// Section 6.1, when: a state of exactly 1 MiB is taken; every change above it
/// is refused and keeps the previous values.
#[tokio::test]
async fn t6_1_a_change_above_1_mib_is_refused_and_keeps_the_previous_values() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    for bound in [false, true] {
        let (disk, chip) = (Disk::new(), TestChip::new(1));
        let tools = ["seller", "t1", "t2", "t3", "t4"];
        let stand = Stand::with_tools(&disk, &chip, &tools).await;
        stand.admitted(5).await;
        if bound {
            assert_eq!(stand.bind(&owner).await.0, 200);
        }
        for tool in ["t1", "t2", "t3"] {
            assert_eq!(stand.put(tool, &[7; 256 * 1024]).await.0, 200);
        }
        assert_eq!(stand.put("t4", b"").await.0, 200);
        let size = (1 << 20) - stand.len();
        assert_eq!(stand.put("t4", &vec![4; size]).await.0, 200);
        assert_eq!(stand.len(), 1 << 20);
        let (status, bytes) = (stand.status().await, disk.bytes());
        let mut answers = vec![
            stand.put("t4", &vec![4; size + 1]).await,
            stand.key("wallet").await,
        ];
        if bound {
            answers.push(stand.secret(&owner, "seller/blob", 1, b"blob").await);
            // Refused before its activation, which fails for this credential.
            answers.push(stand.secret(&owner, "bench", 1, b"\xff").await);
        } else {
            answers.push(stand.bind(&owner).await);
        }
        for answer in answers {
            refused(answer, 413, "too_large");
        }
        assert_eq!(stand.status().await, status);
        assert!(disk.bytes() == bytes, "nothing is written");
        drop(stand);
        let stand = Stand::with_tools(&disk, &chip, &tools).await;
        assert_eq!(stand.len(), 1 << 20);
    }
}

/// Section 6.1, Storage and When: a disk that holds slot 1 is used; a change
/// that would bring slot 1 past the end of the disk is refused and keeps the
/// previous values; an erase writes within the disk.
#[tokio::test]
async fn t6_1_a_disk_that_holds_slot_1_seals_and_restores() {
    let chip = TestChip::new(1);
    let state = {
        let stand = sealed_stand(&Disk::new(), &chip).await;
        assert_eq!(stand.put("seller", b"small").await.0, 200);
        stand.len()
    };
    // Slot 1 with this state ends at the end of the disk.
    let size = SLOT + 84 + state;
    let disk = Disk::sized(size);
    let old = {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.put("seller", b"small").await.0, 200);
        assert_eq!(disk.seqs(), [Some(1), Some(2)]);
        let (status, bytes) = (stand.status().await, disk.bytes());
        refused(stand.put("seller", b"larger").await, 413, "too_large");
        assert_eq!(stand.status().await, status);
        assert_eq!(stand.state().await, (200, b"small".to_vec()));
        assert!(disk.bytes() == bytes, "nothing is written");
        stand.sign()
    };
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.sign(), old);
    assert_eq!(stand.state().await, (200, b"small".to_vec()));
    stand.admitted(6).await;
    assert!(stand.sealed().await);
    assert_eq!(disk.seqs(), [Some(1), None]);
    assert_eq!(disk.bytes().len(), size);
    // The smallest disk that holds slot 1 with an empty state.
    let disk = Disk::sized(SLOT + 84);
    assert!(sealed_stand(&disk, &chip).await.sealed().await);
    assert_eq!(disk.bytes().len(), SLOT + 84);
}

/// Section 6.1, Storage: a 25 GiB all-zero disk, the size of a provider's whole
/// disk, is the state disk; its first write seals and a restart restores it.
#[tokio::test]
async fn t6_1_a_large_all_zero_disk_seals_and_restores() {
    let chip = TestChip::new(1);
    let disk = Disk::sized(0);
    std::fs::File::options()
        .write(true)
        .open(&disk.path)
        .unwrap()
        .set_len(25 << 30)
        .unwrap();
    let old = {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.put("seller", b"small").await.0, 200);
        stand.sign()
    };
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.sign(), old);
    assert_eq!(stand.state().await, (200, b"small".to_vec()));
}

/// Section 6.1, Storage: a slot that would end past the end of the disk does
/// not open; the other slot is restored and sealing goes on within the disk.
#[tokio::test]
async fn t6_1_a_slot_past_the_end_of_the_disk_does_not_open() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let (old, end) = {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.put("seller", b"slot 1").await.0, 200);
        assert_eq!(disk.seqs(), [Some(1), Some(2)]);
        (stand.sign(), SLOT + 84 + stand.len())
    };
    disk.restore(&disk.bytes()[..end - 1]);
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.sign(), old);
    assert_eq!(stand.state().await.0, 404);
    assert!(stand.sealed().await);
    refused(stand.put("seller", b"slot 1").await, 413, "too_large");
    assert_eq!(stand.put("seller", b"again").await.0, 200);
    assert_eq!(disk.seqs(), [Some(1), Some(2)]);
    assert_eq!(disk.bytes().len(), end - 1);
}

#[tokio::test]
async fn t6_1_a_newer_critical_change_erases_both_slots_and_seals_new_keys() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"old").await.0, 200);
    let (old, bytes) = (stand.miner(), disk.bytes());
    for critical_at in [5, 4, 0] {
        stand.admitted(critical_at).await;
        assert_eq!(stand.sign(), old.keys.sign_public);
    }
    assert!(disk.bytes() == bytes, "not a newer mark");
    stand.admitted(6).await;
    let new = stand.sign();
    assert_ne!(new, old.keys.sign_public);
    assert_eq!(stand.state().await.0, 404);
    assert!(stand.sealed().await);
    assert_eq!(disk.seqs(), [Some(1), None]);
    // The retired keys are never written again.
    let bytes = disk.bytes();
    assert!(old.change(|_| Ok(())).is_ok());
    assert!(old.seal().await.is_err());
    assert!(disk.bytes() == bytes);
    settle().await;
    assert_eq!(*stand.tasks.lock().unwrap(), [true, true]);
    drop(stand);
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.sign(), new);
    stand.admitted(6).await;
    assert_eq!(stand.sign(), new, "the new mark is sealed");
}

/// T §6.1: the erase of a newer critical change that fails once is tried
/// again, and the new keys are sealed; one that fails again is a machine
/// error: sealing stops and the new keys stay in memory only.
#[tokio::test]
async fn t6_1_a_failed_erase_at_a_critical_change_is_tried_again_once() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"old").await.0, 200);
    let store = stand.miner().disk.clone().unwrap().store.clone();
    store.lock().await.fail_next_erase = true;
    stand.admitted(6).await;
    let new = stand.sign();
    assert!(stand.sealed().await);
    assert_eq!(disk.seqs(), [Some(1), None]);
    store.lock().await.fail_write_flush_and_erase = true;
    stand.admitted(7).await;
    assert_ne!(stand.sign(), new);
    assert!(!stand.sealed().await);
    assert_eq!(stand.put("seller", b"memory").await.0, 200);
}

/// Section 6.1, Start: a slot of another platform counts as unopened even
/// when authenticated. Without a compatible sibling, fresh keys stay in
/// memory until the owner erases the disk.
#[tokio::test]
async fn t6_1_another_platform_starts_fresh() {
    for change in PLATFORMS {
        let (disk, chip) = (Disk::new(), TestChip::new(1));
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.put("seller", b"old").await.0, 200);
        let old = stand.sign();
        drop(stand);
        disk.reseal(&chip, 0, u64::MAX);
        let planted = disk.bytes();
        chip.set(change);
        let stand = Stand::start(&disk, &chip).await;
        assert!(!stand.restored());
        stand.admitted(5).await;
        assert!(!stand.sealed().await);
        assert_ne!(stand.sign(), old);
        assert_eq!(stand.state().await.0, 404);
        assert_eq!(stand.put("seller", b"memory").await.0, 200);
        assert_eq!(disk.bytes(), planted);
        drop(stand);
        disk.restore(&vec![0; planted.len()]);
        let stand = sealed_stand(&disk, &chip).await;
        let new = stand.sign();
        assert_ne!(new, old);
        assert_eq!(stand.state().await.0, 404);
        assert_eq!(stand.put("seller", b"new").await.0, 200);
        drop(stand);
        // Planted beside the newest slot, it costs no restore, and the next
        // write, also one that tears, takes its place.
        let mut bytes = disk.bytes();
        bytes[..SLOT].copy_from_slice(&planted[..SLOT]);
        disk.restore(&bytes);
        let fields = platform(&chip.report().unwrap()).unwrap();
        for _ in 0..2 {
            let stand = Stand::start(&disk, &chip).await;
            assert_eq!(stand.sign(), new);
            assert_eq!(stand.state().await, (200, b"new".to_vec()));
            assert_eq!(stand.put("seller", b"newer").await.0, 200);
            assert_eq!(disk.slots(), [Some((3, fields)), Some((2, fields))]);
            drop(stand);
            disk.change(100, |byte| byte ^ 1);
        }
    }
}

/// Section 6.1, sealing key: without `COMMITTED_TCB` equal to `LAUNCH_TCB` the
/// miner restores and seals nothing, also at the first seal of a miner that
/// started so.
#[tokio::test]
async fn t6_1_without_committed_tcb_equal_to_launch_tcb_new_keys_stay_in_memory() {
    for (committed, launch) in [(TCB, NEW_TCB), (NEW_TCB, TCB)] {
        for (slots, at_start) in [(true, true), (false, true), (false, false)] {
            let (disk, chip) = (Disk::new(), TestChip::new(1));
            let set = |report: &mut Report| {
                (report.committed_tcb, report.launch_tcb) = (committed, launch);
            };
            if slots {
                drop(sealed_stand(&disk, &chip).await);
            }
            if at_start {
                chip.set(set);
            }
            let stand = Stand::start(&disk, &chip).await;
            assert!(!stand.restored());
            chip.set(set);
            let bytes = disk.bytes();
            stand.admitted(5).await;
            assert!(!stand.sealed().await);
            assert_eq!(stand.put("seller", b"memory").await.0, 200);
            assert!(disk.bytes() == bytes, "nothing is written");
        }
    }
}

/// Section 6.1: a live `SNP_COMMIT` ends the sealing of a running miner until
/// its next launch; a newer critical change still erases both slots.
#[tokio::test]
async fn t6_1_a_commit_while_the_miner_runs_ends_its_sealing_until_the_next_launch() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"sealed").await.0, 200);
    let (old, bytes) = (stand.sign(), disk.bytes());
    chip.set(|report| report.committed_tcb = NEW_TCB);
    for _ in 0..2 {
        assert_eq!(stand.put("seller", b"memory").await.0, 200);
        assert!(!stand.sealed().await);
    }
    assert_eq!(stand.state().await, (200, b"memory".to_vec()));
    assert!(disk.bytes() == bytes, "nothing is written");
    stand.admitted(6).await;
    assert_ne!(stand.sign(), old);
    assert!(!stand.sealed().await);
    assert!(disk.bytes().iter().all(|byte| *byte == 0));
    drop(stand);
    chip.set(|report| report.launch_tcb = NEW_TCB);
    sealed_stand(&disk, &chip).await;
}

/// Section 6.1, Start: a slot sealed at a higher TCB than the current firmware
/// does not open, so the host that rolls the firmware back gets the older slot
/// or none.
#[tokio::test]
async fn t6_1_a_slot_sealed_at_a_higher_tcb_does_not_open() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"older").await.0, 200);
    let old = stand.sign();
    drop(stand);
    let older = disk.bytes();
    chip.set(PLATFORMS[0]);
    let stand = Stand::start(&disk, &chip).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert!(!stand.sealed().await);
    assert_eq!(disk.bytes(), older);
    drop(stand);
    // The owner must erase incompatible slots before creating new sealed
    // state. Emulate a host mixing slots from the two firmware epochs below.
    disk.restore(&vec![0; older.len()]);
    let stand = sealed_stand(&disk, &chip).await;
    let mut one = disk.bytes();
    one[SLOT..].copy_from_slice(&older[SLOT..]);
    assert_eq!(stand.put("seller", b"newer").await.0, 200);
    drop(stand);
    let two = disk.bytes();
    chip.set(|report| (report.committed_tcb, report.launch_tcb) = (TCB, TCB));
    disk.restore(&one);
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.sign(), old);
    assert_eq!(stand.state().await, (200, b"older".to_vec()));
    assert!(stand.sealed().await);
    disk.restore(&two);
    let stand = Stand::start(&disk, &chip).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert!(!stand.sealed().await);
    assert!(disk.bytes() == two, "nothing is written");
}

/// Section 6.1, Start: a slot sealed with a mitigation that this launch does not
/// have is not restored by its `launch_mit`, although the key does not depend on
/// it: the miner starts fresh, keeping new keys in memory until owner erasure.
#[tokio::test]
async fn t6_1_a_slot_sealed_with_a_mitigation_that_is_off_is_not_restored() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    chip.set(PLATFORMS[1]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"old").await.0, 200);
    let old = stand.sign();
    drop(stand);
    let before = disk.bytes();
    chip.set(|report| report.launch_mit[0] = 1);
    let stand = Stand::start(&disk, &chip).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert!(!stand.sealed().await);
    assert_ne!(stand.sign(), old);
    assert_eq!(stand.state().await.0, 404);
    assert_eq!(stand.put("seller", b"memory").await.0, 200);
    assert_eq!(disk.bytes(), before);
    drop(stand);
    disk.restore(&vec![0; before.len()]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_ne!(stand.sign(), old);
    assert_eq!(stand.state().await.0, 404);
}

#[tokio::test]
async fn t6_1_without_a_disk_of_two_slots_or_a_key_the_keys_stay_in_memory_only() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    // The largest disk that cannot hold slot 1 with an empty state.
    for size in [None, Some(SLOT + 83), Some(2 * SLOT)] {
        std::fs::remove_file(&disk.path).unwrap();
        if let Some(size) = size {
            std::fs::write(&disk.path, vec![0; size]).unwrap();
        }
        chip.set(|report| report.refuse_key = size == Some(2 * SLOT));
        let stand = Stand::start(&disk, &chip).await;
        if size.is_none() {
            std::fs::write(&disk.path, vec![0; 2 * SLOT]).unwrap();
        }
        stand.admitted(5).await;
        assert!(!stand.sealed().await);
        assert_eq!(stand.put("seller", b"memory").await.0, 200);
        assert!(disk.bytes().iter().all(|byte| *byte == 0));
    }
}

/// Section 6.1, Start: a key or report request that fails at the start keeps the
/// slots for a later start.
#[tokio::test]
async fn t6_1_a_start_without_the_key_or_the_report_writes_nothing() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let old = sealed_stand(&disk, &chip).await.sign();
    let bytes = disk.bytes();
    let fails: [fn(&mut Report); 2] = [
        |report| report.refuse_key = true,
        |report| report.refuse_report = true,
    ];
    for fail in fails {
        chip.set(fail);
        let stand = Stand::start(&disk, &chip).await;
        assert!(!stand.restored());
        chip.set(|report| (report.refuse_key, report.refuse_report) = (false, false));
        stand.admitted(5).await;
        assert!(!stand.sealed().await);
        assert!(disk.bytes() == bytes, "nothing is written");
        assert_eq!(Stand::start(&disk, &chip).await.sign(), old);
    }
}

/// Section 6.1, Start: unless the current and the committed firmware are both
/// 1.58 the miner makes no key request and seals nothing; it keeps its reports.
#[tokio::test]
async fn t6_1_on_firmware_other_than_1_58_no_key_is_requested() {
    let versions = [(0, 58), (1, 57), (1, 58), (1, 59), (2, 58)];
    for current in versions {
        for committed in versions {
            for slots in [true, false] {
                let (disk, chip) = (Disk::new(), TestChip::new(1));
                if slots {
                    drop(sealed_stand(&disk, &chip).await);
                }
                let (bytes, before) = (disk.bytes(), chip.requests.load(Ordering::SeqCst));
                chip.set(|report| (report.current, report.committed) = (current, committed));
                let known = (current, committed) == ((1, 58), (1, 58));
                let stand = Stand::start(&disk, &chip).await;
                assert_eq!(stand.restored(), known && slots);
                stand.admitted(5).await;
                assert_eq!(stand.sealed().await, known);
                assert_eq!(stand.put("seller", b"state").await.0, 200);
                assert_eq!(disk.bytes() != bytes, known);
                assert_eq!(chip.requests.load(Ordering::SeqCst) != before, known);
                assert!(chip.report().is_some());
            }
        }
    }
}

/// Section 6.1: an update of the firmware while the miner runs ends its sealing
/// without a key request, also when the host takes it back.
#[tokio::test]
async fn t6_1_a_firmware_update_while_the_miner_runs_ends_its_sealing() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let (bytes, before) = (disk.bytes(), chip.requests.load(Ordering::SeqCst));
    for current in [(1, 59), (1, 58)] {
        chip.set(|report| report.current = current);
        assert_eq!(stand.put("seller", b"memory").await.0, 200);
        assert!(!stand.sealed().await);
    }
    assert!(disk.bytes() == bytes, "nothing is written");
    assert_eq!(chip.requests.load(Ordering::SeqCst), before);
    assert!(chip.report().is_some());
}

/// Section 6.1: a key request that fails is made once; another one could not
/// succeed, since the driver deleted the guest's message key.
#[tokio::test]
async fn t6_1_a_failed_key_request_is_not_made_again() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"sealed").await.0, 200);
    let (bytes, before) = (disk.bytes(), chip.requests.load(Ordering::SeqCst));
    chip.set(|report| report.wrong_response = true);
    // A failed write is a machine error: sealing stops (section 6.1, when).
    refused(stand.put("seller", b"lost").await, 500, "internal");
    assert!(!stand.sealed().await);
    assert_eq!(stand.put("seller", b"memory").await.0, 200);
    assert_eq!(chip.requests.load(Ordering::SeqCst), before + 1);
    drop(stand);

    // The start: two slots on the disk, one request.
    let chip = TestChip::new(1);
    chip.set(|report| report.wrong_response = true);
    let stand = Stand::start(&disk, &chip).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert!(!stand.sealed().await);
    assert_eq!(stand.put("seller", b"memory").await.0, 200);
    assert_eq!(chip.requests.load(Ordering::SeqCst), 1);
    assert!(disk.bytes() == bytes, "nothing is written");
}

/// Section 6.1, when: a change that the disk does not take is not answered as
/// made and stops sealing; a failed erase keeps the new keys in memory only.
#[tokio::test]
async fn t6_1_a_disk_that_takes_no_write() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let old = sealed_stand(&disk, &chip).await.sign();
    let bytes = disk.bytes();
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let read_only = || Store::open(std::fs::File::open(&disk.path).unwrap(), chip.clone()).unwrap();
    let stand = Stand::found(read_only(), &disk, &["seller"]).await;
    assert_eq!(stand.sign(), old);
    refused(stand.bind(&owner).await, 500, "internal");
    assert!(!stand.sealed().await);
    // T §9.4: the refused binding is not made: its owner is unbound, and
    // another owner binds.
    refused(
        stand.secret(&owner, "seller/notes", 1, b"data").await,
        409,
        "no_operator",
    );
    let other = SigningKey::from_bytes(&[0x18; 32]);
    assert_eq!(stand.bind(&other).await.0, 200);
    // A failed erase alone ends the sealing.
    let failed = read_only().disk.unwrap();
    failed.erase().await;
    assert!(!failed.sealing());
    stand.admitted(6).await;
    assert_ne!(stand.sign(), old);
    assert!(!stand.sealed().await);
    assert_eq!(stand.put("seller", b"memory").await.0, 200);
    assert!(disk.bytes() == bytes);
}

/// T §9.4, §6.1: a tool key whose write fails again when tried again is
/// refused, and the key is not made.
#[tokio::test]
async fn t9_4_a_tool_key_whose_seal_fails_is_not_made() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let miner = stand.miner();
    miner
        .disk
        .as_ref()
        .unwrap()
        .store
        .lock()
        .await
        .fail_write_flush_and_erase = true;
    refused(stand.key("wallet").await, 500, "internal");
    assert!(!stand.sealed().await);
    let status = stand.status().await;
    assert_eq!(status["key_manifest"]["tools"]["seller"], json!({}));
    assert!(miner.identity.read().unwrap().tool_keys["seller"].is_empty());
}

/// The request that the SNP firmware 1.58 of a VPSBG Turin host answered with
/// status 0, for its `COMMITTED_TCB` 0x6200000006020301.
#[test]
fn t6_1_the_key_request_selects_the_vcek_policy_ids_measurement_and_tcb() {
    let chip = TestChip::new(1);
    chip.set(|report| {
        report.committed_tcb = [1, 3, 2, 6, 0, 0, 0, 0x62];
        report.launch_tcb = report.committed_tcb;
    });
    let request = key_request(&platform(&chip.report().unwrap()).unwrap());
    let mut expected = [0; 32];
    expected[0] = 2;
    expected[8] = 0x2f;
    expected[24..].copy_from_slice(&[1, 3, 2, 6, 0, 0, 0, 0x62]);
    assert_eq!(request, expected);
}

/// Section 6.1, Start: no key request of message version 2 is sent; the request
/// has the 32 bytes of message version 1.
#[test]
fn t6_1_no_key_request_of_message_version_2_is_sent() {
    assert_eq!(KEY_REQUEST_VERSION, 1);
    let report = TestChip::new(1).report().unwrap();
    assert_eq!(key_request(&platform(&report).unwrap()).len(), 32);
}

#[test]
fn t6_1_the_header_fields_come_from_the_report() {
    let report = TestChip::new(1).report().unwrap();
    let fields = platform(&report).unwrap();
    assert_eq!(fields[..8], TCB);
    assert_eq!(fields[8..16], [1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(fields[16..], [0x25, 0, 0, 0, 0, 0, 0, 0]);
    assert!(platform(&report[1..]).is_none());
}

mod handoff;

/// T §9.4: a seller `config` whose seal fails is not accepted: the previous
/// accepted config and its sequence stay, and the seller is not told.
#[tokio::test]
async fn t9_4_a_config_whose_seal_fails_keeps_the_accepted_config() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let config = |address: &str| {
        json_body(json!({"address":address,"cache_key":"41".repeat(32),
            "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}))
    };
    {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.bind(&owner).await.0, 200);
        let old = config("old.example:8701");
        assert_eq!(stand.secret(&owner, "seller/config", 1, &old).await.0, 200);
    }
    let read_only = Store::open(std::fs::File::open(&disk.path).unwrap(), chip.clone()).unwrap();
    let stand = Stand::found(read_only, &disk, &["seller"]).await;
    let changed = stand.miner().data_changed.subscribe();
    refused(
        stand
            .secret(&owner, "seller/config", 2, &config("new.example:8701"))
            .await,
        500,
        "internal",
    );
    let miner = stand.miner();
    let expected = config("old.example:8701");
    {
        let identity = miner.identity.read().unwrap();
        let kept = &identity.tool_data["seller"]["config"];
        assert_eq!((&kept.bytes[..], kept.seq), (&expected[..], 1));
        assert_eq!(identity.last_seq, 1);
    }
    assert!(!changed.has_changed().unwrap(), "the seller is not told");
}

/// T §6.2, §10.13, §17, market P2: a signed HPKE `seller/config` envelope
/// above 64 KiB and within 2 MiB is accepted when it supplies the raw local
/// handoff appraisal opening (raw SNP collateral beside the cache key); one
/// without raw collateral, one above 2 MiB and one whose sealed state would
/// pass 1 MiB are refused `413 too_large` and keep the accepted config.
#[tokio::test]
async fn t17_a_seller_config_above_64_kib_only_with_the_raw_handoff_opening() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    let config = |crl: usize| {
        let mut collateral = serde_json::to_value(synthetic_snp::collateral()).unwrap();
        let crls = collateral["data"]["crls_der"].as_array_mut().unwrap();
        crls.push(json!(BASE64.encode(vec![0x30; crl])));
        json_body(
            json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
            "collateral":collateral,
            "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}),
        )
    };
    let accepted = config(80 * 1024);
    assert_eq!(
        stand.secret(&owner, "seller/config", 1, &accepted).await.0,
        200
    );
    let kept = || {
        let miner = stand.miner();
        let identity = miner.identity.read().unwrap();
        let config = &identity.tool_data["seller"]["config"];
        (config.bytes.to_vec(), config.seq, identity.last_seq)
    };
    assert_eq!(kept(), (accepted.clone(), 1, 1));
    // Without the raw opening the same size is an ordinary config: 64 KiB.
    let mut plain = json_body(
        json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
        "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}),
    );
    plain.resize(80 * 1024, b' ');
    refused(
        stand.secret(&owner, "seller/config", 2, &plain).await,
        413,
        "too_large",
    );
    assert_eq!(kept(), (accepted.clone(), 1, 1));
    // The complete encoded envelope above 2 MiB.
    let huge = config(2 << 20);
    refused(
        stand.secret(&owner, "seller/config", 2, &huge).await,
        413,
        "too_large",
    );
    assert_eq!(kept(), (accepted.clone(), 1, 1));
    // Within 2 MiB, but its sealed state would pass 1 MiB.
    let sealed = config(1000 * 1024);
    refused(
        stand.secret(&owner, "seller/config", 2, &sealed).await,
        413,
        "too_large",
    );
    assert_eq!(kept(), (accepted, 1, 1));
}

/// T §9.4, §6.1: a seller `config` replacement whose seal is still pending,
/// read by the seller and status, and its outcome after a restart.
async fn config_under_a_held_seal(fail_flush: bool) -> (Answer, Vec<u8>, Vec<u8>) {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let config = |address: &str| {
        json_body(json!({"address":address,"cache_key":"41".repeat(32),
            "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}))
    };
    let (a, b) = (config("old.example:8701"), config("new.example:8701"));
    let answer = {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.bind(&owner).await.0, 200);
        assert_eq!(stand.secret(&owner, "seller/config", 1, &a).await.0, 200);
        let miner = stand.miner();
        let mut held = miner
            .disk
            .as_ref()
            .unwrap()
            .store
            .clone()
            .lock_owned()
            .await;
        held.fail_next_flush = fail_flush;
        let readers = async {
            settle().await;
            // The seal of B is pending: every reader sees A and its sequence.
            let read = stand.call("seller", Method::GET, "/v1/tool/data/config", vec![]);
            assert_eq!(read.await, (200, a.clone()));
            assert_eq!(stand.status().await["last_seq"], 1);
            drop(held);
        };
        let (answer, ()) = tokio::join!(stand.secret(&owner, "seller/config", 2, &b), readers);
        let read = stand.call("seller", Method::GET, "/v1/tool/data/config", vec![]);
        let expected = if answer.0 == 200 { &b } else { &a };
        assert_eq!(read.await, (200, expected.clone()));
        answer
    };
    // After a restart the sealed state holds the same accepted config.
    let stand = Stand::start(&disk, &chip).await;
    let read = stand.call("seller", Method::GET, "/v1/tool/data/config", vec![]);
    let restored = read.await.1;
    (answer, restored, b)
}

/// A sealed stand with seller `config` A accepted and applied; B refused
/// with the store failing as `fail` sets it.
async fn config_b_refused(
    disk: &Disk,
    chip: &Arc<TestChip>,
    fail: impl FnOnce(&mut Store),
) -> (Stand, Vec<u8>, Vec<u8>, Value) {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let config = |address: &str| {
        json_body(json!({"address":address,"cache_key":"41".repeat(32),
            "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}))
    };
    let (a, b) = (config("old.example:8701"), config("new.example:8701"));
    let stand = sealed_stand(disk, chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    assert_eq!(stand.secret(&owner, "seller/config", 1, &a).await.0, 200);
    let observation = json!({"config_seq":1,"models":{}});
    let body = json_body(json!({"sale_capacity":observation}));
    let applied = stand.call("seller", Method::PUT, "/v1/tool/admitted", body);
    assert_eq!(applied.await.0, 200);
    fail(&mut *stand.miner().disk.as_ref().unwrap().store.lock().await);
    refused(
        stand.secret(&owner, "seller/config", 2, &b).await,
        500,
        "internal",
    );
    (stand, a, b, observation)
}

/// T §6.1, §9.4: a write that fails again when tried again is a machine
/// error: B is refused, A stays accepted and applied, and sealing stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_1_a_persistent_write_error_stops_sealing_and_keeps_the_accepted_config() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let (stand, a, _, observation) = config_b_refused(&disk, &chip, |store| {
        store.fail_write_flush_and_erase = true;
    })
    .await;
    let read = stand.call("seller", Method::GET, "/v1/tool/data/config", vec![]);
    assert_eq!(read.await, (200, a));
    let status = stand.status().await;
    assert_eq!(status["sale_capacity"], observation);
    assert_eq!(status["sealed"], false);
}

/// T §9.4: B becomes readable only after its seal is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t9_4_an_accepted_config_is_readable_only_after_its_seal() {
    let (answer, restored, expected) = config_under_a_held_seal(false).await;
    assert_eq!(answer.0, 200);
    assert_eq!(restored, expected);
}

/// T §6.1, §9.4: a flush that fails once is tried again, B is accepted and
/// a restart restores it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_1_a_transient_write_error_is_retried_and_the_config_accepted() {
    let (answer, restored, expected) = config_under_a_held_seal(true).await;
    assert_eq!(answer.0, 200);
    assert_eq!(restored, expected);
}

/// T §10.11, M P16: the seller and the handover run while the seal of B is
/// held and then fails: no B endpoint is signed, also when the seller
/// reports B's sequence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_11_no_handover_is_signed_for_a_config_whose_seal_fails() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let config = |address: &str| {
        json_body(json!({"address":address,"cache_key":"41".repeat(32),
            "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}))
    };
    let (a, b) = (config("old.example:8701"), config("new.example:8701"));
    let handover = json_body(json!({"stream":"11".repeat(64),"buyer_box_pubkey":"09".repeat(32)}));
    let applied = |seq: u64| json_body(json!({"sale_capacity":{"config_seq":seq,"models":{}}}));
    {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.bind(&owner).await.0, 200);
        assert_eq!(stand.secret(&owner, "seller/config", 1, &a).await.0, 200);
        let put = stand.call("seller", Method::PUT, "/v1/tool/admitted", applied(1));
        assert_eq!(put.await.0, 200);
        let miner = stand.miner();
        let mut held = miner
            .disk
            .as_ref()
            .unwrap()
            .store
            .clone()
            .lock_owned()
            .await;
        held.fail_write_flush_and_erase = true;
        let seller = async {
            settle().await;
            let read = stand.call("seller", Method::GET, "/v1/tool/data/config", vec![]);
            assert_eq!(read.await, (200, a.clone()));
            let put = stand.call("seller", Method::PUT, "/v1/tool/admitted", applied(2));
            assert_eq!(put.await.0, 200);
            let signed = stand.call("seller", Method::POST, "/v1/handover", handover.clone());
            assert_eq!(signed.await.0, 503);
            drop(held);
        };
        let (answer, ()) = tokio::join!(stand.secret(&owner, "seller/config", 2, &b), seller);
        refused(answer, 500, "internal");
        let signed = stand.call("seller", Method::POST, "/v1/handover", handover.clone());
        assert_eq!(signed.await.0, 503);
        let put = stand.call("seller", Method::PUT, "/v1/tool/admitted", applied(1));
        assert_eq!(put.await.0, 200);
        let signed = stand.call("seller", Method::POST, "/v1/handover", handover);
        assert_eq!(signed.await.0, 200);
    }
}

/// T §15, §9.4, §17: a `seller/policy` opening of the selected runtime's
/// largest WASM is accepted within the exact encoded bound, read only by the
/// seller, kept in memory and not sealed, and gone after a restart that keeps
/// its `last_seq`; a larger WASM, another shape and a larger body are refused.
#[tokio::test]
async fn t15_a_seller_policy_resend_is_bounded_held_in_memory_and_read_by_the_seller() {
    // T §15: SDK 0.6.8 `max_code_size`; the compact envelope of its opening:
    // 78 bytes of fixed JSON, a 20-digit `seq`, 64 hex `enc`, 128 hex `sig`
    // and the base64 of the 4,194,010-byte plaintext with its 16-byte tag.
    const MAX_CODE_SIZE: usize = 3_145_440;
    const POLICY_BODY: usize = 78 + 20 + 64 + 128 + 5_592_036;
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let opening = |len: usize| {
        json_body(json!({"code_hash":"42".repeat(32),"wasm":BASE64.encode(vec![0u8; len])}))
    };
    async fn read(stand: &Stand, tool: &str) -> Answer {
        stand
            .call(tool, Method::GET, "/v1/tool/data/policy", vec![])
            .await
    }
    {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.bind(&owner).await.0, 200);
        let sealed = stand.len();
        let largest = opening(MAX_CODE_SIZE);
        let accepted = stand.secret(&owner, "seller/policy", 1, &largest).await;
        assert_eq!(accepted.0, 200);
        assert_eq!(stand.len(), sealed, "the opening is not sealed");
        assert_eq!(read(&stand, "seller").await, (200, largest));
        assert_eq!(read(&stand, "beta").await.0, 404);
        refused(
            stand
                .secret(&owner, "seller/policy", 2, &opening(MAX_CODE_SIZE + 1))
                .await,
            400,
            "malformed",
        );
        let shape = json_body(json!({"code_hash":"42".repeat(32)}));
        refused(
            stand.secret(&owner, "seller/policy", 2, &shape).await,
            400,
            "malformed",
        );
        let padded = |size: usize| {
            let mut body = br#"{"kind":"tool_data","target":"seller/policy"}"#.to_vec();
            body.resize(size, b' ');
            body
        };
        let post = |size| stand.call("operator", Method::POST, "/v1/secrets", padded(size));
        assert_ne!(post(POLICY_BODY).await.0, 413);
        refused(post(POLICY_BODY + 1).await, 413, "too_large");
        assert_eq!(stand.miner().identity.read().unwrap().last_seq, 1);
    }
    let stand = Stand::start(&disk, &chip).await;
    assert!(stand.restored());
    assert_eq!(read(&stand, "seller").await.0, 404);
    assert_eq!(stand.miner().identity.read().unwrap().last_seq, 1);
}

/// Polls `call` until it waits; its answer when it ends first.
async fn until_wait<F: std::future::Future<Output = Answer>>(
    call: &mut std::pin::Pin<Box<F>>,
) -> Option<Answer> {
    for _ in 0..200 {
        if let Some(answer) = call.as_mut().now_or_never() {
            return Some(answer);
        }
        tokio::task::yield_now().await;
    }
    None
}

/// The highest `seq` of the slots.
fn top(disk: &Disk) -> u64 {
    disk.seqs().into_iter().flatten().max().unwrap_or(0)
}

/// Makes every write and flush of the miner's disk fail.
async fn failing(stand: &Stand) {
    let miner = stand.miner();
    let store = &miner.disk.as_ref().unwrap().store;
    store.lock().await.fail_write_flush_and_erase = true;
}

/// T §9.4: a credential whose request is dropped while its seal waits is made
/// with its session: `last_seq` and the session are made together.
#[tokio::test]
async fn t9_4_a_dropped_credential_request_is_made_with_its_session() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    let miner = stand.miner();
    let held = miner
        .disk
        .as_ref()
        .unwrap()
        .store
        .clone()
        .lock_owned()
        .await;
    {
        let mut call = Box::pin(stand.secret(&owner, "bench", 1, b"key"));
        assert!(until_wait(&mut call).await.is_none());
    }
    drop(held);
    assert_eq!(stand.key("wallet").await.0, 200);
    // The dropped request's change holds the transaction until it is made.
    drop(miner.secret_transaction.lock().await);
    let status = stand.status().await;
    assert_eq!(
        (&status["last_seq"], &status["profiles"]["bench"]["ready"]),
        (&json!(1), &json!(true)),
        "last_seq and the session"
    );
}

/// T §9.4 step 3: once a dropped request's seq 7 is made, seq 6 is stale.
#[tokio::test]
async fn t9_4_a_lower_seq_after_a_dropped_secret_is_stale() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    let miner = stand.miner();
    let held = miner
        .disk
        .as_ref()
        .unwrap()
        .store
        .clone()
        .lock_owned()
        .await;
    {
        let mut call = Box::pin(stand.secret(&owner, "beta/blob", 7, b"seven"));
        assert!(until_wait(&mut call).await.is_none());
    }
    drop(held);
    let lower = stand.secret(&owner, "beta/other", 6, b"six").await;
    refused(lower, 409, "stale_seq");
    let identity = miner.identity.read().unwrap();
    assert!(identity.tool_data["beta"].contains_key("blob"));
    assert!(!identity.tool_data["beta"].contains_key("other"));
    assert_eq!(identity.last_seq, 7);
}

/// T §9.2: an identical valid retry changes no state: it writes no slot.
#[tokio::test]
async fn t9_2_an_identical_binding_again_writes_no_slot() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    let seqs = disk.seqs();
    assert_eq!(stand.bind(&owner).await.0, 200);
    assert_eq!(disk.seqs(), seqs);
}

/// T §9.2: an identical valid retry returns 200 also on a disk that takes no
/// write, and sealing goes on.
#[tokio::test]
async fn t9_2_an_identical_binding_again_on_a_failing_disk() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    failing(&stand).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    assert!(stand.sealed().await);
}

/// T §6.1 When: changes that wait go into one write; a 413 among them refuses
/// only itself.
#[tokio::test]
async fn t6_1_waiting_changes_go_into_one_write() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let miner = stand.miner();
    let before = top(&disk);
    let big = vec![7u8; 2 << 20];
    let other = json_body(json!({"value":"44".repeat(32)}));
    let held = miner
        .disk
        .as_ref()
        .unwrap()
        .store
        .clone()
        .lock_owned()
        .await;
    let mut first = Box::pin(stand.key("wallet"));
    assert!(until_wait(&mut first).await.is_none());
    let mut large = Box::pin(stand.put("seller", &big));
    let large_now = until_wait(&mut large).await;
    let mut second = Box::pin(stand.call("seller", Method::PUT, "/v1/tool/keys/other", other));
    assert!(until_wait(&mut second).await.is_none());
    drop(held);
    // Every waiter is polled: one that holds its turn of the lock unpolled
    // would hold the waiters behind it.
    let large = async move {
        match large_now {
            Some(answer) => answer,
            None => large.await,
        }
    };
    let (a, b, large) = tokio::join!(first, second, large);
    assert_eq!((a.0, b.0), (200, 200));
    refused(large, 413, "too_large");
    assert_eq!(top(&disk), before + 1, "one write");
    let keys = miner.identity.read().unwrap().tool_keys["seller"].clone();
    assert!(keys.contains_key("wallet") && keys.contains_key("other"));
}

/// T §6.1 When: a write that fails refuses its whole batch, keeps each refusal
/// of its own, makes none of the changes, and nothing more is written while
/// later changes stay in memory.
#[tokio::test]
async fn t6_1_a_failed_write_refuses_its_batch_and_writes_nothing_more() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let miner = stand.miner();
    let big = vec![7u8; 2 << 20];
    let mut held = miner
        .disk
        .as_ref()
        .unwrap()
        .store
        .clone()
        .lock_owned()
        .await;
    held.fail_write_flush_and_erase = true;
    let mut first = Box::pin(stand.key("wallet"));
    assert!(until_wait(&mut first).await.is_none());
    let mut large = Box::pin(stand.put("seller", &big));
    let large_now = until_wait(&mut large).await;
    drop(held);
    let first = first.await;
    let large = match large_now {
        Some(answer) => answer,
        None => large.await,
    };
    refused(first, 500, "internal");
    refused(large, 413, "too_large");
    assert!(!stand.sealed().await);
    let made = |key: &str| miner.identity.read().unwrap().tool_keys["seller"].contains_key(key);
    assert!(!made("wallet"), "a refused key is not made");
    let bytes = disk.bytes();
    let other = json_body(json!({"value":"44".repeat(32)}));
    let answer = stand.call("seller", Method::PUT, "/v1/tool/keys/other", other);
    assert_eq!(answer.await.0, 200);
    assert!(made("other"));
    assert!(disk.bytes() == bytes, "nothing more is written");
}

/// T §9.2 in one batch: the first binding is made, a different one is refused
/// alone, with one write.
#[tokio::test]
async fn t9_2_a_different_binding_in_a_batch_is_refused_alone() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let miner = stand.miner();
    let before = top(&disk);
    let (a, b) = (
        SigningKey::from_bytes(&[0x17; 32]),
        SigningKey::from_bytes(&[0x18; 32]),
    );
    let held = miner
        .disk
        .as_ref()
        .unwrap()
        .store
        .clone()
        .lock_owned()
        .await;
    let mut first = Box::pin(stand.bind(&a));
    let first_now = until_wait(&mut first).await;
    let mut second = Box::pin(stand.bind(&b));
    let second_now = until_wait(&mut second).await;
    drop(held);
    let first = match first_now {
        Some(answer) => answer,
        None => first.await,
    };
    let second = match second_now {
        Some(answer) => answer,
        None => second.await,
    };
    assert_eq!(first.0, 200);
    refused(second, 409, "operator_set");
    assert_eq!(top(&disk), before + 1);
}

/// T §6.1 When: after a machine error nothing more is written, also not the
/// erase of a newer critical change.
#[tokio::test]
async fn t6_1_a_critical_change_after_a_machine_error_writes_nothing() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let store = stand.miner().disk.clone().unwrap().store.clone();
    store.lock().await.fail_write_flush_and_erase = true;
    refused(stand.key("wallet").await, 500, "internal");
    assert!(!stand.sealed().await);
    store.lock().await.fail_write_flush_and_erase = false;
    let bytes = disk.bytes();
    stand.admitted(6).await;
    assert!(!stand.sealed().await);
    assert!(disk.bytes() == bytes, "nothing more is written");
}

/// T §9.4, §6.1: a provider credential whose seal fails is refused; neither
/// the credential, its session nor `last_seq` is made.
#[tokio::test]
async fn t9_4_a_provider_credential_whose_seal_fails_is_not_made() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    failing(&stand).await;
    refused(
        stand.secret(&owner, "bench", 1, b"key").await,
        500,
        "internal",
    );
    let status = stand.status().await;
    assert_eq!(status["last_seq"], 0);
    assert_eq!(status["profiles"]["bench"]["ready"], false);
    assert!(stand
        .miner()
        .identity
        .read()
        .unwrap()
        .credentials
        .is_empty());
}

/// T §9.4, §6.1: an endpoint grant whose seal fails is refused; neither the
/// grant, its profile nor `last_seq` is made.
#[tokio::test]
async fn t9_4_a_grant_whose_seal_fails_is_not_made() {
    const URL: &str = "https://api.provider.test/v1";
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    failing(&stand).await;
    let grant = json_body(json!({"base_url":URL,"api_key":"user-key"}));
    refused(stand.secret(&owner, URL, 1, &grant).await, 500, "internal");
    let miner = stand.miner();
    assert!(miner.profile(URL).is_none());
    let identity = miner.identity.read().unwrap();
    assert!(identity.credentials.is_empty());
    assert_eq!(identity.last_seq, 0);
}

/// T §9.4, §6.1: a revocation whose seal fails is refused; the grant and its
/// running profile stay.
#[tokio::test]
async fn t9_4_a_revocation_whose_seal_fails_keeps_the_grant() {
    const URL: &str = "https://api.provider.test/v1";
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    let grant = json_body(json!({"base_url":URL,"api_key":"user-key"}));
    assert_eq!(stand.secret(&owner, URL, 1, &grant).await.0, 200);
    failing(&stand).await;
    let revoke = json_body(json!({"base_url":URL,"api_key":null}));
    refused(stand.secret(&owner, URL, 2, &revoke).await, 500, "internal");
    let miner = stand.miner();
    let profile = miner.profile(URL).expect("the granted profile stays");
    assert!(!profile.removed.load(Ordering::SeqCst));
    assert!(profile.session.read().unwrap().is_some());
    let identity = miner.identity.read().unwrap();
    assert!(identity.credentials.contains_key(URL));
    assert_eq!(identity.last_seq, 1);
}

/// T §9.4, §6.1: tool data whose seal fails is refused, not made, and the
/// seller is not told.
#[tokio::test]
async fn t9_4_tool_data_whose_seal_fails_is_not_made() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    let changed = stand.miner().data_changed.subscribe();
    failing(&stand).await;
    let answer = stand.secret(&owner, "seller/notes", 1, b"data").await;
    refused(answer, 500, "internal");
    let miner = stand.miner();
    let identity = miner.identity.read().unwrap();
    assert!(!identity.tool_data["seller"].contains_key("notes"));
    assert_eq!(identity.last_seq, 0);
    assert!(!changed.has_changed().unwrap(), "the seller is not told");
}

/// T §15, §9.4: a seller policy resend whose `last_seq` seal fails is refused:
/// the opening is not held and the seller is not told.
#[tokio::test]
async fn t15_a_seller_policy_whose_seal_fails_is_not_held() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    let changed = stand.miner().data_changed.subscribe();
    failing(&stand).await;
    let opening = json_body(json!({"code_hash":"42".repeat(32),"wasm":BASE64.encode([0u8; 8])}));
    let answer = stand.secret(&owner, "seller/policy", 1, &opening).await;
    refused(answer, 500, "internal");
    let read = stand.call("seller", Method::GET, "/v1/tool/data/policy", vec![]);
    assert_eq!(read.await.0, 404);
    assert_eq!(stand.miner().identity.read().unwrap().last_seq, 0);
    assert!(!changed.has_changed().unwrap(), "the seller is not told");
}

/// T §9.4, §6.1: tool state whose seal fails is refused, and the previous
/// state stays.
#[tokio::test]
async fn t9_4_tool_state_whose_seal_fails_keeps_the_previous_state() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"old").await.0, 200);
    failing(&stand).await;
    refused(stand.put("seller", b"new").await, 500, "internal");
    assert_eq!(stand.state().await, (200, b"old".to_vec()));
}

/// A write that waits for the disk behind a change whose write is a machine
/// error writes nothing, also when the disk takes writes again (T §6.1 When).
#[tokio::test]
async fn t6_1_a_write_waiting_behind_a_machine_error_writes_nothing() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let sealed = stand.miner().disk.clone().unwrap();
    let mut held = sealed.store.clone().lock_owned().await;
    held.fail_write_flush_and_erase = true;
    let mut key = Box::pin(stand.key("wallet"));
    assert!(until_wait(&mut key).await.is_none());
    // The disk takes writes again right after the failed one.
    let mended = tokio::spawn({
        let (store, path) = (sealed.store.clone(), disk.path.clone());
        async move {
            let mut store = store.lock_owned().await;
            store.fail_write_flush_and_erase = false;
            std::fs::read(path).unwrap()
        }
    });
    settle().await;
    let write = tokio::spawn({
        let sealed = sealed.clone();
        async move { sealed.write(Zeroizing::new(vec![1u8; 64])).await }
    });
    settle().await;
    assert!(!mended.is_finished() && !write.is_finished());
    drop(held);
    refused(key.await, 500, "internal");
    let between = mended.await.unwrap();
    assert!(!write.await.unwrap(), "refused");
    assert!(disk.bytes() == between, "nothing is written");
    assert!(!stand.sealed().await);
}

/// Section 6.1, storage: the write takes a slot that does not open even when its header has a
/// higher `seq`, with `seq` one above the slot that opens, and leaves the authentic slot; with
/// two slots that open the next write takes the one with the lower `seq`.
#[tokio::test]
async fn tm05_the_write_takes_the_slot_that_does_not_open_at_one_above_the_highest_that_opens() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.put("seller", b"kept").await.0, 200);
    }
    assert_eq!(disk.seqs(), [Some(1), Some(2)]);
    // Slot 0 claims seq 9 but does not open.
    disk.reseal(&chip, 0, 9);
    disk.change(68, |byte| byte ^ 1);
    let kept = disk.bytes()[SLOT..].to_vec();
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.state().await, (200, b"kept".to_vec()));
    assert_eq!(stand.put("seller", b"next").await.0, 200);
    assert_eq!(disk.seqs(), [Some(3), Some(2)]);
    assert!(disk.bytes()[SLOT..] == kept[..], "the authentic slot stays");
    assert_eq!(stand.put("seller", b"after").await.0, 200);
    assert_eq!(disk.seqs(), [Some(3), Some(4)]);
    drop(stand);
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.state().await, (200, b"after".to_vec()));
}

/// Sees the disk steps of `stand`'s store; each flush waits for a permit of the returned sender.
async fn observe_flushes(
    stand: &Stand,
) -> (
    tokio::sync::mpsc::UnboundedReceiver<Step>,
    std::sync::mpsc::Sender<()>,
) {
    let store = stand.miner().disk.clone().unwrap().store.clone();
    let (steps, seen) = tokio::sync::mpsc::unbounded_channel();
    let (permit, gate) = std::sync::mpsc::channel::<()>();
    store.lock().await.observe = Some(Box::new(move |step| {
        let _ = steps.send(step);
        if matches!(step, Step::Flush(_)) {
            let _ = gate.recv();
        }
    }));
    (seen, permit)
}

/// T §6.1, storage: the miner flushes the slot that it wrote before it answers. A change is
/// not answered while the flush of its slot has not returned; a flush that fails once is
/// followed by a write and flush of the same slot, and the answer comes only after that flush.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tm05_a_change_is_answered_only_after_the_flush_of_its_slot() {
    for fail_flush in [false, true] {
        let (disk, chip) = (Disk::new(), TestChip::new(1));
        let stand = sealed_stand(&disk, &chip).await;
        settle().await;
        assert_eq!(disk.seqs(), [Some(1), None]);
        let (mut seen, permit) = observe_flushes(&stand).await;
        let store = stand.miner().disk.clone().unwrap().store.clone();
        store.lock().await.fail_next_flush = fail_flush;
        let answered = AtomicBool::new(false);
        let change = async {
            let answer = stand.put("seller", b"durable").await;
            answered.store(true, Ordering::SeqCst);
            // A missing step then fails the check instead of leaving it waiting.
            store.lock().await.observe = None;
            answer
        };
        let check = async {
            let mut steps = Vec::new();
            let flushes = if fail_flush { 2 } else { 1 };
            while steps.iter().filter(|s| matches!(s, Step::Flush(_))).count() < flushes {
                let step = seen.recv().await.unwrap();
                if matches!(step, Step::Flush(_)) {
                    settle().await;
                    assert!(
                        !answered.load(Ordering::SeqCst),
                        "answered before the flush returned"
                    );
                    permit.send(()).unwrap();
                }
                steps.push(step);
            }
            steps
        };
        let (answer, steps) = tokio::join!(change, check);
        assert_eq!(answer.0, 200, "fail_flush {fail_flush}");
        let once = [Step::Write(1), Step::Flush(1)];
        let expected = if fail_flush {
            [once, once].concat()
        } else {
            once.to_vec()
        };
        assert_eq!(steps, expected);
        assert_eq!(disk.seqs(), [Some(1), Some(2)]);
        drop(stand);
        let stand = Stand::start(&disk, &chip).await;
        assert_eq!(stand.state().await, (200, b"durable".to_vec()));
    }
}
