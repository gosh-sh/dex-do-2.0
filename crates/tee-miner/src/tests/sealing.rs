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
pub(super) struct TestChip {
    secret: u8,
    report: Mutex<Report>,
    /// The key requests made.
    requests: AtomicUsize,
    requested_tcb: Mutex<Vec<[u8; 8]>>,
    /// The driver deleted the guest's message key: the device answers nothing
    /// until the VM restarts.
    no_vmpck: AtomicBool,
}

impl TestChip {
    pub(super) fn new(secret: u8) -> Arc<Self> {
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
            requested_tcb: Mutex::default(),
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
        self.requested_tcb
            .lock()
            .unwrap()
            .push(platform[..8].try_into().unwrap());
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

pub(super) struct Disk {
    _directory: TempDir,
    path: std::path::PathBuf,
}

impl Disk {
    pub(super) fn new() -> Self {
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

    pub(super) fn bytes(&self) -> Vec<u8> {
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

    /// `edit` with `seq` in the header.
    fn reseal(&self, chip: &TestChip, at: usize, seq: u64) {
        self.edit(chip, at, |header, _| {
            header[8..16].copy_from_slice(&seq.to_be_bytes())
        });
    }

    /// Opens the slot at `at` and seals it again as `change` leaves its header and state, as a host that
    /// knows the sealing key can.
    fn edit(&self, chip: &TestChip, at: usize, change: impl FnOnce(&mut [u8], &mut [u8])) {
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
        change(header, state);
        let tag = cipher.encrypt_in_place_detached(nonce, header, state);
        rest[..16].copy_from_slice(&tag.unwrap());
        self.restore(&disk);
    }
}

/// The adapter of a granted endpoint, which activates without a network as
/// the bench adapter does.
#[derive(Default)]
struct Endpoint(super::bench::BenchPlugin, bool);

#[async_trait]
impl ProviderPlugin for Endpoint {
    fn name(&self) -> &'static str {
        if self.1 {
            "bench"
        } else {
            tee_miner_provider_openai::ADAPTER
        }
    }
    fn stream_format(&self) -> tee_miner_provider_api::StreamFormat {
        self.0.stream_format()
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
        cache_long_s: u32,
        operation: tee_miner_provider_api::OperationHandle,
    ) -> Result<Prepared, PluginError> {
        self.0
            .prepare(
                net,
                profile,
                session,
                model,
                body,
                stream,
                cache_long_s,
                operation,
            )
            .await
    }
    async fn spend(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        if self.1 {
            return Ok(Some(Spend {
                scope: SpendScope::Key,
                data: serde_json::value::RawValue::from_string("{}".into()).unwrap(),
            }));
        }
        self.0.spend(net, profile, session).await
    }
}

pub(super) struct Stand {
    key_mark: Arc<KeyMark>,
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
    pub(super) async fn start(disk: &Disk, chip: &Arc<TestChip>) -> Self {
        Self::with_tools(disk, chip, &["seller", "beta"]).await
    }

    async fn with_tools(disk: &Disk, chip: &Arc<TestChip>, tools: &[&str]) -> Self {
        let found = Store::start(std::slice::from_ref(&disk.path), chip.clone());
        Self::found(found, tools).await
    }

    /// A start over the candidate `disks`, in the byte order of their names (section 3.5).
    async fn on(disks: &[&Disk], chip: &Arc<TestChip>) -> Self {
        let paths: Vec<_> = disks.iter().map(|disk| disk.path.clone()).collect();
        let found = Store::start(&paths, chip.clone());
        Self::found(found, &["seller", "beta"]).await
    }

    async fn found(found: Found, tools: &[&str]) -> Self {
        let adapter = || Box::new(Endpoint::default()) as _;
        Self::with(found, tools, reqwest::Client::new(), adapter).await
    }

    /// A start that reaches its providers with `client` and serves granted endpoints with
    /// `adapter`.
    async fn over(
        disk: &Disk,
        chip: &Arc<TestChip>,
        client: reqwest::Client,
        adapter: fn() -> Box<dyn ProviderPlugin>,
    ) -> Self {
        let found = Store::start(std::slice::from_ref(&disk.path), chip.clone());
        Self::with(found, &["seller", "beta"], client, adapter).await
    }

    async fn with(
        found: Found,
        tools: &[&str],
        client: reqwest::Client,
        adapter: fn() -> Box<dyn ProviderPlugin>,
    ) -> Self {
        let tools: Vec<String> = tools.iter().map(|tool| (*tool).to_owned()).collect();
        let (key_mark, _failed) = KeyMark::new(found, move |seed| {
            let profiles = json!({"v":1,"profiles":{"bench":{"plugin":"bench",
                "origins":{"api":"https://provider.invalid"},"params":{},
                "data_policy":"unspecified",
                "models":{"canonical":{"provider_model":"provider/model","reported":["provider/model"]}}}}});
            Miner::build(
                &json_body(profiles),
                tools.clone(),
                vec![Box::new(super::bench::BenchPlugin::default()), adapter()],
                Arc::new(MockAttestor::default()),
                {
                    let client = client.clone();
                    move |profile, sign| Origins::with_client(profile, sign, client.clone())
                },
                seed,
            )
        });
        Self { key_mark }
    }

    /// A call of the operator API or of the tool API of `api`.
    async fn call(
        &self,
        api: &str,
        method: Method,
        path: &str,
        body: impl Into<axum::body::Body>,
    ) -> Answer {
        let mut router = match api {
            "operator" => self.key_mark.clone().operator_router(),
            tool => self.key_mark.clone().tool_router(tool),
        };
        let request = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.into())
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

    /// A request with a malformed context: `malformed` once the profile has a
    /// session, `not_ready` without one.
    async fn infer(&self) -> Answer {
        let path = "/v1/infer?profile=bench&model=canonical&context=00";
        self.call("seller", Method::POST, path, vec![]).await
    }

    /// The view starts discovery in the background. Wait for the local double to finish it.
    async fn ready_after_view(&self, name: &str) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while self.status().await["profiles"][name]["ready"] != true {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the restore activates the credential after the first view");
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

    /// The two keys of the market seller program (T §10.5).
    async fn seller_keys(&self) {
        for purpose in ["wallet_ed25519", "tls_spki_sha256"] {
            assert_eq!(self.key(purpose).await.0, 200, "{purpose}");
        }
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

    pub(super) fn miner(&self) -> Arc<Miner> {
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
pub(super) async fn sealed_stand(disk: &Disk, chip: &Arc<TestChip>) -> Stand {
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

/// T §9.1: a server without a candidate reports that a restart loses state.
#[tokio::test]
async fn t9_1_no_state_disk_reports_unsealed() {
    let stand = Stand::found(Store::start(&[], TestChip::new(1)), &["seller", "beta"]).await;
    stand.admitted(5).await;
    assert_eq!(stand.status().await["sealed"], false);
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
    let running = Stand::found(boot(), &["seller", "beta"]).await;
    running.admitted(5).await;
    assert!(running.sealed().await);
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(running.bind(&owner).await.0, 200);
    assert_eq!(running.secret(&owner, "bench", 1, b"key").await.0, 200);
    assert_eq!(running.put("seller", b"pending").await.0, 200);
    let key = running.sign();
    let before = running.status().await;
    drop(running);
    let next = Stand::found(boot(), &["seller", "beta"]).await;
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
    next.admitted(5).await;
    next.ready_after_view("bench").await;
    refused(next.infer().await, 400, "malformed");
    assert_eq!(next.status().await["profiles"]["bench"]["ready"], true);
    drop(next);
    disk.restore(&image);
    let fresh = Stand::found(boot(), &["seller", "beta"]).await;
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
#[tokio::test]
async fn t3_5_the_candidates_leave_out_removable_read_only_and_cloud_init_disks() {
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
    let chip = TestChip::new(1);
    let first = Disk::new();
    let state = Disk::new();
    let expected = sealed_stand(&state, &chip).await.sign();
    let absent = Disk::new();
    assert_eq!(&state.bytes()[..8], b"TMSTATE1");
    let started = Store::start(&[first.path.clone(), state.path.clone()], chip.clone());
    let running = Stand::found(started, &["seller", "beta"]).await;
    assert_eq!(running.sign(), expected);
    running.admitted(5).await;
    let late = sealed_stand(&absent, &chip).await.sign();
    absent.reseal(&chip, 0, 20);
    let kept = absent.bytes();
    assert_eq!(running.put("seller", b"state").await.0, 200);
    assert!(kept == absent.bytes());
    drop(running);
    assert_eq!(
        Stand::on(&[&first, &state, &absent], &chip).await.sign(),
        late
    );
}

/// Section 3.5: of the candidates, the state disk is the one holding a slot that opens, the one
/// whose slot has the highest `seq` among several, whatever its name; the miner writes only to it.
#[tokio::test]
async fn t3_5_the_disk_whose_slot_has_the_highest_seq_is_the_state_disk() {
    let chip = TestChip::new(1);
    let (first, second, third) = (Disk::new(), Disk::new(), Disk::new());
    let disks = [&first, &second, &third];
    let stand = Stand::on(&disks, &chip).await;
    stand.admitted(5).await;
    assert_eq!(first.seqs(), [Some(1), None]);
    assert_eq!(second.seqs(), [None, None]);
    assert_eq!(third.seqs(), [None, None]);
    drop(stand);
    first.change(0, |byte| byte ^ 1);
    let newer = sealed_stand(&third, &chip).await.sign();
    third.reseal(&chip, 0, 9);
    assert_eq!(Stand::on(&disks, &chip).await.sign(), newer);
    let older = sealed_stand(&second, &chip).await.sign();
    second.reseal(&chip, 0, 5);
    let before = first.bytes();
    let stand = Stand::on(&disks, &chip).await;
    assert_eq!(stand.sign(), newer);
    assert_eq!(stand.put("seller", b"state").await.0, 200);
    assert_eq!(third.seqs(), [Some(9), Some(10)]);
    assert_eq!(second.seqs(), [Some(5), None]);
    assert!(first.bytes() == before, "only the state disk is written");
    drop(stand);
    second.reseal(&chip, 0, 11);
    assert_eq!(Stand::on(&disks, &chip).await.sign(), older);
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
    let normal = Disk::sized(3 * 1024 * 1024);
    let sealed = Stand::start(&normal, &chip).await;
    sealed.admitted(5).await;
    assert!(sealed.sealed().await);
    assert_eq!(normal.seqs(), [Some(1), None]);
    drop(sealed);
    let minimal = Disk::sized(SLOT + 83);
    let unsealed = Stand::start(&minimal, &chip).await;
    unsealed.admitted(5).await;
    assert!(!unsealed.sealed().await);
    assert!(minimal.bytes().iter().all(|byte| *byte == 0));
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
    let stand = Stand::found(found, &["seller", "beta"]).await;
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
    let stand = Stand::found(found, &["seller", "beta"]).await;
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
    let before = {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.bind(&owner).await.0, 200);
        assert_eq!(stand.secret(&owner, "bench", 1, b"key").await.0, 200);
        assert_eq!(stand.secret(&owner, "beta/blob", 2, b"blob").await.0, 200);
        assert_eq!(stand.key("wallet").await.0, 200);
        refused(stand.state().await, 404, "not_found");
        assert_eq!(
            stand.put("seller", b"own state").await,
            (200, json_body(json!({})))
        );
        assert_eq!(stand.state().await, (200, b"own state".to_vec()));
        assert_eq!(
            stand.put("seller", b"replacement").await,
            (200, json_body(json!({})))
        );
        assert_eq!(stand.state().await, (200, b"replacement".to_vec()));
        stand.status().await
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
        let blob = stand.call("beta", Method::GET, "/v1/tool/data/blob", vec![]);
        assert_eq!(blob.await, (200, b"blob".to_vec()));
        assert_eq!(stand.state().await, (200, b"replacement".to_vec()));
        // Section 6.1: before the first K3/K4 view of this start the sealed
        // credential is not activated, neither at the restore nor by a request.
        settle().await;
        refused(stand.infer().await, 503, "not_ready");
        assert_eq!(stand.status().await["profiles"]["bench"]["ready"], false);
        // Section 9.3: attested on neither API before a body.
        for api in ["seller", "operator"] {
            refused(stand.attest(api).await, 503, "not_ready");
        }
        stand.admitted(5).await;
        // The view alone makes the sealed credential ready.
        stand.ready_after_view("bench").await;
        refused(stand.infer().await, 400, "malformed");
        assert_eq!(stand.status().await["profiles"]["bench"]["ready"], true);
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
    // The view alone activates it, without a request.
    let stand = Stand::start(&disk, &chip).await;
    stand.admitted(5).await;
    settle().await;
    assert_eq!(stand.status().await["profiles"]["bench"]["ready"], true);
    // Keys that retire at once activate no restored credential.
    let stand = Stand::start(&disk, &chip).await;
    let miner = stand.miner();
    miner.retire();
    stand.admitted(5).await;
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
/// called again at the next request of its profile; T section 10.6 step 1: no request
/// waits for that call or for a secret.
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
    stand.admitted(5).await;
    settle().await;
    let miner = stand.miner();
    let secret = miner.secret_transaction.lock().await;
    let infer = || stand.infer();
    refused(infer().await, 503, "not_ready");
    settle().await;
    let profile = &miner.profile("bench").unwrap();
    let mut call = profile.restored.lock().await;
    for _ in 0..2 {
        refused(infer().await, 503, "not_ready");
    }
    *call = Some(Zeroizing::new(b"key".to_vec()));
    drop(call);
    refused(infer().await, 503, "not_ready");
    settle().await;
    refused(infer().await, 400, "malformed");
    assert_eq!(stand.status().await["profiles"]["bench"]["ready"], true);
    assert!(profile.restored.lock().await.is_none());
    drop(secret);
    // A session that a newer credential got during the call stays.
    let session = || profile.session.read().unwrap().clone().unwrap();
    let newer = session();
    *profile.restored.lock().await = Some(Zeroizing::new(b"key".to_vec()));
    miner.activate_restored(profile).await.unwrap();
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
    for written in [8, 16, 44, 68, 69, 360] {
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
    let exact = Disk::sized(SLOT + 100 * 1024);
    let full = sealed_stand(&exact, &chip).await;
    assert_eq!(full.put("seller", b"").await.0, 200);
    let count = 100 * 1024 - 84 - full.len();
    let data = vec![0x2a; count];
    assert_eq!(full.put("seller", b"a").await.0, 200);
    assert_eq!(full.put("seller", &data).await.0, 200);
    assert_eq!(full.len() + 84, 100 * 1024);
    assert_eq!(exact.seqs(), [Some(3), Some(4)]);
    drop(full);
    let restored = Stand::start(&exact, &chip).await;
    assert_eq!(restored.state().await, (200, data.clone()));
    restored.admitted(5).await;
    let kept = exact.bytes();
    refused(
        restored.put("seller", &vec![0x2a; count + 1]).await,
        413,
        "too_large",
    );
    assert_eq!(restored.state().await, (200, data));
    assert!(exact.bytes() == kept);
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

/// T §6.1: new keys are sealed before any use: when they become current, the disk holds them.
#[tokio::test]
async fn t6_1_new_keys_are_sealed_before_they_are_current() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = Stand::start(&disk, &chip).await;
    let current = async {
        stand.key_mark.wait_ready().await.unwrap();
        disk.seqs()
    };
    let (seqs, _) = tokio::join!(current, stand.admitted(5));
    assert_eq!(seqs, [Some(1), None]);
}

#[tokio::test]
async fn t6_1_a_newer_critical_change_erases_both_slots_and_seals_new_keys() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"old").await.0, 200);
    let (old, bytes) = (stand.miner(), disk.bytes());
    let previous = stand.status().await["key_manifest"].clone();
    for critical_at in [5, 4, 0] {
        stand.admitted(critical_at).await;
        assert_eq!(stand.sign(), old.keys.sign_public);
    }
    assert!(disk.bytes() == bytes, "not a newer mark");
    stand.admitted(6).await;
    let new = stand.sign();
    let current = stand.status().await["key_manifest"].clone();
    for field in ["sign", "kem", "tls_spki_sha256"] {
        assert_eq!(current[field].as_str().unwrap().len(), 64);
        assert_ne!(previous[field], current[field], "{field}");
    }
    assert_ne!(new, old.keys.sign_public);
    assert_eq!(stand.state().await.0, 404);
    assert!(stand.sealed().await);
    assert_eq!(disk.seqs(), [Some(1), None]);
    // The retired keys are never written again.
    let bytes = disk.bytes();
    assert!(old.change(|_| Ok(())).is_ok());
    assert!(old.seal().await.is_err());
    assert!(disk.bytes() == bytes);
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
    let reference = Disk::new();
    let good = TestChip::new(1);
    let sealed = sealed_stand(&reference, &good).await;
    assert_eq!(sealed.put("seller", b"sealed").await.0, 200);
    assert_eq!(reference.seqs(), [Some(1), Some(2)]);
    assert_eq!(good.requests.load(Ordering::SeqCst), 2);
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
            let asked = chip.requests.load(Ordering::SeqCst);
            let stand = Stand::start(&disk, &chip).await;
            // Opening an existing slot uses the TCB in its header. A start
            // without a slot has no opening request.
            let opens = usize::from(slots);
            assert_eq!(chip.requests.load(Ordering::SeqCst), asked + opens);
            assert!(!stand.restored());
            chip.set(set);
            let bytes = disk.bytes();
            stand.admitted(5).await;
            assert!(!stand.sealed().await);
            assert_eq!(stand.put("seller", b"memory").await.0, 200);
            assert_eq!(
                chip.requests.load(Ordering::SeqCst),
                asked + opens,
                "an uncommitted report must not seal a change"
            );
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
    let mut expected = disk.slots().map(|slot| {
        let (_, platform) = slot.unwrap();
        <[u8; 8]>::try_from(&platform[..8]).unwrap()
    });
    expected.sort();
    assert_ne!(expected[0], expected[1]);
    chip.requested_tcb.lock().unwrap().clear();
    let stand = Stand::start(&disk, &chip).await;
    let mut recorded = chip.requested_tcb.lock().unwrap().clone();
    recorded.sort();
    assert_eq!(recorded, expected);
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
    let stand = Stand::found(read_only(), &["seller"]).await;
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
mod policy_resend;
mod rules;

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
    let stand = Stand::found(read_only, &["seller"]).await;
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

/// T §6.1: a tool state above 1 MiB fits no sealed state, so it is refused before its rest comes.
#[tokio::test]
async fn t6_1_a_tool_state_above_1_mib_is_refused_while_it_still_comes() {
    use futures_util::StreamExt;
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"kept").await.0, 200);
    let start = Ok::<_, std::convert::Infallible>(vec![b' '; (1 << 20) + 1]);
    let body = futures_util::stream::iter([start]).chain(futures_util::stream::pending());
    let body = axum::body::Body::from_stream(body);
    let answer = stand.call("seller", Method::PUT, "/v1/tool/state", body);
    let answer = tokio::time::timeout(std::time::Duration::from_secs(10), answer).await;
    refused(answer.expect("an answer"), 413, "too_large");
    assert_eq!(stand.state().await.1, b"kept");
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
    let (seen, mut log) = tokio::sync::mpsc::unbounded_channel();
    let (stand, a, b, observation) = config_b_refused(&disk, &chip, |store| {
        store.observe = Some(Box::new(move |step| seen.send(step).unwrap()));
        store.fail_write_flush_and_erase = true;
    })
    .await;
    let store = stand.miner().disk.clone().unwrap().store.clone();
    store.lock().await.fail_write_flush_and_erase = false;
    let mut steps = vec![];
    while let Ok(step) = log.try_recv() {
        steps.push(step);
    }
    assert!(
        matches!(steps.as_slice(), [Step::Write(i), Step::Flush(j), Step::Write(k), Step::Flush(l)] if i==j && j==k && k==l)
    );
    let read = stand.call("seller", Method::GET, "/v1/tool/data/config", vec![]);
    assert_eq!(read.await, (200, a));
    let status = stand.status().await;
    assert_eq!(status["last_seq"], 1);
    assert_eq!(status["sale_capacity"], observation);
    assert_eq!(status["sealed"], false);
    let bytes = disk.bytes();
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(stand.secret(&owner, "seller/config", 2, &b).await.0, 200);
    assert_eq!(stand.status().await["last_seq"], 2);
    assert!(matches!(
        log.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    assert!(bytes == disk.bytes());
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
        stand.seller_keys().await;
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
    let before = stand.status().await;
    refused(
        stand.bind(&SigningKey::from_bytes(&[0x18; 32])).await,
        409,
        "operator_set",
    );
    assert_eq!(stand.status().await["key_manifest"], before["key_manifest"]);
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
    stand.seller_keys().await;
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

/// T §6, §6.1, §8.1: a start without a sealed state makes keys of its own, which are none of
/// another start's.
#[tokio::test]
async fn t6_1_a_fresh_start_has_new_keys_of_its_own() {
    let mut keys = std::collections::BTreeSet::new();
    for start in 1..=2 {
        let stand = sealed_stand(&Disk::new(), &TestChip::new(1)).await;
        keys.extend(crate::seal::miner_secrets(&stand.miner()).map(|key| *key));
        assert_eq!(keys.len(), 3 * start, "sign, kem and tls");
    }
}

/// T §6.1, §8.1: neither the sealing key nor the private TLS key, in bytes, hex or Base64, is in a
/// byte of the disk, in an API answer or in the output of the process, also when a write of the
/// disk fails.
#[tokio::test]
async fn t6_1_the_sealing_key_and_the_private_keys_are_in_no_disk_byte_answer_or_output() {
    const CHILD: &str = "TEE_MINER_TEST_SEALING_KEY_CHILD";
    let chip = TestChip::new(1);
    let platform = platform(&chip.report().unwrap()).unwrap();
    let sealing = chip.key(&platform).unwrap().unwrap();
    let carries = |bytes: &[u8], key: &[u8]| {
        let text = String::from_utf8_lossy(bytes).to_lowercase();
        bytes.windows(key.len()).any(|part| part == key)
            || text.contains(&hex::encode(key))
            || text.contains(&BASE64.encode(key).to_lowercase())
    };
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::sealing::t6_1_the_sealing_key_and_the_private_keys_are_in_no_disk_byte_answer_or_output",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let output = [output.stdout, output.stderr].concat();
        let shown = String::from_utf8_lossy(&output);
        assert!(shown.contains("1 passed"), "{shown}");
        assert!(!carries(&output, &sealing[..]), "{shown}");
        return;
    }
    let disk = Disk::new();
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let mut answers = Vec::new();
    let mut previous_tls = None;
    let mut stand = sealed_stand(&disk, &chip).await;
    for restart in [false, true] {
        if restart {
            drop(stand);
            stand = Stand::start(&disk, &chip).await;
            stand.admitted(5).await;
        }
        let seq = 1 + u64::from(restart);
        answers.push(stand.bind(&owner).await);
        answers.push(stand.secret(&owner, "beta/blob", seq, b"blob").await);
        answers.push(stand.put("seller", b"state").await);
        answers.push(stand.attest("operator").await);
        assert!(answers.iter().all(|answer| answer.0 == 200));
        let status = stand.call("operator", Method::GET, "/v1/status", vec![]);
        answers.push(status.await);
        let [_, _, tls] = crate::seal::miner_secrets(&stand.miner());
        let pin = stand.status().await["key_manifest"]["tls_spki_sha256"].clone();
        assert!(pin.is_string());
        if let Some((old, old_pin)) = previous_tls.take() {
            assert!(old == tls);
            assert_eq!(old_pin, pin);
        }
        let empty = sealed_stand(&Disk::new(), &chip).await;
        assert_ne!(empty.status().await["key_manifest"]["tls_spki_sha256"], pin);
        let [_, _, fresh] = crate::seal::miner_secrets(&empty.miner());
        assert!(fresh != tls);
        previous_tls = Some((tls.clone(), pin));
        for key in [&sealing, &tls] {
            assert!(!carries(&disk.bytes(), &key[..]));
        }
    }
    let store = stand.miner().disk.clone().unwrap().store.clone();
    store.lock().await.fail_write_flush_and_erase = true;
    let failed = stand.put("seller", b"unwritten").await;
    assert_eq!(failed.0, 500);
    answers.push(failed);
    let [_, _, tls] = crate::seal::miner_secrets(&stand.miner());
    for (_, body) in &answers {
        for key in [&sealing, &tls] {
            assert!(!carries(body, &key[..]));
        }
    }
}

/// T §6.1, storage: every seal has a random nonce of its own, also when the state and its slot
/// are the same as before.
#[tokio::test]
async fn t6_1_every_seal_carries_another_nonce() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let mut nonces = std::collections::BTreeSet::from([[0; 24]]);
    for seal in 1..=4 {
        assert_eq!(stand.put("seller", b"same").await.0, 200);
        let at = if seal % 2 == 1 { SLOT } else { 0 };
        let nonce: [u8; 24] = disk.bytes()[at + 44..at + 68].try_into().unwrap();
        assert!(nonces.insert(nonce), "seal {seal}");
    }
}

/// T §6.1, Start: a state that opens but does not decode to its end is not used in part. The other
/// slot is restored whole; without one, the keys are new, no owner is bound and nothing is written.
#[tokio::test]
async fn t6_1_a_slot_that_opens_with_a_broken_state_is_not_used_in_part() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let old = {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.bind(&owner).await.0, 200);
        stand.sign()
    };
    // The last item, the count of the seller programs' states, names one that is not there.
    let broken = |state: &mut [u8]| *state.last_mut().unwrap() = 1;
    disk.edit(&chip, SLOT, |_, state| broken(state));
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.sign(), old);
    assert_eq!(stand.status().await["owner_binding"], Value::Null);
    drop(stand);
    disk.edit(&chip, 0, |_, state| broken(state));
    let bytes = disk.bytes();
    let stand = Stand::start(&disk, &chip).await;
    assert!(!stand.restored());
    stand.admitted(5).await;
    assert_ne!(stand.sign(), old);
    assert!(!stand.sealed().await);
    assert_eq!(stand.status().await["owner_binding"], Value::Null);
    assert!(disk.bytes() == bytes, "nothing is written");
}

/// T §8.1: an ordinary integer is at most 2^53 - 1. A secret with the `seq` 2^53 is refused and
/// uses nothing; the one below is accepted.
#[tokio::test]
async fn t8_1_the_seq_of_a_secret_is_at_most_2_53_minus_1() {
    let stand = sealed_stand(&Disk::new(), &TestChip::new(1)).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(stand.bind(&owner).await.0, 200);
    let above = stand.secret(&owner, "beta/blob", 1 << 53, b"above").await;
    refused(above, 400, "malformed");
    let status = stand.status().await;
    assert_eq!(
        (&status["last_seq"], &status["tool_data"]["beta"]),
        (&json!(0), &json!({}))
    );
    let most = (1u64 << 53) - 1;
    assert_eq!(
        stand.secret(&owner, "beta/blob", most, b"most").await.0,
        200
    );
    assert_eq!(stand.status().await["last_seq"], most);
}

/// T §9.1: `tool_data` shows for each data name the `seq` of the secret that carried it.
#[tokio::test]
async fn t9_1_each_data_name_shows_the_seq_that_carried_it() {
    let stand = sealed_stand(&Disk::new(), &TestChip::new(1)).await;
    let initial = stand.status().await;
    assert_eq!(initial["key_manifest"]["operator"], Value::Null);
    assert_eq!(
        initial["key_manifest"]["tools"],
        json!({"seller":{},"beta":{}})
    );
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(stand.bind(&owner).await.0, 200);
    let bound = stand.status().await;
    assert_eq!(
        bound["key_manifest"]["operator"],
        hex::encode(owner.verifying_key().to_bytes())
    );
    assert_eq!(
        bound["key_manifest"]["tools"],
        initial["key_manifest"]["tools"]
    );
    assert_eq!(stand.key("tls_spki_sha256").await.0, 200);
    assert_eq!(
        stand.status().await["key_manifest"]["tools"],
        json!({"seller":{"tls_spki_sha256":"33".repeat(32)},"beta":{}})
    );
    for (target, seq) in [
        ("beta/blob", 1),
        ("seller/blob", 3),
        ("beta/other", 4),
        ("beta/blob", 9),
    ] {
        assert_eq!(stand.secret(&owner, target, seq, b"data").await.0, 200);
    }
    refused(
        stand.secret(&owner, "beta/blob", 8, b"old").await,
        409,
        "stale_seq",
    );
    assert_eq!(stand.key("wallet_ed25519").await.0, 200);
    let status = stand.status().await;
    assert_eq!(
        status["key_manifest"]["tools"],
        json!({"seller":{"tls_spki_sha256":"33".repeat(32),"wallet_ed25519":"33".repeat(32)},"beta":{}})
    );
    assert!(status["key_manifest"]["tools"]["beta"]
        .get("wallet_ed25519")
        .is_none());
    let miner = stand.miner();
    let identity = miner.identity.read().unwrap();
    let kept = &identity.tool_data["beta"]["blob"];
    assert_eq!((&kept.bytes[..], kept.seq), (&b"data"[..], 9));
    assert_eq!(
        status["tool_data"],
        json!({"beta":{"blob":9,"other":4},"seller":{"blob":3}})
    );
}

/// T §9.1: the status that the operator and every seller program read holds no credential, no
/// private seller address and no wallet seed.
#[tokio::test]
async fn t9_1_the_status_holds_no_credential_seller_address_or_wallet_seed() {
    let stand = sealed_stand(&Disk::new(), &TestChip::new(1)).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(stand.bind(&owner).await.0, 200);
    let config = json_body(
        json!({"address":"private.example:8701","cache_key":"5c".repeat(32),
        "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}),
    );
    let (credential, seed) = (&b"synthetic-credential"[..], &[0x6b; 32][..]);
    for (target, seq, value) in [
        ("bench", 1, credential),
        ("seller/config", 2, &config),
        ("seller/seed", 3, seed),
    ] {
        assert_eq!(stand.secret(&owner, target, seq, value).await.0, 200);
    }
    for api in ["operator", "seller", "beta"] {
        let (status, body) = stand.call(api, Method::GET, "/v1/status", vec![]).await;
        assert_eq!(status, 200);
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("\"seed\":3"), "{text}");
        for secret in [credential, b"private.example", &[0x5c; 32], seed] {
            for form in [
                String::from_utf8_lossy(secret).into_owned(),
                hex::encode(secret),
                BASE64.encode(secret),
            ] {
                assert!(!text.contains(&form), "{api}: {text}");
            }
        }
    }
}

/// T §9.2: a first binding whose seal cannot be written is refused with `500`, carries no miner
/// signature and leaves no owner; the miner stays unbound.
#[tokio::test]
async fn t9_2_a_first_binding_that_cannot_be_sealed_binds_no_owner() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    for fail in [true, false] {
        let stand = sealed_stand(&Disk::new(), &TestChip::new(1)).await;
        let store = stand.miner().disk.clone().unwrap().store.clone();
        store.lock().await.fail_write_flush_and_erase = fail;
        let before = stand.status().await;
        let answer = stand.bind(&owner).await;
        let status = stand.status().await;
        if !fail {
            assert_eq!(answer.0, 200);
            assert_ne!(status["owner_binding"], Value::Null);
            continue;
        }
        let body: Value = serde_json::from_slice(&answer.1).unwrap();
        assert_eq!(answer.0, 500);
        assert_eq!(body.as_object().unwrap().len(), 1, "{body}");
        error_object(&body["error"], "internal");
        assert_eq!(body["error"].get("metadata"), None);
        assert_eq!(status["owner_binding"], Value::Null);
        assert_eq!(status["key_manifest"], before["key_manifest"]);
        assert_eq!(status["key_manifest"]["operator"], Value::Null);
        let secret = stand.secret(&owner, "beta/blob", 1, b"blob").await;
        refused(secret, 409, "no_operator");
    }
}

/// T §10.12: `PUT /v1/tool/state` answers exactly `{}`, after its seal and also at once where the
/// miner does not seal.
#[tokio::test]
async fn t10_12_a_stored_tool_state_is_answered_with_an_empty_object() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"state").await, (200, b"{}".to_vec()));
    assert!(stand.sealed().await);
    drop(stand);
    // Keys of another chip stay in memory.
    let stand = Stand::start(&disk, &TestChip::new(2)).await;
    stand.admitted(5).await;
    assert!(!stand.sealed().await);
    assert_eq!(stand.put("seller", b"state").await, (200, b"{}".to_vec()));
}

/// T §15: `seller/policy` is exactly its code hash and WASM. An object with a URL, a trust root or
/// a credential beside them is malformed and uses no `seq`.
#[tokio::test]
async fn t15_a_policy_object_with_another_field_is_malformed() {
    let stand = sealed_stand(&Disk::new(), &TestChip::new(1)).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    assert_eq!(stand.bind(&owner).await.0, 200);
    stand.seller_keys().await;
    let policy = json!({"code_hash":"5a".repeat(32),"wasm":BASE64.encode(b"\0asm")});
    for field in ["url", "root", "credential", "chunks"] {
        let mut policy = policy.clone();
        policy[field] = json!("https://policy.example/v1");
        let policy = json_body(policy);
        let answer = stand.secret(&owner, "seller/policy", 1, &policy);
        refused(answer.await, 400, "malformed");
        assert_eq!(stand.status().await["last_seq"], 0, "{field}");
        let read = stand.call("seller", Method::GET, "/v1/tool/data/policy", vec![]);
        refused(read.await, 404, "not_found");
    }
    let policy = json_body(policy);
    let answer = stand.secret(&owner, "seller/policy", 1, &policy);
    assert_eq!(answer.await.0, 200);
}

/// T §6.1, §10.13, §18 item 12: before the first body of section 10.13 no key exists, and every
/// endpoint of a seller program except `PUT /v1/tool/admitted` answers `503 not_ready`.
#[tokio::test]
async fn t10_13_before_the_first_body_every_tool_endpoint_is_not_ready() {
    let stand = Stand::start(&Disk::new(), &TestChip::new(1)).await;
    let endpoints = [
        (Method::GET, "/v1/status"),
        (Method::POST, "/v1/attest"),
        (Method::GET, "/v1/purchase-report?profile=bench"),
        (Method::GET, "/v1/tool/data/config"),
        (Method::PUT, "/v1/tool/keys/wallet"),
        (Method::POST, "/v1/infer?profile=bench&model=canonical"),
        (Method::POST, "/v1/sandbox/qualify"),
        (Method::POST, "/v1/offer"),
        (Method::POST, "/v1/handover"),
        (Method::GET, "/v1/tool/state"),
        (Method::PUT, "/v1/tool/state"),
        (Method::POST, "/v1/sandbox/sign"),
        (Method::GET, "/v1/receipts/00"),
        (Method::DELETE, "/v1/receipts/00"),
    ];
    for tool in ["seller", "beta"] {
        for (method, path) in endpoints.clone() {
            let answer = stand.call(tool, method.clone(), path, b"{}".to_vec()).await;
            let code = serde_json::from_slice::<Value>(&answer.1).unwrap()["error"]["code"].clone();
            assert_eq!(
                (answer.0, code),
                (503, json!("not_ready")),
                "{method} {path}"
            );
        }
    }
    assert!(!stand.restored(), "no key exists");
    stand.admitted(5).await;
    let status = stand.call("seller", Method::GET, "/v1/status", vec![]);
    assert_eq!(status.await.0, 200);
}

/// T §6, §6.1: only the keys and the owner's data are sealed. After a restart the receipt, the
/// probe result, the raised slot limit and the provider session of the first start are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_receipts_probe_results_slot_limits_and_sessions_do_not_survive_a_restart() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let provider = Arc::new(ProviderState::default());
    let served = provider.clone();
    let (address, root) = https("provider.invalid", move |tls| {
        serve_dummy(tls, served.clone())
    })
    .await;
    let client = trusting("provider.invalid", address, &root);
    let stand = Stand::over(&disk, &chip, client.clone(), || {
        Box::new(Endpoint::default())
    })
    .await;
    stand.admitted(5).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    assert_eq!(stand.secret(&owner, "bench", 1, b"key").await.0, 200);
    let path = format!(
        "/v1/infer?profile=bench&model=canonical&context={}&stream=true",
        "07".repeat(32)
    );
    let body = json_body(json!({"messages":[]}));
    let answer = stand.call("seller", Method::POST, &path, body).await;
    assert_eq!(answer.0, 200, "{}", String::from_utf8_lossy(&answer.1));
    let miner = stand.miner();
    let read_slot = |offset| {
        let mut opened = zeroize::Zeroizing::new(Vec::new());
        disk.edit(&chip, offset, |_, state| opened.extend_from_slice(state));
        opened
    };
    let profile = miner.profile("bench").unwrap();
    let session = profile.session.read().unwrap().clone().unwrap();
    let receipt = miner.records.lock().unwrap().entries.keys().next().cloned();
    let receipt = format!("/v1/receipts/{}", receipt.unwrap());
    let read = stand.call("seller", Method::GET, &receipt, vec![]);
    assert_eq!(read.await.0, 200);
    let fresh = Stand::over(&Disk::new(), &chip, client.clone(), || {
        Box::new(Endpoint::default())
    })
    .await;
    fresh.admitted(5).await;
    let fresh = fresh.status().await["profiles"]["bench"].clone();
    let max = fresh["slots"]["max"].as_u64().unwrap() as usize;
    profile.limit.store(max - 1, Ordering::SeqCst);
    let probe = json!({"canonical":{"ok":true,"at":1,"request_id":"00"}});
    profile.probe.lock().unwrap().latest = probe;
    let before = stand.status().await["profiles"]["bench"].clone();
    assert_eq!(before["slots"]["max"], max - 1);
    assert_ne!(before["probe"], fresh["probe"]);
    // Commit both slots while the receipt and session are still live. The
    // slot data must contain the tool state, but no provider runtime data.
    for marker in [b"seller-marker-A", b"seller-marker-B"] {
        assert_eq!(stand.put("seller", marker).await.0, 200);
        let seq = disk.seqs();
        let latest = if seq[0] > seq[1] { 0 } else { SLOT };
        let payload = read_slot(latest);
        let contains = |needle: &[u8]| payload.windows(needle.len()).any(|part| part == needle);
        assert!(contains(marker));
        let id = receipt.rsplit('/').next().unwrap();
        assert!(!contains(id.as_bytes()));
        assert!(!contains(&hex::decode(id).unwrap()));
        assert!(!contains(b"request_id"));
        assert!(!contains(b"session"));
        assert!(!contains(b"slots"));
    }
    drop((stand, miner, profile));
    let stand = Stand::over(&disk, &chip, client, || Box::new(Endpoint::default())).await;
    assert!(stand.restored());
    let read = stand.call("seller", Method::GET, &receipt, vec![]);
    refused(read.await, 404, "not_found");
    let after = stand.status().await["profiles"]["bench"].clone();
    for field in ["slots", "probe"] {
        assert_eq!(after[field], fresh[field], "{field}");
    }
    assert_eq!(
        Arc::strong_count(&session),
        1,
        "the old session has no other owner"
    );
}

/// A loopback HTTPS server of `host` that serves each connection with `serve`: its address and
/// its certificate, the only root that verifies it.
async fn https<F, Fut>(host: &str, serve: F) -> (std::net::SocketAddr, CertificateDer<'static>)
where
    F: Fn(tokio_rustls::server::TlsStream<tokio::net::TcpStream>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let certificate = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.clone()], key.into())
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if let Ok(stream) = acceptor.accept(stream).await {
                tokio::spawn(serve(stream));
            }
        }
    });
    (address, certificate)
}

/// A client that reaches `host` at `address` and trusts only `root`.
fn trusting(host: &str, address: std::net::SocketAddr, root: &[u8]) -> reqwest::Client {
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .http1_only()
        .tls_info(true)
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_der(root).unwrap())
        .resolve(host, address)
        .build()
        .unwrap()
}

/// T §9.4, §11.6: the checks of a grant hold at a restore too. A sealed grant that names another
/// base URL than its profile, or whose endpoint has a foreign certificate, sends no request and
/// stays not ready; the same grant unchanged is discovered again with the sealed key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t11_6_a_restored_grant_is_checked_before_its_key_is_sent() {
    const HOST: &str = "api.provider.test";
    const URL: &str = "https://api.provider.test/v1";
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let seen = Arc::<Mutex<Vec<(String, String)>>>::default();
    let served = seen.clone();
    let (address, root) = https(HOST, move |tls| {
        super::endpoint_grant::serve_provider(tls, served.clone(), Arc::default(), Arc::default())
    })
    .await;
    let (_, foreign) = https(HOST, |_| async {}).await;
    let start = |root: &[u8]| {
        Stand::over(&disk, &chip, trusting(HOST, address, root), || {
            Box::new(tee_miner_provider_openai::OpenAiCompatible)
        })
    };
    let stand = start(&root).await;
    stand.admitted(5).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    let grant = |url: &str| json_body(json!({"base_url":url,"api_key":"synthetic-user-key"}));
    assert_eq!(stand.secret(&owner, URL, 1, &grant(URL)).await.0, 200);
    let models = (
        "GET /v1/models HTTP/1.1".to_owned(),
        "Bearer synthetic-user-key".to_owned(),
    );
    assert_eq!(*seen.lock().unwrap(), vec![models.clone()]);
    drop(stand);
    for (case, ready) in [("same", true), ("foreign", false), ("moved", false)] {
        if case == "moved" {
            // The sealed state names another base URL for this endpoint.
            let stand = start(&foreign).await;
            let bytes = Zeroizing::new(grant("https://api.provider.test/v2"));
            let credential = (URL.to_owned(), ToolData { bytes, seq: 1 });
            let miner = stand.miner();
            miner
                .identity
                .write()
                .unwrap()
                .credentials
                .extend([credential]);
            assert_eq!(stand.put("seller", b"state").await.0, 200);
        }
        seen.lock().unwrap().clear();
        let stand = start(if case == "foreign" { &foreign } else { &root }).await;
        // Section 6.1: nothing is activated before the first chain view of this start.
        stand.admitted(5).await;
        let miner = stand.miner();
        // Makes the activation of the restore, or waits for the one that runs; its result is the
        // status below.
        let profile = miner.profile(URL).unwrap();
        let _ = miner.activate_restored(&profile).await;
        drop(profile.restored.lock().await);
        assert_eq!(
            stand.status().await["profiles"][URL]["ready"],
            ready,
            "{case}"
        );
        let sent = if ready { vec![models.clone()] } else { vec![] };
        assert_eq!(*seen.lock().unwrap(), sent, "{case}");
    }
}

#[tokio::test]
async fn t6_1_read_both_raw_slots_independently() {
    let disk = Disk::new();
    let chip = TestChip::new(1);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"one").await.0, 200);
    let bytes = disk.bytes();
    let mut fields = [0; 24];
    fields[..8].copy_from_slice(&TCB);
    fields[8] = 1;
    fields[16] = 0x25;
    let key = chip.key(&fields).unwrap().unwrap();
    let cipher = XChaCha20Poly1305::new(GenericArray::from_slice(&key[..]));
    for (offset, seq) in [(0, 1u64), (2_097_152, 2)] {
        let slot = &bytes[offset..offset + 2_097_152];
        assert_eq!(&slot[..8], b"TMSTATE1");
        assert_eq!(&slot[8..16], &seq.to_be_bytes());
        assert_eq!(&slot[16..40], &fields);
        let length = u32::from_be_bytes(slot[40..44].try_into().unwrap()) as usize;
        assert!((17..=slot.len() - 68).contains(&length));
        let nonce = GenericArray::from_slice(&slot[44..68]);
        let opens = |header: &[u8]| {
            let mut data = slot[68..68 + length].to_vec();
            cipher.decrypt_in_place(nonce, header, &mut data).is_ok()
        };
        let mut header = slot[..44].to_vec();
        assert!(opens(&header));
        for index in 0..44 {
            header[index] ^= 1;
            assert!(!opens(&header), "slot {seq} byte {index}");
            header[index] ^= 1;
        }
    }
    assert_ne!(&bytes[44..68], &bytes[2_097_196..2_097_220]);
}

#[tokio::test]
async fn sealed_start_has_only_the_empty_seller_and_the_unqualified_model() {
    let disk = Disk::new();
    let chip = TestChip::new(0x56);
    let initial = Store::start(std::slice::from_ref(&disk.path), chip);
    let url = "https://api.example.com/v1";
    let before = crate::now();
    let (key_mark, _failed) = KeyMark::new(initial, move |seed| {
        let config = json!({"v":1,"profiles":{url:{"plugin":"openai-chat-completions",
            "origins":{"api":"https://api.example.com"},"params":{"base_path":"/v1"},
            "max_concurrent":1,"data_policy":"unspecified",
            "models":{"example-model":{"provider_model":"example-model","reported":["example-model"]}}}}});
        Miner::build(
            &json_body(config),
            vec!["seller".into()],
            vec![Box::new(tee_miner_provider_openai::OpenAiCompatible)],
            Arc::new(MockAttestor::default()),
            |profile, sign| Origins::with_client(profile, sign, reqwest::Client::new()),
            seed,
        )
    });
    let stand = Stand { key_mark };
    stand.admitted(5).await;
    let (code, raw) = stand
        .call("operator", Method::GET, "/v1/status", vec![])
        .await;
    assert_eq!(code, 200);
    let status: Value = serde_json::from_slice(&raw).unwrap();
    let keys = &status["key_manifest"];
    let mut manifest = json!({"v":2,"operator":null,"tools":{"seller":{}}});
    for field in ["kem", "sign", "tls_spki_sha256"] {
        let value = keys[field].as_str().unwrap();
        assert_eq!(hex::decode(value).unwrap().len(), 32);
        assert_eq!(value.to_ascii_lowercase(), value);
        manifest[field] = json!(value);
    }
    let started = status["started_at"].as_u64().unwrap();
    assert!((before..=crate::now()).contains(&started));
    let slots = &status["slots"];
    let max = slots["max"].as_u64().unwrap();
    let connections = slots["connections"].as_u64().unwrap();
    assert!(max > 0 && connections > 0);
    let sorted: std::collections::BTreeMap<_, _> = manifest.as_object().unwrap().iter().collect();
    let hash = hex::encode(Sha256::digest(serde_json::to_vec(&sorted).unwrap()));
    assert_eq!(
        hex::decode(status["bootstrap_nonce"].as_str().unwrap())
            .unwrap()
            .len(),
        32
    );
    assert_eq!(status["key_manifest"], manifest);
    assert_eq!(status["key_manifest_hash"], hash);
    assert_eq!(status["last_seq"], 0);
    assert_eq!(status["sealed"], true);
    assert_eq!(
        status,
        json!({
            "v":1,"version":env!("CARGO_PKG_VERSION"),"last_seq":0,"started_at":started,"sealed":true,
            "key_manifest":manifest,"key_manifest_hash":hash,"owner_binding":null,"sale_blocked":{},"sale_capacity":null,
            "bootstrap_nonce":status["bootstrap_nonce"],"tool_data":{"seller":{}},
            "slots":{"max":max,"free":max,"busy":0,"connections":connections},
            "profiles":{url:{"plugin":"openai-chat-completions","ready":false,
              "region":null,"data_policy":"unspecified","probe":null,"key_origin":null,"key_id":null,
              "requests":{},"models":["example-model"],"context_lengths":{"example-model":null},
              "slots":{"max":1,"busy":0,"free":1}}}
        })
    );
}

#[tokio::test]
async fn the_bootstrap_challenge_expires_across_a_sealed_restart_without_an_owner() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x1b; 32]);
    let initial = sealed_stand(&disk, &chip).await.status().await;
    assert_eq!(initial["owner_binding"], Value::Null);
    let stale = owner_binding::signed_operator_request(&owner, &initial);
    let restored = Stand::start(&disk, &chip).await;
    assert!(restored.restored());
    let latest = restored.status().await;
    assert_eq!(
        latest["key_manifest"]["sign"],
        initial["key_manifest"]["sign"]
    );
    assert_ne!(latest["bootstrap_nonce"], initial["bootstrap_nonce"]);
    let answer = restored
        .call("operator", Method::PUT, "/v1/operator", json_body(stale))
        .await;
    refused(answer, 400, "malformed");
    assert_eq!(restored.status().await["owner_binding"], Value::Null);
    assert_eq!(restored.bind(&owner).await.0, 200);
}

/// A refused key request and a driver error are both terminal for this boot.
#[tokio::test(start_paused = true)]
async fn neither_key_failure_is_retried_during_ten_changes_in_an_hour() {
    let disk = Disk::new();
    let original = sealed_stand(&disk, &TestChip::new(1)).await.sign();
    let bytes = disk.bytes();
    for driver_error in [false, true] {
        let chip = TestChip::new(1);
        chip.set(|report| {
            report.refuse_key = !driver_error;
            report.wrong_response = driver_error;
        });
        let stand = Stand::start(&disk, &chip).await;
        assert_eq!(chip.requests.load(Ordering::SeqCst), 1);
        stand.admitted(5).await;
        assert_ne!(stand.sign(), original);
        for change in 1..=10 {
            tokio::time::advance(Duration::from_secs(360)).await;
            assert_eq!(stand.put("seller", &[change]).await.0, 200);
            assert_eq!(stand.state().await, (200, vec![change]));
            assert_eq!(chip.requests.load(Ordering::SeqCst), 1);
        }
        assert!(!stand.sealed().await);
        assert!(disk.bytes() == bytes);
    }
}

#[tokio::test]
async fn three_apis_cannot_install_an_operator_tls_pin_through_a_seller_config() {
    let disk = Disk::new();
    let chip = TestChip::new(1);
    let stand = Stand::start(&disk, &chip).await;
    assert!(!stand.restored());
    assert_eq!(stand.status().await["key_manifest"], Value::Null);
    stand.admitted(5).await;
    let owner = SigningKey::from_bytes(&[0x18; 32]);
    assert_eq!(stand.bind(&owner).await.0, 200);
    let status = stand.status().await;
    let before = status["key_manifest"].clone();
    assert_eq!(
        before["tls_spki_sha256"],
        hex::encode(stand.miner().tls_identity().spki_sha256())
    );
    let initial_hash = status["key_manifest_hash"].clone();
    assert!(initial_hash.is_string());
    assert_eq!(stand.key("tls_spki_sha256").await.0, 200);
    let mut expected = before.clone();
    expected["tools"]["seller"]["tls_spki_sha256"] = json!("33".repeat(32));
    assert_eq!(stand.status().await["key_manifest"], expected);
    assert_eq!(
        stand
            .secret(&owner, "seller/tls_spki_sha256", 1, &[0x98; 32])
            .await
            .0,
        200
    );
    let mut config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
        "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}});
    config["tls_spki_sha256"] = json!("98".repeat(32));
    refused(
        stand
            .secret(&owner, "seller/config", 2, &json_body(config.clone()))
            .await,
        400,
        "malformed",
    );
    assert_eq!(stand.status().await["key_manifest"], expected);
    config.as_object_mut().unwrap().remove("tls_spki_sha256");
    assert_eq!(
        stand
            .secret(&owner, "seller/config", 2, &json_body(config))
            .await
            .0,
        200
    );
    assert_eq!(stand.status().await["key_manifest"], expected);
    let answer = stand.attest("seller").await;
    assert_eq!(answer.0, 200);
    let evidence: Value = serde_json::from_slice(&answer.1).unwrap();
    let bytes = BASE64
        .decode(evidence["key_manifest"].as_str().unwrap())
        .unwrap();
    assert_eq!(bytes, serde_json::to_vec(&expected).unwrap());
}

#[tokio::test]
async fn the_signed_manifest_contains_the_exact_seller_keys_and_excludes_all_config_data() {
    let stand = Stand::with_tools(&Disk::new(), &TestChip::new(1), &["seller"]).await;
    stand.admitted(5).await;
    let owner = SigningKey::from_bytes(&[0x91; 32]);
    let initial = stand.status().await;
    let sign = initial["key_manifest"]["sign"].as_str().unwrap();
    let kem = initial["key_manifest"]["kem"].as_str().unwrap();
    let pin = initial["key_manifest"]["tls_spki_sha256"].as_str().unwrap();
    let mut previous = Value::Null;
    for stage in 0..=5 {
        match stage {
            0 => {}
            1 => assert_eq!(stand.bind(&owner).await.0, 200),
            2 => assert_eq!(stand.key("tls_spki_sha256").await.0, 200),
            3 => assert_eq!(stand.key("wallet_ed25519").await.0, 200),
            5 => {
                let current = stand.status().await["key_manifest"].clone();
                let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
                    "models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}});
                assert_eq!(
                    stand
                        .secret(&owner, "seller/config", 2, &json_body(config))
                        .await
                        .0,
                    200
                );
                assert_eq!(stand.status().await["key_manifest"], current);
            }
            _ => assert_eq!(
                stand.secret(&owner, "seller/notes", 1, b"private").await.0,
                200
            ),
        }
        let status = stand.status().await;
        let operator = if stage == 0 {
            "null".to_owned()
        } else {
            json!(hex::encode(owner.verifying_key().to_bytes())).to_string()
        };
        let tools = match stage {
            0 | 1 => "{}".to_owned(),
            2 => format!(r#"{{"tls_spki_sha256":"{}"}}"#, "33".repeat(32)),
            _ => format!(
                r#"{{"tls_spki_sha256":"{}","wallet_ed25519":"{}"}}"#,
                "33".repeat(32),
                "33".repeat(32)
            ),
        };
        let expected = format!(
            r#"{{"kem":"{kem}","operator":{operator},"sign":"{sign}","tls_spki_sha256":"{pin}","tools":{{"seller":{tools}}},"v":2}}"#
        );
        let evidence = stand.attest("seller").await;
        assert_eq!(evidence.0, 200);
        let document: Value = serde_json::from_slice(&evidence.1).unwrap();
        let actual = BASE64
            .decode(document["key_manifest"].as_str().unwrap())
            .unwrap();
        assert_eq!(actual, expected.as_bytes());
        let hash = hex::encode(Sha256::digest(&actual));
        assert_eq!(status["key_manifest_hash"], hash);
        if stage >= 4 {
            assert_eq!(previous, hash);
        } else {
            assert_ne!(previous, hash);
        }
        previous = json!(hash);
    }
}

/// The same signatures over an unchanged instance cannot substitute for the
/// restored challenge. A later write uses a sequence greater than the disk's.
#[tokio::test]
async fn the_bound_sign_and_sequence_expose_an_older_sealed_copy() {
    let owner = SigningKey::from_bytes(&[0x1b; 32]);
    let disk = Disk::new();
    let chip = TestChip::new(1);
    let mut copy = Vec::new();
    let first = sealed_stand(&disk, &chip).await;
    assert_eq!(first.bind(&owner).await.0, 200);
    let original = first.status().await;
    for seq in 1..=9 {
        assert_eq!(
            first
                .secret(&owner, "seller/notes", seq, &[seq as u8])
                .await
                .0,
            200
        );
        if seq == 6 {
            copy = disk.bytes();
        }
    }
    assert_eq!(first.status().await["last_seq"], 9);
    drop(first);
    disk.restore(&copy);
    let later = Stand::start(&disk, &chip).await;
    assert!(later.restored());
    let now = later.status().await;
    assert_eq!(now["last_seq"], 6);
    assert_eq!(now["owner_binding"], original["owner_binding"]);
    assert_eq!(
        now["key_manifest"]["sign"],
        original["key_manifest"]["sign"]
    );
    for seq in 7..=9 {
        assert_eq!(
            later
                .secret(&owner, "seller/notes", seq, &[seq as u8])
                .await
                .0,
            200
        );
        assert_eq!(later.status().await["last_seq"], seq);
    }
    drop(later);
    let restored = Stand::start(&disk, &chip).await.status().await;
    assert_eq!(restored["last_seq"], 9);
    assert_eq!(restored["key_manifest"], now["key_manifest"]);
}

#[tokio::test]
async fn every_tool_key_write_has_an_exact_reply_and_only_a_slot_retains_the_key() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = Stand::with_tools(&disk, &chip, &["a", "seller"]).await;
    stand.admitted(5).await;
    let owner = SigningKey::from_bytes(&[0x11; 32]);
    assert_eq!(stand.bind(&owner).await.0, 200);
    let path = "/v1/tool/keys/x_1";
    for byte in [0x75, 0x68, 0x00] {
        let value = hex::encode([byte; 32]);
        let result = stand
            .call("a", Method::PUT, path, json_body(json!({"value":value})))
            .await;
        assert_eq!(result.0, 200);
        let reply: Value = serde_json::from_slice(&result.1).unwrap();
        let status = stand.status().await;
        assert_eq!(
            status["key_manifest"]["tools"],
            json!({"a":{"x_1":value},"seller":{}})
        );
        let hash = hex::encode(Sha256::digest(
            serde_json::to_vec(&status["key_manifest"]).unwrap(),
        ));
        assert_eq!(reply, json!({"key_manifest_hash":hash}));
        assert_eq!(status["key_manifest_hash"], hash);
    }
    let before = stand.status().await;
    for (purpose, body) in [
        ("X".to_owned(), json!({"value":"51".repeat(32)})),
        ("a".repeat(33), json!({"value":"51".repeat(32)})),
        ("x_1".to_owned(), json!({"value":"51".repeat(31)})),
        (
            "x_1".to_owned(),
            json!({"value":"51".repeat(32),"extra":true}),
        ),
    ] {
        refused(
            stand
                .call(
                    "a",
                    Method::PUT,
                    &format!("/v1/tool/keys/{purpose}"),
                    json_body(body),
                )
                .await,
            400,
            "malformed",
        );
        assert_eq!(stand.status().await["key_manifest"], before["key_manifest"]);
    }
    refused(
        stand.call("a", Method::DELETE, path, Vec::new()).await,
        404,
        "not_found",
    );
    drop(stand);
    for (disk, restored) in [(&disk, true), (&Disk::new(), false)] {
        let restarted = Stand::with_tools(disk, &chip, &["a", "seller"]).await;
        restarted.admitted(5).await;
        assert!(restarted.restored());
        let next = restarted.status().await;
        if restored {
            assert_eq!(next["key_manifest"], before["key_manifest"]);
        } else {
            assert_eq!(next["key_manifest"]["tools"]["a"], json!({}));
            assert_ne!(next["key_manifest"]["sign"], before["key_manifest"]["sign"]);
        }
    }
}

/// A restore is visible during the gap between socket setup and admission.
/// A new miner cannot construct a manifest from that gap's HTTP requests.
#[tokio::test(start_paused = true)]
async fn five_seconds_without_the_chain_body_distinguish_all_three_boot_states() {
    for bound in [false, true] {
        let (disk, chip) = (Disk::new(), TestChip::new(1));
        let initial = sealed_stand(&disk, &chip).await;
        if bound {
            assert_eq!(
                initial.bind(&SigningKey::from_bytes(&[0x17; 32])).await.0,
                200
            );
        }
        let before = initial.status().await;
        drop(initial);
        let reopened = Stand::start(&disk, &chip).await;
        assert!(reopened.restored());
        let current = reopened.status().await;
        assert_eq!(current["key_manifest"]["v"], 2);
        for key in ["sign", "kem", "tls_spki_sha256"] {
            assert!(current["key_manifest"][key].is_string());
            assert_eq!(current["key_manifest"][key], before["key_manifest"][key]);
        }
        if bound {
            assert!(current["owner_binding"].is_object());
            assert_eq!(current["owner_binding"], before["owner_binding"]);
        } else {
            assert!(current["owner_binding"].is_null());
            assert_ne!(current["bootstrap_nonce"], before["bootstrap_nonce"]);
        }
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(
            reopened.status().await["key_manifest"],
            current["key_manifest"]
        );
        reopened.admitted(5).await;
        assert_eq!(
            reopened.status().await["key_manifest"],
            current["key_manifest"]
        );
    }
    let fresh = Stand::start(&Disk::new(), &TestChip::new(1)).await;
    for _ in 0..5 {
        assert!(!fresh.restored());
        let read = fresh.call("seller", Method::GET, "/v1/status", vec![]);
        refused(read.await, 503, "not_ready");
        assert!(!fresh.restored());
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    fresh.admitted(5).await;
    assert!(fresh.restored());
    assert_eq!(fresh.status().await["key_manifest"]["v"], 2);
}
