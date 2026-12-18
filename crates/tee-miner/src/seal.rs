//! The sealed state of technical section 6.1 on SEV-SNP: two slots on the
//! miner's disk, sealed with a key that the AMD secure processor derives for
//! this chip, this measurement and guest policy, a TCB and a mitigation vector.

use crate::{owner_binding::OwnerBindingProof, Identity, Miner, ToolData};
use chacha20poly1305::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    XChaCha20Poly1305,
};
use ed25519_dalek::VerifyingKey;
use rand_core::{OsRng, RngCore};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::unix::fs::{FileExt, MetadataExt},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

/// Slot 0 starts at byte 0 and slot 1 at byte 2 MiB of the disk; slot 1 ends
/// within the disk.
const SLOTS: [u64; 2] = [0, 2 << 20];
const MAGIC: &[u8; 8] = b"TMSTATE1";
/// `TMSTATE1` ‖ `seq` ‖ `tcb` ‖ `launch_mit` ‖ `platform_info` ‖ `length`, the
/// associated data of the ciphertext.
const HEADER: usize = 44;
const NONCE: usize = 24;
const TAG: usize = 16;
/// A slot of an empty state: the header, the nonce and the tag.
const EMPTY: u64 = (HEADER + NONCE + TAG) as u64;
pub(crate) const MAX_STATE: usize = 1 << 20;

/// A slot header's `tcb` ‖ `launch_mit` ‖ `platform_info`.
type Platform = [u8; 24];
pub(crate) type Key = Zeroizing<[u8; 32]>;

/// Whether the current and the committed firmware are both 1.58, whose ABI has
/// the key request of section 6.1: the guest loses its reports with a request
/// that the firmware does not know.
fn takes_key_request(report: &[u8]) -> bool {
    [0x1e9, 0x1ed]
        .into_iter()
        .all(|at| report.get(at..at + 2) == Some(&[58, 1]))
}

/// The header fields of a slot sealed under `report`, the miner's own; `None`
/// unless its firmware takes the key request and its `COMMITTED_TCB` equals its
/// `LAUNCH_TCB`: the miner seals only then.
pub(crate) fn platform(report: &[u8]) -> Option<Platform> {
    if report.len() != 0x4a0
        || !takes_key_request(report)
        || report[0x1e0..0x1e8] != report[0x1f0..0x1f8]
    {
        return None;
    }
    let mut platform = [0; 24];
    platform[..8].copy_from_slice(&report[0x1e0..0x1e8]);
    platform[8..16].copy_from_slice(&report[0x1f8..0x200]);
    platform[16..].copy_from_slice(&report[0x40..0x48]);
    Some(platform)
}

/// The AMD secure processor, through `/dev/sev-guest`.
pub(crate) trait Chip: Send + Sync {
    /// The miner's own report, with zero report data.
    fn report(&self) -> Option<Vec<u8>>;
    /// The sealing key of section 6.1 for a slot header's `platform`; `None`
    /// when the firmware refuses the request, an error when the request fails.
    fn key(&self, platform: &Platform) -> io::Result<Option<Key>>;
}

/// Calls run one at a time with those of the attestor, which holds this lock too.
pub(crate) struct Snp(pub(crate) Arc<AsyncMutex<()>>);

impl Chip for Snp {
    fn report(&self) -> Option<Vec<u8>> {
        let _call = self.0.blocking_lock();
        sev::firmware::guest::Firmware::open()
            .ok()?
            .get_report(None, Some([0; 64]), Some(0))
            .ok()
    }

    /// `SNP_GET_DERIVED_KEY` of Linux `uapi/linux/sev-guest.h` with the 32-byte
    /// request of message version 1, the only one that the release's driver
    /// (deploy/uki/sev-guest) takes.
    fn key(&self, platform: &Platform) -> io::Result<Option<Key>> {
        #[repr(C)]
        struct GuestRequest {
            msg_version: u8,
            req_data: u64,
            resp_data: u64,
            exitinfo2: u64,
        }
        // _IOWR('S', 1, struct snp_guest_request_ioctl)
        const SNP_GET_DERIVED_KEY: u64 = 0xc020_5301;
        use std::os::fd::AsRawFd;
        let _call = self.0.blocking_lock();
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/sev-guest")?;
        let request = key_request(platform);
        let mut response = Zeroizing::new([0u8; 64]);
        let mut call = GuestRequest {
            msg_version: KEY_REQUEST_VERSION,
            req_data: request.as_ptr() as u64,
            resp_data: response.as_mut_ptr() as u64,
            exitinfo2: 0,
        };
        let result =
            unsafe { libc::ioctl(device.as_raw_fd(), SNP_GET_DERIVED_KEY as _, &mut call) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if response[..4] != [0; 4] {
            return Ok(None);
        }
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&response[0x20..0x40]);
        Ok(Some(key))
    }
}

/// The message version of `MSG_KEY_REQ` (section 6.1); never 2.
pub(crate) const KEY_REQUEST_VERSION: u8 = 1;

/// The 32 bytes of `MSG_KEY_REQ` of message version 1 for a slot header's
/// `platform` (section 6.1).
pub(crate) fn key_request(platform: &Platform) -> [u8; 32] {
    let mut request = [0; 32];
    // `root_key_select`: ROOT_KEY_SELECT = 0 and KEY_SEL = 1, the VCEK, never a
    // VLEK.
    request[..4].copy_from_slice(&2u32.to_le_bytes());
    // `guest_field_select`: guest policy, image ID, family ID, measurement and
    // TCB version.
    request[8..16].copy_from_slice(&0x2fu64.to_le_bytes());
    // `vmpl` 0 and `guest_svn` 0 at bytes 16 to 24; `tcb_version` as in the
    // report.
    request[24..].copy_from_slice(&platform[..8]);
    request
}

/// What the start of section 6.1 found: the state to restore, the `seq` of
/// its slot, and the disk that new changes are sealed on.
#[derive(Default)]
pub(crate) struct Found {
    pub(crate) state: Option<Box<State>>,
    seq: Option<u64>,
    pub(crate) disk: Option<Arc<Disk>>,
}

/// A disk step of a slot that a test observes (T §6.1, §6.2 step 5).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Write(usize),
    Erase(usize),
    Flush(usize),
}

/// The two slots of the disk.
pub(crate) struct Store {
    disk: File,
    /// The length of the disk.
    len: u64,
    chip: Arc<dyn Chip>,
    /// The `seq` of each slot of the current platform that opens.
    seqs: [Option<u64>; 2],
    #[cfg(test)]
    pub(crate) fail_write_flush_and_erase: bool,
    /// The flush of the next attempt to write a slot fails once.
    #[cfg(test)]
    pub(crate) fail_next_flush: bool,
    /// The next attempt to erase the slots fails once.
    #[cfg(test)]
    pub(crate) fail_next_erase: bool,
    /// Sees each slot write, erase and flush as it returns.
    #[cfg(test)]
    pub(crate) observe: Option<Box<dyn FnMut(Step) + Send>>,
}

/// A slot that opened.
struct Opened {
    seq: u64,
    platform: Platform,
    state: State,
}

impl Store {
    /// Sections 3.5 and 6.1, Start, over the candidate `disks` in the byte
    /// order of their kernel names: the state disk is the one holding a slot
    /// that opens, the one whose slot has the highest `seq` among several, else
    /// the first. A disk whose node the miner user does not own is skipped.
    /// Without a candidate, or when a disk or the key request fails, nothing is
    /// restored or sealed.
    pub(crate) fn start(disks: &[PathBuf], chip: Arc<dyn Chip>) -> Found {
        let (mut first, mut best) = (None, None::<Found>);
        let user = unsafe { libc::geteuid() };
        for path in disks {
            // Section 3.5: "The init lists them once at the launch and hands them
            // to the miner user; a disk that the provider presents later is not a
            // candidate in this launch."
            if !std::fs::metadata(path).is_ok_and(|node| node.uid() == user) {
                continue;
            }
            let opened = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .and_then(|disk| Self::open(disk, chip.clone()));
            let Ok(found) = opened else {
                return Found::default();
            };
            if found.seq.is_some() && best.as_ref().is_none_or(|best| found.seq > best.seq) {
                best = Some(found);
            } else if first.is_none() {
                first = Some(found);
            }
        }
        best.or(first).unwrap_or_default()
    }

    pub(crate) fn open(mut disk: File, chip: Arc<dyn Chip>) -> io::Result<Found> {
        // A disk that cannot hold slot 1 with an empty state is not used.
        let len = disk.seek(SeekFrom::End(0))?;
        if len < SLOTS[1] + EMPTY {
            return Ok(Found::default());
        }
        let report = chip.report().ok_or(io::ErrorKind::Other)?;
        if !takes_key_request(&report) {
            return Ok(Found::default());
        }
        let current = platform(&report);
        let mut store = Self {
            disk,
            len,
            chip,
            seqs: [None; 2],
            #[cfg(test)]
            fail_write_flush_and_erase: false,
            #[cfg(test)]
            fail_next_flush: false,
            #[cfg(test)]
            fail_next_erase: false,
            #[cfg(test)]
            observe: None,
        };
        let (mut opened, mut unopened) = (false, false);
        let mut best: Option<Opened> = None;
        for (index, at) in SLOTS.into_iter().enumerate() {
            let mut header = [0; HEADER];
            store.disk.read_exact_at(&mut header, at)?;
            if header[..8] != MAGIC[..] {
                continue;
            }
            let Some(slot) = store.read(at, &header)? else {
                unopened = true;
                continue;
            };
            // T §6.1: a slot that Start does not restore counts as unopened,
            // even when its ciphertext authenticates. Without a restorable
            // sibling the disk must not be written until the owner erases it.
            if current != Some(slot.platform) {
                unopened = true;
                continue;
            }
            opened = true;
            store.seqs[index] = Some(slot.seq);
            if best.as_ref().is_none_or(|best| slot.seq > best.seq) {
                best = Some(slot);
            }
        }
        // A slot that may be this miner's but does not open is kept.
        let sealing = opened || !unopened;
        Ok(Found {
            seq: best.as_ref().map(|slot| slot.seq),
            state: best.map(|slot| Box::new(slot.state)),
            disk: sealing.then(|| {
                Arc::new(Disk {
                    room: (len - SLOTS[1] - EMPTY).min(MAX_STATE as u64) as usize,
                    store: Arc::new(AsyncMutex::new(store)),
                    off: AtomicBool::new(false),
                    failed: AtomicBool::new(false),
                })
            }),
        })
    }

    /// The slot at `at`, or `None` when it does not open; a state that opens is
    /// used whole or not at all.
    fn read(&self, at: u64, header: &[u8; HEADER]) -> io::Result<Option<Opened>> {
        let length = u32::from_be_bytes(header[40..].try_into().expect("4 bytes")) as usize;
        // Slot 1 ends within the disk.
        let end = at + (HEADER + NONCE + length) as u64;
        if !(TAG..=MAX_STATE + TAG).contains(&length) || end > self.len {
            return Ok(None);
        }
        let mut bytes = Zeroizing::new(vec![0; NONCE + length]);
        self.disk.read_exact_at(&mut bytes, at + HEADER as u64)?;
        let platform: Platform = header[16..40].try_into().expect("24 bytes");
        let Some(key) = self.chip.key(&platform)? else {
            return Ok(None);
        };
        let (nonce, rest) = bytes.split_at_mut(NONCE);
        let (ciphertext, tag) = rest.split_at_mut(length - TAG);
        if XChaCha20Poly1305::new(GenericArray::from_slice(&key[..]))
            .decrypt_in_place_detached(
                GenericArray::from_slice(nonce),
                header,
                ciphertext,
                GenericArray::from_slice(tag),
            )
            .is_err()
        {
            return Ok(None);
        }
        bytes.truncate(NONCE + length - TAG);
        bytes.drain(..NONCE);
        Ok(State::decode(&bytes).map(|state| Opened {
            seq: u64::from_be_bytes(header[8..16].try_into().expect("8 bytes")),
            platform,
            state,
        }))
    }

    /// Seals `state` into the slot of the write rule and flushes the disk,
    /// trying the same write once more if it fails; `false`, with nothing
    /// written, unless the miner's own report has the header fields of a
    /// slot. An error is a machine error (T §6.1).
    pub(crate) fn write(&mut self, state: &[u8]) -> io::Result<bool> {
        let report = self.chip.report().ok_or(io::ErrorKind::Other)?;
        let Some(platform) = platform(&report) else {
            return Ok(false);
        };
        let key = self.chip.key(&platform)?.ok_or(io::ErrorKind::Other)?;
        // A host that knows the sealing key can give a slot any `seq`; above
        // the greatest there is none, and an equal one could restore the older
        // slot, so that write is a machine error.
        let seq = self.seqs.into_iter().flatten().max().unwrap_or(0);
        let seq = seq.checked_add(1).ok_or(io::ErrorKind::Other)?;
        let index = match self.seqs {
            [None, _] => 0,
            [_, None] => 1,
            [Some(first), Some(second)] => usize::from(second < first),
        };
        let mut slot = Zeroizing::new(Vec::with_capacity(HEADER + NONCE + state.len() + TAG));
        slot.extend_from_slice(MAGIC);
        slot.extend_from_slice(&seq.to_be_bytes());
        slot.extend_from_slice(&platform);
        slot.extend_from_slice(&((state.len() + TAG) as u32).to_be_bytes());
        let mut nonce = [0; NONCE];
        OsRng.fill_bytes(&mut nonce);
        slot.extend_from_slice(&nonce);
        slot.extend_from_slice(state);
        let (head, body) = slot.split_at_mut(HEADER + NONCE);
        let tag = XChaCha20Poly1305::new(GenericArray::from_slice(&key[..]))
            .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &head[..HEADER], body)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        slot.extend_from_slice(&tag);
        self.seqs[index] = None;
        if self.put(&slot, index).is_err() {
            self.put(&slot, index)?;
        }
        self.seqs[index] = Some(seq);
        Ok(true)
    }

    fn put(&mut self, slot: &[u8], index: usize) -> io::Result<()> {
        self.disk.write_all_at(slot, SLOTS[index])?;
        #[cfg(test)]
        self.observed(Step::Write(index));
        self.disk.sync_data()?;
        #[cfg(test)]
        self.observed(Step::Flush(index));
        #[cfg(test)]
        if self.fail_write_flush_and_erase || std::mem::take(&mut self.fail_next_flush) {
            return Err(io::ErrorKind::Other.into());
        }
        Ok(())
    }

    /// Erases both slots, trying once more if that fails; an error is a
    /// machine error (T §6.1).
    fn erase(&mut self) -> io::Result<()> {
        if self.wipe().is_err() {
            self.wipe()?;
        }
        Ok(())
    }

    fn wipe(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_write_flush_and_erase || std::mem::take(&mut self.fail_next_erase) {
            return Err(io::ErrorKind::Other.into());
        }
        let zeros = vec![0; SLOTS[1] as usize];
        // Clear the fallback slot before touching the latest state. During
        // handoff the latest state may be the only one with the freeze mark.
        let first = usize::from(self.seqs[0] > self.seqs[1]);
        for index in [first, 1 - first] {
            let at = SLOTS[index];
            let len = (self.len - at).min(SLOTS[1]) as usize;
            self.disk.write_all_at(&zeros[..len], at)?;
            #[cfg(test)]
            self.observed(Step::Erase(index));
            self.disk.sync_data()?;
            #[cfg(test)]
            self.observed(Step::Flush(index));
            self.seqs[index] = None;
        }
        Ok(())
    }

    #[cfg(test)]
    fn observed(&mut self, step: Step) {
        if let Some(observe) = &mut self.observe {
            observe(step);
        }
    }
}

/// The disk of one miner process, shared by the generations of the key mark.
pub(crate) struct Disk {
    /// The largest sealed state that slot 1 holds within the disk.
    pub(crate) room: usize,
    pub(crate) store: Arc<AsyncMutex<Store>>,
    /// The keys stay in memory only until the next start.
    off: AtomicBool,
    /// A machine error (T §6.1): nothing more is written, not even an erase.
    failed: AtomicBool,
}

impl Disk {
    pub(crate) fn sealing(&self) -> bool {
        !self.off.load(Ordering::SeqCst)
    }

    pub(crate) fn stop(&self) {
        self.off.store(true, Ordering::SeqCst);
    }

    /// T §6.1: a machine error stops sealing, and nothing more is written.
    pub(crate) fn fail(&self) {
        self.failed.store(true, Ordering::SeqCst);
        self.stop();
    }

    /// Seals `state` and flushes the disk; `false` when the write or its
    /// flush is not confirmed, and then nothing more is written (T §6.1).
    pub(crate) async fn write(&self, state: Zeroizing<Vec<u8>>) -> bool {
        let mut store = self.store.clone().lock_owned().await;
        // T §6.1: after a machine error nothing more is written.
        if !self.sealing() {
            return false;
        }
        match tokio::task::spawn_blocking(move || store.write(&state)).await {
            Ok(Ok(true)) => true,
            Ok(Ok(false)) => {
                self.stop();
                false
            }
            _ => {
                self.fail();
                false
            }
        }
    }

    /// Erases both slots and flushes the disk, after any write that began;
    /// `false` when that fails, and then nothing more is written (T §6.1).
    pub(crate) async fn erase(&self) -> bool {
        let mut store = self.store.clone().lock_owned().await;
        // T §6.1: after a machine error nothing more is written; a disk that
        // stopped sealing for another reason still erases leaked keys (T §6.1 key mark).
        if self.failed.load(Ordering::SeqCst) {
            return false;
        }
        let erased = tokio::task::spawn_blocking(move || store.erase()).await;
        let erased = matches!(erased, Ok(Ok(())));
        if !erased {
            self.fail();
        }
        erased
    }
}

/// A sealed state as it opens.
pub(crate) struct State {
    pub(crate) sign: Key,
    pub(crate) kem: Key,
    pub(crate) tls: Key,
    pub(crate) acme: Key,
    pub(crate) sign_mark: u64,
    pub(crate) identity: Identity,
    pub(crate) keys_left: BTreeSet<[u8; 32]>,
}

/// Writes numbers as u64be and byte strings as their u64be length and bytes.
pub(crate) struct Sink<'a>(pub(crate) &'a mut dyn FnMut(&[u8]));

impl Sink<'_> {
    pub(crate) fn number(&mut self, value: u64) {
        (self.0)(&value.to_be_bytes());
    }
    pub(crate) fn field(&mut self, bytes: &[u8]) {
        self.number(bytes.len() as u64);
        (self.0)(bytes);
    }
    fn data(&mut self, data: &ToolData) {
        self.number(data.seq);
        self.field(&data.bytes);
    }
    /// The count of entries, then each key and value in ascending key order.
    pub(crate) fn map<V>(&mut self, map: &BTreeMap<String, V>, put: impl Fn(&mut Self, &V)) {
        self.number(map.len() as u64);
        for (key, value) in map {
            self.field(key.as_bytes());
            put(self, value);
        }
    }
}

/// The sealed items of section 6.1, in a fixed order: the secrets of `sign`,
/// `kem`, `tls` and the ACME account key, then `sign_mark`, `identity` and
/// the TLS keys of any instances that may hold the transferred keys.
fn put(
    secrets: [&[u8]; 4],
    sign_mark: u64,
    identity: &Identity,
    keys_left: &BTreeSet<[u8; 32]>,
    out: &mut dyn FnMut(&[u8]),
) {
    let mut out = Sink(out);
    for secret in secrets {
        out.field(secret);
    }
    out.number(sign_mark);
    out.number(identity.last_seq);
    let binding = identity.owner_binding.as_ref();
    let binding = binding.map(|binding| serde_json::to_vec(binding).expect("binding JSON"));
    out.field(&binding.unwrap_or_default());
    out.map(&identity.credentials, Sink::data);
    out.map(&identity.tool_keys, |out, keys| {
        out.map(keys, |out, value| out.field(value.as_bytes()));
    });
    out.map(&identity.tool_data, |out, data| out.map(data, Sink::data));
    out.map(&identity.tool_state, |out, state| out.field(state));
    // An empty set keeps the original sealed representation.
    for tls in keys_left {
        (out.0)(tls);
    }
}

fn sealed(
    secrets: [&[u8]; 4],
    sign_mark: u64,
    identity: &Identity,
    keys_left: &BTreeSet<[u8; 32]>,
) -> Zeroizing<Vec<u8>> {
    let mut len = 0;
    put(secrets, sign_mark, identity, keys_left, &mut |bytes| {
        len += bytes.len()
    });
    let mut state = Zeroizing::new(Vec::with_capacity(len));
    put(secrets, sign_mark, identity, keys_left, &mut |bytes| {
        state.extend_from_slice(bytes)
    });
    state
}

/// The secrets of `sign`, `kem`, `tls` and the ACME account key of `miner`.
pub(crate) fn miner_secrets(miner: &Miner) -> [Key; 4] {
    let (sign, kem) = miner.keys.secrets();
    let secret = |bytes: &[u8]| {
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(bytes);
        key
    };
    [
        secret(sign),
        secret(kem),
        miner.tls_identity.secret(),
        crate::tls::secret(&miner.acme_key),
    ]
}

/// The length of the sealed state of `miner` with `identity`.
pub(crate) fn encoded_len(miner: &Miner, identity: &Identity) -> usize {
    let secrets = miner_secrets(miner);
    let mut len = 0;
    let secrets = secrets.each_ref().map(|key| &key[..]);
    put(
        secrets,
        miner.sign_mark,
        identity,
        &BTreeSet::new(),
        &mut |bytes| len += bytes.len(),
    );
    len
}

pub(crate) fn encode(
    miner: &Miner,
    identity: &Identity,
    keys_left: &BTreeSet<[u8; 32]>,
) -> Zeroizing<Vec<u8>> {
    let secrets = miner_secrets(miner);
    sealed(
        secrets.each_ref().map(|key| &key[..]),
        miner.sign_mark,
        identity,
        keys_left,
    )
}

/// Reads what `Sink` writes.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: u64) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len.try_into().ok()?)?;
        self.0 = rest;
        Some(head)
    }
    pub(crate) fn number(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    pub(crate) fn field(&mut self) -> Option<&'a [u8]> {
        let len = self.number()?;
        self.take(len)
    }
    pub(crate) fn text(&mut self) -> Option<String> {
        String::from_utf8(self.field()?.to_vec()).ok()
    }
    pub(crate) fn secret(&mut self) -> Option<Key> {
        let field = self.field()?;
        let mut secret = Zeroizing::new([0; 32]);
        (field.len() == 32).then(|| secret.copy_from_slice(field))?;
        Some(secret)
    }
    fn data(&mut self) -> Option<ToolData> {
        let seq = self.number()?;
        let bytes = Zeroizing::new(self.field()?.to_vec());
        Some(ToolData { bytes, seq })
    }
    pub(crate) fn map<V>(
        &mut self,
        get: impl Fn(&mut Self) -> Option<V>,
    ) -> Option<BTreeMap<String, V>> {
        let len = self.number()?;
        (0..len).map(|_| Some((self.text()?, get(self)?))).collect()
    }
}

impl State {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let secrets = [&self.sign, &self.kem, &self.tls, &self.acme];
        sealed(
            secrets.map(|key| &key[..]),
            self.sign_mark,
            &self.identity,
            &self.keys_left,
        )
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut input = Reader(bytes);
        let (sign, kem) = (input.secret()?, input.secret()?);
        let (tls, acme) = (input.secret()?, input.secret()?);
        let sign_mark = input.number()?;
        let last_seq = input.number()?;
        let mut bootstrap_nonce = [0; 32];
        OsRng.fill_bytes(&mut bootstrap_nonce);
        let (mut operator, mut owner_binding) = (None, None);
        let binding = input.field()?;
        if !binding.is_empty() {
            let binding: OwnerBindingProof = serde_json::from_slice(binding).ok()?;
            let owner = binding.context().identity.owner_pubkey;
            operator = Some(VerifyingKey::from_bytes(&owner).ok()?);
            bootstrap_nonce = binding.nonce();
            owner_binding = Some(binding);
        }
        let credentials = input.map(Reader::data)?;
        let tool_keys = input.map(|input| input.map(Reader::text))?;
        let tool_data = input.map(|input| input.map(Reader::data))?;
        let tool_state = input.map(|input| Some(Zeroizing::new(input.field()?.to_vec())))?;
        let keys_left = input
            .0
            .chunks(32)
            .map(|tls| tls.try_into().ok())
            .collect::<Option<_>>()?;
        Some(Self {
            sign,
            kem,
            tls,
            acme,
            sign_mark,
            keys_left,
            identity: Identity {
                operator,
                bootstrap_nonce,
                owner_binding,
                last_seq,
                credentials,
                tool_keys,
                tool_data,
                tool_state,
            },
        })
    }
}
