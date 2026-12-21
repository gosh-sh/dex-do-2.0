//! GOSH Sandbox §4 and Interfaces §§3, 4.2: the appraisal of a daughter's attestation, shared by
//! the seller program's Boot check before assignment and the customer client. It runs the shared
//! verifier core over the original raw evidence and verification inputs, with the daughter
//! REPORT_DATA of the exact record and challenge; a supplied success Boolean is never an input.
#![forbid(unsafe_code)]

use crate::daughter_chain::{self as chain, Lineage};
use crate::policy_opening::policy_opening;
use crate::sandbox::{Event, Inbound, NetworkRelease};
use sandbox_records::canon::{self, obj, Origin, Reader};
use sandbox_records::crypto::sha256;
use sandbox_records::sbc3::{report_data, STAGE_BOOT};
use sandbox_records::{
    AppraisalView, AttestationOpening, Boot, BootKey, Checkpoint, DaughterManifest, Launch,
    Placement, PolicyOpening, Profile, Record,
};
use tee_miner_verifier::{
    daughter_policy, policy_hash, verify_daughter_attestation, Collateral, HardwareIdentity,
    Platform, VerificationPolicy,
};

/// The authenticated facts of a daughter report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Daughter {
    pub release: [u8; 32],
    /// The `CSP_ID` bytes of the authenticated VLEK that signed the report, if any.
    pub csp_id: Option<Vec<u8>>,
    /// T §22 DeployCert `hw_identity`: SHA-256 of the SNP `CHIP_ID` or of the TDX PPID.
    pub hw_identity: [u8; 32],
}

/// The `effective_at` of the latest critical change the approved build includes (K4
/// `policy_critical_at`, as the miner's compiled policy), and the exact public executable of the
/// platform's verifier from the approved release, which opens only the selection whose
/// `code_hash` is its BLAKE3 (K4, T §15).
#[derive(Clone, Debug)]
pub struct Trust {
    pub critical_at: u64,
    pub verifier_wasm: Vec<u8>,
}

/// Verifies the original evidence and collateral of a daughter and returns its authenticated
/// facts only when its REPORT_DATA is exactly `report_data`.
#[async_trait::async_trait]
pub trait Appraiser: Send + Sync {
    /// Reads the proved facts of the authorization again, before each pass of the run.
    async fn refresh(&self) {}

    fn appraise(
        &self,
        evidence: &[u8],
        collateral: &[Vec<u8>],
        report_data: &[u8; 64],
    ) -> Option<Daughter>;

    /// Extensions X12: the AppraisalView of an appraisal decided at `decision_block`: the
    /// selected verifier policy and the admission facts this appraiser was authorized by; `None`
    /// when the verifier's selection is not established.
    fn view(&self, decision_block: &[u8; 32]) -> Option<AppraisalView>;
}

/// The shared core's appraisal of one daughter release.
pub struct DaughterAppraiser {
    policy: VerificationPolicy,
    platform: Platform,
    release: [u8; 32],
    csp_ids: Vec<String>,
    now_seconds: u64,
    /// Extensions X12: the platform verifier's selected policy, once its selection is proved.
    selected: Option<PolicyOpening>,
    /// Extensions X12: the checkpoints of the K3 and V2 facts of the authorization.
    admissions: Vec<Checkpoint>,
}

impl DaughterAppraiser {
    /// Interfaces §3: the appraiser of the daughter release whose DaughterManifest opening, from
    /// the GOSH release distribution, is `manifest`, authorized only by proved chain facts at
    /// `now_seconds`: `code_store` holds the proved events of `release`'s K3 contract and
    /// `verifier` those of the verifier contract of the manifest's platform. H(manifest) is the
    /// digest K3 `add_daughter` admitted for its release id with the same platform and VLEK field,
    /// not effectively retired (C11.6); the manifest opens `release` and its ServiceBinding; a
    /// VLEK-capable release takes the effective V2 CSP entry of its designated SNP miner release;
    /// the current selection of the platform verifier opens with `trust`'s executable for this
    /// platform, and its policy has no critical change newer than `trust` in effect (K4, P17,
    /// GOSH Sandbox S3: an unopenable current selection refuses). The appraisal applies the
    /// opening's V4 policy in force at `now_seconds`: `previous` before `effective_at`, else
    /// `current` (K4, GOSH Sandbox S3, Extensions X12). `None` otherwise.
    pub fn authorized(
        trust: &Trust,
        release: &NetworkRelease,
        manifest: &[u8],
        code_store: &[(Event, Inbound)],
        verifier: &[(Event, Inbound)],
        now_seconds: u64,
    ) -> Option<Self> {
        let k3 = chain::code_store(release)?;
        let m = DaughterManifest::from_canonical(manifest).ok()?;
        let a = chain::admission(&k3, &m.release_id, code_store)?;
        let vlek = match &m.launch {
            Launch::Uki {
                vlek_miner_release, ..
            } => *vlek_miner_release,
            Launch::Dstack { .. } => None,
        };
        if a.manifest_sha256 != sha256(manifest)
            || a.platform != m.platform()
            || a.vlek_miner_release != vlek
            || !a.current(now_seconds)
            || m.network_release_sha256 != release.sha256()
            || m.service_binding != release.service_binding()
        {
            return None;
        }
        let mut admissions = a.facts;
        let csp_ids = match vlek {
            Some(miner) => chain::csp_entry(&k3, &miner, code_store, now_seconds, &mut admissions)?,
            None => Vec::new(),
        };
        let platform_verifier = chain::verifier(release, m.platform())?;
        // K4, GOSH Sandbox S3: the current selection of the platform verifier and its opening;
        // no current selection or no opening of it for this platform refuses.
        let (selection, selected_code_id, code_hash) =
            chain::selection(&platform_verifier, verifier)?;
        let opening = policy_opening(&trust.verifier_wasm, &code_hash)?;
        if opening.scope.split(':').next() != Some(m.platform())
            || opening.critical
                && opening.effective_at <= now_seconds
                && opening.effective_at > trust.critical_at
        {
            return None;
        }
        // K4, GOSH Sandbox S3: the effective selected policy at now; X12: its V4 policy_hash.
        let in_force = if now_seconds < opening.effective_at {
            opening.previous
        } else {
            opening.current
        };
        let in_force: VerificationPolicy = serde_json::from_value(in_force).ok()?;
        let policy = PolicyOpening {
            verifier: platform_verifier,
            selection,
            selected_code_id,
            code_hash,
            policy_sha256: policy_hash(&in_force).ok()?,
        };
        let at = |c: &Checkpoint| (c.block_id, c.transaction_id, c.event_index);
        admissions.sort_by_key(at);
        admissions.dedup();
        let mut appraiser = Self::new(&in_force, &m, csp_ids, now_seconds)?;
        appraiser.selected = Some(policy);
        appraiser.admissions = admissions;
        Some(appraiser)
    }

    /// `manifest` is the authorized DaughterManifest, `trust` the verifier policy in force of its
    /// platform and `csp_ids` the effective V2 CSP entry of its designated VLEK release, empty
    /// without one. `None` when the launch measurements are not the core's V10 object.
    fn new(
        trust: &VerificationPolicy,
        manifest: &DaughterManifest,
        csp_ids: Vec<String>,
        now_seconds: u64,
    ) -> Option<Self> {
        let (platform, measurements, vlek) = match &manifest.launch {
            Launch::Uki {
                measurements,
                vlek_miner_release,
                ..
            } => (Platform::Snp, measurements, vlek_miner_release.is_some()),
            Launch::Dstack { measurements, .. } => (Platform::Tdx, measurements, false),
        };
        if !vlek && !csp_ids.is_empty() {
            return None;
        }
        Some(Self {
            policy: daughter_policy(trust, platform, manifest.release_id, measurements).ok()?,
            platform,
            release: manifest.release_id,
            csp_ids,
            now_seconds,
            selected: None,
            admissions: Vec::new(),
        })
    }
}

impl Appraiser for DaughterAppraiser {
    /// The verification inputs are the core's one collateral object (`TEE_Market.md` V10).
    fn appraise(
        &self,
        evidence: &[u8],
        collateral: &[Vec<u8>],
        report_data: &[u8; 64],
    ) -> Option<Daughter> {
        let [collateral] = collateral else {
            return None;
        };
        let collateral: Collateral = serde_json::from_slice(collateral).ok()?;
        let verified = verify_daughter_attestation(
            evidence,
            &collateral,
            &self.policy,
            self.now_seconds,
            report_data,
        )
        .ok()?;
        if verified.platform != self.platform
            || verified.release_id != self.release
            || verified
                .csp_id
                .as_ref()
                .is_some_and(|csp| !self.csp_ids.contains(csp))
        {
            return None;
        }
        let hw_identity = match &verified.hw_identity {
            HardwareIdentity::Snp { chip_id, .. } => sha256(chip_id),
            HardwareIdentity::Tdx { ppid, .. } => sha256(ppid),
            HardwareIdentity::Nitro => return None,
        };
        Some(Daughter {
            release: verified.release_id,
            csp_id: verified.csp_id.map(String::into_bytes),
            hw_identity,
        })
    }

    fn view(&self, decision_block: &[u8; 32]) -> Option<AppraisalView> {
        Some(AppraisalView {
            decision_block: *decision_block,
            policies: vec![self.selected?],
            admissions: self.admissions.clone(),
        })
    }
}

/// The opening of `record` at `stage` is the authenticated daughter `release` under `placement`:
/// its REPORT_DATA is the daughter value of its own challenge and record; on a direct VLEK
/// placement the authenticated `CSP_ID` is exactly the placement's, and on the module route
/// (SNP/VCEK or TDX, GOSH Sandbox §3) the report names no VLEK. The module route's K3, R7 and V12
/// facts and the hardware match are checked by the caller with [`Lineage`].
pub fn appraised<T: Record>(
    appraiser: &dyn Appraiser,
    opening: &AttestationOpening<T>,
    stage: u8,
    release: &[u8; 32],
    placement: &Placement,
) -> Option<Daughter> {
    let expected = report_data(stage, &opening.challenge, &opening.record.sha256());
    let daughter = appraiser.appraise(&opening.evidence, &opening.collateral, &expected)?;
    (daughter.release == *release
        && match placement {
            Placement::Vlek { csp_id, .. } => daughter.csp_id.as_deref() == Some(&csp_id[..]),
            Placement::Module { .. } => daughter.csp_id.is_none(),
        })
    .then_some(daughter)
}

/// GOSH Sandbox §3 table, Interfaces §§2, 4.3: a module Boot is the one the signed TDA2 of the
/// authenticated delivery commits, with its machine digest, on hardware that matches `hw` of the
/// signed answer.
pub fn module_boot(boot: &Boot, lineage: &Lineage, daughter: &Daughter, hw: &[u8; 32]) -> bool {
    boot.sha256() == lineage.boot_sha256
        && boot.key == BootKey::MachineIdSha256(lineage.machine_id_sha256)
        && daughter.hw_identity == *hw
}

/// The `/v1/sandbox/attest` stage-0 request `{stage:"boot",challenge}`.
pub fn boot_request(challenge: &[u8; 32]) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = obj(&mut o);
    canon::hex(w.key("challenge"), challenge);
    canon::string(w.key("stage"), "boot");
    w.end();
    o
}

/// The exact `/v1/sandbox/attest` response, the complete canonical AttestationOpening
/// `{challenge,collateral,evidence,record}` of the requester's `challenge` (Extensions X12.2).
pub fn attest_response<T: Record>(
    bytes: &[u8],
    challenge: &[u8; 32],
) -> Option<AttestationOpening<T>> {
    let mut r = Reader::new(bytes).ok()?;
    let mut o = r.obj().ok()?;
    let echoed: [u8; 32] = o.key("challenge").ok()?.hex().ok()?;
    if echoed != *challenge {
        return None;
    }
    let collateral = o.key("collateral").ok()?.array(|r| r.hex_var()).ok()?;
    let evidence = o.key("evidence").ok()?.hex_var().ok()?;
    let record = T::decode(o.key("record").ok()?).ok()?;
    o.end().ok()?;
    r.finish().ok()?;
    Some(AttestationOpening {
        record,
        challenge: *challenge,
        evidence,
        collateral,
    })
}

/// What the requesting seller scopes its Boot challenge to (Interfaces §4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootScope {
    pub network: [u8; 32],
    /// The authenticated allocation of this daughter.
    pub placement: Placement,
    pub release: [u8; 32],
    /// The order's requested profile.
    pub profile: Profile,
    /// The Origin and the actual leaf SPKI digest of the connection the response came on.
    pub endpoint: Origin,
    pub spki_sha256: [u8; 32],
}

/// Interfaces §4.2, before assignment: the response to the seller's own fresh `challenge` on the
/// actual connection is an unassigned Boot of exactly the expected scope, appraised at stage 0:
/// a direct Boot with its assignment key, or on the module route, with `lineage` of the
/// authenticated module delivery, the Boot that its signed TDA2 commits on that answer's
/// hardware (GOSH Sandbox §3). The caller consumes the challenge on success; the opening is the
/// original `DeliveryEvidence.boot`.
pub fn check_boot(
    response: &[u8],
    challenge: &[u8; 32],
    scope: &BootScope,
    appraiser: &dyn Appraiser,
    lineage: Option<&Lineage>,
) -> Option<AttestationOpening<Boot>> {
    let opening = attest_response::<Boot>(response, challenge)?;
    let boot = &opening.record;
    let daughter = appraised(
        appraiser,
        &opening,
        STAGE_BOOT,
        &scope.release,
        &scope.placement,
    )?;
    let key = match (&scope.placement, lineage) {
        (Placement::Vlek { .. }, None) => matches!(boot.key, BootKey::AssignmentPubkey(_)),
        (Placement::Module { .. }, Some(l)) => {
            module_boot(boot, l, &daughter, &l.current_hw_identity)
        }
        _ => false,
    };
    (key && boot.network == scope.network
        && boot.placement == scope.placement
        && boot.daughter_release == scope.release
        && boot.profile == scope.profile
        && boot.endpoint == scope.endpoint
        && boot.tls_spki_sha256 == scope.spki_sha256)
        .then_some(opening)
}

#[cfg(test)]
#[path = "daughter_tests.rs"]
pub(crate) mod tests;
