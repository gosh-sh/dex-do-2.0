//! Interfaces §§3, 4.2-4.4, GOSH Sandbox §3, market K3/K4/V2/R2/R7/V12/W6: the daughter authority
//! and the module delivery lineage come only from proved events, with synthetic test-root
//! evidence only.

use super::*;
use crate::daughter::{check_boot, BootScope, DaughterAppraiser, Trust};
use crate::method_id;
use ed25519_dalek::SigningKey;
use sandbox_records::canon::{self, obj, Origin};
use sandbox_records::sbc3::{report_data, STAGE_BOOT};
use sandbox_records::{
    Artifacts, Boot, BootKey, DaughterManifest, Launch, Profile, ProfileEntry, Source,
};
// The synthetic reports are loaded once, by the daughter appraisal tests.
use crate::daughter::tests::synthetic;

#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;

const RELEASE: [u8; 32] = [0x71; 32];
const MINER: [u8; 32] = [0x33; 32];
const SPKI: [u8; 32] = [13; 32];
const CHALLENGE: [u8; 32] = [0x52; 32];
const NOW: u64 = synthetic::NOW;
const OPERATOR: [u8; 32] = [0x81; 32];

fn release() -> NetworkRelease {
    NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN],
        service_package: [3; 32],
        order_package: [4; 32],
        sponsor: [0; 64],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    }
}

fn k3() -> A64 {
    code_store(&release()).unwrap()
}

fn snp() -> A64 {
    verifier(&release(), "snp").unwrap()
}

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 20480,
    }
}

fn manifest(vlek: Option<[u8; 32]>) -> Vec<u8> {
    DaughterManifest {
        network_release_sha256: release().sha256(),
        release_id: RELEASE,
        launch: Launch::Uki {
            image_sha256: RELEASE,
            measurements: synthetic::measurements(RELEASE),
            vlek_miner_release: vlek,
        },
        service_binding: release().service_binding(),
        source: Source {
            snapshot_hash: [5; 32],
            build_inputs_sha256: [6; 32],
        },
        build_evidence_sha256: [7; 32],
        hosting_profiles: vec![sandbox_records::HostingProfile {
            provider_id: "vpsbg".into(),
            route: sandbox_records::Route::Module,
            platform: "snp".into(),
            launch: "uki".into(),
            adapter_release_id: [0x41; 32],
            artifact_release_ids: vec![RELEASE],
            api_manifest_sha256: [0x42; 32],
        }],
        profiles: vec![ProfileEntry {
            profile: profile(),
            artifacts: Artifacts {
                rootfs_sha256: [9; 32],
                runsc_sha256: [10; 32],
                enforcement_sha256: [11; 32],
            },
        }],
    }
    .to_canonical()
}

/// K4: a verifier executable whose `tee.policy.v1` record of `scope`, `effective_at` and
/// `critical` has the synthetic VLEK test policy as both rules, and its code hash.
fn policy_wasm(scope: &str, effective_at: u64, critical: bool) -> (Vec<u8>, [u8; 32]) {
    let rule = serde_json::to_value(synthetic::trust()).unwrap();
    fx::rules_wasm(scope, effective_at, critical, rule.clone(), rule)
}

/// K4: the pinned executable of the SNP verifier, with a non-critical `tee.policy.v1` record, and
/// its code hash.
fn pinned_wasm() -> (Vec<u8>, [u8; 32]) {
    policy_wasm("snp:*:*", 0, false)
}

/// The current selection of the SNP verifier that the pinned executable opens.
fn opened() -> fx::Proved {
    fx::code_selected(&snp(), &[0x5d; 32], &pinned_wasm().1)
}

fn vlek_trust() -> Trust {
    Trust {
        critical_at: 0,
        verifier_wasm: pinned_wasm().0,
    }
}

/// K3 admitted RELEASE with the digest of `m`, VLEK-capable under MINER with the synthetic CSP.
fn vlek_facts(m: &[u8]) -> Vec<fx::Proved> {
    let mut e = vec![fx::daughter_admitted(
        &k3(),
        &RELEASE,
        &sha256(m),
        "snp",
        Some(MINER),
    )];
    e.extend(fx::miner_release(&k3(), &MINER, &[synthetic::CSP_ID]));
    e
}

fn authorized(trust: &Trust, m: &[u8], k3: &[fx::Proved], policy: &[fx::Proved]) -> bool {
    DaughterAppraiser::authorized(trust, &release(), m, k3, policy, NOW).is_some()
}

fn origin() -> Origin {
    Origin::parse("https://203.0.113.7:8700").unwrap()
}

fn response(boot: &Boot, attestation: Vec<u8>, collateral: Vec<u8>) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = obj(&mut o);
    canon::hex(w.key("challenge"), &CHALLENGE);
    canon::array(w.key("collateral"), &[collateral], |o, c| canon::hex(o, c));
    canon::hex(w.key("evidence"), &attestation);
    boot.encode(w.key("record"));
    w.end();
    o
}

fn vlek_boot() -> (Boot, Vec<u8>) {
    let boot = Boot {
        network: release().network,
        placement: Placement::Vlek {
            hosting_profile_sha256: [0x9d; 32],
            csp_id: synthetic::CSP_ID.as_bytes().to_vec(),
            allocation_id: b"vm-1".to_vec(),
        },
        daughter_release: RELEASE,
        profile: profile(),
        tls_spki_sha256: SPKI,
        endpoint: origin(),
        key: BootKey::AssignmentPubkey(
            SigningKey::from_bytes(&[0x41; 32])
                .verifying_key()
                .to_bytes(),
        ),
    };
    let data = report_data(STAGE_BOOT, &CHALLENGE, &boot.sha256());
    let r = response(
        &boot,
        synthetic::attestation(&data),
        synthetic::collateral(),
    );
    (boot, r)
}

fn scope(placement: &Placement) -> BootScope {
    BootScope {
        network: release().network,
        placement: placement.clone(),
        release: RELEASE,
        profile: profile(),
        endpoint: origin(),
        spki_sha256: SPKI,
    }
}

#[test]
fn a_daughter_release_is_authorized_only_by_its_proved_k3_admission() {
    let m = manifest(Some(MINER));
    let t = vlek_trust();
    let facts = vlek_facts(&m);
    let a = DaughterAppraiser::authorized(&t, &release(), &m, &facts, &[opened()], NOW).unwrap();
    let (boot, r) = vlek_boot();
    assert!(check_boot(&r, &CHALLENGE, &scope(&boot.placement), &a, None).is_some());
    // No admission, or an admission of another digest, platform or VLEK designation.
    assert!(!authorized(&t, &m, &facts[1..], &[opened()]));
    for admitted in [
        fx::daughter_admitted(&k3(), &RELEASE, &[0; 32], "snp", Some(MINER)),
        fx::daughter_admitted(&k3(), &RELEASE, &sha256(&m), "tdx", Some(MINER)),
        fx::daughter_admitted(&k3(), &RELEASE, &sha256(&m), "snp", None),
        fx::daughter_admitted(&k3(), &RELEASE, &sha256(&m), "snp", Some([0x34; 32])),
        // Emitted by another contract than the release's K3.
        fx::daughter_admitted(&snp(), &RELEASE, &sha256(&m), "snp", Some(MINER)),
    ] {
        let mut e = facts[1..].to_vec();
        e.insert(0, admitted);
        assert!(!authorized(&t, &m, &e, &[opened()]));
    }
    // A manifest of another NetworkRelease or ServiceBinding, admitted with its own digest.
    let mut other = DaughterManifest::from_canonical(&m).unwrap();
    other.network_release_sha256 = [0x99; 32];
    let other = other.to_canonical();
    assert!(!authorized(&t, &other, &vlek_facts(&other), &[opened()]));
    let mut other = DaughterManifest::from_canonical(&m).unwrap();
    other.service_binding.service_package = [0x98; 32];
    let other = other.to_canonical();
    assert!(!authorized(&t, &other, &vlek_facts(&other), &[opened()]));
    // K3 admits a release id once: a second admission is no reading of K3.
    let mut e = facts.clone();
    e.push(e[0].clone());
    assert!(!authorized(&t, &m, &e, &[opened()]));
    // Retirement applies from the latest scheduled `retire_at`.
    let mut e = facts.clone();
    e.push(fx::daughter_retiring(&k3(), &RELEASE, NOW));
    assert!(!authorized(&t, &m, &e, &[opened()]));
    e.push(fx::daughter_retiring(&k3(), &RELEASE, NOW + 1));
    assert!(authorized(&t, &m, &e, &[opened()]));
}

#[test]
fn the_csp_entry_is_the_effective_v2_entry_of_the_designated_miner_release() {
    let m = manifest(Some(MINER));
    let t = vlek_trust();
    let (boot, r) = vlek_boot();
    let admitted = fx::daughter_admitted(&k3(), &RELEASE, &sha256(&m), "snp", Some(MINER));
    // The latest `add` naming the miner release replaces its entry.
    let mut e = vec![admitted.clone()];
    e.extend(fx::miner_release(&k3(), &MINER, &[synthetic::CSP_ID]));
    e.extend(fx::miner_release(&k3(), &MINER, &["other-csp"]));
    let a = DaughterAppraiser::authorized(&t, &release(), &m, &e, &[opened()], NOW).unwrap();
    assert!(check_boot(&r, &CHALLENGE, &scope(&boot.placement), &a, None).is_none());
    // Not admitted, or retired at `now`.
    let added = fx::miner_release(&k3(), &MINER, &[synthetic::CSP_ID]);
    assert!(!authorized(
        &t,
        &m,
        &[admitted.clone(), added[0].clone()],
        &[opened()]
    ));
    let mut e = vlek_facts(&m);
    e.push(fx::miner_retiring(&k3(), &MINER, NOW));
    assert!(!authorized(&t, &m, &e, &[opened()]));
    // An `add` that names the miner release on TDX, or its admission on another platform.
    let mut e = vlek_facts(&m);
    use tee_market_api::Encode as _;
    let raw = tee_market_api::codec::body_bytes(&e[1].1.body).unwrap();
    let mut add = tee_market_api::AddArgs::from_bytes(raw).unwrap();
    add.miner_releases[0].platform = platform::TDX;
    e[1].1.body = add.to_body();
    assert!(!authorized(&t, &m, &e, &[opened()]));
    let mut e = vlek_facts(&m);
    e[2].0 = with_field(&e[2].0, "platform", &hex::encode("tdx"));
    assert!(!authorized(&t, &m, &e, &[opened()]));
}

/// The proved event `event` with the field `name` set to `value`.
fn with_field(event: &Event, name: &str, value: &str) -> Event {
    let mut event = event.clone();
    let field = event.fields.iter_mut().find(|f| f.name == name).unwrap();
    field.value = Some(value.to_owned());
    event
}

/// The proved fact `fact` whose inbound G12 JSON body has `key` set to `value`, or removed for
/// `Value::Null`.
fn with_body(fact: &fx::Proved, key: &str, value: Value) -> fx::Proved {
    let mut fact = fact.clone();
    let mut body: Value = serde_json::from_slice(&fact.1.body[4..]).unwrap();
    if value.is_null() {
        body.as_object_mut().unwrap().remove(key);
    } else {
        body[key] = value;
    }
    fact.1.body = fx::abi(&body);
    fact
}

/// Interfaces §4.3 and GOSH Sandbox §3: each fact of the module lineage that differs from the
/// original R2 input, K3 certification, W6 machine or mode 0 TDA2 refuses the lineage.
#[test]
fn every_module_lineage_mismatch_is_refused() {
    let d = delivery();
    let (r7, k3e, w6) = d.delivered([0x95; 32]);
    assert!(lineage_of(&d, &r7, &k3e, &w6).is_some());
    let other = [0x99; 64];
    let split = |a: &[u8; 64]| -> ([u8; 32], [u8; 32]) {
        (a[..32].try_into().unwrap(), a[32..].try_into().unwrap())
    };
    // R2: a second R2 for the order, another sender, destination or method, an event provider,
    // release or wallet other than the placement's, an ordering key of another wallet.
    let mut r2: Vec<fx::Proved> = Vec::new();
    r2.push(r7[0].clone());
    r2.last_mut().unwrap().1.source = Some(split(&other));
    r2.push(r7[0].clone());
    r2.last_mut().unwrap().1.destination = split(&other);
    r2.push(r7[0].clone());
    r2.last_mut().unwrap().1.method_id = method_id("miner.order.transfer");
    for (name, value) in [
        ("provider", "9".to_owned()),
        ("release_id", hex::encode([0x72; 32])),
        ("wallet", hex::encode(other)),
    ] {
        r2.push((with_field(&r7[0].0, name, &value), r7[0].1.clone()));
    }
    r2.push(with_body(
        &r7[0],
        "ordering_pubkey",
        hex::encode([0x45; 32]).into(),
    ));
    // I:34, X3: a placement profile other than the one frozen in the R2 DaughterOrder.
    r2.push(with_body(
        &r7[0],
        "hosting_profile_sha256",
        hex::encode([0x9e; 32]).into(),
    ));
    for fact in r2 {
        assert!(
            lineage_of(&d, &[fact.clone(), r7[1].clone()], &k3e, &w6).is_none(),
            "{fact:?}"
        );
    }
    assert!(lineage_of(
        &d,
        &[r7[0].clone(), r7[0].clone(), r7[1].clone()],
        &k3e,
        &w6
    )
    .is_none());
    // K3 certification: destination, method, member count and each notified member.
    let mut cert: Vec<fx::Proved> = Vec::new();
    cert.push(k3e[0].clone());
    cert.last_mut().unwrap().1.destination = split(&other);
    cert.push(k3e[0].clone());
    cert.last_mut().unwrap().1.method_id = method_id("miner.order.transfer");
    cert.push(with_body(&k3e[0], "extra", 1.into()));
    for (key, value) in [
        ("order_contract", hex::encode(other).into()),
        ("order", (d.order + 1).into()),
        ("wallet", hex::encode(other).into()),
        ("provider", 9.into()),
        ("release_id", hex::encode([0x72; 32]).into()),
        ("delivery_answer_sha256", hex::encode([0x73; 32]).into()),
        ("module_release_id", hex::encode([0x74; 32]).into()),
    ] {
        cert.push(with_body(&k3e[0], key, value));
    }
    for fact in cert {
        assert!(
            lineage_of(&d, &r7, std::slice::from_ref(&fact), &w6).is_none(),
            "{fact:?}"
        );
    }
    // W6 machine: a deploy, another destination or method, an `hw_identity` or `nitro_epoch`
    // other than the event's, a signature the module key does not verify, a signer that is not
    // the TDA2's module key.
    let mut machines: Vec<fx::Proved> = Vec::new();
    machines.push(w6[0].clone());
    machines.last_mut().unwrap().1.deploy = true;
    machines.push(w6[0].clone());
    machines.last_mut().unwrap().1.destination = split(&other);
    machines.push(w6[0].clone());
    machines.last_mut().unwrap().1.method_id = method_id("deploy.order.failure");
    machines.push(with_body(
        &w6[0],
        "hw_identity",
        hex::encode([0x75; 32]).into(),
    ));
    machines.push(with_body(&w6[0], "nitro_epoch", 1.into()));
    machines.push(with_body(
        &w6[0],
        "answer_sig",
        hex::encode([0x76; 64]).into(),
    ));
    let impostor = SigningKey::from_bytes(&[0x77; 32]);
    let body: Value = serde_json::from_slice(&w6[0].1.body[4..]).unwrap();
    let answer = hex::decode(body["answer"].as_str().unwrap()).unwrap();
    let mut forged = with_body(
        &w6[0],
        "module_pubkey",
        hex::encode(impostor.verifying_key().to_bytes()).into(),
    );
    forged = with_body(
        &forged,
        "answer_sig",
        hex::encode(ed25519_dalek::Signer::sign(&impostor, &sha256(&answer)).to_bytes()).into(),
    );
    machines.push(forged);
    for fact in machines {
        assert!(
            lineage_of(&d, &r7, &k3e, std::slice::from_ref(&fact)).is_none(),
            "{fact:?}"
        );
    }
    // Mode 0 TDA2: mode, wallet, order, provider, release, generation, a nonzero original and a
    // zero Boot, each signed by the real module key and recorded and certified as delivered.
    const HEAD: usize = 4 + 32 + 32 + 64 + 8 + 4;
    let good = d.tda2(0, [0; 32], [0x95; 32]);
    let mut answers: Vec<Vec<u8>> = vec![
        d.tda2(1, [0; 32], [0x95; 32]),
        d.tda2(0, [0x78; 32], [0x95; 32]),
        d.tda2(0, [0; 32], [0; 32]),
    ];
    for (at, len) in [
        (68, 64),
        (132, 8),
        (HEAD + 64, 2),
        (HEAD + 66, 32),
        (HEAD + 98, 8),
    ] {
        let mut a = good.clone();
        a[at + len - 1] ^= 1;
        answers.push(a);
    }
    for answer in answers {
        let digest = sha256(&answer);
        let lie = (
            vec![d.ordered(), d.recorded(&digest)],
            vec![d.certified(&digest)],
            vec![d.machine(&answer, &d.hw_identity, 13)],
        );
        assert!(
            lineage_of(&d, &lie.0, &lie.1, &lie.2).is_none(),
            "{answer:?}"
        );
    }
}

/// K4, P17, GOSH Sandbox S3: the policy of the platform verifier's current selection, opened with
/// the pinned executable, decides: its critical change newer than the pinned policy and in effect
/// withholds appraisal; a non-critical change or one not yet in effect does not.
#[test]
fn a_critical_policy_change_newer_than_the_pinned_policy_withholds_appraisal() {
    let m = manifest(Some(MINER));
    let facts = vlek_facts(&m);
    let trust = |(wasm, _): &(Vec<u8>, [u8; 32]), critical_at| Trust {
        critical_at,
        verifier_wasm: wasm.clone(),
    };
    let current =
        |(_, code_hash): &(Vec<u8>, [u8; 32])| [fx::code_selected(&snp(), &[0x5d; 32], code_hash)];
    let change = policy_wasm("snp:Genoa:*", NOW - 10, true);
    assert!(!authorized(
        &trust(&change, NOW - 20),
        &m,
        &facts,
        &current(&change)
    ));
    assert!(authorized(
        &trust(&change, NOW - 10),
        &m,
        &facts,
        &current(&change)
    ));
    for ignored in [
        policy_wasm("snp:*:*", NOW - 10, false),
        policy_wasm("snp:*:*", NOW + 1, true),
    ] {
        assert!(authorized(
            &trust(&ignored, 0),
            &m,
            &facts,
            &current(&ignored)
        ));
    }
}

/// K4, GOSH Sandbox S3, Extensions X12: the appraisal applies the V4 policy in force of the
/// current selection's opening, its `previous` rule before `effective_at` and its `current` rule
/// from then on, and its view names that rule's policy_hash; an opening whose rule in force is not
/// a V4 policy withholds appraisal.
#[test]
fn the_appraisal_applies_the_opened_policy_in_force() {
    use crate::daughter::Appraiser;
    let m = manifest(Some(MINER));
    let facts = vlek_facts(&m);
    let admits = synthetic::trust();
    let mut refuses = admits.clone();
    refuses.snp.platforms[0].ark_sha256 = [0; 32];
    let rule = |p: &tee_miner_verifier::VerificationPolicy| serde_json::to_value(p).unwrap();
    let (boot, r) = vlek_boot();
    let s = scope(&boot.placement);
    for (effective_at, previous, current, applied) in [
        (NOW + 1, &admits, &refuses, &admits),
        (NOW + 1, &refuses, &admits, &refuses),
        (NOW, &refuses, &admits, &admits),
        (NOW, &admits, &refuses, &refuses),
    ] {
        let (verifier_wasm, code_hash) = fx::rules_wasm(
            "snp:*:*",
            effective_at,
            false,
            rule(previous),
            rule(current),
        );
        let t = Trust {
            critical_at: 0,
            verifier_wasm,
        };
        let selected = [fx::code_selected(&snp(), &[0x5d; 32], &code_hash)];
        let a = DaughterAppraiser::authorized(&t, &release(), &m, &facts, &selected, NOW).unwrap();
        assert_eq!(
            check_boot(&r, &CHALLENGE, &s, &a, None).is_some(),
            std::ptr::eq(applied, &admits),
            "effective_at {effective_at}"
        );
        let view = a.view(&[1; 32]).unwrap();
        assert_eq!(
            view.policies[0].policy_sha256,
            tee_miner_verifier::policy_hash(applied).unwrap()
        );
    }
    let (verifier_wasm, code_hash) = fx::policy_wasm("snp:*:*", 0, false);
    let t = Trust {
        critical_at: 0,
        verifier_wasm,
    };
    let selected = [fx::code_selected(&snp(), &[0x5d; 32], &code_hash)];
    assert!(!authorized(&t, &m, &facts, &selected));
}

/// K4, GOSH Sandbox S3 (approved D2): the seller client opens the current selection of the
/// platform verifier with its pinned executable. No current selection, a current selection of
/// another code, one by another contract, or an opening of another platform refuses the appraisal
/// fail-closed; historical `tee.policy` rows of other selections decide nothing.
#[test]
fn an_unopenable_current_selection_refuses_the_appraisal() {
    let m = manifest(Some(MINER));
    let facts = vlek_facts(&m);
    let t = vlek_trust();
    let current = opened();
    assert!(authorized(&t, &m, &facts, std::slice::from_ref(&current)));
    let later = fx::code_selected(&snp(), &[0x6d; 32], &[0x6e; 32]);
    let tdx = fx::policy_wasm("tdx:*:*", 0, false);
    let tdx_trust = Trust {
        verifier_wasm: tdx.0,
        ..vlek_trust()
    };
    assert!(!authorized(&t, &m, &facts, &[]));
    assert!(!authorized(&t, &m, &facts, &[current, later]));
    assert!(!authorized(
        &t,
        &m,
        &facts,
        &[fx::code_selected(&k3(), &[0x5d; 32], &pinned_wasm().1)]
    ));
    assert!(!authorized(
        &tdx_trust,
        &m,
        &facts,
        &[fx::code_selected(&snp(), &[0x5d; 32], &tdx.1)]
    ));
    let rows = [
        fx::policy(&snp(), "snp:*:*", NOW - 10, true),
        fx::policy(&snp(), "snp:Genoa:*", NOW - 5, true),
        opened(),
    ];
    assert!(authorized(&t, &m, &facts, &rows));
}

fn delivery() -> fx::ModuleDelivery {
    let r = release();
    let (network, vector) = (&r.network, &r.market_package_vector);
    let ordering = SigningKey::from_bytes(&[0x91; 32]);
    let ordering_wallet =
        sbc3::wallet(network, vector, &ordering.verifying_key().to_bytes()).unwrap();
    fx::ModuleDelivery {
        code_store: k3(),
        nitro: verifier(&r, "nitro").unwrap(),
        order_contract: sbc3::operator_order(network, vector, &OPERATOR).unwrap(),
        ordering,
        ordering_wallet,
        module: SigningKey::from_bytes(&[0x92; 32]),
        order: 7,
        provider: 2,
        release_id: RELEASE,
        module_release_id: [0x22; 32],
        generation: 3,
        lease: [0x93; 64],
        seller_pubkey: [0x61; 32],
        machine_id_sha256: [0x94; 32],
        hw_identity: synthetic::hw_identity(),
    }
}

fn seller_wallet(d: &fx::ModuleDelivery) -> A64 {
    release().seller_wallet(&d.seller_pubkey).unwrap()
}

fn placement(d: &fx::ModuleDelivery) -> Placement {
    Placement::Module {
        module_operator: OPERATOR,
        order: d.order,
        ordering_wallet: d.ordering_wallet,
        provider: d.provider,
        hosting_profile_sha256: fx::HOSTING_PROFILE,
    }
}

fn lineage_of(
    d: &fx::ModuleDelivery,
    r7: &[fx::Proved],
    k3: &[fx::Proved],
    w6: &[fx::Proved],
) -> Option<Lineage> {
    let chain = ModuleChain {
        code_store: k3,
        order_contract: r7,
        wallet: w6,
        nitro: &[],
    };
    module_lineage(
        &release(),
        &placement(d),
        &RELEASE,
        &d.lease,
        &seller_wallet(d),
        &chain,
    )
}

#[test]
fn the_module_lineage_is_read_from_k3_certification_r7_recording_and_w6() {
    let d = delivery();
    let (r7, k3e, w6) = d.delivered([0x95; 32]);
    let l = lineage_of(&d, &r7, &k3e, &w6).unwrap();
    assert_eq!(l.recording, checkpoint(&r7[1].0, &r7[1].1).unwrap());
    assert_eq!(l.certification, checkpoint(&k3e[0].0, &k3e[0].1).unwrap());
    assert_eq!(l.machine, checkpoint(&w6[0].0, &w6[0].1).unwrap());
    // Interfaces §2 Checkpoint: the canonical native block-log index the proof found, not the
    // per-execution `seq`.
    assert_ne!(r7[1].1.event_index, r7[1].0.seq);
    for at in [l.recording, l.certification, l.machine] {
        assert_eq!(at.event_index, r7[1].1.event_index);
    }
    assert_eq!(l.boot_sha256, [0x95; 32]);
    assert_eq!(l.machine_id_sha256, d.machine_id_sha256);
    assert_eq!(l.ordering_pubkey, d.ordering.verifying_key().to_bytes());
    assert_eq!(l.hw_identity, d.hw_identity);
    // Each of the original R2, the R7 recording, the K3 certification and W6 is required.
    assert!(lineage_of(&d, &r7[1..], &k3e, &w6).is_none());
    assert!(lineage_of(&d, &r7[..1], &k3e, &w6).is_none());
    assert!(lineage_of(&d, &r7, &[], &w6).is_none());
    assert!(lineage_of(&d, &r7, &k3e, &[]).is_none());
    // The R2 for another lease or another seller.
    let other = fx::ModuleDelivery {
        lease: [0x96; 64],
        ..delivery()
    };
    assert!(lineage_of(&d, &[other.ordered(), r7[1].clone()], &k3e, &w6).is_none());
    let other = fx::ModuleDelivery {
        seller_pubkey: [0x62; 32],
        ..delivery()
    };
    assert!(lineage_of(&d, &[other.ordered(), r7[1].clone()], &k3e, &w6).is_none());
    // A certification whose notification names another generation, or not from Nitro.
    let mut cert = k3e[0].clone();
    let other = fx::ModuleDelivery {
        generation: 4,
        ..delivery()
    };
    cert.1 = other.certified(&l.answer_sha256).1;
    assert!(lineage_of(&d, &r7, &[cert], &w6).is_none());
    let mut cert = k3e[0].clone();
    cert.1.source = Some(([0; 32], [0; 32]));
    assert!(lineage_of(&d, &r7, &[cert], &w6).is_none());
    // A W6 machine not sent by Nitro, or of a TDA2 for another order contract.
    let mut machine = w6[0].clone();
    machine.1.source = Some(([0; 32], [0; 32]));
    assert!(lineage_of(&d, &r7, &k3e, &[machine]).is_none());
    let other = fx::ModuleDelivery {
        order_contract: [0x97; 64],
        ..delivery()
    };
    let answer = other.tda2(0, [0; 32], [0x95; 32]);
    let digest = sha256(&answer);
    let lie = (
        vec![d.ordered(), d.recorded(&digest)],
        vec![d.certified(&digest)],
        vec![d.machine(&answer, &d.hw_identity, 13)],
    );
    assert!(lineage_of(&d, &lie.0, &lie.1, &lie.2).is_none());
}

#[test]
fn a_module_recheck_names_the_original_delivery_and_the_new_boot() {
    let d = delivery();
    let (r7, k3e, mut w6) = d.delivered([0x95; 32]);
    let l = lineage_of(&d, &r7, &k3e, &w6).unwrap();
    let answer = d.tda2(1, l.answer_sha256, [0x98; 32]);
    let rechecked = d.rechecked(&sha256(&answer), 14);
    w6.push(d.machine(&answer, &[0x99; 32], 15));
    let l = lineage_of(&d, &r7, &k3e, &w6).unwrap();
    assert_eq!(l.current_hw_identity, [0x99; 32]);
    let at = checkpoint(&rechecked.0, &rechecked.1).unwrap();
    let chain = |nitro: &[fx::Proved]| -> Option<[u8; 32]> {
        let c = ModuleChain {
            code_store: &k3e,
            order_contract: &r7,
            wallet: &w6,
            nitro,
        };
        recheck(&release(), &placement(&d), &l, &at, &[0x98; 32], &c)
    };
    assert_eq!(chain(std::slice::from_ref(&rechecked)), Some([0x99; 32]));
    assert_eq!(chain(&[]), None);
    let other = d.rechecked(&[0; 32], 14);
    assert_eq!(chain(&[other]), None);
    let c = ModuleChain {
        code_store: &k3e,
        order_contract: &r7,
        wallet: &w6,
        nitro: std::slice::from_ref(&rechecked),
    };
    assert!(recheck(&release(), &placement(&d), &l, &at, &[0x95; 32], &c).is_none());
    // A recheck answer of another mode, original delivery, wallet, order, order contract or
    // provider, signed by the real module key and announced at the same checkpoint.
    const HEAD: usize = 4 + 32 + 32 + 64 + 8 + 4;
    let good = d.tda2(1, l.answer_sha256, [0x98; 32]);
    let mut answers = vec![
        d.tda2(2, l.answer_sha256, [0x98; 32]),
        d.tda2(1, [0x79; 32], [0x98; 32]),
    ];
    for (at, len) in [(68, 64), (132, 8), (HEAD, 64), (HEAD + 64, 2)] {
        let mut a = good.clone();
        a[at + len - 1] ^= 1;
        answers.push(a);
    }
    for answer in answers {
        let mut w6 = w6[..1].to_vec();
        w6.push(d.machine(&answer, &[0x99; 32], 15));
        let rechecked = d.rechecked(&sha256(&answer), 14);
        let c = ModuleChain {
            code_store: &k3e,
            order_contract: &r7,
            wallet: &w6,
            nitro: std::slice::from_ref(&rechecked),
        };
        assert!(
            recheck(&release(), &placement(&d), &l, &at, &[0x98; 32], &c).is_none(),
            "{answer:?}"
        );
    }
}

fn module_boot(d: &fx::ModuleDelivery, machine_id: [u8; 32]) -> (Boot, Vec<u8>) {
    let boot = Boot {
        network: release().network,
        placement: placement(d),
        daughter_release: RELEASE,
        profile: profile(),
        tls_spki_sha256: SPKI,
        endpoint: origin(),
        key: BootKey::MachineIdSha256(machine_id),
    };
    let data = report_data(STAGE_BOOT, &CHALLENGE, &boot.sha256());
    let r = response(
        &boot,
        synthetic::vcek_attestation(&data),
        synthetic::vcek_collateral(),
    );
    (boot, r)
}

#[test]
fn a_module_boot_is_the_one_its_signed_tda2_commits_on_the_w6_hardware() {
    let d = delivery();
    let m = manifest(None);
    let facts = vec![fx::daughter_admitted(
        &k3(),
        &RELEASE,
        &sha256(&m),
        "snp",
        None,
    )];
    let rule = serde_json::to_value(synthetic::vcek_trust()).unwrap();
    let (verifier_wasm, code_hash) = fx::rules_wasm("snp:*:*", 0, false, rule.clone(), rule);
    let t = Trust {
        critical_at: 0,
        verifier_wasm,
    };
    let selected = fx::code_selected(&snp(), &[0x5d; 32], &code_hash);
    let a = DaughterAppraiser::authorized(&t, &release(), &m, &facts, &[selected], NOW).unwrap();
    let (boot, r) = module_boot(&d, d.machine_id_sha256);
    let s = scope(&boot.placement);
    let (r7, k3e, w6) = d.delivered(boot.sha256());
    let l = lineage_of(&d, &r7, &k3e, &w6).unwrap();
    assert!(check_boot(&r, &CHALLENGE, &s, &a, Some(&l)).is_some());
    // The module route needs its lineage; a direct scope takes none.
    assert!(check_boot(&r, &CHALLENGE, &s, &a, None).is_none());
    let (vboot, _) = vlek_boot();
    assert!(check_boot(&r, &CHALLENGE, &scope(&vboot.placement), &a, Some(&l)).is_none());
    // Another machine digest, or a Boot the TDA2 does not commit.
    let (_, other) = module_boot(&d, [0x9a; 32]);
    assert!(check_boot(&other, &CHALLENGE, &s, &a, Some(&l)).is_none());
    let (r7, k3e, w6) = d.delivered([0x95; 32]);
    let l2 = lineage_of(&d, &r7, &k3e, &w6).unwrap();
    assert!(check_boot(&r, &CHALLENGE, &s, &a, Some(&l2)).is_none());
    // Other hardware than the ordering wallet's current W6 machine.
    let foreign = fx::ModuleDelivery {
        hw_identity: [0x9b; 32],
        ..delivery()
    };
    let (r7, k3e, w6) = foreign.delivered(boot.sha256());
    let l3 = lineage_of(&foreign, &r7, &k3e, &w6).unwrap();
    assert!(check_boot(&r, &CHALLENGE, &s, &a, Some(&l3)).is_none());
}

#[test]
fn a_purchase_names_the_latest_admitted_pair_the_next_order_and_the_current_entry() {
    let d = delivery();
    let oc = d.order_contract;
    let binding = sha256(&release().service_binding().to_canonical());
    let admitted_profile =
        |profile: [u8; 32], generation: u64, module: [u8; 32], binding: &[u8; 32]| {
            let e = fx::event(
                &oc,
                ORDER_ADMITTED,
                &[
                    fx::data("hosting_profile_sha256", &profile),
                    fx::num("module_generation", generation),
                    fx::data("module_release_id", &module),
                    fx::data("provider_name", b"vpsbg"),
                    fx::data("release_id", &RELEASE),
                    fx::data("service_binding_sha256", binding),
                ],
                20,
            );
            (
                e,
                fx::internal(&d.code_store, &oc, "miner.order.admit_daughter", vec![0; 4]),
            )
        };
    let admitted = |generation: u64, module: [u8; 32], binding: &[u8; 32]| {
        admitted_profile([0x9d; 32], generation, module, binding)
    };
    let hosting = |list: &str| {
        let e = fx::event(&oc, HOSTING, &[fx::data("hosting", list.as_bytes())], 21);
        (
            e,
            fx::internal(&oc, &oc, "miner.order.set_hosting", vec![0; 4]),
        )
    };
    // X3: a list with a daughter entry is announced by its digest and opened from the input.
    let profile = "9d".repeat(32);
    let v2_list =
        format!(r#"[{{"number":2,"name":"vpsbg","price":100,"profile_sha256":"{profile}"}}]"#);
    let hosting_v2 = |list: &str, digest: [u8; 32]| {
        let e = fx::event(
            &oc,
            "miner.order.hosting_v2",
            &[fx::data("hosting_sha256", &digest)],
            21,
        );
        let body = fx::abi(&serde_json::json!({
            "hosting": serde_json::from_str::<Value>(list).unwrap()
        }));
        (e, fx::internal(&oc, &oc, "miner.order.set_hosting", body))
    };
    let placed = |order: u64| {
        let e = fx::event(
            &oc,
            DEPLOY_ORDER,
            &[
                fx::data("name", b"vpsbg"),
                fx::num("order", order),
                ("price".to_owned(), "u128", "100".to_owned()),
                fx::num("provider", 2),
                fx::data("release_id", &RELEASE),
                fx::data("wallet", &[0x10; 64]),
            ],
            22,
        );
        (
            e,
            fx::internal(&[0x10; 64], &oc, "miner.order.order", vec![0; 4]),
        )
    };
    let events = vec![
        hosting(r#"[{"number":1,"name":"aws","price":5}]"#),
        admitted(4, [0x24; 32], &binding),
        admitted(3, [0x23; 32], &binding),
        placed(1),
        placed(2),
        hosting_v2(&v2_list, sha256(v2_list.as_bytes())),
    ];
    let s = serving(&release(), &oc, &RELEASE, &events, NOW).unwrap();
    assert_eq!(
        (s.module_release_id, s.module_generation, s.next_order),
        ([0x24; 32], 4, 3)
    );
    let p = crate::sandbox::purchase(&s, OPERATOR, RELEASE, 2, [0x9c; 32]).unwrap();
    assert_eq!(
        (
            p.order,
            p.provider_name.as_str(),
            p.price,
            p.module_generation
        ),
        (3, "vpsbg", 100, 4)
    );
    assert_eq!(p.hosting_profile_sha256, [0x9d; 32]);
    assert!(crate::sandbox::purchase(&s, OPERATOR, RELEASE, 1, [0x9c; 32]).is_none());
    // A digest that the linked input does not open proves no list.
    let mut forged = events.clone();
    forged[5] = hosting_v2(&v2_list, [0; 32]);
    assert!(serving(&release(), &oc, &RELEASE, &forged, NOW).is_none());
    // An entry without a profile takes no daughter purchase.
    let mut plain = events.clone();
    plain[5] = hosting(r#"[{"number":2,"name":"vpsbg","price":100}]"#);
    let s = serving(&release(), &oc, &RELEASE, &plain, NOW).unwrap();
    assert!(crate::sandbox::purchase(&s, OPERATOR, RELEASE, 2, [0x9c; 32]).is_none());
    // Another installed binding, no admission, or a retirement in effect.
    let mut other = events.clone();
    other[2] = admitted(3, [0x23; 32], &[0; 32]);
    assert!(serving(&release(), &oc, &RELEASE, &other, NOW).is_none());
    assert!(serving(&release(), &oc, &RELEASE, &events[3..], NOW).is_none());
    let mut retired = events.clone();
    let e = fx::event(
        &oc,
        ORDER_RETIRING,
        &[fx::data("release_id", &RELEASE), fx::num("retire_at", NOW)],
        23,
    );
    retired.push((
        e,
        fx::internal(&k3(), &oc, "miner.order.retire_daughter", vec![0; 4]),
    ));
    assert!(serving(&release(), &oc, &RELEASE, &retired, NOW).is_none());
    // The last order number of the chain admits no next one: no unchecked `last + 1`.
    let mut exhausted = events.clone();
    exhausted.push(placed(u64::MAX));
    assert!(serving(&release(), &oc, &RELEASE, &exhausted, NOW).is_none());
    // R7/X3: the entry's profile admitted only at an earlier generation authorizes no purchase at
    // the current pair, which another profile's notice moved.
    let mut stale = events.clone();
    stale[1] = admitted_profile([0x9e; 32], 4, [0x24; 32], &binding);
    let s = serving(&release(), &oc, &RELEASE, &stale, NOW).unwrap();
    assert_eq!(s.module_generation, 4);
    assert!(crate::sandbox::purchase(&s, OPERATOR, RELEASE, 2, [0x9c; 32]).is_none());
}

/// Extensions X12: the appraiser's view at a decision block names the platform verifier's
/// latest proved `tee.code.selected` with the V4 policy_hash of its policy in force and the sorted
/// unique checkpoints of the K3 and V2 facts it was authorized by; without a proved selection
/// there is no appraiser. `view_holds` accepts exactly a view of proved facts.
#[test]
fn the_appraisal_view_names_the_proved_selection_and_admission_facts() {
    use crate::daughter::Appraiser;
    let m = manifest(Some(MINER));
    let t = Trust {
        critical_at: NOW,
        ..vlek_trust()
    };
    let facts = vlek_facts(&m);
    let critical = fx::policy(&snp(), "snp:collateral", NOW - 10, true);
    assert!(
        !authorized(&t, &m, &facts, std::slice::from_ref(&critical)),
        "no proved selection"
    );
    let old = fx::code_selected(&snp(), &[0x5a; 32], &[0x5b; 32]);
    let selected = opened();
    let verifier_events = [old, critical.clone(), selected.clone()];
    let a =
        DaughterAppraiser::authorized(&t, &release(), &m, &facts, &verifier_events, NOW).unwrap();
    let view = a.view(&[1; 32]).unwrap();
    assert_eq!(view.decision_block, [1; 32]);
    let at = |(e, i): &fx::Proved| checkpoint(e, i).unwrap();
    let [policy] = view.policies.as_slice() else {
        panic!("{view:?}")
    };
    assert_eq!(policy.verifier, snp());
    assert_eq!(policy.selection, at(&selected));
    assert_eq!(
        (policy.selected_code_id, policy.code_hash),
        ([0x5d; 32], pinned_wasm().1)
    );
    assert_eq!(
        policy.policy_sha256,
        tee_miner_verifier::policy_hash(&synthetic::trust()).unwrap()
    );
    let mut expected: Vec<Checkpoint> = facts.iter().map(at).collect();
    expected.sort_by_key(|c| (c.block_id, c.transaction_id, c.event_index));
    expected.dedup();
    assert_eq!(view.admissions, expected);
    // The view decodes as the canonical record (sorted, unique).
    assert_eq!(
        AppraisalView::from_canonical(&view.to_canonical()),
        Ok(view.clone())
    );
    let all: [&[fx::Proved]; 2] = [&facts, &verifier_events];
    assert!(view_holds(&view, &snp(), &verifier_events, &all));
    // Another verifier, an unproved selection or admission.
    assert!(!view_holds(&view, &k3(), &verifier_events, &all));
    assert!(!view_holds(&view, &snp(), &verifier_events[..2], &all));
    assert!(!view_holds(&view, &snp(), &verifier_events, &[&facts[1..]]));
    let mut other = view.clone();
    other.policies[0].code_hash = [0; 32];
    assert!(!view_holds(&other, &snp(), &verifier_events, &all));
}

/// Extensions X12: "Initial selection uses VM-generated avm.account.init and its linked deploy
/// input": a verifier that was never upgraded has no `tee.code.selected`, and its view names its
/// deploy's selection; a later `tee.code.selected` supersedes it. An Init of another account or
/// without its deploy input selects nothing.
#[test]
fn the_appraisal_view_names_the_initial_selection_of_a_verifier_never_upgraded() {
    use crate::daughter::Appraiser;
    let m = manifest(Some(MINER));
    let t = vlek_trust();
    let facts = vlek_facts(&m);
    let init = fx::account_init(&snp(), &[0x5d; 32], &pinned_wasm().1);
    let a =
        DaughterAppraiser::authorized(&t, &release(), &m, &facts, std::slice::from_ref(&init), NOW)
            .unwrap();
    let view = a.view(&[1; 32]).expect("the initial selection");
    let [policy] = view.policies.as_slice() else {
        panic!("{view:?}")
    };
    assert_eq!(policy.selection, checkpoint(&init.0, &init.1).unwrap());
    assert_eq!(
        (policy.selected_code_id, policy.code_hash),
        ([0x5d; 32], pinned_wasm().1)
    );
    let verifier_events = [init.clone()];
    let all: [&[fx::Proved]; 2] = [&facts, &verifier_events];
    assert!(view_holds(&view, &snp(), &verifier_events, &all));
    let upgraded = fx::code_selected(&snp(), &[0x6d; 32], &[0x6e; 32]);
    let later = [init.clone(), upgraded];
    assert_eq!(selection(&snp(), &later).unwrap().1, [0x6d; 32]);
    let other = fx::account_init(&k3(), &[0x5d; 32], &[0x5e; 32]);
    assert_eq!(selection(&snp(), &[other]), None);
    let mut no_deploy = init;
    no_deploy.1.deploy = false;
    assert_eq!(selection(&snp(), &[no_deploy]), None);
}

/// K4, Extensions X12, GOSH Sandbox S3 (approved D2): the current selection is the latest
/// selection row of the platform verifier in its complete read in chain order. A malformed latest
/// `tee.code.selected` or `avm.account.init` refuses; it is never skipped for an earlier selection
/// or the Init. Selection rows out of native order (transaction LT, then `seq`), a repeated row or
/// a row without its LT refuse. A well-formed latest selection is current; other rows of the
/// verifier and rows of other accounts decide nothing; without a selection row there is none.
#[test]
fn a_malformed_latest_selection_or_an_unordered_read_refuses_the_current_selection() {
    let m = manifest(Some(MINER));
    let facts = vlek_facts(&m);
    let t = vlek_trust();
    let init = fx::account_init(&snp(), &[0x5d; 32], &pinned_wasm().1);
    let current = opened();
    let later = fx::code_selected(&snp(), &[0x6d; 32], &pinned_wasm().1);
    let well_formed = [init.clone(), current.clone()];
    assert_eq!(selection(&snp(), &well_formed).unwrap().1, [0x5d; 32]);
    assert!(authorized(&t, &m, &facts, &well_formed));

    let mut uppercase = later.clone();
    uppercase.0.fields[0].value = Some(hex::encode_upper(pinned_wasm().1));
    let mut repeated_field = later.clone();
    repeated_field
        .0
        .fields
        .push(repeated_field.0.fields[0].clone());
    let mut no_topic = later.clone();
    no_topic.0.topics.clear();
    let mut short_id = later.clone();
    short_id.0.fields[1].value = Some(hex::encode([0x6d; 31]));
    for malformed in [uppercase, repeated_field, no_topic, short_id] {
        let rows = [init.clone(), current.clone(), malformed.clone()];
        assert_eq!(selection(&snp(), &rows), None, "{:?}", malformed.0);
        assert!(!authorized(&t, &m, &facts, &rows));
        let rows = [init.clone(), malformed];
        assert_eq!(selection(&snp(), &rows), None);
        assert!(!authorized(&t, &m, &facts, &rows));
    }
    let mut no_deploy = init.clone();
    no_deploy.1.deploy = false;
    assert_eq!(selection(&snp(), &[no_deploy]), None);

    let unordered = [
        vec![init.clone(), later.clone(), current.clone()],
        vec![current.clone(), init.clone()],
        vec![init.clone(), current.clone(), current.clone()],
    ];
    for rows in unordered {
        assert_eq!(selection(&snp(), &rows), None);
        assert!(!authorized(&t, &m, &facts, &rows));
    }
    let mut no_lt = current.clone();
    no_lt.0.lt = String::new();
    assert_eq!(selection(&snp(), &[init.clone(), no_lt]), None);

    let mut foreign = fx::code_selected(&k3(), &[0x7d; 32], &[0x7e; 32]);
    foreign.0.topics.clear();
    let policy = fx::policy(&snp(), "snp:*:*", 0, false);
    let rows = [init, current.clone(), policy, foreign];
    assert_eq!(
        selection(&snp(), &rows),
        Some((
            checkpoint(&current.0, &current.1).unwrap(),
            [0x5d; 32],
            pinned_wasm().1
        ))
    );
    assert!(authorized(&t, &m, &facts, &rows));
    assert_eq!(selection(&snp(), &[]), None);
}

/// Extensions X12: the parent names the newest proved recheck of the replacement Boot.
#[test]
fn the_parent_finds_the_newest_module_recheck_of_the_new_boot() {
    let d = delivery();
    let (r7, k3e, mut w6) = d.delivered([0x95; 32]);
    let l = lineage_of(&d, &r7, &k3e, &w6).unwrap();
    let older = d.tda2(1, l.answer_sha256, [0x98; 32]);
    let newer = d.tda2(1, l.answer_sha256, [0x97; 32]);
    w6.push(d.machine(&older, &[0x99; 32], 15));
    w6.push(d.machine(&newer, &[0x9a; 32], 16));
    let nitro = [
        d.rechecked(&sha256(&older), 14),
        d.rechecked(&sha256(&newer), 17),
        d.rechecked(&[0; 32], 18),
    ];
    let c = ModuleChain {
        code_store: &k3e,
        order_contract: &r7,
        wallet: &w6,
        nitro: &nitro,
    };
    let at = |i: usize| checkpoint(&nitro[i].0, &nitro[i].1).unwrap();
    let found = |boot: [u8; 32]| rechecked(&release(), &placement(&d), &l, &boot, &c);
    assert_eq!(found([0x98; 32]), Some((at(0), [0x99; 32])));
    assert_eq!(found([0x97; 32]), Some((at(1), [0x9a; 32])));
    assert_eq!(found([0x96; 32]), None);
}
