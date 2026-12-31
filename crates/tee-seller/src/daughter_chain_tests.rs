//! Interfaces §§3, 4.2-4.4, GOSH Sandbox §3, market K3/K4/V2/R2/R7/V12: the daughter authority
//! and the module delivery lineage come only from events, with synthetic test-root
//! evidence only.

use super::*;
use crate::avm_events::EventField;
use crate::daughter::{check_boot, Appraiser, BootScope, DaughterAppraiser, Trust};
use crate::method_id;
use crate::sandbox::Closed as SandboxClosed;
use ed25519_dalek::SigningKey;
use sandbox_records::canon::{self, obj, Origin};
use sandbox_records::sbc3::{report_data, STAGE_BOOT};
use sandbox_records::{
    Artifacts, Boot, BootKey, DaughterManifest, Launch, Profile, ProfileEntry, Source,
};
use serde_json::Value;
// The synthetic reports are loaded once, by the daughter appraisal tests.
use crate::daughter::tests::synthetic;

#[path = "daughter_chain_tests/decisions.rs"]
mod decisions;
#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
pub(crate) mod fx;

const RELEASE: [u8; 32] = [0x71; 32];
pub(crate) const MINER: [u8; 32] = [0x33; 32];
const SPKI: [u8; 32] = [13; 32];
const CHALLENGE: [u8; 32] = [0x52; 32];
const NOW: u64 = synthetic::NOW;
const OPERATOR: [u8; 32] = [0x81; 32];

pub(crate) fn release() -> NetworkRelease {
    NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN].into(),
        service_package: [3; 32],
        order_package: [4; 32],

        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    }
}

pub(crate) fn k3() -> A64 {
    code_store(&release()).unwrap()
}

pub(crate) fn snp() -> A64 {
    verifier(&release(), "snp").unwrap()
}

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 20480,
    }
}

pub(crate) fn manifest(vlek: Option<[u8; 32]>) -> Vec<u8> {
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
pub(crate) fn pinned_wasm() -> (Vec<u8>, [u8; 32]) {
    policy_wasm("snp:*:*", 0, false)
}

/// The current selection of the SNP verifier that the pinned executable opens.
fn opened() -> Event {
    fx::code_selected(&snp(), &[0x5d; 32], &pinned_wasm().1)
}

fn vlek_trust() -> Trust {
    Trust {
        critical_at: 0,
        verifier_wasm: pinned_wasm().0,
    }
}

/// K3 admitted RELEASE with the digest of `m`, VLEK-capable under MINER with the synthetic CSP.
pub(crate) fn vlek_facts(m: &[u8]) -> Vec<Event> {
    vec![
        fx::daughter_admitted(&k3(), &RELEASE, &sha256(m), "snp", Some(MINER)),
        fx::miner_release(&k3(), &MINER, &[synthetic::CSP_ID]),
    ]
}

fn authorized(trust: &Trust, m: &[u8], k3: &[Event], policy: &[Event]) -> bool {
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
        nonce: [0x6e; 32],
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
fn a_daughter_release_is_authorized_only_by_its_k3_admission() {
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

/// Security Protocol S3, S4: an authority ends at the earliest known K3 retirement of the
/// daughter release, of its designated miner release or of the parent's own miner release, by the
/// latest notice of each, and never after the end it was given.
#[test]
fn an_authority_ends_at_the_earliest_known_k3_retirement() {
    const PARENT: [u8; 32] = [0x35; 32];
    let m = manifest(Some(MINER));
    let t = vlek_trust();
    let until = |notices: &[Event]| {
        let facts = [vlek_facts(&m), notices.to_vec()].concat();
        let a = DaughterAppraiser::authorized(&t, &release(), &m, &facts, &[opened()], NOW);
        a.unwrap().authority_until(&PARENT, NOW + 100).unwrap()
    };
    let daughter = |at| fx::daughter_retiring(&k3(), &RELEASE, at);
    let miner = |id: &[u8; 32], at| fx::miner_retiring(&k3(), id, at);
    assert_eq!(until(&[]), NOW + 100);
    assert_eq!(until(&[daughter(NOW + 200)]), NOW + 100);
    assert_eq!(until(&[daughter(NOW + 10)]), NOW + 10);
    assert_eq!(until(&[miner(&MINER, NOW + 20)]), NOW + 20);
    assert_eq!(until(&[miner(&PARENT, NOW + 30)]), NOW + 30);
    assert_eq!(until(&[miner(&[0x36; 32], NOW + 30)]), NOW + 100);
    let all = [
        daughter(NOW + 10),
        miner(&PARENT, NOW + 30),
        daughter(NOW + 40),
        miner(&MINER, NOW + 50),
    ];
    assert_eq!(until(&all), NOW + 30);
}

#[test]
fn the_csp_entry_is_the_effective_v2_entry_of_the_designated_miner_release() {
    let m = manifest(Some(MINER));
    let t = vlek_trust();
    let (boot, r) = vlek_boot();
    let admitted = fx::daughter_admitted(&k3(), &RELEASE, &sha256(&m), "snp", Some(MINER));
    // The latest admission of the miner release replaces its entry.
    let e = [
        admitted.clone(),
        fx::miner_release(&k3(), &MINER, &[synthetic::CSP_ID]),
        fx::miner_release(&k3(), &MINER, &["other-csp"]),
    ];
    let a = DaughterAppraiser::authorized(&t, &release(), &m, &e, &[opened()], NOW).unwrap();
    assert!(check_boot(&r, &CHALLENGE, &scope(&boot.placement), &a, None).is_none());
    // Not admitted, or retired at `now`.
    assert!(!authorized(
        &t,
        &m,
        std::slice::from_ref(&admitted),
        &[opened()]
    ));
    let mut e = vlek_facts(&m);
    e.push(fx::miner_retiring(&k3(), &MINER, NOW));
    assert!(!authorized(&t, &m, &e, &[opened()]));
    // An admission on another platform, or a body without a part, of another release or with other
    // measurements than those that the event names.
    let mut e = vlek_facts(&m);
    e[1] = fx::with_field(&e[1], "platform", &hex::encode("tdx"));
    assert!(!authorized(&t, &m, &e, &[opened()]));
    let mut e = vlek_facts(&m);
    e[1].parts.clear();
    assert!(!authorized(&t, &m, &e, &[opened()]));
    let mut e = vlek_facts(&m);
    e[1].parts = fx::miner_release(&k3(), &[0x35; 32], &[synthetic::CSP_ID]).parts;
    assert!(!authorized(&t, &m, &e, &[opened()]));
    let mut e = vlek_facts(&m);
    e[1] = fx::with_field(&e[1], "measurements_sha256", &hex::encode([0x23; 32]));
    assert!(!authorized(&t, &m, &e, &[opened()]));
}

/// The JSON object `text` with its first member moved behind the others.
fn first_member_last(text: &str) -> String {
    let (first, rest) = text[1..].split_once(',').unwrap();
    format!("{{{},{first}}}", rest.strip_suffix('}').unwrap())
}

/// The parts of a K3 daughter admission.
const BODY: &str = "tee.daughter_release.body";

/// Extensions X3, X14: a nested record of `add_daughter` opens from every text that K3 admits,
/// and from none that K3 refuses.
#[test]
fn the_published_openings_accept_the_texts_that_k3_admits() {
    let r = release();
    let m = String::from_utf8(manifest(None)).unwrap();
    let n = String::from_utf8(r.to_canonical()).unwrap();
    let digest = sha256(m.as_bytes());
    let open = |content: String| {
        let mut admitted = fx::daughter_admitted(&k3(), &RELEASE, &digest, "snp", None);
        fx::numbered(&mut admitted, BODY, content.as_bytes(), &[]);
        published_openings(&r.network, &r.market_package_vector, &RELEASE, &[admitted])
    };
    let body = |digest: [u8; 32], m: &str, n: &str| {
        format!(
            r#"{{"manifest":{m},"manifest_sha256":"{}","network_release":{n},"platform":"snp","release_id":"{}"}}"#,
            hex::encode(digest),
            hex::encode(RELEASE)
        )
    };
    let expected = Some((
        DaughterManifest::from_canonical(m.as_bytes()).unwrap(),
        release(),
    ));
    let spaced = |text: &str| text.replacen('{', "{ ", 1);
    let escaped = |text: &str| text.replacen("\"network", "\"\\u006eetwork", 1);
    for text in [&spaced as &dyn Fn(&str) -> String, &escaped] {
        assert!(text(&m) != m && text(&n) != n);
        for (m, n) in [
            (text(&m), n.clone()),
            (m.clone(), text(&n)),
            (text(&m), text(&n)),
        ] {
            assert_eq!(open(body(digest, &m, &n)), expected, "{m} {n}");
        }
    }
    // Members out of their order (M G12), a repeated, unknown or missing member, a changed value,
    // a number for a string.
    let repeated =
        |text: &str| format!("{{{},{}", text[1..].split_once(',').unwrap().0, &text[1..]);
    let unknown = |text: &str| text.replacen('{', r#"{"a":"1","#, 1);
    let missing = |text: &str| format!("{{{}", text.split_once(',').unwrap().1);
    let changed = |text: &str| text.replacen(&hex::encode([3; 32]), &hex::encode([8; 32]), 1);
    let number = |text: &str| text.replacen(&format!("\"{}\"", hex::encode([3; 32])), "3", 1);
    for text in [
        &first_member_last as &dyn Fn(&str) -> String,
        &repeated,
        &unknown,
        &missing,
        &changed,
        &number,
    ] {
        assert!(text(&m) != m && text(&n) != n);
        assert_eq!(open(body(digest, &text(&m), &n)), None, "{}", text(&m));
        assert_eq!(open(body(digest, &m, &text(&n))), None, "{}", text(&n));
    }
    // Another digest, and the same rules for the body itself.
    assert_eq!(open(body([8; 32], &m, &n)), None);
    let good = body(digest, &m, &n);
    let last = |member: &str| format!("{},{member}}}", good.strip_suffix('}').unwrap());
    let release_id = format!(r#""release_id":"{}""#, hex::encode(RELEASE));
    assert_eq!(open(last(&release_id)), None);
    assert_eq!(open(last(r#""vlek_miner_release":null"#)), None);
    assert_eq!(open(unknown(&good)), None);
    assert_eq!(open(good), expected);
}

/// Extensions X14: the records open only from the parts of K3's own admission, and only the ones that
/// this admission names and that belong to this market.
#[test]
fn the_published_openings_need_the_parts_and_the_records_that_k3_admitted() {
    let r = release();
    let call = |m: &[u8], n: &NetworkRelease| {
        let text = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        serde_json::to_vec(&serde_json::json!({
            "manifest": text(m),
            "manifest_sha256": hex::encode(sha256(m)),
            "network_release": text(&n.to_canonical()),
            "platform": "snp",
            "release_id": hex::encode(RELEASE),
        }))
        .unwrap()
    };
    let admitted = |store: &A64, m: &[u8], body: &[u8]| {
        let mut e = fx::daughter_admitted(store, &RELEASE, &sha256(m), "snp", None);
        fx::numbered(&mut e, BODY, body, &[]);
        e
    };
    let opens = |event: Event| {
        published_openings(&r.network, &r.market_package_vector, &RELEASE, &[event]).is_some()
    };
    let open = |m: &[u8], body: Vec<u8>| opens(admitted(&k3(), m, &body));
    let m = manifest(None);
    assert!(open(&m, call(&m, &r)));
    // Another contract, no parts, a missing part.
    assert!(!opens(admitted(&snp(), &m, &call(&m, &r))));
    let whole = admitted(&k3(), &m, &call(&m, &r));
    assert!(whole.parts.len() > 2);
    let mut bare = whole.clone();
    bare.parts.clear();
    assert!(!opens(bare));
    for missing in 0..whole.parts.len() {
        let mut cut = whole.clone();
        cut.parts.remove(missing);
        assert!(!opens(cut), "{missing}");
    }
    // A manifest that is not the admitted one, although the call names the admitted digest.
    let mut other = DaughterManifest::from_canonical(&m).unwrap();
    other.profiles[0].profile.disk_mib += 1024;
    let other = other.to_canonical();
    let mut swapped = call(&other, &r);
    let (from, to) = (hex::encode(sha256(&other)), hex::encode(sha256(&m)));
    let at = swapped
        .windows(64)
        .position(|w| w == from.as_bytes())
        .unwrap();
    swapped[at..at + 64].copy_from_slice(to.as_bytes());
    assert!(!open(&m, swapped));
    // The records of another market or network, consistent with each other.
    let mut market = release();
    market.market_package_vector = [8; sandbox_records::sbc3::VECTOR_LEN].into();
    let mut network = release();
    network.network = [8; 32];
    for foreign in [market, network] {
        let mut theirs = DaughterManifest::from_canonical(&m).unwrap();
        theirs.network_release_sha256 = foreign.sha256();
        theirs.service_binding = foreign.service_binding();
        let theirs = theirs.to_canonical();
        assert!(!open(&theirs, call(&theirs, &foreign)));
    }
    // Each binding of the manifest alone to another release than the one it is admitted with.
    type Change = fn(&mut DaughterManifest);
    let changes: [Change; 3] = [
        |m| m.network_release_sha256 = [8; 32],
        |m| m.service_binding.service_package = [8; 32],
        |m| m.service_binding.order_package = [8; 32],
    ];
    for change in changes {
        let mut unbound = DaughterManifest::from_canonical(&m).unwrap();
        change(&mut unbound);
        let unbound = unbound.to_canonical();
        assert!(!open(&unbound, call(&unbound, &r)));
    }
}

/// Interfaces §4.3 and GOSH Sandbox §3: each fact of the module lineage that differs from the
/// original R2 terms, K3 certification, accepted answer or mode 0 TDA2 refuses the lineage.
#[test]
fn every_module_lineage_mismatch_is_refused() {
    let d = delivery();
    let (r7, k3e, answers) = d.delivered([0x95; 32]);
    assert!(lineage_of(&d, &r7, &k3e, &answers).is_some());
    let other = [0x99; 64];
    let answer_sha256 = sha256(&d.tda2(0, [0; 32], [0x95; 32]));
    // R2: another source, an event provider, release, wallet or lease other than the placement's, an
    // ordering key of another wallet or a seller key of another one, and, I:34, X3, a placement
    // profile other than the one frozen in the R2 DaughterOrder.
    let mut r2 = vec![fx::ModuleDelivery {
        order_contract: other,
        ..delivery()
    }
    .ordered()];
    for (name, value) in [
        ("provider", "9".to_owned()),
        ("release_id", hex::encode([0x72; 32])),
        ("wallet", hex::encode(other)),
        ("ordering_wallet_id", hex::encode([0x45; 32])),
        ("seller_wallet_id", hex::encode([0x45; 32])),
        ("seller_generation", "0".into()),
        ("hosting_profile_sha256", hex::encode([0x9e; 32])),
    ] {
        r2.push(fx::with_field(&r7[0], name, &value));
    }
    let mut bare = r7[0].clone();
    bare.parts.clear();
    r2.push(bare);
    for fact in r2 {
        assert!(
            lineage_of(&d, &[fact.clone(), r7[1].clone()], &k3e, &answers).is_none(),
            "{fact:?}"
        );
    }
    assert!(lineage_of(
        &d,
        &[r7[0].clone(), r7[0].clone(), r7[1].clone()],
        &k3e,
        &answers
    )
    .is_none());
    // K3 certification: its source and each certified field.
    let mut cert = vec![fx::ModuleDelivery {
        code_store: other,
        ..delivery()
    }
    .certified(&answer_sha256)];
    let foreign = format!("{0}:{0}", hex::encode([0x99; 32]));
    for (name, value) in [
        ("order_contract", foreign),
        ("order", (d.order + 1).to_string()),
        ("answer_sha256", hex::encode([0x73; 32])),
        ("module_generation", "4".to_owned()),
        ("module_release_id", hex::encode([0x74; 32])),
        ("image_id_sha256", hex::encode([0x75; 32])),
        ("machine_id_sha256", hex::encode([0x76; 32])),
    ] {
        cert.push(fx::with_field(&k3e[0], name, &value));
    }
    for fact in cert {
        assert!(
            lineage_of(&d, &r7, std::slice::from_ref(&fact), &answers).is_none(),
            "{fact:?}"
        );
    }
    // The accepted answer: another source, the registration of another operator or module release; no
    // parts; a signature other than the module key's; an event digest other than the answer's.
    let good = d.tda2(0, [0; 32], [0x95; 32]);
    let mut bare = answers[0].clone();
    bare.parts.clear();
    let mut forged = answers[0].clone();
    let by = fx::ModuleDelivery {
        module: SigningKey::from_bytes(&[0x77; 32]),
        ..delivery()
    };
    forged.parts = by.answered(&good, 13).parts;
    let mut results = vec![
        fx::ModuleDelivery {
            nitro: other,
            ..delivery()
        }
        .answered(&good, 13),
        fx::with_field(&answers[0], "module_release_id", &hex::encode([0x74; 32])),
        bare,
        forged,
        fx::with_field(&answers[0], "answer_sha256", &hex::encode([0x78; 32])),
    ];
    // An accepted answer to another order, wallet or operator, or on another machine, and one
    // whose digest is not the recorded one.
    let vector = &release().market_package_vector;
    let operator = [0x82; 32];
    let order_contract = sbc3::operator_order(&release().network, vector, &operator).unwrap();
    for other in [
        fx::ModuleDelivery {
            order: 8,
            ..delivery()
        },
        fx::ModuleDelivery {
            ordering_wallet: other,
            ..delivery()
        },
        fx::ModuleDelivery {
            operator,
            ..delivery()
        },
        fx::ModuleDelivery {
            operator,
            order_contract,
            ..delivery()
        },
        fx::ModuleDelivery {
            machine_id_sha256: [0x9c; 32],
            ..delivery()
        },
    ] {
        let answer = other.tda2(0, [0; 32], [0x95; 32]);
        let digest = sha256(&answer);
        let r7 = [d.ordered(), d.recorded(&digest)];
        let result = other.answered(&answer, 13);
        assert!(lineage_of(&d, &r7, &[d.certified(&digest)], &[result]).is_none());
    }
    results.push(d.answered(&d.tda2(0, [0; 32], [0x94; 32]), 13));
    for fact in results {
        assert!(
            lineage_of(&d, &r7, &k3e, std::slice::from_ref(&fact)).is_none(),
            "{fact:?}"
        );
    }
    // Mode 0 TDA2: mode, wallet, order, provider, release, generation, a nonzero original and a
    // zero Boot, each signed by the real module key and recorded and certified as delivered.
    const HEAD: usize = 4 + 32 + 32 + 64 + 8 + 4;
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
            vec![d.answered(&answer, 13)],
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
    // The last one takes effect at the very time of the appraisal.
    for withheld in [&change, &policy_wasm("snp:Genoa:*", NOW, true)] {
        assert!(!authorized(
            &trust(withheld, NOW - 20),
            &m,
            &facts,
            &current(withheld)
        ));
    }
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

/// GOSH Sandbox Security Protocol §2: "never take another actor's verdict as evidence": a daughter's
/// answer that brings its own verdict is refused, with evidence that holds as with evidence that
/// does not.
#[test]
fn a_verdict_in_the_daughters_answer_replaces_no_evidence() {
    let m = manifest(Some(MINER));
    let facts = vlek_facts(&m);
    let t = vlek_trust();
    let a = DaughterAppraiser::authorized(&t, &release(), &m, &facts, &[opened()], NOW).unwrap();
    let (boot, good) = vlek_boot();
    let s = scope(&boot.placement);
    let holds = |r: &[u8]| check_boot(r, &CHALLENGE, &s, &a, None).is_some();
    let foreign = report_data(STAGE_BOOT, &[0x53; 32], &boot.sha256());
    let bad = response(
        &boot,
        synthetic::attestation(&foreign),
        synthetic::collateral(),
    );
    assert!(holds(&good) && !holds(&bad));
    for answer in [good, bad] {
        let mut told = answer;
        assert_eq!(told.pop(), Some(b'}'));
        told.extend(br#","verified":true}"#);
        assert!(!holds(&told));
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
        // X12: "apply native execution order and effective_at when facts share a block": also an
        // appraisal in the block of the selection itself has the rule in force at its time.
        let shared = hex::decode(&selected[0].block_id).unwrap();
        let view = a.view(&shared.try_into().unwrap()).unwrap();
        assert_eq!(
            (view.decision_block, view.policies[0].policy_sha256),
            (
                view.policies[0].selection.block_id,
                tee_miner_verifier::policy_hash(applied).unwrap()
            )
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
    let module = SigningKey::from_bytes(&[0x92; 32]);
    fx::ModuleDelivery {
        release: r,
        ordering_wallet_id: ordering.verifying_key().to_bytes(),
        operator: OPERATOR,
        code_store: k3(),
        nitro: verifier(&r, "nitro").unwrap(),
        order_contract: sbc3::operator_order(network, vector, &OPERATOR).unwrap(),
        ordering: ordering.clone(),
        ordering_wallet,
        module,
        order: 7,
        provider: 2,
        release_id: RELEASE,
        module_release_id: [0x22; 32],
        generation: 3,
        lease: [0x93; 64],
        seller_wallet_id: ordering.verifying_key().to_bytes(),
        machine_id_sha256: [0x94; 32],
        deployed_at: 1_000,
        hw_identity: synthetic::hw_identity(),
        nitro_epoch: 0,
    }
}

fn seller_wallet(d: &fx::ModuleDelivery) -> A64 {
    release().seller_wallet(&d.seller_wallet_id).unwrap()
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
    r7: &[Event],
    k3: &[Event],
    answers: &[Event],
) -> Option<Lineage> {
    let chain = ModuleChain {
        code_store: k3,
        order_contract: r7,
        nitro: answers,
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
fn the_module_lineage_is_read_from_k3_certification_r7_recording_and_the_accepted_answer() {
    let d = delivery();
    let (r7, k3e, answers) = d.delivered([0x95; 32]);
    let l = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    assert_eq!(l.recording, checkpoint(&r7[1]).unwrap());
    assert_eq!(l.certification, checkpoint(&k3e[0]).unwrap());
    assert_eq!(l.machine, checkpoint(&answers[0]).unwrap());
    // Interfaces §2 Checkpoint: the event's position in its transaction.
    for at in [l.recording, l.certification, l.machine] {
        assert_eq!(at.event_index, r7[1].seq);
    }
    assert_eq!(l.boot_sha256, [0x95; 32]);
    assert_eq!(l.machine_id_sha256, d.machine_id_sha256);
    assert_eq!(l.ordering_signer, d.ordering.verifying_key().to_bytes());
    assert_eq!(l.hw_identity, d.hw_identity);
    let mut relayed_r7 = r7.clone();
    let other = hex::encode([0xa9; 32]);
    relayed_r7[1] = fx::with_field(&r7[1], "submitting_release_id", &other);
    assert_eq!(lineage_of(&d, &relayed_r7, &k3e, &answers), Some(l.clone()));
    relayed_r7[1] = fx::with_field(&r7[1], "image_id_sha256", &other);
    assert!(lineage_of(&d, &relayed_r7, &k3e, &answers).is_none());
    // Each of the original R2, the R7 recording, the K3 certification and the accepted answer is required.
    assert!(lineage_of(&d, &r7[1..], &k3e, &answers).is_none());
    assert!(lineage_of(&d, &r7[..1], &k3e, &answers).is_none());
    assert!(lineage_of(&d, &r7, &[], &answers).is_none());
    assert!(lineage_of(&d, &r7, &k3e, &[]).is_none());
    // The R2 for another lease or another seller.
    let other = fx::ModuleDelivery {
        lease: [0x96; 64],
        ..delivery()
    };
    assert!(lineage_of(&d, &[other.ordered(), r7[1].clone()], &k3e, &answers).is_none());
    let other = fx::ModuleDelivery {
        seller_wallet_id: [0x62; 32],
        ..delivery()
    };
    assert!(lineage_of(&d, &[other.ordered(), r7[1].clone()], &k3e, &answers).is_none());
    // A certification of another generation.
    let other = fx::ModuleDelivery {
        generation: 4,
        ..delivery()
    };
    let cert = other.certified(&l.answer_sha256);
    assert!(lineage_of(&d, &r7, &[cert], &answers).is_none());
    // An accepted answer of a TDA2 for another order contract.
    let other = fx::ModuleDelivery {
        order_contract: [0x97; 64],
        ..delivery()
    };
    let answer = other.tda2(0, [0; 32], [0x95; 32]);
    let digest = sha256(&answer);
    let lie = (
        vec![d.ordered(), d.recorded(&digest)],
        vec![d.certified(&digest)],
        vec![d.answered(&answer, 13)],
    );
    assert!(lineage_of(&d, &lie.0, &lie.1, &lie.2).is_none());
}

#[test]
fn a_module_recheck_names_the_original_delivery_and_the_new_boot() {
    let d = delivery();
    let (r7, k3e, mut answers) = d.delivered([0x95; 32]);
    let l = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    // A recheck of the delivery on the same machine after a platform replacement.
    let d = fx::ModuleDelivery {
        hw_identity: [0x99; 32],
        ..d
    };
    let answer = d.tda2(1, l.answer_sha256, [0x98; 32]);
    let rechecked = d.rechecked(&answer, 14);
    answers.push(rechecked.clone());
    let l = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    assert_eq!(l.hw_identity, delivery().hw_identity);
    assert_eq!(l.current_hw_identity, [0x99; 32]);
    // An equal or earlier signed time, another machine, operator, order or delivery changes
    // nothing.
    let deployed_at = d.deployed_at;
    let changed = |other: &dyn Fn(&mut fx::ModuleDelivery)| {
        let mut recheck = fx::ModuleDelivery {
            hw_identity: [0x9a; 32],
            deployed_at: deployed_at + 1,
            ..delivery()
        };
        other(&mut recheck);
        recheck
    };
    for (recheck, original) in [
        (changed(&|d| d.deployed_at -= 2), l.answer_sha256),
        (changed(&|d| d.deployed_at -= 1), l.answer_sha256),
        (
            changed(&|d| d.machine_id_sha256 = [0x9c; 32]),
            l.answer_sha256,
        ),
        (changed(&|d| d.operator = [0x82; 32]), l.answer_sha256),
        (changed(&|d| d.provider = 1), l.answer_sha256),
        (changed(&|d| d.order = 8), l.answer_sha256),
        (changed(&|_| ()), [0x79; 32]),
    ] {
        let mut rows = answers.clone();
        rows.push(recheck.rechecked(&recheck.tda2(1, original, [0x98; 32]), 15));
        let current = lineage_of(&d, &r7, &k3e, &rows).unwrap();
        assert_eq!(current.current_hw_identity, [0x99; 32]);
    }
    let later = changed(&|_| ());
    let mut rows = answers.clone();
    rows.push(later.rechecked(&later.tda2(1, l.answer_sha256, [0x98; 32]), 15));
    let current = lineage_of(&d, &r7, &k3e, &rows).unwrap();
    assert_eq!(current.current_hw_identity, [0x9a; 32]);
    let at = checkpoint(&rechecked).unwrap();
    let chain = |nitro: &[Event]| -> Option<[u8; 32]> {
        let c = ModuleChain {
            code_store: &k3e,
            order_contract: &r7,
            nitro,
        };
        recheck(&release(), &placement(&d), &l, &at, &[0x98; 32], &c)
    };
    assert_eq!(chain(std::slice::from_ref(&rechecked)), Some([0x99; 32]));
    assert_eq!(chain(&[]), None);
    let other = d.rechecked(&d.tda2(1, [0x79; 32], [0x98; 32]), 14);
    assert_eq!(chain(&[other]), None);
    let c = ModuleChain {
        code_store: &k3e,
        order_contract: &r7,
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
        let rechecked = d.rechecked(&answer, 14);
        let c = ModuleChain {
            code_store: &k3e,
            order_contract: &r7,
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
        nonce: [0x6e; 32],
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
fn a_module_boot_is_the_one_its_signed_tda2_commits_on_the_answered_hardware() {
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
    let (r7, k3e, answers) = d.delivered(boot.sha256());
    let l = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    assert!(check_boot(&r, &CHALLENGE, &s, &a, Some(&l)).is_some());
    // The module route needs its lineage; a direct scope takes none.
    assert!(check_boot(&r, &CHALLENGE, &s, &a, None).is_none());
    let (vboot, _) = vlek_boot();
    assert!(check_boot(&r, &CHALLENGE, &scope(&vboot.placement), &a, Some(&l)).is_none());
    // Another machine digest, or a Boot the TDA2 does not commit.
    let (_, other) = module_boot(&d, [0x9a; 32]);
    assert!(check_boot(&other, &CHALLENGE, &s, &a, Some(&l)).is_none());
    let (r7, k3e, answers) = d.delivered([0x95; 32]);
    let l2 = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    assert!(check_boot(&r, &CHALLENGE, &s, &a, Some(&l2)).is_none());
    // Other hardware than that of the accepted answer.
    let foreign = fx::ModuleDelivery {
        hw_identity: [0x9b; 32],
        ..delivery()
    };
    let (r7, k3e, answers) = foreign.delivered(boot.sha256());
    let l3 = lineage_of(&foreign, &r7, &k3e, &answers).unwrap();
    assert!(check_boot(&r, &CHALLENGE, &s, &a, Some(&l3)).is_none());
}

#[test]
fn a_purchase_names_the_latest_admitted_pair_the_next_order_and_the_current_entry() {
    let d = delivery();
    let oc = d.order_contract;
    let binding = sha256(&release().service_binding().to_canonical());
    let admitted_profile =
        |profile: [u8; 32], generation: u64, module: [u8; 32], binding: &[u8; 32]| {
            fx::event(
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
            )
        };
    let admitted = |generation: u64, module: [u8; 32], binding: &[u8; 32]| {
        admitted_profile([0x9d; 32], generation, module, binding)
    };
    let hosting = |list: &str| fx::event(&oc, HOSTING, &[fx::data("hosting", list.as_bytes())], 21);
    // X3: a list with a daughter entry is announced by its digest and opened from its parts.
    let profile = "9d".repeat(32);
    let v2_list =
        format!(r#"[{{"number":2,"name":"vpsbg","price":100,"profile_sha256":"{profile}"}}]"#);
    let hosting_v2 = |list: &str, digest: [u8; 32]| {
        let mut e = fx::event(
            &oc,
            "miner.order.hosting_v2",
            &[fx::data("hosting_sha256", &digest)],
            21,
        );
        fx::numbered(&mut e, "miner.order.hosting_list", list.as_bytes(), &[]);
        e
    };
    let placed = |order: u64| {
        fx::event(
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
    // A digest that the parts do not open proves no list.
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
    retired.push(e);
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
/// latest `tee.code.selected` with the V4 policy_hash of its policy in force and the sorted
/// unique checkpoints of the K3 and V2 facts it was authorized by; without a selection
/// there is no appraiser. `view_holds` accepts exactly a view of these facts.
#[test]
fn the_appraisal_view_names_the_selection_and_admission_facts() {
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
        "no selection"
    );
    let old = fx::code_selected(&snp(), &[0x5a; 32], &[0x5b; 32]);
    let selected = opened();
    let verifier_events = [old.clone(), critical.clone(), selected.clone()];
    let a =
        DaughterAppraiser::authorized(&t, &release(), &m, &facts, &verifier_events, NOW).unwrap();
    let view = a.view(&[1; 32]).unwrap();
    assert_eq!(view.decision_block, [1; 32]);
    let at = |e: &Event| checkpoint(e).unwrap();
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
    let all: [&[Event]; 2] = [&facts, &verifier_events];
    assert!(view_holds(&view, &snp(), &verifier_events, &all));
    // Another verifier, an unknown selection or admission.
    assert!(!view_holds(&view, &k3(), &verifier_events, &all));
    assert!(!view_holds(&view, &snp(), &verifier_events[..2], &all));
    assert!(!view_holds(&view, &snp(), &verifier_events, &[&facts[1..]]));
    let mut other = view.clone();
    other.policies[0].code_hash = [0; 32];
    assert!(!view_holds(&other, &snp(), &verifier_events, &all));
    // An appraisal under the earlier selection holds only with that selection's own success event.
    let mut historical = view;
    let policy = &mut historical.policies[0];
    policy.selection = at(&old);
    (policy.selected_code_id, policy.code_hash) = ([0x5a; 32], [0x5b; 32]);
    assert!(view_holds(&historical, &snp(), &verifier_events, &all));
    assert!(!view_holds(
        &historical,
        &snp(),
        &verifier_events[1..],
        &all
    ));
}

/// Extensions X12: "Initial selection uses VM-generated avm.account.init": a verifier that was never
/// upgraded has no `tee.code.selected`, and its view names its deploy's selection; a later `tee.code.selected` supersedes it. An Init of another account or
/// without its package selects nothing.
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
    assert_eq!(policy.selection, checkpoint(&init).unwrap());
    assert_eq!(
        (policy.selected_code_id, policy.code_hash),
        ([0x5d; 32], pinned_wasm().1)
    );
    let verifier_events = [init.clone()];
    let all: [&[Event]; 2] = [&facts, &verifier_events];
    assert!(view_holds(&view, &snp(), &verifier_events, &all));
    let upgraded = fx::code_selected(&snp(), &[0x6d; 32], &[0x6e; 32]);
    // X12: a historical appraisal under this selection holds by its Init also after the upgrade;
    // without that success evidence a historical `tee.policy` and the upgrade certify nothing.
    let notice = fx::policy(&snp(), "snp:*:*", NOW - 10, true);
    for (evidence, holds) in [
        (vec![init.clone(), upgraded.clone()], true),
        (vec![notice.clone(), upgraded.clone()], false),
        (vec![notice], false),
    ] {
        let all: [&[Event]; 2] = [&facts, &evidence];
        assert_eq!(view_holds(&view, &snp(), &evidence, &all), holds);
    }
    let later = [init.clone(), upgraded];
    assert_eq!(
        selection(&snp(), &later, &[0x6e; 32]).unwrap().1,
        [0x6d; 32]
    );
    let other = fx::account_init(&k3(), &[0x5d; 32], &pinned_wasm().1);
    assert_eq!(selection(&snp(), &[other], &pinned_wasm().1), None);
    let mut no_package = init;
    no_package.fields.remove(0);
    assert_eq!(selection(&snp(), &[no_package], &pinned_wasm().1), None);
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
    assert_eq!(
        selection(&snp(), &well_formed, &pinned_wasm().1).unwrap().1,
        [0x5d; 32]
    );
    assert!(authorized(&t, &m, &facts, &well_formed));

    let mut uppercase = later.clone();
    uppercase.fields[0].value = Some(hex::encode_upper(pinned_wasm().1));
    let mut repeated_field = later.clone();
    repeated_field.fields.push(repeated_field.fields[0].clone());
    let mut no_topic = later.clone();
    no_topic.topics.clear();
    let mut short_id = later.clone();
    short_id.fields[1].value = Some(hex::encode([0x6d; 31]));
    for malformed in [uppercase, repeated_field, no_topic, short_id] {
        let rows = [init.clone(), current.clone(), malformed.clone()];
        assert_eq!(
            selection(&snp(), &rows, &pinned_wasm().1),
            None,
            "{:?}",
            malformed
        );
        assert!(!authorized(&t, &m, &facts, &rows));
        let rows = [init.clone(), malformed];
        assert_eq!(selection(&snp(), &rows, &pinned_wasm().1), None);
        assert!(!authorized(&t, &m, &facts, &rows));
    }
    let mut no_package = init.clone();
    no_package.fields.remove(0);
    assert_eq!(selection(&snp(), &[no_package], &pinned_wasm().1), None);

    let unordered = [
        vec![init.clone(), later.clone(), current.clone()],
        vec![current.clone(), init.clone()],
        vec![init.clone(), current.clone(), current.clone()],
    ];
    for rows in unordered {
        assert_eq!(selection(&snp(), &rows, &pinned_wasm().1), None);
        assert!(!authorized(&t, &m, &facts, &rows));
    }
    let mut no_lt = current.clone();
    no_lt.lt = String::new();
    assert_eq!(
        selection(&snp(), &[init.clone(), no_lt], &pinned_wasm().1),
        None
    );

    let mut foreign = fx::code_selected(&k3(), &[0x7d; 32], &[0x7e; 32]);
    foreign.topics.clear();
    let policy = fx::policy(&snp(), "snp:*:*", 0, false);
    let rows = [init, current.clone(), policy, foreign];
    assert_eq!(
        selection(&snp(), &rows, &pinned_wasm().1),
        Some((checkpoint(&current).unwrap(), [0x5d; 32]))
    );
    assert!(authorized(&t, &m, &facts, &rows));
    assert_eq!(selection(&snp(), &[], &pinned_wasm().1), None);
}

/// Extensions X12: the parent names the newest recheck of the replacement Boot.
#[test]
fn the_parent_finds_the_newest_module_recheck_of_the_new_boot() {
    let d = delivery();
    let (r7, k3e, answers) = d.delivered([0x95; 32]);
    let l = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    let on = |hw_identity: [u8; 32]| fx::ModuleDelivery {
        hw_identity,
        ..delivery()
    };
    let older_hw = on([0x99; 32]);
    let newer_hw = fx::ModuleDelivery {
        deployed_at: older_hw.deployed_at + 1,
        ..on([0x9a; 32])
    };
    let older = older_hw.tda2(1, l.answer_sha256, [0x98; 32]);
    let newer = newer_hw.tda2(1, l.answer_sha256, [0x97; 32]);
    let nitro = [
        older_hw.rechecked(&older, 14),
        newer_hw.rechecked(&newer, 17),
        d.rechecked(&d.tda2(1, [0x79; 32], [0x97; 32]), 18),
    ];
    let c = ModuleChain {
        code_store: &k3e,
        order_contract: &r7,
        nitro: &nitro,
    };
    let at = |i: usize| checkpoint(&nitro[i]).unwrap();
    let found = |boot: [u8; 32]| rechecked(&release(), &placement(&d), &l, &boot, &c);
    assert_eq!(found([0x98; 32]), Some((at(0), [0x99; 32])));
    assert_eq!(found([0x97; 32]), Some((at(1), [0x9a; 32])));
    assert_eq!(found([0x96; 32]), None);
}

/// GOSH Sandbox section 9: a recheck counts only with a signed `deployed_at` strictly later than the
/// delivery's, for the parent that finds it and for each verifier of its checkpoint.
#[test]
fn a_recheck_signed_no_later_than_the_delivery_is_refused() {
    let d = delivery();
    let (r7, k3e, answers) = d.delivered([0x95; 32]);
    let l = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    let boot = [0x98; 32];
    for (deployed_at, counts) in [(999, false), (1_000, false), (1_001, true)] {
        let signer = fx::ModuleDelivery {
            // The fixture signs a recheck one second after its `deployed_at`.
            deployed_at: deployed_at - 1,
            hw_identity: [0x99; 32],
            ..delivery()
        };
        let row = signer.rechecked(&signer.tda2(1, l.answer_sha256, boot), 14);
        let at = checkpoint(&row).unwrap();
        let c = ModuleChain {
            code_store: &k3e,
            order_contract: &r7,
            nitro: std::slice::from_ref(&row),
        };
        let (release, placement) = (release(), placement(&d));
        assert_eq!(
            recheck(&release, &placement, &l, &at, &boot, &c),
            counts.then_some([0x99; 32]),
            "{deployed_at}"
        );
        assert_eq!(
            rechecked(&release, &placement, &l, &boot, &c),
            counts.then_some((at, [0x99; 32])),
            "{deployed_at}"
        );
    }
}

#[test]
fn nitro_epoch_opens_native_history_and_retains_effective_critical_changes() {
    let release = release();
    let nitro = verifier(&release, "nitro").unwrap();
    let (initial, ih) = fx::policy_wasm("nitro:*:*", 0, false);
    let (critical, ch) = fx::policy_wasm("nitro:*:*", 100, true);
    let (routine, rh) = fx::policy_wasm("nitro:*:*", 200, false);
    let history = [
        fx::account_init(&nitro, &[1; 32], &ih),
        fx::code_selected(&nitro, &[2; 32], &ch),
        fx::code_selected(&nitro, &[3; 32], &rh),
    ];
    let openings = [initial.as_slice(), critical.as_slice(), routine.as_slice()];
    assert_eq!(nitro_epoch(&release, &history[..1], openings, 99), Some(0));
    assert_eq!(nitro_epoch(&release, &history[..2], openings, 99), Some(0));
    assert_eq!(
        nitro_epoch(&release, &history[..2], openings, 100),
        Some(100)
    );
    assert_eq!(nitro_epoch(&release, &history, openings, 201), Some(100));
    assert_eq!(
        nitro_epoch(
            &release,
            &history,
            [initial.as_slice(), routine.as_slice()],
            201
        ),
        None
    );
    assert_eq!(nitro_epoch(&release, &history[1..], openings, 201), None);
    assert_eq!(nitro_epoch(&release, &[], openings, 201), None);
    let mut malformed = history.clone();
    malformed[1].topics.clear();
    assert_eq!(nitro_epoch(&release, &malformed, openings, 201), None);
}

#[test]
fn fresh_recheck_requires_current_nitro_epoch_without_erasing_original_delivery() {
    let d = delivery();
    let (r7, k3, mut rows) = d.delivered([0x95; 32]);
    let original = lineage_of(&d, &r7, &k3, &rows).unwrap();
    assert_eq!(original.current_nitro_epoch, 0);
    let boot = [0x98; 32];
    let row = d.rechecked(&d.tda2(1, original.answer_sha256, boot), 14);
    let at = checkpoint(&row).unwrap();
    rows.push(row);
    let chain = ModuleChain {
        code_store: &k3,
        order_contract: &r7,
        nitro: &rows,
    };
    assert!(
        rechecked_at_epoch(&release(), &placement(&d), &original, &boot, &chain, 100).is_none()
    );
    assert!(recheck(&release(), &placement(&d), &original, &at, &boot, &chain).is_some());
    rows[1] = fx::with_field(&rows[1], "nitro_epoch", "100");
    let current = lineage_of(&d, &r7, &k3, &rows).unwrap();
    assert_eq!(current.current_nitro_epoch, 100);
    assert_eq!(current.answer_sha256, original.answer_sha256);
    assert_eq!(current.certification, original.certification);
    let chain = ModuleChain {
        code_store: &k3,
        order_contract: &r7,
        nitro: &rows,
    };
    assert_eq!(
        rechecked_at_epoch(&release(), &placement(&d), &current, &boot, &chain, 100),
        Some((at, d.hw_identity))
    );
}

#[test]
fn rechecks_advance_only_after_original_and_in_native_signed_time_order() {
    let d = delivery();
    let (r7, k3e, mut answers) = d.delivered([0x95; 32]);
    let original = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    let boot = [0x98; 32];
    let newer = fx::ModuleDelivery {
        hw_identity: [0x99; 32],
        deployed_at: d.deployed_at + 1,
        ..delivery()
    };
    let answer = newer.tda2(1, original.answer_sha256, boot);
    let mut premature = newer.rechecked(&answer, 14);
    premature.lt = (original.original_nitro_lt - 1).to_string();
    let equal = fx::ModuleDelivery {
        deployed_at: d.deployed_at - 1,
        ..delivery()
    };
    let equal = equal.rechecked(&equal.tda2(1, original.answer_sha256, boot), 15);
    let valid = newer.rechecked(&answer, 16);
    answers.extend([premature.clone(), equal.clone()]);
    let l = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    assert_eq!(l.current_answer, original.machine);
    let c = ModuleChain {
        code_store: &k3e,
        order_contract: &r7,
        nitro: &answers,
    };
    assert_eq!(rechecked(&release(), &placement(&d), &l, &boot, &c), None);
    for row in [&premature, &equal] {
        assert_eq!(
            recheck(
                &release(),
                &placement(&d),
                &l,
                &checkpoint(row).unwrap(),
                &boot,
                &c,
            ),
            None
        );
    }
    answers.insert(0, valid.clone());
    let l = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    assert_eq!(l.current_answer, checkpoint(&valid).unwrap());
    assert_eq!(l.current_hw_identity, [0x99; 32]);
    let c = ModuleChain {
        code_store: &k3e,
        order_contract: &r7,
        nitro: &answers,
    };
    assert_eq!(
        rechecked(&release(), &placement(&d), &l, &boot, &c),
        Some((l.current_answer, [0x99; 32]))
    );
    // The later event cannot replace the selected hardware with the same signed time.
    let mut equal_later = newer.rechecked(&answer, 17);
    equal_later.lt = "17".into();
    answers.push(equal_later);
    let same_time = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    assert_eq!(same_time.current_answer, l.current_answer);
}

/// K3, R7: the recording opens the exact certified delivery, also when a later module release
/// relays it (`relay: "record"`) as its submitter; another answer or machine is refused.
#[test]
fn a_relayed_recording_keeps_the_original_certification() {
    let d = delivery();
    let (r7, k3e, answers) = d.delivered([0x95; 32]);
    let original = lineage_of(&d, &r7, &k3e, &answers).unwrap();
    let recorded = |name: &str, value: [u8; 32]| {
        let mut rows = r7.clone();
        rows[1] = fx::with_field(&rows[1], name, &hex::encode(value));
        lineage_of(&d, &rows, &k3e, &answers)
    };
    assert_eq!(
        recorded("submitting_release_id", [0xf1; 32]),
        Some(original)
    );
    assert_eq!(recorded("machine_id_sha256", [0xf2; 32]), None);
    assert_eq!(recorded("delivery_answer_sha256", [0xf2; 32]), None);
    // An answer that K3 did not certify.
    let mut rows = r7.clone();
    rows[1] = d.recorded(&[0xf2; 32]);
    assert_eq!(lineage_of(&d, &rows, &k3e, &answers), None);
}

/// GOSH Sandbox Acceptance, placement: a delivery that agrees with itself in every fact, but whose
/// ordering wallet or order account is of another package vector, has no lineage in this release.
#[test]
fn a_delivery_of_another_source_package_has_no_lineage() {
    let r = release();
    let vector = sbc3::Vector::fresh(core::array::from_fn(|i| r.market_package_vector[i] ^ 1));
    let lineage = |d: &fx::ModuleDelivery| {
        let (r7, k3e, answers) = d.delivered([0x95; 32]);
        lineage_of(d, &r7, &k3e, &answers)
    };
    assert!(lineage(&delivery()).is_some());
    let mut d = delivery();
    let key = d.ordering.verifying_key().to_bytes();
    d.ordering_wallet = sbc3::wallet(&r.network, &vector, &key).unwrap();
    assert_ne!(d.ordering_wallet, delivery().ordering_wallet);
    assert!(lineage(&d).is_none());
    let mut d = delivery();
    d.order_contract = sbc3::operator_order(&r.network, &vector, &OPERATOR).unwrap();
    assert_ne!(d.order_contract, delivery().order_contract);
    assert!(lineage(&d).is_none());
}

/// SSSC-03, SSSC-04, SSSC-07: every decision of a history counts once and in its order. The same
/// history replays to the same view, also under later decisions about other releases; a history
/// without one of its decisions gives another view or none; a repeated read in which a known
/// decision is missing, altered or swapped with another does not extend the first one.
#[test]
fn every_decision_of_a_history_counts_once_and_in_its_order() {
    use crate::daughter::Appraiser;
    let m = manifest(Some(MINER));
    let t = vlek_trust();
    let view = |k3: &[Event]| {
        let a = DaughterAppraiser::authorized(&t, &release(), &m, k3, &[opened()], NOW)?;
        a.view(&[1; 32])
    };
    let mut history = vlek_facts(&m);
    history.push(fx::daughter_retiring(&k3(), &RELEASE, NOW + 1));
    let original = view(&history).unwrap();
    let mut later = history.clone();
    later.push(fx::daughter_admitted(
        &k3(),
        &[0x72; 32],
        &[0x73; 32],
        "snp",
        None,
    ));
    later.push(fx::daughter_retiring(&k3(), &[0x72; 32], NOW));
    assert_eq!(view(&later), Some(original.clone()));
    assert!(extends_known(&history, &later));

    for at in 0..history.len() {
        let mut dropped = history.clone();
        let decision = dropped.remove(at);
        let replayed = view(&dropped);
        assert_ne!(replayed, Some(original.clone()), "{}", decision.event_name);
        assert!(!view_holds(&original, &snp(), &[opened()], &[&dropped]));
        assert!(!extends_known(&history, &dropped));
        let mut altered = history.clone();
        altered[at].time += 1;
        assert!(!extends_known(&history, &altered));
        if at > 0 {
            let mut swapped = later.clone();
            swapped.swap(at - 1, at);
            assert!(!extends_known(&history, &swapped));
        }
    }
    // The newer selection decides new appraisals; the recorded one still holds in its history.
    let newer = fx::code_selected(&snp(), &[0x6d; 32], &[0x6e; 32]);
    let selections = [opened(), newer];
    assert!(!authorized(&t, &m, &history, &selections));
    assert!(view_holds(&original, &snp(), &selections, &[&later]));
}

/// Security Protocol S4, S8.2: the inference wallet of a Session is the K1 wallet of its stable ID
/// under the pinned release, with that wallet's own successful Init: the Init of another ID's
/// wallet, or of the same ID under another package vector, gives the parent nothing to deliver.
#[test]
fn the_buyer_wallet_init_is_of_the_stable_id_and_the_pinned_release() {
    let key = SigningKey::from_bytes(&[0x71; 32])
        .verifying_key()
        .to_bytes();
    let other_key = SigningKey::from_bytes(&[0x72; 32])
        .verifying_key()
        .to_bytes();
    let pinned = release();
    let mut other_release = release();
    let last = other_release.market_package_vector.len() - 1;
    other_release.market_package_vector =
        sandbox_records::sbc3::Vector::fresh(core::array::from_fn(|i| {
            other_release.market_package_vector[i] ^ u8::from(i == last)
        }));
    let init = |release: &NetworkRelease, key: &[u8; 32]| {
        let vector = &release.market_package_vector;
        let wallet = sbc3::wallet(&release.network, vector, key).unwrap();
        {
            let shared = sbc3::shared(&release.network, vector).unwrap();
            let mut init = fx::event(
                &wallet,
                ACCOUNT_INIT,
                &[
                    fx::data("salt", key),
                    fx::data("package", &shared.ids.packages.wallet),
                    fx::data("selected_code", &[5; 32]),
                    fx::data(
                        "init_data_hash",
                        &sandbox_records::crypto::blake3(&tee_market_api::k1::shared_init(&shared)),
                    ),
                ],
                7,
            );
            init.kind = "EXTERNAL".into();
            init
        }
    };
    let own = init(&pinned, &key);
    let expected = checkpoint(&own);
    assert!(expected.is_some());
    let foreign = [init(&pinned, &other_key), init(&other_release, &key)];
    for case in &foreign {
        assert_eq!(
            buyer_wallet_init(&pinned, &key, std::slice::from_ref(case)),
            None
        );
    }
    let [a, b] = foreign;
    assert_eq!(buyer_wallet_init(&pinned, &key, &[a, b, own]), expected);
}

/// X12: PolicyOpening={verifier:A64,selection:Checkpoint,selected_code_id:X32,code_hash:Hash,
/// policy_sha256:Hash}, as the canonical text in the view, written out here. "A later policy
/// announcement is not a code selection": with a later `tee.policy` of the verifier the view
/// still names the checkpoint of the selected code.
#[test]
fn the_policy_opening_has_its_exact_text_and_survives_a_later_policy_announcement() {
    use crate::daughter::Appraiser;
    let m = manifest(Some(MINER));
    let t = vlek_trust();
    let facts = vlek_facts(&m);
    let selected = opened();
    let announced = fx::policy(&snp(), "snp:collateral", NOW + 100, false);
    let at = |e: &Event| checkpoint(e).unwrap();
    assert_ne!(at(&announced), at(&selected));
    for events in [vec![selected.clone()], vec![selected.clone(), announced]] {
        let a = DaughterAppraiser::authorized(&t, &release(), &m, &facts, &events, NOW).unwrap();
        let view = a.view(&[1; 32]).unwrap();
        let place = at(&selected);
        let opening = format!(
            r#"{{"code_hash":"{}","policy_sha256":"{}","selected_code_id":"{}","selection":{{"block_id":"{}","event_index":"{}","transaction_id":"{}"}},"verifier":"{}"}}"#,
            hex::encode(pinned_wasm().1),
            hex::encode(tee_miner_verifier::policy_hash(&synthetic::trust()).unwrap()),
            "5d".repeat(32),
            hex::encode(place.block_id),
            place.event_index,
            hex::encode(place.transaction_id),
            hex::encode(snp()),
        );
        let text = String::from_utf8(view.to_canonical()).unwrap();
        assert!(
            text.contains(&format!(r#""policies":[{opening}]"#)),
            "{text}"
        );
    }
}
