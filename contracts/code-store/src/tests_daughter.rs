//! K3 module daughters (market C10.1, C11.4-C11.7; GOSH Sandbox Interfaces §§1-3).
use super::*;
use common::avm;
use common::testing::{self, envelope, ids, multisig, shared, Call, DAPP};
use sandbox_records::{
    Artifacts, DaughterManifest, HostingProfile, Launch, NetworkRelease, Profile, ProfileEntry,
    Record, Route, Source,
};
use tee_market_api::{Address, MinerRelease, Release};

mod published;

const NOW: u32 = 9_000;
const DAUGHTER: Hash = [0xd1; 32];
const OPERATOR: Hash = [0x0e; 32];

/// C11.6: the ServiceBinding digest of the admitted release's opening.
fn funded_call(to: AccountAddress, from: Caller, method: u64, body: Vec<u8>, time: u32) -> Call {
    let mut c = Call::new(to, from, method, body, time);
    c.balance = vec![(tee_market_api::SHELL_CURRENCY_ID, 1_000_000_000_000_000_000)];
    if method == crate::ORDER_DAUGHTER_DELIVERED {
        c.value = vec![(
            tee_market_api::SHELL_CURRENCY_ID,
            tee_market_api::CODE_STORE_DAUGHTER_FORWARD_FUNDING,
        )];
    }
    c
}

fn binding() -> Hash {
    sandbox_records::crypto::sha256(&network_release().service_binding().to_canonical())
}

fn me() -> Address {
    k1::code_store(&shared())
}

fn nitro() -> AccountAddress {
    avm(k1::verifier(&shared(), platform::NITRO).unwrap())
}

fn order_of(operator: &Hash) -> Address {
    k1::order_of(&shared(), operator)
}

fn fresh() -> Vec<u8> {
    testing::state(&testing::init::<CodeStore>(funded_call(
        avm(me()),
        Caller::Internal(multisig()),
        0xd3,
        envelope(
            ids().packages.code_store,
            DAPP,
            k1::CODE_STORE_SALT,
            &k1::shared_init(&shared()),
        ),
        NOW,
    )))
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn abi(json: &str) -> Vec<u8> {
    k1::abi_bytes(json.as_bytes())
}

fn publication(module: u8, miners: &[(u8, u8)]) -> AddArgs {
    AddArgs {
        snapshot_hash: [module; 32],
        module: Release {
            release_id: [module; 32],
            measurements: br#"{"pcr0":[]}"#.to_vec(),
        },
        miner_releases: miners
            .iter()
            .map(|&(p, id)| MinerRelease {
                platform: p,
                release: Release {
                    release_id: [id; 32],
                    measurements: b"{}".to_vec(),
                },
            })
            .collect(),
        csp_ids: br#"["cloud-a"]"#.to_vec(),
        adapter_digests: vec![[0xad; 32]],
    }
}

fn run(state: &[u8], from: AccountAddress, m: u64, body: Vec<u8>, time: u32) -> MessageOutput {
    let mut call = funded_call(avm(me()), Caller::Internal(from), m, body, time);
    if m == crate::ORDER_TRANSFER {
        call.value = vec![(
            tee_market_api::SHELL_CURRENCY_ID,
            tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING,
        )];
        call.balance = call.value.clone();
    }
    testing::call::<CodeStore>(state, call)
}

fn add(state: &[u8], a: &AddArgs) -> Vec<u8> {
    testing::state(&run(
        state,
        multisig(),
        method::CODE_STORE_ADD,
        a.to_body(),
        NOW,
    ))
}

fn serving(state: &[u8]) -> Option<(Hash, u64)> {
    read(state).ok().unwrap().serving
}

fn daughters(state: &[u8]) -> daughter::Daughters {
    read(state).ok().unwrap().daughters
}

/// The NetworkRelease opening of this store's own K1 context.
fn network_release() -> NetworkRelease {
    NetworkRelease {
        network: shared().gosh,
        market_package_vector: ids().to_bytes().try_into().unwrap(),
        service_package: [0x5e; 32],
        order_package: [0x0c; 32],
        order_selected_code_id: [0x5c; 32],
        order_code_hash: [0x5d; 32],
        order_descriptor_hash: [0x5f; 32],
    }
}

/// The module-route hosting profile of daughter release `id`.
fn module_profile(id: &Hash) -> HostingProfile {
    HostingProfile {
        provider_id: "vpsbg".into(),
        route: Route::Module,
        platform: "snp".into(),
        launch: "uki".into(),
        adapter_release_id: [0xad; 32],
        artifact_release_ids: vec![*id],
        api_manifest_sha256: [0xa1; 32],
    }
}

/// The direct VLEK hosting profile of daughter release `id` designating `miner`.
fn direct_profile(id: &Hash, miner: &Hash) -> HostingProfile {
    HostingProfile {
        provider_id: "direct".into(),
        route: Route::DirectVlek {
            csp_id: b"cloud-a".to_vec(),
            vlek_miner_release: *miner,
        },
        ..module_profile(id)
    }
}

/// The DaughterManifest of release `id`: SNP/UKI unless `platform` is `tdx`.
fn manifest(id: &Hash, platform: &str, vlek: Option<&Hash>) -> DaughterManifest {
    let launch = if platform == "tdx" {
        Launch::Dstack {
            compose_sha256: [0xc0; 32],
            measurements: vec![1],
        }
    } else {
        Launch::Uki {
            image_sha256: *id,
            measurements: vec![1],
            vlek_miner_release: vlek.copied(),
        }
    };
    let mut module = module_profile(id);
    if platform == "tdx" {
        // X14: a TDX release supports only TDX/dstack hosting profiles.
        module.platform = "tdx".into();
        module.launch = "dstack".into();
    }
    let mut hosting_profiles = vec![module];
    if let Some(miner) = vlek {
        hosting_profiles.push(direct_profile(id, miner));
    }
    hosting_profiles.sort_by_key(|p| p.sha256());
    DaughterManifest {
        network_release_sha256: network_release().sha256(),
        release_id: *id,
        launch,
        service_binding: network_release().service_binding(),
        source: Source {
            snapshot_hash: [0x51; 32],
            build_inputs_sha256: [0x52; 32],
        },
        build_evidence_sha256: [0x53; 32],
        profiles: vec![ProfileEntry {
            profile: Profile {
                vcpu: 1,
                ram_mib: 1,
                disk_mib: 1,
            },
            artifacts: Artifacts {
                rootfs_sha256: [1; 32],
                runsc_sha256: [2; 32],
                enforcement_sha256: [3; 32],
            },
        }],
        hosting_profiles,
    }
}

fn opening_body(
    id: &Hash,
    platform: &str,
    m: &DaughterManifest,
    r: &NetworkRelease,
    vlek: Option<&Hash>,
) -> Vec<u8> {
    let vlek = vlek.map_or(String::new(), |v| {
        format!(r#","vlek_miner_release":"{}""#, hexs(v))
    });
    abi(&format!(
        r#"{{"manifest":{2},"manifest_sha256":"{1}","network_release":{3},"platform":"{platform}","release_id":"{0}"{vlek}}}"#,
        hexs(id),
        hexs(&m.sha256()),
        String::from_utf8(m.to_canonical()).unwrap(),
        String::from_utf8(r.to_canonical()).unwrap()
    ))
}

fn add_daughter_body(id: &Hash, platform: &str, vlek: Option<&Hash>) -> Vec<u8> {
    let m = manifest(id, platform, vlek);
    opening_body(id, platform, &m, &network_release(), vlek)
}

fn allow_at(id: &Hash, operator: &Hash, binding: &Hash, module: u8, generation: u64) -> Vec<u8> {
    abi(&format!(
        r#"{{"hosting_profile_sha256":"{3}","module_generation":{generation},"module_release_id":"{4}","operator":"{1}","release_id":"{0}","service_binding_sha256":"{2}"}}"#,
        hexs(id),
        hexs(operator),
        hexs(binding),
        hexs(&module_profile(id).sha256()),
        hexs(&[module; 32])
    ))
}

/// The association of `operator` under the serving pair of `ready()`.
fn allow_body(id: &Hash, operator: &Hash, binding: &Hash) -> Vec<u8> {
    allow_at(id, operator, binding, 0x40, 1)
}

fn retire_body(id: &Hash, at: u64) -> Vec<u8> {
    abi(&format!(
        r#"{{"release_id":"{}","retire_at":{at}}}"#,
        hexs(id)
    ))
}

/// A store with one serving publication (module 0x40, SNP miner 0x51),
/// daughter `DAUGHTER` and `OPERATOR` allowed.
fn ready() -> Vec<u8> {
    let s = add(&fresh(), &publication(0x40, &[(platform::SNP, 0x51)]));
    let s = testing::state(&run(
        &s,
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        add_daughter_body(&DAUGHTER, "snp", None),
        NOW,
    ));
    testing::state(&run(
        &s,
        multisig(),
        crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
        allow_body(&DAUGHTER, &OPERATOR, &binding()),
        NOW,
    ))
}

#[derive(Clone)]
struct Fields {
    order_contract: Address,
    order: u64,
    wallet: [u8; 64],
    provider: u16,
    release_id: Hash,
    machine: Hash,
    image: Hash,
    answer: Hash,
    module: Hash,
    generation: u64,
    submitting: Hash,
}

fn fields() -> Fields {
    Fields {
        order_contract: order_of(&OPERATOR),
        order: 7,
        wallet: [0x77; 64],
        provider: 3,
        release_id: DAUGHTER,
        machine: [0x61; 32],
        image: [0x62; 32],
        answer: [0xa3; 32],
        module: [0x40; 32],
        generation: 1,
        submitting: [0x40; 32],
    }
}

fn forwarded(f: &Fields) -> String {
    format!(
        r#""delivery_answer_sha256":"{6}","image_id_sha256":"{5}","machine_id_sha256":"{4}","module_generation":{8},"module_release_id":"{7}","order":{0},"provider":{2},"release_id":"{3}","submitting_release_id":"{9}","wallet":"{1}""#,
        f.order,
        hexs(&f.wallet),
        f.provider,
        hexs(&f.release_id),
        hexs(&f.machine),
        hexs(&f.image),
        hexs(&f.answer),
        hexs(&f.module),
        f.generation,
        hexs(&f.submitting)
    )
}

fn delivered_body(f: &Fields, relay: Option<&str>) -> Vec<u8> {
    let mut value = common::json::parse(format!("{{{}}}", forwarded(f)).as_bytes()).unwrap();
    let common::json::Kind::Obj(fields) = &mut value.kind else {
        unreachable!("constructed object")
    };
    fields.push((
        b"order_contract".to_vec(),
        common::json::Value {
            kind: common::json::Kind::Str(hexs(&f.order_contract.0).into_bytes()),
        },
    ));
    if let Some(relay) = relay {
        fields.push((
            b"relay".to_vec(),
            common::json::Value {
                kind: common::json::Kind::Str(relay.as_bytes().to_vec()),
            },
        ));
    }
    abi(core::str::from_utf8(&value.canonical()).unwrap())
}

/// Interfaces §2: the canonical object of all notification members except
/// `submitting_release_id`, integers as decimal strings, keys sorted.
fn certified_digest(f: &Fields) -> Hash {
    let json = format!(
        r#"{{"delivery_answer_sha256":"{}","image_id_sha256":"{}","machine_id_sha256":"{}","module_generation":"{}","module_release_id":"{}","order":"{}","provider":"{}","release_id":"{}","wallet":"{}"}}"#,
        hexs(&f.answer),
        hexs(&f.image),
        hexs(&f.machine),
        f.generation,
        hexs(&f.module),
        f.order,
        f.provider,
        hexs(&f.release_id),
        hexs(&f.wallet)
    );
    common::crypto::sha256(json.as_bytes())
}

fn deliver(state: &[u8], f: &Fields, relay: Option<&str>, time: u32) -> MessageOutput {
    run(
        state,
        nitro(),
        crate::ORDER_DAUGHTER_DELIVERED,
        delivered_body(f, relay),
        time,
    )
}

fn callback(
    state: &[u8],
    from: AccountAddress,
    handler: u64,
    status_code: u32,
    body: Vec<u8>,
) -> MessageOutput {
    let mut c = funded_call(avm(me()), Caller::Internal(from), handler, body, NOW);
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: avm(me()),
        status_code,
    });
    testing::call::<CodeStore>(state, c)
}

fn receipt(f: &Fields) -> Vec<u8> {
    abi(&format!(
        r#"{{"delivery_answer_sha256":"{2}","module_generation":{1},"order":{0}}}"#,
        f.order,
        f.generation,
        hexs(&f.answer)
    ))
}

#[track_caller]
fn assert_refused(out: &MessageOutput, code: u32) {
    assert_eq!(out.status_code, code, "{out:?}");
    assert!(out.state_update.is_none());
    assert!(out.event_intents.is_empty());
    assert!(out.outbound_intents.is_empty());
    assert!(out.callback_intents.is_empty());
}

#[track_caller]
fn assert_no_effect(state: &[u8], out: &MessageOutput) {
    assert_eq!(testing::state(out), state);
    assert!(out.event_intents.is_empty());
    assert!(out.outbound_intents.is_empty());
}

fn names(out: &MessageOutput) -> Vec<&str> {
    out.event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect()
}

#[test]
fn the_serving_generation_counts_module_changes_in_publication_order() {
    let s = fresh();
    assert_eq!(serving(&s), None);
    let s = add(&s, &publication(0x40, &[]));
    assert_eq!(serving(&s), Some(([0x40; 32], 1)));
    // A reannouncement of the same image leaves the generation unchanged.
    let s = add(&s, &publication(0x40, &[(platform::TDX, 0x52)]));
    assert_eq!(serving(&s), Some(([0x40; 32], 1)));
    let s = add(&s, &publication(0x41, &[]));
    assert_eq!(serving(&s), Some(([0x41; 32], 2)));
    // Returning to an earlier image after an intervening release is a change.
    let s = add(&s, &publication(0x40, &[]));
    assert_eq!(serving(&s), Some(([0x40; 32], 3)));
}

#[test]
fn only_the_multisig_admits_a_daughter_release_once_in_its_own_class() {
    let s = add(
        &fresh(),
        &publication(0x40, &[(platform::SNP, 0x51), (platform::TDX, 0x52)]),
    );
    let call = |from, body| run(&s, from, crate::CODE_STORE_ADD_DAUGHTER, body, NOW);
    let good = add_daughter_body(&DAUGHTER, "snp", None);
    let manifest_sha256 = manifest(&DAUGHTER, "snp", None).sha256();
    assert_refused(&call(testing::at(7), good.clone()), status::UNAUTHORIZED);
    assert_refused(&call(nitro(), good.clone()), status::UNAUTHORIZED);
    let ok = call(multisig(), good.clone());
    assert_eq!(ok.event_intents[0].event_name, daughter::ADMITTED);
    assert_eq!(
        testing::joined_numbered(&ok.event_intents, "tee.daughter_release.body", "data"),
        &good[4..]
    );
    assert!(
        ok.outbound_intents.is_empty(),
        "no measurements go to a verifier"
    );
    let e = &ok.event_intents[0];
    assert_eq!(e.topics, [me().0.to_vec()]);
    assert_eq!(
        testing::fields(e),
        [
            ("manifest_sha256".into(), manifest_sha256.to_vec()),
            ("platform".into(), b"snp".to_vec()),
            ("release_id".into(), DAUGHTER.to_vec()),
        ]
    );
    let s1 = testing::state(&ok);
    let d = &daughters(&s1).releases[0];
    assert_eq!(
        (
            d.release_id,
            d.platform,
            d.manifest_sha256,
            d.vlek_miner_release,
            d.retire_at
        ),
        (DAUGHTER, platform::SNP, manifest_sha256, None, None)
    );
    let module = module_profile(&DAUGHTER);
    assert_eq!(
        d.profiles,
        [daughter::ProfileRow {
            profile_sha256: module.sha256(),
            provider_id: b"vpsbg".to_vec(),
            route: daughter::ROUTE_MODULE,
            platform: platform::SNP,
            launch: daughter::LAUNCH_UKI,
            adapter_release_id: [0xad; 32],
            direct: None,
        }]
    );
    // Immutable: the same id is never admitted again.
    assert_refused(
        &run(&s1, multisig(), crate::CODE_STORE_ADD_DAUGHTER, good, NOW),
        status::MALFORMED,
    );
    let upper = hexs(&DAUGHTER).to_uppercase();
    let bad = [
        add_daughter_body(&DAUGHTER, "nitro", None),
        add_daughter_body(&DAUGHTER, "SNP", None),
        // A module or miner release id belongs to its own class.
        add_daughter_body(&[0x40; 32], "snp", None),
        add_daughter_body(&[0x52; 32], "tdx", None),
        // VLEK only on SNP and only naming an admitted SNP miner release.
        add_daughter_body(&DAUGHTER, "tdx", Some(&[0x51; 32])),
        add_daughter_body(&DAUGHTER, "snp", Some(&[0x52; 32])),
        add_daughter_body(&DAUGHTER, "snp", Some(&[0x40; 32])),
        add_daughter_body(&DAUGHTER, "snp", Some(&[0x99; 32])),
        abi(&format!(
            r#"{{"manifest_sha256":"{0}","platform":"snp","release_id":"{upper}"}}"#,
            hexs(&manifest_sha256)
        )),
        abi(&format!(
            r#"{{"platform":"snp","release_id":"{0}"}}"#,
            hexs(&DAUGHTER)
        )),
        abi(&format!(
            r#"{{"extra":1,"manifest_sha256":"{1}","platform":"snp","release_id":"{0}"}}"#,
            hexs(&DAUGHTER),
            hexs(&manifest_sha256)
        )),
        abi(&format!(
            r#"{{"manifest_sha256":"{1}","platform":"snp","release_id":"{0}","vlek_miner_release":null}}"#,
            hexs(&DAUGHTER),
            hexs(&manifest_sha256)
        )),
        abi(&format!(
            r#"{{"manifest_sha256":"{1}","platform":"snp","release_id":"{0}"}}"#,
            hexs(&DAUGHTER[..31]),
            hexs(&manifest_sha256)
        )),
        add_daughter_body(&DAUGHTER, "snp", None)[..20].to_vec(),
    ];
    for body in bad {
        assert_refused(&call(multisig(), body), status::MALFORMED);
    }
    let vlek = call(
        multisig(),
        add_daughter_body(&DAUGHTER, "snp", Some(&[0x51; 32])),
    );
    assert_eq!(
        testing::fields(&vlek.event_intents[0])[3],
        ("vlek_miner_release".into(), vec![0x51; 32])
    );
    let d = &daughters(&testing::state(&vlek)).releases[0];
    assert_eq!(d.vlek_miner_release, Some([0x51; 32]));
    let direct = direct_profile(&DAUGHTER, &[0x51; 32]).sha256();
    let row = d
        .profiles
        .iter()
        .find(|r| r.profile_sha256 == direct)
        .unwrap();
    assert_eq!(
        (row.route, row.direct.clone()),
        (
            daughter::ROUTE_DIRECT_VLEK,
            Some((b"cloud-a".to_vec(), [0x51; 32]))
        )
    );
    // A publication never reuses a daughter release id.
    let mut again = publication(0x41, &[(platform::TDX, 0xd1)]);
    let refused = run(
        &s1,
        multisig(),
        method::CODE_STORE_ADD,
        again.to_body(),
        NOW,
    );
    assert_refused(&refused, status::MALFORMED);
    again.miner_releases.clear();
    again.module.release_id = DAUGHTER;
    let refused = run(
        &s1,
        multisig(),
        method::CODE_STORE_ADD,
        again.to_body(),
        NOW,
    );
    assert_refused(&refused, status::MALFORMED);
}

#[test]
fn a_daughter_admission_checks_its_exact_release_opening() {
    let s = add(&fresh(), &publication(0x40, &[(platform::SNP, 0x51)]));
    let call = |body| run(&s, multisig(), crate::CODE_STORE_ADD_DAUGHTER, body, NOW);
    let m = manifest(&DAUGHTER, "snp", None);
    let r = network_release();
    assert_eq!(
        call(opening_body(&DAUGHTER, "snp", &m, &r, None)).status_code,
        0
    );
    // A manifest digest the opening does not hash to.
    let digest = abi(&String::from_utf8(
        opening_body(&DAUGHTER, "snp", &m, &r, None)[4..].to_vec(),
    )
    .unwrap()
    .replacen(&hexs(&m.sha256()), &hexs(&[0x3a; 32]), 1));
    assert_refused(&call(digest), status::MALFORMED);
    let bad_release = |edit: &dyn Fn(&mut NetworkRelease)| {
        let mut r = network_release();
        edit(&mut r);
        let mut m = manifest(&DAUGHTER, "snp", None);
        m.network_release_sha256 = r.sha256();
        m.service_binding = r.service_binding();
        opening_body(&DAUGHTER, "snp", &m, &r, None)
    };
    let bad_manifest = |edit: &dyn Fn(&mut DaughterManifest)| {
        let mut m = manifest(&DAUGHTER, "snp", None);
        edit(&mut m);
        opening_body(&DAUGHTER, "snp", &m, &network_release(), None)
    };
    for body in [
        // The NetworkRelease of another network or vector.
        bad_release(&|r| r.network = [0x0d; 32]),
        bad_release(&|r| {
            let mut raw = r.market_package_vector.to_vec();
            raw[0] ^= 1;
            r.market_package_vector = sandbox_records::sbc3::Vector::parse(&raw).unwrap();
        }),
        // The manifest of another release, platform or NetworkRelease, or binding.
        bad_manifest(&|m| m.release_id = [0xd2; 32]),
        bad_manifest(&|m| {
            m.launch = Launch::Dstack {
                compose_sha256: [0xc0; 32],
                measurements: vec![1],
            }
        }),
        bad_manifest(&|m| m.network_release_sha256 = [0x0e; 32]),
        bad_manifest(&|m| m.service_binding.service_package = [0x0b; 32]),
        // A manifest naming a VLEK release that the call does not.
        bad_manifest(&|m| {
            m.launch = Launch::Uki {
                image_sha256: DAUGHTER,
                measurements: vec![1],
                vlek_miner_release: Some([0x51; 32]),
            };
            m.hosting_profiles = vec![module_profile(&DAUGHTER)];
        }),
        // Invalid hosting profile rows.
        bad_manifest(&|m| m.hosting_profiles.clear()),
        bad_manifest(&|m| m.hosting_profiles[0].artifact_release_ids = vec![[0x01; 32]]),
        bad_manifest(&|m| m.hosting_profiles[0].provider_id = "seventeen-bytes-x".into()),
        bad_manifest(&|m| {
            m.hosting_profiles
                .push(direct_profile(&DAUGHTER, &[0x51; 32]))
        }),
    ] {
        assert_refused(&call(body), status::MALFORMED);
    }
    // A missing or unknown opening field.
    let good =
        String::from_utf8(opening_body(&DAUGHTER, "snp", &m, &r, None)[4..].to_vec()).unwrap();
    let cut = good.find(r#","network_release":"#).unwrap();
    assert_refused(
        &call(abi(&format!("{}}}", &good[..cut]))),
        status::MALFORMED,
    );
    let spaced = good.replacen(r#""manifest":{"#, r#""manifest":{ "#, 1);
    assert_eq!(
        call(abi(&spaced)).status_code,
        0,
        "the nested record is read canonically"
    );
    let extra = good.replacen('{', r#"{"x":"1","#, 1);
    assert_refused(&call(abi(&extra)), status::MALFORMED);
}

#[test]
fn allowing_an_operator_freezes_its_binding_and_notifies_its_order_contract() {
    let s = testing::state(&run(
        &fresh(),
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        add_daughter_body(&DAUGHTER, "snp", None),
        NOW,
    ));
    let allow =
        |s: &[u8], from, body| run(s, from, crate::CODE_STORE_ALLOW_DAUGHTER_ORDER, body, NOW);
    let body = allow_body(&DAUGHTER, &OPERATOR, &binding());
    // No serving module release yet: no compatible initialization.
    assert_refused(&allow(&s, multisig(), body.clone()), status::NOT_READY);
    let s = add(&s, &publication(0x40, &[]));
    assert_refused(
        &allow(&s, testing::at(7), body.clone()),
        status::UNAUTHORIZED,
    );
    assert_refused(
        &allow(
            &s,
            multisig(),
            allow_body(&[0x99; 32], &OPERATOR, &binding()),
        ),
        status::MALFORMED,
    );
    let profile = module_profile(&DAUGHTER).sha256();
    let good = String::from_utf8(body[4..].to_vec()).unwrap();
    // Each field is exact: an unknown profile, a missing or an extra field.
    for (from, to) in [
        (hexs(&profile), hexs(&[0x9f; 32])),
        (r#","module_generation":1"#.into(), String::new()),
        (
            r#""module_generation":1"#.into(),
            r#""module_generation":1,"x":1"#.into(),
        ),
        (
            r#""hosting_profile_sha256""#.into(),
            r#""profile_sha256""#.into(),
        ),
    ] {
        assert_refused(
            &allow(&s, multisig(), abi(&good.replacen(&from, &to, 1))),
            status::MALFORMED,
        );
    }
    // A pair other than the current serving pair needs its own qualification.
    assert_refused(
        &allow(
            &s,
            multisig(),
            allow_at(&DAUGHTER, &OPERATOR, &binding(), 0x41, 1),
        ),
        status::NOT_READY,
    );
    assert_refused(
        &allow(
            &s,
            multisig(),
            allow_at(&DAUGHTER, &OPERATOR, &binding(), 0x40, 2),
        ),
        status::NOT_READY,
    );
    let ok = allow(&s, multisig(), body.clone());
    assert_eq!(names(&ok), [daughter::ALLOWED]);
    assert_eq!(
        testing::fields(&ok.event_intents[0]),
        [
            ("hosting_profile_sha256".into(), profile.to_vec()),
            ("module_generation".into(), 1u64.to_le_bytes().to_vec()),
            ("module_release_id".into(), vec![0x40; 32]),
            ("operator".into(), OPERATOR.to_vec()),
            ("provider_name".into(), b"vpsbg".to_vec()),
            ("release_id".into(), DAUGHTER.to_vec()),
            ("service_binding_sha256".into(), binding().to_vec()),
        ]
    );
    let expected = |generation: u64, module: u8| {
        abi(&format!(
            r#"{{"hosting_profile_sha256":"{1}","module_generation":{generation},"module_release_id":"{3}","provider_name":"vpsbg","release_id":"{0}","service_binding_sha256":"{2}"}}"#,
            hexs(&DAUGHTER),
            hexs(&profile),
            hexs(&binding()),
            hexs(&[module; 32])
        ))
    };
    assert_eq!(ok.outbound_intents.len(), 1);
    let m = &ok.outbound_intents[0];
    assert_eq!(
        m.destination,
        avm(order_of(&OPERATOR)),
        "directly, not through Nitro"
    );
    assert_ne!(m.destination, nitro());
    assert_eq!(m.method_id, crate::ORDER_ADMIT_DAUGHTER);
    assert_eq!(m.body, expected(1, 0x40));
    assert_eq!(ok.callback_intents.len(), 1, "G11 outcome");
    let s1 = testing::state(&ok);
    assert_eq!(
        daughters(&s1).releases[0].orders,
        [daughter::Association {
            order_contract: order_of(&OPERATOR).0,
            profile_sha256: profile,
            binding: binding(),
        }]
    );
    // The same association again: the original binding, the current pair.
    let s2 = add(&s1, &publication(0x41, &[]));
    let body = allow_at(&DAUGHTER, &OPERATOR, &binding(), 0x41, 2);
    let again = allow(&s2, multisig(), body.clone());
    assert_eq!(again.outbound_intents[0].body, expected(2, 0x41));
    assert_eq!(daughters(&testing::state(&again)), daughters(&s2));
    // A different binding needs another daughter release.
    assert_refused(
        &allow(
            &s2,
            multisig(),
            allow_at(&DAUGHTER, &OPERATOR, &[0xb2; 32], 0x41, 2),
        ),
        status::MALFORMED,
    );
    // After retirement is scheduled no other operator is authorized, while the
    // existing association may still be notified.
    let retired = testing::state(&run(
        &s2,
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, u64::from(NOW) + 100),
        NOW,
    ));
    assert_refused(
        &allow(
            &retired,
            multisig(),
            allow_at(&DAUGHTER, &[0x0f; 32], &binding(), 0x41, 2),
        ),
        status::CLOSED,
    );
    assert_eq!(allow(&retired, multisig(), body).status_code, 0);
}

#[test]
fn retirement_reaches_every_associated_order_contract_with_continuation() {
    let mut s = ready();
    // ADMIT_BATCH + 1 associations in all.
    for i in 1..=ADMIT_BATCH as u16 {
        let mut op = [0; 32];
        op[..2].copy_from_slice(&i.to_le_bytes());
        s = testing::state(&run(
            &s,
            multisig(),
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            allow_body(&DAUGHTER, &op, &binding()),
            NOW,
        ));
    }
    let at = u64::from(NOW) + 50;
    let retire = |s: &[u8], from, body| run(s, from, crate::CODE_STORE_RETIRE_DAUGHTER, body, NOW);
    assert_refused(
        &retire(&s, testing::at(7), retire_body(&DAUGHTER, at)),
        status::UNAUTHORIZED,
    );
    assert_refused(
        &retire(&s, multisig(), retire_body(&[0x99; 32], at)),
        status::MALFORMED,
    );
    let out = retire(&s, multisig(), retire_body(&DAUGHTER, at));
    assert_eq!(names(&out), [daughter::RETIRING]);
    assert_eq!(
        testing::fields(&out.event_intents[0]),
        [
            ("release_id".into(), DAUGHTER.to_vec()),
            ("retire_at".into(), at.to_le_bytes().to_vec()),
        ]
    );
    let body = abi(&format!(
        r#"{{"release_id":"{}","retire_at":{at}}}"#,
        hexs(&DAUGHTER)
    ));
    let orders = daughters(&s).releases[0].orders.clone();
    assert_eq!(out.outbound_intents.len(), ADMIT_BATCH + 1);
    for (i, (m, a)) in out
        .outbound_intents
        .iter()
        .zip(&orders)
        .take(ADMIT_BATCH)
        .enumerate()
    {
        assert_eq!(m.destination, avm(Address(a.order_contract)), "{i}");
        assert_eq!(m.method_id, crate::ORDER_RETIRE_DAUGHTER);
        assert_eq!(m.body, body);
    }
    assert_eq!(out.callback_intents.len(), ADMIT_BATCH);
    let next = &out.outbound_intents[ADMIT_BATCH];
    assert_eq!(
        (next.destination, next.method_id, next.body.clone()),
        (
            avm(me()),
            crate::CODE_STORE_RETIRE_DAUGHTER,
            k1::abi_bytes(&[])
        )
    );
    let s1 = testing::state(&out);
    assert_eq!(daughters(&s1).releases[0].retire_at, Some(at));
    // Only the store or the multisig continues.
    assert_refused(
        &retire(&s1, testing::at(7), k1::abi_bytes(&[])),
        status::UNAUTHORIZED,
    );
    let rest = retire(&s1, avm(me()), k1::abi_bytes(&[]));
    assert!(rest.event_intents.is_empty());
    assert_eq!(rest.outbound_intents.len(), 1);
    assert_eq!(
        rest.outbound_intents[0].destination,
        avm(Address(orders[ADMIT_BATCH].order_contract))
    );
    let done = testing::state(&rest);
    assert_no_effect(&done, &retire(&done, avm(me()), k1::abi_bytes(&[])));
    // Rescheduling before the cutoff notifies everyone again; after it, no.
    let later = retire(&done, multisig(), retire_body(&DAUGHTER, at + 10));
    assert_eq!(later.outbound_intents.len(), ADMIT_BATCH + 1);
    let late = run(
        &done,
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, at + 10),
        at as u32,
    );
    assert_refused(&late, status::MALFORMED);
}

#[test]
fn a_fresh_nitro_notification_is_certified_once_and_forwarded_to_r7() {
    let s = ready();
    let f = fields();
    assert_refused(
        &run(
            &s,
            testing::at(7),
            crate::ORDER_DAUGHTER_DELIVERED,
            delivered_body(&f, None),
            NOW,
        ),
        status::UNAUTHORIZED,
    );
    let out = deliver(&s, &f, None, NOW);
    assert_eq!(names(&out), [daughter::DELIVERED]);
    let e = &out.event_intents[0];
    assert_eq!(e.topics, [me().0.to_vec()]);
    assert_eq!(
        testing::fields(e),
        [
            ("answer_sha256".into(), f.answer.to_vec()),
            ("image_id_sha256".into(), f.image.to_vec()),
            ("machine_id_sha256".into(), f.machine.to_vec()),
            (
                "module_generation".into(),
                f.generation.to_le_bytes().to_vec()
            ),
            ("module_release_id".into(), f.module.to_vec()),
            ("order".into(), f.order.to_le_bytes().to_vec()),
            ("order_contract".into(), f.order_contract.0.to_vec()),
            ("submitting_release_id".into(), f.submitting.to_vec()),
        ]
    );
    assert_eq!(testing::event_size(e), 448);
    assert_eq!(out.outbound_intents.len(), 1);
    let m = &out.outbound_intents[0];
    assert_eq!(m.destination, avm(f.order_contract));
    assert_eq!(m.method_id, crate::ORDER_DAUGHTER_DELIVERED);
    assert_eq!(m.fuel_fee_shells, tee_market_api::VERIFIER_NOTIFY_FUEL);
    assert_eq!(m.body, abi(&format!("{{{}}}", forwarded(&f))));
    assert_eq!(out.callback_intents.len(), 1);
    let s1 = testing::state(&out);
    assert_eq!(
        daughters(&s1).pending,
        [daughter::Pending {
            order_contract: f.order_contract.0,
            order: f.order,
            module_generation: f.generation,
            digest: certified_digest(&f),
            answer: f.answer,
        }]
    );
    // An identical fresh notification while pending has no effect.
    assert_no_effect(&s1, &deliver(&s1, &f, None, NOW));
    // A conflicting result for the same purchase is refused.
    for change in [
        |f: &mut Fields| f.answer = [0x64; 32],
        |f: &mut Fields| f.machine = [0x64; 32],
        |f: &mut Fields| f.image = [0x64; 32],
        |f: &mut Fields| f.wallet = [0x78; 64],
        |f: &mut Fields| f.provider = 4,
    ] {
        let mut g = f.clone();
        change(&mut g);
        assert_refused(&deliver(&s1, &g, None, NOW), status::MALFORMED);
    }
    // Another order of the same contract is its own certification.
    let mut other = f.clone();
    other.order = 8;
    assert_eq!(
        names(&deliver(&s1, &other, None, NOW)),
        [daughter::DELIVERED]
    );
}

#[test]
fn fresh_certification_needs_the_serving_pair_admission_and_no_effective_retirement() {
    let s = ready();
    let f = fields();
    let refused = |s: &[u8], f: &Fields, code| assert_refused(&deliver(s, f, None, NOW), code);
    let mut g = f.clone();
    g.release_id = [0x99; 32];
    refused(&s, &g, status::MALFORMED);
    let mut g = f.clone();
    g.module = [0x41; 32];
    refused(&s, &g, status::MALFORMED);
    let mut g = f.clone();
    g.submitting = [0x41; 32];
    refused(&s, &g, status::MALFORMED);
    let mut g = f.clone();
    g.generation = 2;
    refused(&s, &g, status::MALFORMED);
    // A later serving generation closes fresh certification of the older one.
    let s2 = add(&s, &publication(0x41, &[]));
    refused(&s2, &f, status::CLOSED);
    let mut g = f.clone();
    g.module = [0x41; 32];
    g.submitting = [0x41; 32];
    g.generation = 2;
    assert_eq!(deliver(&s2, &g, None, NOW).status_code, 0);
    // Retirement cuts off at retire_at in K3 execution order.
    let at = u64::from(NOW) + 5;
    let r = testing::state(&run(
        &s,
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, at),
        NOW,
    ));
    assert_eq!(deliver(&r, &f, None, at as u32 - 1).status_code, 0);
    assert_refused(&deliver(&r, &f, None, at as u32), status::CLOSED);
    // Malformed encodings.
    let good = String::from_utf8(delivered_body(&f, None)[4..].to_vec()).unwrap();
    for bad in [
        good.replacen(r#""order":7"#, r#""order":"7""#, 1),
        good.replacen(r#""provider":3"#, r#""provider":65536"#, 1),
        good.replacen(r#""order":7"#, r#""order":-7"#, 1),
        good.replacen(&hexs(&f.answer), &hexs(&f.answer).to_uppercase(), 1),
        good.replacen(&hexs(&f.wallet), &hexs(&f.wallet[..32]), 1),
        good.replacen(
            r#","submitting_release_id""#,
            r#","extra":1,"submitting_release_id""#,
            1,
        ),
        good.replacen(
            &format!(r#","submitting_release_id":"{}""#, hexs(&f.submitting)),
            "",
            1,
        ),
        good.replacen('}', r#","relay":"certify"}"#, 1),
        good.replacen('}', r#","relay":"dispose"}"#, 1),
    ] {
        assert_refused(
            &run(&s, nitro(), crate::ORDER_DAUGHTER_DELIVERED, abi(&bad), NOW),
            status::MALFORMED,
        );
    }
}

#[test]
fn a_record_relay_repeats_the_retained_certification_for_the_current_module() {
    let s = ready();
    let f = fields();
    // Nothing pending: nothing to relay.
    assert_refused(&deliver(&s, &f, Some("record"), NOW), status::MALFORMED);
    let s1 = testing::state(&deliver(&s, &f, None, NOW));
    let s2 = add(&s1, &publication(0x41, &[]));
    let mut g = f.clone();
    g.submitting = [0x41; 32];
    let out = deliver(&s2, &g, Some("record"), NOW);
    assert!(
        out.event_intents.is_empty(),
        "no second certification event"
    );
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(out.outbound_intents[0].destination, avm(f.order_contract));
    assert_eq!(
        out.outbound_intents[0].body,
        abi(&format!("{{{}}}", forwarded(&g)))
    );
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(daughters(&testing::state(&out)), daughters(&s2));
    // The original module relays no longer; a changed result never matches.
    assert_refused(&deliver(&s2, &f, Some("record"), NOW), status::MALFORMED);
    let mut h = g.clone();
    h.answer = [0x64; 32];
    assert_refused(&deliver(&s2, &h, Some("record"), NOW), status::MALFORMED);
    // Retirement does not block recording the existing certification.
    let r = testing::state(&run(
        &s2,
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, u64::from(NOW)),
        NOW,
    ));
    assert_eq!(deliver(&r, &g, Some("record"), NOW + 1).status_code, 0);
}

#[test]
fn only_the_matching_r7_receipt_discards_a_pending_certification() {
    let s = ready();
    let f = fields();
    let s1 = testing::state(&deliver(&s, &f, None, NOW));
    let r7 = avm(f.order_contract);
    let h = crate::ORDER_DAUGHTER_DELIVERED;
    // Another source, order, generation or answer leaves it pending.
    assert_no_effect(&s1, &callback(&s1, testing::at(7), h, 0, receipt(&f)));
    for change in [
        |f: &mut Fields| f.order = 8,
        |f: &mut Fields| f.generation = 2,
        |f: &mut Fields| f.answer = [0x64; 32],
    ] {
        let mut g = f.clone();
        change(&mut g);
        assert_no_effect(&s1, &callback(&s1, r7, h, 0, receipt(&g)));
    }
    // A success callback of another message changes nothing.
    assert_no_effect(
        &s1,
        &callback(&s1, r7, crate::ORDER_TRANSFER, 0, receipt(&f)),
    );
    // A refusal is reported and keeps the commitment.
    let failed = callback(&s1, r7, h, 1006, Vec::new());
    assert_eq!(testing::state(&failed), s1);
    assert_eq!(names(&failed), [daughter::CALL_FAILED]);
    assert_eq!(
        testing::fields(&failed.event_intents[0]),
        [
            ("cause_msg_hash".into(), [9; 32].to_vec()),
            ("method".into(), h.to_le_bytes().to_vec()),
            ("status".into(), 1006u64.to_le_bytes().to_vec()),
            ("ticket".into(), 0u64.to_le_bytes().to_vec()),
            ("to".into(), [r7.dapp_id, r7.account_id].concat()),
        ]
    );
    // A callback caused by another account is not ours.
    let mut c = funded_call(avm(me()), Caller::Internal(r7), h, receipt(&f), NOW);
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: testing::at(8),
        status_code: 0,
    });
    assert_refused(&testing::call::<CodeStore>(&s1, c), status::UNAUTHORIZED);
    let done = callback(&s1, r7, h, 0, receipt(&f));
    assert!(done.event_intents.is_empty());
    assert!(daughters(&testing::state(&done)).pending.is_empty());
    // After disposal the same result can be certified fresh only once more
    // by the same serving generation (the purchase cutoff is at R7).
    assert_eq!(
        names(&deliver(&testing::state(&done), &f, None, NOW)),
        [daughter::DELIVERED]
    );
}

#[test]
fn turnover_is_authorized_only_for_an_older_uncertified_generation() {
    let s = ready();
    let f = fields();
    let r7 = avm(f.order_contract);
    let body = |order: u64, g: u64| abi(&format!(r#"{{"module_generation":{g},"order":{order}}}"#));
    let transfer = |s: &[u8], from, b| run(s, from, crate::ORDER_TRANSFER, b, NOW);
    assert_refused(
        &transfer(&s, testing::at(7), body(7, 1)),
        status::UNAUTHORIZED,
    );
    // The purchase generation is still serving.
    assert_refused(&transfer(&s, r7, body(7, 1)), status::NOT_READY);
    let s2 = add(&s, &publication(0x41, &[]));
    assert_refused(&transfer(&s2, r7, body(7, 2)), status::NOT_READY);
    assert_refused(&transfer(&s2, r7, abi(r#"{"order":7}"#)), status::MALFORMED);
    let out = transfer(&s2, r7, body(7, 1));
    assert_eq!(names(&out), [daughter::REFUND_AUTHORIZED]);
    assert_eq!(
        testing::fields(&out.event_intents[0]),
        [
            ("module_generation".into(), 1u64.to_le_bytes().to_vec()),
            ("order".into(), 7u64.to_le_bytes().to_vec()),
            ("order_contract".into(), f.order_contract.0.to_vec()),
        ]
    );
    let m = &out.outbound_intents[0];
    assert_eq!(
        (m.destination, m.method_id, m.body.clone()),
        (r7, crate::ORDER_TRANSFER, body(7, 1))
    );
    assert_eq!(
        m.extra,
        common::shell(tee_market_api::MINER_ORDER_REFUND_FUNDING)
    );
    assert_eq!(
        m.fuel_fee_shells,
        tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUEL
    );
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(testing::state(&out), s2);
    // A pending certification of that order blocks the authorization.
    let pending = testing::state(&deliver(&s, &f, None, NOW));
    let pending = add(&pending, &publication(0x41, &[]));
    assert_refused(&transfer(&pending, r7, body(7, 1)), status::NOT_READY);
    assert_eq!(transfer(&pending, r7, body(8, 1)).status_code, 0);
}

#[test]
fn turnover_response_is_fully_funded_by_its_original_request() {
    let state = add(&ready(), &publication(0x41, &[]));
    let f = fields();
    for attached in [
        0,
        tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING - 1,
        tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING,
    ] {
        let mut call = funded_call(
            avm(me()),
            Caller::Internal(avm(f.order_contract)),
            crate::ORDER_TRANSFER,
            abi(r#"{"module_generation":1,"order":7}"#),
            NOW,
        );
        call.value = vec![(tee_market_api::SHELL_CURRENCY_ID, attached)];
        // A large operating balance must not subsidize an underfunded request.
        call.balance = vec![(tee_market_api::SHELL_CURRENCY_ID, 1_000_000 + attached)];
        let output = testing::call::<CodeStore>(&state, call);
        if attached < tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING {
            assert_refused(&output, status::NOT_COVERED);
        } else {
            assert_eq!(output.status_code, 0, "{output:?}");
            assert_eq!(
                output.outbound_intents[0].extra[0].amount,
                tee_market_api::MINER_ORDER_REFUND_FUNDING
            );
            let charge = output.outbound_intents[0].fuel_fee_shells
                + tee_market_api::DELIVERY_FEE
                + tee_market_api::CALLBACK_FEE
                + output.outbound_intents[0].extra[0].amount;
            assert_eq!(charge, attached);
        }
    }
}

#[test]
fn a_foreign_turnover_currency_is_refused_even_with_sufficient_shell() {
    let state = add(&ready(), &publication(0x41, &[]));
    let f = fields();
    let mut call = funded_call(
        avm(me()),
        Caller::Internal(avm(f.order_contract)),
        crate::ORDER_TRANSFER,
        abi(r#"{"module_generation":1,"order":7}"#),
        NOW,
    );
    call.value = vec![
        (
            tee_market_api::SHELL_CURRENCY_ID,
            tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING,
        ),
        (tee_market_api::NACKL_CURRENCY_ID, 1),
    ];
    call.balance = vec![
        (tee_market_api::SHELL_CURRENCY_ID, 1_000_000),
        (tee_market_api::NACKL_CURRENCY_ID, 1),
    ];
    call.value.sort_by_key(|(currency, _)| *currency);
    call.balance.sort_by_key(|(currency, _)| *currency);
    assert_refused(&testing::call::<CodeStore>(&state, call), status::MALFORMED);
}

#[test]
fn the_daughter_section_survives_patched_publications_and_retirements() {
    let s = ready();
    let s = testing::state(&deliver(&s, &fields(), None, NOW));
    let expected = daughters(&s);
    let patched = |s: &[u8], m: u64, body: Vec<u8>, from| {
        let mut c = funded_call(avm(me()), Caller::Internal(from), m, body, NOW);
        c.mode = StateOutputMode::DataPatchList;
        let out = testing::call::<CodeStore>(s, c);
        testing::applied(s, &out)
    };
    let s1 = patched(
        &s,
        method::CODE_STORE_ADD,
        publication(0x41, &[(platform::TDX, 0x53)]).to_body(),
        multisig(),
    );
    assert_eq!(daughters(&s1), expected);
    assert_eq!(serving(&s1), Some(([0x41; 32], 2)));
    let s2 = patched(
        &s1,
        method::CODE_STORE_RETIRE,
        RetireArgs {
            release_id: [0x53; 32],
            retire_at: 99_999,
        }
        .to_body(),
        multisig(),
    );
    assert_eq!(daughters(&s2), expected);
    assert_eq!(read(&s2).ok().unwrap().retired, [([0x53; 32], 99_999)]);
    // A patched daughter change equals the full replacement.
    let body = allow_at(&DAUGHTER, &[0x0f; 32], &binding(), 0x41, 2);
    let full = testing::state(&run(
        &s2,
        multisig(),
        crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
        body.clone(),
        NOW,
    ));
    assert_eq!(
        patched(
            &s2,
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            body,
            multisig()
        ),
        full
    );
}

/// `ready()` with a reannouncement of its module padded so that the state
/// is exactly `total` bytes.
fn padded(total: usize) -> Vec<u8> {
    let s = ready();
    let mut r = Reader::new(&s);
    let crate::Account::Store(mut c) = crate::Account::decode(&mut r).unwrap();
    let tail = daughters(&s).to_bytes();
    let empty_tail_len = daughter::Daughters::default().to_bytes().len();
    let mut a = publication(0x40, &[]);
    c.releases.push(a.clone());
    c.next_release += 1;
    let size = |c: &CodeStoreState| {
        crate::Account::Store(alloc::boxed::Box::new(c.clone()))
            .to_bytes()
            .len()
            - empty_tail_len
            + tail.len()
    };
    let pad = total - size(&c);
    a.module
        .measurements
        .extend(core::iter::repeat_n(b' ', pad));
    *c.releases.last_mut().unwrap() = a;
    let mut out = crate::Account::Store(c).to_bytes();
    out.truncate(out.len() - empty_tail_len);
    out.extend_from_slice(&tail);
    assert_eq!(out.len(), total);
    out
}

#[test]
fn a_pending_record_without_room_is_full() {
    // A pending record takes 64 + 8 + 8 + 32 + 32 bytes.
    let fits = padded(MAX_STATE - 144);
    assert_eq!(serving(&fits), Some(([0x40; 32], 1)));
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let call = |s: &[u8]| {
            let mut c = funded_call(
                avm(me()),
                Caller::Internal(nitro()),
                crate::ORDER_DAUGHTER_DELIVERED,
                delivered_body(&fields(), None),
                NOW,
            );
            c.mode = mode;
            testing::call::<CodeStore>(s, c)
        };
        let ok = call(&fits);
        assert_eq!(testing::applied(&fits, &ok).len(), MAX_STATE);
        assert_refused(&call(&padded(MAX_STATE - 143)), status::FULL);
    }
}

#[test]
fn daughter_selectors_are_the_blake3_ids_of_their_names() {
    for (id, name) in [
        (crate::CODE_STORE_ADD_DAUGHTER, "code_store.add_daughter"),
        (
            crate::CODE_STORE_RETIRE_DAUGHTER,
            "code_store.retire_daughter",
        ),
        (
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            "code_store.allow_daughter_order",
        ),
        (
            crate::ORDER_DAUGHTER_DELIVERED,
            "miner.order.daughter_delivered",
        ),
        (crate::ORDER_TRANSFER, "miner.order.transfer"),
        (crate::ORDER_ADMIT_DAUGHTER, "miner.order.admit_daughter"),
        (crate::ORDER_RETIRE_DAUGHTER, "miner.order.retire_daughter"),
    ] {
        let hash = tee_market_api::blake3::hash(name.as_bytes());
        assert_eq!(
            id,
            u64::from_le_bytes(hash[..8].try_into().unwrap()),
            "{name}"
        );
    }
}

/// C11.6, X3: K3 freezes the ServiceBinding of the admitted release opening; an association with
/// any other binding is refused, for the first operator as for a later operator or profile.
#[test]
fn an_association_uses_only_the_admitted_release_binding() {
    let s = testing::state(&run(
        &fresh(),
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        add_daughter_body(&DAUGHTER, "snp", None),
        NOW,
    ));
    let s = add(&s, &publication(0x40, &[]));
    let allow = |s: &[u8], body| {
        run(
            s,
            multisig(),
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            body,
            NOW,
        )
    };
    let other = [0xb2; 32];
    assert_refused(
        &allow(&s, allow_body(&DAUGHTER, &OPERATOR, &other)),
        status::MALFORMED,
    );
    let s = testing::state(&allow(&s, allow_body(&DAUGHTER, &OPERATOR, &binding())));
    assert_refused(
        &allow(&s, allow_body(&DAUGHTER, &[0x0f; 32], &other)),
        status::MALFORMED,
    );
    assert_eq!(
        allow(&s, allow_body(&DAUGHTER, &[0x0f; 32], &binding())).status_code,
        0
    );
}

/// X27: a profile whose adapter the serving module publication does not carry is refused.
#[test]
fn a_profile_with_a_non_admitted_adapter_is_refused() {
    let s = testing::state(&run(
        &fresh(),
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        add_daughter_body(&DAUGHTER, "snp", None),
        NOW,
    ));
    let mut other = publication(0x40, &[]);
    other.adapter_digests = vec![[0xae; 32]];
    let s = add(&s, &other);
    let body = allow_body(&DAUGHTER, &OPERATOR, &binding());
    let out = run(
        &s,
        multisig(),
        crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
        body,
        NOW,
    );
    assert_refused(&out, status::NOT_READY);
}

/// `ready()` with `pending` records and a reannouncement of its module padded so that the state is
/// exactly `total` bytes.
fn filled(total: usize, pending: usize) -> Vec<u8> {
    let s = ready();
    let crate::Account::Store(mut c) = crate::Account::decode(&mut Reader::new(&s)).unwrap();
    let mut d = daughters(&s);
    d.pending = (0..pending as u64)
        .map(|order| daughter::Pending {
            order_contract: [0xff; 64],
            order,
            module_generation: u64::MAX,
            digest: [0xff; 32],
            answer: [0xff; 32],
        })
        .collect();
    let tail = d.to_bytes();
    let empty_tail_len = daughter::Daughters::default().to_bytes().len();
    let mut a = publication(0x40, &[]);
    c.releases.push(a.clone());
    c.next_release += 1;
    let head = crate::Account::Store(c.clone()).to_bytes().len() - empty_tail_len;
    let pad = total - (head + tail.len());
    a.module
        .measurements
        .extend(core::iter::repeat_n(b' ', pad));
    *c.releases.last_mut().unwrap() = a;
    let mut out = crate::Account::Store(c).to_bytes();
    out.truncate(out.len() - empty_tail_len);
    out.extend_from_slice(&tail);
    assert_eq!(out.len(), total);
    out
}

/// G6: `miner.order.daughter_delivered` from the Nitro verifier at the largest
/// state and body, the receiver reserve that the verifier's `NOTIFY_RESERVE`
/// covers. MARKET_CODE_STORE_RESERVES=<file> writes the cases as
/// check-contract-tests cases for `.github/outbound-reserves.py`: a fresh and a
/// `relay:"record"` certification whose body is padded to the largest message
/// body (65,536 bytes), each on a state of `MAX_STATE - 144` bytes, the largest
/// on which a fresh certification fits, whose pending records fill the largest
/// daughter section that a fresh certification's patch keeps within
/// `common::MAX_PATCH_BYTES`, and a fresh certification on the 65,536-byte state that
/// keeps full replacement.
#[test]
fn g6_daughter_delivered_at_the_largest_state_and_body() {
    let Some(path) = std::env::var_os("MARKET_CODE_STORE_RESERVES") else {
        return;
    };
    let mut f = fields();
    f.order = u64::MAX;
    f.provider = u16::MAX;
    let body = |relay| {
        let mut body = delivered_body(&f, relay)[4..].to_vec();
        body.resize(65_532, b' ');
        k1::abi_bytes(&body)
    };
    let call = |relay, mode| {
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(nitro()),
            crate::ORDER_DAUGHTER_DELIVERED,
            body(relay),
            NOW,
        );
        c.mode = mode;
        c
    };
    let patch = StateOutputMode::DataPatchList;
    let run = |s: &[u8], c: Call| testing::call::<CodeStore>(s, c);
    // A pending record takes 144 bytes. From a daughter section above the
    // runtime's patch bound, step down to the largest one that a fresh
    // certification's patch keeps.
    let mut pending = common::MAX_PATCH_BYTES / 144 + 1;
    let mut state = filled(MAX_STATE - 144, pending);
    while run(&state, call(None, patch)).status_code != 0 {
        pending -= 1;
        state = filled(MAX_STATE - 144, pending);
    }
    let fresh = run(&state, call(None, patch));
    assert!(encode_message_output(&fresh).unwrap().len() <= 1_048_576);
    let recorded = testing::applied(&state, &fresh);
    assert_eq!(recorded.len(), MAX_STATE);
    let again = run(&recorded, call(Some("record"), patch));
    assert_eq!((again.status_code, again.outbound_intents.len()), (0, 1));
    let small = filled(65_536, 0);
    let cases = [
        testing::vector::<CodeStore>("g6-delivered", &state, &call(None, patch)),
        testing::vector::<CodeStore>(
            "g6-delivered-record",
            &recorded,
            &call(Some("record"), patch),
        ),
        testing::vector::<CodeStore>(
            "g6-delivered-full",
            &small,
            &call(None, StateOutputMode::FullReplace),
        ),
    ];
    std::fs::write(path, cases.concat()).unwrap();
}

/// A top-up leaves all canonical indexed state bytes untouched, regardless
/// of the count of saved publications/receipts or required host output mode.
#[test]
fn indexed_receive_is_exact_at_legal_state_bounds() {
    let ordinary = ready();
    let small = filled(65_536, 0);
    // Build the publication-heavy state through ordinary accepted operations;
    // each publication respects the actual message-body bound.
    let mut metadata = ready();
    let mut sequence = 0u32;
    while metadata.len() < MAX_STATE {
        let mut p = publication(0x40, &[]);
        p.snapshot_hash[..4].copy_from_slice(&sequence.to_le_bytes());
        sequence += 1;
        let base = p.to_bytes().len();
        let room = MAX_STATE - metadata.len();
        assert!(room >= base);
        let mut size = room.min(base + 32_000);
        if room > size && room - size < base {
            size = room - base;
        }
        p.module
            .measurements
            .extend(core::iter::repeat_n(b' ', size - base));
        assert_eq!(p.to_bytes().len(), size);
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            method::CODE_STORE_ADD,
            p.to_body(),
            NOW,
        );
        c.mode = StateOutputMode::DataPatchList;
        let out = testing::call::<CodeStore>(&metadata, c);
        assert_eq!(out.status_code, 0);
        metadata = testing::applied(&metadata, &out);
    }
    let pending = (MAX_STATE - 4096) / daughter::PENDING_BYTES;
    let dense = filled(MAX_STATE, pending);
    let st = read(&dense).unwrap();
    let mut records = st.daughters;
    let f = fields();
    for (i, p) in records.pending.iter_mut().enumerate() {
        p.order_contract = f.order_contract.0;
        p.order = i as u64;
        p.module_generation = f.generation;
    }
    let mut indexed_dense = dense[..st.tail].to_vec();
    records.encode(&mut indexed_dense);
    assert_eq!(indexed_dense.len(), MAX_STATE);
    let dense = indexed_dense;
    let mut cases = Vec::new();
    for (name, state, mode) in [
        (
            "indexed-receive-ordinary",
            ordinary,
            StateOutputMode::FullReplace,
        ),
        (
            "indexed-receive-fullreplace-cap",
            small,
            StateOutputMode::FullReplace,
        ),
        (
            "indexed-receive-metadata-cap",
            metadata,
            StateOutputMode::DataPatchList,
        ),
        (
            "indexed-receive-dense-cap",
            dense,
            StateOutputMode::DataPatchList,
        ),
    ] {
        let saved = read(&state).unwrap();
        assert!(saved.indexed && saved.daughters.sorted());
        let make_call = |from: Caller| {
            let mut c = funded_call(avm(me()), from, method::RECEIVE, abi("{}"), NOW);
            c.mode = mode;
            c.value = vec![(tee_market_api::SHELL_CURRENCY_ID, 1_000_000_000)];
            c
        };
        // Any internal or external payer, even on a code-locked account.
        for locked in [false, true] {
            let mut state = state.clone();
            state[saved.count - 1] = 2 | u8::from(locked);
            for from in [
                Caller::Internal(testing::at(7)),
                Caller::External([0x37; 32]),
            ] {
                let out = testing::call::<CodeStore>(&state, make_call(from));
                assert_eq!(out.status_code, 0);
                assert_eq!(testing::applied(&state, &out), state);
                assert!(
                    out.outbound_intents.is_empty()
                        && out.callback_intents.is_empty()
                        && out.event_intents.is_empty()
                );
                if mode == StateOutputMode::DataPatchList {
                    assert_eq!(
                        out.state_update,
                        Some(StateUpdate::DataPatchList(Vec::new()))
                    );
                }
            }
            if !locked {
                cases.push(testing::vector::<CodeStore>(
                    name,
                    &state,
                    &make_call(Caller::Internal(testing::at(7))),
                ));
            }
        }
        let mut malformed = make_call(Caller::Internal(testing::at(7)));
        malformed.body = abi(r#"{"x":1}"#);
        assert_refused(
            &testing::call::<CodeStore>(&state, malformed),
            status::MALFORMED,
        );
        let mut foreign = make_call(Caller::Internal(testing::at(7)));
        foreign.value = vec![(3, 1)];
        assert_refused(
            &testing::call::<CodeStore>(&state, foreign),
            status::MALFORMED,
        );
        let mut bad_footer = state.clone();
        let end = bad_footer.len();
        bad_footer[end - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_refused(
            &testing::call::<CodeStore>(&bad_footer, make_call(Caller::Internal(testing::at(7)))),
            status::MALFORMED,
        );
    }
    if let Some(path) = std::env::var_os("CODE_STORE_RECEIVE_VECTORS") {
        std::fs::write(path, cases.concat()).unwrap();
    }
}

/// Reconstruct the exact pre-v6 storage from valid obligations, preserving
/// every non-pending byte. The old format retained insertion order.
fn legacy_state(current: &[u8], reverse: bool, locked: bool) -> Vec<u8> {
    let store = read(current).unwrap();
    let mut daughters = store.daughters;
    if reverse {
        daughters.pending.reverse();
    }
    let mut old = current[..store.tail].to_vec();
    old[store.count - 1] = u8::from(locked);
    old.extend_from_slice(&daughters.legacy_bytes());
    assert_eq!(old.len(), current.len());
    old
}

#[test]
fn legacy_activation_preserves_every_pending_record_and_lock_in_both_modes() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let first = fields();
        let initial = ready();
        let one = testing::state(&deliver(&initial, &first, None, NOW));
        let mut second = first.clone();
        second.order += 1;
        let two = testing::state(&deliver(&one, &second, None, NOW));
        let old = legacy_state(&two, true, true);
        let migration = |state: &[u8], from: AccountAddress| {
            let mut c = funded_call(
                avm(me()),
                Caller::Internal(from),
                method::RECEIVE,
                abi("{}"),
                NOW,
            );
            c.mode = mode;
            testing::call::<CodeStore>(state, c)
        };
        // Before activation the old still-in-flight receipt retains its identity.
        let answered = callback(
            &old,
            avm(first.order_contract),
            crate::ORDER_DAUGHTER_DELIVERED,
            0,
            receipt(&first),
        );
        assert_eq!(answered.status_code, 0);
        let old_after = testing::applied(&old, &answered);
        assert!(!read(&old_after).unwrap().indexed);
        assert_eq!(read(&old_after).unwrap().daughters.pending.len(), 1);
        assert_refused(&migration(&old, nitro()), status::UNAUTHORIZED);
        let activated = migration(&old, multisig());
        assert_eq!(activated.status_code, 0);
        assert!(activated.outbound_intents.is_empty() && activated.callback_intents.is_empty());
        let next = testing::applied(&old, &activated);
        let expected = read(&two).unwrap();
        let actual = read(&next).unwrap();
        assert!(actual.indexed && actual.code_locked);
        assert_eq!(actual.daughters, expected.daughters);
        assert_eq!(old.len(), next.len());
        let mut wanted = two.clone();
        wanted[expected.count - 1] = 3;
        assert_eq!(next, wanted);
        let repeated = migration(&next, multisig());
        assert_eq!(testing::applied(&next, &repeated), next);
    }
}

#[test]
fn legacy_activation_respects_native_patch_capacity_without_losing_obligations() {
    // The existing protocol cap, not an additional per-contract state limit,
    // determines whether a one-shot reordering can be activated.
    let pending = common::MAX_PATCH_BYTES / daughter::PENDING_BYTES + 16;
    let indexed = filled(512 * 1024, pending);
    let sorted = legacy_state(&indexed, false, false);
    let reversed = legacy_state(&indexed, true, false);
    let migration = |state: &[u8]| {
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            method::RECEIVE,
            abi("{}"),
            NOW,
        );
        c.mode = StateOutputMode::DataPatchList;
        testing::call::<CodeStore>(state, c)
    };
    let done = migration(&sorted);
    assert_eq!(testing::applied(&sorted, &done), indexed);
    assert_refused(&migration(&reversed), status::FULL);
    assert_eq!(read(&reversed).unwrap().daughters.pending.len(), pending);
}

/// Raw fixture exporter must preserve the native callback flag and header.
/// common::testing::raw_input deliberately encodes ordinary messages only.
fn callback_vector(name: &str, state: &[u8], call: &Call) -> String {
    let mut raw = testing::raw_input(state, call);
    let callback = call.callback.expect("native callback fixture");
    let ordinary_len = 176 + call.value.len() * 20 + call.body.len();
    let message = raw.len() - 4 - ordinary_len;
    raw[message + 1] = 1;
    let mut header = Vec::new();
    header.extend_from_slice(&callback.cause_msg_hash);
    header.extend_from_slice(&callback.cause_address.dapp_id);
    header.extend_from_slice(&callback.cause_address.account_id);
    header.extend_from_slice(&callback.status_code.to_le_bytes());
    assert_eq!(header.len(), 100);
    raw[message - 4..message]
        .copy_from_slice(&((ordinary_len + header.len()) as u32).to_le_bytes());
    raw.splice(message + 176..message + 176, header);
    let decoded = decode_message_input(&raw).expect("canonical native callback");
    assert!(decoded.message.is_callback());
    let direct = testing::call::<CodeStore>(state, call.clone());
    let output = CodeStore::process_message(decoded);
    assert_eq!(
        encode_message_output(&output).unwrap(),
        encode_message_output(&direct).unwrap()
    );
    assert_eq!(output.status_code, 0);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!("{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}\n",
        hex(&raw),hex(&encode_message_output(&output).unwrap()))
}

#[test]
fn indexed_callback_exact_state_removal_at_legal_bounds() {
    let first = fields();
    let callback = |f: &Fields, mode| {
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(avm(f.order_contract)),
            crate::ORDER_DAUGHTER_DELIVERED,
            receipt(f),
            NOW,
        );
        c.callback = Some(CallbackHeader {
            cause_msg_hash: [9; 32],
            cause_address: avm(me()),
            status_code: 0,
        });
        c.mode = mode;
        c.value.clear();
        c
    };
    let certify = |s: &[u8], f: &Fields, mode| {
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(nitro()),
            crate::ORDER_DAUGHTER_DELIVERED,
            delivered_body(f, None),
            NOW,
        );
        c.mode = mode;
        let output = testing::call::<CodeStore>(s, c);
        assert_eq!(output.status_code, 0);
        testing::applied(s, &output)
    };
    let ordinary = ready();
    let small = filled(65_536 - 144, 0);
    let small_dense = filled(65_536 - 144, (65_536 - 4096) / daughter::PENDING_BYTES);
    // Previous benchmark: publication-heavy full state with a valid pending list.
    let metadata = filled(
        MAX_STATE - 144,
        common::MAX_PATCH_BYTES / daughter::PENDING_BYTES - 4,
    );
    // A dense lawful fixed-record state close to the byte limit. Use the same
    // associated order contract and even numeric orders, leaving middle and
    // last positions for actual new certifications in the same generation.
    let pending = (MAX_STATE - 4096) / daughter::PENDING_BYTES;
    let dense = filled(MAX_STATE - 144, pending);
    let st = read(&dense).unwrap();
    let mut records = st.daughters;
    for (i, p) in records.pending.iter_mut().enumerate() {
        p.order_contract = first.order_contract.0;
        p.order = (2 * i) as u64;
        p.module_generation = first.generation;
    }
    let mut large = dense[..st.tail].to_vec();
    records.encode(&mut large);
    assert_eq!(large.len(), MAX_STATE - 144);
    let mut middle = first.clone();
    middle.order = (2 * (pending / 2) + 1) as u64;
    let mut last = first.clone();
    last.order = u64::MAX;
    let mut cases = Vec::new();
    let mut legacy_cases = Vec::new();
    for (name, old, f, mode) in [
        (
            "v6-callback-ordinary",
            &ordinary,
            &first,
            StateOutputMode::FullReplace,
        ),
        (
            "v6-callback-fullreplace",
            &small,
            &first,
            StateOutputMode::FullReplace,
        ),
        (
            "v6-callback-fullreplace-dense-first",
            &small_dense,
            &first,
            StateOutputMode::FullReplace,
        ),
        (
            "v6-callback-metadata",
            &metadata,
            &first,
            StateOutputMode::DataPatchList,
        ),
        (
            "v6-callback-maxrecords-middle",
            &large,
            &middle,
            StateOutputMode::DataPatchList,
        ),
        (
            "v6-callback-maxrecords-last",
            &large,
            &last,
            StateOutputMode::DataPatchList,
        ),
    ] {
        let recorded = certify(old, f, mode);
        let done = testing::call::<CodeStore>(&recorded, callback(f, mode));
        assert_eq!(done.status_code, 0);
        assert_eq!(testing::applied(&recorded, &done), *old);
        assert!(done.outbound_intents.is_empty() && done.callback_intents.is_empty());
        let repeated = testing::call::<CodeStore>(old, callback(f, mode));
        assert_eq!(testing::applied(old, &repeated), *old);
        cases.push(callback_vector(name, &recorded, &callback(f, mode)));
        cases.push(callback_vector(
            &format!("{name}-replay"),
            old,
            &callback(f, mode),
        ));
        if matches!(
            name,
            "v6-callback-fullreplace-dense-first" | "v6-callback-maxrecords-middle"
        ) {
            let mut failed = callback(f, mode);
            failed.callback.as_mut().unwrap().status_code = 1006;
            failed.body.clear();
            let out = testing::call::<CodeStore>(&recorded, failed.clone());
            assert_eq!(testing::applied(&recorded, &out), recorded);
            assert_eq!(names(&out), ["tee.call.failed"]);
            cases.push(callback_vector(
                &format!("{name}-refusal"),
                &recorded,
                &failed,
            ));
        }
        if matches!(name, "v6-callback-ordinary" | "v6-callback-metadata") {
            let legacy_recorded = legacy_state(&recorded, false, false);
            let legacy_old = legacy_state(old, false, false);
            let legacy_done = testing::call::<CodeStore>(&legacy_recorded, callback(f, mode));
            assert_eq!(testing::applied(&legacy_recorded, &legacy_done), legacy_old);
            legacy_cases.push(callback_vector(
                &format!("v5-{name}"),
                &legacy_recorded,
                &callback(f, mode),
            ));
        }
    }
    if let Some(path) = std::env::var_os("CODE_STORE_V6_CALLBACK_VECTORS") {
        std::fs::write(path, cases.concat()).unwrap();
    }
    if let Some(path) = std::env::var_os("CODE_STORE_V6_LEGACY_CALLBACK_VECTORS") {
        std::fs::write(path, legacy_cases.concat()).unwrap();
    }
}

mod admission_bounds;
mod certification_keys;

/// TEE_Market.md K1, K3; Extensions X3: every method of the store takes only the whole address of its caller.
#[test]
fn every_method_of_the_store_takes_only_the_whole_address_of_its_caller() {
    let empty = add(&fresh(), &publication(0x40, &[(platform::SNP, 0x51)]));
    let ready = ready();
    let newer = add(&ready, &publication(0x41, &[]));
    let retiring = testing::state(&run(
        &ready,
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, u64::from(NOW) + 50),
        NOW,
    ));
    let f = fields();
    let (ms, order_contract) = (multisig(), avm(f.order_contract));
    let nothing = || k1::abi_bytes(&[]);
    for (what, state, rights, method, body) in [
        (
            "add, continued",
            &empty,
            vec![avm(me()), ms],
            method::CODE_STORE_ADD,
            nothing(),
        ),
        (
            "add_daughter",
            &empty,
            vec![ms],
            crate::CODE_STORE_ADD_DAUGHTER,
            add_daughter_body(&DAUGHTER, "snp", None),
        ),
        (
            "allow_daughter_order",
            &ready,
            vec![ms],
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            allow_body(&DAUGHTER, &[0x0f; 32], &binding()),
        ),
        (
            "retire_daughter",
            &ready,
            vec![ms],
            crate::CODE_STORE_RETIRE_DAUGHTER,
            retire_body(&DAUGHTER, u64::from(NOW) + 50),
        ),
        (
            "retire_daughter, continued",
            &retiring,
            vec![avm(me()), ms],
            crate::CODE_STORE_RETIRE_DAUGHTER,
            nothing(),
        ),
        (
            "daughter_delivered",
            &ready,
            vec![nitro()],
            crate::ORDER_DAUGHTER_DELIVERED,
            delivered_body(&f, None),
        ),
        (
            "transfer",
            &newer,
            vec![order_contract],
            crate::ORDER_TRANSFER,
            abi(r#"{"module_generation":1,"order":7}"#),
        ),
    ] {
        for right in rights {
            for from in testing::foreign_callers(right) {
                let mut c = funded_call(avm(me()), from, method, body.clone(), NOW);
                c.value = vec![(
                    tee_market_api::SHELL_CURRENCY_ID,
                    tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING,
                )];
                c.balance = c.value.clone();
                let out = testing::call::<CodeStore>(state, c);
                assert_eq!(out.status_code, status::UNAUTHORIZED, "{what} {from:?}");
                assert_refused(&out, status::UNAUTHORIZED);
            }
            let out = run(state, right, method, body.clone(), NOW);
            assert_eq!(out.status_code, 0, "{what}: {out:?}");
        }
    }
}

/// Interfaces §2, G11: a receipt counts only from the whole address of the order contract of the pending
/// certification, and only as the answer to a message of this store.
#[test]
fn a_receipt_is_matched_by_whole_addresses() {
    let f = fields();
    let s = testing::state(&deliver(&ready(), &f, None, NOW));
    let source = avm(f.order_contract);
    let answer = |from: AccountAddress, cause_address| {
        let handler = crate::ORDER_DAUGHTER_DELIVERED;
        let mut c = funded_call(avm(me()), Caller::Internal(from), handler, receipt(&f), NOW);
        c.callback = Some(CallbackHeader {
            cause_msg_hash: [9; 32],
            cause_address,
            status_code: 0,
        });
        testing::call::<CodeStore>(&s, c)
    };
    for wrong in testing::halves(f.order_contract) {
        assert_no_effect(&s, &answer(avm(wrong), avm(me())));
    }
    for wrong in testing::halves(me()) {
        assert_refused(&answer(source, avm(wrong)), status::UNAUTHORIZED);
    }
    let done = testing::state(&answer(source, avm(me())));
    assert!(daughters(&done).pending.is_empty());
}

/// Canon Changes K3: a VLEK-capable release designates the same admitted SNP miner release in the call and in the
/// manifest.
#[test]
fn the_call_and_the_manifest_designate_the_same_miner_release() {
    let (one, other) = ([0x51; 32], [0x52; 32]);
    let miners = [(platform::SNP, 0x51), (platform::SNP, 0x52)];
    let s = add(&fresh(), &publication(0x40, &miners));
    let admit = |in_manifest: Option<&Hash>, in_call: Option<&Hash>| {
        let m = manifest(&DAUGHTER, "snp", in_manifest);
        let body = opening_body(&DAUGHTER, "snp", &m, &network_release(), in_call);
        run(&s, multisig(), crate::CODE_STORE_ADD_DAUGHTER, body, NOW)
    };
    for (in_manifest, in_call) in [
        (None, Some(&one)),
        (Some(&one), None),
        (Some(&one), Some(&other)),
    ] {
        assert_refused(&admit(in_manifest, in_call), status::MALFORMED);
    }
    for both in [None, Some(&one), Some(&other)] {
        assert_eq!(admit(both, both).status_code, 0);
    }
}

/// Canon Changes K3: after the serving pair changed, the original association is not repeated for the old pair;
/// the new pair needs its own authorization.
#[test]
fn a_repeated_association_needs_the_pair_that_serves_now() {
    let s = add(&ready(), &publication(0x41, &[]));
    let allow = |module, generation| {
        let body = allow_at(&DAUGHTER, &OPERATOR, &binding(), module, generation);
        run(
            &s,
            multisig(),
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            body,
            NOW,
        )
    };
    assert_refused(&allow(0x40, 1), status::NOT_READY);
    let out = allow(0x41, 2);
    assert_eq!(names(&out), [daughter::ALLOWED]);
}

/// Canon Changes K3: a generation has the adapters of its own publication, not those of an earlier one.
#[test]
fn a_profile_needs_an_adapter_of_the_publication_that_serves() {
    let daughter = testing::state(&run(
        &fresh(),
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        add_daughter_body(&DAUGHTER, "snp", None),
        NOW,
    ));
    // `publication` has the adapter of the profile.
    let with = publication(0x40, &[]);
    let without = AddArgs {
        adapter_digests: vec![[0xae; 32]],
        ..publication(0x41, &[])
    };
    for (first, second, code) in [(&with, &without, status::NOT_READY), (&without, &with, 0)] {
        let s = add(&add(&daughter, first), second);
        let module = second.module.release_id[0];
        let body = allow_at(&DAUGHTER, &OPERATOR, &binding(), module, 2);
        let out = run(
            &s,
            multisig(),
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            body,
            NOW,
        );
        if code == 0 {
            assert_eq!(names(&out), [daughter::ALLOWED]);
        } else {
            assert_refused(&out, code);
        }
    }
}

/// GOSH Sandbox Security Protocol, event names: the association of an operator and the retirement
/// of a daughter release are published under these literal names.
#[test]
fn an_association_and_a_retirement_have_their_literal_event_names() {
    let sent = |method, body| run(&ready(), multisig(), method, body, NOW);
    let associate = allow_body(&DAUGHTER, &OPERATOR, &binding());
    assert_eq!(
        names(&sent(crate::CODE_STORE_ALLOW_DAUGHTER_ORDER, associate)),
        ["tee.daughter_order.allowed"]
    );
    let retire = retire_body(&DAUGHTER, u64::from(NOW) + 50);
    assert_eq!(
        names(&sent(crate::CODE_STORE_RETIRE_DAUGHTER, retire)),
        ["tee.daughter_release.retiring"]
    );
}

mod table_cases;

#[test]
fn anchored_daughter_admission_requires_the_exact_full_network_release() {
    let anchored = k1::shared_with_root(&DAPP, &ids(), &[0x91; 32]);
    let to = avm(k1::code_store(&anchored));
    let initialized = testing::init::<CodeStore>(funded_call(
        to,
        Caller::Internal(multisig()),
        0xd3,
        envelope(
            ids().packages.code_store,
            DAPP,
            k1::CODE_STORE_SALT,
            &k1::shared_init(&anchored),
        ),
        NOW,
    ));
    assert_eq!(initialized.status_code, 0);
    let state = testing::state(&initialized);
    let publication = testing::call::<CodeStore>(
        &state,
        funded_call(
            to,
            Caller::Internal(multisig()),
            method::CODE_STORE_ADD,
            publication(0x40, &[(platform::SNP, 0x51)]).to_body(),
            NOW,
        ),
    );
    assert_eq!(publication.status_code, 0);
    let state = testing::state(&publication);
    let call = |release: NetworkRelease| {
        let mut m = manifest(&DAUGHTER, "snp", None);
        m.network_release_sha256 = release.sha256();
        m.service_binding = release.service_binding();
        testing::call::<CodeStore>(
            &state,
            funded_call(
                to,
                Caller::Internal(multisig()),
                crate::CODE_STORE_ADD_DAUGHTER,
                opening_body(&DAUGHTER, "snp", &m, &release, None),
                NOW,
            ),
        )
    };
    assert_refused(&call(network_release()), status::MALFORMED);
    let mut release = network_release();
    release.market_package_vector =
        sandbox_records::sbc3::Vector::parse(&k1::shared_init(&anchored)).unwrap();
    assert_eq!(call(release).status_code, 0);
    release.market_package_vector = sandbox_records::sbc3::Vector::parse(&k1::shared_init(
        &k1::shared_with_root(&DAPP, &ids(), &[0x92; 32]),
    ))
    .unwrap();
    assert_refused(&call(release), status::MALFORMED);
}

#[test]
fn owner_module_receipt_funds_r7_and_terminal_ack_repair() {
    let state = ready();
    let f = fields();
    let id = [0x95; 32];
    let body = |relay: Option<&str>| {
        let original = delivered_body(&f, relay);
        let mut v = common::json::parse(&original[4..]).unwrap();
        let common::json::Kind::Obj(fields) = &mut v.kind else {
            panic!("object")
        };
        fields.push((
            b"receipt_id".to_vec(),
            common::json::Value {
                kind: common::json::Kind::Str(hexs(&id).into_bytes()),
            },
        ));
        k1::abi_bytes(&v.canonical())
    };
    let run_v2 = |state: &[u8], relay: Option<&str>| {
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(nitro()),
            crate::ORDER_DAUGHTER_DELIVERED,
            body(relay),
            NOW,
        );
        c.value = vec![(
            tee_market_api::SHELL_CURRENCY_ID,
            tee_market_api::CODE_STORE_DAUGHTER_FORWARD_FUNDING
                + tee_market_api::MODULE_TERMINAL_ROUTE,
        )];
        if let Ok(path) = std::env::var("B_CODE_STORE_VECTORS") {
            use std::io::Write;
            let name = if relay.is_some() {
                "owner-module-terminal-repair"
            } else {
                "owner-module-forward"
            };
            let row = testing::vector::<CodeStore>(name, state, &c);
            writeln!(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .unwrap(),
                "{row}"
            )
            .unwrap();
        }
        testing::call::<CodeStore>(state, c)
    };
    let first = run_v2(&state, None);
    assert_eq!(first.status_code, 0, "{first:?}");
    assert_eq!(
        first.outbound_intents[0].extra[0].amount,
        tee_market_api::MODULE_TERMINAL_ROUTE
    );
    let json = common::json::abi(&first.outbound_intents[0].body).unwrap();
    let common::json::Kind::Obj(fields) = json.kind else {
        panic!("object")
    };
    assert!(fields
        .iter()
        .any(|(k, v)| k == b"receipt_id" && v.hex::<32>() == Some(id)));
    let pending = testing::state(&first);
    assert_eq!(daughters(&pending).pending.len(), 1);
    // Exact real R7 native callback receipt: the terminal notification may
    // need a separately funded idempotent ACK repair after K3 clears pending.
    let callback = callback(
        &pending,
        avm(f.order_contract),
        crate::ORDER_DAUGHTER_DELIVERED,
        0,
        receipt(&f),
    );
    let completed = testing::state(&callback);
    assert!(daughters(&completed).pending.is_empty());
    let repair = run_v2(&completed, Some("record"));
    assert_eq!(repair.status_code, 0, "{repair:?}");
    assert_eq!(testing::state(&repair), completed);
    let json = common::json::abi(&repair.outbound_intents[0].body).unwrap();
    let common::json::Kind::Obj(fields) = json.kind else {
        panic!("object")
    };
    assert!(fields
        .iter()
        .any(|(k, v)| k == b"terminal_only" && matches!(v.kind, common::json::Kind::Bool(true))));
    assert_eq!(
        repair.outbound_intents[0].extra[0].amount,
        tee_market_api::MODULE_TERMINAL_ROUTE
    );
}

mod native_reserves;
