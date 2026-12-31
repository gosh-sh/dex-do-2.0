//! Every caller and refusal of the store, and the rows and digests of its daughter releases.
use super::*;

/// The full address of the wallet of the module operator `OPERATOR`.
fn operator() -> AccountAddress {
    avm(Address::new(OPERATOR, OPERATOR))
}

fn upgrade() -> Vec<u8> {
    [&b"ACUG"[..], &[33; 32], &[44; 32], &[0; 4]].concat()
}

fn cutoff(id: u8, retire_at: u64) -> Vec<u8> {
    let release_id = [id; 32];
    RetireArgs {
        release_id,
        retire_at,
    }
    .to_body()
}

fn patched(state: &[u8], m: u64, body: Vec<u8>, time: u32) -> MessageOutput {
    let mut c = funded_call(avm(me()), Caller::Internal(multisig()), m, body, time);
    c.mode = StateOutputMode::DataPatchList;
    testing::call::<CodeStore>(state, c)
}

/// K3, X3: the GOSH multisig alone publishes, retires, locks, upgrades and admits daughters. A
/// module operator is a stranger here, and all three may top the store up.
#[test]
fn only_the_multisig_governs_the_store_and_anyone_tops_it_up() {
    let s = ready();
    let next: Hash = [0xd2; 32];
    let empty = || tee_market_api::RECEIVE_BODY.to_vec();
    let calls = [
        (
            method::CODE_STORE_ADD,
            publication(0x41, &[(platform::TDX, 0x52)]).to_body(),
        ),
        (method::CODE_STORE_RETIRE, cutoff(0x51, 9_100)),
        (method::LOCK_CODE, empty()),
        (method::CODE_UPGRADE, upgrade()),
        (
            crate::CODE_STORE_ADD_DAUGHTER,
            add_daughter_body(&next, "snp", None),
        ),
        (
            crate::CODE_STORE_RETIRE_DAUGHTER,
            retire_body(&DAUGHTER, 9_100),
        ),
        (
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            allow_body(&DAUGHTER, &OPERATOR, &binding()),
        ),
    ];
    let mut events = std::collections::BTreeSet::new();
    for (i, (m, body)) in calls.into_iter().enumerate() {
        let done = run(&s, multisig(), m, body.clone(), NOW);
        assert_eq!(done.status_code, 0, "call {i}");
        if i < 4 {
            events.extend(names(&done).into_iter().map(String::from));
        }
        for from in [operator(), testing::at(7)] {
            assert_refused(&run(&s, from, m, body.clone(), NOW), 1001);
        }
    }
    let miner_code = [
        "tee.code.locked",
        "tee.code.selected",
        "tee.release.added",
        "tee.release.admitted",
        "tee.release.body",
        "tee.release.retiring",
    ];
    assert!(events.iter().eq(miner_code.iter()), "{events:?}");
    for from in [multisig(), operator(), testing::at(7)] {
        assert_no_effect(&s, &run(&s, from, method::RECEIVE, empty(), NOW));
    }
}

/// K3, K4: a refused publication, retirement, lock, upgrade or top-up has the code 1001, 1002
/// or 1004, and no effect.
#[test]
fn the_miner_code_calls_refuse_with_three_codes() {
    let s = ready();
    let empty = || tee_market_api::RECEIVE_BODY.to_vec();
    let more = || publication(0x41, &[]).to_body();
    let own = [
        (method::CODE_STORE_ADD, more()),
        (method::CODE_STORE_RETIRE, cutoff(0x51, 9_100)),
        (method::LOCK_CODE, empty()),
        (method::CODE_UPGRADE, upgrade()),
        (method::RECEIVE, empty()),
    ];
    let mut codes = std::collections::BTreeSet::new();
    let mut refused = |out: MessageOutput, code: u32| {
        assert_refused(&out, code);
        codes.insert(out.status_code);
    };
    for (m, body) in own {
        if m != method::RECEIVE {
            refused(run(&s, testing::at(7), m, body.clone(), NOW), 1001);
        }
        let longer = [&body[..], &[0]].concat();
        refused(run(&s, multisig(), m, longer, NOW), 1002);
        let mut foreign = funded_call(avm(me()), Caller::Internal(multisig()), m, body, NOW);
        foreign.value = vec![(3, 1)];
        foreign.balance = foreign.value.clone();
        refused(testing::call::<CodeStore>(&s, foreign), 1002);
    }
    refused(run(&s, multisig(), 1, empty(), NOW), 1002);
    let retire = |id: u8, at| (method::CODE_STORE_RETIRE, cutoff(id, at));
    let (m, body) = retire(0x59, 9_100);
    refused(run(&s, multisig(), m, body, NOW), 1002);
    let (m, body) = retire(0x51, 9_000);
    let past = testing::state(&run(&s, multisig(), m, body, NOW));
    let (m, body) = retire(0x51, 9_100);
    refused(run(&past, multisig(), m, body.clone(), NOW), 1002);
    let locked = testing::state(&run(&s, multisig(), method::LOCK_CODE, empty(), NOW));
    refused(
        run(&locked, multisig(), method::CODE_UPGRADE, upgrade(), NOW),
        1001,
    );
    let full = padded(4_194_304);
    refused(patched(&full, m, body, NOW), 1004);
    refused(patched(&full, method::CODE_STORE_ADD, more(), NOW), 1004);
    assert!(codes.into_iter().eq([1001, 1002, 1004]));
}

/// K3: a publication and a retirement that fill the account data exactly are done; with one byte
/// less room each is full.
#[test]
fn a_publication_and_a_retirement_take_the_last_byte_of_the_state() {
    let more = publication(0x41, &[]);
    let retire = cutoff(0x51, 9_100);
    for (m, body, size) in [
        (
            method::CODE_STORE_ADD,
            more.to_body(),
            more.to_bytes().len(),
        ),
        (method::CODE_STORE_RETIRE, retire, 40),
    ] {
        let fits = padded(4_194_304 - size);
        let out = patched(&fits, m, body.clone(), NOW);
        assert_eq!(testing::applied(&fits, &out).len(), 4_194_304);
        let over = padded(4_194_304 - size + 1);
        assert_refused(&patched(&over, m, body, NOW), 1004);
    }
}

/// X3: the call names the platform, the release and the digest of its manifest, and both hosting
/// profiles are good; else no row is stored.
#[test]
fn an_admission_that_differs_from_its_manifest_stores_no_row() {
    let s = add(&fresh(), &publication(0x40, &[(platform::SNP, 0x51)]));
    let miner = [0x51; 32];
    let good = manifest(&DAUGHTER, "snp", Some(&miner));
    let own = network_release();
    let text = |body: &[u8]| String::from_utf8(body[4..].to_vec()).unwrap();
    let admit = |body: Vec<u8>| run(&s, multisig(), crate::CODE_STORE_ADD_DAUGHTER, body, NOW);
    let body = opening_body(&DAUGHTER, "snp", &good, &own, Some(&miner));
    assert_eq!(
        daughters(&testing::state(&admit(body.clone())))
            .releases
            .len(),
        1
    );
    let plain = manifest(&DAUGHTER, "snp", None);
    let other = plain.sha256();
    let mut bad = good.clone();
    bad.hosting_profiles[1].platform = "tdx".into();
    bad.hosting_profiles[1].launch = "dstack".into();
    for body in [
        opening_body(&DAUGHTER, "tdx", &good, &own, Some(&miner)),
        opening_body(&DAUGHTER, "tdx", &plain, &own, None),
        opening_body(&[0xd2; 32], "snp", &good, &own, Some(&miner)),
        opening_body(&DAUGHTER, "snp", &good, &own, None),
        abi(&text(&body).replacen(&hexs(&good.sha256()), &hexs(&other), 1)),
        opening_body(&DAUGHTER, "snp", &bad, &own, Some(&miner)),
    ] {
        assert_ne!(
            body,
            opening_body(&DAUGHTER, "snp", &good, &own, Some(&miner))
        );
        assert_refused(&admit(body), 1002);
    }
}

/// X3: a release has one row for each of its profiles, the direct one alone with a CSP and a
/// miner release. The rows stay as they are when the release comes without its manifest, again
/// with another profile, or after its cutoff.
#[test]
fn the_rows_of_a_release_never_change() {
    let miner = [0x51; 32];
    let s = add(&fresh(), &publication(0x40, &[(platform::SNP, 0x51)]));
    let admit = |state: &[u8], body: Vec<u8>, time: u32| {
        run(
            state,
            multisig(),
            crate::CODE_STORE_ADD_DAUGHTER,
            body,
            time,
        )
    };
    let body = add_daughter_body(&DAUGHTER, "snp", Some(&miner));
    let s2 = testing::state(&admit(&s, body.clone(), NOW));
    let rows = daughters(&s2).releases[0].profiles.clone();
    assert_eq!(rows.len(), 2);
    let module = module_profile(&DAUGHTER).sha256();
    let direct = direct_profile(&DAUGHTER, &miner).sha256();
    let row = |id: &Hash| rows.iter().find(|r| r.profile_sha256 == *id).unwrap();
    assert_eq!(row(&module).provider_id, b"vpsbg");
    assert_eq!(row(&module).direct, None);
    assert_eq!(row(&direct).provider_id, b"direct");
    assert_eq!(row(&direct).direct, Some((b"cloud-a".to_vec(), miner)));
    assert_ne!(row(&module).route, row(&direct).route);
    for r in &rows {
        assert_eq!(r.platform, platform::SNP);
        assert_eq!(r.launch, rows[0].launch);
        assert_eq!(r.adapter_release_id, [0xad; 32]);
    }
    let text = String::from_utf8(body[4..].to_vec()).unwrap();
    let start = text.find(r#""manifest":"#).unwrap();
    let end = text.find(r#""manifest_sha256":"#).unwrap();
    let bare = abi(&format!("{}{}", &text[..start], &text[end..]));
    assert_refused(&admit(&s, bare, NOW), 1002);
    let another = add_daughter_body(&DAUGHTER, "snp", None);
    assert_refused(&admit(&s2, another.clone(), NOW), 1002);
    let cutoff = run(
        &s2,
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, 9_100),
        NOW,
    );
    let s3 = testing::state(&cutoff);
    for body in [body, another] {
        assert_refused(&admit(&s3, body, 9_101), 1002);
    }
    assert_eq!(daughters(&s3).releases[0].profiles, rows);
}

/// X27: the event of an admission names the manifest by its digest and no list; a reader finds
/// the exact manifest in the input of the call, also when the state is full with it.
#[test]
fn the_admission_event_leads_to_the_manifest_of_its_call() {
    let id: Hash = [0xd2; 32];
    let body = add_daughter_body(&id, "snp", None);
    let s = ready();
    let growth = testing::state(&run(
        &s,
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        body.clone(),
        NOW,
    ))
    .len()
        - s.len();
    let fits = padded(4_194_304 - growth);
    let out = patched(&fits, crate::CODE_STORE_ADD_DAUGHTER, body.clone(), NOW);
    assert_eq!(testing::applied(&fits, &out).len(), 4_194_304);
    let fields = testing::fields(&out.event_intents[0]);
    let keys: Vec<_> = fields.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(keys, ["manifest_sha256", "platform", "release_id"]);
    let input = common::json::abi(&body).unwrap();
    let common::json::Kind::Obj(members) = &input.kind else {
        panic!("an object")
    };
    let (_, linked) = members.iter().find(|m| m.0 == b"manifest").unwrap();
    let linked = DaughterManifest::from_canonical(&linked.canonical()).unwrap();
    assert_eq!(fields[0].1, linked.sha256());
    assert_eq!(linked, manifest(&id, "snp", None));
}

/// X3: an order is allowed for the serving pair alone, not for the generation before or after it
/// nor for another module release.
#[test]
fn an_order_is_allowed_for_the_serving_pair_alone() {
    let s = add(&fresh(), &publication(0x3f, &[]));
    let s = add(&s, &publication(0x40, &[(platform::SNP, 0x51)]));
    let body = add_daughter_body(&DAUGHTER, "snp", None);
    let s = testing::state(&run(
        &s,
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        body,
        NOW,
    ));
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
    assert_eq!(allow(0x40, 2).status_code, 0);
    for (module, generation) in [(0x40, 1), (0x40, 3), (0x3f, 2), (0x3f, 1)] {
        assert_refused(&allow(module, generation), 1005);
    }
}

/// Interfaces section 2: the certified digest is over the nine members with decimal strings. Another
/// module release that relays the delivery does not change it, and the digest over the text of the
/// notification stands nowhere.
#[test]
fn the_certified_digest_is_not_that_of_the_notification() {
    let f = Fields {
        order: 12,
        wallet: core::array::from_fn(|i| i as u8),
        ..fields()
    };
    let first = deliver(&ready(), &f, None, NOW);
    let s = testing::state(&first);
    let digest = |state: &[u8]| daughters(state).pending[0].digest;
    assert_eq!(digest(&s), certified_digest(&f));
    let s = add(&s, &publication(0x41, &[]));
    let relayed = Fields {
        submitting: [0x41; 32],
        ..f.clone()
    };
    let second = deliver(&s, &relayed, Some("record"), NOW);
    let after = testing::state(&second);
    assert_eq!(digest(&after), certified_digest(&f));
    for (out, state) in [(&first, &s), (&second, &after)] {
        let [m] = &out.outbound_intents[..] else {
            panic!("one notification: {out:?}")
        };
        let native = common::crypto::sha256(&m.body[4..]);
        assert_ne!(native, certified_digest(&f));
        assert!(!state.windows(32).any(|w| w == native));
        let events = out.event_intents.iter();
        assert!(events
            .flat_map(testing::fields)
            .all(|(_, value)| value != native));
    }
}

/// X3: a daughter cutoff moves to an earlier or a later time, and each associated order contract
/// gets the new one; another account leaves it.
#[test]
fn a_moved_daughter_cutoff_reaches_its_order_contract() {
    let mut s = ready();
    for at in [9_500, 9_100, 9_300] {
        let body = retire_body(&DAUGHTER, at);
        let call = |from| {
            let m = crate::CODE_STORE_RETIRE_DAUGHTER;
            run(&s, from, m, body.clone(), NOW)
        };
        assert_refused(&call(testing::at(7)), 1001);
        assert_refused(&call(operator()), 1001);
        let out = call(multisig());
        let [m] = &out.outbound_intents[..] else {
            panic!("one message: {out:?}")
        };
        assert_eq!(m.destination, avm(order_of(&OPERATOR)));
        assert_eq!(m.body, body);
        s = testing::state(&out);
        assert_eq!(daughters(&s).releases[0].retire_at, Some(at));
    }
}
