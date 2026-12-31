//! Who tops up the store, the literal admission of a module, and the size of each store event.
use super::*;

/// K3, N1: anyone tops the store up; the credit changes nothing and sends nothing.
#[test]
fn a_stranger_tops_up_the_store() {
    let s = fresh();
    for from in [
        Caller::Internal(testing::at(7)),
        Caller::External([0x37; 32]),
    ] {
        let body = tee_market_api::RECEIVE_BODY.to_vec();
        let mut c = funded_call(avm(me()), from, method::RECEIVE, body, NOW);
        c.value = vec![(2, 5_000)];
        c.balance = vec![(2, 5_000)];
        let out = testing::call::<CodeStore>(&s, c);
        assert_eq!(out.status_code, 0);
        assert_eq!(testing::state(&out), s);
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
        assert!(out.callback_intents.is_empty());
    }
}

/// K3, V2: the first admission is the module's: to the Nitro verifier, with `module` true and no
/// CSP; the miner release that follows has `module` false.
#[test]
fn the_admission_of_a_module_is_exact() {
    let r = release(1, &[platform::SNP]);
    let out = add(&fresh(), Caller::Internal(multisig()), &r);
    let admission = |release: &Release, csp: &str, module: bool| {
        let id: String = release
            .release_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let measurements = core::str::from_utf8(&release.measurements).unwrap();
        k1::abi_bytes(
            format!(
                r#"{{"csp_ids":{csp},"measurements":{measurements},"module":{module},"release_id":"{id}"}}"#
            )
            .as_bytes(),
        )
    };
    let nitro = avm(k1::verifier(&shared(), platform::NITRO).unwrap());
    let first = &out.outbound_intents[0];
    assert_eq!(
        (first.destination, first.method_id),
        (nitro, method::TEE_ADMIT)
    );
    assert_eq!(first.body, admission(&r.module, "[]", true));
    let snp = &r.miner_releases[0].release;
    let second = &out.outbound_intents[1];
    assert_eq!(second.body, admission(snp, r#"["cloud-a"]"#, false));
}

/// N1: every event of the store fits the 500 bytes of an AVM event, with its largest fields.
#[test]
fn every_store_event_fits_the_avm_limit() {
    let from = || Caller::Internal(multisig());
    let added = add(
        &fresh(),
        from(),
        &release(0x1f, &[platform::NITRO, platform::TDX]),
    );
    let s = testing::state(&added);
    let call = |method, body| {
        testing::call::<CodeStore>(&s, funded_call(avm(me()), from(), method, body, NOW))
    };
    let retire = RetireArgs {
        release_id: [2; 32],
        retire_at: u64::MAX,
    };
    let retired = call(method::CODE_STORE_RETIRE, retire.to_body());
    let locked = call(method::LOCK_CODE, tee_market_api::RECEIVE_BODY.to_vec());
    let mut names = std::collections::BTreeSet::new();
    let outputs = [added, retired, locked];
    for e in outputs.iter().flat_map(|o| &o.event_intents) {
        assert!(testing::event_size(e) <= 500, "{}", e.event_name);
        names.insert(e.event_name.as_str());
    }
    let expected = [
        "tee.code.locked",
        "tee.release.added",
        "tee.release.admitted",
        "tee.release.body",
        "tee.release.retiring",
    ];
    assert_eq!(names.into_iter().collect::<Vec<_>>(), expected);
}

/// K4: the upgrade by the multisig publishes the selected code and its hash as the call names them.
#[test]
fn an_upgrade_publishes_the_code_id_and_the_code_hash_of_the_call() {
    let body = [&b"ACUG"[..], &[33; 32], &[44; 32], &[0; 4]].concat();
    let by = Caller::Internal(multisig());
    let mut upgrade = funded_call(avm(me()), by, method::CODE_UPGRADE, body, NOW);
    upgrade.mode = StateOutputMode::DataPatchList;
    let out = testing::call::<CodeStore>(&fresh(), upgrade);
    assert_eq!(out.status_code, 0);
    let [event] = &out.event_intents[..] else {
        panic!("one event: {out:?}")
    };
    assert_eq!(event.event_name, "tee.code.selected");
    assert_eq!(event.topics, [me().0[..32].to_vec(), me().0[32..].to_vec()]);
    assert_eq!(
        testing::fields(event),
        [
            ("code_hash".into(), vec![44; 32]),
            ("selected_code_id".into(), vec![33; 32]),
        ]
    );
}
