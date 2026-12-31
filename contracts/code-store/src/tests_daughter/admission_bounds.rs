//! What a daughter release opening, a hosting row and one admission call may not exceed.
use super::*;

/// Extensions X27: the service and order package ids of the NetworkRelease equal those of the
/// manifest's ServiceBinding.
#[test]
fn an_opening_with_another_package_is_refused() {
    let s = add(&fresh(), &publication(0x40, &[(platform::SNP, 0x51)]));
    // The manifest names its own NetworkRelease digest; only the named members differ.
    let call = |release: &NetworkRelease, manifest: &mut DaughterManifest| {
        manifest.network_release_sha256 = release.sha256();
        let body = opening_body(&DAUGHTER, "snp", manifest, release, None);
        run(&s, multisig(), crate::CODE_STORE_ADD_DAUGHTER, body, NOW)
    };
    let own = || manifest(&DAUGHTER, "snp", None);
    assert_eq!(call(&network_release(), &mut own()).status_code, 0);
    let mut other = network_release();
    other.order_package = [0x0d; 32];
    let mut both = own();
    both.service_binding.order_package = [0x0d; 32];
    assert_eq!(
        call(&other, &mut both).status_code,
        0,
        "one package in both"
    );
    assert_refused(&call(&other, &mut own()), status::MALFORMED);
    assert_refused(&call(&network_release(), &mut both), status::MALFORMED);
    let mut other = network_release();
    other.service_package = [0x5d; 32];
    assert_refused(&call(&other, &mut own()), status::MALFORMED);
}

/// Extensions X27: an admission that does not fit the native account data is refused whole; the
/// whitelist is never cut to make room.
#[test]
fn an_opening_beyond_the_native_state_limit_is_refused_and_cuts_nothing() {
    const SECOND: Hash = [0xd2; 32];
    let call = |state: &[u8]| {
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            crate::CODE_STORE_ADD_DAUGHTER,
            add_daughter_body(&SECOND, "snp", None),
            NOW,
        );
        c.mode = StateOutputMode::DataPatchList;
        testing::call::<CodeStore>(state, c)
    };
    let small = ready();
    let growth = testing::applied(&small, &call(&small)).len() - small.len();
    let fits = padded(4_194_304 - growth);
    let full = testing::applied(&fits, &call(&fits));
    assert_eq!(full.len(), 4_194_304);
    let before = daughters(&fits).releases;
    let after = daughters(&full).releases;
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(after[..before.len()], before[..]);
    assert_eq!(after[before.len()].release_id, SECOND);
    assert_refused(&call(&padded(4_194_304 - growth + 1)), status::FULL);
}

/// Extensions X29: an operator is allowed only for a module-route row; the direct VLEK row of
/// the same release has no module that could serve it.
#[test]
fn a_direct_vlek_row_is_never_allowed_to_an_operator() {
    let miner = [0x51; 32];
    let s = add(&fresh(), &publication(0x40, &[(platform::SNP, 0x51)]));
    let s = testing::state(&run(
        &s,
        multisig(),
        crate::CODE_STORE_ADD_DAUGHTER,
        add_daughter_body(&DAUGHTER, "snp", Some(&miner)),
        NOW,
    ));
    let module = module_profile(&DAUGHTER).sha256();
    let direct = direct_profile(&DAUGHTER, &miner).sha256();
    let stored: Vec<_> = daughters(&s).releases[0]
        .profiles
        .iter()
        .map(|p| p.profile_sha256)
        .collect();
    assert!(stored.contains(&module) && stored.contains(&direct));
    let allow = |profile: &Hash| {
        let body = String::from_utf8(allow_body(&DAUGHTER, &OPERATOR, &binding())[4..].to_vec());
        let body = body.unwrap().replacen(&hexs(&module), &hexs(profile), 1);
        run(
            &s,
            multisig(),
            crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
            abi(&body),
            NOW,
        )
    };
    assert_eq!(allow(&module).status_code, 0);
    assert_refused(&allow(&direct), status::MALFORMED);
}

/// GOSH Sandbox §8 and M C10.1: the literal names and the class of the daughter release events,
/// each within the 500 bytes of an ordinary event.
#[test]
fn the_daughter_release_events_have_their_literal_names_class_and_size() {
    let s = add(&fresh(), &publication(0x40, &[(platform::SNP, 0x51)]));
    let vlek = add_daughter_body(&DAUGHTER, "snp", Some(&[0x51; 32]));
    let admitted = run(&s, multisig(), crate::CODE_STORE_ADD_DAUGHTER, vlek, NOW);
    let s = testing::state(&admitted);
    let body = allow_body(&DAUGHTER, &OPERATOR, &binding());
    let allowed = run(
        &s,
        multisig(),
        crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
        body,
        NOW,
    );
    let retiring = run(
        &testing::state(&allowed),
        multisig(),
        crate::CODE_STORE_RETIRE_DAUGHTER,
        retire_body(&DAUGHTER, u64::from(NOW) + 100),
        NOW,
    );
    for (out, name) in [
        (&admitted, "tee.daughter_release.admitted"),
        (&allowed, "tee.daughter_order.allowed"),
        (&retiring, "tee.daughter_release.retiring"),
    ] {
        let event = &out.event_intents[0];
        if name == "tee.daughter_release.admitted" {
            assert!(!testing::joined_numbered(
                &out.event_intents,
                "tee.daughter_release.body",
                "data"
            )
            .is_empty());
        } else {
            assert_eq!(out.event_intents.len(), 1);
        }
        assert_eq!(event.event_name, name);
        assert_eq!(event.event_class, 1300);
        assert_eq!(event.topics, [me().0.to_vec()]);
        assert!(testing::event_size(event) <= 500);
    }
}

/// M C10: one call admits at most 200 releases, whose verifier and order messages have at most
/// 655,360 bytes; the next release that would pass either bound waits for the next call.
#[test]
fn one_call_admits_at_most_200_releases_and_655360_message_bytes() {
    let batch = |count: usize, csp: usize, padding: usize| {
        let mut a = publication(0x40, &[]);
        a.csp_ids = format!("[\"{}\"]", "c".repeat(csp)).into_bytes();
        a.miner_releases = (0..count)
            .map(|i| {
                let mut release_id = [0x70; 32];
                release_id[..4].copy_from_slice(&(i as u32).to_le_bytes());
                MinerRelease {
                    platform: platform::SNP,
                    release: Release {
                        release_id,
                        measurements: format!(
                            "{{\"p\":\"{}\"}}",
                            "x".repeat(if i == 0 { padding } else { 0 })
                        )
                        .into_bytes(),
                    },
                }
            })
            .collect();
        let mut c = funded_call(
            avm(me()),
            Caller::Internal(multisig()),
            method::CODE_STORE_ADD,
            a.to_body(),
            NOW,
        );
        c.mode = StateOutputMode::DataPatchList;
        let out = testing::call::<CodeStore>(&fresh(), c);
        assert_eq!(out.status_code, 0);
        assert!(out.event_intents.len() <= 256);
        assert!(out
            .event_intents
            .iter()
            .all(|e| testing::event_size(e) <= 500));
        let admitted = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == "tee.release.admitted")
            .count();
        // The native header of an outbound message without currencies has 98 bytes.
        let sizes: Vec<_> = out
            .outbound_intents
            .iter()
            .filter(|m| m.method_id != method::CODE_STORE_ADD)
            .map(|m| 98 + m.body.len())
            .collect();
        let continues = out.outbound_intents.len() > sizes.len();
        (admitted, sizes, continues)
    };
    // The module is the first release of the publication.
    let (admitted, _, continues) = batch(126, 1, 0);
    assert_eq!((admitted, continues), (127, false));
    let (admitted, _, continues) = batch(127, 1, 0);
    assert_eq!((admitted, continues), (127, true));
    // Large bodies hit the same event cap earlier, without exceeding the native message bound.
    for padding in [0, 10_000, 20_000] {
        let (admitted, sizes, continues) = batch(199, 5_000, padding);
        assert!(admitted > 0 && admitted < 127 && continues);
        assert!(sizes.iter().sum::<usize>() <= 655_360);
    }
}
