//! NACKL §4 and §10: the values of the root's events that a reader of the chain counts with.
use super::*;

/// The fields of the one event `name`; a first tap of an epoch also announces the epoch.
fn event_of(o: &MessageOutput, name: &str) -> Vec<(String, Vec<u8>)> {
    let named: Vec<_> = o
        .event_intents
        .iter()
        .filter(|e| e.event_name == name)
        .collect();
    let [e] = named[..] else { panic!("one {name}") };
    assert_eq!(e.topics, [me().0.to_vec()]);
    testing::fields(e)
}

/// The event has the whole new list, which replaces the old one, and not only what is new in it.
#[test]
fn the_accepted_codes_are_published_as_the_list_that_replaces_the_old_one() {
    let mut s = configured(1_000);
    for codes in [vec![[0x0c; 32], [0x0d; 32]], vec![[0x0d; 32]]] {
        let set = call(
            multisig(),
            method::ROOT_SET_BOOSTS_CODES,
            codes.to_body(),
            1,
        );
        let (next, o) = ok(&s, set);
        assert_eq!(
            event_of(&o, "tee.mining_root.boosts_codes"),
            [("codes".to_string(), codes.concat())]
        );
        assert_eq!(
            st(&next)
                .votes
                .boosts_codes
                .iter()
                .map(|c| c.code)
                .collect::<Vec<_>>(),
            codes
        );
        s = next;
    }
}

#[test]
fn a_tap_publishes_its_amount_boosts_epoch_and_level() {
    let s = configured(1_000);
    let (s, _) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, true, 0, 0),
            1_010,
        ),
    );
    let (s, _) = ok(
        &s,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, false, 0, 3),
            1_010,
        ),
    );
    let (_, o) = ok(
        &s,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 1_000, 3, 77), 1_010),
    );
    assert_eq!(
        event_of(&o, "tee.mining_root.tap"),
        [
            ("amount".to_string(), 77u128.to_le_bytes().to_vec()),
            ("boosts".to_string(), boosts(1).0.to_vec()),
            ("epoch".to_string(), 1_000u64.to_le_bytes().to_vec()),
            ("level".to_string(), 3u64.to_le_bytes().to_vec()),
        ]
    );
}

/// NACKL §10: a level change publishes who changed, whether it joined, and both levels.
#[test]
fn a_join_and_a_level_change_publish_all_four_values() {
    let mut s = configured(1_000);
    for (join, old, new) in [(true, 0u8, 3u8), (false, 3, 5)] {
        let change = level(1, join, old, new);
        let change = call(boosts(1), method::ROOT_LEVEL_TRANSITION, change, 1_010);
        let (next, o) = ok(&s, change);
        assert_eq!(
            event_of(&o, "tee.mining_root.level"),
            [
                ("boosts".to_string(), boosts(1).0.to_vec()),
                ("join".to_string(), u64::from(join).to_le_bytes().to_vec()),
                (
                    "new_level".to_string(),
                    u64::from(new).to_le_bytes().to_vec()
                ),
                (
                    "old_level".to_string(),
                    u64::from(old).to_le_bytes().to_vec()
                ),
            ]
        );
        s = next;
    }
}

/// NACKL §4 and §10: the share of a claim names everything that its amount is counted from. The
/// coefficients come from the frozen TVM arithmetic, for one member of level 3 and one of level 5.
#[test]
fn a_share_publishes_all_nine_values() {
    let mut s = effective_population(&configured(1_000_000), &[(3, 1), (5, 1)]);
    for (n, at, work) in [(1, 3, 4), (2, 5, 7)] {
        let work = tap(n, 1_000, at, work);
        s = ok(&s, call(boosts(n), method::ROOT_GET_TAP, work, 1_010)).0;
    }
    let mut members = vec![0; MAMABOARD_VECTOR_SIZE];
    (members[3], members[5]) = (1, 1);
    let b = oracle::build_bclst(&oracle::to_umbnlst(&members));
    let d = 4 * u128::from(b[3]) + 7 * u128::from(b[5]);
    // The adjustment for each of the 330 seconds of the epoch.
    let basic: u128 = 1_000_000 * 330;
    let part = |work: u128| basic * work * u128::from(b[5]) / d;
    let claim = claim(2, 1_000, &[(5, 3), (5, 4)]);
    let (_, o) = ok(
        &s,
        funded(call(boosts(2), method::ROOT_TAP_REWARD, claim, 3_001)),
    );
    let word = |v: u64| v.to_le_bytes().to_vec();
    let wide = |v: u128| v.to_le_bytes().to_vec();
    assert_eq!(
        event_of(&o, "tee.mining_root.share"),
        [
            ("B".to_string(), word(b[5])),
            ("D".to_string(), wide(d)),
            ("amount".to_string(), wide(part(3) + part(4))),
            ("basic_reward".to_string(), wide(basic)),
            ("boosts".to_string(), boosts(2).0.to_vec()),
            ("epoch".to_string(), word(1_000)),
            ("level".to_string(), word(5)),
            ("portions".to_string(), word(2)),
            ("work".to_string(), wide(7)),
        ]
    );
}

/// K4: the upgrade by the multisig publishes the selected code and its hash as the call names them.
#[test]
fn an_upgrade_publishes_the_code_id_and_the_code_hash_of_the_call() {
    let body = [&b"ACUG"[..], &[33; 32], &[44; 32], &[0; 4]].concat();
    let (_, o) = ok(&fresh(), call(multisig(), method::CODE_UPGRADE, body, 1));
    let [e] = &o.event_intents[..] else {
        panic!("one event: {o:?}")
    };
    assert_eq!(e.event_name, "tee.code.selected");
    assert_eq!(e.topics, [me().0[..32].to_vec(), me().0[32..].to_vec()]);
    assert_eq!(
        testing::fields(e),
        [
            ("code_hash".to_string(), vec![44; 32]),
            ("selected_code_id".to_string(), vec![33; 32]),
        ]
    );
}

/// The service key arrives under either selector as one length word and 32 bytes, from the multisig alone.
#[test]
fn the_service_key_is_published_alike_under_both_selectors() {
    let s = configured(1_000);
    let point = |k: &[u8; 32]| ed25519_dalek::VerifyingKey::from_bytes(k).is_ok();
    let no_point = (0..=255u8).map(|n| [n; 32]).find(|k| !point(k)).unwrap();
    let mut key = [0x66; 32];
    key[0] = 0x58;
    assert!(point(&key), "the base point of the curve");
    let framed = |b: &[u8]| [&(b.len() as u32).to_le_bytes()[..], b].concat();
    for selector in [0x198d_642b_9bf0_924f, 0x5853_396d_c9d5_833d] {
        let (after, o) = ok(&s, call(multisig(), selector, framed(&key), 1));
        assert_eq!(o.event_intents.len(), 1);
        assert_eq!(
            event_of(&o, "tee.mining_root.boost_public_key"),
            [("public_key".to_string(), key.to_vec())]
        );
        assert_eq!(after, s);
        assert!(o.outbound_intents.is_empty());
        let other = call(a(8), selector, framed(&key), 1);
        refused(&s, other, status::UNAUTHORIZED);
        for wrong in [&key[..31], &[&key[..], &[0]].concat(), &no_point] {
            let bad = call(multisig(), selector, framed(wrong), 1);
            refused(&s, bad, status::MALFORMED);
        }
    }
}

#[test]
fn epoch_selection_follows_the_block_including_when_chain_time_stands_still() {
    let mut state = configured(1_000);
    for (block, time, epoch, total) in [
        (5_999, T0, 5_000, 1),
        (6_000, T0 + 1, 6_000, 1),
        (6_999, T0 + 2, 6_000, 2),
        (7_000, T0 + 3, 7_000, 1),
        (7_001, T0 + 3_603, 7_000, 2),
    ] {
        let c = at(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, epoch, 0, 1),
            block,
            time,
        );
        let (after, _) = ok(&state, c);
        let latest = st(&after).taps.into_iter().max_by_key(|r| r.epoch).unwrap();
        assert_eq!((latest.epoch, latest.taps[0]), (epoch, total));
        state = after;
    }
}

#[test]
fn each_parameter_write_has_one_internal_readiness_and_one_external_reward() {
    let mut bytes = unconfigured();
    for adjustment in [17, 91] {
        let (next, out) = ok(
            &bytes,
            call(
                multisig(),
                method::ROOT_SET_PARAMS,
                config(adjustment).to_body(),
                1,
            ),
        );
        assert_eq!(out.event_intents.len(), 2);
        let external = &out.event_intents[0];
        let internal = &out.event_intents[1];
        assert_eq!(external.event_name, "tee.mining_root.reward");
        assert_eq!(external.kind, EventKind::External);
        assert_eq!(
            testing::field(external, "reward_adjustment"),
            Some(adjustment)
        );
        assert_eq!(internal.event_name, "tee.mining_root.reward_ready");
        assert_eq!(internal.kind, EventKind::Internal);
        assert_eq!(
            internal.fields_binary,
            common::event_fields(&[("configured", EventValue::U64(1))])
        );
        bytes = next;
    }
}

#[test]
fn an_invalid_code_list_cannot_replace_the_previous_admission_or_publish_one() {
    let a = [0x31u8; 32];
    let b = [0x32u8; 32];
    let mut state = configured(1_000);
    for list in [vec![a], vec![a, b], vec![b]] {
        let change = call(multisig(), method::ROOT_SET_BOOSTS_CODES, list.to_body(), 1);
        let (next, out) = ok(&state, change);
        assert_eq!(
            out.event_intents.len(),
            if cfg!(feature = "provider-eligibility-prototype") {
                2
            } else {
                1
            }
        );
        assert_eq!(
            event_of(&out, "tee.mining_root.boosts_codes"),
            [("codes".to_string(), list.concat())]
        );
        assert_eq!(
            st(&next)
                .votes
                .boosts_codes
                .iter()
                .map(|x| x.code)
                .collect::<Vec<_>>(),
            list
        );
        for bad in [vec![], vec![a, b, [0x33; 32]], vec![a, a], vec![[0; 32]]] {
            refused(
                &next,
                call(multisig(), method::ROOT_SET_BOOSTS_CODES, bad.to_body(), 1),
                status::MALFORMED,
            );
        }
        state = next;
    }
}

#[test]
fn the_lock_publishes_the_selected_code_exactly_once_and_bars_the_same_multisig() {
    let source = fresh();
    let lock = |who| {
        call(
            who,
            method::LOCK_CODE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            1,
        )
    };
    refused(&source, lock(a(8)), status::UNAUTHORIZED);
    let (locked, first) = ok(&source, lock(multisig()));
    assert_eq!(first.event_intents.len(), 1);
    assert_eq!(
        event_of(&first, "tee.code.locked"),
        [("selected_code_id".to_string(), vec![8; 32])]
    );
    assert!(st(&locked).code_locked);
    let repeat = testing::call::<MiningRoot>(&locked, lock(multisig()));
    assert_eq!(repeat.status_code, 0);
    assert!(repeat.event_intents.is_empty());
    let mut body = b"ACUG".to_vec();
    body.extend([33; 32]);
    body.extend([44; 32]);
    body.extend(0u32.to_le_bytes());
    let upgrade = call(multisig(), method::CODE_UPGRADE, body, 1);
    let out = testing::call::<MiningRoot>(&locked, upgrade);
    assert_eq!(out.status_code, status::UNAUTHORIZED);
    assert!(out.code_upgrade_intent.is_none());
}

#[test]
fn a_new_reward_configuration_preserves_both_epoch_records_and_the_level_counts() {
    let mut raw = effective_population(&configured(1_000), &[(0, 1), (2, 2)]);
    for (epoch, level, units) in [(0, 0, 7), (1_000, 2, 19)] {
        raw = ok(
            &raw,
            call(
                boosts(1),
                method::ROOT_GET_TAP,
                tap(1, epoch, level, units),
                epoch as u32 + 10,
            ),
        )
        .0;
    }
    let before = st(&raw);
    assert_eq!(before.taps.len(), 2);
    let next = config(2_000);
    let (updated, _) = ok(
        &raw,
        call(multisig(), method::ROOT_SET_PARAMS, next.to_body(), 1_020),
    );
    let after = st(&updated);
    assert_eq!(after.taps, before.taps);
    assert_eq!(after.levels, before.levels);
    assert_eq!(after.reward, next);
}

#[test]
fn the_first_configuration_pays_work_from_its_own_epoch_at_the_same_root() {
    let original = unconfigured();
    let settings = config(1_000);
    let (set, _) = ok(
        &original,
        call(multisig(), method::ROOT_SET_PARAMS, settings.to_body(), 1),
    );
    let configured = st(&set);
    assert_eq!(configured.reward, settings);
    assert_eq!(k1::mining_root(&configured.shared), me());
    let joined = effective_population(&set, &[(0, 1)]);
    let (worked, _) = ok(
        &joined,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 0, 5), 10),
    );
    assert_eq!(st(&worked).taps[0].taps[0], 5);
    let request = funded(call(
        boosts(1),
        method::ROOT_TAP_REWARD,
        claim(1, 0, &[(0, 5)]),
        2_001,
    ));
    let (paid, out) = ok(&worked, request);
    assert_eq!(requested_nackl(&out), 330_000);
    assert_eq!(st(&paid).reward.reward_sum, settings.reward_sum + 330_000);
}

#[test]
fn the_two_claims_keep_the_old_vector_while_the_second_epoch_uses_the_new_population() {
    let mut before = st(&configured(1_000));
    before.levels[48] = 20_000;
    before.levels[72] = 1;
    let mut raw = before.to_bytes();
    for (seller, tier) in [(1, 72), (2, 48)] {
        raw = ok(
            &raw,
            call(
                boosts(seller),
                method::ROOT_GET_TAP,
                tap(seller, 0, tier, 1_000),
                10,
            ),
        )
        .0;
    }
    let frozen = st(&raw).taps[0].coefficients;
    for (seller, tier, payout) in [(1, 72, 293_306), (2, 48, 36_693)] {
        let c = funded(call(
            boosts(seller),
            method::ROOT_TAP_REWARD,
            claim(seller, 0, &[(tier, 1_000)]),
            2_001 + u32::from(seller),
        ));
        let (after, minted) = ok(&raw, c);
        assert_eq!(requested_nackl(&minted), payout);
        raw = ok(
            &after,
            call(
                boosts(seller),
                method::ROOT_LEVEL_TRANSITION,
                level(seller, false, tier, 0),
                2_003 + 2 * u32::from(seller),
            ),
        )
        .0;
        assert_eq!(st(&raw).taps[0].coefficients, frozen);
    }
    let (after, _) = ok(
        &raw,
        call(boosts(2), method::ROOT_GET_TAP, tap(2, 3_000, 0, 1), 3_010),
    );
    let state = st(&after);
    let next = state.taps.iter().find(|e| e.epoch == 3_000).unwrap();
    assert_eq!(next.coefficients.len(), 200);
    assert_ne!(next.coefficients, frozen);
    assert_eq!(state.taps[0].coefficients, frozen);
    let reference = effective_population(&configured(1_000), &[(0, 2), (48, 19_999)]);
    let control = ok(
        &reference,
        call(boosts(2), method::ROOT_GET_TAP, tap(2, 3_000, 0, 1), 3_010),
    )
    .0;
    assert_eq!(
        next.coefficients,
        st(&control).taps.last().unwrap().coefficients
    );
}

#[test]
fn a_new_epoch_prunes_five_then_two_and_never_resurrects_a_removed_claim() {
    let mut original = st(&configured(1_000));
    original.epoch_start = 6_000;
    original.taps = (0..7)
        .map(|i| TapEpoch {
            epoch: i * 1_000,
            basic_reward: 10,
            taps: [1; MAMABOARD_LEVELS],
            coefficients: [1; MAMABOARD_VECTOR_SIZE],
        })
        .collect();
    let mut bytes = original.to_bytes();
    for (epoch, expected) in [
        (14_000, vec![5_000, 6_000, 14_000]),
        (15_000, vec![14_000, 15_000]),
    ] {
        let new = call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, epoch, 0, 1),
            epoch as u32 + 10,
        );
        bytes = ok(&bytes, new).0;
        let recorded: Vec<_> = st(&bytes).taps.iter().map(|t| t.epoch).collect();
        assert_eq!(recorded, expected);
    }
    let old = funded(call(
        boosts(1),
        method::ROOT_TAP_REWARD,
        claim(1, 0, &[(0, 1)]),
        15_011,
    ));
    let (after, output) = ok(&bytes, old);
    assert_eq!(after, bytes);
    assert!(output.outbound_intents.is_empty() && output.event_intents.is_empty());
}

#[test]
fn a_hundred_boosts_change_the_counts_without_adding_a_wallet_directory() {
    let blank = fresh();
    let mut current = blank.clone();
    let mut occupied = None;
    for seller in 1..=100 {
        let body = level(seller, true, 0, 3);
        let seq = u32::from(seller);
        let sender = boosts(seller);
        for who in [boosts(seller + 1), k1::wallet(&shared(), &key(seller))] {
            refused(
                &current,
                call(who, method::ROOT_LEVEL_TRANSITION, body.clone(), seq),
                status::UNAUTHORIZED,
            );
        }
        current = ok(
            &current,
            call(sender, method::ROOT_LEVEL_TRANSITION, body, seq),
        )
        .0;
        assert_eq!(st(&current).levels[3], i64::from(seller));
        assert_eq!(current.len(), *occupied.get_or_insert(current.len()));
    }
    for seller in 1..=100 {
        assert!(!current.windows(32).any(|bytes| bytes == key(seller)));
    }
}

#[test]
fn the_oldest_payable_epoch_still_pays_at_block_five_thousand_nine_hundred_ninety_nine() {
    let source = effective_population(&configured(1_000), &[(0, 1)]);
    let work = |epoch| call(boosts(1), method::ROOT_GET_TAP, tap(1, epoch, 0, 5), 5_910);
    let (active, _) = ok(&source, work(5_000));
    let (backfilled, _) = ok(&active, work(0));
    refused(&backfilled, work(6_000), status::MALFORMED);
    let cash = funded(call(
        boosts(1),
        method::ROOT_TAP_REWARD,
        claim(1, 0, &[(0, 5)]),
        5_999,
    ));
    let (_, out) = ok(&backfilled, cash);
    assert_eq!(requested_nackl(&out), 330_000);
}

#[test]
fn the_eligibility_page_count_handles_the_empty_full_and_one_over_cases() {
    let name = tee_market_api::ModelName::new(b"model").unwrap();
    let book = k1::book(&shared(), &name, 0);
    let args = tee_market_api::EligibilityList {
        model_hash: common::crypto::sha256(b"model"),
        model_name: name,
        flags: 0,
    };
    for (count, lengths) in [(0, vec![0]), (64, vec![64]), (65, vec![64, 1])] {
        let mut state = st(&fresh());
        state.votes.listed = (0..count)
            .map(|id| vote::Listed {
                endpoint: [id + 1; 32],
                admitted_epoch: 0,
                admitted_at: 1,
                removed: None,
            })
            .collect();

        let mut query = call(book, method::ROOT_ELIGIBILITY_LIST, args.to_body(), 10);
        query.value = vec![(
            SHELL_CURRENCY_ID,
            tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING * lengths.len() as u128,
        )];
        let (_, out) = ok(&state.to_bytes(), query);
        assert_eq!(out.outbound_intents.len(), lengths.len());
        for (i, (send, size)) in out.outbound_intents.iter().zip(lengths).enumerate() {
            assert_eq!(send.destination, avm(book));
            let page = tee_market_api::EligibilityPage::from_body(&send.body).unwrap();
            assert_eq!(page.start as usize, i * 64);
            assert_eq!(page.seq, state.votes.changes());
            assert_eq!(send.method_id, method::BOOK_ELIGIBILITY_PAGE);
            assert_eq!(send.method_id, method::BOOK_ELIGIBILITY_PAGE);
            assert_eq!(send.method_id, method::BOOK_ELIGIBILITY_PAGE);
            assert!(send.extra.is_empty());
            assert_eq!(page.more, i + 1 < out.outbound_intents.len());
            assert_eq!(page.windows.len(), size);
            for (j, w) in page.windows.iter().enumerate() {
                assert_eq!(w.endpoint, [(i * 64 + j + 1) as u8; 32]);
            }
        }
    }
}

#[test]
fn migration_leaves_a_damaged_population_or_eligibility_section_byte_for_byte() {
    let fixture = st(&fresh());
    let bytes = fixture.to_bytes();
    let windows = fixture.votes.to_bytes();
    let at = bytes
        .windows(windows.len())
        .position(|v| v == windows)
        .unwrap();
    let counts = at - 4 - 8 * fixture.levels.len();
    let mut body = b"ACUG".to_vec();
    body.extend([33; 32]);
    body.extend([44; 32]);
    body.extend(0u32.to_le_bytes());
    for place in [counts, at] {
        let mut damaged = bytes.clone();
        damaged[place..place + 8].fill(0xff);
        let output = testing::call::<MiningRoot>(
            &damaged,
            call(multisig(), method::CODE_UPGRADE, body.clone(), 1),
        );
        assert_eq!(output.status_code, 0);
        assert_eq!(testing::state(&output), damaged);
        assert_eq!(
            output.code_upgrade_intent.unwrap().target_selected_code_id,
            [33; 32]
        );
    }
}

#[test]
fn the_level_counts_move_for_a_purchase_a_lost_attempt_and_a_withdrawal() {
    let mut raw = effective_population(&configured(1_000), &[(3, 1), (80, 1)]);
    for (seller, old, new) in [(1, 3, 5), (2, 80, 79), (2, 79, 0)] {
        let before = st(&raw);
        let body = level(seller, false, old, new);
        let wire = LevelUpdate::from_body(&body).unwrap();
        assert_eq!((wire.old_level, wire.new_level), (old, new));
        let next = call(boosts(seller), method::ROOT_LEVEL_TRANSITION, body, 10);
        raw = ok(&raw, next).0;
        let mut expected = before.levels;
        expected[old as usize] -= 1;
        expected[new as usize] += 1;
        assert_eq!(st(&raw).levels, expected);
    }
}

#[test]
fn the_first_parameter_write_moves_no_address_of_the_shared_deployment() {
    let source = unconfigured();
    let before = st(&source);
    assert_eq!(before.total_locked, 0);
    assert!(!before.reward_configured);
    let sample = tee_market_api::ModelName::new(b"model").unwrap();
    let addresses = |s: &tee_market_api::Shared| {
        let w = k1::wallet(s, &key(1));
        let mut named = vec![
            k1::multisig(s),
            k1::code_store(s),
            k1::parameters(s),
            k1::mining_root(s),
            k1::mamaboard_catalog(s),
            k1::order(s),
            k1::order_of(s, &[0x61; 32]),
            w,
            k1::boosts(s, &w),
            k1::book(s, &sample, 0),
        ];
        for platform in 1..=3 {
            named.push(k1::verifier(s, platform).unwrap());
        }
        named
    };
    let settings = config(7_777);
    let (result, _) = ok(
        &source,
        call(multisig(), method::ROOT_SET_PARAMS, settings.to_body(), 1),
    );
    let after = st(&result);
    assert!(after.reward_configured);
    assert_eq!(after.reward, settings);
    assert_eq!(after.shared, before.shared);
    assert_eq!(addresses(&after.shared), addresses(&before.shared));
}

#[test]
fn the_eleven_package_bytes_and_the_native_root_id_are_reconstructed_independently() {
    let market = shared();
    let ids = &market.ids.packages;
    let packages = [
        ids.book,
        ids.boosts,
        ids.code_store,
        ids.order,
        ids.mining_root,
        ids.parameters,
        ids.nitro,
        ids.snp,
        ids.tdx,
        ids.wallet,
        ids.mamaboard_catalog,
    ];
    let init = packages.concat();
    assert_eq!(init.len(), 352);
    assert_eq!(k1::root_init(&market), init);
    let mut extended = init.clone();
    extended.extend([0xf2; 32]);
    assert_eq!(&extended[..352], k1::ids_bytes(&market.ids));
    assert!(k1::ids_of(&extended).is_none());
    let account = |package: &[u8; 32], salt: &[u8], data: &[u8]| {
        let mut frame = b"AVM_ACCOUNT_ID".to_vec();
        frame.extend(0u16.to_le_bytes());
        frame.extend(package);
        frame.extend(market.gosh);
        frame.extend(u16::try_from(salt.len()).unwrap().to_le_bytes());
        frame.extend(salt);
        frame.extend(tee_market_api::blake3::hash(data));
        tee_market_api::blake3::hash(&frame)
    };
    let expected = account(&ids.mining_root, b"mining_root", &init);
    assert_eq!(me(), Address::new(market.gosh, expected));
    let salt = b"mining_root";
    let args = testing::envelope(ids.mining_root, market.gosh, salt, &init);
    let correct = call(multisig(), 0, args.clone(), 1);
    let actual = testing::init::<MiningRoot>(correct);
    assert_eq!(actual.status_code, 0);
    assert_eq!(
        super::legacy_initialized_state(&testing::state(&actual)).shared,
        market
    );
    let refused = testing::init::<MiningRoot>(call(a(8), 0, args, 1));
    assert_eq!(refused.status_code, status::UNAUTHORIZED);
    assert!(refused.state_update.is_none());
    let mut alternate = ids.mining_root;
    alternate[31] ^= 1;
    let mut another = init.clone();
    another[0] ^= 1;
    for (code, suffix, bytes) in [
        (alternate, salt.as_slice(), &init),
        (ids.mining_root, b"mining_rooT".as_slice(), &init),
        (ids.mining_root, salt.as_slice(), &another),
    ] {
        let computed = account(&code, suffix, bytes);
        assert_ne!(computed, expected);
        assert_eq!(k1::account_id(&code, &market.gosh, suffix, bytes), computed);
    }
    let model = tee_market_api::ModelName::new(b"model").unwrap();
    let flags = 0x0102_0304_0506_0708u64;
    let book_salt = [b"market.bookmodel".as_slice(), &[1, 2, 3, 4, 5, 6, 7, 8]].concat();
    let book_id = account(&ids.book, &book_salt, &init);
    assert_eq!(
        k1::book(&market, &model, flags),
        Address::new(book_id, book_id)
    );
}

#[test]
fn the_journal_of_one_epoch_reconstructs_both_rounded_shares_and_the_mint() {
    let (mut root, settings) = ok(
        &fresh(),
        call(
            multisig(),
            method::ROOT_SET_PARAMS,
            config(1000).to_body(),
            1,
        ),
    );
    let r = st(&root).reward;
    let word = |x: u64| x.to_le_bytes().to_vec();
    let wide = |x: u128| x.to_le_bytes().to_vec();
    assert_eq!(
        event_of(&settings, "tee.mining_root.reward"),
        [
            ("calc_reward_num".into(), word(r.calc_reward_num.into())),
            ("min_reward_period".into(), word(r.min_reward_period.into())),
            ("network_start".into(), word(r.network_start.into())),
            ("reward_adjustment".into(), wide(1000)),
            ("reward_last_time".into(), word(r.reward_last_time.into())),
            ("reward_period".into(), word(r.reward_period.into())),
            ("reward_sum".into(), wide(r.reward_sum)),
        ]
    );
    root = effective_population(&root, &[(0, 1), (2, 1)]);
    for (level, work) in [(2, 1), (2, 1), (0, 1)] {
        let (next, out) = ok(
            &root,
            call(
                boosts(1),
                method::ROOT_GET_TAP,
                tap(1, 1000, level, work),
                1010,
            ),
        );
        if st(&root).taps.is_empty() {
            assert_eq!(
                event_of(&out, "tee.mining_root.epoch"),
                [
                    ("basic_reward".into(), wide(330000)),
                    ("created".into(), word(1)),
                    ("epoch".into(), word(1000)),
                ]
            );
        } else {
            assert!(!out
                .event_intents
                .iter()
                .any(|e| e.event_name == event::ROOT_EPOCH));
        }
        assert_eq!(
            event_of(&out, "tee.mining_root.tap"),
            [
                ("amount".into(), wide(work)),
                ("boosts".into(), boosts(1).0.to_vec()),
                ("epoch".into(), word(1000)),
                ("level".into(), word(level.into()))
            ]
        );
        root = next;
    }
    let body = claim(1, 1000, &[(2, 1), (2, 1), (0, 1)]);
    let (after, out) = ok(
        &root,
        funded(call(boosts(1), method::ROOT_TAP_REWARD, body, 3001)),
    );
    let mut population = vec![0; MAMABOARD_VECTOR_SIZE];
    population[0] = 1;
    population[2] = 1;
    let b = oracle::build_bclst(&oracle::to_umbnlst(&population));
    let d = u128::from(b[0]) + 2 * u128::from(b[2]);
    let mut total = 0;
    for (index, (level, n)) in [(0usize, 1u128), (2, 2)].into_iter().enumerate() {
        let value = n * (330000 * u128::from(b[level]) / d);
        total += value;
        let e = &out.event_intents[index + 1];
        assert_eq!(e.event_name, event::ROOT_SHARE);
        assert_eq!(e.topics, [me().0.to_vec()]);
        assert_eq!(
            testing::fields(e),
            [
                ("B".into(), word(b[level])),
                ("D".into(), wide(d)),
                ("amount".into(), wide(value)),
                ("basic_reward".into(), wide(330000)),
                ("boosts".into(), boosts(1).0.to_vec()),
                ("epoch".into(), word(1000)),
                ("level".into(), word(level as u64)),
                ("portions".into(), word(n as u64)),
                ("work".into(), wide(n)),
            ]
        );
    }
    assert_eq!(out.event_intents.len(), 4);
    assert_eq!(out.event_intents[0].event_name, REWARD_FORWARDED);
    assert_eq!(requested_nackl(&out), total);
    assert_eq!(st(&after).reward.reward_sum, total);
    assert_eq!(
        event_of(&out, "tee.mining_root.paid"),
        [
            ("amount".into(), wide(total)),
            ("boosts".into(), boosts(1).0.to_vec()),
            ("epoch".into(), word(1000)),
            ("portions".into(), word(3)),
            ("reward_sum".into(), wide(total)),
        ]
    );
}

#[test]
fn the_counts_follow_a_direct_join_and_a_move_before_the_join() {
    for sequence in [[0, 1, 2], [1, 2, 0]] {
        let mut s = configured(1000);
        let mut counts = [0i64; 7];
        for index in sequence {
            let (who, join, old, new) =
                [(1, true, 0u8, 5u8), (2, false, 5, 6), (2, true, 0, 5)][index];
            let (after, out) = ok(
                &s,
                call(
                    boosts(who),
                    method::ROOT_LEVEL_TRANSITION,
                    level(who, join, old, new),
                    1010,
                ),
            );
            let changed = if join { vec![new] } else { vec![old, new] };
            let rows = out
                .event_intents
                .iter()
                .filter(|e| e.event_name == event::ROOT_COUNTS)
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), changed.len());
            for (record, at) in rows.into_iter().zip(changed) {
                counts[at as usize] += if at == new { 1 } else { -1 };
                let value = counts[at as usize];
                assert_eq!(record.topics, [me().0.to_vec()]);
                assert_eq!(
                    testing::fields(record),
                    [
                        ("count".into(), value.unsigned_abs().to_le_bytes().to_vec()),
                        ("level".into(), u64::from(at).to_le_bytes().to_vec()),
                        (
                            "negative".into(),
                            u64::from(value < 0).to_le_bytes().to_vec()
                        ),
                    ]
                );
            }
            assert_eq!(st(&after).levels[..7], counts);
            s = after;
        }
        assert_eq!((counts[5], counts[6]), (1, 1));
    }
}

#[test]
fn missing_history_emits_only_a_due_adjustment_at_the_strict_time_boundary() {
    let mut s = st(&configured(1000));
    s.reward.calc_reward_num = 1;
    s.reward.reward_last_time = T0;
    s.reward.min_reward_period = 10;
    for (delay, due) in [(9, false), (10, false), (11, true)] {
        let body = claim(1, 0, &[(0, 7)]);
        let (next, out) = ok(
            &s.to_bytes(),
            funded(at(
                boosts(1),
                method::ROOT_TAP_REWARD,
                body,
                3001,
                T0 + delay,
            )),
        );
        assert_eq!(out.event_intents.len(), usize::from(due));
        if due {
            assert_eq!(event_of(&out, "tee.mining_root.reward").len(), 7);
        }
        assert!(out.outbound_intents.is_empty() && st(&next).taps.is_empty());
        assert_eq!(st(&next).reward.reward_sum, s.reward.reward_sum);
    }
}

#[test]
fn three_codes_take_the_same_work_and_only_the_two_on_the_list_earn() {
    let mut s = effective_population(&configured(1000), &[(0, 1)]);
    let other = [0x0d; 32];
    let third = [0x0e; 32];
    let list = vec![CODE, other];
    let changed = at(
        multisig(),
        method::ROOT_SET_BOOSTS_CODES,
        list.to_body(),
        1,
        T0 - 40,
    );
    let (updated, out) = ok(&s, changed);
    assert_eq!(
        event_of(&out, "tee.mining_root.boosts_codes"),
        [("codes".into(), list.concat())]
    );
    s = updated;

    let mut events = vec![];
    for code in [CODE, other, third] {
        let mut entry = TapInput::from_body(&tap(1, 1000, 0, 5)).unwrap();
        entry.code = code;
        let work = call(boosts(1), method::ROOT_GET_TAP, entry.to_body(), 1010);
        let (after, out) = ok(&s, work);
        if code == third {
            assert_eq!(after, s);
            events.push(out);
        }
        s = after;
        let args = tee_market_api::Idle {
            wallet_key: key(1),
            endpoint: PROVIDER,
            earned_from: u64::from(T0),
            earned_to: u64::from(T0) + 40,
            code,
        };
        let (after, out) = ok(
            &s,
            funded(call(boosts(1), method::ROOT_IDLE, args.to_body(), 1011)),
        );
        if code == third {
            assert_eq!(s, after);
            events.push(out);
        } else {
            assert_eq!(out.outbound_intents.len(), 1);
        }
        s = after;
    }
    assert_eq!(st(&s).taps[0].taps[0], 10);
    for code in [CODE, other, third] {
        let mut r = TapReward::from_body(&claim(1, 1000, &[(0, 5)])).unwrap();
        r.code = code;
        let (after, out) = ok(
            &s,
            funded(call(boosts(1), method::ROOT_TAP_REWARD, r.to_body(), 3001)),
        );
        if code == third {
            assert_eq!(after, s);
            events.push(out);
        } else {
            assert_eq!(requested_nackl(&out), 165000);
        }
    }
    for (out, (amount, epoch)) in events.iter().zip([(5u128, 1000u64), (40, 0), (5, 1000)]) {
        assert!(out.outbound_intents.is_empty());
        assert_eq!(
            event_of(out, "tee.mining_root.outdated"),
            [
                ("amount".into(), amount.to_le_bytes().to_vec()),
                ("boosts".into(), boosts(1).0.to_vec()),
                ("code".into(), third.to_vec()),
                ("epoch".into(), epoch.to_le_bytes().to_vec())
            ]
        );
    }
    refused(
        &s,
        call(
            multisig(),
            method::ROOT_SET_BOOSTS_CODES,
            vec![CODE, other, third].to_body(),
            3002,
        ),
        1002,
    );
    assert_eq!(
        st(&s)
            .votes
            .boosts_codes
            .iter()
            .map(|r| r.code)
            .collect::<Vec<_>>(),
        [CODE, other]
    );
    let (after, _) = ok(
        &s,
        call(
            multisig(),
            method::ROOT_SET_BOOSTS_CODES,
            vec![third].to_body(),
            3003,
        ),
    );
    assert_eq!(st(&after).taps, st(&s).taps);
    assert_eq!(st(&after).reward.reward_sum, st(&s).reward.reward_sum);

    let mut old = TapReward::from_body(&claim(1, 1000, &[(0, 5)])).unwrap();
    old.code = third;
    let (refused_again, out) = ok(
        &after,
        funded(call(
            boosts(1),
            method::ROOT_TAP_REWARD,
            old.to_body(),
            3010,
        )),
    );
    assert_eq!(after, refused_again);
    assert_eq!(requested_nackl(&out), 0);
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].event_name, event::ROOT_OUTDATED);
}
#[test]
fn the_admission_time_cuts_one_idle_interval_and_the_next_epoch_alone_takes_the_new_code() {
    let other = [0x0d; 32];
    let time = T0 + 100;
    let s = effective_population(&configured(1000), &[(0, 1)]);
    let list = |codes: Vec<[u8; 32]>, seq, t| {
        at(
            multisig(),
            method::ROOT_SET_BOOSTS_CODES,
            codes.to_body(),
            seq,
            t,
        )
    };
    let (mut s, out) = ok(&s, list(vec![CODE, other], 1010, time));
    assert_eq!(
        event_of(&out, "tee.mining_root.boosts_codes"),
        [("codes".into(), [CODE, other].concat())]
    );
    for (epoch, code, counts) in [
        (1000, CODE, true),
        (1000, other, false),
        (2000, other, true),
    ] {
        let mut req = TapInput::from_body(&tap(1, epoch, 0, 9)).unwrap();
        req.code = code;
        let call = at(
            boosts(1),
            method::ROOT_GET_TAP,
            req.to_body(),
            epoch as u32 + 20,
            time + 60,
        );
        let (next, out) = ok(&s, call);
        if counts {
            assert_eq!(
                st(&next)
                    .taps
                    .iter()
                    .find(|r| r.epoch == epoch)
                    .unwrap()
                    .taps[0],
                9
            );
        } else {
            assert_eq!(st(&next).taps, st(&s).taps);
            assert_eq!(
                event_of(&out, "tee.mining_root.outdated")[3].1,
                1000u64.to_le_bytes()
            );
        }
        s = next;
    }
    let idle = tee_market_api::Idle {
        wallet_key: key(1),
        endpoint: PROVIDER,
        earned_from: u64::from(time - 60),
        earned_to: u64::from(time + 60),
        code: other,
    };
    let (_, answer) = ok(
        &s,
        funded(at(
            boosts(1),
            method::ROOT_IDLE,
            idle.to_body(),
            2030,
            time + 60,
        )),
    );
    let [credit] = &answer.outbound_intents[..] else {
        panic!()
    };
    assert_eq!(credit.destination, avm(boosts(1)));
    assert_eq!(credit.method_id, method::BOOSTS_IDLE_CREDIT);
    let span = tee_market_api::IdleCredit::from_body(&credit.body).unwrap();
    assert_eq!(
        (span.earned_from, span.earned_to),
        (time.into(), u64::from(time) + 60)
    );
    let (only_other, _) = ok(&s, list(vec![other], 3020, time + 61));
    for (epoch, code, admitted, amount) in [
        (1000, CODE, true, 330000),
        (1000, other, false, 0),
        (2000, other, true, 330000),
        (1000, CODE, false, 0),
    ] {
        let mut req = TapReward::from_body(&claim(1, epoch, &[(0, 9)])).unwrap();
        req.code = code;
        let root = if admitted || code == other {
            &s
        } else {
            &only_other
        };
        let (after, out) = ok(
            root,
            funded(at(
                boosts(1),
                method::ROOT_TAP_REWARD,
                req.to_body(),
                4020,
                time + 62,
            )),
        );
        assert_eq!(requested_nackl(&out), amount);
        if !admitted {
            assert_eq!(&after, root);
            assert_eq!(
                event_of(&out, "tee.mining_root.outdated")[3].1,
                epoch.to_le_bytes()
            );
        }
    }
}

#[test]
fn a_repeated_lock_keeps_the_exact_bytes_and_no_longer_permits_an_upgrade() {
    let source = fresh();
    let lock = |who| {
        call(
            who,
            method::LOCK_CODE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            1,
        )
    };
    let (locked, out) = ok(&source, lock(multisig()));
    assert_eq!(
        event_of(&out, "tee.code.locked"),
        [("selected_code_id".into(), vec![8; 32])]
    );
    for (sender, code) in [(a(8), 1001), (multisig(), 0)] {
        let seen = testing::call::<MiningRoot>(&locked, lock(sender));
        assert_eq!(seen.status_code, code);
        assert!(seen.event_intents.is_empty() && seen.code_upgrade_intent.is_none());
        if code == 0 {
            assert_eq!(testing::applied(&locked, &seen), locked);
        }
    }
    let mut body = b"ACUG".to_vec();
    body.extend([33; 32]);
    body.extend([44; 32]);
    body.extend([0; 4]);
    refused(
        &locked,
        call(multisig(), method::CODE_UPGRADE, body, 1),
        1001,
    );
}

#[test]
fn the_second_configuration_keeps_the_actual_payments_of_both_epochs() {
    let mut raw = effective_population(&configured(1000), &[(0, 1)]);
    for epoch in [0, 1000] {
        raw = ok(
            &raw,
            call(
                boosts(1),
                method::ROOT_GET_TAP,
                tap(1, epoch, 0, 11),
                epoch as u32 + 10,
            ),
        )
        .0;
    }
    let snapshots = st(&raw);
    assert_eq!(snapshots.taps.len(), 2);
    let next = config(10_000);
    let (after, _) = ok(
        &raw,
        call(multisig(), method::ROOT_SET_PARAMS, next.to_body(), 1020),
    );
    assert_eq!(st(&after).levels, snapshots.levels);
    assert_eq!(st(&after).taps, snapshots.taps);
    for epoch in [0, 1000] {
        let (_, out) = ok(
            &after,
            funded(call(
                boosts(1),
                method::ROOT_TAP_REWARD,
                claim(1, epoch, &[(0, 11)]),
                3001,
            )),
        );
        assert_eq!(requested_nackl(&out), 330000);
    }
}

#[test]
fn a_history_with_two_work_windows_includes_each_admission_and_excludes_each_removal() {
    let mut fixture = st(&effective_population(&configured(1000), &[(0, 1)]));
    fixture.votes.listed = vec![
        vote::Listed {
            endpoint: PROVIDER,
            admitted_epoch: 10000,
            admitted_at: 10000,
            removed: Some((12000, 12000)),
        },
        vote::Listed {
            endpoint: PROVIDER,
            admitted_epoch: 15000,
            admitted_at: 15000,
            removed: None,
        },
    ];
    let root = fixture.to_bytes();
    for (epoch, accepted) in [
        (9000, false),
        (10000, true),
        (11000, true),
        (12000, false),
        (15000, true),
    ] {
        let request = call(
            boosts(1),
            method::ROOT_GET_TAP,
            tap(1, epoch, 0, 9),
            epoch as u32 + 10,
        );
        let (after, out) = ok(&root, request);
        assert_eq!(
            st(&after)
                .taps
                .iter()
                .any(|e| e.epoch == epoch && e.taps[0] == 9),
            accepted
        );
        assert_eq!(
            out.event_intents
                .iter()
                .filter(|e| e.event_name == event::ROOT_TAP)
                .count(),
            usize::from(accepted)
        );
        if !accepted {
            assert_eq!(st(&after).taps, fixture.taps);
        }
    }
    let mut thirty_minutes = fixture.clone();
    thirty_minutes.votes.listed.truncate(1);
    thirty_minutes.votes.listed[0].removed = Some((12000, 11800));
    let input = |start, end| {
        tee_market_api::Idle {
            wallet_key: key(1),
            endpoint: PROVIDER,
            earned_from: start,
            earned_to: end,
            code: CODE,
        }
        .to_body()
    };
    for (start, expected) in [(9990, Some((10000, 11800))), (11800, None)] {
        let (_, reply) = ok(
            &thirty_minutes.to_bytes(),
            funded(call(
                boosts(1),
                method::ROOT_IDLE,
                input(start, 11810),
                15010,
            )),
        );
        let intervals = reply
            .outbound_intents
            .iter()
            .map(|m| {
                assert_eq!(m.method_id, method::BOOSTS_IDLE_CREDIT);
                let credit = tee_market_api::IdleCredit::from_body(&m.body).unwrap();
                (credit.earned_from, credit.earned_to)
            })
            .collect::<Vec<_>>();
        assert_eq!(intervals, expected.into_iter().collect::<Vec<_>>());
    }
    for (start, end, expected) in [
        (9990, 12010, Some((10000, 12000))),
        (12000, 12010, None),
        (11940, 12060, Some((11940, 12000))),
        (15000, 15060, Some((15000, 15060))),
    ] {
        let (_, out) = ok(
            &root,
            funded(call(boosts(1), method::ROOT_IDLE, input(start, end), 15010)),
        );
        let rows = out
            .outbound_intents
            .iter()
            .map(|message| {
                assert_eq!(message.destination, avm(boosts(1)));
                assert_eq!(message.method_id, method::BOOSTS_IDLE_CREDIT);
                let window = tee_market_api::IdleCredit::from_body(&message.body).unwrap();
                (window.earned_from, window.earned_to)
            })
            .collect::<Vec<_>>();
        assert_eq!(rows, expected.into_iter().collect::<Vec<_>>());
    }
}

#[test]
fn the_legacy_level_record_still_fits_after_a_funded_join() {
    let mut raw = configured(1);
    for (n, credit) in [(1, 7u128), (2, 0)] {
        let mut entry = LevelUpdate::from_body(&level(n, true, 0, 5)).unwrap();
        entry.imported = credit;
        let (after, out) = ok(
            &raw,
            call(
                boosts(n),
                method::ROOT_LEVEL_TRANSITION,
                entry.to_body(),
                10,
            ),
        );
        assert_eq!(out.status_code, 0);
        assert_eq!(st(&after).total_locked, 7);
        raw = after;
    }
    let mut legacy = vec![];
    legacy.extend_from_slice(&key(3));
    legacy.extend_from_slice(&[1, 0, 5]);
    legacy.extend_from_slice(&0u128.to_le_bytes());
    let wire = common::abi_bytes(&legacy);
    assert_eq!(wire, level(3, true, 0, 5));
    let (after, out) = ok(
        &raw,
        call(boosts(3), method::ROOT_LEVEL_TRANSITION, wire, 11),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(st(&after).total_locked, 7);
    assert_eq!(st(&after).levels[5], 3);
}

#[test]
fn a_configuration_and_two_membership_updates_publish_no_portion_twice() {
    let mut root = fresh();
    for (actor, join, old, new) in [(3, true, 0, 5), (4, false, 5, 6), (4, true, 0, 5)] {
        let (next, out) = ok(
            &root,
            call(
                boosts(actor),
                method::ROOT_LEVEL_TRANSITION,
                level(actor, join, old, new),
                10,
            ),
        );
        let count = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == event::ROOT_COUNTS)
            .count();
        assert_eq!(count, if join { 1 } else { 2 });
        for e in &out.event_intents {
            assert_eq!(e.topics, [me().0.to_vec()]);
            assert!(testing::event_size(e) <= 500);
        }
        root = next;
    }
    let retained = st(&root).levels;
    for adjustment in [17, 0, 900] {
        let mut params = config(adjustment);
        params.reward_sum = 0;
        let (next, out) = ok(
            &root,
            call(multisig(), method::ROOT_SET_PARAMS, params.to_body(), 11),
        );
        assert_eq!(st(&next).levels, retained);
        let names = out
            .event_intents
            .iter()
            .map(|e| e.event_name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, [event::ROOT_REWARD, event::ROOT_REWARD_READY]);
        root = next;
    }
}

#[test]
fn removing_one_provider_leaves_level_three_in_the_next_two_epoch_cuts() {
    let mut fixture = st(&effective_population(&configured(1000), &[(3, 1), (4, 1)]));
    let other = [0x37; 32];
    fixture.votes.listed = vec![
        vote::Listed {
            endpoint: PROVIDER,
            admitted_epoch: 0,
            admitted_at: T0,
            removed: Some((2000, T0 + 660)),
        },
        vote::Listed {
            endpoint: other,
            admitted_epoch: 0,
            admitted_at: T0,
            removed: None,
        },
    ];
    let mut s = fixture.to_bytes();
    for epoch in [2000, 3000] {
        let mut entry = TapInput::from_body(&tap(2, epoch, 4, 50)).unwrap();
        entry.provider = other;
        let (after, out) = ok(
            &s,
            call(
                boosts(2),
                method::ROOT_GET_TAP,
                entry.to_body(),
                epoch as u32 + 10,
            ),
        );
        assert_eq!(st(&after).levels, fixture.levels);
        assert_eq!(st(&after).levels[3], 1);
        assert_eq!(
            st(&after).taps.last().unwrap().coefficients,
            coefficients(&fixture.levels).as_slice()
        );
        assert_eq!(
            out.event_intents
                .iter()
                .filter(|e| e.event_name == event::ROOT_TAP)
                .count(),
            1
        );
        s = after;
    }
}

#[test]
fn the_oldest_admissible_tap_is_bounded_on_both_sides_of_the_window() {
    let initial = effective_population(&configured(1_000), &[(0, 1)]);
    for offset in [-7000, -5000, 1000] {
        let epoch = (10000i64 + offset) as u64;
        let c = call(boosts(1), method::ROOT_GET_TAP, tap(1, epoch, 0, 5), 10010);
        if offset == -5000 {
            let (next, _) = ok(&initial, c);
            let saved = st(&next);
            let entry = saved.taps.iter().find(|r| r.epoch == epoch).unwrap();
            assert_eq!(entry.taps[0], 5);
        } else {
            let out = testing::call::<MiningRoot>(&initial, c);
            assert_ne!(out.status_code, 0);
            assert!(
                out.state_update.is_none()
                    && out.event_intents.is_empty()
                    && out.outbound_intents.is_empty()
            );
        }
    }
}

#[test]
fn late_work_after_three_idle_epochs_uses_the_population_before_the_move() {
    let before = effective_population(&configured(1000), &[(48, 20000), (72, 1)]);
    let first = ok(
        &before,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 0, 72, 1000), 10),
    )
    .0;
    let snapshot = st(&first).taps[0].coefficients;
    let answer = testing::call_with_callback_request::<MiningRoot>(
        &first,
        call(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            level(1, false, 72, 0),
            4010,
        ),
        method::ROOT_LEVEL_TRANSITION,
    );
    assert_eq!(answer.callback_result_body, (5000u64, 0u8).to_body());
    assert_eq!(answer.status_code, 0);
    let moved = testing::applied(&first, &answer);
    let after = st(&moved);
    assert_eq!((after.levels[72], after.levels[0]), (0, 1));
    assert_eq!(
        after.population.iter().map(|e| e.epoch).collect::<Vec<_>>(),
        [0, 1000, 2000, 3000, 4000]
    );
    for cut in &after.population {
        assert_eq!((cut.levels[72], cut.levels[0]), (1, 0));
    }
    let (late, _) = ok(
        &moved,
        call(boosts(1), method::ROOT_GET_TAP, tap(1, 1000, 72, 17), 4020),
    );
    let final_state = st(&late);
    assert_eq!(
        final_state
            .taps
            .iter()
            .find(|r| r.epoch == 1000)
            .unwrap()
            .taps[72],
        17
    );
    assert_eq!(
        final_state
            .taps
            .iter()
            .find(|r| r.epoch == 1000)
            .unwrap()
            .coefficients,
        snapshot
    );
    assert!(!late.windows(32).any(|word| word == key(1)));
}

#[test]
fn one_canonical_sender_for_work_payment_and_level_changes() {
    let raw = effective_population(&configured(1000), &[(0, 1)]);
    let mut saved = raw;
    for (selector, body, block) in [
        (method::ROOT_GET_TAP, tap(1, 0, 0, 10), 10),
        (method::ROOT_TAP_REWARD, claim(1, 0, &[(0, 10)]), 2010),
        (method::ROOT_LEVEL_TRANSITION, level(1, false, 0, 1), 2020),
    ] {
        for actor in [boosts(2), k1::wallet(&shared(), &key(1))] {
            refused(
                &saved,
                funded(call(actor, selector, body.clone(), block)),
                status::UNAUTHORIZED,
            );
        }
        let (after, out) = ok(&saved, funded(call(boosts(1), selector, body, block)));
        match selector {
            method::ROOT_GET_TAP => assert_eq!(st(&after).taps[0].taps[0], 10),
            method::ROOT_TAP_REWARD => assert!(requested_nackl(&out) > 0),
            _ => assert_eq!((st(&after).levels[0], st(&after).levels[1]), (0, 1)),
        }
        saved = after;
    }
}

#[test]
fn the_three_claims_straddling_a_purchase_use_their_own_denominators() {
    let mut raw = effective_population(&configured(1000), &[(0, 1)]);
    for (epoch, tier, amount, block) in [
        (0, 0, 7, 10),
        (1000, 0, 11, 1010),
        (1000, 0, 13, 1020),
        (2000, 2, 17, 2010),
    ] {
        raw = ok(
            &raw,
            call(
                boosts(1),
                method::ROOT_GET_TAP,
                tap(1, epoch, tier, amount),
                block,
            ),
        )
        .0;
        if block == 1010 {
            raw = ok(
                &raw,
                call(
                    boosts(1),
                    method::ROOT_LEVEL_TRANSITION,
                    level(1, false, 0, 2),
                    1011,
                ),
            )
            .0;
        }
    }
    for (epoch, tier, inputs) in [
        (0, 0, vec![7]),
        (1000, 0, vec![11, 13]),
        (2000, 2, vec![17]),
    ] {
        let before = st(&raw);
        let record = before.taps.iter().find(|r| r.epoch == epoch).unwrap();
        let mut levels = before.levels;
        levels.fill(0);
        levels[tier] = 1;
        let vector = coefficients(&levels);
        assert_eq!(record.coefficients.as_slice(), vector);
        let denominator = math::denominator(&vector, &tap_vector(&record.taps)).unwrap();
        let amounts: Vec<_> = inputs.into_iter().map(|n| (tier as u8, n)).collect();
        let due: u128 = amounts
            .iter()
            .map(|&(_, n)| share(record.basic_reward, n, &vector, tier as u8, denominator).unwrap())
            .sum();
        assert!(due > 0);
        let (next, out) = ok(
            &raw,
            funded(call(
                boosts(1),
                method::ROOT_TAP_REWARD,
                claim(1, epoch, &amounts),
                4100,
            )),
        );
        assert_eq!(requested_nackl(&out), due);
        assert_eq!(st(&next).taps, before.taps);
        raw = next;
    }
}
