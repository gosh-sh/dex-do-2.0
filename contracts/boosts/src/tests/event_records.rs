//! Boosts §§3, 5: the whole record of each owner effect and the exact message to the Root.
use super::*;

fn record<'a>(out: &'a MessageOutput, name: &str) -> &'a EventIntent {
    let found: Vec<_> = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == name)
        .collect();
    let [event] = found[..] else {
        panic!("one {name}: {out:?}")
    };
    assert_eq!(event.topics, [me().0.to_vec()]);
    event
}

/// B §2: a failed attempt from level 90 whose entry resets to 84 tells the Root that move, and
/// publishes the paid price, the balance left and both levels.
#[test]
fn a_failed_attempt_sends_the_root_its_two_levels_and_publishes_its_price() {
    let class = series_class(4);
    let mut terms = initial_series(4).unwrap();
    terms[18] = (4_320_000, 500_000_000, 84);
    let read = (
        catalog(),
        class,
        vec![(class, pack_series(&terms).to_vec())],
    );
    let mut c = buy_at(90, 1, NOW, 1);
    c.rand = attempt_rand(&c, 0, 90, 500_000_000, false);
    let lost = with_reads(&installed(90, 10_000_000), &c, &[read]);
    assert_eq!(lost.status_code, 0);
    let [transition] = lost.outbound_intents.as_slice() else {
        panic!("one message: {lost:?}")
    };
    assert_eq!(transition.destination, avm(root()));
    assert_eq!(transition.method_id, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(
        tee_market_api::EpochLevelUpdate::from_body(&transition.body)
            .unwrap()
            .0,
        LevelUpdate {
            unlocked: 0,
            wallet_key: KEY,
            join: false,
            old_level: 90,
            new_level: 84,
            imported: 0,
        }
    );
    assert_eq!(
        record(&lost, event::ATTEMPT_FAILED).fields_binary,
        common::event_fields(&[
            ("balance", EventValue::U128(5_680_000)),
            ("level_after", EventValue::U64(84)),
            ("level_before", EventValue::U64(90)),
            ("price", EventValue::U128(4_320_000)),
            ("root_sent", EventValue::U64(1)),
        ])
    );
}

/// B §5 `tee.boosts.credited`: the seconds of the interval and the balance after them.
#[test]
fn a_credited_interval_publishes_its_seconds_and_the_new_balance() {
    let credit = tee_market_api::IdleCredit {
        earned_from: 100,
        earned_to: 160,
    };
    let call = from(root(), method::BOOSTS_IDLE_CREDIT, credit.to_body(), NOW);
    let (s, out) = ok(&installed(0, 900), call);
    assert_eq!(state(&s).balance, 960);
    assert_eq!(
        record(&out, event::CREDITED).fields_binary,
        common::event_fields(&[
            ("balance", EventValue::U128(960)),
            ("seconds", EventValue::U128(60)),
        ])
    );
}

/// B §5: the withdrawal publishes the NACKL it returns, the level it ends and no SHELL.
#[test]
fn the_withdrawal_publishes_its_whole_record() {
    let mut holder = state(&installed(23, 5));
    holder.locked = 900;
    let mut raw = vec![ROLE_BOOSTS];
    holder.encode(&mut raw);
    let (s, out) = ok(&raw, at(wallet(), method::BOOSTS_WITHDRAW, vec![], 1, RICH));
    assert_eq!((state(&s).locked, state(&s).level), (0, 0));
    let [payout] = sent(&out, method::RECEIVE)[..] else {
        panic!("one payout")
    };
    assert_eq!(
        payout.extra,
        [CurrencyAmount {
            currency_id: NACKL_CURRENCY_ID,
            amount: 900,
        }]
    );
    assert_eq!(
        record(&out, event::WITHDRAWN).fields_binary,
        common::event_fields(&[
            ("amount", EventValue::U128(900)),
            ("level_before", EventValue::U64(23)),
            ("nonce", EventValue::U64(1)),
            ("shell", EventValue::U128(0)),
        ])
    );
}

/// Vote §5: Boosts asks the Root for idle time only when the endpoint is set and a part of the
/// interval lies after the watermark; otherwise it sends nothing and spends no SHELL.
#[test]
fn idle_time_without_an_endpoint_or_before_the_watermark_asks_the_root_nothing() {
    let mut credited = state(&installed(0, 0));
    credited.credited_through = 200;
    let mut raw = vec![ROLE_BOOSTS];
    credited.encode(&mut raw);
    let requests = |endpoint, earned_from, earned_to| {
        let body = BoostsCounts {
            offers: 1,
            deals: 0,
            earned_from,
            earned_to,
            endpoint,
            wallet_key: KEY,
        }
        .to_body();
        let out = call(&raw, at(wallet(), method::BOOSTS_COUNTS, body, 1, RICH));
        let after = state(&testing::state(&out));
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        assert_eq!((after.offers, after.balance), (1, 0));
        #[cfg(feature = "provider-eligibility-prototype")]
        assert_eq!(
            (after.offers, after.balance),
            (
                1,
                if endpoint != [0; 32] && earned_to > earned_from.max(200) {
                    u128::from(earned_to - earned_from.max(200))
                } else {
                    0
                }
            )
        );
        out.outbound_intents
    };
    assert!(requests([0; 32], 200, 300).is_empty(), "no endpoint");
    assert!(requests(PROVIDER, 100, 200).is_empty(), "already credited");
    assert!(requests(PROVIDER, 300, 300).is_empty(), "no time");
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    {
        let asked = requests(PROVIDER, 100, 201);
        let [idle] = asked.as_slice() else {
            panic!("one request: {asked:?}")
        };
        assert_eq!(idle.destination, avm(root()));
        assert_eq!(idle.method_id, method::ROOT_IDLE);
        assert_eq!(
            idle.extra,
            common::shell(tee_market_api::ROOT_IDLE_REPLY_FUNDING)
        );
        assert_eq!(
            tee_market_api::Idle::from_body(&idle.body).unwrap(),
            tee_market_api::Idle {
                wallet_key: KEY,
                endpoint: PROVIDER,
                earned_from: 100,
                earned_to: 201,
                code: [8; 32],
            }
        );
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    assert!(requests(PROVIDER, 100, 201).is_empty());
}

/// B §3, M13: the watermark belongs to the wallet, not to an offer. Overlapping earned intervals of
/// two offers with different endpoints credit the length of their union, in either order.
#[test]
fn the_offers_of_two_endpoints_share_one_watermark() {
    let other = [0x7d; 32];
    let earned = |s: &[u8], endpoint, earned_from, earned_to| {
        let counts = BoostsCounts {
            offers: 2,
            deals: 0,
            earned_from,
            earned_to,
            endpoint,
            wallet_key: KEY,
        };
        let request = at(wallet(), method::BOOSTS_COUNTS, counts.to_body(), 1, RICH);
        let (s, out) = ok(s, request);
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        {
            let [asked] = sent(&out, method::ROOT_IDLE)[..] else {
                panic!("one request: {out:?}")
            };
            let asked = tee_market_api::Idle::from_body(&asked.body).unwrap();
            assert_eq!(
                (asked.endpoint, asked.earned_from, asked.earned_to),
                (endpoint, earned_from, earned_to)
            );
            // The Root returns the interval of an endpoint that is listed.
            let answer = tee_market_api::IdleCredit {
                earned_from,
                earned_to,
            };
            let answer = from(root(), method::BOOSTS_IDLE_CREDIT, answer.to_body(), NOW);
            ok(&s, answer).0
        }
        #[cfg(feature = "provider-eligibility-prototype")]
        {
            assert!(sent(&out, method::ROOT_IDLE).is_empty());
            s
        }
    };
    for (first, second) in [
        ((PROVIDER, 100, 200), (other, 150, 260)),
        ((other, 100, 200), (PROVIDER, 100, 260)),
    ] {
        let s = earned(&installed(0, 0), first.0, first.1, first.2);
        assert_eq!((state(&s).balance, state(&s).credited_through), (100, 200));
        let s = earned(&s, second.0, second.1, second.2);
        assert_eq!((state(&s).balance, state(&s).credited_through), (160, 260));
    }
}

/// Boosts §8: the counters name what was accrued, whether seconds count now, the deals and the offers.
#[test]
fn the_counters_publish_all_four_values() {
    let send = |s: &[u8], offers, deals, time| {
        let body = counts(offers, deals);
        ok(s, from(wallet(), method::BOOSTS_COUNTS, body, time))
    };
    let mut s = fresh();
    for (offers, deals, accruing, time) in [(3, 0, 1u64, 0), (3, 2, 0, 30), (4, 0, 1, 90)] {
        let (next, out) = send(&s, offers, deals, NOW + time);
        assert_eq!(
            testing::fields(record(&out, "tee.boosts.counters")),
            [
                ("accrued".into(), 0u128.to_le_bytes().to_vec()),
                ("accruing".into(), accruing.to_le_bytes().to_vec()),
                ("deals".into(), u64::from(deals).to_le_bytes().to_vec()),
                ("offers".into(), u64::from(offers).to_le_bytes().to_vec()),
            ]
        );
        s = next;
    }
}

#[test]
fn the_creation_and_the_first_confirmation_publish_the_wallet_and_the_join_once() {
    let init = deploy_by(Caller::Internal(avm(wallet())));
    assert_eq!(init.status_code, 0);
    assert_eq!(
        testing::fields(record(&init, "tee.boosts.created")),
        [("wallet".into(), wallet().0.to_vec())]
    );
    let pending = testing::state(&init);
    let answer = at(
        root(),
        method::BOOSTS_INITIAL_JOINED,
        (1000u64, 0u8).to_body(),
        10,
        RICH,
    );
    let (active, out) = ok(&pending, answer.clone());
    assert_eq!(
        testing::fields(record(&out, "tee.boosts.synced")),
        [
            ("join".into(), 1u64.to_le_bytes().to_vec()),
            ("level".into(), 0u64.to_le_bytes().to_vec())
        ]
    );
    assert_eq!(state(&active).root_level, Some(0));
    let repeated = testing::call::<Boosts>(&active, answer);
    assert_eq!(repeated.status_code, 1001);
    assert!(
        repeated.state_update.is_none()
            && repeated.event_intents.is_empty()
            && repeated.outbound_intents.is_empty()
    );
}

#[test]
fn all_snapshot_refusals_keep_both_epochs_until_the_same_delivery_is_ready() {
    let name = tee_market_api::event::ROOT_REWARD_READY;
    let class = tee_market_api::ROOT_REWARD_READY_CLASS;
    assert_eq!(
        class,
        u64::from_le_bytes(
            tee_market_api::blake3::hash(b"tee.mining_root.reward_ready")[..8]
                .try_into()
                .unwrap()
        )
    );
    let (old, _) = deliver(&installed(0, 0), 1, 3, 1111);
    let (both, _) = deliver(&old, 2, 7, 2111);
    let s = state(&both);
    assert_eq!((s.epoch_start_old, s.epoch_start), (1000, 2000));
    let good = EventField {
        name: "configured".into(),
        value: EventValue::U64(1),
    };
    let bad = EventField {
        name: "configured".into(),
        value: EventValue::U64(0),
    };
    let input = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(3, 11),
        2999,
        RICH,
    );
    for out in [
        with_reads(&both, &input, &[]),
        with_reads(
            &both,
            &input,
            &[(wallet(), class, vec![(class, Vec::new())])],
        ),
        with_reads(
            &both,
            &input,
            &[(root(), class, vec![(class + 1, Vec::new())])],
        ),
        paid_with_readiness_metadata(
            &both,
            &input,
            name,
            &[root(), root()],
            core::slice::from_ref(&good),
        ),
        paid_with_readiness_metadata(
            &both,
            &input,
            "tee.mining_root.reward",
            &[root()],
            core::slice::from_ref(&good),
        ),
        paid_with_readiness_metadata(&both, &input, name, &[root()], &[bad]),
    ] {
        assert_eq!(out.status_code, 0);
        assert_eq!(testing::applied(&both, &out), both);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        assert_eq!(names(&out), [event::DROPPED]);
        assert_eq!(
            testing::field(&out.event_intents[0], "reason"),
            Some(dropped::REWARD_NOT_READY.into())
        );
    }
    let out = paid_with_readiness_metadata(&both, &input, name, &[root()], &[good]);
    assert_eq!(out.status_code, 0);
    let next = state(&testing::applied(&both, &out));
    assert_eq!((next.epoch_start_old, next.epoch_start), (1000, 2000));
    assert_eq!(next.old_taps, s.old_taps);
    assert_eq!(next.taps[0], s.taps[0]);
    assert_eq!(next.taps[1].amount, 11);
    assert_eq!(sent(&out, method::ROOT_GET_TAP).len(), 1);
    assert!(requests(&out).is_empty());
}

#[test]
fn the_first_work_of_a_new_epoch_is_admitted_only_after_the_configuration_is_visible() {
    let start = installed(0, 0);
    let (older, _) = deliver(&start, 1, 1, 1100);
    let (held, _) = deliver(&older, 2, 2, 2100);
    let c = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(3, 3),
        3100,
        RICH,
    );
    let good = EventField {
        name: "configured".into(),
        value: EventValue::U64(1),
    };
    let name = tee_market_api::event::ROOT_REWARD_READY;
    let class = tee_market_api::ROOT_REWARD_READY_CLASS;
    for output in [
        with_reads(&held, &c, &[]),
        with_reads(&held, &c, &[(root(), class, vec![])]),
        with_reads(&held, &c, &[(wallet(), class, vec![(class, Vec::new())])]),
        with_reads(&held, &c, &[(root(), class, vec![(class ^ 1, Vec::new())])]),
        paid_with_readiness_metadata(
            &held,
            &c,
            name,
            &[root(), root()],
            std::slice::from_ref(&good),
        ),
        paid_with_readiness_metadata(
            &held,
            &c,
            "tee.mining_root.reward",
            &[root()],
            std::slice::from_ref(&good),
        ),
        paid_with_readiness_metadata(
            &held,
            &c,
            name,
            &[root()],
            &[EventField {
                name: "configured".into(),
                value: EventValue::U64(0),
            }],
        ),
    ] {
        assert_eq!(output.status_code, 0);
        assert_eq!(testing::applied(&held, &output), held);
        assert!(output.outbound_intents.is_empty() && output.callback_intents.is_empty());
        assert_eq!(names(&output), [event::DROPPED]);
        assert_eq!(
            testing::field(&output.event_intents[0], "reason"),
            Some(dropped::REWARD_NOT_READY.into())
        );
    }
    let out = paid_with_readiness_metadata(&held, &c, name, &[root()], &[good]);
    let accepted = state(&testing::applied(&held, &out));
    assert_eq!(
        (accepted.epoch_start_old, accepted.epoch_start),
        (2000, 3000)
    );
    assert_eq!(amounts(&accepted.old_taps), [(0, 2)]);
    assert_eq!(amounts(&accepted.taps), [(0, 3)]);
    let paid = requests(&out);
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0].epoch, 1000);
    assert_eq!(paid[0].portions[0].amount, 1);
}

#[test]
fn any_internal_sender_can_pay_rent_without_creating_a_work_record() {
    let s = installed(3, 500);
    for sender in [wallet(), root(), a(0x66), catalog()] {
        for amount in [1, 30_000_000, 1_000_000_000] {
            let mut c = from(
                sender,
                method::RECEIVE,
                tee_market_api::RECEIVE_BODY.to_vec(),
                NOW,
            );
            c.value = vec![(SHELL_CURRENCY_ID, amount)];
            c.balance = c.value.clone();
            let (after, out) = ok(&s, c);
            assert_eq!(after, s);
            assert!(
                out.outbound_intents.is_empty()
                    && out.event_intents.is_empty()
                    && out.callback_intents.is_empty()
            );
        }
    }
}

#[test]
fn three_epochs_without_more_reports_leave_the_level_generation_and_balance_intact() {
    let mut b = state(&installed(3, 500));
    b.generation = 7;
    b.taps = vec![Work {
        level: 3,
        amount: 10,
        provider: PROVIDER,
    }];
    b.taps_code = [8; 32];
    let mut raw = vec![ROLE_BOOSTS];
    b.encode(&mut raw);
    for seq in [1000, 2000, 3000] {
        let c = at(wallet(), method::BOOSTS_COUNTS, counts(0, 0), seq, RICH);
        let (after, out) = ok(&raw, c);
        let current = state(&after);
        assert_eq!(
            (
                current.level,
                current.generation,
                current.balance,
                current.root_level
            ),
            (3, 7, 500, Some(3))
        );
        assert!(out
            .outbound_intents
            .iter()
            .all(|m| m.method_id != method::ROOT_LEVEL_TRANSITION));
        raw = after;
    }
}

/// #337: nonce is authenticated by the Wallet route, and a native callback,
/// when requested, must agree. Neither changes the actual withdrawal body.
#[test]
fn the_wallet_nonce_stamp_is_exact_and_authenticated() {
    let mut holder = state(&installed(23, 5));
    holder.locked = 900;
    let mut raw = vec![ROLE_BOOSTS];
    holder.encode(&mut raw);
    let mut command = at(wallet(), method::BOOSTS_WITHDRAW, vec![], 1, RICH);
    let nonce = 4719u64;
    let original = KEY.to_body();
    command.body = [original, nonce.to_le_bytes().to_vec()].concat();
    if let Ok(path) = std::env::var("MARKET_EVENT337_BOOSTS_VECTOR") {
        std::fs::write(
            path,
            testing::vector::<Boosts>("337-withdraw-authenticated-nonce", &raw, &command),
        )
        .unwrap();
    }
    let direct = testing::call::<Boosts>(&raw, command.clone());
    assert_eq!(direct.status_code, 0);
    assert_eq!(
        testing::field(record(&direct, event::WITHDRAWN), "nonce"),
        Some(nonce.into())
    );
    let callback = testing::call_with_callback_request::<Boosts>(&raw, command.clone(), nonce);
    assert_eq!(callback.status_code, 0);
    assert_eq!(callback.event_intents, direct.event_intents);
    assert_eq!(callback.outbound_intents, direct.outbound_intents);
    for failure in [
        testing::call_with_callback_request::<Boosts>(&raw, command.clone(), nonce + 1),
        {
            let mut short = command.clone();
            short.body.pop();
            testing::call::<Boosts>(&raw, short)
        },
        {
            let mut forged = command;
            forged.from = Caller::Internal(avm(root()));
            testing::call::<Boosts>(&raw, forged)
        },
    ] {
        assert_ne!(failure.status_code, 0);
        assert!(
            failure.event_intents.is_empty()
                && failure.outbound_intents.is_empty()
                && failure.state_update.is_none()
        );
    }
}
