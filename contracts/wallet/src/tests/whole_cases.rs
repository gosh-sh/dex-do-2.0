//! W1 to W7 and G6 as whole cases: every wrong call beside the good one, and the state and money after both.
use super::*;

const RENT: u128 = tee_market_api::BOOSTS_RENT_BYTES;
const PORTION: u128 = tee_market_api::BOOSTS_PORTION_BYTES;
const RICH: u128 = 1_000_000_000_000;

fn own_boosts() -> Address {
    k1::boosts(&shared(), &me())
}

fn signed(s: &[u8], nonce: u64, args: &SendArgs) -> MessageOutput {
    send(s, Caller::External(key()), nonce, args, NOW)
}

/// A good `verified` for the machine whose identity is the hash of 64 bytes `n`.
fn report(n: u8, ev: u8, epoch: u64) -> VerifiedArgs {
    let mut v = verified_args(platform::SNP, ev);
    v.tee.hw_identity = [n; 32];
    v.nitro_epoch = epoch;
    v
}

fn machine(n: u8) -> Hash {
    proven([n; 32], platform::SNP)
}

fn from_snp(s: &[u8], v: &VerifiedArgs) -> MessageOutput {
    verified(s, verifier(platform::SNP), v)
}

fn covered(nonce: Option<u64>) -> OrderArgs {
    OrderArgs {
        seller_wallet: a(41),
        provider: vec![0xD1; 32],
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [7; 32],
        rates: one_row(1, 1, 1, 4_096),
        covered: nonce.map(|expected_w1_nonce| tee_market_api::CoveredOrder {
            authorization_id: [0x71; 32],
            expected_w1_nonce,
        }),
        protected: None,
    }
}

/// `n` bytes after the length word, with a right length word.
fn framed(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_le_bytes()[..], bytes].concat()
}

/// W3, W6: every notice is one length word and exactly its bytes, and names its model.
#[test]
fn every_call_of_the_wallet_is_read_only_in_its_exact_length() {
    use tee_market_api::ModelName;
    let terms = deal_terms(a(50), me());
    let (stream, nitro) = (stream_of(&terms), verifier(platform::NITRO));
    let snp = verifier(platform::SNP);
    let notice = book_call(method::WALLET_OFFER_ON, NOW, 1, RICH).body;
    let good = [
        (
            method::TEE_VERIFIED,
            snp,
            verified_args(2, evidence::VLEK).to_bytes(),
            false,
        ),
        (method::WALLET_OFFER_ON, book(), notice.clone(), true),
        (method::WALLET_OFFER_OFF, book(), notice, true),
        (
            method::WALLET_DEAL_OPENED,
            stream,
            opened_body(DEAL_SELLER, &terms, 1),
            false,
        ),
        (
            method::WALLET_DEAL_ENDED,
            stream,
            ended_body(DEAL_SELLER, &terms, 3, 5),
            false,
        ),
        (method::WALLET_PAID, stream, paid_body(&terms, 500), true),
        (
            method::DEPLOY_ORDER_SUCCESS,
            nitro,
            order_success(HW, 1),
            false,
        ),
        (method::RECEIVE, a(9), k1::abi_bytes(b"{}"), false),
    ];
    let s = fresh();
    for (method, from, body, named) in good {
        assert_eq!(
            status(&from_stream(&s, from, method, body.clone())),
            0,
            "{method:x}"
        );
        let bytes = &body[4..];
        let shorter = [&(bytes.len() as u32 - 1).to_le_bytes()[..], bytes].concat();
        let longer = [&(bytes.len() as u32 + 1).to_le_bytes()[..], bytes].concat();
        let mut wrong = vec![
            shorter,
            longer,
            [&body[..], &[0]].concat(),
            [&[0; 72][..], &body].concat(),
            framed(&bytes[..bytes.len() - 1]),
        ];
        if named {
            // The model's name follows the 32 bytes of its hash.
            let rest = 32 + <ModelName as tee_market_api::codec::Fixed>::LEN;
            wrong.push(framed(&[&bytes[..32], &bytes[rest..]].concat()));
        }
        for (i, body) in wrong.into_iter().enumerate() {
            let out = from_stream(&s, from, method, body);
            assert_eq!(status(&out), status::MALFORMED, "{method:x} {i}");
        }
    }
    // W5: work without money is no delivery, and a contract outside the DApp of the Book sends none.
    let out = from_stream(&s, stream, method::WALLET_PAID, paid_body(&terms, 0));
    assert_eq!(status(&out), status::MALFORMED);
    let out = from_stream(&s, a(9), method::WALLET_PAID, paid_body(&terms, 500));
    assert_eq!(status(&out), status::UNAUTHORIZED);
}

/// W1: the message is the signed one, and the event names its nonce, its address and its SHELL.
#[test]
fn a_send_carries_exactly_what_was_signed() {
    let nonce = (1u64 << 53) + 1;
    for count in [0u32, 1, 16] {
        for fuel in [0, 5] {
            for body in [Vec::new(), vec![0xAB; 4_096]] {
                let mut args = send_args(a(9), 0x1234, body);
                args.fuel = fuel;
                args.value = (1..=count)
                    .map(|currency_id| Amount {
                        currency_id,
                        amount: 100 + u128::from(currency_id),
                    })
                    .collect();
                let out = signed(&fresh(), nonce, &args);
                assert_eq!(status(&out), 0);
                let [sent] = &out.outbound_intents[..] else {
                    panic!("one message")
                };
                assert_eq!((sent.destination, sent.method_id), (avm(a(9)), 0x1234));
                assert_eq!((&sent.body, sent.fuel_fee_shells), (&args.body, fuel));
                let extra: Vec<_> = sent
                    .extra
                    .iter()
                    .map(|v| (v.currency_id, v.amount))
                    .collect();
                let want: Vec<_> = args
                    .value
                    .iter()
                    .map(|v| (v.currency_id, v.amount))
                    .collect();
                assert_eq!(extra, want);
                let shell = if count == 16 { 102u128 } else { 0 };
                assert_eq!(names(&out), ["tee.wallet.sent"]);
                assert_eq!(
                    testing::fields(&out.event_intents[0]),
                    [
                        (
                            "body_sha256".into(),
                            common::crypto::sha256(&args.body).to_vec()
                        ),
                        ("method".into(), args.method.to_le_bytes().to_vec()),
                        (
                            "nonce".to_string(),
                            9_007_199_254_740_993u64.to_le_bytes().to_vec()
                        ),
                        ("to".to_string(), a(9).0.to_vec()),
                        ("value".to_string(), shell.to_le_bytes().to_vec()),
                    ]
                );
            }
        }
    }
    // The two notices that only the wallet itself makes are signed for nobody.
    for method in [method::BOOSTS_PAID, method::BOOSTS_COUNTS] {
        for to in [own_boosts(), a(9)] {
            let out = signed(&fresh(), 1, &send_args(to, method, Vec::new()));
            assert_eq!(status(&out), status::UNAUTHORIZED);
        }
    }
    let other = Caller::External([0x33; 32]);
    let out = send(
        &fresh(),
        other,
        1,
        &send_args(a(9), 0x1234, Vec::new()),
        NOW,
    );
    assert_eq!(status(&out), status::UNAUTHORIZED);
}

/// W2: every arrival is announced with its sender, also one without money.
#[test]
fn every_arrival_of_money_is_announced_with_its_sender() {
    let s = fresh();
    for (from, sender) in [
        (Caller::Internal(avm(a(9))), a(9).0.to_vec()),
        (Caller::External([0x33; 32]), vec![0; 64]),
    ] {
        for money in [
            vec![],
            vec![(2, 1)],
            (1..=16).map(|n| (n, 7 * u128::from(n))).collect(),
        ] {
            let mut c = Call::new(avm(me()), from, method::RECEIVE, k1::abi_bytes(b"{}"), NOW);
            c.value = money.clone();
            let out = testing::call::<Wallet>(&s, c);
            assert_eq!(status(&out), 0);
            assert_eq!(names(&out), ["tee.received"]);
            let mut amounts = Vec::new();
            for (id, amount) in &money {
                amounts.extend(u32::to_le_bytes(*id));
                amounts.extend(u128::to_le_bytes(*amount));
            }
            assert_eq!(
                testing::fields(&out.event_intents[0]),
                [
                    ("amounts".to_string(), amounts),
                    ("from".to_string(), sender.clone()),
                ]
            );
            assert_eq!(testing::applied(&s, &out), s);
        }
    }
}

/// W1, R2: one machine order at a time, wherever it goes; everything else goes out beside it.
#[test]
fn an_open_machine_order_stops_only_the_next_one() {
    let pending = testing::state(&buy_machine(&registered(evidence::VLEK), 1));
    let record = wallet(&pending).pending_deployment.unwrap();
    assert_eq!((record.nonce, record.destination), (1, order_destination()));
    for to in [order_destination(), a(77)] {
        let again = send_args(to, method::MINER_ORDER, k1::abi_bytes(b"{}"));
        assert_eq!(status(&signed(&pending, 2, &again)), status::UNAUTHORIZED);
    }
    let invoice = common::abi_bytes(&[0xC3; REGISTRATION_LEN + 48]);
    for (method, body) in [
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(ENDPOINT)),
        ),
        (method::STREAM_INVOICE, invoice.clone()),
        (0x1234, Vec::new()),
    ] {
        let out = signed(&pending, 2, &send_args(a(9), method, body));
        assert_eq!(status(&out), 0);
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(
            wallet(&testing::state(&out)).pending_deployment,
            Some(record)
        );
    }
    // One byte less than the places of the key and the registration.
    for (method, places) in [
        (method::MARKET_SELL, 32 + 113),
        (method::STREAM_INVOICE, 113),
    ] {
        let short = send_args(a(9), method, common::abi_bytes(&vec![0; places - 1]));
        assert_eq!(status(&signed(&pending, 2, &short)), status::MALFORMED);
    }
    // The answer without a callback header is an unknown method, whoever sends it.
    let mut plain = Call::new(
        avm(me()),
        Caller::Internal(avm(order_destination())),
        1,
        7u64.to_le_bytes().to_vec(),
        NOW,
    );
    assert_eq!(
        status(&testing::call::<Wallet>(&pending, plain.clone())),
        status::MALFORMED
    );
    plain.from = Caller::External(key());
    assert_eq!(
        status(&testing::call::<Wallet>(&pending, plain)),
        status::MALFORMED
    );
    let refused = order_callback(&pending, order_destination(), 1, 1007, Vec::new());
    let free = testing::state(&refused);
    assert!(wallet(&free).pending_deployment.is_none());
    let next = testing::state(&buy_machine(&free, 2));
    assert_eq!(wallet(&next).pending_deployment.unwrap().nonce, 2);
}

/// W6: of the answers before the callback only that of the largest order stays, and only the callback of
/// this order makes it the machine.
#[test]
fn an_early_answer_becomes_the_machine_only_with_the_callback_of_its_order() {
    let mut s = testing::state(&buy_machine(&fresh(), 1));
    for order in [6u64, 8, 7] {
        let body = deployment_body(order, [order as u8; 32], 5, 10 + order, true);
        s = testing::state(&nitro_answer(&s, true, body));
        assert!(wallet(&s).machine.is_none());
    }
    s = testing::state(&nitro_answer(
        &s,
        false,
        deployment_body(8, HW, 5, 18, false),
    ));
    assert_eq!(
        wallet(&s).pending_deployment.unwrap().early.unwrap().order,
        8
    );
    let callback =
        |order: u64| order_callback(&s, order_destination(), 1, 0, order.to_le_bytes().to_vec());
    let out = callback(8);
    assert_eq!(names(&out), ["tee.machine"]);
    let w = wallet(&testing::state(&out));
    assert_eq!(
        (w.machine, w.pending_deployment),
        (Some(([8; 32], 5)), None)
    );
    let out = callback(9);
    assert!(out.event_intents.is_empty());
    let w = wallet(&testing::state(&out));
    assert!(w.machine.is_none() && w.paid_deployment.is_none());
    let open = w.pending_deployment.unwrap();
    assert_eq!((open.order, open.early), (Some(9), None));
}

/// W3, W6: a report without provider evidence needs the machine that the module certified, in its epoch;
/// the paid order stays the root of the record through every recheck.
#[test]
fn a_machine_keeps_its_order_through_an_epoch_change_and_its_rechecks() {
    let s = with_machine(&fresh(), machine(1), 1);
    assert_eq!(wallet(&s).machine, Some((machine(1), 1)));
    let s = testing::state(&from_snp(&s, &report(1, evidence::NONE, 1)));
    // A critical change of the module: its epoch is 2 now.
    let stale = from_snp(&s, &report(1, evidence::NONE, 2));
    assert_eq!(status(&stale), status::NO_PROVIDER_EVIDENCE);
    let first = wallet(&s).paid_deployment.unwrap();
    let paid = PaidDeployment {
        operator: DEPLOY_OPERATOR,
        order: 7,
        provider: *b"dummy\0\0\0\0\0\0\0\0\0\0\0",
        machine_id_sha256: sha256(b"machine"),
        deployed_at: 10,
        hw_identity: machine(1),
        nitro_epoch: 1,
    };
    assert_eq!(first, paid);
    let foreign = answer_body(0, machine(9), 2, 11, true, None, b"another");
    let out = nitro_answer(&s, true, foreign);
    assert_eq!((status(&out), testing::state(&out)), (0, s.clone()));
    for n in [1, 9] {
        let out = from_snp(&s, &report(n, evidence::NONE, 2));
        assert_eq!(status(&out), status::NO_PROVIDER_EVIDENCE);
    }
    let again = nitro_answer(&s, true, deployment_body(0, machine(1), 2, 12, true));
    let s = testing::state(&again);
    let w = wallet(&s);
    assert_eq!(w.machine, Some((machine(1), 2)));
    assert_eq!(
        w.paid_deployment,
        Some(PaidDeployment {
            deployed_at: 12,
            nitro_epoch: 2,
            ..paid
        })
    );
    assert_eq!(status(&from_snp(&s, &report(1, evidence::NONE, 2))), 0);
}

/// W3: the proven machine and the certified one both count, each only in its epoch; `vlek` clears it.
#[test]
fn a_report_makes_its_own_machine_the_proven_one() {
    let s = with_machine(&fresh(), machine(0), 1);
    let s = testing::state(&from_snp(&s, &report(0, evidence::NONE, 1)));
    let moved = deployment_body(0, machine(1), 1, 11, true);
    let s = testing::state(&nitro_answer(&s, true, moved));
    let w = wallet(&s);
    assert_eq!(
        (w.machine, w.proven_hw),
        (Some((machine(1), 1)), Some((machine(0), 1)))
    );
    for (n, epoch, after) in [
        (1, 1, Some((machine(1), 1))),
        (0, 1, Some((machine(0), 1))),
        (2, 1, None),
        (1, 2, None),
    ] {
        let out = from_snp(&s, &report(n, evidence::NONE, epoch));
        if after.is_none() {
            assert_eq!(status(&out), status::NO_PROVIDER_EVIDENCE);
            continue;
        }
        let state = testing::state(&out);
        assert_eq!(wallet(&state).proven_hw, after);
        let cleared = from_snp(&state, &report(n, evidence::VLEK, epoch));
        assert_eq!(wallet(&testing::state(&cleared)).proven_hw, None);
    }
    // Without the certified machine nothing is left after `vlek`.
    let mut w = w;
    w.machine = None;
    let mut state = Vec::new();
    Account::Wallet(Box::new(w)).encode(&mut state);
    assert_eq!(status(&from_snp(&state, &report(0, evidence::NONE, 1))), 0);
    let state = testing::state(&from_snp(&state, &report(0, evidence::VLEK, 1)));
    let out = from_snp(&state, &report(0, evidence::NONE, 1));
    assert_eq!(status(&out), status::NO_PROVIDER_EVIDENCE);
}

/// W3: one wrong part of a report is refused with its code and leaves the registration; a good one for
/// another miner key takes its place.
#[test]
fn a_registration_yields_only_to_a_whole_good_report() {
    let s = registered(evidence::VLEK);
    let good = verified_args(platform::SNP, evidence::VLEK);
    let foreign = verified(&s, a(9), &good);
    assert_eq!(status(&foreign), status::UNAUTHORIZED);
    type Change = fn(&mut VerifiedArgs);
    let binding: [Change; 7] = [
        |v| v.submitter = a(1),
        |v| {
            v.binding.owner_contract = a(1);
            sign(&mut v.binding, &miner());
        },
        |v| {
            v.binding.network = [0; 32];
            sign(&mut v.binding, &miner());
        },
        |v| {
            v.binding.miner_pubkey = key();
            sign(&mut v.binding, &owner());
        },
        |v| v.binding.miner_sig[63] ^= 1,
        // The neutral point signs everything under the lax check.
        |v| {
            v.tee.miner_pubkey = [0; 32];
            v.tee.miner_pubkey[0] = 1;
            v.binding.miner_pubkey = v.tee.miner_pubkey;
            v.binding.miner_sig = [0; 64];
            v.binding.miner_sig[0] = 1;
        },
        |v| v.binding_hash = Some([1; 32]),
    ];
    let manifest: [Change; 3] = [
        |v| v.tee.wallet_ed25519 = None,
        |v| v.tee.wallet_ed25519 = Some([0x33; 32]),
        |v| v.tee.tls_spki_sha256 = None,
    ];
    let coded = binding.map(|c| (c, status::BAD_BINDING)).into_iter();
    for (i, (change, code)) in coded
        .chain(manifest.map(|c| (c, status::BAD_MANIFEST)))
        .enumerate()
    {
        let mut v = good.clone();
        change(&mut v);
        // A refusal has no state, so the registration stays.
        assert_eq!(status(&from_snp(&s, &v)), code, "case {i}");
    }
    let next = SigningKey::from_bytes(&[5; 32]);
    let mut v = good;
    v.tee.miner_pubkey = next.verifying_key().to_bytes();
    v.binding.miner_pubkey = v.tee.miner_pubkey;
    sign(&mut v.binding, &next);
    let s = testing::state(&from_snp(&s, &v));
    let stored = wallet(&s).registration.unwrap();
    assert_eq!(stored.miner_pubkey, next.verifying_key().to_bytes());
    let invoice = common::abi_bytes(&[0xC3; REGISTRATION_LEN + 48]);
    let out = signed(&s, 1, &send_args(a(9), method::STREAM_INVOICE, invoice));
    assert_eq!(out.outbound_intents[0].body[4..36], stored.miner_pubkey);
}

/// W3: the event of a registration has the values of the report and of the key manifest.
#[test]
fn a_registration_event_repeats_the_report_and_the_key_manifest() {
    for (p, name) in [(platform::SNP, b"snp"), (platform::TDX, b"tdx")] {
        let out = verified(&fresh(), verifier(p), &verified_args(p, evidence::VLEK));
        assert_eq!(names(&out), ["tee.registration"]);
        let miner = miner().verifying_key().to_bytes();
        assert_eq!(
            testing::fields(&out.event_intents[0]),
            [
                (
                    "expires_at".to_string(),
                    (u64::from(NOW) + 86_400).to_le_bytes().to_vec()
                ),
                (
                    "issued_at".to_string(),
                    u64::from(NOW).to_le_bytes().to_vec()
                ),
                ("miner_pubkey".to_string(), miner.to_vec()),
                ("platform".to_string(), name.to_vec()),
                ("release_id".to_string(), vec![0x52; 32]),
                ("tls_spki_sha256".to_string(), vec![0x71; 32]),
                ("wallet_pubkey".to_string(), key().to_vec()),
            ]
        );
    }
}

/// N3: the evidence is one of three words.
#[test]
fn the_evidence_of_a_report_is_one_of_three_words() {
    let at = |v: &VerifiedArgs, from: &str, to: &str| {
        let body = v.to_bytes();
        let text = String::from_utf8(body[4..].to_vec()).unwrap();
        let from = format!(r#""evidence":"{from}""#);
        assert_eq!(text.matches(&from).count(), 1);
        k1::abi_bytes(
            text.replace(&from, &format!(r#""evidence":{to}"#))
                .as_bytes(),
        )
    };
    let s = with_machine(&fresh(), machine(1), 1);
    let snp = report(1, evidence::VLEK, 1);
    for (to, code) in [
        (r#""vlek""#, 0),
        (r#""none""#, 0),
        (r#""VLEK""#, status::MALFORMED),
        (r#""""#, status::MALFORMED),
        ("{}", status::MALFORMED),
    ] {
        let body = at(&snp, "vlek", to);
        let out = from_stream(&s, verifier(platform::SNP), method::TEE_VERIFIED, body);
        assert_eq!(status(&out), code, "{to}");
    }
    let body = at(&module_args(), "module", r#""module""#);
    let out = from_stream(&s, verifier(platform::NITRO), method::TEE_VERIFIED, body);
    assert_eq!(status(&out), 0);
}

/// W4: preserve the historical module record and its little-endian epoch.
#[test]
fn a_historical_module_record_keeps_its_exact_epoch() {
    let mut v = module_args();
    v.nitro_epoch = 258;
    let s = testing::state(&verified(&fresh(), verifier(platform::NITRO), &v));
    let recorded = wallet(&s).module.unwrap().to_bytes();
    assert_eq!(
        (&recorded[..32], &recorded[32..64]),
        (&[0x44; 32][..], &[0x52; 32][..])
    );
    assert_eq!(recorded[64..72], [2, 1, 0, 0, 0, 0, 0, 0]);
}

/// W5, G6: rent goes only with a message to the Boosts, once for each second; a refused delivery does not
/// bring it back.
#[test]
fn rent_goes_with_the_next_message_and_never_twice() {
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let paid = |s: &[u8], at: u32, balance: u128| {
        let body = paid_body(&terms, 500);
        testing::call::<Wallet>(s, paid_call(stream, body, NOW + at, 0, balance))
    };
    let sent = |out: &MessageOutput| -> Vec<_> {
        assert_eq!(status(out), 0);
        let to_own = |o: &&OutboundIntent| o.destination == avm(own_boosts());
        let own = out.outbound_intents.iter().filter(to_own);
        own.map(|o| (o.method_id, o.extra.iter().map(|v| v.amount).sum::<u128>()))
            .collect()
    };
    let mut s = registered(evidence::VLEK);
    for (method, body) in [
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(ENDPOINT)),
        ),
        (
            method::STREAM_INVOICE,
            common::abi_bytes(&[0xC3; REGISTRATION_LEN + 48]),
        ),
    ] {
        let args = send_args(a(9), method, body);
        let out = send(&s, Caller::External(key()), 1, &args, NOW + 100);
        assert_eq!(sent(&out), []);
        s = testing::state(&out);
        assert_eq!(wallet(&s).boosts_at, u64::from(NOW));
    }
    let first = paid(&s, 1_000, RICH);
    assert_eq!(
        sent(&first),
        [(
            method::BOOSTS_PAID,
            tee_market_api::BOOSTS_PAID_ATTACHMENT + 1_000 * RENT
        )]
    );
    let s = testing::state(&first);
    let back = order_callback(&s, own_boosts(), 1, status::MALFORMED, Vec::new());
    assert_eq!(testing::applied(&s, &back), s);
    let second = paid(&s, 1_700, RICH);
    let rent = 700 * (RENT + PORTION);
    assert_eq!(
        sent(&second),
        [(
            method::BOOSTS_PAID,
            tee_market_api::BOOSTS_PAID_ATTACHMENT + rent
        )]
    );
    let s = testing::state(&second);
    let command = to_boosts(method::BOOSTS_WITHDRAW, Vec::new());
    let out = owner_call(&s, command, NOW + 2_000, 1, RICH);
    assert_eq!(
        sent(&out),
        [(method::BOOSTS_WITHDRAW, 300 * (RENT + 2 * PORTION))]
    );

    // Counts that wait take the rent of the next delivery, which has its 30,000,000 alone.
    let opened = testing::call::<Wallet>(&fresh(), seller_opened(&terms, NOW, 1, 0));
    assert_eq!(sent(&opened), []);
    let out = paid(&testing::state(&opened), 1_000, RICH);
    assert_eq!(
        sent(&out),
        [
            (method::BOOSTS_COUNTS, 1_000 * RENT),
            (method::BOOSTS_PAID, tee_market_api::BOOSTS_PAID_ATTACHMENT),
        ]
    );
}

/// W5: work without money for its delivery is announced and lost; the next work goes out alone.
#[test]
fn lost_work_is_not_sent_with_the_next() {
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let paid = |s: &[u8], amount, at, balance| {
        let body = paid_body(&terms, amount);
        testing::call::<Wallet>(s, paid_call(stream, body, NOW + at, 9, balance))
    };
    let need =
        tee_market_api::BOOSTS_PAID_ATTACHMENT + tee_market_api::BOOSTS_PAID_ROUTE + 10 * RENT;
    let lost = paid(&fresh(), 500, 10, need - 1);
    assert_eq!(status(&lost), 0);
    assert_eq!(names(&lost), ["tee.wallet.boosts_dropped"]);
    assert_eq!(
        testing::fields(&lost.event_intents[0]),
        [
            ("amount".to_string(), 500u128.to_le_bytes().to_vec()),
            ("stream".to_string(), stream.0.to_vec()),
        ]
    );
    // Nothing leaves the wallet, so what came with the call stays in it.
    assert!(lost.outbound_intents.is_empty());
    let s = testing::state(&lost);
    let next = paid(&s, 7, 10, need);
    assert_eq!(names(&next), Vec::<&str>::new());
    assert_eq!(next.outbound_intents.len(), 1);
    assert_eq!(
        next.outbound_intents,
        paid(&fresh(), 7, 10, need).outbound_intents
    );
}

/// The work and count receivers have distinct native reserves.  With both
/// due, the wallet cannot forward either unless it can pay both and the
/// complete pre-operation rent; no commercial amount changes.
#[test]
fn paid_with_pending_counts_covers_both_receiver_reserves() {
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let opened = testing::call::<Wallet>(&fresh(), seller_opened(&terms, NOW, 1, 0));
    assert!(opened.outbound_intents.is_empty());
    let state = testing::state(&opened);
    let paid = |balance| {
        testing::call::<Wallet>(
            &state,
            paid_call(stream, paid_body(&terms, 7), NOW + 10, 9, balance),
        )
    };
    let rent = 10 * RENT;
    let need = tee_market_api::BOOSTS_PAID_ATTACHMENT
        + tee_market_api::BOOSTS_PAID_ROUTE
        + tee_market_api::BOOSTS_CREDIT_ROUTE
        + rent;
    let short = paid(need - 1);
    assert_eq!(names(&short), ["tee.wallet.boosts_dropped"]);
    assert!(short.outbound_intents.is_empty());
    assert_eq!(testing::state(&short), state);
    let exact = paid(need);
    assert_eq!(status(&exact), 0);
    assert!(exact.event_intents.is_empty());
    assert_eq!(
        exact
            .outbound_intents
            .iter()
            .map(|o| (
                o.method_id,
                o.extra
                    .iter()
                    .filter(|v| v.currency_id == SHELL_CURRENCY_ID)
                    .map(|v| v.amount)
                    .sum::<u128>()
            ))
            .collect::<Vec<_>>(),
        [
            (method::BOOSTS_COUNTS, rent),
            (method::BOOSTS_PAID, tee_market_api::BOOSTS_PAID_ATTACHMENT),
        ]
    );
    assert_eq!(
        exact.outbound_intents[0].fuel_fee_shells,
        tee_market_api::BOOSTS_CREDIT_FUEL
    );
    assert_eq!(
        exact.outbound_intents[1].fuel_fee_shells,
        tee_market_api::BOOSTS_PAID_FUEL
    );
    assert_eq!(
        rent + tee_market_api::BOOSTS_PAID_ATTACHMENT
            + exact
                .outbound_intents
                .iter()
                .map(|o| o.fuel_fee_shells + common::DELIVERY_FEE)
                .sum::<u128>(),
        need
    );
}

/// A wallet that buys from itself delivers the same work as one with another buyer.
#[test]
fn work_that_a_wallet_bought_from_itself_counts_the_same() {
    let bodies = [a(50), me()].map(|buyer| {
        let terms = deal_terms(buyer, me());
        let stream = stream_of(&terms);
        let call = paid_call(stream, paid_body(&terms, 500), NOW, 0, RICH);
        let out = testing::call::<Wallet>(&fresh(), call);
        assert_eq!(status(&out), 0);
        assert_eq!(wallet(&testing::state(&out)).boosts_portions, [1, 0, 0]);
        let body = &out.outbound_intents[0].body;
        assert_eq!(body[4..68], stream.0);
        body[68..].to_vec()
    });
    assert_eq!(bodies[0], bodies[1]);
}

/// The counts of three offers and one deal, by hand, with the interval that the Book gave and without it.
#[test]
fn the_counts_repeat_the_interval_of_the_renewal_in_eighty_eight_bytes() {
    let terms = deal_terms(a(50), me());
    let mut s = testing::state(&testing::call::<Wallet>(
        &fresh(),
        seller_opened(&terms, NOW, 1, RICH),
    ));
    let on = |s: &[u8], from: Address, earned: (u64, u64)| {
        let notice = OfferNotice {
            model_hash: MODEL,
            model_name: tee_market_api::ModelName::new(b"model").unwrap(),
            flags: 0,
            earned_from: earned.0,
            earned_to: earned.1,
            endpoint: [0x9d; 32],
        };
        let mut c = book_call(method::WALLET_OFFER_ON, NOW, 1, RICH);
        c.from = Caller::Internal(avm(from));
        c.body = notice.to_body();
        testing::call::<Wallet>(s, c)
    };
    for _ in 0..2 {
        s = testing::state(&on(&s, book(), (0, 0)));
    }
    let other = tee_market_api::ModelName::new(b"other").unwrap();
    for from in [a(9), k1::book(&shared(), &other, 0)] {
        assert_eq!(status(&on(&s, from, (100, 160))), status::UNAUTHORIZED);
    }
    for (f, t, provider, trip) in [
        (
            100u64,
            160u64,
            [0x9d; 32],
            if cfg!(feature = "provider-eligibility-prototype") {
                tee_market_api::BOOSTS_PROVIDER_IDLE_FUNDING
            } else {
                tee_market_api::BOOSTS_IDLE_FUNDING
            },
        ),
        (0, 0, [0; 32], 0),
    ] {
        let out = on(&s, book(), (f, t));
        let [sent] = &out.outbound_intents[..] else {
            panic!("one message")
        };
        assert_eq!(
            (sent.destination, sent.method_id),
            (avm(own_boosts()), method::BOOSTS_COUNTS)
        );
        let mut body = 88u32.to_le_bytes().to_vec();
        body.extend([3, 0, 0, 0, 1, 0, 0, 0]);
        body.extend(f.to_le_bytes());
        body.extend(t.to_le_bytes());
        body.extend(provider);
        body.extend(key());
        assert_eq!(sent.body, body);
        // Its own route takes 100,001; the trip of the Boosts to the root is attached.
        assert_eq!(sent.fuel_fee_shells, tee_market_api::BOOSTS_CREDIT_FUEL);
        assert_eq!(sent.extra.iter().map(|v| v.amount).sum::<u128>(), trip);
    }
}

/// Boosts §3: a purchase has its 30,000,000 and the rent, and the wallet has all of it or sends nothing.
#[test]
fn a_purchase_goes_with_its_money_and_the_rent_or_not_at_all() {
    let buy = |fuel| {
        let body = tee_market_api::BoostsBuyArgs {
            wallet_key: [0; 32],
            levels: 1,
            expected_level: 0,
            expected_generation: 1,
        };
        let mut args = to_boosts(method::BOOSTS_BUY, body.to_body());
        args.fuel = fuel;
        args.value = vec![Amount {
            currency_id: 2,
            amount: tee_market_api::BOOSTS_BUY_ATTACHMENT,
        }];
        args
    };
    let rent = 1_000 * RENT;
    // The money, the rent, the receiver's reserve of 100,000 and the callback.
    let need =
        tee_market_api::BOOSTS_BUY_ATTACHMENT + rent + tee_market_api::MINING_ROUTE + CALLBACK_FEE;
    let at = NOW + 1_000;
    let out = owner_call(&fresh(), buy(0), at, 1, need);
    assert_eq!(status(&out), 0);
    let [sent] = &out.outbound_intents[..] else {
        panic!("one message")
    };
    assert_eq!(sent.method_id, method::BOOSTS_BUY);
    assert_eq!(
        sent.extra,
        common::shell(tee_market_api::BOOSTS_BUY_ATTACHMENT + rent)
    );
    assert_eq!(sent.fuel_fee_shells, MINING_FUEL);
    assert_eq!(
        status(&owner_call(&fresh(), buy(0), at, 1, need - 1)),
        status::NOT_COVERED
    );
    for fuel in [1, 100_000] {
        let out = owner_call(&fresh(), buy(fuel), at, 1, RICH);
        assert_eq!(status(&out), status::MALFORMED);
    }
    // A vote may name any reserve; its message has the fixed one.
    let vote = tee_market_api::BoostsVote {
        id: 3,
        proposal: Address::new(k1::mining_root(&shared()).dapp_id(), [9; 32]),
        choice: 1,
        amount: 5,
        wallet_key: [0; 32],
    };
    let mut args = to_boosts(method::BOOSTS_VOTE, vote.to_body());
    args.fuel = 5;
    let out = owner_call(&fresh(), args, NOW, 1, RICH);
    assert_eq!(status(&out), 0);
    assert_eq!(out.outbound_intents[0].fuel_fee_shells, MINING_FUEL);

    // W1: the four kinds of a send and their callbacks, each with the nonce as its handler.
    let machine = send_args(
        order_destination(),
        method::MINER_ORDER,
        k1::abi_bytes(b"{}"),
    );
    let plain = |fuel| SendArgs {
        fuel,
        ..send_args(a(9), 0x1234, Vec::new())
    };
    for (args, asked) in [
        (SendArgs { fuel: 0, ..machine }, true),
        (buy(0), true),
        (plain(0), false),
        (plain(1), true),
    ] {
        let out = signed(&fresh(), 41, &args);
        assert_eq!(status(&out), 0);
        let handlers: Vec<_> = out
            .callback_intents
            .iter()
            .map(|c| c.handler_method_id)
            .collect();
        assert_eq!(handlers, if asked { vec![41] } else { vec![] });
    }
}

/// W1, X11: a covered order names the nonce of its own message; an ordinary one is not touched.
#[test]
fn a_covered_order_goes_out_only_under_its_own_nonce() {
    for (expected, code) in [
        (Some(21), 0),
        (Some(20), status::UNAUTHORIZED),
        (Some(22), status::UNAUTHORIZED),
        (None, 0),
    ] {
        let args = send_args(a(40), method::MARKET_ORDER, covered(expected).to_body());
        let out = signed(&fresh(), 21, &args);
        assert_eq!(status(&out), code);
        if code == 0 {
            let sent = &out.outbound_intents[0];
            assert_eq!(
                (sent.destination, sent.method_id),
                (avm(a(40)), method::MARKET_ORDER)
            );
            assert_eq!((&sent.body, sent.fuel_fee_shells), (&args.body, args.fuel));
            assert_eq!(sent.extra, common::shell(500));
        }
    }
}

/// The two modes of a wallet's deploy by their selectors, and the number beside the second one.
#[test]
fn a_wallet_is_deployed_under_the_owner_selector_with_both_child_modes() {
    for migrate in [false, true] {
        let (_, _, out) = owner_init_for(&shared(), migrate);
        assert_eq!(out.status_code, 0);
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(
            out.outbound_intents[0].method_id,
            k1::wallet_deploy_method(migrate)
        );
    }
}

/// Every method once done and once refused: the wallet publishes the seven classes of its list, and that of
/// a module only for a module.
#[test]
fn a_wallet_publishes_only_the_classes_of_its_list() {
    use std::collections::BTreeSet;
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let s = registered(evidence::VLEK);
    let pending = testing::state(&buy_machine(&s, 1));
    let named = testing::state(&order_callback(
        &pending,
        order_destination(),
        1,
        0,
        7u64.to_le_bytes().to_vec(),
    ));
    let mut upgrade = Call::new(
        avm(me()),
        Caller::External(key()),
        method::CODE_UPGRADE,
        acug(9, 7),
        NOW,
    );
    upgrade.nonce = 1;
    let done = [
        from_stream(&s, a(9), method::RECEIVE, k1::abi_bytes(b"{}")),
        signed(&s, 1, &send_args(a(9), 0x1234, Vec::new())),
        testing::call::<Wallet>(&s, upgrade),
        from_snp(&s, &verified_args(platform::SNP, evidence::VLEK)),
        testing::call::<Wallet>(&s, book_call(method::WALLET_OFFER_ON, NOW, 1, RICH)),
        testing::call::<Wallet>(&s, book_call(method::WALLET_OFFER_OFF, NOW, 1, RICH)),
        from_stream(
            &s,
            stream,
            method::WALLET_DEAL_OPENED,
            opened_body(DEAL_SELLER, &terms, 1),
        ),
        from_stream(
            &s,
            stream,
            method::WALLET_DEAL_ENDED,
            ended_body(DEAL_SELLER, &terms, 3, 5),
        ),
        testing::call::<Wallet>(&s, paid_call(stream, paid_body(&terms, 5), NOW, 0, RICH)),
        testing::call::<Wallet>(&s, paid_call(stream, paid_body(&terms, 5), NOW, 0, 0)),
        nitro_answer(&named, true, order_success(HW, 1)),
        nitro_answer(&named, false, deployment_body(7, HW, 1, 10, false)),
        order_callback(&s, a(9), 1, 0, Vec::new()),
        order_callback(&s, a(9), 1, 1001, Vec::new()),
    ];
    let mut seen = BTreeSet::new();
    for out in &done {
        assert_eq!(status(out), 0);
        seen.extend(names(out));
    }
    let list = [
        "tee.call.failed",
        "tee.deal.ended",
        "tee.machine",
        "tee.received",
        "tee.registration",
        "tee.wallet.boosts_dropped",
        "tee.wallet.sent",
    ];
    assert_eq!(seen, BTreeSet::from(list));
    let module = verified(&s, verifier(platform::NITRO), &module_args());
    assert_eq!(names(&module), ["tee.module.active"]);
    // Refused by its sender, each call publishes nothing.
    for method in [
        method::WALLET_SEND,
        method::CODE_UPGRADE,
        method::TEE_VERIFIED,
        method::WALLET_OFFER_ON,
        method::WALLET_DEAL_OPENED,
        method::WALLET_DEAL_ENDED,
        method::WALLET_PAID,
        method::DEPLOY_ORDER_SUCCESS,
        method::DEPLOY_ORDER_FAILURE,
        method::RECEIVE,
    ] {
        assert_ne!(status(&from_stream(&s, a(9), method, vec![1])), 0);
    }
}

/// U3, K4: the owner moves a wallet to another code while its machine order is open; the order stays and
/// its callback still counts.
#[test]
fn an_open_machine_order_goes_on_through_a_code_upgrade() {
    let pending = testing::state(&buy_machine(&registered(evidence::VLEK), 1));
    let record = wallet(&pending).pending_deployment;
    assert!(record.is_some());
    let mut upgrade = Call::new(
        avm(me()),
        Caller::External(key()),
        method::CODE_UPGRADE,
        acug(9, 7),
        NOW,
    );
    upgrade.nonce = 2;
    let out = testing::call::<Wallet>(&pending, upgrade);
    assert_eq!(status(&out), 0);
    assert!(out.code_upgrade_intent.is_some());
    let moved = testing::state(&out);
    let mut before = wallet(&pending);
    before.nonce = 2;
    assert_eq!(wallet(&moved), before);
    let answer = order_callback(
        &moved,
        order_destination(),
        1,
        0,
        7u64.to_le_bytes().to_vec(),
    );
    assert_eq!(status(&answer), 0);
    let order = wallet(&testing::state(&answer)).pending_deployment.unwrap();
    assert_eq!((order.nonce, order.order), (1, Some(7)));
}

#[test]
fn a_new_registration_replaces_the_key_on_every_forwarded_offer() {
    let first = registered(evidence::VLEK);
    let mut report = verified_args(platform::SNP, evidence::VLEK);
    let next = SigningKey::from_bytes(&[5; 32]);
    let replacement = next.verifying_key().to_bytes();
    assert_ne!(
        wallet(&first).registration.unwrap().miner_pubkey,
        replacement
    );
    report.tee.miner_pubkey = replacement;
    report.binding.miner_pubkey = replacement;
    sign(&mut report.binding, &next);
    let state = testing::state(&from_snp(&first, &report));
    let registration = wallet(&state).registration.unwrap();
    assert_eq!(registration.miner_pubkey, replacement);
    let body = common::abi_bytes(&sell_payload(ENDPOINT));
    let out = signed(&state, 1, &send_args(a(9), method::MARKET_SELL, body));
    let sent = &out.outbound_intents[0].body;
    let forwarded = tee_market_api::SellArgs::from_body(sent).unwrap();
    assert_eq!(forwarded.registration, registration);
}

#[test]
fn replacing_a_module_publishes_all_four_fields_and_no_failed_report_can_change_it() {
    let source = verifier(platform::NITRO);
    let first = testing::state(&verified(&fresh(), source, &module_args()));
    let mut next = module_args();
    next.nitro_epoch += 1;
    next.tee.release_id = [0x54; 32];
    let update = verified(&first, source, &next);
    assert_eq!(status(&update), 0);
    let saved = testing::state(&update);
    let record = wallet(&saved).module.unwrap();
    assert_eq!(record.operator, [0x44; 32]);
    assert_eq!(record.release_id, [0x54; 32]);
    assert_eq!(record.nitro_epoch, next.nitro_epoch);
    assert_eq!(names(&update), ["tee.module.active"]);
    let e = &update.event_intents[0];
    assert_eq!(testing::event_size(e), 227);
    assert_eq!(
        testing::fields(e),
        [
            ("module_pubkey".to_string(), key().to_vec()),
            (
                "nitro_epoch".to_string(),
                next.nitro_epoch.to_le_bytes().to_vec()
            ),
            ("operator".to_string(), vec![0x44; 32]),
            ("release_id".to_string(), vec![0x54; 32]),
        ]
    );
    for fault in 0..8 {
        let mut bad = module_args();
        let mut who = source;
        match fault {
            0 => who = verifier(platform::SNP),
            1 => bad.tee.miner_pubkey[0] ^= 1,
            2 => bad.binding.miner_pubkey[0] ^= 1,
            3 => bad.submitter = a(9),
            4 => bad.binding.owner_contract = a(7),
            5 => bad.binding.network[0] ^= 1,
            6 => bad.binding.miner_sig[0] ^= 1,
            _ => sign(&mut bad.binding, &miner()),
        }
        let out = verified(&saved, who, &bad);
        assert_eq!(status(&out), if fault == 0 { 1001 } else { 1601 });
        assert!(out.state_update.is_none());
        assert_eq!(wallet(&saved).module.unwrap().release_id, [0x54; 32]);
    }
}

#[test]
fn the_wallet_stamps_the_last_live_second_and_refuses_the_first_expired_one() {
    let state = registered(evidence::VLEK);
    let registration = wallet(&state).registration.unwrap();
    let end = registration.expires_at as u32;
    for (selector, key_len) in [(method::MARKET_SELL, 32), (method::STREAM_INVOICE, 0)] {
        let header = key_len + REGISTRATION_LEN;
        let mut payload = vec![0xee; header];
        if key_len != 0 {
            payload.extend_from_slice(&sell_payload(ENDPOINT)[header..]);
        } else {
            payload.extend_from_slice(b"certificate");
        }
        let call = |at, bytes: &[u8]| {
            let args = send_args(a(9), selector, common::abi_bytes(bytes));
            send(&state, Caller::External(key()), 1, &args, at)
        };
        let good = call(end - 1, &payload);
        assert_eq!(status(&good), 0);
        let sent = &good.outbound_intents.last().unwrap().body;
        assert_eq!(&sent[4..4 + key_len], &key()[..key_len]);
        assert_eq!(
            Registration::from_bytes(&sent[4 + key_len..4 + header]).unwrap(),
            registration
        );
        assert_eq!(&sent[4 + header..], &payload[header..]);
        assert_eq!(refusal(&call(end, &payload), 1), status::NOT_ACTIVE);
        assert_eq!(
            refusal(&call(end - 1, &payload[..header - 1]), 1),
            status::MALFORMED
        );
    }
}

#[test]
fn the_machines_operator_and_order_survive_a_key_epoch_and_a_recheck() {
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let assigned = testing::state(&order_callback(
        &pending,
        order_destination(),
        1,
        0,
        5u64.to_le_bytes().to_vec(),
    ));
    let initial = testing::state(&nitro_answer(
        &assigned,
        true,
        deployment_body(5, machine(1), 1, 10, true),
    ));
    let stored = testing::state(&from_snp(&initial, &report(1, evidence::NONE, 1)));
    assert_eq!(
        status(&from_snp(&stored, &report(1, evidence::NONE, 2))),
        status::NO_PROVIDER_EVIDENCE
    );
    let checked = testing::state(&nitro_answer(
        &stored,
        true,
        deployment_body(0, machine(1), 2, 11, true),
    ));
    for (raw, epoch, time) in [(&initial, 1, 10), (&stored, 1, 10), (&checked, 2, 11)] {
        let paid = wallet(raw).paid_deployment.unwrap();
        assert_eq!((paid.operator, paid.order), (DEPLOY_OPERATOR, 5));
        assert_eq!(
            (paid.nitro_epoch, paid.deployed_at, paid.hw_identity),
            (epoch, time, machine(1))
        );
    }
}

#[test]
fn a_failed_outbound_call_announces_one_exact_record_only_from_the_native_callback() {
    for (target, nonce, code) in [(a(9), 7, 1006), (a(11), 0x0102_0304_0506_0708, 1001)] {
        let mut call = send_args(target, 0x1234, Vec::new());
        call.fuel = 1;
        let sent = signed(&fresh(), nonce, &call);
        assert_eq!(sent.callback_intents[0].handler_method_id, nonce);
        let raw = testing::state(&sent);
        let failed = callback_call(&raw, target, nonce, code, StateOutputMode::FullReplace);
        assert_eq!(names(&failed), ["tee.call.failed"]);
        let event = &failed.event_intents[0];
        assert_eq!(testing::event_size(event), 172);
        assert_eq!(
            testing::fields(event),
            [
                ("nonce".into(), nonce.to_le_bytes().to_vec()),
                ("status".into(), u64::from(code).to_le_bytes().to_vec()),
                ("to".into(), target.0.to_vec()),
            ]
        );
        let fake = from_stream(&raw, a(8), nonce, Vec::new());
        assert_ne!(status(&fake), 0);
        assert!(fake.event_intents.is_empty());
    }
}

#[test]
fn the_wallet_rejects_empty_paid_work_before_it_can_charge_the_boosts() {
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    for (from, amount, code) in [(stream, 0, 1002), (a(77), 500, 1001), (stream, 500, 0)] {
        let out = testing::call::<Wallet>(
            &fresh(),
            paid_call(from, paid_body(&terms, amount), NOW + 10, 0, RICH),
        );
        assert_eq!(status(&out), code);
        if code == 0 {
            let [sent] = &out.outbound_intents[..] else {
                panic!("one delivery")
            };
            assert_eq!(sent.destination, avm(own_boosts()));
            assert_eq!(sent.method_id, method::BOOSTS_PAID);
            assert_eq!(
                sent.extra,
                common::shell(tee_market_api::BOOSTS_PAID_ATTACHMENT + 10 * RENT)
            );
        }
    }
}

#[test]
fn the_next_work_notice_has_only_its_own_amount_even_after_a_refused_delivery() {
    let terms = deal_terms(a(50), me());
    let sender = stream_of(&terms);
    let at = |s: &[u8], amount, time| {
        testing::call::<Wallet>(
            s,
            paid_call(sender, paid_body(&terms, amount), NOW + time, 0, RICH),
        )
    };
    let out = at(&fresh(), 500, 1000);
    let state = testing::state(&out);
    let failed = callback_call(&state, own_boosts(), 1, 1002, StateOutputMode::FullReplace);
    assert_eq!(status(&failed), 0);
    let after = testing::state(&failed);
    assert_eq!(wallet(&after).boosts_at, u64::from(NOW + 1000));
    let next = at(&after, 7, 1700);
    let [message] = &next.outbound_intents[..] else {
        panic!("one paid notice")
    };
    assert_eq!(message.method_id, method::BOOSTS_PAID);
    assert_eq!(
        message.extra,
        common::shell(tee_market_api::BOOSTS_PAID_ATTACHMENT + 700 * (RENT + PORTION))
    );
    let work = tee_market_api::BoostsPaidArgs::from_body(&message.body).unwrap();
    assert_eq!(work.totals.amount, 7);
    assert_eq!(
        wallet(&testing::state(&next)).boosts_at,
        u64::from(NOW + 1700)
    );
}

#[test]
fn a_machine_recheck_keeps_the_operator_and_the_fifth_order_in_both_epochs() {
    let started = testing::state(&buy_machine(&fresh(), 1));
    let placed = testing::state(&order_callback(
        &started,
        order_destination(),
        1,
        0,
        5u64.to_le_bytes().to_vec(),
    ));
    let paid = testing::state(&nitro_answer(
        &placed,
        true,
        deployment_body(5, machine(1), 1, 10, true),
    ));
    let old = testing::state(&from_snp(&paid, &report(1, evidence::NONE, 1)));
    assert_eq!(
        status(&from_snp(&old, &report(1, evidence::NONE, 2))),
        status::NO_PROVIDER_EVIDENCE
    );
    let checked = testing::state(&nitro_answer(
        &old,
        true,
        deployment_body(0, machine(2), 2, 11, true),
    ));
    let after = testing::state(&from_snp(&checked, &report(2, evidence::NONE, 2)));
    for (state, n, epoch) in [
        (&paid, 1, 1),
        (&old, 1, 1),
        (&checked, 2, 2),
        (&after, 2, 2),
    ] {
        let record = wallet(state).paid_deployment.unwrap();
        assert_eq!((record.operator, record.order), (DEPLOY_OPERATOR, 5));
        assert_eq!(
            (record.hw_identity, record.nitro_epoch),
            (machine(n), epoch)
        );
    }
}

#[test]
fn a_short_or_a_foreign_epoch_report_cannot_replace_the_registration() {
    let raw = registered(evidence::VLEK);
    for (platform, from) in [
        (platform::TDX, verifier(platform::TDX)),
        (platform::SNP, verifier(platform::SNP)),
    ] {
        let v = verified_args(platform, evidence::VLEK);
        let good = verified(&raw, from, &v);
        let saved = wallet(&testing::state(&good)).registration.unwrap();
        assert_eq!(saved.platform, platform);
        for mistake in 0..3 {
            let mut bad = v.clone();
            match mistake {
                0 => bad.tee.wallet_ed25519 = None,
                1 => bad.tee.tls_spki_sha256 = None,
                _ => bad.binding.miner_sig[0] ^= 1,
            }
            let out = verified(&raw, from, &bad);
            assert_eq!(status(&out), if mistake == 2 { 1601 } else { 1602 });
            assert!(out.state_update.is_none());
        }
    }
}
