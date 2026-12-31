use super::*;
use common::testing::{self, a, at, envelope, shared, Call, DAPP};
use ed25519_dalek::{Signer, SigningKey};
use tee_market_api::{
    cert_status, ClosedArgs, FundArgs, LineCount, Prices, Registration, Seller, Tmu5, PAYOUT_FEE,
    WINDOW, WINDOW_BYTES,
};
use tee_market_api::{k1, status};

mod published;

pub const SELLER: u8 = 2;
pub const BUYER: u8 = 3;
pub const STRANGER: u8 = 4;
pub const STREAM: u8 = 5;
pub const MODEL: [u8; 32] = [
    147, 114, 196, 112, 238, 173, 213, 236, 217, 195, 199, 76, 43, 60, 182, 51, 248, 226, 242, 250,
    215, 153, 37, 10, 15, 112, 214, 82, 182, 184, 37, 228,
];
pub const NOW: u32 = 1_000;
const BALANCE: u128 = 400 * tee_market_api::FEE_UNIT;
const END_ROUTE: u128 = tee_market_api::BOOK_ENDED_ROUTE;
const NOTICE_ROUTES: u128 = END_ROUTE + 2 * ROUTE;

pub const PRICES: Prices = Prices {
    input: 2_000_000,
    cached: 500_000,
    write_short: 2_000_000,
    write_long: 2_000_000,
    output: 8_000_000,
};

pub fn miner() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

/// K1 line 11: the book is the first contract of the stream's DApp.
pub fn book() -> Address {
    Address::new(DAPP, DAPP)
}

pub fn terms() -> StreamTerms {
    StreamTerms {
        model_hash: MODEL,
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        buyer_wallet: k1::wallet(&shared(), &[BUYER; 32]),
        buyer_pubkey: [0xb0; 32],
        buyer_box_pubkey: [0xbc; 32],
        seller: Seller {
            wallet: k1::wallet(&shared(), &[SELLER; 32]),
            miner_pubkey: miner().verifying_key().to_bytes(),
            tls_spki_sha256: [7; 32],
            rates: one_row_rates(PRICES, 4_096),
            provider: b"https://openrouter.ai/api/v1".to_vec(),
        },
        commission_bp: 50,
        deal_money: 200 * tee_market_api::FEE_UNIT,
        handover_backing: 200 * tee_market_api::FEE_UNIT,
        covered: None,
        protected: None,
    }
}

fn raw(s: StreamState) -> Vec<u8> {
    let mut out = vec![ROLE_STREAM];
    s.encode(&mut out);
    out
}

fn open() -> Vec<u8> {
    raw(StreamState {
        terms: terms(),
        low: 1,
        window: [0; WINDOW_BYTES],
        remaining_allocations: None,
        last_activity: NOW.into(),
        ends_at: 0,
        done: false,
        handover_sent: true,
        funded: BALANCE,
        paid: 0,
        epoch: tee_market_api::EpochTotals {
            epoch: tee_market_api::mining_epoch(NOW.into()),
            ..Default::default()
        },
    })
}

fn deal(s: &[u8]) -> StreamState {
    assert_eq!(s[0], ROLE_STREAM);
    MinuteState::decode(&s[1..]).unwrap().0
}

pub fn cert(n: u64, status: u8, input: u32, cached: u32, output: u32) -> Certificate {
    chat_cert(
        n,
        status,
        input,
        cached,
        0,
        0,
        output,
        &one_row_rates(PRICES, 4096),
    )
}

#[allow(clippy::too_many_arguments)]
fn chat_cert(
    n: u64,
    status: u8,
    input: u32,
    cached: u32,
    short: u32,
    long: u32,
    output: u32,
    rates: &tee_market_api::Rates,
) -> Certificate {
    // Invalid old aggregate splits translate to an invalid V4 line selection,
    // because V4 itself contains no independently asserted aggregate count.
    let usage = if let Some(ordinary) = input
        .checked_sub(cached)
        .and_then(|i| i.checked_sub(short))
        .and_then(|i| i.checked_sub(long))
    {
        [ordinary, cached, short, long, output]
            .into_iter()
            .enumerate()
            .filter(|(_, count)| *count != 0)
            .map(|(kind, count)| {
                let (line, _) = rates
                    .find(
                        tee_market_api::RateKey {
                            kind: kind as u8,
                            size: 0,
                            variant: 0,
                        },
                        u64::from(input),
                    )
                    .unwrap();
                LineCount { line, count }
            })
            .collect()
    } else {
        vec![LineCount {
            line: u16::MAX,
            count: 1,
        }]
    };
    signed(&Tmu5 {
        miner_pubkey: miner().verifying_key().to_bytes(),
        context: sha256(&context_preimage(&a(STREAM), n)),
        model_hash: MODEL,
        usage,
        first_token_ms: 200,
        generation_ms: 3_000,
        status,
        code: if cert_status::is_paid(status) {
            200
        } else {
            502
        },
    })
}

pub fn signed(t: &Tmu5) -> Certificate {
    let mut raw = t.preimage();
    raw.extend_from_slice(&miner().sign(&sha256(&raw)).to_bytes());
    Certificate(raw)
}

pub fn registration(expires_at: u64) -> Registration {
    Registration {
        miner_pubkey: miner().verifying_key().to_bytes(),
        tls_spki_sha256: [7; 32],
        platform: 2,
        release_id: [1; 32],
        issued_at: 0,
        expires_at,
    }
}

pub fn invoice_args(n: u64, cert: Certificate, expires_at: u64) -> InvoiceArgs {
    // A corrupted certificate cannot be transformed into a valid aggregate
    // invoice. Preserve this negative case with a bad aggregate signature.
    let parsed = cert.fields();
    let row = parsed
        .as_ref()
        .map(|t| InvoiceRow::from_tmu5(n, t))
        .unwrap_or_else(|| InvoiceRow::chat(n, 1, 1, 0, 0, 0, 200, 3000, 1, 200));
    let list = InvoiceList { rows: vec![row] };
    let p = cert.preimage();
    let valid = parsed.is_some()
        && &p[..4] == b"TMU5"
        && p[4..36] == miner().verifying_key().to_bytes()
        && p[36..68] == sha256(&context_preimage(&a(STREAM), n))
        && p[68..100] == MODEL
        && verify_strict(
            &miner().verifying_key().to_bytes(),
            &sha256(p),
            &cert.signature(),
        );
    let signature = if valid {
        miner()
            .sign(&tee_market_api::invoice_digest(&a(STREAM), &MODEL, &list))
            .to_bytes()
    } else {
        [0; 64]
    };
    InvoiceArgs {
        registration: registration(expires_at),
        list,
        signature,
    }
}
pub fn invoice(n: u64, cert: Certificate) -> Vec<u8> {
    invoice_args(n, cert, 100_000).to_body()
}

fn refusal(n: u64, cert: Certificate) -> Vec<u8> {
    RefusalArgs { n, cert }.to_body()
}

fn fund_body() -> Vec<u8> {
    FundArgs {
        payer: terms().buyer_wallet,
    }
    .to_body()
}

fn from(who: AccountAddress, method: u64, body: Vec<u8>, time: u32) -> Call {
    let body = if method == method::STREAM_CLOSE {
        common::abi_bytes(&body)
    } else {
        body
    };
    let mut c = Call::new(at(STREAM), Caller::Internal(who), method, body, time);
    c.balance = vec![(2, BALANCE)];
    c
}

/// Prior test fixtures write a balance inclusive of one generic report ROUTE.
/// Replace that test-only placeholder with the actual report cost in the
/// *preexisting deal balance*, never incoming invoice/refusal currency. Keep
/// explicit invalid currency/amount vectors untouched. Exact-balance tests
/// call the raw native helper directly instead of this fixture convenience.
pub(super) fn funded_example(state: &[u8], mut c: Call) -> Call {
    if c.callback.is_some() || c.value.iter().any(|(id, _)| *id != SHELL_CURRENCY_ID) {
        return c;
    }
    let mut add = 0;
    if c.method == method::STREAM_FUND {
        let principal = c.value.iter().map(|(_, v)| *v).sum::<u128>();
        add = tee_market_api::STREAM_FUND_RETURN_FUNDING;
        c.value = vec![(SHELL_CURRENCY_ID, principal + add)];
    } else if c.value.iter().all(|(_, v)| *v == 0) {
        if let Some(s) = state
            .get(1..)
            .and_then(|b| MinuteState::decode(b).ok())
            .map(|(s, _)| s)
        {
            let list = match c.method {
                method::STREAM_INVOICE => StreamInvoice::from_body(&c.body)
                    .ok()
                    .map(|i| i.invoice.list),
                method::STREAM_REFUSAL => RefusalArgs::from_body(&c.body).ok().and_then(|r| {
                    r.cert.fields().map(|t| InvoiceList {
                        rows: vec![InvoiceRow::from_tmu5(r.n, &t)],
                    })
                }),
                _ => None,
            };
            if let Some(list) = list {
                let fee = economics::book_report_funding_with_coverage(
                    &s.terms.seller.rates,
                    &list,
                    s.terms.covered.is_some(),
                );
                if fee != 0 {
                    add = fee.saturating_sub(ROUTE);
                }
            }
        }
    }
    if add > 0 {
        if let Some((_, balance)) = c
            .balance
            .iter_mut()
            .find(|(id, _)| *id == SHELL_CURRENCY_ID)
        {
            *balance = balance.saturating_add(add);
        }
    }
    c
}

fn call(state: &[u8], c: Call) -> MessageOutput {
    testing::call::<Stream>(state, funded_example(state, c))
}

#[test]
fn invoice_and_refusal_forward_the_market_read_on_the_book_report_only() {
    let state = open();
    let parameters = common::avm(k1::parameters(&shared()));
    let class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let class = u64::from_le_bytes(class[..8].try_into().unwrap());
    #[cfg(feature = "provider-eligibility-prototype")]
    let mut provider_vectors = alloc::string::String::new();
    for (method, body) in [
        (method::STREAM_INVOICE, invoice(1, cert(1, 1, 1, 0, 1))),
        (
            method::STREAM_REFUSAL,
            refusal(1, cert(1, cert_status::REFUSED, 0, 0, 0)),
        ),
    ] {
        let who = if method == method::STREAM_INVOICE {
            seller_at()
        } else {
            buyer_at()
        };
        let c = funded_example(&state, from(who, method, body, NOW));
        let without_read = testing::call::<Stream>(&state, c.clone());
        assert_eq!(without_read.status_code, 0);
        assert!(without_read.outbound_event_reads.is_empty());
        let mut bytes = testing::raw_input(&state, &c);
        let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
        let message_at = length_at + 4;
        // Canonical inbound declarations come before the body.
        let root = common::avm(k1::mining_root(&shared()));
        let eligibility = tee_market_api::ELIGIBILITY_EVENT_CLASS;
        let book_code = tee_market_api::BOOK_CODE_EVENT_CLASS;
        let mut declaration = vec![4, 0, 0, 0];
        let mut declared = [
            (parameters, class - 1),
            (parameters, class),
            (parameters, book_code),
            (root, eligibility),
        ];
        declared.sort_by_key(|(source, class)| (source.dapp_id, source.account_id, *class));
        for (source, class) in declared {
            source.dapp_id.encode(&mut declaration);
            source.account_id.encode(&mut declaration);
            class.encode(&mut declaration);
        }
        let len = u32::from_le_bytes(bytes[length_at..message_at].try_into().unwrap());
        bytes[length_at..message_at]
            .copy_from_slice(&(len + declaration.len() as u32).to_le_bytes());
        bytes[message_at + 1] |= 8;
        bytes.splice(message_at + 176..message_at + 176, declaration);
        let out = Stream::process_message(decode_message_input(&bytes).unwrap());
        assert_eq!(out.status_code, 0);
        assert_eq!(out.state_update, without_read.state_update);
        assert_eq!(out.outbound_intents, without_read.outbound_intents);
        let [read] = out.outbound_event_reads.as_slice() else {
            panic!("one read")
        };
        let report = &out.outbound_intents[read.outbound_index as usize];
        assert_eq!(report.method_id, method::MARKET_CLOSED);
        assert_eq!(report.destination, common::avm(book()));
        let mut forwarded = vec![
            InternalEventReadRequest {
                source: parameters,
                event_class: class,
            },
            InternalEventReadRequest {
                source: parameters,
                event_class: book_code,
            },
            InternalEventReadRequest {
                source: root,
                event_class: eligibility,
            },
        ];
        #[cfg(feature = "provider-eligibility-prototype")]
        {
            use tee_market_api::provider_admission::{EVENT_CLASS, PROVIDER_ELIGIBILITY_PACKAGE};
            let provider = sha256(&deal(&state).terms.seller.provider);
            let authority =
                k1::provider_eligibility(&addr(root), &PROVIDER_ELIGIBILITY_PACKAGE, &provider);
            forwarded.pop();
            forwarded.push(InternalEventReadRequest {
                source: common::avm(authority),
                event_class: EVENT_CLASS,
            });
            assert_eq!(
                ClosedArgs::from_body(&report.body).unwrap().provider_id,
                provider
            );
            let name = if method == method::STREAM_INVOICE {
                "invoice-targeted-provider-read"
            } else {
                "refusal-targeted-provider-read"
            };
            let hex = |b: &[u8]| {
                b.iter()
                    .map(|x| alloc::format!("{x:02x}"))
                    .collect::<alloc::string::String>()
            };
            provider_vectors += &alloc::format!(
                r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":1031871955,"output_cap":1048576,"direct":true}}"#,
                hex(&bytes),
                hex(&encode_message_output(&out).unwrap())
            );
            provider_vectors.push('\n');
        }
        forwarded.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
        assert_eq!(read.reads, forwarded);
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    if let Some(path) = std::env::var_os("STREAM_PROVIDER_HINT_VECTORS") {
        std::fs::write(path, provider_vectors).unwrap();
    }
}

fn ok(state: &[u8], c: Call) -> (Vec<u8>, MessageOutput) {
    let out = call(state, c);
    (testing::state(&out), out)
}

fn bounced(state: &[u8], c: Call) -> u128 {
    let out = call(state, c);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].event_name, event::STREAM_REFUNDED);
    let back = testing::field(&out.event_intents[0], "amount").unwrap();
    let sent: u128 = out
        .outbound_intents
        .iter()
        .filter(|o| o.destination == buyer_at())
        .map(|o| o.extra[0].amount)
        .sum();
    assert_eq!(sent, back);
    back
}

fn refused(state: &[u8], c: Call) -> u32 {
    let out = call(state, c);
    assert!(
        out.state_update.is_none()
            && out.outbound_intents.is_empty()
            && out.event_intents.is_empty()
            && out.callback_intents.is_empty()
            && out.callback_result_body.is_empty()
            && out.code_upgrade_intent.is_none()
    );
    out.status_code
}

#[test]
fn only_its_book_deploys_a_deal() {
    let init = stream_init(&terms());
    let deploy = |from: Caller, owner: [u8; 32], package: [u8; 32], init: &[u8]| {
        let mut c = Call::new(
            common::avm(stream_address(
                &book(),
                &testing::stream_code().package_id,
                1,
                &terms(),
            )),
            from,
            0,
            envelope(package, owner, &1u64.to_le_bytes(), init),
            NOW,
        );
        c.value = vec![(2, terms().handover_backing + 5_000)];
        c.balance = vec![(2, terms().handover_backing + 4_990)];
        testing::init::<Stream>(c)
    };
    let b = common::avm(book());
    let pkg = testing::stream_code().package_id;
    let out = deploy(Caller::Internal(b), b.account_id, pkg, &init);
    let st = testing::state(&out);
    // G8: the stand reserve covers the fixed state plus account overhead.
    // Stream's own feature controls the encoded minute suffix; the shared
    // API may still have its default rent feature through dependencies.
    let minute_state_bytes = if cfg!(feature = "provider-eligibility-prototype") {
        tee_market_api::MINUTE_STREAM_STATE_BYTES
    } else {
        0
    };
    assert_eq!(
        st.len() as u128,
        817 + terms().seller.provider.len() as u128 + minute_state_bytes
    );
    assert!(st.len() as u128 + 59 <= economics::stream_rent_bytes(&terms().seller.rates));
    assert_eq!(deal(&st).terms, terms());
    assert_eq!(deal(&st).last_activity, u64::from(NOW));
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].event_name, event::STREAM_FUNDED);
    // Owner decision 22.11: init tells only the two wallets; the book takes
    // the deploy as succeeding and gets no receipt.
    let o = &out.outbound_intents;
    assert_eq!(o.len(), 2);
    assert!(o.iter().all(|m| m.destination != b));
    for (m, role, wallet) in [
        (
            &o[0],
            DEAL_BUYER,
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
        ),
        (
            &o[1],
            DEAL_SELLER,
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
        ),
    ] {
        assert_eq!(
            (m.destination, m.method_id, m.extra.len()),
            (wallet, method::WALLET_DEAL_OPENED, 0)
        );
        assert_eq!(
            DealOpenedArgs::from_body(&m.body).unwrap(),
            DealOpenedArgs {
                role,
                model_hash: MODEL,
                model_name: tee_market_api::ModelName::new(b"model").unwrap(),
                flags: 0,
                money: 4_990,
                rates: one_row_rates(PRICES, 4096),
            }
        );
    }
    assert!(out.event_intents[0]
        .fields_binary
        .windows(16)
        .any(|w| w == 4_990u128.to_le_bytes()));
    // K1 line 11: only the first contract of the stream's DApp deploys it.
    assert_eq!(
        deploy(Caller::Internal(at(STRANGER)), b.account_id, pkg, &init).status_code,
        status::UNAUTHORIZED
    );
    let mut mismatched = terms();
    mismatched.model_name = tee_market_api::ModelName::new(b"other").unwrap();
    let wrong = deploy(
        Caller::Internal(b),
        b.account_id,
        pkg,
        &stream_init(&mismatched),
    );
    assert_eq!(wrong.status_code, status::MALFORMED);
    assert!(wrong.event_intents.is_empty() && wrong.outbound_intents.is_empty());
    // K1 line 14: an external deploy is the unused copy, whatever its init.
    let p = testing::state(&deploy(
        Caller::External([1; 32]),
        [1; 32],
        pkg,
        &[ROLE_PUBLICATION],
    ));
    assert_eq!(p, vec![ROLE_PUBLICATION]);
    assert_eq!(
        call(
            &p,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(1, cert(1, 1, 1, 0, 1)),
                NOW
            )
        )
        .status_code,
        status::MALFORMED
    );
}

fn deploy_from(who: Caller, init: &[u8]) -> MessageOutput {
    let mut c = stream_deploy_call(NOW, BALANCE);
    c.from = who;
    c.body = envelope(
        testing::stream_code().package_id,
        book().account_id(),
        &1u64.to_le_bytes(),
        init,
    );
    testing::init::<Stream>(c)
}

fn nothing_done(out: &MessageOutput) -> bool {
    out.state_update.is_none() && out.outbound_intents.is_empty() && out.event_intents.is_empty()
}

#[test]
fn init_is_refused_from_an_internal_deployer_that_is_not_the_dapp_root() {
    let init = stream_init(&terms());
    let other = [8; 32];
    for deployer in [
        at(STRANGER),
        seller_at(),
        buyer_at(),
        // The book's account id in another DApp, and another DApp's root.
        AccountAddress {
            dapp_id: other,
            account_id: DAPP,
        },
        AccountAddress {
            dapp_id: other,
            account_id: other,
        },
        // A contract of the stream's DApp whose account id is not the DApp's.
        AccountAddress {
            dapp_id: DAPP,
            account_id: other,
        },
    ] {
        let out = deploy_from(Caller::Internal(deployer), &init);
        assert_eq!(out.status_code, status::UNAUTHORIZED, "{deployer:?}");
        assert!(nothing_done(&out));
    }
    // The DApp root deploys; terms of another size are malformed.
    let root = Caller::Internal(common::avm(book()));
    assert_eq!(deploy_from(root, &init).status_code, 0);
    let longer = [init.clone(), vec![0]].concat();
    for bad in [&init[..init.len() - 1], &longer[..], &[][..]] {
        let out = deploy_from(root, bad);
        assert_eq!(out.status_code, status::MALFORMED);
        assert!(nothing_done(&out));
    }
}

#[test]
fn an_external_deploy_is_the_publication_copy_whatever_the_init() {
    let init = stream_init(&terms());
    for who in [
        Caller::External([1; 32]),
        Caller::External(DAPP),
        Caller::External(seller_at().account_id),
    ] {
        for data in [
            &init[..],
            &[ROLE_PUBLICATION][..],
            &[ROLE_STREAM][..],
            &[][..],
            &[0xff; 400][..],
        ] {
            let out = deploy_from(who, data);
            assert_eq!(out.status_code, 0, "{who:?}");
            assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
            let p = testing::state(&out);
            assert_eq!(p, vec![ROLE_PUBLICATION]);
            // The copy keeps no deal: every call is malformed.
            for (to, m, body) in [
                (
                    seller_at(),
                    method::STREAM_INVOICE,
                    invoice(1, cert(1, 1, 1, 0, 1)),
                ),
                (common::avm(book()), method::STREAM_FUND, fund_body()),
                (buyer_at(), method::STREAM_CLOSE, vec![]),
            ] {
                assert_eq!(refused(&p, from(to, m, body, NOW)), status::MALFORMED);
            }
        }
    }
}

#[test]
fn external_code_publication_is_not_limited_to_an_ordinary_message_body() {
    // The SDK validates the actual WASM before init. The direct guest harness
    // supplies the constructor envelope and its inline-code extent only.
    let mut call = stream_deploy_call(NOW, BALANCE);
    call.from = Caller::External([1; 32]);
    let code_bytes = 100_000u32;
    call.body[272..276].copy_from_slice(&code_bytes.to_le_bytes());
    call.body.resize(call.body.len() + code_bytes as usize, 0);
    assert!(call.body.len() > tee_market_api::MAX_MESSAGE_BODY);
    let publication = testing::init::<Stream>(call.clone());
    assert_eq!(publication.status_code, 0);
    assert_eq!(testing::state(&publication), vec![ROLE_PUBLICATION]);
    assert!(publication.outbound_intents.is_empty() && publication.event_intents.is_empty());
    // The same envelope cannot open a live deal through an oversized internal
    // deployment, even from its actual Book.
    call.from = Caller::Internal(common::avm(book()));
    let rejected = testing::init::<Stream>(call);
    assert_eq!(rejected.status_code, status::MALFORMED);
    assert!(nothing_done(&rejected));
}

fn stream_deploy_call_with_terms(time: u32, balance: u128, t: &StreamTerms, counter: u64) -> Call {
    let mut c = Call::new(
        common::avm(stream_address(
            &book(),
            &testing::stream_code().package_id,
            counter,
            t,
        )),
        Caller::Internal(common::avm(book())),
        testing::stream_code().deploy_method,
        envelope(
            testing::stream_code().package_id,
            book().account_id(),
            &counter.to_le_bytes(),
            &stream_init(t),
        ),
        time,
    );
    c.value = vec![(2, balance)];
    c.balance = vec![(2, balance)];
    c
}

#[test]
fn the_deploy_salt_derives_the_address_without_entering_stream_state() {
    let t = terms();
    let first = stream_deploy_call_with_terms(NOW, 50_000_000, &t, 1);
    let later = stream_deploy_call_with_terms(NOW, 50_000_000, &t, 0x0102_0304_0506_0708);
    assert_ne!(first.to, later.to);
    let first = testing::init::<Stream>(first);
    let later = testing::init::<Stream>(later);
    assert_eq!((first.status_code, later.status_code), (0, 0));
    assert_eq!(testing::state(&first), testing::state(&later));
}

fn stream_deploy_call(time: u32, balance: u128) -> Call {
    let t = terms();
    stream_deploy_call_with_terms(time, balance, &t, 1)
}

#[test]
fn a_deal_without_handover_ends_after_init_liveness_timeout_and_refunds_the_buyer() {
    // No handover deadline: anyone may start closing an idle deal, and the
    // final close returns exactly the deal money to the buyer, the rest of
    // the handover fee to the seller (S5).
    let t = terms();
    let deal_fee = t.handover_backing;
    let money = t.deal_money - tee_market_api::CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE;
    let time = NOW;
    let out = testing::init::<Stream>(stream_deploy_call(time, money + deal_fee));
    assert_eq!(out.status_code, 0);
    let state = testing::state(&out);
    let s = deal(&state);
    assert!(!s.done && !s.handover_sent);
    assert_eq!(s.funded, money);
    let balance = money + deal_fee;
    let close = |at_: u32| {
        let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![], at_);
        c.balance = vec![(2, balance)];
        c
    };
    assert_eq!(refused(&state, close(time + 1)), status::NOT_EXPIRED);
    assert_eq!(refused(&state, close(time + 1200)), status::NOT_EXPIRED);
    let (state, out) = ok(&state, close(time + 1201));
    assert!(deal(&state).done);
    let seller = common::avm(t.seller.wallet);
    let refund = out
        .outbound_intents
        .iter()
        .find(|o| o.destination == common::avm(t.buyer_wallet) && o.method_id == method::RECEIVE)
        .unwrap();
    assert_eq!(refund.extra[0].amount, t.deal_money);
    // Buyer and seller ordinary payouts occur in the same final operation.
    let seller_return = out
        .outbound_intents
        .iter()
        .find(|o| o.destination == seller && o.method_id == method::RECEIVE)
        .expect("remaining actual backing returns after the buyer principal");
    assert!(seller_return.extra[0].amount <= t.handover_backing - PAYOUT_FEE);
    assert!(out.callback_intents.is_empty());
    let ended = out
        .outbound_intents
        .iter()
        .find(|o| o.method_id == method::MARKET_ENDED)
        .unwrap();
    let e = EndedArgs::from_body(&ended.body).unwrap();
    assert_eq!((e.handover, e.seller_wallet), (false, t.seller.wallet));
    assert_eq!(done_close(&state, 0).status_code, status::CLOSED);
}

#[test]
fn handover_ciphertext_is_16_to_299_bytes() {
    let mut st = deal(&open());
    st.handover_sent = false;
    let s = raw(st);
    for (len, accepted) in [(15, false), (16, true), (299, true), (300, false)] {
        let body = handover_body(
            a(STREAM),
            b"tee-market/v1/handover\0",
            &[7; 32],
            &vec![8; len],
            &miner(),
        );
        let c = from(seller_at(), method::STREAM_HANDOVER, body, NOW);
        if accepted {
            let (_, out) = ok(&s, c);
            let e = &out.event_intents[0];
            assert_eq!(testing::event_size(e), 201 + len);
            assert!(testing::event_size(e) <= common::MAX_EVENT_BYTES);
        } else {
            assert_eq!(refused(&s, c), status::MALFORMED, "{len} bytes");
        }
    }
}

#[test]
fn init_opens_a_live_stream() {
    let out = testing::init::<Stream>(stream_deploy_call(1_010, BALANCE));
    let state = testing::state(&out);
    assert!(!deal(&state).done);
    let t = terms();
    assert_eq!(deal(&state).funded, BALANCE - t.handover_backing);
    assert_eq!(out.outbound_intents.len(), 2);
    assert_eq!(
        out.outbound_intents[0].method_id,
        method::WALLET_DEAL_OPENED
    );
    assert_eq!(out.event_intents[0].event_name, event::STREAM_FUNDED);
}

#[test]
fn opened_notices_use_the_quoted_rate_size_receiver_budget() {
    let mut t = terms();
    t.seller.rates.lines = (0..=1)
        .flat_map(|kind| {
            (1..=512).map(move |up_to| tee_market_api::RateLine {
                kind,
                size: 0,
                variant: 0,
                up_to,
                price: 1,
            })
        })
        .collect();
    assert!(t.seller.rates.valid());
    let fuel = economics::wallet_opened_fuel(&t.seller.rates);
    assert!(fuel > FUEL);
    let output = testing::init::<Stream>(stream_deploy_call_with_terms(1010, BALANCE, &t, 1));
    assert_eq!(output.status_code, 0);
    assert_eq!(output.outbound_intents.len(), 2);
    for notice in &output.outbound_intents {
        assert_eq!(notice.method_id, method::WALLET_DEAL_OPENED);
        assert_eq!(notice.fuel_fee_shells, fuel);
        assert!(notice.extra.is_empty());
    }
    assert_eq!(
        economics::stream_opening_routes_for_rates(&t.seller.rates),
        2 * (fuel + tee_market_api::DELIVERY_FEE)
    );
}

#[test]
fn fixed_rent_reserve_prices_init_handover_and_fund() {
    let mut t = terms();
    let deal_fee = economics::deal_network_fee_for_rates(&t.seller.rates);
    // G8: the unchanged initial reserve at 4800s, one payout and the terminal
    // routes. The reserve horizon is not the seller timeout.
    assert_eq!(tee_market_api::STREAM_RENT_RESERVE_S, 4_800);
    assert_eq!(SELLER_TIMEOUT_S, 1_200);
    assert_eq!(
        deal_fee,
        tee_market_api::INIT_FEE
            + tee_market_api::CALLBACK_FEE
            + tee_market_api::STREAM_DEPLOY_ROUTE
            + tee_market_api::STREAM_OPENING_ROUTES
            + economics::stream_rent_bytes(&t.seller.rates) * 4_800
            + PAYOUT_FEE
            + tee_market_api::STREAM_TERMINAL_ROUTES
    );
    let seller_fee = economics::deal_network_fee_for_rates(&t.seller.rates);
    assert_eq!(seller_fee, deal_fee);
    t.handover_backing = seller_fee;
    let deploy_balance = seller_fee + 5_000;
    let out = testing::init::<Stream>(stream_deploy_call_with_terms(1_010, deploy_balance, &t, 1));
    assert_eq!(out.status_code, 0);
    let state = testing::state(&out);
    assert_eq!(deal(&state).funded, 5_000);

    let seller = common::avm(k1::wallet(&shared(), &[SELLER; 32]));
    let handover = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 16],
        &miner(),
    );
    let mut handover_call = from(seller, method::STREAM_HANDOVER, handover, NOW);
    handover_call.balance = vec![(2, deploy_balance)];
    let (state, out) = ok(&state, handover_call);
    // The handover returns the exact deal network fee less its actual payout route (S9).
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        t.handover_backing - PAYOUT_FEE
    );

    // G3/G8: reserve = ceil(4_096 * 8_000_000 / 1_000_000) = 32_768,
    // commission = ceil(32_768 * 5 / 1_000) = 164. The request network
    // fee is PAYOUT_FEE; the seller wallet funds Boosts work separately.
    let request = 32_768 + 164 + economics::request_network_fee();
    for money in [request - 1, request] {
        let mut fund = from(
            common::avm(book()),
            method::STREAM_FUND,
            fund_body(),
            NOW + 1,
        );
        fund.value = vec![(2, money)];
        fund.balance = vec![(2, BALANCE + money)];
        let (funded, _) = ok(&state, fund);
        assert_eq!(deal(&funded).funded, 5_000 + money);
        assert_eq!(deal(&funded).last_activity, u64::from(NOW));
    }
}

#[test]
fn an_invoice_pays_one_request_and_keeps_the_rest() {
    let c = cert(1, cert_status::ANSWER, 600, 200, 90);
    let (s, out) = ok(
        &open(),
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(1, c.clone()),
            NOW + 10,
        ),
    );
    let amount = fixture_amount(&PRICES, 600, 200, 90).unwrap();
    let o = &out.outbound_intents;
    assert_eq!(o.len(), 2);
    assert_eq!(
        (o[0].destination, o[0].method_id, o[0].extra[0].amount),
        (
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::RECEIVE,
            amount
        )
    );
    assert_eq!(
        (o[1].destination, o[1].method_id),
        (common::avm(book()), method::MARKET_CLOSED)
    );
    assert_eq!(o[1].extra[0].amount, economics::commission(amount));
    let closed = ClosedArgs::from_body(&o[1].body).unwrap();
    // Owner decision 22.11: the book authenticates the stream statelessly
    // from the carried K1 inputs.
    assert_eq!(
        (closed.list.rows[0].n, closed.amount, closed.seller_wallet),
        (1, amount, terms().seller.wallet)
    );
    assert_eq!(closed.rates, terms().seller.rates);
    assert_eq!(
        deal(&s).epoch,
        tee_market_api::EpochTotals {
            epoch: tee_market_api::mining_epoch(NOW.into()),
            input: 600,
            cached: 200,
            output: 90,
            amount,
            commission: economics::commission(amount),
            paid_n: 1,
            refused_n: 0,
        }
    );
    assert!(out.event_intents.is_empty());
    let d = deal(&s);
    assert_eq!(
        (d.closed_numbers(), d.last_activity, d.done),
        (vec![1], u64::from(NOW) + 10, false)
    );
    assert_eq!(
        refused(
            &s,
            from(
                common::avm(k1::wallet(&shared(), &[SELLER; 32])),
                method::STREAM_INVOICE,
                invoice(1, c.clone()),
                NOW + 11
            )
        ),
        1006
    );
    let (s, _) = ok(
        &s,
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(2, cert(2, 6, 10, 0, 10)),
            NOW + 12,
        ),
    );
    assert_eq!(deal(&s).closed_numbers(), vec![1, 2]);
}

#[test]
fn the_seller_is_paid_with_receive_and_no_invoice_talks_to_boosts() {
    for seq_no in [999, 1000, 1999, 2000] {
        let mut c = from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 100, 0, 10)),
            NOW,
        );
        c.seq_no = seq_no;
        let (_, out) = ok(&open(), c);
        let payment = &out.outbound_intents[0];
        assert_eq!(
            (payment.method_id, payment.body.as_slice()),
            (method::RECEIVE, &tee_market_api::RECEIVE_BODY[..])
        );
        assert!(!out
            .outbound_intents
            .iter()
            .any(|m| m.method_id == method::WALLET_PAID));
    }
}

#[test]
fn a_payment_uses_the_price_not_deposit_but_never_exceeds_balance() {
    let worst = fixture_amount(&PRICES, 4096, 0, 4096).unwrap();
    let c = cert(1, 1, 4_096, 0, 4_096);
    let (_, out) = ok(
        &open(),
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(1, c.clone()),
            NOW,
        ),
    );
    assert_eq!(out.outbound_intents[0].extra[0].amount, worst);
    let mut poor = from(
        common::avm(k1::wallet(&shared(), &[SELLER; 32])),
        method::STREAM_INVOICE,
        invoice(1, c.clone()),
        NOW,
    );
    poor.balance = vec![(2, economics::invoice_keep() + ROUTE + PAYOUT_FEE)];
    let (_, out) = ok(&open(), poor);
    assert!(!out
        .outbound_intents
        .iter()
        .any(|o| o.method_id == method::RECEIVE));
}

#[test]
fn settlements_report_their_terms_prices_and_usage_for_full_and_partial_payments() {
    let prices = Prices {
        input: 1_234_567,
        cached: 765_432,
        write_short: 1_234_567,
        write_long: 1_234_567,
        output: 3_456_789,
    };
    for (tokens, full) in [((600, 200, 90), true), ((4_096, 200, 4_096), false)] {
        let mut initial = deal(&open());
        initial.terms.seller.rates = one_row_rates(prices, 4096);
        let actual_cost =
            fixture_amount(&prices, tokens.0.into(), tokens.1.into(), tokens.2.into()).unwrap();
        let expected = if full { actual_cost } else { actual_cost / 2 };
        let mut call = from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(
                1,
                cert(1, cert_status::ANSWER, tokens.0, tokens.1, tokens.2),
            ),
            NOW,
        );
        if !full {
            call.balance = vec![(2, economics::invoice_keep() + ROUTE + PAYOUT_FEE + expected)];
        }
        let (next, out) = ok(&raw(initial), call);
        let notice = out
            .outbound_intents
            .iter()
            .find(|o| o.method_id == method::MARKET_CLOSED)
            .unwrap();
        let closed = ClosedArgs::from_body(&notice.body).unwrap();
        assert_eq!(
            notice.body.len(),
            4 + 148 + closed.list.bytes_len() + closed.rates.bytes_len()
        );
        assert_eq!(closed.rates, one_row_rates(prices, 4096));
        assert_eq!(closed.seller_wallet, terms().seller.wallet);
        assert_eq!(
            (
                closed.list.rows[0]
                    .token_totals(&closed.rates)
                    .unwrap()
                    .input as u32,
                closed.list.rows[0]
                    .token_totals(&closed.rates)
                    .unwrap()
                    .cached as u32,
                closed.list.rows[0]
                    .token_totals(&closed.rates)
                    .unwrap()
                    .output as u32
            ),
            tokens
        );
        assert_eq!(closed.amount, expected);
        let epoch = deal(&next).epoch;
        assert_eq!(epoch.amount, expected, "partial payment remains NACKL work");
        assert_eq!(epoch.paid_n, 1);
        assert_eq!(
            (epoch.input, epoch.cached, epoch.output),
            (tokens.0.into(), tokens.1.into(), tokens.2.into())
        );
        assert!(out.event_intents.is_empty());
    }
}

#[test]
fn wrong_invoices_are_refused_with_their_codes() {
    let s = open();
    let good = cert(1, 1, 10, 0, 10);
    assert_eq!(
        refused(
            &s,
            from(
                at(STRANGER),
                method::STREAM_INVOICE,
                invoice(1, good.clone()),
                NOW
            )
        ),
        1001
    );
    // K1: only the seller's wallet of the terms invoices; another key's
    // wallet, the buyer's wallet and the book are refused.
    for who in [
        common::avm(k1::wallet(&shared(), &[9; 32])),
        buyer_at(),
        common::avm(book()),
    ] {
        assert_eq!(
            refused(
                &s,
                from(who, method::STREAM_INVOICE, invoice(1, good.clone()), NOW)
            ),
            status::UNAUTHORIZED
        );
    }
    let mut expired = InvoiceArgs::from_body(&invoice(1, good.clone())).unwrap();
    expired.registration.expires_at = u64::from(NOW);
    assert_eq!(
        refused(
            &s,
            from(
                common::avm(k1::wallet(&shared(), &[SELLER; 32])),
                method::STREAM_INVOICE,
                expired.to_body(),
                NOW
            )
        ),
        1003
    );
    let mut other_miner = InvoiceArgs::from_body(&invoice(1, good.clone())).unwrap();
    other_miner.registration.miner_pubkey = [1; 32];
    assert_eq!(
        refused(
            &s,
            from(
                common::avm(k1::wallet(&shared(), &[SELLER; 32])),
                method::STREAM_INVOICE,
                other_miner.to_body(),
                NOW
            )
        ),
        1003
    );
    for bad in [
        cert(2, 1, 10, 0, 10),
        cert(1, cert_status::PROBE, 1, 0, 1),
        cert(1, 1, 10, 11, 10),
    ] {
        assert_eq!(
            refused(
                &s,
                from(
                    common::avm(k1::wallet(&shared(), &[SELLER; 32])),
                    method::STREAM_INVOICE,
                    invoice(1, bad),
                    NOW
                )
            ),
            1401
        );
    }
    let mut forged = good.clone();
    forged.0[130] ^= 1;
    assert_eq!(
        refused(
            &s,
            from(
                common::avm(k1::wallet(&shared(), &[SELLER; 32])),
                method::STREAM_INVOICE,
                invoice(1, forged),
                NOW
            )
        ),
        1401
    );
    let mut wrong_model = Tmu5::parse(good.preimage()).unwrap();
    wrong_model.model_hash = [1; 32];
    assert_eq!(
        refused(
            &s,
            from(
                common::avm(k1::wallet(&shared(), &[SELLER; 32])),
                method::STREAM_INVOICE,
                invoice(1, signed(&wrong_model)),
                NOW
            )
        ),
        1401
    );
    assert_eq!(
        refused(
            &s,
            Call::new(
                at(STREAM),
                Caller::External([SELLER; 32]),
                method::STREAM_INVOICE,
                invoice(1, good.clone()),
                NOW
            )
        ),
        1001
    );
}

#[test]
fn every_bit_of_the_signed_status_and_code_is_authenticated() {
    let state = open();
    let seller = common::avm(k1::wallet(&shared(), &[SELLER; 32]));
    let good = cert(1, cert_status::ANSWER, 100, 10, 50);
    for at in 108..111 {
        for bit in 0..8 {
            let mut bad = good.clone();
            bad.0[at] ^= 1 << bit;
            assert_eq!(
                refused(
                    &state,
                    from(seller, method::STREAM_INVOICE, invoice(1, bad), NOW),
                ),
                status::BAD_CERT,
                "signed byte {at}, bit {bit}"
            );
        }
    }
}

#[test]
fn a_refusal_records_the_request_and_pays_nothing() {
    let s = open();
    {
        let who = BUYER;
        let (s2, out) = ok(
            &s,
            from(
                common::avm(k1::wallet(&shared(), &[who; 32])),
                method::STREAM_REFUSAL,
                refusal(3, cert(3, cert_status::REFUSED, 0, 0, 0)),
                NOW + 5,
            ),
        );
        assert_eq!(out.outbound_intents.len(), 1);
        let notice = &out.outbound_intents[0];
        assert_eq!(
            (notice.destination, notice.method_id),
            (common::avm(book()), method::MARKET_CLOSED)
        );
        assert!(notice.extra.is_empty());
        assert_eq!(
            ClosedArgs::from_body(&notice.body).unwrap().list.rows[0].n,
            3
        );
        assert!(out.event_intents.is_empty());
        assert_eq!(deal(&s2).closed_numbers(), vec![3]);
        assert_eq!(
            refused(
                &s2,
                from(
                    common::avm(k1::wallet(&shared(), &[who; 32])),
                    method::STREAM_REFUSAL,
                    refusal(3, cert(3, 4, 0, 0, 0)),
                    NOW + 6
                )
            ),
            1006
        );
        assert_eq!(
            refused(
                &s2,
                from(
                    common::avm(k1::wallet(&shared(), &[SELLER; 32])),
                    method::STREAM_INVOICE,
                    invoice(3, cert(3, 1, 1, 0, 1)),
                    NOW + 6
                )
            ),
            1006
        );
    }
    assert_eq!(
        refused(
            &s,
            from(
                at(STRANGER),
                method::STREAM_REFUSAL,
                refusal(3, cert(3, 4, 0, 0, 0)),
                NOW
            )
        ),
        1001
    );
    assert_eq!(
        refused(
            &s,
            from(
                common::avm(k1::wallet(&shared(), &[BUYER; 32])),
                method::STREAM_REFUSAL,
                refusal(3, cert(3, 1, 1, 0, 1)),
                NOW
            )
        ),
        1401
    );
}

#[test]
fn a_tiny_accepted_fund_does_not_restart_seller_timeout_and_closing_fund_is_refunded() {
    let s = open();
    let idle_s = 1200;
    let funded_at = NOW + idle_s;
    let mut c = from(
        common::avm(book()),
        method::STREAM_FUND,
        fund_body(),
        funded_at,
    );
    c.value = vec![(2, 1)];
    c.balance = vec![(2, BALANCE + 1)];
    let (funded, out) = ok(&s, c);
    assert_eq!(out.status_code, 0);
    assert_eq!(deal(&funded).last_activity, u64::from(NOW));
    assert_eq!(deal(&funded).funded, BALANCE + 1);
    assert_eq!(out.event_intents[0].event_name, event::STREAM_FUNDED);
    assert_eq!(testing::field(&out.event_intents[0], "amount"), Some(1));
    assert_eq!(
        refused(
            &funded,
            from(at(STRANGER), method::STREAM_CLOSE, vec![], funded_at),
        ),
        status::NOT_EXPIRED
    );
    let (closing, out) = ok(
        &funded,
        from(buyer_at(), method::STREAM_CLOSE, vec![], funded_at),
    );
    assert_eq!(out.status_code, 0);
    let mut c = from(
        common::avm(book()),
        method::STREAM_FUND,
        fund_body(),
        funded_at + idle_s + 2,
    );
    c.value = vec![(2, 100_000)];
    let (refunded, out) = ok(&closing, c);
    assert_eq!(out.status_code, 0);
    assert_eq!(
        refunded, closing,
        "refused money does not restart idle or closing"
    );
    assert_eq!(out.event_intents[0].event_name, event::STREAM_REFUNDED);
    assert_eq!(out.outbound_intents[0].destination, buyer_at());
    assert_eq!(out.outbound_intents[0].extra[0].amount, 100_000);
}

/// No contract assigns an order to a seller: the Book opens a deal with the seller of the offer that the buyer's
/// order chose. A deal has the five methods that contracts/check_abi.py lists, and none of them
/// changes its seller or another of its terms.
#[test]
fn no_method_moves_a_deal_to_another_seller() {
    let mut state = open();
    let handover = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 16],
        &miner(),
    );
    let refused = refusal(2, cert(2, cert_status::REFUSED, 0, 0, 0));
    let close = vec![];
    for (who, method, body) in [
        (seller_at(), method::STREAM_HANDOVER, handover),
        (
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 1, 0, 1)),
        ),
        (buyer_at(), method::STREAM_REFUSAL, refused),
        (common::avm(book()), method::STREAM_FUND, fund_body()),
        (buyer_at(), method::STREAM_CLOSE, close),
    ] {
        let mut c = from(who, method, body, NOW);
        if method == method::STREAM_FUND {
            c.value = vec![(2, 7_000)];
            c.balance = vec![(2, BALANCE + 7_000)];
        }
        state = ok(&state, c).0;
        assert_eq!(deal(&state).terms, terms(), "{method:#x}");
    }
    assert_ne!(deal(&state).ends_at, 0);
}

#[test]
fn only_the_book_funds_its_deal_without_commission() {
    let s = open();
    let mut c = from(
        common::avm(book()),
        method::STREAM_FUND,
        fund_body(),
        NOW + 50,
    );
    c.value = vec![(2, 7_000)];
    c.balance = vec![(2, BALANCE + 7_000)];
    let (funded, out) = ok(&s, c);
    assert_eq!(out.status_code, 0);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(deal(&funded).funded, deal(&s).funded + 7_000);
    assert_eq!(testing::field(&out.event_intents[0], "amount"), Some(7_000));
    for who in [
        at(STRANGER),
        common::avm(k1::wallet(&shared(), &[SELLER; 32])),
        buyer_at(),
    ] {
        assert_eq!(
            refused(&s, from(who, method::STREAM_FUND, fund_body(), NOW)),
            1001
        );
    }
    let (closing, _) = ok(
        &s,
        from(
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            method::STREAM_CLOSE,
            vec![],
            NOW,
        ),
    );
    let mut c = from(
        common::avm(book()),
        method::STREAM_FUND,
        fund_body(),
        NOW + 1,
    );
    c.value = vec![(2, 7_000)];
    assert_eq!(bounced(&closing, c), 7_000);
    let mut c = from(
        common::avm(book()),
        method::STREAM_FUND,
        fund_body(),
        NOW + 1,
    );
    c.value = vec![(2, 1_000_000)];
    assert_eq!(bounced(&closing, c), 1_000_000);
}

#[test]
fn refused_fund_refunds_its_payer_without_rolling_pending_work_or_changing_state() {
    let later = NOW + 86_400;
    for reason in 0..4 {
        let mut state = deal(&open());
        state.epoch.paid_n = 2;
        state.epoch.amount = 123;
        state.epoch.refused_n = 3;
        let payer = match reason {
            0 => k1::wallet(&shared(), &[STRANGER; 32]),
            _ => state.terms.buyer_wallet,
        };
        assert_ne!(payer.dapp_id(), DAPP);
        match reason {
            1 => state.handover_sent = false,
            // This tests a refused fund during the live closing window;
            // expired supported calls now finalize under S5.
            2 => state.ends_at = u64::from(later + 1),
            3 => state.done = true,
            _ => (),
        }
        assert_ne!(
            state.epoch.epoch,
            tee_market_api::mining_epoch(later.into())
        );
        let s = raw(state);
        for money in [0, ROUTE - 1, ROUTE, ROUTE + 1, 100_000] {
            let mut c = from(
                common::avm(book()),
                method::STREAM_FUND,
                FundArgs { payer }.to_body(),
                later,
            );
            c.value = vec![(2, money)];
            c.balance = vec![(2, BALANCE + money)];
            let out = call(&s, c);
            assert_eq!(out.status_code, 0);
            assert_eq!(testing::state(&out), s, "rejection reason {reason}");
            let back = money;
            assert_eq!(out.outbound_intents.len(), usize::from(back > 0));
            if back > 0 {
                let refund = &out.outbound_intents[0];
                assert_eq!(refund.destination, common::avm(payer));
                assert_eq!(refund.method_id, method::RECEIVE);
                assert_eq!(refund.extra[0].amount, back);
                assert_eq!(refund.fuel_fee_shells, FUEL);
            }
            assert_eq!(out.event_intents.len(), 1);
            assert_eq!(out.event_intents[0].event_name, event::STREAM_REFUNDED);
            assert_eq!(testing::field(&out.event_intents[0], "amount"), Some(back));
        }
    }
}

#[test]
fn packed_calls_and_receive_reject_missing_or_wrong_outer_lengths() {
    let s = open();
    let raw_invoice = InvoiceArgs::from_body(&invoice(1, cert(1, 1, 10, 0, 10)))
        .unwrap()
        .to_bytes();
    let mut long_invoice = invoice(1, cert(1, 1, 10, 0, 10));
    long_invoice.push(0);
    let mut unframed_close = from(buyer_at(), method::STREAM_CLOSE, vec![], NOW);
    unframed_close.body = vec![0];
    assert_eq!(refused(&s, unframed_close), status::MALFORMED);
    for body in [raw_invoice, long_invoice, vec![0; 3]] {
        assert_eq!(
            refused(&s, from(seller_at(), method::STREAM_INVOICE, body, NOW)),
            status::MALFORMED
        );
    }
    for body in [
        vec![],
        vec![0; 4],
        common::abi_bytes(b"[]"),
        common::abi_bytes(br#"{"x":1}"#),
    ] {
        assert_eq!(
            refused(&s, from(at(STRANGER), method::RECEIVE, body, NOW)),
            status::MALFORMED
        );
    }
}

#[test]
fn close_has_no_reason_or_seller_special_permission() {
    let s = open();
    // Legacy non-empty close payloads are malformed for every caller and
    // regardless of silence; no old reason can trigger or refresh a close.
    for who in [seller_at(), buyer_at(), at(STRANGER)] {
        for time in [NOW + 10, NOW + 1201] {
            for body in [vec![0], vec![1], vec![2], vec![0, 0], vec![255]] {
                assert_eq!(
                    refused(&s, from(who, method::STREAM_CLOSE, body, time)),
                    status::MALFORMED
                );
            }
        }
    }
    for who in [seller_at(), at(STRANGER)] {
        let c = from(who, method::STREAM_CLOSE, vec![], NOW + 1200);
        assert_eq!(refused(&s, c), status::NOT_EXPIRED);
    }
    let (closing, out) = ok(&s, from(buyer_at(), method::STREAM_CLOSE, vec![], NOW + 10));
    assert_eq!(deal(&closing).ends_at, u64::from(NOW + 10));
    assert_eq!(deal(&closing).last_activity, u64::from(NOW));
    let e = &out.event_intents[0];
    assert_eq!(e.event_name, event::STREAM_CLOSING);
    assert_eq!(
        testing::field(e, "requested_at"),
        Some(u128::from(NOW + 10))
    );
    assert_eq!(testing::field(e, "reason"), None);
    assert!(out.outbound_intents.is_empty());
    for who in [seller_at(), buyer_at(), at(STRANGER)] {
        assert_eq!(
            refused(
                &closing,
                from(who, method::STREAM_CLOSE, vec![], NOW + 1200)
            ),
            status::NOT_EXPIRED
        );
        let (done, _) = ok(
            &closing,
            from(who, method::STREAM_CLOSE, vec![], NOW + 1201),
        );
        assert!(deal(&done).done);
    }
}

#[test]
fn buyer_close_requests_final_bill_but_silence_timeout_returns_everything() {
    let s = open();
    assert_eq!(
        refused(
            &s,
            from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1_200)
        ),
        1402
    );
    let (by_anyone, _) = ok(
        &s,
        from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1_201),
    );
    assert!(deal(&by_anyone).done);
    let (closing, out) = ok(
        &s,
        from(
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            method::STREAM_CLOSE,
            vec![],
            NOW + 10,
        ),
    );
    assert_eq!(out.event_intents[0].event_name, event::STREAM_CLOSING);
    assert!(out.outbound_intents.is_empty());
    let ends = u64::from(NOW) + 10;
    assert_eq!(deal(&closing).ends_at, ends);
    let late = 1_200;
    let (paid, _) = ok(
        &closing,
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(4, cert(4, 1, 5, 0, 5)),
            NOW + late,
        ),
    );
    // A close request sets no invoice deadline; a new accepted invoice keeps the seller alive.
    let (paid, _) = ok(
        &paid,
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(5, cert(5, 1, 5, 0, 5)),
            NOW + late + 1,
        ),
    );
    assert!(!deal(&paid).done);
    assert_eq!(
        refused(
            &paid,
            from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + late + 2)
        ),
        status::NOT_EXPIRED
    );
    assert_eq!(
        refused(
            &closing,
            from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + late)
        ),
        1402
    );
    let (ended, out) = ok(
        &closing,
        from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + late + 1),
    );
    assert!(deal(&ended).done);
    let o = &out.outbound_intents;
    assert_eq!(
        (o.len(), o[0].destination, o[0].extra[0].amount),
        (
            4,
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            BALANCE - PAYOUT_FEE - NOTICE_ROUTES
        )
    );
    for (m, role, wallet) in [
        (
            &o[2],
            DEAL_BUYER,
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
        ),
        (
            &o[3],
            DEAL_SELLER,
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
        ),
    ] {
        assert_eq!(
            (m.destination, m.method_id, m.extra.len()),
            (wallet, method::WALLET_DEAL_ENDED, 0)
        );
        let e = DealEndedArgs::from_body(&m.body).unwrap();
        assert_eq!(
            (e.role, e.model_hash, e.refunded, e.paid_total, e.opened),
            (
                role,
                MODEL,
                BALANCE - PAYOUT_FEE - NOTICE_ROUTES,
                deal(&ended).paid,
                true
            )
        );
    }
    // B12: `tee.stream.ended` is the book's event; the stream emits none.
    assert!(out
        .event_intents
        .iter()
        .all(|e| e.event_name != event::STREAM_ENDED));
    assert_eq!(
        refused(&ended, {
            let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + late + 2);
            c.balance = vec![(2, 0)];
            c
        }),
        1006
    );
}

#[test]
fn the_final_close_returns_the_whole_balance_and_payments_use_the_canonical_receive() {
    let mut st = deal(&open());
    st.ends_at = u64::from(NOW);
    let s = raw(st);
    let (_, out) = ok(
        &s,
        from(
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            method::STREAM_CLOSE,
            vec![],
            NOW + 1201,
        ),
    );
    let back = &out.outbound_intents[0];
    assert_eq!(
        (back.destination, back.extra[0].amount, back.fuel_fee_shells),
        (
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            BALANCE - PAYOUT_FEE - NOTICE_ROUTES,
            common::FUEL
        )
    );
    assert_eq!(
        (back.method_id, back.body.as_slice()),
        (method::RECEIVE, &tee_market_api::RECEIVE_BODY[..])
    );
    let (_, pay) = ok(
        &open(),
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 10, 0, 10)),
            NOW,
        ),
    );
    let payment = &pay.outbound_intents[0];
    assert_eq!(
        (payment.method_id, payment.body.as_slice()),
        (method::RECEIVE, &tee_market_api::RECEIVE_BODY[..])
    );
}

#[test]
fn an_unanswered_request_does_not_block_later_certificates() {
    let mut state = open();
    let size = state.len();
    let highest = 2 * WINDOW + 1;
    // Request 1 got no certificate (for example a seller-side 402 or 503).
    // The following 2,048 requests must still settle without that certificate.
    for n in 2..=highest {
        let call = if n % 2 == 0 {
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(n, cert(n, cert_status::ANSWER, 10, 0, 10)),
                NOW + 1,
            )
        } else {
            from(
                buyer_at(),
                method::STREAM_REFUSAL,
                refusal(n, cert(n, cert_status::REFUSED, 0, 0, 0)),
                NOW + 1,
            )
        };
        let out = testing::call::<Stream>(&state, funded_example(&state, call));
        assert_eq!(out.status_code, 0, "request {n} stalled");
        state = testing::state(&out);
        assert_eq!(state.len(), size);
    }
    let s = deal(&state);
    assert_eq!(s.low, highest - WINDOW + 1);
    assert_eq!(
        (u64::from(s.epoch.paid_n), u64::from(s.epoch.refused_n)),
        (WINDOW, WINDOW)
    );
    assert_eq!(
        s.paid,
        u128::from(WINDOW) * fixture_amount(&PRICES, 10, 0, 10).unwrap()
    );
    for n in [1, 2, s.low, highest - 1, highest] {
        assert_eq!(
            refused(
                &state,
                from(
                    seller_at(),
                    method::STREAM_INVOICE,
                    invoice(n, cert(n, cert_status::ANSWER, 10, 0, 10)),
                    NOW + 2,
                ),
            ),
            status::CLOSED,
            "invoice {n} replayed"
        );
        assert_eq!(
            refused(
                &state,
                from(
                    buyer_at(),
                    method::STREAM_REFUSAL,
                    refusal(n, cert(n, cert_status::REFUSED, 0, 0, 0)),
                    NOW + 2,
                ),
            ),
            status::CLOSED,
            "refusal {n} replayed"
        );
    }
}

#[test]
fn rejected_future_certificates_cannot_advance_the_window() {
    let (state, _) = ok(
        &open(),
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, cert_status::ANSWER, 10, 0, 10)),
            NOW,
        ),
    );
    let far = 4 * WINDOW;
    let future = cert(far, cert_status::ANSWER, 10, 0, 10);
    let mut bad_sig = future.clone();
    let last = bad_sig.0.len() - 1;
    bad_sig.0[last] ^= 1;
    for cert in [bad_sig, cert(far + 1, cert_status::ANSWER, 10, 0, 10)] {
        assert_eq!(
            refused(
                &state,
                from(
                    seller_at(),
                    method::STREAM_INVOICE,
                    invoice(far, cert),
                    NOW + 1,
                ),
            ),
            status::BAD_CERT
        );
    }
    assert_eq!(
        refused(
            &state,
            from(
                buyer_at(),
                method::STREAM_INVOICE,
                invoice(far, future.clone()),
                NOW + 1,
            ),
        ),
        status::UNAUTHORIZED
    );
    assert_eq!(
        refused(
            &state,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice_args(far, future.clone(), NOW.into()).to_body(),
                NOW + 1,
            ),
        ),
        status::NOT_ACTIVE
    );
    assert_eq!(
        refused(
            &state,
            from(
                buyer_at(),
                method::STREAM_REFUSAL,
                refusal(far, future),
                NOW + 1,
            ),
        ),
        status::BAD_CERT
    );
    assert_eq!(
        refused(
            &state,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(1, cert(1, cert_status::ANSWER, 10, 0, 10)),
                NOW + 2,
            ),
        ),
        status::CLOSED
    );
    let (state, _) = ok(
        &state,
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(2, cert(2, cert_status::ANSWER, 10, 0, 10)),
            NOW + 2,
        ),
    );
    assert_eq!((deal(&state).epoch.paid_n, deal(&state).low), (2, 1));
}

#[test]
fn an_early_request_stays_payable_within_the_highest_request_window() {
    let mut st = deal(&open());
    st.low = 120_001;
    let s = raw(st);
    let size = s.len();
    let inv = |n: u64, time: u32| {
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(n, cert(n, 1, 10, 0, 10)),
            time,
        )
    };
    assert_eq!(refused(&s, inv(120_000, NOW + 1)), 1006);
    let mut s = s;
    for n in 120_002..120_002 + 1_000 {
        s = ok(&s, inv(n, NOW + 2)).0;
    }
    assert_eq!(deal(&s).low, 120_001);
    assert_eq!(s.len(), size);
    let (s2, _) = ok(&s, inv(120_001, NOW + 3));
    let d = deal(&s2);
    assert_eq!((d.low, d.epoch.paid_n), (120_001, 1_001));
    for n in [120_001, 120_500, 121_001] {
        assert_eq!(refused(&s2, inv(n, NOW + 4)), 1006, "{n}");
        assert_eq!(
            refused(
                &s2,
                from(
                    common::avm(k1::wallet(&shared(), &[BUYER; 32])),
                    method::STREAM_REFUSAL,
                    refusal(n, cert(n, cert_status::REFUSED, 0, 0, 0)),
                    NOW + 4
                )
            ),
            1006
        );
    }
}

#[test]
fn a_future_certificate_slides_the_window_and_preserves_recent_holes() {
    let far = WINDOW + 17;
    let call = |n: u64, time: u32| {
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(n, cert(n, 1, 10, 0, 10)),
            time,
        )
    };
    let s = open();
    assert_eq!(refused(&s, call(0, NOW + 1)), status::CLOSED);
    let (s, _) = ok(&s, call(far, NOW + 1));
    let floor = far - WINDOW + 1;
    assert_eq!(deal(&s).low, floor);
    for n in [0, 1, floor - 1, far] {
        assert_eq!(refused(&s, call(n, NOW + 1)), status::CLOSED);
    }
    let (s, _) = ok(&s, call(floor, NOW + 2));
    let (s, _) = ok(
        &s,
        from(
            buyer_at(),
            method::STREAM_REFUSAL,
            refusal(floor + 1, cert(floor + 1, cert_status::REFUSED, 0, 0, 0)),
            NOW + 2,
        ),
    );
    assert_eq!(deal(&s).low, floor);
    let (s, _) = ok(&s, call(far + 1, NOW + 3));
    assert_eq!(deal(&s).low, floor + 1);
    for n in [floor, floor + 1, far, far + 1] {
        assert_eq!(refused(&s, call(n, NOW + 4)), status::CLOSED);
    }
    ok(&s, call(far - 1, NOW + 4));
}

#[test]
fn sequential_requests_keep_the_state_constant() {
    let mut s = open();
    let size = s.len();
    assert_eq!(size as u128, 817 + terms().seller.provider.len() as u128);
    for n in 1..=2_000 {
        let c = if n % 3 == 0 {
            from(
                common::avm(k1::wallet(&shared(), &[BUYER; 32])),
                method::STREAM_REFUSAL,
                refusal(n, cert(n, cert_status::BUSY, 0, 0, 0)),
                NOW + 1,
            )
        } else {
            from(
                common::avm(k1::wallet(&shared(), &[SELLER; 32])),
                method::STREAM_INVOICE,
                invoice(n, cert(n, 1, 10, 0, 10)),
                NOW + 1,
            )
        };
        s = ok(&s, c).0;
    }
    let d = deal(&s);
    assert_eq!((d.low, s.len()), (2_000 - WINDOW + 1, size));
    assert_eq!((d.epoch.paid_n, d.epoch.refused_n), (1_334, 666));
    assert_eq!(
        refused(
            &s,
            from(
                common::avm(k1::wallet(&shared(), &[SELLER; 32])),
                method::STREAM_INVOICE,
                invoice(7, cert(7, 1, 10, 0, 10)),
                NOW + 2
            )
        ),
        1006
    );
}

#[test]
fn the_final_close_sends_the_whole_balance_whatever_the_callers_reserve() {
    let mut st = deal(&open());
    st.ends_at = u64::from(NOW);
    let s = raw(st);
    for fuel in [0, 300] {
        let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1201);
        c.fuel = fuel;
        let (_, out) = ok(&s, c);
        let o = &out.outbound_intents;
        assert!(out
            .event_intents
            .iter()
            .all(|e| e.event_name != event::STREAM_ENDED));
        assert_eq!(
            (o[0].destination, o[0].fuel_fee_shells, o[0].extra[0].amount),
            (
                common::avm(k1::wallet(&shared(), &[BUYER; 32])),
                common::FUEL,
                BALANCE - PAYOUT_FEE - NOTICE_ROUTES
            )
        );
    }
}

#[test]
fn close_takes_no_foreign_currency() {
    let mut c = from(
        common::avm(k1::wallet(&shared(), &[BUYER; 32])),
        method::STREAM_CLOSE,
        vec![],
        NOW + 1,
    );
    c.value = vec![(7, 1)];
    assert_eq!(call(&open(), c).status_code, 1002);
}

#[test]
fn a_second_deploy_onto_a_live_deal_is_refused() {
    let b = common::avm(book());
    let mut c = Call::new(
        at(STREAM),
        Caller::Internal(b),
        0,
        envelope(
            testing::stream_code().package_id,
            b.account_id,
            &1u64.to_le_bytes(),
            &stream_init(&terms()),
        ),
        NOW,
    );
    c.value = vec![(2, tee_market_api::DEAL_NETWORK_FEE + 5_000)];
    let out = testing::init_on::<Stream>(&open(), c);
    assert_eq!(out.status_code, 1002);
    assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
}

fn snapshot(_e: &EventIntent) -> [u128; 0] {
    []
}

fn expect(_st: &[u8], _balance: u128) -> [u128; 0] {
    []
}

/// SHELL that leaves with the outbound messages: their value and, on a paid
/// route, the prepaid FUEL reserve and the delivery fee.
fn sent_shell(out: &MessageOutput) -> u128 {
    out.outbound_intents
        .iter()
        .map(|o| {
            let value: u128 = o
                .extra
                .iter()
                .filter(|c| c.currency_id == 2)
                .map(|c| c.amount)
                .sum();
            // G6: a reserve within the book's DApp is committed as zero.
            value
                + if o.fuel_fee_shells > 0 && o.destination.dapp_id != DAPP {
                    o.fuel_fee_shells + common::DELIVERY_FEE
                } else {
                    0
                }
        })
        .sum::<u128>()
        // G11: each callback asked for costs its fixed fee.
        + tee_market_api::CALLBACK_FEE * out.callback_intents.len() as u128
}

#[test]
fn refunded_snapshot_preserves_accounting_without_unused_handover_fields() {
    // The refunded schema is reserved; exercise its shared emitter directly.
    struct Refunded;
    impl Contract for Refunded {
        fn init(input: MessageInput<'_>) -> MessageOutput {
            Self::process_message(input)
        }
        fn process_message(input: MessageInput<'_>) -> MessageOutput {
            let mut out = Out::new();
            emit(
                &mut out,
                &input,
                &deal(input.state),
                event::STREAM_REFUNDED,
                &[("amount", EventValue::U128(u128::MAX))],
            )
            .unwrap();
            out.finish_raw(input.state.to_vec())
        }
    }
    for handover_sent in [false, true] {
        let mut state = deal(&open());
        state.handover_sent = handover_sent;
        let state = raw(state);
        let out =
            testing::call::<Refunded>(&state, from(at(BUYER), method::STREAM_CLOSE, vec![], NOW));
        let e = &out.event_intents[0];
        assert_eq!(snapshot(e), expect(&state, BALANCE));
        assert_eq!(testing::field(e, "amount"), Some(u128::MAX));
        assert_eq!(testing::field(e, "handover_sent"), None);
        assert_eq!(testing::field(e, "handover_by"), None);
        assert_eq!(testing::field(e, "last"), None);
        assert_eq!(testing::fields(e).len(), 1);
        assert!(testing::event_size(e) <= common::MAX_EVENT_BYTES);
    }
}

#[test]
fn every_stream_event_carries_the_deal_state_after_the_call() {
    let t = terms();
    // The only topic is the stream; its parties are in its terms.
    let topics = vec![a(STREAM).0.to_vec()];
    let mut c = Call::new(
        common::avm(stream_address(
            &book(),
            &testing::stream_code().package_id,
            1,
            &t,
        )),
        Caller::Internal(common::avm(book())),
        0,
        envelope(
            testing::stream_code().package_id,
            book().account_id(),
            &1u64.to_le_bytes(),
            &stream_init(&t),
        ),
        NOW,
    );
    c.value = vec![(2, BALANCE)];
    c.balance = vec![(2, BALANCE)];
    let out = testing::init::<Stream>(c);
    let mut st = testing::state(&out);
    let mut balance = BALANCE - sent_shell(&out);
    let mut seen = Vec::new();
    let step = |st: &mut Vec<u8>, balance: &mut u128, c: Call, money: u128| {
        let mut c = c.clone();
        c.value = vec![(2, money)];
        *balance += money;
        c.balance = vec![(2, *balance)];
        let (next, out) = ok(st, c);
        *balance -= sent_shell(&out);
        *st = next;
        out
    };
    let mut check = |out: &MessageOutput, st: &[u8], balance: u128| {
        for e in &out.event_intents {
            assert!(
                e.topics == topics
                    || (e.event_name == event::STREAM_FUNDED
                        && e.topics[0]
                            == stream_address(
                                &book(),
                                &testing::stream_code().package_id,
                                1,
                                &terms()
                            )
                            .0
                            .to_vec()),
                "{}",
                e.event_name
            );
            assert_eq!(snapshot(e), expect(st, balance), "{}", e.event_name);
            assert_eq!(testing::field(e, "last"), None);
            let size = match e.event_name.as_str() {
                event::REQUEST_CLOSED => {
                    assert_eq!(testing::field(e, "handover_sent"), None);
                    assert_eq!(testing::field(e, "handover_by"), None);
                    424
                }
                name => {
                    assert_eq!(testing::field(e, "handover_sent"), None);
                    assert_eq!(testing::field(e, "handover_by"), None);
                    match name {
                        event::STREAM_FUNDED => testing::event_size(e),
                        event::STREAM_CLOSING => testing::event_size(e),
                        _ => panic!("unexpected stream event {name}"),
                    }
                }
            };
            assert_eq!(testing::event_size(e), size, "{}", e.event_name);
            assert!(
                testing::event_size(e) <= common::MAX_EVENT_BYTES,
                "{} {}",
                e.event_name,
                testing::event_size(e)
            );
            seen.push(e.event_name.clone());
        }
    };
    assert_eq!(snapshot(&out.event_intents[0]), expect(&st, balance));
    check(&out, &st, balance);
    let mut ready = deal(&st);
    ready.handover_sent = true;
    st = raw(ready);
    let out = step(
        &mut st,
        &mut balance,
        from(
            common::avm(book()),
            method::STREAM_FUND,
            fund_body(),
            NOW + 5,
        ),
        40_000_000,
    );
    check(&out, &st, balance);
    let out = step(
        &mut st,
        &mut balance,
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 600, 200, 90)),
            NOW + 6,
        ),
        0,
    );
    check(&out, &st, balance);
    let out = step(
        &mut st,
        &mut balance,
        from(
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            method::STREAM_REFUSAL,
            refusal(2, cert(2, 4, 0, 0, 0)),
            NOW + 7,
        ),
        0,
    );
    check(&out, &st, balance);
    let d = deal(&st);
    assert_eq!((d.epoch.paid_n, d.epoch.refused_n), (1, 1));
    let out = step(
        &mut st,
        &mut balance,
        from(
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            method::STREAM_CLOSE,
            vec![],
            NOW + 8,
        ),
        0,
    );
    check(&out, &st, balance);
    assert_eq!(
        bounced(
            &st,
            from(
                common::avm(book()),
                method::STREAM_FUND,
                fund_body(),
                NOW + 9
            )
        ),
        0
    );
    let out = step(
        &mut st,
        &mut balance,
        from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1_300),
        0,
    );
    // B12: the final close emits no stream event; the book publishes the end.
    assert!(out.event_intents.is_empty());
    assert!(out
        .outbound_intents
        .iter()
        .any(|o| o.method_id == method::MARKET_ENDED));
    check(&out, &st, balance);
    assert_eq!(
        bounced(
            &st,
            from(
                common::avm(book()),
                method::STREAM_FUND,
                fund_body(),
                NOW + 1_301
            )
        ),
        0
    );
    let d = deal(&st);
    assert_eq!(
        (d.is_closed(1), d.is_closed(2), d.done, balance),
        (
            true, true, true,
            // G8: what no payment carries goes to the book with market.ended;
            // `sent_shell` counts a reserve within the DApp as zero, so the
            // fixed funding of `ended` (S5, G6) is what it does not see.
            END_ROUTE
        )
    );
    assert_eq!(d.paid, fixture_amount(&PRICES, 600, 200, 90).unwrap());
    assert_eq!(d.funded, BALANCE - terms().handover_backing + 40_000_000);
    seen.sort();
    seen.dedup();
    assert_eq!(seen, [event::STREAM_CLOSING, event::STREAM_FUNDED,]);
}

#[test]
fn the_largest_request_closed_event_fits_500_bytes() {
    let mut st = deal(&open());
    st.low = u64::MAX - 1;
    st.paid = 0;
    st.funded = u128::MAX;
    st.last_activity = u64::MAX;
    let c = cert(u64::MAX, 1, u32::MAX, u32::MAX, u32::MAX);
    let mut call = from(
        common::avm(k1::wallet(&shared(), &[SELLER; 32])),
        method::STREAM_INVOICE,
        invoice(u64::MAX, c),
        NOW,
    );
    call.balance = vec![(2, u128::MAX)];
    let st = raw(st);
    let out = testing::call::<Stream>(&st, funded_example(&st, call));
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty());
    let notice = out
        .outbound_intents
        .iter()
        .find(|o| o.method_id == method::MARKET_CLOSED)
        .unwrap();
    assert_eq!(
        ClosedArgs::from_body(&notice.body).unwrap().list.rows[0].n,
        u64::MAX
    );
}

fn handover_body(
    stream: Address,
    domain: &[u8],
    enc: &[u8],
    ciphertext: &[u8],
    key: &SigningKey,
) -> Vec<u8> {
    let mut pre = domain.to_vec();
    pre.extend(stream.0);
    pre.extend(enc);
    pre.extend(ciphertext);
    let sig = key.sign(&sha256(&pre)).to_bytes();
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let json = format!(
        "{{\"ciphertext\":\"{1}\",\"enc\":\"{0}\",\"miner_sig\":\"{2}\"}}",
        hex(enc),
        hex(ciphertext),
        hex(&sig)
    );
    let mut wire = (json.len() as u32).to_le_bytes().to_vec();
    wire.extend(json.as_bytes());
    wire
}

#[test]
fn miner_handover_is_context_bound_once_and_checked_before_effects() {
    let mut st = deal(&open());
    st.handover_sent = false;
    let s = raw(st.clone());
    let seller = common::avm(k1::wallet(&shared(), &[SELLER; 32]));
    let body = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 299],
        &miner(),
    );
    let (_, short) = ok(
        &s,
        from(
            seller,
            method::STREAM_HANDOVER,
            handover_body(
                a(STREAM),
                b"tee-market/v1/handover\0",
                &[7; 32],
                &[8; 16],
                &miner(),
            ),
            NOW,
        ),
    );
    let short = &short.event_intents[0];
    assert_eq!(testing::event_size(short), 217);
    assert_eq!(testing::field(short, "handover_by"), None);
    assert_eq!(
        refused(
            &s,
            from(at(STRANGER), method::STREAM_HANDOVER, body.clone(), NOW)
        ),
        1001
    );
    for (stream, domain, key) in [
        (a(STRANGER), b"tee-market/v1/handover\0".as_slice(), miner()),
        (a(STREAM), b"tee-market/v1/offer\0".as_slice(), miner()),
        (
            a(STREAM),
            b"tee-market/v1/handover\0".as_slice(),
            SigningKey::from_bytes(&[1; 32]),
        ),
    ] {
        assert_eq!(
            refused(
                &s,
                from(
                    seller,
                    method::STREAM_HANDOVER,
                    handover_body(stream, domain, &[7; 32], &[8; 16], &key),
                    NOW
                )
            ),
            1404
        );
    }
    for (enc, cipher) in [(31, 16), (33, 16), (32, 15), (32, 300)] {
        assert_eq!(
            refused(
                &s,
                from(
                    seller,
                    method::STREAM_HANDOVER,
                    handover_body(
                        a(STREAM),
                        b"tee-market/v1/handover\0",
                        &vec![7; enc],
                        &vec![8; cipher],
                        &miner()
                    ),
                    NOW
                )
            ),
            1002
        );
    }
    for json in [
        "{}".to_string(),
        format!(
            "{{\"ciphertext\":\"{1}\",\"enc\":\"{0}\",\"miner_sig\":\"{2}\"}}",
            "AB".repeat(32),
            "00".repeat(16),
            "00".repeat(64)
        ),
        format!(
            "{{\"ciphertext\":\"{1}\",\"enc\":\"{0}\",\"extra\":0,\"miner_sig\":\"{2}\"}}",
            "00".repeat(32),
            "00".repeat(16),
            "00".repeat(64)
        ),
    ] {
        let mut wire = (json.len() as u32).to_le_bytes().to_vec();
        wire.extend(json.as_bytes());
        assert_eq!(
            refused(&s, from(seller, method::STREAM_HANDOVER, wire, NOW)),
            1002
        );
    }
    let (sent, out) = ok(&s, from(seller, method::STREAM_HANDOVER, body, 1011));
    assert_eq!(out.status_code, 0);
    assert!(deal(&sent).handover_sent);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        deal(&s).terms.handover_backing - PAYOUT_FEE
    );
    let e = &out.event_intents[0];
    assert_eq!(e.event_name, "tee.stream.handover");
    assert_eq!(e.topics, vec![a(STREAM).0.to_vec()]);
    assert_eq!(
        testing::fields(e)
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        vec!["ciphertext", "enc", "miner_sig"]
    );
    assert_eq!(testing::event_size(e), 500);
    assert_eq!(
        testing::fields(e)
            .iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        testing::fields(short)
            .iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    );
    // Design record 88: an address change is a repeated handover with the same
    // miner signature; it returns no fee and emits the new endpoint.
    let other = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[9; 32],
        &[10; 130],
        &miner(),
    );
    let (again, out) = ok(
        &sent,
        from(seller, method::STREAM_HANDOVER, other.clone(), 5_000),
    );
    assert!(deal(&again).handover_sent);
    assert!(out.outbound_intents.is_empty());
    let e = &out.event_intents[0];
    assert_eq!(e.event_name, "tee.stream.handover");
    assert_eq!(testing::field(e, "handover_n"), None);
    assert_eq!(testing::event_size(e), 331);
    let fields = testing::fields(e);
    assert_eq!(
        fields.iter().find(|(name, _)| name == "enc").unwrap().1,
        vec![9; 32]
    );
    assert_eq!(
        fields
            .iter()
            .find(|(name, _)| name == "ciphertext")
            .unwrap()
            .1,
        vec![10; 130]
    );
    assert_eq!(
        refused(
            &again,
            from(at(STRANGER), method::STREAM_HANDOVER, other.clone(), 5_000)
        ),
        1001
    );
    let forged = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[9; 32],
        &[10; 130],
        &SigningKey::from_bytes(&[1; 32]),
    );
    assert_eq!(
        refused(&again, from(seller, method::STREAM_HANDOVER, forged, 5_000)),
        1404
    );
    let mut closing = deal(&again);
    closing.ends_at = 5_000;
    let (_, out) = ok(
        &raw(closing.clone()),
        from(seller, method::STREAM_HANDOVER, other.clone(), 5_000),
    );
    assert!(out.outbound_intents.is_empty());
    closing.ends_at = 4_999;
    // S9: a close request sets no handover deadline.
    let (renewed, _) = ok(
        &raw(closing),
        from(seller, method::STREAM_HANDOVER, other, 5_000),
    );
    assert_eq!(deal(&renewed).last_activity, 5_000);
    st.done = true;
    assert_eq!(
        refused(
            &raw(st),
            from(seller, method::STREAM_HANDOVER, Vec::new(), NOW)
        ),
        1006
    );
}

#[test]
fn the_first_handover_is_accepted_in_a_closing_deal_until_actual_end() {
    let mut st = deal(&open());
    st.handover_sent = false;
    st.ends_at = 1_010;
    let s = raw(st.clone());
    let seller = common::avm(k1::wallet(&shared(), &[SELLER; 32]));
    let body = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 130],
        &miner(),
    );
    for at_ in [NOW, 1_005, 1_010] {
        let (sent, out) = ok(&s, from(seller, method::STREAM_HANDOVER, body.clone(), at_));
        let d = deal(&sent);
        assert!(d.handover_sent);
        assert_eq!(d.ends_at, 1_010, "the handover does not change the closing");
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(
            out.outbound_intents[0].extra[0].amount,
            terms().handover_backing - PAYOUT_FEE
        );
        assert_eq!(out.event_intents[0].event_name, "tee.stream.handover");
        let (again, out) = ok(
            &sent,
            from(seller, method::STREAM_HANDOVER, body.clone(), at_),
        );
        assert_eq!(again, sent, "a later handover changes no state");
        assert!(out.outbound_intents.is_empty());
    }
    assert_eq!(
        refused(
            &s,
            from(at(STRANGER), method::STREAM_HANDOVER, body.clone(), 1_011)
        ),
        status::UNAUTHORIZED
    );
    let forged = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 130],
        &SigningKey::from_bytes(&[1; 32]),
    );
    assert_eq!(
        refused(
            &s,
            from(seller, method::STREAM_HANDOVER, forged.clone(), 1_010)
        ),
        status::BAD_HANDOVER
    );
    // S9 checks `closed` before the signature.
    assert_eq!(
        refused(&s, from(seller, method::STREAM_HANDOVER, forged, 1_011)),
        status::BAD_HANDOVER
    );
    // A first handover after the request is valid while not done.
    let (renewed, _) = ok(
        &s,
        from(seller, method::STREAM_HANDOVER, body.clone(), 1_011),
    );
    assert_eq!(deal(&renewed).last_activity, 1_011);
    st.done = true;
    assert_eq!(
        refused(&raw(st), from(seller, method::STREAM_HANDOVER, body, NOW)),
        1006
    );
}

#[test]
fn missed_handover_blocks_requests_and_refunds_original_money_at_the_final_close() {
    let mut st = deal(&open());
    st.handover_sent = false;
    st.ends_at = 1_010;
    let s = raw(st.clone());
    let seller = common::avm(k1::wallet(&shared(), &[SELLER; 32]));
    assert_eq!(
        refused(
            &s,
            from(
                seller,
                method::STREAM_INVOICE,
                invoice(1, cert(1, 1, 10, 0, 10)),
                NOW
            )
        ),
        1006
    );
    assert_eq!(
        refused(
            &s,
            from(
                common::avm(k1::wallet(&shared(), &[BUYER; 32])),
                method::STREAM_REFUSAL,
                refusal(1, cert(1, 4, 0, 0, 0)),
                NOW
            )
        ),
        1006
    );
    let mut fund = from(common::avm(book()), method::STREAM_FUND, fund_body(), NOW);
    fund.value = vec![(2, 1_000_000)];
    assert_eq!(bounced(&s, fund), 1_000_000);
    assert_eq!(
        refused(
            &s,
            from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1200)
        ),
        status::NOT_EXPIRED
    );
    let (ended, out) = ok(
        &s,
        from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1201),
    );
    assert!(deal(&ended).done);
    let refund = out
        .outbound_intents
        .iter()
        .find(|o| {
            o.destination == common::avm(k1::wallet(&shared(), &[BUYER; 32]))
                && o.method_id == method::RECEIVE
        })
        .unwrap();
    assert_eq!(refund.extra[0].amount, st.terms.deal_money);
    assert_eq!(
        refused(&ended, {
            let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1202);
            c.balance = vec![(2, 0)];
            c
        }),
        1006
    );
}

#[test]
fn a_zero_paid_invoice_still_notifies_the_book_without_attached_commission() {
    let mut c = from(
        common::avm(k1::wallet(&shared(), &[SELLER; 32])),
        method::STREAM_INVOICE,
        invoice(1, cert(1, 1, 10, 0, 10)),
        NOW,
    );
    let keep = economics::invoice_keep();
    c.balance = vec![(2, keep + ROUTE)];
    let (s, out) = ok(&open(), c);
    assert_eq!(out.outbound_intents.len(), 1);
    let notice = &out.outbound_intents[0];
    let report = ClosedArgs::from_body(&notice.body).unwrap();
    assert_eq!(
        notice.fuel_fee_shells,
        economics::book_report_fuel(&report.rates, &report.list)
    );
    assert_eq!(
        (notice.destination, notice.method_id),
        (common::avm(book()), method::MARKET_CLOSED)
    );
    assert!(notice.extra.is_empty());
    assert_eq!((deal(&s).epoch.paid_n, deal(&s).epoch.amount), (1, 0));
    assert_eq!(ClosedArgs::from_body(&notice.body).unwrap().amount, 0);
}

fn seller_at() -> AccountAddress {
    common::avm(k1::wallet(&shared(), &[SELLER; 32]))
}

fn buyer_at() -> AccountAddress {
    common::avm(k1::wallet(&shared(), &[BUYER; 32]))
}

fn pay(s: &[u8], n: u64, tokens: (u32, u32, u32), time: u32) -> (Vec<u8>, MessageOutput) {
    ok(
        s,
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(n, cert(n, 1, tokens.0, tokens.1, tokens.2)),
            time,
        ),
    )
}

fn refuse(s: &[u8], n: u64, time: u32) -> (Vec<u8>, MessageOutput) {
    ok(
        s,
        from(
            buyer_at(),
            method::STREAM_REFUSAL,
            refusal(n, cert(n, cert_status::REFUSED, 0, 0, 0)),
            time,
        ),
    )
}

fn fund(s: &[u8], time: u32) -> (Vec<u8>, MessageOutput) {
    let mut c = from(
        common::avm(book()),
        method::STREAM_FUND,
        FundArgs {
            payer: terms().buyer_wallet,
        }
        .to_body(),
        time,
    );
    c.value = vec![(2, 1)];
    ok(s, c)
}

fn reports(out: &MessageOutput) -> Vec<PaidArgs> {
    assert!(!out
        .outbound_intents
        .iter()
        .any(|o| o.method_id == method::BOOSTS_PAID));
    out.outbound_intents
        .iter()
        .filter(|o| o.method_id == method::WALLET_PAID)
        .map(|o| {
            // The stream pays only its own cross-DApp route; its paid body
            // carries no SHELL.
            assert_eq!(o.destination, seller_at());
            assert_eq!(o.fuel_fee_shells, common::FUEL);
            assert!(o.extra.is_empty());
            #[cfg(feature = "provider-eligibility-prototype")]
            {
                use tee_market_api::provider_minutes::PaidPacket;
                match PaidPacket::<PaidArgs>::from_body(&o.body).unwrap() {
                    PaidPacket::Legacy(report) => report,
                    PaidPacket::Minutes(packet) => packet.report,
                }
            }
            #[cfg(not(feature = "provider-eligibility-prototype"))]
            PaidArgs::from_body(&o.body).unwrap()
        })
        .collect()
}

fn totals_of(
    payments: &[(u32, u32, u32)],
    refused_n: u32,
    epoch: u32,
) -> tee_market_api::EpochTotals {
    let mut t = tee_market_api::EpochTotals {
        epoch,
        refused_n,
        ..Default::default()
    };
    for &(i, c, o) in payments {
        let amount = fixture_amount(&PRICES, i.into(), c.into(), o.into()).unwrap();
        t.input += u64::from(i);
        t.cached += u64::from(c);
        t.output += u64::from(o);
        t.amount += amount;
        t.commission += economics::commission(amount);
        t.paid_n += 1;
    }
    t
}

const EPOCH: u32 = tee_market_api::MINING_EPOCH_S as u32;

#[test]
fn payments_of_one_epoch_make_one_report_on_the_first_call_of_a_later_epoch() {
    assert_eq!(EPOCH, 300);
    let e = tee_market_api::mining_epoch(NOW.into());
    let next = (e + 1) * EPOCH;
    let paid = [(600, 200, 90), (10, 0, 10), (4_000, 4_000, 7)];
    let mut s = open();
    for (k, t) in paid.iter().enumerate() {
        let (st, out) = pay(&s, k as u64 + 1, *t, NOW + k as u32);
        assert!(reports(&out).is_empty());
        s = st;
    }
    let (st, out) = refuse(&s, 4, next - 1);
    assert!(reports(&out).is_empty());
    s = st;
    assert_eq!(deal(&s).epoch, totals_of(&paid, 1, e));
    let (st, out) = fund(&s, next);
    let r = reports(&out);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].model_hash, MODEL);
    assert_eq!(r[0].totals, totals_of(&paid, 1, e));
    assert_eq!(
        deal(&st).epoch,
        tee_market_api::EpochTotals {
            epoch: e + 1,
            ..Default::default()
        }
    );
    let (_, out) = fund(&st, next + 1);
    assert!(reports(&out).is_empty());
}

#[test]
fn an_epoch_without_a_paid_request_is_not_reported() {
    let e = tee_market_api::mining_epoch(NOW.into());
    let (s, _) = refuse(&open(), 1, NOW);
    assert_eq!(deal(&s).epoch.refused_n, 1);
    let (s, out) = fund(&s, (e + 2) * EPOCH);
    assert!(reports(&out).is_empty());
    assert_eq!(
        deal(&s).epoch,
        tee_market_api::EpochTotals {
            epoch: e + 2,
            ..Default::default()
        }
    );
}

#[test]
fn invoice_refusal_and_close_each_report_the_previous_epoch_first() {
    let e = tee_market_api::mining_epoch(NOW.into());
    let first = (600, 200, 90);
    let (s, _) = pay(&open(), 1, first, NOW);
    let later = (e + 1) * EPOCH + 5;

    let (st, out) = pay(&s, 2, (10, 0, 10), later);
    assert_eq!(out.outbound_intents[0].method_id, method::WALLET_PAID);
    assert_eq!(reports(&out)[0].totals, totals_of(&[first], 0, e));
    assert_eq!(deal(&st).epoch, totals_of(&[(10, 0, 10)], 0, e + 1));

    let (st, out) = refuse(&s, 2, later);
    assert_eq!(reports(&out)[0].totals, totals_of(&[first], 0, e));
    assert_eq!(deal(&st).epoch, totals_of(&[], 1, e + 1));

    let (st, out) = ok(&s, from(buyer_at(), method::STREAM_CLOSE, vec![], later));
    assert_ne!(deal(&st).ends_at, 0);
    assert_eq!(reports(&out)[0].totals, totals_of(&[first], 0, e));

    let (_, out) = fund(&s, later);
    assert_eq!(reports(&out).len(), 1);
}

#[test]
fn the_end_of_a_deal_reports_the_current_epoch_at_once() {
    let (s, _) = ok(&open(), from(buyer_at(), method::STREAM_CLOSE, vec![], NOW));
    let ends = deal(&s).ends_at;
    let ends32 = u32::try_from(ends).unwrap();
    assert_ne!(ends % u64::from(EPOCH), u64::from(EPOCH) - 1);
    let (s, out) = pay(&s, 1, (600, 200, 90), ends32);
    assert!(reports(&out).is_empty());
    let (st, out) = ok(
        &s,
        from(
            seller_at(),
            method::STREAM_INVOICE,
            stream_invoice(vec![], true),
            ends32 + 1,
        ),
    );
    let d = deal(&st);
    assert!(d.done);
    let r = reports(&out);
    assert_eq!(r.len(), 1);
    assert_eq!(
        r[0].totals,
        totals_of(&[(600, 200, 90)], 0, tee_market_api::mining_epoch(ends))
    );
    assert_eq!(d.epoch.paid_n, 0);
    assert_eq!(
        refused(
            &st,
            from(at(STRANGER), method::STREAM_CLOSE, vec![], ends32 + EPOCH)
        ),
        1006
    );
}

#[test]
fn a_refused_call_of_a_later_epoch_keeps_the_totals() {
    let (s, _) = pay(&open(), 1, (600, 200, 90), NOW);
    let later = (tee_market_api::mining_epoch(NOW.into()) + 1) * EPOCH;
    assert_eq!(
        refused(
            &s,
            from(at(STRANGER), method::STREAM_FUND, fund_body(), later)
        ),
        1001
    );
    assert_eq!(deal(&s).epoch.paid_n, 1);
}

#[test]
fn stream_resource_vectors_for_the_bounded_state() {
    let Some(path) = std::env::var_os("MARKET_STREAM_VECTORS") else {
        return;
    };
    std::fs::write(&path, []).unwrap();
    let hex = |bytes: &[u8]| -> String {
        use std::fmt::Write;
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            write!(&mut s, "{b:02x}").unwrap();
        }
        s
    };
    let save = |name: &str, state: &[u8], c: Call| {
        let c = funded_example(state, c);
        let Caller::Internal(from) = c.from else {
            panic!("internal vector")
        };
        let initialize = c.body.starts_with(b"ACDP");
        let entrypoint = if initialize {
            "init"
        } else {
            "process_message"
        };
        let mut msg = vec![0; 176];
        msg[1] = if initialize { 1 << 1 } else { 0 };
        msg[4..8].copy_from_slice(&(c.body.len() as u32).to_le_bytes());
        msg[8..16].copy_from_slice(&c.method.to_le_bytes());
        msg[16..32].copy_from_slice(&c.fuel.to_le_bytes());
        msg[32..40].copy_from_slice(&1u64.to_le_bytes());
        msg[40..44].copy_from_slice(&c.time.to_le_bytes());
        msg[48..80].copy_from_slice(&from.dapp_id);
        msg[80..112].copy_from_slice(&from.account_id);
        msg[112..144].copy_from_slice(&c.to.dapp_id);
        msg[144..176].copy_from_slice(&c.to.account_id);
        msg.extend_from_slice(&c.body);
        let mut raw = b"ACMI".to_vec();
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&c.time.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&[0; 32]);
        raw.extend_from_slice(&[0; 8]);
        raw.extend_from_slice(&from.dapp_id);
        raw.extend_from_slice(&from.account_id);
        raw.extend_from_slice(&[0; 32]);
        raw.extend_from_slice(&c.to.dapp_id);
        raw.extend_from_slice(&c.to.account_id);
        raw.extend_from_slice(&[8; 32]);
        raw.push(0); // FullReplace for the fixed-size stream state.
        raw.extend_from_slice(&[0; 7]);
        raw.extend_from_slice(&(c.balance.len() as u16).to_le_bytes());
        for (id, amount) in &c.balance {
            raw.extend_from_slice(&id.to_le_bytes());
            raw.extend_from_slice(&amount.to_le_bytes());
        }
        raw.extend_from_slice(&(state.len() as u32).to_le_bytes());
        raw.extend_from_slice(state);
        // Internal message extras precede the body; its header already carries the count.
        msg[2..4].copy_from_slice(&(c.value.len() as u16).to_le_bytes());
        let mut encoded_msg = msg[..176].to_vec();
        for (id, amount) in &c.value {
            encoded_msg.extend_from_slice(&id.to_le_bytes());
            encoded_msg.extend_from_slice(&amount.to_le_bytes());
        }
        encoded_msg.extend_from_slice(&msg[176..]);
        raw.extend_from_slice(&(encoded_msg.len() as u32).to_le_bytes());
        raw.extend_from_slice(&encoded_msg);
        raw.extend_from_slice(&0u32.to_le_bytes());
        let input = decode_message_input(&raw).unwrap();
        let output = if initialize {
            Stream::init(input)
        } else {
            Stream::process_message(input)
        };
        let status = output.status_code;
        let output = encode_message_output(&output).unwrap();
        let record = format!("{{\"name\":\"{name}\",\"entrypoint\":\"{entrypoint}\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}\n", hex(&raw), hex(&output));
        use std::io::Write;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(record.as_bytes())
            .unwrap();
        println!(
            "resource {name}: state={} output={} status={status}",
            state.len(),
            output.len()
        );
    };
    let deadline = 1_010;
    save(
        "init-live-deadline",
        &[],
        stream_deploy_call(deadline, BALANCE),
    );
    save(
        "init-recovered",
        &[],
        stream_deploy_call(deadline + 1, BALANCE),
    );
    save(
        "init-recovered-reserve-only",
        &[],
        stream_deploy_call(deadline + 1, PAYOUT_FEE),
    );
    save(
        "init-recovered-underfunded",
        &[],
        stream_deploy_call(deadline + 1, PAYOUT_FEE - 1),
    );
    let mut foreign = stream_deploy_call(deadline + 1, BALANCE);
    foreign.value.push((7, 1));
    save("init-recovered-foreign", &[], foreign);
    let terminal = testing::state(&testing::init::<Stream>(stream_deploy_call(
        deadline + 1,
        BALANCE,
    )));
    save(
        "init-recovered-replay",
        &terminal,
        stream_deploy_call(deadline + 2, BALANCE),
    );
    let state = open();
    let seller = common::avm(k1::wallet(&shared(), &[SELLER; 32]));
    let buyer = common::avm(k1::wallet(&shared(), &[BUYER; 32]));
    save(
        "invoice-paid",
        &state,
        from(
            seller,
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 4096, 0, 4096)),
            NOW,
        ),
    );
    // Settle out of order through authenticated calls, leaving the low hole.
    // Higher certificates exercise the retained bitmap's bit and full shifts.
    let mut dense = state.clone();
    for n in 2..WINDOW {
        let out = call(
            &dense,
            from(
                buyer,
                method::STREAM_REFUSAL,
                refusal(n, cert(n, 4, 0, 0, 0)),
                NOW,
            ),
        );
        assert_eq!(out.status_code, 0);
        dense = testing::state(&out);
    }
    assert_eq!(deal(&dense).low, 1);
    assert_eq!(deal(&dense).closed_numbers().len(), (WINDOW - 2) as usize);
    save(
        "invoice-dense-window-bit-shift",
        &dense,
        from(
            seller,
            method::STREAM_INVOICE,
            invoice(WINDOW + 7, cert(WINDOW + 7, 1, 4096, 0, 4096)),
            NOW,
        ),
    );
    let out = call(
        &dense,
        from(
            buyer,
            method::STREAM_REFUSAL,
            refusal(WINDOW, cert(WINDOW, 4, 0, 0, 0)),
            NOW,
        ),
    );
    assert_eq!(out.status_code, 0);
    dense = testing::state(&out);
    assert_eq!(deal(&dense).closed_numbers().len(), (WINDOW - 1) as usize);
    save(
        "refusal-dense-window-full-shift",
        &dense,
        from(
            buyer,
            method::STREAM_REFUSAL,
            refusal(2 * WINDOW, cert(2 * WINDOW, 4, 0, 0, 0)),
            NOW,
        ),
    );
    let mut zero = from(
        seller,
        method::STREAM_INVOICE,
        invoice(1, cert(1, 1, 10, 0, 10)),
        NOW,
    );
    zero.balance = vec![(2, economics::invoice_keep() + ROUTE)];
    save("invoice-zero-paid", &state, zero);
    save(
        "refusal",
        &state,
        from(
            buyer,
            method::STREAM_REFUSAL,
            refusal(1, cert(1, 4, 0, 0, 0)),
            NOW,
        ),
    );
    let mut fund = from(common::avm(book()), method::STREAM_FUND, fund_body(), NOW);
    fund.value = vec![(2, 50_000_000)];
    fund.balance = vec![(2, BALANCE + 50_000_000)];
    save("fund", &state, fund);
    save(
        "close-start",
        &state,
        from(buyer, method::STREAM_CLOSE, vec![], NOW),
    );
    let mut st = deal(&state);
    st.ends_at = NOW.into();
    save(
        "close-refund",
        &raw(st),
        from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1201),
    );
    let mut st = deal(&state);
    st.handover_sent = false;
    let unhanded = raw(st);
    save(
        "handover-max-ciphertext",
        &unhanded,
        from(
            seller,
            method::STREAM_HANDOVER,
            handover_body(
                a(STREAM),
                b"tee-market/v1/handover\0",
                &[7; 32],
                &[8; 299],
                &miner(),
            ),
            NOW,
        ),
    );
    save(
        "handover-repeat",
        &state,
        from(
            seller,
            method::STREAM_HANDOVER,
            handover_body(
                a(STREAM),
                b"tee-market/v1/handover\0",
                &[9; 32],
                &[10; 130],
                &miner(),
            ),
            5_000,
        ),
    );
    let mut closing = deal(&unhanded);
    closing.ends_at = 1010;
    let closing = raw(closing);
    save(
        "no-handover-close-seller-refund",
        &closing,
        from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1201),
    );
    let mut dust = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1201);
    dust.balance = vec![(2, terms().deal_money + PAYOUT_FEE + 17)];
    save("no-handover-close-book-dust", &closing, dust);
    let mut three = deal(&state);
    three.terms.seller.rates = rates(&[272_000, 400_000, 1_050_000]);
    three.terms.seller.provider =
        [b"https://a.example/".as_slice(), &vec![b'a'; 255 - 18]].concat();
    let three = raw(three);
    for (n, input) in [(1, 272_000), (2, 272_001), (3, 400_001)] {
        save(
            &format!("v4-invoice-row-{n}"),
            &three,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(
                    n,
                    cert_tiers(
                        n,
                        input,
                        4000,
                        3000,
                        4000,
                        800,
                        &deal(&three).terms.seller.rates,
                    ),
                ),
                NOW,
            ),
        );
    }
    let mut bad = cert_v4(1, 100, 10, 20, 30, 10);
    bad.0[116] ^= 1;
    save(
        "v4-tampered-write",
        &three,
        from(seller_at(), method::STREAM_INVOICE, invoice(1, bad), NOW),
    );
    let mut covered = deal(&covered_open());
    covered.terms.seller.rates = deal(&three).terms.seller.rates;
    covered.terms.seller.provider = deal(&three).terms.seller.provider;
    let mut max_protected = terms().protected;
    if max_protected.is_none() {
        max_protected = Some(tee_market_api::Protected {
            tee_profile_sha256: [0x61; 32],
            offer_evidence_sha256: [0x62; 32],
        });
    }
    covered.terms.protected = max_protected;
    let covered = raw(covered);
    for count in [1, 17, 64, 256, 512, 1024] {
        for declined in [false, true] {
            let rows = batch_rows(count, 1, declined)
                .into_iter()
                .map(|mut row| {
                    // The covered fixture has three lengths per key; these requests
                    // use the first tier for each kind.
                    for usage in &mut row.usage {
                        usage.line *= 3;
                    }
                    row
                })
                .collect();
            let args = signed_list(rows);
            let mut s = deal(&covered);
            s.epoch.amount = 42;
            s.epoch.paid_n = 1;
            let c = from(
                seller_at(),
                method::STREAM_INVOICE,
                args.to_body(),
                (s.epoch.epoch + 1) * 300,
            );
            save(
                &format!(
                    "batch-{}-{count}",
                    if declined { "refused" } else { "paid" }
                ),
                &raw(s),
                c,
            );
        }
    }

    save(
        "v4-covered-protected-max-invoice",
        &covered,
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(
                1,
                cert_tiers(
                    1,
                    400001,
                    4000,
                    3000,
                    4000,
                    800,
                    &deal(&covered).terms.seller.rates,
                ),
            ),
            NOW,
        ),
    );
    let mut film = deal(&open());
    film.terms.flags = 2;
    film.terms.seller.rates = film_rates();
    let film = raw(film);
    for (rows, used) in [(1024, 7), (529, 17), (530, 17)] {
        save(
            &format!("v5-film-{rows}-{used}"),
            &film,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                signed_list(film_rows(rows, used)).to_body(),
                NOW,
            ),
        );
    }
    for lines in [2000, 2513, 2514] {
        let mut s = deal(&open());
        s.terms.flags = 2;
        s.terms.seller.rates = long_film_rates(lines);
        save(
            &format!("v5-long-film-{lines}-1024-1"),
            &raw(s),
            from(
                seller_at(),
                method::STREAM_INVOICE,
                signed_list(film_rows(1024, 1)).to_body(),
                NOW,
            ),
        );
    }
    for kind in [20, 21] {
        let state = input_length_state(kind);
        for (name, rows) in [
            (
                "valid",
                vec![length_row(1, 0, 1000), length_row(2, 1, 1501)],
            ),
            ("wrong-tier", vec![length_row(1, 0, 1501)]),
        ] {
            save(
                &format!("v5-input-length-{kind}-{name}"),
                &state,
                from(
                    seller_at(),
                    method::STREAM_INVOICE,
                    signed_list(rows).to_body(),
                    NOW,
                ),
            );
        }
    }
    let state = mixed_length_state();
    for (name, input_line) in [("valid", 2), ("wrong-tier", 3)] {
        save(
            &format!("v5-result-length-{name}"),
            &state,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                signed_list(vec![mixed_length_row(input_line)]).to_body(),
                NOW,
            ),
        );
    }
    let mut init_terms = deal(&three).terms;
    init_terms.protected = terms().protected;
    save(
        "v4-init-max-rates-endpoint",
        &[],
        stream_deploy_call_with_terms(NOW, BALANCE, &init_terms, 1),
    );
}

#[test]
fn foreign_value_is_rejected_before_handover_settlement_or_epoch_roll() {
    let mut unhanded = deal(&open());
    unhanded.handover_sent = false;
    let handover = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 16],
        &miner(),
    );
    let (paid, _) = pay(&open(), 1, (10, 0, 10), NOW);
    let later = (tee_market_api::mining_epoch(NOW.into()) + 1) * EPOCH;
    let cases = [
        (
            raw(unhanded),
            from(seller_at(), method::STREAM_HANDOVER, handover, NOW),
        ),
        (
            paid.clone(),
            from(common::avm(book()), method::STREAM_FUND, fund_body(), later),
        ),
        (paid, from(buyer_at(), method::STREAM_CLOSE, vec![], later)),
    ];
    for (state, clean) in cases {
        assert_eq!(call(&state, clean.clone()).status_code, 0);
        for value in [vec![(7, 1)], vec![(2, 0), (7, 1)], vec![(2, 1), (7, 0)]] {
            let mut c = clean.clone();
            c.value = value;
            assert_eq!(refused(&state, c), status::MALFORMED);
        }
        // Historical balance currencies do not describe this message's attached value.
        let mut c = clean;
        c.balance.push((7, 1));
        assert_eq!(call(&state, c).status_code, 0);
    }
}

#[test]
fn stream_init_rejects_foreign_value_for_live_and_publication_roles() {
    let live = stream_deploy_call(NOW, BALANCE);
    let mut publication = live.clone();
    publication.from = Caller::External([1; 32]);
    publication.body = envelope(
        testing::stream_code().package_id,
        book().account_id(),
        b"p",
        &[tee_market_api::ROLE_PUBLICATION],
    );
    for clean in [live, publication] {
        assert_eq!(testing::init::<Stream>(clean.clone()).status_code, 0);
        for value in [vec![(7, 1)], vec![(2, 1), (7, 0)]] {
            let mut c = clean.clone();
            c.value = value;
            let out = testing::init::<Stream>(c);
            assert_eq!(out.status_code, status::MALFORMED);
            assert!(
                out.state_update.is_none()
                    && out.outbound_intents.is_empty()
                    && out.event_intents.is_empty()
            );
        }
    }
}

#[test]
fn invoice_foreign_value_cannot_commit_or_flush_a_paid_epoch() {
    reject_foreign_settlement(method::STREAM_INVOICE);
}

#[test]
fn refusal_foreign_value_cannot_commit_or_flush_a_paid_epoch() {
    reject_foreign_settlement(method::STREAM_REFUSAL);
}

fn reject_foreign_settlement(method: u64) {
    let (state, _) = pay(&open(), 1, (10, 0, 10), NOW);
    let later = (tee_market_api::mining_epoch(NOW.into()) + 1) * EPOCH;
    let body = if method == method::STREAM_INVOICE {
        invoice(2, cert(2, 1, 10, 0, 10))
    } else {
        refusal(2, cert(2, cert_status::REFUSED, 0, 0, 0))
    };
    let who = if method == method::STREAM_INVOICE {
        seller_at()
    } else {
        buyer_at()
    };
    let clean = from(who, method, body, later);
    assert_eq!(call(&state, clean.clone()).status_code, 0);
    for value in [vec![(7, 1)], vec![(2, 0), (7, 1)], vec![(2, 1), (7, 0)]] {
        let mut c = clean.clone();
        c.value = value;
        assert_eq!(refused(&state, c), status::MALFORMED);
    }
    let mut c = clean;
    c.balance.push((7, 1));
    assert_eq!(call(&state, c).status_code, 0);
}

#[test]
fn a_close_at_exact_notice_reserve_reaches_both_wallets() {
    let (closing, _) = ok(&open(), from(buyer_at(), method::STREAM_CLOSE, vec![], NOW));
    let ends = deal(&closing).last_activity + 1200;
    let mut c = from(
        at(STRANGER),
        method::STREAM_CLOSE,
        vec![],
        u32::try_from(ends + 1).unwrap(),
    );
    c.balance = vec![(2, NOTICE_ROUTES)];
    let out = call(&closing, c);
    assert!(deal(&testing::state(&out)).done);
    let notices: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|o| o.method_id == method::WALLET_DEAL_ENDED)
        .collect();
    assert_eq!(notices.len(), 2);
    for (notice, role, wallet) in [
        (notices[0], tee_market_api::DEAL_BUYER, buyer_at()),
        (notices[1], tee_market_api::DEAL_SELLER, seller_at()),
    ] {
        assert_eq!(notice.destination, wallet);
        assert_eq!(notice.fuel_fee_shells, common::FUEL);
        assert!(notice.extra.is_empty());
        let args: tee_market_api::DealEndedArgs = DealEndedArgs::from_body(&notice.body).unwrap();
        assert_eq!(args.role, role);
        assert!(args.opened);
    }
    assert_eq!(
        out.outbound_intents
            .iter()
            .filter(|o| o.method_id == method::MARKET_ENDED)
            .count(),
        1
    );
    assert_eq!(sent_shell(&out) + END_ROUTE, NOTICE_ROUTES);
}

#[test]
fn anyone_may_top_up_a_drained_stream_so_its_final_close_reaches_both_wallets() {
    let (closing, _) = ok(&open(), from(buyer_at(), method::STREAM_CLOSE, vec![], NOW));
    // Long after ends_at the rent has eaten the reserve; a top-up covers
    // the mandatory terminal notices before the deal can close.
    let late = u32::try_from(deal(&closing).ends_at + 30 * 86_400).unwrap();
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![], late);
    c.balance = vec![(2, 5)];
    let poor = call(&closing, c);
    assert_eq!(poor.status_code, status::NOT_COVERED);
    assert!(poor.state_update.is_none());
    assert!(poor
        .outbound_intents
        .iter()
        .all(|o| o.method_id != method::WALLET_DEAL_ENDED));
    // A receive after the deadline only adds SHELL; the authorized close
    // then completes the deal with the newly available funds (S5).
    let mut c = from(
        at(STRANGER),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        late,
    );
    c.value = vec![(2, NOTICE_ROUTES)];
    c.balance = vec![(2, NOTICE_ROUTES + 5)];
    let (topped, out) = ok(&closing, c.clone());
    assert!(!deal(&topped).done);
    assert!(out
        .event_intents
        .iter()
        .any(|e| e.event_name == event::STREAM_TOPPED_UP));
    let mut close = from(at(STRANGER), method::STREAM_CLOSE, vec![], late);
    close.balance = vec![(2, NOTICE_ROUTES + 5)];
    let (ended, out) = ok(&topped, close);
    assert!(deal(&ended).done);
    let ends: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|o| o.method_id == method::WALLET_DEAL_ENDED)
        .map(|o| o.destination)
        .collect();
    assert_eq!(
        ends,
        [buyer_at(), common::avm(deal(&closing).terms.seller.wallet)]
    );
    assert_eq!(done_close(&ended, BALANCE).status_code, status::CLOSED);
    c.value = vec![(7, 1)];
    assert_eq!(refused(&closing, c), status::MALFORMED);
}

#[test]
fn an_explicit_rent_top_up_keeps_a_long_idle_stream_closable() {
    let t = terms();
    let worst = fixture_amount(&PRICES, 4096, 0, 4096).unwrap();
    // The buyer ordered the minimum; the handover released the seller's backing.
    let deposit = t.seller.rates.reserve(None).unwrap();
    let start = economics::checked_min_manual_order_money_for_rates(
        &t.seller.rates,
        deposit,
        t.commission_bp,
        ROUTE,
    )
    .unwrap()
        - tee_market_api::CALLBACK_FEE
        + PAYOUT_FEE;
    let mut c = from(
        seller_at(),
        method::STREAM_INVOICE,
        invoice(1, cert(1, 1, 4_096, 0, 4_096)),
        NOW,
    );
    c.balance = vec![(2, start)];
    let (s, out) = ok(&open(), c);
    let paid = out.outbound_intents[0].extra[0].amount;
    assert_eq!(paid, worst, "a worst-case request is still paid in full");
    let left = start - sent_shell(&out) - ROUTE;
    assert!(
        left >= economics::invoice_keep(),
        "the invoice leaves the reserve"
    );
    // Extra storage beyond the fixed initial reserve is paid explicitly, rather
    // than included in every order. The top-up changes no deal accounting.
    let rent = |seconds: u64| economics::stream_rent_bytes(&t.seller.rates) * u128::from(seconds);
    let extra_idle_s = 7 * 86_400;
    let top_up = rent(extra_idle_s);
    let mut c = from(
        at(STRANGER),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        NOW,
    );
    c.value = vec![(2, top_up)];
    c.balance = vec![(2, left + top_up)];
    let (topped, out) = ok(&s, c);
    assert_eq!(deal(&topped), deal(&s));
    assert!(out.outbound_intents.is_empty());
    assert_eq!(out.event_intents[0].event_name, event::STREAM_TOPPED_UP);
    let s = topped;
    let left = left + top_up;
    let late = u64::from(NOW + 1201) + extra_idle_s;
    let mut c = from(
        at(STRANGER),
        method::STREAM_CLOSE,
        vec![],
        u32::try_from(late).unwrap(),
    );
    c.balance = vec![(2, left - rent(late - u64::from(NOW)))];
    let (ended, out) = ok(&s, c);
    assert!(deal(&ended).done);
    let delivered = reports(&out);
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].totals.amount, paid);
    assert_eq!(
        out.outbound_intents
            .iter()
            .filter(|o| o.method_id == method::WALLET_DEAL_ENDED)
            .count(),
        2
    );
}

#[test]
fn every_delivery_of_a_long_deal_is_moneyless() {
    // Even repeated delivery carries no Boosts money. Each report costs the
    // stream only its own route; reports() checks the empty value list.
    let e = tee_market_api::mining_epoch(NOW.into());
    let mut s = open();
    let mut routes = 0u128;
    let epochs = 288; // a day of five-minute epochs
    for k in 0..epochs {
        let time = (e + k) * EPOCH + 7;
        let (st, out) = pay(&s, u64::from(k) + 1, (100, 0, 10), time);
        let r = reports(&out);
        assert_eq!(r.len(), usize::from(k > 0), "epoch {k}");
        if k > 0 {
            assert_eq!(r[0].totals.epoch, e + k - 1);
            assert_eq!(r[0].model_hash, MODEL);
            routes += tee_market_api::WORK_DELIVERY_COST;
        }
        s = st;
    }
    assert_eq!(routes, ROUTE * u128::from(epochs - 1));
}

#[test]
fn the_offer_fee_is_exactly_the_handover_fee_and_request_work_fee_is_one_route() {
    let mut t = terms();
    let network = economics::deal_network_fee_for_rates(&t.seller.rates);
    let seller_fee = economics::deal_network_fee_for_rates(&t.seller.rates);
    assert_eq!(seller_fee, network);
    let money = 200 * tee_market_api::FEE_UNIT;
    let worst = t.seller.rates.reserve(None).unwrap();
    assert!(
        money
            >= economics::checked_min_manual_order_money_for_rates(
                &t.seller.rates,
                worst,
                t.commission_bp,
                ROUTE
            )
            .unwrap()
    );
    // Book freezes the funded slot backing in the terms and pays the deploy
    // callback before sending the buyer's money and that backing to Stream.
    t.deal_money = money;
    t.handover_backing = seller_fee;
    let balance = money - tee_market_api::CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE
        + t.handover_backing;
    let funded = money - tee_market_api::CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE;
    let out = testing::init::<Stream>(stream_deploy_call_with_terms(NOW, balance, &t, 1));
    assert_eq!(out.status_code, 0);
    let state = testing::state(&out);
    assert_eq!(deal(&state).funded, funded);
    assert_eq!(
        testing::field(&out.event_intents[0], "amount"),
        Some(funded)
    );
    let handover = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 16],
        &miner(),
    );
    let mut c = from(seller_at(), method::STREAM_HANDOVER, handover, NOW + 1);
    c.balance = vec![(2, balance)];
    let (_, out) = ok(&state, c);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        t.handover_backing - PAYOUT_FEE
    );
    assert_eq!(
        balance - out.outbound_intents[0].extra[0].amount,
        funded + PAYOUT_FEE
    );
    assert_eq!(sent_shell(&out), seller_fee);
    assert_eq!(balance - sent_shell(&out), funded);
    assert_eq!(economics::request_network_fee(), PAYOUT_FEE);
}

#[test]
fn a_late_delivery_is_moneyless_and_skipped_when_its_route_is_not_covered() {
    let e = tee_market_api::mining_epoch(NOW.into());
    let start = u64::from(e) * 300;
    let (s, _) = pay(&open(), 1, (100, 0, 10), NOW);
    let delivered = |time: u64, balance: u128| {
        let mut c = from(
            common::avm(book()),
            method::STREAM_FUND,
            FundArgs {
                payer: terms().buyer_wallet,
            }
            .to_body(),
            u32::try_from(time).unwrap(),
        );
        c.value = vec![(2, 1 + tee_market_api::STREAM_FUND_RETURN_FUNDING)];
        c.balance = vec![(2, balance)];
        let out = testing::call::<Stream>(&s, c);
        assert_eq!(out.status_code, 0);
        out.outbound_intents
            .iter()
            .find(|o| o.method_id == method::WALLET_PAID)
            .map(|o| {
                assert!(o.extra.is_empty());
                o.fuel_fee_shells
            })
    };
    let route = common::FUEL + common::DELIVERY_FEE;
    for late in [300, 3_600, 3_601, 3 * 86_400] {
        assert_eq!(delivered(start + late, BALANCE), Some(FUEL), "{late}");
    }
    assert_eq!(delivered(start + 3 * 86_400, route), Some(FUEL));
    assert_eq!(delivered(start + 3 * 86_400, route - 1), None);
}

#[test]
fn the_final_close_delivers_the_last_epochs_work_through_the_seller_wallet() {
    // Owner decision 23.11: the final close still sends the last epoch's
    // paid work, to the seller's wallet, before the terminal notifications.
    let e = tee_market_api::mining_epoch(NOW.into());
    let (s, _) = pay(&open(), 1, (600, 200, 90), NOW);
    let (s, out) = ok(&s, from(buyer_at(), method::STREAM_CLOSE, vec![], NOW + 1));
    assert!(reports(&out).is_empty(), "same epoch: nothing yet");
    let ends = deal(&s).ends_at;
    let late = u32::try_from(ends + 4 * 86_400).unwrap();
    let (done, out) = ok(&s, from(at(STRANGER), method::STREAM_CLOSE, vec![], late));
    assert!(deal(&done).done);
    let r = reports(&out);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].model_hash, MODEL);
    assert_eq!(r[0].totals, totals_of(&[(600, 200, 90)], 0, e));
    let methods: Vec<u64> = out.outbound_intents.iter().map(|o| o.method_id).collect();
    assert_eq!(methods[0], method::WALLET_PAID);
    assert_eq!(
        methods
            .iter()
            .filter(|m| **m == method::WALLET_DEAL_ENDED)
            .count(),
        2
    );
}

#[test]
fn the_final_close_funds_the_book_notice_reserve_from_its_own_balance() {
    // A recorded terminal close: the last epoch's work, the buyer's refund,
    // `market.ended` and both notices from a stream holding 318,450,856.
    // AVM debits the FUEL reserve of `market.ended` although it stays in the
    // book's DApp, so the close keeps that output's fixed funding (S5, G6)
    // and spends no more than the stream's own balance.
    let (s, _) = pay(&open(), 1, (600, 200, 90), NOW);
    let (s, _) = ok(&s, from(buyer_at(), method::STREAM_CLOSE, vec![], NOW + 1));
    let late = u32::try_from(deal(&s).ends_at + 4 * 86_400).unwrap();
    let balance = END_ROUTE + 4 * ROUTE + 318_400_851;
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![], late);
    c.balance = vec![(2, balance)];
    let out = call(&s, c);
    assert_eq!(out.status_code, 0);
    assert!(deal(&testing::state(&out)).done);
    let o = &out.outbound_intents;
    let count = |m: u64| o.iter().filter(|x| x.method_id == m).count();
    assert_eq!(
        (count(method::WALLET_PAID), count(method::WALLET_DEAL_ENDED)),
        (1, 2)
    );
    let ended: Vec<_> = o
        .iter()
        .filter(|x| x.method_id == method::MARKET_ENDED)
        .collect();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].destination, common::avm(book()));
    assert_eq!(ended[0].fuel_fee_shells, tee_market_api::BOOK_ENDED_FUEL);
    let refund: Vec<_> = o
        .iter()
        .filter(|x| x.method_id == method::RECEIVE && x.destination == buyer_at())
        .collect();
    assert_eq!(refund.len(), 1);
    assert_eq!(refund[0].extra[0].amount, balance - END_ROUTE - 4 * ROUTE);
    assert_eq!(refund[0].extra[0].amount, 318_400_851);
    // The native debit: value and reserve of every output, the delivery fee
    // only on a paid route; `ended` is the one output within the DApp.
    let debit: u128 = o
        .iter()
        .map(|x| {
            let value: u128 = x.extra.iter().map(|c| c.amount).sum();
            let delivery = if x.destination.dapp_id != DAPP {
                common::DELIVERY_FEE
            } else {
                0
            };
            value + x.fuel_fee_shells + delivery
        })
        .sum();
    assert_eq!(debit, balance - common::DELIVERY_FEE);
}

#[test]
fn the_final_close_funds_the_book_notice_on_a_paid_route_too() {
    // Model a paid delivery for every output of the recorded terminal close.
    // AVM selects the actual routes, including the Book route after a split.
    let (s, _) = pay(&open(), 1, (600, 200, 90), NOW);
    let (s, _) = ok(&s, from(buyer_at(), method::STREAM_CLOSE, vec![], NOW + 1));
    let late = u32::try_from(deal(&s).ends_at + 4 * 86_400).unwrap();
    let balance = END_ROUTE + 4 * ROUTE + 318_400_851;
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![], late);
    c.balance = vec![(2, balance)];
    let out = call(&s, c);
    assert_eq!(out.status_code, 0);
    assert!(deal(&testing::state(&out)).done);
    let o = &out.outbound_intents;
    assert_eq!(o.len(), 5);
    assert!(o.iter().all(|x| x.fuel_fee_shells
        == if x.method_id == method::MARKET_ENDED {
            tee_market_api::BOOK_ENDED_FUEL
        } else {
            common::FUEL
        }));
    let debit: u128 = o
        .iter()
        .map(|x| {
            let value: u128 = x.extra.iter().map(|c| c.amount).sum();
            value + x.fuel_fee_shells + common::DELIVERY_FEE
        })
        .sum();
    assert_eq!(debit, balance);
}

#[test]
fn closed_ended_and_paid_bodies_are_framed_without_a_signal_tag() {
    let (paid, out) = pay(&open(), 1, (600, 200, 90), NOW);
    let closed = out
        .outbound_intents
        .iter()
        .find(|o| o.method_id == method::MARKET_CLOSED)
        .unwrap();
    assert_eq!(closed.destination, common::avm(book()));
    assert_eq!(
        u32::from_le_bytes(closed.body[..4].try_into().unwrap()) as usize,
        closed.body.len() - 4
    );
    let c = ClosedArgs::from_body(&closed.body).unwrap();
    assert_eq!(
        (c.list.rows[0].n, c.seller_wallet),
        (1, terms().seller.wallet)
    );
    assert_eq!(c.rates, terms().seller.rates);
    assert_eq!(c.provider_id, sha256(&terms().seller.provider));
    assert_eq!(closed.body.len(), 4 + 148 + 109 + 2 + 39);

    let mut s = deal(&paid);
    s.ends_at = u64::from(NOW) + 5;
    let (ended, out) = ok(
        &raw(s),
        from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1201),
    );
    assert!(deal(&ended).done);
    let o = &out.outbound_intents;
    let paid = o
        .iter()
        .find(|o| o.method_id == method::WALLET_PAID)
        .unwrap();
    assert_eq!(paid.destination, seller_at());
    assert_eq!(
        u32::from_le_bytes(paid.body[..4].try_into().unwrap()) as usize,
        paid.body.len() - 4
    );
    let p = PaidArgs::from_body(&paid.body).unwrap();
    assert_eq!(p.model_hash, MODEL);
    let ended = o
        .iter()
        .find(|o| o.method_id == method::MARKET_ENDED)
        .unwrap();
    assert_eq!(ended.destination, common::avm(book()));
    assert_eq!(
        u32::from_le_bytes(ended.body[..4].try_into().unwrap()) as usize,
        ended.body.len() - 4
    );
    let e = EndedArgs::from_body(&ended.body).unwrap();
    assert_eq!((e.handover, e.seller_wallet), (true, terms().seller.wallet));
}

#[test]
fn only_the_seller_wallet_of_the_terms_invoices() {
    let good = invoice(1, cert(1, 1, 10, 0, 10));
    for who in [
        k1::wallet(&shared(), &[9; 32]),
        terms().buyer_wallet,
        book(),
        a(STRANGER),
        // The seller's wallet account id in another DApp.
        Address::new([8; 32], terms().seller.wallet.account_id()),
    ] {
        assert_eq!(
            refused(
                &open(),
                from(common::avm(who), method::STREAM_INVOICE, good.clone(), NOW)
            ),
            status::UNAUTHORIZED
        );
    }
    let mut ext = from(seller_at(), method::STREAM_INVOICE, good.clone(), NOW);
    ext.from = Caller::External(seller_at().account_id);
    assert_eq!(refused(&open(), ext), status::UNAUTHORIZED);
    let (s, _) = ok(
        &open(),
        from(seller_at(), method::STREAM_INVOICE, good, NOW),
    );
    assert_eq!(deal(&s).epoch.paid_n, 1);
}

#[test]
fn stream_authority_compares_the_entire_address_for_every_privileged_operation() {
    let stranger = k1::wallet(&shared(), &[99; 32]);
    let seller = terms().seller.wallet;
    let buyer = terms().buyer_wallet;
    let cases = [
        (
            method::STREAM_HANDOVER,
            seller,
            handover_body(
                a(STREAM),
                b"tee-market/v1/handover\0",
                &[1; 32],
                &[2; 16],
                &miner(),
            ),
        ),
        (
            method::STREAM_REFUSAL,
            buyer,
            refusal(1, cert(1, cert_status::REFUSED, 0, 0, 0)),
        ),
        (method::STREAM_FUND, book(), fund_body()),
    ];
    for (method, authority, body) in cases {
        for who in [stranger, Address::new([0xab; 32], authority.account_id())] {
            assert_eq!(
                refused(&open(), from(common::avm(who), method, body.clone(), NOW)),
                status::UNAUTHORIZED,
                "method {method}"
            );
        }
        let mut ext = from(common::avm(authority), method, body, NOW);
        ext.from = Caller::External(authority.account_id());
        assert_eq!(
            refused(&open(), ext),
            status::UNAUTHORIZED,
            "method {method}"
        );
    }
    // A buyer account id copied into another DApp cannot start an active close.
    assert_eq!(
        refused(
            &open(),
            from(
                common::avm(Address::new([0xab; 32], buyer.account_id())),
                method::STREAM_CLOSE,
                vec![],
                NOW
            )
        ),
        status::NOT_EXPIRED
    );
    // The seller now files a refusal list under #13, not #14.
    assert_eq!(
        refused(
            &open(),
            from(
                seller_at(),
                method::STREAM_REFUSAL,
                refusal(1, cert(1, cert_status::BUSY, 0, 0, 0)),
                NOW
            )
        ),
        status::UNAUTHORIZED
    );
    let (s, _) = ok(
        &open(),
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, cert_status::BUSY, 0, 0, 0)),
            NOW,
        ),
    );
    assert_eq!(deal(&s).epoch.refused_n, 1);
}

#[test]
fn the_terminal_u64_request_preserves_holes_and_replay_protection() {
    let n = u64::MAX;
    let (s, _) = pay(&open(), n, (10, 0, 10), NOW);
    assert_eq!(deal(&s).low, n - WINDOW + 1);
    for old in [0, 1, n - WINDOW, n] {
        assert_eq!(
            refused(
                &s,
                from(
                    seller_at(),
                    method::STREAM_INVOICE,
                    invoice(old, cert(old, 1, 10, 0, 10)),
                    NOW
                )
            ),
            status::CLOSED
        );
    }
    let (s, _) = refuse(&s, n - 1, NOW);
    let (s, _) = pay(&s, n - WINDOW + 1, (10, 0, 10), NOW);
    assert_eq!((deal(&s).epoch.paid_n, deal(&s).epoch.refused_n), (2, 1));
    assert_eq!(
        refused(
            &s,
            from(
                buyer_at(),
                method::STREAM_REFUSAL,
                refusal(n, cert(n, cert_status::REFUSED, 0, 0, 0)),
                NOW
            )
        ),
        status::CLOSED
    );
}

#[test]
fn a_sandbox_certificate_is_never_a_stream_invoice() {
    // GOSH Sandbox §4: an SBC3 body sent to a stream is refused; kind 1
    // carries its Delivery trailer, which the fixed invoice layout refuses.
    let state = open();
    let seller = common::avm(k1::wallet(&shared(), &[SELLER; 32]));
    let sbc3 = |n: u64| {
        let mut bytes = cert(1, cert_status::ANSWER, 600, 200, 90).0;
        bytes[..4].copy_from_slice(b"SBC3");
        bytes[4] = 2;
        common::abi_bytes(
            &[
                registration(100_000).to_bytes(),
                n.to_le_bytes().to_vec(),
                bytes.to_vec(),
            ]
            .concat(),
        )
    };
    let kind2 = sbc3(0);
    for body in [kind2.clone(), sbc3(1)] {
        assert_eq!(
            refused(&state, from(seller, method::STREAM_INVOICE, body, NOW + 10)),
            status::MALFORMED
        );
    }
    let mut kind1 = kind2[4..].to_vec();
    kind1[125 - 4] = 1;
    kind1.extend_from_slice(&3u32.to_le_bytes());
    kind1.extend_from_slice(b"{}x");
    assert_eq!(
        refused(
            &state,
            from(
                seller,
                method::STREAM_INVOICE,
                common::abi_bytes(&kind1),
                NOW + 10
            )
        ),
        status::MALFORMED
    );
}

fn covered_open() -> Vec<u8> {
    let mut s = deal(&open());
    s.terms.covered = Some(tee_market_api::CoveredTerms {
        lease: a(9),
        beneficiary: a(10),
        authorization_id: [1; 32],
        referral_bp: 2_500,
        lease_ends_at: 1 << 40,
    });
    raw(s)
}

fn done_close(state: &[u8], balance: u128) -> MessageOutput {
    let time = (deal(state).last_activity + 1201).try_into().unwrap();
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![], time);
    c.balance = vec![(2, balance)];
    call(state, c)
}

fn refund_payouts(out: &MessageOutput) -> Vec<(AccountAddress, u128)> {
    assert!(out.callback_intents.is_empty());
    out.outbound_intents
        .iter()
        .filter(|o| o.method_id == method::RECEIVE)
        .map(|o| (o.destination, o.extra[0].amount))
        .collect()
}

fn done_without_handover() -> StreamState {
    let mut st = deal(&open());
    st.handover_sent = false;
    st.done = true;
    st.ends_at = NOW.into();
    st
}

#[test]
fn covered_invoice_sends_actual_pay_and_commission_once_without_receipts() {
    let c = from(
        seller_at(),
        method::STREAM_INVOICE,
        invoice(1, cert(1, cert_status::ANSWER, 600, 200, 90)),
        NOW + 10,
    );
    let (state, out) = ok(&covered_open(), c.clone());
    let amount = fixture_amount(&PRICES, 600, 200, 90).unwrap();
    let commission = economics::commission_for(amount, terms().commission_bp);
    assert!(out.callback_intents.is_empty());
    assert_eq!(out.outbound_intents.len(), 2);
    let pay = &out.outbound_intents[0];
    assert_eq!(
        (pay.destination, pay.method_id, pay.extra.clone()),
        (seller_at(), method::RECEIVE, shell(amount))
    );
    let report = &out.outbound_intents[1];
    assert_eq!(
        (report.destination, report.method_id, report.extra.clone()),
        (
            common::avm(book()),
            method::MARKET_CLOSED,
            shell(commission)
        )
    );
    let closed = ClosedArgs::from_body(&report.body).unwrap();
    assert_eq!(
        (closed.list.rows[0].n, closed.amount, closed.provider_id),
        (1, amount, sha256(&terms().seller.provider))
    );
    assert!(deal(&state).is_closed(1));
    assert_eq!(refused(&state, c), status::CLOSED);
}

#[test]
fn covered_refusal_and_zero_pay_report_business_results_without_payment_receipts() {
    let (state, out) = ok(
        &covered_open(),
        from(
            buyer_at(),
            method::STREAM_REFUSAL,
            refusal(1, cert(1, cert_status::REFUSED, 0, 0, 0)),
            NOW + 10,
        ),
    );
    assert!(out.callback_intents.is_empty());
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(out.outbound_intents[0].method_id, method::MARKET_CLOSED);
    assert!(out.outbound_intents[0].extra.is_empty());
    assert_eq!(
        ClosedArgs::from_body(&out.outbound_intents[0].body)
            .unwrap()
            .amount,
        0
    );
    assert!(deal(&state).is_closed(1));
    let mut c = from(
        seller_at(),
        method::STREAM_INVOICE,
        invoice(1, cert(1, cert_status::ANSWER, 10, 0, 10)),
        NOW + 10,
    );
    c.balance = vec![(2, economics::invoice_keep() + ROUTE)];
    let (_, out) = ok(&covered_open(), c);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(out.outbound_intents[0].method_id, method::MARKET_CLOSED);
    let report = ClosedArgs::from_body(&out.outbound_intents[0].body).unwrap();
    assert_eq!(
        out.outbound_intents[0].fuel_fee_shells,
        economics::book_report_fuel_with_coverage(&report.rates, &report.list, true)
    );
    assert!(out.outbound_intents[0].extra.is_empty() && out.callback_intents.is_empty());
}

#[test]
fn covered_final_close_uses_the_ordinary_ended_body_once() {
    let (state, _) = ok(
        &covered_open(),
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, cert_status::ANSWER, 600, 200, 90)),
            NOW + 10,
        ),
    );
    let (state, _) = ok(
        &state,
        from(
            buyer_at(),
            method::STREAM_REFUSAL,
            refusal(2, cert(2, cert_status::REFUSED, 0, 0, 0)),
            NOW + 11,
        ),
    );
    let mut st = deal(&state);
    st.ends_at = NOW.into();
    let (_, out) = ok(
        &raw(st),
        from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1211),
    );
    let ended: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|o| o.method_id == method::MARKET_ENDED)
        .collect();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].body.len(), 4 + 1 + 64);
    let ended = EndedArgs::from_body(&ended[0].body).unwrap();
    assert!(ended.handover);
    assert_eq!(ended.seller_wallet, terms().seller.wallet);
    assert!(out.callback_intents.is_empty());
    let state = testing::state(&out);
    assert_eq!(done_close(&state, 5 * ROUTE).status_code, status::CLOSED);
    assert!(deal(&state).is_closed(1) && deal(&state).is_closed(2));
}

#[test]
fn a_closed_deal_has_no_nominal_backing_claim_on_later_funding() {
    let state = raw(done_without_handover());
    for balance in [0, PAYOUT_FEE - 1, 1_000_000, BALANCE] {
        let out = done_close(&state, balance);
        assert_eq!(out.status_code, status::CLOSED);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }
}

#[test]
fn b5_return_at_the_deploy_reserve_bound_preserves_the_no_handover_buyer_cap() {
    let terms = terms();
    let deployed = terms.deal_money + terms.handover_backing
        - tee_market_api::CALLBACK_FEE
        - tee_market_api::STREAM_DEPLOY_ROUTE;
    let init = stream_deploy_call_with_terms(NOW, deployed, &terms, 1);
    let stream = init.to;
    let opened = testing::init::<Stream>(init);
    let state = testing::state(&opened);
    let balance = deployed - tee_market_api::INIT_FEE - sent_shell(&opened);
    let close = |sender, time, balance| {
        let mut c = from(sender, method::STREAM_CLOSE, vec![], time);
        c.to = stream;
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        c
    };

    let (closing, _) = ok(&state, close(buyer_at(), NOW + 1, balance));
    let end = NOW + SELLER_TIMEOUT_S as u32;
    let (closed, out) = ok(&closing, close(at(STRANGER), end + 1, balance));
    let closed_deal = deal(&closed);
    assert!(closed_deal.done && !closed_deal.handover_sent);
    let buyer_payouts: Vec<_> = refund_payouts(&out)
        .into_iter()
        .filter(|(to, _)| *to == buyer_at())
        .collect();
    assert_eq!(buyer_payouts, [(buyer_at(), terms.deal_money)]);

    // On success the Book forwards only the unused Init FUEL reserve. Even
    // the full proposed reserve cannot fund a separate cross-DApp payout.
    let mut late = from(
        common::avm(book()),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        end + 2,
    );
    late.to = stream;
    late.value = vec![(SHELL_CURRENCY_ID, FUEL)];
    let balance = balance - sent_shell(&out) + FUEL;
    late.balance = vec![(SHELL_CURRENCY_ID, balance)];
    let (after, received) = ok(&closed, late);
    assert_eq!(after, closed);
    assert!(received.outbound_intents.is_empty() && received.callback_intents.is_empty());
    assert_eq!(
        refused(&after, close(at(STRANGER), end + 3, balance)),
        status::CLOSED
    );
}

#[test]
fn close_and_late_b5_returns_share_the_original_allocation_caps() {
    let terms = terms();
    let deployed = terms.deal_money + terms.handover_backing
        - tee_market_api::CALLBACK_FEE
        - tee_market_api::STREAM_DEPLOY_ROUTE;
    let init = stream_deploy_call_with_terms(NOW, deployed, &terms, 1);
    let stream = init.to;
    let opened = testing::init::<Stream>(init);
    assert_eq!(opened.status_code, 0);
    let state = testing::state(&opened);
    let close = |sender, time, balance| {
        let mut c = from(sender, method::STREAM_CLOSE, vec![], time);
        c.to = stream;
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        c
    };
    let return_reserve = |sender, time, value, balance| {
        let mut c = from(
            sender,
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            time,
        );
        c.to = stream;
        c.value = vec![(SHELL_CURRENCY_ID, value)];
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        c
    };
    let end = NOW + SELLER_TIMEOUT_S as u32;
    let full_init_balance = deployed - tee_market_api::INIT_FEE - sent_shell(&opened);
    let buyer_gap = 2 * PAYOUT_FEE;
    let underfunded = terms.deal_money - buyer_gap + NOTICE_ROUTES + PAYOUT_FEE;
    for (balance, initial_buyer, initial_seller) in [
        (underfunded, terms.deal_money - buyer_gap, 0),
        (
            full_init_balance,
            terms.deal_money,
            full_init_balance - terms.deal_money - NOTICE_ROUTES - 2 * PAYOUT_FEE,
        ),
    ] {
        let (closing, _) = ok(&state, close(buyer_at(), NOW + 1, full_init_balance));
        let (state, final_out) = ok(&closing, close(at(STRANGER), end + 1, balance));
        assert!(deal(&state).done && !deal(&state).handover_sent);
        let mut expected = vec![(buyer_at(), initial_buyer)];
        if initial_seller > 0 {
            expected.push((seller_at(), initial_seller));
        }
        assert_eq!(refund_payouts(&final_out), expected);
        // `sent_shell` counts a reserve within the DApp as zero; the close
        // also kept the fixed funding of `ended` (S5, G6).
        assert_eq!(sent_shell(&final_out) + END_ROUTE, balance);

        let seller_gap = terms.handover_backing - initial_seller;
        let buyer_gap = terms.deal_money - initial_buyer;
        let book = common::avm(book());
        let unrelated = terms.deal_money;
        let (state, own_top_up) = ok(
            &state,
            return_reserve(at(STRANGER), end + 2, unrelated, unrelated),
        );
        assert!(own_top_up.outbound_intents.is_empty());
        let (first_recipient, first_amount) = if buyer_gap > 0 {
            (buyer_at(), buyer_gap / 2)
        } else {
            (seller_at(), seller_gap / 2)
        };
        // A payable portion of the return survives native charges. The
        // larger attached amount and the pre-existing balance cannot be used.
        let (state, first) = ok(
            &state,
            return_reserve(book, end + 3, unrelated, first_amount + PAYOUT_FEE),
        );
        assert_eq!(refund_payouts(&first), [(first_recipient, first_amount)]);
        let buyer_gap = buyer_gap
            - if first_recipient == buyer_at() {
                first_amount
            } else {
                0
            };
        let seller_gap = seller_gap
            - if first_recipient == seller_at() {
                first_amount
            } else {
                0
            };
        let value = buyer_gap + seller_gap + 3 * PAYOUT_FEE;
        let (after, late) = ok(&state, return_reserve(book, end + 4, value, value));
        let mut expected = Vec::new();
        if buyer_gap > 0 {
            expected.push((buyer_at(), buyer_gap));
        }
        expected.push((seller_at(), seller_gap));
        assert_eq!(refund_payouts(&late), expected);
        assert!(sent_shell(&late) <= value);
        let (_, later) = ok(
            &after,
            return_reserve(book, end + 5, value, 2 * value - sent_shell(&late)),
        );
        assert!(later.outbound_intents.is_empty());
        for out in [&final_out, &first, &late] {
            assert!(
                out.callback_intents.is_empty(),
                "no payout asks for a receipt"
            );
        }
        assert_eq!(
            refused(&after, close(at(STRANGER), end + 6, balance)),
            status::CLOSED
        );
    }
}

#[test]
fn after_handover_only_actual_late_book_reserve_goes_to_buyer() {
    let mut handed = done_without_handover();
    handed.handover_sent = true;
    let state = raw(handed);
    for (sender, expected) in [(common::avm(book()), true), (at(STRANGER), false)] {
        let mut c = from(sender, method::RECEIVE, common::abi_bytes(b"{}"), NOW + 20);
        c.value = vec![(2, PAYOUT_FEE + 1_000_000)];
        c.balance = vec![(2, PAYOUT_FEE + 10_000_000)]; // unrelated old balance is not distributed
        let (after, out) = ok(&state, c.clone());
        assert_eq!(deal(&after), deal(&state));
        assert_eq!(
            refund_payouts(&out),
            if expected {
                vec![(buyer_at(), 1_000_000)]
            } else {
                Vec::new()
            }
        );
        // No receipt is asked for, and what a smaller payout lacks is owed by nobody.
        c.balance = vec![(2, PAYOUT_FEE + 100_000)];
        let (after, capped) = ok(&state, c.clone());
        assert_eq!(after, state);
        assert!(out.callback_intents.is_empty() && capped.callback_intents.is_empty());
        c.from = Caller::Internal(buyer_at());
        c.balance = vec![(2, PAYOUT_FEE + 10_000_000)];
        assert!(ok(&after, c).1.outbound_intents.is_empty());
        assert_eq!(
            refund_payouts(&capped),
            if expected {
                vec![(buyer_at(), 100_000)]
            } else {
                Vec::new()
            }
        );
        assert_eq!(done_close(&after, BALANCE).status_code, status::CLOSED);
    }
}

#[test]
fn handover_sends_backing_once_and_accounts_it_at_native_emission() {
    let mut st = deal(&open());
    st.handover_sent = false;
    let state = raw(st.clone());
    let handover = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 16],
        &miner(),
    );
    let mut c = from(
        seller_at(),
        method::STREAM_HANDOVER,
        handover.clone(),
        NOW + 1,
    );
    c.balance = vec![(2, st.terms.handover_backing - 1)];
    assert_eq!(refused(&state, c.clone()), status::NOT_COVERED);
    c.balance = vec![(2, st.terms.handover_backing)];
    let (state, out) = ok(&state, c.clone());
    let value = st.terms.handover_backing - PAYOUT_FEE;
    assert_eq!(refund_payouts(&out), [(seller_at(), value)]);
    assert_eq!(sent_shell(&out), st.terms.handover_backing);
    let (same, repeated) = ok(&state, c);
    assert_eq!(deal(&same), deal(&state));
    assert!(repeated.outbound_intents.is_empty());
}

#[test]
fn ordinary_native_callbacks_cannot_reopen_or_repeat_stream_payouts() {
    let state = raw(done_without_handover());
    for who in [buyer_at(), seller_at(), common::avm(book())] {
        for status_code in [0, status::CLOSED] {
            let mut c = from(who, 0xDEAD, Vec::new(), NOW + 20);
            c.callback = Some(CallbackHeader {
                cause_msg_hash: [1; 32],
                cause_address: at(STREAM),
                status_code,
            });
            c.value = vec![(2, 123)];
            let (same, out) = ok(&state, c);
            assert_eq!(same, state);
            assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        }
    }
}

#[test]
fn invoices_fund_each_book_report_without_spending_the_close_budget() {
    let (state, _) = pay(&open(), 1, (0, 0, 1_000), NOW);
    let time = NOW + 300;
    let keep = economics::invoice_keep();
    let invoice_call = |n, balance| {
        let mut c = from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(n, cert(n, cert_status::ANSWER, 0, 0, 1_000)),
            time,
        );
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        c
    };

    // 1,000 output tokens pay 8,000 and earn 40 commission. One unit of
    // commission is unavailable after funding the rollover, report and payout.
    let start = keep + 2 * ROUTE + PAYOUT_FEE + 8_000 + 39;
    let (state_after, out) = ok(&state, invoice_call(2, start));
    let [work, payment, report] = &out.outbound_intents[..] else {
        panic!("one rollover, one payout and one invoice report")
    };
    assert_eq!(work.method_id, method::WALLET_PAID);
    assert_eq!(reports(&out)[0].totals.amount, 8_000);
    assert_eq!(payment.method_id, method::RECEIVE);
    assert_eq!(refund_payouts(&out), [(seller_at(), 8_000)]);
    assert_eq!(
        (report.method_id, report.fuel_fee_shells),
        (
            method::MARKET_CLOSED,
            economics::book_report_fuel(
                &ClosedArgs::from_body(&report.body).unwrap().rates,
                &ClosedArgs::from_body(&report.body).unwrap().list
            )
        )
    );
    assert_eq!(report.extra, shell(39));
    assert_eq!(start - sent_shell(&out) - ROUTE, keep);

    // Refusal must release neither the previously accumulated work nor a report.
    assert_eq!(
        refused(&state, invoice_call(2, keep + 2 * ROUTE - 1)),
        status::NOT_COVERED,
    );
    let (state, zero) = ok(&state_after, invoice_call(3, keep + ROUTE));
    let [report] = &zero.outbound_intents[..] else {
        panic!("one funded report without a payout")
    };
    assert_eq!(
        (report.method_id, report.fuel_fee_shells),
        (
            method::MARKET_CLOSED,
            economics::book_report_fuel(
                &ClosedArgs::from_body(&report.body).unwrap().rates,
                &ClosedArgs::from_body(&report.body).unwrap().list
            )
        )
    );
    assert!(report.extra.is_empty());
    assert_eq!(ClosedArgs::from_body(&report.body).unwrap().amount, 0);
    assert_eq!(keep + ROUTE - sent_shell(&zero) - ROUTE, keep);
    assert_eq!(refused(&state, invoice_call(4, keep)), status::NOT_COVERED);
}

#[test]
fn ordinary_and_covered_capped_invoices_preserve_close_money_without_receipt_tariffs() {
    for state in [open(), covered_open()] {
        let keep = economics::invoice_keep();
        let payable = fixture_worst(&PRICES, 4_096).unwrap() / 2;
        let start = keep + ROUTE + PAYOUT_FEE + payable;
        let mut c = from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 4_096, 0, 4_096)),
            NOW,
        );
        c.balance = vec![(2, start)];
        let (_, out) = ok(&state, c);
        assert_eq!(refund_payouts(&out), [(seller_at(), payable)]);
        assert_eq!(start - sent_shell(&out) - ROUTE, keep);
    }
}

/// G8, S3: an actual balance covering G3, its commission, the payout, the
/// current Book report and the close funding pays the whole G3 after rent.
#[test]
fn an_invoice_after_native_rent_pays_the_whole_request() {
    let worst = fixture_amount(&PRICES, 4096, 0, 4096).unwrap();
    let commission = economics::commission_for(worst, terms().commission_bp);
    let start = worst + commission + PAYOUT_FEE + ROUTE + economics::invoice_keep();
    let mut c = from(
        seller_at(),
        method::STREAM_INVOICE,
        invoice(1, cert(1, 1, 4_096, 0, 4_096)),
        NOW + 600,
    );
    c.balance = vec![(2, start)];
    let (_, out) = ok(&open(), c);
    assert_eq!(refund_payouts(&out), [(seller_at(), worst)]);
    assert_eq!(start - sent_shell(&out) - ROUTE, economics::invoice_keep());
}

#[test]
fn a_closing_invoice_keeps_only_the_close_funding() {
    let tokens = 4_096;
    let principal = fixture_amount(&PRICES, 0, 0, tokens).unwrap();
    for remaining in [0, 1] {
        let mut state = deal(&open());
        state.ends_at = u64::from(NOW + remaining);
        let commission = economics::commission_for(principal, state.terms.commission_bp);
        let keep = PAYOUT_FEE + tee_market_api::STREAM_TERMINAL_ROUTES;
        let start = keep + ROUTE + PAYOUT_FEE + principal + commission;
        let mut call = from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 0, 0, tokens as u32)),
            NOW,
        );
        call.balance = vec![(2, start)];

        let (after, out) = ok(&raw(state), call);
        assert_eq!(refund_payouts(&out), [(seller_at(), principal)]);
        assert_eq!(start - sent_shell(&out) - ROUTE, keep);
        assert_eq!(deal(&after).ends_at, u64::from(NOW + remaining));
    }
}

#[test]
fn ordinary_and_covered_closing_invoices_keep_the_same_close_funding() {
    let tokens = 4_096;
    let principal = fixture_amount(&PRICES, 0, 0, tokens).unwrap();
    let payable = principal - 500;
    let keep = PAYOUT_FEE + tee_market_api::STREAM_TERMINAL_ROUTES;
    let start = keep + ROUTE + PAYOUT_FEE + payable;
    for state in [open(), covered_open()] {
        let mut state = deal(&state);
        state.ends_at = u64::from(NOW + 1);
        let mut call = from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 0, 0, tokens as u32)),
            NOW,
        );
        call.balance = vec![(2, start)];

        let (_, out) = ok(&raw(state), call);
        assert_eq!(refund_payouts(&out), [(seller_at(), payable)]);
        assert_eq!(start - sent_shell(&out) - ROUTE, keep);
    }
}

#[test]
fn covered_stream_rejects_the_retired_referral_flush() {
    let a = raw(deal(&covered_open()));
    let retired = tee_market_api::blake3::hash(b"stream.referral_flush");
    let method = u64::from_le_bytes(retired[..8].try_into().unwrap());
    assert_eq!(
        refused(&a, from(at(STRANGER), method, common::abi_bytes(&[]), NOW)),
        status::MALFORMED
    );
}

/// The version-four certificate has the same strict signature and context binding.
#[test]
fn a_signed_v4_certificate_passes_and_a_tampered_one_fails() {
    let good = cert(1, cert_status::ANSWER, 1200, 200, 800);
    let check = |raw: Vec<u8>, n: u64| verified(&Certificate(raw), &terms(), &a(STREAM), n);
    let t = check(good.0.clone(), 1).unwrap();
    assert_eq!(
        {
            let counts = InvoiceRow::from_tmu5(1, &t)
                .token_totals(&terms().seller.rates)
                .unwrap();
            (counts.input, counts.cached, counts.output)
        },
        (1200, 200, 800)
    );
    assert!(check(good.0.clone(), 2).is_none());
    for at in [
        0,
        4,
        36,
        68,
        105,
        112,
        116,
        120,
        128,
        130,
        131,
        good.0.len() - 1,
    ] {
        let mut bad = good.0.clone();
        bad[at] ^= 1;
        assert!(check(bad, 1).is_none(), "{at}");
    }
}

/// K2/K4: the stream contract is immutable. A native `CODE_UPGRADE` with a well-formed
/// body is refused from its book, its seller, its buyer and any external key, and the open
/// deal with its funds stays exactly as it was.
#[test]
fn a_stream_is_never_upgraded() {
    let s = open();
    let acug = [&b"ACUG"[..], &[9; 32], &[7; 32], &[0; 4]].concat();
    let t = terms();
    for who in [book(), t.seller.wallet, t.buyer_wallet, a(STRANGER)] {
        assert_ne!(
            refused(
                &s,
                from(common::avm(who), method::CODE_UPGRADE, acug.clone(), NOW)
            ),
            0
        );
    }
    for key in [t.buyer_pubkey, miner().verifying_key().to_bytes()] {
        let c = Call::new(
            at(STREAM),
            Caller::External(key),
            method::CODE_UPGRADE,
            acug.clone(),
            NOW,
        );
        assert_ne!(refused(&s, c), 0);
    }
}

#[test]
fn ignored_callbacks_still_require_a_live_stream_and_native_cause_address() {
    let mut c = from(buyer_at(), 0xDEAD, Vec::new(), NOW);
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: at(STREAM),
        status_code: 0,
    });
    assert_eq!(refused(&[ROLE_PUBLICATION], c.clone()), status::MALFORMED);
    c.callback.as_mut().unwrap().cause_address = buyer_at();
    assert_eq!(refused(&open(), c), status::MALFORMED);
}

#[test]
fn new_stream_raw_size_matches_the_actual_funded_state_rate() {
    let s = open();
    assert_eq!(s.len() as u128, 817 + terms().seller.provider.len() as u128);
}

#[test]
fn fixed_book_deploys_without_a_selected_code_extension() {
    let ordinary = terms();
    let call = stream_deploy_call_with_terms(NOW, BALANCE, &ordinary, 1);
    let out = testing::init::<Stream>(call);
    assert_eq!(out.status_code, 0);
    assert_eq!(deal(&testing::state(&out)).terms, ordinary);

    let mut historical = ordinary.to_bytes();
    historical.extend_from_slice(&[1, 4]);
    historical.extend_from_slice(&[0xa1; 32]);
    let mut call = stream_deploy_call_with_terms(NOW, BALANCE, &ordinary, 1);
    let package = testing::stream_code().package_id;
    let owner = book().account_id();
    let salt = 1u64.to_le_bytes();
    call.to.account_id = k1::account_id(&package, &owner, &salt, &historical);
    call.body = envelope(package, owner, &salt, &historical);
    let out = testing::init::<Stream>(call);
    assert_eq!(out.status_code, status::MALFORMED);
    assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
}

mod unused_copy;

#[test]
fn a_terminal_close_funds_ended_before_rolling_the_previous_epochs_work() {
    let (state, _) = pay(&open(), 1, (600, 200, 90), NOW);
    let (closing, _) = ok(
        &state,
        from(buyer_at(), method::STREAM_CLOSE, vec![], NOW + 1),
    );
    let late = u32::try_from(deal(&closing).ends_at + 4 * 86_400).unwrap();
    let work_and_ended = [
        method::WALLET_PAID,
        method::MARKET_ENDED,
        method::WALLET_DEAL_ENDED,
        method::WALLET_DEAL_ENDED,
    ];
    for balance in [END_ROUTE, END_ROUTE + ROUTE - 1] {
        let mut close = from(at(STRANGER), method::STREAM_CLOSE, vec![], late);
        close.balance = vec![(2, balance)];
        let out = testing::call::<Stream>(&closing, close);
        assert_eq!(out.status_code, status::NOT_COVERED);
        assert!(
            out.state_update.is_none()
                && out.outbound_intents.is_empty()
                && out.event_intents.is_empty()
        );
    }
    let balance = NOTICE_ROUTES + ROUTE;
    let expected = work_and_ended.as_slice();
    {
        let mut close = from(at(STRANGER), method::STREAM_CLOSE, vec![], late);
        close.balance = vec![(2, balance)];
        let output = call(&closing, close);
        assert_eq!(output.status_code, 0);
        assert!(deal(&testing::state(&output)).done);
        let methods: Vec<_> = output
            .outbound_intents
            .iter()
            .map(|message| message.method_id)
            .collect();
        assert_eq!(
            methods.as_slice(),
            expected,
            "terminal outputs with balance {balance}"
        );
        let funded: u128 = output
            .outbound_intents
            .iter()
            .map(|message| {
                let fee = if message.method_id == method::MARKET_ENDED {
                    tee_market_api::BOOK_ENDED_FUEL
                } else {
                    common::FUEL
                };
                assert_eq!(message.fuel_fee_shells, fee);
                let value: u128 = message.extra.iter().map(|currency| currency.amount).sum();
                value + fee + common::DELIVERY_FEE
            })
            .sum();
        assert_eq!(funded, balance);
    }
}

#[test]
fn the_final_close_funds_paid_work_and_both_wallet_notices() {
    let (state, _) = pay(&open(), 1, (600, 200, 90), NOW);
    let mut closing = deal(&state);
    closing.ends_at = NOW.into();
    let expected = closing.epoch;
    let saved = raw(closing.clone());
    let mut poor = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1201);
    poor.balance = vec![(2, END_ROUTE + ROUTE - 1)];
    let rejected = testing::call::<Stream>(&saved, poor);
    assert_eq!(rejected.status_code, status::NOT_COVERED);
    assert!(
        rejected.state_update.is_none()
            && rejected.outbound_intents.is_empty()
            && rejected.event_intents.is_empty()
    );
    assert_eq!(deal(&saved).epoch, expected);
    let (balance, report_count, notice_count) = (NOTICE_ROUTES + ROUTE, 1, 2);
    let mut close = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1201);
    close.balance = vec![(2, balance)];
    let (done, out) = ok(&raw(closing.clone()), close);
    assert!(deal(&done).done);
    let work = reports(&out);
    assert_eq!(work.len(), report_count, "balance {balance}");
    if let Some(report) = work.first() {
        assert_eq!(report.totals, expected);
    }
    assert_eq!(
        out.outbound_intents
            .iter()
            .filter(|o| o.method_id == method::WALLET_DEAL_ENDED)
            .count(),
        notice_count,
        "balance {balance}"
    );
    assert_eq!(
        out.outbound_intents
            .iter()
            .filter(|o| o.method_id == method::MARKET_ENDED)
            .count(),
        1
    );
    let paid_route_debits: u128 = out
        .outbound_intents
        .iter()
        .map(|o| {
            o.extra.iter().map(|c| c.amount).sum::<u128>()
                + o.fuel_fee_shells
                + common::DELIVERY_FEE
        })
        .sum();
    assert!(paid_route_debits <= balance, "balance {balance}");
}

#[test]
fn a_close_caller_funds_only_missing_paid_report_and_end_notice() {
    let (state, _) = pay(&open(), 1, (600, 200, 90), NOW);
    let before = deal(&state);
    let later = ((tee_market_api::mining_epoch(NOW.into()) + 1) * EPOCH) as u32;
    assert!(later <= NOW + 1200);
    let late = NOW + 1201;
    let mut vectors = alloc::string::String::new();
    let mut request = from(buyer_at(), method::STREAM_CLOSE, vec![], later);
    request.fuel = 12 * tee_market_api::FEE_UNIT;
    request.balance = vec![(2, ROUTE - 1)];
    let refused = testing::call::<Stream>(&state, request.clone());
    assert_eq!(refused.status_code, status::NOT_COVERED);
    assert!(
        refused.state_update.is_none()
            && refused.outbound_intents.is_empty()
            && refused.event_intents.is_empty()
    );
    vectors.push_str(&testing::vector::<Stream>(
        "close-request-missing-one",
        &state,
        &request,
    ));
    request.value = vec![(2, 1)];
    request.balance = vec![(2, ROUTE)];
    let asked = testing::call::<Stream>(&state, request.clone());
    assert_eq!(asked.status_code, 0);
    assert_eq!(reports(&asked).len(), 1);
    assert_eq!(reports(&asked)[0].totals, before.epoch);
    let requested = testing::state(&asked);
    assert!(!deal(&requested).done);
    assert_eq!(deal(&requested).funded, before.funded);
    assert_eq!(deal(&requested).paid, before.paid);
    vectors.push_str(&testing::vector::<Stream>(
        "close-request-exact-shortfall",
        &state,
        &request,
    ));
    // Already paid work was delivered by the earlier request; final close
    // requires only the mandatory Book and Wallet notices, not a second report.
    let mut finish = from(at(STRANGER), method::STREAM_CLOSE, vec![], late);
    finish.fuel = 12 * tee_market_api::FEE_UNIT;
    finish.balance = vec![(2, NOTICE_ROUTES)];
    let ended = testing::call::<Stream>(&requested, finish.clone());
    assert_eq!(ended.status_code, 0);
    assert!(reports(&ended).is_empty() && deal(&testing::state(&ended)).done);
    vectors.push_str(&testing::vector::<Stream>(
        "close-after-already-reported",
        &requested,
        &finish,
    ));
    // Same exact prior paid state, direct final close. Existing deal funds
    // are used once; if lacking, the closer supplies just the shortfall.
    finish.balance = vec![(2, NOTICE_ROUTES + ROUTE - 1)];
    let refused = testing::call::<Stream>(&state, finish.clone());
    assert_eq!(refused.status_code, status::NOT_COVERED);
    assert!(
        refused.state_update.is_none()
            && refused.outbound_intents.is_empty()
            && refused.event_intents.is_empty()
    );
    vectors.push_str(&testing::vector::<Stream>(
        "final-close-missing-one",
        &state,
        &finish,
    ));
    for attach in [0, ROUTE] {
        let mut c = finish.clone();
        c.value = if attach == 0 {
            Vec::new()
        } else {
            vec![(2, attach)]
        };
        c.balance = vec![(2, NOTICE_ROUTES + ROUTE)];
        let out = testing::call::<Stream>(&state, c.clone());
        assert_eq!(out.status_code, 0);
        assert_eq!(reports(&out).len(), 1);
        assert_eq!(reports(&out)[0].totals, before.epoch);
        assert_eq!(
            out.outbound_intents
                .iter()
                .filter(|o| o.method_id == method::MARKET_ENDED)
                .count(),
            1
        );
        let saved = testing::state(&out);
        let after = deal(&saved);
        assert!(after.done);
        assert_eq!(after.funded, before.funded);
        assert_eq!(after.paid, before.paid);
        assert!(out.outbound_intents.iter().all(|o| o
            .extra
            .iter()
            .all(|c| c.currency_id != SHELL_CURRENCY_ID || c.amount == 0)));
        assert_eq!(sent_shell(&out), 3 * ROUTE);
        assert_eq!(
            out.outbound_intents
                .iter()
                .filter(|o| o.method_id == method::WALLET_DEAL_ENDED)
                .count(),
            2
        );
        let repeated = testing::call::<Stream>(&saved, c.clone());
        assert_eq!(repeated.status_code, status::CLOSED);
        assert!(repeated.state_update.is_none() && repeated.outbound_intents.is_empty());
        vectors.push_str(&testing::vector::<Stream>(
            if attach == 0 {
                "final-close-existing-reserve"
            } else {
                "final-close-caller-shortfall"
            },
            &state,
            &c,
        ));
    }
    let mut no_work = from(at(STRANGER), method::STREAM_CLOSE, vec![], late);
    no_work.fuel = 12 * tee_market_api::FEE_UNIT;
    no_work.balance = vec![(2, NOTICE_ROUTES)];
    let empty = testing::call::<Stream>(&open(), no_work.clone());
    assert_eq!(empty.status_code, 0);
    assert!(reports(&empty).is_empty());
    vectors.push_str(&testing::vector::<Stream>(
        "final-close-no-paid-work",
        &open(),
        &no_work,
    ));
    if let Some(path) = std::env::var_os("STREAM_CLOSE_FUNDING_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

mod authority;
mod copied_terms;
mod deal_edges;
mod deal_records;
mod done_and_statuses;
mod epoch_reports;
mod invoice_settlement;
mod priced_rows;
mod repeated_settlement;
mod settlement_bounds;

fn stream_init(t: &StreamTerms) -> Vec<u8> {
    t.to_bytes()
}
fn stream_address(book: &Address, package: &[u8; 32], counter: u64, t: &StreamTerms) -> Address {
    Address::new(
        book.dapp_id(),
        k1::account_id(
            package,
            &book.account_id(),
            &counter.to_le_bytes(),
            &t.to_bytes(),
        ),
    )
}
// Version-four settlement regressions use the actual Stream entry point.
fn chat_rows(rows: &[u32]) -> Vec<tee_market_api::RateRow> {
    rows.iter()
        .enumerate()
        .map(|(i, &up_to)| tee_market_api::RateRow {
            up_to,
            prices: Prices {
                input: 5_000_000 * (i as u64 + 1),
                cached: 500_000,
                write_short: 6_250_000 * (i as u64 + 1),
                write_long: 12_500_000 * (i as u64 + 1),
                output: 30_000_000 * (i as u64 + 1),
            },
        })
        .collect()
}
fn rates(rows: &[u32]) -> tee_market_api::Rates {
    tee_market_api::Rates::from_chat(chat_rows(rows))
}
fn cert_v4(n: u64, input: u32, cached: u32, short: u32, long: u32, output: u32) -> Certificate {
    chat_cert(
        n,
        cert_status::ANSWER,
        input,
        cached,
        short,
        long,
        output,
        &one_row_rates(PRICES, 4096),
    )
}
#[allow(clippy::too_many_arguments)]
fn cert_tiers(
    n: u64,
    input: u32,
    cached: u32,
    short: u32,
    long: u32,
    output: u32,
    rates: &tee_market_api::Rates,
) -> Certificate {
    chat_cert(
        n,
        cert_status::ANSWER,
        input,
        cached,
        short,
        long,
        output,
        rates,
    )
}
#[test]
fn five_price_buckets_and_thresholds_use_exact_frozen_terms() {
    for input in [12_000, 272_000, 272_001, 400_000, 400_001, 800_000] {
        let rates = rates(&[272_000, 400_000, 1_050_000]);
        let mut st = deal(&open());
        st.terms.seller.rates = rates.clone();
        let ordinary = u64::from(input) - 11_000;
        let prices = chat_rows(&[272_000, 400_000, 1_050_000])[if input <= 272_000 {
            0
        } else if input <= 400_000 {
            1
        } else {
            2
        }]
        .prices;
        let expected = (u128::from(ordinary) * u128::from(prices.input)
            + 4000 * u128::from(prices.cached)
            + 3000 * u128::from(prices.write_short)
            + 4000 * u128::from(prices.write_long)
            + 800 * u128::from(prices.output))
            / 1_000_000;
        let (next, out) = ok(
            &raw(st),
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(1, cert_tiers(1, input, 4000, 3000, 4000, 800, &rates)),
                NOW,
            ),
        );
        let report = out
            .outbound_intents
            .iter()
            .find(|o| o.method_id == method::MARKET_CLOSED)
            .unwrap();
        let closed = ClosedArgs::from_body(&report.body).unwrap();
        assert_eq!(closed.amount, expected);
        assert_eq!(
            (
                closed.list.rows[0]
                    .token_totals(&closed.rates)
                    .unwrap()
                    .write_short,
                closed.list.rows[0]
                    .token_totals(&closed.rates)
                    .unwrap()
                    .write_long
            ),
            (3000, 4000)
        );
        assert_eq!(closed.rates, rates);
        assert_eq!(deal(&next).terms.seller.rates, rates);
        assert_eq!(
            refused(
                &next,
                from(
                    seller_at(),
                    method::STREAM_INVOICE,
                    invoice(1, cert_tiers(1, input, 4000, 3000, 4000, 800, &rates)),
                    NOW
                )
            ),
            status::CLOSED
        );
    }
}
#[test]
fn new_certificate_usage_and_signature_are_checked_before_state_changes() {
    let mut st = deal(&open());
    st.terms.seller.rates = rates(&[4096]);
    let state = raw(st);
    for (input, cached, short, long) in [(100, 50, 30, 21), (100, 0, 101, 0), (0, 0, 0, 1)] {
        let bad = cert_v4(1, input, cached, short, long, 0);
        assert_eq!(
            refused(
                &state,
                from(seller_at(), method::STREAM_INVOICE, invoice(1, bad), NOW)
            ),
            status::BAD_CERT
        );
    }
    let good = cert_v4(1, 100, 10, 20, 30, 10);
    for at in [112usize, 116, 131, 194] {
        let mut bad = good.clone();
        bad.0[at] ^= 1;
        assert_eq!(
            refused(
                &state,
                from(seller_at(), method::STREAM_INVOICE, invoice(1, bad), NOW)
            ),
            status::BAD_CERT
        );
    }
    let (_, out) = ok(
        &state,
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, good.clone()),
            NOW,
        ),
    );
    assert!(
        ClosedArgs::from_body(
            &out.outbound_intents
                .iter()
                .find(|o| o.method_id == method::MARKET_CLOSED)
                .unwrap()
                .body
        )
        .unwrap()
        .amount
            > 0
    );
}
#[test]
fn state_rates_are_bounded_and_each_new_form_roundtrips() {
    for count in 1..=3 {
        let bounds = [100, 200, 300];
        let mut st = deal(&open());
        st.terms.seller.rates = rates(&bounds[..count]);
        let raw = raw(st.clone());
        assert_eq!(deal(&raw), st);
        assert_eq!(raw.len(), 845 + (count - 1) * 75);
        let output =
            testing::init::<Stream>(stream_deploy_call_with_terms(NOW, BALANCE, &st.terms, 1));
        assert_eq!(output.status_code, 0);
        let notice = output
            .outbound_intents
            .iter()
            .find(|o| o.method_id == method::WALLET_DEAL_OPENED)
            .unwrap();
        let terms_notice = tee_market_api::DealOpenedArgs::from_body(&notice.body).unwrap();
        assert_eq!(terms_notice.rates, st.terms.seller.rates);
        assert_eq!(
            deal(&testing::state(&output)).terms.seller.rates,
            st.terms.seller.rates
        );
    }
    for bounds in [&[][..], &[100, 100][..]] {
        let mut st = deal(&open());
        st.terms.seller.rates = rates(bounds);
        let output =
            testing::init::<Stream>(stream_deploy_call_with_terms(NOW, BALANCE, &st.terms, 1));
        assert_eq!(output.status_code, status::MALFORMED);
    }
}
#[test]
fn settlement_uses_actual_price_not_deposit_even_with_large_valid_usage() {
    for row_prices in [
        [50_000_000, 1_000_000, 2_000_000],
        [1_000_000, 50_000_000, 2_000_000],
        [1_000_000, 2_000_000, 50_000_000],
    ] {
        let mut rows = chat_rows(&[10, 20, 30]);
        for (row, p) in rows.iter_mut().zip(row_prices) {
            row.prices.write_long = p;
        }
        let r = tee_market_api::Rates::from_chat(rows);
        let deposit = r.reserve(None).unwrap();
        let mut st = deal(&open());
        st.terms.seller.rates = r.clone();
        let (_, out) = ok(
            &raw(st),
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(1, cert_tiers(1, u32::MAX, 0, 0, u32::MAX, u32::MAX, &r)),
                NOW,
            ),
        );
        let closed = ClosedArgs::from_body(
            &out.outbound_intents
                .iter()
                .find(|o| o.method_id == method::MARKET_CLOSED)
                .unwrap()
                .body,
        )
        .unwrap();
        assert!(closed.amount > deposit);
        assert_eq!(
            closed.amount,
            BALANCE - economics::invoice_keep() - ROUTE - PAYOUT_FEE
        );
    }
}
#[test]
fn wrong_certificate_marker_and_old_length_fail() {
    let good = cert(1, cert_status::ANSWER, 100, 20, 10);
    let mut bad = good.clone();
    bad.0[..4].copy_from_slice(b"TMU3");
    assert_eq!(
        refused(
            &open(),
            from(seller_at(), method::STREAM_INVOICE, invoice(1, bad), NOW)
        ),
        status::BAD_CERT
    );
    let mut old_len = invoice(1, good.clone());
    old_len.truncate(old_len.len() - 8);
    let len = (old_len.len() - 4) as u32;
    old_len[..4].copy_from_slice(&len.to_le_bytes());
    assert_eq!(
        refused(
            &open(),
            from(seller_at(), method::STREAM_INVOICE, old_len, NOW)
        ),
        status::MALFORMED
    );
}

#[test]
fn new_state_preserves_all_terms_extensions_and_original_allocation_bounds() {
    let mut st = deal(&covered_open());
    st.terms.seller.rates = rates(&[100, 200, 300]);
    st.terms.seller.provider = [b"https://a.example/".as_slice(), &vec![b'a'; 255 - 18]].concat();
    st.terms.protected = Some(tee_market_api::Protected {
        tee_profile_sha256: [0x61; 32],
        offer_evidence_sha256: [0x62; 32],
    });
    let encoded = raw(st.clone());
    assert_eq!(deal(&encoded), st);
    assert_eq!(encoded.len(), 1460);
    st.done = true;
    st.handover_sent = false;
    st.remaining_allocations = Some(RemainingAllocations {
        buyer: st.terms.deal_money,
        seller: st.terms.handover_backing,
    });
    let encoded = raw(st.clone());
    assert_eq!(deal(&encoded), st);
    assert_eq!(encoded.len(), 1492);
    assert_eq!(
        encoded.len() as u128 + 59 + 8 + tee_market_api::STREAM_EXTRA_RENT_BYTES,
        economics::stream_rent_bytes(&st.terms.seller.rates)
    );
    let mut film = st.clone();
    film.terms.flags = 2;
    film.terms.seller.rates = film_rates();
    let film_raw = raw(film.clone());
    assert_eq!(deal(&film_raw), film);
    assert_eq!(film_raw.len(), 1522);
    assert_eq!(
        film_raw.len() as u128 + 59 + 8 + tee_market_api::STREAM_EXTRA_RENT_BYTES,
        economics::stream_rent_bytes(&film.terms.seller.rates)
    );
    st.remaining_allocations.as_mut().unwrap().buyer += 1;
    assert!(StreamState::from_bytes(&raw(st)[1..]).is_err());
}

#[test]
fn new_stream_funding_keeps_conservative_native_footprint() {
    let mut t = terms();
    let exact = economics::deal_network_fee_for_rates(&t.seller.rates);
    t.handover_backing = exact;
    assert_eq!(
        economics::stream_rent_bytes(&t.seller.rates),
        1409 + tee_market_api::STREAM_EXTRA_RENT_BYTES
    );
    assert!(exact > 0);
    for (available, funded) in [(exact - 1, 0), (exact, 0), (exact + 1, 1)] {
        let output = testing::init::<Stream>(stream_deploy_call_with_terms(NOW, available, &t, 1));
        assert_eq!(output.status_code, 0);
        assert_eq!(deal(&testing::state(&output)).funded, funded);
        assert_eq!(
            testing::field(&output.event_intents[0], "amount"),
            Some(funded)
        );
    }
}

pub(super) fn one_row_rates(prices: Prices, up_to: u32) -> tee_market_api::Rates {
    tee_market_api::Rates::from_chat(vec![tee_market_api::RateRow { up_to, prices }])
}
pub(super) fn fixture_amount(p: &Prices, input: u64, cached: u64, output: u64) -> Option<u128> {
    Some(
        (u128::from(input.checked_sub(cached)?) * u128::from(p.input)
            + u128::from(cached) * u128::from(p.cached)
            + u128::from(output) * u128::from(p.output))
            / 1_000_000,
    )
}
pub(super) fn fixture_worst(p: &Prices, context: u32) -> Option<u128> {
    // Existing caller fixtures use this as a price reference, not a due cap.
    Some(
        u128::from(context)
            * u128::from(p.input.max(p.output).max(p.write_short).max(p.write_long))
            / 1_000_000,
    )
}

#[test]
fn identical_usage_at_two_request_numbers_pays_each_once_in_either_order() {
    let certificates = [1, 2].map(|n| cert(n, cert_status::ANSWER, 600, 200, 90));
    let contexts = [1, 2].map(|n| sha256(&context_preimage(&a(STREAM), n)));
    assert_ne!(contexts[0], contexts[1]);
    for (i, certificate) in certificates.iter().enumerate() {
        assert_eq!(&certificate.0[36..68], &contexts[i]);
    }
    let bill = |n, cert| {
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(n, cert),
            NOW + 10,
        )
    };
    let price = fixture_amount(&PRICES, 600, 200, 90).unwrap();
    for sequence in [[1, 2], [2, 1]] {
        let mut state = open();
        for n in sequence {
            let certificate = certificates[n - 1].clone();
            let number = n as u64;
            assert_eq!(
                refused(&state, bill(number, certificates[2 - n].clone())),
                status::BAD_CERT
            );
            let (next, out) = ok(&state, bill(number, certificate.clone()));
            let [payment, report] = &out.outbound_intents[..] else {
                panic!("payment and report")
            };
            assert_eq!(payment.destination, seller_at());
            assert_eq!(payment.extra[0].amount, price);
            let closed = ClosedArgs::from_body(&report.body).unwrap();
            assert_eq!((closed.list.rows[0].n, closed.amount), (number, price));
            assert_eq!(refused(&next, bill(number, certificate)), status::CLOSED);
            state = next;
        }
    }
}

#[test]
fn the_stream_pays_at_the_high_sellers_terms_with_cache_write_lines() {
    let mut state = deal(&open());
    let schedule = one_row_rates(
        tee_market_api::Prices {
            input: 500_000_000,
            cached: 250_000_000,
            write_short: 700_000_000,
            write_long: 900_000_000,
            output: 1_000_000_000,
        },
        4096,
    );
    state.terms.seller.rates = schedule;
    let (_, out) = ok(
        &raw(state),
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert_v4(1, 100, 10, 20, 30, 40)),
            NOW,
        ),
    );
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        40 * 500 + 10 * 250 + 20 * 700 + 30 * 900 + 40 * 1000
    );
}

#[test]
fn the_entire_invoiced_amount_reaches_the_wallet_before_any_eligibility_decision() {
    for (input, cached, output) in [(1, 0, 1), (600, 200, 90), (1024, 511, 2)] {
        let payment = fixture_amount(&PRICES, input.into(), cached.into(), output.into()).unwrap();
        let invoice_call = from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, cert_status::ANSWER, input, cached, output)),
            NOW + 10,
        );
        let (after, out) = ok(&open(), invoice_call);
        let [credit, notice] = out.outbound_intents.as_slice() else {
            panic!("payment and report")
        };
        assert_eq!(
            (credit.destination, credit.method_id),
            (seller_at(), method::RECEIVE)
        );
        assert_eq!(credit.extra.len(), 1);
        assert_eq!(
            (credit.extra[0].currency_id, credit.extra[0].amount),
            (SHELL_CURRENCY_ID, payment)
        );
        assert_eq!(notice.method_id, method::MARKET_CLOSED);
        assert_eq!(ClosedArgs::from_body(&notice.body).unwrap().amount, payment);
        assert_eq!(deal(&after).epoch.amount, payment);
        assert!(out.callback_intents.is_empty());
    }
}

fn signed_list(rows: Vec<InvoiceRow>) -> InvoiceArgs {
    let list = InvoiceList { rows };
    let signature = miner()
        .sign(&tee_market_api::invoice_digest(&a(STREAM), &MODEL, &list))
        .to_bytes();
    InvoiceArgs {
        registration: registration(100_000),
        list,
        signature,
    }
}

fn stream_invoice(rows: Vec<InvoiceRow>, last: bool) -> Vec<u8> {
    let mut invoice = signed_list(rows);
    invoice.signature = miner()
        .sign(&tee_market_api::stream_invoice_digest(
            &a(STREAM),
            &MODEL,
            &invoice.list,
            last,
        ))
        .to_bytes();
    tee_market_api::StreamInvoice { invoice, last }.to_body()
}

fn assert_empty_invoice_event(out: &MessageOutput, time: u32, stream: Address) {
    assert_eq!(out.event_intents.len(), 1);
    let e = &out.event_intents[0];
    assert_eq!(e.event_name, event::STREAM_EMPTY_INVOICE);
    assert_eq!(e.topics, vec![stream.0.to_vec()]);
    assert_eq!(
        testing::fields(e),
        vec![(
            "last_activity".into(),
            u64::from(time).to_le_bytes().to_vec()
        )]
    );
    assert_eq!(testing::event_size(e), 109);
}

/// Independent #342 lifecycle at the exact boundary, including signed final
/// declaration, refusal/funding not refreshing the seller and full money flow.
#[test]
fn fresh_stream_seller_liveness_and_signed_final_bill() {
    let mut vectors = alloc::string::String::new();
    let mut save = |name: &str, state: &[u8], c: &Call| {
        vectors.push_str(&testing::vector::<Stream>(
            name,
            state,
            &funded_example(state, c.clone()),
        ));
    };
    let silent = open();
    let seller_early = from(seller_at(), method::STREAM_CLOSE, vec![], NOW + 100);
    save("seller-early-close-refused", &silent, &seller_early);
    assert_eq!(refused(&silent, seller_early), status::NOT_EXPIRED);
    let seller_late = from(seller_at(), method::STREAM_CLOSE, vec![], NOW + 1201);
    save("seller-close-only-after-timeout", &silent, &seller_late);
    assert!(deal(&ok(&silent, seller_late).0).done);
    let request = from(buyer_at(), method::STREAM_CLOSE, vec![], NOW + 100);
    save("buyer-request", &silent, &request);
    let (closing, out) = ok(&silent, request);
    assert_eq!(
        testing::field(&out.event_intents[0], "requested_at"),
        Some((NOW + 100).into())
    );
    assert_eq!(deal(&closing).last_activity, u64::from(NOW));
    assert!(!deal(&closing).done && out.outbound_intents.is_empty());
    let early = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1200);
    save("timeout-exact-boundary", &closing, &early);
    assert_eq!(refused(&closing, early), status::NOT_EXPIRED);
    let late = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1201);
    save("timeout-one-second-later", &closing, &late);
    let (closed, out) = ok(&closing, late);
    assert!(deal(&closed).done);
    assert_eq!(
        refund_payouts(&out),
        [(buyer_at(), BALANCE - PAYOUT_FEE - NOTICE_ROUTES)]
    );
    let heartbeat = from(
        seller_at(),
        method::STREAM_INVOICE,
        stream_invoice(vec![], false),
        NOW + 1201,
    );
    let mut wrong = heartbeat.clone();
    wrong.from = Caller::Internal(buyer_at());
    save("wrong-wallet-heartbeat", &closing, &wrong);
    assert_eq!(refused(&closing, wrong), status::UNAUTHORIZED);
    let mut bad = heartbeat.clone();
    *bad.body.last_mut().unwrap() ^= 1;
    save("bad-signature-heartbeat", &closing, &bad);
    assert_eq!(refused(&closing, bad), status::BAD_CERT);
    save("seller-heartbeat-after-request", &closing, &heartbeat);
    let (alive, out) = ok(&closing, heartbeat);
    let mut expected = deal(&closing);
    expected.last_activity = u64::from(NOW + 1201);
    assert_eq!(deal(&alive), expected);
    assert!(out.outbound_intents.is_empty() && out.outbound_event_reads.is_empty());
    assert_empty_invoice_event(&out, NOW + 1201, a(STREAM));
    let c = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 2401);
    save("heartbeat-extends-exact-boundary", &alive, &c);
    assert_eq!(refused(&alive, c), status::NOT_EXPIRED);
    let c = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 2402);
    save("heartbeat-extends-timeout", &alive, &c);
    assert!(deal(&ok(&alive, c).0).done);
    // The miner signs the final declaration separately: a forged marker
    // must not turn a heartbeat or an ordinary invoice into an end.
    let rows = vec![InvoiceRow::from_tmu5(
        1,
        &cert(1, 1, 600, 200, 90).fields().unwrap(),
    )];
    let ordinary = signed_list(rows.clone());
    let bad_final = tee_market_api::StreamInvoice {
        invoice: ordinary.clone(),
        last: true,
    }
    .to_body();
    let c = from(seller_at(), method::STREAM_INVOICE, bad_final, NOW + 1202);
    save("unsigned-final-marker-rejected", &alive, &c);
    assert_eq!(refused(&alive, c), status::BAD_CERT);
    let c = from(
        seller_at(),
        method::STREAM_INVOICE,
        stream_invoice(rows, true),
        NOW + 1202,
    );
    save("final-paid-bill", &alive, &c);
    let (done, out) = ok(&alive, c.clone());
    let seller_paid = fixture_amount(&PRICES, 600, 200, 90).unwrap();
    let commission = economics::commission_for(seller_paid, terms().commission_bp);
    assert_eq!(
        refund_payouts(&out),
        [
            (seller_at(), seller_paid),
            (
                buyer_at(),
                BALANCE - seller_paid - commission - 2 * PAYOUT_FEE - END_ROUTE - 4 * ROUTE
            )
        ]
    );
    assert_eq!(
        out.outbound_intents
            .iter()
            .filter(|o| o.method_id == method::MARKET_CLOSED)
            .count(),
        1
    );
    assert_eq!(
        out.outbound_intents
            .iter()
            .filter(|o| o.method_id == method::MARKET_ENDED)
            .count(),
        1
    );
    assert_eq!(reports(&out).len(), 1);
    assert_eq!(reports(&out)[0].totals.amount, seller_paid);
    assert_eq!(deal(&done).paid, seller_paid);
    assert!(deal(&done).done && deal(&done).is_closed(1));
    assert_eq!(refused(&done, c), status::CLOSED);
    let final_empty = from(
        seller_at(),
        method::STREAM_INVOICE,
        stream_invoice(vec![], true),
        NOW + 101,
    );
    save("final-empty-bill", &closing, &final_empty);
    let (done, out) = ok(&closing, final_empty);
    assert!(deal(&done).done);
    assert_empty_invoice_event(&out, NOW + 101, a(STREAM));
    assert!(reports(&out).is_empty());
    assert!(out
        .outbound_intents
        .iter()
        .all(|o| o.method_id != method::MARKET_CLOSED));
    assert_eq!(
        refund_payouts(&out),
        [(buyer_at(), BALANCE - PAYOUT_FEE - NOTICE_ROUTES)]
    );
    let mut self_buy = deal(&open());
    self_buy.terms.buyer_wallet = self_buy.terms.seller.wallet;
    let c = from(seller_at(), method::STREAM_CLOSE, vec![], NOW + 100);
    let state = raw(self_buy);
    save("self-buy-buyer-request", &state, &c);
    let (closing, _) = ok(&state, c);
    assert_eq!(deal(&closing).last_activity, u64::from(NOW));
    for (name, reason) in [("legacy-close-none", 0), ("legacy-close-key-change", 1)] {
        let c = from(seller_at(), method::STREAM_CLOSE, vec![reason], NOW + 100);
        save(name, &state, &c);
        assert_eq!(refused(&state, c), status::MALFORMED);
    }
    if let Some(path) = std::env::var_os("MARKET_STREAM_FINAL_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

/// Fresh-package synthetic live session: use the actual deterministic Book
/// deployment address, authenticated handover and the state from each prior call.
#[test]
fn fresh_stream_init_handover_heartbeat_and_final_close_live_session() {
    let t = terms();
    let mut balance = t.deal_money + t.handover_backing;
    let deploy = stream_deploy_call_with_terms(NOW, balance, &t, 31);
    let destination = deploy.to;
    let me = addr(destination);
    let init = testing::init::<Stream>(deploy);
    assert_eq!(init.status_code, 0);
    let mut state = testing::state(&init);
    assert!(!deal(&state).handover_sent);
    let mut vectors = alloc::string::String::new();
    let spent = |output: &MessageOutput| -> u128 {
        output
            .outbound_intents
            .iter()
            .map(|o| {
                o.extra.iter().map(|a| a.amount).sum::<u128>()
                    + if o.method_id == method::MARKET_ENDED {
                        END_ROUTE
                    } else {
                        ROUTE
                    }
            })
            .sum()
    };
    balance -= spent(&init);
    let build = |who, method, body, time, available| {
        let mut c = from(who, method, body, time);
        c.to = destination;
        c.balance = vec![(2, available)];
        c
    };
    let c = build(
        at(STRANGER),
        method::STREAM_CLOSE,
        vec![],
        NOW + 1200,
        balance,
    );
    assert_eq!(refused(&state, c.clone()), status::NOT_EXPIRED);
    vectors.push_str(&testing::vector::<Stream>(
        "live-before-first-handover-boundary",
        &state,
        &c,
    ));
    let h = handover_body(
        me,
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 16],
        &miner(),
    );
    let c = build(seller_at(), method::STREAM_HANDOVER, h, NOW + 1200, balance);
    vectors.push_str(&testing::vector::<Stream>(
        "live-valid-handover",
        &state,
        &c,
    ));
    let (next, out) = ok(&state, c);
    assert!(deal(&next).handover_sent);
    assert_eq!(deal(&next).last_activity, u64::from(NOW + 1200));
    balance -= spent(&out);
    state = next;
    let c = build(
        buyer_at(),
        method::STREAM_CLOSE,
        vec![],
        NOW + 1201,
        balance,
    );
    vectors.push_str(&testing::vector::<Stream>("live-close-request", &state, &c));
    let (next, out) = ok(&state, c);
    assert!(out.outbound_intents.is_empty());
    balance -= spent(&out);
    state = next;
    let signed = |rows, last| {
        let list = InvoiceList { rows };
        let signature = miner()
            .sign(&tee_market_api::stream_invoice_digest(
                &me, &MODEL, &list, last,
            ))
            .to_bytes();
        tee_market_api::StreamInvoice {
            invoice: InvoiceArgs {
                registration: registration(100_000),
                list,
                signature,
            },
            last,
        }
        .to_body()
    };
    let c = build(
        seller_at(),
        method::STREAM_INVOICE,
        signed(vec![], false),
        NOW + 2401,
        balance,
    );
    vectors.push_str(&testing::vector::<Stream>(
        "live-heartbeat-after-1200",
        &state,
        &c,
    ));
    let (next, out) = ok(&state, c);
    assert!(out.outbound_intents.is_empty() && out.outbound_event_reads.is_empty());
    assert_empty_invoice_event(&out, NOW + 2401, me);
    assert_eq!(deal(&next).last_activity, u64::from(NOW + 2401));
    state = next;
    let row = InvoiceRow::chat(1, 600, 0, 0, 0, 0, 200, 3000, 1, 200);
    let c = build(
        seller_at(),
        method::STREAM_INVOICE,
        signed(vec![row], true),
        NOW + 3601,
        balance,
    );
    vectors.push_str(&testing::vector::<Stream>(
        "live-final-paid",
        &state,
        &funded_example(&state, c.clone()),
    ));
    let (done, out) = ok(&state, c);
    assert!(deal(&done).done && deal(&done).is_closed(1));
    assert_eq!(spent(&out), balance);
    assert_eq!(
        out.outbound_intents
            .iter()
            .filter(|o| o.method_id == method::MARKET_ENDED)
            .count(),
        1
    );
    if let Some(path) = std::env::var_os("MARKET_STREAM_SESSION_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn a_self_buy_buyer_close_is_not_a_seller_liveness_message() {
    let mut state = deal(&open());
    state.terms.buyer_wallet = state.terms.seller.wallet;
    let c = from(seller_at(), method::STREAM_CLOSE, vec![], NOW + 100);
    let (closing, _) = ok(&raw(state.clone()), c);
    assert_eq!(deal(&closing).last_activity, state.last_activity);
    assert_eq!(deal(&closing).ends_at, u64::from(NOW + 100));
    let c = from(seller_at(), method::STREAM_CLOSE, vec![1], NOW + 100);
    assert_eq!(refused(&raw(state), c), status::MALFORMED);
}

fn batch_rows(count: usize, first: u64, declined: bool) -> Vec<InvoiceRow> {
    (0..count)
        .map(|i| {
            InvoiceRow::chat(
                first + i as u64,
                if declined { 0 } else { 600 },
                if declined { 0 } else { 90 },
                if declined { 0 } else { 200 },
                0,
                0,
                200,
                3000,
                if declined {
                    4
                } else if i % 2 == 0 {
                    1
                } else {
                    6
                },
                if declined { 502 } else { 200 },
            )
        })
        .collect()
}

#[test]
fn batches_settle_every_row_and_only_one_payment_and_report_at_each_size() {
    for count in [1, 17, 64, 256, 512, 1024] {
        for declined in [false, true] {
            let args = signed_list(batch_rows(count, 1, declined));
            let original = args.to_body();
            let c = from(seller_at(), method::STREAM_INVOICE, original.clone(), NOW);
            let (after, out) = ok(&open(), c.clone());
            assert_eq!(deal(&after).closed_numbers().len(), count);
            // 400*2 + 200*0.5 + 90*8 = 1620, commission ceil(8.1)=9 per answer.
            let amount = if declined { 0 } else { count as u128 * 1620 };
            let fee = if declined { 0 } else { count as u128 * 9 };
            let report = out.outbound_intents.last().unwrap();
            let got = ClosedArgs::from_body(&report.body).unwrap();
            assert_eq!(got.report_hash, sha256(&original[4..]));
            assert_eq!(got.list, args.list);
            assert_eq!(got.amount, amount);
            assert_eq!(report.extra.iter().map(|x| x.amount).sum::<u128>(), fee);
            assert_eq!(out.outbound_intents.len(), if declined { 1 } else { 2 });
            assert_eq!(deal(&after).epoch.amount, amount);
            assert_eq!(deal(&after).epoch.commission, fee);
            assert_eq!(
                deal(&after).epoch.paid_n,
                if declined { 0 } else { count as u32 }
            );
            assert_eq!(
                deal(&after).epoch.refused_n,
                if declined { count as u32 } else { 0 }
            );
            assert_eq!(refused(&after, c), status::CLOSED);
        }
    }
}

#[test]
fn batch_same_window_equivalence_and_partial_funding_follow_row_order() {
    let args = signed_list(batch_rows(17, 1, false));
    let batched = from(seller_at(), method::STREAM_INVOICE, args.to_body(), NOW);
    let (after, _) = ok(&open(), batched.clone());
    let mut singles = open();
    for row in &args.list.rows {
        let c = from(
            seller_at(),
            method::STREAM_INVOICE,
            signed_list(vec![row.clone()]).to_body(),
            NOW,
        );
        singles = ok(&singles, c).0;
    }
    assert_eq!(after, singles);
    let total_due = 1620 * 17;
    for (money, expected, fee) in [
        (0, 0, 0),
        (PAYOUT_FEE + 1620 + 1, 1621, 0),
        (PAYOUT_FEE + total_due + 11, total_due, 11),
        (PAYOUT_FEE + total_due + 9 * 17, total_due, 9 * 17),
    ] {
        let mut c = batched.clone();
        c.balance = vec![(2, economics::invoice_keep() + ROUTE + money)];
        let (after, out) = ok(&open(), c);
        let report = out.outbound_intents.last().unwrap();
        let got = ClosedArgs::from_body(&report.body).unwrap();
        assert_eq!(
            (
                got.amount,
                report.extra.iter().map(|x| x.amount).sum::<u128>()
            ),
            (expected, fee)
        );
        assert_eq!(deal(&after).closed_numbers().len(), 17);
        let allocations = got
            .list
            .allocate(&got.rates, got.commission_bp, expected, fee)
            .unwrap();
        if expected == 1621 {
            assert_eq!(allocations[0], (1620, 0));
            assert_eq!(allocations[1], (1, 0));
            assert_eq!(allocations[2], (0, 0));
        }
    }
}

#[test]
fn batch_rejects_the_whole_list_for_used_or_displaced_rows_and_buyer_refusal_race() {
    let state = open();
    let args = signed_list(batch_rows(17, 1, true));
    let seller = from(seller_at(), method::STREAM_INVOICE, args.to_body(), NOW);
    let buyer = from(
        buyer_at(),
        method::STREAM_REFUSAL,
        refusal(9, cert(9, 4, 0, 0, 0)),
        NOW,
    );
    let (buyer_first, _) = ok(&state, buyer.clone());
    assert_eq!(refused(&buyer_first, seller.clone()), status::CLOSED);
    let (seller_first, _) = ok(&state, seller);
    assert_eq!(refused(&seller_first, buyer), status::CLOSED);
    let mut rows = args.list.rows;
    rows.retain(|row| row.n != 9);
    let (after, _) = ok(
        &buyer_first,
        from(
            seller_at(),
            method::STREAM_INVOICE,
            signed_list(rows).to_body(),
            NOW,
        ),
    );
    assert_eq!(deal(&after).closed_numbers().len(), 17);
    for numbers in [
        vec![1, 1],
        vec![1, WINDOW + 1],
        vec![WINDOW + 1, 1],
        vec![0, 1],
    ] {
        let rows = numbers
            .into_iter()
            .map(|n| InvoiceRow {
                n,
                ..batch_rows(1, 1, false)[0].clone()
            })
            .collect();
        let c = from(
            seller_at(),
            method::STREAM_INVOICE,
            signed_list(rows).to_body(),
            NOW,
        );
        assert_eq!(refused(&state, c), status::CLOSED);
    }
}

#[test]
fn batch_rolls_prior_epoch_once_and_requires_report_and_close_funding() {
    let mut old = deal(&open());
    old.epoch.amount = 99;
    old.epoch.paid_n = 1;
    let state = raw(old.clone());
    let args = signed_list(batch_rows(17, 1, false));
    let later = (old.epoch.epoch + 1) * 300;
    let mut c = from(seller_at(), method::STREAM_INVOICE, args.to_body(), later);
    c.balance = vec![(2, economics::invoice_keep() + 2 * ROUTE - 1)];
    assert_eq!(refused(&state, c.clone()), status::NOT_COVERED);
    c.balance = vec![(2, BALANCE)];
    let (after, out) = ok(&state, c);
    assert_eq!(reports(&out)[0].totals, old.epoch);
    assert_eq!(reports(&out).len(), 1);
    let totals = deal(&after).epoch;
    assert_eq!(totals.epoch, old.epoch.epoch + 1);
    assert_eq!(
        (totals.paid_n, totals.amount, totals.commission),
        (17, 27540, 153)
    );
    assert_eq!(out.outbound_intents.len(), 3);
}

#[test]
fn typed_usage_reports_only_actual_tokens_and_pays_other_units() {
    use tee_market_api::{RateLine, Rates};
    let mut s = deal(&open());
    s.terms.flags = 2;
    s.terms.seller.rates = Rates {
        text_sha256: sha256(&[]),
        lines: [
            (0, 0, 0, 2_000_000),
            (1, 0, 0, 500_000),
            (7, 0, 0, 2_000_000),
            (15, 0, 0, 0),
            (17, 5, 0, 280_000_000_000),
            (18, 5, 0, 168_000_000_000),
            (25, 0, 0, 100_000_005),
        ]
        .into_iter()
        .map(|(kind, size, variant, price)| RateLine {
            kind,
            size,
            variant,
            price,
            up_to: u32::MAX,
        })
        .collect(),
    };
    let state = raw(s);
    let counts = [1000, 200, 40, 1, 8000, 4000, 1];
    let row = InvoiceRow {
        n: 1,
        first_token_ms: 1,
        generation_ms: 2,
        status: 1,
        code: 200,
        usage: counts
            .into_iter()
            .enumerate()
            .map(|(line, count)| LineCount {
                line: line as u16,
                count,
            })
            .collect(),
    };
    let due = 2_912_000_000u128 + 2_000 + 100 + 80 + 100;
    let commission = economics::commission_for(due, 50);
    let mut c = from(
        seller_at(),
        method::STREAM_INVOICE,
        signed_list(vec![row]).to_body(),
        NOW,
    );
    c.balance = vec![(
        2,
        due + commission + economics::invoice_keep() + ROUTE + PAYOUT_FEE,
    )];
    let (after, out) = ok(&state, c);
    let e = deal(&after).epoch;
    assert_eq!(
        (e.input, e.cached, e.output, e.amount, e.commission),
        (1240, 240, 0, due, commission)
    );
    let closed = ClosedArgs::from_body(&out.outbound_intents.last().unwrap().body).unwrap();
    assert_eq!(closed.amount, due);
    let mut close = from(buyer_at(), method::STREAM_CLOSE, vec![], NOW + 301);
    close.balance = vec![(2, BALANCE)];
    let (_, out) = ok(&after, close);
    let paid = reports(&out);
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0].flags, 2);
    assert_eq!(paid[0].totals, e);
}

fn film_rates() -> tee_market_api::Rates {
    use tee_market_api::{RateLine, Rates};
    let lines = (0..17)
        .map(|i| RateLine {
            kind: 17,
            size: (i / 11) as u8,
            variant: (i % 11) as u8,
            up_to: u32::MAX,
            price: 1_000_001,
        })
        .collect();
    Rates {
        text_sha256: sha256(&[]),
        lines,
    }
}
fn film_rows(n: usize, used: usize) -> Vec<InvoiceRow> {
    (1..=n)
        .map(|n| InvoiceRow {
            n: n as u64,
            first_token_ms: 2,
            generation_ms: 3,
            status: 1,
            code: 200,
            usage: (0..used)
                .map(|i| LineCount {
                    line: i as u16,
                    count: 1,
                })
                .collect(),
        })
        .collect()
}
#[test]
fn largest_variable_reports_pay_and_preserve_close_funding_or_refuse_atomically() {
    let mut stream = deal(&open());
    stream.terms.flags = 2;
    stream.terms.seller.rates = film_rates();
    let state = raw(stream);
    for (count, used, expected_len) in [(1024, 7, 64955), (529, 17, 65510)] {
        let invoice = signed_list(film_rows(count, used));
        let due = (count * used) as u128;
        let fee = count as u128; // each per-row commission ceil(1..17 *50bp)=1
        let mut c = from(seller_at(), method::STREAM_INVOICE, invoice.to_body(), NOW);
        c.balance = vec![(
            2,
            due + fee + economics::invoice_keep() + ROUTE + PAYOUT_FEE,
        )];
        let (after, out) = ok(&state, c);
        let report = out.outbound_intents.last().unwrap();
        assert_eq!(report.body.len(), expected_len);
        assert_eq!(ClosedArgs::from_body(&report.body).unwrap().amount, due);
        assert_eq!(report.extra, shell(fee));
        let e = deal(&after).epoch;
        assert_eq!(
            (e.input, e.cached, e.output, e.amount, e.commission),
            (0, 0, 0, due, fee)
        );
        assert_eq!(
            c_balance_after(
                &out,
                due + fee + economics::invoice_keep() + ROUTE + PAYOUT_FEE
            ),
            economics::invoice_keep()
        );
    }
    let invoice = signed_list(film_rows(530, 17));
    assert_eq!(
        refused(
            &state,
            from(seller_at(), method::STREAM_INVOICE, invoice.to_body(), NOW)
        ),
        status::MALFORMED
    );
}
fn c_balance_after(out: &MessageOutput, balance: u128) -> u128 {
    balance - sent_shell(out) - ROUTE
}

#[test]
fn seller_backing_above_the_variable_minimum_never_appears_as_buyer_credit() {
    let mut terms = terms();
    terms.seller.rates = film_rates();
    terms.flags = 2;
    let minimum = economics::deal_network_fee_for_rates(&terms.seller.rates);
    terms.handover_backing = minimum + 12345;
    let money = 123_456_789;
    terms.deal_money = money;
    let balance = money + terms.handover_backing;
    let output = testing::init::<Stream>(stream_deploy_call_with_terms(NOW, balance, &terms, 1));
    assert_eq!(output.status_code, 0);
    let state = testing::state(&output);
    assert_eq!(deal(&state).funded, money);
    assert_eq!(
        testing::field(&output.event_intents[0], "amount"),
        Some(money)
    );
    for notice in &output.outbound_intents {
        let notice = DealOpenedArgs::from_body(&notice.body).unwrap();
        assert_eq!((notice.money, notice.flags), (money, 2));
    }
    let handover = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 16],
        &miner(),
    );
    let mut c = from(seller_at(), method::STREAM_HANDOVER, handover, NOW);
    c.balance = vec![(2, balance)];
    let (_, out) = ok(&state, c);
    assert_eq!(
        refund_payouts(&out),
        [(seller_at(), terms.handover_backing - PAYOUT_FEE)]
    );
}

fn long_film_rates(count: usize) -> tee_market_api::Rates {
    use tee_market_api::{RateLine, Rates};
    Rates {
        text_sha256: sha256(&[]),
        lines: (1..=count)
            .map(|i| RateLine {
                kind: 17,
                size: 0,
                variant: 0,
                up_to: i as u32,
                price: 1_000_001,
            })
            .collect(),
    }
}
#[test]
fn pricing_long_schedule_and_maximum_rows_fit_exact_report_boundary() {
    for (count, len) in [(2000, 57836), (2513, 65531)] {
        let mut s = deal(&open());
        s.terms.flags = 2;
        s.terms.seller.rates = long_film_rates(count);
        let (after, out) = ok(
            &raw(s),
            from(
                seller_at(),
                method::STREAM_INVOICE,
                signed_list(film_rows(1024, 1)).to_body(),
                NOW,
            ),
        );
        let report = out.outbound_intents.last().unwrap();
        assert_eq!(report.body.len(), len);
        assert_eq!(ClosedArgs::from_body(&report.body).unwrap().amount, 1024);
        assert_eq!(deal(&after).epoch.amount, 1024);
    }
    let mut s = deal(&open());
    s.terms.flags = 2;
    s.terms.seller.rates = long_film_rates(2514);
    assert_eq!(
        refused(
            &raw(s),
            from(
                seller_at(),
                method::STREAM_INVOICE,
                signed_list(film_rows(1024, 1)).to_body(),
                NOW
            )
        ),
        status::MALFORMED
    );
}

fn input_length_state(kind: u8) -> Vec<u8> {
    use tee_market_api::{RateLine, Rates};
    let mut s = deal(&open());
    s.terms.flags = if kind == 20 { 3 } else { 4 };
    s.terms.seller.rates = Rates {
        text_sha256: sha256(&[]),
        lines: vec![
            RateLine {
                kind,
                size: 0,
                variant: 0,
                up_to: 1000,
                price: 1_000_000,
            },
            RateLine {
                kind,
                size: 0,
                variant: 0,
                up_to: u32::MAX,
                price: 2_500_000,
            },
        ],
    };
    raw(s)
}
fn length_row(n: u64, line: u16, count: u32) -> InvoiceRow {
    InvoiceRow {
        n,
        first_token_ms: 1,
        generation_ms: 2,
        status: 1,
        code: 200,
        usage: vec![LineCount { line, count }],
    }
}
fn mixed_length_state() -> Vec<u8> {
    use tee_market_api::{RateLine, Rates};
    let mut s = deal(&open());
    s.terms.flags = 3;
    s.terms.seller.rates = Rates {
        text_sha256: sha256(&[]),
        lines: vec![
            RateLine {
                kind: 19,
                size: 0,
                variant: 0,
                up_to: 1000,
                price: 1_000_000,
            },
            RateLine {
                kind: 19,
                size: 0,
                variant: 0,
                up_to: u32::MAX,
                price: 2_500_000,
            },
            RateLine {
                kind: 20,
                size: 0,
                variant: 0,
                up_to: 1000,
                price: 3_000_000,
            },
            RateLine {
                kind: 20,
                size: 0,
                variant: 0,
                up_to: u32::MAX,
                price: 4_000_000,
            },
        ],
    };
    raw(s)
}
fn mixed_length_row(input_line: u16) -> InvoiceRow {
    let mut row = length_row(1, 0, 10);
    row.usage.push(LineCount {
        line: input_line,
        count: 1501,
    });
    row
}
#[test]
fn signed_input_only_media_lengths_pay_the_selected_tier_and_reject_wrong_tiers() {
    // Method 3: input sound duration. Method 4: input characters.
    // The second row's bill is floor(1501*2.5)=3752; commission is
    // ceil(3752*0.005)=19. The first is 1000 and 5 respectively.
    for kind in [20, 21] {
        let state = input_length_state(kind);
        let args = signed_list(vec![length_row(1, 0, 1000), length_row(2, 1, 1501)]);
        let mut call = from(seller_at(), method::STREAM_INVOICE, args.to_body(), NOW);
        call.balance = vec![(
            2,
            4752 + 24 + economics::invoice_keep() + ROUTE + PAYOUT_FEE,
        )];
        let (after, out) = ok(&state, call);
        let report = out.outbound_intents.last().unwrap();
        let closed = ClosedArgs::from_body(&report.body).unwrap();
        assert_eq!(closed.amount, 4752);
        assert_eq!(closed.list, args.list);
        assert_eq!(report.extra, shell(24));
        assert_eq!(refund_payouts(&out), [(seller_at(), 4752)]);
        let e = deal(&after).epoch;
        assert_eq!(
            (
                e.input,
                e.cached,
                e.output,
                e.amount,
                e.commission,
                e.paid_n
            ),
            (0, 0, 0, 4752, 24, 2)
        );
        assert_eq!(deal(&after).closed_numbers(), [1, 2]);
        for (line, count) in [(0, 1501), (1, 1000)] {
            assert_eq!(
                refused(
                    &state,
                    from(
                        seller_at(),
                        method::STREAM_INVOICE,
                        signed_list(vec![length_row(1, line, count)]).to_body(),
                        NOW
                    )
                ),
                status::BAD_CERT
            );
        }
    }
}
#[test]
fn signed_media_result_length_takes_precedence_over_the_input_length() {
    let state = mixed_length_state();
    // Both lines use the result length of 10 ms; the input's own 1,501 ms
    // must not choose its second tier. Due = 10*1 + 1501*3 = 4513.
    let signed = signed_list(vec![mixed_length_row(2)]);
    let (after, out) = ok(
        &state,
        from(seller_at(), method::STREAM_INVOICE, signed.to_body(), NOW),
    );
    let e = deal(&after).epoch;
    assert_eq!(
        (e.input, e.cached, e.output, e.amount, e.commission),
        (0, 0, 0, 4513, 23)
    );
    assert_eq!(refund_payouts(&out), [(seller_at(), 4513)]);
    assert_eq!(
        refused(
            &state,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                signed_list(vec![mixed_length_row(3)]).to_body(),
                NOW
            )
        ),
        status::BAD_CERT
    );
}

#[test]
fn native_report_is_funded_by_deal_and_never_by_invoice_or_refusal_caller() {
    for state in [open(), covered_open()] {
        let s = deal(&state);
        let covered = s.terms.covered.is_some();
        let body = invoice(1, cert(1, cert_status::ANSWER, 600, 200, 90));
        let list = StreamInvoice::from_body(&body).unwrap().invoice.list;
        let reserve =
            economics::book_report_funding_with_coverage(&s.terms.seller.rates, &list, covered);
        let due = list.rows[0].due(&s.terms.seller.rates).unwrap();
        let commission = economics::commission_for(due, s.terms.commission_bp);
        let prior = economics::invoice_keep() + PAYOUT_FEE + due + commission;
        let mut c = from(seller_at(), method::STREAM_INVOICE, body, NOW);
        // An underfunded deal cannot consume the row or spend its final close budget.
        c.balance = vec![(2, economics::invoice_keep() + reserve - 1)];
        let rejected = testing::call::<Stream>(&state, c.clone());
        assert_eq!(rejected.status_code, status::NOT_COVERED);
        assert!(rejected.outbound_intents.is_empty() && rejected.state_update.is_none());
        // Neither overpayment nor the previous separate exact attachment is accepted.
        for wrong in [1, reserve, reserve + 1] {
            c.value = vec![(2, wrong)];
            c.balance = vec![(2, prior + reserve + wrong)];
            let rejected = testing::call::<Stream>(&state, c.clone());
            assert_eq!(rejected.status_code, status::NOT_COVERED);
            assert!(rejected.outbound_intents.is_empty() && rejected.state_update.is_none());
        }
        c.value.clear();
        c.balance = vec![(2, prior + reserve)];
        let out = testing::call::<Stream>(&state, c.clone());
        assert_eq!(out.status_code, 0);
        assert_eq!(refund_payouts(&out), [(seller_at(), due)]);
        let report = out
            .outbound_intents
            .iter()
            .find(|o| o.method_id == method::MARKET_CLOSED)
            .unwrap();
        assert_eq!(report.extra, shell(commission));
        assert_eq!(report.fuel_fee_shells, reserve - common::DELIVERY_FEE);
        let after = testing::state(&out);
        assert_eq!(deal(&after).funded, s.funded);
        assert_eq!(deal(&after).paid, s.paid + due);
        assert_eq!(
            testing::call::<Stream>(&after, c).status_code,
            status::CLOSED
        );

        let body = refusal(2, cert(2, cert_status::REFUSED, 0, 0, 0));
        let args = RefusalArgs::from_body(&body).unwrap();
        let list = InvoiceList {
            rows: vec![InvoiceRow::from_tmu5(args.n, &args.cert.fields().unwrap())],
        };
        let reserve =
            economics::book_report_funding_with_coverage(&s.terms.seller.rates, &list, covered);
        let mut c = from(buyer_at(), method::STREAM_REFUSAL, body, NOW + 1);
        c.balance = vec![(2, economics::invoice_keep() + reserve - 1)];
        let rejected = testing::call::<Stream>(&after, c.clone());
        assert_eq!(rejected.status_code, status::NOT_COVERED);
        assert!(rejected.outbound_intents.is_empty() && rejected.state_update.is_none());
        c.value = vec![(2, 1)];
        c.balance = vec![(2, economics::invoice_keep() + reserve + 1)];
        let rejected = testing::call::<Stream>(&after, c.clone());
        assert_eq!(rejected.status_code, status::NOT_COVERED);
        assert!(rejected.outbound_intents.is_empty() && rejected.state_update.is_none());
        c.value.clear();
        c.balance = vec![(2, economics::invoice_keep() + reserve)];
        let out = testing::call::<Stream>(&after, c);
        assert_eq!(out.status_code, 0);
        let [report] = out.outbound_intents.as_slice() else {
            panic!("one refusal report")
        };
        assert_eq!(report.method_id, method::MARKET_CLOSED);
        assert!(report.extra.is_empty());
        assert_eq!(report.fuel_fee_shells, reserve - common::DELIVERY_FEE);
        let refused = deal(&testing::state(&out));
        assert_eq!(refused.funded, s.funded);
        assert_eq!(refused.paid, s.paid + due);
        // Current seller-only close timeout is unchanged by a buyer refusal.
        assert_eq!(refused.last_activity, deal(&after).last_activity);
    }
}

#[test]
fn one_deal_funds_multiple_reports_refusal_and_terminal_invoice_once() {
    // Use direct native inputs, no test balance top-up helper and no
    // incoming value on any invoice/refusal. The only budget is the deal.
    let mut state = open();
    let initial = deal(&state);
    let rates = initial.terms.seller.rates.clone();
    let row = |n| InvoiceRow::chat_with(&rates, n, 600, 200, 90, 0, 0, 1, 2, 1, 200).unwrap();
    let make = |n| stream_invoice(vec![row(n)], false);
    let refused_body = refusal(3, cert(3, cert_status::REFUSED, 0, 0, 0));
    let args = RefusalArgs::from_body(&refused_body).unwrap();
    let refused_list = InvoiceList {
        rows: vec![InvoiceRow::from_tmu5(args.n, &args.cert.fields().unwrap())],
    };
    let report = economics::book_report_funding(&rates, &InvoiceList { rows: vec![row(1)] });
    let refusal_report = economics::book_report_funding(&rates, &refused_list);
    let due = row(1).due(&rates).unwrap();
    let fee = economics::commission_for(due, initial.terms.commission_bp);
    let surplus = 987_654_321u128;
    let mut balance = economics::invoice_keep()
        + 3 * (report + PAYOUT_FEE + due + fee)
        + refusal_report
        + ROUTE
        + surplus;
    let initial_balance = balance;
    let mut vectors = alloc::string::String::new();
    let mut sum_pay = 0;
    let mut sum_commission = 0;
    let mut sum_reports = 0;
    let mut work_packets = 0;
    for (name, body, who, m, time) in [
        (
            "deal-invoice-one",
            make(1),
            seller_at(),
            method::STREAM_INVOICE,
            NOW,
        ),
        (
            "deal-invoice-two",
            make(2),
            seller_at(),
            method::STREAM_INVOICE,
            NOW,
        ),
        (
            "deal-buyer-refusal",
            refused_body,
            buyer_at(),
            method::STREAM_REFUSAL,
            NOW + 1,
        ),
        (
            "deal-final-later-epoch",
            stream_invoice(vec![row(4)], true),
            seller_at(),
            method::STREAM_INVOICE,
            NOW + 300,
        ),
    ] {
        let mut c = from(who, m, body, time);
        c.value.clear();
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        c.fuel = 12 * tee_market_api::FEE_UNIT;
        let out = testing::call::<Stream>(&state, c.clone());
        assert_eq!(out.status_code, 0, "{name}");
        vectors.push_str(&testing::vector::<Stream>(name, &state, &c));
        let reports: Vec<_> = out
            .outbound_intents
            .iter()
            .filter(|o| o.method_id == method::MARKET_CLOSED)
            .collect();
        assert_eq!(reports.len(), 1);
        let closed = ClosedArgs::from_body(&reports[0].body).unwrap();
        let actual_report = reports[0].fuel_fee_shells + common::DELIVERY_FEE;
        assert_eq!(
            actual_report,
            economics::book_report_funding(&closed.rates, &closed.list)
        );
        let actual_commission: u128 = reports[0].extra.iter().map(|c| c.amount).sum();
        let actual_pay = closed.amount;
        assert_eq!(
            (actual_pay, actual_commission),
            if m == method::STREAM_REFUSAL {
                (0, 0)
            } else {
                (due, fee)
            }
        );
        sum_pay += actual_pay;
        sum_commission += actual_commission;
        sum_reports += actual_report;
        work_packets += out
            .outbound_intents
            .iter()
            .filter(|o| o.method_id == method::WALLET_PAID)
            .count();
        // Conservative G6 native reserve commitment: actual receiver charge
        // may be lower, but each outgoing effect is reserved exactly once.
        let sent: u128 = out
            .outbound_intents
            .iter()
            .map(|o| {
                o.extra.iter().map(|x| x.amount).sum::<u128>()
                    + if o.fuel_fee_shells > 0 {
                        o.fuel_fee_shells + common::DELIVERY_FEE
                    } else {
                        0
                    }
            })
            .sum();
        balance = balance.checked_sub(sent).expect("deal funds all effects");
        state = testing::state(&out);
        assert_eq!(deal(&state).funded, initial.funded);
        assert_eq!(deal(&state).paid, initial.paid + sum_pay);
        if !deal(&state).done {
            assert!(balance >= economics::invoice_keep());
        }
    }
    assert!(deal(&state).done);
    assert_eq!(
        (sum_pay, sum_commission, sum_reports, work_packets),
        (3 * due, 3 * fee, 3 * report + refusal_report, 2)
    );
    assert_eq!(
        balance, 0,
        "terminal effects distribute existing budget exactly once, initial {initial_balance}"
    );
    if let Some(path) = std::env::var_os("STREAM_DEAL_REPORT_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn topup_return_reserve_never_becomes_principal_and_refusal_returns_all() {
    let state = open();
    let principal = 123;
    let reserve = tee_market_api::STREAM_FUND_RETURN_FUNDING;
    let mut c = from(common::avm(book()), method::STREAM_FUND, fund_body(), NOW);
    c.value = vec![(2, reserve - 1)];
    c.balance = vec![(2, BALANCE + reserve - 1)];
    let rejected = testing::call::<Stream>(&state, c.clone());
    assert_eq!(rejected.status_code, status::NOT_COVERED);
    assert!(rejected.state_update.is_none() && rejected.outbound_intents.is_empty());
    c.value = vec![(2, reserve + principal)];
    c.balance = vec![(2, BALANCE + reserve + principal)];
    let out = testing::call::<Stream>(&state, c.clone());
    assert_eq!(out.status_code, 0);
    assert_eq!(
        deal(&testing::state(&out)).funded,
        deal(&state).funded + principal
    );
    assert!(out.outbound_intents.is_empty());
    let mut d = deal(&state);
    d.ends_at = NOW.into();
    let closing = raw(d);
    let out = testing::call::<Stream>(&closing, c);
    assert_eq!(out.status_code, 0);
    assert_eq!(refund_payouts(&out), [(buyer_at(), principal)]);
    assert_eq!(testing::state(&out), closing);
}

#[cfg(feature = "provider-eligibility-prototype")]
mod minute_packet_tests {
    use super::*;
    use tee_market_api::provider_minutes::{
        MinuteBuckets, MinuteTotals, PaidMinutes, PaidPacket, MINUTE_PACKET_SUFFIX_BYTES,
    };

    fn minute_state(raw: &[u8]) -> (StreamState, MinuteBuckets) {
        let (s, m) = MinuteState::decode(&raw[1..]).unwrap();
        (s, *m.buckets().expect("fresh tagged stream"))
    }
    fn legacy_state(raw: &[u8]) -> Vec<u8> {
        super::raw(minute_state(raw).0)
    }
    fn actual_call(
        to: AccountAddress,
        from_: AccountAddress,
        method_: u64,
        body: Vec<u8>,
        time: u32,
    ) -> Call {
        let mut c = from(from_, method_, body, time);
        c.to = to;
        c
    }
    fn actual_certificate(target: Address, n: u64, status_: u8, input: u32) -> Certificate {
        let mut t = cert(
            n,
            status_,
            input,
            0,
            if status_ == cert_status::REFUSED {
                0
            } else {
                3
            },
        )
        .fields()
        .unwrap();
        t.context = sha256(&context_preimage(&target, n));
        signed(&t)
    }
    fn actual_invoice(target: Address, rows: Vec<InvoiceRow>, last: bool) -> Vec<u8> {
        let list = InvoiceList { rows };
        let signature = miner()
            .sign(&sha256(&tee_market_api::stream_invoice_preimage(
                &target, &MODEL, &list, last,
            )))
            .to_bytes();
        StreamInvoice {
            invoice: InvoiceArgs {
                registration: registration(100_000),
                list,
                signature,
            },
            last,
        }
        .to_body()
    }
    fn row(target: Address, n: u64, input: u32) -> InvoiceRow {
        InvoiceRow::from_tmu5(
            n,
            &actual_certificate(target, n, cert_status::ANSWER, input)
                .fields()
                .unwrap(),
        )
    }
    fn paid_packet(out: &MessageOutput) -> PaidMinutes<PaidArgs> {
        let messages = out
            .outbound_intents
            .iter()
            .filter(|o| o.method_id == method::WALLET_PAID)
            .collect::<Vec<_>>();
        let [m] = messages.as_slice() else {
            panic!("single existing packet")
        };
        assert_eq!(m.destination, seller_at());
        assert_eq!(m.fuel_fee_shells, FUEL);
        assert!(m.extra.is_empty());
        let PaidPacket::Minutes(p) = PaidPacket::<PaidArgs>::from_body(&m.body).unwrap() else {
            panic!("minutes wire")
        };
        p
    }
    // Compare every financial/message/event effect against the same legacy
    // input after removing ONLY the new packet suffix and state extension.
    fn parity(tagged: &[u8], legacy: &[u8], c: Call) -> (Vec<u8>, Vec<u8>, MessageOutput) {
        let (next, out) = ok(tagged, c.clone());
        let (old_next, old) = ok(legacy, c);
        assert_eq!(legacy_state(&next), old_next);
        let mut normalized = out.clone();
        normalized.state_update = old.state_update.clone();
        for m in &mut normalized.outbound_intents {
            if m.method_id == method::WALLET_PAID {
                let PaidPacket::Minutes(p) = PaidPacket::<PaidArgs>::from_body(&m.body).unwrap()
                else {
                    panic!("new packet")
                };
                let old_body = p.report.to_body();
                assert_eq!(m.body.len(), old_body.len() + MINUTE_PACKET_SUFFIX_BYTES);
                m.body = old_body;
            }
        }
        assert_eq!(normalized, old);
        (next, old_next, out)
    }
    fn save_vector(name: &str, state: &[u8], c: &Call, expected: &MessageOutput) {
        use std::{fs::OpenOptions, io::Write};
        let Some(path) = std::env::var_os("STREAM_MINUTE_VECTORS") else {
            return;
        };
        let c = funded_example(state, c.clone());
        let input = testing::raw_input(state, &c);
        let output = Stream::process_message(decode_message_input(&input).unwrap());
        assert_eq!(&output, expected);
        let raw = encode_message_output(&output).unwrap();
        let hex = |b: &[u8]| {
            b.iter()
                .map(|x| alloc::format!("{x:02x}"))
                .collect::<alloc::string::String>()
        };
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(file,"{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}",hex(&input),hex(&raw)).unwrap();
    }
    fn fresh_native() -> (AccountAddress, Vec<u8>, Vec<u8>) {
        // Actually create a Stream at the native K1 address, at the beginning
        // of a 300s epoch. Subsequent signatures bind this exact address.
        let deploy = stream_deploy_call(900, BALANCE);
        let to = deploy.to;
        let address = addr(to);
        let out = testing::init::<Stream>(deploy);
        assert_eq!(out.status_code, 0);
        let tagged = testing::state(&out);
        let legacy = legacy_state(&tagged);
        assert_eq!(tagged.len(), legacy.len() + 324);
        assert_eq!(minute_state(&tagged).1, MinuteBuckets::default());
        assert!(tagged.len() as u128 + 59 <= economics::stream_rent_bytes(&terms().seller.rates));
        let handover = handover_body(
            address,
            b"tee-market/v1/handover\0",
            &[7; 32],
            &[8; 16],
            &miner(),
        );
        let (tagged, legacy, _) = parity(
            &tagged,
            &legacy,
            actual_call(to, seller_at(), method::STREAM_HANDOVER, handover, 901),
        );
        (to, tagged, legacy)
    }
    #[test]
    fn actual_accepted_invoice_minutes_preserve_one_packet_and_all_legacy_finance() {
        let (to, mut tagged, mut legacy) = fresh_native();
        if let Some(path) = std::env::var_os("STREAM_MINUTE_VECTORS") {
            let _ = std::fs::remove_file(path);
        }
        let address = addr(to);
        let mut expected = [MinuteTotals::default(); 5];
        let mut before = MinuteTotals::default();
        // Two invoices in one minute, exact minute boundary, later minutes,
        // and a multi-row invoice. Buckets use native acceptance time.
        for (n, time, inputs) in [
            (1, 905, vec![13]),
            (2, 959, vec![17]),
            (3, 960, vec![19]),
            (4, 1019, vec![23]),
            (5, 1020, vec![29]),
            (6, 1081, vec![31]),
            (7, 1140, vec![37, 41]),
            (9, 1199, vec![43]),
        ] {
            let rows = inputs
                .into_iter()
                .enumerate()
                .map(|(i, input)| row(address, n + i as u64, input))
                .collect();
            let c = actual_call(
                to,
                seller_at(),
                method::STREAM_INVOICE,
                actual_invoice(address, rows, false),
                time,
            );
            let (next, old, out) = parity(&tagged, &legacy, c.clone());
            save_vector(&alloc::format!("minute-invoice-{n}"), &tagged, &c, &out);
            assert!(out
                .outbound_intents
                .iter()
                .all(|m| m.method_id != method::WALLET_PAID));
            let (s, m) = minute_state(&next);
            let current = MinuteTotals::from_epoch(&s.epoch);
            let delta = current.checked_sub(before).unwrap();
            assert!(delta.amount > 0 && delta.paid_n > 0);
            before = current;
            let slot = ((time - 900) / 60) as usize;
            expected[slot] = expected[slot].checked_add(delta).unwrap();
            assert_eq!(m, MinuteBuckets(expected));
            // Replaying the same accepted invoice cannot add another bucket.
            assert_eq!(refused(&next, c), status::CLOSED);
            tagged = next;
            legacy = old;
        }
        // Refused report and empty heartbeat carry no paid amount.
        let cert = actual_certificate(address, 10, cert_status::REFUSED, 0);
        let (next, old, _) = parity(
            &tagged,
            &legacy,
            actual_call(
                to,
                buyer_at(),
                method::STREAM_REFUSAL,
                refusal(10, cert),
                1199,
            ),
        );
        tagged = next;
        legacy = old;
        let refused = MinuteTotals::from_epoch(&deal(&legacy).epoch)
            .checked_sub(before)
            .unwrap();
        assert_eq!(
            refused,
            MinuteTotals {
                refused_n: 1,
                ..Default::default()
            }
        );
        expected[4] = expected[4].checked_add(refused).unwrap();
        let (next, old, _) = parity(
            &tagged,
            &legacy,
            actual_call(
                to,
                seller_at(),
                method::STREAM_INVOICE,
                actual_invoice(address, vec![], false),
                1199,
            ),
        );
        tagged = next;
        legacy = old;
        assert_eq!(minute_state(&tagged).1, MinuteBuckets(expected));
        let aggregate = deal(&legacy).epoch;
        assert_eq!(MinuteBuckets(expected).validate(&aggregate), Ok(()));
        let mut c = actual_call(
            to,
            common::avm(book()),
            method::STREAM_FUND,
            fund_body(),
            1200,
        );
        c.value = vec![(SHELL_CURRENCY_ID, 1)];
        let (next, old, out) = parity(&tagged, &legacy, c.clone());
        save_vector("minute-rollover", &tagged, &c, &out);
        let packet = paid_packet(&out);
        assert_eq!(packet.report.totals, aggregate);
        assert_eq!(packet.minutes, MinuteBuckets(expected));
        assert_eq!(packet.covered_through, 1200);
        assert_eq!(minute_state(&next).1, MinuteBuckets::default());
        assert_eq!(deal(&next).epoch.epoch, 4);
        // Exactly the previous 300s aggregate, not a series of sends.
        assert_eq!(
            out.outbound_intents
                .iter()
                .filter(|o| o.method_id == method::WALLET_PAID)
                .count(),
            1
        );
        let (next, old, _) = parity(
            &next,
            &old,
            actual_call(
                to,
                seller_at(),
                method::STREAM_INVOICE,
                actual_invoice(address, vec![row(address, 11, 47)], false),
                1225,
            ),
        );
        let first = MinuteTotals::from_epoch(&deal(&next).epoch);
        let final_call = actual_call(
            to,
            seller_at(),
            method::STREAM_INVOICE,
            actual_invoice(address, vec![row(address, 12, 53)], true),
            1265,
        );
        let (done, old_done, out) = parity(&next, &old, final_call.clone());
        save_vector("minute-terminal-partial", &next, &final_call, &out);
        let terminal = paid_packet(&out);
        assert_eq!(terminal.covered_through, 1266);
        assert_eq!(terminal.minutes.0[0], first);
        assert!(terminal.minutes.0[1].amount > 0);
        assert_eq!(terminal.minutes.0[2..], [MinuteTotals::default(); 3]);
        assert_eq!(terminal.minutes.validate(&terminal.report.totals), Ok(()));
        assert_eq!(
            MinuteBuckets::interval(4, 1, terminal.covered_through),
            Ok(Some((1260, 1266)))
        );
        assert!(deal(&done).done && deal(&old_done).done);
        assert_eq!(minute_state(&done).1, MinuteBuckets::default());
    }
    #[test]
    fn tagged_underfunded_roll_and_legacy_untagged_keep_old_behavior() {
        let (to, tagged, legacy) = fresh_native();
        let address = addr(to);
        let (tagged, legacy, _) = parity(
            &tagged,
            &legacy,
            actual_call(
                to,
                seller_at(),
                method::STREAM_INVOICE,
                actual_invoice(address, vec![row(address, 1, 13)], false),
                905,
            ),
        );
        assert!(minute_state(&tagged).1 .0[0].amount > 0);
        assert!(MinuteState::decode(&legacy[1..])
            .unwrap()
            .1
            .buckets()
            .is_none());
        let handover = handover_body(
            address,
            b"tee-market/v1/handover\0",
            &[7; 32],
            &[8; 16],
            &miner(),
        );
        let mut c = actual_call(to, seller_at(), method::STREAM_HANDOVER, handover, 1200);
        c.balance = vec![(SHELL_CURRENCY_ID, 0)];
        let (next, old, out) = parity(&tagged, &legacy, c);
        assert!(out
            .outbound_intents
            .iter()
            .all(|m| m.method_id != method::WALLET_PAID));
        assert_eq!(minute_state(&next).1, MinuteBuckets::default());
        assert!(MinuteState::decode(&old[1..])
            .unwrap()
            .1
            .buckets()
            .is_none());
        // Malformed local suffix never replaces the exact old aggregate.
        let mut corrupt = tagged.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let c = actual_call(
            to,
            seller_at(),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            906,
        );
        assert_eq!(refused(&corrupt, c), status::MALFORMED);
    }
    #[test]
    fn tagged_maximum_existing_terms_retains_original_8_byte_rent_margin() {
        // Same maximum lawful shape already covered by legacy state codec
        // tests (covered+protected, 255-byte canonical provider, 3 rates).
        let mut t = deal(&covered_open()).terms;
        t.seller.rates = rates(&[100, 200, 300]);
        t.seller.provider = [b"https://a.example/".as_slice(), &vec![b'a'; 255 - 18]].concat();
        t.protected = Some(tee_market_api::Protected {
            tee_profile_sha256: [0x61; 32],
            offer_evidence_sha256: [0x62; 32],
        });
        assert_eq!(t.seller.provider.len(), 255);
        assert!(tee_market_api::canonical_endpoint(&t.seller.provider));
        assert!(t.seller.rates.valid());
        let deploy = stream_deploy_call_with_terms(900, BALANCE, &t, 1);
        let to = deploy.to;
        let out = testing::init::<Stream>(deploy);
        assert_eq!(out.status_code, 0);
        let tagged = testing::state(&out);
        let legacy = legacy_state(&tagged);
        assert_eq!(legacy.len(), 1460);
        assert_eq!(tagged.len(), 1784);
        let bound = economics::stream_rent_bytes(&t.seller.rates);
        assert_eq!(tee_market_api::STREAM_EXTRA_RENT_BYTES, 324);
        assert_eq!(bound, 1559 + 324);
        // Owner-approved native storage reserve only: original horizon and
        // 8-byte conservative terminal margin stay unchanged.
        assert_eq!(bound - (tagged.len() as u128 + 59), 40);
        let c = actual_call(to, at(STRANGER), method::STREAM_CLOSE, vec![], 2101);
        let (done, old, _) = parity(&tagged, &legacy, c);
        assert!(deal(&done).done);
        assert!(deal(&done).remaining_allocations.is_some());
        assert_eq!(old.len(), 1492);
        assert_eq!(done.len(), 1816);
        assert_eq!(bound - (done.len() as u128 + 59), 8);
        eprintln!("max valid Stream native state: init {}B, terminal {}B, reserve {bound}B, overhead59B, margins init40/terminal8B",tagged.len(),done.len());
    }
    #[test]
    fn two_invoices_in_same_native_second_close_with_one_exact_packet() {
        let (to, tagged, legacy) = fresh_native();
        let address = addr(to);
        let time = 905;
        let first = actual_call(
            to,
            seller_at(),
            method::STREAM_INVOICE,
            actual_invoice(address, vec![row(address, 1, 17)], false),
            time,
        );
        let (tagged, legacy, out) = parity(&tagged, &legacy, first);
        assert!(!out
            .outbound_intents
            .iter()
            .any(|o| o.method_id == method::WALLET_PAID));
        let final_call = actual_call(
            to,
            seller_at(),
            method::STREAM_INVOICE,
            actual_invoice(address, vec![row(address, 2, 23)], true),
            time,
        );
        let (done, old, out) = parity(&tagged, &legacy, final_call.clone());
        assert!(deal(&done).done && deal(&old).done);
        let notices: Vec<_> = out
            .outbound_intents
            .iter()
            .filter(|o| o.method_id == method::WALLET_DEAL_ENDED)
            .collect();
        assert_eq!(notices.len(), 2);
        assert_eq!(notices[0].destination, buyer_at());
        assert_eq!(notices[1].destination, seller_at());
        assert!(notices
            .iter()
            .all(|n| n.extra.is_empty() && n.fuel_fee_shells == common::FUEL));
        assert_eq!(
            out.outbound_intents
                .iter()
                .filter(|o| o.method_id == method::MARKET_ENDED)
                .count(),
            1
        );
        let p = paid_packet(&out);
        assert_eq!(p.covered_through, time + 1);
        assert_eq!(
            MinuteBuckets::interval(p.report.totals.epoch, 0, p.covered_through),
            Ok(Some((900, 906)))
        );
        assert_eq!(p.minutes.0[0].paid_n, 2);
        assert!(p.minutes.0[1..].iter().all(|m| m.is_empty()));
        assert_eq!(
            p.minutes.total().unwrap().to_epoch(p.report.totals.epoch),
            p.report.totals
        );
        assert_eq!(p.report.totals.amount, deal(&done).paid);
        if let Some(path) = std::env::var_os("STREAM_SAME_SECOND_REGRESSION_VECTORS") {
            let c = funded_example(&tagged, final_call);
            std::fs::write(
                path,
                testing::vector::<Stream>("same-second-terminal-two-invoices", &tagged, &c),
            )
            .unwrap();
        }
    }

    #[test]
    fn final_invoice_exactly_on_epoch_boundary_keeps_two_original_packets_and_payments() {
        use tee_market_api::provider_admission::{Admission, AdmissionHistory, ObservedAdmission};
        let (to, tagged, legacy) = fresh_native();
        let address = addr(to);
        let first = actual_call(
            to,
            seller_at(),
            method::STREAM_INVOICE,
            actual_invoice(address, vec![row(address, 1, 17)], false),
            1199,
        );
        let (tagged, legacy, _) = parity(&tagged, &legacy, first);
        let final_call = actual_call(
            to,
            seller_at(),
            method::STREAM_INVOICE,
            actual_invoice(address, vec![row(address, 2, 23)], true),
            1200,
        );
        let (done, old, out) = parity(&tagged, &legacy, final_call.clone());
        assert!(deal(&done).done && deal(&old).done);
        let packets: Vec<_> = out
            .outbound_intents
            .iter()
            .filter(|m| m.method_id == method::WALLET_PAID)
            .map(|m| {
                let PaidPacket::Minutes(p) = PaidPacket::<PaidArgs>::from_body(&m.body).unwrap()
                else {
                    panic!("minute packet")
                };
                p
            })
            .collect();
        assert_eq!(
            packets.len(),
            2,
            "one old and one current epoch, not two arbitrary minute reports"
        );
        assert_eq!(
            (packets[0].report.totals.epoch, packets[0].covered_through),
            (3, 1200)
        );
        assert_eq!(
            (packets[1].report.totals.epoch, packets[1].covered_through),
            (4, 1201)
        );
        assert!(packets[0].minutes.0[4].amount > 0 && packets[1].minutes.0[0].amount > 0);
        assert_eq!(MinuteBuckets::interval(4, 0, 1201), Ok(Some((1200, 1201))));
        let provider = packets[0].report.provider_id;
        let h = AdmissionHistory::new(
            provider,
            &[
                ObservedAdmission {
                    admission: Admission {
                        provider,
                        revision: 1,
                        admitted: true,
                    },
                    time: 900,
                },
                ObservedAdmission {
                    admission: Admission {
                        provider,
                        revision: 2,
                        admitted: false,
                    },
                    time: 1200,
                },
            ],
            1201,
        )
        .unwrap();
        assert_eq!(
            packets[0].select_admission(Some(&h)).unwrap().totals,
            packets[0].report.totals
        );
        assert_eq!(
            packets[1].select_admission(Some(&h)).unwrap().totals.amount,
            0
        );
        // Commerce already settled both due invoices (parity checked every
        // payout/fee/state), independent of eligibility of the new minute.
        assert_eq!(
            deal(&done).paid,
            packets.iter().map(|p| p.report.totals.amount).sum::<u128>()
        );
        assert!(deal(&done).paid > packets[0].report.totals.amount);
        if let Some(path) = std::env::var_os("STREAM_BOUNDARY_REGRESSION_VECTORS") {
            let c = funded_example(&tagged, final_call);
            std::fs::write(
                path,
                testing::vector::<Stream>("terminal-invoice-epoch-boundary", &tagged, &c),
            )
            .unwrap();
        }
    }
}

#[test]
fn ordinary_fund_preserves_frozen_maximum_pricing_and_exact_epoch_accounting() {
    let mut vectors = String::new();
    for (count, mixed) in [
        (1, false),
        (4250, false),
        (tee_market_api::Rates::MAX_LINES, false),
        (4250, true),
    ] {
        let mut original = deal(&open());
        original.terms.flags = 2;
        original.terms.seller.rates = long_film_rates(count);
        if mixed {
            for line in &mut original.terms.seller.rates.lines[..count - 1] {
                line.kind = 0;
                line.price = 0;
            }
        }
        assert_eq!(original.terms.seller.rates.method(), Some(2));
        let encoded = MinuteState::fresh().encode(&original);
        let mut rows = film_rows(1, 1);
        if mixed {
            rows[0].usage[0].line = (count - 1) as u16;
        }
        let (paid, _) = ok(
            &encoded,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                signed_list(rows).to_body(),
                NOW,
            ),
        );
        let (previous, previous_minutes) = MinuteState::decode(&paid[1..]).unwrap();
        assert!(has_paid_work(&previous));
        for (now, label) in [(NOW, "same"), (NOW + 300, "roll")] {
            for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
                if paid.len() > 65_536 && mode == StateOutputMode::FullReplace {
                    continue; // runtime selects patch above the full-replace bound
                }
                let mut c = from(common::avm(book()), method::STREAM_FUND, fund_body(), now);
                c.mode = mode;
                c.fuel = tee_market_api::STREAM_FUND_FUEL;
                let principal = 123_456_789;
                let attached = principal + tee_market_api::STREAM_FUND_RETURN_FUNDING;
                c.value = vec![(2, attached)];
                c.balance = vec![(2, BALANCE + attached)];
                let out = testing::call::<Stream>(&paid, c.clone());
                assert_eq!(out.status_code, 0, "{count} {label}");
                let mut expected = previous.clone();
                let (_, mut minutes) = MinuteState::decode(&paid[1..]).unwrap();
                expected.funded += principal;
                if now != NOW {
                    assert_eq!(out.outbound_intents.len(), 1);
                    let old_paid = previous_minutes
                        .paid_body(
                            PaidArgs {
                                model_hash: previous.terms.model_hash,
                                model_name: previous.terms.model_name,
                                flags: previous.terms.flags,
                                totals: previous.epoch,
                                provider_id: sha256(&previous.terms.seller.provider),
                            },
                            now.into(),
                        )
                        .unwrap();
                    assert_eq!(out.outbound_intents[0].body, old_paid);
                    expected.epoch = EpochTotals {
                        epoch: tee_market_api::mining_epoch(now.into()),
                        ..Default::default()
                    };
                    minutes.reset();
                } else {
                    assert!(out.outbound_intents.is_empty());
                }
                assert_eq!(testing::applied(&paid, &out), minutes.encode(&expected));
                vectors.push_str(&testing::vector::<Stream>(
                    &format!("fund-{count}-{mixed}-{label}-{mode:?}"),
                    &paid,
                    &c,
                ));
            }
        }
        // A normally closed deal returns the principal, not the native reserve.
        let mut finished = previous.clone();
        finished.done = true;
        let closed = previous_minutes.encode(&finished);
        let mut c = from(common::avm(book()), method::STREAM_FUND, fund_body(), NOW);
        c.fuel = tee_market_api::STREAM_FUND_FUEL;
        if closed.len() > 65_536 {
            c.mode = StateOutputMode::DataPatchList;
        }
        c.value = vec![(2, 123_456_789 + tee_market_api::STREAM_FUND_RETURN_FUNDING)];
        c.balance = vec![(2, BALANCE + c.value[0].1)];
        let out = testing::call::<Stream>(&closed, c.clone());
        assert_eq!(out.status_code, 0);
        assert_eq!(testing::applied(&closed, &out), closed);
        assert_eq!(refund_payouts(&out), [(buyer_at(), 123_456_789)]);
        vectors.push_str(&testing::vector::<Stream>(
            &format!("fund-{count}-{mixed}-closed-return"),
            &closed,
            &c,
        ));
    }
    if let Some(path) = std::env::var_os("STREAM_FUND_HOT_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}
