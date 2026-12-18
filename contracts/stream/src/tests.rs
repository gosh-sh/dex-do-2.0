use super::*;
use common::testing::{self, a, at, envelope, shared, Call, DAPP};
use ed25519_dalek::{Signer, SigningKey};
use tee_market_api::{
    cert_status, ClosedArgs, FundArgs, Prices, Registration, Seller, Tmu3, CERT_LEN, PAYOUT_FEE,
    WINDOW, WINDOW_BYTES,
};
use tee_market_api::{k1, status};

pub const SELLER: u8 = 2;
pub const BUYER: u8 = 3;
pub const STRANGER: u8 = 4;
pub const STREAM: u8 = 5;
pub const MODEL: [u8; 32] = [5; 32];
pub const NOW: u32 = 1_000;
const BALANCE: u128 = 2_000_000_000;

pub const PRICES: Prices = Prices {
    input: 2_000_000,
    cached: 500_000,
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
        buyer_wallet: k1::wallet(&shared(), &[BUYER; 32]),
        buyer_pubkey: [0xb0; 32],
        buyer_box_pubkey: [0xbc; 32],
        seller: Seller {
            wallet: k1::wallet(&shared(), &[SELLER; 32]),
            miner_pubkey: miner().verifying_key().to_bytes(),
            tls_spki_sha256: [7; 32],
            prices: PRICES,
            context_length: 4_096,
            provider: b"https://openrouter.ai/api/v1".to_vec(),
        },
        closing_s: 1_200,
        stream_idle_s: 3_600,
        commission_bp: 50,
        deal_money: 50_000_000,
        handover_backing: 50_000_000,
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
    StreamState::from_bytes(&s[1..]).unwrap()
}

pub fn cert(n: u64, status: u8, input: u32, cached: u32, output: u32) -> Certificate {
    signed(&Tmu3 {
        miner_pubkey: miner().verifying_key().to_bytes(),
        context: sha256(&context_preimage(&a(STREAM), n)),
        model_hash: MODEL,
        input_tokens: input,
        output_tokens: output,
        cached_tokens: cached,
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

pub fn signed(t: &Tmu3) -> Certificate {
    let preimage = t.preimage();
    let mut raw = [0u8; CERT_LEN];
    raw[..123].copy_from_slice(&preimage);
    raw[123..].copy_from_slice(&miner().sign(&sha256(&preimage)).to_bytes());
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

pub fn invoice(n: u64, cert: Certificate) -> Vec<u8> {
    InvoiceArgs {
        registration: registration(100_000),
        n,
        cert,
    }
    .to_body()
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

fn call(state: &[u8], c: Call) -> MessageOutput {
    testing::call::<Stream>(state, c)
}

#[test]
fn invoice_and_refusal_forward_the_market_read_on_the_book_report_only() {
    let state = open();
    let parameters = common::avm(k1::parameters(&shared()));
    let class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let class = u64::from_le_bytes(class[..8].try_into().unwrap());
    for (method, body) in [
        (method::STREAM_INVOICE, invoice(1, cert(1, 1, 1, 0, 1))),
        (
            method::STREAM_REFUSAL,
            refusal(1, cert(1, cert_status::REFUSED, 0, 0, 0)),
        ),
    ] {
        let c = from(seller_at(), method, body, NOW);
        let without_read = call(&state, c.clone());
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
        forwarded.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
        assert_eq!(read.reads, forwarded);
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
    let init = k1::stream_init(&terms());
    let deploy = |from: Caller, owner: [u8; 32], package: [u8; 32], init: &[u8]| {
        let mut c = Call::new(
            common::avm(k1::stream(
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
        c.value = vec![(2, tee_market_api::OFFER_DEAL_FEE + 5_000)];
        c.balance = vec![(2, tee_market_api::OFFER_DEAL_FEE + 4_990)];
        testing::init::<Stream>(c)
    };
    let b = common::avm(book());
    let pkg = testing::stream_code().package_id;
    let out = deploy(Caller::Internal(b), b.account_id, pkg, &init);
    let st = testing::state(&out);
    // G8: the stand reserve covers the fixed state plus account overhead.
    assert_eq!(
        st.len() as u128,
        tee_market_api::STREAM_STATE_BASE_BYTES + terms().seller.provider.len() as u128
    );
    assert!(
        st.len() as u128 + tee_market_api::ACCOUNT_OVERHEAD_BYTES <= tee_market_api::RENT_BYTES
    );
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
                money: 4_990,
                prices: PRICES,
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
    let init = k1::stream_init(&terms());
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
    let init = k1::stream_init(&terms());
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
                (buyer_at(), method::STREAM_CLOSE, vec![0]),
            ] {
                assert_eq!(refused(&p, from(to, m, body, NOW)), status::MALFORMED);
            }
        }
    }
}

fn stream_deploy_call_with_terms(time: u32, balance: u128, t: &StreamTerms, counter: u64) -> Call {
    let mut c = Call::new(
        common::avm(k1::stream(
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
            &k1::stream_init(t),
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
fn a_deal_without_handover_ends_after_idle_and_closing_and_refunds_the_buyer() {
    // No handover deadline: anyone may start closing an idle deal, and the
    // final close returns exactly the deal money to the buyer, the rest of
    // the handover fee to the seller (S5).
    let t = terms();
    let deal_fee = economics::offer_deal_fee(t.closing_s, t.stream_idle_s);
    let money = t.deal_money - tee_market_api::CALLBACK_FEE;
    let time = NOW;
    let out = testing::init::<Stream>(stream_deploy_call(time, money + deal_fee));
    assert_eq!(out.status_code, 0);
    let state = testing::state(&out);
    let s = deal(&state);
    assert!(!s.done && !s.handover_sent);
    assert_eq!(s.funded, money);
    let balance = money + deal_fee;
    let close = |at_: u32| {
        let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![0], at_);
        c.balance = vec![(2, balance)];
        c
    };
    assert_eq!(refused(&state, close(time + 1)), status::NOT_EXPIRED);
    let idle = time + t.stream_idle_s + 1;
    let (state, _) = ok(&state, close(idle));
    let ends_at = deal(&state).ends_at;
    assert_eq!(ends_at, u64::from(idle + t.closing_s));
    assert_eq!(refused(&state, close(ends_at as u32)), status::NOT_EXPIRED);
    let (state, out) = ok(&state, close(ends_at as u32 + 1));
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
    assert_eq!(
        deal(&state).funded,
        BALANCE - economics::offer_deal_fee(t.closing_s, t.stream_idle_s)
    );
    assert_eq!(out.outbound_intents.len(), 2);
    assert_eq!(
        out.outbound_intents[0].method_id,
        method::WALLET_DEAL_OPENED
    );
    assert_eq!(out.event_intents[0].event_name, event::STREAM_FUNDED);
}

#[test]
fn stored_durations_price_init_handover_and_fund() {
    let mut t = terms();
    t.closing_s = 2_592_000;
    t.stream_idle_s = 3_600;
    let deal_fee = economics::deal_network_fee(t.closing_s, t.stream_idle_s);
    // G8: rent at the measured stream state size for both phases, one payout, the
    // terminal message routes.
    assert_eq!(
        deal_fee,
        tee_market_api::INIT_FEE
            + tee_market_api::CALLBACK_FEE
            + tee_market_api::RENT_BYTES * (2_592_000 + 3_600)
            + PAYOUT_FEE
            + tee_market_api::STREAM_TERMINAL_ROUTES
    );
    let seller_fee = economics::offer_deal_fee(t.closing_s, t.stream_idle_s);
    assert_eq!(seller_fee, deal_fee);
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
    let (state, out) = ok(&state, from(seller, method::STREAM_HANDOVER, handover, NOW));
    // The handover returns the exact deal network fee less its actual payout route (S9).
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        t.handover_backing - PAYOUT_FEE
    );

    // G3/G8: reserve = ceil(4_096 * 8_000_000 / 1_000_000) = 32_768,
    // commission = ceil(32_768 * 5 / 1_000) = 164. The request network
    // fee is PAYOUT_FEE; the seller wallet funds Boosts work separately.
    let request = 32_768 + 164 + economics::request_network_fee(t.closing_s, t.stream_idle_s);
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
        assert_eq!(deal(&funded).last_activity, u64::from(NOW + 1));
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
            invoice(1, c),
            NOW + 10,
        ),
    );
    let amount = economics::amount(&PRICES, 600, 200, 90).unwrap();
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
        (closed.n, closed.entry.amount, closed.seller_wallet),
        (1, amount, terms().seller.wallet)
    );
    assert_eq!(closed.prices, terms().seller.prices);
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
                invoice(1, c),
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
fn a_payment_never_exceeds_the_worst_case_or_the_balance() {
    let worst = economics::worst_reserve(&PRICES, 4_096).unwrap();
    let c = cert(1, 1, 4_096, 0, 4_096);
    let (_, out) = ok(
        &open(),
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(1, c),
            NOW,
        ),
    );
    assert_eq!(out.outbound_intents[0].extra[0].amount, worst);
    let mut poor = from(
        common::avm(k1::wallet(&shared(), &[SELLER; 32])),
        method::STREAM_INVOICE,
        invoice(1, c),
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
        output: 3_456_789,
    };
    for (tokens, full) in [((600, 200, 90), true), ((4_096, 200, 4_096), false)] {
        let mut initial = deal(&open());
        initial.terms.seller.prices = prices;
        let actual_cost =
            economics::amount(&prices, tokens.0.into(), tokens.1.into(), tokens.2.into()).unwrap();
        let expected = actual_cost.min(economics::worst_reserve(&prices, 4_096).unwrap());
        assert_eq!(expected == actual_cost, full);
        let (next, out) = ok(
            &raw(initial),
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(
                    1,
                    cert(1, cert_status::ANSWER, tokens.0, tokens.1, tokens.2),
                ),
                NOW,
            ),
        );
        let notice = out
            .outbound_intents
            .iter()
            .find(|o| o.method_id == method::MARKET_CLOSED)
            .unwrap();
        assert_eq!(notice.body.len(), 4 + 8 + 51 + 64 + 24 + 32);
        let closed = ClosedArgs::from_body(&notice.body).unwrap();
        assert_eq!(closed.prices, prices);
        assert_eq!(closed.seller_wallet, terms().seller.wallet);
        assert_eq!(
            (closed.entry.input, closed.entry.cached, closed.entry.output),
            (tokens.0.into(), tokens.1.into(), tokens.2.into())
        );
        assert_eq!(closed.entry.amount, expected);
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
            from(at(STRANGER), method::STREAM_INVOICE, invoice(1, good), NOW)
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
            refused(&s, from(who, method::STREAM_INVOICE, invoice(1, good), NOW)),
            status::UNAUTHORIZED
        );
    }
    let mut expired = InvoiceArgs::from_body(&invoice(1, good)).unwrap();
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
    let mut other_miner = InvoiceArgs::from_body(&invoice(1, good)).unwrap();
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
        cert(1, cert_status::BUSY, 0, 0, 0),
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
    let mut forged = good;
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
    let mut wrong_model = Tmu3::parse(good.preimage()).unwrap();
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
                invoice(1, good),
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
    for at in 120..123 {
        for bit in 0..8 {
            let mut bad = good;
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
    for who in [SELLER, BUYER] {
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
        assert_eq!(ClosedArgs::from_body(&notice.body).unwrap().n, 3);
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
fn a_tiny_accepted_fund_restarts_idle_but_a_closing_fund_is_refunded() {
    let s = open();
    let idle_s = deal(&s).terms.stream_idle_s;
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
    assert_eq!(deal(&funded).last_activity, u64::from(funded_at));
    assert_eq!(deal(&funded).funded, BALANCE + 1);
    assert_eq!(out.event_intents[0].event_name, event::STREAM_FUNDED);
    assert_eq!(testing::field(&out.event_intents[0], "amount"), Some(1));
    assert_eq!(
        refused(
            &funded,
            from(at(STRANGER), method::STREAM_CLOSE, vec![0], funded_at + 1),
        ),
        status::NOT_EXPIRED
    );
    let (closing, out) = ok(
        &funded,
        from(
            at(STRANGER),
            method::STREAM_CLOSE,
            vec![0],
            funded_at + idle_s + 1,
        ),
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
    assert_eq!(out.outbound_intents[0].extra[0].amount, 100_000 - ROUTE);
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
            vec![0],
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
    assert_eq!(bounced(&closing, c), 0);
    let mut c = from(
        common::avm(book()),
        method::STREAM_FUND,
        fund_body(),
        NOW + 1,
    );
    c.value = vec![(2, 1_000_000)];
    assert_eq!(bounced(&closing, c), 1_000_000 - 10_001);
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
            let back = money.saturating_sub(ROUTE);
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
    let mut unframed_close = from(buyer_at(), method::STREAM_CLOSE, vec![0], NOW);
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
fn the_seller_may_start_closing_an_active_deal_with_a_reason() {
    // Design record 88: reason 1 (key change) lets the seller start closing at any
    // time; the closing and its time stay as for the buyer. Reason 2 (address
    // change) is gone: an address change is a repeated handover.
    let s = open();
    assert_eq!(
        refused(
            &s,
            from(seller_at(), method::STREAM_CLOSE, vec![2], NOW + 10)
        ),
        status::MALFORMED
    );
    for reason in [close_reason::KEY_CHANGE] {
        let (closing, out) = ok(
            &s,
            from(seller_at(), method::STREAM_CLOSE, vec![reason], NOW + 10),
        );
        assert_eq!(deal(&closing).ends_at, u64::from(NOW) + 10 + 1_200);
        let e = &out.event_intents[0];
        assert_eq!(e.event_name, event::STREAM_CLOSING);
        assert_eq!(testing::field(e, "reason"), Some(u128::from(reason)));
        assert!(out.outbound_intents.is_empty());
        // Only the seller may name a reason, and a closing deal is not restarted.
        for who in [buyer_at(), at(STRANGER)] {
            assert_eq!(
                refused(&s, from(who, method::STREAM_CLOSE, vec![reason], NOW + 10)),
                status::UNAUTHORIZED
            );
        }
        assert_eq!(
            refused(
                &closing,
                from(seller_at(), method::STREAM_CLOSE, vec![reason], NOW + 11)
            ),
            status::NOT_EXPIRED
        );
    }
    // Reason 0 keeps today's rules: the seller may not close an active deal.
    assert_eq!(
        refused(
            &s,
            from(seller_at(), method::STREAM_CLOSE, vec![0], NOW + 10)
        ),
        status::NOT_EXPIRED
    );
    let (_, out) = ok(
        &s,
        from(buyer_at(), method::STREAM_CLOSE, vec![0], NOW + 10),
    );
    assert_eq!(testing::field(&out.event_intents[0], "reason"), Some(0));
    // The body is exactly one byte with a known reason.
    for body in [vec![], vec![3], vec![0, 0], vec![1, 0], vec![255]] {
        assert_eq!(
            refused(&s, from(seller_at(), method::STREAM_CLOSE, body, NOW + 10)),
            status::MALFORMED
        );
    }
}

#[test]
fn close_is_two_steps_and_returns_everything_to_the_buyer() {
    let s = open();
    assert_eq!(
        refused(
            &s,
            from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + 3_600)
        ),
        1402
    );
    let (by_anyone, _) = ok(
        &s,
        from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + 3_601),
    );
    assert_eq!(deal(&by_anyone).ends_at, u64::from(NOW) + 3_601 + 1_200);
    let (closing, out) = ok(
        &s,
        from(
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            method::STREAM_CLOSE,
            vec![0],
            NOW + 10,
        ),
    );
    assert_eq!(out.event_intents[0].event_name, event::STREAM_CLOSING);
    assert!(out.outbound_intents.is_empty());
    let ends = u64::from(NOW) + 10 + 1_200;
    assert_eq!(deal(&closing).ends_at, ends);
    let late = (ends - u64::from(NOW)) as u32;
    let (paid, _) = ok(
        &closing,
        from(
            common::avm(k1::wallet(&shared(), &[SELLER; 32])),
            method::STREAM_INVOICE,
            invoice(4, cert(4, 1, 5, 0, 5)),
            NOW + late,
        ),
    );
    // S2: an invoice after `ends_at` is refused with `closed`; only an
    // authorized close finalizes the deal (S5).
    assert_eq!(
        refused(
            &paid,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(5, cert(5, 1, 5, 0, 5)),
                NOW + late + 1,
            )
        ),
        status::CLOSED
    );
    assert_eq!(
        refused(
            &closing,
            from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + late)
        ),
        1402
    );
    let (ended, out) = ok(
        &closing,
        from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + late + 1),
    );
    assert!(deal(&ended).done);
    let o = &out.outbound_intents;
    assert_eq!(
        (o.len(), o[0].destination, o[0].extra[0].amount),
        (
            4,
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            BALANCE - PAYOUT_FEE - 3 * ROUTE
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
                BALANCE - PAYOUT_FEE - 3 * ROUTE,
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
            let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + late + 2);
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
            vec![0],
            NOW + 1,
        ),
    );
    let back = &out.outbound_intents[0];
    assert_eq!(
        (back.destination, back.extra[0].amount, back.fuel_fee_shells),
        (
            common::avm(k1::wallet(&shared(), &[BUYER; 32])),
            BALANCE - PAYOUT_FEE - 3 * ROUTE,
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
        let out = testing::call::<Stream>(&state, call);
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
        u128::from(WINDOW) * economics::amount(&PRICES, 10, 0, 10).unwrap()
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
    let mut bad_sig = future;
    bad_sig.0[CERT_LEN - 1] ^= 1;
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
                invoice(far, future),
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
                InvoiceArgs {
                    registration: registration(NOW.into()),
                    n: far,
                    cert: future,
                }
                .to_body(),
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
    assert_eq!(
        size as u128,
        tee_market_api::STREAM_STATE_BASE_BYTES + terms().seller.provider.len() as u128
    );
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
        let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + 1);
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
                BALANCE - PAYOUT_FEE - 3 * ROUTE
            )
        );
    }
}

#[test]
fn close_takes_no_foreign_currency() {
    let mut c = from(
        common::avm(k1::wallet(&shared(), &[BUYER; 32])),
        method::STREAM_CLOSE,
        vec![0],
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
            &k1::stream_init(&terms()),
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
            testing::call::<Refunded>(&state, from(at(BUYER), method::STREAM_CLOSE, vec![0], NOW));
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
        common::avm(k1::stream(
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
            &k1::stream_init(&t),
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
        let mut c = c;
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
                            == k1::stream(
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
            vec![0],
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
        from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + 1_300),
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
            ROUTE
        )
    );
    assert_eq!(d.paid, economics::amount(&PRICES, 600, 200, 90).unwrap());
    assert_eq!(
        d.funded,
        BALANCE - tee_market_api::OFFER_DEAL_FEE + 40_000_000
    );
    seen.sort();
    seen.dedup();
    assert_eq!(seen, [event::STREAM_CLOSING, event::STREAM_FUNDED,]);
}

#[test]
fn the_largest_request_closed_event_fits_500_bytes() {
    let mut st = deal(&open());
    st.low = u64::MAX - 1;
    st.paid = u128::MAX - 1;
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
    let out = testing::call::<Stream>(&raw(st), call);
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty());
    let notice = out
        .outbound_intents
        .iter()
        .find(|o| o.method_id == method::MARKET_CLOSED)
        .unwrap();
    assert_eq!(ClosedArgs::from_body(&notice.body).unwrap().n, u64::MAX);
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
        "{{\"enc\":\"{}\",\"ciphertext\":\"{}\",\"miner_sig\":\"{}\"}}",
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
            "{{\"enc\":\"{}\",\"ciphertext\":\"{}\",\"miner_sig\":\"{}\"}}",
            "AB".repeat(32),
            "00".repeat(16),
            "00".repeat(64)
        ),
        format!(
            "{{\"enc\":\"{}\",\"ciphertext\":\"{}\",\"miner_sig\":\"{}\",\"extra\":0}}",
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
    // S9: after `ends_at` a closing deal refuses the handover with `closed`.
    assert_eq!(
        refused(
            &raw(closing),
            from(seller, method::STREAM_HANDOVER, other, 5_000)
        ),
        status::CLOSED
    );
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
fn the_first_handover_is_accepted_in_a_closing_deal_until_ends_at() {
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
        status::CLOSED
    );
    // S9: a first handover after `ends_at` is refused with `closed`.
    assert_eq!(
        refused(
            &s,
            from(seller, method::STREAM_HANDOVER, body.clone(), 1_011)
        ),
        status::CLOSED
    );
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
    assert_eq!(bounced(&s, fund), 1_000_000 - 10_001);
    assert_eq!(
        refused(&s, from(at(STRANGER), method::STREAM_CLOSE, vec![0], 1010)),
        status::NOT_EXPIRED
    );
    let (ended, out) = ok(&s, from(at(STRANGER), method::STREAM_CLOSE, vec![0], 1011));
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
            let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![0], 1012);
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
    assert_eq!(notice.fuel_fee_shells, FUEL);
    assert_eq!(
        (notice.destination, notice.method_id),
        (common::avm(book()), method::MARKET_CLOSED)
    );
    assert!(notice.extra.is_empty());
    assert_eq!((deal(&s).epoch.paid_n, deal(&s).epoch.amount), (1, 0));
    assert_eq!(ClosedArgs::from_body(&notice.body).unwrap().entry.amount, 0);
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
        let amount = economics::amount(&PRICES, i.into(), c.into(), o.into()).unwrap();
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

    let (st, out) = ok(&s, from(buyer_at(), method::STREAM_CLOSE, vec![0], later));
    assert_ne!(deal(&st).ends_at, 0);
    assert_eq!(reports(&out)[0].totals, totals_of(&[first], 0, e));

    let (_, out) = fund(&s, later);
    assert_eq!(reports(&out).len(), 1);
}

#[test]
fn the_end_of_a_deal_reports_the_current_epoch_at_once() {
    let (s, _) = ok(
        &open(),
        from(buyer_at(), method::STREAM_CLOSE, vec![0], NOW),
    );
    let ends = deal(&s).ends_at;
    let ends32 = u32::try_from(ends).unwrap();
    assert_ne!(ends % u64::from(EPOCH), u64::from(EPOCH) - 1);
    let (s, out) = pay(&s, 1, (600, 200, 90), ends32);
    assert!(reports(&out).is_empty());
    let (st, out) = ok(
        &s,
        from(at(STRANGER), method::STREAM_CLOSE, vec![0], ends32 + 1),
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
            from(at(STRANGER), method::STREAM_CLOSE, vec![0], ends32 + EPOCH)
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
        from(buyer, method::STREAM_CLOSE, vec![0], NOW),
    );
    let mut st = deal(&state);
    st.ends_at = NOW.into();
    save(
        "close-refund",
        &raw(st),
        from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + 1),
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
        from(at(STRANGER), method::STREAM_CLOSE, vec![0], 1011),
    );
    let mut dust = from(at(STRANGER), method::STREAM_CLOSE, vec![0], 1011);
    dust.balance = vec![(2, terms().deal_money + PAYOUT_FEE + 17)];
    save("no-handover-close-book-dust", &closing, dust);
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
        (paid, from(buyer_at(), method::STREAM_CLOSE, vec![0], later)),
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
    let clean = from(seller_at(), method, body, later);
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
fn a_poor_close_ends_the_deal_without_unpaid_wallet_notifications() {
    let (closing, _) = ok(
        &open(),
        from(buyer_at(), method::STREAM_CLOSE, vec![0], NOW),
    );
    let ends = deal(&closing).ends_at;
    let route = common::FUEL + common::DELIVERY_FEE;
    // S5 step 2: the final close ends the deal at any balance that funds
    // `ended` (G6); only the two notices are left out when their routes are
    // not covered.
    for (balance, notified) in [(route, false), (3 * route - 1, false), (3 * route, true)] {
        let mut c = from(
            at(STRANGER),
            method::STREAM_CLOSE,
            vec![0],
            u32::try_from(ends + 1).unwrap(),
        );
        c.balance = vec![(2, balance)];
        let out = call(&closing, c);
        let ended = testing::state(&out);
        assert!(deal(&ended).done);
        assert_eq!(
            out.outbound_intents
                .iter()
                .filter(|o| o.method_id == method::WALLET_DEAL_ENDED)
                .count(),
            if notified { 2 } else { 0 }
        );
        assert!(out
            .outbound_intents
            .iter()
            .any(|o| o.method_id == method::MARKET_ENDED));
    }
}

#[test]
fn anyone_may_top_up_a_drained_stream_so_its_final_close_reaches_both_wallets() {
    let (closing, _) = ok(
        &open(),
        from(buyer_at(), method::STREAM_CLOSE, vec![0], NOW),
    );
    // Long after ends_at the rent has eaten the reserve: close still ends the
    // deal (S5), without the notices.
    let late = u32::try_from(deal(&closing).ends_at + 30 * 86_400).unwrap();
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![0], late);
    c.balance = vec![(2, 5)];
    let poor = call(&closing, c);
    assert!(deal(&testing::state(&poor)).done);
    assert!(poor
        .outbound_intents
        .iter()
        .all(|o| o.method_id != method::WALLET_DEAL_ENDED));
    // A receive after the deadline only adds SHELL; the authorized close
    // then completes the deal with the newly available funds (S5).
    let route = common::FUEL + common::DELIVERY_FEE;
    let mut c = from(
        at(STRANGER),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        late,
    );
    c.value = vec![(2, 3 * route)];
    c.balance = vec![(2, 3 * route + 5)];
    let (topped, out) = ok(&closing, c.clone());
    assert!(!deal(&topped).done);
    assert!(out
        .event_intents
        .iter()
        .any(|e| e.event_name == event::STREAM_TOPPED_UP));
    let mut close = from(at(STRANGER), method::STREAM_CLOSE, vec![0], late);
    close.balance = vec![(2, 3 * route + 5)];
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
    use tee_market_api::RENT_BYTES;
    let t = terms();
    let worst = economics::worst_reserve(&PRICES, 4_096).unwrap();
    // The buyer ordered the minimum; the handover released the seller's fee.
    let start = economics::checked_min_order_money_for(worst, t.closing_s, t.stream_idle_s)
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
    // Extra storage after the deal's own times is paid explicitly, rather
    // than included in every order. The top-up changes no deal accounting.
    let rent = |seconds: u64| RENT_BYTES * u128::from(seconds);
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
    let idle_at = NOW + t.stream_idle_s + 1;
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![0], idle_at);
    c.balance = vec![(2, left - rent(u64::from(t.stream_idle_s) + 1))];
    let (s, out) = ok(&s, c);
    // The first close of a later epoch delivers the earlier epoch's work
    // through the seller's wallet, which pays the Boosts' rent however late
    // it comes; the stream reports carry no money (owner decision 24.11).
    let delivered = reports(&out);
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].totals.amount, paid);
    let left = left - sent_shell(&out);
    let ends = deal(&s).ends_at;
    let late = ends + extra_idle_s;
    let mut c = from(
        at(STRANGER),
        method::STREAM_CLOSE,
        vec![0],
        u32::try_from(late).unwrap(),
    );
    c.balance = vec![(2, left - rent(late - u64::from(NOW)))];
    let (ended, out) = ok(&s, c);
    assert!(deal(&ended).done);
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
    let network = economics::deal_network_fee(t.closing_s, t.stream_idle_s);
    let seller_fee = economics::offer_deal_fee(t.closing_s, t.stream_idle_s);
    assert_eq!(seller_fee, network);
    let money = 40_000_000;
    let worst = economics::worst_reserve(&t.seller.prices, t.seller.context_length).unwrap();
    assert!(
        money
            >= economics::checked_min_order_money_for(worst, t.closing_s, t.stream_idle_s).unwrap()
    );
    // Book freezes the funded slot backing in the terms and pays the deploy
    // callback before sending the buyer's money and that backing to Stream.
    t.deal_money = money;
    t.handover_backing = seller_fee;
    let balance = money - tee_market_api::CALLBACK_FEE + t.handover_backing;
    let funded = money - tee_market_api::CALLBACK_FEE;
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
    assert_eq!(
        economics::request_network_fee(t.closing_s, t.stream_idle_s),
        PAYOUT_FEE
    );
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
        c.value = vec![(2, 1)];
        c.balance = vec![(2, balance)];
        let out = call(&s, c);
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
    let (s, out) = ok(&s, from(buyer_at(), method::STREAM_CLOSE, vec![0], NOW + 1));
    assert!(reports(&out).is_empty(), "same epoch: nothing yet");
    let ends = deal(&s).ends_at;
    let late = u32::try_from(ends + 4 * 86_400).unwrap();
    let (done, out) = ok(&s, from(at(STRANGER), method::STREAM_CLOSE, vec![0], late));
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
    let (s, _) = ok(&s, from(buyer_at(), method::STREAM_CLOSE, vec![0], NOW + 1));
    let late = u32::try_from(deal(&s).ends_at + 4 * 86_400).unwrap();
    let balance = 318_450_856;
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![0], late);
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
    assert_eq!(ended[0].fuel_fee_shells, common::FUEL);
    let refund: Vec<_> = o
        .iter()
        .filter(|x| x.method_id == method::RECEIVE && x.destination == buyer_at())
        .collect();
    assert_eq!(refund.len(), 1);
    assert_eq!(refund[0].extra[0].amount, balance - 5 * ROUTE);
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
    assert_eq!(debit, balance - 1);
}

#[test]
fn the_final_close_funds_the_book_notice_on_a_paid_route_too() {
    // Model a paid delivery for every output of the recorded terminal close.
    // AVM selects the actual routes, including the Book route after a split.
    let (s, _) = pay(&open(), 1, (600, 200, 90), NOW);
    let (s, _) = ok(&s, from(buyer_at(), method::STREAM_CLOSE, vec![0], NOW + 1));
    let late = u32::try_from(deal(&s).ends_at + 4 * 86_400).unwrap();
    let balance = 318_450_856;
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![0], late);
    c.balance = vec![(2, balance)];
    let out = call(&s, c);
    assert_eq!(out.status_code, 0);
    assert!(deal(&testing::state(&out)).done);
    let o = &out.outbound_intents;
    assert_eq!(o.len(), 5);
    assert!(o.iter().all(|x| x.fuel_fee_shells == common::FUEL));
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
    assert_eq!((c.n, c.seller_wallet), (1, terms().seller.wallet));
    assert_eq!(c.prices, terms().seller.prices);
    assert_eq!(c.provider_id, sha256(&terms().seller.provider));
    assert_eq!(closed.body.len(), 151 + 32);

    let mut s = deal(&paid);
    s.ends_at = u64::from(NOW) + 5;
    let (ended, out) = ok(
        &raw(s),
        from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + 10),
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
        (method::STREAM_CLOSE, seller, vec![close_reason::KEY_CHANGE]),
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
                vec![0],
                NOW
            )
        ),
        status::NOT_EXPIRED
    );
    // Both actual parties can record refusals; seller authorization is not buyer-only.
    let (s, _) = ok(
        &open(),
        from(
            seller_at(),
            method::STREAM_REFUSAL,
            refusal(1, cert(1, cert_status::BUSY, 0, 0, 0)),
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
    let sbc3 = |n| {
        let mut body = invoice(n, cert(1, cert_status::ANSWER, 600, 200, 90));
        body[4 + 121..4 + 125].copy_from_slice(b"SBC3");
        body[4 + 125] = 2;
        body
    };
    // The SBC3 subject is always 0, which no stream invoice uses.
    let kind2 = sbc3(0);
    assert_eq!(
        refused(
            &state,
            from(seller, method::STREAM_INVOICE, kind2.clone(), NOW + 10)
        ),
        status::CLOSED
    );
    assert_eq!(
        refused(
            &state,
            from(seller, method::STREAM_INVOICE, sbc3(1), NOW + 10)
        ),
        status::BAD_CERT
    );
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
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + 10);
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
    let amount = economics::amount(&PRICES, 600, 200, 90).unwrap();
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
        (closed.n, closed.entry.amount, closed.provider_id),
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
            .entry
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
    assert_eq!(out.outbound_intents[0].fuel_fee_shells, FUEL);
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
        from(at(STRANGER), method::STREAM_CLOSE, vec![0], NOW + 12),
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
    let deployed = terms.deal_money + terms.handover_backing - tee_market_api::CALLBACK_FEE;
    let init = stream_deploy_call_with_terms(NOW, deployed, &terms, 1);
    let stream = init.to;
    let opened = testing::init::<Stream>(init);
    let state = testing::state(&opened);
    let balance = deployed - tee_market_api::INIT_FEE - sent_shell(&opened);
    let close = |sender, time, balance| {
        let mut c = from(sender, method::STREAM_CLOSE, vec![0], time);
        c.to = stream;
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        c
    };

    let (closing, _) = ok(&state, close(buyer_at(), NOW + 1, balance));
    let end = NOW + 1 + terms.closing_s;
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
    let deployed = terms.deal_money + terms.handover_backing - tee_market_api::CALLBACK_FEE;
    let init = stream_deploy_call_with_terms(NOW, deployed, &terms, 1);
    let stream = init.to;
    let opened = testing::init::<Stream>(init);
    assert_eq!(opened.status_code, 0);
    let state = testing::state(&opened);
    let close = |sender, time, balance| {
        let mut c = from(sender, method::STREAM_CLOSE, vec![0], time);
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
    let end = NOW + 1 + terms.closing_s;
    let full_init_balance = deployed - tee_market_api::INIT_FEE - sent_shell(&opened);
    let buyer_gap = 2 * PAYOUT_FEE;
    let underfunded = terms.deal_money - buyer_gap + 3 * ROUTE + PAYOUT_FEE;
    for (balance, initial_buyer, initial_seller) in [
        (underfunded, terms.deal_money - buyer_gap, 0),
        (
            full_init_balance,
            terms.deal_money,
            full_init_balance - terms.deal_money - 3 * ROUTE - 2 * PAYOUT_FEE,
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
        assert_eq!(sent_shell(&final_out) + ROUTE, balance);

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
        c.value = vec![(2, 1_000_000)];
        c.balance = vec![(2, 10_000_000)]; // unrelated old balance is not distributed
        let (after, out) = ok(&state, c.clone());
        assert_eq!(deal(&after), deal(&state));
        assert_eq!(
            refund_payouts(&out),
            if expected {
                vec![(buyer_at(), 1_000_000 - PAYOUT_FEE)]
            } else {
                Vec::new()
            }
        );
        c.balance = vec![(2, 100_000)];
        let (_, capped) = ok(&state, c);
        assert_eq!(
            refund_payouts(&capped),
            if expected {
                vec![(buyer_at(), 100_000 - PAYOUT_FEE)]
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
        (method::MARKET_CLOSED, FUEL)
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
        (method::MARKET_CLOSED, FUEL)
    );
    assert!(report.extra.is_empty());
    assert_eq!(ClosedArgs::from_body(&report.body).unwrap().entry.amount, 0);
    assert_eq!(keep + ROUTE - sent_shell(&zero) - ROUTE, keep);
    assert_eq!(refused(&state, invoice_call(4, keep)), status::NOT_COVERED);
}

#[test]
fn ordinary_and_covered_capped_invoices_preserve_close_money_without_receipt_tariffs() {
    for state in [open(), covered_open()] {
        let keep = economics::invoice_keep();
        let payable = economics::worst_reserve(&PRICES, 4_096).unwrap() / 2;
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
    let worst = economics::worst_reserve(&PRICES, 4_096).unwrap();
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
    let principal = economics::amount(&PRICES, 0, 0, tokens).unwrap();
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
    let principal = economics::amount(&PRICES, 0, 0, tokens).unwrap();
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

/// T §12.3: a `TMU3` certificate that the miner's own `certify` issued (its
/// test checks the same fixed vector) passes the stream's certificate check
/// for its stream and request; a tampered one does not.
#[test]
fn a_miner_issued_certificate_passes_and_a_tampered_one_fails() {
    let vector =
        include_str!("../../../crates/tee-miner/src/tests/fixtures/stream_certificate_vector.json");
    let field = |name: &str| -> Vec<u8> {
        let key = format!("\"{name}\": \"");
        let start = vector.find(&key).unwrap() + key.len();
        let text = &vector[start..start + vector[start..].find('"').unwrap()];
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    };
    assert_eq!(field("sign_seed"), [42; 32]);
    let mut raw = [0u8; CERT_LEN];
    raw[..123].copy_from_slice(&field("preimage"));
    raw[123..].copy_from_slice(&field("sig"));
    let check = |raw: [u8; CERT_LEN], n: u64| verified(&Certificate(raw), &terms(), &a(STREAM), n);
    let t = check(raw, 1).expect("the miner's certificate");
    assert_eq!(
        (t.input_tokens, t.cached_tokens, t.output_tokens),
        (1200, 200, 800)
    );
    assert!(check(raw, 2).is_none());
    for at in [0, 4, 36, 68, 105, 120, 122, 123, CERT_LEN - 1] {
        let mut tampered = raw;
        tampered[at] ^= 1;
        assert!(check(tampered, 1).is_none(), "{at}");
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
    assert_eq!(
        s.len() as u128,
        tee_market_api::STREAM_STATE_BASE_BYTES + terms().seller.provider.len() as u128
    );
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

#[test]
fn a_terminal_close_funds_ended_before_rolling_the_previous_epochs_work() {
    let (state, _) = pay(&open(), 1, (600, 200, 90), NOW);
    let (closing, _) = ok(
        &state,
        from(buyer_at(), method::STREAM_CLOSE, vec![0], NOW + 1),
    );
    let late = u32::try_from(deal(&closing).ends_at + 4 * 86_400).unwrap();
    let ended = [method::MARKET_ENDED];
    let work_and_ended = [method::WALLET_PAID, method::MARKET_ENDED];
    for (balance, expected) in [
        (ROUTE, ended.as_slice()),
        (2 * ROUTE - 1, ended.as_slice()),
        (2 * ROUTE, work_and_ended.as_slice()),
    ] {
        let mut close = from(at(STRANGER), method::STREAM_CLOSE, vec![0], late);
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
                assert_eq!(message.fuel_fee_shells, common::FUEL);
                let value: u128 = message.extra.iter().map(|currency| currency.amount).sum();
                value + ROUTE
            })
            .sum();
        assert_eq!(funded, balance);
    }
}
