use avm_contract_sdk::{decode_event_fields, EventField, EventValue, MessageInput};
use common::json;
use tee_market_api::{event, k1, BookInit, MarketValues, BOOK_CODE_EVENT_CLASS};
#[cfg(any(test, not(feature = "provider-eligibility-prototype")))]
use tee_market_api::{EligibilityWindow, ELIGIBILITY_EVENT_CLASS};

/// AVM event ID of `tee.params.market`.
const MARKET_EVENT_CLASS: u64 = 0x0fdd_0f8e_b92c_016d;

pub(super) fn latest(input: &MessageInput<'_>, book: &BookInit) -> Option<MarketValues> {
    let parameters = k1::parameters(&book.shared);
    let source = common::avm(parameters);
    let (_, events) = input
        .internal_event_reads()
        .ok()?
        .into_iter()
        .find(|(read, _)| read.source == source && read.event_class == MARKET_EVENT_CLASS)?;
    let newest = events.last()?;
    if newest.event_class != MARKET_EVENT_CLASS
        || newest.event_name != event::PARAMS_MARKET
        || newest.topics != [parameters.0.as_slice()]
    {
        return None;
    }
    let fields = decode_event_fields(newest.fields_binary).ok()?;
    let [EventField {
        name,
        value: EventValue::Data(bytes),
    }] = fields.as_slice()
    else {
        return None;
    };
    if name != "market" {
        return None;
    }
    // The authenticated Parameters event has the same strict six-field schema.
    let market = json::parse_ordered(bytes)?;
    let fields = match &market.kind {
        json::Kind::Obj(fields) => fields,
        _ => return None,
    };
    if fields.len() != 6 {
        return None;
    }
    let value = |name: &[u8]| {
        fields
            .iter()
            .find(|(key, _)| key.as_slice() == name)
            .map(|(_, value)| value)
    };
    let invoice = value(b"invoice_s")?;
    let offer = value(b"offer_lifetime_s")?;
    let keep = value(b"book_keep")?;
    let top_up = value(b"top_up")?;
    let commission = value(b"commission_bp")?;
    let referral = value(b"referral_bp")?;
    Some(MarketValues {
        invoice_s: invoice.u32_at_least(1).filter(|s| *s <= 60)?,
        offer_lifetime_s: offer.u32_at_least(1)?,
        book_keep: keep.num()?,
        top_up: top_up.num()?,
        commission_bp: commission.u32_at_least(0).filter(|bp| *bp <= 10_000)?,
        referral_bp: referral.u32_at_least(0).filter(|bp| *bp <= 10_000)?,
    })
}

/// K4 and N4: the latest approved Book selection in the native snapshot.
pub(super) fn book_code(input: &MessageInput<'_>, book: &BookInit) -> Option<([u8; 32], [u8; 32])> {
    let parameters = k1::parameters(&book.shared);
    let source = common::avm(parameters);
    let (_, events) = input
        .internal_event_reads()
        .ok()?
        .into_iter()
        .find(|(read, _)| read.source == source && read.event_class == BOOK_CODE_EVENT_CLASS)?;
    let newest = events.last()?;
    if newest.event_class != BOOK_CODE_EVENT_CLASS
        || newest.event_name != event::PARAMS_BOOK_CODE
        || newest.topics != [parameters.0.as_slice()]
    {
        return None;
    }
    let fields = decode_event_fields(newest.fields_binary).ok()?;
    let [EventField {
        name: hash_name,
        value: EventValue::Data(hash),
    }, EventField {
        name: selected_name,
        value: EventValue::Data(selected),
    }] = fields.as_slice()
    else {
        return None;
    };
    if hash_name != "code_hash" || selected_name != "selected_code_id" {
        return None;
    }
    Some((
        selected.as_slice().try_into().ok()?,
        hash.as_slice().try_into().ok()?,
    ))
}

/// B §5: the root's eligibility changes visible in the message's snapshot,
/// oldest first, as `(seq, window)`. `None` when the message declares no
/// read of the root's ring; a malformed event ends the list there.
#[cfg(not(feature = "provider-eligibility-prototype"))]
pub(super) fn eligibility(
    input: &MessageInput<'_>,
    book: &BookInit,
) -> Option<alloc::vec::Vec<(u64, EligibilityWindow)>> {
    let root = k1::mining_root(&book.shared);
    let source = common::avm(root);
    let (_, events) = input
        .internal_event_reads()
        .ok()?
        .into_iter()
        .find(|(read, _)| read.source == source && read.event_class == ELIGIBILITY_EVENT_CLASS)?;
    let mut changes = alloc::vec::Vec::new();
    for e in events {
        if e.event_class != ELIGIBILITY_EVENT_CLASS
            || e.event_name != event::ROOT_ELIGIBILITY
            || e.topics != [root.0.as_slice()]
        {
            break;
        }
        let Ok(fields) = decode_event_fields(e.fields_binary) else {
            break;
        };
        let [EventField {
            name: n0,
            value: EventValue::U64(admitted_epoch),
        }, EventField {
            name: n1,
            value: EventValue::Data(endpoint),
        }, EventField {
            name: n2,
            value: EventValue::U64(removed_epoch),
        }, EventField {
            name: n3,
            value: EventValue::U64(seq),
        }] = fields.as_slice()
        else {
            break;
        };
        let Ok(endpoint) = endpoint.as_slice().try_into() else {
            break;
        };
        if n0 != "admitted_epoch" || n1 != "endpoint" || n2 != "removed_epoch" || n3 != "seq" {
            break;
        }
        changes.push((
            *seq,
            EligibilityWindow {
                endpoint,
                admitted_epoch: *admitted_epoch,
                removed_epoch: *removed_epoch,
            },
        ));
    }
    Some(changes)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::tests::{self, BUYER, CTX, NOW, PRICES, SELLER, STRANGER};
    use crate::{economics, market_json, Book};
    use avm_contract_sdk::{
        decode_message_input, encode_event_fields, AccountAddress, Contract, MessageOutput,
    };
    use common::{
        avm,
        testing::{raw_input, values, Call},
    };
    use tee_market_api::{method, status, Address, ClosedEntry, Encode, OFFER_DEAL_FEE};

    fn result(event_class: u64, topic: Address, snapshots: &[Vec<u8>]) -> Vec<u8> {
        let mut result = vec![1, 0, 0, 0, 0, 0, snapshots.len() as u8, 0];
        for snapshot in snapshots {
            let fields = encode_event_fields(&[EventField {
                name: "market".into(),
                value: EventValue::Data(snapshot.clone()),
            }])
            .unwrap();
            result.extend_from_slice(&[0; 48]);
            event_class.encode(&mut result);
            (event::PARAMS_MARKET.len() as u16).encode(&mut result);
            1u16.encode(&mut result);
            (fields.len() as u32).encode(&mut result);
            result.extend_from_slice(event::PARAMS_MARKET.as_bytes());
            64u16.encode(&mut result);
            result.extend_from_slice(&topic.0);
            result.extend_from_slice(&fields);
        }
        result
    }

    /// `call` declaring one read with its `result`, beside an empty read of
    /// the root's eligibility ring, as the wallets declare.
    fn input(
        state: &[u8],
        call: &Call,
        source: AccountAddress,
        class: u64,
        result: &[u8],
    ) -> Vec<u8> {
        let root = k1::mining_root(&common::testing::shared());
        if result.is_empty() {
            // Declared reads without any results.
            let mut bytes = raw_input(state, call);
            let length_at = 260 + 2 + 20 * call.balance.len() + 4 + state.len();
            let message_at = length_at + 4;
            let mut declared = [(source, class), (avm(root), ELIGIBILITY_EVENT_CLASS)];
            declared.sort_by_key(|(s, c)| (s.dapp_id, s.account_id, *c));
            let mut read = vec![2, 0, 0, 0];
            for (s, c) in declared {
                read.extend_from_slice(&s.dapp_id);
                read.extend_from_slice(&s.account_id);
                c.encode(&mut read);
            }
            let msg_len = u32::from_le_bytes(bytes[length_at..message_at].try_into().unwrap());
            bytes[length_at..message_at]
                .copy_from_slice(&(msg_len + read.len() as u32).to_le_bytes());
            bytes[message_at + 1] |= 8;
            bytes.splice(message_at + 176..message_at + 176, read);
            return bytes;
        }
        assert_eq!(result[..4], [1, 0, 0, 0]);
        input_reads(
            state,
            call,
            &[
                (source, class, result[4..].to_vec()),
                (
                    avm(root),
                    ELIGIBILITY_EVENT_CLASS,
                    ring_part(ELIGIBILITY_EVENT_CLASS, event::ROOT_ELIGIBILITY, root, &[]),
                ),
            ],
        )
    }

    /// One read's part of the results: its `fields_binary` events, oldest
    /// first, all of `event_class`/`name` with the one `topic`.
    pub(crate) fn ring_part(
        event_class: u64,
        name: &str,
        topic: Address,
        events: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut part = vec![0, 0, events.len() as u8, 0];
        for fields in events {
            part.extend_from_slice(&[0; 48]);
            event_class.encode(&mut part);
            (name.len() as u16).encode(&mut part);
            1u16.encode(&mut part);
            (fields.len() as u32).encode(&mut part);
            part.extend_from_slice(name.as_bytes());
            64u16.encode(&mut part);
            part.extend_from_slice(&topic.0);
            part.extend_from_slice(fields);
        }
        part
    }

    /// `call` declaring `reads`, each `(source, class, part)`, with their
    /// results.
    pub(crate) fn input_reads(
        state: &[u8],
        call: &Call,
        reads: &[(AccountAddress, u64, Vec<u8>)],
    ) -> Vec<u8> {
        let mut bytes = raw_input(state, call);
        let length_at = 260 + 2 + 20 * call.balance.len() + 4 + state.len();
        let message_at = length_at + 4;
        let mut section = (reads.len() as u32).to_le_bytes().to_vec();
        let mut results = (reads.len() as u32).to_le_bytes().to_vec();
        let mut reads = reads.to_vec();
        reads.sort_by_key(|(source, class, _)| (source.dapp_id, source.account_id, *class));
        for (index, (source, class, part)) in reads.iter().enumerate() {
            section.extend_from_slice(&source.dapp_id);
            section.extend_from_slice(&source.account_id);
            class.encode(&mut section);
            // Each result names its read by index in the declaration.
            let mut part = part.clone();
            part[..2].copy_from_slice(&(index as u16).to_le_bytes());
            results.extend_from_slice(&part);
        }
        let msg_len = u32::from_le_bytes(bytes[length_at..message_at].try_into().unwrap());
        bytes[length_at..message_at]
            .copy_from_slice(&(msg_len + section.len() as u32).to_le_bytes());
        bytes[message_at + 1] |= 8;
        let section_at = message_at + 176;
        bytes.splice(section_at..section_at, section);
        bytes.truncate(bytes.len() - 4);
        (results.len() as u32).encode(&mut bytes);
        bytes.extend_from_slice(&results);
        bytes
    }

    /// The root's eligibility ring event of change `seq`.
    pub(crate) fn eligibility_event(seq: u64, w: &EligibilityWindow) -> Vec<u8> {
        encode_event_fields(&[
            EventField {
                name: "admitted_epoch".into(),
                value: EventValue::U64(w.admitted_epoch),
            },
            EventField {
                name: "endpoint".into(),
                value: EventValue::Data(w.endpoint.to_vec()),
            },
            EventField {
                name: "removed_epoch".into(),
                value: EventValue::U64(w.removed_epoch),
            },
            EventField {
                name: "seq".into(),
                value: EventValue::U64(seq),
            },
        ])
        .unwrap()
    }

    /// `call` reading the market `values` and the root's eligibility
    /// `changes`.
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    pub(crate) fn with_market_and_eligibility(
        state: &[u8],
        call: &Call,
        market: &MarketValues,
        changes: &[(u64, EligibilityWindow)],
    ) -> Vec<u8> {
        let params = tests::params();
        let root = k1::mining_root(&common::testing::shared());
        let events: Vec<_> = changes
            .iter()
            .map(|(seq, w)| eligibility_event(*seq, w))
            .collect();
        input_reads(
            state,
            call,
            &[
                (
                    avm(params),
                    MARKET_EVENT_CLASS,
                    ring_part(
                        MARKET_EVENT_CLASS,
                        event::PARAMS_MARKET,
                        params,
                        &[encode_event_fields(&[EventField {
                            name: "market".into(),
                            value: EventValue::Data(market_json(market)),
                        }])
                        .unwrap()],
                    ),
                ),
                (
                    avm(root),
                    ELIGIBILITY_EVENT_CLASS,
                    ring_part(
                        ELIGIBILITY_EVENT_CLASS,
                        event::ROOT_ELIGIBILITY,
                        root,
                        &events,
                    ),
                ),
            ],
        )
    }

    #[cfg(feature = "provider-eligibility-prototype")]
    pub(crate) fn with_market_and_eligibility(
        state: &[u8],
        call: &Call,
        market: &MarketValues,
        changes: &[(u64, EligibilityWindow)],
    ) -> Vec<u8> {
        use tee_market_api::{
            book::RetainedBookRecord,
            method,
            provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
            provider_admission::{Admission, EVENT_CLASS, EVENT_NAME, FIELD_NAME},
            BookState, ClosedArgs, Decode,
        };
        let params = tests::params();
        let mut reads = vec![(
            avm(params),
            MARKET_EVENT_CLASS,
            ring_part(
                MARKET_EVENT_CLASS,
                event::PARAMS_MARKET,
                params,
                &[encode_event_fields(&[EventField {
                    name: "market".into(),
                    value: EventValue::Data(market_json(market)),
                }])
                .unwrap()],
            ),
        )];
        // Ordinary preexisting pricing/accounting tests explicitly seed a
        // synthetic listed endpoint with the old mining() fixture. Supply a
        // canonical binary admission event for THAT fixture; production
        // never interprets these old retained rows as eligibility.
        if call.method == method::MARKET_CLOSED {
            if let (Ok(report), Some(book)) = (
                ClosedArgs::from_body(&call.body),
                state
                    .get(1..)
                    .and_then(|raw| BookState::from_bytes(raw).ok()),
            ) {
                let provider = report.provider_id;
                let epoch = u64::from(call.seq_no) / tee_market_api::REWARD_EPOCH_BLOCKS
                    * tee_market_api::REWARD_EPOCH_BLOCKS;
                let legacy_fixture = book.retained.iter().any(|r| {
                    matches!(r,
                    RetainedBookRecord::MiningEligibility{endpoint,admitted_epoch,removed_epoch}
                    if *endpoint==provider && *admitted_epoch<=epoch && epoch<*removed_epoch)
                });
                let supplied_fixture = changes
                    .iter()
                    .rev()
                    .find(|(_, w)| w.endpoint == provider)
                    .is_some_and(|(_, w)| w.eligible(epoch));
                if legacy_fixture || supplied_fixture {
                    let authority = k1::provider_eligibility(
                        &k1::mining_root(&book.init.shared),
                        &PROVIDER_ELIGIBILITY_PACKAGE,
                        &provider,
                    );
                    let fields = common::event_fields(&[(
                        FIELD_NAME,
                        EventValue::Data(
                            Admission {
                                provider,
                                revision: 1,
                                admitted: true,
                            }
                            .to_bytes(),
                        ),
                    )]);
                    reads.push((
                        avm(authority),
                        EVENT_CLASS,
                        ring_part(EVENT_CLASS, EVENT_NAME, authority, &[fields]),
                    ));
                }
            }
        }
        input_reads(state, call, &reads)
    }

    pub(crate) fn with_market_read(
        state: &[u8],
        call: &Call,
        source: Address,
        market: &MarketValues,
    ) -> Vec<u8> {
        input(
            state,
            call,
            avm(source),
            MARKET_EVENT_CLASS,
            &result(MARKET_EVENT_CLASS, source, &[market_json(market)]),
        )
    }

    #[test]
    fn book_uses_the_global_terms_visible_at_block_start() {
        let hash = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
        assert_eq!(
            MARKET_EVENT_CLASS,
            u64::from_le_bytes(hash[..8].try_into().unwrap())
        );
        let parameters = tests::params();
        let mut live = values();
        live.offer_lifetime_s -= 1;
        live.commission_bp += 1;
        let publication_block = 20;
        let published = [market_json(&values()), market_json(&live)];
        let call = |state: &[u8], c: &Call, visible: &[Vec<u8>]| {
            let events = result(MARKET_EVENT_CLASS, parameters, visible);
            let bytes = input(state, c, avm(parameters), MARKET_EVENT_CLASS, &events);
            Book::process_message(decode_message_input(&bytes).unwrap())
        };
        let mut sell = tests::to(
            tests::wallet(SELLER),
            method::MARKET_SELL,
            tests::sell(SELLER, NOW.into()),
            3 * OFFER_DEAL_FEE,
            NOW,
        );
        sell.seq_no = publication_block;
        // B13: a Book without a visible numeric market event refuses sell.
        let unready = common::testing::state(&tests::deploy_book());
        assert_eq!(call(&unready, &sell, &[]).status_code, status::NOT_READY);
        // The AVM resolves reads at block start. Its input frame for the
        // publication block carries only the previously committed event.
        let state = tests::ready();
        let out = call(&state, &sell, &published[..1]);
        let state = common::testing::state(&out);
        assert_eq!(
            tests::book(&state).offers[0].expires_at,
            u64::from(NOW + values().offer_lifetime_s)
        );

        // The next block includes the new event, even at the same block time.
        let mut sell = tests::to(
            tests::wallet(STRANGER),
            method::MARKET_SELL,
            {
                let mut args = tests::sell_args(STRANGER, NOW.into());
                args.expires_at = u64::from(NOW) + u64::from(live.offer_lifetime_s);
                tests::sign_sell_args(&mut args, &tests::miner(STRANGER));
                args.to_body()
            },
            3 * OFFER_DEAL_FEE,
            NOW,
        );
        sell.seq_no = publication_block + 1;
        let out = call(&state, &sell, &published);
        let state = common::testing::state(&out);
        let sold = tests::book(&state);
        assert_eq!(sold.market, None);
        for (seller, lifetime) in [
            (SELLER, values().offer_lifetime_s),
            (STRANGER, live.offer_lifetime_s),
        ] {
            let offer = sold
                .offers
                .iter()
                .find(|offer| offer.seller_wallet == tests::wallet(seller))
                .unwrap();
            assert_eq!(offer.expires_at, u64::from(NOW + lifetime));
        }
        assert!(out.callback_intents.is_empty());
        let worst = economics::worst_reserve(&tests::single_rates(PRICES, CTX)).unwrap();
        let buyer_money = tests::money() - economics::commission(worst)
            + economics::commission_for(worst, live.commission_bp);
        let mut order = tests::to(
            tests::wallet(BUYER),
            method::MARKET_ORDER,
            tests::order_body(PRICES, CTX),
            buyer_money,
            NOW,
        );
        order.seq_no = sell.seq_no;
        let out = call(&state, &order, &published);
        assert_eq!(out.status_code, 0);
        assert_eq!(tests::dealt(&out).terms.commission_bp, live.commission_bp);
    }

    #[test]
    fn market_names_are_exact_and_all_six_are_required() {
        let state = tests::ready();
        let parameters = tests::params();
        let call = tests::to(
            tests::wallet(SELLER),
            method::MARKET_SELL,
            tests::sell(SELLER, NOW.into()),
            OFFER_DEAL_FEE,
            NOW,
        );
        let six = market_json(&values());
        let check = |bytes: &[u8], valid| {
            let events = result(MARKET_EVENT_CLASS, parameters, &[bytes.to_vec()]);
            let raw = input(&state, &call, avm(parameters), MARKET_EVENT_CLASS, &events);
            let decoded = decode_message_input(&raw).unwrap();
            let book = crate::State::open(&state).unwrap();
            assert_eq!(latest(&decoded, &book.init).is_some(), valid);
            if !valid {
                assert_not_ready(&raw);
            }
        };
        check(&six, true);
        for field in [
            b"book_keep".as_slice(),
            b"commission_bp",
            b"invoice_s",
            b"offer_lifetime_s",
            b"referral_bp",
            b"top_up",
        ] {
            let mut five = json::parse(&six).unwrap();
            let json::Kind::Obj(ref mut fields) = five.kind else {
                panic!("market object")
            };
            fields.retain(|(name, _)| name.as_slice() != field);
            check(&five.canonical(), false);
        }
        let mut unknown = json::parse(&six).unwrap();
        let json::Kind::Obj(ref mut fields) = unknown.kind else {
            panic!("market object")
        };
        fields.retain(|(name, _)| name != b"referral_bp");
        fields.push((
            b"unexpected".to_vec(),
            json::Value {
                kind: json::Kind::Num(0),
            },
        ));
        let unknown = unknown.canonical();
        // Exactly six sorted names, but one is not a market parameter.
        assert!(json::parse_ordered(&unknown).is_some());
        for invalid in [
            unknown,
            br#"{"book_keep":0,"commission_bp":50,"invoice_s":60,"offer_lifetime_s":300,"referral_bp":0,"top_up":0,"top_up":0}"#.to_vec(),
            br#"{"book_keep":0,"commission_bp":50,"invoice_s":60,"offer_lifetime_s":300,"referral_bp":10001,"top_up":0}"#.to_vec(),
            // The old two fields are refused individually and together,
            // even when a correctly authenticated event has sorted names.
            br#"{"book_keep":0,"closing_s":1200,"commission_bp":50,"invoice_s":60,"offer_lifetime_s":300,"referral_bp":0,"top_up":0}"#.to_vec(),
            br#"{"book_keep":0,"commission_bp":50,"invoice_s":60,"offer_lifetime_s":300,"referral_bp":0,"stream_idle_s":3600,"top_up":0}"#.to_vec(),
            br#"{"book_keep":0,"closing_s":1200,"commission_bp":50,"invoice_s":60,"offer_lifetime_s":300,"referral_bp":0,"stream_idle_s":3600,"top_up":0}"#.to_vec(),
        ] {
            check(&invalid, false);
        }
    }

    #[test]
    fn old_parameters_field_order_is_refused_and_current_order_trades() {
        // Only the current canonical ordering is accepted in a fresh market.
        let historical = br#"{"offer_lifetime_s":300,"book_keep":0,"top_up":0,"commission_bp":50,"invoice_s":60,"referral_bp":0}"#;
        assert!(json::parse_ordered(historical).is_none());
        let ordered = json::parse(historical).unwrap().canonical();
        for snapshot in [historical.as_slice(), ordered.as_slice()] {
            let state = tests::ready();
            let parameters = tests::params();
            let events = result(MARKET_EVENT_CLASS, parameters, &[snapshot.to_vec()]);
            let sell = tests::to(
                tests::wallet(SELLER),
                method::MARKET_SELL,
                tests::sell(SELLER, NOW.into()),
                3 * OFFER_DEAL_FEE,
                NOW,
            );
            let raw = input(&state, &sell, avm(parameters), MARKET_EVENT_CLASS, &events);
            let sold = Book::process_message(decode_message_input(&raw).unwrap());
            if snapshot == historical.as_slice() {
                assert_eq!(sold.status_code, status::NOT_READY);
                assert!(sold.outbound_intents.is_empty());
                continue;
            }
            assert_eq!(sold.status_code, 0, "{sold:?}");
            let state = common::testing::applied(&state, &sold);
            let order = tests::to(
                tests::wallet(BUYER),
                method::MARKET_ORDER,
                tests::order_body(PRICES, CTX),
                tests::money(),
                NOW,
            );
            let raw = input(&state, &order, avm(parameters), MARKET_EVENT_CLASS, &events);
            let bought = Book::process_message(decode_message_input(&raw).unwrap());
            assert_eq!(bought.status_code, 0, "{bought:?}");
            assert_eq!(tests::dealt(&bought).terms.commission_bp, 50);
        }
    }

    #[test]
    fn no_trade_admission_uses_a_missing_or_invalid_global_result() {
        let state = tests::ready();
        let parameters = tests::params();
        let source = avm(parameters);
        let class = MARKET_EVENT_CLASS;
        let sell = tests::to(
            tests::wallet(SELLER),
            method::MARKET_SELL,
            tests::sell(SELLER, NOW.into()),
            OFFER_DEAL_FEE,
            NOW,
        );
        let order = tests::to(
            tests::wallet(BUYER),
            method::MARKET_ORDER,
            tests::order_body(PRICES, CTX),
            tests::money(),
            NOW,
        );
        let valid_json = market_json(&values());
        let good = result(class, parameters, core::slice::from_ref(&valid_json));
        for call in [&sell, &order] {
            assert_not_ready(&raw_input(&state, call));
            for (sender, requested_class, events) in [
                (source, class, Vec::new()),
                (source, class, result(class, parameters, &[])),
                (
                    source,
                    class,
                    result(class, parameters, &[valid_json.clone(), b"{}".to_vec()]),
                ),
                (
                    source,
                    class,
                    result(class, parameters, &[br#"{"offer_lifetime_s":0}"#.to_vec()]),
                ),
                (
                    source,
                    class,
                    result(class, Address([7; 64]), std::slice::from_ref(&valid_json)),
                ),
                (
                    source,
                    class,
                    result(class ^ 1, parameters, std::slice::from_ref(&valid_json)),
                ),
                (source, class ^ 1, good.clone()),
                (
                    AccountAddress {
                        dapp_id: [99; 32],
                        ..source
                    },
                    class,
                    good.clone(),
                ),
                (
                    AccountAddress {
                        account_id: [99; 32],
                        ..source
                    },
                    class,
                    good.clone(),
                ),
            ] {
                assert_not_ready(&input(&state, call, sender, requested_class, &events));
            }
        }
    }

    #[test]
    fn malformed_orders_are_refused_before_readiness() {
        let state = common::testing::state(&tests::deploy_book());
        let call = tests::to(
            tests::wallet(BUYER),
            method::MARKET_ORDER,
            vec![0],
            tests::money(),
            NOW,
        );
        let bytes = raw_input(&state, &call);
        let out = Book::process_message(decode_message_input(&bytes).unwrap());
        assert_eq!(out.status_code, status::MALFORMED);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }

    fn assert_not_ready(bytes: &[u8]) {
        let out = Book::process_message(decode_message_input(bytes).unwrap());
        assert_eq!(out.status_code, status::NOT_READY);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }

    #[test]
    fn close_funds_the_shared_contracts_only_with_live_global_values() {
        let state = tests::ready();
        let seller_wallet = tests::wallet(SELLER);
        let stream = Address::new(tests::me().dapp_id(), [22; 32]);
        let mut call = tests::to(
            stream,
            method::MARKET_CLOSED,
            crate::tests::closed_report(
                1,
                ClosedEntry {
                    status: 4,
                    code: 429,
                    input: 0,
                    cached: 0,
                    write_short: 0,
                    write_long: 0,
                    output: 0,
                    first_token_ms: 0,
                    generation_ms: 0,
                    amount: 0,
                },
                seller_wallet,
                tests::single_rates(tests::PRICES, tests::CTX),
                [0x9d; 32],
            )
            .to_body(),
            0,
            NOW,
        );
        call.balance = vec![(2, tee_market_api::PAYOUT_FEE + 2_000_000)];
        let run = |bytes: Vec<u8>| -> MessageOutput {
            let out = Book::process_message(decode_message_input(&bytes).unwrap());
            assert_eq!(out.status_code, 0);
            assert_eq!(out.event_intents[0].event_name, event::REQUEST_CLOSED);
            out
        };
        assert!(run(raw_input(&state, &call)).outbound_intents.is_empty());
        let mut live = values();
        live.book_keep = 0;
        live.top_up = 500;
        let out = run(with_market_read(&state, &call, tests::params(), &live));
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(
            out.outbound_intents[0].extra,
            common::shell(u128::from(live.top_up))
        );
        live.top_up = 0;
        assert!(run(with_market_read(&state, &call, tests::params(), &live))
            .outbound_intents
            .is_empty());
    }

    pub(crate) fn book_code_input(
        state: &[u8],
        call: &Call,
        source: Address,
        topic: Address,
        selections: &[[u8; 32]],
    ) -> Vec<u8> {
        let fields: Vec<_> = selections
            .iter()
            .map(|selected| {
                encode_event_fields(&[
                    EventField {
                        name: "code_hash".into(),
                        value: EventValue::Data(vec![0xc5; 32]),
                    },
                    EventField {
                        name: "selected_code_id".into(),
                        value: EventValue::Data(selected.to_vec()),
                    },
                ])
                .unwrap()
            })
            .collect();
        input_reads(
            state,
            call,
            &[(
                avm(source),
                BOOK_CODE_EVENT_CLASS,
                ring_part(
                    BOOK_CODE_EVENT_CLASS,
                    event::PARAMS_BOOK_CODE,
                    topic,
                    &fields,
                ),
            )],
        )
    }

    pub(crate) fn with_book_code(state: &[u8], call: &Call, selected: [u8; 32]) -> MessageOutput {
        let parameters = k1::parameters(&tests::book(state).init.shared);
        let bytes = book_code_input(state, call, parameters, parameters, &[selected]);
        Book::process_message(decode_message_input(&bytes).unwrap())
    }

    /// N2/N4: the six-field event has exact numeric values.
    /// Each value is read at its bound and refused beyond it or as another type.
    #[test]
    fn a_stored_market_event_is_read_by_its_exact_numbers() {
        let state = tests::ready();
        let parameters = tests::params();
        let call = tests::to(
            tests::wallet(SELLER),
            method::MARKET_SELL,
            tests::sell(SELLER, NOW.into()),
            OFFER_DEAL_FEE,
            NOW,
        );
        let raw = |text: &str| {
            let events = result(MARKET_EVENT_CLASS, parameters, &[text.as_bytes().to_vec()]);
            input(&state, &call, avm(parameters), MARKET_EVENT_CLASS, &events)
        };
        let read = |text: &str| {
            let raw = raw(text);
            let book = crate::State::open(&state).unwrap();
            latest(&decode_message_input(&raw).unwrap(), &book.init)
        };
        let expected = MarketValues {
            invoice_s: 3,
            offer_lifetime_s: 301,
            book_keep: 7,
            top_up: 9,
            commission_bp: 51,
            referral_bp: 52,
        };
        let six = r#"{"book_keep":7,"commission_bp":51,"invoice_s":3,"offer_lifetime_s":301,"referral_bp":52,"top_up":9}"#;
        assert_eq!(read(six), Some(expected));
        // One name less, and the same names in another order.
        let missing_referral = six.replace(r#""referral_bp":52,"#, "");
        let other = r#"{"offer_lifetime_s":301,"book_keep":7,"top_up":9,"commission_bp":51,"invoice_s":3,"referral_bp":52}"#;
        assert_eq!((read(&missing_referral), read(other)), (None, None));
        let missing_invoice = six.replace(r#""invoice_s":3,"#, "");
        assert_eq!(read(&missing_invoice), None);
        for (field, value, least, most) in [
            ("invoice_s", 3u64, 1u64, 60u64),
            ("offer_lifetime_s", 301u64, 1u64, u64::from(u32::MAX)),
            ("commission_bp", 51, 0, 10_000),
            ("referral_bp", 52, 0, 10_000),
        ] {
            let with = |new: String| {
                let member = format!(r#""{field}":{value}"#);
                assert_eq!(six.matches(&member).count(), 1);
                six.replace(&member, &format!(r#""{field}":{new}"#))
            };
            for good in [least, most] {
                assert!(read(&with(good.to_string())).is_some(), "{field} {good}");
            }
            let below = least.checked_sub(1).map(|v| v.to_string());
            for bad in below.into_iter().chain([
                (most + 1).to_string(),
                format!(r#""{value}""#),
                format!("{value}.5"),
            ]) {
                let text = with(bad);
                assert_eq!(read(&text), None, "{text}");
                assert_not_ready(&raw(&text));
            }
        }
        for (field, value) in [("book_keep", 7), ("top_up", 9)] {
            let member = format!(r#""{field}":{value}"#);
            let with = |new: &str| six.replace(&member, &format!(r#""{field}":{new}"#));
            for good in ["0", "18446744073709551615"] {
                assert!(read(&with(good)).is_some());
            }
            for bad in ["-1", "18446744073709551616", r#""1""#, "1.5"] {
                let text = with(bad);
                assert_eq!(read(&text), None, "{text}");
                assert_not_ready(&raw(&text));
            }
        }
    }
}
