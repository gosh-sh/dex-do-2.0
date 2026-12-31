//! The list of an order contract, the numbers of its orders and the money of a wallet.
mod support;

use avm_contract_sdk::{AccountAddress, EventValue};
use support::*;

const RAW_RELEASE: [u8; 32] = {
    let mut id = [0; 32];
    let mut i = 0;
    while i < 32 {
        id[i] = i as u8;
        i += 1;
    }
    id
};

fn order(f: &mut Fixture, provider: &str, value: u128) -> avm_contract_sdk::MessageOutput {
    let body = format!(r#"{{"provider":{provider},"release_id":"{RELEASE}"}}"#);
    f.call(WALLET, "miner.order.order", &body, value)
}

fn orders(f: &Fixture) -> u64 {
    let state: serde_json::Value = serde_json::from_slice(&f.state[36..]).unwrap();
    state["orders"].as_u64().unwrap()
}

#[test]
fn a_list_keeps_its_order_and_each_entry_takes_its_own_orders() {
    let mut f = Fixture::new();
    assert_eq!(f.admit().status_code, 0);
    let given = r#"[{"name":"b","number":2,"price":200},{"name":"a","number":1,"price":100}]"#;
    let stored = r#"[{"number":2,"name":"b","price":200},{"number":1,"name":"a","price":100}]"#;
    let output = f.hosting(given);
    // One field, the bytes of the state, under the address of the contract alone.
    event(
        &output,
        "miner.order.hosting",
        vec![field("hosting", EventValue::Data(stored.into()))],
    );
    let state = String::from_utf8(f.state[36..].to_vec()).unwrap();
    assert!(
        state.contains(&format!(r#""hosting":{stored},"#)),
        "{state}"
    );
    order_event(&order(&mut f, "1", 100), 1, 1, b"a", 100);
    order_event(&order(&mut f, "2", 200), 2, 2, b"b", 200);
    refused(&order(&mut f, "3", 200), 1803);

    let before = f.state.clone();
    for swapped in [
        r#"[{"number":1,"name":"a","price":100}]"#,
        r#"[{"name":"a","number":1,"price":1},{"name":"b","price":1,"number":2}]"#,
    ] {
        refused(&f.hosting(swapped), 1002);
    }
    let whole = r#"{"hosting":[{"name":"vpsbg","number":3,"price":7}]}"#;
    refused(&f.call(WALLET, "miner.order.set_hosting", whole, 0), 1001);
    assert_eq!(f.state, before);

    let output = f.call(OWNER, "miner.order.set_hosting", whole, 0);
    event(
        &output,
        "miner.order.hosting",
        vec![field(
            "hosting",
            EventValue::Data(br#"[{"number":3,"name":"vpsbg","price":7}]"#.to_vec()),
        )],
    );
    order_event(&order(&mut f, "3", 7), 3, 3, b"vpsbg", 7);
    refused(&order(&mut f, "1", 100), 1803);

    // A release id keeps its byte order from the call to the event.
    let id = hex(&RAW_RELEASE);
    let admit = format!(r#"{{"release_id":"{id}"}}"#);
    assert_eq!(f.call(STORE, "miner.order.admit", &admit, 0).status_code, 0);
    let body = format!(r#"{{"provider":3,"release_id":"{id}"}}"#);
    let output = f.call(WALLET, "miner.order.order", &body, 7);
    let fields = common::testing::fields(&output.event_intents[0]);
    let released = fields
        .iter()
        .find(|(name, _)| name == "release_id")
        .unwrap();
    assert_eq!(released.1, RAW_RELEASE);
}

#[test]
fn the_first_order_for_the_largest_number_has_a_price_above_a_u64() {
    let price = (1u128 << 64) + 1;
    let mut f = Fixture::new();
    let list = format!(r#"[{{"name":"vpsbg","number":65535,"price":{price}}}]"#);
    assert_eq!(f.hosting(&list).status_code, 0);
    assert_eq!(f.admit().status_code, 0);
    assert_ne!(WALLET.dapp_id, WALLET.account_id);
    refused(&order(&mut f, "65535", 1), 1801);
    refused(&order(&mut f, "65536", price), 1002);
    order_event(&order(&mut f, "65535", price), 1, 65535, b"vpsbg", price);
}

#[test]
fn an_order_body_has_exactly_a_provider_and_a_release_of_32_bytes() {
    let mut f = Fixture::ready();
    let before = f.state.clone();
    for body in [
        format!(r#"{{"provider":7,"release_id":"{}"}}"#, "ab".repeat(31)),
        format!(r#"{{"provider":7,"release_id":"{}"}}"#, "ab".repeat(33)),
        format!(r#"{{"provider":7,"release_id":"{}"}}"#, &RELEASE[1..]),
        format!(r#"{{"provider":7,"release_id":"{RELEASE}a"}}"#),
        format!(r#"{{"release_id":"{RELEASE}"}}"#),
        r#"{"provider":7}"#.into(),
        format!(r#"{{"provider":7,"release_id":"{RELEASE}","x":0}}"#),
        String::new(),
    ] {
        refused(&f.call(WALLET, "miner.order.order", &body, 100), 1002);
        assert_eq!(f.state, before, "{body}");
    }
    order_event(&f.order(100), 1, 7, b"dummy", 100);
}

#[test]
fn a_hundred_orders_of_one_and_of_fifty_wallets_have_the_numbers_1_to_100() {
    let mut f = Fixture::ready();
    let body = format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#);
    for number in 1..=100u64 {
        let from = AccountAddress {
            account_id: [if number <= 50 { 1 } else { number as u8 }; 32],
            ..WALLET
        };
        let output = f.call(from, "miner.order.order", &body, 100);
        event(
            &output,
            "deploy.order",
            vec![
                field("order", EventValue::U64(number)),
                field("wallet", EventValue::Data(address_bytes(from))),
                field("provider", EventValue::U64(7)),
                field("name", EventValue::Data(b"dummy".to_vec())),
                field("release_id", EventValue::Data(vec![0xab; 32])),
                field("price", EventValue::U128(100)),
            ],
        );
    }
    assert_eq!(orders(&f), 100);
}

#[test]
fn the_eighth_order_names_the_price_and_sends_only_what_its_route_leaves() {
    let mut f = Fixture::ready();
    for _ in 0..7 {
        assert_eq!(f.order(100).status_code, 0);
    }
    let body = abi(format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#).as_bytes());
    // Attached value, reserve that the caller chose, what the wallet gets back.
    let route = tee_market_api::MINER_ORDER_REFUND_FUNDING;
    for (value, reserve, back) in [
        (100, 0, 0),
        (101 + route, 0, 1),
        (1_100 + route, 0, 1_000),
        (1_100 + route, 1_000_000_000, 1_000),
    ] {
        let amounts = (value, f.balance, reserve);
        let input = frame(
            &f.state,
            WALLET,
            "miner.order.order",
            &body,
            amounts,
            false,
            false,
        );
        let output = invoke(&input, false);
        order_event(&output, 8, 7, b"dummy", 100);
        let mut after = Fixture::new();
        after.state = state(&output);
        assert_eq!(orders(&after), 8);
        assert_eq!(
            output.outbound_intents.len(),
            usize::from(back != 0),
            "{value}"
        );
        for sent in &output.outbound_intents {
            assert_eq!(
                (sent.destination, sent.method_id),
                (WALLET, method("receive"))
            );
            assert_eq!((sent.extra.len(), sent.extra[0].amount), (1, back));
            assert_eq!(
                sent.fuel_fee_shells,
                tee_market_api::MINER_ORDER_RECEIVE_FUEL
            );
            assert_eq!(value - back - route, 100, "the contract keeps the price");
        }
    }
}

#[test]
fn refused_orders_leave_the_list_and_the_next_number_intact() {
    let mut f = Fixture::new();
    assert_eq!(f.admit().status_code, 0);
    let list = r#"[{"name":"a","number":1,"price":100},{"name":"b","number":2,"price":200}]"#;
    assert_eq!(f.hosting(list).status_code, 0);
    for n in 1..=8 {
        let before = f.state.clone();
        for (provider, value, code) in [("3", 200, 1803), ("2", 199, 1801)] {
            let out = order(&mut f, provider, value);
            refused(&out, code);
            assert!(out.event_intents.is_empty());
            assert_eq!(f.state, before);
        }
        order_event(&order(&mut f, "2", 200), n, 2, b"b", 200);
    }
}
