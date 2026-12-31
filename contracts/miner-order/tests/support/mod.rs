#![allow(dead_code)]

use avm_contract_sdk::{
    decode_message_input, encode_event_fields, AccountAddress, Contract, EventField, EventKind,
    EventValue, MessageOutput, StateUpdate,
};
use miner_order_contract::MinerOrder;

/// The GOSH DApp: its id is the GOSH multisig's account id (K1).
pub const DAPP: [u8; 32] = [0x21; 32];
/// The operator of the fixture's order contract is the GOSH multisig, which is one of them (K1).
pub const OWNER: AccountAddress = AccountAddress {
    dapp_id: DAPP,
    account_id: [0x21; 32],
};
/// An operator with a standard wallet, which lives in its own DApp (K1).
pub const OPERATOR: AccountAddress = AccountAddress {
    dapp_id: [0x25; 32],
    account_id: [0x25; 32],
};
/// K1: the contract with the deployer and miner code of these package ids in the GOSH DApp.
pub const STORE: AccountAddress = AccountAddress {
    dapp_id: DAPP,
    account_id: [
        17, 103, 26, 59, 193, 201, 221, 50, 12, 63, 171, 80, 150, 80, 228, 118, 146, 43, 245, 148,
        128, 46, 116, 69, 196, 30, 150, 235, 253, 246, 44, 117,
    ],
};
pub const WALLET: AccountAddress = AccountAddress {
    dapp_id: DAPP,
    account_id: [0x23; 32],
};
pub const ORDER: AccountAddress = AccountAddress {
    dapp_id: DAPP,
    account_id: [0x24; 32],
};
pub const RELEASE: &str = "abababababababababababababababababababababababababababababababab";
pub const SHELL: u32 = 2;

pub fn address_bytes(a: AccountAddress) -> Vec<u8> {
    [a.dapp_id.as_slice(), a.account_id.as_slice()].concat()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn method(name: &str) -> u64 {
    u64::from_le_bytes(
        blake3::hash(name.as_bytes()).as_bytes()[..8]
            .try_into()
            .unwrap(),
    )
}

pub fn abi(bytes: &[u8]) -> Vec<u8> {
    [(bytes.len() as u32).to_le_bytes().as_slice(), bytes].concat()
}

/// K1: the eleven package ids, the init data.
pub fn package_ids() -> [u8; 352] {
    std::array::from_fn(|i| 1 + (i / 32) as u8)
}

/// Constructs the canonical ACMI layout and asks the pinned SDK to decode it.
/// This boundary does not authenticate ingress; runtime qualification is separate.
pub fn frame(
    state: &[u8],
    sender: AccountAddress,
    name: &str,
    body: &[u8],
    amounts: (u128, u128, u128),
    deploy: bool,
    external: bool,
) -> Vec<u8> {
    let (value, balance, reserve) = amounts;
    let mut wire = vec![0; if external { 192 } else { 176 }];
    wire[0] = u8::from(external);
    wire[1] = (if deploy { 2 } else { 0 }) | u8::from(external);
    wire[2..4].copy_from_slice(&1u16.to_le_bytes());
    wire[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    wire[8..16].copy_from_slice(&method(name).to_le_bytes());
    wire[16..32].copy_from_slice(&reserve.to_le_bytes());
    wire[32..40].copy_from_slice(&1u64.to_le_bytes());
    wire[40..44].copy_from_slice(&1000u32.to_le_bytes());
    if external {
        wire[44..48].copy_from_slice(&2000u32.to_le_bytes());
        wire[48..112].copy_from_slice(&address_bytes(ORDER));
        wire[112..144].copy_from_slice(&sender.account_id);
        wire[144..146].copy_from_slice(&64u16.to_le_bytes());
    } else {
        wire[48..112].copy_from_slice(&address_bytes(sender));
        wire[112..176].copy_from_slice(&address_bytes(ORDER));
    }
    wire.extend_from_slice(&SHELL.to_le_bytes());
    wire.extend_from_slice(&value.to_le_bytes());
    wire.extend_from_slice(body);
    if external {
        wire.extend_from_slice(&[0; 64]);
    }
    let mut frame = b"ACMI".to_vec();
    frame.extend_from_slice(&2u64.to_le_bytes());
    frame.extend_from_slice(&1000u32.to_le_bytes());
    frame.extend_from_slice(&1u32.to_le_bytes());
    frame.extend_from_slice(&[0x31; 32]);
    frame.push(u8::from(external));
    frame.extend_from_slice(&[0; 7]);
    frame.extend_from_slice(&if external {
        vec![0; 64]
    } else {
        address_bytes(sender)
    });
    frame.extend_from_slice(&if external { sender.account_id } else { [0; 32] });
    frame.extend_from_slice(&address_bytes(ORDER));
    frame.extend_from_slice(&[0x41; 32]);
    frame.extend_from_slice(&[0; 8]);
    frame.extend_from_slice(&1u16.to_le_bytes());
    frame.extend_from_slice(&SHELL.to_le_bytes());
    frame.extend_from_slice(&balance.to_le_bytes());
    frame.extend_from_slice(&abi(state));
    frame.extend_from_slice(&abi(&wire));
    frame.extend_from_slice(&4u32.to_le_bytes());
    frame.extend_from_slice(&[0; 4]);
    decode_message_input(&frame).expect("canonical SDK input");
    frame
}

/// The frame with the order contract's address replaced by `destination`.
pub fn at(frame: Vec<u8>, destination: AccountAddress) -> Vec<u8> {
    let (from, to) = (address_bytes(ORDER), address_bytes(destination));
    let mut out = Vec::with_capacity(frame.len());
    let mut i = 0;
    while i < frame.len() {
        if frame[i..].starts_with(&from) {
            out.extend_from_slice(&to);
            i += from.len();
        } else {
            out.push(frame[i]);
            i += 1;
        }
    }
    out
}

pub fn deployment() -> Vec<u8> {
    deployment_for(OWNER)
}

/// K1: the order contract of `operator`, the deploy's `owner_id`.
pub fn deployment_for(operator: AccountAddress) -> Vec<u8> {
    deployment_with(operator, &package_ids())
}

pub fn deployment_with(operator: AccountAddress, init: &[u8]) -> Vec<u8> {
    let mut body = vec![0; 288];
    body[..4].copy_from_slice(b"ACDP");
    body[40..72].copy_from_slice(&[0x42; 32]);
    body[136..168].copy_from_slice(&operator.account_id);
    body[268..272].copy_from_slice(&(init.len() as u32).to_le_bytes());
    body.extend_from_slice(init);
    frame(&[], WALLET, "", &body, (0, 10_000, 0), true, false)
}

pub fn invoke(frame: &[u8], init: bool) -> MessageOutput {
    let input = decode_message_input(frame).unwrap();
    let output = if init {
        MinerOrder::init(input)
    } else {
        MinerOrder::process_message(input)
    };
    avm_contract_sdk::encode_message_output(&output).expect("legal SDK output envelope");
    output
}

pub fn state(output: &MessageOutput) -> Vec<u8> {
    assert_eq!(output.status_code, 0, "successful transition: {output:?}");
    match output.state_update.as_ref().unwrap() {
        StateUpdate::FullReplace(bytes) => bytes.clone(),
        _ => panic!("fixture requests full replacement"),
    }
}

pub struct Fixture {
    pub state: Vec<u8>,
    pub balance: u128,
    pub now: u32,
}
impl Fixture {
    pub fn new() -> Self {
        Self {
            state: state(&invoke(&deployment(), true)),
            balance: 10_000 + tee_market_api::MINER_ORDER_REFUND_FUNDING - 2,
            now: 1000,
        }
    }
    pub fn call_raw(
        &mut self,
        sender: AccountAddress,
        name: &str,
        body: &[u8],
        value: u128,
    ) -> MessageOutput {
        let mut input = frame(
            &self.state,
            sender,
            name,
            body,
            (value, self.balance, 0),
            false,
            false,
        );
        // ACMI: the block time follows the magic and the block number.
        input[12..16].copy_from_slice(&self.now.to_le_bytes());
        let output = invoke(&input, false);
        if output.status_code == 0 {
            self.state = state(&output);
        }
        output
    }
    pub fn call(
        &mut self,
        sender: AccountAddress,
        name: &str,
        json: &str,
        value: u128,
    ) -> MessageOutput {
        self.call_raw(sender, name, &abi(json.as_bytes()), value)
    }
    pub fn hosting(&mut self, entries: &str) -> MessageOutput {
        self.call(
            OWNER,
            "miner.order.set_hosting",
            &format!(r#"{{"hosting":{entries}}}"#),
            0,
        )
    }
    pub fn admit(&mut self) -> MessageOutput {
        self.call(
            STORE,
            "miner.order.admit",
            &format!(r#"{{"release_id":"{RELEASE}"}}"#),
            0,
        )
    }
    pub fn ready() -> Self {
        let mut f = Self::new();
        assert_eq!(
            f.hosting(r#"[{"name":"dummy","number":7,"price":100}]"#)
                .status_code,
            0
        );
        assert_eq!(f.admit().status_code, 0);
        f
    }
    pub fn order(&mut self, value: u128) -> MessageOutput {
        self.call(
            WALLET,
            "miner.order.order",
            &format!(r#"{{"provider":7,"release_id":"{RELEASE}"}}"#),
            value,
        )
    }
}

pub fn refused(output: &MessageOutput, status: u32) {
    assert_eq!(output.status_code, status);
    assert!(output.state_update.is_none());
    assert!(output.event_intents.is_empty());
    assert!(
        output.outbound_intents.is_empty(),
        "refusal relies only on the runtime automatic refund"
    );
    assert!(output.callback_result_body.is_empty());
    assert!(output.callback_intents.is_empty());
    assert!(output.code_upgrade_intent.is_none());
}

pub fn event(output: &MessageOutput, name: &str, mut fields: Vec<EventField>) {
    assert_eq!(output.status_code, 0);
    assert!(output.callback_result_body.is_empty());
    let matches: Vec<_> = output
        .event_intents
        .iter()
        .filter(|e| e.event_name == name)
        .collect();
    assert_eq!(matches.len(), 1);
    let event = matches[0];
    assert_eq!(event.kind, EventKind::External);
    assert_eq!(event.event_name, name);
    assert_eq!(event.input_index, 0);
    assert_eq!(event.topics, vec![address_bytes(ORDER)]);
    fields.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        event.fields_binary,
        encode_event_fields(&fields).unwrap(),
        "exact typed event fields"
    );
}

pub fn field(name: &str, value: EventValue) -> EventField {
    EventField {
        name: name.into(),
        value,
    }
}

pub fn order_event(output: &MessageOutput, number: u64, provider: u64, name: &[u8], price: u128) {
    event(
        output,
        "deploy.order",
        vec![
            field("order", EventValue::U64(number)),
            field("wallet", EventValue::Data(address_bytes(WALLET))),
            field("provider", EventValue::U64(provider)),
            field("name", EventValue::Data(name.to_vec())),
            field("release_id", EventValue::Data(vec![0xab; 32])),
            field("price", EventValue::U128(price)),
        ],
    );
}
