use serde_json::Value;
use tee_event_proof::{prove_event_record, Network, Refusal, SystemMinter};

fn minters(list: &Value) -> Vec<SystemMinter> {
    let id = |v: &Value| {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    list.as_array()
        .unwrap()
        .iter()
        .map(|m| SystemMinter {
            address: (id(&m["dapp_id"]), id(&m["account_id"])),
            selected_code_id: id(&m["selected_code_id"]),
            currency_id: m["currency_id"].as_u64().unwrap() as u32,
        })
        .collect()
}

#[test]
fn shellnet_bridge_upgrade() {
    let facts: Value =
        serde_json::from_str(include_str!("../../../shellnet/network/network.json")).unwrap();
    let current = minters(&facts["system_minters"]);
    let retired = minters(&facts["retired_system_minters"][0]);
    let old = Network::new(None, &retired).unwrap();
    let active = Network::new(None, &current).unwrap();
    let network = Network::new(None, &current)
        .unwrap()
        .with_retired(None, &[retired])
        .unwrap();
    let unknown = Network::new(None, &[]).unwrap();
    let read = |file: &str| {
        serde_json::from_slice::<Value>(
            &std::fs::read(format!("tests/fixtures/{file}.json")).unwrap(),
        )
        .unwrap()
    };
    for i in [1, 2, 5, 11] {
        let block = read(&format!("block{i}"));
        let row = read(&format!("row{i}"));
        assert_eq!(
            prove_event_record(&unknown, &block, &row),
            Err(Refusal::Malformed("AVM block part"))
        );
        assert_eq!(prove_event_record(&old, &block, &row).is_ok(), i == 1);
        assert_eq!(prove_event_record(&active, &block, &row).is_ok(), i != 1);
        let frame = prove_event_record(&network, &block, &row).unwrap();
        let event = network
            .event_of_frame(
                &hex::decode(row["block_id"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                &frame,
            )
            .unwrap();
        assert_eq!(event.event_name, row["event_name"]);
        if i == 11 {
            assert!(event
                .fields
                .iter()
                .any(|field| field.name == "order" && field.value.as_deref() == Some("53")));
        }
    }
}
