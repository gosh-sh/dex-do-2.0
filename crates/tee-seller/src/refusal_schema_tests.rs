use super::*;

/// GOSH Sandbox §5: the schema of `tee.call.failed` is that of its verified emitter. The seller
/// wallet's has the ingress nonce; the same row of an order, and the order's own schema with the
/// method, name no call of the wallet.
#[test]
fn a_refusal_is_read_by_the_schema_of_its_emitter() {
    let (wallet, order) = (SELLER_WALLET, [0x44; 64]);
    let to = format!("{}:{}", "44".repeat(32), "44".repeat(32));
    let of_wallet = vec![
        field("nonce", "u64", "7"),
        field("status", "u64", "1003"),
        field("to", "address", &to),
    ];
    let of_order = vec![
        field("cause_msg_hash", "data", &"0c".repeat(32)),
        field("method", "u64", "9"),
        field("status", "u64", "1003"),
        field("to", "address", &to),
    ];
    let read = |emitter: &A64, fields: &Vec<EventField>| {
        call_failed(&order_event(emitter, CALL_FAILED, fields.clone()), &wallet)
    };
    assert_eq!(
        read(&wallet, &of_wallet),
        Some(CallFailed {
            to: order,
            nonce: 7,
            status: 1003,
        })
    );
    assert_eq!(read(&order, &of_wallet), None);
    assert_eq!(read(&order, &of_order), None);
    assert_eq!(read(&wallet, &of_order), None);
}
