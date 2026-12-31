//! M §3.1: the Block Manager may serve an order's row before the other events of its account.
use super::*;

/// EP-01, LP-01, GOSH Sandbox §2: an order row whose own Init or Terms are not all served yet gives
/// no order, also not the verified order before it, and the read keeps its cursor; the same rows
/// with those events give both orders.
#[tokio::test]
async fn an_order_with_an_unserved_event_starts_nothing_until_the_event_is_served() {
    let (first, first_rows) = sandbox_order::created("01", 9);
    let (second, second_rows) = sandbox_order::created("02", 12);
    let release = sandbox_order::release();
    let whole = [first_rows, second_rows.clone()].concat();
    // The second order's Init, its created event and each of its parts.
    for missing in 0..second_rows.len() {
        let mut rows = whole.clone();
        let at = rows.len() - second_rows.len() + missing;
        let row = rows.remove(at);
        let discovered = row["event_name"] == sandbox::ORDER_FUNDED;
        let redundant = row["event_name"] == tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT;
        let fake = Fake {
            rows,
            ..Fake::default()
        };
        let link = link(fake, |_| {}).await;
        let read = link.chain.sandbox_orders(&release, None).await;
        // Without its row the order is not known at all.
        assert_eq!(
            read.map(|(orders, _)| orders.len()).ok(),
            if redundant {
                Some(2)
            } else {
                discovered.then_some(1)
            }
        );
        link.fake.lock().unwrap().rows.insert(at, row);
        let (orders, cursor) = link.chain.sandbox_orders(&release, None).await.unwrap();
        let found: Vec<[u8; 64]> = orders.iter().map(|order| order.order).collect();
        assert_eq!(found, [first, second]);
        assert_eq!(cursor.as_deref(), Some("02"));
    }
}
