//! The receipt byte budget at its exact bound.
use super::*;

/// T §10.6 step 2, §12.2: a request is admitted while exactly its 64 KiB are free, and refused
/// when one byte less is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_2_an_admission_needs_its_whole_reservation_to_the_byte() {
    let budgets = Budgets {
        capacity: 1,
        receipt_bytes: 2 * RECEIPT_ENVELOPE_BYTES,
        ..local_budgets()
    };
    let harness = Harness::with_budgets(4, Some(budgets), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let hold = |bytes| {
        let mut records = harness.miner.records.lock().unwrap();
        std::mem::replace(&mut records.bytes, bytes)
    };
    let kept = hold(RECEIPT_ENVELOPE_BYTES + 1);
    assert!((1..RECEIPT_ENVELOPE_BYTES).contains(&kept));
    let refused = harness.infer("success", [0x45; 32]).await;
    infer_refusal(refused, 503, "not_ready").await;
    hold(RECEIPT_ENVELOPE_BYTES);
    let admitted = harness.infer("success", [0x46; 32]).await;
    assert_eq!(admitted.status(), 200);
}
