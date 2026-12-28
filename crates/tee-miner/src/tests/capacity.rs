//! Technical sections 4, 10.6 ("Actual CVM capacity"), 10.9 and 18.8: one
//! CVM-wide local capacity C_local and the qualified aggregate budgets bound
//! all requests, probes and kept receipts.

use super::*;
use crate::{
    local_budgets, qualified_budgets, stand_connections, stand_memory, Budgets, Qualified,
};
use tee_miner_provider_api::RECEIPT_ENVELOPE_BYTES;

/// Activates `dummy2` with its own credential after `activate`.
async fn activate_second(harness: &Harness, operator: &SigningKey, sign: [u8; 32], kem: [u8; 32]) {
    let secret = secret_request(
        operator,
        sign,
        kem,
        "provider_credential",
        DUMMY_SECOND,
        3,
        br#"{"token":"dummy-key-two"}"#,
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
}

fn request_id(response: &reqwest::Response) -> String {
    response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned()
}

/// Admission beyond C_local is `429 busy` with a status 3 certificate at once,
/// although the provider pool has room, and the running streams complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_beyond_local_capacity_is_busy_and_running_streams_complete() {
    let harness = Harness::with_capacity(4, Some(2), false, false).await;
    let (_, sign, _) = harness.activate().await;
    let first = harness.infer("hold", [0x11; 32]).await;
    let second = harness.infer("hold", [0x12; 32]).await;
    assert_eq!(
        (first.status().as_u16(), second.status().as_u16()),
        (200, 200)
    );
    let certificate = infer_failure(harness.infer("success", [0x13; 32]).await, 429, "busy").await;
    let certificate = request_certificate(&certificate, sign);
    assert_eq!((certificate.status, certificate.context), (3, [0x13; 32]));
    let status = harness.status().await;
    assert_eq!(
        status["slots"],
        json!({"max":2, "busy":2, "free":0, "connections":local_budgets().buyer_connections}),
        "{status}"
    );
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 4, "{status}");
    harness.provider.release.add_permits(2);
    for response in [first, second] {
        let id = request_id(&response);
        response.bytes().await.unwrap();
        assert_eq!(harness.receipt(&id, sign).await["certified"], true);
    }
}

/// A channel probe takes its slot from the same C_local as ordinary work:
/// with C_local taken by a request, the probe of another provider is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probes_and_ordinary_requests_share_local_capacity() {
    let harness = Harness::with_capacity(4, Some(1), true, false).await;
    let (operator, sign, kem) = harness.activate().await;
    let held = harness.infer("hold", [0x21; 32]).await;
    assert_eq!(held.status(), 200);
    activate_second(&harness, &operator, sign, kem).await;
    let answer = finish_probe_claim(&harness.seller, DUMMY_SECOND, "canonical", 2, 1, 1).await;
    assert_eq!(answer["ok"], false);
    let status = harness.status().await;
    // No admitted probe means the original public field stays null, not
    // an object containing a malformed null model entry.
    assert_eq!(status["profiles"][DUMMY_SECOND]["probe"], Value::Null);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 1);
    harness.provider.release.add_permits(1);
    held.bytes().await.unwrap();
}

/// Two providers, each with a pool larger than C_local, never count the
/// physical capacity twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_providers_above_local_capacity_share_it_once() {
    let harness = Harness::with_capacity(4, Some(2), true, false).await;
    let (operator, sign, kem) = harness.activate().await;
    activate_second(&harness, &operator, sign, kem).await;
    harness.qualify_profile(DUMMY_SECOND, 2).await;
    harness.wait_busy(DUMMY_SECOND, 0).await;
    let first = harness.infer_on(DUMMY, "hold", [0x31; 32]).await;
    let second = harness.infer_on(DUMMY_SECOND, "hold", [0x32; 32]).await;
    assert_eq!(
        (first.status().as_u16(), second.status().as_u16()),
        (200, 200)
    );
    for profile in [DUMMY, DUMMY_SECOND] {
        let response = harness.infer_on(profile, "success", [0x33; 32]).await;
        let certificate = infer_failure(response, 429, "busy").await;
        assert_eq!(request_certificate(&certificate, sign).status, 3);
    }
    let status = harness.status().await;
    assert_eq!(
        status["slots"],
        json!({"max":2, "busy":2, "free":0, "connections":local_budgets().buyer_connections}),
        "{status}"
    );
    for profile in [DUMMY, DUMMY_SECOND] {
        assert_eq!(
            status["profiles"][profile]["slots"],
            json!({"max":4, "busy":1, "free":0}),
            "{status}"
        );
    }
    harness.provider.release.add_permits(2);
    first.bytes().await.unwrap();
    second.bytes().await.unwrap();
}

/// The kept receipts, finished or pending, stay within the receipt entry
/// budget: each request reserves its receipt before admission, a refusal at
/// the bound is the receipt-free `503 not_ready` and evicts no kept receipt
/// (section 10.6, step 2), and a deleted receipt
/// makes room (technical section 10.6, "Actual CVM capacity").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kept_receipts_are_bounded_by_the_receipt_entry_budget() {
    // The kept probe receipt, the held request and one busy refusal.
    let budgets = Budgets {
        capacity: 1,
        receipts: 3,
        ..local_budgets()
    };
    let harness = Harness::with_budgets(4, Some(budgets), false, false).await;
    let (_, sign, _) = harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let held = harness.infer("hold", [0x41; 32]).await;
    assert_eq!(held.status(), 200);
    let held_id = request_id(&held);
    let refused = harness.infer("success", [0x42; 32]).await;
    let id = request_id(&refused);
    let certificate = infer_failure(refused, 429, "busy").await;
    assert_eq!(request_certificate(&certificate, sign).status, 3);
    infer_refusal(harness.infer("success", [0x43; 32]).await, 503, "not_ready").await;
    assert_eq!(harness.miner.records.lock().unwrap().entries.len(), 3);
    let response = harness.tools[0]
        .delete(format!("http://localhost/v1/receipts/{id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let certificate = infer_failure(harness.infer("success", [0x44; 32]).await, 429, "busy").await;
    assert_eq!(request_certificate(&certificate, sign).status, 3);
    harness.provider.release.add_permits(1);
    held.bytes().await.unwrap();
    assert_eq!(harness.receipt(&held_id, sign).await["certified"], true);
}

/// The receipt byte budget counts the published envelopes and the 64 KiB
/// reservation of each admitted request (section 12.2): once the kept
/// receipts leave less than that bound, a request is refused with the
/// receipt-free `503 not_ready`, never `429` (section 10.6, step 2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_stops_at_the_receipt_byte_budget() {
    let budgets = Budgets {
        capacity: 1,
        receipt_bytes: RECEIPT_ENVELOPE_BYTES,
        ..local_budgets()
    };
    let harness = Harness::with_budgets(4, Some(budgets), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let records = || {
        let records = harness.miner.records.lock().unwrap();
        (records.entries.len(), records.bytes > 0)
    };
    // The probe reserved the whole budget and keeps its published receipt.
    assert_eq!(records(), (1, true));
    let bytes = harness.miner.records.lock().unwrap().bytes;
    let contacted = harness.provider.inference_count.load(Ordering::SeqCst);
    let free = harness.miner.slots.available_permits();
    assert!(free > 0);
    // A free slot without room for the 64 KiB bound: no request id, no
    // receipt, no provider contact, and the slot is not left taken.
    let refused = harness.infer("success", [0x45; 32]).await;
    assert!(refused.headers().get("miner-request-id").is_none());
    infer_refusal(refused, 503, "not_ready").await;
    assert_eq!(records(), (1, true));
    assert_eq!(harness.miner.records.lock().unwrap().bytes, bytes);
    assert_eq!(
        harness.provider.inference_count.load(Ordering::SeqCst),
        contacted
    );
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(harness.miner.slots.available_permits(), free);
}

/// Section 10.6, step 2: the receipt space is decided before a slot is
/// taken. With a free slot and no room for the 64 KiB bound, concurrent
/// requests are each the receipt-free `503 not_ready`: none holds the slot
/// while it is refused, so none sees the miner busy and gets `429`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_refused_for_its_receipt_never_holds_a_slot() {
    let budgets = Budgets {
        capacity: 1,
        receipt_bytes: RECEIPT_ENVELOPE_BYTES,
        ..local_budgets()
    };
    let harness = Harness::with_budgets(4, Some(budgets), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let entries = harness.miner.records.lock().unwrap().entries.len();
    for round in 0..16u8 {
        let answers = futures_util::future::join_all(
            (0..8u8).map(|i| harness.infer("success", [round * 8 + i; 32])),
        )
        .await;
        for refused in answers {
            assert!(refused.headers().get("miner-request-id").is_none());
            infer_refusal(refused, 503, "not_ready").await;
        }
    }
    assert_eq!(harness.miner.records.lock().unwrap().entries.len(), entries);
}

/// The buffer and connection budgets bound the concurrency with C_local:
/// each running request reserves its request body in the seller program and
/// in the core, its delivery buffer and its provider connection, and the
/// status reports the actual limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn buffer_and_connection_budgets_bound_the_concurrency() {
    let buffers = Budgets {
        capacity: 4,
        buffer_bytes: 2
            * (crate::inference::REQUEST_BODY
                + crate::inference::CORE_REQUEST
                + crate::inference::DELIVERY_BUFFER)
            + 1,
        ..local_budgets()
    };
    assert_eq!(buffers.concurrency(), 2);
    let connections = Budgets {
        connections: 1,
        ..buffers
    };
    assert_eq!(connections.concurrency(), 1);
    let harness = Harness::with_budgets(4, Some(buffers), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let first = harness.infer("hold", [0x46; 32]).await;
    let second = harness.infer("hold", [0x47; 32]).await;
    assert_eq!(
        (first.status().as_u16(), second.status().as_u16()),
        (200, 200)
    );
    infer_failure(harness.infer("success", [0x48; 32]).await, 429, "busy").await;
    let status = harness.status().await;
    assert_eq!(status["slots"]["max"], 2, "{status}");
    harness.provider.release.add_permits(2);
    first.bytes().await.unwrap();
    second.bytes().await.unwrap();
}

/// Section 10.9: the measured seller's live P8 claim for a group of
/// (`dummy`, `canonical`), asked again until the core answers the group's
/// outcome.
async fn claimed(harness: &Harness, id: u64, total: usize, slots: usize) -> Value {
    finish_probe_claim(&harness.seller, DUMMY, "canonical", id, total, slots).await
}

/// Waits until the miner has observed `count` upstream response heads.
async fn heads_observed(harness: &Harness, count: usize) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while harness.miner.heads.load(Ordering::SeqCst) < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the miner observes the response heads");
}

/// Section 10.9: the claim `id` of a group whose `slots` members the dummy
/// holds after their response heads; they are released once the miner has
/// observed every head, so the members generate at the same time.
async fn overlapping(harness: &Harness, id: u64, total: usize, slots: usize) -> Value {
    *harness.provider.probe_scenario.lock().unwrap() = "hold";
    let heads = harness.miner.heads.load(Ordering::SeqCst);
    let first = send_probe_claim(&harness.seller, DUMMY, "canonical", id, total, slots).await;
    assert_eq!(first["done"], false);
    heads_observed(harness, heads + slots).await;
    harness.provider.release.add_permits(slots);
    let answer = claimed(harness, id, total, slots).await;
    *harness.provider.probe_scenario.lock().unwrap() = "success";
    answer
}

/// Production probes raise a provider limit from 1 to 2 within local safety
/// (technical sections 10.9 and 18.8): ordinary admission stays at 1 until
/// a whole group of two status-2 probes passes under the seller's live P8
/// claim. A `sale_capacity` observation and a trigger without a claim start
/// no group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_probes_raise_a_provider_limit_from_one_to_two() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    let (operator, sign, kem) = harness.discover().await;
    harness.configure_probes(&operator, 2).await;
    harness.qualify_profile(DUMMY, 1).await;
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 1);
    let held = harness.infer("hold", [0x51; 32]).await;
    assert_eq!(held.status(), 200);
    infer_failure(harness.infer("success", [0x52; 32]).await, 429, "busy").await;
    harness.provider.release.add_permits(1);
    held.bytes().await.unwrap();
    seller_admitted(
        &harness.seller,
        json!({"sale_capacity":{"config_seq":2,
        "models":{"canonical":{DUMMY:{"requested":2,"reserved":0,"offered":0,"active":0}}}}}),
    )
    .await;
    reactivate(&harness, &operator, sign, kem, 3).await;
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 1);
    harness.qualify_profile(DUMMY, 2).await;
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 2);
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 1);
    // The seller's claim of two slots: the group of two runs, both members
    // generate at the same time after their response heads, and it passes.
    assert_eq!(overlapping(&harness, 3, 2, 2).await["ok"], true);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 4);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 2);
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], true);
    harness.wait_busy(DUMMY, 0).await;
    let first = harness.infer("hold", [0x53; 32]).await;
    let second = harness.infer("hold", [0x54; 32]).await;
    assert_eq!(
        (first.status().as_u16(), second.status().as_u16()),
        (200, 200)
    );
    infer_failure(harness.infer("success", [0x55; 32]).await, 429, "busy").await;
    harness.provider.release.add_permits(2);
    first.bytes().await.unwrap();
    second.bytes().await.unwrap();
}

/// Section 10.9: the claim's group of one `hold` member, with the ordinary
/// request `held` running at the claim; the group ends when `ends` released
/// the member. Returns the group's answer.
async fn group_alongside(harness: &Harness, ends: impl std::future::Future<Output = ()>) -> Value {
    *harness.provider.probe_scenario.lock().unwrap() = "hold";
    let heads = harness.miner.heads.load(Ordering::SeqCst);
    let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 4, 1).await;
    assert_eq!(first["done"], false);
    heads_observed(harness, heads + 1).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while harness.provider.probes.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the member reaches the provider");
    ends.await;
    claimed(harness, 2, 4, 1).await
}

/// Section 10.9: one eligible ordinary request that succeeds while one
/// claimed probe runs demonstrates a total of 2; the group never runs more
/// probes than its claim, whatever total the seller proposes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_request_and_one_claimed_probe_demonstrate_two() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let held = harness.infer("hold", [0x56; 32]).await;
    assert_eq!(held.status(), 200);
    let answer = group_alongside(&harness, async {
        harness.provider.release.add_permits(1);
        held.bytes().await.unwrap();
        harness.wait_busy(DUMMY, 0).await;
        harness.provider.release.add_permits(1);
    })
    .await;
    assert_eq!(answer["ok"], true);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 2);
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 2);
}

/// Section 10.9: an ordinary request still running when the group ends has
/// not completed successfully: the group of one demonstrates only one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_work_still_running_when_the_group_ends_demonstrates_nothing() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let held = harness.infer("hold", [0x57; 32]).await;
    assert_eq!(held.status(), 200);
    assert_eq!(claimed(&harness, 2, 2, 1).await["ok"], false);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], false);
    harness.provider.release.add_permits(1);
    held.bytes().await.unwrap();
}

/// Section 10.9: an ordinary request that overlaps the group but fails is no
/// successful work: nothing is promoted and the entry is not `ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_work_that_fails_alongside_the_group_demonstrates_nothing() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let held = harness.infer("hold_error", [0x58; 32]).await;
    assert_eq!(held.status(), 200);
    let answer = group_alongside(&harness, async {
        harness.provider.release.add_permits(1);
        let _ = held.bytes().await;
        harness.wait_busy(DUMMY, 0).await;
        harness.provider.release.add_permits(1);
    })
    .await;
    assert_eq!(answer["ok"], false);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], false);
}

/// Section 10.9: only ordinary work running at the claim counts toward the
/// demonstrated level; a request admitted after the claim that succeeds
/// while the members run demonstrates nothing beyond the prior limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_work_admitted_after_the_claim_demonstrates_nothing() {
    let harness = Harness::with_capacity(2, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let held = harness.infer("hold_error", [0x59; 32]).await;
    assert_eq!(held.status(), 200);
    *harness.provider.probe_scenario.lock().unwrap() = "hold";
    let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 3, 2).await;
    assert_eq!(first["done"], false);
    let profile = harness.miner.profile(DUMMY).unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        while harness.provider.probes.lock().unwrap().len() < 3
            || profile.alongside.lock().unwrap().is_none()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the members reach the provider");
    let late = harness.infer("success", [0x5a; 32]).await;
    assert_eq!(late.status(), 200);
    late.bytes().await.unwrap();
    harness.provider.release.add_permits(1);
    let _ = held.bytes().await;
    harness.wait_busy(DUMMY, 0).await;
    harness.provider.release.add_permits(2);
    assert_eq!(claimed(&harness, 2, 3, 2).await["ok"], false);
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 2);
}

/// Section 10.9: credentials replaced before the group completes: no
/// promotion, and the group's entry is not `ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_credentials_during_a_group_promote_nothing() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    let (operator, sign, kem) = harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    *harness.provider.probe_scenario.lock().unwrap() = "hold";
    let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 2, 2).await;
    assert_eq!(first["done"], false);
    tokio::time::timeout(Duration::from_secs(30), async {
        while harness.provider.probes.lock().unwrap().len() < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both members reach the provider");
    let secret = secret_request(
        &operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        3,
        br#"{"token":"dummy-key-one"}"#,
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    harness.provider.release.add_permits(2);
    // Repeats of the claim answer the same group and start none.
    assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], false);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 3);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    let probe = &status["profiles"][DUMMY]["probe"]["canonical"];
    assert!(
        probe.is_null()
            || (probe.is_object()
                && probe["ok"] == false
                && probe["request_id"].is_string()
                && probe["at"].as_u64().is_some()),
        "{probe:?}"
    );
}

/// Replaces the dummy credential without claiming any probe.
async fn reactivate(
    harness: &Harness,
    operator: &SigningKey,
    sign: [u8; 32],
    kem: [u8; 32],
    seq: u64,
) {
    let secret = secret_request(
        operator,
        sign,
        kem,
        "provider_credential",
        DUMMY,
        seq,
        br#"{"token":"dummy-key-one"}"#,
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
}

/// The kept probe receipts of `canonical` and whether each is still a record.
fn kept_receipts(harness: &Harness) -> Vec<(String, bool)> {
    let profile = harness.miner.profile(DUMMY).unwrap();
    let kept = profile.probe.lock().unwrap().kept["canonical"].clone();
    let records = harness.miner.records.lock().unwrap();
    kept.into_iter()
        .map(|id| {
            let present = records.entries.contains_key(&id);
            (id, present)
        })
        .collect()
}

/// Section 10.7: every member receipt of a probe group is kept, per
/// (provider, model), until the next group of that pair ends; then released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_group_receipts_are_kept_until_the_next_group_ends() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    let (operator, sign, kem) = harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let first = kept_receipts(&harness);
    assert_eq!(first.len(), 1);
    assert!(first[0].1);
    assert_eq!(overlapping(&harness, 2, 2, 2).await["ok"], true);
    harness.wait_busy(DUMMY, 0).await;
    let group = kept_receipts(&harness);
    assert_eq!(group.len(), 2, "the group of two");
    assert!(group.iter().all(|(_, present)| *present));
    assert!(
        !harness
            .miner
            .records
            .lock()
            .unwrap()
            .entries
            .contains_key(&first[0].0),
        "released by its successor"
    );
    reactivate(&harness, &operator, sign, kem, 3).await;
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 3);
    harness.qualify_profile(DUMMY, 3).await;
    let next = kept_receipts(&harness);
    assert_eq!(next.len(), 1, "the next claimed probe");
    let records = harness.miner.records.lock().unwrap();
    assert!(group
        .iter()
        .all(|(id, _)| !records.entries.contains_key(id)));
}

/// Section 10.9 and overview sections 149 and 261: a 1 -> 2 group with a
/// failed member and a passed one keeps the qualified limit 1, its entry is
/// not `ok`, and ordinary work goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_higher_trial_keeps_the_lower_limit() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    // One member of the group passes, the other fails.
    harness
        .provider
        .probe_passes
        .store(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], false);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 3);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], false);
    let response = harness.infer("success", [0x61; 32]).await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
}

/// Section 10.9, 10.10 and 18 (probe before `sell`): while a claimed higher
/// trial runs and after it failed, the pair keeps its prior qualification
/// and its offer at the prior bound is still signed; a failed ordinary probe
/// after it ends that qualification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_or_failed_higher_trial_keeps_the_prior_qualification() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let qualified = || {
        let profile = harness.miner.profile(DUMMY).unwrap();
        let probes = profile.probe.lock().unwrap();
        probes.qualified.contains("canonical")
    };
    assert!(qualified());
    harness
        .provider
        .probe_passes
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 2, 2).await;
    assert_eq!(first["done"], false);
    assert!(qualified());
    assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], false);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], false);
    assert!(qualified());
    // A status observation sends nothing. The claimed recovery fails.
    crate::inference::probe_again(&harness.miner);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 3);
    assert_eq!(claimed(&harness, 3, 1, 1).await["ok"], false);
    assert!(!qualified());
}

/// The budgets come only from the qualified record of a shape that the
/// guest's resources cover; reduced resources lower them, and no
/// qualification gives zero.
#[test]
fn budgets_follow_the_qualified_shape_of_the_guest() {
    let record = |capacity, scale: usize| Budgets {
        capacity,
        receipts: 10 * scale,
        receipt_bytes: 1000 * scale,
        buffer_bytes: 100 << 20,
        connections: 20 * scale,
        buyer_connections: 5 * scale,
    };
    let table = [
        Qualified {
            vcpus: 1,
            memory_mib: 892,
            budgets: record(48, 1),
        },
        Qualified {
            vcpus: 2,
            memory_mib: 2048,
            budgets: record(120, 2),
        },
    ];
    assert_eq!(qualified_budgets(&table, 2, 4096), record(120, 2));
    // Less RAM or fewer vCPUs: only the smaller qualified shape applies.
    assert_eq!(qualified_budgets(&table, 2, 1024), record(48, 1));
    assert_eq!(qualified_budgets(&table, 1, 4096), record(48, 1));
    // Below every qualified shape, and without any qualification: zero.
    assert_eq!(qualified_budgets(&table, 1, 512), Budgets::default());
    assert_eq!(qualified_budgets(&[], 64, 1 << 20), Budgets::default());
    assert_eq!(Budgets::default().concurrency(), 0);
    // C_local never above 256 per available vCPU.
    let large = [Qualified {
        vcpus: 1,
        memory_mib: 1,
        budgets: record(1000, 1),
    }];
    assert_eq!(qualified_budgets(&large, 2, 1).capacity, 512);
}

/// Sections 10.6 and 18.8: the test-only stand admits only the requests whose
/// two descriptors each, the tool connection carrying the request and its
/// provider connection, fit beside the descriptors open at start; the
/// process's whole descriptor limit would leave admitted requests without
/// their provider connection.
#[test]
fn the_stand_connections_leave_each_request_its_provider_descriptor() {
    assert_eq!(stand_connections(256, 7), 124);
    assert_eq!(stand_connections(256, 256), 0);
    assert_eq!(stand_connections(7, 256), 0);
    for open in [0, 7, 100, 255] {
        assert!(open + 2 * stand_connections(256, open) <= 256);
    }
    let budgets = local_budgets();
    assert!(budgets.connections <= budgets.buyer_connections / 2);
}

/// Section 10.6, "Actual CVM capacity": the one buffer byte budget of the CVM
/// holds, for C_local concurrent requests with 4 MiB bodies, the seller
/// program's copies (its body budget is `slots.max` bodies), the core's
/// reservations for the bodies, their parses and provider requests, and the
/// delivery buffers together.
#[test]
fn seller_and_core_bodies_of_c_local_requests_fit_the_one_buffer_budget() {
    use crate::inference::{CORE_REQUEST, DELIVERY_BUFFER, REQUEST_BODY};
    for megabytes in [892usize, 4096, 16384] {
        let budgets = Budgets {
            capacity: 256,
            buffer_bytes: megabytes << 20,
            connections: usize::MAX,
            ..local_budgets()
        };
        let slots = budgets.concurrency();
        let seller = slots * REQUEST_BODY;
        let core = slots * (CORE_REQUEST + DELIVERY_BUFFER);
        assert!(
            seller + core <= budgets.buffer_bytes,
            "{megabytes} MiB: {slots} slots hold {} bytes",
            seller + core
        );
    }
}

/// The bytes kept and the answer of a busy refusal under the receipt byte
/// budget `receipt_bytes`: the probe receipt is kept, one request holds the
/// only slot, and the next is refused.
async fn busy_under_receipt_bytes(receipt_bytes: usize) -> (usize, u16, usize) {
    let budgets = Budgets {
        capacity: 1,
        receipt_bytes,
        ..local_budgets()
    };
    let harness = Harness::with_budgets(4, Some(budgets), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let held = harness.infer("hold", [0x61; 32]).await;
    assert_eq!(held.status(), 200);
    let bytes = || harness.miner.records.lock().unwrap().bytes;
    let before = bytes();
    let refused = harness.infer("success", [0x62; 32]).await;
    let status = refused.status().as_u16();
    let kept = bytes() - before;
    if status == 429 {
        // The status-3 receipt of the busy refusal can be read.
        let id = request_id(&refused);
        let response = harness.tools[0]
            .get(format!("http://localhost/v1/receipts/{id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        // Section 12.2: the kept bytes are the complete encoded envelope.
        assert_eq!(response.bytes().await.unwrap().len(), kept);
    } else {
        assert!(refused.headers().get("miner-request-id").is_none());
        infer_refusal(refused, 503, "not_ready").await;
    }
    harness.provider.release.add_permits(1);
    held.bytes().await.unwrap();
    (before, status, kept)
}

/// Section 10.6, step 2, and sections 12.2 and 18.8: a busy refusal reserves
/// its exact complete receipt bytes, next to the probe receipt and the 64 KiB
/// reservation of the held request. With one byte less than that receipt
/// left in the byte budget it is the receipt-free `503 not_ready` and nothing
/// is kept; with exactly that room it is the certified `429 busy` with its
/// retrievable status-3 receipt, and the kept bytes reach the budget and
/// never exceed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_refusal_needs_room_for_its_whole_receipt() {
    let (held, status, busy) = busy_under_receipt_bytes(usize::MAX).await;
    assert_eq!(status, 429);
    assert!(busy > 1 && busy < RECEIPT_ENVELOPE_BYTES);
    let (before, status, kept) = busy_under_receipt_bytes(held + busy - 1).await;
    assert_eq!((before, status, kept), (held, 503, 0));
    let (before, status, kept) = busy_under_receipt_bytes(held + busy).await;
    assert_eq!((before, status, kept), (held, 429, busy));
}

/// Section 12.2: an admitted request reserves the receipt bound before its
/// execution, and its publication keeps only the encoded envelope and
/// releases the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admitted_request_reserves_the_receipt_bound_until_publication() {
    let harness = Harness::start().await;
    let (_, sign, _) = harness.activate().await;
    let bytes = || harness.miner.records.lock().unwrap().bytes;
    let before = bytes();
    let held = harness.infer("hold", [0x63; 32]).await;
    assert_eq!(held.status(), 200);
    let id = request_id(&held);
    assert_eq!(bytes(), before + RECEIPT_ENVELOPE_BYTES);
    harness.provider.release.add_permits(1);
    held.bytes().await.unwrap();
    assert_eq!(harness.receipt(&id, sign).await["certified"], true);
    let kept = harness.miner.records.lock().unwrap().entries[&id].bytes;
    assert!(kept > 0 && kept < RECEIPT_ENVELOPE_BYTES);
    assert_eq!(bytes(), before + kept);
}

/// The stand's buffer budget is the RAM that the kernel and the co-resident
/// tools leave at miner start, not the whole RAM (technical section 10.6).
#[test]
fn stand_budget_is_available_memory_not_total() {
    let meminfo =
        "MemTotal:        1015808 kB\nMemFree:          600000 kB\nMemAvailable:     716800 kB\n";
    assert_eq!(stand_memory(meminfo), 700 << 20);
    assert_eq!(stand_memory("MemTotal: 1015808 kB\n"), 0);
}

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::AtomicI64,
};
/// The bytes that the measured threads hold on the heap now and at most
/// since the last `Heap::mark`.
struct Heap;
thread_local! {
    static MEASURED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
fn measured() -> bool {
    MEASURED.try_with(|m| m.get()).unwrap_or(false)
}
static HELD: AtomicI64 = AtomicI64::new(0);
/// One measured test at a time.
static MEASURING: Mutex<()> = Mutex::new(());
static PEAK: AtomicI64 = AtomicI64::new(0);
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if measured() {
            let size = layout.size() as i64;
            let held = HELD.fetch_add(size, Ordering::SeqCst) + size;
            PEAK.fetch_max(held, Ordering::SeqCst);
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if measured() {
            HELD.fetch_sub(layout.size() as i64, Ordering::SeqCst);
        }
        System.dealloc(ptr, layout)
    }
}
#[global_allocator]
static HEAP: Heap = Heap;
impl Heap {
    /// Starts a new peak at the bytes held now and returns them.
    fn mark() -> i64 {
        let held = HELD.load(Ordering::SeqCst);
        PEAK.store(held, Ordering::SeqCst);
        held
    }
}

/// A JSON object of about `length` bytes whose `messages` array repeats
/// `element`.
fn body_of(element: &str, length: usize) -> Vec<u8> {
    let head = r#"{"scenario":"success","messages":["#;
    let count = (length - head.len() - 2) / (element.len() + 1);
    let mut body = head.as_bytes().to_vec();
    for _ in 0..count {
        body.extend_from_slice(element.as_bytes());
        body.push(b',');
    }
    body.pop();
    body.extend_from_slice(b"]}");
    body
}

/// Section 10.6, "Actual CVM capacity": the counted cost of a body bounds
/// the heap that the core and the plugin actually hold for it: the read
/// buffer with the parsed tree, then the tree with the serialized provider
/// request, for bodies of small values, of many objects, of one large object,
/// of escaped text and of numbers.
#[test]
fn the_counted_parse_cost_bounds_the_held_bytes() {
    use crate::inference::ParseCost;
    let mut large = String::from("{");
    for key in 0..20_000 {
        large.push_str(&format!(r#""k{key}":{key},"#));
    }
    large.push_str(r#""scenario":"success"}"#);
    let bodies = [
        body_of("0", 256 << 10),
        body_of("[]", 256 << 10),
        body_of(r#"{"a":0}"#, 256 << 10),
        body_of(r#"{"a":0,"b":[1],"c":"d"}"#, 256 << 10),
        large.into_bytes(),
        body_of(&format!(r#""{}""#, r"a\nb\u00e9\\".repeat(30_000)), 1 << 20),
        body_of(&format!(r#""{}""#, "x".repeat(1 << 20)), 2 << 20),
        body_of("1e9", 256 << 10),
        body_of("-1.2345678901234567e-300", 256 << 10),
    ];
    let overrides = json!({"models": null});
    let _one = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    MEASURED.with(|m| m.set(true));
    for bytes in bodies {
        let before = Heap::mark();
        let mut read = Vec::with_capacity(bytes.len());
        read.extend_from_slice(&bytes);
        let cost = ParseCost::of(&read).unwrap();
        let overrides_cost = ParseCost::of(&serde_json::to_vec(&overrides).unwrap()).unwrap();
        let need = cost.need(read.capacity(), overrides_cost) as i64;
        let mut body: Value = serde_json::from_slice(&read).unwrap();
        json_patch::merge(&mut body, &overrides);
        drop(read);
        let object = body.as_object_mut().unwrap();
        object.insert("model".into(), json!("provider/model"));
        object.insert("stream".into(), json!(true));
        let request = serde_json::to_vec(&body).unwrap();
        drop((body, request));
        let held = PEAK.load(Ordering::SeqCst) - before;
        assert!(held <= need, "{held} bytes held, {need} counted");
    }
    MEASURED.with(|m| m.set(false));
}

/// Sections 10.6 and 18.8: simultaneous near-4 MiB bodies of small elements,
/// whose parse would not fit the core's reservation, get the receipt-free
/// `503 not_ready` without provider contact, and the core holds no more than
/// its reservation for each of them.
#[test]
fn simultaneous_bodies_beyond_the_parse_reservation_are_refused_within_it() {
    let _one = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    MEASURED.with(|m| m.set(true));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .on_thread_start(|| MEASURED.with(|m| m.set(true)))
        .build()
        .unwrap()
        .block_on(simultaneous_bodies_beyond_the_parse_reservation());
    MEASURED.with(|m| m.set(false));
}
async fn simultaneous_bodies_beyond_the_parse_reservation() {
    use crate::inference::{CORE_REQUEST, DELIVERY_BUFFER, REQUEST_BODY};
    const REQUESTS: usize = 4;
    let budgets = Budgets {
        capacity: REQUESTS,
        buffer_bytes: REQUESTS * (REQUEST_BODY + CORE_REQUEST + DELIVERY_BUFFER),
        ..local_budgets()
    };
    let harness = Harness::with_budgets(REQUESTS, Some(budgets), false, false).await;
    harness.discover().await;
    harness.wait_busy(DUMMY, 0).await;
    let contacted = harness.provider.inference_count.load(Ordering::SeqCst);
    let body = Bytes::from(body_of("0", REQUEST_BODY));
    assert!(body.len() <= REQUEST_BODY);
    let before = Heap::mark();
    let answers: Vec<_> = (0..REQUESTS as u8)
        .map(|n| {
            let request = harness.tools[0]
                .post(format!(
                    "http://localhost/v1/infer?profile=https://dummy.provider.test/v1&model=canonical&context={}&stream=true",
                    hex::encode([0x60 + n; 32])
                ))
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.clone());
            tokio::spawn(async move { request.send().await.unwrap() })
        })
        .collect();
    for answer in answers {
        let response = answer.await.unwrap();
        assert!(response.headers().get("miner-request-id").is_none());
        infer_refusal(response, 503, "not_ready").await;
    }
    let held = PEAK.load(Ordering::SeqCst) - before;
    assert!(
        held <= (REQUESTS * CORE_REQUEST) as i64,
        "{held} bytes held for {REQUESTS} bodies"
    );
    assert_eq!(
        harness.provider.inference_count.load(Ordering::SeqCst),
        contacted
    );
    assert_eq!(harness.miner.slots.available_permits(), REQUESTS);
}

/// Section 10.6: an ordinary body reaches the provider as the exact bytes
/// of its parsed object with the profile's overrides and the plugin's fields.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_body_reaches_the_provider_unchanged() {
    let harness = Harness::with_capacity(4, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let body = br#" {"scenario":"success","models":["x"],"messages":[{"role":"user","content":"a\nb\u00e9\/"}],"t":1e3,"n":-0.5,"z":{"b":[],"a":{}}} "#;
    let response = harness.tools[0]
        .post("http://localhost/v1/infer?profile=https://dummy.provider.test/v1&model=canonical&context=7070707070707070707070707070707070707070707070707070707070707070&stream=true")
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    let mut expected: Value = serde_json::from_slice(body).unwrap();
    json_patch::merge(&mut expected, &json!({"models": null}));
    expected["model"] = json!("provider/model");
    expected["stream"] = json!(true);
    assert_eq!(
        harness
            .provider
            .request_bytes
            .lock()
            .unwrap()
            .last()
            .unwrap(),
        &serde_json::to_vec(&expected).unwrap()
    );
}

/// T §9.1 and §10.6: `slots.connections` is the buyer socket allowance
/// measured with the qualified shape, not a share derived from the connection
/// budget; without a qualified shape it is zero, so a release build gets no
/// positive allowance.
#[test]
fn t10_6_the_buyer_socket_allowance_is_the_measured_one() {
    let shape = |buyer_connections| Qualified {
        vcpus: 2,
        memory_mib: 1024,
        budgets: Budgets {
            capacity: 4,
            receipts: 10,
            receipt_bytes: 1000,
            buffer_bytes: 100 << 20,
            connections: 10,
            buyer_connections,
        },
    };
    assert_eq!(qualified_budgets(&[shape(3)], 2, 1024).buyer_connections, 3);
    assert_eq!(qualified_budgets(&[shape(0)], 2, 1024).buyer_connections, 0);
    assert_eq!(qualified_budgets(&[], 64, 1 << 20).buyer_connections, 0);
}

/// T §10.9: a candidate group must fit in retention as a whole before any
/// member is admitted. Deferral leaves the previous terminal receipt intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p8_probe_defers_without_retention_for_the_whole_group() {
    let harness = Harness::with_budgets(
        1,
        Some(Budgets {
            capacity: 4,
            receipts: 3,
            ..local_budgets()
        }),
        false,
        false,
    )
    .await;
    let (_, sign, _) = harness.activate().await;
    let first = kept_receipts(&harness);
    let response = harness.infer("success", [0x64; 32]).await;
    assert_eq!(response.status(), 200);
    let ordinary = request_id(&response);
    response.bytes().await.unwrap();
    assert_eq!(harness.receipt(&ordinary, sign).await["certified"], true);

    let status: Value = harness
        .seller
        .get("http://miner/v1/status")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], true);
    assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], false);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 1);
    assert_eq!(kept_receipts(&harness), first);

    let deleted = harness.tools[0]
        .delete(format!("http://miner/v1/receipts/{ordinary}"))
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), 200);
    assert_eq!(overlapping(&harness, 3, 2, 2).await["ok"], true);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 3);
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 2);
}

async fn held_higher_group() -> Harness {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    *harness.provider.probe_scenario.lock().unwrap() = "hold";
    let heads = harness.miner.heads.load(Ordering::SeqCst);
    assert_eq!(
        send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 2, 2).await["done"],
        false
    );
    tokio::time::timeout(Duration::from_secs(30), async {
        while harness.provider.probes.lock().unwrap().len() < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both claimed members reached the provider");
    heads_observed(&harness, heads + 2).await;
    harness
}

/// T §10.9: the seller's result must remain pending when only one member
/// of a claimed group has reached terminal state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p8_claim_stays_pending_until_the_last_member_ends() {
    let harness = held_higher_group().await;
    harness.provider.release.add_permits(1);
    tokio::time::timeout(Duration::from_secs(30), async {
        while harness.status().await["slots"]["busy"] != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("one member released its execution slot");

    let pending = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 2, 2).await;
    assert_eq!(pending, json!({"id":2,"done":false,"ok":false}));
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], false);
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);

    harness.provider.release.add_permits(1);
    assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], true);
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 2);
}

/// T §10.9: neither a repeat of the held claim nor a different claim can
/// dispatch a second group for the pair.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p8_competing_claim_defers_while_the_pair_runs() {
    let harness = held_higher_group().await;
    let repeat = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 2, 2).await;
    assert_eq!(repeat["done"], false);
    let competing = send_probe_claim(&harness.seller, DUMMY, "canonical", 3, 1, 1).await;
    assert_eq!(competing, json!({"id":3,"done":true,"ok":false}));
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 3);
    harness.provider.release.add_permits(2);
    assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], true);
}

/// T §10.9: failure at the demonstrated level can recover at the same level,
/// only after a new claim. The failed member still has a status-2 receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p8_failed_group_recovers_under_a_fresh_claim_at_one() {
    let harness = Harness::with_capacity(1, Some(2), false, false).await;
    let (owner, sign, _) = harness.discover().await;
    harness.configure_probes(&owner, 1).await;
    harness.provider.probe_passes.store(0, Ordering::SeqCst);
    assert_eq!(claimed(&harness, 1, 1, 1).await["ok"], false);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    let failed = &status["profiles"][DUMMY]["probe"]["canonical"];
    let receipt = harness
        .receipt(failed["request_id"].as_str().unwrap(), sign)
        .await;
    let certificate = request_certificate(&receipt["certificate"], sign);
    assert_eq!((certificate.status, certificate.code), (2, 500));

    harness.provider.probe_passes.store(1, Ordering::SeqCst);
    for _ in 0..2 {
        let read: Value = harness
            .seller
            .get("http://miner/v1/status")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(&read["profiles"][DUMMY]["probe"]["canonical"], failed);
    }
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 1);
    assert_eq!(claimed(&harness, 2, 1, 1).await["ok"], true);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], true);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), 2);
}

/// T section 10.9 "on failed/stale trial retain only still-demonstrated
/// capacity, reduce/defer and retry at the next existing trigger": a failed
/// group at the existing level of two lowers the provider limit to one, and
/// the next recovery runs and qualifies at one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_group_at_the_existing_level_lowers_the_provider_limit() {
    let harness = Harness::with_capacity(2, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 2);
    let before = harness.provider.probes.lock().unwrap().len();
    harness.provider.probe_passes.store(0, Ordering::SeqCst);
    assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], false);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), before + 2);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(status["profiles"][DUMMY]["slots"]["free"], 1);
    harness
        .provider
        .probe_passes
        .store(usize::MAX, Ordering::SeqCst);
    assert_eq!(claimed(&harness, 3, 2, 2).await["ok"], true);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), before + 3);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], true);
}

/// T sections 10.7, 10.9: a config change that keeps the pair selected
/// (here only its demand) does not release the receipts of members that the
/// running group admitted; they stay for custody until a successor ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_change_keeping_the_pair_retains_admitted_member_receipts() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    let (operator, _, _) = harness.activate().await;
    let predecessor = kept_receipts(&harness)[0].0.clone();
    *harness.provider.probe_scenario.lock().unwrap() = "hold";
    assert_eq!(
        send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 2, 2).await["done"],
        false
    );
    while harness.provider.probes.lock().unwrap().len() < 3 {
        tokio::task::yield_now().await;
    }
    let members: Vec<String> = harness
        .miner
        .records
        .lock()
        .unwrap()
        .entries
        .keys()
        .filter(|id| **id != predecessor)
        .cloned()
        .collect();
    assert_eq!(members.len(), 2);
    harness.configure_probes(&operator, 3).await;
    harness.provider.release.add_permits(2);
    claimed(&harness, 2, 2, 2).await;
    let records = harness.miner.records.lock().unwrap();
    let retained = members
        .iter()
        .filter(|id| records.entries.contains_key(*id))
        .count();
    assert_eq!(
        retained, 2,
        "admitted receipts of a still selected pair stay"
    );
}

/// T sections 10.6, 10.9: a claim that admits no member leaves the public
/// probe field exactly as it was; no malformed model entry appears.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_claim_admitting_no_member_leaves_the_probe_field_unchanged() {
    let harness = Harness::with_budgets(
        1,
        Some(Budgets {
            capacity: 2,
            receipts: 1,
            ..local_budgets()
        }),
        false,
        false,
    )
    .await;
    let (owner, sign, _) = harness.discover().await;
    harness.configure_probes(&owner, 1).await;
    let response = harness.infer("success", [0x33; 32]).await;
    let id = request_id(&response);
    response.bytes().await.unwrap();
    assert_eq!(harness.receipt(&id, sign).await["certified"], true);
    let before = harness.status().await["profiles"][DUMMY]["probe"].clone();
    assert!(before.is_null());
    assert_eq!(claimed(&harness, 1, 1, 1).await["ok"], false);
    assert!(harness.provider.probes.lock().unwrap().is_empty());
    assert_eq!(harness.status().await["profiles"][DUMMY]["probe"], before);
}

/// T section 10.9 "A miner 429 busy or receipt-free 503 does not prove
/// upstream failure": a same-level group that fails only because an
/// eligible ordinary request is still running at its end shows no failure
/// of the provider, and the provider limit stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unfinished_ordinary_work_does_not_lower_the_provider_limit() {
    let harness = Harness::with_capacity(2, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 2);
    let held = harness.infer("hold", [0x5c; 32]).await;
    assert_eq!(held.status(), 200);
    assert_eq!(claimed(&harness, 2, 2, 1).await["ok"], false);
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 2);
    harness.provider.release.add_permits(1);
    held.bytes().await.unwrap();
    harness.wait_busy(DUMMY, 0).await;
    let slots = harness.status().await["profiles"][DUMMY]["slots"].clone();
    assert_eq!(
        (slots["max"].clone(), slots["free"].clone()),
        (json!(2), json!(2))
    );
}

/// T section 9.1: `probe` is `null` until a group starts; after an ordinary
/// failure removed the only model's entry, the map is `null` again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_failure_of_the_only_model_publishes_a_null_probe() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(
        harness.status().await["profiles"][DUMMY]["probe"]["canonical"]["ok"],
        true
    );
    let failed = harness.infer("hold_error", [0x5d; 32]).await;
    harness.provider.release.add_permits(1);
    let _ = failed.bytes().await;
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(
        harness.status().await["profiles"][DUMMY]["probe"],
        Value::Null
    );
}

/// The finished requests that the miner holds a receipt for.
fn finished_records(harness: &Harness) -> usize {
    let records = harness.miner.records.lock().unwrap();
    records
        .entries
        .values()
        .filter(|record| record.result.borrow().is_some())
        .count()
}

/// Waits until `done` holds.
async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(what);
}

/// Section 10.9 and test specification T13 (TM-17): a higher trial of two members whose
/// requests are forwarded at the same time but whose upstream responses do not overlap, the
/// second head arriving only after the first response ended, demonstrates no concurrency:
/// `ok` is false and ordinary admission stays at the prior bound of one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t13_forwarding_only_overlap_promotes_nothing() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 1);
    *harness.provider.probe_scenario.lock().unwrap() = "serial";
    let probes = harness.provider.probes.lock().unwrap().len();
    let heads = harness.miner.heads.load(Ordering::SeqCst);
    let finished = finished_records(&harness);
    let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 2, 2).await;
    assert_eq!(first["done"], false);
    // Both members are forwarded and wait at the provider at the same time.
    until("both members are forwarded", || {
        harness.provider.probes.lock().unwrap().len() == probes + 2
    })
    .await;
    assert_eq!(harness.miner.heads.load(Ordering::SeqCst), heads);
    harness.provider.release.add_permits(1);
    until("the first member ends", || {
        finished_records(&harness) == finished + 1
    })
    .await;
    assert_eq!(harness.miner.heads.load(Ordering::SeqCst), heads + 1);
    harness.provider.release.add_permits(1);
    let answer = claimed(&harness, 2, 2, 2).await;
    *harness.provider.probe_scenario.lock().unwrap() = "success";
    assert_eq!(answer["ok"], false, "{answer}");
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], false);
}

/// Section 10.9 and test specification T13 (TM-17): from the same start, a higher trial of two
/// members whose upstream responses overlap, both heads arriving before either response ends,
/// passes and raises ordinary admission to two.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t13_upstream_overlap_of_the_same_trial_promotes() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(overlapping(&harness, 2, 2, 2).await["ok"], true);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 2);
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], true);
}

/// T §9.1: only removed reservations can name a compact endpoint.
#[test]
fn p8_unknown_endpoint_is_accounting_only() {
    let reference = format!("sha256 {}", "ab".repeat(32));
    let shape = |id: &str, requested: Value, offered: Value, reserved: Value| {
        crate::sale_capacity_shape(&json!({"config_seq":13,"models":{"canonical":{
            DUMMY:{"requested":1,"reserved":0,"offered":0,"active":0},
            id:{"requested":requested,"reserved":reserved,"offered":offered,"active":0}
        }}}))
    };
    assert!(shape(&reference, json!(0), json!(0), json!(2)));
    for bad in [
        "sha256 ab",
        &reference.to_uppercase(),
        &format!("{reference}0"),
        &reference.replace('a', "g"),
    ] {
        assert!(!shape(bad, json!(0), json!(0), json!(2)));
    }
    for (requested, offered, reserved) in [(1, 0, 2), (0, 1, 2), (0, 0, 0)] {
        assert!(!shape(
            &reference,
            json!(requested),
            json!(offered),
            json!(reserved)
        ));
    }
}
