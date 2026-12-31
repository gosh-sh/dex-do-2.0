//! Technical sections 4, 10.6 ("Actual CVM capacity"), 10.9 and 18.8: one
//! CVM-wide local capacity C_local and the qualified aggregate budgets bound
//! all requests, probes and kept receipts.

use super::*;
use crate::{
    descriptor_connections,
    inference::{answer_bytes, Memory},
    local_budgets, qualified_budgets, stand_memory, Budgets, Qualified,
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
    let probe = || async { harness.status().await["profiles"][DUMMY]["probe"].clone() };
    let (qualified, probes) = (probe().await, harness.provider.probes.lock().unwrap().len());
    assert_eq!(qualified["canonical"]["ok"], true);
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
    // T §10.9: such a refusal proves no failure of the provider and starts no probe.
    assert_eq!(probe().await, qualified);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), probes);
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
    overlapping_for(harness, id, total, slots, Duration::ZERO).await
}

/// `overlapping` whose members generate for at least `time`.
async fn overlapping_for(
    harness: &Harness,
    id: u64,
    total: usize,
    slots: usize,
    time: Duration,
) -> Value {
    *harness.provider.probe_scenario.lock().unwrap() = "hold";
    let heads = harness.miner.heads.load(Ordering::SeqCst);
    let first = send_probe_claim(&harness.seller, DUMMY, "canonical", id, total, slots).await;
    assert_eq!(first["done"], false);
    heads_observed(harness, heads + slots).await;
    tokio::time::sleep(time).await;
    harness.provider.release.add_permits(slots);
    let answer = claimed(harness, id, total, slots).await;
    *harness.provider.probe_scenario.lock().unwrap() = "success";
    answer
}

/// Technical section 10.9 "a first unknown pool starts at one", M P8 "Unknown capacity is
/// conservatively limited to what is actually demonstrated", "Static max_concurrent ... [is] not
/// [a proof] of upstream capacity": a release build starts a pool with one slot of C_local, and
/// with none when C_local has none. The rule takes no stated `max_concurrent`.
#[test]
fn t10_9_a_release_starts_every_provider_pool_with_one_slot() {
    assert_eq!([0, 1, 4, 223].map(crate::starting_limit), [0, 1, 1, 1]);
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
    harness.wait_busy(DUMMY, 0).await;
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
    {
        let probes = harness.provider.probes.lock().unwrap();
        assert_eq!(probes.len(), 4);
        assert_ne!(probes[0]["messages"], probes[1]["messages"]);
        for request in &probes[2..] {
            assert_eq!(request["messages"], probes[1]["messages"]);
            assert_eq!(request["max_tokens"], probes[1]["max_tokens"]);
        }
    }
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

/// Sections 9.1, 10.9: the seller program of the former keys reports its last applied `config_seq`
/// to the miner that has new keys and no `config` yet. The new keys number their secrets anew, so
/// their own applied `config` has a lower number, and its first probe still runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_of_the_former_keys_does_not_hold_back_the_first_probe() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    let (operator, ..) = harness.discover().await;
    let former = json!({"sale_capacity":{"config_seq":9,"models":{}}});
    seller_admitted(&harness.seller, former).await;
    harness.configure_probes(&operator, 1).await;
    let probe = finish_probe_claim(&harness.seller, DUMMY, "canonical", 1, 1, 1).await;
    assert_eq!(probe["ok"], true);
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
/// guest's resources cover; reduced resources, the descriptors of the running
/// guest included, lower them, and no qualification gives zero.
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
    assert_eq!(qualified_budgets(&table, 2, 4096, 100), record(120, 2));
    // Less RAM or fewer vCPUs: only the smaller qualified shape applies.
    assert_eq!(qualified_budgets(&table, 2, 1024, 100), record(48, 1));
    assert_eq!(qualified_budgets(&table, 1, 4096, 100), record(48, 1));
    // Below every qualified shape, and without any qualification: zero.
    assert_eq!(qualified_budgets(&table, 1, 512, 100), Budgets::default());
    assert_eq!(qualified_budgets(&[], 64, 1 << 20, 100), Budgets::default());
    assert_eq!(Budgets::default().concurrency(), 0);
    // Fewer descriptors than the record needs lower its connection budget and
    // so the admitted requests; more of them raise nothing.
    let admitted = |connections| qualified_budgets(&table, 2, 4096, connections);
    assert_eq!(admitted(40), record(120, 2));
    let mut lowered = record(120, 2);
    lowered.connections = 2;
    assert_eq!(admitted(2), lowered);
    assert!(admitted(100).concurrency() > 2);
    assert_eq!(admitted(2).concurrency(), 2);
    assert_eq!(admitted(0).concurrency(), 0);
    // C_local never above 256 per available vCPU.
    let large = [Qualified {
        vcpus: 1,
        memory_mib: 1,
        budgets: record(1000, 1),
    }];
    assert_eq!(qualified_budgets(&large, 2, 1, 100).capacity, 512);
}

/// Sections 10.6 and 18.8: the miner admits only the requests whose
/// two descriptors each, the tool connection carrying the request and its
/// provider connection, fit beside the descriptors open at start; the
/// process's whole descriptor limit would leave admitted requests without
/// their provider connection.
#[test]
fn the_descriptor_connections_leave_each_request_its_provider_descriptor() {
    assert_eq!(descriptor_connections(256, 7), 124);
    assert_eq!(descriptor_connections(256, 256), 0);
    assert_eq!(descriptor_connections(7, 256), 0);
    for open in [0, 7, 100, 255] {
        assert!(open + 2 * descriptor_connections(256, open) <= 256);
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

/// T §§10.6, 12.2: requests that end at the same time leave the room of their receipts exact: the
/// budget holds the sum of all kept envelopes and nothing of a reservation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_2_requests_that_end_together_keep_the_sum_of_their_receipts() {
    let harness = Harness::with_capacity(4, Some(4), false, false).await;
    let (_, sign, _) = harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let kept = || {
        let records = harness.miner.records.lock().unwrap();
        let sum: usize = records.entries.values().map(|record| record.bytes).sum();
        (records.entries.len(), records.bytes, sum)
    };
    let before = kept();
    let asked = (0..4u8).map(|n| harness.infer("hold", [0x70 + n; 32]));
    let held = futures_util::future::join_all(asked).await;
    let reserved = before.1 + 4 * RECEIPT_ENVELOPE_BYTES;
    assert_eq!(kept(), (before.0 + 4, reserved, reserved));
    harness.provider.release.add_permits(4);
    let ended = held.into_iter().map(|response| async {
        let id = request_id(&response);
        response.bytes().await.unwrap();
        harness.receipt(&id, sign).await
    });
    for receipt in futures_util::future::join_all(ended).await {
        assert_eq!(receipt["certified"], true, "{receipt}");
    }
    let (entries, bytes, sum) = kept();
    assert_eq!((entries, bytes), (before.0 + 4, sum));
    assert!(bytes < reserved);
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
    assert_eq!(
        qualified_budgets(&[shape(3)], 2, 1024, 100).buyer_connections,
        3
    );
    assert_eq!(
        qualified_budgets(&[shape(0)], 2, 1024, 100).buyer_connections,
        0
    );
    assert_eq!(
        qualified_budgets(&[], 64, 1 << 20, 100).buyer_connections,
        0
    );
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
    harness.wait_busy(DUMMY, 0).await;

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
    held_higher_group_of("hold").await
}

async fn held_higher_group_of(scenario: &'static str) -> Harness {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    *harness.provider.probe_scenario.lock().unwrap() = scenario;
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

/// M P3: only the absence of the model on every member of the group ends a deal.
#[tokio::test]
async fn p3_one_missing_model_among_two_refusals_never_marks_the_pair_gone() {
    let h = Harness::with_capacity(1, Some(4), false, false).await;
    let (_, sign, _) = h.activate().await;
    h.wait_busy(DUMMY, 0).await;
    *h.provider.probe_scenario.lock().unwrap() = "mixed_absence";
    let answer = claimed(&h, 2, 2, 2).await;
    assert_eq!(answer["ok"], false);
    assert_eq!(h.provider.probes.lock().unwrap().len(), 3);
    let status = h.status().await;
    let first = &status["profiles"][DUMMY]["probe"]["canonical"]["request_id"];
    let receipt = h.receipt(first.as_str().unwrap(), sign).await;
    let certificate = request_certificate(&receipt["certificate"], sign);
    assert_eq!((certificate.status, certificate.code), (2, 500));
    assert!(
        answer.get("gone").is_none(),
        "a 500 and a 404 cannot close a deal"
    );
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

/// Section 10.9 and test specification T13: a certified probe below 10 tokens per second, the
/// wait for the first token included, qualifies nothing; the next one that is fast enough does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t13_a_probe_below_10_tokens_per_second_does_not_qualify() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    let (operator, sign, _) = harness.discover().await;
    harness.configure_probes(&operator, 1).await;
    *harness.provider.probe_tokens.lock().unwrap() = Some(1);
    // One token in 200 ms or more: at most 5 tokens per second.
    let answer = overlapping_for(&harness, 1, 1, 1, Duration::from_millis(200)).await;
    assert_eq!(answer["ok"], false);
    let probe = harness.status().await["profiles"][DUMMY]["probe"]["canonical"].clone();
    assert_eq!(probe["ok"], false, "{probe}");
    assert_eq!(probe["paid"], true, "{probe}");
    let id = probe["request_id"].as_str().unwrap();
    assert_eq!(harness.receipt(id, sign).await["certified"], true);
    let profile = harness.miner.profile(DUMMY).unwrap();
    let qualified = || {
        profile
            .probe
            .lock()
            .unwrap()
            .qualified
            .contains("canonical")
    };
    assert!(!qualified());
    *harness.provider.probe_tokens.lock().unwrap() = None;
    assert_eq!(claimed(&harness, 2, 1, 1).await["ok"], true);
    assert!(qualified());
}

/// Section 10.9 and test specification T13: a group of two that overlaps and is far above 10
/// tokens per second raises the limit only at half or more of the speed of the pair's latest
/// probe that ran alone; a slower one leaves the prior qualification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t13_a_higher_group_keeps_half_of_the_speed_of_the_probe_alone() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    *harness.provider.probe_tokens.lock().unwrap() = Some(200);
    // The probe alone gives 200 tokens in little more than 100 ms, each member 200 in 2 s.
    harness.activate().await;
    let time = Duration::from_secs(2);
    assert_eq!(overlapping_for(&harness, 2, 2, 2, time).await["ok"], false);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 1);
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"]["ok"], false);
    let profile = harness.miner.profile(DUMMY).unwrap();
    let qualified = || {
        profile
            .probe
            .lock()
            .unwrap()
            .qualified
            .contains("canonical")
    };
    assert!(qualified());
    // A newer probe alone gives at most 80 tokens per second: the same group is enough.
    *harness.provider.probe_tokens.lock().unwrap() = Some(8);
    assert_eq!(claimed(&harness, 3, 1, 1).await["ok"], true);
    *harness.provider.probe_tokens.lock().unwrap() = None;
    assert_eq!(overlapping_for(&harness, 4, 2, 2, time).await["ok"], true);
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 2);
    // A pair that is removed, as at a change of its key, takes its measure along.
    let mut probes = profile.probe.lock().unwrap();
    assert_eq!(probes.alone.len(), 1);
    probes.remove("canonical");
    assert!(probes.alone.is_empty());
}

/// Section 10.9: a probe that ran while another request was at the provider, whether admitted
/// before it or during it, is no measure for a higher group. The pair runs one probe alone
/// first, and only once the provider is idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t13_a_pair_without_a_probe_alone_runs_one_before_a_higher_group() {
    for during in [false, true] {
        let harness = Harness::with_capacity(2, Some(4), false, false).await;
        let (operator, _, _) = harness.discover().await;
        harness.configure_probes(&operator, 4).await;
        let probes = || harness.provider.probes.lock().unwrap().len();
        if during {
            *harness.provider.probe_scenario.lock().unwrap() = "hold";
            let heads = harness.miner.heads.load(Ordering::SeqCst);
            let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 1, 1, 1).await;
            assert_eq!(first["done"], false);
            heads_observed(&harness, heads + 1).await;
            let other = harness.infer("success", [0x71; 32]).await;
            assert_eq!(other.status(), 200);
            other.bytes().await.unwrap();
            harness.provider.release.add_permits(1);
            assert_eq!(claimed(&harness, 1, 1, 1).await["ok"], true);
            *harness.provider.probe_scenario.lock().unwrap() = "success";
        } else {
            let other = harness.infer("hold", [0x72; 32]).await;
            assert_eq!(other.status(), 200);
            assert_eq!(claimed(&harness, 1, 1, 1).await["ok"], true);
            // The provider is not idle: no probe can run alone.
            assert_eq!(claimed(&harness, 2, 3, 3).await["ok"], false);
            assert_eq!(probes(), 1);
            harness.provider.release.add_permits(1);
            other.bytes().await.unwrap();
        }
        harness.wait_busy(DUMMY, 0).await;
        // The claim of a group of three runs the one probe alone, which takes no place of the
        // ordinary requests; the next claim runs the group. The one probe gives at most 200
        // tokens per second, so the test's own waiting never makes the group too slow.
        *harness.provider.probe_tokens.lock().unwrap() = Some(20);
        *harness.provider.probe_scenario.lock().unwrap() = "hold";
        let heads = harness.miner.heads.load(Ordering::SeqCst);
        let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 3, 3, 3).await;
        assert_eq!(first["done"], false);
        heads_observed(&harness, heads + 1).await;
        let slots = harness.status().await["profiles"][DUMMY]["slots"].clone();
        assert_eq!(slots, json!({"max":2, "busy":0, "free":2}));
        tokio::time::sleep(Duration::from_millis(100)).await;
        harness.provider.release.add_permits(3);
        assert_eq!(claimed(&harness, 3, 3, 3).await["ok"], true);
        assert_eq!(probes(), 2);
        assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 2);
        // The two permits that the one probe did not take.
        harness.provider.release.forget_permits(2);
        *harness.provider.probe_tokens.lock().unwrap() = None;
        assert_eq!(overlapping(&harness, 4, 3, 3).await["ok"], true);
        assert_eq!(probes(), 5);
        assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 3);
    }
}

/// Section 10.9: a group at the existing level whose members all answered and overlapped, but
/// below 10 tokens per second, no longer demonstrates that level.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t13_a_slow_group_at_the_existing_level_lowers_the_provider_limit() {
    let harness = Harness::with_capacity(2, Some(4), false, false).await;
    harness.activate().await;
    *harness.provider.probe_tokens.lock().unwrap() = Some(1);
    let answer = overlapping_for(&harness, 2, 2, 2, Duration::from_millis(200)).await;
    assert_eq!(answer["ok"], false);
    assert_eq!(harness.status().await["profiles"][DUMMY]["slots"]["max"], 1);
}

/// Section 10.9 "retain only still-demonstrated capacity, reduce": after a group that is only slow
/// the next one has the size that the measured speed supports, not one member less. If that one
/// misses by little, a little less follows; a provider that is slow at each size soon gets one
/// probe. The first pass is followed by the group of the whole demand as before, and the steps
/// start again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t13_slow_groups_go_to_the_level_that_their_speed_supports() {
    let harness = Harness::with_capacity(16, Some(16), false, false).await;
    harness.activate().await;
    let limit = async || harness.status().await["profiles"][DUMMY]["slots"]["max"].clone();
    let tokens = |count| *harness.provider.probe_tokens.lock().unwrap() = count;
    // Each member gives 5 tokens in little more than a second: half of the minimum.
    tokens(Some(5));
    let time = Duration::from_secs(1);
    harness.wait_busy(DUMMY, 0).await;
    let answer = overlapping_for(&harness, 2, 16, 16, time).await;
    assert_eq!(answer["ok"], false);
    let left = limit().await.as_u64().unwrap() as usize;
    assert!((2..=8).contains(&left), "{left}");
    // One probe of at most 200 tokens per second passes at the lower level.
    let recovers = async |id: u64| {
        tokens(Some(40));
        harness.wait_busy(DUMMY, 0).await;
        let answer = overlapping_for(&harness, id, 16, 1, Duration::from_millis(200)).await;
        assert_eq!(answer["ok"], true);
        harness.wait_busy(DUMMY, 0).await;
    };
    // Just below 10 tokens per second.
    recovers(3).await;
    tokens(Some(9));
    let answer = overlapping_for(&harness, 4, left, left, time).await;
    assert_eq!(answer["ok"], false);
    let next = limit().await.as_u64().unwrap() as usize;
    assert!(next > left / 2 && next <= left - 2, "{left} {next}");
    let mut id = 5;
    recovers(id).await;
    while limit().await != 1 {
        assert!(id < 11, "one probe after few groups");
        let size = limit().await.as_u64().unwrap() as usize;
        tokens(Some(1));
        let time = Duration::from_millis(200);
        let answer = overlapping_for(&harness, id + 1, size, size, time).await;
        assert_eq!(answer["ok"], false);
        id += 2;
        recovers(id).await;
    }
    tokens(None);
    harness.wait_busy(DUMMY, 0).await;
    assert_eq!(overlapping(&harness, id + 1, 16, 16).await["ok"], true);
    assert_eq!(limit().await, 16);
    tokens(Some(9));
    harness.wait_busy(DUMMY, 0).await;
    let answer = overlapping_for(&harness, id + 2, 16, 16, time).await;
    assert_eq!(answer["ok"], false);
    assert!(limit().await.as_u64().unwrap() > 8);
}

/// Section 10.9 "a first unknown pool starts at one": after a first answer that is refused, or
/// too `slow`, the pair is tried with one probe again, whatever its claim asks for, and the
/// provider keeps its limit. A pair that passed raises the limit; after a failed group it is
/// tried with one probe again too.
async fn one_probe_at_a_time_until_a_pass(slow: bool) {
    let harness = Harness::with_capacity(3, Some(6), false, false).await;
    let (operator, _, _) = harness.discover().await;
    harness.configure_probes(&operator, 4).await;
    let probes = || harness.provider.probes.lock().unwrap().len();
    let limit = async || harness.status().await["profiles"][DUMMY]["slots"]["max"].clone();
    // A claim of a group of three, whose answers of `tokens` tokens take 200 ms or more.
    let answered = async |id: u64, tokens: u64| {
        *harness.provider.probe_tokens.lock().unwrap() = Some(tokens);
        *harness.provider.probe_scenario.lock().unwrap() = "hold";
        let heads = harness.miner.heads.load(Ordering::SeqCst);
        let first = send_probe_claim(&harness.seller, DUMMY, "canonical", id, 3, 3).await;
        assert_eq!(first["done"], false);
        heads_observed(&harness, heads + 1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        harness.provider.release.add_permits(3);
        let ok = claimed(&harness, id, 3, 3).await["ok"].clone();
        // The two permits that the one probe did not take.
        harness.provider.release.forget_permits(2);
        *harness.provider.probe_scenario.lock().unwrap() = "success";
        *harness.provider.probe_tokens.lock().unwrap() = None;
        ok
    };
    let passes = &harness.provider.probe_passes;
    for id in 1..=3 {
        let ok = if slow {
            answered(id, 1).await
        } else {
            passes.store(0, Ordering::SeqCst);
            claimed(&harness, id, 3, 3).await["ok"].clone()
        };
        assert_eq!(ok, false);
        assert_eq!(probes() as u64, id, "one probe for each claim");
        harness.wait_busy(DUMMY, 0).await;
    }
    assert_eq!(limit().await, 3);
    passes.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(answered(4, 40).await, true);
    assert_eq!(probes(), 4);
    harness.wait_busy(DUMMY, 0).await;

    // The pair passed: a group of four raises the limit. A failed group of the whole limit
    // lowers it by one, and the next claims are one ordinary recovery probe each.
    assert_eq!(overlapping(&harness, 5, 4, 4).await["ok"], true);
    assert_eq!((probes(), limit().await), (8, json!(4)));
    passes.store(0, Ordering::SeqCst);
    for (id, sent, left) in [(6, 12, 3), (7, 13, 3)] {
        harness.wait_busy(DUMMY, 0).await;
        assert_eq!(claimed(&harness, id, 4, 4).await["ok"], false);
        assert_eq!((probes(), limit().await), (sent, json!(left)));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t13_a_refused_first_probe_is_followed_by_one_probe() {
    one_probe_at_a_time_until_a_pass(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t13_a_slow_first_probe_is_followed_by_one_probe() {
    one_probe_at_a_time_until_a_pass(true).await;
}

/// Sections 9.1 and 10.7: the owner deselects the pair, but a reservation of it is unresolved. The
/// pair stays in `sale_capacity` with zero requested, and its probe receipt stays readable; both
/// end with the reservation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deselected_pair_and_its_probe_receipt_stay_until_its_reservation_ends() {
    let harness = Harness::with_capacity(4, Some(2), false, false).await;
    let (operator, sign, kem) = harness.activate().await;
    let probe = harness.status().await["profiles"][DUMMY]["probe"]["canonical"].clone();
    assert_eq!(probe["ok"], true);
    let receipt = format!(
        "http://localhost/v1/receipts/{}",
        probe["request_id"].as_str().unwrap()
    );
    let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),"models":{}});
    let config = config.to_string();
    let (kind, target) = ("tool_data", "seller/config");
    let secret = secret_request(&operator, sign, kem, kind, target, 3, config.as_bytes());
    let accepted = harness.operator.post(harness.operator_url("/v1/secrets"));
    assert_eq!(accepted.json(&secret).send().await.unwrap().status(), 200);
    let retained = || harness.miner.records.lock().unwrap().entries.len();
    let baseline = retained();
    assert!(baseline > 0);
    assert_eq!(
        harness.tools[0]
            .get(&receipt)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for field in ["reserved", "offered", "active", "none"] {
        let mut counts = json!({"requested":0,"reserved":0,"offered":0,"active":0});
        if field != "none" {
            counts[field] = json!(1);
        }
        let capacity = json!({"config_seq":3,"models":{"canonical":{DUMMY:counts}}});
        seller_admitted(&harness.seller, json!({"sale_capacity":capacity})).await;
        assert_eq!(harness.status().await["sale_capacity"], capacity);
        let read = harness.tools[0].get(&receipt).send().await.unwrap();
        let expected = if field == "none" { 404 } else { 200 };
        assert_eq!(read.status(), expected, "{field}");
    }
    assert_eq!(retained() + 1, baseline);
    let restore = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
        "models":{"canonical":{DUMMY:{"prices":[1,1,1],"deals":1}}}});
    let accepted_cfg = secret_request(
        &operator,
        sign,
        kem,
        kind,
        target,
        harness.status().await["last_seq"].as_u64().unwrap() + 1,
        restore.to_string().as_bytes(),
    );
    assert_eq!(
        harness
            .operator
            .post(harness.operator_url("/v1/secrets"))
            .json(&accepted_cfg)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        harness.tools[0]
            .get(&receipt)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        harness.status().await["profiles"][DUMMY]["probe"]["canonical"],
        Value::Null
    );
}

/// Section 10.9: a promotion raises the limit of the provider, never C_local, and a group above
/// C_local starts no probe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_promotion_never_raises_the_local_capacity() {
    let harness = Harness::with_capacity(1, Some(2), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let before = harness.status().await["slots"].clone();
    assert_eq!(before["max"], 2);
    assert_eq!(overlapping(&harness, 2, 2, 2).await["ok"], true);
    harness.wait_busy(DUMMY, 0).await;
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 2);
    assert_eq!(status["slots"], before);
    let probes = harness.provider.probes.lock().unwrap().len();
    assert_eq!(claimed(&harness, 3, 3, 3).await["ok"], false);
    assert_eq!(harness.provider.probes.lock().unwrap().len(), probes);
    let status = harness.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 2);
    assert_eq!(status["slots"], before);
}

/// T §10.9: one failed member fails its group whatever the order of the members: a success of the
/// other one qualifies nothing, and the provider limit falls from the undemonstrated two to one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_9_one_failed_member_fails_the_group_in_either_order() {
    for ends in [["hold", "break"], ["break", "hold"]] {
        let harness = Harness::with_capacity(2, Some(4), false, false).await;
        harness.activate().await;
        harness.wait_busy(DUMMY, 0).await;
        let before = harness.provider.probes.lock().unwrap().len();
        harness.provider.probe_passes.store(2, Ordering::SeqCst);
        *harness.provider.probe_scenario.lock().unwrap() = "hold";
        let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 2, 2).await;
        assert_eq!(first["done"], false);
        until("both members reach the provider", || {
            harness.provider.probes.lock().unwrap().len() == before + 2
        })
        .await;
        *harness.provider.probe_scenario.lock().unwrap() = ends[0];
        harness.provider.release.add_permits(1);
        harness.wait_busy(DUMMY, 1).await;
        let pending = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 2, 2).await;
        assert_eq!(pending, json!({"id":2,"done":false,"ok":false}));
        *harness.provider.probe_scenario.lock().unwrap() = ends[1];
        harness.provider.release.add_permits(1);
        assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], false, "{ends:?}");
        let status = harness.status().await;
        let profile = &status["profiles"][DUMMY];
        assert_eq!(profile["probe"]["canonical"]["ok"], false, "{ends:?}");
        assert_eq!(profile["probe"]["canonical"]["paid"], true, "{ends:?}");
        assert_eq!(profile["slots"]["max"], 1, "{ends:?}");
    }
}

/// T §9.1: the entry of a group is that of its first admitted member: the request id, the time of
/// the first token and the speed are all of that one receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t9_1_the_probe_entry_shows_the_first_admitted_member() {
    let harness = held_higher_group_of("hold_content").await;
    let sign = decode32(
        harness.status().await["key_manifest"]["sign"]
            .as_str()
            .unwrap(),
    );
    let entry =
        || async { harness.status().await["profiles"][DUMMY]["probe"]["canonical"].clone() };
    let admitted = entry().await["request_id"].clone();
    harness.provider.release.add_permits(1);
    until("one member ends", || {
        harness.miner.slots.available_permits() == 3
    })
    .await;
    // The other member gets its first token measurably later.
    tokio::time::sleep(Duration::from_millis(50)).await;
    harness.provider.release.add_permits(1);
    assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], true);
    let shown = entry().await;
    assert_eq!(shown["request_id"], admitted);
    let mut times = Vec::new();
    for (id, _) in kept_receipts(&harness) {
        let receipt = harness.receipt(&id, sign).await;
        let certificate = request_certificate(&receipt["certificate"], sign);
        times.push(certificate.first_token_ms);
        if shown["request_id"] == id.as_str() {
            let speed =
                1000.0 * f64::from(certificate.output) / f64::from(certificate.generation_ms);
            assert_eq!(shown["first_token_ms"], certificate.first_token_ms);
            assert_eq!(shown["tokens_per_s"], json!(speed));
            assert_eq!(shown["at"], receipt["finished_at"]);
        }
    }
    assert_eq!(times.len(), 2);
    assert_ne!(times[0], times[1]);
}

/// T §§10.9, 12.2: a probe group reserves 64 KiB for the receipt of each member before any is
/// admitted; a request refused for want of a receipt changes no probe result and starts no probe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_2_a_probe_group_reserves_64_kib_for_each_member() {
    let harness = Harness::with_capacity(1, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let budget = harness.miner.budgets.receipt_bytes;
    let fill = |bytes| harness.miner.records.lock().unwrap().bytes = bytes;
    let bytes = || harness.miner.records.lock().unwrap().bytes;
    let kept = bytes();
    let probes = || harness.provider.probes.lock().unwrap().len();
    let before = (
        harness.status().await["profiles"][DUMMY]["probe"].clone(),
        probes(),
    );

    fill(budget);
    infer_refusal(harness.infer("success", [0x91; 32]).await, 503, "not_ready").await;
    let after = (
        harness.status().await["profiles"][DUMMY]["probe"].clone(),
        probes(),
    );
    assert_eq!(after, before);
    let profile = harness.miner.profile(DUMMY).unwrap();
    assert!(profile
        .probe
        .lock()
        .unwrap()
        .qualified
        .contains("canonical"));

    // One byte short of the bound of one receipt an ordinary request is refused too.
    fill(budget - 65_536 + 1);
    infer_refusal(harness.infer("success", [0x92; 32]).await, 503, "not_ready").await;
    fill(budget - 65_536);
    let response = harness.infer("success", [0x93; 32]).await;
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    harness.wait_busy(DUMMY, 0).await;

    fill(budget - 2 * 65_536 + 1);
    assert_eq!(claimed(&harness, 2, 2, 2).await["ok"], false);
    assert_eq!(probes(), before.1);
    assert_eq!(bytes(), budget - 2 * 65_536 + 1);

    fill(budget - 2 * 65_536);
    *harness.provider.probe_scenario.lock().unwrap() = "hold";
    let heads = harness.miner.heads.load(Ordering::SeqCst);
    let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 3, 2, 2).await;
    assert_eq!(first["done"], false);
    heads_observed(&harness, heads + 2).await;
    assert_eq!(bytes(), budget);
    // Give the made-up bytes back before the group publishes its receipts.
    fill(kept + 2 * 65_536);
    harness.provider.release.add_permits(2);
    assert_eq!(claimed(&harness, 3, 2, 2).await["ok"], true);
}

/// T §§10.7, 10.9: once the applied config selects the pair no more and nothing of it is reserved,
/// a running probe ends without success, no receipt of it stays and no new claim is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_9_a_deselected_pair_ends_its_running_probe_without_success() {
    let harness = Harness::with_capacity(4, Some(2), false, false).await;
    let (operator, sign, kem) = harness.activate().await;
    let probes = harness.provider.probes.lock().unwrap().len();
    *harness.provider.probe_scenario.lock().unwrap() = "hold";
    let first = send_probe_claim(&harness.seller, DUMMY, "canonical", 2, 1, 1).await;
    assert_eq!(first["done"], false);
    until("the probe reaches the provider", || {
        harness.provider.probes.lock().unwrap().len() == probes + 1
    })
    .await;
    let late =
        harness.status().await["profiles"][DUMMY]["probe"]["canonical"]["request_id"].clone();
    let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),"models":{}});
    let config = config.to_string();
    let (kind, target) = ("tool_data", "seller/config");
    let secret = secret_request(&operator, sign, kem, kind, target, 3, config.as_bytes());
    let accepted = harness.operator.post(harness.operator_url("/v1/secrets"));
    assert_eq!(accepted.json(&secret).send().await.unwrap().status(), 200);
    let counts = json!({"requested":0,"reserved":0,"offered":0,"active":0});
    let capacity = json!({"config_seq":3,"models":{"canonical":{DUMMY:counts}}});
    seller_admitted(&harness.seller, json!({"sale_capacity":capacity})).await;

    harness.provider.release.add_permits(1);
    assert_eq!(claimed(&harness, 2, 1, 1).await["ok"], false);
    until("no probe receipt stays", || {
        harness.miner.records.lock().unwrap().entries.is_empty()
    })
    .await;
    let refused = send_probe_claim(&harness.seller, DUMMY, "canonical", 3, 1, 1).await;
    assert_eq!(refused, json!({"id":3,"done":true,"ok":false}));
    // T §10.7: the late receipt of the removed pair is no longer read either.
    let url = format!("http://localhost/v1/receipts/{}", late.as_str().unwrap());
    let read = harness.tools[0].get(url).send().await.unwrap();
    assert_error(read, 404, "not_found").await;
    assert_eq!(harness.provider.probes.lock().unwrap().len(), probes + 1);
}

/// Section 10.9: the speed of a group is the sum of its members' `output_tokens` over the sum of
/// their `generation_ms`, not the speed of one member. A member of 200 tokens in 1 s and one of 200
/// in 3 s, in either order, give 100 tokens per second: too slow for half of 240 and fast enough
/// for half of 160.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_9_the_speed_of_a_group_is_that_of_all_its_members() {
    let (fast, slow) = (Duration::from_secs(1), Duration::from_secs(3));
    for (alone, ok) in [(240, false), (160, true)] {
        for delays in [[fast, slow], [slow, fast]] {
            let harness = Harness::with_capacity(1, Some(4), false, false).await;
            harness.activate().await;
            harness.wait_busy(DUMMY, 0).await;
            *harness.provider.probe_tokens.lock().unwrap() = Some(200);
            *harness.provider.probe_delays.lock().unwrap() = delays.to_vec();
            let profile = harness.miner.profile(DUMMY).unwrap();
            let measure = (
                "canonical".to_owned(),
                (crate::probe_tasks::task(0), (alone, 1000)),
            );
            profile.probe.lock().unwrap().alone = [measure].into();
            let answer = overlapping(&harness, 2, 2, 2).await;
            assert_eq!(answer["ok"], ok, "{alone} {delays:?}: {answer}");
        }
    }
}

/// T section 10.9: the probes go through the tasks in turn, also the members of one group; only a
/// group that is measured against the pair's probe alone repeats that one's task. The task module
/// gets each ended probe once, and never the request of a seller program.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_9_each_probe_asks_the_next_task_and_the_task_module_gets_it_once() {
    let harness = Harness::with_capacity(2, Some(4), false, false).await;
    let (owner, sign, kem) = harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    // The probe alone had a longer answer: only the trial asks for one of that length.
    let profile = harness.miner.profile(DUMMY).unwrap();
    let probe = &profile.probe;
    probe
        .lock()
        .unwrap()
        .alone
        .get_mut("canonical")
        .unwrap()
        .0
        .limit = 3000;
    // Two groups at the shown level, of two and of three, with a trial of three between them.
    for (id, members) in [(2, 2), (3, 3), (4, 3)] {
        assert_eq!(
            overlapping(&harness, id, members, members).await["ok"],
            true
        );
    }
    let mut asked = [0, 1, 2, 0, 0, 0, 3, 4, 5].map(crate::probe_tasks::task);
    for task in &mut asked[3..6] {
        task.limit = 3000;
    }
    let seen = || std::mem::take(&mut *harness.miner.probe_tasks.seen.lock().unwrap());
    for item in &asked[0..3] {
        assert_eq!(item.limit, 200);
        assert!(item.messages.to_string().contains("200"));
    }
    assert_ne!(asked[0].id, asked[1].id);
    assert!(asked[0].messages.to_string().contains("200"));
    assert_eq!(asked[0].messages, crate::probe_tasks::task(0).messages);
    assert_eq!(asked[3].id, asked[4].id);
    assert_eq!(asked[4].id, asked[5].id);
    let ended = seen();
    let ids: Vec<_> = ended.iter().map(|probe| &probe.task).collect();
    assert_eq!(ids, asked.each_ref().map(|task| &task.id));
    for (at, probe) in ended.iter().enumerate() {
        assert_eq!((probe.certified, probe.code), (true, 200));
        assert_eq!((&*probe.provider, &*probe.model), (DUMMY, "canonical"));
        let tokens = if at == 0 { 8 } else { 200 };
        assert_eq!(probe.input_tokens, Some(12));
        assert_eq!(probe.output_tokens, Some(tokens));
        assert!(probe.first_token_ms > 0 && probe.duration_ms >= probe.first_token_ms);
    }
    for request in harness.provider.probes.lock().unwrap().iter() {
        assert_eq!(request["model"], "provider/model");
        assert_eq!(request["stream"], true);
        assert!(request["messages"].is_array());
    }
    // What the provider got; the members of a group arrive in any order.
    let sent = |from: usize, to: usize| {
        let mut sent: Vec<String> = harness.provider.probes.lock().unwrap()[from..to]
            .iter()
            .map(|request| format!("{} {}", request["messages"], request["max_tokens"]))
            .collect();
        sent.sort();
        sent
    };
    for (from, to) in [(0, 1), (1, 3), (3, 6), (6, 9)] {
        let mut expected: Vec<_> = asked[from..to]
            .iter()
            .map(|task| format!("{} {}", task.messages, task.limit))
            .collect();
        expected.sort();
        assert_eq!(sent(from, to), expected);
    }
    // A request of a seller program never comes there; a refused probe does.
    let other = harness.infer("success", [0x73; 32]).await;
    assert_eq!(other.status(), 200);
    other.bytes().await.unwrap();
    harness.wait_busy(DUMMY, 0).await;
    assert!(seen().is_empty());
    *harness.provider.probe_scenario.lock().unwrap() = "quota_refusal";
    harness.provider.probe_passes.store(0, Ordering::SeqCst);
    assert_eq!(claimed(&harness, 5, 1, 1).await["ok"], false);
    let refused = seen();
    assert_eq!(refused.len(), 1);
    assert_eq!((refused[0].certified, refused[0].code), (false, 429));
    assert_eq!(refused[0].output_tokens, None);
    *harness.provider.probe_scenario.lock().unwrap() = "hold_content";
    harness.provider.probe_passes.store(1, Ordering::SeqCst);
    let count = harness.provider.probes.lock().unwrap().len();
    assert_eq!(
        send_probe_claim(&harness.seller, DUMMY, "canonical", 6, 1, 1).await["done"],
        false
    );
    until("content before the provider stops", || {
        harness.provider.probes.lock().unwrap().len() == count + 1
    })
    .await;
    *harness.provider.probe_scenario.lock().unwrap() = "break_after_token";
    harness.provider.release.add_permits(1);
    assert_eq!(claimed(&harness, 6, 1, 1).await["ok"], false);
    let cut = seen();
    assert_eq!(cut.len(), 1);
    let event = &cut[0];
    assert_eq!((event.certified, event.code), (false, 502));
    assert_eq!((&*event.provider, &*event.model), (DUMMY, "canonical"));
    assert_eq!((event.input_tokens, event.output_tokens), (None, None));
    assert!(event.duration_ms >= event.first_token_ms);
    assert!(seen().is_empty());
    let last = harness.status().await["last_seq"].as_u64().unwrap();
    let no_prompt = secret_request(
        &owner,
        sign,
        kem,
        "tool_data",
        "seller/config",
        last + 1,
        br#"{"messages":[],"tasks":["not-configurable"]}"#,
    );
    let response = harness
        .operator
        .post(harness.operator_url("/v1/secrets"))
        .json(&no_prompt)
        .send()
        .await
        .unwrap();
    assert_error(response, 400, "malformed").await;
    assert_eq!(harness.status().await["last_seq"], last);
    assert!(seen().is_empty());
}

/// Section 10.6: open connections count against the connection budget also after their request:
/// the idle ones of one provider and the running ones of another are together within it, and
/// an idle one refuses or holds no request of another provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_idle_provider_connections_count_against_the_connection_budget() {
    const LIMIT: usize = 2;
    let budgets = Budgets {
        capacity: LIMIT,
        connections: LIMIT,
        ..local_budgets()
    };
    let harness = Harness::with_budgets(LIMIT, Some(budgets), true, false).await;
    let (operator, sign, kem) = harness.activate().await;
    activate_second(&harness, &operator, sign, kem).await;
    harness.qualify_profile(DUMMY_SECOND, 2).await;
    harness.wait_busy(DUMMY_SECOND, 0).await;
    for profile in [DUMMY, DUMMY_SECOND, DUMMY] {
        let first = harness.infer_on(profile, "hold", [0x31; 32]).await;
        let second = harness.infer_on(profile, "hold", [0x32; 32]).await;
        assert_eq!(
            (first.status().as_u16(), second.status().as_u16()),
            (200, 200)
        );
        let sockets = provider_ports(&harness).len();
        assert_eq!(
            sockets, LIMIT,
            "{profile}: open connections, budget {LIMIT}"
        );
        harness.provider.release.add_permits(2);
        first.bytes().await.unwrap();
        second.bytes().await.unwrap();
        harness.wait_busy(profile, 0).await;
    }
}

/// The next request to a provider uses the connection of the one before it, also while another
/// provider has an idle one: no new TLS handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_6_a_repeated_request_uses_the_same_provider_connection() {
    let harness = Harness::with_capacity(1, None, true, false).await;
    let (operator, sign, kem) = harness.activate().await;
    activate_second(&harness, &operator, sign, kem).await;
    let mut before = None;
    for _ in 0..20 {
        let answer = harness.infer("success", [0x31; 32]).await;
        assert_eq!(answer.status(), 200);
        answer.bytes().await.unwrap();
        harness.wait_busy(DUMMY, 0).await;
        let ports = provider_ports(&harness);
        assert_eq!(ports.len(), 2, "one connection for each provider");
        assert_eq!(*before.get_or_insert_with(|| ports.clone()), ports);
    }
}

/// The local ports of the miner's established connections to both providers, two host names on
/// one port.
fn provider_ports(harness: &Harness) -> std::collections::BTreeSet<String> {
    let origin = harness.miner.profile(DUMMY).unwrap().profile.origins["api"].clone();
    let port: u16 = origin.rsplit(':').next().unwrap().parse().unwrap();
    let to = format!(":{port:04X}");
    let sockets = std::fs::read_to_string("/proc/self/net/tcp").unwrap();
    let fields = |line: &str| {
        line.split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let open = sockets.lines().skip(1).map(fields);
    open.filter(|line| line[2].ends_with(&to) && line[3] == "01")
        .map(|line| line[1].clone())
        .collect()
}

mod receipt_bytes;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_status_snapshots_follow_the_first_member_until_all_three_finish() {
    let h = Harness::with_capacity(2, Some(4), false, false).await;
    let (operator, sign, _) = h.discover().await;
    h.configure_probes(&operator, 3).await;
    let entry = async || h.status().await["profiles"][DUMMY]["probe"]["canonical"].clone();
    assert!(entry().await.is_null());
    assert_eq!(claimed(&h, 1, 1, 1).await["ok"], true);
    h.wait_busy(DUMMY, 0).await;
    *h.provider.probe_scenario.lock().unwrap() = "hold_content";
    h.provider.probe_passes.store(3, Ordering::SeqCst);
    let reply = send_probe_claim(&h.seller, DUMMY, "canonical", 2, 3, 3).await;
    assert_eq!(reply["done"], false);
    until("three probes in production", || {
        h.provider.probes.lock().unwrap().len() == 4
    })
    .await;
    let pending = entry().await;
    let id = pending["request_id"].as_str().unwrap();
    assert_eq!(
        (&pending["ok"], &pending["paid"]),
        (&json!(false), &json!(false))
    );
    h.provider.release.add_permits(2);
    until("third probe still active", || {
        h.miner.slots.available_permits() == 3
    })
    .await;
    let pending = entry().await;
    assert_eq!(pending["request_id"], id);
    assert_eq!(
        (&pending["ok"], &pending["paid"]),
        (&json!(false), &json!(false))
    );
    h.provider.release.add_permits(1);
    assert_eq!(claimed(&h, 2, 3, 3).await["ok"], true);
    let shown = entry().await;
    assert_eq!(shown["request_id"], id);
    assert_eq!((&shown["ok"], &shown["paid"]), (&json!(true), &json!(true)));
    let receipt = h.receipt(id, sign).await;
    let c = request_certificate(&receipt["certificate"], sign);
    assert_eq!(shown["at"], receipt["finished_at"]);
    assert_eq!(shown["first_token_ms"], c.first_token_ms);
    assert_eq!(
        shown["tokens_per_s"],
        1000.0 * f64::from(c.output) / f64::from(c.generation_ms)
    );
    for (claim, scenario, passes, paid) in [(3, "refused", 0, false), (4, "break", 1, true)] {
        *h.provider.probe_scenario.lock().unwrap() = if scenario == "break" {
            "hold"
        } else {
            scenario
        };
        if scenario == "break" {
            let count = h.provider.probes.lock().unwrap().len();
            h.provider.probe_passes.store(1, Ordering::SeqCst);
            let held = send_probe_claim(&h.seller, DUMMY, "canonical", claim, 1, 1).await;
            assert_eq!(held["done"], false);
            until("held before cutting the wire", || {
                h.provider.probes.lock().unwrap().len() == count + 1
            })
            .await;
            *h.provider.probe_scenario.lock().unwrap() = "break_after_token";
            h.provider.release.add_permits(1);
        }
        h.provider.probe_passes.store(passes, Ordering::SeqCst);
        let answer = claimed(&h, claim, 1, 1).await;
        assert_eq!(answer["ok"], false);
        let latest = entry().await;
        assert_eq!(latest["ok"], false);
        assert_eq!(latest["paid"], paid);
        assert_ne!(latest["request_id"], id);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_admission_is_four_while_the_seller_demonstrates_six() {
    let h = Harness::with_capacity(1, Some(8), false, false).await;
    let (owner, _, _) = h.discover().await;
    h.configure_probes(&owner, 6).await;
    assert_eq!(claimed(&h, 1, 1, 1).await["ok"], true);
    for (number, level) in [(2, 2), (3, 4)] {
        assert_eq!(overlapping(&h, number, level, level).await["ok"], true);
        h.wait_busy(DUMMY, 0).await;
    }
    let before = h.provider.probes.lock().unwrap().len();
    let a = h.infer("hold", [0x66; 32]).await;
    let b = h.infer("hold", [0x67; 32]).await;
    assert_eq!((a.status().as_u16(), b.status().as_u16()), (200, 200));
    let expected = h.miner.heads.load(Ordering::SeqCst) + 4;
    *h.provider.probe_scenario.lock().unwrap() = "hold";
    let pending = send_probe_claim(&h.seller, DUMMY, "canonical", 4, 6, 4).await;
    assert_eq!(pending["done"], false);
    heads_observed(&h, expected).await;
    assert_eq!(h.provider.probes.lock().unwrap().len(), before + 4);
    let status = h.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 4);
    assert_eq!(status["slots"]["busy"], 6);
    let c = h.infer("hold", [0x68; 32]).await;
    let d = h.infer("hold", [0x6a; 32]).await;
    assert_eq!(c.status(), 200);
    assert_eq!(d.status(), 200);
    assert_eq!(h.status().await["profiles"][DUMMY]["slots"]["busy"], 4);
    let denied = h.infer("success", [0x69; 32]).await;
    infer_failure(denied, 429, "busy").await;
    // T section 10.9: the two earlier requests must finish inside the group.
    // Wait for their slots: reading the last byte can precede recording the interval.
    h.provider.release.add_permits(2);
    a.bytes().await.unwrap();
    b.bytes().await.unwrap();
    until("both ordinary intervals are recorded", || {
        h.miner.slots.available_permits() == 2
    })
    .await;
    h.provider.release.add_permits(6);
    c.bytes().await.unwrap();
    d.bytes().await.unwrap();
    let final_result = claimed(&h, 4, 6, 4).await;
    assert_eq!(final_result["ok"], true);
    assert_eq!(h.status().await["profiles"][DUMMY]["slots"]["max"], 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_upper_trial_loses_to_a_quota_of_twelve_then_a_new_claim_passes() {
    let h = Harness::with_capacity(1, Some(20), false, false).await;
    let (owner, _, _) = h.discover().await;
    h.configure_probes(&owner, 20).await;
    assert_eq!(claimed(&h, 1, 1, 1).await["ok"], true);
    for (id, level) in [(2, 2), (3, 4), (4, 8)] {
        let reply = overlapping(&h, id, level, level).await;
        assert_eq!(reply["ok"], true);
        assert_eq!(h.status().await["profiles"][DUMMY]["slots"]["max"], level);
    }
    assert_eq!(h.provider.probes.lock().unwrap().len(), 15);
    h.provider.probe_passes.store(12, Ordering::SeqCst);
    assert_eq!(claimed(&h, 5, 16, 16).await["ok"], false);
    h.wait_busy(DUMMY, 0).await;
    let previous = h.status().await;
    assert_eq!(previous["slots"]["max"], 20);
    assert_eq!(previous["profiles"][DUMMY]["slots"]["max"], 8);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(h.provider.probes.lock().unwrap().len(), 31);
    h.provider.probe_passes.store(usize::MAX, Ordering::SeqCst);
    // T13 compares the next group with this solo recovery. Give the
    // provider the same generation work in both. Otherwise the solo probe
    // can finish in a single scheduler tick and a healthy group fails the
    // speed test simply waiting for all twelve response heads.
    let generation = Duration::from_millis(250);
    let recovery = overlapping_for(&h, 6, 8, 1, generation).await;
    assert_eq!(recovery["ok"], true);
    assert_eq!(h.provider.probes.lock().unwrap().len(), 32);
    assert_eq!(h.status().await["profiles"][DUMMY]["slots"]["max"], 8);
    h.wait_busy(DUMMY, 0).await;
    let result = overlapping_for(&h, 7, 12, 12, generation).await;
    let probe = h.status().await["profiles"][DUMMY]["probe"]["canonical"].clone();
    assert_eq!(result["ok"], true, "{probe}");
    let status = h.status().await;
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 12);
    assert_eq!(status["slots"]["max"], 20);
    assert_eq!(h.provider.probes.lock().unwrap().len(), 44);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exact_space_for_ten_worst_case_receipts_keeps_a_hundred_short_ones() {
    let budgets = Budgets {
        capacity: 1,
        receipts: 150,
        receipt_bytes: 10 * RECEIPT_ENVELOPE_BYTES,
        ..local_budgets()
    };
    let h = Harness::with_budgets(1, Some(budgets), false, false).await;
    let (_, sign, _) = h.activate().await;
    h.wait_busy(DUMMY, 0).await;
    let mut ids = std::collections::BTreeSet::new();
    for index in 0..100u8 {
        let response = h.infer("success", [index; 32]).await;
        assert_eq!(response.status(), 200);
        let id = request_id(&response);
        response.bytes().await.unwrap();
        let receipt = h.receipt(&id, sign).await;
        assert_eq!(receipt["certified"], true);
        assert!(ids.insert(id));
    }
    assert_eq!(ids.len(), 100);
    for id in ids {
        let url = format!("http://localhost/v1/receipts/{id}");
        let bytes = h.tools[0]
            .get(url)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert!(bytes.len() < RECEIPT_ENVELOPE_BYTES / 10);
    }
    assert_eq!(h.status().await["slots"]["busy"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_tasks_start_with_the_claim_and_are_absent_from_grant_and_config() {
    let h = Harness::with_capacity(1, Some(4), false, false).await;
    let (owner, _, _) = h.discover().await;
    assert_eq!(h.provider.probes.lock().unwrap().len(), 0);
    h.configure_probes(&owner, 1).await;
    assert_eq!(h.provider.probes.lock().unwrap().len(), 0);
    let status = h.status().await;
    assert_eq!(status["profiles"][DUMMY]["probe"]["canonical"], Value::Null);
    let _ = h.status().await;
    assert_eq!(h.provider.probes.lock().unwrap().len(), 0);
    assert_eq!(claimed(&h, 1, 1, 1).await["ok"], true);
    let requests = h.provider.probes.lock().unwrap();
    let [single] = requests.as_slice() else {
        panic!("expected a single probe")
    };
    assert_eq!(single["messages"], crate::probe_tasks::task(0).messages);
    assert_eq!(single["max_tokens"], 200);
    assert_eq!(single["model"], "provider/model");
    assert_eq!(single["stream"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twelve_ordinary_slots_are_the_limit_during_a_trial_of_sixteen() {
    let h = Harness::with_capacity(1, Some(40), false, false).await;
    let (owner, sign, _) = h.discover().await;
    h.configure_probes(&owner, 20).await;
    assert_eq!(claimed(&h, 1, 1, 1).await["ok"], true);
    for (id, level) in [(2, 2), (3, 4), (4, 8), (5, 12)] {
        assert_eq!(overlapping(&h, id, level, level).await["ok"], true);
        h.wait_busy(DUMMY, 0).await;
    }
    let expected = h.miner.heads.load(Ordering::SeqCst) + 16;
    *h.provider.probe_scenario.lock().unwrap() = "hold";
    let reply = send_probe_claim(&h.seller, DUMMY, "canonical", 6, 16, 16).await;
    assert_eq!(reply["done"], false);
    heads_observed(&h, expected).await;
    let mut active = Vec::new();
    for index in 0..12u8 {
        let response = h.infer("hold", [index + 1; 32]).await;
        assert_eq!(response.status(), 200);
        active.push(response);
    }
    let status = h.status().await;
    assert_eq!(status["slots"]["max"], 40);
    assert_eq!(status["slots"]["busy"], 28);
    assert_eq!(status["profiles"][DUMMY]["slots"]["max"], 12);
    let denied = h.infer("success", [0x4c; 32]).await;
    let proof = infer_failure(denied, 429, "busy").await;
    assert_eq!(request_certificate(&proof, sign).status, 3);
    h.provider.release.add_permits(28);
    for response in active {
        response.bytes().await.unwrap();
    }
    assert_eq!(claimed(&h, 6, 16, 16).await["ok"], true);
    assert_eq!(h.status().await["profiles"][DUMMY]["slots"]["max"], 16);
}

/// Durations are controlled from the upstream head to the final byte. Keep
/// the clock fixed during the socket transfers and the certificate checks.
#[tokio::test]
async fn the_group_speed_uses_the_sum_of_the_exact_member_intervals() {
    async fn group(h: &Harness, id: u64, intervals: &[u64], expected: bool) {
        let n = intervals.len();
        let initial = h.miner.heads.load(Ordering::SeqCst);
        let before = h.provider.probes.lock().unwrap().len();
        *h.provider.probe_scenario.lock().unwrap() = "timed_group";
        *h.provider.probe_tokens.lock().unwrap() = Some(200);
        if intervals[0] > 9000 {
            h.provider
                .probe_delays
                .lock()
                .unwrap()
                .push(Duration::from_secs(9));
        }
        let first = send_probe_claim(&h.seller, DUMMY, "canonical", id, n, n).await;
        assert_eq!(first["done"], false);
        for _ in 0..5000 {
            if h.miner.heads.load(Ordering::SeqCst) == initial + n {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(h.miner.heads.load(Ordering::SeqCst), initial + n);
        assert_eq!(h.provider.probes.lock().unwrap().len(), before + n);
        for _ in 0..768 {
            tokio::task::yield_now().await;
        }
        let mut elapsed = 0;
        if intervals[0] > 9000 {
            tokio::time::advance(Duration::from_secs(9)).await;
            h.provider.release.add_permits(1);
            for _ in 0..768 {
                tokio::task::yield_now().await;
            }
            elapsed = 9000;
        }
        for &until in intervals {
            tokio::time::advance(Duration::from_millis(until - elapsed)).await;
            elapsed = until;
            h.provider.release.add_permits(1);
            // Keep time fixed while the response crosses the socket.
            for _ in 0..768 {
                tokio::task::yield_now().await;
            }
        }
        let reply = claimed(h, id, n, n).await;
        assert_eq!(reply["ok"], expected, "{intervals:?}: {reply}");
        let entry = h.status().await["profiles"][DUMMY]["probe"]["canonical"].clone();
        assert_eq!(entry["ok"], expected);
        let mut measured = Vec::new();
        let ids = h.miner.profile(DUMMY).unwrap().probe.lock().unwrap().kept["canonical"].clone();
        for id in ids {
            let receipt = h.receipt(&id, h.miner.keys.sign_public).await;
            let cert = request_certificate(&receipt["certificate"], h.miner.keys.sign_public);
            assert_eq!(cert.status, 2);
            assert_eq!(receipt["certified"], true, "{intervals:?}");
            assert_eq!(cert.output, 200);
            measured.push(u64::from(cert.generation_ms));
        }
        measured.sort_unstable();
        assert_eq!(measured, intervals);
    }
    for (single, pass, second) in [
        (20000, true, None),
        (20001, false, None),
        (4000, true, Some(8000)),
        (4000, true, Some(8001)),
    ] {
        let h = Harness::with_capacity(1, Some(4), false, false).await;
        let (owner, _, _) = h.discover().await;
        h.configure_probes(&owner, 3).await;
        tokio::time::pause();
        group(&h, 1, &[single], pass).await;
        if let Some(last) = second {
            group(&h, 2, &[8000, last], last == 8000).await;
        }
        tokio::time::resume();
    }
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

/// The canonical endpoint of `FullStand`.
const FULL_URL: &str = "https://api.provider.test/v1";

/// The release plugin; once `stays` is set its parser reads each answer whole
/// and then does not return.
struct StayingParser {
    stays: Arc<AtomicBool>,
    parsing: Arc<AtomicUsize>,
    parser: Box<dyn Parser>,
}

struct Staying(Arc<AtomicBool>, Arc<AtomicUsize>, Arc<AtomicUsize>);

#[async_trait]
impl Parser for StayingParser {
    async fn parse(
        &mut self,
        net: &Origins,
        session: &Session,
        head: &Head,
        body: Body,
        progress: &mut dyn Progress,
    ) -> Outcome {
        let outcome = self.parser.parse(net, session, head, body, progress).await;
        if self.stays.load(Ordering::SeqCst) {
            self.parsing.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        outcome
    }
}

#[async_trait]
impl ProviderPlugin for Staying {
    fn name(&self) -> &'static str {
        tee_miner_provider_openai::OpenAiCompatible.name()
    }
    fn stream_format(&self) -> StreamFormat {
        tee_miner_provider_openai::OpenAiCompatible.stream_format()
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        tee_miner_provider_openai::OpenAiCompatible.check_profile(profile)
    }
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        tee_miner_provider_openai::OpenAiCompatible
            .activate(net, profile, credential)
            .await
    }
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: Value,
        stream: bool,
        cache_long_s: u32,
        operation: tee_miner_provider_api::OperationHandle,
    ) -> Result<Prepared, PluginError> {
        if self.0.load(Ordering::SeqCst) && stream {
            self.1.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        let mut prepared = tee_miner_provider_openai::OpenAiCompatible
            .prepare(
                net,
                profile,
                session,
                model,
                body,
                stream,
                cache_long_s,
                operation,
            )
            .await?;
        prepared.parser = Box::new(StayingParser {
            stays: self.0.clone(),
            parsing: self.2.clone(),
            parser: prepared.parser,
        });
        Ok(prepared)
    }
    async fn spend(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        tee_miner_provider_openai::OpenAiCompatible
            .spend(net, profile, session)
            .await
    }
}

/// A miner with the release plugins and `memory` bytes of buffer budget,
/// against an HTTPS dummy on threads of its own, whose memory is not
/// measured. The dummy reads a chat request and streams a content event every
/// second until `arrived` requests have come, then `answer`; a whole `answer`
/// goes at once, to a body below 1 KiB as a short one; to one from 4 KiB only
/// half of it until `resume`, and from 8 KiB then a byte every 100 ms.
struct FullStand {
    _directory: SocketDirectory,
    tasks: Vec<JoinHandle<()>>,
    miner: Arc<Miner>,
    seller: reqwest::Client,
    socket: std::path::PathBuf,
    provider: Arc<FullProvider>,
    _threads: Option<tokio::runtime::Runtime>,
}

struct FullProvider {
    /// The chat requests to wait for, those that came and their longest body.
    expected: usize,
    came: AtomicUsize,
    longest: AtomicUsize,
    /// The answers completely written.
    answered: AtomicUsize,
    answer: Vec<u8>,
    /// Lets a stopped whole answer go on.
    resume: Semaphore,
    /// Breaks the connection of a stopped whole answer.
    broken: Semaphore,
    /// The answers that the miner left before their end.
    left: AtomicUsize,
    /// Keeps every parser of `Staying`.
    stays: Arc<AtomicBool>,
    preparing: Arc<AtomicUsize>,
    parsing: Arc<AtomicUsize>,
}

impl Drop for FullStand {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        if let Some(threads) = self._threads.take() {
            threads.shutdown_background();
        }
    }
}

const FULL_EVENT: &[u8] =
    b"data: {\"id\":\"up-1\",\"model\":\"provider/model\",\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n";

/// An answer of about `length` bytes with its usage and its end marker.
fn full_answer(length: usize) -> Vec<u8> {
    let event = format!(
        "data: {{\"id\":\"up-1\",\"model\":\"provider/model\",\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n",
        "y".repeat(1000)
    );
    let mut answer = event.repeat(length / event.len()).into_bytes();
    answer.extend_from_slice(b"data: {\"id\":\"up-1\",\"model\":\"provider/model\",\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n");
    answer
}

/// A whole answer of about `length` bytes, or a short one, with 20 log
/// probabilities for each token.
fn whole_answer(length: usize) -> Vec<u8> {
    let one = r#"{"token":"abc","logprob":-0.12345,"bytes":[97,98,99]}"#;
    let token = format!(
        r#"{{"token":"abc","logprob":-0.12345,"bytes":[97,98,99],"top_logprobs":[{}]}}"#,
        [one; 20].join(",")
    );
    let tokens = vec![token.as_str(); (length / token.len()).max(1)].join(",");
    format!(
        r#"{{"id":"up-1","model":"provider/model","choices":[{{"index":0,"message":{{"role":"assistant","content":"OK"}},"logprobs":{{"content":[{tokens}]}}}}],"usage":{{"prompt_tokens":5,"completion_tokens":1}}}}"#
    )
    .into_bytes()
}

async fn serve_full(
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    state: Arc<FullProvider>,
) -> std::io::Result<()> {
    let mut chunk = vec![0; 64 << 10];
    let mut head = Vec::new();
    let end = loop {
        let count = tls.read(&mut chunk).await?;
        if count == 0 {
            return Ok(());
        }
        head.extend_from_slice(&chunk[..count]);
        if let Some(end) = head.windows(4).position(|part| part == b"\r\n\r\n") {
            break end + 4;
        }
    };
    let text = String::from_utf8_lossy(&head[..end]).to_ascii_lowercase();
    if text.starts_with("get ") {
        let body = r#"{"object":"list","data":[{"id":"provider/model"}]}"#;
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        tls.write_all(answer.as_bytes()).await?;
        return tls.shutdown().await;
    }
    let length: usize = text
        .lines()
        .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())
        .unwrap();
    let mut read = head.len() - end;
    while read < length {
        match tls.read(&mut chunk).await? {
            0 => return Ok(()),
            count => read += count,
        }
    }
    state.longest.fetch_max(length, Ordering::SeqCst);
    state.came.fetch_add(1, Ordering::SeqCst);
    if state.answer.starts_with(b"{") {
        let short = whole_answer(0);
        let answer = if length < 1024 { &short } else { &state.answer };
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
            answer.len()
        );
        tls.write_all(head.as_bytes()).await?;
        let mut answer = &answer[..];
        if length >= 4096 {
            let (half, mut rest) = answer.split_at(answer.len() / 2);
            tls.write_all(half).await?;
            tls.flush().await?;
            if length >= 8192 {
                while state.resume.available_permits() == 0 {
                    tls.write_all(&rest[..1]).await?;
                    tls.flush().await?;
                    rest = &rest[1..];
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            let _go_on = tokio::select! {
                go_on = state.resume.acquire() => go_on,
                broken = state.broken.acquire() => {
                    broken.unwrap().forget();
                    return Ok(());
                }
                _ = tls.read(&mut chunk) => return Err(std::io::ErrorKind::BrokenPipe.into()),
            };
            answer = rest;
        }
        tls.write_all(answer).await?;
        tls.flush().await?;
        state.answered.fetch_add(1, Ordering::SeqCst);
        return tls.shutdown().await;
    }
    tls.write_all(
        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
    )
    .await?;
    loop {
        write_chunk(&mut tls, FULL_EVENT).await?;
        tls.flush().await?;
        if state.came.load(Ordering::SeqCst) >= state.expected {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    write_chunk(&mut tls, &state.answer).await?;
    tls.write_all(b"0\r\n\r\n").await?;
    tls.flush().await?;
    state.answered.fetch_add(1, Ordering::SeqCst);
    tls.shutdown().await
}

impl FullStand {
    async fn start(memory: usize, expected: Option<usize>, answer: Vec<u8>) -> Self {
        raise_descriptor_limit();
        let budgets = Budgets {
            capacity: 4096,
            buffer_bytes: memory,
            connections: 4096,
            ..local_budgets()
        };
        let stays = Arc::new(AtomicBool::new(false));
        let preparing = Arc::new(AtomicUsize::new(0));
        let parsing = Arc::new(AtomicUsize::new(0));
        let plugins = || -> Vec<Box<dyn ProviderPlugin>> {
            vec![
                Box::new(Staying(stays.clone(), preparing.clone(), parsing.clone())),
                Box::new(tee_miner_provider_confidential::TinfoilRouter),
            ]
        };
        let slots = budgets.slots(plugins().iter().map(|plugin| plugin.name()));
        let provider = Arc::new(FullProvider {
            expected: expected.unwrap_or(slots),
            came: AtomicUsize::new(0),
            longest: AtomicUsize::new(0),
            answered: AtomicUsize::new(0),
            answer,
            resume: Semaphore::new(0),
            broken: Semaphore::new(0),
            left: AtomicUsize::new(0),
            stays: stays.clone(),
            preparing: preparing.clone(),
            parsing: parsing.clone(),
        });
        let host = "api.provider.test";
        let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let certificate: CertificateDer<'static> = cert.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key.into())
        .unwrap();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let threads = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_all()
            .build()
            .unwrap();
        let state = provider.clone();
        let (bound, address) = tokio::sync::oneshot::channel();
        threads.spawn(async move {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            bound.send(listener.local_addr().unwrap()).unwrap();
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, state) = (acceptor.clone(), state.clone());
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        if serve_full(stream, state.clone()).await.is_err() {
                            state.left.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        let address = address.await.unwrap();
        let client = move || {
            reqwest::Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .tls_info(true)
                .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
                .resolve(host, address)
        };
        let profiles = json!({"v":1,"profiles":{FULL_URL:{
            "plugin":tee_miner_provider_openai::ADAPTER,
            "origins":{"api":"https://api.provider.test"}, "params":{"base_path":"/v1"},
            "max_concurrent":4096, "data_policy":"unspecified",
            "models":{"canonical":{"provider_model":"provider/model", "reported":["provider/model"]}}
        }}});
        let miner = Miner::new_for_test_with_budgets(
            &serde_json::to_vec(&profiles).unwrap(),
            vec!["seller".into()],
            plugins(),
            Arc::new(MockAttestor::default()),
            client,
            Some(budgets),
        )
        .unwrap();
        assert_eq!(miner.slot_limit, slots);
        let directory = socket_directory();
        let operator_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let operator_url = format!("http://{}", operator_listener.local_addr().unwrap());
        let router = miner.clone().operator_router();
        let mut tasks = vec![tokio::spawn(async move {
            axum::serve(operator_listener, router).await.unwrap();
        })];
        let socket = directory.path().join("seller.sock");
        let tool_listener = UnixListener::bind(&socket).unwrap();
        let router = miner.clone().tool_router("seller");
        tasks.push(tokio::spawn(async move {
            axum::serve(tool_listener, router).await.unwrap();
        }));
        let operator = reqwest::Client::builder().no_proxy().build().unwrap();
        let status: Value = operator
            .get(format!("{operator_url}/v1/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["slots"]["max"], slots);
        let owner = SigningKey::from_bytes(&[0x17; 32]);
        let response = operator
            .put(format!("{operator_url}/v1/operator"))
            .json(&owner_binding::signed_operator_request(&owner, &status))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let decode = |name: &str| decode32(status["key_manifest"][name].as_str().unwrap());
        let credential = json!({"base_url":FULL_URL, "api_key":"dummy-key"}).to_string();
        let secret = secret_request(
            &owner,
            decode("sign"),
            decode("kem"),
            "provider_credential",
            FULL_URL,
            1,
            credential.as_bytes(),
        );
        let response = operator
            .post(format!("{operator_url}/v1/secrets"))
            .json(&secret)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
        let seller = reqwest::Client::builder()
            .no_proxy()
            .unix_socket(socket.clone())
            .build()
            .unwrap();
        Self {
            _directory: directory,
            tasks,
            miner,
            seller,
            socket,
            provider,
            _threads: Some(threads),
        }
    }

    fn path(&self, n: usize) -> String {
        let context = hex::encode(Sha256::digest(n.to_be_bytes()));
        let stream = !self.provider.answer.starts_with(b"{");
        format!("/v1/infer?profile={FULL_URL}&model=canonical&context={context}&stream={stream}")
    }

    /// Sends request `n` with a body of its own, as the seller program does.
    fn send(&self, n: usize, length: usize) -> JoinHandle<reqwest::Response> {
        let request = self
            .seller
            .post(format!("http://localhost{}", self.path(n)))
            .header(header::CONTENT_TYPE, "application/json")
            .body(chat_body(length));
        tokio::spawn(async move { request.send().await.unwrap() })
    }

    /// Reads the whole answer; its length and whether its receipt is certified.
    async fn whole(&self, mut response: reqwest::Response) -> (usize, bool) {
        assert_eq!(response.status(), 200);
        let mut length = 0;
        while let Some(chunk) = response.chunk().await.unwrap() {
            length += chunk.len();
        }
        let id = request_id(&response);
        let url = format!("http://localhost/v1/receipts/{id}");
        let answer = self.seller.get(url).send().await.unwrap();
        let envelope: Value = answer.json().await.unwrap();
        let payload = BASE64
            .decode(envelope["payload"].as_str().unwrap())
            .unwrap();
        let receipt: Value = serde_json::from_slice(&payload).unwrap();
        (length, receipt["certified"] == true)
    }

    /// Sends request `n` for a long whole answer that stops at its half.
    async fn stopped(&self, n: usize) -> reqwest::Response {
        self.send(n, 4096).await.unwrap()
    }

    /// Waits until the answers have changed as `seen` says.
    async fn until(&self, what: &str, seen: impl Fn(&FullProvider, &Memory) -> bool) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while !seen(&self.provider, &self.miner.answers) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    }

    /// The seller program ends request `n` and reads what is left of `response`:
    /// it ends without an invoice, and its slot is free.
    async fn end(&self, n: usize, mut response: reqwest::Response) {
        let free = self.miner.slots.available_permits();
        let context = hex::encode(Sha256::digest(n.to_be_bytes()));
        let url = format!("http://localhost/v1/infer?context={context}");
        let ended = self.seller.delete(url).send().await.unwrap();
        assert_eq!(ended.status(), 200);
        let rest = async { while let Ok(Some(_)) = response.chunk().await {} };
        let rest = tokio::time::timeout(Duration::from_secs(60), rest).await;
        rest.expect("the request ends");
        let url = format!("http://localhost/v1/receipts/{}", request_id(&response));
        let envelope: Value = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let answer = self.seller.get(&url).send().await.unwrap();
                if answer.status() == 200 {
                    return answer.json().await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the receipt");
        let payload = BASE64
            .decode(envelope["payload"].as_str().unwrap())
            .unwrap();
        let receipt: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(receipt["certified"], false, "{receipt}");
        assert!(receipt["certificate"].is_object(), "{receipt}");
        self.until("the slot is free", |_, _| {
            self.miner.slots.available_permits() == free + 1
        })
        .await;
    }

    /// Waits until `count` requests have come to the provider.
    async fn came(&self, count: usize) {
        while self.provider.came.load(Ordering::SeqCst) < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn places(&self) -> usize {
        self.miner.parse.load.borrow().working
    }
}

/// A chat request of exactly `length` bytes, or a small one below 200, whose
/// two texts have escapes, so that parsing them also fills the scratch buffer.
fn chat_body(length: usize) -> Vec<u8> {
    let head = br#"{"messages":[{"role":"user","content":"\n"#;
    let next = br#""},{"role":"user","content":"\n"#;
    let tail = br#""}]}"#;
    let mut body = Vec::with_capacity(length.max(200));
    body.extend_from_slice(head);
    let half = length.max(100) / 2;
    body.resize(half.max(head.len()), b'x');
    body.extend_from_slice(next);
    body.resize(length.saturating_sub(tail.len()).max(body.len()), b'x');
    body.extend_from_slice(tail);
    body
}

async fn full_answer_of(response: reqwest::Response) -> usize {
    assert_eq!(response.status(), 200);
    let bytes = response.bytes().await.unwrap();
    assert!(bytes.ends_with(b"data: [DONE]\n\n"));
    bytes.len()
}

/// The highest resident memory of this process so far, in bytes.
fn highest_resident() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    crate::meminfo_kib(&status, "VmHWM") << 10
}

/// Sections 4, 10.6 and 18.8: every slot of a miner with `memory` bytes for
/// buffers gets a 4 MiB body at the same time, its answer fills the delivery
/// buffer while nobody reads it, and the seller program already holds the
/// next 4 MiB body of every slot. All are served, and the miner and the
/// seller program's bodies stay within the budget.
fn every_slot_serves_a_full_body(memory: usize) {
    use crate::inference::{DELIVERY_BUFFER, REQUEST_BODY};
    let _one = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    MEASURED.with(|m| m.set(true));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .on_thread_start(|| MEASURED.with(|m| m.set(true)))
        .build()
        .unwrap()
        .block_on(async {
            let answer = DELIVERY_BUFFER - (256 << 10);
            let stand = FullStand::start(memory, None, full_answer(answer)).await;
            let slots = stand.miner.slot_limit;
            let before = Heap::mark();
            let started = std::time::Instant::now();
            let sent: Vec<_> = (0..slots).map(|n| stand.send(n, REQUEST_BODY)).collect();
            let mut responses = Vec::new();
            for response in sent {
                responses.push(response.await.unwrap());
            }
            let served = started.elapsed();
            let bodies = PEAK.load(Ordering::SeqCst) - before;
            assert_eq!(stand.miner.slots.available_permits(), 0);
            // The seller program takes the next bodies while the answers come.
            let next: Vec<_> = (0..slots).map(|_| chat_body(REQUEST_BODY)).collect();
            // The core has read every answer once nothing of it is unsent.
            while stand.provider.answered.load(Ordering::SeqCst) < slots {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let peak = PEAK.load(Ordering::SeqCst) - before;
            drop(next);
            for response in responses {
                assert!(full_answer_of(response).await >= answer - 2048);
            }
            assert_eq!(stand.provider.came.load(Ordering::SeqCst), slots);
            assert!(stand.provider.longest.load(Ordering::SeqCst) >= REQUEST_BODY);
            assert_eq!(stand.places(), 0);
            println!(
                "{} MiB: {slots} slots; heap {} MiB with the bodies, {} MiB at most; process {} MiB; all heads in {served:?}",
                memory >> 20,
                bodies >> 20,
                peak >> 20,
                highest_resident() >> 20
            );
            assert!(peak <= memory as i64, "{peak} bytes held of {memory}");
        });
    MEASURED.with(|m| m.set(false));
}

/// Section 10.6: whole answers of 15 MiB to every slot at the same time are
/// all served and certified, and the miner stays within its budget.
#[test]
fn whole_answers_to_every_slot_stay_within_the_budget() {
    let memory = 700 << 20;
    let _one = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    MEASURED.with(|m| m.set(true));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .on_thread_start(|| MEASURED.with(|m| m.set(true)))
        .build()
        .unwrap()
        .block_on(async {
            let stand = FullStand::start(memory, None, whole_answer(15 << 20)).await;
            let slots = stand.miner.slot_limit;
            assert_eq!(slots, 45);
            let length = stand.provider.answer.len();
            let before = Heap::mark();
            let started = std::time::Instant::now();
            let answers = (0..slots).map(|n| {
                let sent = stand.send(n, 2048);
                let stand = &stand;
                async move { stand.whole(sent.await.unwrap()).await }
            });
            for answer in futures_util::future::join_all(answers).await {
                assert!(answer.1, "not certified");
            }
            let peak = PEAK.load(Ordering::SeqCst) - before;
            println!(
                "{slots} whole answers of {} MiB: heap {} MiB, process {} MiB at most, in {:?}",
                length >> 20,
                peak >> 20,
                highest_resident() >> 20,
                started.elapsed()
            );
            assert!(peak <= memory as i64, "{peak} bytes held of {memory}");
        });
    MEASURED.with(|m| m.set(false));
}

/// Section 10.6: a short whole answer needs no answer place; a long one waits
/// for memory without losing its answer, and one whose reader is slow or gone
/// keeps none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_long_whole_answer_waits_for_an_answer_place() {
    let stand = FullStand::start(700 << 20, None, whole_answer(3 << 20)).await;
    let length = stand.provider.answer.len();
    let answers = &stand.miner.answers;
    let busy = answers.reserve(answers.budget).await;
    let mut waiting = Vec::new();
    for n in 0..4 {
        waiting.push(stand.send(n, 2048).await.unwrap());
    }
    for n in 4..12 {
        let short = stand.send(n, 0).await.unwrap();
        assert_eq!(stand.whole(short).await, (whole_answer(0).len(), true));
    }
    // Step 14 stores the receipt before it releases the slot.
    stand
        .until("the finished requests hold no slot", |_, _| {
            stand.miner.slots.available_permits() == 45 - 4
        })
        .await;
    // A buyer that has left still gets its receipt, and holds up nobody.
    drop(waiting.pop());
    drop(busy);
    // Nobody reads yet: the bytes come back once the answers are parsed.
    tokio::time::timeout(Duration::from_secs(60), async {
        while stand.provider.answered.load(Ordering::SeqCst) < 12
            || answers.load.borrow().working + answers.load.borrow().buffers > 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all parser memory is free again");
    for response in waiting {
        assert_eq!(stand.whole(response).await, (length, true));
    }
}

/// Section 10.6: a provider that stops, or nearly stops, in the middle of a
/// long whole answer holds up no other answer, and its own is completed when
/// it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_provider_keeps_no_answer_place() {
    let stand = FullStand::start(700 << 20, None, whole_answer(3 << 20)).await;
    let length = stand.provider.answer.len();
    let answers = &stand.miner.answers;
    let mut stopped = Vec::new();
    for n in 0..3 {
        stopped.push(stand.send(n, 4096 << n).await.unwrap());
    }
    stand
        .until("the stopped providers have sent data", |_, answers| {
            answers.load.borrow().parked > 0
        })
        .await;
    let long = async {
        let response = stand.send(stopped.len(), 2048).await.unwrap();
        stand.whole(response).await
    };
    let long = tokio::time::timeout(Duration::from_secs(60), long).await;
    assert_eq!(long.expect("not held up"), (length, true));
    // Step 14 stores the receipt before it releases the slot.
    stand
        .until("the finished requests hold no slot", |_, _| {
            stand.miner.slots.available_permits() == 45 - stopped.len()
        })
        .await;
    stand.provider.resume.add_permits(stopped.len());
    for response in stopped {
        assert_eq!(stand.whole(response).await, (length, true));
    }
    assert_eq!(answers.load.borrow().buffers, 0);
}

/// Section 10.6, step 11: the seller program ends a request whose long answer
/// waits for memory; it waits no longer, and the provider's connection closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_a_request_that_waits_for_an_answer_place_frees_it() {
    let stand = FullStand::start(700 << 20, None, whole_answer(15 << 20)).await;
    let answers = &stand.miner.answers;
    let busy = answers.reserve(answers.budget).await;
    let waiting = stand.send(0, 2048).await.unwrap();
    stand
        .until("it waits", |_, answers| answers.load.borrow().waiting == 1)
        .await;
    stand.end(0, waiting).await;
    assert_eq!(answers.load.borrow().waiting, 0);
    stand
        .until("the provider is left", |provider, _| {
            provider.left.load(Ordering::SeqCst) == 1
        })
        .await;
    drop(busy);
}

/// The same for a request that holds memory while its provider is silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_a_request_that_holds_an_answer_place_frees_it() {
    let stand = FullStand::start(700 << 20, None, whole_answer(3 << 20)).await;
    let holding = stand.stopped(0).await;
    stand
        .until("it holds memory", |_, answers| {
            answers.load.borrow().buffers > 0
        })
        .await;
    stand.end(0, holding).await;
    stand
        .until("the place is free", |provider, answers| {
            answers.load.borrow().buffers + answers.load.borrow().working == 0
                && provider.left.load(Ordering::SeqCst) == 1
        })
        .await;
}

/// The same for a request that gave its place up and whose bytes count in the
/// room for partial answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_a_request_whose_bytes_are_in_the_room_frees_them() {
    let stand = FullStand::start(700 << 20, None, whole_answer(3 << 20)).await;
    let mut stopped = Vec::new();
    for n in 0..3 {
        stopped.push(stand.stopped(n).await);
    }
    // At least one reader has given back its unused growth allowance.
    stand
        .until("at least one partial buffer is parked", |_, answers| {
            let load = answers.load.borrow();
            load.parked > 0 && load.waiting == 0
        })
        .await;
    for (n, response) in stopped.into_iter().enumerate() {
        stand.end(n, response).await;
    }
    stand
        .until("the room and the buffers are free", |provider, answers| {
            answers.load.borrow().parked == 0
                && answers.load.borrow().buffers + answers.load.borrow().working == 0
                && provider.left.load(Ordering::SeqCst) == 3
        })
        .await;
}

/// The same for a request whose provider has finished and whose parser has not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_a_request_in_its_parser_frees_its_answer_place() {
    let stand = FullStand::start(700 << 20, None, whole_answer(3 << 20)).await;
    stand.provider.stays.store(true, Ordering::SeqCst);
    let parsing = stand.send(0, 2048).await.unwrap();
    stand
        .until("the parser has the answer", |provider, answers| {
            provider.answered.load(Ordering::SeqCst) == 1 && answers.load.borrow().working > 0
        })
        .await;
    stand.end(0, parsing).await;
    stand
        .until("the place is free", |_, answers| {
            answers.load.borrow().buffers + answers.load.borrow().working == 0
        })
        .await;
}

/// Section 10.6: when more providers stop than their partial answers have
/// room, the miner stays within its budget, short answers pass, and a waiting
/// long answer goes on as soon as the request of one stopped provider ends.
#[test]
fn more_stopped_answers_than_fit_stay_within_the_budget() {
    let memory = 677 << 20;
    let _one = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    MEASURED.with(|m| m.set(true));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .on_thread_start(|| MEASURED.with(|m| m.set(true)))
        .build()
        .unwrap()
        .block_on(async {
            let stand = FullStand::start(memory, None, whole_answer(3 << 20)).await;
            let half = stand.provider.answer.len() / 2;
            let answers = &stand.miner.answers;
            let before = Heap::mark();
            // Leave just the growth buffer beside the other live work.
            // Releasing the silent connection must suffice for progress.
            let mut stopped = Vec::new();
            let mut response = stand.send(0, 4096).await.unwrap();
            let mut read = 8;
            while read < half {
                let chunk = tokio::time::timeout(Duration::from_secs(60), response.chunk());
                read += chunk.await.expect("read on").unwrap().unwrap().len();
            }
            stopped.push(response);
            stand
                .until("partial bytes accounted", |_, answers| {
                    answers.load.borrow().parked > 0
                })
                .await;
            // Other work leaves exactly the space for the long parser.
            // Its smaller vector fits beside the stopped prefix.
            let work = answer_bytes(stand.provider.answer.len());
            let busy = answers.reserve(answers.budget - work).await;
            let long = stand.send(1, 2048).await.unwrap();
            stand
                .until("the long answer waits", |_, answers| {
                    answers.load.borrow().waiting > 0
                })
                .await;
            let shorts = |from: usize| {
                let stand = &stand;
                async move {
                    for n in from..from + 8 {
                        let short = stand.send(n, 0).await.unwrap();
                        assert_eq!(stand.whole(short).await, (whole_answer(0).len(), true));
                    }
                }
            };
            shorts(2).await;
            assert_eq!(answers.load.borrow().waiting, 1);
            assert!(answers.load.borrow().parked >= 2 * half);
            stand.provider.broken.add_permits(1);
            let long = tokio::time::timeout(Duration::from_secs(60), stand.whole(long)).await;
            assert_eq!(long.expect("goes on"), (stand.provider.answer.len(), true));
            drop(busy);
            for n in 10..stand.miner.slot_limit - 8 {
                stopped.push(stand.send(n, 4096).await.unwrap());
            }
            stand
                .until("all silent providers connected", |p, _| {
                    p.came.load(Ordering::SeqCst) >= stand.miner.slot_limit - 8
                })
                .await;
            shorts(stand.miner.slot_limit - 8).await;
            assert!(answers.load.borrow().buffers <= answers.room);
            let peak = PEAK.load(Ordering::SeqCst) - before;
            assert!(peak <= memory as i64, "{peak} bytes held of {memory}");
        });
    MEASURED.with(|m| m.set(false));
}

#[test]
fn every_slot_of_one_gigabyte_serves_a_full_body() {
    every_slot_serves_a_full_body(1 << 30);
}

/// The same with the memory of larger guests; run alone, because it holds up
/// to 4 GiB.
#[test]
#[ignore = "holds the memory of a whole guest"]
fn every_slot_of_two_gigabytes_serves_a_full_body() {
    every_slot_serves_a_full_body(2 << 30);
}

#[test]
#[ignore = "holds the memory of a whole guest"]
fn every_slot_of_four_gigabytes_serves_a_full_body() {
    every_slot_serves_a_full_body(4 << 30);
}

/// Section 10.6: the slots follow from the buffer budget; each has room for
/// a whole request beside the shared scratch, a miner with a plugin that may
/// call the provider in `prepare` keeps the whole reservation for each slot,
/// and the same guest gives the same number after every start.
#[test]
fn slots_follow_from_the_buffer_budget_and_the_plugins() {
    use crate::inference::{DELIVERY_BUFFER, HELD_REQUEST, REQUEST_BODY, REQUEST_WORK};
    let offline = ["openai-chat-completions", "tinfoil-router"];
    let slots = |mebibytes: usize, plugins: &[&'static str]| {
        let budgets = Budgets {
            capacity: 4096,
            buffer_bytes: mebibytes << 20,
            connections: 4096,
            ..local_budgets()
        };
        (budgets.slots(plugins.iter().copied()), budgets)
    };
    for mebibytes in [0, 27, 28, 56, 84, 100, 512, 700, 1024, 2048, 4096, 16384] {
        let (shared, budgets) = slots(mebibytes, &offline);
        let whole = budgets.concurrency();
        assert!(shared >= whole);
        if shared > whole {
            let held = shared * (REQUEST_BODY + HELD_REQUEST + DELIVERY_BUFFER) + REQUEST_WORK;
            assert!(held <= budgets.buffer_bytes, "{mebibytes} MiB: {held}");
        }
        assert_eq!(
            slots(mebibytes, &["openai-chat-completions", "dummy"]).0,
            whole
        );
    }
    assert_eq!(slots(700, &offline).0, 45);
    assert_eq!(slots(1024, &offline).0, 67);
    assert_eq!(slots(2048, &offline).0, 136);
    assert_eq!(slots(4096, &offline).0, 276);
}

/// Section 10.6: requests of every size share the slots; a stalled or
/// cancelled body, a body beyond its announced length and a provider that has
/// not answered yet hold no parse reservation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_parsing_holds_a_parse_place() {
    use crate::inference::REQUEST_BODY;
    let memory = 700 << 20;
    let stand = FullStand::start(memory, Some(40), full_answer(2048)).await;
    assert_eq!(stand.miner.slot_limit, 45);
    let head = |announced: usize| {
        format!(
            "POST {} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {announced}\r\n\r\n",
            stand.path(999)
        )
    };
    let body = chat_body(1 << 20);
    // The incomplete bodies keep their input but need no scratch yet.
    let mut stalled = Vec::new();
    for _ in 0..4 {
        let mut connection = tokio::net::UnixStream::connect(&stand.socket)
            .await
            .unwrap();
        connection
            .write_all(head(body.len()).as_bytes())
            .await
            .unwrap();
        connection.write_all(&body[..body.len() / 2]).await.unwrap();
        stalled.push(connection);
    }
    // Beyond the 25 slots of whole reservations: small, middle and full ones.
    let sent: Vec<_> = (0..39)
        .map(|n| match n % 13 {
            0 => stand.send(n, REQUEST_BODY),
            1 => stand.send(n, 300 << 10),
            _ => stand.send(n, 0),
        })
        .collect();
    stand.came(39).await;
    // 39 requests run at the provider and 4 bodies stall.
    assert_eq!(stand.places(), 0);
    assert_eq!(stand.miner.slots.available_permits(), 45 - 39);
    drop(stalled);
    // The bytes beyond the announced length belong to no body.
    let mut longer = tokio::net::UnixStream::connect(&stand.socket)
        .await
        .unwrap();
    longer
        .write_all(head(body.len() - 1).as_bytes())
        .await
        .unwrap();
    longer.write_all(&body).await.unwrap();
    let mut status = [0; 12];
    longer.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"HTTP/1.1 400");
    assert_eq!(stand.places(), 0);
    assert_eq!(stand.miner.slots.available_permits(), 45 - 39);
    let last = stand.send(39, 0);
    for response in sent.into_iter().chain([last]) {
        full_answer_of(response.await.unwrap()).await;
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        while stand.miner.slots.available_permits() < 45 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("every slot is free again");
    assert_eq!(stand.places(), 0);
}

/// A plugin that may call the provider in `prepare` holds no parse reservation
/// while it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_call_in_prepare_holds_no_parse_place() {
    let harness = Harness::with_capacity(4, Some(4), false, false).await;
    harness.activate().await;
    harness.wait_busy(DUMMY, 0).await;
    let tool = harness.tools[0].clone();
    let sent = tokio::spawn(async move {
        tool.post(format!(
            "http://localhost/v1/infer?profile={DUMMY}&model=canonical&context={}&stream=true",
            hex::encode([0x77; 32])
        ))
        .json(&json!({"scenario":"hold_prepare"}))
        .send()
        .await
        .unwrap()
    });
    harness.provider.preparing.notified().await;
    assert_eq!(harness.miner.parse.load.borrow().working, 0);
    harness.provider.prepare_release.add_permits(1);
    harness.provider.release.add_permits(1);
    let response = sent.await.unwrap();
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
}

/// serde_json would parse the text in this object's member as JSON of its
/// own, beyond the counted cost of the body: such a body is malformed.
#[test]
fn a_body_with_hidden_json_is_malformed() {
    use crate::inference::ParseCost;
    let hidden = r#"{"messages":[{"$serde_json::private::RawValue":"[0,0,0]"}]}"#;
    assert!(ParseCost::of(hidden.as_bytes()).is_err());
    let text = r#"{"messages":["$serde_json::private::RawValue"],"a":1}"#;
    assert!(ParseCost::of(text.as_bytes()).is_ok());
}

/// What one 4 MiB body really holds while it is parsed and serialized, beside
/// the five bodies of the core's reservation.
#[test]
fn a_full_body_parses_within_the_reservation() {
    use crate::inference::{ParseCost, CORE_REQUEST, HELD_REQUEST, REQUEST_BODY};
    let plain = body_of(&format!(r#""{}""#, "x".repeat(4_000_000)), 4_100_000);
    let escaped = body_of(&format!(r#""\n{}""#, "x".repeat(4_000_000)), 4_100_000);
    let _one = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    MEASURED.with(|m| m.set(true));
    for (kind, bytes) in [
        ("plain text", plain),
        ("one escaped text", escaped),
        ("two escaped texts", chat_body(REQUEST_BODY)),
    ] {
        let length = bytes.len();
        let before = Heap::mark();
        let read = bytes.clone();
        let started = std::time::Instant::now();
        let cost = ParseCost::of(&read).unwrap();
        let body: Value = serde_json::from_slice(&read).unwrap();
        let parsed = PEAK.load(Ordering::SeqCst) - before;
        drop(read);
        let mut request = serde_json::to_vec(&body).unwrap();
        drop(body);
        request.shrink_to_fit();
        let peak = PEAK.load(Ordering::SeqCst) - before;
        let left = Heap::mark() - before;
        println!(
            "{kind}: {length} bytes; {parsed} held in the parse, {peak} at most, {left} after; {:?}",
            started.elapsed()
        );
        assert!(cost.need(length, ParseCost::default()) <= CORE_REQUEST);
        assert!(peak <= CORE_REQUEST as i64);
        assert!(left <= HELD_REQUEST as i64);
    }
    MEASURED.with(|m| m.set(false));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_large_preparations_fit_together() {
    let stand = FullStand::start(700 << 20, None, full_answer(2048)).await;
    stand.provider.stays.store(true, Ordering::SeqCst);
    let requests: Vec<_> = (0..3).map(|n| stand.send(n, 4 << 20)).collect();
    stand
        .until("three parsed bodies held in prepare", |provider, _| {
            provider.preparing.load(Ordering::SeqCst) == requests.len()
        })
        .await;
    for request in requests {
        request.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_large_answers_fit_together() {
    let stand = FullStand::start(1024 << 20, None, whole_answer(15 << 20)).await;
    stand.provider.stays.store(true, Ordering::SeqCst);
    let mut readers = Vec::new();
    for n in 0..3 {
        readers.push(stand.send(n, 2048));
    }
    stand
        .until("three parsers hold their answers", |provider, answers| {
            provider.parsing.load(Ordering::SeqCst) == readers.len()
                && answers.load.borrow().working
                    == readers.len() * answer_bytes(provider.answer.len())
        })
        .await;
    for (n, response) in readers.into_iter().enumerate() {
        stand.end(n, response.await.unwrap()).await;
    }
}
