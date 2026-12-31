//! When the module's work on an order ends (overview section 6.3; technical sections 22, 22.6).
use super::*;

/// The console calls so far and the challenges that no miner has got yet.
fn asked(m: &Deployment, s: &Mutex<State>) -> (Vec<String>, usize) {
    let challenges = m.controls.as_ref().unwrap().nonces.lock().unwrap().len();
    (s.lock().unwrap().calls.clone(), challenges)
}

/// The running worker of a module whose delivery of order 1 is on the chain.
async fn delivered() -> (
    Arc<Deployment>,
    Arc<Mutex<State>>,
    Arc<Chain>,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let s = state(vec![Attempt::Success]);
    let m = module(s.clone());
    let c = Arc::new(Chain::new(vec![order(1)]));
    prime_live(&m, &c).await;
    let worker = tokio::spawn(m.clone().run_orders(c.clone(), chain_inputs()));
    c.answer_sent.notified().await;
    assert!(matches!(c.decoded()[0].body, AnswerBody::Success { .. }));
    c.acknowledge();
    c.event.notify_one();
    settle().await;
    (m, s, c, worker)
}

/// Thirty days with a chain event on each.
async fn a_month(c: &Chain) {
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
        c.event.notify_one();
        settle().await;
    }
}

/// "The module does not follow a machine after it delivered it: its work ends at the start of the
/// machine, and the rest is the machine owner's" (overview section 6.3).
#[tokio::test(start_paused = true)]
async fn nobody_is_asked_about_a_delivered_machine() {
    let (m, s, c, worker) = delivered().await;
    let before = asked(&m, &s);
    assert!(before.0.contains(&"deploy".to_owned()));
    a_month(&c).await;
    assert_eq!(asked(&m, &s), before);
    assert_eq!(c.sent.lock().unwrap().len(), 1);
    assert!(!worker.is_finished());
    worker.abort();
}

/// "Nothing is sent on chain for a failure, and the module does not repeat a recheck"
/// (technical section 22, `POST /v1/recheck`).
#[tokio::test(start_paused = true)]
async fn a_failed_recheck_is_made_once() {
    let (m, s, c, worker) = delivered().await;
    s.lock().unwrap().target_case = Some(ReportCase::WrongNonce);
    let body = serde_json::to_vec(&json!({"provider":"dummy","machine_id":"123"})).unwrap();
    let nonce = m.request_nonce().value;
    let signature = request_signature(&owner(), "POST", "/v1/recheck", &body, &nonce);
    let request = axum::http::Request::post("/v1/recheck")
        .header("request-nonce", hex::encode(nonce))
        .header("request-sig", signature)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    let before = asked(&m, &s);
    let refused = crate::recheck(axum::extract::State(m.clone()), request).await;
    assert!(refused.is_err_and(|error| error.code == "provider_error"));
    let after = asked(&m, &s);
    assert_eq!(after.0[before.0.len()..], ["inspect:123"]);
    assert_eq!(after.1, before.1 - 1);
    a_month(&c).await;
    assert_eq!(asked(&m, &s), after);
    assert_eq!(c.sent.lock().unwrap().len(), 1);
    worker.abort();
}

/// "A deployment runs to completion once it starts: the order, the readiness wait, the checks of
/// section 22.1 and DeployCert signing, or the shutdown of section 22.2 after a mismatch"
/// (technical section 22): neither the end of the module's registration nor that of the order
/// during it stops it.
#[tokio::test(start_paused = true)]
async fn a_started_deployment_runs_to_its_end_whatever_the_chain_says_meanwhile() {
    for (registration_ends, mismatch) in
        [(true, false), (true, true), (false, false), (false, true)]
    {
        let c = Arc::new(Chain::new(vec![order(1)]));
        let (_m, s, worker) = attempting(&c, vec![Attempt::Success]).await;
        {
            let mut view = c.snapshot.lock().unwrap();
            if registration_ends {
                view.registration_active = false;
            } else {
                view.orders.clear();
            }
            view.event_count += 1;
        }
        if mismatch {
            s.lock().unwrap().target_case = Some(ReportCase::OtherMeasurement);
        }
        c.event.notify_one();
        settle().await;
        assert!(c.sent.lock().unwrap().is_empty());
        c.answer_sent.notified().await;
        let calls = s.lock().unwrap().calls.clone();
        assert_eq!(calls.iter().filter(|call| *call == "deploy").count(), 1);
        assert_eq!(
            calls.contains(&"stop:123".to_owned()),
            mismatch,
            "{calls:?}"
        );
        let answer = c.decoded().remove(0);
        assert_eq!((answer.order, answer.attempt), (1, 1));
        match answer.body {
            AnswerBody::Success { machine_id, .. } => {
                assert!(!mismatch);
                assert_eq!(machine_id, "123");
            }
            AnswerBody::Failure { code, step, .. } => {
                assert!(mismatch);
                assert_eq!(
                    (code.as_str(), step),
                    ("measurement_mismatch", Step::Certify)
                );
            }
        }
        worker.abort();
    }
}

/// "The recoverable step is `upload` with `machine_id` for a machine and no image of this
/// attempt, or `start` with both IDs for a machine and an image" (technical section 22.6).
#[tokio::test(start_paused = true)]
async fn a_restart_names_the_machine_and_the_image_that_the_console_lists() {
    for (image, step_reached) in [("", Step::Upload), ("455", Step::Start)] {
        let s = state(vec![]);
        s.lock().unwrap().machines = vec!["123".into()];
        s.lock().unwrap().images = (!image.is_empty())
            .then(|| image.to_owned())
            .into_iter()
            .collect();
        let c = Chain::recovery(vec![order(1)]);
        step(&module(s), &c).await;
        assert_eq!(
            c.decoded()[0].body,
            AnswerBody::Failure {
                code: "restarted".into(),
                step: step_reached,
                machine_id: "123".into(),
                image_id: image.into(),
            }
        );
    }
}
