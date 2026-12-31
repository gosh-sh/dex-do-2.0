//! P3, T §10.12: a restart with a stored certificate that cannot be read.
use super::*;

/// M15, M P3: a stored certificate that cannot be read again ends the start: no program runs that
/// could admit a request with a guessed number or money, and the stored state is not overwritten.
#[tokio::test(flavor = "multi_thread")]
async fn p3_a_stored_certificate_that_cannot_be_read_ends_the_start() {
    let time = now_ms() / 1000 - 3;
    let node = || {
        let node = Arc::new(Node::default());
        let events = vec![market_event(time)];
        node.batches.lock().unwrap().push_back(events);
        node
    };
    let h = harness(Miner::default());
    drop(start(&h, node()).await.unwrap());
    let mut good = h.miner.states.lock().unwrap()[0].clone();
    h.task.abort();
    let kept = |n: u64| {
        json!({"stream":hex::encode(STREAM),"n":n,"method":"invoice",
            "cert":certificate(STREAM, n, 1),"cost":"1","sequence":n,"completed_ms":0,"due":false,"settled":false})
    };
    good["unsent"] = json!([kept(1), kept(2)]);
    let broken = |field: &str, value: Value| {
        let mut state = good.clone();
        state["unsent"][1][field] = value;
        state
    };
    for (state, starts) in [
        (good.clone(), true),
        (broken("cert", Value::Null), false),
        (broken("n", json!("two")), false),
        (broken("settled", json!("no")), false),
        (broken("cost", Value::Null), false),
        (broken("stream", json!("00")), false),
    ] {
        let h = harness(Miner {
            state: Mutex::new(Some(state.clone())),
            ..Miner::default()
        });
        let started = start(&h, node()).await;
        assert_eq!(started.is_ok(), starts, "{state}");
        if let Err(error) = started {
            assert_eq!(error, "malformed seller state");
            assert_eq!(*h.miner.state.lock().unwrap(), Some(state));
            assert!(h.miner.states.lock().unwrap().is_empty());
        }
        h.task.abort();
    }
}
