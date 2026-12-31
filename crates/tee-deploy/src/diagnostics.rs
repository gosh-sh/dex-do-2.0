//! Bounded, best-effort public certification receipts for the manual test stand.
//! Never compiled into an ordinary module; never carries console credentials.
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use tokio::sync::{mpsc, oneshot};

const MAX_RECORD: usize = 4 << 20;
const QUEUE_CAPACITY: usize = 8;

#[derive(Default)]
struct Counters {
    transient_events: AtomicU64,
    unavailable_events: AtomicU64,
    status_events: AtomicU64,
    last_status: AtomicU64,
    dropped_records: AtomicU64,
    sink_failures: AtomicU64,
}

#[derive(Clone)]
pub(crate) struct Diagnostics {
    queue: mpsc::Sender<Message>,
    counters: Arc<Counters>,
}
enum Message {
    Record(Vec<u8>),
    Flush(oneshot::Sender<()>),
}

async fn send(client: &reqwest::Client, endpoint: &str, body: Vec<u8>, counters: &Counters) {
    let response = client
        .post(format!("{endpoint}/certify-diagnostics"))
        .header("content-type", "application/json")
        .body(body)
        .timeout(std::time::Duration::from_secs(2))
        .send()
        .await;
    if !response.is_ok_and(|response| response.status().is_success()) {
        counters.sink_failures.fetch_add(1, Ordering::Relaxed);
    }
}

impl Diagnostics {
    pub(crate) fn manual(
        client: reqwest::Client,
        endpoint: String,
        purchase_new_server: bool,
    ) -> Option<Self> {
        if !purchase_new_server {
            return None;
        }
        let (queue, mut receive) = mpsc::channel(QUEUE_CAPACITY);
        let counters = Arc::new(Counters::default());
        let worker_counters = counters.clone();
        tokio::spawn(async move {
            while let Some(message) = receive.recv().await {
                match message {
                    Message::Record(body) => send(&client, &endpoint, body, &worker_counters).await,
                    Message::Flush(done) => {
                        // Read after preceding RPCs so their failed deliveries are counted.
                        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
                        let summary = json!({"v":1,"stage":"diagnostic_summary","nonce":"00".repeat(32),
                            "transient_events":load(&worker_counters.transient_events),
                            "transport_unavailable_events":load(&worker_counters.unavailable_events),
                            "transport_status_events":load(&worker_counters.status_events),
                            "last_transport_status":load(&worker_counters.last_status),
                            "dropped_records":load(&worker_counters.dropped_records),
                            "sink_failures":load(&worker_counters.sink_failures),
                            "record_cap_bytes":MAX_RECORD,"queue_capacity":QUEUE_CAPACITY});
                        if let Ok(body) = serde_json::to_vec(&summary) {
                            send(&client, &endpoint, body, &worker_counters).await;
                        }
                        let _ = done.send(());
                    }
                }
            }
        });
        Some(Self { queue, counters })
    }
    /// `fields` is made only for a record that has its place in the queue.
    pub(crate) fn record(
        &self,
        stage: &'static str,
        nonce: [u8; 32],
        fields: impl FnOnce() -> Value,
    ) {
        // Readiness failures may fill the entire ten-minute polling window. Keep
        // their counts without spending the queue capacity needed by replay inputs.
        if matches!(stage, "transport_unavailable" | "transport_status") {
            self.counters
                .transient_events
                .fetch_add(1, Ordering::Relaxed);
            if stage == "transport_unavailable" {
                self.counters
                    .unavailable_events
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.counters.status_events.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .last_status
                    .store(fields()["status"].as_u64().unwrap_or(0), Ordering::Relaxed);
            }
            return;
        }
        let queued = self.queue.try_reserve().ok().and_then(|place| {
            let mut fields = fields();
            fields["v"] = json!(1);
            fields["stage"] = json!(stage);
            fields["nonce"] = json!(hex::encode(nonce));
            let body = serde_json::to_vec(&fields).ok()?;
            (body.len() < MAX_RECORD).then(|| place.send(Message::Record(body)))
        });
        if queued.is_none() {
            self.counters
                .dropped_records
                .fetch_add(1, Ordering::Relaxed);
        }
    }
    // Called only after the certification result is fixed. Sink availability cannot
    // change a verifier result, readiness deadline or cleanup authorization.
    pub(crate) async fn flush(&self) {
        let (send, receive) = oneshot::channel();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let _ = self.queue.send(Message::Flush(send)).await;
            let _ = receive.await;
        })
        .await;
    }
}
