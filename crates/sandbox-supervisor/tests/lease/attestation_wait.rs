//! The wait for the attestation source has no time of its own: T §17 names none.
use super::*;

/// Answers its calls after these times, in this order.
struct SlowAttestor(Mutex<Vec<Duration>>);

#[async_trait]
impl Attestor for SlowAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        let wait = self.0.lock().unwrap().remove(0);
        tokio::time::sleep(wait).await;
        Ok(report_data.to_vec())
    }
}

/// A request waits for the answer of the source, however late it comes, and is served.
#[tokio::test(start_paused = true)]
async fn a_late_answer_of_the_attestation_source_serves_the_request() {
    let second = Duration::from_secs(1);
    let lease = Lease::new(
        boot(),
        profile(),
        artifacts(),
        collateral(),
        Arc::new(SlowAttestor(Mutex::new(vec![
            29 * second,
            3_600 * second,
            second,
        ]))),
        Arc::new(TestChain::default()),
        Arc::new(TestWorkload::default()),
    )
    .unwrap();
    let router = lease.router();
    for waited in [29, 3_600, 1] {
        let started = tokio::time::Instant::now();
        let request = boot_request([0x22; 32]);
        let (status, _) = post(&router, 1, "/v1/sandbox/attest", request).await;
        assert_eq!((status, started.elapsed()), (200, waited * second));
    }
}
