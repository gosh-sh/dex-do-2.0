//! Security Protocol S5: a live opening is judged with current collateral, however long the lease.

use super::*;

/// The end of the list in `collateral()`, 2027-01-09T01:00:00Z.
const LIST_END: u64 = 1_799_456_400;

/// The live opening's collateral, or the refusal.
async fn live(s: &Setup, connection: u64) -> Result<Vec<Vec<u8>>, String> {
    let request = session_request([0x31; 32], &LEASE, "live");
    let (status, body) = post(&s.router, connection, "/v1/sandbox/attest", request).await;
    if status != 200 {
        return Err(code(&body));
    }
    let answer: Value = serde_json::from_slice(&body).unwrap();
    let inputs = answer["collateral"].as_array().unwrap();
    Ok(inputs.iter().map(|c| unhex(c.as_str().unwrap())).collect())
}

/// The daughter's list ends within the lease: until then every opening carries it, from then on the
/// platform's current one, which is asked for once; while that cannot be read there is no opening.
#[tokio::test]
async fn a_lease_longer_than_its_revocation_list_takes_the_current_one() {
    let s = setup();
    let assigned = assign(&s).await;
    let current = snp_input(include_bytes!(
        "../../../../tests/tee-verifier/fixtures/synthetic-kds-crl/crl-current.der"
    ));
    let answers = Arc::new(Mutex::new(vec![Ok(current.clone()), Err("down".into())]));
    let source = answers.clone();
    s.lease.set_collateral_source(Box::new(move || {
        let answer = source.lock().unwrap().pop().expect("asked again");
        Box::pin(async {
            tokio::task::yield_now().await;
            answer
        })
    }));
    deliver(&s, &assigned, 4_000_000_000).await;
    s.lease.observe(LIST_END - 3_600, 4_000_000_000);
    assert_eq!(live(&s, 5).await, Ok(collateral()));
    s.lease.observe(LIST_END, 4_000_000_000);
    assert_eq!(live(&s, 5).await, Err("not_ready".into()));
    let both = tokio::join!(live(&s, 5), live(&s, 6));
    assert_eq!(both, (Ok(current.clone()), Ok(current)));
    assert!(answers.lock().unwrap().is_empty());
}
