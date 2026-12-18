use super::wallet_nonce;

#[test]
fn wallet_nonce_fast_withdrawal_allows_corrected_clock_and_same_ms_calls() {
    // A strict standard wallet accepts only a nonce above its last accepted one.
    let mut accepted = 0;
    let mut send = |method: &str, guest_ms: u64| {
        let nonce = wallet_nonce(accepted, guest_ms).expect("nonce is available");
        assert!(nonce > accepted, "wallet rejected {method} as a replay");
        accepted = nonce;
        nonce
    };

    assert_eq!(send("sell", 1_000_000), 1_000_000);
    // P13 permits withdrawing offers while a fast guest clock stops trading.
    assert_eq!(send("withdraw", 1_060_000), 1_060_000);
    // Correcting the guest clock must immediately allow further wallet calls.
    assert_eq!(send("challenge", 1_000_000), 1_060_001);
    assert_eq!(send("verify", 1_000_000), 1_060_002);
    assert_eq!(send("sell", 1_000_000), 1_060_003);
    // Once guest time overtakes the sequence, it again supplies the nonce.
    assert_eq!(send("invoice", 1_070_000), 1_070_000);
}

#[test]
fn wallet_nonce_at_exhaustion_fails_closed() {
    assert_eq!(wallet_nonce(u64::MAX - 1, 0).unwrap(), u64::MAX);
    for guest_ms in [0, 1, u64::MAX] {
        let error = wallet_nonce(u64::MAX, guest_ms).expect_err("nonce space is exhausted");
        assert_eq!(error.status, 503);
        assert_eq!(error.code, "not_ready");
    }
}

#[test]
fn wallet_nonce_first_call_at_epoch_is_positive() {
    assert_eq!(wallet_nonce(0, 0).unwrap(), 1);
}
