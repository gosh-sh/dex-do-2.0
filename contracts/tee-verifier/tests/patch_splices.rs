#![cfg(feature = "snp")]
//! V7 cleanup and challenge insertion preserve a large live state with legal SDK patches.
mod support;
use avm_contract_sdk::{AccountAddress, EventValue};
use serde_json::json;
use support::*;

fn issue(f: &mut Fixture, caller: AccountAddress, counter: u64, lifetime: u64) -> [u8; 32] {
    let output = f.call(caller, "tee.challenge", &json!({}));
    let nonce = challenge_nonce(caller, counter);
    event(
        &output,
        "tee.challenge",
        vec![
            ("caller", EventValue::Data(address_bytes(caller))),
            ("nonce", EventValue::Data(nonce.to_vec())),
            ("expires_at", EventValue::U64(f.now as u64 + lifetime)),
        ],
    );
    nonce
}

#[test]
fn v7_pruning_and_inserting_challenges_preserves_live_records_above_patch_budget() {
    let mut f = Fixture::patched();
    assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":1,"registration_s":86400})
        )
        .status_code,
        0
    );
    let expired = AccountAddress {
        dapp_id: DAPP,
        account_id: [1; 32],
    };
    let expired_nonce = issue(&mut f, expired, 0, 1);
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":3600,"registration_s":86400})
        )
        .status_code,
        0
    );

    // The surviving records exceed the AVM's 262,144-byte patch budget.
    let count = 262_144 / CHALLENGE_BYTES + 1;
    let callers: Vec<_> = (0..count as u64)
        .map(|index| {
            let mut caller = AccountAddress {
                dapp_id: DAPP,
                account_id: [0x80; 32],
            };
            caller.account_id[24..].copy_from_slice(&index.to_be_bytes());
            caller
        })
        .collect();
    let nonces = append_challenge_fixture(&mut f, &callers);
    let mut live: Vec<_> = callers.into_iter().zip(nonces).collect();
    assert!(f.state.len() > 262_144);
    assert!(f.state.len() <= 1_048_576);

    f.now += 2;
    let cleanup = f.call(
        OWNER,
        "tee.set_times",
        &json!({"challenge_s":3600,"registration_s":86400}),
    );
    assert_eq!(cleanup.status_code, 0);
    assert!(
        f.state.len() > 262_144,
        "surviving live state exceeds the patch byte budget"
    );
    refused(
        &f.call(
            expired,
            "tee.verify",
            &snp_verify(expired_nonce, synthetic::ReportCase::Good),
        ),
        1101,
    );

    // Add a distinct caller and renew an existing caller while the live state is large.
    let inserted = AccountAddress {
        dapp_id: DAPP,
        account_id: [0x40; 32],
    };
    let inserted_nonce = issue(&mut f, inserted, live.len() as u64 + 1, 3600);
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":7200,"registration_s":86400})
        )
        .status_code,
        0
    );
    live[0].1 = issue(&mut f, live[0].0, live.len() as u64 + 2, 7200);

    for index in [0, live.len() / 2, live.len() - 1] {
        let (caller, nonce) = live[index];
        let verified = f.call(
            caller,
            "tee.verify",
            &snp_verify(nonce, synthetic::ReportCase::Good),
        );
        result(&verified, caller, 0);
        assert_eq!(
            routed(&verified, "tee.verified", WALLET)["submitter"],
            address(caller)
        );
    }
    let verified = f.call(
        inserted,
        "tee.verify",
        &snp_verify(inserted_nonce, synthetic::ReportCase::Good),
    );
    result(&verified, inserted, 0);
}
