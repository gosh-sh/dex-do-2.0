//! G6: the FUEL reserves of the messages that the verifier and order contracts send a wallet,
//! `tee.verified` (#7, `VERIFIED_RESERVE`), `deploy.order.success` and `deploy.order.failure` (#33,
//! `DEPLOY_ORDER_RESERVE`) and `receive` (#19, `RECEIVE_RESERVE`). The test writes `reserves.jsonl` to
//! `CARGO_TARGET_TMPDIR`: each call at the wallet's largest state and the largest body, with the
//! output that the wallet's WASM must give. `.github/outbound-reserves.py` replays it.
//! In this contract's directory, with the AVM SDK in `$SDK`:
//!
//! cargo test --locked --test reserves
//! $SDK/bin/avm-contract-build build --for-testing --manifest-path $PWD/Cargo.toml
//! python3 ../../.github/outbound-reserves.py $SDK/bin/avm-local-stand \
//!   $SDK/profiles/wasmtime-release-profile.v1 target/avm/contract.wasm Cargo.toml 1000000 OUTPUT \
//!   receive,tee.verified,deploy.order.success,deploy.order.failure target/tmp/reserves.jsonl
use avm_contract_sdk::Caller;
use common::avm;
use common::testing::{a, call, shared, vector, Call};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use tee_market_api::{
    evidence, k1, method, platform, Address, DeployCertFields, Encode, ModuleRegistration,
    OwnerBinding, PaidDeployment, PendingDeployment, Registration, TeeResult, WalletState,
    SHELL_CURRENCY_ID,
};
use wallet::{Account, Wallet};

const NOW: u32 = 5_000;
const EPOCH: u64 = u64::MAX;
const CHIP: [u8; 64] = [0x77; 64];
/// PPID and FMSPC.
const PPID: [u8; 22] = [0x78; 22];

fn key() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

fn me() -> Address {
    k1::wallet(&shared(), &key().verifying_key().to_bytes())
}

/// Every option set. The other fields have fixed lengths.
fn largest_state() -> Vec<u8> {
    let key = key().verifying_key().to_bytes();
    let old_deployment = PaidDeployment {
        operator: [6; 32],
        order: 1,
        provider: *b"dummy\0\0\0\0\0\0\0\0\0\0\0",
        machine_id_sha256: [9; 32],
        deployed_at: 1,
        hw_identity: Sha256::digest(CHIP).into(),
        nitro_epoch: EPOCH,
    };
    Account::Wallet(Box::new(WalletState {
        shared: shared(),
        key,
        nonce: 1,
        registration: Some(Registration {
            miner_pubkey: [3; 32],
            tls_spki_sha256: [4; 32],
            platform: platform::SNP,
            release_id: [5; 32],
            issued_at: 1,
            expires_at: 2,
        }),
        machine: Some((Sha256::digest(CHIP).into(), EPOCH)),
        proven_hw: Some((Sha256::digest(&PPID[..16]).into(), EPOCH)),
        module: Some(ModuleRegistration {
            operator: [6; 32],
            release_id: [5; 32],
            nitro_epoch: EPOCH,
        }),
        boosts_at: 1,
        boosts_portions: [1; 3],
        boosts_epoch: 1,
        boosts_offers: 1,
        boosts_deals: 1,
        boosts_counts_due: true,
        boosts_purchase_receipts: 24,
        pending_deployment: Some(PendingDeployment {
            nonce: 1,
            destination: k1::order_of(&shared(), &old_deployment.operator),
            order: Some(u64::MAX),
            early: Some(PaidDeployment {
                order: u64::MAX,
                ..old_deployment
            }),
            conflict: false,
        }),
        paid_deployment: Some(old_deployment),
        migrate_boosts: true,
    }))
    .to_bytes()
}

/// The largest body of each evidence (V10). A miner's manifest has eight tools of eight keys, every
/// other name at its 32 characters (T 10.5); a module's has no tools.
fn verified_body(platform: u8, kind: u8, hw: &[u8], tcb_status: &str) -> Vec<u8> {
    let module = kind == evidence::MODULE;
    let owner = if module {
        Address::new([9; 32], [9; 32])
    } else {
        me()
    };
    let miner = if module {
        key()
    } else {
        SigningKey::from_bytes(&[2; 32])
    };
    let mut binding = OwnerBinding {
        network: shared().gosh,
        owner_contract: owner,
        owner_pubkey: key().verifying_key().to_bytes(),
        miner_pubkey: miner.verifying_key().to_bytes(),
        nonce: [0x43; 32],
        owner_sig: [0; 64],
        miner_sig: [0; 64],
    };
    let digest: [u8; 32] = Sha256::digest(binding.preimage()).into();
    binding.owner_sig = key().sign(&digest).to_bytes();
    binding.miner_sig = miner.sign(&digest).to_bytes();
    let tee = TeeResult {
        platform,
        hw_identity: [0; 32],
        release_id: [5; 32],
        miner_pubkey: binding.miner_pubkey,
        collateral_expires_at: u64::MAX,
        wallet_ed25519: (!module).then(|| key().verifying_key().to_bytes()),
        tls_spki_sha256: (!module).then_some([4; 32]),
    };
    let tee = common::wire::tee_json(&tee, hw, b"vlek", tcb_status.as_bytes());
    let keys = |n: usize| -> String {
        (0..n)
            .map(|i| format!("\"{i}{}\":\"{}\",", "k".repeat(31), "aa".repeat(32)))
            .collect()
    };
    let tools: String = (0..7)
        .map(|i| {
            let keys = keys(8);
            format!(
                "\"a{i}{}\":{{{}}},",
                "t".repeat(30),
                keys.trim_end_matches(',')
            )
        })
        .collect();
    let tee = String::from_utf8(tee)
        .unwrap()
        .replace("\"seller\":{", &format!("{tools}\"seller\":{{{}", keys(6)));
    common::wire::verified_body(
        tee.as_bytes(),
        &owner,
        &binding,
        &digest,
        kind,
        u64::MAX,
        EPOCH,
    )
}

fn answer_body(success: bool) -> Vec<u8> {
    let signer = key();
    let key = signer.verifying_key().to_bytes();
    let mut answer = b"TDA1".to_vec();
    answer.extend(key);
    answer.extend([5; 32]);
    answer.extend(me().0);
    answer.extend(u64::MAX.to_be_bytes());
    answer.extend(1u32.to_be_bytes());
    answer.push(16);
    for id in b'a'..=b'p' {
        answer.extend([0, 255]);
        answer.extend([id; 255]);
    }
    answer.push(u8::from(!success));
    let hardware = if success {
        let machine = [b'm'; 255];
        answer.extend(
            DeployCertFields {
                module_pubkey: key,
                module_release_id: [5; 32],
                provider: *b"dummy\0\0\0\0\0\0\0\0\0\0\0",
                machine_id_sha256: Sha256::digest(machine).into(),
                hw_identity: [0xaa; 32],
                deployed_at: 2,
            }
            .preimage(),
        );
        answer.extend([0xaa; 64]);
        let address = b"2600:1000:1000:1000:1000:1000:255.255.255.255";
        for field in [machine.as_slice(), address, &[b'i'; 255]] {
            answer.push(field.len() as u8);
            answer.extend(field);
        }
        format!(
            r#""hw_identity":"{}","nitro_epoch":{EPOCH},"#,
            "aa".repeat(32)
        )
    } else {
        answer.extend([b'c'; 32]);
        answer.push(1);
        for &id in b"mi" {
            answer.push(255);
            answer.extend([id; 255]);
        }
        String::new()
    };
    let sig = signer.sign(&Sha256::digest(&answer));
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let body = format!(
        r#"{{"answer":"{}","answer_sig":"{}",{hardware}"module_pubkey":"{}","operator":"{}","order":{}}}"#,
        hex(&answer),
        hex(&sig.to_bytes()),
        hex(&key),
        "06".repeat(32),
        u64::MAX,
    );
    k1::abi_bytes(body.as_bytes())
}

#[test]
fn g6_the_verifier_and_order_contracts_calls_at_the_largest_state_and_body() {
    let state = largest_state();
    let from = |source, method, body| {
        Call::new(avm(me()), Caller::Internal(avm(source)), method, body, NOW)
    };
    // R2, R3: the order contract's `receive` carries SHELL alone.
    let mut receive = from(a(60), method::RECEIVE, k1::abi_bytes(b"{}"));
    receive.value = vec![(SHELL_CURRENCY_ID, u128::MAX)];
    receive.balance = receive.value.clone();
    let verified = [
        (platform::SNP, evidence::VLEK, &CHIP[..], "OutOfDate"),
        (platform::SNP, evidence::NONE, &CHIP[..], "OutOfDate"),
        (
            platform::TDX,
            evidence::NONE,
            &PPID[..],
            "ConfigurationAndSWHardeningNeeded",
        ),
        (platform::NITRO, evidence::MODULE, &[], "NotApplicable"),
    ]
    .map(|(platform, kind, hw, tcb_status)| {
        from(
            k1::verifier(&shared(), platform).unwrap(),
            method::TEE_VERIFIED,
            verified_body(platform, kind, hw, tcb_status),
        )
    });
    let answers = [
        (method::DEPLOY_ORDER_SUCCESS, answer_body(true)),
        (method::DEPLOY_ORDER_FAILURE, answer_body(false)),
    ]
    .map(|(method, body)| {
        let nitro = k1::verifier(&shared(), platform::NITRO).unwrap();
        from(nitro, method, body)
    });
    let mut cases = String::new();
    for sent in std::iter::once(receive).chain(verified).chain(answers) {
        assert_eq!(call::<Wallet>(&state, sent.clone()).status_code, 0);
        cases += &vector::<Wallet>("reserve", &state, &sent);
    }
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(directory).unwrap();
    std::fs::write(directory.join("reserves.jsonl"), cases).unwrap();
}
