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
use std::collections::BTreeMap;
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
fn largest_state(recheck: bool) -> Vec<u8> {
    let key = key().verifying_key().to_bytes();
    let old_deployment = PaidDeployment {
        operator: [6; 32],
        order: if recheck { u64::MAX } else { 1 },
        provider: *b"dummy\0\0\0\0\0\0\0\0\0\0\0",
        machine_id_sha256: if recheck {
            Sha256::digest([b'm'; 255]).into()
        } else {
            [9; 32]
        },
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

/// `tee` with the key manifest of a miner that costs the wallet most. The 16,384 bytes of a manifest
/// (`MAX_MANIFEST_BYTES` of the verifier core) are the only bound of its tools and keys (T 10.5):
/// beside the seller program it has as many tools as they hold, each without a key.
fn with_most_tools(tee: &str) -> String {
    const NAME: &str = "0123456789abcdefghijklmnopqrstuvwxyz";
    let (head, tail) = tee.split_once(r#""seller":"#).unwrap();
    let (seller, tail) = tail.split_once('}').unwrap();
    let key = "55".repeat(32);
    let manifest = format!(
        r#"{{"kem":"{key}","operator":null,"sign":"{key}","tools":{{"seller":{seller}}}}},"v":1}}"#
    );
    let mut room = 16_384 - manifest.len();
    let mut tools = BTreeMap::from([("seller".to_string(), format!("{seller}}}"))]);
    let longer = |name: String| NAME.chars().map(move |c| format!("{name}{c}"));
    let one = NAME[10..].chars().map(String::from);
    let two = one.clone().flat_map(longer);
    let three = two.clone().flat_map(longer);
    for name in one.chain(two).chain(three) {
        let size = name.len() + r#""":{},"#.len();
        if size > room {
            break;
        }
        room -= size;
        tools.insert(name, "{}".into());
    }
    let tools: Vec<String> = tools
        .iter()
        .map(|(name, keys)| format!(r#""{name}":{keys}"#))
        .collect();
    format!("{head}{}{tail}", tools.join(","))
}

/// The costliest body of each evidence (V10). A module's manifest has no tools.
fn verified_body(platform: u8, kind: u8, hw: &[u8], tcb_status: &str) -> Vec<u8> {
    verified_body_for(platform, kind, hw, tcb_status, me(), &key())
}

fn verified_body_for(
    platform: u8,
    kind: u8,
    hw: &[u8],
    tcb_status: &str,
    target: Address,
    signer: &SigningKey,
) -> Vec<u8> {
    let module = kind == evidence::MODULE;
    let owner = if module {
        Address::new([9; 32], [9; 32])
    } else {
        target
    };
    let miner = if module {
        signer.clone()
    } else {
        SigningKey::from_bytes(&[2; 32])
    };
    let mut binding = OwnerBinding {
        network: shared().gosh,
        owner_contract: owner,
        owner_pubkey: signer.verifying_key().to_bytes(),
        miner_pubkey: miner.verifying_key().to_bytes(),
        nonce: [0x43; 32],
        owner_sig: [0; 64],
        miner_sig: [0; 64],
    };
    let digest: [u8; 32] = Sha256::digest(binding.preimage()).into();
    binding.owner_sig = signer.sign(&digest).to_bytes();
    binding.miner_sig = miner.sign(&digest).to_bytes();
    let tee = TeeResult {
        platform,
        hw_identity: [0; 32],
        release_id: [5; 32],
        miner_pubkey: binding.miner_pubkey,
        collateral_expires_at: u64::MAX,
        wallet_ed25519: (!module).then(|| signer.verifying_key().to_bytes()),
        tls_spki_sha256: (!module).then_some([4; 32]),
    };
    let tee = common::wire::tee_json(&tee, hw, b"vlek", tcb_status.as_bytes());
    let mut tee = String::from_utf8(tee).unwrap();
    if !module {
        tee = with_most_tools(&tee);
    }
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

fn answer_body(success: bool, address: &[u8], daughter: Option<u8>) -> Vec<u8> {
    answer_body_for(success, address, daughter, me())
}

fn answer_body_for(
    success: bool,
    address: &[u8],
    daughter: Option<u8>,
    target: Address,
) -> Vec<u8> {
    let signer = key();
    let key = signer.verifying_key().to_bytes();
    let mut answer = if daughter.is_some() { b"TDA2" } else { b"TDA1" }.to_vec();
    answer.extend(key);
    answer.extend([5; 32]);
    answer.extend(target.0);
    answer.extend(u64::MAX.to_be_bytes());
    answer.extend(1u32.to_be_bytes());
    if let Some(mode) = daughter {
        answer.extend(k1::order_of(&shared(), &[6; 32]).0);
        answer.extend(1u16.to_be_bytes());
        answer.extend([0x14; 32]);
        answer.extend(2u64.to_be_bytes());
        answer.push(mode);
        answer.extend([u8::from(mode == 1) * 0x0a; 32]);
        answer.extend([u8::from(success) * 0x0b; 32]);
    }
    answer.push(16);
    for id in b'a'..=b'p' {
        answer.extend([0, 255]);
        answer.extend([id; 255]);
    }
    answer.push(u8::from(!success));
    let (hardware, epoch_field) = if success {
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
        for field in [machine.as_slice(), address, &[b'i'; 255]] {
            answer.push(field.len() as u8);
            answer.extend(field);
        }
        (
            format!(r#""hw_identity":"{}","#, "aa".repeat(32)),
            format!(r#","nitro_epoch":{EPOCH}"#),
        )
    } else {
        answer.extend([b'c'; 32]);
        answer.push(1);
        for &id in b"mi" {
            answer.push(255);
            answer.extend([id; 255]);
        }
        (String::new(), String::new())
    };
    let sig = signer.sign(&Sha256::digest(&answer));
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let body = format!(
        r#"{{"answer":"{}","answer_sig":"{}",{hardware}"module_pubkey":"{}"{epoch_field},"operator":"{}","order":{}}}"#,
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
    let state = largest_state(false);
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
        (
            method::DEPLOY_ORDER_SUCCESS,
            answer_body(true, &[0xff; 66], None),
        ),
        (
            method::DEPLOY_ORDER_SUCCESS,
            answer_body(true, &[0x80; 255], None),
        ),
        (
            method::DEPLOY_ORDER_SUCCESS,
            answer_body(true, &[0xff; 66], Some(0)),
        ),
        (
            method::DEPLOY_ORDER_SUCCESS,
            answer_body(true, &[0x80; 255], Some(0)),
        ),
        (method::DEPLOY_ORDER_FAILURE, answer_body(false, &[], None)),
        (
            method::DEPLOY_ORDER_FAILURE,
            answer_body(false, &[], Some(0)),
        ),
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
    // A daughter recheck reaches Wallet through the same #33 method. Validate
    // the largest body and preserve all ordinary machine lineage and state.
    let recheck_state = largest_state(true);
    for address in [vec![0xff; 66], vec![0x80; 255]] {
        let sent = from(
            k1::verifier(&shared(), platform::NITRO).unwrap(),
            method::DEPLOY_ORDER_SUCCESS,
            answer_body(true, &address, Some(1)),
        );
        let output = call::<Wallet>(&recheck_state, sent.clone());
        assert_eq!(output.status_code, 0);
        assert!(output.event_intents.is_empty());
        assert_eq!(common::testing::state(&output), recheck_state);
        cases += &vector::<Wallet>("reserve", &recheck_state, &sent);
    }
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(directory).unwrap();
    std::fs::write(directory.join("reserves.jsonl"), cases).unwrap();
}

#[test]
fn account_owned_wallet_existing_receipt_routes_and_owner_rotation_at_full_state() {
    use tee_market_api::{
        wallet_account::{self, MultisigAuthority},
        Decode,
    };
    let signer = SigningKey::from_bytes(&[41; 32]);
    let owner = a(60);
    let nonce = [0x71; 32];
    let (mut w, _) = Account::from_bytes(&largest_state(false))
        .unwrap()
        .into_parts();
    w.key = wallet_account::multisig_identity(owner, &nonce, w.migrate_boosts);
    w.module = None; // this new identity is not a legacy Nitro module key
    let target = k1::wallet(&w.shared, &w.key);
    let state = Account::MultisigWallet(
        w,
        MultisigAuthority {
            owner,
            deployment_nonce: nonce,
            operational_key: signer.verifying_key().to_bytes(),
            registration_current: true,
            key_generation: 1,
            module_current: false,
        },
    )
    .to_bytes();
    let from = |source, method, body| {
        Call::new(
            avm(target),
            Caller::Internal(avm(source)),
            method,
            body,
            NOW,
        )
    };
    let mut receive = from(a(61), method::RECEIVE, k1::abi_bytes(b"{}"));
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
    ]
    .map(|(platform, kind, hw, tcb)| {
        from(
            k1::verifier(&shared(), platform).unwrap(),
            method::TEE_VERIFIED,
            verified_body_for(platform, kind, hw, tcb, target, &signer),
        )
    });
    let answers = [
        (
            method::DEPLOY_ORDER_SUCCESS,
            answer_body_for(true, &[0xff; 66], None, target),
        ),
        (
            method::DEPLOY_ORDER_SUCCESS,
            answer_body_for(true, &[0x80; 255], None, target),
        ),
        (
            method::DEPLOY_ORDER_SUCCESS,
            answer_body_for(true, &[0xff; 66], Some(0), target),
        ),
        (
            method::DEPLOY_ORDER_SUCCESS,
            answer_body_for(true, &[0x80; 255], Some(0), target),
        ),
        (
            method::DEPLOY_ORDER_FAILURE,
            answer_body_for(false, &[], None, target),
        ),
        (
            method::DEPLOY_ORDER_FAILURE,
            answer_body_for(false, &[], Some(0), target),
        ),
    ]
    .map(|(method, body)| {
        from(
            k1::verifier(&shared(), platform::NITRO).unwrap(),
            method,
            body,
        )
    });
    let mut cases = String::new();
    for sent in std::iter::once(receive).chain(verified).chain(answers) {
        let out = call::<Wallet>(&state, sent.clone());
        assert_eq!(out.status_code, 0, "{out:?}");
        let after = common::testing::applied(&state, &out);
        let old = Account::from_bytes(&state).unwrap();
        let new = Account::from_bytes(&after).unwrap();
        assert_eq!(old.wallet().key, new.wallet().key);
        assert_eq!(old.authority(), new.authority());
        cases += &vector::<Wallet>("owner-wallet-receipt", &state, &sent);
    }
    for mode in [
        avm_contract_sdk::StateOutputMode::FullReplace,
        avm_contract_sdk::StateOutputMode::DataPatchList,
    ] {
        let key = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
        let mut sent = from(owner, method::WALLET_SET_OPERATIONAL_KEY, key.to_body());
        sent.mode = mode;
        let output = call::<Wallet>(&state, sent.clone());
        assert_eq!(output.status_code, 0);
        let after = common::testing::applied(&state, &output);
        assert_eq!(
            Account::from_bytes(&state).unwrap().wallet(),
            Account::from_bytes(&after).unwrap().wallet()
        );
        cases += &vector::<Wallet>("owner-wallet-rotate", &state, &sent);
    }
    if let Some(path) = std::env::var_os("MULTISIG_WALLET_RESERVE_VECTORS") {
        std::fs::write(path, cases).unwrap();
    }
}

/// W1, G6: the external `wallet.send` of each call that the Wallet itself reads, at a usual and at the
/// largest body that a message holds, each with its reserve (`wallet_send_fuel`) less the memory payment.
/// The network keeps the whole reserve, and an external message without enough of it leaves no event.
/// The test writes `external.jsonl` to `CARGO_TARGET_TMPDIR`; the Wallet's WASM must pass it:
///
/// $SDK/bin/avm-local-stand check-contract-tests --wasm target/avm/contract.wasm --manifest-path Cargo.toml \
///   --tests target/tmp/external.jsonl --wasmtime-profile $SDK/profiles/wasmtime-release-profile.v1
#[test]
fn g6_each_external_send_runs_at_its_reserve() {
    use tee_market_api::{
        wallet_account::MultisigAuthority, Amount, Decode, OrderArgs, Protected, RateLine, Rates,
        SellArgs, SendArgs, FEE_UNIT, MAX_MESSAGE_BODY, MODULE_REGISTRATION_V2_LEN,
    };
    const SENT_AT: u32 = 1_800_000_000;
    let (mut w, _) = Account::from_bytes(&largest_state(false))
        .unwrap()
        .into_parts();
    w.registration.as_mut().unwrap().expires_at = u64::MAX;
    w.pending_deployment = None;
    let signer = key().verifying_key().to_bytes();
    let state = Account::MultisigWallet(
        w,
        MultisigAuthority {
            owner: a(60),
            deployment_nonce: [0x71; 32],
            operational_key: signer,
            registration_current: true,
            key_generation: 1,
            module_current: true,
        },
    )
    .to_bytes();
    let hex = |n: usize| "ab".repeat(n);
    let verifier = |platform| k1::verifier(&shared(), platform).unwrap();
    let json = |head: &str, room: usize, tail: &str| {
        k1::abi_bytes(format!("{head}{}{tail}", "A".repeat(room)).as_bytes())
    };
    // The bytes of a call's body beside the fields that it carries.
    let empty = SendArgs {
        to: a(9),
        method: 0,
        value: vec![Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: 1,
        }],
        fuel: FEE_UNIT,
        body: vec![],
    };
    let most = MAX_MESSAGE_BODY - empty.to_body().len() - 4;
    let filled = |head: &str, usual: usize, tail: &str| {
        [usual, most - head.len() - tail.len()].map(|room| json(head, room, tail))
    };
    let binding = format!(
        r#"{{"binding_hash":"{h}","miner_pubkey":"{h}","miner_sig":"{s}","network":"{h}","nonce":"{h}","owner_contract":"{s}","owner_pubkey":"{h}","owner_sig":"{s}"}}"#,
        h = hex(32),
        s = hex(64),
    );
    let proof = format!(
        r#","module_wallet":{{"generation":18446744073709551615,"signature":"{}","wallet_id":"{}"}}}}"#,
        hex(64),
        hex(32),
    );
    let mut calls = vec![];
    for (name, kind, usual, tail) in [
        ("snp", platform::SNP, 7_000, "}"),
        ("tdx", platform::TDX, 24_000, "}"),
        ("nitro", platform::NITRO, 9_000, proof.as_str()),
    ] {
        let head = format!(
            r#"{{"binding":{binding},"collateral":{{"data":{{}},"kind":"{name}"}},"evidence":{{"platform":"{name}","report":""#
        );
        for body in filled(&head, usual, &format!(r#""}}{tail}"#)) {
            calls.push((
                format!("tee.verify.{name}"),
                verifier(kind),
                method::VERIFIER_VERIFY,
                body,
            ));
        }
    }
    let relay = format!(
        r#"","answer_sig":"{}","receipt_id":"{}","relay":"certify","relay_sig":"{}"}}"#,
        hex(64),
        hex(32),
        hex(64)
    );
    let answer = r#"{"answer":""#;
    for (usual, tail) in [
        (2_000, relay.clone()),
        (2_000, format!(r#"","answer_sig":"{}"}}"#, hex(64))),
    ] {
        let largest = most - answer.len() - tail.len() - MODULE_REGISTRATION_V2_LEN;
        for room in [usual, largest] {
            let mut body = vec![0; MODULE_REGISTRATION_V2_LEN];
            body.extend(json(answer, room, &tail));
            calls.push((
                "tee.deploy_answer_v2".into(),
                verifier(platform::NITRO),
                method::TEE_DEPLOY_ANSWER_V2,
                body,
            ));
        }
    }
    // R2, R7: the ordinary purchase and the two purchases of a daughter machine.
    let ordering = w_key(&state);
    let daughter = |extra: &str, seller: &str| {
        k1::abi_bytes(
            format!(
                r#"{{"authorization":"{s}","hosting_profile_sha256":"{h}","lease":"{s}","lease_init_hash":"{h}","lease_nonce":"{h}","lease_owner":"{h}","module_generation":18446744073709551615,"module_release_id":"{h}",{seller},"provider":65535,"provider_name":"0123456789abcdef","release_id":"{h}",{extra}"service":"{s}","service_binding":{{"order_package":"{h}","service_package":"{h}"}},"tenant_sha256":"{h}"}}"#,
                h = hex(32),
                s = hex(64),
            )
            .as_bytes(),
        )
    };
    let daughter_2 = daughter(
        &format!(
            r#""seller_generation":18446744073709551615,"seller_wallet_id":"{}","version":2,"#,
            hex(32)
        ),
        &format!(r#""ordering_wallet_id":"{ordering}""#),
    );
    let daughter_1 = daughter(
        &format!(r#""seller_pubkey":"{}","#, hex(32)),
        &format!(r#""ordering_pubkey":"{ordering}""#),
    );
    let order = k1::order_of(&shared(), &[6; 32]);
    for body in filled(r#"{"provider":1,"text":""#, 64, r#""}"#)
        .into_iter()
        .chain([daughter_1, daughter_2])
    {
        calls.push(("miner.order.order".into(), order, method::MINER_ORDER, body));
    }
    let rates = |lines: usize| Rates {
        text_sha256: [7; 32],
        lines: (1..=lines as u32)
            .map(|i| RateLine {
                kind: 1,
                size: 0,
                variant: 0,
                up_to: i,
                price: 2_000_000,
            })
            .collect(),
    };
    let sell = |lines: usize| SellArgs {
        wallet_pubkey: [0; 32],
        registration: Registration {
            miner_pubkey: [0; 32],
            tls_spki_sha256: [0; 32],
            platform: 0,
            release_id: [0; 32],
            issued_at: 0,
            expires_at: 0,
        },
        offer: tee_market_api::Offer {
            rates: rates(lines),
            provider: b"https://api.example.com/v1".to_vec(),
            text: vec![],
        },
        signed_at: 1,
        boost_previous_signed_at: 0,
        boost_through: 0,
        add_slots: 1,
        slot_backing: 1,
        expires_at: 2,
        offer_sig: [0x51; 64],
        protected: None,
    };
    let deal = |lines: usize| OrderArgs {
        seller_wallet: a(41),
        provider: vec![0xd1; 32],
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [7; 32],
        rates: rates(lines),
        protected: Some(Protected {
            tee_profile_sha256: [0x61; 32],
            offer_evidence_sha256: [0x62; 32],
        }),
        covered: None,
    };
    let fits = |fixed: usize| (most + 4 - fixed) / Rates::LINE_LEN;
    for lines in [5, fits(sell(0).to_body().len())] {
        let body = sell(lines).to_body();
        calls.push(("market.sell".into(), a(40), method::MARKET_SELL, body));
    }
    for lines in [5, fits(deal(0).to_body().len())] {
        let body = deal(lines).to_body();
        calls.push(("market.order".into(), a(40), method::MARKET_ORDER, body));
    }
    for size in [400, most] {
        let body = k1::abi_bytes(&vec![0x55; size]);
        calls.push(("stream.invoice".into(), a(41), method::STREAM_INVOICE, body));
    }
    for size in [2, most] {
        let body = k1::abi_bytes(&vec![0x55; size]);
        calls.push(("other".into(), a(9), method::RECEIVE, body));
    }
    let mut cases = String::new();
    for (name, to, method, body) in calls {
        let sent = SendArgs {
            to,
            method,
            body,
            ..empty.clone()
        };
        let body = sent.to_body();
        assert!(body.len() <= MAX_MESSAGE_BODY, "{name}");
        let fuel = tee_market_api::wallet_send_fuel(&body[4..]);
        let mut call = Call::new(
            avm(me()),
            Caller::External(signer),
            method::WALLET_SEND,
            body,
            SENT_AT,
        );
        call.nonce = u64::from(SENT_AT) * 1000;
        call.fuel = fuel;
        call.balance = vec![(SHELL_CURRENCY_ID, 1_000_000 * FEE_UNIT)];
        let output = common::testing::call::<Wallet>(&state, call.clone());
        assert_eq!(output.status_code, 0, "{name}");
        let calls = output.outbound_intents.iter();
        assert!(
            calls.map(|sent| sent.method_id).any(|sent| sent == method),
            "{name}"
        );
        let case = vector::<Wallet>(&format!("{name}.{}", call.body.len() - 4), &state, &call);
        // The memory payment of the most pages that a case ends with, at the network's page price.
        let budget = fuel / (FEE_UNIT / 1_000_000) - 23 * 1_753;
        let budget = format!(r#""fuel_budget":{budget},"#);
        cases += &case.replace(r#""fuel_budget":1031871955,"#, &budget);
    }
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(directory).unwrap();
    std::fs::write(directory.join("external.jsonl"), cases).unwrap();
}

fn w_key(state: &[u8]) -> String {
    use tee_market_api::Decode;
    let key = Account::from_bytes(state).unwrap().wallet().key;
    key.iter().map(|b| format!("{b:02x}")).collect()
}
