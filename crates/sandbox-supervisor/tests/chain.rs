//! The daughter's parent registration from the seller wallet's proven `tee.registration`
//! events (`TEE_Market.md` W3, G12; GOSH Sandbox §4).

use async_trait::async_trait;
use sandbox_records::{sbc3, NetworkRelease};
use sandbox_supervisor::{
    chain::{registration, Events, ProvedChain, REGISTRATION},
    lease::Chain,
};
use tee_event_proof::{Event, EventField, Inbound};

const WALLET: [u8; 64] = [0x53; 64];

fn field(name: &str, kind: &str, value: String) -> EventField {
    EventField {
        name: name.into(),
        kind: kind.into(),
        value: Some(value),
    }
}

/// The event exactly as the wallet contract emits it (fields in name order).
fn registration_event(miner: u8, expires_at: u64) -> Event {
    Event {
        block_id: "00".repeat(32),
        src_dapp_id: hex::encode(&WALLET[..32]),
        src_account: hex::encode(&WALLET[32..]),
        tx_hash: "aa".repeat(32),
        lt: "7".into(),
        time: 1_000,
        seq: 1,
        kind: "INTERNAL".into(),
        event_class: "0".into(),
        event_name: REGISTRATION.into(),
        topics: vec![hex::encode(WALLET)],
        fields: vec![
            field("expires_at", "u64", expires_at.to_string()),
            field("issued_at", "u64", "900".into()),
            field("miner_pubkey", "data", hex::encode([miner; 32])),
            field("platform", "data", hex::encode(b"snp")),
            field("release_id", "data", hex::encode([0x44; 32])),
            field("tls_spki_sha256", "data", hex::encode([0x22; 32])),
            field("wallet_pubkey", "data", hex::encode([0x55; 32])),
        ],
    }
}

fn inbound() -> Inbound {
    Inbound {
        hash: [0xaa; 32],
        source: None,
        destination: ([0x53; 32], [0x53; 32]),
        signer: None,
        method_id: 0,
        deploy: false,
        body: Vec::new(),
        event_index: 0,
    }
}

#[test]
fn the_registration_event_gives_the_stamped_registration_bytes() {
    let r = registration(&registration_event(0x11, u64::MAX), &WALLET).unwrap();
    let mut expected = [0u8; sbc3::REGISTRATION_LEN];
    expected[..32].copy_from_slice(&[0x11; 32]);
    expected[32..64].copy_from_slice(&[0x22; 32]);
    expected[64] = 2;
    expected[65..97].copy_from_slice(&[0x44; 32]);
    expected[97..105].copy_from_slice(&900u64.to_le_bytes());
    expected[105..].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(r.0, expected);
    // Another wallet's event, an unknown platform or a reordered field is not a registration.
    assert!(registration(&registration_event(0x11, u64::MAX), &[0x54; 64]).is_none());
    let mut e = registration_event(0x11, u64::MAX);
    e.fields[3].value = Some(hex::encode(b"sev"));
    assert!(registration(&e, &WALLET).is_none());
    let mut e = registration_event(0x11, u64::MAX);
    e.fields.swap(0, 1);
    assert!(registration(&e, &WALLET).is_none());
}

/// Recorded events and the newest block time; `None` is a failed block read.
struct Recorded(Vec<Event>, Option<u64>);

#[async_trait]
impl Events for Recorded {
    async fn events(
        &self,
        account: &[u8; 64],
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        assert_eq!((account, name), (&WALLET, Some(REGISTRATION)));
        Ok(self.0.iter().map(|e| (e.clone(), inbound())).collect())
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        self.1.ok_or_else(|| "no block".into())
    }
}

fn release() -> NetworkRelease {
    NetworkRelease {
        network: [0x41; 32],
        market_package_vector: [7; sandbox_records::sbc3::VECTOR_LEN],
        service_package: [1; 32],
        order_package: [2; 32],
        sponsor: [3; 64],
        order_selected_code_id: [4; 32],
        order_code_hash: [5; 32],
        order_descriptor_hash: [6; 32],
    }
}

#[tokio::test]
async fn the_parent_is_the_newest_unexpired_registration() {
    let chain = ProvedChain::new(
        release(),
        [0x66; 32],
        Recorded(
            vec![
                registration_event(0x11, u64::MAX),
                registration_event(0x12, u64::MAX),
            ],
            Some(1_000),
        ),
    );
    let parent = chain.parent(&WALLET).await.unwrap();
    let newest = registration(&registration_event(0x12, u64::MAX), &WALLET).unwrap();
    assert_eq!(parent.key, [0x12; 32]);
    assert_eq!(parent.identity_sha256, newest.identity_sha256());
    // An expired newest registration is no current parent.
    let expired = ProvedChain::new(
        release(),
        [0x66; 32],
        Recorded(
            vec![
                registration_event(0x11, u64::MAX),
                registration_event(0x12, 1_000),
            ],
            Some(1_000),
        ),
    );
    assert!(expired.parent(&WALLET).await.is_none());
    let none = ProvedChain::new(release(), [0x66; 32], Recorded(Vec::new(), Some(1_000)));
    assert!(none.parent(&WALLET).await.is_none());
}

/// GOSH Sandbox S3, M P13: the chain time of a reading is its newest block, not the
/// guest clock; without a block time there is no reading.
#[tokio::test]
async fn the_chain_time_is_the_newest_block_and_never_the_guest_clock() {
    // A registration that the guest clock still sees as current but the chain does not.
    let expires_at = 3_000_000_000;
    let at = |block| {
        ProvedChain::new(
            release(),
            [0x66; 32],
            Recorded(vec![registration_event(0x12, expires_at)], block),
        )
    };
    assert!(at(Some(expires_at - 1)).parent(&WALLET).await.is_some());
    assert!(at(Some(expires_at)).parent(&WALLET).await.is_none());
    assert!(at(None).parent(&WALLET).await.is_none());
}

#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;
use tee_seller::method_id;

/// Proved events by account and name, as `NetworkChain::proved_events` returns them.
struct Accounts(Vec<([u8; 64], Option<&'static str>, Vec<fx::Proved>)>);

#[async_trait]
impl Events for Accounts {
    async fn events(
        &self,
        account: &[u8; 64],
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        Ok(self
            .0
            .iter()
            .find(|(a, n, _)| a == account && *n == name)
            .map(|(.., e)| e.clone())
            .unwrap_or_default())
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        Ok(1_000)
    }
}

/// GOSH Sandbox §3, Interfaces §§4.2-4.3: the daughter reads its module delivery as the parent
/// does, from the R2 order and R7 recording of the operator's order contract, the K3
/// certification and the Nitro verifier's accepted answer; a missing fact is no delivery.
#[tokio::test]
async fn the_module_lineage_is_read_from_the_proved_r2_r7_k3_and_v12_events() {
    use sandbox_records::Placement;
    use tee_seller::daughter_chain::{checkpoint, code_store, verifier, DEPLOY_RESULT};
    let r = NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sbc3::VECTOR_LEN],
        service_package: [3; 32],
        order_package: [4; 32],
        sponsor: [0; 64],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    };
    let (network, vector) = (&r.network, &r.market_package_vector);
    let operator = [0x81; 32];
    let ordering = ed25519_dalek::SigningKey::from_bytes(&[0x91; 32]);
    let ordering_wallet =
        sbc3::wallet(network, vector, &ordering.verifying_key().to_bytes()).unwrap();
    let module = ed25519_dalek::SigningKey::from_bytes(&[0x92; 32]);
    let d = fx::ModuleDelivery {
        operator,
        module_wallet: sbc3::wallet(network, vector, &module.verifying_key().to_bytes()).unwrap(),
        code_store: code_store(&r).unwrap(),
        nitro: verifier(&r, "nitro").unwrap(),
        order_contract: sbc3::operator_order(network, vector, &operator).unwrap(),
        ordering,
        ordering_wallet,
        module,
        order: 7,
        provider: 2,
        release_id: [0x71; 32],
        module_release_id: [0x22; 32],
        generation: 3,
        lease: [0x93; 64],
        seller_pubkey: [0x61; 32],
        machine_id_sha256: [0x94; 32],
        hw_identity: [0x95; 32],
        deployed_at: 1_000,
    };
    let seller_wallet = r.seller_wallet(&d.seller_pubkey).unwrap();
    let placement = Placement::Module {
        hosting_profile_sha256: [0x9d; 32],
        module_operator: operator,
        order: d.order,
        ordering_wallet,
        provider: d.provider,
    };
    let (r7, k3, answers) = d.delivered([0x96; 32]);
    let opened = |(wasm, hash): (Vec<u8>, [u8; 32]), opens: bool, answers: Vec<fx::Proved>| {
        let init = fx::account_init(&d.nitro, &[0x5d; 32], &hash);
        let wasms = if opens { vec![wasm] } else { Vec::new() };
        ProvedChain::new(
            r,
            d.release_id,
            Accounts(vec![
                (d.order_contract, None, r7.clone()),
                (d.code_store, None, k3.clone()),
                (d.nitro, Some(DEPLOY_RESULT), answers),
                (
                    d.nitro,
                    Some(tee_seller::daughter_chain::ACCOUNT_INIT),
                    vec![init],
                ),
            ]),
        )
        .with_nitro_verifiers(wasms)
    };
    let chain = |answers| opened(fx::policy_wasm("nitro:*:*", 0, false), true, answers);
    let l = chain(answers.clone())
        .module_lineage(&placement, &d.lease, &seller_wallet)
        .await
        .unwrap();
    assert_eq!(l.ordering_pubkey, d.ordering.verifying_key().to_bytes());
    assert_eq!(l.machine_id_sha256, d.machine_id_sha256);
    assert_eq!(l.boot_sha256, [0x96; 32]);
    let mut stale = answers.clone();
    stale[0].1.body[64..72].copy_from_slice(&1u64.to_le_bytes());
    assert!(chain(stale)
        .module_lineage(&placement, &d.lease, &seller_wallet)
        .await
        .is_none());
    // K4, S3, at the chain time 1,000: a critical change in effect refuses the delivery of the
    // older epoch and its recheck until a recheck of the new epoch; a change that is not critical
    // or not yet effective keeps them; an unopenable selection refuses.
    let boot = [0x98; 32];
    let row = d.rechecked(&d.tda2(1, l.answer_sha256, boot), 14);
    let at = checkpoint(&row.0, &row.1).unwrap();
    for (effective_at, critical, opens, stamp, current) in [
        (900, true, true, 0, false),
        (900, true, true, 900, true),
        (900, false, true, 0, true),
        (1_001, true, true, 0, true),
        (0, false, false, 0, false),
    ] {
        let mut rows = answers.clone();
        let mut recheck = row.clone();
        recheck.1.body[64..72].copy_from_slice(&u64::to_le_bytes(stamp));
        rows.push(recheck);
        let policy = fx::policy_wasm("nitro:*:*", effective_at, critical);
        let c = opened(policy, opens, rows);
        let lineage = c.module_lineage(&placement, &d.lease, &seller_wallet).await;
        let case = format!("{effective_at} {critical} {opens} {stamp}");
        assert_eq!(lineage.is_some(), current, "{case}");
        let recheck = c.module_recheck(&placement, &l, &at, &boot).await;
        assert_eq!(recheck.is_some(), current, "{case}");
    }
    // Another lease or seller, or no accepted answer: no delivery.
    let c = chain(answers);
    assert!(c
        .module_lineage(&placement, &[0x94; 64], &seller_wallet)
        .await
        .is_none());
    assert!(c
        .module_lineage(&placement, &d.lease, &[0x55; 64])
        .await
        .is_none());
    assert!(chain(Vec::new())
        .module_lineage(&placement, &d.lease, &seller_wallet)
        .await
        .is_none());
}

/// S3: once a registration has been proved, an incomplete later scope
/// must not renew authority by falling back to an older registration.
#[tokio::test]
async fn the_parent_registration_never_regresses_to_an_older_proved_row() {
    use std::sync::atomic::{AtomicU64, Ordering};
    struct Shared(
        std::sync::Arc<std::sync::Mutex<Vec<Event>>>,
        std::sync::Arc<AtomicU64>,
    );

    #[async_trait]
    impl Events for Shared {
        async fn events(
            &self,
            account: &[u8; 64],
            name: Option<&str>,
        ) -> Result<Vec<(Event, Inbound)>, String> {
            assert_eq!((account, name), (&WALLET, Some(REGISTRATION)));
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .map(|e| (e.clone(), inbound()))
                .collect())
        }

        async fn newest_block_time(&self) -> Result<u64, String> {
            Ok(self.1.load(Ordering::SeqCst))
        }
    }

    let older = registration_event(0x11, u64::MAX);
    let mut newer = registration_event(0x12, 1_100);
    newer.lt = "8".into();
    let rows = std::sync::Arc::new(std::sync::Mutex::new(vec![older.clone(), newer.clone()]));
    let clock = std::sync::Arc::new(AtomicU64::new(1_000));
    let chain = ProvedChain::new(release(), [0x66; 32], Shared(rows.clone(), clock.clone()));
    assert_eq!(chain.parent(&WALLET).await.unwrap().key, [0x12; 32]);
    *rows.lock().unwrap() = vec![older.clone()];
    assert!(chain.parent(&WALLET).await.is_none());
    *rows.lock().unwrap() = vec![older, newer];
    assert_eq!(chain.parent(&WALLET).await.unwrap().key, [0x12; 32]);
    clock.store(1_100, Ordering::SeqCst);
    assert!(chain.parent(&WALLET).await.is_none());
    // The same authentic registration cannot become current on a time replay.
    clock.store(1_000, Ordering::SeqCst);
    assert!(chain.parent(&WALLET).await.is_none());
}
