//! The native facts that a module bootstrap needs before it derives a placement, and the boot
//! input that it writes.

use super::*;
use ed25519_dalek::Signer;
use sandbox_records::{Delivery, Session};

/// The Sandbox order of a `deploy.daughter.ordered`.
pub fn lease(ordered: &Event) -> A64 {
    let lease = ordered.field("lease", "address").unwrap();
    let lease = hex::decode(lease.replace(':', "")).unwrap();
    lease.try_into().unwrap()
}

impl Fixture {
    /// The address, the terms and the events of the Sandbox order of R2 order 1.
    fn sandbox_order(&mut self) -> (A64, Terms, &mut Vec<Event>) {
        let oc = sbc3::operator_order(&GOSH, &VECTOR, &OPERATOR).unwrap();
        let lease = lease(&self.history.0[&oc][1]);
        let mut rows = self.history.0[&lease].clone();
        let payer = rows.iter().find_map(sandbox::funding_payer).unwrap();
        rows.extend_from_slice(&self.history.0[&payer]);
        let terms = sandbox::verify(&rows, &self.release).unwrap().terms;
        let events = self.history.0.get_mut(&lease).unwrap();
        (lease, terms, events)
    }
}

/// The order's committed W4 delivery of a seller with the wallet key `[15; 32]`.
fn delivered(lease: &A64, terms: &Terms) -> Event {
    let parent = SigningKey::from_bytes(&[0x31; 32]);
    let mut registration = [0; sbc3::REGISTRATION_LEN];
    registration[..32].copy_from_slice(&parent.verifying_key().to_bytes());
    let registration = sbc3::Registration(registration);
    let opening = Delivery {
        manifest: Session {
            network: GOSH,
            lease: *lease,
            terms_sha256: terms.sha256(),
            seller_wallet: terms.seller_wallet,
            parent_identity_sha256: registration.identity_sha256(),
            daughter_release: RELEASE,
            boot_sha256: [0x32; 32],
            assignment_sha256: [0x33; 32],
            profile: PROFILE,
            observed_resources: PROFILE,
            artifacts: Artifacts {
                rootfs_sha256: [0x34; 32],
                runsc_sha256: [0x35; 32],
                enforcement_sha256: [0x36; 32],
            },
            accounting_pubkey: SigningKey::from_bytes(&[0x37; 32])
                .verifying_key()
                .to_bytes(),
            tls_spki_sha256: [0x38; 32],
            endpoint: [0x3b; 66],
            inference: None,
        },
        attestation_challenge: [0x39; 32],
        evidence_sha256: [0x3a; 32],
    }
    .to_canonical();
    let preimage = sbc3::Preimage {
        kind: sbc3::LEASE_DELIVERED,
        scope: sbc3::scope(&GOSH, lease, &terms.seller_wallet),
        issued_at: 1_000,
        digest: sha256(&opening),
        aux: fx::module_id(&SigningKey::from_bytes(&[15; 32]).verifying_key().to_bytes()),
    };
    let certificate = sbc3::Certificate {
        preimage,
        signature: parent.sign(&sha256(&preimage.to_bytes())).to_bytes(),
    };
    let carrier = sbc3::Carrier {
        registration,
        certificate: certificate.to_bytes(),
        delivery: Some(&opening),
    };
    let rent = terms.rent().unwrap();
    fx::sandbox_delivered(
        lease,
        &terms.seller_wallet,
        &carrier,
        (1_000, 1_300),
        rent,
        3,
    )
}

fn closed(lease: &A64, delivered: u64) -> Event {
    let bill = SandboxClosed {
        delivered: delivered == 1,
        closed_at: 1_001,
        ..Default::default()
    };
    fx::sandbox_closed(lease, &bill, 4)
}

async fn refused(f: &Fixture) -> String {
    let started = start(f, Some(selector(1)), &MACHINE, &LOADED).await;
    started.err().expect("a refused bootstrap")
}

/// Security Protocol S7 "Native deployment authority", Extensions X14: only a funded order that is
/// still PENDING gives a placement: none without its created event, and none once it is ACTIVE or
/// CLOSED, before or after a delivery.
#[tokio::test(start_paused = true)]
async fn only_a_funded_pending_order_gives_a_placement() {
    let ended = "the original Sandbox order is no longer pending";
    let mut f = Fixture::new();
    let (lease, terms, events) = f.sandbox_order();
    let created = events.clone();
    let active = delivered(&lease, &terms);
    for (rest, error) in [
        (vec![], None),
        (vec![active.clone()], Some(ended)),
        (vec![active, closed(&lease, 1)], Some(ended)),
        (vec![closed(&lease, 0)], Some(ended)),
    ] {
        *f.sandbox_order().2 = [created.clone(), rest].concat();
        let started = start(&f, Some(selector(1)), &MACHINE, &LOADED).await;
        assert_eq!(started.err().as_deref(), error);
    }
    f.history.0.insert(lease, Vec::new());
    waiting(&f).await;
}

/// Test canon A06 "retained state absent or changed": the R2 of a daughter needs the paid
/// `deploy.order` event of its own transaction.
#[tokio::test]
async fn an_r2_without_its_paid_event_gives_no_placement() {
    let oc = sbc3::operator_order(&GOSH, &VECTOR, &OPERATOR).unwrap();
    let mut f = Fixture::new();
    f.history.0.get_mut(&oc).unwrap().remove(0);
    assert_eq!(refused(&f).await, "invalid original paid R2");
    // The paid event of another transaction is no payment of this one.
    let mut f = Fixture::new();
    f.history.0.get_mut(&oc).unwrap()[0].tx_hash = "77".repeat(32);
    assert_eq!(refused(&f).await, "invalid original paid R2");
}

/// Extensions X14: the boot input that the bootstrap writes, member by member.
#[tokio::test]
async fn the_written_boot_input_is_the_canonical_module_text() {
    let f = Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    runtime(directory.path(), Some(selector(1)));
    let config = directory.path().join("etc");
    fs::create_dir(&config).unwrap();
    initialize(
        &f.history,
        (&GOSH, &VECTOR),
        directory.path(),
        &config,
        &MACHINE,
        &LOADED,
        async || Ok(snp_opening()),
    )
    .await
    .unwrap();
    let Placement::Module {
        ordering_wallet,
        hosting_profile_sha256,
        ..
    } = &f.host.placement
    else {
        unreachable!()
    };
    let text = format!(
        r#"{{"collateral":["{}"],"endpoint":"https://8.8.8.8:23456","machine_id_sha256":"{}","placement":{{"hosting_profile_sha256":"{}","kind":"module","module_operator":"{}","order":"1","ordering_wallet":"{}","provider":"6"}},"profile":{{"disk_mib":"64","ram_mib":"1024","vcpu":"2"}}}}"#,
        hex::encode(serde_json::to_vec(&snp_opening()).unwrap()),
        hex::encode(sha256(b"10001")),
        hex::encode(hosting_profile_sha256),
        "03".repeat(32),
        hex::encode(ordering_wallet),
    );
    let written = fs::read_to_string(directory.path().join("boot-input.json"));
    assert_eq!(written.unwrap(), text);
}
