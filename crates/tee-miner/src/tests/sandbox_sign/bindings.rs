//! Security Protocol S1 and S4: each commitment of a delivery alone, and the core that signs it.

use super::*;

/// S4: H(evidence) is the Delivery's digest, the evidence opens exactly the Delivery's Session and
/// challenge, and the Session commits H(Terms), H(Assignment) and H(Boot). Each of them wrong alone,
/// with every other digest made anew, refuses the certificate.
#[tokio::test]
async fn a_delivery_with_one_wrong_commitment_is_refused() {
    let s = ready().await;
    let (good, lease) = lease_delivered(&s, crate::now() / 1000 - 60).await;
    /// The Session of the Delivery and of its evidence with one other member.
    fn session(data: &mut LeaseDelivered, edit: fn(&mut Session)) {
        edit(&mut data.delivery.manifest);
        data.evidence.session.record = data.delivery.manifest.clone();
    }
    type Edit = fn(&mut LeaseDelivered);
    let edits: [(&str, Edit); 6] = [
        ("the evidence's challenge", |d| {
            d.evidence.session.challenge[0] ^= 1
        }),
        ("the Delivery's challenge", |d| {
            d.delivery.attestation_challenge[0] ^= 1
        }),
        ("the evidence's Session", |d| {
            d.evidence.session.record.accounting_pubkey[0] ^= 1
        }),
        ("H(Assignment)", |d| {
            session(d, |m| m.assignment_sha256[0] ^= 1)
        }),
        ("H(Boot)", |d| session(d, |m| m.boot_sha256[0] ^= 1)),
        ("H(Terms)", |d| session(d, |m| m.terms_sha256[0] ^= 1)),
    ];
    for (name, edit) in edits {
        let mut data = good.clone();
        edit(&mut data);
        data.delivery.evidence_sha256 = data.evidence.sha256();
        let (status, answer) = sign_delivered(&s, &data, &lease).await;
        assert_eq!(status, 400, "{name}");
        error_body(&answer, "malformed");
    }
    let mut data = good.clone();
    data.delivery.evidence_sha256[0] ^= 1;
    let (status, answer) = sign_delivered(&s, &data, &lease).await;
    assert_eq!(status, 400);
    error_body(&answer, "malformed");
    assert_eq!(sign_delivered(&s, &good, &lease).await.0, 200);
}

/// S1, S4: the core signs a delivery and its first rekey from installed state and typed requests without
/// input or output of a network: a socket that it opened, to the chain, the daughter or anyone else,
/// would end the request with a panic.
#[test]
fn an_assignment_and_a_delivery_are_signed_without_a_connection() {
    let network = tokio::runtime::Runtime::new().unwrap();
    for own in [terms(seller_wallet(), None), inference_terms()] {
        let s = network.block_on(ready());
        let checkpoint = crate::now() / 1000 - 60;
        let (mut data, lease) = lease_delivered_with(&s, checkpoint, own);
        if data.delivery.manifest.inference.is_some() {
            use_module(&s, &mut data);
        }
        check_offline(&s, data, lease, checkpoint);
    }
}

fn use_module(s: &Sign, data: &mut LeaseDelivered) {
    let boot = &mut data.evidence.boot.record;
    boot.key = BootKey::MachineIdSha256([0x31; 32]);
    boot.placement = Placement::Module {
        module_operator: [0x32; 32],
        order: 7,
        ordering_wallet: seller_wallet(),
        provider: 1,
        hosting_profile_sha256: [0x9d; 32],
    };
    let checkpoint_event = |event_index| sandbox_records::Checkpoint {
        block_id: [0x2b; 32],
        transaction_id: [0x2c; 32],
        event_index,
    };
    data.evidence.module = Some(sandbox_records::ModuleEvidence {
        certification: checkpoint_event(2),
        recording: checkpoint_event(3),
        machine: checkpoint_event(4),
    });
    bind(s, data);
}

fn check_offline(s: &Sign, data: LeaseDelivered, lease: [u8; 64], checkpoint: u64) {
    let none = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    none.block_on(async {
        let connect = tokio::spawn(tokio::net::TcpStream::connect(("127.0.0.1", 1)));
        assert!(connect.await.unwrap_err().is_panic(), "no network here");
        let (status, answer) = sign_assignment(s, &data, &lease).await;
        assert_eq!(status, 200, "{answer}");
        let verify = |answer: &Value, digest: [u8; 32]| {
            assert_eq!(answer.as_object().unwrap().len(), 1);
            let bytes = hex::decode(answer["signature"].as_str().unwrap()).unwrap();
            let signature = Signature::from_slice(&bytes).unwrap();
            miner_key(s).verify_strict(&digest, &signature).unwrap();
        };
        verify(&answer, data.evidence.assignment.sha256());
        let (status, answer) = sign_delivered(s, &data, &lease).await;
        assert_eq!(status, 200, "{answer}");
        let certificate =
            check_delivery_certificate(s, &answer, &data.delivery, &lease, checkpoint);
        // The same request on another tool's socket is refused.
        let body = request("LEASE_DELIVERED", &lease, &data.to_canonical());
        let other = call(&s.other, "POST", "/v1/sandbox/sign", body).await;
        assert_eq!(other.0, 404);

        // S4: use the returned SBC3 in the original carrier for both rekey operations.
        let parts = rekey_parts(data, lease, [0x31; 32], &certificate);
        let start = RekeyStart {
            network: NETWORK,
            lease,
            previous_binding_sha256: parts.delivery.sha256(),
            challenge: [0x84; 32],
        };
        let body = request("REKEY_START", &lease, &start_data(&parts, &start));
        let (status, answer) = call(&s.seller, "POST", "/v1/sandbox/sign", body).await;
        assert_eq!(status, 200, "{answer}");
        verify(&answer, start.sha256());
        let (status, answer) = sign_rekey(s, &parts, &lease).await;
        assert_eq!(status, 200, "{answer}");
        verify(&answer, parts.authorization.sha256());
    });
}
