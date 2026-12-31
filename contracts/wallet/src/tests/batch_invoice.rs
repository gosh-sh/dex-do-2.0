//! W4 / G12: a Wallet stamps only the registration of an invoice list, preserving
//! the miner-signed bytes. Buyer refusal remains the individual TMU5 format.
use super::*;
use tee_market_api::{
    context_preimage, invoice_digest, Certificate, InvoiceArgs, InvoiceList, InvoiceRow,
    RefusalArgs, Tmu5,
};

const MODEL_HASH: Hash = [0x73; 32];

fn supplied_registration() -> Registration {
    Registration {
        miner_pubkey: [0x51; 32],
        tls_spki_sha256: [0x52; 32],
        platform: platform::TDX,
        release_id: [0x53; 32],
        issued_at: 4,
        expires_at: u64::MAX,
    }
}

fn batch(stream: Address, count: u64, is_refusal: bool) -> InvoiceArgs {
    let list = InvoiceList {
        rows: (1..=count)
            .map(|n| {
                InvoiceRow::chat(
                    n,
                    if is_refusal { 0 } else { 1000 + n as u32 },
                    if is_refusal { 0 } else { 20 },
                    if is_refusal { 0 } else { 10 },
                    if is_refusal { 0 } else { 2 },
                    if is_refusal { 0 } else { 3 },
                    37,
                    161,
                    if is_refusal { 3 } else { 1 },
                    0,
                )
            })
            .collect(),
    };
    InvoiceArgs {
        registration: supplied_registration(),
        signature: miner()
            .sign(&invoice_digest(&stream, &MODEL_HASH, &list))
            .to_bytes(),
        list,
    }
}

fn assert_invoice_output(
    out: &MessageOutput,
    args: &SendArgs,
    original: &InvoiceArgs,
    stored: &Registration,
) {
    assert_eq!(out.status_code, 0);
    let [sent] = &out.outbound_intents[..] else {
        panic!("one invoice expected");
    };
    assert_eq!(sent.method_id, method::STREAM_INVOICE);
    assert_eq!(sent.destination, avm(args.to));
    assert_eq!(sent.fuel_fee_shells, args.fuel);
    assert_eq!(sent.extra.len(), args.value.len());
    assert_eq!(sent.extra[0].currency_id, args.value[0].currency_id);
    assert_eq!(sent.extra[0].amount, args.value[0].amount);
    assert_eq!(sent.body.len(), args.body.len());
    assert_eq!(sent.body[..4], args.body[..4]);
    assert_eq!(sent.body[4..4 + REGISTRATION_LEN], stored.to_bytes());
    assert_eq!(
        sent.body[4 + REGISTRATION_LEN..],
        args.body[4 + REGISTRATION_LEN..]
    );
    let received = InvoiceArgs::from_body(&sent.body).unwrap();
    assert_eq!(&received.registration, stored);
    assert_eq!(received.list, original.list);
    assert_eq!(received.signature, original.signature);
    // The stamped registration changes none of the signed G4 bytes.
    assert!(miner()
        .verifying_key()
        .verify_strict(
            &invoice_digest(&args.to, &MODEL_HASH, &received.list),
            &ed25519_dalek::Signature::from_bytes(&received.signature),
        )
        .is_ok());
    assert_eq!(out.callback_intents.len(), usize::from(args.fuel != 0));
    if args.fuel != 0 {
        assert_eq!(out.callback_intents[0].handler_method_id, 1);
    }
    assert_eq!(out.outbound_event_reads.len(), 1);
    assert_eq!(out.outbound_event_reads[0].reads.len(), 3);
}

#[test]
fn signed_batch_invoices_keep_exact_list_and_signature_after_w4_stamp() {
    let state = registered(evidence::VLEK);
    let stored = wallet(&state).registration.unwrap();
    let stream = Address::new([0xab; 32], [0xcd; 32]);
    assert_ne!(stored, supplied_registration());
    for count in [1, 17, 64, 256, 512, 1024] {
        for is_refusal in [false, true] {
            let invoice = batch(stream, count, is_refusal);
            let mut args = send_args(stream, method::STREAM_INVOICE, invoice.to_body());
            assert_eq!(
                args.body.len(),
                4 + REGISTRATION_LEN + 2 + count as usize * if is_refusal { 21 } else { 51 } + 64
            );
            // The owner supplies a reserve, not a purported route. A different
            // destination or future partition never changes the signed values.
            for reserve in [0, 33_000] {
                args.fuel = reserve;
                let out = send(&state, Caller::External(key()), 1, &args, NOW);
                assert_invoice_output(&out, &args, &invoice, &stored);
                if !is_refusal {
                    capture_pricing_wallet(
                        &alloc::format!("invoice_{count}_{reserve}"),
                        &state,
                        1,
                        &args,
                    );
                }
            }
        }
        let invoice = batch(stream, count, false);
        let args = send_args(stream, method::STREAM_INVOICE, invoice.to_body());
        assert_eq!(
            refusal(&send(&fresh(), Caller::External(key()), 1, &args, NOW), 1),
            status::NOT_ACTIVE
        );
        assert_eq!(
            refusal(
                &send(
                    &state,
                    Caller::External(key()),
                    1,
                    &args,
                    stored.expires_at as u32
                ),
                1
            ),
            status::NOT_ACTIVE
        );
    }
    // A body without a complete registration or the ABI length is malformed.
    for body in [
        common::abi_bytes(&[0; REGISTRATION_LEN - 1]),
        vec![0; 3],
        vec![0; 4 + REGISTRATION_LEN],
    ] {
        let args = send_args(stream, method::STREAM_INVOICE, body);
        assert_eq!(
            refusal(&send(&state, Caller::External(key()), 1, &args, NOW), 1),
            status::MALFORMED
        );
    }
}

#[test]
fn individual_buyer_refusal_is_forwarded_without_a_registration() {
    let stream = Address::new([0xab; 32], [0xcd; 32]);
    let n = 7;
    let cert_fields = Tmu5 {
        miner_pubkey: miner().verifying_key().to_bytes(),
        context: sha256(&context_preimage(&stream, n)),
        model_hash: MODEL_HASH,
        usage: Vec::new(),
        first_token_ms: 0,
        generation_ms: 0,
        status: 3,
        code: 0,
    };
    let mut cert = vec![];
    let preimage = cert_fields.preimage();
    cert.extend_from_slice(&preimage);
    cert.extend_from_slice(&miner().sign(&sha256(&preimage)).to_bytes());
    let refusal = RefusalArgs {
        n,
        cert: Certificate(cert),
    };
    let mut args = send_args(stream, method::STREAM_REFUSAL, refusal.to_body());
    let state = fresh();
    assert!(wallet(&state).registration.is_none());
    for reserve in [0, 33_000] {
        args.fuel = reserve;
        let out = send(&state, Caller::External(key()), 1, &args, NOW);
        assert_eq!(out.status_code, 0);
        let [sent] = &out.outbound_intents[..] else {
            panic!("one refusal expected");
        };
        assert_eq!(sent.method_id, method::STREAM_REFUSAL);
        assert_eq!(sent.destination, avm(stream));
        assert_eq!(sent.fuel_fee_shells, reserve);
        assert_eq!(sent.body, args.body);
        assert_eq!(sent.body.len(), 189);
        assert_eq!(RefusalArgs::from_body(&sent.body).unwrap(), refusal);
        assert_eq!(out.callback_intents.len(), usize::from(reserve != 0));
        assert_eq!(out.outbound_event_reads.len(), 1);
        assert_eq!(out.outbound_event_reads[0].reads.len(), 2);
        capture_pricing_wallet(&alloc::format!("buyer_refusal_{reserve}"), &state, 1, &args);
    }
}

#[test]
fn wallet_forwards_largest_variable_invoice_with_exact_native_frame() {
    use tee_market_api::LineCount;
    let state = registered(evidence::VLEK);
    let stored = wallet(&state).registration.unwrap();
    let stream = Address::new([0xab; 32], [0xcd; 32]);
    for (count, used, expected_body) in [(1024, 7, 64695), (529, 17, 65250), (531, 17, 65496)] {
        let list = InvoiceList {
            rows: (1..=count)
                .map(|n| InvoiceRow {
                    n,
                    first_token_ms: 1,
                    generation_ms: 2,
                    status: 1,
                    code: 200,
                    usage: (0..used)
                        .map(|i| LineCount {
                            line: i as u16,
                            count: 1,
                        })
                        .collect(),
                })
                .collect(),
        };
        let invoice = InvoiceArgs {
            registration: supplied_registration(),
            signature: miner()
                .sign(&invoice_digest(&stream, &MODEL_HASH, &list))
                .to_bytes(),
            list,
        };
        let args = send_args(stream, method::STREAM_INVOICE, invoice.to_body());
        assert_eq!(args.body.len(), expected_body);
        assert_eq!(args.to_body().len(), expected_body + 120);
        if args.to_body().len() > tee_market_api::MAX_MESSAGE_BODY {
            // A real network rejects this envelope before the contract; the
            // direct native harness also proves no guest state/send effects.
            assert_eq!(args.to_body().len(), 65_616);
            let out = send(&state, Caller::External(key()), 1, &args, NOW);
            assert_eq!(refusal(&out, 1), status::MALFORMED);
            continue;
        }
        let out = send(&state, Caller::External(key()), 1, &args, NOW);
        assert_invoice_output(&out, &args, &invoice, &stored);
        capture_pricing_wallet(&alloc::format!("v5_film_{count}_{used}"), &state, 1, &args);
    }
}
