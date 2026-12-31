//! X6.2 and X11.1 byte sizing with pinned public evidence and test-only bindings.

use super::{snp_inputs, tinfoil_capture, TD15EX_COLLATERAL, TD15EX_QUOTE};
use crate::sha256;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::protected::{
    g1_context, seller_connection_sha256, Package, ProtectedRequest, Qualification, PACKAGE_BOUND,
};
use serde_json::{json, Value};
use tee_market_api::{
    codec::{body_bytes, Decode, Encode},
    event, method, protected_offer_preimage, Address, Amount, LineCount, Offer, Prices, Protected,
    ProtectedSell, RateRow, Rates, Registration, SellArgs, SendArgs, Tmu5, REGISTRATION_LEN,
    SHELL_CURRENCY_ID,
};
use tee_miner_provider_api::RECEIPT_ENVELOPE_BYTES;

const MODEL: &str = "test-model";
const REQUEST: u64 = 3;
/// The text of the price list of a chat model.
const LIST_TEXT: &[u8] = br#"{"op":["/chat/completions"]}"#;
const DEAL: [u8; 64] = [0x24; 64];
const BOOK: [u8; 64] = [0x25; 64];
const SELLER: [u8; 64] = [0x26; 64];

// Native limits at acki-nacki 11451d4a83c8 and SDK 072352bac1c6.
const NATIVE_BODY_BYTES: usize = 65_536;
const NATIVE_EVENT_BYTES: usize = 500;

fn signed_receipt(payload: &[u8], key: &SigningKey) -> Vec<u8> {
    let preimage = [b"tee-miner/v1/receipt\0".as_slice(), payload].concat();
    let signature = hex::encode(key.sign(&sha256(&preimage)).to_bytes());
    format!(
        r#"{{"payload":"{}","sig":"{signature}"}}"#,
        STANDARD.encode(payload)
    )
    .into_bytes()
}

fn receipt_scenarios(key: &SigningKey, request: [u8; 32], response: [u8; 32]) -> [Vec<u8>; 2] {
    let signer = key.verifying_key().to_bytes();
    let context = g1_context(&DEAL, REQUEST);
    let preimage = Tmu5 {
        miner_pubkey: signer,
        context,
        model_hash: sha256(MODEL.as_bytes()),
        first_token_ms: 7,
        generation_ms: 9,
        status: 1,
        code: 200,
        usage: vec![
            LineCount { line: 0, count: 10 },
            LineCount { line: 4, count: 5 },
        ],
    }
    .preimage();
    let mut payload = json!({
        "v": 1,
        "type": "receipt",
        "signer": hex::encode(signer),
        "request_id": hex::encode([0x22; 16]),
        "tool": "seller",
        "context": hex::encode(context),
        "profile": "size-test",
        "model": MODEL,
        "model_reported": null,
        "upstream_id": null,
        "http_status": 200,
        "stream": false,
        "complete": true,
        "ended_by_seller": false,
        "certified": true,
        "input_tokens": 10,
        "cached_tokens": 0,
        "output_tokens": 5,
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        "provenance": null,
        "request_sha256": hex::encode(request),
        "response_sha256": hex::encode(response),
        "started_at": 1_791_000_000_000_u64,
        "first_token_at": 1_791_000_000_007_u64,
        "finished_at": 1_791_000_000_009_u64,
        "certificate": {
            "preimage": hex::encode(&preimage),
            "sig": hex::encode(key.sign(&sha256(&preimage)).to_bytes()),
        },
    });
    let ordinary = signed_receipt(&serde_json::to_vec(&payload).unwrap(), key);
    // The full envelope has 23 syntax bytes, a hex signature of 128 bytes,
    // and a Base64 payload in quanta of four bytes. Its last fitting size is
    // 65,535 bytes. Pad a legal JSON object to that exact boundary.
    let max_payload = (RECEIPT_ENVELOPE_BYTES - 151) / 4 * 3;
    payload["usage"]["padding"] = json!("");
    let overhead = serde_json::to_vec(&payload).unwrap().len();
    payload["usage"]["padding"] = json!("a".repeat(max_payload - overhead));
    let maximal = signed_receipt(&serde_json::to_vec(&payload).unwrap(), key);
    [ordinary, maximal]
}

fn sell_body_sizes(
    qualification: &Qualification,
    key: &SigningKey,
    registration: Registration,
    evidence: &[u8],
) -> (usize, usize, usize) {
    let wallet_pubkey = [0x31; 32];
    let book = Address(qualification.book);
    let mut rates = Rates::from_chat(vec![RateRow {
        up_to: 4096,
        prices: Prices {
            input: 10,
            cached: 5,
            write_short: 10,
            write_long: 10,
            output: 20,
        },
    }]);
    rates.text_sha256 = sha256(LIST_TEXT);
    let mut sell = SellArgs {
        wallet_pubkey,
        registration,
        offer: Offer {
            rates,
            text: LIST_TEXT.to_vec(),
            provider: qualification.provider.as_bytes().to_vec(),
        },
        signed_at: registration.issued_at,
        boost_previous_signed_at: 0,
        boost_through: 0,
        add_slots: 1,
        slot_backing: 1,
        expires_at: registration.expires_at,
        offer_sig: [0; 64],
        protected: Some(ProtectedSell {
            protected: Protected {
                tee_profile_sha256: qualification.tee_profile_sha256,
                offer_evidence_sha256: qualification.evidence_sha256,
            },
            evidence: evidence.to_vec(),
        }),
    };
    let preimage = protected_offer_preimage(&sell, &book).unwrap();
    sell.offer_sig = key.sign(&sha256(&preimage)).to_bytes();
    let book_body = sell.to_body();

    // W1 carries one nonzero SHELL amount. Model W4's existing stamp over
    // the sender's placeholders and check the entire original opening.
    let mut unstamped = book_body.clone();
    unstamped[4..4 + 32 + REGISTRATION_LEN].fill(0);
    let wallet_body = SendArgs {
        to: book,
        method: method::MARKET_SELL,
        value: vec![Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: 1,
        }],
        fuel: 1,
        body: unstamped,
    }
    .to_body();
    let mut nested = SendArgs::from_body(&wallet_body).unwrap().body;
    nested[4..36].copy_from_slice(&wallet_pubkey);
    nested[36..36 + REGISTRATION_LEN].copy_from_slice(&registration.to_bytes());
    assert!(nested == book_body);
    assert!(SellArgs::from_body(&nested).unwrap() == sell);
    (
        body_bytes(&nested).unwrap().len(),
        nested.len(),
        wallet_body.len(),
    )
}

#[test]
fn genuine_evidence_sizes_against_protected_wire_bounds() {
    const HOPPER: &[u8] = include_bytes!("../../tests/fixtures/detached-eat-hopper.json");
    const JWKS: &[u8] = include_bytes!("../../tests/fixtures/jwks-hopper.json");
    const PRIVATEMODE: &[u8] = include_bytes!("../../tests/fixtures/attestation-document.json");
    const SIGSTORE: &[u8] = include_bytes!("../../tests/fixtures/sigstore_bundle_fixture.json");

    let (_, _, tinfoil_report) = tinfoil_capture();
    let (_, collateral) = snp_inputs();
    let tinfoil_snp = [
        tinfoil_report.as_slice(),
        &collateral.vek_der,
        &collateral.intermediate_der,
        &collateral.ark_der,
        &collateral.crls_der[0],
    ]
    .concat();
    let privatemode: Value = serde_json::from_slice(PRIVATEMODE).unwrap();
    let privatemode_snp = STANDARD
        .decode(privatemode["raw_attestation_doc"].as_str().unwrap())
        .unwrap();
    let hopper_with_jwks = [HOPPER, JWKS].concat();
    let td15ex = [TD15EX_QUOTE, TD15EX_COLLATERAL].concat();

    // Pin raw SHA-256, raw bytes, complete qualify body, complete package
    // with an ordinary and largest encodable native envelope, and W1 fit.
    let fixtures: [(_, &[u8], _, _, _); 7] = [
        (
            "Hopper EAT",
            HOPPER,
            "9a535f4f0f1514a31664fe3763c5d3e44bee16e492b4a04a82bf7059abc7705e",
            [27_364, 56_356, 60_844, 188_380],
            true,
        ),
        (
            "Hopper EAT + JWKS",
            &hopper_with_jwks,
            "cd12db64164daee01d1df3dc4c85a516310168401a6a290e1003fcb1f58ba56e",
            [29_917, 61_462, 65_950, 193_486],
            true,
        ),
        (
            "TD15Ex quote + collateral",
            &td15ex,
            "d3204640c7d34bb89b7db28c688727190218c1e2abfd6564d4f691dd07867a16",
            [29_494, 60_616, 65_104, 192_640],
            true,
        ),
        (
            "Tinfoil SNP + chain + CRL",
            &tinfoil_snp,
            "7bf922dca851d2aab0e22ebfec077b5ec3c673257fd21dcdfd327b4c2ae5df34",
            [6_737, 15_102, 19_590, 147_126],
            true,
        ),
        (
            "Privatemode SNP carrier",
            &privatemode_snp,
            "0c0e6c94cefeab5adf85a658b664efd9efcc56947f7bfdf62debca1ff51e3d47",
            [6_637, 14_902, 19_390, 146_926],
            true,
        ),
        (
            "Privatemode coordinator document",
            PRIVATEMODE,
            "3536768bd5beda2b44aa6f5e1c6179486cf0086d05acbd18c1b21485fe2fda31",
            [157_532, 316_692, 321_180, 448_716],
            false,
        ),
        (
            "Sigstore bundle",
            SIGSTORE,
            "92db672484f1edbe9c7d03e72d4726aea1e98e03c65803e82e47a56b1b6eb927",
            [21_848, 45_324, 49_812, 177_348],
            true,
        ),
    ];

    let key = SigningKey::from_bytes(&[0x21; 32]);
    let request = sha256(b"X6 size-test request");
    let response = sha256(b"X6 size-test response");
    let receipts = receipt_scenarios(&key, request, response);
    assert_eq!(RECEIPT_ENVELOPE_BYTES, 65_536);
    assert_eq!(receipts.each_ref().map(Vec::len), [1_767, 65_535]);
    assert!(receipts[1].len() <= RECEIPT_ENVELOPE_BYTES);
    assert!(receipts[1].len() + 4 > RECEIPT_ENVELOPE_BYTES);
    assert_eq!(PACKAGE_BOUND, 2_097_152);

    let origin = "https://example.com/";
    let endpoint = format!("{origin}{}", "p".repeat(255 - origin.len()));
    let registration = Registration {
        miner_pubkey: key.verifying_key().to_bytes(),
        tls_spki_sha256: [0x32; 32],
        platform: tee_market_api::platform::SNP,
        release_id: [0x33; 32],
        issued_at: 1_791_000_000,
        expires_at: 1_791_003_600,
    };
    for (name, evidence, digest, [raw, qualify, package, maximal], fits_native) in fixtures {
        let qualification = Qualification {
            network: [0x27; 32],
            deal: DEAL,
            book: BOOK,
            seller_wallet: SELLER,
            provider: endpoint.clone(),
            model: MODEL.into(),
            registration_sha256: sha256(&registration.to_bytes()),
            seller_tls_spki_sha256: registration.tls_spki_sha256,
            seller_connection_sha256: seller_connection_sha256(&[0x34; 32]),
            tee_profile_sha256: sha256(b"X6 size-test profile identity"),
            upstream_session_sha256: sha256(b"X6 size-test session"),
            evidence_sha256: sha256(evidence),
            challenge: [0x35; 32],
        };
        assert_eq!(hex::encode(qualification.evidence_sha256), digest, "{name}");
        assert_eq!(evidence.len(), raw, "{name}");
        let binding = qualification.canonical().unwrap();
        let signature = hex::encode(qualification.sign(&key).unwrap().to_bytes());
        // The enclosing qualify response is private to tee-miner. Use
        // qualified.rs's exact wrapper around the records encoder.
        let evidence_hex = hex::encode(evidence);
        let body = format!(
            r#"{{"binding":{binding},"evidence":"{evidence_hex}","signature":"{signature}"}}"#
        );
        assert_eq!(body.len(), qualify, "{name}");
        assert!(body.len() <= PACKAGE_BOUND, "{name}");

        for (native_receipt, expected_size) in receipts.iter().zip([package, maximal]) {
            let protected = ProtectedRequest {
                network: qualification.network,
                deal: DEAL,
                request: REQUEST,
                qualification_sha256: qualification.sha256().unwrap(),
                tee_profile_sha256: qualification.tee_profile_sha256,
                request_sha256: request,
                response_sha256: Some(response),
                receipt_sha256: sha256(native_receipt),
                provider_receipt_sha256: None,
            };
            let complete = Package {
                evidence: evidence.to_vec(),
                native_receipt: native_receipt.clone(),
                signature: hex::encode(key.sign(&protected.sha256()).to_bytes()),
                protected,
                provider_receipt: None,
                qualification: qualification.clone(),
                qualification_signature: signature.clone(),
            };
            assert!(complete.bound(&registration.miner_pubkey), "{name}");
            let encoded = complete.canonical().unwrap();
            assert_eq!(encoded.len(), expected_size, "{name}");
            assert!(encoded.len() <= PACKAGE_BOUND, "{name}");
        }

        let (sell, book_body, wallet_body) =
            sell_body_sizes(&qualification, &key, registration, evidence);
        assert_eq!(
            (sell, book_body, wallet_body),
            (731 + raw, 735 + raw, 855 + raw),
            "{name}"
        );
        assert_eq!(book_body <= NATIVE_BODY_BYTES, fits_native, "{name}");
        assert_eq!(wallet_body <= NATIVE_BODY_BYTES, fits_native, "{name}");
        println!(
            "{name}: raw={raw}, hex={}, qualify={qualify}, package={package}, package_max={maximal}, sell={sell}, book={book_body}, wallet={wallet_body}, native_fit={fits_native}",
            evidence_hex.len()
        );
    }

    // X11.1 event value bytes: one topic, the field names, and the fixed
    // values in Book's tee.offer.protected event. Evidence stays in the input.
    let fields = [
        ("offer_sha256", 32),
        ("provider", 32),
        ("seller_wallet", 64),
        ("signed_at", 8),
    ];
    let event_bytes = event::OFFER_PROTECTED.len()
        + BOOK.len()
        + fields
            .iter()
            .map(|(name, size)| name.len() + size)
            .sum::<usize>();
    assert_eq!(event_bytes, 261);
    assert!(event_bytes <= NATIVE_EVENT_BYTES);
}
