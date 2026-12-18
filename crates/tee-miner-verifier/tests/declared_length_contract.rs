//! A length field that claims more bytes than its input holds rejects with the
//! backend's native error before anything of that length is allocated. The AVM
//! contracts run under a measured memory bound (technical specification section
//! 20.4), so such an allocation would trap them instead of returning the error
//! status. Each mutant keeps its input's size and makes one field declare far
//! more than the input holds.
//!
//! `BOUND` is the largest single allocation of the genuine inputs padded to
//! their size bounds, rounded up to the next power of two. The genuine calls
//! allocate at most 9,136 B (Nitro), 9,030 B (SNP) and 131,072 B (TDX) at once.
//! Padded to its bound, a Nitro document (`MAX_NITRO_DOCUMENT_BYTES`, G21) takes
//! 32,768 B at once, and an SNP or TDX attestation (`MAX_ATTESTATION_BYTES`,
//! 262,144 B) its 524,288-character hex wire string: the largest allocation the
//! `genuine_and_padded_inputs_stay_within_the_bound` tests measure. Every other
//! bounded field holds at most 262,144 B, which hex or base64 encodes in no more.
#![cfg(any(feature = "nitro", feature = "snp", feature = "tdx"))]

use serde_json::Value;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::path::PathBuf;
use tee_miner_verifier::{decode_call, verify_call, VerifyError};

const BOUND: usize = 1 << 19;
const KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
#[cfg(any(feature = "snp", feature = "tdx"))]
const AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x23];

/// Records the largest single allocation of the current thread.
struct Largest;

thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

fn record(size: usize) {
    // A thread in teardown has no record left to raise.
    let _ = LARGEST.try_with(|largest| largest.set(largest.get().max(size)));
}

/// A call's error, if any, and the largest single allocation made during it.
type Outcome = (Option<VerifyError>, usize);

fn measured<T>(run: impl FnOnce() -> Result<T, VerifyError>) -> Outcome {
    LARGEST.with(|largest| largest.set(0));
    let error = run().err();
    (error, LARGEST.with(Cell::get))
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/tee-verifier/fixtures")
            .join(name),
    )
    .unwrap()
}

/// A cold verification of the call's wire bytes, decoded as a contract decodes them.
fn verify(call: &Value, now: u64) -> Outcome {
    let bytes = serde_json::to_vec(call).unwrap();
    measured(|| decode_call(&bytes).and_then(|call| verify_call(&call, now)))
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn prepare(call: &Value, now: u64) -> Outcome {
    let bytes = serde_json::to_vec(call).unwrap();
    measured(|| {
        tee_miner_verifier::decode_preparation_call(&bytes)
            .and_then(|call| tee_miner_verifier::prepare_call(&call, now))
    })
}

/// `call` with the hex field at `pointer` decoded, changed and encoded again.
fn with_hex(call: &Value, pointer: &str, change: impl FnOnce(&mut Vec<u8>)) -> Value {
    let mut call = call.clone();
    let field = call.pointer_mut(pointer).unwrap();
    let mut bytes = hex::decode(field.as_str().unwrap()).unwrap();
    change(&mut bytes);
    *field = hex::encode(bytes).into();
    call
}

/// Rewrites the OCTET STRING `04 LL v0 v1 v2 v3` (LL from 4 to 127) after the
/// `occurrence`-th `oid` and an optional critical flag to `04 84 0f ff ff ff`:
/// the same size, now declaring 0x0fff_ffff bytes, der's largest length.
fn claim_length(der: &mut [u8], oid: &[u8], occurrence: usize) {
    let (start, _) = der
        .windows(oid.len())
        .enumerate()
        .filter(|(_, window)| *window == oid)
        .nth(occurrence)
        .expect("OID occurrence");
    let mut at = start + oid.len();
    if der[at..at + 3] == [0x01, 0x01, 0xff] {
        at += 3;
    }
    assert!(der[at] == 0x04 && (4..0x80).contains(&der[at + 1]));
    der[at + 1..at + 6].copy_from_slice(&[0x84, 0x0f, 0xff, 0xff, 0xff]);
}

/// Asserts every entry's native error first, then that none allocated more than `BOUND` at once.
fn assert_rejected(site: &str, error: VerifyError, outcomes: &[(&str, Outcome)]) {
    for (entry, (result, largest)) in outcomes {
        println!("{site}, {entry}: {result:?}, largest single allocation {largest} B");
    }
    for (entry, (result, _)) in outcomes {
        assert_eq!(*result, Some(error), "{site}, {entry}");
    }
    for (entry, (_, largest)) in outcomes {
        assert!(
            *largest <= BOUND,
            "{site}, {entry}: one allocation of {largest} B exceeds {BOUND} B"
        );
    }
}

fn assert_within_bound(input: &str, outcomes: &[(&str, Outcome)]) {
    for (entry, (result, largest)) in outcomes {
        println!("{input}, {entry}: {result:?}, largest single allocation {largest} B");
        assert!(
            *largest <= BOUND,
            "{input}, {entry}: one allocation of {largest} B exceeds {BOUND} B"
        );
    }
}

#[cfg(feature = "nitro")]
mod nitro {
    use super::*;
    use serde_json::json;

    /// The vector `name` called as `nitro_contract.rs` calls it, and its chain time.
    fn vector(name: &str) -> (Value, u64) {
        let vectors: Value =
            serde_json::from_slice(&fixture("aws-nitro-2026-11-07/vectors.json")).unwrap();
        let cases = vectors["cases"].as_array().unwrap();
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        let document = fixture(&format!(
            "aws-nitro-2026-11-07/{}",
            case["document"].as_str().unwrap()
        ));
        let call = json!({
            "v": 1,
            "submission": {"v": 1, "evidence": {"v": 1, "nonce": case["nonce"],
                "key_manifest": vectors["manifests"][case["manifest"].as_str().unwrap()],
                "attestation": hex::encode(document)},
                "collateral": {"kind": "nitro", "data": {}}},
            "policy": {"releases": [], "tdx": {"root_ca_der": "", "modules": [], "xfam": [],
                "mr_config_ids": [], "mr_owners": [], "mr_owner_configs": []},
                "snp": {"platforms": []}, "tcb": {"rules": []}, "provider": {"level": "a"},
                "nitro": case["policy"]},
            "expected_nonce": case["expected_nonce"],
        });
        (call, case["now"].as_u64().unwrap())
    }

    /// keyUsage occurs in document order: in the leaf (`certificate` precedes
    /// `cabundle`), in the pinned root, then in each intermediate.
    fn key_usage_length_claim(occurrence: usize) -> [(&'static str, Outcome); 1] {
        let (call, now) = vector("genuine-prod-n1");
        let call = with_hex(&call, "/submission/evidence/attestation", |document| {
            let count = document
                .windows(KEY_USAGE.len())
                .filter(|w| *w == KEY_USAGE)
                .count();
            assert_eq!(count, 5);
            claim_length(document, KEY_USAGE, occurrence);
        });
        [("verify", verify(&call, now))]
    }

    #[test]
    fn leaf_extension_length_claim() {
        let outcomes = key_usage_length_claim(0);
        assert_rejected(
            "Nitro leaf keyUsage",
            VerifyError::InvalidNitroEvidence,
            &outcomes,
        );
    }

    #[test]
    fn intermediate_extension_length_claim() {
        let outcomes = key_usage_length_claim(2);
        let site = "Nitro first intermediate keyUsage";
        assert_rejected(site, VerifyError::InvalidNitroEvidence, &outcomes);
    }

    #[test]
    fn genuine_and_padded_inputs_stay_within_the_bound() {
        for name in ["genuine-prod-n1", "genuine-padded-to-bound"] {
            let (call, now) = vector(name);
            assert_within_bound(name, &[("verify", verify(&call, now))]);
        }
    }
}

#[cfg(feature = "snp")]
mod snp {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use tee_miner_verifier::MAX_ATTESTATION_BYTES;

    const NOW: u64 = 1_793_318_400;
    /// AMD's productName, 1.3.6.1.4.1.3704.1.2, in the VEK: a 10-byte extension value.
    const PRODUCT_NAME: &[u8] = &[
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x02,
    ];

    fn genuine() -> Value {
        serde_json::from_slice(&fixture("cache_preparation_call.json")).unwrap()
    }

    fn with_base64(call: &Value, pointer: &str, change: impl FnOnce(&mut Vec<u8>)) -> Value {
        let mut call = call.clone();
        let field = call.pointer_mut(pointer).unwrap();
        let mut bytes = STANDARD.decode(field.as_str().unwrap()).unwrap();
        change(&mut bytes);
        *field = STANDARD.encode(bytes).into();
        call
    }

    fn prepare_and_verify(call: &Value) -> [(&'static str, Outcome); 2] {
        let mut verification = call.clone();
        verification["expected_nonce"] = call["submission"]["evidence"]["nonce"].clone();
        [
            ("prepare-collateral", prepare(call, NOW)),
            ("verify", verify(&verification, NOW)),
        ]
    }

    #[test]
    fn vek_extension_length_claim() {
        let pointer = "/submission/collateral/data/vek_der";
        let call = with_base64(&genuine(), pointer, |der| {
            claim_length(der, PRODUCT_NAME, 0)
        });
        let outcomes = prepare_and_verify(&call);
        assert_rejected(
            "SNP VEK productName",
            VerifyError::InvalidSnpEvidence,
            &outcomes,
        );
    }

    #[test]
    fn ask_extension_length_claim() {
        let pointer = "/submission/collateral/data/intermediate_der";
        let call = with_base64(&genuine(), pointer, |der| claim_length(der, KEY_USAGE, 0));
        let outcomes = prepare_and_verify(&call);
        assert_rejected(
            "SNP ASK keyUsage",
            VerifyError::InvalidSnpEvidence,
            &outcomes,
        );
    }

    #[test]
    fn crl_extension_length_claim() {
        let pointer = "/submission/collateral/data/crls_der/0";
        let call = with_base64(&genuine(), pointer, |der| {
            claim_length(der, AUTHORITY_KEY_IDENTIFIER, 0)
        });
        let outcomes = prepare_and_verify(&call);
        assert_rejected(
            "SNP CRL authorityKeyIdentifier",
            VerifyError::InvalidSnpEvidence,
            &outcomes,
        );
    }

    #[test]
    fn genuine_and_padded_inputs_stay_within_the_bound() {
        let padded = with_hex(
            &genuine(),
            "/submission/evidence/attestation",
            |attestation| attestation.resize(MAX_ATTESTATION_BYTES, 0),
        );
        assert_within_bound("SNP genuine", &prepare_and_verify(&genuine()));
        assert_within_bound("SNP padded attestation", &prepare_and_verify(&padded));
    }
}

#[cfg(feature = "tdx")]
mod tdx {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;
    use tee_miner_verifier::{
        decode_cached_call, decode_preparation_call, prepare_call, verify_cached_call,
        MAX_ATTESTATION_BYTES,
    };

    const NOW: u64 = 1_771_459_200;
    const ATTESTATION: &str = "/submission/evidence/attestation";
    const PEM: &[u8] = b"-----BEGIN CERTIFICATE-----";

    /// The Legacy call; its collateral carries the quote's PCK chain, as
    /// `TEE_Market.md` V4 requires of a prepared TDX collateral.
    fn genuine() -> Value {
        let mut call: Value =
            serde_json::from_slice(&fixture("legacy/derived/preparation-call.json")).unwrap();
        let carrier = hex::decode(call.pointer(ATTESTATION).unwrap().as_str().unwrap()).unwrap();
        let end = b"-----END CERTIFICATE-----";
        let last = carrier.windows(end.len()).rposition(|w| w == end).unwrap() + end.len();
        let chain = String::from_utf8(carrier[first_pem(&carrier)..last].to_vec()).unwrap();
        call["submission"]["collateral"]["data"]["pck_certificate_chain"] = (chain + "\n").into();
        call
    }

    /// The first PEM certificate in the carrier, the PCK leaf of the quote's
    /// certification data. The carrier encodes each quote byte below 0x80 as itself.
    fn first_pem(carrier: &[u8]) -> usize {
        carrier
            .windows(PEM.len())
            .position(|window| window == PEM)
            .unwrap()
    }

    /// A cached verification of `call`'s evidence against the genuine prepared collateral.
    fn verify_cached(call: &Value) -> Outcome {
        let preparation = serde_json::to_vec(&genuine()).unwrap();
        let prepared = prepare_call(&decode_preparation_call(&preparation).unwrap(), NOW).unwrap();
        let evidence = &call["submission"]["evidence"];
        let cached = serde_json::to_vec(&json!({
            "v": 1, "evidence": evidence, "cache": STANDARD.encode(&prepared.cache),
            "expected_cache_hash": hex::encode(prepared.cache_hash), "policy": call["policy"],
            "expected_nonce": evidence["nonce"],
        }))
        .unwrap();
        measured(|| decode_cached_call(&cached).and_then(|call| verify_cached_call(&call, NOW)))
    }

    /// The three entry points that decode the quote: preparation, cold and cached verification.
    fn all_entries(call: &Value) -> [(&'static str, Outcome); 3] {
        let mut verification = call.clone();
        verification["expected_nonce"] = call["submission"]["evidence"]["nonce"].clone();
        [
            ("prepare-collateral", prepare(call, NOW)),
            ("verify", verify(&verification, NOW)),
            ("verify-cached", verify_cached(call)),
        ]
    }

    #[test]
    fn quote_certification_data_length_claim() {
        // Certification data type 5 and its u32 size (3,678 B) precede the PEM chain;
        // the size becomes 1 MiB, the largest that dcap-qvl's `Data` accepts.
        let call = with_hex(&genuine(), ATTESTATION, |carrier| {
            let pem = first_pem(carrier);
            assert_eq!(carrier[pem - 6..pem], [5, 0, 0x5e, 0x0e, 0, 0]);
            carrier[pem - 4..pem].copy_from_slice(&1_048_576u32.to_le_bytes());
        });
        let outcomes = all_entries(&call);
        assert_rejected(
            "TDX quote certification data",
            VerifyError::InvalidTdxEvidence,
            &outcomes,
        );
    }

    /// dcap-qvl hands the PCK chain and the CRLs to webpki, whose parser rejects
    /// the claimed length before `x509-cert` or `der` decodes them: these two
    /// guard paths that never allocated by a declared length.
    #[test]
    fn pck_certificate_extension_length_claim() {
        // Preparation authenticates the collateral's chain, whose first
        // certificate is the PCK leaf.
        let mut call = genuine();
        let field = &mut call["submission"]["collateral"]["data"]["pck_certificate_chain"];
        let mut chain = field.as_str().unwrap().as_bytes().to_vec();
        let start = first_pem(&chain) + PEM.len();
        let end = start
            + chain[start..]
                .windows(5)
                .position(|w| w == b"-----")
                .unwrap();
        let text: Vec<usize> = (start..end).filter(|&at| chain[at] != b'\n').collect();
        let mut der = STANDARD
            .decode(text.iter().map(|&at| chain[at]).collect::<Vec<_>>())
            .unwrap();
        claim_length(&mut der, KEY_USAGE, 0);
        let encoded = STANDARD.encode(der);
        assert_eq!(encoded.len(), text.len());
        for (&at, &character) in text.iter().zip(encoded.as_bytes()) {
            chain[at] = character;
        }
        *field = String::from_utf8(chain).unwrap().into();
        let outcomes = [("prepare-collateral", prepare(&call, NOW))];
        assert_rejected(
            "TDX PCK certificate keyUsage",
            VerifyError::InvalidTdxEvidence,
            &outcomes,
        );
    }

    #[test]
    fn pck_crl_extension_length_claim() {
        let pointer = "/submission/collateral/data/pck_crl";
        let call = with_hex(&genuine(), pointer, |der| {
            claim_length(der, AUTHORITY_KEY_IDENTIFIER, 0)
        });
        let outcomes = [("prepare-collateral", prepare(&call, NOW))];
        assert_rejected(
            "TDX PCK CRL authorityKeyIdentifier",
            VerifyError::InvalidTdxEvidence,
            &outcomes,
        );
    }

    #[test]
    fn genuine_and_padded_inputs_stay_within_the_bound() {
        let padded = with_hex(&genuine(), ATTESTATION, |attestation| {
            attestation.resize(MAX_ATTESTATION_BYTES, 0)
        });
        assert_within_bound("TDX genuine", &all_entries(&genuine()));
        assert_within_bound("TDX padded attestation", &all_entries(&padded));
    }
}
