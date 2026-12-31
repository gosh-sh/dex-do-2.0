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
//!
//! The same allocator shows that a call reads each input document once
//! (section 20.4).
#![cfg(any(feature = "nitro", feature = "snp", feature = "tdx"))]

#[cfg(any(feature = "snp", feature = "tdx"))]
use base64::{engine::general_purpose::STANDARD, Engine};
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
    /// A layout and the number of its allocations.
    static COUNTED: Cell<(Layout, usize)> = const { Cell::new((Layout::new::<()>(), 0)) };
}

unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

fn record(layout: Layout) {
    // A thread in teardown has no record left to raise.
    let _ = LARGEST.try_with(|largest| largest.set(largest.get().max(layout.size())));
    let _ = COUNTED.try_with(|counted| {
        let (wanted, times) = counted.get();
        counted.set((wanted, times + usize::from(layout == wanted)));
    });
}

/// A call's error, if any, and the largest single allocation made during it.
type Outcome = (Option<VerifyError>, usize);

fn measured<T>(run: impl FnOnce() -> Result<T, VerifyError>) -> Outcome {
    LARGEST.with(|largest| largest.set(0));
    let error = run().err();
    (error, LARGEST.with(Cell::get))
}

/// How often `run` allocates room for exactly `places` values of the type `T`.
fn allocations<T>(places: usize, run: impl FnOnce()) -> usize {
    COUNTED.with(|counted| counted.set((Layout::array::<T>(places).unwrap(), 0)));
    run();
    COUNTED.with(Cell::get).1
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/tee-verifier/fixtures")
            .join(name),
    )
    .unwrap()
}

/// The recorded call `name` with a current manifest, which its genuine report does not name.
#[cfg(any(feature = "snp", feature = "tdx"))]
fn unbound(name: &str) -> Value {
    let mut call: Value = serde_json::from_slice(&fixture(name)).unwrap();
    let vectors = fixture("synthetic-https-v2/manifest_v2_vectors.json");
    let vectors: Value = serde_json::from_slice(&vectors).unwrap();
    let manifest = vectors["cases"][0]["manifest"].as_str().unwrap();
    call["submission"]["evidence"]["key_manifest"] = STANDARD.encode(manifest).into();
    call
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

/// The wire bytes of a verification of `call`'s evidence against the prepared collateral of `genuine`.
#[cfg(any(feature = "snp", feature = "tdx"))]
fn cached(genuine: &Value, call: &Value, now: u64) -> Vec<u8> {
    let preparation = serde_json::to_vec(genuine).unwrap();
    let preparation = tee_miner_verifier::decode_preparation_call(&preparation).unwrap();
    let prepared = tee_miner_verifier::prepare_call(&preparation, now).unwrap();
    let evidence = &call["submission"]["evidence"];
    serde_json::to_vec(&serde_json::json!({
        "v": 1, "evidence": evidence, "cache": STANDARD.encode(&prepared.cache),
        "expected_cache_hash": hex::encode(prepared.cache_hash), "policy": call["policy"],
        "expected_nonce": evidence["nonce"],
    }))
    .unwrap()
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn verify_cached(cached: &[u8], now: u64) -> Outcome {
    measured(|| {
        tee_miner_verifier::decode_cached_call(cached)
            .and_then(|call| tee_miner_verifier::verify_cached_call(&call, now))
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

    /// A parse copies the certificate's public key, an uncompressed point of P-384 (97 bytes).
    #[test]
    fn each_certificate_is_parsed_once() {
        for (name, certificates) in [("genuine-prod-n1", 5), ("test-root-eight-certificates", 8)] {
            let (call, now) = vector(name);
            let keys = allocations::<u8>(97, || assert_eq!(verify(&call, now).0, None));
            assert_eq!(keys, certificates, "{name}");
        }
    }

    /// One function reads the document, its COSE structure and the CBOR payload in it. It collects the
    /// certificates of the authorities into a list, which has four places for the four of this document.
    #[test]
    fn the_document_is_read_once() {
        let (call, now) = vector("genuine-prod-n1");
        let lists = allocations::<&[u8]>(4, || assert_eq!(verify(&call, now).0, None));
        assert_eq!(lists, 1);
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
    use der::Decode;
    use sev::{firmware::guest::AttestationReport, parser::ByteParser};
    use tee_miner_verifier::{decode_preparation_call, prepare_call, MAX_ATTESTATION_BYTES};
    use x509_cert::{crl::CertificateList, name::RelativeDistinguishedName, Certificate};

    const NOW: u64 = 1_793_318_400;
    /// AMD's productName, 1.3.6.1.4.1.3704.1.2, in the VEK: a 10-byte extension value.
    const PRODUCT_NAME: &[u8] = &[
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x02,
    ];

    fn genuine() -> Value {
        unbound("cache_preparation_call.json")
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

    /// A parse collects the six parts of each of AMD's names one by one, into a list that grows from
    /// four places to eight. A copy of a certificate takes just the six places, so only a parse makes
    /// the list of eight.
    #[test]
    fn each_certificate_and_revocation_list_is_parsed_once() {
        let lists = |run: &dyn Fn()| allocations::<RelativeDistinguishedName>(8, run);
        let mut call = genuine();
        // Its report does not reach this least TCB, so a verification ends right after the chain.
        call["policy"]["snp"]["platforms"][0]["min_reported_tcb"]["snp"] = 255.into();
        let data = &call["submission"]["collateral"]["data"];
        let der = |field: &Value| STANDARD.decode(field.as_str().unwrap()).unwrap();
        let crl = der(&data["crls_der"][0]);
        let mut once = lists(&|| drop(CertificateList::from_der(&crl).unwrap()));
        assert_eq!(once, 1);
        for name in ["ark_der", "intermediate_der", "vek_der"] {
            let raw = der(&data[name]);
            let certificate = Certificate::from_der(&raw).unwrap();
            assert_eq!(lists(&|| drop(certificate.clone())), 0, "{name}");
            once += lists(&|| drop(Certificate::from_der(&raw).unwrap()));
        }
        assert_eq!(once, 7);
        let preparation = decode_preparation_call(&serde_json::to_vec(&call).unwrap()).unwrap();
        call["expected_nonce"] = call["submission"]["evidence"]["nonce"].clone();
        let verification = decode_call(&serde_json::to_vec(&call).unwrap()).unwrap();
        let prepared = lists(&|| assert!(prepare_call(&preparation, NOW).is_ok()));
        let verified = lists(&|| {
            let outcome = verify_call(&verification, NOW).map(|_| ());
            assert_eq!(outcome, Err(VerifyError::PolicyRejected));
        });
        assert_eq!((prepared, verified), (once, once));
    }

    /// The envelope gives the report up in one copy, and a reading of the report makes another one. A
    /// preparation of the collateral needs no reading of the report.
    #[test]
    fn the_report_and_its_envelope_are_read_once() {
        let copies = |run: &dyn Fn()| allocations::<u8>(1184, run);
        let report = fixture("dstack/snp_v3_report.bin");
        let read = copies(&|| assert!(AttestationReport::from_bytes(&report).is_ok()));
        assert_eq!(read, 1);

        let mut call = genuine();
        let cached = cached(&call, &call, NOW);
        let prepared = copies(&|| assert_eq!(prepare(&call, NOW).0, None));
        call["expected_nonce"] = call["submission"]["evidence"]["nonce"].clone();
        // The key manifest, which this genuine report does not name, is bound last.
        let unbound = Some(VerifyError::InvalidBinding);
        let verified = copies(&|| assert_eq!(verify(&call, NOW).0, unbound));
        let repeated = copies(&|| assert_eq!(verify_cached(&cached, NOW).0, unbound));
        assert_eq!((prepared, verified, repeated), (1, 2, 2));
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
    use dcap_qvl::{QeIdentity, QeTcbLevel, TcbInfo};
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
        let mut call = unbound("legacy/derived/preparation-call.json");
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

    /// The three entry points that decode the quote: preparation, cold and cached verification.
    fn all_entries(call: &Value) -> [(&'static str, Outcome); 3] {
        let mut verification = call.clone();
        verification["expected_nonce"] = call["submission"]["evidence"]["nonce"].clone();
        [
            ("prepare-collateral", prepare(call, NOW)),
            ("verify", verify(&verification, NOW)),
            (
                "verify-cached",
                verify_cached(&cached(&genuine(), call, NOW), NOW),
            ),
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

    /// A reading of the quote copies the 4,300 bytes behind its signed part. A reading of the TCB info
    /// collects the levels of its two modules, and one of the QE identity its own levels, each into a
    /// list of four places of the same size.
    #[test]
    fn the_quote_the_tcb_info_and_the_qe_identity_are_read_once() {
        let lists = |run: &dyn Fn()| allocations::<QeTcbLevel>(4, run);
        let mut call = genuine();
        let text = |name: &str| call["submission"]["collateral"]["data"][name].clone();
        let (tcb_info, qe_identity) = (text("tcb_info"), text("qe_identity"));
        let tcb_levels = lists(&|| {
            serde_json::from_str::<TcbInfo>(tcb_info.as_str().unwrap()).unwrap();
        });
        let qe_levels = lists(&|| {
            serde_json::from_str::<QeIdentity>(qe_identity.as_str().unwrap()).unwrap();
        });
        assert_eq!((tcb_levels, qe_levels), (2, 1));

        let preparation = decode_preparation_call(&serde_json::to_vec(&call).unwrap()).unwrap();
        let cached = decode_cached_call(&cached(&call, &call, NOW)).unwrap();
        call["expected_nonce"] = call["submission"]["evidence"]["nonce"].clone();
        let call = decode_call(&serde_json::to_vec(&call).unwrap()).unwrap();
        // The key manifest, which this genuine quote does not name, is bound last.
        let unbound = Some(VerifyError::InvalidBinding);
        let prepare = || assert!(prepare_call(&preparation, NOW).is_ok());
        let verify = || assert_eq!(verify_call(&call, NOW).err(), unbound);
        assert_eq!((lists(&prepare), lists(&verify)), (3, 3));
        // The preparation leaves the other two documents to a cached verification.
        let verify_cached = || assert_eq!(verify_cached_call(&cached, NOW).err(), unbound);
        for run in [&prepare as &dyn Fn(), &verify, &verify_cached] {
            assert_eq!(allocations::<u8>(4300, run), 1);
        }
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
