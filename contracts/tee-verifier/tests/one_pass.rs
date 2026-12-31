//! Technical specification section 20.4: the verification of an ECDSA signature computes the sum of
//! its two scalar products in one pass. The four calls here differ only in the numbers r and s of the
//! platform's own signature over the digest z. They choose the scalars z/s and r/s, each of them 1 or
//! as long as the order of the curve. On the built module `runtime/run.py` compares their FUEL: a
//! second long scalar costs its additions, and no second chain of doublings.
mod support;

use avm_contract_sdk::{decode_message_input, Contract};
use sha2::Digest;
use support::*;
use tee_verifier_contract::TeeVerifier;

/// z, r and s of the signature of the document `[protected header, {}, payload, signature]`, highest
/// byte first. RFC 9052 section 4.4 signs the header and the payload as the document encodes them.
#[cfg(feature = "nitro")]
fn signature(document: &[u8]) -> [Vec<u8>; 3] {
    let (signed, numbers) = document.split_at(document.len() - 96);
    assert_eq!((signed[1], signed[6]), (0x44, 0xa0));
    let z = sha2::Sha384::new()
        .chain_update(b"\x84\x6aSignature1")
        .chain_update(&signed[1..6])
        .chain_update([0x40])
        .chain_update(&signed[7..signed.len() - 2])
        .finalize();
    [z.to_vec(), numbers[..48].to_vec(), numbers[48..].to_vec()]
}

/// The same for the report of the processor and for the quote.
#[cfg(any(feature = "snp", feature = "tdx"))]
fn signature(attestation: &[u8]) -> [Vec<u8>; 3] {
    #[derive(serde::Deserialize)]
    struct Attestation {
        platform: Platform,
    }
    #[derive(serde::Deserialize)]
    struct Platform {
        data: Evidence,
    }
    #[derive(serde::Deserialize)]
    struct Evidence {
        #[serde(alias = "quote")]
        report: Vec<u8>,
    }
    let attestation: Attestation = rmp_serde::from_slice(attestation).unwrap();
    let report = attestation.platform.data.report;
    if cfg!(feature = "tdx") {
        let z = sha2::Sha256::digest(&report[..632]);
        return [
            z.to_vec(),
            report[636..668].to_vec(),
            report[668..700].to_vec(),
        ];
    }
    let number = |at: usize| report[at..at + 48].iter().rev().copied().collect();
    let z = sha2::Sha384::digest(&report[..0x2a0]);
    [z.to_vec(), number(0x2a0), number(0x2e8)]
}

/// r and s as the attestation holds them. The report of the processor gives each number 72 bytes,
/// lowest byte first. MessagePack writes each byte of a report or a quote as an integer.
fn held(numbers: [&[u8]; 2]) -> String {
    if cfg!(feature = "nitro") {
        return hex::encode(numbers.concat());
    }
    let mut bytes = numbers.concat();
    if cfg!(feature = "snp") {
        let slot = |number: &[u8]| [vec![0; 24], number.to_vec()].concat();
        bytes = numbers.map(slot).concat();
        bytes.chunks_mut(72).for_each(<[u8]>::reverse);
    }
    let integer = |byte: &u8| hex::encode(rmp_serde::to_vec(byte).unwrap());
    bytes.iter().map(integer).collect()
}

#[test]
fn only_the_genuine_numbers_verify_with_scalars_of_every_length() {
    let mut f = Fixture::new();
    let nonce = f.challenge(report_sender(), 0);
    #[cfg(feature = "snp")]
    let (admit, call, refusal) = (
        serde_json::json!({"release_id":hex::encode(RELEASE),"measurements":snp_measurements(),"csp_ids":[],"module":false}),
        snp_verify(nonce, synthetic::ReportCase::Good),
        tee_miner_verifier::VerifyError::InvalidSnpEvidence,
    );
    #[cfg(feature = "tdx")]
    let (fixture, refusal) = (
        tdx_fixture(nonce),
        tee_miner_verifier::VerifyError::InvalidTdxEvidence,
    );
    #[cfg(feature = "nitro")]
    let (fixture, refusal) = (
        module_report(nonce),
        tee_miner_verifier::VerifyError::InvalidNitroEvidence,
    );
    #[cfg(not(feature = "snp"))]
    let (admit, call) = (fixture["admit"].clone(), fixture["verify"].clone());
    assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);

    let attestation = call["evidence"]["attestation"].as_str().unwrap();
    let [z, r, s] = signature(&hex::decode(attestation).unwrap());
    let genuine = held([&r, &s]);
    assert_eq!(attestation.matches(&genuine).count(), 1);
    for (name, numbers) in [
        ("scalars: none long", [&z, &z]),
        ("scalars: first long", [&s, &s]),
        ("scalars: second long", [&r, &z]),
        ("scalars: both long", [&s, &r]),
    ] {
        let mut call = call.clone();
        let chosen = held(numbers.map(Vec::as_slice));
        call["evidence"]["attestation"] = attestation.replace(&genuine, &chosen).into();
        let body = abi(&json_bytes(&call).unwrap());
        let mut frame = frame(&f.state, report_sender(), "tee.verify", &body, f.now, false);
        if cfg!(feature = "nitro") {
            owner::attach_event(
                &mut frame,
                286 + f.state.len(),
                owner::Module::new().address,
                &owner::proof(0x11),
            );
        }
        let output = if stand::enabled() {
            stand::invoke_as(&frame, false, name).0
        } else {
            TeeVerifier::process_message(decode_message_input(&frame).unwrap())
        };
        result(&output, report_sender(), 1200 + refusal as u64);
    }
    result(
        &f.call(report_sender(), "tee.verify", &call),
        report_sender(),
        0,
    );
}
