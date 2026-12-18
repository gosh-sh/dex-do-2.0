//! AWS Nitro Enclaves attestation documents (technical section 22): one strict
//! reading of the COSE_Sign1 bytes, the certificate chain to the AWS root pinned
//! in policy, and the measurement and miner-key bindings.

use der::{
    asn1::{ObjectIdentifier, UintRef},
    Decode, Encode, Sequence,
};
use p384::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use sha2::{digest::Output, Digest, Sha256, Sha384};
use x509_cert::{
    ext::pkix::{BasicConstraints, KeyUsage},
    Certificate, Version,
};

use crate::{
    binding::verify_manifest, bounds::at_most, check_provider, lookup_policy, EvidenceEnvelope,
    HardwareIdentity, Platform, ReleaseLookup, ReleaseResolver, VerificationContext,
    VerificationPolicy, VerifiedTee, VerifyError, MAX_NITRO_CERTIFICATES, MAX_NITRO_CERT_BYTES,
    MAX_NITRO_DOCUMENT_BYTES,
};

const MALFORMED: VerifyError = VerifyError::MalformedInput;
const INVALID: VerifyError = VerifyError::InvalidNitroEvidence;
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
/// Payload keys of the AWS format; the first six are required.
const KEYS: [&str; 9] = [
    "module_id",
    "digest",
    "timestamp",
    "pcrs",
    "certificate",
    "cabundle",
    "public_key",
    "user_data",
    "nonce",
];

pub(crate) fn verify(
    evidence: &EvidenceEnvelope,
    policy: &VerificationPolicy,
    context: &VerificationContext,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<VerifiedTee, VerifyError> {
    at_most(evidence.attestation.len(), MAX_NITRO_DOCUMENT_BYTES)?;
    // Without a pinned root and an admitted list nothing is admitted.
    let admitted = policy.nitro.as_ref().ok_or(VerifyError::PolicyRejected)?;
    let document = parse(&evidence.attestation)?;
    let chain = verify_chain(
        &document.cabundle,
        document.certificate,
        &admitted.root_sha256,
    )?;
    let (r, s) = document.signature.split_at(48);
    let signature = Signature::from_scalars(
        <[u8; 48]>::try_from(r).map_err(|_| MALFORMED)?,
        <[u8; 48]>::try_from(s).map_err(|_| MALFORMED)?,
    )
    .map_err(|_| INVALID)?;
    chain
        .leaf
        .verify_prehash(
            &sig_structure_digest(document.protected, document.payload),
            &signature,
        )
        .map_err(|_| INVALID)?;
    // Times only qualify an authenticated chain, the root included.
    if context.now_seconds < chain.latest_not_before
        || context.now_seconds > chain.earliest_not_after
    {
        return Err(VerifyError::ExpiredEvidence);
    }
    // A debug-mode enclave reports zero PCR0 to PCR2.
    if document
        .pcrs
        .iter()
        .any(|pcr| pcr.iter().all(|byte| *byte == 0))
    {
        return Err(VerifyError::PolicyRejected);
    }
    let pcr0: [u8; 48] = document.pcrs[0].try_into().map_err(|_| MALFORMED)?;
    let release_id = Sha256::digest(pcr0).into();
    let matched = lookup_policy(lookup, ReleaseLookup::Nitro { release_id, pcr0 })?;
    let admitted = matched
        .as_ref()
        .unwrap_or(policy)
        .nitro
        .as_ref()
        .ok_or(VerifyError::PolicyRejected)?;
    if !admitted.pcr0.contains(&pcr0) {
        return Err(VerifyError::MeasurementRejected);
    }
    let manifest = verify_manifest(evidence, context)?;
    let [public_key, user_data, nonce] = document.binding;
    if user_data != Some(&manifest.key_manifest_hash[..])
        || nonce != Some(&context.expected_nonce[..])
        || public_key != Some(&manifest.kem[..])
    {
        return Err(VerifyError::InvalidBinding);
    }
    let identity = HardwareIdentity::Nitro;
    check_provider(&identity, &policy.provider)?;
    Ok(VerifiedTee {
        v: 1,
        platform: Platform::Nitro,
        hw_identity: identity,
        release_id,
        miner_pubkey: manifest.miner_pubkey,
        key_manifest_hash: manifest.key_manifest_hash,
        tool_keys: manifest.tool_keys,
        tcb_status: "NotApplicable".to_owned(),
        collateral_expires_at: chain.earliest_not_after,
        attestation_hash: Sha256::digest(&evidence.attestation).into(),
    })
}

struct Document<'a> {
    protected: &'a [u8],
    payload: &'a [u8],
    signature: &'a [u8],
    /// PCR0, PCR1 and PCR2, 48 bytes each.
    pcrs: [&'a [u8]; 3],
    certificate: &'a [u8],
    cabundle: Vec<&'a [u8]>,
    /// `public_key`, `user_data` and `nonce`; `None` when null or absent.
    binding: [Option<&'a [u8]>; 3],
}

/// An untagged COSE_Sign1 with the protected header `{1: -35}` (ES384), an
/// empty unprotected header, an attached payload and a 96-byte signature.
fn parse(raw: &[u8]) -> Result<Document<'_>, VerifyError> {
    let mut reader = Reader { bytes: raw, at: 0 };
    let length = reader.array()?;
    if length.is_some_and(|length| length != 4) {
        return Err(MALFORMED);
    }
    let protected = reader.bytes()?;
    let mut header = Reader {
        bytes: protected,
        at: 0,
    };
    let mut entries = header.map()?;
    if !header.more(&mut entries)?
        || !matches!(header.item()?, Item::Unsigned(1))
        || !matches!(header.item()?, Item::Negative(34))
        || header.more(&mut entries)?
    {
        return Err(MALFORMED);
    }
    header.end()?;
    let mut unprotected = reader.map()?;
    if reader.more(&mut unprotected)? {
        return Err(MALFORMED);
    }
    let payload = reader.bytes()?;
    let signature = reader.bytes()?;
    if signature.len() != 96 {
        return Err(MALFORMED);
    }
    if length.is_none() && !matches!(reader.item()?, Item::Break) {
        return Err(MALFORMED);
    }
    reader.end()?;

    let mut reader = Reader {
        bytes: payload,
        at: 0,
    };
    let mut entries = reader.map()?;
    let mut seen = 0u16;
    let mut pcrs = [&[][..]; 3];
    let mut certificate = &[][..];
    let mut cabundle = Vec::new();
    let mut binding = [None; 3];
    while reader.more(&mut entries)? {
        let Item::Text(key) = reader.item()? else {
            return Err(MALFORMED);
        };
        let index = KEYS
            .iter()
            .position(|known| *known == key)
            .ok_or(MALFORMED)?;
        if seen & (1 << index) != 0 {
            return Err(MALFORMED);
        }
        seen |= 1 << index;
        match index {
            0 => {
                if reader.text()?.is_empty() {
                    return Err(MALFORMED);
                }
            }
            1 => {
                if reader.text()? != "SHA384" {
                    return Err(MALFORMED);
                }
            }
            2 => {
                if !matches!(reader.item()?, Item::Unsigned(1..)) {
                    return Err(MALFORMED);
                }
            }
            3 => pcrs = read_pcrs(&mut reader)?,
            4 => certificate = certificate_bytes(&mut reader)?,
            5 => {
                let mut items = reader.array()?;
                while reader.more(&mut items)? {
                    // At most MAX_NITRO_CERTIFICATES in total, the leaf included.
                    if cabundle.len() + 1 == MAX_NITRO_CERTIFICATES {
                        return Err(VerifyError::InputTooLarge);
                    }
                    cabundle.push(certificate_bytes(&mut reader)?);
                }
                if cabundle.is_empty() {
                    return Err(MALFORMED);
                }
            }
            _ => {
                binding[index - 6] = match reader.item()? {
                    Item::Bytes(value) => Some(value),
                    Item::Null => None,
                    _ => return Err(MALFORMED),
                }
            }
        }
    }
    reader.end()?;
    if seen & 0b11_1111 != 0b11_1111 {
        return Err(MALFORMED);
    }
    Ok(Document {
        protected,
        payload,
        signature,
        pcrs,
        certificate,
        cabundle,
        binding,
    })
}

/// Integer indexes 0 to 31 with 48-byte values; PCR0 to PCR2 are required.
fn read_pcrs<'a>(reader: &mut Reader<'a>) -> Result<[&'a [u8]; 3], VerifyError> {
    let mut entries = reader.map()?;
    let mut seen = 0u32;
    let mut first = [&[][..]; 3];
    while reader.more(&mut entries)? {
        let Item::Unsigned(index @ 0..=31) = reader.item()? else {
            return Err(MALFORMED);
        };
        let value = reader.bytes()?;
        if seen & (1 << index) != 0 || value.len() != 48 {
            return Err(MALFORMED);
        }
        seen |= 1 << index;
        if let Some(slot) = first.get_mut(index as usize) {
            *slot = value;
        }
    }
    if seen & 0b111 != 0b111 {
        return Err(MALFORMED);
    }
    Ok(first)
}

fn certificate_bytes<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], VerifyError> {
    let certificate = reader.bytes()?;
    at_most(certificate.len(), MAX_NITRO_CERT_BYTES)?;
    Ok(certificate)
}

/// SHA-384 of the RFC 9052 section 4.4 Sig_structure
/// `["Signature1", protected, h'', payload]` in its deterministic encoding.
fn sig_structure_digest(protected: &[u8], payload: &[u8]) -> Output<Sha384> {
    let mut hash = Sha384::new();
    hash.update([0x84, 0x6a]);
    hash.update(b"Signature1");
    byte_string(&mut hash, protected);
    hash.update([0x40]);
    byte_string(&mut hash, payload);
    hash.finalize()
}

/// A CBOR byte string with the shortest head (RFC 8949 section 4.2.1).
fn byte_string(hash: &mut Sha384, bytes: &[u8]) {
    let length = bytes.len() as u64;
    let width: usize = match length {
        0..=23 => 0,
        24..=0xff => 1,
        0x100..=0xffff => 2,
        0x1_0000..=0xffff_ffff => 4,
        _ => 8,
    };
    let info = match width {
        0 => length as u8,
        _ => 24 + width.trailing_zeros() as u8,
    };
    hash.update([0x40 | info]);
    hash.update(&length.to_be_bytes()[8 - width..]);
    hash.update(bytes);
}

struct Chain {
    leaf: VerifyingKey,
    latest_not_before: u64,
    earliest_not_after: u64,
}

#[derive(Sequence)]
struct EcdsaSignature<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

/// `cabundle[0]` is the pinned root, then the other `cabundle` entries in order,
/// then the leaf; each certificate after the root is signed by its predecessor.
fn verify_chain(
    cabundle: &[&[u8]],
    leaf: &[u8],
    root_sha256: &[u8; 32],
) -> Result<Chain, VerifyError> {
    if <[u8; 32]>::from(Sha256::digest(cabundle[0])) != *root_sha256 {
        return Err(INVALID);
    }
    let count = cabundle.len() + 1;
    // RFC 5280 section 6.1.4 (l) and (m); the root is the self-issued first certificate.
    let mut max_path_length = count;
    let mut latest_not_before = 0;
    let mut earliest_not_after = u64::MAX;
    let mut issuer: Option<(Certificate, VerifyingKey)> = None;
    for (index, raw) in cabundle.iter().copied().chain([leaf]).enumerate() {
        let certificate = Certificate::from_der(raw).map_err(|_| INVALID)?;
        let tbs = &certificate.tbs_certificate;
        if certificate.to_der().map_err(|_| INVALID)? != raw
            || tbs.version != Version::V3
            || tbs.signature != certificate.signature_algorithm
        {
            return Err(INVALID);
        }
        if tbs
            .extensions
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|extension| {
                extension.critical && ![BASIC_CONSTRAINTS, KEY_USAGE].contains(&extension.extn_id)
            })
        {
            return Err(INVALID);
        }
        let key = public_key(&certificate)?;
        if let Some((parent, parent_key)) = &issuer {
            if tbs.issuer != parent.tbs_certificate.subject {
                return Err(INVALID);
            }
            verify_signature(&certificate, parent_key)?;
        }
        let constraints = tbs
            .get::<BasicConstraints>()
            .map_err(|_| INVALID)?
            .map(|(_, constraints)| constraints);
        let (_, usage) = tbs.get::<KeyUsage>().map_err(|_| INVALID)?.ok_or(INVALID)?;
        if index + 1 == count {
            if !usage.digital_signature()
                || constraints.is_some_and(|constraints| {
                    constraints.ca || constraints.path_len_constraint.is_some()
                })
            {
                return Err(INVALID);
            }
        } else {
            let constraints = constraints.ok_or(INVALID)?;
            if !constraints.ca || !usage.key_cert_sign() {
                return Err(INVALID);
            }
            if tbs.issuer != tbs.subject {
                max_path_length = max_path_length.checked_sub(1).ok_or(INVALID)?;
            }
            if let Some(limit) = constraints.path_len_constraint {
                max_path_length = max_path_length.min(usize::from(limit));
            }
        }
        latest_not_before =
            latest_not_before.max(tbs.validity.not_before.to_unix_duration().as_secs());
        earliest_not_after =
            earliest_not_after.min(tbs.validity.not_after.to_unix_duration().as_secs());
        issuer = Some((certificate, key));
    }
    Ok(Chain {
        leaf: issuer.ok_or(INVALID)?.1,
        latest_not_before,
        earliest_not_after,
    })
}

fn public_key(certificate: &Certificate) -> Result<VerifyingKey, VerifyError> {
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or(INVALID)?
        .decode_as::<ObjectIdentifier>()
        .map_err(|_| INVALID)?;
    if spki.algorithm.oid != EC_PUBLIC_KEY || curve != SECP384R1 {
        return Err(INVALID);
    }
    VerifyingKey::from_sec1_bytes(spki.subject_public_key.as_bytes().ok_or(INVALID)?)
        .map_err(|_| INVALID)
}

fn verify_signature(certificate: &Certificate, issuer: &VerifyingKey) -> Result<(), VerifyError> {
    let algorithm = &certificate.signature_algorithm;
    if algorithm.oid != ECDSA_WITH_SHA384 || algorithm.parameters.is_some() {
        return Err(INVALID);
    }
    let value = EcdsaSignature::from_der(certificate.signature.as_bytes().ok_or(INVALID)?)
        .map_err(|_| INVALID)?;
    let signature =
        Signature::from_scalars(scalar(value.r)?, scalar(value.s)?).map_err(|_| INVALID)?;
    let tbs = certificate.tbs_certificate.to_der().map_err(|_| INVALID)?;
    issuer
        .verify_prehash(&Sha384::digest(tbs), &signature)
        .map_err(|_| INVALID)
}

fn scalar(value: UintRef<'_>) -> Result<[u8; 48], VerifyError> {
    let bytes = value.as_bytes();
    let mut scalar = [0; 48];
    let start = scalar.len().checked_sub(bytes.len()).ok_or(INVALID)?;
    scalar[start..].copy_from_slice(bytes);
    Ok(scalar)
}

/// The items of the strict CBOR profile: definite-length byte and text strings,
/// arrays and maps of either length form, unsigned and negative integers and
/// `null`. Tags, floats and other simple values are malformed.
enum Item<'a> {
    Unsigned(u64),
    /// The value -1 - n.
    Negative(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    /// The element count, `None` for indefinite length.
    Array(Option<u64>),
    /// The entry count, `None` for indefinite length.
    Map(Option<u64>),
    Null,
    Break,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: u64) -> Result<&'a [u8], VerifyError> {
        let end = usize::try_from(length)
            .ok()
            .and_then(|length| self.at.checked_add(length))
            .ok_or(MALFORMED)?;
        let taken = self.bytes.get(self.at..end).ok_or(MALFORMED)?;
        self.at = end;
        Ok(taken)
    }

    fn item(&mut self) -> Result<Item<'a>, VerifyError> {
        let initial = self.take(1)?[0];
        let (major, info) = (initial >> 5, initial & 0x1f);
        let argument = match (major, info) {
            (4, 31) => return Ok(Item::Array(None)),
            (5, 31) => return Ok(Item::Map(None)),
            (7, 31) => return Ok(Item::Break),
            (7, 22) => return Ok(Item::Null),
            (7, _) | (_, 28..) => return Err(MALFORMED),
            (_, 0..=23) => u64::from(info),
            _ => self
                .take(1 << (info - 24))?
                .iter()
                .fold(0, |value, byte| value << 8 | u64::from(*byte)),
        };
        match major {
            0 => Ok(Item::Unsigned(argument)),
            1 => Ok(Item::Negative(argument)),
            2 => Ok(Item::Bytes(self.take(argument)?)),
            3 => std::str::from_utf8(self.take(argument)?)
                .map(Item::Text)
                .map_err(|_| MALFORMED),
            4 => Ok(Item::Array(Some(argument))),
            5 => Ok(Item::Map(Some(argument))),
            _ => Err(MALFORMED),
        }
    }

    /// Whether one more element or entry follows in a container that has
    /// `remaining` of them, or that a break closes when `remaining` is `None`.
    fn more(&mut self, remaining: &mut Option<u64>) -> Result<bool, VerifyError> {
        match remaining {
            Some(0) => Ok(false),
            Some(count) => {
                *count -= 1;
                Ok(true)
            }
            None if self.bytes.get(self.at) == Some(&0xff) => {
                self.at += 1;
                Ok(false)
            }
            None => Ok(true),
        }
    }

    fn bytes(&mut self) -> Result<&'a [u8], VerifyError> {
        match self.item()? {
            Item::Bytes(bytes) => Ok(bytes),
            _ => Err(MALFORMED),
        }
    }

    fn text(&mut self) -> Result<&'a str, VerifyError> {
        match self.item()? {
            Item::Text(text) => Ok(text),
            _ => Err(MALFORMED),
        }
    }

    fn array(&mut self) -> Result<Option<u64>, VerifyError> {
        match self.item()? {
            Item::Array(length) => Ok(length),
            _ => Err(MALFORMED),
        }
    }

    fn map(&mut self) -> Result<Option<u64>, VerifyError> {
        match self.item()? {
            Item::Map(length) => Ok(length),
            _ => Err(MALFORMED),
        }
    }

    fn end(&self) -> Result<(), VerifyError> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(MALFORMED)
        }
    }
}
