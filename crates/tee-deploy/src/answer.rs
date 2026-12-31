//! The bounded TDA1 deployment answer of technical section 22.6.

use crate::certificate::{decode_hex, DeployCert, DEPLOY_CERT_PREIMAGE_LEN};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Step {
    Request,
    Order,
    Upload,
    Start,
    Certify,
    Stop,
}

impl Step {
    fn decode(value: u8) -> Result<Self, String> {
        match value {
            0 => Ok(Self::Request),
            1 => Ok(Self::Order),
            2 => Ok(Self::Upload),
            3 => Ok(Self::Start),
            4 => Ok(Self::Certify),
            5 => Ok(Self::Stop),
            _ => Err("invalid deployment step".to_owned()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Resource {
    Machine,
    Image,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteFailure {
    pub resource: Resource,
    pub resource_id: String,
}

/// Proposed `TEE_Market.md` V10 `failed_ids`: a deletion failure's reference,
/// the first 4 bytes of SHA-256(`kind ‖ 0x00 ‖ id`) with `kind` `machine` or
/// `image`.
pub fn failed_id(failure: &DeleteFailure) -> [u8; 4] {
    let kind: &[u8] = match failure.resource {
        Resource::Machine => b"machine",
        Resource::Image => b"image",
    };
    let digest = Sha256::new()
        .chain_update(kind)
        .chain_update([0])
        .chain_update(failure.resource_id.as_bytes())
        .finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerBody {
    Success {
        certificate: DeployCert,
        machine_id: String,
        /// The address box of the server for the ordering wallet, empty when that wallet has no key.
        address: Vec<u8>,
        image_id: String,
    },
    Failure {
        code: String,
        step: Step,
        machine_id: String,
        image_id: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub module_pubkey: [u8; 32],
    pub module_release_id: [u8; 32],
    pub wallet: [u8; 64],
    pub order: u64,
    pub attempt: u32,
    pub delete_failures: Vec<DeleteFailure>,
    pub body: AnswerBody,
}

pub fn encode(answer: &Answer) -> Result<Vec<u8>, String> {
    if answer.attempt == 0 || answer.delete_failures.len() > 16 {
        return Err("invalid deployment attempt or deletion count".to_owned());
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"TDA1");
    bytes.extend_from_slice(&answer.module_pubkey);
    bytes.extend_from_slice(&answer.module_release_id);
    bytes.extend_from_slice(&answer.wallet);
    bytes.extend_from_slice(&answer.order.to_be_bytes());
    bytes.extend_from_slice(&answer.attempt.to_be_bytes());
    bytes.push(answer.delete_failures.len() as u8);
    let mut unique = BTreeSet::new();
    for failure in &answer.delete_failures {
        if failure.resource_id.is_empty()
            || !unique.insert((failure.resource, failure.resource_id.as_str()))
        {
            return Err("invalid deletion entry".to_owned());
        }
        bytes.push(failure.resource as u8);
        push_string(&mut bytes, &failure.resource_id)?;
    }
    match &answer.body {
        AnswerBody::Success {
            certificate,
            machine_id,
            address,
            image_id,
        } => {
            if machine_id.is_empty() || image_id.is_empty() {
                return Err("missing delivered deployment identifier".to_owned());
            }
            bytes.push(0);
            let preimage = decode_hex::<DEPLOY_CERT_PREIMAGE_LEN>(&certificate.preimage)
                .map_err(|_| "invalid deployment certificate")?;
            if &preimage[..4] != b"TDC1" {
                return Err("invalid deployment certificate".to_owned());
            }
            bytes.extend_from_slice(&preimage);
            bytes.extend_from_slice(
                &decode_hex::<64>(&certificate.sig)
                    .map_err(|_| "invalid deployment certificate signature")?,
            );
            push_string(&mut bytes, machine_id)?;
            push_field(&mut bytes, address)?;
            push_string(&mut bytes, image_id)?;
        }
        AnswerBody::Failure {
            code,
            step,
            machine_id,
            image_id,
        } => {
            if code.is_empty() || code.len() > 32 || !code.is_ascii() || code.contains('\0') {
                return Err("invalid deployment error code".to_owned());
            }
            bytes.push(1);
            bytes.extend_from_slice(code.as_bytes());
            bytes.resize(bytes.len() + 32 - code.len(), 0);
            bytes.push(*step as u8);
            push_string(&mut bytes, machine_id)?;
            push_string(&mut bytes, image_id)?;
        }
    }
    Ok(bytes)
}

fn push_string(bytes: &mut Vec<u8>, value: &str) -> Result<(), String> {
    push_field(bytes, value.as_bytes())
}

fn push_field(bytes: &mut Vec<u8>, value: &[u8]) -> Result<(), String> {
    let length = u8::try_from(value.len()).map_err(|_| "deployment field exceeds 255 bytes")?;
    bytes.push(length);
    bytes.extend_from_slice(value);
    Ok(())
}

pub fn decode(bytes: &[u8]) -> Result<Answer, String> {
    let mut reader = Reader(bytes);
    if reader.take(4)? != b"TDA1" {
        return Err("invalid deployment answer magic".to_owned());
    }
    let module_pubkey = reader.array()?;
    let module_release_id = reader.array()?;
    let wallet = reader.array()?;
    let order = u64::from_be_bytes(reader.array()?);
    let attempt = u32::from_be_bytes(reader.array()?);
    let count = reader.byte()?;
    if count > 16 {
        return Err("invalid deletion count".to_owned());
    }
    let mut delete_failures = Vec::with_capacity(count.into());
    for _ in 0..count {
        let resource = match reader.byte()? {
            0 => Resource::Machine,
            1 => Resource::Image,
            _ => return Err("invalid deletion resource".to_owned()),
        };
        delete_failures.push(DeleteFailure {
            resource,
            resource_id: reader.string()?,
        });
    }
    let body = match reader.byte()? {
        0 => AnswerBody::Success {
            certificate: DeployCert {
                preimage: hex::encode(reader.take(DEPLOY_CERT_PREIMAGE_LEN)?),
                sig: hex::encode(reader.take(64)?),
            },
            machine_id: reader.string()?,
            address: reader.field()?.to_vec(),
            image_id: reader.string()?,
        },
        1 => {
            let code = reader.take(32)?;
            let length = code.iter().position(|byte| *byte == 0).unwrap_or(32);
            if code[length..].iter().any(|byte| *byte != 0) || !code[..length].is_ascii() {
                return Err("invalid deployment error padding".to_owned());
            }
            AnswerBody::Failure {
                code: String::from_utf8(code[..length].to_vec())
                    .map_err(|_| "invalid deployment error code")?,
                step: Step::decode(reader.byte()?)?,
                machine_id: reader.string()?,
                image_id: reader.string()?,
            }
        }
        _ => return Err("invalid deployment answer kind".to_owned()),
    };
    if !reader.0.is_empty() {
        return Err("trailing deployment answer bytes".to_owned());
    }
    let answer = Answer {
        module_pubkey,
        module_release_id,
        wallet,
        order,
        attempt,
        delete_failures,
        body,
    };
    // Encoding also checks the count, unique entries and canonical strings.
    encode(&answer)?;
    Ok(answer)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        if length > self.0.len() {
            return Err("truncated deployment answer".to_owned());
        }
        let (value, remaining) = self.0.split_at(length);
        self.0 = remaining;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        self.take(N)?
            .try_into()
            .map_err(|_| "invalid deployment field".to_owned())
    }

    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn field(&mut self) -> Result<&'a [u8], String> {
        let length = usize::from(self.byte()?);
        self.take(length)
    }

    fn string(&mut self) -> Result<String, String> {
        String::from_utf8(self.field()?.to_vec())
            .map_err(|_| "invalid deployment identifier UTF-8".to_owned())
    }
}

/// The daughter fields of TDA2 (canon change C6.1), inserted after `attempt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Daughter {
    /// The full order contract address.
    pub order_contract: [u8; 64],
    pub provider: u16,
    /// The daughter release id.
    pub release_id: [u8; 32],
    /// The R2 module generation.
    pub generation: u64,
    /// 0 delivery, 1 recheck.
    pub mode: u8,
    /// The original successful mode 0 answer hash; zero in mode 0.
    pub original_answer_sha256: [u8; 32],
    /// The checked Boot; zero only in a failed delivery.
    pub boot_sha256: [u8; 32],
}

/// The TDA1 prefix before the inserted daughter fields: magic, module key and
/// release, wallet, order and attempt.
const HEAD_LEN: usize = 4 + 32 + 32 + 64 + 8 + 4;
const DAUGHTER_LEN: usize = 64 + 2 + 32 + 8 + 1 + 32 + 32;

fn check_daughter(answer: &Answer, daughter: &Daughter) -> Result<(), String> {
    let success = matches!(answer.body, AnswerBody::Success { .. });
    // "The Boot hash is zero only in a failed delivery": a failure carries no checked Boot,
    // as the V12 parser requires.
    let valid = answer.order != 0
        && success == (daughter.boot_sha256 != [0; 32])
        && match daughter.mode {
            0 => daughter.original_answer_sha256 == [0; 32],
            1 => success && answer.attempt == 1 && daughter.original_answer_sha256 != [0; 32],
            _ => false,
        };
    if valid {
        Ok(())
    } else {
        Err("invalid daughter answer fields".to_owned())
    }
}

/// The exact TDA2 bytes the module signs (canon change C6.1).
pub fn encode_daughter(answer: &Answer, daughter: &Daughter) -> Result<Vec<u8>, String> {
    check_daughter(answer, daughter)?;
    let mut bytes = encode(answer)?;
    let mut fields = Vec::with_capacity(DAUGHTER_LEN);
    fields.extend_from_slice(&daughter.order_contract);
    fields.extend_from_slice(&daughter.provider.to_be_bytes());
    fields.extend_from_slice(&daughter.release_id);
    fields.extend_from_slice(&daughter.generation.to_be_bytes());
    fields.push(daughter.mode);
    fields.extend_from_slice(&daughter.original_answer_sha256);
    fields.extend_from_slice(&daughter.boot_sha256);
    bytes.splice(HEAD_LEN..HEAD_LEN, fields);
    bytes[..4].copy_from_slice(b"TDA2");
    Ok(bytes)
}

/// Decodes exactly one TDA2 answer.
pub fn decode_daughter(bytes: &[u8]) -> Result<(Answer, Daughter), String> {
    if bytes.len() < HEAD_LEN + DAUGHTER_LEN || &bytes[..4] != b"TDA2" {
        return Err("invalid daughter answer".to_owned());
    }
    let mut reader = Reader(&bytes[HEAD_LEN..HEAD_LEN + DAUGHTER_LEN]);
    let daughter = Daughter {
        order_contract: reader.array()?,
        provider: u16::from_be_bytes(reader.array()?),
        release_id: reader.array()?,
        generation: u64::from_be_bytes(reader.array()?),
        mode: reader.byte()?,
        original_answer_sha256: reader.array()?,
        boot_sha256: reader.array()?,
    };
    let mut tda1 = b"TDA1".to_vec();
    tda1.extend_from_slice(&bytes[4..HEAD_LEN]);
    tda1.extend_from_slice(&bytes[HEAD_LEN + DAUGHTER_LEN..]);
    let answer = decode(&tda1)?;
    check_daughter(&answer, &daughter)?;
    Ok((answer, daughter))
}

/// The signed daughter disposal statement TDD1 (canon change C6.1, "Signed daughter
/// disposal"); the module signs SHA-256 of these exact bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disposal {
    pub module_pubkey: [u8; 32],
    pub module_release_id: [u8; 32],
    pub module_generation: u64,
    pub order_contract: [u8; 64],
    pub ordering_wallet: [u8; 64],
    pub order: u64,
    pub provider: u16,
    pub daughter_release_id: [u8; 32],
    /// The original delivery answer hash; zero for an undelivered order.
    pub delivery_answer_sha256: [u8; 32],
    pub machine_id_sha256: [u8; 32],
    pub image_id_sha256: [u8; 32],
    /// 0 confirmed absence, 1 `provider_error` with cleanup outstanding, 2 confirmed
    /// absence of an undelivered order whose daughter release retired under K3.
    pub outcome: u8,
}

const DISPOSAL_LEN: usize = 4 + 32 + 32 + 8 + 64 + 64 + 8 + 2 + 32 + 32 + 32 + 32 + 1;

/// "For the undelivered case the three hashes after the release id are zero ... For a
/// recorded delivery they equal the original answer and resource hashes, and outcome 2
/// is invalid": all three zero or all three nonzero, as V12 parses them.
fn check_disposal(d: &Disposal) -> Result<(), String> {
    let zero = [
        d.delivery_answer_sha256,
        d.machine_id_sha256,
        d.image_id_sha256,
    ]
    .map(|hash| hash == [0; 32]);
    let valid = d.order != 0
        && d.outcome <= 2
        && match zero {
            [true, true, true] => true,
            [false, false, false] => d.outcome != 2,
            _ => false,
        };
    if valid {
        Ok(())
    } else {
        Err("invalid daughter disposal fields".to_owned())
    }
}

/// The exact TDD1 bytes the module signs.
pub fn encode_disposal(d: &Disposal) -> Result<Vec<u8>, String> {
    check_disposal(d)?;
    let mut b = Vec::with_capacity(DISPOSAL_LEN);
    b.extend_from_slice(b"TDD1");
    b.extend_from_slice(&d.module_pubkey);
    b.extend_from_slice(&d.module_release_id);
    b.extend_from_slice(&d.module_generation.to_be_bytes());
    b.extend_from_slice(&d.order_contract);
    b.extend_from_slice(&d.ordering_wallet);
    b.extend_from_slice(&d.order.to_be_bytes());
    b.extend_from_slice(&d.provider.to_be_bytes());
    b.extend_from_slice(&d.daughter_release_id);
    b.extend_from_slice(&d.delivery_answer_sha256);
    b.extend_from_slice(&d.machine_id_sha256);
    b.extend_from_slice(&d.image_id_sha256);
    b.push(d.outcome);
    Ok(b)
}

/// Decodes exactly one TDD1 statement.
pub fn decode_disposal(bytes: &[u8]) -> Result<Disposal, String> {
    if bytes.len() != DISPOSAL_LEN || &bytes[..4] != b"TDD1" {
        return Err("invalid daughter disposal".to_owned());
    }
    let mut r = Reader(&bytes[4..]);
    let d = Disposal {
        module_pubkey: r.array()?,
        module_release_id: r.array()?,
        module_generation: u64::from_be_bytes(r.array()?),
        order_contract: r.array()?,
        ordering_wallet: r.array()?,
        order: u64::from_be_bytes(r.array()?),
        provider: u16::from_be_bytes(r.array()?),
        daughter_release_id: r.array()?,
        delivery_answer_sha256: r.array()?,
        machine_id_sha256: r.array()?,
        image_id_sha256: r.array()?,
        outcome: r.byte()?,
    };
    check_disposal(&d)?;
    Ok(d)
}
