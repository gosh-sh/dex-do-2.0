use alloc::vec::Vec;

use tee_market_api::{
    evidence, k1, platform, Address, HandoverArgs, Hash, OwnerBinding, TeeResult,
};

use crate::json::{self, write_hex, write_num, Value};

pub struct Verified {
    pub tee: TeeResult,
    pub submitter: Address,
    pub binding: OwnerBinding,
    /// The binding's `binding_hash`, which the real verifier requires and
    /// forwards: SHA-256 of the 220-byte binding preimage (T §9.2).
    pub binding_hash: Hash,
    pub evidence: u8,
    pub expires_at: u64,
    /// The `effective_at` of the latest critical `nitro` change the
    /// verifier's code includes (K4, W3).
    pub nitro_epoch: u64,
    pub module_wallet: Option<tee_market_api::wallet_account::WalletAuthorityRef>,
}

fn write_address(a: &Address, out: &mut Vec<u8>) {
    out.extend_from_slice(b"{\"account_id\":");
    write_hex(&a.account_id(), out);
    out.extend_from_slice(b",\"dapp_id\":");
    write_hex(&a.dapp_id(), out);
    out.push(b'}');
}

fn read_address(v: &Value) -> Option<Address> {
    let [d, a] = v.fields(["dapp_id", "account_id"])?;
    Some(Address::new(d.hex()?, a.hex()?))
}

pub fn evidence_name(e: u8) -> &'static [u8] {
    match e {
        evidence::VLEK => b"vlek",
        evidence::MODULE => b"module",
        _ => b"none",
    }
}

pub fn platform_name(p: u8) -> &'static [u8] {
    platform::name(p).unwrap_or(b"")
}

/// `VerifiedTee v1` of the verifier core, as the AVM adapter serializes it.
pub fn tee_json(tee: &TeeResult, hw: &[u8], key_type: &[u8], tcb_status: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(600);
    o.extend_from_slice(b"{\"attestation_hash\":");
    write_hex(&[0; 32], &mut o);
    o.extend_from_slice(b",\"collateral_expires_at\":");
    write_num(tee.collateral_expires_at, &mut o);
    o.extend_from_slice(b",\"hw_identity\":{");
    match tee.platform {
        platform::SNP => {
            o.extend_from_slice(b"\"chip_id\":");
            write_hex(hw, &mut o);
            o.extend_from_slice(b",\"key_type\":");
            json::write_str(key_type, &mut o);
            o.extend_from_slice(b",\"kind\":");
            json::write_str(platform_name(tee.platform), &mut o);
        }
        platform::TDX => {
            o.extend_from_slice(b"\"fmspc\":");
            write_hex(hw.get(16..).unwrap_or(&[]), &mut o);
            o.extend_from_slice(b",\"kind\":");
            json::write_str(platform_name(tee.platform), &mut o);
            o.extend_from_slice(b",\"ppid\":");
            write_hex(&hw[..hw.len().min(16)], &mut o);
        }
        _ => {
            o.extend_from_slice(b"\"kind\":");
            json::write_str(platform_name(tee.platform), &mut o);
        }
    }
    o.extend_from_slice(b"},\"key_manifest_hash\":");
    write_hex(&[0; 32], &mut o);
    o.extend_from_slice(b",\"miner_pubkey\":");
    write_hex(&tee.miner_pubkey, &mut o);
    o.extend_from_slice(b",\"platform\":");
    json::write_str(platform_name(tee.platform), &mut o);
    o.extend_from_slice(b",\"release_id\":");
    write_hex(&tee.release_id, &mut o);
    o.extend_from_slice(b",\"tcb_status\":");
    json::write_str(tcb_status, &mut o);
    o.extend_from_slice(b",\"tool_keys\":{");
    if tee.wallet_ed25519.is_some() || tee.tls_spki_sha256.is_some() {
        o.extend_from_slice(b"\"seller\":{");
        let mut first = true;
        if let Some(t) = tee.tls_spki_sha256 {
            o.extend_from_slice(b"\"tls_spki_sha256\":");
            write_hex(&t, &mut o);
            first = false;
        }
        if let Some(w) = tee.wallet_ed25519 {
            if !first {
                o.push(b',');
            }
            o.extend_from_slice(b"\"wallet_ed25519\":");
            write_hex(&w, &mut o);
        }
        o.push(b'}');
    }
    o.extend_from_slice(b"},\"v\":1}");
    o
}

pub fn read_tee(v: &Value, sha256: impl Fn(&[u8]) -> Hash) -> Option<TeeResult> {
    let [ver, plat, hw, release, miner, _manifest, keys, _tcb, expires, _att] = v.fields([
        "v",
        "platform",
        "hw_identity",
        "release_id",
        "miner_pubkey",
        "key_manifest_hash",
        "tool_keys",
        "tcb_status",
        "collateral_expires_at",
        "attestation_hash",
    ])?;
    (ver.num()? == 1).then_some(())?;
    let p = [platform::TDX, platform::SNP, platform::NITRO]
        .into_iter()
        .find(|p| plat.str() == platform::name(*p))?;
    let hw_identity = match p {
        platform::SNP => {
            let [kind, chip, _] = hw.fields(["kind", "chip_id", "key_type"])?;
            (kind.str()? == b"snp").then_some(())?;
            sha256(&chip.hex::<64>()?)
        }
        platform::TDX => {
            let [kind, ppid, _] = hw.fields(["kind", "ppid", "fmspc"])?;
            (kind.str()? == b"tdx").then_some(())?;
            sha256(&ppid.hex::<16>()?)
        }
        _ => {
            let [kind] = hw.fields(["kind"])?;
            (kind.str()? == b"nitro").then_some(())?;
            [0; 32]
        }
    };
    let json::Kind::Obj(tools) = &keys.kind else {
        return None;
    };
    let seller = tools
        .iter()
        .find(|(k, _)| k.as_slice() == b"seller")
        .map(|(_, v)| v);
    let key = |name: &[u8]| -> Option<Option<Hash>> {
        let Some(s) = seller else {
            return Some(None);
        };
        let json::Kind::Obj(f) = &s.kind else {
            return None;
        };
        match f.iter().find(|(k, _)| k.as_slice() == name) {
            Some((_, v)) => Some(Some(v.hex()?)),
            None => Some(None),
        }
    };
    Some(TeeResult {
        platform: p,
        hw_identity,
        release_id: release.hex()?,
        miner_pubkey: miner.hex()?,
        collateral_expires_at: expires.num()?,
        wallet_ed25519: key(b"wallet_ed25519")?,
        tls_spki_sha256: key(b"tls_spki_sha256")?,
    })
}

/// The owner binding as contracts/tee-verifier reads and forwards it: nine
/// fields, `binding_hash` = SHA-256 of `b.preimage()`.
pub fn binding_json(b: &OwnerBinding, binding_hash: &Hash, out: &mut Vec<u8>) {
    out.extend_from_slice(b"{\"binding_hash\":");
    write_hex(binding_hash, out);
    out.extend_from_slice(b",\"miner_pubkey\":");
    write_hex(&b.miner_pubkey, out);
    out.extend_from_slice(b",\"miner_sig\":");
    write_hex(&b.miner_sig, out);
    out.extend_from_slice(b",\"network\":");
    write_hex(&b.network, out);
    out.extend_from_slice(b",\"nonce\":");
    write_hex(&b.nonce, out);
    out.extend_from_slice(b",\"owner_contract\":");
    write_address(&b.owner_contract, out);
    out.extend_from_slice(b",\"owner_pubkey\":");
    write_hex(&b.owner_pubkey, out);
    out.extend_from_slice(b",\"owner_sig\":");
    write_hex(&b.owner_sig, out);
    out.extend_from_slice(b",\"v\":1}");
}

fn read_binding(v: &Value) -> Option<(OwnerBinding, Hash)> {
    let [ver, network, owner, owner_pubkey, miner_pubkey, nonce, binding_hash, owner_sig, miner_sig] =
        v.fields([
            "v",
            "network",
            "owner_contract",
            "owner_pubkey",
            "miner_pubkey",
            "nonce",
            "binding_hash",
            "owner_sig",
            "miner_sig",
        ])?;
    (ver.num()? == 1).then_some(())?;
    let binding_hash = binding_hash.hex()?;
    Some((
        OwnerBinding {
            network: network.hex()?,
            owner_contract: read_address(owner)?,
            owner_pubkey: owner_pubkey.hex()?,
            miner_pubkey: miner_pubkey.hex()?,
            nonce: nonce.hex()?,
            owner_sig: owner_sig.hex()?,
            miner_sig: miner_sig.hex()?,
        },
        binding_hash,
    ))
}

/// Body of `tee.verified` (#7, V10): ABI bytes of one JSON object.
pub fn verified_body(
    tee_json: &[u8],
    submitter: &Address,
    binding: &OwnerBinding,
    binding_hash: &Hash,
    evidence: u8,
    expires_at: u64,
    nitro_epoch: u64,
) -> Vec<u8> {
    let mut o = Vec::with_capacity(1_200);
    o.extend_from_slice(b"{\"binding\":");
    binding_json(binding, binding_hash, &mut o);
    o.extend_from_slice(b",\"evidence\":");
    json::write_str(evidence_name(evidence), &mut o);
    o.extend_from_slice(b",\"expires_at\":");
    write_num(expires_at, &mut o);
    o.extend_from_slice(b",\"nitro_epoch\":");
    write_num(nitro_epoch, &mut o);
    o.extend_from_slice(b",\"submitter\":");
    write_address(submitter, &mut o);
    o.extend_from_slice(b",\"tee\":");
    o.extend_from_slice(tee_json);
    o.push(b'}');
    k1::abi_bytes(&o)
}

pub fn read_verified(body: &[u8], sha256: impl Fn(&[u8]) -> Hash) -> Option<Verified> {
    let v = json::abi(body)?;
    let ([tee, submitter, binding, ev, expires, epoch], module_wallet) = if let Some(fields) = v
        .fields([
            "tee",
            "submitter",
            "binding",
            "evidence",
            "expires_at",
            "nitro_epoch",
        ]) {
        (fields, None)
    } else {
        let [tee, submitter, binding, ev, expires, epoch, reference] = v.fields([
            "tee",
            "submitter",
            "binding",
            "evidence",
            "expires_at",
            "nitro_epoch",
            "module_wallet",
        ])?;
        let [id, generation] = reference.fields(["wallet_id", "generation"])?;
        (
            [tee, submitter, binding, ev, expires, epoch],
            Some(tee_market_api::wallet_account::WalletAuthorityRef {
                wallet_id: id.hex()?,
                generation: generation.num()?,
            }),
        )
    };
    let evidence = match ev.str()? {
        b"none" => evidence::NONE,
        b"vlek" => evidence::VLEK,
        b"module" => evidence::MODULE,
        _ => return None,
    };
    if module_wallet.is_some_and(|m| {
        evidence != evidence::MODULE || m.wallet_id == [0; 32] || m.generation == 0
    }) {
        return None;
    }
    let (binding, binding_hash) = read_binding(binding)?;
    Some(Verified {
        tee: read_tee(tee, sha256)?,
        submitter: read_address(submitter)?,
        binding,
        binding_hash,
        evidence,
        expires_at: expires.num()?,
        nitro_epoch: epoch.num()?,
        module_wallet,
    })
}

/// Body of `tee.admit` (#2, V10).
pub fn admit_body(release_id: &Hash, measurements: &[u8], csp_ids: &[u8], module: bool) -> Vec<u8> {
    let mut o = Vec::with_capacity(measurements.len() + csp_ids.len() + 120);
    o.extend_from_slice(b"{\"csp_ids\":");
    o.extend_from_slice(if csp_ids.is_empty() { b"[]" } else { csp_ids });
    o.extend_from_slice(b",\"measurements\":");
    o.extend_from_slice(measurements);
    o.extend_from_slice(if module {
        b",\"module\":true,\"release_id\":"
    } else {
        b",\"module\":false,\"release_id\":"
    });
    write_hex(release_id, &mut o);
    o.push(b'}');
    k1::abi_bytes(&o)
}

pub struct Admit {
    pub release_id: Hash,
    pub measurements: Value,
    pub csp_ids: Value,
    pub module: bool,
}

pub fn read_admit(body: &[u8]) -> Option<Admit> {
    let v = json::abi(body)?;
    let [r, m, c, module] = v.fields(["release_id", "measurements", "csp_ids", "module"])?;
    let json::Kind::Bool(module) = module.kind else {
        return None;
    };
    c.strings()?;
    Some(Admit {
        release_id: r.hex()?,
        measurements: m.clone(),
        csp_ids: c.clone(),
        module,
    })
}

/// Body of `tee.stream.handover` (#35, S9): ABI bytes of strict JSON.
pub fn read_handover(body: &[u8]) -> Option<HandoverArgs> {
    let v = json::abi(body)?;
    let [enc, ciphertext, miner_sig] = v.fields(["enc", "ciphertext", "miner_sig"])?;
    let ciphertext = ciphertext.str()?;
    // S9: 16 to 299 bytes, as lowercase hex.
    if !(32..=598).contains(&ciphertext.len()) {
        return None;
    }
    Some(HandoverArgs {
        enc: enc.hex()?,
        ciphertext: json::hex_vec(ciphertext)?,
        miner_sig: miner_sig.hex()?,
    })
}

#[cfg(test)]
mod ordered_output_tests {
    use super::*;

    #[test]
    fn message_writers_emit_ordered_objects_recursively() {
        let binding = OwnerBinding {
            network: [1; 32],
            owner_contract: Address::new([2; 32], [3; 32]),
            owner_pubkey: [4; 32],
            miner_pubkey: [5; 32],
            nonce: [6; 32],
            owner_sig: [7; 64],
            miner_sig: [8; 64],
        };
        for platform in [platform::SNP, platform::TDX, platform::NITRO] {
            let tee = TeeResult {
                platform,
                hw_identity: [0; 32],
                release_id: [9; 32],
                miner_pubkey: [5; 32],
                collateral_expires_at: 123,
                wallet_ed25519: Some([10; 32]),
                tls_spki_sha256: Some([11; 32]),
            };
            let raw = tee_json(&tee, &[12; 64], b"vlek", b"UpToDate");
            assert!(json::parse_ordered(&raw).is_some());
            let encoded = verified_body(
                &raw,
                &binding.owner_contract,
                &binding,
                &[13; 32],
                evidence::VLEK,
                123,
                0,
            );
            assert!(json::abi(&encoded).is_some());
        }
        for module in [false, true] {
            assert!(json::abi(&admit_body(
                &[1; 32],
                br#"{"a":1,"b":2}"#,
                br#"["cloud-a"]"#,
                module,
            ))
            .is_some());
        }
    }
}
