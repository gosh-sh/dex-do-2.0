//! Canon change C5.5: the module's check of a daughter's pre-assignment Boot proof at
//! `/v1/sandbox/attest` on the certified connection, before it signs TDA2.

use crate::daughter::{check_boot, Expected};
use sandbox_records::AttestationOpening;
use sandbox_records::{
    canon::{self, Origin},
    sbc3, Boot, BootKey, Placement, Profile, Record,
};
use tee_miner_verifier::Collateral;

fn boot() -> Boot {
    Boot {
        network: [1; 32],
        placement: Placement::Module {
            hosting_profile_sha256: [0x9d; 32],
            module_operator: [2; 32],
            order: 7,
            ordering_wallet: [3; 64],
            provider: 1,
        },
        daughter_release: [4; 32],
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 4096,
        },
        tls_spki_sha256: [5; 32],
        endpoint: Origin("203.0.113.9".parse().unwrap(), 8700),
        nonce: [0x3e; 32],
        key: BootKey::MachineIdSha256([6; 32]),
    }
}

fn expected() -> Expected {
    Expected {
        network: [1; 32],
        placement: boot().placement,
        release_id: [4; 32],
        address: "203.0.113.9:8700".parse().unwrap(),
        machine_id_sha256: [6; 32],
    }
}

/// `check_boot` with shared checks that authenticate `report_data` and `release` from the
/// fixture evidence only.
fn check(
    body: &[u8],
    challenge: &[u8; 32],
    report_data: &[u8; 64],
    release: &[u8; 32],
    spki: &[u8; 32],
    expected: &Expected,
) -> Result<AttestationOpening<Boot>, String> {
    check_boot(
        body,
        challenge,
        |evidence, collateral, required| {
            let agreed = matches!(collateral, Collateral::Snp(snp) if snp.vek_der == [3]);
            if evidence == [0xee, 0x01] && required == report_data && agreed {
                Ok(*release)
            } else {
                Err("rejected".to_owned())
            }
        },
        spki,
        expected,
    )
}

const OPENING: &[u8] = br#"{"kind":"snp","data":{"ark_der":"AQ==","intermediate_der":"Ag==","vek_der":"Aw==","crls_der":["BA=="]}}"#;

fn response(boot: &Boot) -> Vec<u8> {
    response_with_collateral(boot, &[OPENING])
}

fn response_with_collateral(boot: &Boot, collateral: &[&[u8]]) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    canon::hex(w.key("challenge"), &CHALLENGE);
    canon::array(w.key("collateral"), collateral, |o, c| canon::hex(o, c));
    canon::hex(w.key("evidence"), &[0xee, 0x01]);
    boot.encode(w.key("record"));
    w.end();
    o
}

const CHALLENGE: [u8; 32] = [9; 32];

fn report(boot: &Boot) -> [u8; 64] {
    sbc3::report_data(sbc3::STAGE_BOOT, &CHALLENGE, &boot.sha256())
}

#[test]
fn a_daughter_boot_binds_its_record_connection_allocation_release_and_ip() {
    let b = boot();
    let checked = check(
        &response(&b),
        &CHALLENGE,
        &report(&b),
        &[4; 32],
        &[5; 32],
        &expected(),
    )
    .unwrap();
    assert_eq!(checked.record, b);
    assert_eq!(checked.challenge, CHALLENGE);
    assert_eq!(checked.evidence, vec![0xee, 0x01]);
    assert_eq!(checked.collateral, vec![OPENING.to_vec()]);
    // The REPORT_DATA of another challenge, stage or record.
    for report_data in [
        sbc3::report_data(sbc3::STAGE_BOOT, &[8; 32], &b.sha256()),
        sbc3::report_data(sbc3::STAGE_SESSION, &CHALLENGE, &b.sha256()),
        sbc3::report_data(sbc3::STAGE_BOOT, &CHALLENGE, &[0; 32]),
    ] {
        assert!(check(
            &response(&b),
            &CHALLENGE,
            &report_data,
            &[4; 32],
            &[5; 32],
            &expected()
        )
        .is_err());
    }
    // The SPKI of another connection; another verified release.
    assert!(check(
        &response(&b),
        &CHALLENGE,
        &report(&b),
        &[4; 32],
        &[6; 32],
        &expected()
    )
    .is_err());
    assert!(check(
        &response(&b),
        &CHALLENGE,
        &report(&b),
        &[7; 32],
        &[5; 32],
        &expected()
    )
    .is_err());
    // A Boot of another allocation, release, IP, port or network, each attested correctly.
    let mut others = Vec::new();
    let mut other = boot();
    other.placement = Placement::Module {
        hosting_profile_sha256: [0x9d; 32],
        module_operator: [2; 32],
        order: 8,
        ordering_wallet: [3; 64],
        provider: 1,
    };
    others.push(other);
    let mut other = boot();
    other.daughter_release = [7; 32];
    others.push(other);
    let mut other = boot();
    other.endpoint = Origin("203.0.113.10".parse().unwrap(), 8700);
    others.push(other);
    let mut other = boot();
    other.endpoint = Origin("203.0.113.9".parse().unwrap(), 8701);
    others.push(other);
    let mut other = boot();
    other.network = [0; 32];
    others.push(other);
    let mut other = boot();
    other.key = BootKey::MachineIdSha256([7; 32]);
    others.push(other);
    // Every other member of the allocation, each half of the wallet's address on its own.
    for member in 0..5 {
        let mut other = boot();
        let Placement::Module {
            hosting_profile_sha256,
            module_operator,
            ordering_wallet,
            provider,
            ..
        } = &mut other.placement
        else {
            unreachable!()
        };
        match member {
            0 => hosting_profile_sha256[0] ^= 1,
            1 => module_operator[0] ^= 1,
            2 => ordering_wallet[0] ^= 1,
            3 => ordering_wallet[32] ^= 1,
            _ => *provider += 1,
        }
        others.push(other);
    }
    for other in others {
        let release = other.daughter_release;
        assert!(check(
            &response(&other),
            &CHALLENGE,
            &report(&other),
            &release,
            &[5; 32],
            &expected()
        )
        .is_err());
    }
    // Only the exact response object.
    let mut extra = response(&b);
    extra.pop();
    extra.extend_from_slice(b",\"verified\":true}");
    assert!(check(
        &extra,
        &CHALLENGE,
        &report(&b),
        &[4; 32],
        &[5; 32],
        &expected()
    )
    .is_err());
}

#[test]
fn the_module_uses_the_one_exact_typed_collateral_in_the_challenged_boot_response() {
    let b = boot();
    let wrong_key = std::str::from_utf8(OPENING)
        .unwrap()
        .replace("Aw==", "BQ==");
    let wrong_type = br#"{"kind":"nitro","data":{}}"#;
    for opening in [
        vec![],
        vec![OPENING, OPENING],
        vec![b"not collateral".as_slice()],
        vec![wrong_type.as_slice()],
        vec![wrong_key.as_bytes()],
    ] {
        assert!(check(
            &response_with_collateral(&b, &opening),
            &CHALLENGE,
            &report(&b),
            &[4; 32],
            &[5; 32],
            &expected()
        )
        .is_err());
    }
}

/// GOSH Sandbox Acceptance, placement: the Boot that served one order serves no other, neither with
/// its own challenge nor with a new one.
#[test]
fn a_boot_that_served_one_order_is_refused_for_another() {
    let served = boot();
    let of = |challenge: [u8; 32], expected: &Expected| {
        let mut body: serde_json::Value = serde_json::from_slice(&response(&served)).unwrap();
        body["challenge"] = hex::encode(challenge).into();
        check(
            &serde_json::to_vec(&body).unwrap(),
            &challenge,
            &sbc3::report_data(sbc3::STAGE_BOOT, &challenge, &served.sha256()),
            &[4; 32],
            &[5; 32],
            expected,
        )
    };
    let mut next = expected();
    let Placement::Module { order, .. } = &mut next.placement else {
        panic!("a module placement")
    };
    *order += 1;
    for challenge in [CHALLENGE, [8; 32]] {
        assert!(of(challenge, &expected()).is_ok());
        assert!(of(challenge, &next).is_err());
    }
}

/// Security Protocol S7 "reject wrong/duplicate/extra fields": a genuine Intel collateral is
/// read, and with one more member it is refused before the shared checks.
#[test]
fn a_boot_with_an_unknown_tdx_collateral_member_is_refused() {
    let b = boot();
    let data: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_collateral.json"
    ))
    .unwrap();
    let mut opening = serde_json::json!({"kind": "tdx", "data": data});
    let check = |opening: &serde_json::Value| {
        check_boot(
            &response_with_collateral(&b, &[opening.to_string().as_bytes()]),
            &CHALLENGE,
            |_, collateral, _| match collateral {
                Collateral::Tdx(_) => Ok([4; 32]),
                _ => Err("rejected".to_owned()),
            },
            &[5; 32],
            &expected(),
        )
    };
    assert!(check(&opening).is_ok());
    opening["data"]["unknown"] = 1.into();
    assert_eq!(
        check(&opening).unwrap_err(),
        "invalid daughter Boot collateral"
    );
}

/// Extensions X14, Security Protocol S7 "reject wrong/duplicate/extra fields": a genuine Intel
/// collateral that names a member twice is refused before the shared checks, with the same value
/// too.
#[test]
fn a_boot_with_a_repeated_tdx_collateral_member_is_refused() {
    let b = boot();
    let data: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_collateral.json"
    ))
    .unwrap();
    assert!(data.get("pck_certificate_chain").is_none());
    let tcb_info = format!("\"tcb_info\":{}", data["tcb_info"]);
    let opening = serde_json::json!({"kind": "tdx", "data": data}).to_string();
    let twice = opening.replacen(&tcb_info, &format!("{tcb_info},{tcb_info}"), 1);
    assert_eq!(twice.len(), opening.len() + tcb_info.len() + 1);
    let check = |opening: &str| {
        check_boot(
            &response_with_collateral(&b, &[opening.as_bytes()]),
            &CHALLENGE,
            |_, _, _| Ok([4; 32]),
            &[5; 32],
            &expected(),
        )
    };
    assert!(check(&opening).is_ok());
    assert_eq!(
        check(&twice).unwrap_err(),
        "invalid daughter Boot collateral"
    );
}
