//! The base records of Interfaces §2 against texts written by hand, never by the encoder.

use ed25519_dalek::SigningKey;
use sandbox_records::*;

#[path = "record_texts/evidence.rs"]
mod evidence;

const U16: &str = "65535";
const U32: &str = "4294967295";
const U64: &str = "18446744073709551615";
const U128: &str = "340282366920938463463374607431768211455";

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `n` equal bytes in hex.
fn h(byte: u8, n: usize) -> String {
    format!("{byte:02x}").repeat(n)
}

const PROFILE: &str = r#"{"disk_mib":"20480","ram_mib":"4096","vcpu":"2"}"#;

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 20480,
    }
}

fn artifacts_text() -> String {
    format!(
        r#"{{"enforcement_sha256":"{}","rootfs_sha256":"{}","runsc_sha256":"{}"}}"#,
        h(11, 32),
        h(9, 32),
        h(10, 32)
    )
}

fn session_text() -> String {
    format!(
        concat!(
            r#"{{"accounting_pubkey":"{}","artifacts":{},"assignment_sha256":"{}","#,
            r#""boot_sha256":"{}","daughter_release":"{}","endpoint":"{}","#,
            r#""inference":false,"lease":"{}","network":"{}","observed_resources":{},"#,
            r#""parent_identity_sha256":"{}","profile":{},"seller_wallet":"{}","#,
            r#""terms_sha256":"{}","tls_spki_sha256":"{}"}}"#
        ),
        hex(&key(3)),
        artifacts_text(),
        h(8, 32),
        h(7, 32),
        h(6, 32),
        h(12, 66),
        h(2, 64),
        h(1, 32),
        r#"{"disk_mib":"20481","ram_mib":"4097","vcpu":"3"}"#,
        h(5, 32),
        PROFILE,
        h(4, 64),
        h(3, 32),
        h(13, 32)
    )
}

fn assignment_text() -> String {
    format!(
        concat!(
            r#"{{"allocation":"{}","boot_sha256":"{}","challenge":"{}","#,
            r#""domain":"gosh-sandbox/assign","lease":"{}","network":"{}","#,
            r#""parent_addresses_sha256":"{}","seller_wallet":"{}","#,
            r#""terms_sha256":"{}"}}"#
        ),
        h(2, 32),
        h(3, 32),
        h(6, 32),
        h(4, 64),
        h(1, 32),
        h(8, 32),
        h(7, 64),
        h(5, 32)
    )
}

fn daughter_order_text() -> String {
    format!(
        concat!(
            r#"{{"domain":"gosh-sandbox/daughter-order","hosting_profile_sha256":"{}","#,
            r#""lease":"{}","lease_init_hash":"{}","lease_nonce":"{}","lease_owner":"{}","#,
            r#""module_generation":"3","module_release_id":"{}","network":"{}","#,
            r#""order":"9007199254740993","order_contract":"{}","ordering_wallet":"{}","#,
            r#""price":"5","provider":"2","provider_name":"vpsbg","release_id":"{}","#,
            r#""service":"{}","tenant_sha256":"{}"}}"#
        ),
        h(12, 32),
        h(4, 64),
        h(7, 32),
        h(6, 32),
        hex(&key(5)),
        h(11, 32),
        h(1, 32),
        h(2, 64),
        h(8, 64),
        h(10, 32),
        h(3, 64),
        h(9, 32)
    )
}

fn covered_order_text() -> String {
    format!(
        concat!(
            r#"{{"authorization_id":"{}","body_sha256":"{}","book":"{}","buyer_wallet":"{}","#,
            r#""delivery_sha256":"{}","domain":"gosh-sandbox/covered-order","#,
            r#""fuel_fee_shells":"10","lease":"{}","method":"9","network":"{}","nonce":"7","#,
            r#""terms_sha256":"{}","value":"010203"}}"#
        ),
        h(9, 32),
        h(8, 32),
        h(6, 64),
        h(5, 64),
        h(4, 32),
        h(2, 64),
        h(1, 32),
        h(3, 32)
    )
}

fn terms_text() -> String {
    format!(
        concat!(
            r#"{{"access_key":"{}","byop":false,"customer_pubkey":"{}","inference":false,"#,
            r#""price_per_second":"1","profile":{},"#,
            r#""referral_policy":{{"covered":false}},"seconds":"1","seller_wallet":"{}"}}"#
        ),
        hex(&key(2)),
        hex(&key(1)),
        PROFILE,
        h(6, 64)
    )
}

fn same<T: Record + PartialEq + std::fmt::Debug>(value: &T, text: &str) {
    assert_eq!(String::from_utf8(value.to_canonical()).unwrap(), text);
    assert_eq!(&T::from_canonical(text.as_bytes()).unwrap(), value);
}

/// GOSH Sandbox §4 "Placement / Boot / Assignment / Session", Interfaces §2: the exact member
/// names, the exact domain gosh-sandbox/assign and each value under its own name.
#[test]
fn assignment_session_and_artifacts_have_the_written_members() {
    same(
        &Assignment {
            network: [1; 32],
            allocation: [2; 32],
            boot_sha256: [3; 32],
            lease: [4; 64],
            terms_sha256: [5; 32],
            challenge: [6; 32],
            seller_wallet: [7; 64],
            parent_addresses_sha256: [8; 32],
        },
        &assignment_text(),
    );
    let artifacts = Artifacts {
        rootfs_sha256: [9; 32],
        runsc_sha256: [10; 32],
        enforcement_sha256: [11; 32],
    };
    same(&artifacts, &artifacts_text());
    same(
        &Session {
            network: [1; 32],
            lease: [2; 64],
            terms_sha256: [3; 32],
            seller_wallet: [4; 64],
            parent_identity_sha256: [5; 32],
            daughter_release: [6; 32],
            boot_sha256: [7; 32],
            assignment_sha256: [8; 32],
            profile: profile(),
            observed_resources: Profile {
                vcpu: 3,
                ram_mib: 4097,
                disk_mib: 20481,
            },
            artifacts,
            accounting_pubkey: key(3),
            tls_spki_sha256: [13; 32],
            endpoint: [12; 66],
            inference: None,
        },
        &session_text(),
    );
}

/// Interfaces §2 DaughterOrder: the exact domain gosh-sandbox/daughter-order and members.
#[test]
fn daughter_order_has_the_written_members() {
    same(
        &DaughterOrder {
            network: [1; 32],
            order_contract: [2; 64],
            order: 9_007_199_254_740_993,
            service: [3; 64],
            lease: [4; 64],
            lease_owner: key(5),
            lease_nonce: [6; 32],
            lease_init_hash: [7; 32],
            ordering_wallet: [8; 64],
            provider: 2,
            provider_name: "vpsbg".into(),
            hosting_profile_sha256: [12; 32],
            tenant_sha256: [9; 32],
            release_id: [10; 32],
            module_release_id: [11; 32],
            module_generation: 3,
            price: 5,
        },
        &daughter_order_text(),
    );
}

/// Extensions X11.3: the exact domain gosh-sandbox/covered-order and members of CoveredOrder.
#[test]
fn covered_order_has_the_written_members() {
    same(
        &CoveredOrder {
            network: [1; 32],
            lease: [2; 64],
            terms_sha256: [3; 32],
            delivery_sha256: [4; 32],
            buyer_wallet: [5; 64],
            nonce: 7,
            book: [6; 64],
            method: 9,
            value: vec![1, 2, 3],
            fuel_fee_shells: 10,
            body_sha256: [8; 32],
            authorization_id: [9; 32],
        },
        &covered_order_text(),
    );
}

/// Interfaces §2 Assignment: sorted, unique, canonical IP literals, and their hash with the salt.
#[test]
fn parent_addresses_are_sorted_unique_literals() {
    let list = |text: &str| -> Vec<String> { serde_json::from_str(text).unwrap() };
    for good in ["[]", r#"["192.0.2.44"]"#, r#"["192.0.2.44","2001:db8::1"]"#] {
        assert!(parent_addresses_valid(&list(good)), "{good}");
        let text = format!(r#"{{"parent_addresses":{good},"salt":"{}"}}"#, h(9, 32));
        let hash = sandbox_records::crypto::sha256(text.as_bytes());
        assert_eq!(
            parent_addresses_sha256(&list(good), &[9; 32]),
            hash,
            "{good}"
        );
    }
    for bad in [
        r#"["192.0.2.44","192.0.2.44"]"#,
        r#"["2001:db8::1","192.0.2.44"]"#,
        r#"["192.0.2.44:8700"]"#,
        r#"["[2001:db8::1]"]"#,
        r#"["192.0.2.044"]"#,
        r#"["2001:DB8::1"]"#,
        r#"["::ffff:192.0.2.44"]"#,
        r#"["parent.example"]"#,
        r#"[""]"#,
    ] {
        assert!(!parent_addresses_valid(&list(bad)), "{bad}");
    }
}

/// One canonical object text of `members`, in their order.
fn object(members: &[(String, String)]) -> String {
    let members: Vec<String> = members
        .iter()
        .map(|(name, value)| format!(r#""{name}":{value}"#))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// Acceptance "Delivery and custody", Interfaces §2: `text` parses; without any one member, with
/// any one member twice or with one more member it does not. Every member of `decimals` is a
/// decimal string: its maximum is accepted, one more overflows, and a JSON number, a leading zero
/// and a sign are refused.
fn strict<T: Record>(text: &str, decimals: &[(&str, &str)]) {
    let read = |text: &str| T::from_canonical(text.as_bytes()).map(|v| v.to_canonical());
    assert_eq!(read(text), Ok(text.as_bytes().to_vec()), "{text}");
    let parsed: serde_json::Map<String, serde_json::Value> = serde_json::from_str(text).unwrap();
    let members: Vec<(String, String)> = parsed
        .iter()
        .map(|(name, value)| (name.clone(), value.to_string()))
        .collect();
    assert_eq!(object(&members), text);
    for at in 0..members.len() {
        let mut missing = members.clone();
        missing.remove(at);
        let mut twice = members.clone();
        twice.insert(at, members[at].clone());
        for bad in [missing, twice] {
            let bad = object(&bad);
            assert_eq!(read(&bad), Err(Error::Malformed), "{bad}");
        }
    }
    for at in [0, members.len()] {
        let mut more = members.clone();
        let name = if at == 0 { "a" } else { "zz" };
        more.insert(at, (name.into(), r#""1""#.into()));
        let bad = object(&more);
        assert_eq!(read(&bad), Err(Error::Malformed), "{bad}");
    }
    for (name, max) in decimals {
        let with = |value: &str| {
            let mut members = members.clone();
            let member = members.iter_mut().find(|m| m.0 == *name);
            member.unwrap_or_else(|| panic!("no {name}")).1 = value.to_owned();
            object(&members)
        };
        let most = with(&format!(r#""{max}""#));
        assert_eq!(read(&most), Ok(most.into_bytes()), "{name}");
        let (head, last) = max.split_at(max.len() - 1);
        let over = format!(r#""{head}{}""#, last.parse::<u8>().unwrap() + 1);
        assert_eq!(read(&with(&over)), Err(Error::Overflow), "{name}");
        for bad in ["1", r#""01""#, r#""+1""#, r#""1.0""#, r#""""#] {
            assert_eq!(read(&with(bad)), Err(Error::Malformed), "{name} {bad}");
        }
    }
}

#[test]
fn every_base_record_is_strict_in_members_and_widths() {
    let profile_widths = [("disk_mib", U64), ("ram_mib", U64), ("vcpu", U64)];
    strict::<Profile>(PROFILE, &profile_widths);
    strict::<SandboxConfigure>(
        &format!(
            r#"{{"enabled":true,"min_price_per_second":"1","profile":{PROFILE},"slots":"1"}}"#
        ),
        &[("min_price_per_second", U128), ("slots", U64)],
    );
    strict::<SandboxReleaseDaughter>(
        &format!(r#"{{"operator":"{}","order":"1"}}"#, h(9, 32)),
        &[("order", U64)],
    );
    strict::<ServiceBinding>(
        &format!(
            r#"{{"order_package":"{}","service_package":"{}"}}"#,
            h(2, 32),
            h(1, 32)
        ),
        &[],
    );
    strict::<OrderInit>(
        &format!(
            r#"{{"market_package_vector":"{}","network":"{}","terms":{}}}"#,
            h(2, 352),
            h(1, 32),
            terms_text()
        ),
        &[],
    );
    // Interfaces §2 Terms: each member is required, no other member (such as an external
    // credential) is accepted.
    strict::<Terms>(
        &terms_text(),
        &[("seconds", U64), ("price_per_second", U128)],
    );
    strict::<ReferralPolicy>(r#"{"covered":false}"#, &[]);
    strict::<InferencePolicy>(
        concat!(
            r#"{"max_cached_price":"25","max_input_price":"50","max_output_price":"80","#,
            r#""max_tokens_per_request":"4096","max_total_spend":"1000000","models":["m"],"#,
            r#""providers":["https://api.x.ai/v1"],"receipt_required":false,"#,
            r#""secure_required":true}"#
        ),
        &[
            ("max_cached_price", U64),
            ("max_input_price", U64),
            ("max_output_price", U64),
            ("max_tokens_per_request", U64),
            ("max_total_spend", U128),
        ],
    );
    strict::<DaughterOrder>(
        &daughter_order_text(),
        &[
            ("module_generation", U64),
            ("order", U64),
            ("price", U128),
            ("provider", U16),
        ],
    );
    let vlek = format!(
        r#"{{"allocation_id":"6131","csp_id":"0102","hosting_profile_sha256":"{}","kind":"vlek"}}"#,
        h(9, 32)
    );
    strict::<Placement>(&vlek, &[]);
    let module = format!(
        concat!(
            r#"{{"hosting_profile_sha256":"{}","kind":"module","module_operator":"{}","#,
            r#""order":"7","ordering_wallet":"{}","provider":"2"}}"#
        ),
        h(9, 32),
        h(3, 32),
        h(4, 64)
    );
    strict::<Placement>(&module, &[("order", U64), ("provider", U16)]);
    // Interfaces §2 Boot: exactly one of the two keys; neither is refused as a missing member.
    let boot = |first: &str, placement: &str, machine: &str| {
        format!(
            concat!(
                r#"{{{}"daughter_release":"{}","endpoint":"https://[2001:db8::1]:8700",{}"#,
                r#""network":"{}","nonce":"{}","placement":{},"profile":{},"#,
                r#""tls_spki_sha256":"{}"}}"#
            ),
            first,
            h(5, 32),
            machine,
            h(1, 32),
            h(8, 32),
            placement,
            PROFILE,
            h(6, 32)
        )
    };
    let assignment = format!(r#""assignment_pubkey":"{}","#, hex(&key(4)));
    strict::<Boot>(&boot(&assignment, &vlek, ""), &[]);
    let machine = format!(r#""machine_id_sha256":"{}","#, h(7, 32));
    strict::<Boot>(&boot("", &module, &machine), &[]);
    strict::<Assignment>(&assignment_text(), &[]);
    strict::<Artifacts>(&artifacts_text(), &[]);
    strict::<Session>(&session_text(), &[]);
    strict::<Delivery>(
        &format!(
            r#"{{"attestation_challenge":"{}","evidence_sha256":"{}","manifest":{}}}"#,
            h(1, 32),
            h(2, 32),
            session_text()
        ),
        &[],
    );
    strict::<Checkpoint>(
        &format!(
            r#"{{"block_id":"{}","event_index":"0","transaction_id":"{}"}}"#,
            h(1, 32),
            h(2, 32)
        ),
        &[("event_index", U32)],
    );
    strict::<CoveredOrder>(
        &covered_order_text(),
        &[("fuel_fee_shells", U128), ("method", U64), ("nonce", U64)],
    );
}

/// GOSH Sandbox §4 "Network release", Interfaces §2 NetworkRelease: each value under its own
/// member name and at its own width.
#[test]
fn network_release_has_the_written_members() {
    let text = format!(
        concat!(
            r#"{{"market_package_vector":"{}","network":"{}","order_code_hash":"{}","#,
            r#""order_descriptor_hash":"{}","order_package":"{}","#,
            r#""order_selected_code_id":"{}","service_package":"{}"}}"#
        ),
        h(2, 352),
        h(1, 32),
        h(6, 32),
        h(7, 32),
        h(4, 32),
        h(5, 32),
        h(3, 32)
    );
    same(
        &NetworkRelease {
            network: [1; 32],
            market_package_vector: [2; 352].into(),
            service_package: [3; 32],
            order_package: [4; 32],
            order_selected_code_id: [5; 32],
            order_code_hash: [6; 32],
            order_descriptor_hash: [7; 32],
        },
        &text,
    );
    strict::<NetworkRelease>(&text, &[]);
}

/// X2: both public records reject the former sponsor member even at
/// its correct lexical position. The expected bytes come from neither encoder.
#[test]
fn the_service_binding_and_network_release_have_closed_independent_member_sets() {
    fn check<T: Record>(pairs: &[(&str, usize)]) {
        let fields: Vec<_> = pairs
            .iter()
            .map(|(name, n)| {
                (
                    name.to_string(),
                    format!(r#""{}""#, h(*n as u8, if *n == 2 { 352 } else { 32 })),
                )
            })
            .collect();
        let body = object(&fields);
        strict::<T>(&body, &[]);
        for extra in ["sponsor", "unknown"] {
            let mut changed = fields.clone();
            changed.push((extra.into(), format!(r#""{}""#, h(0, 64))));
            changed.sort();
            let request = object(&changed);
            assert!(T::from_canonical(request.as_bytes()).is_err(), "{extra}");
        }
    }
    check::<ServiceBinding>(&[("order_package", 4), ("service_package", 3)]);
    check::<NetworkRelease>(&[
        ("market_package_vector", 2),
        ("network", 1),
        ("order_code_hash", 6),
        ("order_descriptor_hash", 7),
        ("order_package", 4),
        ("order_selected_code_id", 5),
        ("service_package", 3),
    ]);
}

#[test]
fn the_hosting_digest_has_no_self_reference_and_caps_the_provider_at_sixteen_bytes() {
    for route in ["module", "direct_vlek"] {
        let direct = route == "direct_vlek";
        let csp = if direct { r#","csp_id":"0102""# } else { "" };
        let miner = if direct {
            format!(r#","vlek_miner_release":"{}""#, h(3, 32))
        } else {
            String::new()
        };
        let provider = "p".repeat(16);
        let canonical = format!(
            r#"{{"adapter_release_id":"{}","api_manifest_sha256":"{}","artifact_release_ids":["{}"]{csp},"launch":"uki","platform":"snp","provider_id":"{provider}","route":"{route}"{miner}}}"#,
            h(1, 32),
            h(2, 32),
            h(4, 32)
        );
        strict::<HostingProfile>(&canonical, &[]);
        let parsed = HostingProfile::from_canonical(canonical.as_bytes()).unwrap();
        assert_eq!(
            parsed.sha256(),
            sandbox_records::crypto::sha256(canonical.as_bytes())
        );
        let mut bad = vec![canonical.replace(&provider, &"p".repeat(17))];
        if direct {
            bad.extend([
                canonical.replace("snp", "tdx"),
                canonical.replace("uki", "dstack"),
            ]);
        } else {
            bad.push(canonical.replace(r#""launch""#, r#""csp_id":"0102","launch""#));
        }
        for other in bad {
            assert_ne!(other, canonical);
            assert_eq!(
                HostingProfile::from_canonical(other.as_bytes()),
                Err(Error::Malformed)
            );
        }
    }
}
