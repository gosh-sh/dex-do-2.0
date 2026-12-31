//! The evidence, access and release records against texts written by hand, each with the SHA-256
//! of its text computed outside the product.

use super::*;
use sandbox_records::canon::Origin;
use sandbox_records::protected::EvidenceProfile;

fn at(byte: u8, index: u32) -> Checkpoint {
    Checkpoint {
        block_id: [byte; 32],
        transaction_id: [byte + 1; 32],
        event_index: index,
    }
}

fn at_text(byte: u8, index: u32) -> String {
    format!(
        r#"{{"block_id":"{}","event_index":"{index}","transaction_id":"{}"}}"#,
        h(byte, 32),
        h(byte + 1, 32)
    )
}

/// A view whose values all derive from `byte`.
fn view(byte: u8) -> AppraisalView {
    AppraisalView {
        decision_block: [byte; 32],
        policies: vec![PolicyOpening {
            verifier: [byte + 1; 64],
            selection: at(byte + 2, 4),
            selected_code_id: [byte + 4; 32],
            code_hash: [byte + 5; 32],
            policy_sha256: [byte + 6; 32],
        }],
        admissions: vec![at(byte + 7, 5)],
    }
}

fn view_text(byte: u8) -> String {
    format!(
        concat!(
            r#"{{"admissions":[{}],"decision_block":"{}","policies":[{{"code_hash":"{}","#,
            r#""policy_sha256":"{}","selected_code_id":"{}","selection":{},"verifier":"{}"}}]}}"#
        ),
        at_text(byte + 7, 5),
        h(byte, 32),
        h(byte + 5, 32),
        h(byte + 6, 32),
        h(byte + 4, 32),
        at_text(byte + 2, 4),
        h(byte + 1, 64)
    )
}

fn authorization(recheck: Option<Checkpoint>) -> RekeyAuthorization {
    RekeyAuthorization {
        network: [1; 32],
        lease: [2; 64],
        delivery_sha256: [3; 32],
        previous_binding_sha256: [4; 32],
        generation: 9_007_199_254_740_993,
        candidate_spki_sha256: [5; 32],
        boot_challenge: [6; 32],
        session_challenge: [7; 32],
        boot_sha256: [8; 32],
        session_sha256: [9; 32],
        boot_view: view(0x20),
        session_view: view(0x40),
        recheck,
    }
}

fn authorization_text(recheck: &str) -> String {
    format!(
        concat!(
            r#"{{"boot_challenge":"{}","boot_sha256":"{}","boot_view":{},"#,
            r#""candidate_spki_sha256":"{}","delivery_sha256":"{}","#,
            r#""domain":"gosh-sandbox/rekey-authorize","generation":"9007199254740993","#,
            r#""lease":"{}","network":"{}","previous_binding_sha256":"{}",{}"#,
            r#""session_challenge":"{}","session_sha256":"{}","session_view":{}}}"#
        ),
        h(6, 32),
        h(8, 32),
        view_text(0x20),
        h(5, 32),
        h(3, 32),
        h(2, 64),
        h(1, 32),
        h(4, 32),
        recheck,
        h(7, 32),
        h(9, 32),
        view_text(0x40)
    )
}

fn boot() -> Boot {
    Boot {
        network: [1; 32],
        placement: Placement::Vlek {
            hosting_profile_sha256: [9; 32],
            csp_id: vec![1, 2],
            allocation_id: b"a1".to_vec(),
        },
        daughter_release: [5; 32],
        profile: profile(),
        tls_spki_sha256: [6; 32],
        endpoint: Origin::parse("https://203.0.113.7:8700").unwrap(),
        nonce: [8; 32],
        key: BootKey::AssignmentPubkey(key(4)),
    }
}

fn boot_text() -> String {
    format!(
        concat!(
            r#"{{"assignment_pubkey":"{}","daughter_release":"{}","#,
            r#""endpoint":"https://203.0.113.7:8700","network":"{}","nonce":"{}","#,
            r#""placement":{{"allocation_id":"6131","csp_id":"0102","#,
            r#""hosting_profile_sha256":"{}","kind":"vlek"}},"#,
            r#""profile":{},"tls_spki_sha256":"{}"}}"#
        ),
        hex(&key(4)),
        h(5, 32),
        h(1, 32),
        h(8, 32),
        h(9, 32),
        PROFILE,
        h(6, 32)
    )
}

/// The text of `value` has the digest `sha256`, which was computed outside the product.
fn hashes(value: &impl Record, sha256: &str) {
    let text = String::from_utf8(value.to_canonical()).unwrap();
    assert_eq!(hex(&value.sha256()), sha256, "{text}");
}

/// Extensions X12 RekeyAuthorization: exactly the written members under its own domain; on the
/// module route also `recheck`.
#[test]
fn rekey_authorization_has_the_written_members_on_each_route() {
    let direct = authorization_text("");
    same(&authorization(None), &direct);
    let recheck = format!(r#""recheck":{},"#, at_text(0x60, 3));
    let module = authorization_text(&recheck);
    same(&authorization(Some(at(0x60, 3))), &module);
    // The text without `recheck` is the direct route's; the evidence record holds each route to it.
    let parsed: serde_json::Value = serde_json::from_str(&module).unwrap();
    assert_eq!(parsed.as_object().unwrap().len(), 14);
    strict::<RekeyAuthorization>(&direct, &[("generation", U64)]);
    for (from, to) in [
        ("gosh-sandbox/rekey-authorize", "gosh-sandbox/rekey"),
        (r#""recheck":{"#, r#""recheck":null,"x":{"#),
    ] {
        let bad = module.replacen(from, to, 1);
        assert_ne!(bad, module);
        assert_eq!(
            RekeyAuthorization::from_canonical(bad.as_bytes()),
            Err(Error::Malformed)
        );
    }
    hashes(&authorization(None), AUTHORIZATION_SHA256);
}

/// Interfaces §4.4, Extensions X12: Rekey, RekeyEvidence and RekeyOpening are exactly the written
/// members, and evidence_sha256 is the SHA-256 of the RekeyEvidence text.
#[test]
fn rekey_and_its_evidence_and_opening_have_the_written_members() {
    let successor = Session::from_canonical(session_text().as_bytes()).unwrap();
    let evidence = RekeyEvidence {
        boot: AttestationOpening {
            record: boot(),
            challenge: [0x11; 32],
            evidence: vec![0x12, 0x13],
            collateral: vec![vec![0x14], vec![0x15, 0x16]],
        },
        session: AttestationOpening {
            record: successor,
            challenge: [0x17; 32],
            evidence: vec![0x18],
            collateral: vec![vec![0x19]],
        },
        authorization: authorization(None),
        parent_signature: [0x1a; 64],
    };
    let evidence_text = format!(
        concat!(
            r#"{{"authorization":{},"boot":{{"challenge":"{}","collateral":["14","1516"],"#,
            r#""evidence":"1213","record":{}}},"parent_signature":"{}","#,
            r#""session":{{"challenge":"{}","collateral":["19"],"evidence":"18","record":{}}}}}"#
        ),
        authorization_text(""),
        h(0x11, 32),
        boot_text(),
        h(0x1a, 64),
        h(0x17, 32),
        session_text()
    );
    same(&evidence, &evidence_text);
    strict::<RekeyEvidence>(&evidence_text, &[]);
    hashes(&evidence, REKEY_EVIDENCE_SHA256);

    let record = Rekey {
        network: [1; 32],
        lease: [2; 64],
        delivery_sha256: [3; 32],
        previous_binding_sha256: [4; 32],
        generation: 9_007_199_254_740_993,
        boot_sha256: [8; 32],
        session_sha256: [9; 32],
        evidence_sha256: evidence.sha256(),
    };
    let record_text = format!(
        concat!(
            r#"{{"boot_sha256":"{}","delivery_sha256":"{}","domain":"gosh-sandbox/rekey","#,
            r#""evidence_sha256":"{}","generation":"9007199254740993","lease":"{}","#,
            r#""network":"{}","previous_binding_sha256":"{}","session_sha256":"{}"}}"#
        ),
        h(8, 32),
        h(3, 32),
        REKEY_EVIDENCE_SHA256,
        h(2, 64),
        h(1, 32),
        h(4, 32),
        h(9, 32)
    );
    same(&record, &record_text);
    strict::<Rekey>(&record_text, &[("generation", U64)]);
    let foreign = record_text.replace("gosh-sandbox/rekey", "gosh-sandbox/rekey-start");
    assert_eq!(
        Rekey::from_canonical(foreign.as_bytes()),
        Err(Error::Malformed)
    );

    let opening_text = format!(
        r#"{{"evidence":{evidence_text},"record":{record_text},"signature":"{}"}}"#,
        h(0x1b, 64)
    );
    same(
        &RekeyOpening {
            record,
            signature: [0x1b; 64],
            evidence,
        },
        &opening_text,
    );
    strict::<RekeyOpening>(&opening_text, &[]);
}

/// Interfaces §4.3 Scope and Access: exactly the written members, and request_sha256 is the
/// SHA-256 of the Scope text.
#[test]
fn scope_and_access_have_the_written_members() {
    let scope = Scope {
        lease: [2; 64],
        delivery_sha256: [3; 32],
    };
    let scope_text = format!(
        r#"{{"delivery_sha256":"{}","lease":"{}"}}"#,
        h(3, 32),
        h(2, 64)
    );
    same(&scope, &scope_text);
    strict::<Scope>(&scope_text, &[]);
    hashes(&scope, SCOPE_SHA256);
    let access_text = format!(
        concat!(
            r#"{{"challenge":"{}","domain":"gosh-sandbox/access","lease":"{}","network":"{}","#,
            r#""request_sha256":"{}","tls_spki_sha256":"{}"}}"#
        ),
        h(6, 32),
        h(2, 64),
        h(1, 32),
        SCOPE_SHA256,
        h(5, 32)
    );
    let access = Access {
        network: [1; 32],
        lease: [2; 64],
        request_sha256: scope.sha256(),
        tls_spki_sha256: [5; 32],
        challenge: [6; 32],
    };
    same(&access, &access_text);
    strict::<Access>(&access_text, &[]);
    let foreign = access_text.replace("gosh-sandbox/access", "gosh-sandbox/assign");
    assert_eq!(
        Access::from_canonical(foreign.as_bytes()),
        Err(Error::Malformed)
    );
}

/// GOSH Sandbox §4 Session: with inference exactly three more members, each required.
#[test]
fn an_inference_session_has_three_more_members() {
    let plain = session_text();
    let text = plain
        .replace(
            r#""daughter_release""#,
            &format!(
                r#""buyer_wallet_pubkey":"{}","daughter_release""#,
                hex(&key(4))
            ),
        )
        .replace(
            r#""inference":false,"#,
            &format!(
                r#""inference":true,"inference_policy_sha256":"{}","#,
                h(0x2c, 32)
            ),
        )
        .replace(
            r#""seller_wallet""#,
            &format!(
                r#""recovery_capsule_sha256":"{}","seller_wallet""#,
                h(0x2b, 32)
            ),
        );
    let mut session = Session::from_canonical(plain.as_bytes()).unwrap();
    session.inference = Some(SessionInference {
        buyer_wallet: sandbox_records::BuyerWalletIdentity::LegacyPublicKey(key(4)),
        recovery_capsule_sha256: [0x2b; 32],
        inference_policy_sha256: [0x2c; 32],
    });
    same(&session, &text);
    strict::<Session>(&text, &[]);
    // The three members belong to inference only.
    let off = text.replace(r#""inference":true"#, r#""inference":false"#);
    assert_eq!(
        Session::from_canonical(off.as_bytes()),
        Err(Error::Malformed)
    );
}

/// Extensions X6 EvidenceProfile: exactly the written members; tee_profile_sha256 is the SHA-256
/// of that text, so one other value is another profile.
#[test]
fn the_evidence_profile_and_its_hash_are_the_written_text() {
    let text = format!(
        concat!(
            r#"{{"connection_binding_sha256":"{}","evidence_schema_sha256":"{}","#,
            r#""model":"m-1","model_scope_sha256":"{}","plugin_release_id":"{}","#,
            r#""policy_sha256":"{}","protected_stages_sha256":"{}","#,
            r#""provider":"https://api.example.com/v1","receipt_schema_sha256":"{}","#,
            r#""trust_roots_sha256":"{}"}}"#
        ),
        h(0x31, 32),
        h(0x32, 32),
        h(0x33, 32),
        h(0x34, 32),
        h(0x35, 32),
        h(0x36, 32),
        h(0x37, 32),
        h(0x38, 32)
    );
    let profile = EvidenceProfile {
        provider: "https://api.example.com/v1".into(),
        model: "m-1".into(),
        plugin_release_id: [0x34; 32],
        evidence_schema_sha256: [0x32; 32],
        receipt_schema_sha256: [0x37; 32],
        policy_sha256: [0x35; 32],
        trust_roots_sha256: [0x38; 32],
        protected_stages_sha256: [0x36; 32],
        model_scope_sha256: [0x33; 32],
        connection_binding_sha256: [0x31; 32],
    };
    same(&profile, &text);
    strict::<EvidenceProfile>(&text, &[]);
    hashes(&profile, PROFILE_SHA256);
    let members: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&text).unwrap();
    for (name, value) in members {
        let value = value.as_str().unwrap();
        let last = if value.ends_with('9') { "8" } else { "9" };
        let other = text.replace(value, &format!("{}{last}", &value[..value.len() - 1]));
        let other = EvidenceProfile::from_canonical(other.as_bytes()).unwrap();
        assert_ne!(hex(&other.sha256()), PROFILE_SHA256, "{name}");
    }
}

/// Interfaces §3 DaughterManifest and Source: exactly the written members, each value under its
/// own name.
#[test]
fn the_daughter_manifest_and_its_source_have_the_written_members() {
    let source_text = format!(
        r#"{{"build_inputs_sha256":"{}","snapshot_hash":"{}"}}"#,
        h(0x46, 32),
        h(0x45, 32)
    );
    let source = Source {
        snapshot_hash: [0x45; 32],
        build_inputs_sha256: [0x46; 32],
    };
    same(&source, &source_text);
    strict::<Source>(&source_text, &[]);
    let text = format!(
        concat!(
            r#"{{"build_evidence_sha256":"{}","hosting_profiles":[{{"adapter_release_id":"{}","#,
            r#""api_manifest_sha256":"{}","artifact_release_ids":["{}"],"launch":"uki","#,
            r#""platform":"snp","provider_id":"vpsbg","route":"module"}}],"#,
            r#""launch":{{"image_sha256":"{}","kind":"uki","measurements":"4b4c"}},"#,
            r#""network_release_sha256":"{}","platform":"snp","#,
            r#""profiles":[{{"artifacts":{},"profile":{}}}],"release_id":"{}","#,
            r#""service_binding":{{"order_package":"{}","service_package":"{}"}},"#,
            r#""source":{}}}"#
        ),
        h(0x47, 32),
        h(0x48, 32),
        h(0x49, 32),
        h(0x42, 32),
        h(0x4a, 32),
        h(0x41, 32),
        artifacts_text(),
        PROFILE,
        h(0x42, 32),
        h(0x44, 32),
        h(0x43, 32),
        source_text
    );
    let manifest = DaughterManifest {
        network_release_sha256: [0x41; 32],
        release_id: [0x42; 32],
        launch: Launch::Uki {
            image_sha256: [0x4a; 32],
            measurements: vec![0x4b, 0x4c],
            vlek_miner_release: None,
        },
        service_binding: ServiceBinding {
            service_package: [0x43; 32],
            order_package: [0x44; 32],
        },
        source,
        build_evidence_sha256: [0x47; 32],
        profiles: vec![ProfileEntry {
            profile: profile(),
            artifacts: Artifacts::from_canonical(artifacts_text().as_bytes()).unwrap(),
        }],
        hosting_profiles: vec![HostingProfile {
            provider_id: "vpsbg".into(),
            route: Route::Module,
            platform: "snp".into(),
            launch: "uki".into(),
            adapter_release_id: [0x48; 32],
            artifact_release_ids: vec![[0x42; 32]],
            api_manifest_sha256: [0x49; 32],
        }],
    };
    same(&manifest, &text);
    strict::<DaughterManifest>(&text, &[]);
    // A member missing, doubled or unknown inside `source` refuses the whole manifest.
    let build = format!(r#""build_inputs_sha256":"{}","#, h(0x46, 32));
    for source in [
        source_text.replace(&build, ""),
        source_text.replace(&build, &build.repeat(2)),
        source_text.replace('{', r#"{"a":"1","#),
    ] {
        let bad = text.replace(&source_text, &source);
        assert_ne!(bad, text);
        assert_eq!(
            DaughterManifest::from_canonical(bad.as_bytes()),
            Err(Error::Malformed)
        );
    }
}

/// GOSH Sandbox §4, Interfaces §2: the 480 bytes of ServiceInit at their literal places.
#[test]
fn service_init_is_480_bytes_at_the_written_places() {
    use sandbox_records::sbc3::ServiceInit;
    let vector: [u8; 352] = core::array::from_fn(|i| 0x20 + (i / 32) as u8);
    let init = ServiceInit {
        network: [0x11; 32],
        vector: vector.into(),
        seller_key: [0x5a; 32],
        order_package: [0x44; 32],
    };
    let mut written = [0u8; 480];
    written[..64].fill(0x11);
    written[64..416].copy_from_slice(&vector);
    written[416..448].fill(0x5a);
    written[448..480].fill(0x44);
    let bytes = init.to_bytes();
    assert_eq!(bytes.len(), 480);
    assert_eq!(bytes[..], written[..]);
    assert_eq!(ServiceInit::parse(&written), Ok(init));
    assert!(ServiceInit::parse(&written[..479]).is_err());
}

const AUTHORIZATION_SHA256: &str =
    "e7650332f41605bbb887e0fd15b01f57d565cf7442d5a3470a2c4224fd1f21b7";
const REKEY_EVIDENCE_SHA256: &str =
    "cb180cf679a4eca54f03dfb37fac9c1762c35fc13fd4d15f26e814e02bace240";
const SCOPE_SHA256: &str = "bb8462364f6898ad0f4f5e64c52969068ca9647ba6e3e18ae20ae0d99a1447b1";
const PROFILE_SHA256: &str = "fe24fa2bfd636b82dbf950383590ac9c670b7e7940396b4175c975f983c22093";
