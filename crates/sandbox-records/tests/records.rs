//! Independent checks of Interfaces §§1-4 encodings, refusals and vectors.

use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::canon::{Origin, Reader};
use sandbox_records::sbc3::{self, Carrier, Certificate, Preimage, Registration};
use sandbox_records::*;

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// RFC 8785 for these objects: serde_json's default map sorts members by
/// name and writes no whitespace and the same string escapes.
fn assert_rfc8785(bytes: &[u8]) {
    let v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(
        serde_json::to_vec(&v).unwrap(),
        bytes,
        "{}",
        String::from_utf8_lossy(bytes)
    );
}

/// The members a record may lack: the ModuleEvidence and wallet Init of a DeliveryEvidence, the
/// recheck of a RekeyAuthorization and the designated miner release of a UKI launch.
const OPTIONAL: [&str; 4] = [
    "buyer_wallet_init",
    "module",
    "recheck",
    "vlek_miner_release",
];

/// The JSON pointer of every object in `v`.
fn objects(v: &serde_json::Value, at: String, out: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(members) => {
            for (name, v) in members {
                objects(v, format!("{at}/{name}"), out);
            }
            out.push(at);
        }
        serde_json::Value::Array(items) => {
            for (n, v) in items.iter().enumerate() {
                objects(v, format!("{at}/{n}"), out);
            }
        }
        _ => {}
    }
}

/// GOSH Sandbox §4 "exact fields": the canonical bytes `b` of a `T` with one more member, or
/// without one that is not optional, in the record or any object inside it are malformed.
fn exact_members<T: Record>(b: &[u8]) {
    let v: serde_json::Value = serde_json::from_slice(b).unwrap();
    let mut paths = Vec::new();
    objects(&v, String::new(), &mut paths);
    let refused = |v: &serde_json::Value| {
        let bytes = serde_json::to_vec(v).unwrap();
        matches!(T::from_canonical(&bytes), Err(Error::Malformed))
    };
    for path in &paths {
        let mut more = v.clone();
        let object = more.pointer_mut(path).unwrap().as_object_mut().unwrap();
        object.insert("zzzz".into(), "1".into());
        assert!(refused(&more), "one more member in {path:?}");
        for name in v.pointer(path).unwrap().as_object().unwrap().keys() {
            let mut less = v.clone();
            let object = less.pointer_mut(path).unwrap().as_object_mut().unwrap();
            object.remove(name);
            assert!(
                refused(&less) || OPTIONAL.contains(&name.as_str()),
                "without {path}/{name}"
            );
        }
    }
}

fn roundtrip<T: Record + PartialEq + std::fmt::Debug>(v: &T) -> Vec<u8> {
    let b = v.to_canonical();
    assert_rfc8785(&b);
    assert_eq!(&T::from_canonical(&b).unwrap(), v);
    exact_members::<T>(&b);
    b
}

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 20480,
    }
}

fn terms() -> Terms {
    Terms {
        customer_pubkey: key(1),
        profile: profile(),
        seconds: 60,
        price_per_second: 5,
        access_key: key(2),
        byop: false,
        seller_wallet: [6; 64],
        inference: None,
        referral_policy: ReferralPolicy { covered: false },
    }
}

fn policy() -> InferencePolicy {
    InferencePolicy {
        models: vec!["llama-3.1-8b-instant".into(), "openai/gpt-oss-120b".into()],
        providers: vec![
            "https://api.groq.com/openai/v1".into(),
            "https://openrouter.ai/api/v1".into(),
        ],
        max_input_price: 50,
        max_cached_price: 25,
        max_output_price: 80,
        max_total_spend: 1_000_000,
        max_tokens_per_request: 4096,
        secure_required: true,
        receipt_required: false,
    }
}

/// Terms with native inference and a covered referral (Interfaces §2 Terms).
fn inference_terms() -> Terms {
    Terms {
        inference: Some(TermsInference {
            recovery_key: [9; 32],
            inference_policy: policy(),
        }),
        referral_policy: ReferralPolicy { covered: true },
        ..terms()
    }
}

fn origin(s: &str) -> Origin {
    Origin::parse(s).unwrap()
}

fn session() -> Session {
    Session {
        network: [1; 32],
        lease: [2; 64],
        terms_sha256: [3; 32],
        seller_wallet: [4; 64],
        parent_identity_sha256: [5; 32],
        daughter_release: [6; 32],
        boot_sha256: [7; 32],
        assignment_sha256: [8; 32],
        profile: profile(),
        observed_resources: profile(),
        artifacts: Artifacts {
            rootfs_sha256: [9; 32],
            runsc_sha256: [10; 32],
            enforcement_sha256: [11; 32],
        },
        accounting_pubkey: key(3),
        tls_spki_sha256: [13; 32],
        endpoint: [0xa7; 66],
        inference: None,
    }
}

fn boot(module: bool) -> Boot {
    Boot {
        network: [1; 32],
        placement: if module {
            Placement::Module {
                module_operator: [3; 32],
                order: 7,
                ordering_wallet: [4; 64],
                provider: 2,
                hosting_profile_sha256: [9; 32],
            }
        } else {
            Placement::Vlek {
                csp_id: vec![1, 2],
                allocation_id: b"alloc-1".to_vec(),
                hosting_profile_sha256: [9; 32],
            }
        },
        daughter_release: [5; 32],
        profile: profile(),
        tls_spki_sha256: [6; 32],
        endpoint: origin("https://[2001:db8::1]:8700"),
        nonce: [0x34; 32],
        key: if module {
            BootKey::MachineIdSha256([7; 32])
        } else {
            BootKey::AssignmentPubkey(key(4))
        },
    }
}

const FINAL_VECTOR: &str = r#"{"beneficiary":"05050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505","buyer_wallet":"06060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606060606","cap":"4","checkpoint":{"block_id":"0707070707070707070707070707070707070707070707070707070707070707","event_index":"0","transaction_id":"0808080808080808080808080808080808080808080808080808080808080808"},"delivery_sha256":"0404040404040404040404040404040404040404040404040404040404040404","domain":"gosh-sandbox/referral/final","eligible_paid":"2","evidence_sha256":"0909090909090909090909090909090909090909090909090909090909090909","lease":"02020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202","network":"0101010101010101010101010101010101010101010101010101010101010101","policy_version":"1","rate_bps":"5000","terms_sha256":"0303030303030303030303030303030303030303030303030303030303030303"}"#;

#[test]
fn final_statement_acceptance_vector() {
    let s = FinalStatement::from_canonical(FINAL_VECTOR.as_bytes()).unwrap();
    assert_eq!(s.to_canonical(), FINAL_VECTOR.as_bytes());
    assert_eq!(
        hex(&s.sha256()),
        "1f8d904fe82d0999215523678e2ad9d789088ec2dda4d1a5a753219d3412093e"
    );
    assert_eq!(s.cap, 4);
    assert_eq!(s.checkpoint.event_index, 0);
}

#[test]
fn every_base_record_round_trips_canonically() {
    roundtrip(&profile());
    roundtrip(&SandboxConfigure {
        enabled: true,
        profile: profile(),
        min_price_per_second: u128::MAX,
        slots: u64::MAX,
    });
    roundtrip(&SandboxReleaseDaughter {
        operator: [9; 32],
        order: (1 << 53) + 1,
    });
    roundtrip(&ServiceBinding {
        service_package: [1; 32],
        order_package: [2; 32],
    });
    let t = terms();
    roundtrip(&t);
    assert!(t.inference.is_none());
    roundtrip(&OrderInit {
        network: [1; 32],
        market_package_vector: [2; sbc3::VECTOR_LEN].into(),
        terms: t,
    });
    roundtrip(&DaughterOrder {
        network: [1; 32],
        order_contract: [2; 64],
        order: u64::MAX,
        service: [3; 64],
        lease: [4; 64],
        lease_owner: key(5),
        lease_nonce: [6; 32],
        lease_init_hash: [7; 32],
        ordering_wallet: [8; 64],
        provider: u16::MAX,
        provider_name: "vpsbg".into(),
        hosting_profile_sha256: [12; 32],
        tenant_sha256: [9; 32],
        release_id: [10; 32],
        module_release_id: [11; 32],
        module_generation: 3,
        price: u128::MAX,
    });
    let b = roundtrip(&boot(false));
    let m = roundtrip(&boot(true));
    roundtrip(&Assignment {
        network: [1; 32],
        allocation: Placement::from_canonical(&boot(false).placement.to_canonical())
            .unwrap()
            .sha256(),
        boot_sha256: sha(&b),
        lease: [2; 64],
        terms_sha256: [3; 32],
        challenge: [4; 32],
        seller_wallet: [5; 64],
        parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
    });
    roundtrip(&session());
    let mut inf = session();
    inf.inference = Some(SessionInference {
        buyer_wallet: sandbox_records::BuyerWalletIdentity::LegacyPublicKey(key(9)),
        recovery_capsule_sha256: [1; 32],
        inference_policy_sha256: [2; 32],
    });
    roundtrip(&inf);
    let d = Delivery {
        manifest: session(),
        attestation_challenge: [1; 32],
        evidence_sha256: [2; 32],
    };
    roundtrip(&d);
    roundtrip(&Scope {
        lease: [1; 64],
        delivery_sha256: d.sha256(),
    });
    roundtrip(&Access {
        network: [1; 32],
        lease: [2; 64],
        request_sha256: [3; 32],
        tls_spki_sha256: [4; 32],
        challenge: [5; 32],
    });
    let rekey = Rekey {
        network: [1; 32],
        lease: [2; 64],
        delivery_sha256: d.sha256(),
        previous_binding_sha256: d.sha256(),
        generation: 0,
        boot_sha256: sha(&m),
        session_sha256: [4; 32],
        evidence_sha256: [5; 32],
    };
    roundtrip(&rekey);
    let open_boot = AttestationOpening {
        record: boot(true),
        challenge: [1; 32],
        evidence: vec![1, 2, 3],
        collateral: vec![vec![], vec![4]],
    };
    let open_session = AttestationOpening {
        record: session(),
        challenge: [2; 32],
        evidence: vec![5],
        collateral: vec![],
    };
    let cp = Checkpoint {
        block_id: [1; 32],
        transaction_id: [2; 32],
        event_index: u32::MAX,
    };
    let view = AppraisalView {
        decision_block: [9; 32],
        policies: vec![PolicyOpening {
            verifier: [1; 64],
            selection: cp,
            selected_code_id: [2; 32],
            code_hash: [3; 32],
            policy_sha256: [4; 32],
        }],
        admissions: vec![cp],
    };
    let bytes = roundtrip(&DeliveryEvidence {
        boot: open_boot.clone(),
        boot_view: view.clone(),
        assignment: Assignment::from_canonical(
            &Assignment {
                network: [1; 32],
                allocation: [1; 32],
                boot_sha256: [1; 32],
                lease: [1; 64],
                terms_sha256: [1; 32],
                challenge: [1; 32],
                seller_wallet: [1; 64],
                parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
            }
            .to_canonical(),
        )
        .unwrap(),
        parent_signature: [1; 64],
        assignment_signature: [2; 64],
        session: open_session.clone(),
        session_view: view.clone(),
        module: Some(ModuleEvidence {
            certification: cp,
            recording: cp,
            machine: cp,
        }),
        buyer_wallet_init: None,
    });
    // Interfaces §4.3, Extensions X12: both historical appraisal views are committed members.
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains(r#","boot_view":{"admissions":"#));
    assert!(text.contains(r#","session_view":{"admissions":"#));
    let without = text.replace(
        &format!(
            r#","session_view":{}"#,
            String::from_utf8(view.to_canonical()).unwrap()
        ),
        "",
    );
    assert_eq!(
        DeliveryEvidence::from_canonical(without.as_bytes()),
        Err(Error::Malformed),
        "no session_view"
    );
    roundtrip(&view);
    let evidence = RekeyEvidence {
        boot: open_boot,
        session: open_session.clone(),
        authorization: authorization(Some(cp), view.clone()),
        parent_signature: [4; 64],
    };
    roundtrip(&evidence);
    roundtrip(&RekeyOpening {
        record: rekey,
        signature: [3; 64],
        evidence,
    });
    roundtrip(&SandboxRekey {
        delivery: d.clone(),
        record: rekey,
        signature: [3; 64],
        session: session(),
    });
    let covered = CoveredOrder {
        network: [1; 32],
        lease: [2; 64],
        terms_sha256: [3; 32],
        delivery_sha256: [4; 32],
        buyer_wallet: [5; 64],
        nonce: 7,
        book: [6; 64],
        method: u64::MAX,
        value: vec![1, 2, 3],
        fuel_fee_shells: u128::MAX,
        body_sha256: [8; 32],
        authorization_id: [9; 32],
    };
    roundtrip(&covered);
    let purchase = covered.purchase();
    roundtrip(&purchase);
    assert_eq!(
        (
            purchase.nonce,
            purchase.value.as_slice(),
            purchase.authorization_id
        ),
        (7, &[1u8, 2, 3][..], [9; 32])
    );
    roundtrip(&AuthorizeOrder {
        delivery: d.clone(),
        order: covered,
        signature: [1; 64],
    });
    roundtrip(&SandboxReferral {
        lease_owner: key(1),
        lease_nonce: [2; 32],
        lease_init_hash: [3; 32],
        market_context_sha256: [4; 32],
        buyer_wallet: [5; 64],
        authorization_id: [6; 32],
        purchase_sha256: [7; 32],
        beneficiary: [8; 64],
        ends_at: u64::MAX,
    });
    let nr = NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sbc3::VECTOR_LEN].into(),
        service_package: [3; 32],
        order_package: [4; 32],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    };
    roundtrip(&nr);
    let entry = |vcpu| ProfileEntry {
        profile: Profile {
            vcpu,
            ram_mib: 1,
            disk_mib: 1,
        },
        artifacts: Artifacts {
            rootfs_sha256: [1; 32],
            runsc_sha256: [2; 32],
            enforcement_sha256: [3; 32],
        },
    };
    let mut manifest = DaughterManifest {
        network_release_sha256: nr.sha256(),
        release_id: [8; 32],
        launch: Launch::Uki {
            image_sha256: [1; 32],
            measurements: vec![1, 2],
            vlek_miner_release: Some([2; 32]),
        },
        service_binding: nr.service_binding(),
        source: Source {
            snapshot_hash: [3; 32],
            build_inputs_sha256: [4; 32],
        },
        build_evidence_sha256: [5; 32],
        profiles: vec![entry(1), entry(2)],
        hosting_profiles: vec![hosting(Route::Module)],
    };
    roundtrip(&manifest);
    assert_eq!(manifest.platform(), "snp");
    manifest.launch = Launch::Dstack {
        compose_sha256: [1; 32],
        measurements: vec![],
    };
    // X14: a TDX release admits only TDX/dstack hosting profiles.
    manifest.hosting_profiles[0].platform = "tdx".into();
    manifest.hosting_profiles[0].launch = "dstack".into();
    let bytes = roundtrip(&manifest);
    assert!(String::from_utf8(bytes)
        .unwrap()
        .contains(r#""platform":"tdx""#));
    // Unsorted or duplicate profiles and a wrong platform refuse.
    manifest.profiles = vec![entry(2), entry(1)];
    assert_eq!(
        DaughterManifest::from_canonical(&manifest.to_canonical()),
        Err(Error::Malformed)
    );
    manifest.profiles = vec![entry(1), entry(1)];
    assert_eq!(
        DaughterManifest::from_canonical(&manifest.to_canonical()),
        Err(Error::Malformed)
    );
    manifest.profiles = vec![];
    assert_eq!(
        DaughterManifest::from_canonical(&manifest.to_canonical()),
        Err(Error::Malformed)
    );
    manifest.profiles = vec![entry(1)];
    let wrong = String::from_utf8(manifest.to_canonical())
        .unwrap()
        .replace(r#""platform":"tdx""#, r#""platform":"snp""#);
    assert_eq!(
        DaughterManifest::from_canonical(wrong.as_bytes()),
        Err(Error::Malformed)
    );
}

/// A hosting profile of daughter release `[8; 32]` (Extensions X3).
fn hosting(route: Route) -> HostingProfile {
    HostingProfile {
        provider_id: "vpsbg".into(),
        route,
        platform: "snp".into(),
        launch: "uki".into(),
        adapter_release_id: [0x41; 32],
        artifact_release_ids: vec![[8; 32]],
        api_manifest_sha256: [0x42; 32],
    }
}

#[test]
fn hosting_profiles_are_exact_and_name_their_release() {
    let module = hosting(Route::Module);
    let bytes = roundtrip(&module);
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        format!(
            r#"{{"adapter_release_id":"{a}","api_manifest_sha256":"{m}","artifact_release_ids":["{r}"],"launch":"uki","platform":"snp","provider_id":"vpsbg","route":"module"}}"#,
            a = "41".repeat(32),
            m = "42".repeat(32),
            r = "08".repeat(32)
        )
    );
    let direct = hosting(Route::DirectVlek {
        csp_id: b"cloud".to_vec(),
        vlek_miner_release: [2; 32],
    });
    let bytes = roundtrip(&direct);
    assert!(String::from_utf8(bytes)
        .unwrap()
        .contains(&format!(r#""csp_id":"{}","launch""#, hex(b"cloud"))));
    let refused = |edit: &dyn Fn(&mut HostingProfile)| {
        let mut p = module.clone();
        edit(&mut p);
        HostingProfile::from_canonical(&p.to_canonical())
    };
    for e in [
        refused(&|p| p.artifact_release_ids.clear()),
        refused(&|p| p.artifact_release_ids = vec![[9; 32], [8; 32]]),
        refused(&|p| p.artifact_release_ids = vec![[8; 32], [8; 32]]),
        refused(&|p| p.provider_id = "seventeen-bytes-x".into()),
        refused(&|p| p.provider_id = "\u{e9}".into()),
        refused(&|p| p.platform = "tdx".into()),
        refused(&|p| p.launch = "dstack".into()),
        refused(&|p| p.platform = "nitro".into()),
        // Direct VLEK is SNP/UKI only.
        refused(&|p| {
            *p = hosting(Route::DirectVlek {
                csp_id: vec![1],
                vlek_miner_release: [2; 32],
            });
            p.platform = "tdx".into();
            p.launch = "dstack".into();
        }),
    ] {
        assert_eq!(e, Err(Error::Malformed));
    }
    let mut longest = module.clone();
    longest.provider_id = "sixteen-bytes-xy".into();
    roundtrip(&longest);
    let mut tdx = module.clone();
    tdx.platform = "tdx".into();
    tdx.launch = "dstack".into();
    roundtrip(&tdx);
    // A module profile with a CSP id, or a direct one without it, is refused.
    let text = |p: &HostingProfile| String::from_utf8(p.to_canonical()).unwrap();
    let with_csp = text(&module).replacen(r#","launch""#, r#","csp_id":"01","launch""#, 1);
    assert_eq!(
        HostingProfile::from_canonical(with_csp.as_bytes()),
        Err(Error::Malformed)
    );
    let without = text(&direct).replacen(&format!(r#","csp_id":"{}""#, hex(b"cloud")), "", 1);
    assert_eq!(
        HostingProfile::from_canonical(without.as_bytes()),
        Err(Error::Malformed)
    );
    let without = text(&direct).replacen(
        &format!(r#","vlek_miner_release":"{}""#, "02".repeat(32)),
        "",
        1,
    );
    assert_ne!(without, text(&direct));
    assert_eq!(
        HostingProfile::from_canonical(without.as_bytes()),
        Err(Error::Malformed)
    );

    // In the manifest: nonempty, unique, sorted by H(HostingProfile), naming the release, and a
    // direct profile names the designated SNP miner release.
    let mut manifest = DaughterManifest {
        network_release_sha256: [1; 32],
        release_id: [8; 32],
        launch: Launch::Uki {
            image_sha256: [1; 32],
            measurements: vec![1],
            vlek_miner_release: Some([2; 32]),
        },
        service_binding: ServiceBinding {
            service_package: [3; 32],
            order_package: [4; 32],
        },
        source: Source {
            snapshot_hash: [3; 32],
            build_inputs_sha256: [4; 32],
        },
        build_evidence_sha256: [5; 32],
        profiles: vec![ProfileEntry {
            profile: profile(),
            artifacts: Artifacts {
                rootfs_sha256: [1; 32],
                runsc_sha256: [2; 32],
                enforcement_sha256: [3; 32],
            },
        }],
        hosting_profiles: vec![module.clone(), direct.clone()],
    };
    manifest.hosting_profiles.sort_by_key(|p| p.sha256());
    roundtrip(&manifest);
    assert_eq!(manifest.hosting_profile(&direct.sha256()), Some(&direct));
    assert_eq!(manifest.hosting_profile(&[0; 32]), None);
    let refused = |edit: &dyn Fn(&mut DaughterManifest)| {
        let mut m = manifest.clone();
        edit(&mut m);
        DaughterManifest::from_canonical(&m.to_canonical())
    };
    for e in [
        refused(&|m| m.hosting_profiles.clear()),
        refused(&|m| m.hosting_profiles.reverse()),
        refused(&|m| m.hosting_profiles = vec![module.clone(), module.clone()]),
        refused(&|m| m.release_id = [9; 32]),
        // X14: a TDX/dstack hosting profile is not supported by an SNP/UKI release.
        refused(&|m| {
            let mut tdx = module.clone();
            tdx.platform = "tdx".into();
            tdx.launch = "dstack".into();
            m.hosting_profiles = vec![tdx];
        }),
        refused(&|m| {
            m.launch = Launch::Uki {
                image_sha256: [1; 32],
                measurements: vec![1],
                vlek_miner_release: Some([7; 32]),
            }
        }),
    ] {
        assert_eq!(e, Err(Error::Malformed));
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    sandbox_records::crypto::sha256(b)
}

fn edit(v: &impl Record, from: &str, to: &str) -> Vec<u8> {
    let s = String::from_utf8(v.to_canonical()).unwrap();
    assert!(s.contains(from), "{from} in {s}");
    s.replacen(from, to, 1).into_bytes()
}

#[test]
fn noncanonical_inputs_are_refused() {
    let p = profile();
    let bad = |b: &[u8]| Profile::from_canonical(b);
    for b in [
        &br#"{"disk_mib":"20480", "ram_mib":"4096","vcpu":"2"}"#[..],
        br#"{"ram_mib":"4096","disk_mib":"20480","vcpu":"2"}"#,
        br#"{"disk_mib":"20480","disk_mib":"20480","ram_mib":"4096","vcpu":"2"}"#,
        br#"{"disk_mib":"20480","ram_mib":"4096","vcpu":"2","x":"1"}"#,
        br#"{"disk_mib":"20480","ram_mib":"4096"}"#,
        br#"{"disk_mib":20480,"ram_mib":"4096","vcpu":"2"}"#,
        br#"{"disk_mib":"020480","ram_mib":"4096","vcpu":"2"}"#,
        br#"{"disk_mib":"+1","ram_mib":"4096","vcpu":"2"}"#,
        br#"{"disk_mib":"1.0","ram_mib":"4096","vcpu":"2"}"#,
        br#"{"disk_mib":"1e3","ram_mib":"4096","vcpu":"2"}"#,
        br#"{"disk_mib":"","ram_mib":"4096","vcpu":"2"}"#,
        br#"{"disk_mib":null,"ram_mib":"4096","vcpu":"2"}"#,
        br#"{"disk_mib":"0","ram_mib":"4096","vcpu":"2"}"#,
        br#"{"disk_mib":"20480","ram_mib":"4096","vcpu":"2"} "#,
        br#"{"disk_mib":"20480","ram_mib":"4096","vcpu":"2"}"#.as_slice().split_last().unwrap().1,
    ] {
        assert_eq!(
            bad(b),
            Err(Error::Malformed),
            "{}",
            String::from_utf8_lossy(b)
        );
    }
    assert_eq!(
        bad(br#"{"disk_mib":"18446744073709551616","ram_mib":"1","vcpu":"1"}"#),
        Err(Error::Overflow)
    );
    assert_eq!(
        bad(br#"{"disk_mib":"18446744073709551615","ram_mib":"9007199254740993","vcpu":"1"}"#)
            .unwrap()
            .ram_mib,
        9_007_199_254_740_993
    );
    assert_eq!(Profile::from_canonical(&p.to_canonical()), Ok(p));
    let c = SandboxConfigure {
        enabled: false,
        profile: p,
        min_price_per_second: 1,
        slots: 3,
    };
    let u128_over = edit(
        &c,
        r#""min_price_per_second":"1""#,
        r#""min_price_per_second":"340282366920938463463374607431768211456""#,
    );
    assert_eq!(
        SandboxConfigure::from_canonical(&u128_over),
        Err(Error::Overflow)
    );
    let max = edit(
        &c,
        r#""min_price_per_second":"1""#,
        r#""min_price_per_second":"340282366920938463463374607431768211455""#,
    );
    assert_eq!(
        SandboxConfigure::from_canonical(&max)
            .unwrap()
            .min_price_per_second,
        u128::MAX
    );
    assert_eq!(
        SandboxConfigure::from_canonical(&edit(&c, "false", "0")),
        Err(Error::Malformed)
    );
    assert_eq!(
        SandboxConfigure::from_canonical(&edit(&c, r#""slots":"3""#, r#""slots":3"#)),
        Err(Error::Malformed)
    );
    // The release body takes an A32 operator, never an A64 address.
    let r = SandboxReleaseDaughter {
        operator: [0xab; 32],
        order: 1,
    };
    assert_eq!(
        SandboxReleaseDaughter::from_canonical(&edit(&r, &"ab".repeat(32), &"ab".repeat(64))),
        Err(Error::Malformed)
    );
    assert_eq!(
        SandboxReleaseDaughter::from_canonical(&edit(&r, &"ab".repeat(32), &"AB".repeat(32))),
        Err(Error::Malformed)
    );
    assert_eq!(
        SandboxReleaseDaughter::from_canonical(&edit(
            &r,
            r#""order":"1""#,
            r#""order":"18446744073709551616""#
        )),
        Err(Error::Overflow)
    );
    assert_eq!(
        SandboxReleaseDaughter::from_canonical(&edit(&r, r#","order":"1""#, "")),
        Err(Error::Malformed)
    );
}

#[test]
fn strings_take_only_rfc8785_escapes() {
    let ok = |s: &str| Reader::new(s.as_bytes()).unwrap().string();
    assert_eq!(ok(r#""a\u001fb""#).unwrap(), "a\u{1f}b");
    assert_eq!(ok(r#""\n\"\\""#).unwrap(), "\n\"\\");
    assert_eq!(ok("\"\u{e9}\"").unwrap(), "\u{e9}");
    for bad in [
        r#""\u001F""#,
        r#""\u000a""#,
        r#""\/""#,
        r#""\u0041""#,
        "\"a\nb\"",
        r#""\x""#,
    ] {
        assert_eq!(ok(bad), Err(Error::Malformed), "{bad}");
    }
    let mut o = Vec::new();
    sandbox_records::canon::string(&mut o, "\u{1f}\n\"\\\u{7f}");
    assert_eq!(
        o,
        br#""\u001f\n\"\\"#.iter().chain("\u{7f}\"".as_bytes()).copied().collect::<Vec<_>>()
    );
    assert_eq!(Reader::new(b"\"\xff\"").err(), Some(Error::Malformed));
}

#[test]
fn origins_have_one_canonical_spelling() {
    for good in [
        "https://203.0.113.7:8700",
        "https://203.0.113.7:8701",
        "https://203.0.113.7:1024",
        "https://203.0.113.7:65535",
        "https://[2001:db8::1]:8700",
        "https://[2001:db8::1]:1024",
        "https://[2001:db8::1]:65535",
        "https://[2001:db8:0:1:1:1:1:1]:8700",
        "https://[::1]:8700",
    ] {
        assert_eq!(origin(good).text(), good);
    }
    assert_eq!(
        origin("https://203.0.113.7:40123"),
        Origin("203.0.113.7".parse().unwrap(), 40123)
    );
    for bad in [
        "https://203.0.113.07:8700",
        "https://203.0.113.7:0",
        "https://203.0.113.7:443",
        "https://203.0.113.7:1023",
        "https://203.0.113.7:65536",
        "https://203.0.113.7:08700",
        "https://203.0.113.7:+8700",
        "https://203.0.113.7:",
        "https://[2001:db8::1]",
        "https://[2001:db8::1]:80",
        "https://[fe80::1%1]:8700",
        "https://[2001:db8::1]:1023",
        "https://203.0.113.7:8700/",
        "https://203.0.113.7:8700/v1",
        "https://203.0.113.7:8700?x=1",
        "https://203.0.113.7:8700#x",
        "http://203.0.113.7:8700",
        "https://203.0.113.7",
        "https://user@203.0.113.7:8700",
        "https://[2001:DB8::1]:8700",
        "https://[2001:db8:0:0:0:0:0:1]:8700",
        "https://[2001:db8::0:1]:8700",
        "https://[::ffff:203.0.113.7]:8700",
        "https://[::ffff:cb00:7107]:8700",
        "https://[fe80::1%eth0]:8700",
        "https://2001:db8::1:8700",
        "https://example.org:8700",
    ] {
        assert_eq!(Origin::parse(bad), Err(Error::Malformed), "{bad}");
    }
}

/// Interfaces §2 Terms: `byop` is a required boolean of the canonical Terms, true only
/// with `inference = false` (GOSH Sandbox §4 "Customer BYOP"); it is no further feature
/// of the compute-only base.
#[test]
fn terms_byop_is_required_and_excludes_inference() {
    let t = terms();
    let s = String::from_utf8(t.to_canonical()).unwrap();
    assert!(s.contains(r#"","byop":false,"customer_pubkey":"#), "{s}");
    let byop = Terms {
        byop: true,
        ..t.clone()
    };
    roundtrip(&byop);
    assert!(byop.inference.is_none());
    assert_ne!(byop.sha256(), t.sha256());
    let refused = |from: &str, to: &str| Terms::from_canonical(&edit(&byop, from, to));
    assert_eq!(
        refused(r#""inference":false"#, r#""inference":true"#),
        Err(Error::Malformed)
    );
    assert_eq!(refused(r#""byop":true,"#, ""), Err(Error::Malformed));
    assert_eq!(
        refused(r#""byop":true"#, r#""byop":1"#),
        Err(Error::Malformed)
    );
}

#[test]
fn terms_economics_and_optional_features() {
    let t = terms();
    assert_eq!(t.rent(), Ok(300));
    let refused = |from: &str, to: &str| Terms::from_canonical(&edit(&t, from, to));
    assert_eq!(
        refused(r#""seconds":"60""#, r#""seconds":"0""#),
        Err(Error::Malformed)
    );
    assert_eq!(
        refused(r#""price_per_second":"5""#, r#""price_per_second":"0""#),
        Err(Error::Malformed)
    );
    assert_eq!(
        refused(
            r#""price_per_second":"5""#,
            r#""price_per_second":"340282366920938463463374607431768211455""#
        ),
        Err(Error::Overflow)
    );
    // Native inference needs its policy and recovery key; a covered referral needs inference.
    assert_eq!(
        refused(r#""inference":false"#, r#""inference":true"#),
        Err(Error::Malformed)
    );
    // No fee reserve or other member outside Interfaces §2 Terms.
    assert_eq!(
        refused(r#""inference""#, r#""fee_reserve":"100","inference""#),
        Err(Error::Malformed)
    );
    assert_eq!(
        refused(
            r#""referral_policy":{"covered":false}"#,
            r#""referral_policy":{"covered":true}"#
        ),
        Err(Error::Malformed)
    );
    assert_eq!(
        refused(
            r#""referral_policy":{"covered":false}"#,
            r#""referral_policy":{}"#
        ),
        Err(Error::Malformed)
    );
    // An invalid customer key (the identity point) refuses.
    let mut id = [0u8; 32];
    id[0] = 1;
    assert_eq!(refused(&hex(&key(1)), &hex(&id)), Err(Error::Malformed));
}

/// Interfaces §2 ReferralPolicy is exactly `{covered:bool}`: no sponsor, version, rate or cap.
#[test]
fn referral_policy_is_exactly_covered() {
    for covered in [false, true] {
        let p = ReferralPolicy { covered };
        assert_eq!(
            String::from_utf8(roundtrip(&p)).unwrap(),
            format!(r#"{{"covered":{covered}}}"#)
        );
    }
    let legacy = format!(
        r#"{{"cap":"4","covered":true,"policy_version":"1","rate_bps":"5000","sponsor":"{}"}}"#,
        hex(&[7; 64])
    );
    for bad in ["{}", r#"{"covered":1}"#, &legacy] {
        assert_eq!(
            ReferralPolicy::from_canonical(bad.as_bytes()),
            Err(Error::Malformed),
            "{bad}"
        );
    }
}

/// Interfaces §2 Terms with `inference = true`: exactly `recovery_key:Kem` and
/// `inference_policy:InferencePolicy` are added, BYOP is excluded and a covered referral
/// is allowed; with `inference = false` neither member may appear.
#[test]
fn inference_terms_add_exactly_the_recovery_key_and_policy() {
    let t = inference_terms();
    let s = String::from_utf8(roundtrip(&t)).unwrap();
    assert!(
        s.contains(r#","inference":true,"inference_policy":{"max_cached_price":"25","#),
        "{s}"
    );
    assert!(
        s.ends_with(&format!(
            r#""recovery_key":"{}","referral_policy":{{"covered":true}},"seconds":"60","seller_wallet":"{}"}}"#,
            hex(&[9; 32]),
            hex(&[6; 64])
        )),
        "{s}"
    );
    assert!(t.inference.is_some());
    assert_eq!(t.inference_policy_sha256(), Some(policy().sha256()));
    assert_eq!(terms().inference_policy_sha256(), None);
    let uncovered = Terms {
        referral_policy: ReferralPolicy { covered: false },
        ..t.clone()
    };
    roundtrip(&uncovered);
    let refused = |from: &str, to: &str| Terms::from_canonical(&edit(&t, from, to));
    assert_eq!(
        refused(r#""byop":false"#, r#""byop":true"#),
        Err(Error::Malformed)
    );
    assert_eq!(
        refused(r#""inference":true"#, r#""inference":false"#),
        Err(Error::Malformed)
    );
    let key = format!(r#","recovery_key":"{}""#, hex(&[9; 32]));
    assert_eq!(refused(&key, ""), Err(Error::Malformed));
    // A noncanonical X25519 key (top bit set) refuses.
    let mut high = [9; 32];
    high[31] = 0x89;
    assert_eq!(refused(&hex(&[9; 32]), &hex(&high)), Err(Error::Malformed));
    let policy_member = format!(
        r#","inference_policy":{}"#,
        String::from_utf8(policy().to_canonical()).unwrap()
    );
    assert_eq!(refused(&policy_member, ""), Err(Error::Malformed));
}

/// Interfaces §2 InferencePolicy and GOSH Sandbox §5: exact members, nonempty sorted unique
/// allowlists of exact API model IDs and canonical HTTPS endpoints (T §4), positive token limit.
#[test]
fn inference_policy_members_and_allowlists() {
    let p = policy();
    assert_eq!(
        String::from_utf8(roundtrip(&p)).unwrap(),
        concat!(
            r#"{"max_cached_price":"25","max_input_price":"50","max_output_price":"80","#,
            r#""max_tokens_per_request":"4096","max_total_spend":"1000000","#,
            r#""models":["llama-3.1-8b-instant","openai/gpt-oss-120b"],"#,
            r#""providers":["https://api.groq.com/openai/v1","https://openrouter.ai/api/v1"],"#,
            r#""receipt_required":false,"secure_required":true}"#
        )
    );
    let with = |models: &[&str], providers: &[&str]| {
        InferencePolicy::from_canonical(
            &InferencePolicy {
                models: models.iter().map(|m| m.to_string()).collect(),
                providers: providers.iter().map(|m| m.to_string()).collect(),
                ..policy()
            }
            .to_canonical(),
        )
    };
    let url = "https://api.x.ai/v1";
    for good in [
        "https://api.openai.com/v1",
        "https://a.b",
        "https://example.com:8443/a_b/c~d/e.f-g",
    ] {
        assert!(with(&["m"], &[good]).is_ok(), "{good}");
    }
    assert!(with(&[&"m".repeat(128), "~"], &[url]).is_ok());
    for bad in [
        "http://api.x.ai/v1",
        "https://API.x.ai/v1",
        "https://api.x.ai/v1/",
        "https://api.x.ai/",
        "https://api.x.ai:443/v1",
        "https://api.x.ai:0/v1",
        "https://api.x.ai:080/v1",
        "https://api.x.ai:65536/v1",
        "https://api.x.ai:/v1",
        "https://api.x.ai./v1",
        "https://-api.x.ai/v1",
        "https://api-.x.ai/v1",
        "https://*.x.ai/v1",
        "https://user@api.x.ai/v1",
        "https://203.0.113.7/v1",
        "https://[2001:db8::1]/v1",
        "https://api.x.ai/v1?x=1",
        "https://api.x.ai/v1#x",
        "https://api.x.ai/v1/../v2",
        "https://api.x.ai/./v1",
        "https://api.x.ai/v%31",
        "https://api.x.ai//v1",
        "https://api.x.ai/v\\1",
        "https://",
    ] {
        assert_eq!(with(&["m"], &[bad]), Err(Error::Malformed), "{bad}");
    }
    let long_label = format!("https://{}.ai", "a".repeat(64));
    assert_eq!(with(&["m"], &[&long_label]), Err(Error::Malformed));
    let long_url = format!("https://a.ai/{}", "b".repeat(243));
    assert_eq!(long_url.len(), 256);
    assert_eq!(with(&["m"], &[&long_url]), Err(Error::Malformed));
    assert!(with(&["m"], &[&long_url[..255]]).is_ok());
    let long_model = "m".repeat(129);
    for models in [
        &[][..],
        &["b", "a"][..],
        &["a", "a"][..],
        &[""][..],
        &["a b"][..],
        &["\u{1}"][..],
        &["\u{e9}"][..],
        &[long_model.as_str()][..],
    ] {
        assert_eq!(with(models, &[url]), Err(Error::Malformed), "{models:?}");
    }
    let z = "https://z.ai";
    for providers in [&[][..], &[z, url][..], &[url, url][..]] {
        assert_eq!(
            with(&["m"], providers),
            Err(Error::Malformed),
            "{providers:?}"
        );
    }
    let zero = InferencePolicy {
        max_tokens_per_request: 0,
        ..policy()
    };
    assert_eq!(
        InferencePolicy::from_canonical(&zero.to_canonical()),
        Err(Error::Malformed)
    );
}

/// Terms name exactly one selected seller wallet and carry no software-module member: the
/// customer installs any software in the workload; the seller prices only compute.
#[test]
fn terms_bind_one_seller_and_no_software_module() {
    let t = terms();
    let text = String::from_utf8(roundtrip(&t)).unwrap();
    assert!(text.ends_with(&format!(r#""seller_wallet":"{}"}}"#, hex(&[6; 64]))));
    let refused = |from: &str, to: &str| Terms::from_canonical(&edit(&t, from, to));
    let seller = format!(r#","seller_wallet":"{}""#, hex(&[6; 64]));
    assert_eq!(refused(&seller, ""), Err(Error::Malformed));
    assert_eq!(
        refused(r#""seconds":"60","#, r#""seconds":"60","modules":[],"#),
        Err(Error::Malformed)
    );
    let c = SandboxConfigure {
        enabled: true,
        profile: profile(),
        min_price_per_second: 1,
        slots: 1,
    };
    assert!(!String::from_utf8(roundtrip(&c)).unwrap().contains("module"));
    assert!(!String::from_utf8(roundtrip(&session()))
        .unwrap()
        .contains("module"));
}

/// Interfaces §2 Session: `endpoint` is the 66-byte address box in lowercase hex and nothing else,
/// so no canonical Session holds an address.
#[test]
fn a_session_holds_an_address_box_and_no_address() {
    let mut s = session();
    s.endpoint = core::array::from_fn(|at| at as u8 | 0x80);
    let text = String::from_utf8(roundtrip(&s)).unwrap();
    assert!(text.contains(&format!(r#""endpoint":"{}","#, hex(&s.endpoint))));
    let own = format!(r#""{}""#, hex(&s.endpoint));
    for other in [
        r#""https://203.0.113.7:8700""#.to_owned(),
        r#""""#.to_owned(),
        format!(r#""{}""#, hex(&s.endpoint[1..])),
        format!(r#""{}00""#, hex(&s.endpoint)),
        own.to_uppercase(),
    ] {
        let read = Session::from_canonical(&edit(&s, &own, &other));
        assert_eq!(read, Err(Error::Malformed), "{other}");
    }
}

#[test]
fn boot_and_session_member_sets_follow_their_route() {
    let mut b = boot(false);
    b.key = BootKey::MachineIdSha256([1; 32]);
    assert_eq!(
        Boot::from_canonical(&b.to_canonical()),
        Err(Error::Malformed)
    );
    let mut s = session();
    s.inference = Some(SessionInference {
        buyer_wallet: sandbox_records::BuyerWalletIdentity::LegacyPublicKey(key(9)),
        recovery_capsule_sha256: [1; 32],
        inference_policy_sha256: [2; 32],
    });
    let flipped = edit(&s, r#""inference":true"#, r#""inference":false"#);
    assert_eq!(Session::from_canonical(&flipped), Err(Error::Malformed));
    let base = edit(&session(), r#""inference":false"#, r#""inference":true"#);
    assert_eq!(Session::from_canonical(&base), Err(Error::Malformed));
    // Interfaces Session: the former unused daughter encryption key is omitted, no other extension.
    let plain = String::from_utf8(session().to_canonical()).unwrap();
    assert!(!plain.contains("encryption_pubkey"), "{plain}");
    let extended = edit(
        &session(),
        r#","endpoint":"#,
        &format!(r#","encryption_pubkey":"{}","endpoint":"#, hex(&[12; 32])),
    );
    assert_eq!(Session::from_canonical(&extended), Err(Error::Malformed));
    // I:32 a module Boot never carries assignment_pubkey.
    let mut b = boot(true);
    b.key = BootKey::AssignmentPubkey(key(4));
    assert_eq!(
        Boot::from_canonical(&b.to_canonical()),
        Err(Error::Malformed)
    );
    // I:32 never both keys, on either route.
    let both = edit(
        &boot(true),
        r#"{"daughter_release""#,
        &format!(
            r#"{{"assignment_pubkey":"{}","daughter_release""#,
            hex(&key(4))
        ),
    );
    assert_eq!(Boot::from_canonical(&both), Err(Error::Malformed));
    let both = edit(
        &boot(false),
        r#","network""#,
        &format!(r#","machine_id_sha256":"{}","network""#, hex(&[7; 32])),
    );
    assert_eq!(Boot::from_canonical(&both), Err(Error::Malformed));
    // I:31 allocation_id is exact UTF-8.
    let bad_alloc = Placement::Vlek {
        csp_id: vec![1, 2],
        allocation_id: vec![0xff],
        hosting_profile_sha256: [9; 32],
    };
    assert_eq!(
        Placement::from_canonical(&bad_alloc.to_canonical()),
        Err(Error::Malformed)
    );
    // I:54 a dstack Launch has no VLEK field.
    let dstack = Launch::Dstack {
        compose_sha256: [1; 32],
        measurements: vec![2],
    };
    roundtrip(&dstack);
    let with_vlek = edit(
        &dstack,
        r#""measurements":"02"}"#,
        &format!(
            r#""measurements":"02","vlek_miner_release":"{}"}}"#,
            hex(&[3; 32])
        ),
    );
    assert_eq!(Launch::from_canonical(&with_vlek), Err(Error::Malformed));
    // I:86 module locators and I:96 recheck exactly on the module route.
    let cp = Checkpoint {
        block_id: [1; 32],
        transaction_id: [2; 32],
        event_index: 0,
    };
    let opening = |module: bool| AttestationOpening {
        record: boot(module),
        challenge: [1; 32],
        evidence: vec![1],
        collateral: vec![],
    };
    let session_opening = AttestationOpening {
        record: session(),
        challenge: [2; 32],
        evidence: vec![5],
        collateral: vec![],
    };
    for module in [false, true] {
        let empty = AppraisalView {
            decision_block: [9; 32],
            policies: vec![],
            admissions: vec![],
        };
        let mut evidence = DeliveryEvidence {
            boot: opening(module),
            boot_view: empty.clone(),
            session_view: empty,
            assignment: Assignment {
                network: [1; 32],
                allocation: [1; 32],
                boot_sha256: [1; 32],
                lease: [1; 64],
                terms_sha256: [1; 32],
                challenge: [1; 32],
                seller_wallet: [1; 64],
                parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
            },
            parent_signature: [1; 64],
            assignment_signature: [2; 64],
            session: session_opening.clone(),
            module: module.then_some(ModuleEvidence {
                certification: cp,
                recording: cp,
                machine: cp,
            }),
            buyer_wallet_init: None,
        };
        roundtrip(&evidence);
        // Interfaces §4.3: buyer_wallet_init exactly when Session.inference = true.
        evidence.buyer_wallet_init = Some(cp);
        assert_eq!(
            DeliveryEvidence::from_canonical(&evidence.to_canonical()),
            Err(Error::Malformed),
            "base session with buyer_wallet_init"
        );
        let mut inference = evidence.clone();
        inference.session.record.inference = Some(SessionInference {
            buyer_wallet: sandbox_records::BuyerWalletIdentity::LegacyPublicKey(key(9)),
            recovery_capsule_sha256: [1; 32],
            inference_policy_sha256: [2; 32],
        });
        let bytes = roundtrip(&inference);
        assert!(String::from_utf8(bytes)
            .unwrap()
            .contains(r#""buyer_wallet_init":{"block_id""#));
        inference.buyer_wallet_init = None;
        assert_eq!(
            DeliveryEvidence::from_canonical(&inference.to_canonical()),
            Err(Error::Malformed),
            "inference session without buyer_wallet_init"
        );
        evidence.buyer_wallet_init = None;
        evidence.module = (!module).then_some(ModuleEvidence {
            certification: cp,
            recording: cp,
            machine: cp,
        });
        assert_eq!(
            DeliveryEvidence::from_canonical(&evidence.to_canonical()),
            Err(Error::Malformed),
            "module route {module}"
        );
        // Extensions X12: the authorization names a recheck exactly on the module route.
        let view = AppraisalView {
            decision_block: [9; 32],
            policies: vec![],
            admissions: vec![],
        };
        let mut rekey = RekeyEvidence {
            boot: opening(module),
            session: session_opening.clone(),
            authorization: authorization(module.then_some(cp), view.clone()),
            parent_signature: [3; 64],
        };
        roundtrip(&rekey);
        rekey.authorization.recheck = (!module).then_some(cp);
        assert_eq!(
            RekeyEvidence::from_canonical(&rekey.to_canonical()),
            Err(Error::Malformed),
            "module route {module}"
        );
    }
}

fn authorization(recheck: Option<Checkpoint>, view: AppraisalView) -> RekeyAuthorization {
    RekeyAuthorization {
        network: [1; 32],
        lease: [2; 64],
        delivery_sha256: [3; 32],
        previous_binding_sha256: [4; 32],
        generation: 1,
        candidate_spki_sha256: [5; 32],
        boot_challenge: [6; 32],
        session_challenge: [7; 32],
        boot_sha256: [8; 32],
        session_sha256: [9; 32],
        boot_view: view.clone(),
        session_view: view,
        recheck,
    }
}

/// Extensions X12: AppraisalView policies are sorted by verifier and admissions by locator, each
/// unique.
#[test]
fn appraisal_views_are_sorted_and_unique() {
    let cp = |b: u8, e: u32| Checkpoint {
        block_id: [b; 32],
        transaction_id: [1; 32],
        event_index: e,
    };
    let policy = |v: u8| PolicyOpening {
        verifier: [v; 64],
        selection: cp(1, 0),
        selected_code_id: [2; 32],
        code_hash: [3; 32],
        policy_sha256: [4; 32],
    };
    let good = AppraisalView {
        decision_block: [9; 32],
        policies: vec![policy(1), policy(2)],
        admissions: vec![cp(1, 5), cp(1, 6), cp(2, 0)],
    };
    roundtrip(&good);
    for bad in [
        AppraisalView {
            policies: vec![policy(2), policy(1)],
            ..good.clone()
        },
        AppraisalView {
            policies: vec![policy(1), policy(1)],
            ..good.clone()
        },
        AppraisalView {
            admissions: vec![cp(1, 6), cp(1, 5)],
            ..good.clone()
        },
        AppraisalView {
            admissions: vec![cp(2, 0), cp(2, 0)],
            ..good.clone()
        },
    ] {
        assert_eq!(
            AppraisalView::from_canonical(&bad.to_canonical()),
            Err(Error::Malformed)
        );
    }
}

fn registration(signer: &SigningKey, expires_at: u64) -> Registration {
    let mut r = [0u8; 113];
    r[..32].copy_from_slice(&signer.verifying_key().to_bytes());
    r[32..64].fill(1);
    r[64] = 2;
    r[65..97].fill(3);
    r[97..105].copy_from_slice(&10u64.to_le_bytes());
    r[105..113].copy_from_slice(&expires_at.to_le_bytes());
    Registration(r)
}

#[test]
fn sbc3_layout_signature_and_carrier() {
    let parent = SigningKey::from_bytes(&[42; 32]);
    let network = [1; 32];
    let order = [2; 64];
    let seller = [3; 64];
    let scope = sbc3::scope(&network, &order, &seller);
    let mut expect = b"gosh-sandbox/cert/v3\0".to_vec();
    expect.extend_from_slice(&network);
    expect.extend_from_slice(&order);
    expect.extend_from_slice(&seller);
    assert_eq!(scope, sha(&expect));
    let d = Delivery {
        manifest: session(),
        attestation_challenge: [1; 32],
        evidence_sha256: [2; 32],
    };
    let opening = d.to_canonical();
    let pre = Preimage {
        kind: sbc3::LEASE_DELIVERED,
        scope,
        issued_at: 0x0102_0304_0506_0708,
        digest: sha(&opening),
        aux: key(5),
    };
    let p = pre.to_bytes();
    assert_eq!(p.len(), 123);
    assert_eq!(&p[..5], b"SBC3\x01");
    assert_eq!(&p[5..37], &sha(&expect));
    assert_eq!(&p[37..45], &[0; 8]);
    assert_eq!(&p[45..53], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(&p[53..85], &sha(&opening));
    assert_eq!(&p[85..117], &key(5));
    assert_eq!(&p[117..], &[0; 6]);
    let cert = Certificate {
        preimage: pre,
        signature: parent.sign(&sha(&p)).to_bytes(),
    };
    let c = cert.to_bytes();
    assert_eq!(c.len(), 187);
    assert_eq!(Certificate::parse(&c), Ok(cert));
    assert!(cert.verify(&parent.verifying_key().to_bytes()));
    assert!(!cert.verify(&key(9)));
    for at in [0usize, 4, 40, 120] {
        let mut bad = c;
        bad[at] ^= 1;
        assert_eq!(Certificate::parse(&bad), Err(Error::Malformed), "{at}");
    }
    assert_eq!(Certificate::parse(&c[..186]), Err(Error::Malformed));
    let reg = registration(&parent, 100);
    assert_eq!(reg.miner_pubkey(), parent.verifying_key().to_bytes());
    assert_eq!(reg.expires_at(), 100);
    assert_eq!(reg.issued_at(), 10);
    assert_eq!(reg.identity_sha256(), sha(&reg.0[..97]));
    let carrier = Carrier {
        registration: reg,
        certificate: c,
        delivery: Some(&opening),
    };
    let body = carrier.encode();
    assert_eq!(body.len(), 308 + 4 + opening.len());
    assert_eq!(&body[308..312], &(opening.len() as u32).to_le_bytes());
    assert_eq!(Carrier::parse(&body), Ok(carrier));
    assert_eq!(&carrier.stamped()[..], &body[..308]);
    assert_eq!(
        Carrier::parse(&body[..body.len() - 1]),
        Err(Error::Malformed)
    );
    let mut longer = body.clone();
    longer.push(0);
    assert_eq!(Carrier::parse(&longer), Err(Error::Malformed));
    assert_eq!(Carrier::parse(&body[..308]), Err(Error::Malformed));
    let mut n = body.clone();
    n[113] = 1;
    assert_eq!(Carrier::parse(&n), Err(Error::Malformed));
    // Kind 2 has no trailer.
    let mut final_cert = c;
    final_cert[4] = sbc3::ACCOUNT_FINAL;
    let k2 = Carrier {
        registration: reg,
        certificate: final_cert,
        delivery: None,
    };
    assert_eq!(Carrier::parse(&k2.encode()), Ok(k2));
    let mut trailing = k2.encode();
    trailing.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(Carrier::parse(&trailing), Err(Error::Malformed));
}

#[test]
fn identities_and_report_data() {
    let rd = sbc3::report_data(1, &[2; 32], &[3; 32]);
    let mut p = b"gosh-sandbox/daughter-attest\0\x01".to_vec();
    p.extend_from_slice(&[2; 32]);
    p.extend_from_slice(&[3; 32]);
    assert_eq!(&rd[..32], &sha(&p));
    assert_eq!(&rd[32..], &[0; 32]);
    assert_ne!(sbc3::report_data(0, &[2; 32], &[3; 32]), rd);
    let mut c = b"gosh-sandbox/candidate\0".to_vec();
    c.extend_from_slice(&[1; 32]);
    c.extend_from_slice(&[2; 64]);
    c.extend_from_slice(&[3; 64]);
    assert_eq!(
        sbc3::rental_correlation(&[1; 32], &[2; 64], &[3; 64]),
        sha(&c)
    );
    // The hash form of the K1 account id equals the market's K1.
    let init = OrderInit {
        network: [1; 32],
        market_package_vector: [2; sbc3::VECTOR_LEN].into(),
        terms: terms(),
    }
    .to_canonical();
    let salt = sbc3::order_salt(&[9; 32]);
    assert_eq!(&salt[..13], b"sandbox.order");
    let id = tee_market_api::k1::account_id(&[4; 32], &key(1), &salt, &init);
    let a = sbc3::order_address(
        &[4; 32],
        &key(1),
        &[9; 32],
        &sandbox_records::crypto::blake3(&init),
    );
    assert_eq!(&a[..32], &id);
    assert_eq!(&a[32..], &id);
    let mut vector = [0u8; sbc3::VECTOR_LEN];
    vector[288..].fill(10);
    let nr = NetworkRelease {
        network: [1; 32],
        market_package_vector: vector.into(),
        service_package: [0; 32],
        order_package: [0; 32],
        order_selected_code_id: [0; 32],
        order_code_hash: [0; 32],
        order_descriptor_hash: [0; 32],
    };
    let w = nr.seller_wallet(&key(3)).unwrap();
    let wid = tee_market_api::k1::account_id(&[10; 32], &[1; 32], &key(3), &vector);
    assert_eq!(&w[..32], &wid);
    assert_eq!(&w[32..], &wid);
}

#[test]
fn service_init_layout_and_k1_address() {
    use sandbox_records::sbc3::ServiceInit;
    let vector = sbc3::Vector::fresh(core::array::from_fn(|i| 1 + (i / 32) as u8));
    let init = ServiceInit {
        network: [0x11; 32],
        vector,
        seller_key: [0x5a; 32],
        order_package: [0x44; 32],
    };
    let bytes = init.to_bytes();
    assert_eq!(&bytes[..32], &bytes[32..64]);
    assert_eq!(
        &bytes[64 + sbc3::VECTOR_LEN..96 + sbc3::VECTOR_LEN],
        &[0x5a; 32]
    );
    assert_eq!(ServiceInit::parse(&bytes).unwrap(), init);
    let mut split = bytes.clone();
    split[40] ^= 1;
    assert!(ServiceInit::parse(&split).is_err());
    assert_eq!(bytes.len(), 480);
    let mut anchored = vector.to_vec();
    anchored.extend_from_slice(b"ROOT");
    anchored.extend_from_slice(&[42; 32]);
    let retained = ServiceInit {
        vector: sbc3::Vector::parse(&anchored).unwrap(),
        ..init
    };
    let encoded = retained.to_bytes();
    assert_eq!(&encoded[64..64 + anchored.len()], anchored);
    assert_eq!(ServiceInit::parse(&encoded).unwrap(), retained);
    assert_ne!(retained.address(&[0x33; 32]), init.address(&[0x33; 32]));
    assert_ne!(retained.seller_wallet(), init.seller_wallet());
    let mut old = bytes.to_vec();
    old.extend_from_slice(&[0; 64]);
    assert!(ServiceInit::parse(&old).is_err());
    assert!(ServiceInit::parse(&bytes[..sbc3::SERVICE_INIT_LEN - 1]).is_err());
    let wallet = sbc3::wallet(&[0x11; 32], &vector, &[0x5a; 32]).unwrap();
    assert_eq!(init.seller_wallet().unwrap(), wallet);
    // X2: the external originator deploy under the seller key, in its own DApp.
    let id = tee_market_api::k1::account_id(&[0x33; 32], &[0x5a; 32], b"tee.sandbox", &bytes);
    let address = init.address(&[0x33; 32]).unwrap();
    assert_eq!(&address[..32], &id);
    assert_eq!(&address[32..], &id);
}

/// GOSH Sandbox §5: AAD = ASCII gosh-sandbox/recovery || 00 || network[32] || full order[64].
#[test]
fn recovery_aad_is_domain_network_and_order() {
    let aad = sbc3::recovery_aad(&[7; 32], &[9; 64]);
    let mut expected = b"gosh-sandbox/recovery\0".to_vec();
    expected.extend_from_slice(&[7; 32]);
    expected.extend_from_slice(&[9; 64]);
    assert_eq!(aad.to_vec(), expected);
    assert_eq!(sbc3::CAPSULE_LEN, 32 + 48);
}

/// ServiceBinding and NetworkRelease reject the removed sponsor field.
#[test]
fn a_sponsor_field_is_malformed() {
    let binding = ServiceBinding {
        service_package: [1; 32],
        order_package: [2; 32],
    };
    let text = String::from_utf8(binding.to_canonical()).unwrap();
    let old = format!(
        "{},\"sponsor\":\"{}\"}}",
        &text[..text.len() - 1],
        "00".repeat(64)
    );
    assert_eq!(
        ServiceBinding::from_canonical(old.as_bytes()),
        Err(Error::Malformed)
    );
    let release = NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sbc3::VECTOR_LEN].into(),
        service_package: [3; 32],
        order_package: [4; 32],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    };
    let text = String::from_utf8(release.to_canonical()).unwrap();
    let old = format!(
        "{},\"sponsor\":\"{}\"}}",
        &text[..text.len() - 1],
        "00".repeat(64)
    );
    assert_eq!(
        NetworkRelease::from_canonical(old.as_bytes()),
        Err(Error::Malformed)
    );
    assert_eq!(
        NetworkRelease::from_canonical(&release.to_canonical()),
        Ok(release)
    );
}

/// GOSH Sandbox §4 DaughterOrder lists `hosting_profile_sha256`; a record without it is malformed.
#[test]
fn a_daughter_order_without_its_hosting_profile_is_malformed() {
    let order = DaughterOrder {
        network: [1; 32],
        order_contract: [2; 64],
        order: 1,
        service: [3; 64],
        lease: [4; 64],
        lease_owner: key(5),
        lease_nonce: [6; 32],
        lease_init_hash: [7; 32],
        ordering_wallet: [8; 64],
        provider: 1,
        provider_name: "vpsbg".into(),
        hosting_profile_sha256: [12; 32],
        tenant_sha256: [9; 32],
        release_id: [10; 32],
        module_release_id: [11; 32],
        module_generation: 3,
        price: 5,
    };
    let canonical = String::from_utf8(order.to_canonical()).unwrap();
    let v2 = DaughterOrderV2 {
        order: order.clone(),
        ordering_wallet_id: [0xA2; 32],
        seller_generation: 1,
        seller_wallet_id: [0xA1; 32],
    };
    assert_eq!(
        DaughterOrderV2::from_canonical(&v2.to_canonical()).unwrap(),
        v2
    );
    assert_ne!(v2.sha256(), order.sha256());
    let field = format!(r#""hosting_profile_sha256":"{}","#, "0c".repeat(32));
    assert!(canonical.contains(&field), "{canonical}");
    let stripped = canonical.replace(&field, "");
    assert_eq!(
        DaughterOrder::from_canonical(stripped.as_bytes()),
        Err(Error::Malformed)
    );
}

/// I:34, S:98, E:200: Placement of both kinds carries hosting_profile_sha256,
/// so allocation = H(Placement) binds the admitted hosting profile.
#[test]
fn placement_binds_the_hosting_profile() {
    let profile = hex(&[9; 32]);
    let vlek = boot(false).placement;
    assert_eq!(
        String::from_utf8(vlek.to_canonical()).unwrap(),
        format!(
            r#"{{"allocation_id":"616c6c6f632d31","csp_id":"0102","hosting_profile_sha256":"{profile}","kind":"vlek"}}"#
        )
    );
    let module = boot(true).placement;
    assert_eq!(
        String::from_utf8(module.to_canonical()).unwrap(),
        format!(
            r#"{{"hosting_profile_sha256":"{profile}","kind":"module","module_operator":"{}","order":"7","ordering_wallet":"{}","provider":"2"}}"#,
            hex(&[3; 32]),
            hex(&[4; 64])
        )
    );
    roundtrip(&vlek);
    roundtrip(&module);
    for p in [&vlek, &module] {
        let without = String::from_utf8(p.to_canonical())
            .unwrap()
            .replace(&format!(r#""hosting_profile_sha256":"{profile}","#), "");
        assert_eq!(
            Placement::from_canonical(without.as_bytes()),
            Err(Error::Malformed)
        );
    }
}

/// GOSH Sandbox §4 "exact fields" for the two records of the parent and its typed signer that no
/// other record holds.
#[test]
fn the_rekey_trigger_and_the_order_decision_are_exact() {
    roundtrip(&RekeyStart {
        network: [1; 32],
        lease: [2; 64],
        previous_binding_sha256: [3; 32],
        challenge: [4; 32],
    });
    roundtrip(&Decision {
        block_id: [1; 32],
        order_init_hash: [2; 32],
        terms_sha256: [3; 32],
        checkpoint_time: 1,
        authority_until: u64::MAX,
        registration: [4; sbc3::REGISTRATION_LEN],
    });
}

/// Interfaces §1: every member of a Profile is positive.
#[test]
fn a_profile_takes_one_and_refuses_zero_in_each_member() {
    let with = |vcpu: u64, ram: u64, disk: u64| {
        let text = format!(r#"{{"disk_mib":"{disk}","ram_mib":"{ram}","vcpu":"{vcpu}"}}"#);
        Profile::from_canonical(text.as_bytes())
    };
    let least = Profile {
        vcpu: 1,
        ram_mib: 1,
        disk_mib: 1,
    };
    assert_eq!(with(1, 1, 1).unwrap(), least);
    for (vcpu, ram, disk) in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
        assert!(with(vcpu, ram, disk).is_err(), "{vcpu} {ram} {disk}");
    }
}

/// Extensions X6: the signed Qualification has exactly its fourteen members, in the canonical
/// order, each a different value here and the text written out; a missing, unknown, doubled or
/// moved member is refused.
#[test]
fn the_qualification_is_its_exact_canonical_text() {
    use sandbox_records::protected::{Qualification, QualificationAnswer};
    let qualification = Qualification {
        network: [1; 32],
        deal: [2; 64],
        book: [3; 64],
        seller_wallet: [4; 64],
        provider: "https://api.example.com/v1".into(),
        model: "vendor/model-1".into(),
        registration_sha256: [5; 32],
        seller_tls_spki_sha256: [6; 32],
        seller_connection_sha256: [7; 32],
        tee_profile_sha256: [8; 32],
        upstream_session_sha256: [9; 32],
        evidence_sha256: [0x0a; 32],
        challenge: [0x0b; 32],
    };
    let x32 = |byte: &str| byte.repeat(32);
    let a64 = |byte: &str| byte.repeat(64);
    let members = [
        format!(r#""book":"{}""#, a64("03")),
        format!(r#""challenge":"{}""#, x32("0b")),
        format!(r#""deal":"{}""#, a64("02")),
        r#""domain":"gosh-sandbox/inference-qualification""#.to_owned(),
        format!(r#""evidence_sha256":"{}""#, x32("0a")),
        r#""model":"vendor/model-1""#.to_owned(),
        format!(r#""network":"{}""#, x32("01")),
        r#""provider":"https://api.example.com/v1""#.to_owned(),
        format!(r#""registration_sha256":"{}""#, x32("05")),
        format!(r#""seller_connection_sha256":"{}""#, x32("07")),
        format!(r#""seller_tls_spki_sha256":"{}""#, x32("06")),
        format!(r#""seller_wallet":"{}""#, a64("04")),
        format!(r#""tee_profile_sha256":"{}""#, x32("08")),
        format!(r#""upstream_session_sha256":"{}""#, x32("09")),
    ];
    let text = |members: &[String]| format!("{{{}}}", members.join(","));
    assert_eq!(qualification.canonical().unwrap(), text(&members));
    let open = |members: &[String]| {
        let answer = format!(
            r#"{{"binding":{},"evidence":"00","signature":"{}"}}"#,
            text(members),
            "00".repeat(64)
        );
        QualificationAnswer::open(answer.as_bytes(), 1 << 20).map(|answer| answer.binding)
    };
    assert_eq!(open(&members).unwrap(), qualification);
    for at in 0..members.len() {
        let mut missing = members.to_vec();
        missing.remove(at);
        assert!(open(&missing).is_err(), "without {}", members[at]);
        let mut doubled = members.to_vec();
        doubled.insert(at, members[at].clone());
        assert!(open(&doubled).is_err(), "twice {}", members[at]);
    }
    let mut unknown = members.to_vec();
    unknown.push(r#""zone":"x""#.into());
    assert!(open(&unknown).is_err());
    let mut moved = members.to_vec();
    moved.swap(0, 1);
    assert!(open(&moved).is_err());
}

/// Extensions X6: the digest of an evidence read is SHA-256 of these literal bytes, for both paths:
/// the domain, NUL, the deal, the seller's key hash, "POST", one length byte, the path, the body
/// hash and the exporter.
#[test]
fn the_evidence_read_digest_is_that_of_its_exact_preimage() {
    use sha2::{Digest, Sha256};
    for (length, path) in [(0x13, "/v1/sandbox/qualify"), (0x13, "/v1/sandbox/receipt")] {
        let mut preimage = b"tee-market/v1/evidence-read\x00".to_vec();
        preimage.extend([0xd1; 64]);
        preimage.extend([0xd2; 32]);
        preimage.extend(b"POST");
        preimage.push(length);
        preimage.extend(path.as_bytes());
        preimage.extend([0xd3; 32]);
        preimage.extend([0xd4; 32]);
        assert_eq!(preimage.len(), 28 + 64 + 32 + 4 + 1 + 19 + 64);
        let digest = protected::evidence_read_digest(
            &[0xd1; 64],
            &[0xd2; 32],
            path,
            &[0xd3; 32],
            &[0xd4; 32],
        );
        assert_eq!(digest[..], Sha256::digest(&preimage)[..]);
    }
}

/// The public Session carries only a canonical fixed-size box; its contents
/// are authenticated by the record digest but interpreted only by the buyer.
#[test]
fn session_address_boxes_are_opaque_and_exactly_66_bytes() {
    for endpoint in [[0; 66], [0xff; 66], [0xa7; 66]] {
        let mut value = session();
        value.endpoint = endpoint;
        let encoded = value.to_canonical();
        assert_eq!(Session::from_canonical(&encoded).unwrap(), value);
        assert!(String::from_utf8(encoded)
            .unwrap()
            .contains(&format!("\"endpoint\":\"{}\"", hex(&endpoint))));
    }
    let value = session();
    let encoded = String::from_utf8(value.to_canonical()).unwrap();
    let field = format!("\"endpoint\":\"{}\"", hex(&value.endpoint));
    for invalid in [
        hex(&[0xa7; 65]),
        hex(&[0xa7; 67]),
        hex(&value.endpoint).to_uppercase(),
    ] {
        let wrong = encoded.replace(&field, &format!("\"endpoint\":\"{invalid}\""));
        assert_ne!(wrong, encoded);
        assert_eq!(
            Session::from_canonical(wrong.as_bytes()),
            Err(Error::Malformed)
        );
    }
    let mut changed = value.clone();
    changed.endpoint[65] ^= 1;
    assert_ne!(changed.sha256(), value.sha256());
}

/// The private Boot still names the actual endpoint. Its fresh nonce is
/// canonical record data and changes the public commitment to that Boot.
#[test]
fn boot_nonce_is_required_and_committed() {
    for module in [false, true] {
        let first = boot(module);
        let mut second = first.clone();
        second.nonce[0] ^= 1;
        assert_ne!(first.sha256(), second.sha256());
        assert_eq!(
            Boot::from_canonical(&second.to_canonical()).unwrap(),
            second
        );
        let encoded = String::from_utf8(first.to_canonical()).unwrap();
        let field = format!(",\"nonce\":\"{}\"", hex(&first.nonce));
        let missing = encoded.replace(&field, "");
        assert_ne!(missing, encoded);
        assert_eq!(
            Boot::from_canonical(missing.as_bytes()),
            Err(Error::Malformed)
        );
    }
}

#[test]
fn configured_root_vector_roundtrips_exact_signed_records_and_addresses() {
    use sandbox_records::sbc3::{ServiceInit, Vector};
    use tee_market_api::k1;
    let raw = [2; sbc3::VECTOR_LEN];
    let mut configured = raw.to_vec();
    configured.extend_from_slice(b"ROOT");
    configured.extend_from_slice(&[0x91; 32]);
    let anchor = Vector::parse(&configured).unwrap();
    let legacy = Vector::parse(&raw).unwrap();
    assert_eq!(anchor.as_slice(), configured);
    assert_eq!(legacy.as_slice(), raw);
    let shared = sbc3::shared(&[1; 32], &anchor).unwrap();
    assert_eq!(k1::shared_init(&shared), configured);
    assert_eq!(
        k1::mining_root(&shared).0,
        [[1; 32], [0x91; 32]].concat().as_slice()
    );
    assert_ne!(
        sbc3::wallet(&[1; 32], &legacy, &key(3)).unwrap(),
        sbc3::wallet(&[1; 32], &anchor, &key(3)).unwrap()
    );
    assert_ne!(
        sbc3::operator_order(&[1; 32], &legacy, &[4; 32]).unwrap(),
        sbc3::operator_order(&[1; 32], &anchor, &[4; 32]).unwrap()
    );
    let release = NetworkRelease {
        network: [1; 32],
        market_package_vector: anchor,
        service_package: [3; 32],
        order_package: [4; 32],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    };
    assert_eq!(
        NetworkRelease::from_canonical(&release.to_canonical()).unwrap(),
        release
    );
    let init = OrderInit {
        network: [1; 32],
        market_package_vector: anchor,
        terms: terms(),
    };
    assert_eq!(
        OrderInit::from_canonical(&init.to_canonical()).unwrap(),
        init
    );
    let service = ServiceInit {
        network: [1; 32],
        vector: anchor,
        seller_key: key(3),
        order_package: [4; 32],
    };
    let bytes = service.to_bytes();
    assert_eq!(bytes.len(), sbc3::CONFIGURED_SERVICE_INIT_LEN);
    assert_eq!(ServiceInit::parse(&bytes).unwrap(), service);
    let old = ServiceInit {
        vector: legacy,
        ..service
    };
    assert_ne!(
        old.address(&release.service_package).unwrap(),
        service.address(&release.service_package).unwrap()
    );
    for bad in [
        configured[..387].to_vec(),
        [configured.as_slice(), &[0]].concat(),
        {
            let mut v = configured.clone();
            v[352] ^= 1;
            v
        },
        {
            let mut v = configured;
            v[356..].fill(0);
            v
        },
    ] {
        assert!(Vector::parse(&bad).is_err());
    }
}
