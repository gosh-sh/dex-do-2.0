//! GOSH Sandbox Security Protocol S8.1: the one collateral object that the shared verifier reads.
//! Its members and their encodings are written here by hand, not with the crate's own encoder.
use serde_json::{json, Value};
use tee_miner_verifier::Collateral;

fn read(object: &Value) -> Option<Collateral> {
    serde_json::from_slice(&serde_json::to_vec(object).unwrap()).ok()
}

/// `good` with one member of its `data` taken away or named otherwise.
fn without_a_member(good: &Value) -> Vec<Value> {
    let members = good["data"].as_object().unwrap();
    let mut objects = Vec::new();
    for (name, value) in members {
        let mut changed = good.clone();
        let data = changed["data"].as_object_mut().unwrap();
        data.remove(name);
        objects.push(changed.clone());
        changed["data"][name.to_uppercase()] = value.clone();
        objects.push(changed);
    }
    objects
}

#[test]
fn the_snp_object_has_four_members_in_base64() {
    let good = json!({"kind":"snp","data":{
        "ark_der":"AQID","intermediate_der":"BAUG","vek_der":"Bwg=","crls_der":["Cg==","CwwN"]}});
    let Some(Collateral::Snp(read_back)) = read(&good) else {
        panic!("the exact object");
    };
    assert_eq!(read_back.ark_der, [1, 2, 3]);
    assert_eq!(read_back.intermediate_der, [4, 5, 6]);
    assert_eq!(read_back.vek_der, [7, 8]);
    assert_eq!(read_back.crls_der, [vec![10], vec![11, 12, 13]]);
    assert_eq!(
        serde_json::to_value(Collateral::Snp(read_back)).unwrap(),
        good
    );

    let mut bad = without_a_member(&good);
    for name in ["ark_der", "intermediate_der", "vek_der"] {
        // Hex of an odd length, no padding, the URL alphabet, bytes instead of text.
        for value in [json!("010"), json!("Bwg"), json!("-_-_"), json!([1, 2, 3])] {
            let mut changed = good.clone();
            changed["data"][name] = value;
            bad.push(changed);
        }
    }
    for value in [json!("CwwN"), json!(["CwwN", 1]), json!(["Cg"])] {
        let mut changed = good.clone();
        changed["data"]["crls_der"] = value;
        bad.push(changed);
    }
    let mut unknown = good.clone();
    unknown["data"]["asvk_der"] = json!("AQID");
    bad.push(unknown);
    for (outer, value) in [
        ("kind", json!("SNP")),
        ("kind", json!("tdx")),
        ("v", json!(1)),
    ] {
        let mut changed = good.clone();
        changed[outer] = value;
        bad.push(changed);
    }
    for object in bad {
        assert!(read(&object).is_none(), "{object}");
    }
    let repeated = br#"{"kind":"snp","data":{"ark_der":"AQID","ark_der":"AQID","intermediate_der":"BAUG","vek_der":"Bwg=","crls_der":[]}}"#;
    assert!(serde_json::from_slice::<Collateral>(repeated).is_err());
}

#[test]
fn the_tdx_object_has_the_members_of_the_pinned_quote_library() {
    let good = json!({"kind":"tdx","data":{
        "pck_crl_issuer_chain":"a","root_ca_crl":"0102","pck_crl":"03",
        "tcb_info_issuer_chain":"b","tcb_info":"c","tcb_info_signature":"04",
        "qe_identity_issuer_chain":"d","qe_identity":"e","qe_identity_signature":"05"}});
    let Some(Collateral::Tdx(read_back)) = read(&good) else {
        panic!("the exact object");
    };
    assert_eq!(read_back.pck_crl_issuer_chain, "a");
    assert_eq!(read_back.root_ca_crl, [1, 2]);
    assert_eq!(read_back.pck_crl, [3]);
    assert_eq!(read_back.tcb_info_issuer_chain, "b");
    assert_eq!(read_back.tcb_info, "c");
    assert_eq!(read_back.tcb_info_signature, [4]);
    assert_eq!(read_back.qe_identity_issuer_chain, "d");
    assert_eq!(read_back.qe_identity, "e");
    assert_eq!(read_back.qe_identity_signature, [5]);
    assert_eq!(read_back.pck_certificate_chain, None);
    assert_eq!(
        serde_json::to_value(Collateral::Tdx(read_back)).unwrap(),
        good
    );
    // The machine's own chain is the one member that may be there or not.
    let mut chained = good.clone();
    chained["data"]["pck_certificate_chain"] = json!("f");
    let Some(Collateral::Tdx(read_back)) = read(&chained) else {
        panic!("the object with the machine's chain");
    };
    assert_eq!(read_back.pck_certificate_chain.as_deref(), Some("f"));

    let mut bad = without_a_member(&good);
    for name in [
        "root_ca_crl",
        "pck_crl",
        "tcb_info_signature",
        "qe_identity_signature",
    ] {
        for value in [json!("AQID"), json!("012"), json!([1, 2])] {
            let mut changed = good.clone();
            changed["data"][name] = value;
            bad.push(changed);
        }
    }
    for object in bad {
        assert!(read(&object).is_none(), "{object}");
    }
}
