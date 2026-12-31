//! Interfaces 4.4: the exact text of RekeyStart that the miner key signs.

use sandbox_records::{Record, RekeyStart};
use sha2::{Digest, Sha256};

fn text(domain: &str, challenge: &str) -> String {
    let [lease, network, previous] = [("02", 64), ("01", 32), ("03", 32)].map(|(b, n)| b.repeat(n));
    format!(
        r#"{{"{challenge}":"{}","domain":"{domain}","lease":"{lease}","network":"{network}","previous_binding_sha256":"{previous}"}}"#,
        "04".repeat(32)
    )
}

/// The record has these five members and this domain and no other; the signed digest is that of the
/// text itself.
#[test]
fn a_rekey_start_is_its_domain_and_four_members() {
    let start = RekeyStart {
        network: [1; 32],
        lease: [2; 64],
        previous_binding_sha256: [3; 32],
        challenge: [4; 32],
    };
    let expected = text("gosh-sandbox/rekey-start", "challenge");
    assert_eq!(String::from_utf8(start.to_canonical()).unwrap(), expected);
    let digest: [u8; 32] = Sha256::digest(expected.as_bytes()).into();
    assert_eq!(start.sha256(), digest);
    let read = |text: &str| RekeyStart::from_canonical(text.as_bytes()).ok();
    assert_eq!(read(&expected), Some(start));
    for other in ["gosh-sandbox/rekey", "gosh-sandbox/rekey-authorization", ""] {
        assert_eq!(read(&text(other, "challenge")), None, "{other}");
    }
    assert_eq!(read(&text("gosh-sandbox/rekey-start", "Challenge")), None);
    for member in ["challenge", "lease", "network", "previous_binding_sha256"] {
        let at = expected.find(&format!("\"{member}\"")).unwrap();
        let end = at
            + expected[at..]
                .find("\",")
                .map_or(expected.len() - at - 1, |n| n + 2);
        let without = format!("{}{}", &expected[..at], &expected[end..]).replace(",}", "}");
        assert_eq!(read(&without), None, "{without}");
    }
    let more = expected.replacen('{', r#"{"added":"0","#, 1);
    assert_eq!(read(&more), None);
}
