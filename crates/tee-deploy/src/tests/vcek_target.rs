//! Technical section 22.4: what the request for a processor's certificate is made of.
use super::*;
use crate::snp_vcek::{kds_profile, SnpVcekResolver};

/// "TCB values are decimal bytes from `REPORTED_TCB`, and HWID is lowercase hex": every reported
/// level here is ten or more and another one than in the report's other TCB fields. "Do not take
/// paths, query fragments or certificate URLs from peer data": the two fields that the miner fills
/// as it likes name a request of their own.
#[tokio::test]
async fn the_request_has_the_reported_levels_in_decimal_and_nothing_else_of_the_miner() {
    const NAMED: &str = "https://example.invalid/vcek/v1/Milan/00?blSPL=99&ucodeSPL=99";
    let console = Peer::https(|_| Reply::json(404, json!({}))).await;
    for (product, levels, target) in [
        (
            Product::Milan,
            [3, 0, 0, 0, 0, 0, 28, 222],
            format!(
                "/vcek/v1/Milan/{}?blSPL=3&teeSPL=0&snpSPL=28&ucodeSPL=222",
                "b2".repeat(64)
            ),
        ),
        (
            Product::Genoa,
            [10, 11, 0, 0, 0, 0, 28, 222],
            format!(
                "/vcek/v1/Genoa/{}?blSPL=10&teeSPL=11&snpSPL=28&ucodeSPL=222",
                "b2".repeat(64)
            ),
        ),
        (
            Product::Turin,
            [1, 3, 2, 6, 0, 0, 0, 98],
            format!(
                "/vcek/v1/Turin/{}?blSPL=3&teeSPL=2&snpSPL=6&ucodeSPL=98&fmcSPL=1",
                "b2".repeat(8)
            ),
        ),
    ] {
        let fixture = Fixture::new(product, Target::NewChip);
        let mut evidence = fixture.evidence([0x5a; 32], [0x33; 32], Fault::None);
        let mut document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
        let data = &mut document["platform"]["data"];
        for (index, level) in levels.into_iter().enumerate() {
            data["report"][0x180 + index] = json!(level);
        }
        data["cert_chain"] = json!([NAMED.as_bytes()]);
        data["mr_config"] = json!(NAMED);
        evidence.attestation = crate::tests::tls_fixture::messagepack(&document);
        let Collateral::Snp(supplied) = fixture.collateral() else {
            unreachable!()
        };
        let kds = KdsPeer::start(ReplyMode::Status(404)).await;
        let client = kds.client_for_console(&console);
        let net = Origins::with_client(&kds_profile(), [0x11; 32], client).unwrap();
        let resolved = SnpVcekResolver::new(net)
            .resolve(
                &evidence,
                &supplied,
                &fixture.policy([0x71; 32]),
                None,
                [0x5a; 32],
            )
            .await;
        assert!(resolved.is_err());
        // The current revocation list is another request of the same lookup.
        let crl = format!("/vcek/v1/{}/crl", product.name());
        let mut seen: Vec<_> = kds.requests.lock().unwrap().drain(..).collect();
        // The negative response has no leaf to check against a fresh list.
        assert_eq!(seen.len(), 1);
        assert!(seen.iter().all(|request| request.method == "GET"));
        seen.retain(|request| request.target != crl);
        assert_eq!(seen.len(), 1, "{product:?}");
        assert_eq!(seen[0].method, "GET");
        assert_eq!(seen[0].target, target);
    }
}
