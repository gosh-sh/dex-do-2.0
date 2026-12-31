//! Technical section 22.4: the size of the revocation list that the lookup takes.
use super::*;
use crate::snp_vcek::{kds_profile, SnpVcekResolver};

/// "a nonempty DER CRL within the verifier's CRL bound, bounded while streaming": a list of exactly
/// 262,144 bytes reaches the check whole, one byte more or an empty one does not, and none of them
/// changes the certificate of the same lookup.
#[tokio::test]
async fn a_list_of_exactly_the_bound_is_taken_whole() {
    let console = Peer::https(|_| Reply::json(404, json!({}))).await;
    let fixture = Fixture::new(Product::Genoa, Target::NewChip);
    let evidence = fixture.evidence([0x5a; 32], [0x33; 32], Fault::None);
    let Collateral::Snp(supplied) = fixture.collateral() else {
        unreachable!()
    };
    for (length, taken) in [(0, false), (1, true), (262_144, true), (262_145, false)] {
        let list = vec![0x30; length];
        let kds =
            KdsPeer::start_with_list(ReplyMode::Der(fixture.leaf()), ReplyMode::Der(list.clone()))
                .await;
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
        let Ok(Some((collateral, fetched))) = resolved else {
            panic!("{length}")
        };
        assert!(collateral.vek_der == fixture.leaf(), "{length}");
        assert!(fetched == taken.then_some(list), "{length}");
    }
}
