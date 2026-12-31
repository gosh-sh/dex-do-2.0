//! Technical section 15: when the operator may send the published policy bytes again.

use super::*;

/// The public opening of the selected policy is taken after the owner binding only and by a miner
/// whose market seller registered both its keys only (T §9.4, §10.5). A refused one is held nowhere and
/// takes no `seq`; an accepted one is handed to the market seller alone.
#[tokio::test]
async fn t15_the_policy_opening_needs_the_owner_binding_and_the_seller_program() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let opening = json_body(json!({"code_hash":"42".repeat(32), "wasm":BASE64.encode(b"\0asm")}));
    let launches: [&[&'static str]; 2] = [&["seller", "beta"], &["beta"]];
    for tools in launches {
        let (disk, chip) = (Disk::new(), TestChip::new(1));
        let stand = Stand::with_tools(&disk, &chip, tools).await;
        stand.admitted(5).await;
        let send = || stand.secret(&owner, "seller/policy", 1, &opening);
        let held =
            |tool: &'static str| stand.call(tool, Method::GET, "/v1/tool/data/policy", vec![]);
        refused(send().await, 409, "no_operator");
        for &tool in tools {
            refused(held(tool).await, 404, "not_found");
        }
        assert_eq!(stand.bind(&owner).await.0, 200);
        assert_eq!(stand.status().await["last_seq"], 0);
        if tools.contains(&"seller") {
            for key in ["wallet_ed25519", "tls_spki_sha256"] {
                refused(send().await, 503, "not_ready");
                refused(held("seller").await, 404, "not_found");
                assert_eq!(stand.status().await["last_seq"], 0);
                assert_eq!(stand.key(key).await.0, 200);
            }
            assert_eq!(send().await.0, 200);
            assert_eq!(held("seller").await, (200, opening.clone()));
            refused(held("operator").await, 404, "not_found");
            assert_eq!(stand.status().await["last_seq"], 1);
        } else {
            refused(send().await, 404, "not_found");
            assert_eq!(stand.status().await["last_seq"], 0);
        }
        refused(held("beta").await, 404, "not_found");
    }
}
