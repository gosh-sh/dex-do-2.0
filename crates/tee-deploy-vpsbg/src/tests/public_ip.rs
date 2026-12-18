//! Public Machine address selection; all provider traffic remains local HTTPS.

use super::harness::*;
use crate::Vpsbg;
use serde_json::json;
use tee_miner_provider_api::ConsolePlugin;

#[tokio::test]
async fn public_inspect_selects_by_family_and_numeric_order_and_rejects_nonpublic_sets() {
    for (addresses, expected) in [
        (
            vec!["2606:4700:4700::1111", "8.8.8.8", "1.1.1.1"],
            "1.1.1.1",
        ),
        (vec!["1.1.1.1", "8.8.8.8", "1.1.1.1"], "1.1.1.1"),
        (
            vec!["0.0.0.0", "10.0.0.1", "192.0.2.31", "8.8.8.8"],
            "8.8.8.8",
        ),
        (
            vec!["2606:4700:4700::1111", "2606:4700:4700::1001"],
            "2606:4700:4700::1001",
        ),
    ] {
        let mut current = server(456);
        current["ip_addresses"] = json!(addresses
            .into_iter()
            .map(|address| json!({"ip_address":address}))
            .collect::<Vec<_>>());
        let dummy = Dummy::start(vec![Reply::json(current)]).await;
        let (net, session) = dummy.activate().await;
        let machine = Vpsbg.inspect(&net, &session, SERVER_ID).await.unwrap();
        assert_eq!(machine.machine_id, SERVER_ID);
        assert_eq!(machine.address, expected);
        assert!(machine.running);
        assert_eq!(dummy.methods(), ["GET"]);
    }
    for addresses in [
        vec![],
        vec![
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
        ],
        vec![
            "100.64.0.1",
            "169.254.1.1",
            "192.0.2.31",
            "198.51.100.1",
            "203.0.113.1",
        ],
        vec!["198.18.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255"],
        vec!["::", "::1", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1"],
        vec!["8.8.8.8", "not-an-ip"],
    ] {
        let mut current = server(456);
        current["ip_addresses"] = json!(addresses
            .into_iter()
            .map(|address| json!({"ip_address":address}))
            .collect::<Vec<_>>());
        let dummy = Dummy::start(vec![Reply::json(current)]).await;
        let (net, session) = dummy.activate().await;
        failed(Vpsbg.inspect(&net, &session, SERVER_ID).await);
        assert_eq!(dummy.methods(), ["GET"]);
    }
}
