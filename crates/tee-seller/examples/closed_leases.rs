//! Resolve one R2 order number through the inbound of its proved event.
//! The ordering wallet can place many leases. Neither it nor the service
//! identifies the buyer contract that can end this particular order.
use std::{io, path::Path};
use tee_seller::{
    daughter_chain::{daughter_order_identity, linked_daughter_leases, DAUGHTER_ORDERED},
    network::{NetworkChain, Start},
    sandbox::{lease_closed, LEASE_CLOSED},
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), String> {
    let facts = std::env::args_os().nth(1).ok_or("network facts required")?;
    let bytes = std::fs::read(&facts).map_err(|_| "network facts unavailable")?;
    let dir = Path::new(&facts)
        .parent()
        .ok_or("missing network directory")?;
    let start = Start::read(&bytes, dir, dir)?;
    let chain = NetworkChain::new(start.settings, &[], &[], start.proof)?;
    let address = std::env::args().nth(2).ok_or("order contract required")?;
    let mut contract = [0; 64];
    hex::decode_to_slice(address.replace(':', ""), &mut contract).map_err(|_| "bad address")?;
    let pending: std::collections::BTreeSet<u64> =
        serde_json::from_reader(io::stdin()).map_err(|_| "bad order numbers")?;
    if pending.is_empty() {
        return Ok(());
    }
    let (orders, _) = chain
        .proved_events(&contract, Some(DAUGHTER_ORDERED), None)
        .await?;
    for row in orders {
        let Some((number, _)) = daughter_order_identity(&row.0, &contract) else {
            continue;
        };
        if !pending.contains(&number) {
            continue;
        }
        let leases = linked_daughter_leases(&contract, &[row]);
        let [lease] = leases.as_slice() else { continue };
        let (events, _) = chain.proved_events(lease, Some(LEASE_CLOSED), None).await?;
        let mut ends = events
            .iter()
            .filter_map(|(event, _)| lease_closed(event, lease));
        if let (Some(end), None) = (ends.next(), ends.next()) {
            if !end.delivered {
                println!("{number} {}", end.closed_at);
            }
        }
    }
    Ok(())
}
