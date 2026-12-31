//! GOSH Sandbox §3, FR-02: only the rental's own exact R2 is its paid daughter order.
use super::*;

/// The R2 rows of `world`.
fn paid_rows(world: &World) -> Vec<Event> {
    let state = world.state();
    let rows = state.events.iter();
    rows.filter(|(_, e)| [dc::DAUGHTER_ORDERED, "deploy.order"].contains(&&*e.event_name))
        .map(|(_, row)| row.clone())
        .collect()
}

/// A03, A04, FR-07: an R2 whose signed tenant, lease nonce or rental owner differs from the
/// seller's authorization is not the rental's paid order: its recorded delivery gives no placement
/// and nothing is sent. The unchanged R2 with the same delivery is the placement.
#[tokio::test]
async fn an_r2_with_another_tenant_or_nonce_is_no_paid_order_of_the_rental() {
    let paid = World::new();
    let key = order_paid(&paid.hosting()).await;
    let rows = paid_rows(&paid);
    assert_eq!(rows.len(), 2);
    let changes = [
        None,
        Some("tenant_sha256"),
        Some("lease_nonce"),
        Some("lease_owner"),
    ];
    for change in changes {
        let world = World::new();
        for mut event in rows.clone() {
            if let Some(field) = change {
                if event.event_name == dc::DAUGHTER_ORDERED {
                    event = fx::with_field(&event, field, &hex::encode([0x9d; 32]));
                }
            }
            world.state().events.push((order_contract(), event));
        }
        world.deliver(&key, 1, "203.0.113.9:23456");
        let found = world.hosting().find(&rental()).await.unwrap();
        match change {
            None => assert!(matches!(found, Found::Placed(_))),
            Some(field) => assert_eq!(found, Found::None, "{field}"),
        }
        assert!(world.state().calls.is_empty());
    }
}

/// A03, FR-02: a valid R2 that another seller signed and paid for the same order is a phantom to
/// this seller: it finds no attempt and buys its own machine from its own ordering wallet.
#[tokio::test]
async fn an_r2_of_another_seller_for_the_same_order_is_not_this_sellers() {
    let world = World::new();
    let ours = world.hosting();
    let target = Target {
        operator: OPERATOR,
        tenant: Some(TENANT),
        manifest: manifest(),
    };
    let foreign = ModuleHosting::new(
        release(),
        target,
        SigningKey::from_bytes(&[0x63; 32]),
        stable_id(&SigningKey::from_bytes(&[0x63; 32])),
        world.clone(),
        Tls::new().unwrap(),
    )
    .unwrap();
    world.initialize(&foreign.seller);
    world.state().payer = foreign.seller_wallet;
    order_paid(&foreign).await;
    world.state().payer = ours.seller_wallet;
    assert_eq!(foreign.find(&rental()).await, Ok(Found::Attempt));
    assert_eq!(paid_rows(&world).len(), 2);

    assert_eq!(ours.find(&rental()).await, Ok(Found::None));
    let provisioned = async {
        for _ in 0..3 {
            if ours.provision(&rental()).await == Outcome::Accepted {
                return;
            }
        }
        panic!("no R2")
    };
    provisioned.await;
    let orders = world.sent("miner.order.order");
    let wallet = ours.seller_wallet;
    assert_eq!(orders.len(), 2);
    assert_eq!(orders[1].0, wallet);
    assert_ne!(orders[0].0, wallet);
}

/// GOSH Sandbox §3, T §22: a change of the module key alone, in the same Nitro epoch, asks no
/// recheck of a recorded delivery: the placement and its co-signature stay as they were, and
/// nothing is sent or paid.
#[tokio::test]
async fn a_new_module_key_leaves_a_recorded_delivery_as_it_is() {
    let world = World::new();
    let hosting = world.hosting();
    let key = order_paid(&hosting).await;
    world.deliver(&key, 1, "203.0.113.9:23456");
    let before = hosting.find(&rental()).await.unwrap();
    let Found::Placed(placed) = &before else {
        panic!("no placement")
    };
    assert_eq!(placed.lineage.as_ref().unwrap().current_nitro_epoch, 0);
    let calls = world.state().calls.len();

    // The module restarted with another key and registered it in that key's own wallet.
    let next = SigningKey::from_bytes(&[0x93; 32]);
    let old = wallet(&module_key());
    let active = fx::event(
        &wallet(&next),
        MODULE_ACTIVE,
        &[
            fx::data("module_pubkey", &next.verifying_key().to_bytes()),
            fx::num("nitro_epoch", 0),
            fx::data("operator", &OPERATOR),
            fx::data("release_id", &MODULE_RELEASE),
        ],
        20,
    );
    {
        let mut state = world.state();
        let at = state.events.iter().position(|(a, _)| *a == old).unwrap();
        state.events.remove(at);
        state.events.push((wallet(&next), active));
    }
    for hosting in [hosting, world.hosting()] {
        assert_eq!(hosting.find(&rental()).await.as_ref(), Ok(&before));
        let assignment = Assignment {
            network: release().network,
            allocation: placed.placement.sha256(),
            boot_sha256: [8; 32],
            lease: rental().order.order,
            terms_sha256: rental().order.terms_sha256,
            challenge: [10; 32],
            seller_wallet: wallet(&seller()),
            parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
        };
        assert!(hosting.co_sign(placed, &assignment).await.is_some());
    }
    assert_eq!(world.state().calls.len(), calls);
}
