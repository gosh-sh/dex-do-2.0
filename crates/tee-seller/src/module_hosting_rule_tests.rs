//! GOSH Sandbox §§3, 5 and Security Protocol S8.2, S8.3: rules of the module route, each with its
//! good and its adverse case from one setup.
use super::*;

/// Security Protocol S8.2: the seller "verifies committed native wallet Init before R2": while the
/// Init of the ordering wallet is withheld, its initialized account alone orders nothing.
#[tokio::test]
async fn no_r2_leaves_before_the_init_of_the_ordering_wallet() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    let held = {
        let mut state = world.state();
        let index = state
            .events
            .iter()
            .position(|(a, e)| *a == wallet(&seller()) && e.event_name == dc::ACCOUNT_INIT)
            .unwrap();
        vec![state.events.remove(index)]
    };
    assert_eq!(hosting.provision(&rental).await, Outcome::Refused);
    assert!(world.sent("miner.order.order").is_empty());
    // The Init of another key at that address is not this one's.
    let mut foreign = held.clone();
    foreign[0].1 = fx::with_field(&foreign[0].1, "salt", &hex::encode([0x66; 32]));
    world.state().events.extend(foreign);
    assert_eq!(hosting.provision(&rental).await, Outcome::Refused);
    assert!(world.sent("miner.order.order").is_empty());
    world.state().events.extend(held);
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    assert_eq!(world.sent("miner.order.order").len(), 1);
}

/// Security Protocol S8.3: an R2 that was refused because another order took its number is sent
/// again by the same wallet with a fresh authorization, over the reread next number.
#[tokio::test]
async fn a_refused_order_is_authorized_again_for_the_next_number() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    world.state().refuses = true;
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    // Another customer's order got the number 1.
    let digest = |name: &str| fx::data(name, &[0x61; 32]);
    let fields = [
        fx::data("name", b"vpsbg"),
        fx::num("order", 1),
        u128_field("price", PRICE),
        fx::num("provider", 2),
        digest("release_id"),
        fx::data("wallet", &[0x62; 64]),
    ];
    let oc = order_contract();
    let taken = fx::event(&oc, "deploy.order", &fields, 5);
    world.state().events.push((oc, taken));
    world.state().refuses = false;
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);

    let orders = world.sent("miner.order.order");
    assert_eq!(orders.len(), 2);
    assert_eq!(orders[0].0, orders[1].0);
    for (at, (wallet, call)) in orders.iter().enumerate() {
        for number in [1, 2] {
            let record = sandbox_records::DaughterOrder {
                network: release().network,
                order_contract: oc,
                order: number,
                service: hex::decode(call.body["service"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                lease: rental.order.order,
                lease_owner: rental.order.terms.customer_pubkey,
                lease_nonce: rental.order.nonce,
                lease_init_hash: rental.order.init_hash,
                ordering_wallet: *wallet,
                provider: 2,
                provider_name: "vpsbg".into(),
                hosting_profile_sha256: profile(),
                tenant_sha256: TENANT,
                release_id: DAUGHTER,
                module_release_id: MODULE_RELEASE,
                module_generation: 3,
                price: PRICE,
            };
            let authorization = hex::decode(call.body["authorization"].as_str().unwrap()).unwrap();
            let signed = sandbox_records::crypto::verify_strict(
                &seller().verifying_key().to_bytes(),
                &sha256(
                    &sandbox_records::DaughterOrderV2 {
                        order: record,
                        seller_wallet_id: stable_id(&seller()),
                        ordering_wallet_id: stable_id(&seller()),
                        seller_generation: 1,
                    }
                    .to_canonical(),
                ),
                &authorization.try_into().unwrap(),
            );
            assert_eq!(signed, number == at as u64 + 1, "R2 {at}, number {number}");
        }
    }
}

/// Security Protocol §1: "Unavailable or partial listing is an error, not None" on the module
/// route: whichever listing fails, the rental is neither absent nor clean, and nothing more is
/// paid or ordered for it.
#[tokio::test]
async fn a_failed_listing_is_an_error_and_never_the_absence_of_the_rental() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    let key = seller();
    let calls = world.state().calls.len();
    for failing in [order_contract(), wallet(&key)] {
        world.state().fails = Some(failing);
        assert!(hosting.find(&rental).await.is_err());
        assert!(hosting.clean(&rental, None).await.is_err());
        assert_eq!(hosting.provision(&rental).await, Outcome::Refused);
        assert_eq!(world.state().calls.len(), calls);
    }
    world.state().fails = None;
    assert_eq!(hosting.find(&rental).await, Ok(Found::None));
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    world.deliver(&key, 1, "203.0.113.9:23456");
    for failing in [order_contract(), dc::code_store(&release()).unwrap()] {
        world.state().fails = Some(failing);
        assert!(hosting.find(&rental).await.is_err());
    }
    world.state().fails = None;
    assert!(matches!(hosting.find(&rental).await, Ok(Found::Placed(_))));
}

/// Security Protocol §12, GOSH Sandbox Acceptance: an ordinary rotation of the seller key takes
/// no open rental over: under the new key the paid order is neither found, signed for nor deleted,
/// and its original wallet still disposes of it.
#[tokio::test]
async fn a_new_seller_key_does_not_take_an_open_rental_over() {
    let (world, rental) = (World::new(), rental());
    let original = world.hosting();
    let key = order_paid(&original).await;
    world.deliver(&key, 1, "203.0.113.9:23456");
    let Ok(Found::Placed(placed)) = original.find(&rental).await else {
        panic!("no placement")
    };
    let target = Target {
        operator: OPERATOR,
        tenant: Some(TENANT),
        manifest: manifest(),
    };
    let rotated = ModuleHosting::new(
        release(),
        target,
        SigningKey::from_bytes(&[0x47; 32]),
        seller().verifying_key().to_bytes(),
        world.clone(),
        Tls::new().unwrap(),
    )
    .unwrap();
    let assignment = Assignment {
        network: release().network,
        allocation: placed.placement.sha256(),
        boot_sha256: [8; 32],
        lease: rental.order.order,
        terms_sha256: rental.order.terms_sha256,
        challenge: [10; 32],
        seller_wallet: wallet(&seller()),
        parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
    };
    let calls = world.state().calls.len();
    assert_eq!(rotated.find(&rental).await, Ok(Found::None));
    let _ = rotated.clean(&rental, Some(&placed)).await;
    assert_eq!(rotated.co_sign(&placed, &assignment).await, None);
    assert_eq!(world.state().calls.len(), calls);

    assert!(original.co_sign(&placed, &assignment).await.is_some());
    assert_eq!(original.clean(&rental, Some(&placed)).await, Ok(false));
    let deletes = world.sent("miner.order.delete_machine");
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].0, wallet(&key));
}

/// Extensions X3: the disposal and every later read bind the profile of the paid order: the
/// operator's later hosting entry with another profile, or none at all, changes neither.
#[tokio::test]
async fn a_paid_order_keeps_its_original_hosting_profile() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    let key = order_paid(&hosting).await;
    world.deliver(&key, 1, "203.0.113.9:23456");
    let oc = order_contract();
    let other = hex::encode([0x63; 32]);
    let text =
        format!(r#"[{{"number":2,"name":"vpsbg","price":{PRICE},"profile_sha256":"{other}"}}]"#);
    let changed = hosting_v2(&oc, &text, 20);
    world.state().events.push((oc, changed));
    let error = hosting.purchase().await.err();
    let wanted = "no current hosting entry for this daughter";
    assert_eq!(error.as_deref(), Some(wanted), "the entry changed");
    let Ok(Found::Placed(placed)) = world.hosting().find(&rental).await else {
        panic!("no placement")
    };
    let Placement::Module {
        hosting_profile_sha256,
        ..
    } = &placed.placement
    else {
        panic!("not of a module")
    };
    assert_eq!(*hosting_profile_sha256, profile());
    assert_eq!(hosting.clean(&rental, Some(&placed)).await, Ok(false));
    assert_eq!(world.sent("miner.order.delete_machine").len(), 1);
}

/// Security Protocol S8.2, S8.4: the seller wallet seed stays in
/// its custody: over a purchase, delivery, assignment and deletion it is absent from every
/// call, an answer or a printed line of the seller program, raw, in hex or in base64. The public
/// key is.
#[tokio::test]
async fn no_call_answer_or_line_of_a_module_rental_carries_a_seed() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    const NAME: &str =
        "module_hosting::tests::rule_tests::no_call_answer_or_line_of_a_module_rental_carries_a_seed";
    const CHILD: &str = "TEE_SELLER_TEST_SEEDS_CHILD";
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    let key = seller();
    if std::env::var_os(CHILD).is_some() {
        assert_eq!(order_paid(&hosting).await, key);
        world.deliver(&key, 1, "203.0.113.9:23456");
        let Ok(Found::Placed(placed)) = hosting.find(&rental).await else {
            panic!("no placement")
        };
        let assignment = Assignment {
            network: release().network,
            allocation: placed.placement.sha256(),
            boot_sha256: [8; 32],
            lease: rental.order.order,
            terms_sha256: rental.order.terms_sha256,
            challenge: [10; 32],
            seller_wallet: wallet(&seller()),
            parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
        };
        let signature = hosting.co_sign(&placed, &assignment).await.unwrap();
        let public = placed.lineage.as_ref().unwrap().ordering_signer;
        println!("{} {}", hex::encode(signature), hex::encode(public));
        assert_eq!(hosting.clean(&rental, Some(&placed)).await, Ok(false));
        for (from, call) in &world.state().calls {
            let (from, to) = (hex::encode(from), hex::encode(call.to));
            println!("{from} {to} {} {} {}", call.method, call.body, call.value);
        }
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let log = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&log);
    assert!(text.contains("1 passed"), "{text}");
    assert!(text.contains("miner.order.delete_machine"), "{text}");
    assert!(text.contains(&hex::encode(key.verifying_key().to_bytes())));
    {
        let seed = key.to_bytes();
        assert!(!log.windows(32).any(|part| part == seed));
        for form in [
            hex::encode(seed),
            STANDARD.encode(seed),
            URL_SAFE_NO_PAD.encode(seed),
        ] {
            assert!(!text.contains(&form));
        }
    }
}

/// Acceptance A03, Security Protocol S8.3: a phantom R2 is no order of the rental: one of its two
/// rows alone, or both with the wallet of another sender, leaves the rental as absent as no row
/// does and deletes nothing; the two rows of the ordering wallet's own call are its order.
#[tokio::test]
async fn a_phantom_r2_is_no_order_of_the_rental() {
    let (world, rental) = (World::new(), rental());
    order_paid(&world.hosting()).await;
    let oc = order_contract();
    let all = world.state().events.clone();
    assert_eq!(world.hosting().find(&rental).await, Ok(Found::Attempt));
    let to_order = |event: &Event| {
        let to = format!("{}:{}", hex::encode(&oc[..32]), hex::encode(&oc[32..]));
        let field = |f: &crate::avm_events::EventField| {
            f.name == "to" && f.value.as_deref() == Some(&to[..])
        };
        event.event_name == WALLET_SENT && event.fields.iter().any(field)
    };
    let r2 =
        |event: &Event| ["deploy.order", dc::DAUGHTER_ORDERED].contains(&&event.event_name[..]);
    let (rows, rest): (Vec<_>, Vec<_>) = all
        .into_iter()
        .filter(|(_, event)| !to_order(event))
        .partition(|(_, event)| r2(event));
    assert_eq!(rows.len(), 2);
    world.state().events = rest.clone();
    let absent = world.hosting().find(&rental).await;
    assert_ne!(absent, Ok(Found::Attempt));
    let mut foreign = rows.clone();
    for (_, event) in &mut foreign {
        *event = fx::with_field(event, "wallet", &hex::encode([0x62; 64]));
    }
    for phantom in [vec![rows[0].clone()], vec![rows[1].clone()], foreign] {
        world.state().events = [rest.clone(), phantom].concat();
        assert_eq!(world.hosting().find(&rental).await, absent);
        let _ = world.hosting().clean(&rental, None).await;
        assert!(world.sent("miner.order.delete_machine").is_empty());
    }
    world.state().events = [rest, rows].concat();
    assert_eq!(world.hosting().find(&rental).await, Ok(Found::Attempt));
}

/// The owner replaces the operational key of the seller Wallet, and the miner takes the new key.
fn replace_key(world: &World) -> SigningKey {
    let key = SigningKey::from_bytes(&[0x47; 32]);
    let mut event = module_authority(&seller());
    for field in &mut event.fields {
        match field.name.as_str() {
            "generation" => field.value = Some("2".into()),
            "operational_key" => field.value = Some(hex::encode(key.verifying_key().to_bytes())),
            _ => {}
        }
    }
    let mut state = world.state();
    state.events.push((wallet(&seller()), event));
    state.replaced = Some(key.clone());
    key
}

/// W1, Security Protocol §12: after an ordinary rotation of the seller key the running program buys
/// the machine of the next rental with the new key, and takes its delivery with it.
#[tokio::test]
async fn a_rental_after_a_key_change_is_bought_with_the_new_key() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    let key = replace_key(&world);
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    assert_eq!(world.sent("miner.order.order").len(), 1);
    assert_eq!(hosting.find(&rental).await, Ok(Found::Attempt));
    world.deliver_to(&seller(), 1, "203.0.113.9:23456", &key);
    let Ok(Found::Placed(placed)) = hosting.find(&rental).await else {
        panic!("no placement")
    };
    let public = key.verifying_key().to_bytes();
    assert_eq!(placed.lineage.as_ref().unwrap().ordering_signer, public);
    assert_eq!(hosting.key_of(&rental).verifying_key().to_bytes(), public);
    let assignment = assignment_of(&placed, &rental);
    let signature = hosting.co_sign(&placed, &assignment).await.unwrap();
    let digest = assignment.sha256();
    assert!(sandbox_records::crypto::verify_strict(
        &public, &digest, &signature
    ));
}

/// GOSH Sandbox §3, Interfaces §4: a rental bought before the key change keeps the key of its order:
/// its address is opened, its connection is proved and its assignment is co-signed with it, also
/// after the program has used the new key.
#[tokio::test]
async fn a_rental_before_a_key_change_keeps_the_key_of_its_order() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    let old = order_paid(&hosting).await;
    replace_key(&world);
    world.deliver(&old, 1, "203.0.113.9:23456");
    let Ok(Found::Placed(placed)) = hosting.find(&rental).await else {
        panic!("no placement")
    };
    assert_eq!(placed.endpoint.text(), "https://203.0.113.9:23456");
    assert_eq!(hosting.key_of(&rental).to_bytes(), old.to_bytes());
    assert_ne!(hosting.signer().await.to_bytes(), old.to_bytes());
    let assignment = assignment_of(&placed, &rental);
    let signature = hosting.co_sign(&placed, &assignment).await.unwrap();
    let (public, digest) = (old.verifying_key().to_bytes(), assignment.sha256());
    assert!(sandbox_records::crypto::verify_strict(
        &public, &digest, &signature
    ));
}

/// GOSH Sandbox §3, T §10.12: a program that starts after the key change, with the new key alone, still
/// opens the delivery of that rental and co-signs its assignment.
#[tokio::test]
async fn a_rental_before_a_key_change_is_assigned_after_a_restart() {
    let (world, rental) = (World::new(), rental());
    let old = order_paid(&world.hosting()).await;
    let new = replace_key(&world);
    world.deliver(&old, 1, "203.0.113.9:23456");
    let target = Target {
        operator: OPERATOR,
        tenant: Some(TENANT),
        manifest: manifest(),
    };
    let (id, tls) = (stable_id(&seller()), Tls::new().unwrap());
    let chain = world.clone();
    let hosting = ModuleHosting::new(release(), target, new.clone(), id, chain, tls).unwrap();
    let found = hosting.find(&rental).await;
    let Ok(Found::Placed(placed)) = found else {
        panic!("{found:?}")
    };
    assert_eq!(hosting.key_of(&rental).to_bytes(), old.to_bytes());
    let assignment = assignment_of(&placed, &rental);
    let signature = hosting.co_sign(&placed, &assignment).await.unwrap();
    let (public, digest) = (old.verifying_key().to_bytes(), assignment.sha256());
    assert!(sandbox_records::crypto::verify_strict(
        &public, &digest, &signature
    ));
    // The kept key signs no new order, also while the current one is not known.
    world.state().replaced = None;
    assert_eq!(hosting.signer().await.to_bytes(), new.to_bytes());
}

/// T §10.12: no R2 leaves before its key is stored.
#[tokio::test]
async fn no_r2_leaves_before_its_key_is_kept() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    world.state().store_failed = true;
    assert_eq!(hosting.provision(&rental).await, Outcome::Refused);
    assert!(world.sent("miner.order.order").is_empty());
    world.state().store_failed = false;
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    assert_eq!(world.sent("miner.order.order").len(), 1);
}

fn assignment_of(placed: &Placed, rental: &Rental) -> Assignment {
    Assignment {
        network: release().network,
        allocation: placed.placement.sha256(),
        boot_sha256: [8; 32],
        lease: rental.order.order,
        terms_sha256: rental.order.terms_sha256,
        challenge: [10; 32],
        seller_wallet: wallet(&seller()),
        parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
    }
}
