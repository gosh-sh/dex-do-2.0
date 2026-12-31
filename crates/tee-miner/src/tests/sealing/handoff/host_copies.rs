//! What a host reaches with copies of the state disk: the authentic state they hold, and no more.
use super::*;

/// T §6.2, §6.1 "What the host can do": the slots saved after the freeze start the old instance
/// frozen; a snapshot from before it starts the same instance with its keys and its state, able to
/// run again beside the new one.
#[tokio::test]
async fn t6_2_a_snapshot_from_before_the_freeze_starts_the_old_instance_unfrozen() {
    let b = instance(
        &Disk::new(),
        &TestChip::new(2),
        true,
        &["seller", "beta"],
        0,
    )
    .await;
    admit(&b.stand, 5, &measurements()).await;
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let disk = Disk::new();
    let a = old_instance(&disk, &owner, unanswering(&b).await).await;
    let sign = a.stand.sign();
    let before = disk.bytes();
    let secret = plaintext(b.stand.sign(), &measurements());
    let mut answer = Box::pin(handoff(&a.stand, &owner, 2, secret));
    taken(&b.stand, sign, &mut answer).await;
    drop(answer);
    drop(a);
    let marked = disk.bytes();

    for (slots, stopped) in [(marked, true), (before, false)] {
        disk.restore(&slots);
        let a = instance(&disk, &TestChip::new(1), true, &["seller", "beta"], 0).await;
        assert_eq!(a.stand.sign(), sign);
        assert_eq!(frozen(&a.stand), stopped);
        if !stopped {
            admit(&a.stand, 5, &measurements()).await;
            assert_eq!(a.stand.state().await, (200, b"own state".to_vec()));
            assert_eq!(a.stand.put("seller", b"later").await.0, 200);
        }
    }
    assert_eq!(b.stand.sign(), sign);
}

/// T §6.1 "What the host can do": two launches from two copies of one sealed disk are the same
/// instance twice, with the same keys and the same state; from then on each writes its own disk.
#[tokio::test]
async fn t6_1_two_launches_of_one_sealed_copy_hold_the_same_keys_and_state() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let sign = {
        let stand = sealed_stand(&disk, &chip).await;
        assert_eq!(stand.put("seller", b"shared").await.0, 200);
        stand.sign()
    };
    let copy = Disk::new();
    copy.restore(&disk.bytes());
    let (one, two) = (
        Stand::start(&disk, &chip).await,
        Stand::start(&copy, &chip).await,
    );
    assert_eq!((one.sign(), two.sign()), (sign, sign));
    assert_eq!(one.put("seller", b"of one").await.0, 200);
    assert_eq!(two.state().await, (200, b"shared".to_vec()));
    drop((one, two));
    for (disk, state) in [(&disk, &b"of one"[..]), (&copy, b"shared")] {
        let stand = Stand::start(disk, &chip).await;
        assert_eq!(stand.sign(), sign);
        assert_eq!(stand.state().await, (200, state.to_vec()));
    }
}
