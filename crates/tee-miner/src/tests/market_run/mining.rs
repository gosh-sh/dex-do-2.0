//! B and the NACKL vote on the stand: the second seller, whose wallet is in the migration mode,
//! locks its NACKL, admits its provider and mines with a paid deal, all through the seller SDK.
use super::*;
use tee_market_api::{
    k1,
    migration::{BoostsMigrationData, SignedBoostsMigration, TvmAccount},
    Address, Encode, RewardConfig, Shared, BOOSTS_DEPLOY_FUNDING, MIN_BALLOT, REWARD_EPOCH_BLOCKS,
    VOTE_PERIOD_S,
};
use tee_seller_client::sdk::{Error, Migration};

/// The stand identity of the second seller.
const SELLER: &str = "user";
/// The stand designates no system minter, so the native mint of every reward fails with
/// `VM_MINT_NOT_ALLOWED` after the contracts accepted its claim.
const NO_MINTER: &str = "status 59";

/// More than the rent of a Book with one offer, about 5 KB, over the seven days of the vote.
const BOOK_RENT: u128 = 5_000_000_000;

/// K1: the accounts of the market.
fn market(stand: &Stand) -> Shared {
    let BookCode { gosh, packages, .. } = stand.book_code();
    k1::shared_from_init(&gosh, packages.as_ref()).unwrap()
}

/// B §5: the chain runs blocks up to the start of the `ahead`-th next mining epoch.
async fn epochs(stand: &Stand, ahead: u64) {
    let newest = async || stand.events.block_seq_no().await.unwrap();
    let start = (newest().await / REWARD_EPOCH_BLOCKS + ahead) * REWARD_EPOCH_BLOCKS;
    let ticker = stand.record["ticker"].as_str().unwrap();
    loop {
        let now = newest().await;
        if now >= start {
            return;
        }
        let target = u32::try_from(start.min(now + 500)).unwrap().to_le_bytes();
        stand
            .call("user", ticker, "exchange.tick", &target, "tick")
            .await;
    }
}

/// The record of the migration service for `nackl` of the wallet with this key.
fn record(stand: &Stand, service: &ed25519_dalek::SigningKey, nackl: u128) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    let market = market(stand);
    let (wallet, wallet_key) = stand.wallet(SELLER);
    let wallet = Address(wallet);
    let account = TvmAccount {
        workchain: 0,
        account_id: [1; 32],
    };
    let mut record = SignedBoostsMigration {
        wallet_key,
        wallet_package_id: market.ids.packages.wallet,
        wallet_init_hash: *blake3::hash(&k1::shared_init(&market)).as_bytes(),
        data: BoostsMigrationData {
            source_network: [2; 32],
            multifactor: account,
            popit_game: account,
            tvm_boost: account,
            source_state: [3; 32],
            database_revision: [4; 32],
            bridge_reference: [5; 32],
            level: 0,
            boost_count: 0,
            required_nackl: nackl,
        },
        signature: [0; 64],
    };
    let boosts = k1::boosts(&market, &wallet);
    let bytes = record.signing_bytes(k1::mining_root(&market), wallet, boosts);
    record.signature = service.sign(&bytes).to_bytes();
    record.to_bytes()
}

/// A deal of the buyer with the miner `sign`, paid and ended: its stream contract and the amount
/// of its one request, which the stream pays to the seller wallet in SHELL (S3).
async fn paid_deal(
    stand: &Stand,
    buyer: &Arc<Buyer>,
    sign: [u8; 32],
    session: &str,
) -> ([u8; 64], u128) {
    let (seller_wallet, _) = stand.wallet(SELLER);
    let backing = candidate(buyer, sign).await.slot_backing;
    let (deal, n) = dealt(buyer, sign, session).await;
    let [status, code, .., amount] = closed(buyer, &deal, n).await;
    assert_eq!([status, code], [1, 200]);
    let (stream, amount) = (deal.deal.stream, u128::from(amount));
    let paid = [stand.handover_return(backing), amount];
    stand.received(seller_wallet, stream, &paid).await;
    stand.send(BUYER, &stream, "stream.close", &[0], 0).await;
    stand.event(stream, "tee.stream.closing", |_| true).await;
    let [_, market] = stand.values().await;
    let closing = market["closing_s"].as_u64().unwrap();
    stand.forward(closing + 60).await;
    let of = |data: &Value| data["stream"] == hex::encode(stream);
    stand.event(stand.book(), "tee.stream.ended", of).await;
    (stream, amount)
}

/// The answer of the first call after the stand's time moved: the SDK signs at the time of its newest
/// read, so until it has read a block of the new time the stand refuses its message as expired and
/// nothing is sent.
async fn read_on<T>(call: impl AsyncFn() -> Result<T, Error>) -> T {
    let answer = async {
        loop {
            match call().await {
                Err(Error::Refused(text)) if text.ends_with("MessageExpired") => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                answer => return answer.unwrap(),
            }
        }
    };
    let answer = tokio::time::timeout(MARKET_OBSERVATION, answer).await;
    answer.expect("the SDK reads the new time")
}

/// Before the vote a paid deal of the seller counts for nothing and its SHELL payment is
/// complete; after it the mining root counts a new deal like it, and the seller claims its reward.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn a_vote_admits_the_sellers_provider_and_a_paid_deal_earns_nackl() {
    let stand = Arc::new(Stand::open());
    let blocks = stand.clone();
    tokio::spawn(async move { blocks.blocks().await });
    synthetic_snp::FIRMWARE_UPDATED.store(true, Ordering::SeqCst);
    let (seller_wallet, _) = stand.wallet(SELLER);
    let root = stand.shared("mining_root");
    let boosts = k1::boosts(&market(&stand), &Address(seller_wallet)).0;
    let provider = profile_of(MODEL);
    let provider_id = hex::encode(Sha256::digest(provider));

    // No offer of the earlier steps, whose miners stopped, is left for the buyer.
    let [_, params] = stand.values().await;
    let lifetime = params["offer_lifetime_s"].as_u64().unwrap();
    stand.forward(lifetime).await;

    let program = Program::sell(&stand, SELLER, &[MODEL]).await;
    let (sign, sdk) = (program.side.sign(), program.sdk.clone().unwrap());
    let (buyer, _) = stand.buyer().await;

    // The wallet sends the rent of its Boosts with its work, which Boosts refuses while the import is
    // pending. Over the 600 days that step 27 skips, the rent takes the 5 SHELL of the Boosts' start,
    // and the activation needs a part of them.
    stand
        .send(BUYER, &boosts, "receive", b"{}", BOOSTS_DEPLOY_FUNDING)
        .await;

    // The migration: the NACKL of the wallet become its lock.
    let mining = sdk.mining().await.unwrap();
    let nackl = mining.wallet_nackl;
    assert!(nackl > MIN_BALLOT);
    assert_eq!(
        (mining.locked, mining.migration),
        (0, Some(Migration::AwaitingKey))
    );
    let service = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let public = service.verifying_key().to_bytes();
    stand
        .relay_bytes("mining_root", "mining_root.set_boost_public_key", &public)
        .await;
    let published = |_: &Value| true;
    stand
        .event(root, "tee.mining_root.boost_public_key", published)
        .await;
    sdk.check_migration_key().await.unwrap();
    let record = record(&stand, &service, nackl);
    assert!(!sdk.submit_migration_record(&record).await.unwrap());
    assert!(sdk.fund_migration(nackl).await.unwrap());
    stand
        .event(boosts, "tee.boosts.migration_activated", |_| true)
        .await;
    println!("step 30, migration");

    // B §5: GOSH lists the published Boosts code and sets the reward; both count from the next
    // epoch. Only the vote is missing for the first deal.
    let code: [u8; 32] = bytes(&stand.record, "boosts_code");
    stand
        .relay_bytes(
            "mining_root",
            "mining_root.set_boosts_codes",
            &vec![code].to_bytes(),
        )
        .await;
    let listed = |data: &Value| data["codes"] == hex::encode(code);
    stand
        .event(root, "tee.mining_root.boosts_codes", listed)
        .await;
    let reward = RewardConfig {
        reward_adjustment: 1_000,
        ..RewardConfig::genesis(u32::try_from(stand.now()).unwrap())
    };
    stand
        .relay_bytes("mining_root", "mining_root.set_params", &reward.to_bytes())
        .await;
    epochs(&stand, 1).await;
    let mining = sdk.mining().await.unwrap();
    assert!(mining.code_listed && mining.rewards_set);
    assert!(!mining.endpoints[provider]);
    let (stream, amount) = paid_deal(&stand, &buyer, sign, "before the vote").await;
    let of_deal = |stream: [u8; 64]| move |data: &Value| data["stream"] == hex::encode(stream);
    stand
        .event(boosts, "tee.boosts.paid", of_deal(stream))
        .await;
    let of_provider = |data: &Value| data["endpoint"] == provider_id;
    let refused = stand
        .event(root, "tee.mining_root.ineligible", of_provider)
        .await;
    assert_eq!(refused.data["amount"], amount.to_string());
    let taps = |events: &[Event]| {
        let of_root = |e: &&Event| e.source == root && e.name == "tee.mining_root.tap";
        events.iter().filter(of_root).count()
    };
    assert_eq!(taps(&stand.seen.lock().unwrap()), 0);
    println!("step 31, uncounted deal");

    // The NACKL vote §§3-5, over its seven days.
    let id = read_on(async || sdk.propose(provider, true, MIN_BALLOT).await).await;
    let of_vote = |data: &Value| data["id"] == id;
    stand.event(root, "tee.mining_root.proposal", of_vote).await;
    sdk.vote(id, true, nackl - MIN_BALLOT).await.unwrap();
    let [proposal] = &sdk.proposals().await.unwrap()[..] else {
        panic!("one proposal")
    };
    assert_eq!((proposal.yes, proposal.no), (nackl, 0));
    assert_eq!(sdk.mining().await.unwrap().locked, 0);
    let early = sdk.finalize_vote(id).await;
    assert!(matches!(&early, Err(Error::Refused(text)) if text == "status 1005"));
    // The commission of its deals pays a Book's rent (B10). The skipped days have no deal, and a
    // Book that rent leaves with less than its offers' money cannot return an expired offer.
    let book = stand.book();
    stand.send(BUYER, &book, "receive", b"{}", BOOK_RENT).await;
    stand.forward(u64::from(VOTE_PERIOD_S)).await;
    assert!(read_on(async || sdk.finalize_vote(id).await).await);
    let decided = stand.event(root, "tee.mining_root.decided", of_vote).await;
    assert_eq!(decided.data["yes"], nackl.to_string());
    assert_eq!(sdk.reclaim_votes(id).await.unwrap(), nackl);
    assert_eq!(sdk.mining().await.unwrap().locked, nackl);
    let admitted = stand
        .event(root, "tee.mining_root.eligibility", of_provider)
        .await;
    let listed = sdk.mining_providers().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].endpoint, provider);
    assert_eq!(admitted.data["admitted_epoch"], listed[0].from_epoch);
    sdk.sync_mining_providers(MODEL).await.unwrap();
    println!("step 32, vote");

    // P5: the miner, whose registration ended meanwhile, registers and offers again.
    epochs(&stand, 1).await;
    assert!(sdk.mining().await.unwrap().endpoints[provider]);
    let (stream, amount) = paid_deal(&stand, &buyer, sign, "after the vote").await;
    stand
        .event(boosts, "tee.boosts.paid", of_deal(stream))
        .await;
    let counted = |data: &Value| data["amount"] == amount.to_string();
    stand.event(root, "tee.mining_root.tap", counted).await;
    println!("step 33, counted deal");

    epochs(&stand, 2).await;
    let due = sdk.mining().await.unwrap().claimable;
    assert!(due > 0);
    let claimed = sdk.claim_reward().await;
    assert!(
        matches!(&claimed, Err(Error::Refused(text)) if text == NO_MINTER),
        "{claimed:?}"
    );
    let claim = stand.event(boosts, "tee.boosts.claim", counted).await;
    assert_eq!(claim.data["portions"], 1);
    program.task.abort();
    println!("step 34, claim");
}
