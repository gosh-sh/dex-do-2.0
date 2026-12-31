//! The NACKL vote §5 and B §5 as one history of the contracts themselves: the votes of a wallet and
//! the changes of the mining list that they make, each in an event of the provider's own account.
use super::*;
use tee_market_api::{
    provider_funding::PROPOSE_ATTACHMENT, FundedPropose, Propose, ACTION_ADMIT, ACTION_REMOVE,
    CHOICE_YES,
};

/// A tenth of the locked NACKL, which accepts a proposal without a vote against it.
const VOTES: u128 = 10 * NACKL;

/// One more proposal on the provider, with the message that the wallet sends to Boosts for it: the
/// SDK opens no proposal beside an equal open one.
async fn another(net: &Net, client: &SellerClient, action: u8) -> u64 {
    let open = client.proposals().await.unwrap().len();
    let body = FundedPropose {
        proposal: Propose {
            amount: VOTES,
            request_id: 0,
            choice: CHOICE_YES,
            wallet_key: net.wallet_id(),
            endpoint: ENDPOINT.into(),
            action,
        },
        business_funding: PROPOSE_ATTACHMENT,
    };
    let (from, to) = (Caller::Internal(native(net.wallet())), net.boosts());
    let method = method::BOOSTS_PROPOSE;
    net.ledger()
        .message(from, to, method, body.to_body(), PROPOSE_ATTACHMENT);
    net.advance(0, 0).await;
    let proposals = client.proposals().await.unwrap();
    assert_eq!(proposals.len(), open + 1);
    proposals[open].id
}

/// Three admissions of a provider are open at once and so are two removals of it. Each result that
/// changes the list counts from its own second, one that changes nothing adds nothing, and the
/// list is whole also when a missing event was not read at first.
#[tokio::test]
async fn each_vote_changes_the_list_at_its_own_time() {
    let net = Net::new();
    let client = client(&net).await;
    migrate(&net, &client, 100 * NACKL).await;
    net.fund(net.wallet(), SHELL_CURRENCY_ID, 20 * PROPOSAL_CREATION_FEE);
    let admissions = [
        client.propose(ENDPOINT, true, VOTES).await.unwrap(),
        another(&net, &client, ACTION_ADMIT).await,
        another(&net, &client, ACTION_ADMIT).await,
    ];
    let change = async |id| {
        net.advance(1, 10).await;
        let now = u64::from(net.ledger().time);
        assert!(client.finalize_vote(id).await.unwrap());
        net.advance(0, 0).await;
        now
    };
    let list = async || {
        let list = client.mining_providers().await.unwrap();
        list.iter().map(|w| (w.from, w.until)).collect::<Vec<_>>()
    };
    net.advance(1_000, VOTE_PERIOD_S).await;
    let first = change(admissions[0]).await;
    assert_eq!(list().await, [(first, None)]);
    let removals = [
        client.propose(ENDPOINT, false, VOTES).await.unwrap(),
        another(&net, &client, ACTION_REMOVE).await,
    ];
    net.advance(1_000, VOTE_PERIOD_S).await;
    // It is on the list already.
    change(admissions[1]).await;
    assert_eq!(list().await, [(first, None)]);
    let end = change(removals[0]).await;
    assert_eq!(list().await, [(first, Some(end))]);
    assert!(!client.mining().await.unwrap().endpoints[ENDPOINT]);
    let again = change(admissions[2]).await;
    let whole = [(first, Some(end)), (again, None)];
    assert_eq!(list().await, whole);
    assert!(client.mining().await.unwrap().endpoints[ENDPOINT]);

    // Without the removal between them the two admissions say nothing, and nothing is sent.
    let removal = {
        let mut ledger = net.ledger();
        let events = &mut ledger.log;
        let of_provider = |(event, _): &(Event, _)| event.name == provider_admission::EVENT_NAME;
        let removal = events.iter().rposition(of_provider).unwrap();
        let removal = events[..removal].iter().rposition(of_provider).unwrap();
        events[removal].0.name = "late".into();
        removal
    };
    let shell = net.money(net.wallet(), SHELL_CURRENCY_ID);
    let unknown = client.mining_providers().await;
    assert!(matches!(unknown, Err(Error::Unavailable(_))), "{unknown:?}");
    let unknown = client.propose(ENDPOINT, false, VOTES).await;
    assert!(matches!(unknown, Err(Error::Unavailable(_))), "{unknown:?}");
    assert_eq!(net.money(net.wallet(), SHELL_CURRENCY_ID), shell);
    net.ledger().log[removal].0.name = provider_admission::EVENT_NAME.into();
    assert_eq!(list().await, whole);
}
