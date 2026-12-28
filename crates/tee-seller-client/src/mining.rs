//! B: NACKL mining and the NACKL votes of the seller wallet. Each call is one send of the wallet, a
//! proposal two, and returns what the contracts answered: their event, or the refusal of the call
//! (P19).

use crate::sdk::{amount, hex32, Error, SellerClient};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tee_market_api::{
    k1, migration::SignedBoostsMigration, Address, BoostsBuyArgs, BoostsVote, BoostsVoteReclaim,
    Decode, Encode, Propose, Shared, ACTION_ADMIT, ACTION_REMOVE, BOOSTS_BUY_FUNDING, CALLBACK_FEE,
    CHOICE_NO, CHOICE_YES, ELIGIBILITY_PAGE, MINING_ROUTE, PROPOSAL_CREATION_FEE, ROOT_FEE,
    ROOT_REPLY, VOTE_FINALIZE_FUNDING,
};
pub use tee_seller::mining::Migration;
use tee_seller::{
    method_id,
    mining::{book_list, epoch_of, level_price, Ballot, Boosts, PendingBallot, Proposal, Root},
    tariff, Event, NativeAccount, SendError, WalletCall,
};
use tokio::sync::{watch, MutexGuard};

/// G6: what a request of Boosts with an answer costs it: its route, the answer and the refusal
/// callback. The wallet attaches it, so a call never spends the storage money of Boosts.
const REQUEST: u128 = MINING_ROUTE + ROOT_REPLY + CALLBACK_FEE;

/// What the seller wallet mines with, and every condition of a reward as its own fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mining {
    /// The Mamaboard level.
    pub level: u8,
    /// The Boosts units that buy levels.
    pub boosts: u128,
    /// The NACKL locked in the wallet's Boosts: it votes.
    pub locked: u128,
    /// The NACKL in votes to take back, by proposal id.
    pub votes: BTreeMap<u64, u128>,
    /// The NACKL in the wallet; it neither mines nor votes.
    pub wallet_nackl: u128,
    /// The NACKL that the Boosts account holds, locked or deposited for a migration.
    pub boosts_nackl: u128,
    /// The NACKL that `claim_reward` gets now.
    pub claimable: u128,
    /// Work counts only while the mining root lists the code of the wallet's Boosts.
    pub code_listed: bool,
    /// Work earns NACKL only while the mining root has reward parameters.
    pub rewards_set: bool,
    /// Work counts only for an endpoint of the mining list: each endpoint of the current
    /// `models`, and whether its work counts in this epoch.
    pub endpoints: BTreeMap<String, bool>,
    /// The phase of a wallet created in the migration mode.
    pub migration: Option<Migration>,
}

/// The result of a level purchase. A failed attempt lowers the level and keeps the price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Levels {
    pub before: u8,
    pub after: u8,
    /// The Boosts units paid and left.
    pub price: u128,
    pub boosts: u128,
}

/// One admission to the mining list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningProvider {
    pub endpoint: String,
    /// The first 1000-block epoch whose work counts, by its first block.
    pub from_epoch: u64,
    /// The first epoch whose work no longer counts; `None` while admitted.
    pub until_epoch: Option<u64>,
}

/// A vote on the mining list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningProposal {
    pub id: u64,
    pub endpoint: String,
    /// Admit the endpoint, or remove it.
    pub admit: bool,
    /// The chain time in seconds at which voting ends and `finalize_vote` can run.
    pub closes_at: u64,
    /// The NACKL of each side.
    pub yes: u128,
    pub no: u128,
    /// The result; `None` before `finalize_vote`.
    pub accepted: Option<bool>,
}

/// The one mining call under observation.
#[derive(Default)]
pub(crate) struct MiningSend {
    nonce: u64,
    /// The node that queued the message, and its hash.
    queued: Option<(String, String)>,
    /// The chain time at which the wallet executed it.
    sent: Option<u64>,
    /// The status of its refusal and the chain time of that.
    refused: Option<(u64, u64)>,
    /// W1: the wallet executed a later nonce first, so this call can no longer run.
    overtaken: bool,
}

impl MiningSend {
    pub(crate) fn observe(&mut self, event: &Event) {
        let nonce = event.data["nonce"].as_u64();
        self.overtaken |= event.name == "tee.wallet.sent" && nonce > Some(self.nonce);
        if nonce != Some(self.nonce) {
            return;
        }
        match event.name.as_str() {
            "tee.wallet.sent" => self.sent = Some(event.block_time),
            REFUSED => {
                let status = event.data["status"].as_u64();
                self.refused = status.map(|status| (status, event.block_time));
            }
            _ => {}
        }
    }
}

/// A call that the wallet executed; its answer is still to come.
struct MiningCall<'a> {
    client: &'a SellerClient,
    changed: watch::Receiver<u64>,
    nonce: u64,
    sent: u64,
    _sends: Sends<'a>,
}

/// The one call of the client at a time.
type Sends<'a> = MutexGuard<'a, ()>;

impl MiningCall<'_> {
    /// The events `name` of `account` since the send. A failed read decides nothing.
    async fn events(&self, account: [u8; 64], name: &str) -> Vec<Event> {
        let chain = &self.client.chain;
        let events = chain.account_events(account, name, self.sent, None);
        events.await.unwrap_or_default()
    }

    /// Those of them that this call caused.
    async fn answers(&self, account: [u8; 64], name: &str) -> Vec<Event> {
        let chain = &self.client.chain;
        let events = chain.account_events(account, name, self.sent, Some(self.nonce));
        events.await.unwrap_or_default()
    }

    /// Waits for the next read of the chain, or gives the refusal of the call.
    async fn next(&mut self) -> Result<(), Error> {
        if let Some((status, _)) = self.client.refusal() {
            return Err(Error::Refused(format!("status {status}")));
        }
        self.client.next_view(&mut self.changed, self.nonce).await
    }
}

fn nackl_of(event: &Event) -> u128 {
    amount(&event.data, "amount").unwrap_or(0)
}

fn text(event: &Event) -> String {
    let bytes = event.data["endpoint"].as_str().map(hex::decode);
    let bytes = bytes.and_then(Result::ok).unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

impl SellerClient {
    /// K1: the market of the chain, the mining root and the wallet's Boosts.
    fn mining_accounts(&self) -> Result<(Shared, [u8; 64], [u8; 64]), Error> {
        let market = self.chain.market();
        let market = market.ok_or(Error::Unavailable("no market packages".into()))?;
        let boosts = k1::boosts(&market, &Address(self.seller.wallet));
        Ok((market, k1::mining_root(&market).0, boosts.0))
    }

    async fn account(&self, account: [u8; 64], name: &str) -> Result<NativeAccount, Error> {
        let read = self.chain.native_account(account).await;
        let read = read.map_err(Error::Unavailable)?;
        read.ok_or_else(|| Error::Unavailable(format!("no {name} account")))
    }

    async fn boosts_account(&self, account: [u8; 64]) -> Result<(NativeAccount, Boosts), Error> {
        let account = self.account(account, "Boosts").await?;
        let state = Boosts::read(&account.data).map_err(|_| unknown("Boosts"))?;
        Ok((account, state))
    }

    async fn boosts(&self, account: [u8; 64]) -> Result<Boosts, Error> {
        Ok(self.boosts_account(account).await?.1)
    }

    async fn mining_events(&self, account: [u8; 64], name: &str) -> Result<Vec<Event>, Error> {
        let events = self.chain.account_events(account, name, 0, None).await;
        events.map_err(Error::Unavailable)
    }

    /// B: the wallet's mining state, and separately each condition of a reward.
    pub async fn mining(&self) -> Result<Mining, Error> {
        let (_, root, boosts_account) = self.mining_accounts()?;
        let seq_no = self
            .chain
            .block_seq_no()
            .await
            .map_err(Error::Unavailable)?;
        let epoch = epoch_of(seq_no);
        let root = self.account(root, "mining root").await?;
        let root = Root::read(&root.data).map_err(|_| unknown("mining root"))?;
        let (account, boosts) = self.boosts_account(boosts_account).await?;
        // The code that recorded the newest work, else the code of the account's Init.
        let recorded = boosts.work.iter().rev().map(|work| work.code);
        let code = match recorded.into_iter().find(|code| *code != [0; 32]) {
            Some(code) => Some(code),
            None => {
                let created = self
                    .mining_events(boosts_account, "avm.account.init")
                    .await?;
                created
                    .first()
                    .and_then(|e| hex32(&e.data["selected_code"]))
            }
        };
        let endpoints = self.sold_endpoints().await;
        let mut votes = BTreeMap::new();
        for ballot in boosts.ballots() {
            *votes.entry(ballot.id).or_insert(0) += ballot.amount;
        }
        Ok(Mining {
            level: boosts.level,
            boosts: boosts.balance,
            locked: boosts.locked,
            votes,
            wallet_nackl: self.account(self.seller.wallet, "wallet").await?.nackl,
            boosts_nackl: account.nackl,
            claimable: boosts.due(epoch).filter_map(|w| root.reward_of(w)).sum(),
            code_listed: code.is_some_and(|code| root.accepts(&code, epoch)),
            rewards_set: root.reward.reward_adjustment > 0,
            endpoints: endpoints
                .into_iter()
                .map(|endpoint| {
                    let counts = root.eligible(&provider_id(&endpoint), epoch);
                    (endpoint, counts)
                })
                .collect(),
            migration: boosts.migration,
        })
    }

    /// B §3: buys the next `levels` Mamaboard levels for at most `max_boosts` Boosts units, the
    /// price of the catalog right before the send. From level 72 on each call is one attempt at
    /// one level. Attaches 0.03 SHELL.
    pub async fn buy_levels(&self, levels: u8, max_boosts: u128) -> Result<Levels, Error> {
        let sends = self.sends.lock().await;
        let (market, _, boosts) = self.mining_accounts()?;
        let state = self.boosts(boosts).await?;
        let catalog = k1::mamaboard_catalog(&market).0;
        let catalog = self.account(catalog, "Mamaboard catalog").await?;
        let price = level_price(&catalog.data, state.level, levels).ok_or(Error::Invalid(
            "the catalog does not sell these levels".into(),
        ))?;
        if price > max_boosts {
            return Err(Error::Invalid(format!("the price is {price} Boosts")));
        }
        let args = BoostsBuyArgs {
            wallet_key: self.wallet_pubkey,
            levels,
            expected_level: state.level,
            expected_generation: state.generation,
        };
        let args = args.to_bytes();
        let mut call = self
            .mining_call(sends, boosts, "boosts.buy", args, BOOSTS_BUY_FUNDING)
            .await?;
        loop {
            for name in [
                "tee.boosts.level",
                "tee.boosts.attempt_failed",
                "tee.boosts.purchase_replayed",
            ] {
                let Some(event) = call.answers(boosts, name).await.pop() else {
                    continue;
                };
                let level = |name: &str| event.data[name].as_u64().unwrap_or(0) as u8;
                return Ok(Levels {
                    before: level("level_before"),
                    after: level("level_after"),
                    price: amount(&event.data, "price").unwrap_or(0),
                    boosts: amount(&event.data, "balance").unwrap_or(0),
                });
            }
            call.next().await?;
        }
    }

    /// B §5: claims the reward of the finished epochs and returns the NACKL that the mining root
    /// minted into the lock. Without one it sends nothing. Attaches 0.010100002 SHELL per epoch.
    pub async fn claim_reward(&self) -> Result<u128, Error> {
        let sends = self.sends.lock().await;
        let (_, root, boosts) = self.mining_accounts()?;
        // Boosts also claims by itself, maybe before this call runs. Such an answer counts too, so
        // everything after this read does.
        let from = self.view().block_ms / 1000;
        let earlier = self.chain.account_events(boosts, REFUSED, from, None).await;
        let earlier = earlier.map_err(Error::Unavailable)?;
        let earlier: BTreeSet<_> = earlier.into_iter().map(|event| event.id).collect();
        let seq_no = self
            .chain
            .block_seq_no()
            .await
            .map_err(Error::Unavailable)?;
        let due: BTreeSet<u64> = {
            let account = self.account(root, "mining root").await?;
            let root = Root::read(&account.data).map_err(|_| unknown("mining root"))?;
            let state = self.boosts(boosts).await?;
            let rewarded = state.due(epoch_of(seq_no));
            let rewarded = rewarded.filter(|work| root.reward_of(work) > Some(0));
            rewarded.map(|work| work.epoch).collect()
        };
        if due.is_empty() {
            return Ok(0);
        }
        let value = REQUEST * due.len() as u128;
        let mut call = self
            .mining_call(sends, boosts, "boosts.get_reward", Vec::new(), value)
            .await?;
        call.sent = from;
        let own = |event: &Event| {
            event.data["boosts"] == hex::encode(boosts)
                && event.data["epoch"]
                    .as_u64()
                    .is_some_and(|e| due.contains(&e))
        };
        loop {
            let mut paid = call.events(root, "tee.mining_root.paid").await;
            let mut unpaid = call.events(root, "tee.mining_root.outdated").await;
            paid.retain(own);
            unpaid.retain(own);
            if paid.len() + unpaid.len() >= due.len() {
                return Ok(paid.iter().map(nackl_of).sum());
            }
            // The root refused the claim of Boosts.
            let refused = call.events(boosts, REFUSED).await;
            if let Some(event) = refused.iter().find(|e| !earlier.contains(&e.id)) {
                return Err(Error::Refused(format!("status {}", event.data["status"])));
            }
            call.next().await?;
        }
    }

    /// B §5: returns the locked NACKL to the wallet and sets the Mamaboard to level 0. Votes
    /// stay. Attaches 0.010200002 SHELL.
    pub async fn withdraw_nackl(&self) -> Result<u128, Error> {
        let sends = self.sends.lock().await;
        let (_, _, boosts) = self.mining_accounts()?;
        let value = 2 * MINING_ROUTE + ROOT_FEE;
        let mut call = self
            .mining_call(sends, boosts, "boosts.withdraw", Vec::new(), value)
            .await?;
        loop {
            let withdrawn = call.answers(boosts, "tee.boosts.withdrawn").await;
            if let Some(event) = withdrawn.first() {
                return Ok(nackl_of(event));
            }
            call.next().await?;
        }
    }

    /// The mining list: every admission so far, oldest first.
    pub async fn mining_providers(&self) -> Result<Vec<MiningProvider>, Error> {
        let (_, root_account, _) = self.mining_accounts()?;
        let account = self.account(root_account, "mining root").await?;
        let root = Root::read(&account.data).map_err(|_| unknown("mining root"))?;
        // The root keeps the SHA-256 of an endpoint; its proposal names it.
        let proposed = self.mining_events(root_account, PROPOSED).await?;
        let names: BTreeMap<_, _> = proposed
            .iter()
            .map(text)
            .map(|endpoint| (provider_id(&endpoint), endpoint))
            .collect();
        let name = |id: &[u8; 32]| names.get(id).cloned().unwrap_or_else(|| hex::encode(id));
        let list = root.windows.iter().map(|window| MiningProvider {
            endpoint: name(&window.endpoint),
            from_epoch: window.admitted_epoch,
            until_epoch: window.removed_epoch(),
        });
        Ok(list.collect())
    }

    /// B §5: pays for the Book of `model` to read the current mining list; a Book that holds it
    /// costs nothing. Attaches 0.02 SHELL, and 0.01 SHELL more per further 64 admissions.
    pub async fn sync_mining_providers(&self, model: &str) -> Result<(), Error> {
        let sends = self.sends.lock().await;
        let (_, root, _) = self.mining_accounts()?;
        let book = self.chain.book_address(model);
        let book = book.ok_or(Error::Unavailable("no Book address".into()))?;
        let root = self.account(root, "mining root").await?;
        let root = Root::read(&root.data).map_err(|_| unknown("mining root"))?;
        let list = root.changes();
        let held = async || {
            let book = self.account(book, "Book").await?;
            let held = book_list(&book.data).map_err(|_| unknown("Book"))?;
            Ok(held.is_some_and(|held| held >= list))
        };
        if held().await? {
            return Ok(());
        }
        let pages = root
            .windows
            .len()
            .div_ceil(ELIGIBILITY_PAGE as usize)
            .max(1);
        // The Book's own fee is part of the call (`tee_seller::tariff`).
        let value = ROOT_REPLY * pages as u128;
        let mut call = self
            .mining_call(sends, book, "book.eligibility_sync", Vec::new(), value)
            .await?;
        // The Book emits no event for it: its state names the list it holds.
        while !held().await.unwrap_or(false) {
            call.next().await?;
        }
        Ok(())
    }

    /// The NACKL vote §3: opens a vote to admit `endpoint` to the mining list, or to remove it,
    /// and votes yes with `nackl` of the lock. Costs 1000 SHELL, which nobody gets back, and
    /// 0.000100002 SHELL of routes. Returns the proposal's id. While such a vote is open it sends
    /// no second one and names the open proposal: `vote` on that one.
    pub async fn propose(&self, endpoint: &str, admit: bool, nackl: u128) -> Result<u64, Error> {
        let sends = self.sends.lock().await;
        let (_, root, boosts) = self.mining_accounts()?;
        let account = self.account(root, "mining root").await?;
        let listed = Root::read(&account.data)
            .map_err(|_| unknown("mining root"))?
            .listed(&provider_id(endpoint));
        // The wallet refuses the first two without an event. The root refuses the last one too,
        // but then the fee stays in Boosts.
        if nackl == 0 || !tee_market_api::canonical_endpoint(endpoint.as_bytes()) || listed == admit
        {
            return Err(Error::Invalid(
                "the NACKL, the endpoint or its listing".into(),
            ));
        }
        let (sends, before) = self.settle(sends, boosts).await?;
        let proposals = self.proposals().await?;
        let known = |id: u64| proposals.iter().any(|p| p.id == id);
        if unanswered(&before.1, 0) || before.1.ballots.iter().any(|b| !known(b.id)) {
            return Err(Error::Unresolved("a proposal has no answer yet".into()));
        }
        let same = |p: &&MiningProposal| p.endpoint == endpoint && p.admit == admit;
        if let Some(open) = proposals.iter().filter(same).find(|p| p.accepted.is_none()) {
            return Err(Error::Invalid(format!(
                "proposal {} on it is open: vote on it or finalize it",
                open.id
            )));
        }
        let args = Propose {
            amount: nackl,
            request_id: 0,
            choice: CHOICE_YES,
            wallet_key: self.wallet_pubkey,
            endpoint: endpoint.into(),
            action: if admit { ACTION_ADMIT } else { ACTION_REMOVE },
        };
        let value = PROPOSAL_CREATION_FEE + MINING_ROUTE + CALLBACK_FEE;
        let call = self
            .mining_call(sends, boosts, "boosts.propose", args.to_bytes(), value)
            .await?;
        self.vote_answer(call, boosts, &before, 0, |state| {
            let mut ids = state.ballots.iter().map(|ballot| ballot.id);
            ids.find(|id| !known(*id))
        })
        .await
    }

    /// W1: the wallet's nonces only grow and its sends reach Boosts in their order. So once Boosts
    /// refused this reclaim of no votes, every earlier send of the wallet either is in the state of
    /// Boosts or can never run, also one of an earlier client. Returns that state. The node that
    /// gives it can be behind the events, so it is one of a later second than the refusal.
    async fn settle<'a>(
        &'a self,
        sends: Sends<'a>,
        boosts: [u8; 64],
    ) -> Result<(Sends<'a>, (NativeAccount, Boosts)), Error> {
        let args = BoostsVoteReclaim {
            id: 0,
            wallet_key: self.wallet_pubkey,
        };
        let mut call = self
            .mining_call(sends, boosts, "boosts.vote_reclaim", args.to_bytes(), 0)
            .await?;
        loop {
            if let Some((_, refused)) = self.refusal() {
                let read = self.boosts_account(boosts).await?;
                if read.0.time_ms / 1000 > refused {
                    return Ok((call._sends, read));
                }
            }
            self.next_view(&mut call.changed, call.nonce).await?;
        }
    }

    /// Every proposal of the mining list, oldest first.
    pub async fn proposals(&self) -> Result<Vec<MiningProposal>, Error> {
        let (_, root, _) = self.mining_accounts()?;
        let decided = self.mining_events(root, DECIDED).await?;
        let mut proposals = Vec::new();
        for event in self.mining_events(root, PROPOSED).await? {
            let (id, account) = proposal_of(&event)?;
            let decided = decided.iter().find(|e| e.data["id"].as_u64() == Some(id));
            let (yes, no) = match decided {
                Some(event) => {
                    let side = |name| amount(&event.data, name).unwrap_or(0);
                    (side("yes"), side("no"))
                }
                None => {
                    let state = self.proposal(account).await?;
                    (state.yes, state.no)
                }
            };
            proposals.push(MiningProposal {
                id,
                endpoint: text(&event),
                admit: event.data["action"].as_u64() == Some(ACTION_ADMIT.into()),
                closes_at: event.data["closes_at"].as_u64().unwrap_or(0),
                yes,
                no,
                accepted: decided.map(|event| event.data["accepted"].as_u64() == Some(1)),
            });
        }
        Ok(proposals)
    }

    /// The NACKL vote §4: votes with `nackl` of the lock, at least 1 NACKL. The proposal keeps it
    /// until `reclaim_votes`. Attaches 0.010100002 SHELL. While an earlier vote on it has no answer
    /// it sends no second one.
    pub async fn vote(&self, id: u64, yes: bool, nackl: u128) -> Result<(), Error> {
        let sends = self.sends.lock().await;
        let (_, _, boosts) = self.mining_accounts()?;
        let proposal = self.proposal_account(id).await?;
        // An earlier vote that is still on its way would answer for this one.
        let (sends, before) = self.settle(sends, boosts).await?;
        if unanswered(&before.1, id) {
            return Err(Error::Unresolved("a vote on it has no answer yet".into()));
        }
        let args = BoostsVote {
            id,
            proposal: Address(proposal),
            choice: if yes { CHOICE_YES } else { CHOICE_NO },
            amount: nackl,
            wallet_key: self.wallet_pubkey,
        };
        let voted = |state: &Boosts| {
            let of = |ballot: &&Ballot| ballot.id == id && ballot.choice == args.choice;
            state.ballots.iter().find(of).map_or(0, |b| b.amount)
        };
        let call = self
            .mining_call(sends, boosts, "boosts.vote", args.to_bytes(), REQUEST)
            .await?;
        self.vote_answer(call, boosts, &before, id, |state| {
            (voted(state) > voted(&before.1)).then_some(())
        })
        .await
    }

    /// The NACKL vote §3: counts the votes after the end; anyone may call it. Returns whether the
    /// proposal was accepted; its change of the list counts from the next epoch. Attaches
    /// 0.030200002 SHELL.
    pub async fn finalize_vote(&self, id: u64) -> Result<bool, Error> {
        let sends = self.sends.lock().await;
        let (_, root, _) = self.mining_accounts()?;
        let accepted = |events: &[Event]| {
            let decided = events.iter().find(|e| e.data["id"].as_u64() == Some(id))?;
            decided.data["accepted"]
                .as_u64()
                .map(|accepted| accepted == 1)
        };
        if let Some(accepted) = accepted(&self.mining_events(root, DECIDED).await?) {
            return Ok(accepted);
        }
        let proposal = self.proposal_account(id).await?;
        let mut call = self
            .mining_call(
                sends,
                proposal,
                "mining_vote.finalize",
                Vec::new(),
                VOTE_FINALIZE_FUNDING,
            )
            .await?;
        loop {
            if let Some(accepted) = accepted(&call.events(root, DECIDED).await) {
                return Ok(accepted);
            }
            call.next().await?;
        }
    }

    /// The NACKL vote §4: takes the votes of a finalized proposal back into the lock and returns
    /// their NACKL. Attaches 0.010100002 SHELL per side voted.
    pub async fn reclaim_votes(&self, id: u64) -> Result<u128, Error> {
        let sends = self.sends.lock().await;
        let (_, _, boosts) = self.mining_accounts()?;
        let before = self.boosts_account(boosts).await?;
        let of = |ballot: &&Ballot| ballot.id == id;
        let sides = before.1.ballots().filter(of).count();
        if sides == 0 {
            return Err(Error::Invalid("no votes of this proposal".into()));
        }
        let proposal = self.proposal_account(id).await?;
        if !self.proposal(proposal).await?.result_sent {
            return Err(Error::Unavailable("the vote is not finalized".into()));
        }
        let args = BoostsVoteReclaim {
            id,
            wallet_key: self.wallet_pubkey,
        };
        let value = REQUEST * sides as u128;
        let call = self
            .mining_call(sends, boosts, "boosts.vote_reclaim", args.to_bytes(), value)
            .await?;
        self.vote_answer(call, boosts, &before, id, |state| {
            let mut returning = state.pending.iter().filter(|p| p.reclaim);
            let left = state.ballots.iter().any(|ballot| ballot.id == id)
                || returning.any(|p| p.ballot.id == id);
            (!left).then(|| before.1.ballots().filter(of).map(|b| b.amount).sum())
        })
        .await
    }

    /// The Boosts migration: reads the service key that the network published into the wallet's
    /// Boosts, which was created before it. Attaches no SHELL.
    pub async fn check_migration_key(&self) -> Result<(), Error> {
        let sends = self.sends.lock().await;
        let (_, root, boosts) = self.mining_accounts()?;
        let waits = |state: &Boosts| state.migration == Some(Migration::AwaitingKey);
        if !waits(&self.boosts(boosts).await?) {
            return Err(Error::Invalid("no migration that awaits its key".into()));
        }
        // Without a key Boosts answers nothing.
        let keys = self.mining_events(root, "tee.mining_root.boost_public_key");
        if keys.await?.is_empty() {
            return Err(Error::Unavailable(
                "the network has no migration key".into(),
            ));
        }
        let mut call = self
            .mining_call(sends, boosts, "boosts.migration_check_key", Vec::new(), 0)
            .await?;
        while self.boosts(boosts).await.as_ref().map_or(true, waits) {
            call.next().await?;
        }
        Ok(())
    }

    /// The Boosts migration: submits the record that the migration service signed. Returns whether
    /// the import is active; if not, Boosts still misses NACKL. Attaches no SHELL.
    pub async fn submit_migration_record(&self, record: &[u8]) -> Result<bool, Error> {
        if SignedBoostsMigration::from_bytes(record).is_err() {
            return Err(Error::Invalid("the migration record".into()));
        }
        self.migrate("boosts.migration_set", record.to_vec(), 0)
            .await
    }

    /// The Boosts migration: deposits `nackl` of the wallet, in one part or more, before or after
    /// the record. Returns whether the import is active. Attaches no SHELL.
    pub async fn fund_migration(&self, nackl: u128) -> Result<bool, Error> {
        self.migrate("boosts.migration_fund", Vec::new(), nackl)
            .await
    }

    /// The Boosts migration: gives it up for good. `withdraw_nackl` then returns the deposited
    /// NACKL. Attaches no SHELL.
    pub async fn cancel_migration(&self) -> Result<(), Error> {
        self.migrate("boosts.migration_cancel", Vec::new(), 0)
            .await
            .map(|_| ())
    }

    async fn migrate(&self, method: &str, args: Vec<u8>, nackl: u128) -> Result<bool, Error> {
        let sends = self.sends.lock().await;
        let (_, _, boosts) = self.mining_accounts()?;
        let mut call = self.mining_call(sends, boosts, method, args, nackl).await?;
        loop {
            for (name, active) in [
                ("tee.boosts.migration_activated", true),
                ("tee.boosts.migration_pending", false),
                ("tee.boosts.migration_cancelled", false),
            ] {
                if !call.answers(boosts, name).await.is_empty() {
                    return Ok(active);
                }
            }
            call.next().await?;
        }
    }

    /// The answer to a proposal (id 0), vote or reclaim, as Boosts records it. The refusal of a
    /// proposal contract or of the root reaches only Boosts, which emits no event for it. An earlier
    /// call that was cut off can get its own answer meanwhile.
    async fn vote_answer<T>(
        &self,
        mut call: MiningCall<'_>,
        boosts: [u8; 64],
        before: &(NativeAccount, Boosts),
        id: u64,
        accepted: impl Fn(&Boosts) -> Option<T>,
    ) -> Result<T, Error> {
        let (mut pending, mut seen) = (false, before.0.time_ms);
        loop {
            // A state older than one already read comes from a node that is behind.
            let read = self.boosts_account(boosts).await;
            if let Some((account, state)) = read.ok().filter(|(a, _)| a.time_ms >= seen) {
                seen = account.time_ms;
                if let Some(answer) = accepted(&state) {
                    return Ok(answer);
                }
                let old = |handler| before.1.pending.iter().any(|p| p.handler == handler);
                let own = |p: &&PendingBallot| p.ballot.id == id && !old(p.handler);
                let new: Vec<_> = state.pending.iter().filter(own).collect();
                // The next change of Boosts drops the record of a refusal. The fee of a refused
                // proposal stays there, and nothing else brings as much SHELL.
                let fee = id == 0 && account.shell > before.0.shell + PROPOSAL_CREATION_FEE / 2;
                if (pending && new.is_empty()) || new.iter().any(|p| p.refused) || fee {
                    return Err(Error::Refused("the proposal refused it".into()));
                }
                pending = !new.is_empty();
            }
            call.next().await?;
        }
    }

    async fn proposal(&self, account: [u8; 64]) -> Result<Proposal, Error> {
        let account = self.account(account, "proposal").await?;
        Proposal::read(&account.data).map_err(|_| unknown("proposal"))
    }

    async fn proposal_account(&self, id: u64) -> Result<[u8; 64], Error> {
        let (_, root, _) = self.mining_accounts()?;
        for event in self.mining_events(root, PROPOSED).await? {
            let (proposed, account) = proposal_of(&event)?;
            if proposed == id {
                return Ok(account);
            }
        }
        Err(Error::Invalid("no such proposal".into()))
    }

    /// W1, P19: sends one call and waits until the wallet executed it. A call that the wallet
    /// refuses, or that is lost, leaves no event: only a later send of the wallet ends that wait.
    async fn mining_call<'a>(
        &'a self,
        sends: Sends<'a>,
        to: [u8; 64],
        method: &str,
        args: Vec<u8>,
        value: u128,
    ) -> Result<MiningCall<'a>, Error> {
        // V4: a wallet that cannot pay the money, the route and the callback consumes the message and
        // sends nothing, so no event would answer it.
        let wallet = self.account(self.seller.wallet, "wallet").await?;
        let (shell, nackl) = match method {
            "boosts.migration_fund" => (0, value),
            _ => (value + tariff(method_id(method)), 0),
        };
        let shell = shell + MINING_ROUTE + CALLBACK_FEE;
        if wallet.shell < shell || wallet.nackl < nackl {
            return Err(Error::Unavailable(format!(
                "the wallet holds {} SHELL and {} NACKL base units and the call takes {shell} and \
                 {nackl}",
                wallet.shell, wallet.nackl
            )));
        }
        let call = WalletCall {
            to,
            method: method.into(),
            body: json!({"bytes":hex::encode(args)}),
            value,
        };
        let mut changed = self.changed.clone();
        self.queue_refusal().await;
        let (nonce, submitted) = loop {
            let sending = self.wallet_nonce.sending.lock().await;
            let (nonce, block) = {
                let mut view = self.view();
                // P19: a cancelled call that the wallet may still execute precedes the next one.
                if let Some(prior) = view.mining.as_ref().filter(|prior| prior.sent.is_none()) {
                    return Err(unresolved(prior.nonce));
                }
                if self.task.is_finished() {
                    return Err(Error::Unavailable("the event reader stopped".into()));
                }
                let nonce = self.wallet_nonce.next(view.block_ms);
                let nonce = nonce.ok_or(Error::Unavailable("no next wallet nonce".into()))?;
                view.mining = Some(MiningSend {
                    nonce,
                    ..MiningSend::default()
                });
                (nonce, view.block_ms)
            };
            let submitted = self
                .chain
                .wallet_send(&self.seller.wallet_key, nonce, call.clone())
                .await;
            drop(sending);
            let Err(SendError::Refused(reason)) = &submitted else {
                break (nonce, submitted);
            };
            self.view().mining = None;
            self.wait_after_refusal(&mut changed, block, nonce, reason)
                .await?;
        };
        // A chain that says that it ran the call is right, also when a later nonce came first.
        let ran = submitted.is_ok();
        if let Err(SendError::Unknown {
            message_hash: Some(hash),
            node: Some(node),
        }) = submitted
        {
            if let Some(send) = &mut self.view().mining {
                send.queued = Some((node, hash));
            }
        }

        loop {
            if !ran {
                if let Some(text) = self.queue_refusal().await {
                    return Err(Error::Refused(text));
                }
            }
            let sent = self.view().mining.as_ref().and_then(|send| send.sent);
            if let Some(sent) = sent {
                return Ok(MiningCall {
                    client: self,
                    changed,
                    nonce,
                    sent,
                    _sends: sends,
                });
            }
            self.next_view(&mut changed, nonce).await?;
        }
    }

    /// P19: why the last call never ran: the wallet executed a later nonce before it, or the node
    /// that queued it says that it left the queue unexecuted.
    async fn queue_refusal(&self) -> Option<String> {
        let (node, hash) = {
            let mut view = self.view();
            let send = view.mining.as_ref().filter(|send| send.sent.is_none())?;
            if send.overtaken {
                view.mining = None;
                return Some("the wallet ran a later send first".into());
            }
            send.queued.clone()?
        };
        let text = self.chain.message_status(&node, &hash).await?;
        self.view().mining = None;
        Some(text)
    }

    /// The status and the chain time of the refusal of the last call.
    fn refusal(&self) -> Option<(u64, u64)> {
        self.view().mining.as_ref().and_then(|send| send.refused)
    }

    async fn next_view(&self, changed: &mut watch::Receiver<u64>, nonce: u64) -> Result<(), Error> {
        if self.task.is_finished() || changed.changed().await.is_err() {
            return Err(unresolved(nonce));
        }
        Ok(())
    }
}

const REFUSED: &str = "tee.call.failed";
const PROPOSED: &str = "tee.mining_root.proposal";
const DECIDED: &str = "tee.mining_root.decided";

fn unresolved(nonce: u64) -> Error {
    Error::Unresolved(format!("wallet nonce {nonce} has no observed outcome"))
}

fn unknown(name: &str) -> Error {
    Error::Unavailable(format!("the {name} state has another form"))
}

/// Whether a vote or a proposal (id 0) that Boosts sent has no answer yet.
fn unanswered(boosts: &Boosts, id: u64) -> bool {
    let mut pending = boosts.pending.iter();
    pending.any(|p| p.ballot.id == id && !p.refused)
}

/// G10: the provider id of an endpoint.
fn provider_id(endpoint: &str) -> [u8; 32] {
    Sha256::digest(endpoint.as_bytes()).into()
}

/// The id and the account of a `tee.mining_root.proposal`.
fn proposal_of(event: &Event) -> Result<(u64, [u8; 64]), Error> {
    let account = event.data["proposal"].as_str().map(hex::decode);
    let account = account
        .and_then(Result::ok)
        .and_then(|account| account.try_into().ok());
    let id = event.data["id"].as_u64();
    id.zip(account).ok_or(unknown("proposal event"))
}
