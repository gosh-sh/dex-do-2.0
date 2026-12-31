//! The real Root, wallet, Boosts and proposal code over one ledger of native NACKL. Every expected
//! amount is a fold of native facts: the mints the Root returned, the value each committed message
//! carries and where that value landed.
use super::super::migration::Phase;
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use mining_root::MiningRoot;
use mining_vote::MiningVote;
use std::collections::BTreeMap;
use tee_market_api::migration::{BoostsMigrationData, SignedBoostsMigration, TvmAccount};
use tee_market_api::{
    Amount, InitialBallot, MiningVoteDecision, MiningVoteInit, Propose, SendArgs, VotePopulation,
    ACTION_ADMIT, PROPOSAL_CREATION_FEE, VOTE_PERIOD_S,
};

// The dev dependency MiningVote uses its default provider-aware receiver in
// both Boosts test feature modes. Quote that actual receiver's finalization.
use tee_market_api::provider_funding::FINALIZE_FUNDING;
#[cfg(feature = "provider-eligibility-prototype")]
use tee_market_api::provider_funding::PROPOSE_ATTACHMENT;
#[cfg(not(feature = "provider-eligibility-prototype"))]
use tee_market_api::BOOSTS_PROPOSE_ATTACHMENT as PROPOSE_ATTACHMENT;

const N: u128 = tee_market_api::MIN_BALLOT;
const OTHER: [u8; 32] = [8; 32];
const ENDPOINT: &[u8] = b"https://provider.example/v1";
/// SHELL every account holds: enough for any operation, and never a part of the ledger.
const SHELL: u128 = 10 * PROPOSAL_CREATION_FEE;

#[derive(Clone, Copy, PartialEq)]
enum Code {
    Root,
    Wallet,
    Boosts,
    Proposal,
}

#[derive(Clone)]
struct Account {
    code: Code,
    state: Vec<u8>,
    nackl: u128,
}

/// A committed message: its value has left the sender and has not reached the receiver.
#[derive(Clone)]
struct Flight {
    from: Address,
    to: Address,
    method: u64,
    body: Vec<u8>,
    value: Vec<(u32, u128)>,
    lt: u64,
    handler: Option<u64>,
    callback: Option<CallbackHeader>,
    reads: Vec<InternalEventReadRequest>,
    /// What this message must add to the Root's population once the Root accepts it.
    recognized: i128,
}

#[derive(Clone)]
struct Chain {
    accounts: BTreeMap<Address, Account>,
    flights: Vec<Flight>,
    rings: Vec<(Address, EventIntent)>,
    lt: u64,
    time: u32,
    block: u32,
    opening: u128,
    minted: u128,
    /// Minted rewards whose landing was refused: counted by the Root and owned by nobody.
    forfeited: u128,
    /// The expected population of the Root.
    population: u128,
    /// The expected recognized units of each Boosts, in whichever place they are.
    owned: BTreeMap<Address, u128>,
    /// Native deposits that no record has activated.
    deposits: BTreeMap<Address, u128>,
}

fn nackl(value: &[(u32, u128)]) -> u128 {
    value
        .iter()
        .filter(|(currency, _)| *currency == NACKL_CURRENCY_ID)
        .map(|(_, amount)| amount)
        .sum()
}

fn wallet_of(key: &[u8; 32]) -> Address {
    k1::wallet(&shared(), &owner_wallet_identity(key, true))
}

fn boosts_of(key: &[u8; 32]) -> Address {
    k1::boosts(&shared(), &wallet_of(key))
}

fn execute(
    code: Code,
    state: &[u8],
    call: Call,
    rings: &[(Address, EventIntent)],
    handler: Option<u64>,
) -> (MessageOutput, u128) {
    fn run<C: Contract>(
        state: &[u8],
        call: Call,
        rings: &[(Address, EventIntent)],
        handler: Option<u64>,
    ) -> MessageOutput {
        match handler {
            _ if state.is_empty() => testing::init::<C>(call),
            Some(handler) => testing::call_with_callback_request::<C>(state, call, handler),
            None if rings.is_empty() => testing::call::<C>(state, call),
            None => testing::call_with_events::<C>(state, call, rings),
        }
    }
    let out = match code {
        Code::Root if call.method == method::ROOT_TAP_REWARD => {
            let raw = testing::raw_input(state, &call);
            let (out, mints) = <MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
                decode_message_input(&raw).unwrap(),
            );
            let minted: Vec<_> = mints.iter().map(|c| (c.currency_id, c.amount)).collect();
            return (out, nackl(&minted));
        }
        Code::Root => run::<MiningRoot>(state, call, rings, handler),
        Code::Wallet => run::<wallet::Wallet>(state, call, rings, handler),
        Code::Boosts => run::<Boosts>(state, call, rings, handler),
        Code::Proposal => run::<MiningVote>(state, call, rings, handler),
    };
    (out, 0)
}

impl Chain {
    /// The configured Root with a published service key, one listed provider, one accepted Boosts
    /// code and a nonzero emission. Its recognized total starts at zero.
    fn new() -> Self {
        let multisig = Caller::Internal(avm(k1::multisig(&shared())));
        let deployed = testing::init::<MiningRoot>(Call::new(
            avm(root()),
            multisig,
            0,
            envelope(
                shared().ids.packages.mining_root,
                shared().gosh,
                k1::MINING_ROOT_SALT,
                &k1::shared_init(&shared()),
            ),
            NOW,
        ));
        let mut rings = deployed.event_intents.clone();
        for (method, body) in [
            (
                method::ROOT_SET_PARAMS,
                tee_market_api::RewardConfig::genesis(NOW).to_body(),
            ),
            (
                method::ROOT_SET_BOOST_PUBLIC_KEY,
                service().verifying_key().to_bytes().to_body(),
            ),
        ] {
            let out = testing::call::<MiningRoot>(
                &testing::state(&deployed),
                Call::new(avm(root()), multisig, method, body, NOW),
            );
            assert_eq!(out.status_code, 0, "{out:?}");
            rings.extend(out.event_intents);
        }
        let mut configured = fresh_root();
        configured.reward.reward_adjustment = 10_000_000;
        configured.reward.calc_reward_num = 1;
        assert_eq!(configured.total_locked, 0);
        Chain {
            accounts: BTreeMap::from([(
                root(),
                Account {
                    code: Code::Root,
                    state: configured.to_bytes(),
                    nackl: 0,
                },
            )]),
            flights: vec![],
            rings: rings.into_iter().map(|event| (root(), event)).collect(),
            lt: 100,
            time: NOW,
            block: 1,
            opening: 0,
            minted: 0,
            forfeited: 0,
            population: 0,
            owned: BTreeMap::new(),
            deposits: BTreeMap::new(),
        }
    }

    fn boosts(&self, key: &[u8; 32]) -> BoostsState {
        state(&self.accounts[&boosts_of(key)].state)
    }

    fn native(&self, who: Address) -> u128 {
        self.accounts[&who].nackl
    }

    /// Commits one accepted execution of `who`: its state, its rings and its messages.
    fn commit(&mut self, who: Address, out: &MessageOutput) {
        let account = self.accounts.get_mut(&who).unwrap();
        account.state = if account.state.is_empty() {
            testing::state(out)
        } else {
            testing::applied(&account.state, out)
        };
        for event in &out.event_intents {
            if event.kind == EventKind::Internal {
                self.rings.push((who, event.clone()));
            }
        }
        for (index, sent) in out.outbound_intents.iter().enumerate() {
            let value: Vec<_> = sent
                .extra
                .iter()
                .map(|c| (c.currency_id, c.amount))
                .collect();
            account.nackl = account
                .nackl
                .checked_sub(nackl(&value))
                .expect("the native balance covers every attached value");
            self.lt += 1;
            self.flights.push(Flight {
                from: who,
                to: addr(sent.destination),
                method: sent.method_id,
                body: sent.body.clone(),
                value,
                lt: self.lt,
                handler: out
                    .callback_intents
                    .iter()
                    .find(|c| c.outbound_index as usize == index)
                    .map(|c| c.handler_method_id),
                callback: None,
                reads: out
                    .outbound_event_reads
                    .iter()
                    .find(|r| r.outbound_index as usize == index)
                    .map_or(vec![], |r| r.reads.clone()),
                recognized: 0,
            });
        }
    }

    /// The native end of a message: its requested callback, and its value back when it was refused.
    fn settle_native(&mut self, f: &Flight, status_code: u32, body: Vec<u8>) {
        let value = if status_code == 0 {
            vec![]
        } else {
            f.value.clone()
        };
        if let Some(handler) = f.handler {
            self.lt += 1;
            self.flights.push(Flight {
                from: f.to,
                to: f.from,
                method: handler,
                body,
                value,
                lt: self.lt,
                handler: None,
                callback: Some(CallbackHeader {
                    cause_msg_hash: [9; 32],
                    cause_address: avm(f.from),
                    status_code,
                }),
                reads: vec![],
                recognized: 0,
            });
        } else {
            self.accounts.get_mut(&f.from).unwrap().nackl += nackl(&value);
            if status_code != 0 && f.method == method::BOOSTS_NACKL {
                self.forfeited += nackl(&value);
            }
        }
    }

    fn index(&self, from: Address, method: u64) -> usize {
        self.flights
            .iter()
            .position(|f| f.from == from && f.method == method)
            .expect("a message in flight")
    }

    /// A definitive native refusal before the receiver's code ran.
    fn refuse(&mut self, from: Address, method: u64) {
        let f = self.flights.remove(self.index(from, method));
        self.settle_native(&f, 58, vec![]);
        self.check();
    }

    fn deliver(&mut self, from: Address, method: u64) -> MessageOutput {
        self.run(self.index(from, method))
    }

    fn settle(&mut self) {
        while !self.flights.is_empty() {
            let out = self.run(0);
            assert_eq!(out.status_code, 0, "{out:?}");
        }
    }

    /// Runs one message in flight through the receiver's real code, then checks the whole ledger.
    fn run(&mut self, index: usize) -> MessageOutput {
        let f = self.flights.remove(index);
        let opened = Account {
            code: if f.from == root() {
                Code::Proposal
            } else {
                Code::Boosts
            },
            state: vec![],
            nackl: 0,
        };
        let account = self.accounts.get(&f.to).cloned().unwrap_or(opened);
        let mut call = Call::new(
            avm(f.to),
            Caller::Internal(avm(f.from)),
            f.method,
            f.body.clone(),
            self.time,
        );
        call.created_lt = f.lt;
        call.seq_no = self.block;
        call.callback = f.callback;
        call.value = f.value.clone();
        call.balance = balance(account.nackl + nackl(&f.value));
        let rings: Vec<_> = f
            .reads
            .iter()
            .filter_map(|read| {
                self.rings.iter().rev().find(|(source, event)| {
                    avm(*source) == read.source && event.event_class == read.event_class
                })
            })
            .cloned()
            .collect();
        let (out, minted) = execute(account.code, &account.state, call, &rings, f.handler);
        if out.status_code != 0 {
            assert!(f.callback.is_none(), "a callback is accepted: {out:?}");
            self.settle_native(&f, out.status_code, vec![]);
            self.check();
            return out;
        }
        let code = account.code;
        let was_active =
            code == Code::Boosts && !account.state.is_empty() && active(&account.state);
        self.accounts.insert(f.to, account);
        self.accounts.get_mut(&f.to).unwrap().nackl += nackl(&f.value) + minted;
        self.minted += minted;
        self.population += minted;
        let first_new = self.flights.len();
        self.commit(f.to, &out);
        if code == Code::Root {
            self.population = self.population.checked_add_signed(f.recognized).unwrap();
        }
        if code == Code::Boosts {
            self.count_boosts(&f, was_active, first_new);
        }
        self.settle_native(&f, 0, out.callback_result_body.clone());
        self.check();
        out
    }

    /// Folds what one execution of a Boosts did natively: a credited reward, a deposit, the
    /// activation that recognizes the whole native balance, and a payout to the wallet.
    fn count_boosts(&mut self, f: &Flight, was_active: bool, first_new: usize) {
        let owned = self.owned.entry(f.to).or_default();
        let deposit = self.deposits.entry(f.to).or_default();
        match f.method {
            method::BOOSTS_NACKL => *owned += nackl(&f.value),
            method::BOOSTS_MIGRATION_FUND => *deposit += nackl(&f.value),
            _ => {}
        }
        let sent = &mut self.flights[first_new..];
        let paid: u128 = sent
            .iter()
            .filter(|m| m.method == method::RECEIVE)
            .map(|m| nackl(&m.value))
            .sum();
        let mut change = 0;
        if active(&self.accounts[&f.to].state) && !was_active {
            change = core::mem::take(deposit) as i128;
        } else if paid > 0 {
            change = -((paid - core::mem::take(deposit)) as i128);
        }
        *owned = owned.checked_add_signed(change).unwrap();
        if change != 0 {
            let [update] = sent
                .iter_mut()
                .filter(|m| m.method == method::ROOT_LEVEL_TRANSITION)
                .collect::<Vec<_>>()
                .try_into()
                .ok()
                .expect("one Root update tells a recognized change");
            let update: &mut Flight = update;
            update.recognized = change;
        }
    }

    fn check(&self) {
        let root_state = mining_root::State::from_bytes(&self.accounts[&root()].state).unwrap();
        assert_eq!(root_state.total_locked, self.population, "the population");
        let moving = |rest: bool| -> u128 {
            self.flights
                .iter()
                .filter(|f| {
                    rest || ![
                        method::BOOSTS_NACKL,
                        method::BOOSTS_MIGRATION_FUND,
                        method::RECEIVE,
                    ]
                    .contains(&f.method)
                })
                .map(|f| nackl(&f.value))
                .sum()
        };
        let held = |code: &[Code]| -> u128 {
            self.accounts
                .values()
                .filter(|a| code.contains(&a.code))
                .map(|a| a.nackl)
                .sum()
        };
        let everywhere = held(&[Code::Root, Code::Wallet, Code::Boosts, Code::Proposal]);
        assert_eq!(
            everywhere + moving(true),
            self.opening + self.minted,
            "no unit appears or disappears"
        );
        let mut committed = 0;
        for (who, account) in &self.accounts {
            if account.code != Code::Boosts {
                continue;
            }
            let s = state(&account.state);
            let votes: u128 = s.votes.iter().map(|v| v.locked + v.free).sum();
            let pending: u128 = s
                .pending_votes
                .iter()
                .map(|p| p.record.locked + p.record.free)
                .sum();
            let deposit = self.deposits.get(who).copied().unwrap_or(0);
            assert_eq!(
                account.nackl,
                s.locked + deposit,
                "available units are here"
            );
            assert_eq!(
                s.locked + pending + votes,
                self.owned.get(who).copied().unwrap_or(0),
                "each recognized unit is in exactly one place"
            );
            committed += pending + votes;
        }
        assert_eq!(
            held(&[Code::Root, Code::Proposal]) + moving(false),
            committed + self.forfeited,
            "committed units are with a proposal or on the way"
        );
    }

    /// A real wallet with the owner's own NACKL, whose Init deploys its Boosts.
    fn owner(&mut self, key: &[u8; 32], selector: u64, nackl: u128) {
        let wallet = wallet_of(key);
        assert_eq!(selector, method::INIT_WITH_MIGRATION);
        let owner = owner_wallet_fixture(&shared(), key, true, self.time);
        assert_eq!(owner.wallet, wallet);
        self.opening += nackl;
        self.accounts.insert(
            wallet,
            Account {
                code: Code::Wallet,
                state: vec![],
                nackl,
            },
        );
        self.commit(wallet, &owner.init);
        self.commit(wallet, &owner.set);
        self.settle();
    }

    /// The owner's signed send through the real wallet. Returns the LT of the message it sent.
    fn send(
        &mut self,
        key: &[u8; 32],
        to: Address,
        method: u64,
        value: &[(u32, u128)],
        body: Vec<u8>,
    ) -> u64 {
        let wallet = wallet_of(key);
        let value: Vec<_> = value
            .iter()
            .map(|&(currency_id, amount)| Amount {
                currency_id,
                amount,
            })
            .collect();
        let mut call = Call::new(
            avm(wallet),
            Caller::External(owner_wallet_signer(key)),
            method::WALLET_SEND,
            SendArgs {
                to,
                method,
                value,
                fuel: 0,
                body,
            }
            .to_body(),
            self.time,
        );
        self.lt += 1;
        call.nonce = u64::from(self.time) * 1000 + self.lt;
        call.balance = balance(self.native(wallet));
        let out = testing::call::<wallet::Wallet>(&self.accounts[&wallet].state, call);
        assert_eq!(out.status_code, 0, "{out:?}");
        self.commit(wallet, &out);
        self.check();
        self.flights.last().unwrap().lt
    }

    fn command(&mut self, key: &[u8; 32], method: u64) {
        self.send(key, boosts_of(key), method, &[], common::abi_bytes(&[]));
    }

    /// The deposit, the key check and the signed record. The Root's update stays in flight.
    fn migrate(&mut self, key: &[u8; 32], level: u8, required: u128, deposit: u128) {
        self.command(key, method::BOOSTS_MIGRATION_CHECK_KEY);
        self.settle();
        self.send(
            key,
            boosts_of(key),
            method::BOOSTS_MIGRATION_FUND,
            &[(NACKL_CURRENCY_ID, deposit)],
            common::abi_bytes(&[]),
        );
        self.settle();
        let account = |id| TvmAccount {
            workchain: 0,
            account_id: [id; 32],
        };
        let mut record = SignedBoostsMigration {
            wallet_key: owner_wallet_identity(key, true),
            wallet_package_id: shared().ids.packages.wallet,
            wallet_init_hash: tee_market_api::blake3::hash(&k1::shared_init(&shared())),
            data: BoostsMigrationData {
                source_network: [1; 32],
                multifactor: account(2),
                popit_game: account(3),
                tvm_boost: account(4),
                source_state: [5; 32],
                database_revision: [6; 32],
                bridge_reference: [0; 32],
                level,
                boost_count: 81,
                required_nackl: required,
            },
            signature: [0; 64],
        };
        let bytes = record.signing_bytes(root(), wallet_of(key), boosts_of(key));
        record.signature = service().sign(&bytes).to_bytes();
        self.post(
            wallet_of(key),
            boosts_of(key),
            method::BOOSTS_MIGRATION_SET,
            [record.to_body(), 1u64.to_le_bytes().to_vec()].concat(),
            vec![],
        );
        self.deliver(wallet_of(key), method::BOOSTS_MIGRATION_SET);
    }

    /// An owner whose activated Boosts holds `nackl` recognized units.
    fn holder(&mut self, key: &[u8; 32], level: u8, nackl: u128) {
        self.owner(key, method::INIT_WITH_MIGRATION, nackl);
        self.migrate(key, level, nackl, nackl);
        self.settle();
        assert_eq!(self.boosts(key).locked, nackl);
    }

    fn post(
        &mut self,
        from: Address,
        to: Address,
        method: u64,
        body: Vec<u8>,
        reads: Vec<InternalEventReadRequest>,
    ) {
        self.lt += 1;
        self.flights.push(Flight {
            from,
            to,
            method,
            body,
            value: vec![],
            lt: self.lt,
            handler: None,
            callback: None,
            reads,
            recognized: 0,
        });
    }

    /// The paid work that the wallet forwards from an authenticated stream (M W7).
    fn work(&mut self, key: &[u8; 32], amount: u128) {
        let mut paid = BoostsPaidArgs::from_body(&delivery_body(1, amount)).unwrap();
        paid.wallet_key = owner_wallet_identity(key, true);
        let reads = vec![InternalEventReadRequest {
            source: avm(root()),
            event_class: tee_market_api::ROOT_REWARD_READY_CLASS,
        }];
        #[cfg(feature = "provider-eligibility-prototype")]
        let (reads, body) = {
            use tee_market_api::{
                provider_admission::{
                    Admission, EVENT_CLASS, EVENT_NAME, FIELD_NAME, PROVIDER_ELIGIBILITY_PACKAGE,
                },
                provider_minutes::{MinuteBuckets, MinuteTotals, PaidMinutes},
            };
            let configured = mining_root::State::from_bytes(&self.accounts[&root()].state).unwrap();
            let history = configured
                .votes
                .listed
                .iter()
                .filter(|w| w.endpoint == paid.provider_id)
                .collect::<Vec<_>>();
            // This custody case uses only its original initial provider, whose
            // actual transition is at zero (the generic fixture's event time).
            assert_eq!(history.len(), 1);
            assert_eq!(history[0].admitted_at, 0);
            assert!(history[0].removed.is_none());
            let proof = Admission {
                provider: paid.provider_id,
                revision: 1,
                admitted: true,
            };
            let authority =
                k1::provider_eligibility(&root(), &PROVIDER_ELIGIBILITY_PACKAGE, &paid.provider_id);
            self.rings.push((
                authority,
                EventIntent {
                    input_index: 0,
                    kind: EventKind::Internal,
                    event_class: EVENT_CLASS,
                    event_name: EVENT_NAME.into(),
                    topics: vec![authority.0.to_vec()],
                    fields_binary: common::event_fields(&[(
                        FIELD_NAME,
                        EventValue::Data(proof.to_bytes()),
                    )]),
                },
            ));
            let mut reads = reads;
            reads.push(InternalEventReadRequest {
                source: avm(authority),
                event_class: EVENT_CLASS,
            });
            reads.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
            let mut minutes = MinuteBuckets::default();
            let start = u64::from(paid.totals.epoch) * tee_market_api::MINING_EPOCH_S;
            assert!(u64::from(self.time) > start);
            minutes
                .record(
                    paid.totals.epoch,
                    start,
                    MinuteTotals::from_epoch(&paid.totals),
                )
                .unwrap();
            let body = PaidMinutes::new(paid, self.time, minutes)
                .unwrap()
                .to_body();
            (reads, body)
        };
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        let body = paid.to_body();
        self.post(
            wallet_of(key),
            boosts_of(key),
            method::BOOSTS_PAID,
            body,
            reads,
        );
        self.settle();
    }

    /// The owner's creation of proposal `id`. Returns the proposal and the owner's message LT.
    fn propose(&mut self, key: &[u8; 32], choice: u8, amount: u128) -> (Address, u64) {
        let lt = self.send(
            key,
            boosts_of(key),
            method::BOOSTS_PROPOSE,
            &[(SHELL_CURRENCY_ID, PROPOSE_ATTACHMENT)],
            Propose {
                endpoint: ENDPOINT.to_vec(),
                action: ACTION_ADMIT,
                choice,
                wallet_key: [0xee; 32],
                amount,
                request_id: 0xeeee,
            }
            .to_body(),
        );
        self.deliver(wallet_of(key), method::BOOSTS_PROPOSE);
        self.deliver(boosts_of(key), method::ROOT_PROPOSE);
        let deploy = self.flights.iter().find(|f| f.from == root()).unwrap();
        let proposal = deploy.to;
        (proposal, lt)
    }

    fn vote(&mut self, key: &[u8; 32], proposal: Address, choice: u8, amount: u128) {
        self.send(
            key,
            boosts_of(key),
            method::BOOSTS_VOTE,
            &[],
            tee_market_api::BoostsVote {
                id: 1,
                proposal,
                choice,
                amount,
                wallet_key: [0xee; 32],
            }
            .to_body(),
        );
    }

    /// The owner's reclaim up to its Boosts' own requests, which stay in flight.
    fn reclaim(&mut self, key: &[u8; 32]) -> u32 {
        self.send(
            key,
            boosts_of(key),
            method::BOOSTS_VOTE_RECLAIM,
            &[],
            tee_market_api::BoostsVoteReclaim {
                id: 1,
                wallet_key: [0xee; 32],
            }
            .to_body(),
        );
        self.deliver(wallet_of(key), method::BOOSTS_VOTE_RECLAIM)
            .status_code
    }

    /// Asks the proposal to close; its population request stays in flight.
    fn close(&mut self, key: &[u8; 32], proposal: Address) {
        self.send(
            key,
            proposal,
            method::MINING_VOTE_FINALIZE,
            &[(SHELL_CURRENCY_ID, FINALIZE_FUNDING)],
            common::abi_bytes(&[]),
        );
        let out = self.deliver(wallet_of(key), method::MINING_VOTE_FINALIZE);
        assert_eq!(out.status_code, 0, "{out:?}");
    }
}

fn balance(nackl: u128) -> Vec<(u32, u128)> {
    let mut held = vec![(NACKL_CURRENCY_ID, nackl), (SHELL_CURRENCY_ID, SHELL)];
    held.retain(|(_, amount)| *amount > 0);
    held
}

fn service() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

fn active(raw: &[u8]) -> bool {
    state(raw)
        .migration
        .is_none_or(|m| matches!(m.phase, Phase::Active(_)))
}

#[test]
fn the_population_and_every_credit_follow_the_native_mints_imports_and_payouts() {
    let mut chain = Chain::new();
    chain.holder(&KEY, 40, 3 * N);
    // Five units above the requirement are recognized with the rest.
    chain.owner(&OTHER, method::INIT_WITH_MIGRATION, 2 * N + 5);
    chain.migrate(&OTHER, 23, 2 * N, 2 * N + 5);
    assert_eq!(chain.population, 3 * N, "not before the Root accepts it");
    chain.settle();
    assert_eq!(chain.population, 5 * N + 5);

    // Both work in the epoch of block 1000, the first also in the next one.
    chain.block = 1_100;
    chain.work(&KEY, 70);
    chain.work(&OTHER, 30);
    chain.block = 2_100;
    chain.work(&KEY, 5);
    let mut mints = vec![];
    for (block, key) in [(3_000, KEY), (3_000, OTHER), (4_000, KEY)] {
        chain.block = block;
        let before = chain.minted;
        chain.command(&key, method::BOOSTS_GET_REWARD);
        chain.settle();
        mints.push(chain.minted - before);
    }
    let [first, other, second] = mints[..] else {
        unreachable!()
    };
    assert!(first > 0 && other > 0 && second > 0 && first != other);
    assert_eq!(chain.boosts(&KEY).locked, 3 * N + first + second);
    assert_eq!(chain.boosts(&OTHER).locked, 2 * N + 5 + other);
    assert_eq!(chain.population, 5 * N + 5 + first + other + second);

    // The Root minted a reward whose landing was definitively refused: the Root keeps it in the
    // population, nobody is credited, and no later action asks for it again.
    chain.block = 5_100;
    chain.work(&KEY, 9);
    chain.block = 7_000;
    chain.command(&KEY, method::BOOSTS_GET_REWARD);
    chain.deliver(wallet_of(&KEY), method::BOOSTS_GET_REWARD);
    chain.deliver(boosts_of(&KEY), method::ROOT_TAP_REWARD);
    let before = chain.boosts(&KEY);
    chain.refuse(root(), method::BOOSTS_NACKL);
    chain.settle();
    let lost = chain.forfeited;
    assert!(lost > 0);
    assert_eq!(chain.boosts(&KEY), before, "no credit and no debt");
    let minted = chain.minted;
    chain.block = 9_000;
    chain.command(&KEY, method::BOOSTS_GET_REWARD);
    let out = chain.deliver(wallet_of(&KEY), method::BOOSTS_GET_REWARD);
    assert!(out.outbound_intents.is_empty(), "no repeat");
    assert_eq!(chain.minted, minted);
    assert_eq!(
        chain.population,
        5 * N + 5 + first + other + second + lost,
        "the unmatched part stays in the Root's total"
    );

    // Withdrawal pays every recognized unit once, and the population falls by exactly that.
    chain.command(&KEY, method::BOOSTS_WITHDRAW);
    chain.settle();
    assert_eq!(chain.native(wallet_of(&KEY)), 3 * N + first + second);
    assert_eq!(chain.population, 2 * N + 5 + other + lost);
    chain.command(&KEY, method::BOOSTS_WITHDRAW);
    let out = chain.deliver(wallet_of(&KEY), method::BOOSTS_WITHDRAW);
    assert!(out.outbound_intents.is_empty(), "a zero withdrawal");
    chain.command(&OTHER, method::BOOSTS_WITHDRAW);
    chain.settle();
    assert_eq!(chain.native(wallet_of(&OTHER)), 2 * N + 5 + other);
    assert_eq!(chain.population, lost);
}

#[test]
fn units_stay_in_one_place_while_two_boosts_vote_and_reclaim_independently() {
    let mut chain = Chain::new();
    chain.holder(&KEY, 40, 5 * N);
    chain.holder(&OTHER, 23, 4 * N);
    let population = 9 * N;
    assert_eq!(chain.population, population);

    let (proposal, _) = chain.propose(&KEY, CHOICE_YES, N + 1);
    chain.settle();
    // Two ballots on the way at once.
    chain.vote(&KEY, proposal, CHOICE_NO, N);
    chain.vote(&OTHER, proposal, CHOICE_NO, 2 * N);
    chain.deliver(wallet_of(&KEY), method::BOOSTS_VOTE);
    chain.deliver(wallet_of(&OTHER), method::BOOSTS_VOTE);
    assert_eq!(
        (
            chain.native(boosts_of(&KEY)),
            chain.native(boosts_of(&OTHER)),
            chain.native(proposal)
        ),
        (3 * N - 1, 2 * N, N + 1)
    );
    chain.settle();
    assert_eq!(chain.native(proposal), 4 * N + 1);

    // A reclaim before the result is answered without value and restores the record.
    let votes = chain.boosts(&OTHER).votes;
    assert_eq!(chain.reclaim(&OTHER), 0);
    chain.settle();
    assert_eq!(chain.boosts(&OTHER).votes, votes);

    // A ballot that arrives at the close is refused natively and comes back whole.
    chain.vote(&OTHER, proposal, CHOICE_YES, N);
    chain.deliver(wallet_of(&OTHER), method::BOOSTS_VOTE);
    chain.time += VOTE_PERIOD_S;
    let late = chain.deliver(boosts_of(&OTHER), method::MINING_VOTE_VOTE);
    assert_eq!(late.status_code, status::CLOSED);
    assert_eq!(chain.native(boosts_of(&OTHER)), N);
    chain.settle();
    assert_eq!(chain.boosts(&OTHER).locked, 2 * N);

    chain.close(&KEY, proposal);
    chain.settle();
    // Both ballots of the first Boosts are asked back and stay unresolved.
    assert_eq!(chain.reclaim(&KEY), 0);
    assert_eq!(chain.flights.len(), 2);
    assert_eq!(chain.reclaim(&KEY), status::NOT_READY);
    assert_eq!(chain.flights.len(), 2, "no additional request");
    // Meanwhile the other one reclaims and gets its whole ballot back.
    assert_eq!(chain.reclaim(&OTHER), 0);
    chain.deliver(boosts_of(&OTHER), method::MINING_VOTE_RECLAIM);
    chain.deliver(proposal, method::BOOSTS_RECLAIM_RESULT);
    assert_eq!(chain.boosts(&OTHER).locked, 4 * N);
    assert_eq!(chain.boosts(&KEY).locked, 3 * N - 1);
    // One of the two returns does not end the wait; the second one does.
    chain.deliver(boosts_of(&KEY), method::MINING_VOTE_RECLAIM);
    chain.deliver(proposal, method::BOOSTS_RECLAIM_RESULT);
    assert_eq!(chain.reclaim(&KEY), status::NOT_READY);
    chain.settle();
    assert_eq!(chain.boosts(&KEY).locked, 5 * N);
    assert_eq!(chain.native(proposal), 0);
    assert_eq!(chain.population, population, "custody never changes it");

    chain.command(&KEY, method::BOOSTS_WITHDRAW);
    chain.settle();
    assert_eq!(chain.native(wallet_of(&KEY)), 5 * N);
    assert_eq!(chain.population, population - 5 * N);
}

#[test]
fn a_creation_carries_either_side_and_the_owners_original_message() {
    for choice in [CHOICE_YES, CHOICE_NO] {
        let mut chain = Chain::new();
        chain.holder(&KEY, 40, 2 * N);
        // A first ballot may be smaller than an ordinary one.
        for (id, amount) in [(1, 1), (2, N)] {
            let (proposal, lt) = chain.propose(&KEY, choice, amount);
            let terms = MiningVoteInit {
                root_account: [0; 32],
                initial_ballot: Some(InitialBallot {
                    request_id: lt,
                    wallet_key: owner_wallet_identity(&KEY, true),
                    choice,
                    amount,
                }),
                ids: shared().ids,
                endpoint: ENDPOINT.to_vec(),
                action: ACTION_ADMIT,
                closes_at: NOW + VOTE_PERIOD_S,
            };
            assert_eq!(
                proposal,
                k1::mining_vote(
                    &root(),
                    &mining_root::mining_vote_code().package_id,
                    id,
                    &terms
                )
            );
            assert_eq!(nackl(&chain.flights[0].value), amount);
            chain.settle();
            assert_eq!(chain.native(proposal), amount);
            assert_eq!(
                chain.boosts(&KEY).votes.last(),
                Some(&VoteRecord {
                    id,
                    proposal,
                    choice,
                    locked: amount,
                    free: 0,
                })
            );
            // The proposal itself reports the one side at its close.
            let mut closing = chain.clone();
            closing.time += VOTE_PERIOD_S;
            closing.close(&KEY, proposal);
            let asked = closing.index(proposal, method::ROOT_VOTE_POPULATION);
            let tally = MiningVoteDecision::from_body(&closing.flights[asked].body).unwrap();
            assert_eq!(
                (tally.id, tally.yes, tally.no),
                if choice == CHOICE_YES {
                    (id, amount, 0)
                } else {
                    (id, 0, amount)
                }
            );
            assert_eq!(tally.terms, terms);
        }
        assert_eq!(chain.boosts(&KEY).locked, N - 1);
    }
}

#[test]
fn a_population_read_counts_an_import_only_after_the_root_accepted_it() {
    let mut chain = Chain::new();
    chain.holder(&KEY, 40, 2 * N);
    let (proposal, _) = chain.propose(&KEY, CHOICE_YES, N);
    chain.settle();
    chain.time += VOTE_PERIOD_S;
    chain.owner(&OTHER, method::INIT_WITH_MIGRATION, 3 * N);
    chain.migrate(&OTHER, 23, 3 * N, 3 * N);
    chain.close(&KEY, proposal);
    let answered = |chain: &mut Chain| {
        chain.deliver(proposal, method::ROOT_VOTE_POPULATION);
        let answer = chain.flights.last().unwrap();
        VotePopulation::from_body(&answer.body).unwrap().locked
    };

    let mut read_first = chain.clone();
    assert_eq!(answered(&mut read_first), 2 * N);
    read_first.settle();
    assert_eq!(read_first.population, 5 * N);

    let mut import_first = chain.clone();
    import_first.deliver(boosts_of(&OTHER), method::ROOT_LEVEL_TRANSITION);
    assert_eq!(answered(&mut import_first), 5 * N);

    // An update the Root definitively refused is never counted, although the Boosts is active.
    chain.refuse(boosts_of(&OTHER), method::ROOT_LEVEL_TRANSITION);
    assert_eq!(chain.boosts(&OTHER).locked, 3 * N);
    assert_eq!(answered(&mut chain), 2 * N);
}

#[test]
fn a_cancelled_deposit_is_never_recognized_and_returns_whole() {
    let mut chain = Chain::new();
    chain.owner(&KEY, method::INIT_WITH_MIGRATION, 2 * N + 7);
    chain.send(
        &KEY,
        boosts_of(&KEY),
        method::BOOSTS_MIGRATION_FUND,
        &[(NACKL_CURRENCY_ID, N + 7)],
        common::abi_bytes(&[]),
    );
    chain.settle();
    chain.command(&KEY, method::BOOSTS_MIGRATION_CANCEL);
    chain.settle();
    assert_eq!(
        (chain.native(boosts_of(&KEY)), chain.native(wallet_of(&KEY))),
        (N + 7, N)
    );
    assert_eq!((chain.boosts(&KEY).locked, chain.population), (0, 0));

    chain.command(&KEY, method::BOOSTS_WITHDRAW);
    let out = chain.deliver(wallet_of(&KEY), method::BOOSTS_WITHDRAW);
    for update in sent(&out, method::ROOT_LEVEL_TRANSITION) {
        let update = LevelUpdate::from_body(&update.body).unwrap();
        assert_eq!((update.unlocked, update.imported), (0, 0));
    }
    let landed = chain.deliver(boosts_of(&KEY), method::RECEIVE);
    assert_eq!(names(&landed), [tee_market_api::event::RECEIVED]);
    chain.settle();
    assert_eq!(
        (chain.native(boosts_of(&KEY)), chain.native(wallet_of(&KEY))),
        (0, 2 * N + 7)
    );
    assert_eq!(chain.population, 0);
}
