//! Local SDK stand integration through its documented `events`, `inspect`
//! and `call` commands. This is a trusted local development capability, not a
//! network-node or standard-wallet implementation. The stand signs ingress
//! with its persisted `user` identity and allocates its own ingress nonces.

use crate::events::{decode_event, sent};
use crate::orders::SendFailure;
use crate::{
    answer,
    orders::{unreceived, ChainInputs, ChainSnapshot, DeployAnswer, DeploymentChain, ModuleCall},
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, path::PathBuf, process::Command};
use tee_seller::{
    avm_events::Event,
    stand::{events_of, StandEvents},
};
use tokio::sync::{watch, Mutex};

/// The stand's own error names, which the worker status may show as they are.
pub(crate) fn safe_chain_error(error: &str, fallback: &'static str) -> &'static str {
    match error {
        "cannot reach parent stand" => "cannot reach parent stand",
        "parent stand command failed" => "parent stand command failed",
        "invalid parent stand JSON" => "invalid parent stand JSON",
        "missing parent stand version" => "missing parent stand version",
        "invalid parent stand version" => "invalid parent stand version",
        "parent stand wait failed" => "parent stand wait failed",
        "invalid parent stand wait JSON" => "invalid parent stand wait JSON",
        _ => fallback,
    }
}

/// A local-only adapter for one SDK stand state and its matching profile.
/// `registration_active` is an explicit trusted local input, not a claim
/// obtained from an order, provider or unauthenticated verification result.
/// With the module's `wallet` the stand has the market's contracts: the
/// registration is that wallet's `tee.module.active` (market W3), and answers
/// go out through it, signed by the identity that has the module key.
pub struct LocalStandChain {
    transport: StandTransport,
    inputs: ChainInputs,
    registration_active: bool,
    wallet: Option<([u8; 64], &'static str)>,
    commands: Mutex<()>,
}

enum StandTransport {
    Local {
        binary: PathBuf,
        state: PathBuf,
        profile: PathBuf,
        changed: Mutex<watch::Receiver<u64>>,
        _watcher: RecommendedWatcher,
    },
    Remote {
        client: reqwest::Client,
        endpoint: String,
        version: Mutex<String>,
    },
}

impl LocalStandChain {
    pub fn new(
        binary: PathBuf,
        state: PathBuf,
        profile: PathBuf,
        inputs: ChainInputs,
        registration_active: bool,
    ) -> Result<Self, String> {
        let filename = state.file_name().ok_or("invalid stand state path")?;
        let parent = state
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let parent = parent
            .canonicalize()
            .map_err(|_| "cannot resolve stand state directory")?;
        let state = parent.join(filename);
        let (changed, receiver) = watch::channel(0u64);
        let watched_state = state.clone();
        let mut watcher =
            notify::recommended_watcher(move |event: notify::Result<notify::Event>| match event {
                Ok(event)
                    if !matches!(event.kind, notify::EventKind::Access(_))
                        && event.paths.iter().any(|path| path == &watched_state) =>
                {
                    changed.send_modify(|version| *version = version.wrapping_add(1));
                }
                Err(_) => {
                    changed.send_modify(|version| *version = version.wrapping_add(1));
                }
                _ => {}
            })
            .map_err(|_| "cannot watch stand state")?;
        // Watch the directory: the stand commits its state using rename.
        // Install this before the first snapshot to retain concurrent changes.
        watcher
            .watch(&parent, RecursiveMode::NonRecursive)
            .map_err(|_| "cannot watch stand state directory")?;
        Ok(Self {
            transport: StandTransport::Local {
                binary,
                state,
                profile,
                changed: Mutex::new(receiver),
                _watcher: watcher,
            },
            inputs,
            registration_active,
            wallet: None,
            commands: Mutex::new(()),
        })
    }

    /// The same trusted development stand, with its CLI on the Nitro parent.
    /// Active registration is synthetic, as in the stand receiver tests; this
    /// does not query or authenticate a real V12 registration.
    pub fn remote(client: reqwest::Client, endpoint: String, inputs: ChainInputs) -> Self {
        Self {
            transport: StandTransport::Remote {
                client,
                endpoint,
                version: Mutex::new(String::new()),
            },
            inputs,
            registration_active: true,
            wallet: None,
            commands: Mutex::new(()),
        }
    }

    pub fn with_wallet(mut self, wallet: [u8; 64], identity: &'static str) -> Self {
        self.registration_active = false;
        self.wallet = Some((wallet, identity));
        self
    }

    /// D3: a stand answer that is not `ok` is the stand's definitive non-execution; a failed
    /// transport or an unreadable answer is no native result.
    async fn command(&self, name: &str, args: Vec<String>) -> Result<Value, SendFailure> {
        let StandTransport::Local {
            binary,
            state,
            profile,
            ..
        } = &self.transport
        else {
            let StandTransport::Remote {
                client,
                endpoint,
                version,
            } = &self.transport
            else {
                unreachable!()
            };
            let response = client
                .post(format!("{endpoint}/command"))
                .timeout(std::time::Duration::from_secs(60))
                .json(&json!({"command":name,"args":args}))
                .send()
                .await
                .map_err(|_| unknown("cannot reach parent stand"))?
                .error_for_status()
                .map_err(|_| unknown("parent stand command failed"))?;
            let value: Value = response
                .json()
                .await
                .map_err(|_| unknown("invalid parent stand JSON"))?;
            if value["status"] != "ok" {
                return Err(SendFailure::NotExecuted(
                    "parent stand command failed".into(),
                ));
            }
            if name == "events" {
                let cursor = value["_stand_version"]
                    .as_str()
                    .ok_or_else(|| unknown("missing parent stand version"))?;
                if cursor.len() != 64 || hex::decode(cursor).is_err() {
                    return Err(unknown("invalid parent stand version"));
                }
                *version.lock().await = cursor.into();
            }
            return Ok(value);
        };
        let binary = binary.clone();
        let state = state.clone();
        let profile = profile.clone();
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            let output = Command::new(binary)
                .arg(name)
                .arg("--state")
                .arg(state)
                .arg("--wasmtime-profile")
                .arg(profile)
                .args(["--avm-version", "1.2"])
                .args(args)
                .output()
                .map_err(|_| SendFailure::NotExecuted("cannot execute local stand".into()))?;
            let value: Value = serde_json::from_slice(&output.stdout)
                .map_err(|_| unknown("invalid local stand JSON"))?;
            if !output.status.success() || value["status"] != "ok" {
                return Err(SendFailure::NotExecuted(format!(
                    "local stand command failed: {}",
                    value["error"].as_str().unwrap_or("unknown error")
                )));
            }
            Ok(value)
        })
        .await
        .map_err(|_| unknown("local stand command task failed"))?
    }
}

#[async_trait]
impl DeploymentChain for LocalStandChain {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        let _commands = self.commands.lock().await;
        // A change during or after this command remains pending for next_event.
        if let StandTransport::Local { changed, .. } = &self.transport {
            changed.lock().await.borrow_and_update();
        }
        // Read before the events, so the view holds every block it counts.
        let state = self.command("inspect", vec![]).await?;
        let value = self.command("events", vec![]).await?;
        let events = events_of(frames(&value)?)?;
        let mut snapshot = ChainSnapshot {
            registration_active: self.registration_active,
            block_height: state["height"].as_u64().ok_or("invalid stand height")?,
            block_time: stand_time(&state)?,
            event_count: events.len(),
            ..ChainSnapshot::default()
        };
        let wallet = self.wallet.map(|(wallet, _)| wallet);
        for event in &events {
            decode_event(event, &self.inputs, wallet, &mut snapshot)
                .map_err(|_| "invalid stand event")?;
        }
        // W6: only the bridge serves the storage rent state of an account.
        if let (
            Some(operator),
            StandTransport::Remote {
                client, endpoint, ..
            },
        ) = (snapshot.operator, &self.transport)
        {
            let stand = &StandEvents::through(client.clone(), endpoint.clone())?;
            let order_contract = self.inputs.order_contract(&operator);
            let received = &mut BTreeSet::new();
            let data = |wallet| async move {
                let args = vec!["--account".into(), address(&wallet)];
                let account = self.command("inspect", args).await.ok()?;
                hex::decode(account["raw_state"].as_str()?).ok()
            };
            let funds = |wallet| async move { stand.funds(&wallet).await.ok().flatten() };
            snapshot.unreceived =
                unreceived(&snapshot, operator, &order_contract, received, data, funds).await;
        }
        // D3: the sends of earlier module wallets are not read here, so restart recovery stays
        // withheld on the stand.
        Ok(snapshot)
    }

    async fn next_event(&self) -> Result<(), String> {
        match &self.transport {
            StandTransport::Local { changed, .. } => changed
                .lock()
                .await
                .changed()
                .await
                .map_err(|_| "stand event watcher stopped".to_owned()),
            StandTransport::Remote {
                client,
                endpoint,
                version,
            } => {
                let after = version.lock().await.clone();
                let response = client
                    .get(format!("{endpoint}/changed"))
                    .query(&[("after", after)])
                    .timeout(std::time::Duration::from_secs(45))
                    .send()
                    .await
                    .map_err(|_| "parent stand wait failed")?
                    .error_for_status()
                    .map_err(|_| "parent stand wait failed")?;
                let value: Value = response
                    .json()
                    .await
                    .map_err(|_| "invalid parent stand wait JSON")?;
                let cursor = value["version"]
                    .as_str()
                    .ok_or("missing parent stand version")?;
                if cursor.len() != 64 || hex::decode(cursor).is_err() {
                    return Err("invalid parent stand version".into());
                }
                // Consume the notification even if the following events
                // command fails, as the local file watcher does. Otherwise
                // one state change could cause an unbounded retry loop.
                *version.lock().await = cursor.into();
                Ok(())
            }
        }
    }

    async fn wallet_key(&self, wallet: &[u8; 64], order: u64) -> Result<Option<[u8; 32]>, String> {
        let _commands = self.commands.lock().await;
        let raw = self.command("events", vec![]).await?;
        let rows = events_of(frames(&raw)?)?;
        let mut installed = None;
        for event in rows {
            if let Some(proof) = self.inputs.authority(wallet, &event) {
                installed = Some(proof.operational_key);
            }
            if event.event_name == "deploy.order"
                && event.field("wallet", "data") == Some(&hex::encode(wallet))
                && event
                    .field("order", "u64")
                    .and_then(|v| v.parse::<u64>().ok())
                    == Some(order)
            {
                return Ok(installed.filter(|key| *key != [0; 32]));
            }
        }
        Ok(None)
    }

    async fn send(
        &self,
        target: [u8; 64],
        envelope: DeployAnswer,
    ) -> Result<Option<u64>, SendFailure> {
        // Every check before the stand call submits nothing.
        let (authority, registered) = if self.wallet.is_some() {
            let view = self.snapshot().await.map_err(SendFailure::NotExecuted)?;
            (view.module_authority, view.registration_active)
        } else {
            (None, false)
        };
        let checked = (|| -> Result<(), String> {
            let module_pubkey = match envelope.answer.get(..4) {
                Some(b"TDA2") => answer::decode_daughter(&envelope.answer)?.0.module_pubkey,
                Some(b"TDD1") => answer::decode_disposal(&envelope.answer)?.module_pubkey,
                _ => answer::decode(&envelope.answer)?.module_pubkey,
            };
            if target != self.inputs.nitro_verifier || envelope.nitro_verifier != target {
                return Err("deployment answer does not match trusted stand inputs".to_owned());
            }
            if self.wallet.is_some() {
                let proof = authority.ok_or("the stand has no installed module key")?;
                if proof.operational_key != module_pubkey || !registered {
                    return Err("the module registration is stale".into());
                }
                let digest = Sha256::digest(tee_market_api::module_identity::preimage(
                    tee_market_api::module_identity::ANSWER,
                    &self.inputs.shared(),
                    &proof.wallet_id,
                    proof.generation,
                    &Sha256::digest(&envelope.answer).into(),
                ));
                VerifyingKey::from_bytes(&module_pubkey)
                    .map_err(|_| "invalid module public key")?
                    .verify_strict(&digest, &Signature::from_bytes(&envelope.answer_sig))
                    .map_err(|_| "invalid deployment answer signature")?;
            } else {
                VerifyingKey::from_bytes(&module_pubkey)
                    .map_err(|_| "invalid module public key")?
                    .verify_strict(
                        &Sha256::digest(&envelope.answer),
                        &Signature::from_bytes(&envelope.answer_sig),
                    )
                    .map_err(|_| "invalid stand receiver signature")?;
            }
            Ok(())
        })();
        checked.map_err(SendFailure::NotExecuted)?;
        match self.wallet {
            Some(_) => self.register(&envelope.call()).await,
            // No wallet is in front of the receiver.
            None => {
                let fields = envelope.fields().into_bytes();
                self.submit("user", &target, "tee.deploy_answer_v2", fields)
                    .await
                    .map(|_| None)
            }
        }
    }
    async fn register(&self, call: &ModuleCall) -> Result<Option<u64>, SendFailure> {
        let Some((wallet, identity)) = self.wallet else {
            return Err(SendFailure::NotExecuted("no module Wallet".into()));
        };
        let target = &self.inputs.nitro_verifier;
        let args = call.wallet_arguments(target, call.fuel());
        let reply = self.submit(identity, &wallet, "wallet.send", args).await?;
        Ok(frames(&reply)
            .and_then(events_of)
            .ok()
            .and_then(|events| sent_nonce(&events, &wallet, target)))
    }
}

fn address(id: &[u8; 64]) -> String {
    format!("{}:{}", hex::encode(&id[..32]), hex::encode(&id[32..]))
}

/// The stand time and ingress expiry of one stand call.
fn call_terms(state: &Value) -> Result<(u32, u32), String> {
    let time = u32::try_from(stand_time(state)?).map_err(|_| "invalid stand time")?;
    let lifetime = u32::try_from(crate::orders::INGRESS_LIFETIME_S).expect("300 s");
    let expiry = time.checked_add(lifetime).ok_or("stand time overflow")?;
    Ok((time, expiry))
}

fn unknown(error: &str) -> SendFailure {
    SendFailure::Unknown(error.to_owned(), None)
}

impl LocalStandChain {
    /// A call that the stand's `identity` signs; `args` gives what the stand
    /// encodes as the ABI value, for the SHELL that the call's FUEL costs. Everything
    /// before the `call` command submits nothing (D3).
    pub(crate) async fn submit(
        &self,
        identity: &str,
        to: &[u8; 64],
        method: &str,
        args: Vec<u8>,
    ) -> Result<Value, SendFailure> {
        self.submit_later(0, identity, to, method, args).await
    }

    /// `submit` in a block `after` seconds later than the stand's time.
    pub(crate) async fn submit_later(
        &self,
        after: u32,
        identity: &str,
        to: &[u8; 64],
        method: &str,
        args: Vec<u8>,
    ) -> Result<Value, SendFailure> {
        let _commands = self.commands.lock().await;
        let state = self
            .command("inspect", vec![])
            .await
            .map_err(|error| SendFailure::NotExecuted(error.into()))?;
        let (time, expiry) = call_terms(&state).map_err(SendFailure::NotExecuted)?;
        let (time, expiry) = (time + after, expiry + after);
        let fuel = match method {
            "wallet.send" => tee_market_api::wallet_send_fuel(&args),
            _ => tee_market_api::external_fuel(args.len()),
        };
        // The local stand exposes no wall clock. Its latest retained storage
        // time prevents backwards rent settlement.
        self.command(
            "call",
            vec![
                "--address".into(),
                address(to),
                "--method".into(),
                method.into(),
                "--args-json".into(),
                json!(format!("0x{}", hex::encode(args))).to_string(),
                "--identity".into(),
                identity.into(),
                "--block-time".into(),
                time.to_string(),
                "--created-at".into(),
                time.to_string(),
                "--expire-at".into(),
                expiry.to_string(),
                "--fuel-fee-shells".into(),
                fuel.to_string(),
            ],
        )
        .await
    }
}

/// The stand's chain time: the latest storage time of its accounts, since the
/// stand has no wall clock.
fn stand_time(state: &Value) -> Result<u64, String> {
    Ok(state["accounts"]
        .as_array()
        .ok_or("invalid stand accounts")?
        .iter()
        .map(|account| {
            account["storage_last_paid"]
                .as_u64()
                .ok_or("invalid stand account time")
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .max()
        .unwrap_or(0))
}

/// The canonical event frames of a stand reply.
fn frames(reply: &Value) -> Result<&[Value], String> {
    let frames = reply["events"].as_array();
    frames
        .map(Vec::as_slice)
        .ok_or("invalid stand event list".into())
}

/// The nonce of the module wallet's `tee.wallet.sent` (W1) to `target` among the
/// events that a stand call committed.
fn sent_nonce(events: &[Event], wallet: &[u8; 64], target: &[u8; 64]) -> Option<u64> {
    let wallet = hex::encode(wallet);
    let mut found = None;
    for event in events {
        if event.event_name != "tee.wallet.sent"
            || [&event.src_dapp_id[..], &event.src_account[..]].concat() != wallet
        {
            continue;
        }
        if let Ok((nonce, to)) = sent(event) {
            // One send executes one effect (W1); a second one leaves the nonce unknown.
            if to == *target && found.replace(nonce).is_some() {
                return None;
            }
        }
    }
    found
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::orders::{DeployOrder, DeployResult};
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn inputs() -> ChainInputs {
        ChainInputs {
            nitro_verifier: [2; 64],
            code_store: [3; 64],
            package_ids: crate::orders::PackageIds::fresh([1; 352]),
        }
    }

    #[derive(Clone, Copy)]
    pub(crate) enum Field<'a> {
        Data(&'a [u8]),
        Number(u64),
        Wide(u64),
        Address([u8; 64]),
    }

    /// The kind of an event that every reader of the chain follows.
    pub(crate) const EXTERNAL: &str = "EXTERNAL";

    pub(crate) fn event(
        emitter: [u8; 64],
        kind: &str,
        name: &str,
        fields: &[(&str, Field<'_>)],
    ) -> Event {
        let fields = fields.iter().map(|(name, value)| {
            let (kind, value) = match value {
                Field::Data(value) => ("data", hex::encode(value)),
                Field::Number(value) => ("u64", value.to_string()),
                Field::Wide(value) => ("u128", value.to_string()),
                Field::Address(value) => {
                    let (dapp, account) = value.split_at(32);
                    let value = format!("{}:{}", hex::encode(dapp), hex::encode(account));
                    ("address", value)
                }
            };
            tee_seller::avm_events::EventField {
                name: (*name).into(),
                kind: kind.into(),
                value: Some(value),
            }
        });
        Event {
            block_id: hex::encode([0; 32]),
            src_dapp_id: hex::encode(&emitter[..32]),
            src_account: hex::encode(&emitter[32..]),
            tx_hash: hex::encode([0; 32]),
            lt: "1".into(),
            time: 0,
            seq: 0,
            kind: kind.into(),
            event_class: tee_seller::method_id(name).to_string(),
            event_name: name.into(),
            topics: vec![hex::encode(emitter)],
            fields: fields.collect(),
            parts: Vec::new(),
        }
    }

    /// The `avm_events` row of `event`, without its `chain_order`.
    pub(crate) fn row(event: &Event) -> Value {
        let fields = event.fields.iter();
        let fields: Vec<_> = fields
            .map(|f| json!({"name": f.name, "type": f.kind, "value": f.value}))
            .collect();
        json!({"block_id": event.block_id, "src_dapp_id": event.src_dapp_id,
            "src_account": event.src_account, "tx_hash": event.tx_hash, "lt": event.lt,
            "time": event.time, "seq": event.seq, "kind": event.kind,
            "event_class": event.event_class, "event_name": event.event_name,
            "topics": event.topics, "fields": fields})
    }

    fn release(module_release_id: &[u8]) -> Event {
        let fields = [
            ("module_release_id", Field::Data(module_release_id)),
            ("snapshot_hash", Field::Data(&[5; 32])),
        ];
        event([3; 64], EXTERNAL, "tee.release.added", &fields)
    }

    fn times(challenge_s: u64) -> Event {
        let fields = [
            ("challenge_s", Field::Number(challenge_s)),
            ("registration_s", Field::Number(86_400)),
        ];
        event([2; 64], EXTERNAL, "tee.verifier.times", &fields)
    }

    /// K4: the Nitro verifier contract's latest `tee.code.selected` gives the
    /// view its current selection; another emitter's is ignored, and a
    /// malformed one fails the read closed.
    #[test]
    fn the_latest_code_selection_of_the_nitro_verifier_is_followed() {
        let selected = |emitter, code_hash: &[u8]| {
            let fields = [
                ("selected_code_id", Field::Data(&[7; 32])),
                ("code_hash", Field::Data(code_hash)),
            ];
            event(emitter, EXTERNAL, "tee.code.selected", &fields)
        };
        let mut snapshot = ChainSnapshot::default();
        for event in [
            selected([2; 64], &[1; 32]),
            selected([2; 64], &[4; 32]),
            selected([9; 64], &[5; 32]),
        ] {
            decode_event(&event, &inputs(), None, &mut snapshot).unwrap();
        }
        assert_eq!(snapshot.nitro_selection, Some([4; 32]));
        let malformed = selected([2; 64], &[1; 31]);
        assert!(decode_event(&malformed, &inputs(), None, &mut ChainSnapshot::default()).is_err());
    }

    fn decoded(events: &[Event]) -> (Option<[u8; 32]>, Option<u32>) {
        let mut snapshot = ChainSnapshot::default();
        for event in events {
            decode_event(event, &inputs(), None, &mut snapshot).unwrap();
        }
        (snapshot.module_release, snapshot.challenge_s)
    }

    #[test]
    fn only_the_modules_own_wallet_makes_its_registration_active() {
        let inputs = inputs();
        let id = inputs.module_id();
        let wallet = inputs.wallet_of(&id);
        let owner = tee_market_api::k1::multisig(&inputs.shared());
        let mut snapshot = ChainSnapshot::default();
        for (generation, key) in [(1, [3; 32]), (2, [0; 32]), (3, [4; 32])] {
            let proof = event(
                wallet,
                EXTERNAL,
                tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
                &[
                    ("deployment_nonce", Field::Data(&[0; 32])),
                    ("generation", Field::Number(generation)),
                    ("migrate_boosts", Field::Number(0)),
                    ("operational_key", Field::Data(&key)),
                    ("owner", Field::Address(owner.0)),
                    ("version", Field::Number(1)),
                    ("wallet_id", Field::Data(&id)),
                ],
            );
            decode_event(&proof, &inputs, Some(wallet), &mut snapshot).unwrap();
            assert!(!snapshot.registration_active);
            for (emitter, registered, active) in [
                ([6; 64], generation, false),
                (wallet, generation - 1, false),
                (wallet, generation, key != [0; 32]),
            ] {
                let activation = event(
                    emitter,
                    EXTERNAL,
                    "tee.module.active_v2",
                    &[
                        ("module_pubkey", Field::Data(&key)),
                        ("generation", Field::Number(registered)),
                        ("operator", Field::Data(&[8; 32])),
                        ("release_id", Field::Data(&[9; 32])),
                        ("nitro_epoch", Field::Number(1)),
                        ("wallet_id", Field::Data(&id)),
                    ],
                );
                decode_event(&activation, &inputs, Some(wallet), &mut snapshot).unwrap();
                assert_eq!(snapshot.registration_active, active);
            }
        }
    }

    #[test]
    fn an_earlier_registration_is_bound_to_the_wallet_id() {
        let key = [0x61; 32];
        let id = inputs().module_id();
        let canonical = inputs().wallet_of(&id);
        for (emitter, expected) in [
            (canonical, vec![(canonical, [8; 32], key)]),
            ([6; 64], vec![]),
        ] {
            let fields = [
                ("wallet_id", Field::Data(&id)),
                ("generation", Field::Number(2)),
                ("module_pubkey", Field::Data(&key)),
                ("nitro_epoch", Field::Number(1)),
                ("operator", Field::Data(&[8; 32])),
                ("release_id", Field::Data(&[9; 32])),
            ];
            let event = event(emitter, EXTERNAL, "tee.module.active_v2", &fields);
            let mut snapshot = ChainSnapshot::default();
            decode_event(&event, &inputs(), Some([5; 64]), &mut snapshot).unwrap();
            assert_eq!(snapshot.prior_module_wallets, expected);
            assert!(!snapshot.registration_active);
        }
    }

    #[test]
    fn only_the_module_wallets_refusal_at_the_nitro_verifier_yields_its_original_nonce() {
        for (emitter, to, expected) in [
            ([5; 64], [2; 64], vec![(9, 3)]),
            ([6; 64], [2; 64], vec![]),
            ([5; 64], [3; 64], vec![]),
        ] {
            let fields = [
                ("to", Field::Address(to)),
                ("nonce", Field::Number(9)),
                ("status", Field::Number(3)),
            ];
            let event = event(emitter, EXTERNAL, "tee.call.failed", &fields);
            let mut snapshot = ChainSnapshot::default();
            decode_event(&event, &inputs(), Some([5; 64]), &mut snapshot).unwrap();
            assert_eq!(snapshot.answer_refusals, expected);
        }
    }

    /// G11, V12: only the Nitro verifier contract and K3 report the refused notifications.
    #[test]
    fn a_refused_call_of_the_nitro_verifier_or_k3_keeps_its_callee_method_and_cause() {
        let inputs = inputs();
        for (source, status, expected) in [
            (inputs.nitro_verifier, ("status", Field::Number(3)), 1),
            (inputs.code_store, ("status", Field::Number(3)), 1),
            ([6; 64], ("status", Field::Number(3)), 0),
            (inputs.code_store, ("nonce", Field::Number(3)), 0),
        ] {
            let fields = [
                ("cause_msg_hash", Field::Data(&[7; 32])),
                ("method", Field::Number(5)),
                status,
                ("ticket", Field::Number(6)),
                ("to", Field::Address([8; 64])),
            ];
            let event = event(source, EXTERNAL, "tee.call.failed", &fields);
            let mut snapshot = ChainSnapshot::default();
            decode_event(&event, &inputs, Some([5; 64]), &mut snapshot).unwrap();
            let refused = crate::orders::RefusedCall {
                source,
                to: [8; 64],
                method: 5,
                ticket: 6,
                at: 0,
            };
            assert_eq!(snapshot.refused_calls, vec![refused; expected]);
        }
    }

    #[test]
    fn a_historical_method_only_refusal_of_deploy_answer_matches_no_answer() {
        let deploy_answer = u64::from_le_bytes(
            blake3::hash(b"tee.deploy_answer_v2").as_bytes()[..8]
                .try_into()
                .unwrap(),
        );
        let fields = [
            ("method", Field::Number(deploy_answer)),
            ("status", Field::Number(3)),
            ("to", Field::Address([2; 64])),
        ];
        let frame = event([5; 64], EXTERNAL, "tee.call.failed", &fields);
        let mut snapshot = ChainSnapshot::default();
        decode_event(&frame, &inputs(), Some([5; 64]), &mut snapshot).unwrap();
        // G11, D3: without its original nonce it proves the refusal of no answer.
        assert!(snapshot.answer_refusals.is_empty(), "it has no nonce");
        assert_eq!(
            format!("{snapshot:?}"),
            format!("{:?}", ChainSnapshot::default())
        );
    }

    #[test]
    fn the_send_nonce_is_the_wallets_one_sent_event_to_the_target() {
        let sent = |emitter, to| {
            let fields = [
                ("body_sha256", Field::Data(&[7; 32])),
                ("method", Field::Number(5)),
                ("nonce", Field::Number(41)),
                ("to", Field::Address(to)),
                ("value", Field::Wide(0)),
            ];
            event(emitter, EXTERNAL, "tee.wallet.sent", &fields)
        };
        let (wallet, target) = ([5; 64], [2; 64]);
        assert_eq!(
            sent_nonce(&[sent(wallet, target)], &wallet, &target),
            Some(41)
        );
        assert_eq!(sent_nonce(&[sent([6; 64], target)], &wallet, &target), None);
        assert_eq!(sent_nonce(&[sent(wallet, [3; 64])], &wallet, &target), None);
        let two = [sent(wallet, target), sent(wallet, target)];
        assert_eq!(sent_nonce(&two, &wallet, &target), None);
    }

    fn read(event: &Event) -> Result<ChainSnapshot, Box<dyn std::error::Error>> {
        let mut snapshot = ChainSnapshot::default();
        decode_event(event, &inputs(), None, &mut snapshot)?;
        Ok(snapshot)
    }

    #[test]
    fn an_order_of_any_emitter_is_read_and_a_malformed_one_is_skipped() {
        let fields = [
            ("name", Field::Data(b"vpsbg")),
            ("order", Field::Number(7)),
            ("price", Field::Wide(900)),
            ("provider", Field::Number(1)),
            ("release_id", Field::Data(&[6; 32])),
            ("wallet", Field::Data(&[7; 64])),
        ];
        let order = |fields: &[_]| event([8; 64], EXTERNAL, "deploy.order", fields);
        let expected = DeployOrder {
            order_contract: [8; 64],
            order: 7,
            wallet: [7; 64],
            provider: "vpsbg".into(),
            release_id: [6; 32],
        };
        assert_eq!(read(&order(&fields)).unwrap().orders, [expected]);
        let mut malformed = vec![fields[..5].to_vec(), fields[1..].to_vec()];
        for (index, value) in [
            (0, Field::Data(&[0xff])),
            (0, Field::Number(7)),
            (1, Field::Data(&[7; 8])),
            (2, Field::Number(900)),
            (3, Field::Number(1 << 16)),
            (4, Field::Data(&[6; 31])),
            (5, Field::Data(&[7; 63])),
        ] {
            let mut fields = fields;
            fields[index].1 = value;
            malformed.push(fields.to_vec());
        }
        let mut unsorted = fields;
        unsorted.swap(0, 1);
        malformed.push(unsorted.to_vec());
        for fields in malformed {
            assert!(read(&order(&fields)).unwrap().orders.is_empty());
        }
        let internal = event([8; 64], "INTERNAL", "deploy.order", &fields);
        assert!(read(&internal).unwrap().orders.is_empty());
    }

    #[test]
    fn a_result_of_the_verifier_contract_names_the_module_operator() {
        let code: [u8; 32] = std::array::from_fn(|i| *b"timeout".get(i).unwrap_or(&0));
        let fields = [
            ("answer_sha256", Field::Data(&[5; 32])),
            ("attempt", Field::Number(2)),
            ("code", Field::Data(&code)),
            ("failed_ids", Field::Data(&[1, 2, 3, 4])),
            ("image_id_sha256", Field::Data(&[6; 32])),
            ("kind", Field::Number(1)),
            ("machine_id_sha256", Field::Data(&[7; 32])),
            ("operator", Field::Data(&[8; 32])),
            ("order", Field::Number(9)),
            ("step", Field::Number(3)),
            ("wallet", Field::Data(&[10; 64])),
        ];
        let result = |emitter, fields: &[_]| {
            let kind = EXTERNAL;
            read(&event(emitter, kind, "deploy.result", fields)).map(|read| read.results)
        };
        let expected = DeployResult {
            nitro_verifier: [2; 64],
            order: 9,
            wallet: [10; 64],
            operator: [8; 32],
            attempt: 2,
            kind: 1,
            step: answer::Step::Start,
            code: "timeout".into(),
            machine_id_sha256: [7; 32],
            image_id_sha256: [6; 32],
            answer_sha256: [5; 32],
            failed_ids: vec![[1, 2, 3, 4]],
        };
        assert_eq!(result([2; 64], &fields).unwrap(), [expected]);
        assert!(result([3; 64], &fields).unwrap().is_empty());
        let mut key = fields;
        key[7].0 = "module_pubkey";
        let mut short = fields;
        short[7].1 = Field::Data(&[8; 31]);
        let mut number = fields;
        number[7].1 = Field::Number(8);
        for fields in [key, short, number] {
            assert!(result([2; 64], &fields).is_err());
        }
    }

    /// Market 3.1: each event is read under the name and the emitter its rule names, and the
    /// fields of a valid order or result under another action's name are neither an order nor a
    /// result, whichever contract emits them.
    #[test]
    fn order_and_result_fields_under_another_action_are_neither_an_order_nor_a_result() {
        let code: [u8; 32] = std::array::from_fn(|i| *b"timeout".get(i).unwrap_or(&0));
        let order = [
            ("name", Field::Data(b"vpsbg")),
            ("order", Field::Number(7)),
            ("price", Field::Wide(900)),
            ("provider", Field::Number(1)),
            ("release_id", Field::Data(&[6; 32])),
            ("wallet", Field::Data(&[7; 64])),
        ];
        let result = [
            ("answer_sha256", Field::Data(&[5; 32])),
            ("attempt", Field::Number(2)),
            ("code", Field::Data(&code)),
            ("failed_ids", Field::Data(&[1, 2, 3, 4])),
            ("image_id_sha256", Field::Data(&[6; 32])),
            ("kind", Field::Number(1)),
            ("machine_id_sha256", Field::Data(&[7; 32])),
            ("operator", Field::Data(&[8; 32])),
            ("order", Field::Number(9)),
            ("step", Field::Number(3)),
            ("wallet", Field::Data(&[10; 64])),
        ];
        let neither =
            |emitter, name: &str, fields: &[_]| match read(&event(emitter, EXTERNAL, name, fields))
            {
                Ok(read) => read.orders.is_empty() && read.results.is_empty(),
                Err(_) => true,
            };
        // The same fields under their own action are read, so only the name differs below.
        assert_eq!(
            read(&event([8; 64], EXTERNAL, "deploy.order", &order))
                .unwrap()
                .orders
                .len(),
            1
        );
        assert_eq!(
            read(&event([2; 64], EXTERNAL, "deploy.result", &result))
                .unwrap()
                .results
                .len(),
            1
        );
        for emitter in [[8; 64], [2; 64]] {
            for name in [
                "deploy.result",
                "deploy.orders",
                "deploy.daughter.ordered",
                "deploy.delete.order",
                "Deploy.order",
            ] {
                assert!(neither(emitter, name, &order), "{name}");
            }
            for name in [
                "deploy.order",
                "deploy.results",
                "deploy.daughter.recorded",
                "deploy.delete.completed",
                "Deploy.result",
            ] {
                assert!(neither(emitter, name, &result), "{name}");
            }
        }
    }

    #[test]
    fn the_latest_release_and_times_events_of_their_contracts_are_followed() {
        assert_eq!(decoded(&[]), (None, None));
        let events = [
            release(&[0x71; 32]),
            times(300),
            release(&[0x72; 32]),
            times(1),
        ];
        assert_eq!(decoded(&events), (Some([0x72; 32]), Some(1)));
        assert_eq!(decoded(&events[..2]), (Some([0x71; 32]), Some(300)));
        assert_eq!(decoded(&[times(u32::MAX.into())]), (None, Some(u32::MAX)));
    }

    #[test]
    fn release_and_times_events_of_another_emitter_kind_or_name_are_ignored() {
        let (release_id, snapshot_hash) = ([0x71; 32], [5; 32]);
        for index in [0, 63] {
            let mut emitters = [[3; 64], [2; 64]];
            for emitter in &mut emitters {
                emitter[index] ^= 1;
            }
            for (code_store, verifier, kind, suffix) in [
                (emitters[0], emitters[1], EXTERNAL, ""),
                // Each contract's event at the other contract's address.
                ([2; 64], [3; 64], EXTERNAL, ""),
                ([3; 64], [2; 64], "INTERNAL", ""),
                ([3; 64], [2; 64], EXTERNAL, "s"),
            ] {
                let fields = [
                    ("module_release_id", Field::Data(&release_id)),
                    ("snapshot_hash", Field::Data(&snapshot_hash)),
                ];
                let release = event(
                    code_store,
                    kind,
                    &format!("tee.release.added{suffix}"),
                    &fields,
                );
                let fields = [
                    ("challenge_s", Field::Number(10)),
                    ("registration_s", Field::Number(86_400)),
                ];
                let times = event(
                    verifier,
                    kind,
                    &format!("tee.verifier.times{suffix}"),
                    &fields,
                );
                assert_eq!(decoded(&[release, times]), (None, None));
            }
        }
    }

    #[test]
    fn a_malformed_release_or_times_event_is_skipped_and_the_others_apply() {
        let id = [0x73; 32];
        let release_fields =
            |fields: &[(&str, Field<'_>)]| event([3; 64], EXTERNAL, "tee.release.added", fields);
        let times_fields =
            |fields: &[(&str, Field<'_>)]| event([2; 64], EXTERNAL, "tee.verifier.times", fields);
        let (challenge, registration) = (
            ("challenge_s", Field::Number(20)),
            ("registration_s", Field::Number(86_400)),
        );
        let mut malformed = vec![
            release(&[0x73; 31]),
            release(&[0x73; 33]),
            release_fields(&[("module_release_id", Field::Data(&id))]),
            release_fields(&[
                ("module_release_id", Field::Data(&id)),
                ("snapshot_hash", Field::Data(&id[..31])),
            ]),
            release_fields(&[
                ("module_release_id", Field::Data(&id)),
                ("snapshot_hash", Field::Number(5)),
            ]),
            release_fields(&[
                ("module_release_id", Field::Data(&id)),
                ("other_hash", Field::Data(&id)),
            ]),
            release_fields(&[
                ("module_release_id", Field::Data(&id)),
                ("snapshot_hash", Field::Data(&id)),
                ("version", Field::Number(1)),
            ]),
            times_fields(&[]),
            times_fields(&[challenge]),
            times_fields(&[registration]),
            times_fields(&[registration, challenge]),
            times_fields(&[challenge, challenge]),
            times_fields(&[challenge, ("other", Field::Number(20))]),
            times_fields(&[challenge, registration, ("version", Field::Number(1))]),
        ];
        let above = 1 << 32;
        for value in [
            Field::Number(0),
            Field::Number(above),
            Field::Wide(20),
            Field::Data(b"20"),
        ] {
            malformed.push(times_fields(&[("challenge_s", value), registration]));
            malformed.push(times_fields(&[challenge, ("registration_s", value)]));
        }
        for (index, event) in malformed.into_iter().enumerate() {
            assert_eq!(
                decoded(std::slice::from_ref(&event)),
                (None, None),
                "{index}"
            );
            assert_eq!(
                decoded(&[release(&[0x71; 32]), times(10), event]),
                (Some([0x71; 32]), Some(10)),
                "{index}"
            );
        }
    }

    #[tokio::test]
    async fn parent_bridge_preserves_cli_json_and_change_cursor() {
        use axum::{
            extract::{Query, State},
            routing::{get, post},
            Json, Router,
        };
        use std::sync::Arc;
        let requests = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let app = Router::new()
            .route(
                "/command",
                post(
                    |State(seen): State<Arc<std::sync::Mutex<Vec<Value>>>>,
                     Json(body): Json<Value>| async move {
                        seen.lock().unwrap().push(body);
                        Json(json!({"status":"ok", "height":7, "events":[], "_stand_version":"11".repeat(32),
                            "accounts":[{"storage_last_paid":40}, {"storage_last_paid":42}]}))
                    },
                ),
            )
            .route(
                "/changed",
                get(
                    |State(seen): State<Arc<std::sync::Mutex<Vec<Value>>>>,
                     Query(query): Query<BTreeMap<String, String>>| async move {
                        seen.lock().unwrap().push(json!(query));
                        Json(json!({"version":"22".repeat(32)}))
                    },
                ),
            )
            .with_state(requests.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let chain = LocalStandChain::remote(
            reqwest::Client::builder().no_proxy().build().unwrap(),
            endpoint,
            inputs(),
        );
        let snapshot = chain.snapshot().await.unwrap();
        assert!(snapshot.registration_active);
        assert!(snapshot.orders.is_empty());
        assert_eq!((snapshot.block_height, snapshot.event_count), (7, 0));
        assert_eq!(snapshot.block_time, 42);
        chain.next_event().await.unwrap();
        chain.next_event().await.unwrap();
        assert_eq!(
            *requests.lock().unwrap(),
            vec![
                json!({"command":"inspect", "args":[]}),
                json!({"command":"events", "args":[]}),
                json!({"after":"11".repeat(32)}),
                json!({"after":"22".repeat(32)})
            ]
        );
        server.abort();
    }

    #[tokio::test]
    async fn state_watcher_retains_changes_and_observes_atomic_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("state.json");
        std::fs::write(&state, b"{}").unwrap();
        let chain = LocalStandChain::new(
            "unused-stand".into(),
            state.clone(),
            "unused-profile".into(),
            inputs(),
            true,
        )
        .unwrap();
        // The directory watcher must retain a change before next_event starts.
        std::fs::write(&state, b"{\"version\":1}").unwrap();
        tokio::time::timeout(Duration::from_secs(5), chain.next_event())
            .await
            .unwrap()
            .unwrap();
        // Consume any already-delivered notifications before a fresh replacement.
        if let StandTransport::Local { changed, .. } = &chain.transport {
            changed.lock().await.borrow_and_update();
        }
        let replacement = directory.path().join("replacement.json");
        std::fs::write(&replacement, b"{\"version\":2}").unwrap();
        std::fs::rename(replacement, state).unwrap();
        tokio::time::timeout(Duration::from_secs(5), chain.next_event())
            .await
            .unwrap()
            .unwrap();
    }
}
