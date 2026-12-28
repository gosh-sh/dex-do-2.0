//! Technical section 15, "Local stand wiring (`test-certificates` only)": in
//! these test builds the market seller program reads account balances and events and
//! sends its calls through the pinned AVM SDK local stand, at the endpoint
//! and contract addresses fixed at build time in the measured tool record.
//! The stand is reached through the bridge of `tests/e2e/stand_bridge.py`,
//! which transports the stand CLI's `events`, `inspect`, `call` and `deploy`
//! commands. This is not a network-node or standard-wallet implementation; a
//! normal build has no stand path.

use crate::{
    event_log_capnp,
    event_log_capnp::event_value,
    k1, mining,
    network::{field_form, Form},
    state::{decode_hex, strict_json, Terms},
    stream_opening::{ExtendedStream, S1_FIELD},
    BookAccount, Chain, ChainUpdate, Event, Fees, Identities, NativeAccount, Runtime, Seller,
    SendError, SystemClock, WalletCall,
};
use async_trait::async_trait;
use capnp::message::{Reader, ReaderOptions, SegmentArray};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

/// The seller program of a `test-certificates` image. Its argv comes from the
/// measured tool record (T §3.5, §15): the stand endpoint
/// `http://<host>:<port>`; the contract addresses, each the lowercase hex of
/// the 64-byte address: the seller wallet double `--wallet`, the parameters
/// contract `--parameters`, the verifier contract of its platform
/// `--verifier`, the contract with the deployer and miner code `--releases`
/// and each model's book `--book <model>=<address>`; the platform of the
/// release `--platform`; and the measured fees `--rent-per-day`, `--payout`,
/// `--work` and `--deploy`
/// (`TEE_Market.md` §6). The market values come from
/// the parameters contract's events (N2).
/// The books are there already: this wiring names no code for a deploy.
pub async fn run(arguments: Vec<String>) -> Result<(), String> {
    start(arguments)
        .await
        .map_err(|message| format!("{STARTUP_REFUSED}: {message}"))
}

/// The text a failed stand start begins with. A release UKI build refuses a
/// tool that holds it, so every binary that links this module must hold it
/// (`STAND_MARKER` in `deploy/uki/build.py`).
pub const STARTUP_REFUSED: &str = "seller stand startup refused";

async fn start(arguments: Vec<String>) -> Result<(), String> {
    let mut args = arguments.into_iter();
    if args.next().as_deref() != Some("--stand") {
        return Err("invalid stand arguments".into());
    }
    let endpoint = args
        .next()
        .filter(|e| e.starts_with("http://"))
        .ok_or("invalid stand endpoint")?;
    let (mut wallet, mut parameters, mut verifier, mut releases, mut platform) =
        (None, None, None, None, None);
    let mut fees = BTreeMap::new();
    let mut books = BTreeMap::new();
    let address = |text: &str| decode_hex::<64>(text).map_err(|_| "invalid stand address");
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing stand argument")?;
        let slot = match flag.as_str() {
            "--wallet" => &mut wallet,
            "--parameters" => &mut parameters,
            "--verifier" => &mut verifier,
            "--releases" => &mut releases,
            "--platform" if platform.is_none() && ["snp", "tdx"].contains(&value.as_str()) => {
                platform = Some(value);
                continue;
            }
            "--rent-per-day" | "--payout" | "--work" | "--deploy" => {
                let fee = value.parse::<u128>().map_err(|_| "invalid stand fee")?;
                if fees.insert(flag, fee).is_some() {
                    return Err("duplicate stand argument".into());
                }
                continue;
            }
            "--book" => {
                let (model, book) = value.split_once('=').ok_or("invalid stand book")?;
                let model_hash: [u8; 32] = Sha256::digest(model.as_bytes()).into();
                if books.insert(model_hash, address(book)?).is_some() {
                    return Err("duplicate stand book".into());
                }
                continue;
            }
            _ => return Err("invalid stand argument".into()),
        };
        if slot.replace(address(&value)?).is_some() {
            return Err("duplicate stand argument".into());
        }
    }
    let missing = || "missing stand argument".to_owned();
    let (wallet_address, parameters, verifier, releases) = (
        wallet.ok_or_else(missing)?,
        parameters.ok_or_else(missing)?,
        verifier.ok_or_else(missing)?,
        releases.ok_or_else(missing)?,
    );
    let platform = platform.ok_or_else(missing)?;
    let fee = |flag: &str| fees.get(flag).copied().ok_or_else(missing);
    let (rent_per_day, payout) = (fee("--rent-per-day")?, fee("--payout")?);
    let (work, deploy) = (fee("--work")?, fee("--deploy")?);
    // M K1: the stand's books of its models; no other model has one.
    let book: crate::BookOf = Arc::new(move |model_hash: &[u8; 32]| books.get(model_hash).copied());
    let seller = |tls_spki_sha256, wallet, miner| {
        Seller::new(
            Identities {
                wallet,
                wallet_address,
                miner,
                tls_spki_sha256,
                parameters,
                verifier,
                book: book.clone(),
                releases,
                platform: platform.clone(),
            },
            Fees {
                rent_per_day,
                payout,
                invoice_report: Fees::MARKET.invoice_report,
                work,
                deploy,
            },
        )
    };
    let chain = Arc::new(StandChain::new(endpoint, wallet_address)?);
    let socket = PathBuf::from("/run/miner/seller/miner.sock");
    let mut listener = tokio::net::TcpListener::bind("0.0.0.0:8701")
        .await
        .map_err(|_| "cannot listen on the buyer port")?;
    // P1, P17: a fresh start of the miner ends the serving; start again.
    loop {
        let runtime = Runtime::start(
            socket.clone(),
            chain.clone(),
            &seller,
            Arc::new(SystemClock),
        )
        .await?;
        listener = runtime.serve(listener).await?;
    }
}

/// The chain as the stand gives it; the key of the wallet at `wallet_address`
/// is the key of one of the stand's identities.
pub struct StandChain {
    client: reqwest::Client,
    endpoint: String,
    wallet_address: [u8; 64],
    /// The bridge's state version of the last `events` command.
    version: Mutex<String>,
    books: Option<BookCode>,
    seller_sandbox:
        std::sync::OnceLock<(Box<StandProofs>, sandbox_records::NetworkRelease, [u8; 64])>,
    /// The traced executions that `account_events` read.
    proofs: std::sync::OnceLock<Box<StandProofs>>,
}

/// K1, K2: what the deploy of a book names.
pub struct BookCode {
    pub gosh: [u8; 32],
    pub packages: k1::PackageIds,
    /// The selection of its published code.
    pub selected_code_id: [u8; 32],
}

impl StandChain {
    /// The chain whose program deploys the books that are missing (P7).
    pub fn with_books(mut self, books: BookCode) -> Self {
        self.books = Some(books);
        self
    }
    pub fn new(endpoint: String, wallet_address: [u8; 64]) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|_| "cannot build the stand client")?;
        Ok(Self {
            client,
            endpoint,
            wallet_address,
            version: Mutex::new(String::new()),
            books: None,
            seller_sandbox: std::sync::OnceLock::new(),
            proofs: std::sync::OnceLock::new(),
        })
    }

    /// W1: the ingress nonce committed by this stand command for the original wallet send.
    pub fn committed_send_nonce(&self, reply: &Value, to: &[u8; 64]) -> Option<u64> {
        let destination = hex::encode(to);
        decode_events(reply, &self.wallet_address)
            .ok()?
            .iter()
            .find(|event| {
                event.source == self.wallet_address
                    && event.name == "tee.wallet.sent"
                    && event.data["to"] == destination
            })?
            .data["nonce"]
            .as_u64()
    }

    async fn command(&self, name: &str, args: Vec<String>) -> Result<Value, String> {
        refused(self.answer(name, args, None).await?)
    }

    /// P10: the newest answer of the read `name`, which the bridge gives without
    /// waiting for a running command, as a node answers from the newest state
    /// that it has.
    async fn latest(&self, name: &str) -> Result<Value, String> {
        let command = json!({"command":name,"args":[],"latest":true});
        refused(self.post(command).await?)
    }

    async fn inspect_account(&self, account: &[u8; 64]) -> Result<Option<Value>, String> {
        let reply = self
            .answer("inspect", vec!["--account".into(), address(account)], None)
            .await?;
        if reply["status"] == "ok" {
            return Ok(Some(reply));
        }
        let error = reply["error"].as_str().unwrap_or_default();
        if error.contains("account is absent") {
            Ok(None)
        } else {
            Err(error.to_owned())
        }
    }

    /// X1, G8: the actual SHELL balance in the stand's committed account image.
    pub async fn account_balance(&self, account: &[u8; 64]) -> Option<u128> {
        let reply = self.inspect_account(account).await.ok()??;
        let balances = reply["balances"].as_object()?;
        let shell = tee_market_api::SHELL_CURRENCY_ID.to_string();
        match balances.get(&shell) {
            Some(amount) => amount.as_str()?.parse().ok(),
            None => Some(0),
        }
    }

    /// GOSH Sandbox S8.4: the storage rent state of `account` in the stand's committed state.
    async fn rent(&self, account: &[u8; 64]) -> Result<Option<crate::sandbox::Rent>, String> {
        let state = self.command("inspect", vec![]).await?;
        let accounts = state["accounts"].as_array();
        let account = address(account);
        let accounts = accounts.ok_or("invalid stand accounts")?;
        let Some(info) = accounts.iter().find(|a| a["address"] == account) else {
            return Ok(None);
        };
        let number = |value: &Value| value.as_u64().and_then(|n| n.try_into().ok());
        let due = info["storage_due_payment"].as_str();
        let unpaid = info["storage_unpaid_tx_count"].as_u64();
        let limit = &state["local_config"]["storage_unpaid_tx_freeze_threshold"];
        Ok(Some(crate::sandbox::Rent {
            last_paid: number(&info["storage_last_paid"]).ok_or("invalid stand account time")?,
            due: due
                .and_then(|due| due.parse().ok())
                .ok_or("invalid stand account debt")?,
            bytes: number(&info["canonical_byte_length"]).ok_or("invalid stand account size")?,
            frozen: unpaid
                .zip(limit.as_u64())
                .is_some_and(|(unpaid, limit)| unpaid >= limit),
        }))
    }

    async fn account_data(&self, account: [u8; 64]) -> Result<Option<Vec<u8>>, String> {
        let Some(reply) = self.inspect_account(&account).await? else {
            return Ok(None);
        };
        reply["raw_state"]
            .as_str()
            .map(hex::decode)
            .transpose()
            .map_err(|_| "invalid stand account data".into())
    }

    async fn open_extended(&self, event: &mut Event) -> Result<bool, String> {
        let Some(opening) = ExtendedStream::from_event(event.source, &event.data) else {
            return Ok(false);
        };
        let Some(init) = opening
            .load(event.source, |account| self.account_data(account))
            .await?
        else {
            return Ok(false);
        };
        event.data[S1_FIELD] = json!(hex::encode(init));
        Ok(true)
    }

    /// The stand's answer to a command; an error means that there is none.
    async fn answer(
        &self,
        name: &str,
        args: Vec<String>,
        nonce_ms: Option<u64>,
    ) -> Result<Value, String> {
        let mut command = json!({ "command": name, "args": args });
        if let Some(nonce) = nonce_ms {
            command["nonce"] = json!(nonce);
        }
        self.post(command).await
    }

    async fn post(&self, body: Value) -> Result<Value, String> {
        self.client
            .post(format!("{}/command", self.endpoint))
            .json(&body)
            .send()
            .await
            .map_err(|_| "cannot reach the stand")?
            .json()
            .await
            .map_err(|_| "invalid stand JSON".into())
    }

    /// The stand's chain time, its fuel fee and its identities. The stand has no
    /// wall clock: its chain time is the latest storage time of its accounts,
    /// as the deployment module's `local_stand` reads it; `inspect` also gives
    /// the stand's fuel limit and price.
    async fn inspect(&self) -> Result<(u64, u64, Value), String> {
        let mut state = self.command("inspect", vec![]).await?;
        let time = chain_time(&state)?;
        let fuel = state["local_config"]["max_message_execution_fuel"]
            .as_u64()
            .ok_or("invalid stand fuel limit")?;
        let per_shell = state["local_config"]["fuel_per_shell"]
            .as_u64()
            .filter(|value| *value > 0)
            .ok_or("invalid stand fuel price")?;
        Ok((time, fuel.div_ceil(per_shell), state["identities"].take()))
    }

    /// An external message that the stand identity with the wallet's key signs, with its fuel
    /// fee, which `args` gets with the identity. It runs at the stand's time, or at `made`, the
    /// second of the call's nonce, when that is later: as on the network, no block is older than
    /// a message that it runs, so the message's accept event ends it. A call's message is signed
    /// in the second of its nonce and expires 300 s after it, so it never runs after the call's
    /// `expire_at`; a deploy, which has no nonce, is signed at the stand's time (P19).
    async fn submit(
        &self,
        command: &str,
        wallet: &[u8],
        nonce_ms: Option<u64>,
        args: impl Fn(&str, u64) -> Result<Vec<String>, String>,
    ) -> Result<Value, SendError> {
        let made = nonce_ms.map(|nonce| nonce / 1000);
        loop {
            // Nothing is sent before the stand's answer is asked for.
            let (time, fee, identities) = self.inspect().await.map_err(SendError::Refused)?;
            let key = json!(hex::encode(wallet));
            let identity = ["developer", "package_owner", "user"]
                .into_iter()
                .find(|name| identities[*name] == key)
                .ok_or_else(|| {
                    SendError::Refused("the stand has no identity of this wallet".into())
                })?;
            let mut args = args(&identity.replace('_', "-"), fee).map_err(SendError::Refused)?;
            let block = time.max(made.unwrap_or(0));
            let created = made.unwrap_or(block);
            for (name, value) in [
                ("--block-time", block),
                ("--created-at", created),
                ("--expire-at", created + crate::state::EXTERNAL_EXPIRE_S),
                ("--fuel-fee-shells", fee),
            ] {
                args.extend([name.into(), value.to_string()]);
            }
            let reply = self
                .answer(command, args, nonce_ms)
                .await
                .map_err(|_| SendError::unknown())?;
            if reply["status"] == "ok" {
                return Ok(reply);
            }
            let error = native_refusal(command, &reply).ok_or_else(SendError::unknown)?;
            // The stand can reject the caller's block time before executing the message.
            // In that case explicitly reread the clock before submitting the same operation.
            if !error.contains("is before storage_last_paid")
                || self.inspect().await.map_err(SendError::Refused)?.0 == time
            {
                return Err(SendError::Refused(error.to_owned()));
            }
        }
    }

    async fn update(&self, events: Vec<Event>) -> Result<ChainUpdate, String> {
        let (time, _, _) = self.inspect().await?;
        Ok(ChainUpdate {
            events,
            block_time_ms: time * 1000,
        })
    }
}

#[async_trait]
impl Chain for StandChain {
    /// The stand signs with its own identities, so the wallet data of the stand
    /// is the wallet's 32-byte Ed25519 public key itself.
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        wallet
            .try_into()
            .map_err(|_| "the stand wallet data is a 32-byte public key".into())
    }
    fn observe_seller(
        &self,
        wallet: [u8; 64],
        key: &[u8; 32],
        release: Option<&sandbox_records::NetworkRelease>,
    ) {
        if let Some((release, service)) = release.and_then(|release| {
            crate::sandbox::service_address(release, key)
                .ok()
                .map(|service| (release, service))
        }) {
            if wallet == self.wallet_address {
                let proofs = StandProofs::new(self.endpoint.clone()).expect("stand proof reader");
                let _ = self
                    .seller_sandbox
                    .set((Box::new(proofs), *release, service));
            }
        }
    }

    async fn wallet_balance(&self, wallet: [u8; 64]) -> Option<u128> {
        self.account_balance(&wallet).await
    }

    /// Waits for a stand change after the last `events` command, then reads
    /// every event; replayed events keep their identities.
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        let after = self.version.lock().await.clone();
        if !after.is_empty() {
            self.client
                .get(format!("{}/changed", self.endpoint))
                .query(&[("after", after)])
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .map_err(|_| "stand wait failed")?;
        }
        let value = self.command("events", vec![]).await?;
        let version = value["_stand_version"]
            .as_str()
            .filter(|v| v.len() == 64 && hex::decode(v).is_ok())
            .ok_or("invalid stand version")?;
        let mut events = decode_events(&value, &self.wallet_address)?;
        for event in events
            .iter_mut()
            .filter(|e| e.name == "tee.stream.extended")
        {
            self.open_extended(event).await?;
        }
        if let Some((proofs, release, service)) = self.seller_sandbox.get() {
            let nonces = wallet_nonces(&value, &self.wallet_address)?;
            let mut opened = Vec::with_capacity(events.len());
            for (mut owned, frame) in events.into_iter().zip(value["events"].as_array().unwrap()) {
                let event = &mut owned;
                let tx = event.id[..32].try_into().unwrap();
                if event.source == self.wallet_address
                    && event.name == "tee.wallet.sent"
                    && event.data["to"] == hex::encode(service)
                {
                    let input = proofs.inbound(&tx).await?;
                    crate::sandbox::open_wallet_send(event, &input.body)?;
                }
                if event.name == crate::sandbox::ORDER_CREATED {
                    let frame = hex::decode(frame.as_str().unwrap())
                        .map_err(|_| "invalid stand event hex")?;
                    let created = proofs
                        .network
                        .event_of_frame(&[0; 32], &frame)
                        .map_err(|_| "invalid stand event frame")?;
                    if let Ok(order) =
                        crate::sandbox::verify(&created, &proofs.inbound(&tx).await?, release)
                    {
                        crate::sandbox::open_created(event, &order);
                    }
                }
                if event.source == *service && event.name == crate::sandbox::CONFIGURED {
                    // S2, M G11: as on the network, only the seller wallet's own
                    // `sandbox.configure` causes a configuration, and the native callback handler
                    // of that inbound message, the wallet's ingress nonce, names its send. The
                    // stand assigns that nonce, so it maps to the caller's like the wallet's
                    // `tee.wallet.sent`.
                    let (input, handler) = proofs.inbound_with_handler(&tx).await?;
                    let wallet = (
                        self.wallet_address[..32].try_into().unwrap(),
                        self.wallet_address[32..].try_into().unwrap(),
                    );
                    if input.source != Some(wallet)
                        || input.method_id != crate::method_id("sandbox.configure")
                    {
                        continue;
                    }
                    if let Value::Object(data) = &mut event.data {
                        // This is adapter evidence, not a value supplied by an event row.
                        data.remove("sandbox_nonce");
                        if let Some(nonce) = handler.and_then(|native| nonces.get(&native)) {
                            data.insert("sandbox_nonce".into(), json!(nonce));
                        }
                    }
                }
                opened.push(owned);
            }
            events = opened;
        }
        let update = self.update(events).await?;
        *self.version.lock().await = version.into();
        Ok(update)
    }
    /// P10: the deal's deployment and handover, from the bridge's newest
    /// answers of `events` and `inspect`. P13: these are of different reads,
    /// so the time of the read's newest block is the later of the stand time
    /// and the newest block time of the events.
    async fn lookup_deal(&self, deal: [u8; 64]) -> Result<ChainUpdate, String> {
        let value = self.latest("events").await?;
        let events = decode_events(&value, &self.wallet_address)?;
        let newest = events.iter().map(|e| e.block_time).max().unwrap_or(0);
        let mut found = Vec::new();
        for mut event in events {
            if event.source == deal && event.name == "tee.stream.handover"
                || event.name == "tee.stream.deployed"
                    && Terms::from_event(&event).is_ok_and(|terms| terms.stream == deal)
                || event.name == "tee.stream.extended"
                    && ExtendedStream::from_event(event.source, &event.data)
                        .is_some_and(|opening| opening.stream == deal)
                    && self.open_extended(&mut event).await?
            {
                found.push(event);
            }
        }
        let time = chain_time(&self.latest("inspect").await?)?.max(newest);
        Ok(ChainUpdate {
            events: found,
            block_time_ms: time * 1000,
        })
    }
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        self.account_balance(&stream).await
    }
    async fn frozen(&self, account: [u8; 64]) -> Option<bool> {
        Some(self.rent(&account).await.ok()??.frozen)
    }

    async fn idle_boost_eligible(&self, endpoint: [u8; 32], from: u64, through: u64) -> bool {
        let Some(root) = self
            .books
            .as_ref()
            .and_then(|code| k1::mining_root(&code.packages, &code.gosh))
        else {
            return false;
        };
        self.account_data(root).await.is_ok_and(|state| {
            state
                .is_some_and(|state| mining::covers_idle_interval(&state, &endpoint, from, through))
        })
    }
    /// W1: the wallet's `send`, signed by the stand identity with the
    /// wallet's key in the second of its nonce and run at the stand's time or
    /// in that second; the stand's own fuel fee is also the reserve of the
    /// message that the wallet sends.
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), SendError> {
        let args = |identity: &str, fee: u64| {
            let body = call
                .send_body(fee.into())
                .map_err(|_| "invalid wallet call")?;
            Ok(vec![
                "--address".into(),
                address(&self.wallet_address),
                "--method".into(),
                "wallet.send".into(),
                "--args-json".into(),
                // The stand adds the length of the body (G12).
                json!(format!("0x{}", hex::encode(&body[4..]))).to_string(),
                "--identity".into(),
                identity.into(),
            ])
        };
        let reply = self.submit("call", wallet, Some(nonce_ms), args).await?;
        // P19: the stand ran the message.
        decode_events(&reply, &self.wallet_address)
            .map(|_| ())
            .map_err(|_| SendError::unknown())
    }
    /// P7: the account at the model's book address, as the stand shows it.
    async fn book_account(&self, model: &str) -> Result<BookAccount, String> {
        let book = self.books.as_ref().ok_or("no code of the book")?;
        let address = k1::book(&book.packages, &book.gosh, model);
        Ok(match self.account_code(&address).await? {
            None => BookAccount::Absent,
            Some(false) => BookAccount::Uninitialized,
            Some(true) => BookAccount::Initialized,
        })
    }
    fn market(&self) -> Option<tee_market_api::Shared> {
        let code = self.books.as_ref()?;
        tee_market_api::k1::shared_from_init(&code.gosh, code.packages.as_ref())
    }

    async fn native_account(&self, account: [u8; 64]) -> Result<Option<NativeAccount>, String> {
        let Some(reply) = self.inspect_account(&account).await? else {
            return Ok(None);
        };
        if !has_code(&reply) {
            return Ok(None);
        }
        let invalid = || "invalid stand account".to_owned();
        let balance = |id: u32| match reply["balances"].get(id.to_string()) {
            Some(amount) => amount.as_str().and_then(|n| n.parse().ok()),
            None => Some(0),
        };
        let data = reply["raw_state"].as_str().map(hex::decode);
        Ok(Some(NativeAccount {
            shell: balance(tee_market_api::SHELL_CURRENCY_ID).ok_or_else(invalid)?,
            nackl: balance(tee_market_api::NACKL_CURRENCY_ID).ok_or_else(invalid)?,
            data: data.and_then(Result::ok).ok_or_else(invalid)?,
            time_ms: u64::MAX,
        }))
    }

    /// The stand proves an event with its execution trace; its wallet's handlers map to the
    /// caller's nonces like the wallet's `tee.wallet.sent`.
    async fn account_events(
        &self,
        account: [u8; 64],
        name: &str,
        from: u64,
        nonce: Option<u64>,
    ) -> Result<Vec<Event>, String> {
        if self.proofs.get().is_none() {
            let _ = self
                .proofs
                .set(Box::new(StandProofs::new(self.endpoint.clone())?));
        }
        let proofs = self.proofs.get().expect("set above");
        let reply = self.command("events", vec![]).await?;
        let nonces = wallet_nonces(&reply, &self.wallet_address)?;
        let mut events = Vec::new();
        for event in decode_events(&reply, &self.wallet_address)? {
            if event.source != account || event.name != name || event.block_time < from {
                continue;
            }
            if nonce.is_some() {
                let tx = event.id[..32].try_into().expect("a transaction hash");
                let (_, handler) = proofs.inbound_with_handler(&tx).await?;
                let handler = handler.map(|native| nonces.get(&native).copied().unwrap_or(native));
                if handler != nonce {
                    continue;
                }
            }
            events.push(event);
        }
        Ok(events)
    }

    /// The stand numbers its blocks from 1 without a gap, so its height is their seq_no.
    async fn block_seq_no(&self) -> Result<u64, String> {
        let state = self.command("inspect", vec![]).await?;
        state["height"]
            .as_u64()
            .ok_or("invalid stand height".into())
    }

    /// X1: whether the account has code, as the stand shows it.
    async fn initialized(&self, account: [u8; 64]) -> Result<bool, String> {
        Ok(self.account_code(&account).await? == Some(true))
    }
    /// P7, K2: the same approved fixed funding used by the network seller.
    async fn book_init_funding(&self) -> Result<u128, String> {
        Ok(tee_market_api::BOOK_START)
    }
    /// The stand signs each deploy with its developer identity and names the published code.
    async fn deploy_book(&self, wallet: &[u8], model: &str) -> Result<(), SendError> {
        let no_code = || SendError::Refused("no code of the book".into());
        let book = self.books.as_ref().ok_or_else(no_code)?;
        let args = |identity: &str, _| {
            if identity != "developer" {
                return Err("the stand signs no deploy with this wallet".into());
            }
            Ok(vec![
                "--selected-code-id".into(),
                hex::encode(book.selected_code_id),
                "--salt-hex".into(),
                hex::encode(k1::book_salt(model)),
                "--init-json".into(),
                json!(format!("0x{}", hex::encode(book.packages))).to_string(),
                "--owner-id".into(),
                hex::encode(book.gosh),
            ])
        };
        self.submit("deploy", wallet, None, args).await.map(|_| ())
    }
}

impl StandChain {
    /// GOSH Sandbox §2 on the stand: the committed-code external deploy of an order, `init` at
    /// `salt`, owned by `owner`. The stand signs each deploy with its developer identity, so only
    /// that identity's key deploys one (`sandbox::verify` takes the signer as the customer).
    pub async fn deploy_order(
        &self,
        wallet: &[u8],
        selected_code_id: [u8; 32],
        salt: &[u8],
        init: &[u8],
        owner: [u8; 32],
    ) -> Result<(), SendError> {
        let args = |identity: &str, _| {
            if identity != "developer" {
                return Err("the stand signs no deploy with this wallet".into());
            }
            Ok(vec![
                "--selected-code-id".into(),
                hex::encode(selected_code_id),
                "--salt-hex".into(),
                hex::encode(salt),
                "--init-json".into(),
                json!(format!("0x{}", hex::encode(init))).to_string(),
                "--owner-id".into(),
                hex::encode(owner),
            ])
        };
        self.submit("deploy", wallet, None, args).await.map(|_| ())
    }

    /// The account at `account`: `None` when the stand has none, else whether it has code. A
    /// funded address without code is an account whose selected code id is all zeros.
    pub async fn account_code(&self, account: &[u8; 64]) -> Result<Option<bool>, String> {
        Ok(self.inspect_account(account).await?.as_ref().map(has_code))
    }
}

fn has_code(account: &Value) -> bool {
    account["selected_code_id"]
        .as_str()
        .is_some_and(|id| id.bytes().any(|b| b != b'0'))
}

/// P19: the stand's text of a refused command, such as an unpaid wallet's.
/// GOSH Sandbox §§2, 5 on the stand: the events of an emitter, each with the inbound message of
/// its transaction. The stand has no blocks to prove an event from, so the bridge gives the
/// event frames of `events` and the inputs of its execution trace; an event's `tx_hash` is the
/// hash of the inbound message of its execution (`tee_event_proof::Network::inbound`). The
/// cursor is the count of the stand's events read.
pub struct StandProofs {
    stand: StandChain,
    network: tee_event_proof::Network,
    /// The traced executions read and the inbound message of each hash among them.
    inbound: Mutex<(usize, BTreeMap<[u8; 32], Traced>)>,
}

/// A traced inbound message and its native callback request handler.
type Traced = (tee_event_proof::Inbound, Option<u64>);

impl StandProofs {
    pub fn new(endpoint: String) -> Result<Self, String> {
        Ok(Self {
            stand: StandChain::new(endpoint, [0; 64])?,
            network: tee_event_proof::Network::new(None, &[])
                .map_err(|_| "invalid stand network config")?,
            inbound: Mutex::default(),
        })
    }

    /// 3.1 on the stand: the time of its newest block, the stand's chain time.
    pub async fn newest_block_time(&self) -> Result<u64, String> {
        Ok(self.stand.inspect().await?.0)
    }

    /// GOSH Sandbox §2, step 3: the SHELL balance and the storage rent state of `account` in the
    /// stand's committed state.
    pub async fn funds(
        &self,
        account: &[u8; 64],
    ) -> Result<Option<(u128, crate::sandbox::Rent)>, String> {
        let balance = self.stand.account_balance(account).await;
        Ok(balance.zip(self.rent(account).await?))
    }

    /// GOSH Sandbox S8.4: the storage rent state of `account` in the stand's committed state.
    pub async fn rent(&self, account: &[u8; 64]) -> Result<Option<crate::sandbox::Rent>, String> {
        self.stand.rent(account).await
    }

    /// M C2, S1: the successful Stream Init emitted its first funding in the same execution.
    /// Read the package and original terms from that event's inbound deploy message.
    pub async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        let book = tee_market_api::Address(book);
        let stream = tee_market_api::Address(stream);
        let (fundings, _) = self
            .proved(Some(&stream.0), Some("tee.stream.funded"), None)
            .await
            .ok()?;
        fundings.into_iter().find_map(|(event, input)| {
            let [amount] = event.fields.as_slice() else {
                return None;
            };
            if event.kind != "EXTERNAL"
                || amount.name != "amount"
                || amount.kind != "u128"
                || !input.deploy
                || input.source != Some((book.dapp_id(), book.account_id()))
                || input.destination != (stream.dapp_id(), stream.account_id())
            {
                return None;
            }
            crate::sandbox::child_init(&input.body, &book.account_id(), &counter.to_le_bytes())
        })
    }

    /// The events of `source` (any emitter if `None`) named `name` (any if `None`) after the
    /// cursor `after`, each with its inbound message, and the cursor after the last row read.
    /// An exact `tee.call.failed` read for a wallet uses the same nonce mapping as its caller.
    pub async fn proved(
        &self,
        source: Option<&[u8; 64]>,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<
        (
            Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>,
            Option<String>,
        ),
        String,
    > {
        let from = match after.as_deref() {
            None => 0,
            Some(after) => after.parse::<usize>().map_err(|_| "invalid stand cursor")?,
        };
        let reply = self.stand.command("events", vec![]).await?;
        let nonces = match (source, name) {
            (Some(wallet), Some(crate::sandbox::CALL_FAILED)) => wallet_nonces(&reply, wallet)?,
            _ => BTreeMap::new(),
        };
        let frames = reply["events"].as_array().ok_or("invalid stand events")?;
        let mut rows = Vec::new();
        for frame in frames.iter().skip(from) {
            let bytes = hex::decode(frame.as_str().ok_or("invalid stand event")?)
                .map_err(|_| "invalid stand event hex")?;
            let mut event = self
                .network
                .event_of_frame(&[0; 32], &bytes)
                .map_err(|_| "invalid stand event frame")?;
            let emitter = [
                decode_hex::<32>(&event.src_dapp_id).map_err(|_| "invalid emitter")?,
                decode_hex::<32>(&event.src_account).map_err(|_| "invalid emitter")?,
            ]
            .concat();
            if source.is_some_and(|source| emitter != source[..])
                || name.is_some_and(|name| event.event_name != name)
            {
                continue;
            }
            let tx = decode_hex::<32>(&event.tx_hash).map_err(|_| "invalid event tx_hash")?;
            let inbound = self.inbound(&tx).await?;
            if let Some(nonce) = event.fields.iter_mut().find(|field| field.name == "nonce") {
                if let Some(mapped) = nonce
                    .value
                    .as_deref()
                    .and_then(|value| value.parse::<u64>().ok())
                    .and_then(|native| nonces.get(&native))
                {
                    nonce.value = Some(mapped.to_string());
                }
            }
            rows.push((event, inbound));
        }
        Ok((rows, Some(from.max(frames.len()).to_string())))
    }

    /// The inbound message whose hash is `tx`, from the bridge's execution trace.
    async fn inbound(&self, tx: &[u8; 32]) -> Result<tee_event_proof::Inbound, String> {
        Ok(self.inbound_with_handler(tx).await?.0)
    }

    /// The inbound message whose hash is `tx` and its native callback request handler.
    async fn inbound_with_handler(&self, tx: &[u8; 32]) -> Result<Traced, String> {
        let mut known = self.inbound.lock().await;
        if let Some(inbound) = known.1.get(tx) {
            return Ok(inbound.clone());
        }
        let reply: Value = self
            .stand
            .client
            .get(format!(
                "{}/executions?after={}",
                self.stand.endpoint, known.0
            ))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| "cannot read the stand executions")?
            .json()
            .await
            .map_err(|_| "invalid stand executions")?;
        for input in reply["inputs"]
            .as_array()
            .ok_or("invalid stand executions")?
        {
            let input = hex::decode(input.as_str().unwrap_or_default()).unwrap_or_default();
            if let Some(message) = execution_message(&input) {
                if let Ok(inbound) = self.network.inbound_with_handler(message) {
                    known.1.insert(inbound.0.hash, inbound);
                }
            }
        }
        known.0 = reply["next"]
            .as_u64()
            .and_then(|next| usize::try_from(next).ok())
            .ok_or("invalid stand executions")?;
        known
            .1
            .get(tx)
            .cloned()
            .ok_or_else(|| "no inbound message of the event on the stand".to_owned())
    }
}

/// The canonical message of one traced execution's `ACMI` input (the stand's execution trace,
/// as `contracts/test_market_stand.py` `execution_message` reads it); none for another input.
fn execution_message(input: &[u8]) -> Option<&[u8]> {
    let u16_at = |at: usize| {
        input
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32_at = |at: usize| {
        input
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
    };
    if input.get(..4)? != b"ACMI" {
        return None;
    }
    let mut at = 4 + 48 + 8 + 64 + 32 + 64 + 32 + 8;
    at += 2 + 20 * usize::from(u16_at(at)?);
    at += 4 + usize::try_from(u32_at(at)?).ok()?;
    let len = usize::try_from(u32_at(at)?).ok()?;
    input.get(at + 4..at.checked_add(4 + len)?)
}

/// GOSH Sandbox §§2-5 on the stand: the chain, the seller wallet and the measured signer of the
/// seller program's Sandbox run, as `network::SandboxMarket` reaches them on a network. The
/// block production time is the stand's block interval, which its runner sets.
pub struct StandSandboxMarket {
    pub proofs: StandProofs,
    pub release: sandbox_records::NetworkRelease,
    pub runtime: Arc<Runtime>,
    pub signer: reqwest::Client,
    /// K4: the executables that open the selections of the stand's Nitro verifier contract.
    pub nitro_verifier_wasms: Vec<Vec<u8>>,
    pub clock: Arc<dyn crate::GuestClock>,
    pub block: std::time::Duration,
}

impl StandSandboxMarket {
    /// The signer at the miner's tool socket `socket`.
    pub fn signer(socket: PathBuf) -> Result<reqwest::Client, String> {
        crate::transport::miner_client(socket)
    }
}

#[async_trait]
impl crate::sandbox_run::Market for StandSandboxMarket {
    async fn orders(
        &self,
        after: Option<String>,
    ) -> Result<(Vec<crate::sandbox::VerifiedOrder>, Option<String>), String> {
        let (rows, after) = self
            .proofs
            .proved(None, Some(crate::sandbox::ORDER_CREATED), after)
            .await?;
        let orders = rows
            .iter()
            .filter_map(|(event, inbound)| {
                crate::sandbox::verify(event, inbound, &self.release).ok()
            })
            .collect();
        Ok((orders, after))
    }
    async fn order_events(
        &self,
        order: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<tee_event_proof::Event>, Option<String>), String> {
        let (rows, after) = self.proofs.proved(Some(order), None, after).await?;
        Ok((rows.into_iter().map(|(event, _)| event).collect(), after))
    }
    async fn call_failures(
        &self,
        wallet: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<tee_event_proof::Event>, Option<String>), String> {
        let (rows, after) = self
            .proofs
            .proved(Some(wallet), Some(crate::sandbox::CALL_FAILED), after)
            .await?;
        Ok((rows.into_iter().map(|(event, _)| event).collect(), after))
    }
    async fn configured(
        &self,
        service: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<tee_event_proof::Event>, Option<String>), String> {
        let (rows, after) = self
            .proofs
            .proved(Some(service), Some(crate::sandbox::CONFIGURED), after)
            .await?;
        Ok((rows.into_iter().map(|(event, _)| event).collect(), after))
    }
    async fn registration(&self, wallet: &[u8; 64]) -> Option<crate::sandbox::Registered> {
        // Security Protocol S4: the newest proved `tee.registration` of this seller wallet.
        let rows = self
            .proofs
            .proved(Some(wallet), Some(crate::sandbox::REGISTRATION), None)
            .await
            .ok()?
            .0;
        rows.iter()
            .rev()
            .find_map(|(event, _)| crate::sandbox::registration(event, wallet))
    }
    async fn buyer_wallet_init(&self, key: &[u8; 32]) -> Option<sandbox_records::Checkpoint> {
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        let wallet = sandbox_records::sbc3::wallet(network, vector, key).ok()?;
        let (rows, _) = self
            .proofs
            .proved(
                Some(&wallet),
                Some(crate::daughter_chain::ACCOUNT_INIT),
                None,
            )
            .await
            .ok()?;
        crate::daughter_chain::buyer_wallet_init(&self.release, key, &rows)
    }
    async fn current_nitro_epoch(&self) -> Option<u64> {
        use crate::daughter_chain as dc;
        let nitro = dc::verifier(&self.release, "nitro")?;
        let now = self.proofs.newest_block_time().await.ok()?;
        let mut rows = Vec::new();
        for name in [dc::ACCOUNT_INIT, dc::CODE_SELECTED] {
            rows.extend(
                self.proofs
                    .proved(Some(&nitro), Some(name), None)
                    .await
                    .ok()?
                    .0,
            );
        }
        let wasms = self.nitro_verifier_wasms.iter().map(Vec::as_slice);
        dc::nitro_epoch(&self.release, &rows, wasms, now)
    }
    async fn send(&self, call: WalletCall) -> crate::sandbox_run::Submission {
        self.runtime.sandbox_send(call).await
    }
    /// The stand's answer holds all events of the run.
    async fn executed(
        &self,
        wallet: &[u8; 64],
        (nonce, _): (u64, &[u8; 64]),
        _from: u64,
    ) -> Result<Option<bool>, String> {
        let reply = self.proofs.stand.command("events", vec![]).await?;
        let executed: Vec<_> = wallet_nonces(&reply, wallet)?.into_values().collect();
        let own = executed.contains(&nonce);
        Ok((own || executed.iter().any(|later| *later > nonce)).then_some(own))
    }
    async fn rent(&self, account: &[u8; 64]) -> Result<Option<crate::sandbox::Rent>, String> {
        self.proofs.rent(account).await
    }
    async fn funds(
        &self,
        order: &[u8; 64],
    ) -> Result<Option<(u128, crate::sandbox::Rent)>, String> {
        self.proofs.funds(order).await
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        self.proofs.newest_block_time().await
    }
    async fn sign(&self, request: Vec<u8>) -> Option<Vec<u8>> {
        let response = self
            .signer
            .post("http://miner/v1/sandbox/sign")
            .header("content-type", "application/json")
            .body(request)
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        response.bytes().await.ok().map(|bytes| bytes.to_vec())
    }
    fn now_s(&self) -> u64 {
        self.clock.now_ms() / 1000
    }
    fn block_production(&self) -> std::time::Duration {
        self.block
    }
}

fn refused(value: Value) -> Result<Value, String> {
    if value["status"] != "ok" {
        let error = value["error"].as_str().unwrap_or("stand command failed");
        return Err(error.into());
    }
    Ok(value)
}

/// P19: the local SDK reports a canonical rejection, an unmet deploy funding precondition,
/// or a committed failed execution with its native receipt. Bridge errors decide no outcome.
fn native_refusal<'a>(command: &str, reply: &'a Value) -> Option<&'a str> {
    let error = reply["error"].as_str()?;
    match reply["status"].as_str()? {
        "error"
            if error
                .strip_prefix(command)
                .is_some_and(|reason| reason.starts_with(" rejected canonical operation: ")) =>
        {
            Some(error)
        }
        "error"
            if error == "execution_failed"
                && reply["command"] == command
                && reply["state_committed"] == true
                && reply["status_code"].is_u64()
                && reply["receipt"]["message_id"]
                    .as_str()
                    .is_some_and(|id| decode_hex::<32>(id).is_ok()) =>
        {
            reply["detail"].as_str().or(Some(error))
        }
        "precondition"
            if command == "deploy"
                && reply["command"] == command
                && error == "funding_required" =>
        {
            Some(error)
        }
        _ => None,
    }
}

fn address(account: &[u8; 64]) -> String {
    format!(
        "{}:{}",
        hex::encode(&account[..32]),
        hex::encode(&account[32..])
    )
}

/// The chain time of an `inspect` answer: the latest storage time of the
/// stand's accounts.
fn chain_time(state: &Value) -> Result<u64, String> {
    let times = state["accounts"]
        .as_array()
        .ok_or("invalid stand accounts")?
        .iter()
        .map(|account| {
            account["storage_last_paid"]
                .as_u64()
                .ok_or("invalid stand account time")
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(times.into_iter().max().unwrap_or(0))
}

/// The events of a command's reply.
fn decode_events(reply: &Value, wallet: &[u8; 64]) -> Result<Vec<Event>, String> {
    let mut events = Vec::new();
    let nonces = wallet_nonces(reply, wallet)?;
    for encoded in reply["events"].as_array().ok_or("invalid stand events")? {
        let frame = encoded.as_str().ok_or("invalid stand event")?;
        let bytes = hex::decode(frame).map_err(|_| "invalid stand event hex")?;
        let mut event = decode_event(&bytes).map_err(|_| "invalid stand event frame")?;
        // The bridge records the original send's frame before replying (P19, W1).
        // A later failure of that send carries the same native nonce.
        if event.source == *wallet && event.data["nonce"].is_u64() {
            let nonce = match event.name.as_str() {
                "tee.wallet.sent" => reply["_wallet_nonces"][frame].as_u64(),
                "tee.call.failed" => event.data["nonce"]
                    .as_u64()
                    .and_then(|n| nonces.get(&n).copied()),
                _ => None,
            };
            if let Some(nonce) = nonce {
                event.data["nonce"] = json!(nonce);
            }
        }
        // M K3: the `code_store.add` input of an admitted release, which the bridge recorded for
        // the frame of its event, opens its exact `measurements`; B2, C1: the original `sell` of a
        // stored offer opens its exact endpoint and signed fields.
        if matches!(
            event.name.as_str(),
            "tee.release.admitted" | "tee.release.added" | "tee.offer.stored"
        ) {
            if let (Some(input), Value::Object(data)) =
                (reply["_linked_inputs"][frame].as_str(), &mut event.data)
            {
                data.insert("input".into(), json!(input));
            }
        }
        events.push(event);
    }
    Ok(events)
}

/// W1, G11: a mapping from actual stand-assigned nonces of this wallet to the test caller's
/// nonces. Only the original `tee.wallet.sent` frame in the bridge's reply supplies a mapping.
fn wallet_nonces(reply: &Value, wallet: &[u8; 64]) -> Result<BTreeMap<u64, u64>, String> {
    let mut nonces = BTreeMap::new();
    let Some(frames) = reply["_wallet_nonces"].as_object() else {
        return Ok(nonces);
    };
    for (frame, requested) in frames {
        let bytes = hex::decode(frame).map_err(|_| "invalid stand event hex")?;
        let event = decode_event(&bytes).map_err(|_| "invalid stand event frame")?;
        if event.source == *wallet && event.name == "tee.wallet.sent" {
            if let (Some(native), Some(requested)) =
                (event.data["nonce"].as_u64(), requested.as_u64())
            {
                nonces.insert(native, requested);
            }
        }
    }
    Ok(nonces)
}

/// One canonical stand event: its emitter, name, block time and fields as
/// the seller program reads them (`decode_field`). An event with a field
/// of another form than its rule fixes has null data, which the seller program
/// refuses as malformed; the other events still apply (P10).
fn decode_event(bytes: &[u8]) -> Result<Event, Box<dyn std::error::Error>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(8) || bytes.len() > 8 * 1024 * 1024 {
        return Err("invalid event size".into());
    }
    let segments = [bytes];
    let options = ReaderOptions {
        traversal_limit_in_words: Some(1024 * 1024),
        nesting_limit: 64,
    };
    let reader = Reader::new(SegmentArray::new(&segments), options);
    if !reader.is_canonical()? {
        return Err("noncanonical event".into());
    }
    let event = reader.get_root::<event_log_capnp::avm_event::Reader<'_>>()?;
    let dapp: [u8; 32] = event.get_src_dapp()?.try_into()?;
    let account: [u8; 32] = event.get_src_account()?.try_into()?;
    let tx: [u8; 32] = event.get_tx_hash()?.try_into()?;
    // No event the seller program reads has another name than UTF-8.
    let event_name = event.get_event_name()?.to_str().unwrap_or_default();
    let mut data = Map::new();
    let mut malformed = false;
    for field in event.get_fields()?.iter() {
        let value = match field.get_name()?.to_str() {
            Ok(name) if !data.contains_key(name) => {
                decode_field(event_name, name, field.get_value()?.which()?)?
                    .map(|value| data.insert(name.to_owned(), value))
            }
            _ => None,
        };
        if value.is_none() {
            malformed = true;
            break;
        }
    }
    Ok(Event {
        id: [tx.as_slice(), &event.get_seq().to_be_bytes()].concat(),
        source: [dapp, account].concat().try_into().expect("64 bytes"),
        name: event_name.to_owned(),
        data: if malformed {
            Value::Null
        } else {
            Value::Object(data)
        },
        block_time: u64::from(event.get_time()),
    })
}

/// A field as the seller program reads it, or none when it has another form
/// than its entry. A field without an entry is null in a kind the seller
/// program reads nowhere, and its consumer refuses it.
fn decode_field(
    event: &str,
    name: &str,
    value: event_value::WhichReader<'_>,
) -> capnp::Result<Option<Value>> {
    use event_value::{Address, BoolValue, DataValue, TextValue, U128Value, U64Value};
    Ok(match (field_form(event, name), value) {
        (Some(Form::Text), DataValue(v)) => std::str::from_utf8(v?)
            .ok()
            .filter(|v| v.is_ascii())
            .map(|v| json!(v)),
        (Some(Form::Json), DataValue(v)) => strict_json(v?).ok(),
        (Some(Form::Byte), DataValue(Ok([byte]))) => Some(json!(byte)),
        (None, U64Value(v)) => Some(json!(v)),
        (Some(Form::Amount) | None, U128Value(v)) => {
            let v = v?;
            let amount = u128::from(v.get_hi()) << 64 | u128::from(v.get_lo());
            Some(json!(amount.to_string()))
        }
        (Some(Form::Data) | None, DataValue(v)) => Some(json!(hex::encode(v?))),
        (None, TextValue(v)) => Some(json!(v?.to_str().ok())),
        (None, BoolValue(v)) => Some(json!(v)),
        (None, Address(v)) => {
            let v = v?;
            let bytes = [v.get_dapp_id()?, v.get_account_id()?].concat();
            Some(json!(hex::encode(bytes)))
        }
        (None, _) => Some(Value::Null),
        _ => None,
    })
}

/// T §9.1. Expose the exact seller socket body to the miner's stand tests.
pub fn capacity_observation(seller: &crate::Seller, seq: u64) -> serde_json::Value {
    seller.0.sale_capacity(seq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::State,
        http::Uri,
        routing::{get, post},
        Json, Router,
    };
    use sha2::{Digest, Sha256};
    use std::sync::{Arc, Mutex as StdMutex};

    /// One canonical stand event frame, as the stand's `events` gives it.
    fn frame(source: [u8; 64], seq: u32, name: &str, fields: &[(&str, Field)]) -> String {
        frame_of(source, seq, [seq as u8; 32], name, fields)
    }

    /// `frame` of the execution of the inbound message whose hash is `tx`.
    fn frame_of(
        source: [u8; 64],
        seq: u32,
        tx: [u8; 32],
        name: &str,
        fields: &[(&str, Field)],
    ) -> String {
        let mut message = capnp::message::Builder::new_default();
        let mut event = message.init_root::<event_log_capnp::avm_event::Builder<'_>>();
        event.set_src_dapp(&source[..32]);
        event.set_src_account(&source[32..]);
        event.set_tx_hash(&tx);
        event.set_time(1_000 + seq);
        event.set_seq(seq);
        event.set_kind(event_log_capnp::EventKind::External);
        event.set_event_name(name);
        let mut list = event.init_fields(fields.len() as u32);
        for (i, (name, value)) in fields.iter().enumerate() {
            let mut field = list.reborrow().get(i as u32);
            field.set_name(*name);
            let mut slot = field.init_value();
            match value {
                Field::Data(bytes) => slot.set_data_value(bytes),
                Field::U64(number) => slot.set_u64_value(*number),
                Field::U128(number) => {
                    let mut wide = slot.init_u128_value();
                    wide.set_lo(*number as u64);
                    wide.set_hi((*number >> 64) as u64);
                }
                Field::Text(text) => slot.set_text_value(*text),
                Field::Bool => slot.set_bool_value(true),
                Field::Null => slot.set_null_value(()),
                Field::I64(number) => slot.set_i64_value(*number),
                Field::I128 => slot.init_i128_value().set_lo(1),
                Field::Address([dapp, account]) => {
                    let mut address = slot.init_address();
                    address.set_dapp_id(dapp);
                    address.set_account_id(account);
                }
            }
        }
        let words = message.into_reader().canonicalize().unwrap();
        hex::encode(capnp::Word::words_to_bytes(&words))
    }
    #[derive(Clone)]
    enum Field {
        Data(Vec<u8>),
        U64(u64),
        U128(u128),
        Text(&'static str),
        Null,
        Bool,
        I64(i64),
        I128,
        Address([[u8; 32]; 2]),
    }

    use crate::state::support;

    /// A seller whose accepted `config` selects the model of `support::BOOK`,
    /// so its view reads that book (P7).
    fn test_seller() -> Seller {
        let mut seller = crate::state::test_seller();
        seller
            .configure(&serde_json::to_vec(&support::config()).unwrap())
            .unwrap();
        seller
    }

    fn decoded(source: [u8; 64], name: &str, fields: &[(&str, Field)]) -> Event {
        decode_event(&hex::decode(frame(source, 1, name, fields)).unwrap()).unwrap()
    }
    fn data(text: &str) -> Field {
        Field::Data(text.as_bytes().to_vec())
    }
    fn book_created(market: Field) -> Event {
        decoded(
            support::BOOK,
            "tee.book.created",
            &[
                ("flags", Field::U64(0)),
                ("market", market),
                (
                    "model_hash",
                    Field::Data(Sha256::digest(support::MODEL).to_vec()),
                ),
            ],
        )
    }
    /// K3: an admitted release opens with the exact `code_store.add` input that the bridge
    /// recorded for the frame of its event, and only a release event takes one.
    #[test]
    fn k3_a_release_event_takes_its_recorded_linked_input() {
        let release = |at, name| {
            frame(
                support::RELEASES,
                at,
                name,
                &[
                    ("measurements_sha256", Field::Data(vec![0; 32])),
                    ("platform", data("snp")),
                    ("release_id", Field::Data(vec![9; 32])),
                ],
            )
        };
        let pair = release(1, "tee.release.admitted");
        let unlinked = release(2, "tee.release.admitted");
        let tuning = frame(
            support::PARAMETERS,
            3,
            "tee.params.tuning",
            &[("tuning", data("{}"))],
        );
        let reply = json!({"events":[pair, unlinked, tuning],
            "_linked_inputs":{(pair.clone()):"0100000061",(tuning.clone()):"0100000061"}});
        let events = decode_events(&reply, &[9; 64]).unwrap();
        assert_eq!(events[0].data["input"], "0100000061");
        assert!(events[1].data.get("input").is_none());
        assert_eq!(events[2].data, json!({"tuning":{}}));
        let events = decode_events(&json!({"events":[pair]}), &[9; 64]).unwrap();
        assert!(events[0].data.get("input").is_none());
    }
    /// B2, C1: a stored offer opens with the exact original `sell` input that the bridge recorded
    /// for the frame of its event.
    #[test]
    fn c1_a_stored_offer_takes_its_recorded_linked_sell() {
        let stored = frame(
            support::BOOK,
            1,
            "tee.offer.stored",
            &[("seller_wallet", Field::Data(vec![7; 64]))],
        );
        let reply = json!({"events":[stored], "_linked_inputs":{(stored.clone()):"0100000061"}});
        let events = decode_events(&reply, &[9; 64]).unwrap();
        assert_eq!(events[0].data["input"], "0100000061");
    }
    /// N2: the starting tuning values.
    #[test]
    fn n5_params_tuning_reads_its_object() {
        let event = decoded(
            support::PARAMETERS,
            "tee.params.tuning",
            &[(
                "tuning",
                data(
                    r#"{"pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5},"recovery_share_percent":5,"deal_ahead":10,"rank_window_s":1800}"#,
                ),
            )],
        );
        assert_eq!(event.data["tuning"]["pause_threshold"]["margin_points"], 5);
        test_seller().observe(event).unwrap();
    }
    /// N2: the starting values of the books.
    const MARKET: &str = r#"{"offer_lifetime_s":300,"closing_s":1200,"stream_idle_s":3600,"book_keep":0,"top_up":0,"commission_bp":50,"referral_bp":0}"#;
    #[test]
    fn n5_params_market_reads_its_object() {
        let event = decoded(
            support::PARAMETERS,
            "tee.params.market",
            &[("market", data(MARKET))],
        );
        assert_eq!(event.data["market"]["offer_lifetime_s"], 300);
        test_seller().observe(event).unwrap();
    }
    /// B13: `tee.book.created` carries `model_hash` and `flags`. The seller
    /// program reads no market values from it, so a `market` field that a
    /// historical book still emits changes nothing in any form.
    #[test]
    fn b13_book_created_needs_no_market() {
        for market in [data(MARKET), data("{"), Field::Text(MARKET)] {
            test_seller().observe(book_created(market)).unwrap();
        }
    }
    /// V10: the compact JSON of the hardware identity, empty for Nitro.
    #[test]
    fn v10_verified_reads_its_hardware_identity() {
        let snp = format!(
            r#"{{"kind":"snp","chip_id":"{}","key_type":"vlek"}}"#,
            "ab".repeat(64)
        );
        for identity in [snp.as_str(), ""] {
            let event = decoded(
                support::VERIFIER,
                "tee.verified",
                &[
                    ("expires_at", Field::U64(9)),
                    ("hw_identity", data(identity)),
                    ("miner_pubkey", Field::Data(vec![3; 32])),
                    ("wallet", Field::Data(support::SELLER_WALLET.to_vec())),
                ],
            );
            assert_eq!(event.data["hw_identity"], identity);
            test_seller().observe(event).unwrap();
        }
    }
    /// G3: an amount is counted in u128, also above u64.
    #[test]
    fn g3_amounts_read_every_u128() {
        for amount in [
            0,
            7,
            u128::from(u64::MAX),
            1 << 64,
            (5 << 64) + 3,
            u128::MAX,
        ] {
            for name in ["tee.stream.funded", "tee.request.closed"] {
                let event = decoded([1; 64], name, &[("amount", Field::U128(amount))]);
                assert_eq!(event.data, json!({"amount":amount.to_string()}));
            }
            let event = decoded(
                support::STREAM,
                "tee.stream.funded",
                &[("amount", Field::U128(amount))],
            );
            test_seller().observe(event).unwrap();
        }
    }

    /// P10: every event the seller program reads (section 5.8) is refused when
    /// it is malformed, a deal's event when the deal is known or pending; an
    /// emitter that is none of the seller program's contracts is ignored.
    #[test]
    fn a_malformed_event_is_refused_by_every_consumer() {
        for (name, source) in [
            ("tee.release.admitted", support::RELEASES),
            ("tee.release.retiring", support::RELEASES),
            ("tee.challenge", support::VERIFIER),
            ("tee.verify.result", support::VERIFIER),
            ("tee.verified", support::VERIFIER),
            ("tee.machine", support::SELLER_WALLET),
            ("tee.policy", support::VERIFIER),
            ("tee.registration", support::SELLER_WALLET),
            ("tee.book.created", support::BOOK),
            ("tee.offer.stored", support::BOOK),
            ("tee.offer.deleted", support::BOOK),
            ("tee.stream.deployed", support::BOOK),
            ("tee.stream.extended", support::BOOK),
            ("tee.stream.handover", support::STREAM),
            ("tee.stream.funded", support::STREAM),
            ("tee.request.closed", support::BOOK),
            ("tee.stream.closing", support::STREAM),
            ("tee.stream.ended", support::BOOK),
            ("tee.params.tuning", support::PARAMETERS),
            ("tee.params.market", support::PARAMETERS),
        ] {
            let twice = |source| {
                let same = || ("same", Field::U64(1));
                decoded(source, name, &[same(), same()])
            };
            assert_eq!(twice(source).data, Value::Null);
            for known in [false, true] {
                let mut seller = test_seller();
                if known {
                    observe_deal(&mut seller);
                    let closing = [("ends_at", Field::U64(support::NOW))];
                    let mut event = decoded(support::STREAM, "tee.stream.closing", &closing);
                    event.id = vec![2];
                    seller.observe(event).unwrap();
                }
                let refused = seller.observe(twice(source));
                if known || source != support::STREAM {
                    let error = refused.expect_err(name);
                    assert_eq!((error.status, error.code), (400, "malformed"), "{name}");
                } else {
                    refused.expect(name);
                }
                seller.observe(twice([0x77; 64])).expect(name);
            }
        }
    }
    /// P3, P10: a pending deal has restored certificates and no deployment yet.
    #[test]
    fn a_malformed_event_of_a_pending_deal_is_refused() {
        for (name, fields) in [
            ("tee.stream.handover", [("enc", 1), ("enc", 1)]),
            ("tee.stream.funded", [("amount", 1), ("amount", 1)]),
            ("tee.stream.funded", [("a", 1), ("b", 1)]),
        ] {
            let fields = fields.map(|(name, value)| (name, Field::U64(value)));
            let event = decoded(support::STREAM, name, &fields);
            let mut seller = test_seller();
            seller.observe(event.clone()).unwrap();
            let mut seller = test_seller();
            seller
                .restore_state(
                    &json!({"unsent":[{"stream":hex::encode(support::STREAM),"n":1,
                    "method":"invoice","cert":{},"cost":"1"}]}),
                )
                .unwrap();
            assert_eq!(
                seller.observe(event).unwrap_err().code,
                "malformed",
                "{name}"
            );
        }
    }
    fn observe_deal(seller: &mut crate::Seller) {
        seller
            .observe(Event {
                id: vec![1],
                source: support::BOOK,
                name: "tee.stream.deployed".into(),
                data: support::deployed(support::STREAM),
                block_time: support::NOW,
            })
            .unwrap();
    }

    /// A field that no rule of the seller program names leaves the event as it is.
    #[test]
    fn a_field_without_an_entry_is_no_malformed_event() {
        let fields = || {
            [
                ("price", Field::U128(1 << 64)),
                ("a", Field::I64(-1)),
                ("b", Field::I128),
                ("c", Field::Address([[1; 32], [2; 32]])),
                ("d", Field::Null),
                ("order", Field::U64(3)),
            ]
        };
        let order = decoded([0x55; 64], "deploy.order", &fields());
        assert_eq!(
            order.data,
            json!({"price":"18446744073709551616","a":null,"b":null,
                "c":"01".repeat(32) + &"02".repeat(32),"d":null,"order":3})
        );
        test_seller().observe(order).unwrap();
        for name in ["tee.stream.handover", "tee.stream.funded"] {
            let mut all = fields().to_vec();
            all.push(("amount", Field::U128(5)));
            test_seller()
                .observe(decoded(support::STREAM, name, &all))
                .unwrap();
        }
    }

    /// G3, G8: the amount of a paid request counts in full above u64: the same
    /// half of the u128 range fits once and overflows the second time.
    #[test]
    fn g8_a_u128_amount_of_a_closed_request_is_counted_in_full() {
        let mut seller = test_seller();
        observe_deal(&mut seller);
        let mut closed = |n: u64| {
            let mut event = decoded(
                support::BOOK,
                "tee.request.closed",
                &[
                    ("amount", Field::U128(1 << 127)),
                    ("commission", Field::U128(39)),
                    ("input", Field::U128(9)),
                    ("n", Field::U64(n)),
                    (
                        "seller_wallet",
                        Field::Data(support::SELLER_WALLET.to_vec()),
                    ),
                    ("status", Field::U64(1)),
                    ("stream", Field::Data(support::STREAM.to_vec())),
                ],
            );
            assert_eq!(event.data["commission"], "39");
            event.id = vec![10 + n as u8];
            seller.observe(event)
        };
        closed(1).unwrap();
        // G8: a payment counts through the stream's native balance, so no
        // sum of payments is kept to overflow.
        closed(2).unwrap();
    }

    /// Each (event, field) the seller program reads, with its value from the
    /// wire; compare the list with the native field reads in the functions below.
    #[test]
    fn every_field_the_seller_program_reads_is_listed_and_decoded() {
        let bytes = || Field::Data(vec![0x31, 0xff]);
        let hexes = json!("31ff");
        let number = || Field::U64(7);
        let mut listed = std::collections::BTreeSet::new();
        for (event, field, wire, value) in [
            ("tee.params.tuning", "tuning", data("{}"), json!({})),
            ("tee.params.market", "market", data("{}"), json!({})),
            ("tee.release.admitted", "release_id", bytes(), hexes.clone()),
            (
                "tee.release.admitted",
                "measurements_sha256",
                bytes(),
                hexes.clone(),
            ),
            (
                "tee.release.admitted",
                "platform",
                data("snp"),
                json!("snp"),
            ),
            ("tee.release.retiring", "release_id", bytes(), hexes.clone()),
            ("tee.release.retiring", "retire_at", number(), json!(7)),
            (
                "tee.code.selected",
                "selected_code_id",
                bytes(),
                hexes.clone(),
            ),
            ("tee.code.selected", "code_hash", bytes(), hexes.clone()),
            ("tee.policy", "scope", data("snp:*"), json!("snp:*")),
            ("tee.policy", "effective_at", number(), json!(7)),
            ("tee.policy", "critical", Field::Data(vec![1]), json!(1)),
            ("tee.registration", "issued_at", number(), json!(7)),
            ("tee.registration", "expires_at", number(), json!(7)),
            ("tee.registration", "miner_pubkey", bytes(), hexes.clone()),
            ("tee.registration", "release_id", bytes(), hexes.clone()),
            ("tee.registration", "platform", data("snp"), json!("736e70")),
            ("tee.registration", "wallet_pubkey", bytes(), hexes.clone()),
            (
                "tee.registration",
                "tls_spki_sha256",
                bytes(),
                hexes.clone(),
            ),
            ("tee.challenge", "caller", bytes(), hexes.clone()),
            ("tee.challenge", "nonce", bytes(), hexes.clone()),
            ("tee.challenge", "expires_at", number(), json!(7)),
            ("tee.verifier.times", "challenge_s", number(), json!(7)),
            ("tee.verified", "miner_pubkey", bytes(), hexes.clone()),
            ("tee.verified", "hw_identity", data("{}"), json!("{}")),
            ("tee.machine", "hw_identity", bytes(), hexes.clone()),
            ("tee.machine", "nitro_epoch", number(), json!(7)),
            ("tee.verify.result", "caller", bytes(), hexes.clone()),
            ("tee.verify.result", "code", number(), json!(7)),
            ("tee.wallet.sent", "nonce", number(), json!(7)),
            (
                "tee.call.failed",
                "to",
                Field::Address([[1; 32], [2; 32]]),
                json!("01".repeat(32) + &"02".repeat(32)),
            ),
            ("tee.call.failed", "nonce", number(), json!(7)),
            ("tee.call.failed", "status", number(), json!(7)),
            ("tee.book.created", "model_hash", bytes(), hexes.clone()),
            ("tee.offer.stored", "seller_wallet", bytes(), hexes.clone()),
            ("tee.offer.stored", "miner_pubkey", bytes(), hexes.clone()),
            ("tee.offer.stored", "signed_at", number(), json!(7)),
            ("tee.offer.stored", "provider", data("a"), json!("61")),
            ("tee.offer.deleted", "seller_wallet", bytes(), hexes.clone()),
            ("tee.offer.deleted", "provider", data("a"), json!("61")),
            ("tee.offer.deleted", "signed_at", number(), json!(7)),
            ("tee.stream.deployed", "terms", bytes(), hexes.clone()),
            ("tee.stream.extended", "counter", number(), json!(7)),
            (
                "tee.stream.extended",
                "init_data_hash",
                Field::Data(vec![3; 32]),
                json!("03".repeat(32)),
            ),
            ("tee.stream.extended", "mask", Field::U64(3), json!(3)),
            (
                "tee.stream.extended",
                "stream",
                Field::Address([[1; 32], [2; 32]]),
                json!("01".repeat(32) + &"02".repeat(32)),
            ),
            ("tee.stream.funded", "amount", Field::U128(7), json!("7")),
            ("tee.stream.closing", "ends_at", number(), json!(7)),
            ("tee.request.closed", "stream", bytes(), hexes.clone()),
            (
                "tee.request.closed",
                "seller_wallet",
                bytes(),
                hexes.clone(),
            ),
            ("tee.request.closed", "n", number(), json!(7)),
            ("tee.request.closed", "status", number(), json!(7)),
            ("tee.request.closed", "amount", Field::U128(7), json!("7")),
            ("tee.stream.ended", "stream", bytes(), hexes.clone()),
            ("tee.stream.ended", "seller_wallet", bytes(), hexes.clone()),
            ("tee.stream.failed", "stream", bytes(), hexes.clone()),
        ] {
            let event_data = decoded([1; 64], event, &[(field, wire)]).data;
            assert_eq!(event_data, json!({field:value}), "{event} {field}");
            listed.insert((event, field));
        }
        let state = include_str!("state.rs");
        let opening = include_str!("stream_opening.rs");
        let between = |source: &'static str, from: &str, to: &str| {
            let text = &source[source.find(from).expect("start")..];
            &text[..text.find(to).expect("end")]
        };
        let mut read = std::collections::BTreeSet::new();
        for (text, first) in [
            (
                between(state, "fn apply(&mut self, event: &Event)", "fn resume("),
                "",
            ),
            (between(state, "fn apply_event(&self", "fn deployed("), ""),
            (
                between(state, "fn deployed(&self", "fn deal_or_keep("),
                "tee.stream.deployed",
            ),
            (
                between(
                    state,
                    "pub(crate) fn from_event(event: &Event)",
                    "fn parse(book",
                ),
                "tee.stream.deployed",
            ),
            (
                between(opening, "pub fn from_event(", "pub fn terms("),
                "tee.stream.extended",
            ),
        ] {
            let mut event = first;
            for line in text.lines() {
                let line = line.trim();
                if line.starts_with("\"tee.") {
                    event = line.split('"').nth(1).unwrap();
                }
                for mark in ["data, \"", "data[\"", "data.get(\""] {
                    for rest in line.split(mark).skip(1) {
                        read.insert((event, rest.split('"').next().unwrap()));
                    }
                }
            }
        }
        assert_eq!(read, listed);
    }

    /// A name that is not UTF-8 stops no read: the event with such a name is
    /// ignored, and one with such a field name is malformed.
    #[test]
    fn a_name_that_is_not_utf8_stops_no_read() {
        let broken = |name: &str, fields: &[(&str, Field)], from: &str| {
            let mut bytes = hex::decode(frame(support::STREAM, 1, name, fields)).unwrap();
            let at = bytes
                .windows(from.len())
                .position(|part| part == from.as_bytes())
                .unwrap();
            bytes[at] = 0xff;
            decode_event(&bytes).unwrap()
        };
        let event = broken("tee.stream.funded", &[], "tee.stream.funded");
        assert_eq!(event.name, "");
        test_seller().observe(event).unwrap();
        let event = broken("tee.stream.funded", &[("amount", Field::U128(1))], "amount");
        assert_eq!(event.data, Value::Null);
        let mut seller = test_seller();
        observe_deal(&mut seller);
        assert!(seller.observe(event).is_err());
    }

    /// P10: an event whose field has another form than its rule fixes is
    /// refused as malformed, and the events beside it still read.
    #[test]
    fn events_of_another_form_are_malformed() {
        let refused = |event: Event| {
            assert_eq!(event.data, Value::Null, "{}", event.name);
            let mut seller = test_seller();
            observe_deal(&mut seller);
            let error = seller.observe(event).unwrap_err();
            assert_eq!((error.status, error.code), (400, "malformed"));
        };
        for (name, field) in [
            ("tee.params.tuning", "tuning"),
            ("tee.params.market", "market"),
        ] {
            for value in [
                data("{"),
                data(r#"{"a":1,"a":1}"#),
                data(""),
                Field::Text("[]"),
                Field::U64(1),
                Field::Null,
            ] {
                refused(decoded(support::PARAMETERS, name, &[(field, value)]));
            }
        }
        for value in [
            Field::Data(vec![0x12]),
            Field::Text("12"),
            Field::Null,
            Field::U64(12),
            Field::I64(12),
            Field::I128,
            Field::Address([[1; 32], [2; 32]]),
        ] {
            refused(decoded(
                support::STREAM,
                "tee.stream.funded",
                &[("amount", value)],
            ));
        }
        for (value, read) in [
            (Field::Null, Value::Null),
            (Field::I64(1), Value::Null),
            (Field::I128, Value::Null),
            (
                Field::Address([[1; 32], [2; 32]]),
                json!("01".repeat(32) + &"02".repeat(32)),
            ),
        ] {
            let event = decoded(
                support::SELLER_WALLET,
                "tee.registration",
                &[("issued_at", value)],
            );
            assert_eq!(event.data, json!({ "issued_at": read }));
            assert_eq!(test_seller().observe(event).unwrap_err().code, "malformed");
        }
        for (name, source, field) in [
            ("tee.release.admitted", support::RELEASES, "platform"),
            ("tee.policy", support::VERIFIER, "scope"),
            ("tee.policy", support::VERIFIER, "critical"),
            ("tee.verified", support::VERIFIER, "hw_identity"),
            ("tee.request.closed", support::BOOK, "amount"),
        ] {
            for value in [Field::Text("1"), Field::Null, Field::Bool] {
                refused(decoded(source, name, &[(field, value)]));
            }
        }
        refused(decoded(
            support::VERIFIER,
            "tee.policy",
            &[("critical", Field::U64(1))],
        ));
        refused(decoded(
            support::VERIFIER,
            "tee.policy",
            &[("critical", Field::Data(vec![0, 1]))],
        ));
        refused(decoded(
            support::VERIFIER,
            "tee.policy",
            &[("scope", Field::Data(vec![0xc3, 0xa9]))],
        ));
    }

    type Seen = Arc<StdMutex<Vec<Value>>>;

    /// A stand bridge: `events` gives `events`, `call` `caused`, `inspect` a
    /// stand time of 1,234 s, and `/changed` answers at once.
    async fn bridge(
        events: Vec<String>,
        caused: Vec<String>,
    ) -> (String, Seen, tokio::task::JoinHandle<()>) {
        bridge_with_accounts(events, caused, BTreeMap::new()).await
    }

    async fn bridge_with_accounts(
        events: Vec<String>,
        caused: Vec<String>,
        accounts: BTreeMap<String, String>,
    ) -> (String, Seen, tokio::task::JoinHandle<()>) {
        let seen: Seen = Arc::default();
        let accounts = Arc::new(accounts);
        let app = Router::new()
            .route(
                "/command",
                post(move |State(seen): State<Seen>, Json(body): Json<Value>| {
                    let (events, caused, accounts) = (events.clone(), caused.clone(), accounts.clone());
                    async move {
                        seen.lock().unwrap().push(body.clone());
                        Json(match body["command"].as_str() {
                            Some("events") => {
                                let mut reply = json!({"status":"ok","events":events,
                                    "_stand_version":"11".repeat(32)});
                                let nonce = seen
                                    .lock()
                                    .unwrap()
                                    .iter()
                                    .find_map(|command| command["nonce"].as_u64());
                                if let Some(nonce) = nonce {
                                    reply["_wallet_nonces"] = Value::Object(
                                        caused.into_iter().map(|frame| (frame, json!(nonce))).collect(),
                                    );
                                }
                                reply
                            }
                            Some("inspect") if body["args"][0] == "--account" => {
                                match accounts.get(body["args"][1].as_str().unwrap()) {
                                    Some(state) => json!({"status":"ok","raw_state":state}),
                                    None => json!({"status":"error","error":"account is absent"}),
                                }
                            }
                            Some("inspect") => json!({"status":"ok",
                                "identities":{"package_owner":"06".repeat(32),"developer":"07".repeat(32)},
                                "accounts":[{"address":address(&[3; 64]),"storage_last_paid":1_000},
                                    {"address":address(&[4; 64]),"storage_last_paid":1_234}],
                                "local_config":{"max_message_execution_fuel":10_000,"fuel_per_shell":3}}),
                            _ => json!({"status":"ok","events":caused}),
                        })
                    }
                }),
            )
            .route(
                "/changed",
                get(
                    |State(seen): State<Seen>, uri: Uri| async move {
                        seen.lock().unwrap().push(json!(uri.query()));
                        Json(json!({"version":"22".repeat(32)}))
                    },
                ),
            )
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (endpoint, seen, server)
    }

    /// T §15, market P17: the events come from the stand's `events`, after a
    /// `/changed` wait from the second read on, with the fields of market
    /// §3.1 in the form the seller program reads, and the chain time is
    /// the stand time of `inspect`.
    #[tokio::test]
    async fn events_come_from_the_stand_with_the_market_field_forms() {
        let (releases, verifier) = ([7; 64], [8; 64]);
        let events = vec![
            frame(
                releases,
                1,
                "tee.release.admitted",
                &[
                    ("measurements_sha256", Field::Data(vec![0x34; 32])),
                    ("platform", Field::Data(b"snp".to_vec())),
                    ("release_id", Field::Data(vec![0x12; 32])),
                ],
            ),
            frame(
                verifier,
                2,
                "tee.policy",
                &[
                    ("critical", Field::Data(vec![1])),
                    ("effective_at", Field::U64(900)),
                    ("scope", Field::Data(b"snp:*:*".to_vec())),
                ],
            ),
        ];
        let (endpoint, seen, server) = bridge(events, Vec::new()).await;
        let chain = StandChain::new(endpoint, [9; 64]).unwrap();
        let update = chain.next_events().await.unwrap();
        assert_eq!(update.block_time_ms, 1_234_000);
        let [release, policy] = update.events.as_slice() else {
            panic!("two events")
        };
        assert_eq!(
            (release.source, release.name.as_str(), release.block_time),
            (releases, "tee.release.admitted", 1_001)
        );
        assert_eq!(
            release.data,
            json!({"measurements_sha256":"34".repeat(32),"platform":"snp","release_id":"12".repeat(32)})
        );
        assert_eq!(
            (policy.source, policy.name.as_str()),
            (verifier, "tee.policy")
        );
        assert_eq!(
            policy.data,
            json!({"critical":1,"effective_at":900,"scope":"snp:*:*"})
        );
        assert_ne!(release.id, policy.id);
        let again = chain.next_events().await.unwrap();
        assert_eq!(
            again
                .events
                .iter()
                .map(|e| e.id.clone())
                .collect::<Vec<_>>(),
            update
                .events
                .iter()
                .map(|e| e.id.clone())
                .collect::<Vec<_>>(),
            "a replayed event keeps its identity"
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0], json!({"command":"events","args":[]}));
        assert_eq!(seen[2], json!(format!("after={}", "11".repeat(32))));
        assert_eq!(seen[3], json!({"command":"events","args":[]}));
        server.abort();
    }

    /// P10: the read of a deal on a request path takes the bridge's newest
    /// answers of `events` and `inspect`, which wait for no running command,
    /// and keeps that deal's deployment and handover.
    #[tokio::test]
    async fn a_deal_is_read_from_the_newest_answers_of_the_stand() {
        let (deal, other) = (
            support::stream_address(support::BOOK, 5),
            support::stream_address(support::BOOK, 6),
        );
        let deployed = |stream: [u8; 64], seq| {
            let terms = Field::Data(
                hex::decode(support::deployed(stream)["terms"].as_str().unwrap()).unwrap(),
            );
            frame(
                support::BOOK,
                seq,
                "tee.stream.deployed",
                &[("terms", terms)],
            )
        };
        let handover = |stream, seq| {
            let enc = Field::Data(vec![1; 32]);
            frame(stream, seq, "tee.stream.handover", &[("enc", enc)])
        };
        let events = vec![
            deployed(deal, 1),
            handover(deal, 2),
            deployed(other, 3),
            handover(other, 4),
        ];
        let (endpoint, seen, server) = bridge(events, Vec::new()).await;
        let chain = StandChain::new(endpoint, [9; 64]).unwrap();
        let update = chain.lookup_deal(deal).await.unwrap();
        assert_eq!(update.block_time_ms, 1_234_000);
        let read: Vec<_> = update
            .events
            .iter()
            .map(|e| (e.source, e.name.as_str()))
            .collect();
        assert_eq!(
            read,
            [
                (support::BOOK, "tee.stream.deployed"),
                (deal, "tee.stream.handover")
            ]
        );
        let latest = |name: &str| json!({"command":name,"args":[],"latest":true});
        assert_eq!(*seen.lock().unwrap(), [latest("events"), latest("inspect")]);
        server.abort();
    }

    /// X11.1 and P10: a covered deploy on the stand is opened from its exact v8 Stream state.
    #[tokio::test]
    async fn a_covered_deal_is_opened_in_the_stand_view_and_lookup() {
        use tee_market_api::{Address, CoveredTerms, Encode, Prices, StreamState, StreamTerms};

        let stream = support::STREAM;
        let s1 = StreamTerms {
            model_hash: Sha256::digest(support::MODEL).into(),
            buyer_wallet: Address(support::BUYER_WALLET),
            buyer_pubkey: support::buyer().verifying_key().to_bytes(),
            buyer_box_pubkey: support::BUYER_BOX,
            seller: tee_market_api::Seller {
                wallet: Address(support::SELLER_WALLET),
                miner_pubkey: support::miner_key(),
                tls_spki_sha256: support::TLS,
                prices: Prices {
                    input: 1_000_000,
                    cached: 250_000,
                    output: 2_000_000,
                },
                context_length: 100,
                provider: support::PROVIDER.as_bytes().to_vec(),
            },
            closing_s: 1200,
            stream_idle_s: 3600,
            commission_bp: 50,
            deal_money: 1_000_000,
            handover_backing: support::DEAL_NETWORK_FEE,
            protected: None,
            covered: Some(CoveredTerms {
                lease: Address([0x83; 64]),
                beneficiary: Address([0x84; 64]),
                authorization_id: [0x85; 32],
                referral_bp: 50,
                lease_ends_at: 3000,
            }),
        };
        let init = tee_market_api::k1::stream_init(&s1);
        let state = StreamState {
            terms: s1,
            last_activity: 1000,
            ends_at: 0,
            done: false,
            handover_sent: true,
            funded: 1_000_000,
            paid: 0,
            epoch: Default::default(),
            low: 0,
            window: [0; tee_market_api::WINDOW_BYTES],
            remaining_allocations: None,
        };
        let raw_state = [&[tee_market_api::ROLE_STREAM], state.to_bytes().as_slice()].concat();
        let extended = |seq, mask| {
            frame(
                support::BOOK,
                seq,
                "tee.stream.extended",
                &[
                    ("counter", Field::U64(1)),
                    (
                        "init_data_hash",
                        Field::Data(tee_market_api::blake3::hash(&init).to_vec()),
                    ),
                    ("mask", Field::U64(mask)),
                    (
                        "stream",
                        Field::Address([
                            stream[..32].try_into().unwrap(),
                            stream[32..].try_into().unwrap(),
                        ]),
                    ),
                ],
            )
        };
        let events = vec![extended(1, 2), extended(2, 3), extended(3, 6)];
        let (endpoint, _, server) = bridge_with_accounts(
            events,
            Vec::new(),
            BTreeMap::from([(address(&stream), hex::encode(raw_state))]),
        )
        .await;
        let chain = StandChain::new(endpoint, support::SELLER_WALLET).unwrap();
        let view = chain.next_events().await.unwrap();
        let lookup = chain.lookup_deal(stream).await.unwrap();
        let [event] = lookup.events.as_slice() else {
            panic!("the deal lookup requires the one matching S1 opening");
        };
        assert_eq!(event.name, "tee.stream.extended");
        assert_eq!(event.data["s1"], hex::encode(init));
        assert_eq!(event.id, view.events[0].id);
        let mut seller = test_seller();
        seller
            .apply_read(lookup.block_time_ms, lookup.block_time_ms, lookup.events)
            .unwrap();
        let (_, book, provider, model) = seller.0.deal_parties(&stream).expect("opened deal");
        assert_eq!(
            (book, provider.as_str(), model.as_str()),
            (support::BOOK, support::PROVIDER, support::MODEL)
        );
        server.abort();
    }

    /// P13: the newest answers of `events` and `inspect` are of different
    /// reads, so a deal's read has the time of its newest block, also when
    /// that is the block of an event newer than the stand time of `inspect`.
    #[tokio::test]
    async fn a_deal_read_has_the_time_of_its_newest_event() {
        let deal = support::stream_address(support::BOOK, 5);
        let terms =
            Field::Data(hex::decode(support::deployed(deal)["terms"].as_str().unwrap()).unwrap());
        let enc = Field::Data(vec![1; 32]);
        let events = vec![
            frame(support::BOOK, 1, "tee.stream.deployed", &[("terms", terms)]),
            // At 1_235, after the stand time 1_234 of `inspect`.
            frame(deal, 235, "tee.stream.handover", &[("enc", enc)]),
        ];
        let (endpoint, _, server) = bridge(events, Vec::new()).await;
        let chain = StandChain::new(endpoint, [9; 64]).unwrap();
        let update = chain.lookup_deal(deal).await.unwrap();
        assert_eq!(update.events.len(), 2);
        assert_eq!(update.block_time_ms, 1_235_000);
        server.abort();
    }

    /// W1, G12: a wallet call is the wallet's `send`, signed by the stand
    /// identity with the wallet's key, at the stand time of `inspect` and with
    /// the stand's own fuel fee, which is also the fuel of the message.
    #[tokio::test]
    async fn a_wallet_call_is_the_wallets_send() {
        let (endpoint, seen, server) = bridge(Vec::new(), Vec::new()).await;
        let chain =
            StandChain::new(endpoint, [[1; 32], [2; 32]].concat().try_into().unwrap()).unwrap();
        let call = WalletCall {
            to: [[3; 32], [4; 32]].concat().try_into().unwrap(),
            method: "withdraw".into(),
            body: json!({"provider":"https://a.example"}),
            value: 5,
        };
        chain.wallet_send(&[6; 32], 1_234_000, call).await.unwrap();
        let seen = seen.lock().unwrap().clone();
        let method = blake3::hash(b"market.withdraw");
        let send = [
            &[[3; 32], [4; 32]].concat()[..],
            &method.as_bytes()[..8],
            &1u32.to_le_bytes(),
            &2u32.to_le_bytes(),
            // The carried 5 and the Book's tariff, once.
            &(5 + tee_market_api::BOOK_FEE).to_le_bytes(),
            &3_334u128.to_le_bytes(),
            &40u32.to_le_bytes(),
            &36u32.to_le_bytes(),
            // M G12: `withdraw` names the endpoint by its SHA-256.
            &32u32.to_le_bytes(),
            &Sha256::digest(b"https://a.example")[..],
        ]
        .concat();
        assert_eq!(
            seen[1],
            json!({"command":"call","nonce":1_234_000,"args":[
                "--address",format!("{}:{}", "01".repeat(32), "02".repeat(32)),
                "--method","wallet.send",
                "--args-json",json!(format!("0x{}", hex::encode(send))).to_string(),
                "--identity","package-owner",
                "--block-time","1234","--created-at","1234","--expire-at","1534",
                "--fuel-fee-shells","3334"]})
        );
        server.abort();
    }

    /// P19: a wallet call made in a second later than the stand time runs in a
    /// block of that second, as on the network, where no block is older than a
    /// message that it runs, so the call's accept event ends it; one made
    /// earlier runs at the stand time. Either is signed in the second of its
    /// nonce and expires 300 s after it.
    #[tokio::test]
    async fn p19_a_wallet_call_runs_in_no_block_older_than_its_nonce() {
        let (endpoint, seen, server) = bridge(Vec::new(), Vec::new()).await;
        let chain =
            StandChain::new(endpoint, [[1; 32], [2; 32]].concat().try_into().unwrap()).unwrap();
        let call = WalletCall {
            to: [[3; 32], [4; 32]].concat().try_into().unwrap(),
            method: "withdraw".into(),
            body: json!({"provider":"https://a.example"}),
            value: 0,
        };
        for nonce_ms in [1_300_999, 1_000_000] {
            let sent = chain.wallet_send(&[6; 32], nonce_ms, call.clone());
            sent.await.unwrap();
        }
        // The values of `--block-time`, `--created-at` and `--expire-at`.
        let times: Vec<_> = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|command| command["command"] == "call")
            .map(|command| [9, 11, 13].map(|index| command["args"][index].clone()))
            .collect();
        let at = |block: u64, created: u64| {
            [block, created, created + 300].map(|time| json!(time.to_string()))
        };
        assert_eq!(times, [at(1300, 1300), at(1234, 1000)]);
        server.abort();
    }

    /// P19: a message signed for a nonce expires with the call's `expire_at`,
    /// so once the stand's time is past it the stand refuses it, as the node
    /// does, and it never runs after it.
    #[tokio::test]
    async fn p19_a_message_never_runs_after_the_expire_at_of_its_nonce() {
        let ran: Seen = Arc::default();
        let app = Router::new()
            .route(
                "/command",
                post(|State(ran): State<Seen>, Json(body): Json<Value>| async move {
                    if body["command"] == "inspect" {
                        return Json(json!({"status":"ok",
                            "identities":{"package_owner":"06".repeat(32)},
                            "accounts":[{"address":address(&[3; 64]),"storage_last_paid":2_000}],
                            "local_config":{"max_message_execution_fuel":10_000,"fuel_per_shell":3}}));
                    }
                    let args = body["args"].as_array().unwrap().clone();
                    let at = |name: &str| {
                        let index = args.iter().position(|arg| arg == name).unwrap();
                        args[index + 1].as_str().unwrap().parse::<u64>().unwrap()
                    };
                    // The stand's external ingress refuses an expired message.
                    if at("--block-time") > at("--expire-at") {
                        let error = "call rejected canonical operation: local external ingress rejection: MessageExpired";
                        return Json(json!({"status":"error","error":error}));
                    }
                    ran.lock().unwrap().push(json!(at("--block-time")));
                    Json(json!({"status":"ok","events":[]}))
                }),
            )
            .with_state(ran.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let chain =
            StandChain::new(endpoint, [[1; 32], [2; 32]].concat().try_into().unwrap()).unwrap();
        let call = WalletCall {
            to: support::STREAM,
            method: "close".into(),
            body: json!({"reason":0}),
            value: 0,
        };
        // The call's `expire_at` is 1,300, the stand's time 2,000.
        let sent = chain.wallet_send(&[6; 32], 1_000_000, call).await;
        assert!(matches!(sent, Err(SendError::Refused(text)) if text.contains("MessageExpired")));
        assert!(ran.lock().unwrap().is_empty());
        server.abort();
    }

    /// P19: the stand answers a refused command with its text, so a send that
    /// the wallet cannot pay carries the node's text.
    #[tokio::test]
    async fn p19_a_send_that_the_wallet_cannot_pay_carries_the_nodes_text() {
        let app = Router::new().route(
            "/command",
            post(|Json(body): Json<Value>| async move {
                if body["command"] == "inspect" {
                    let state = json!({"status":"ok","identities":{"package_owner":"06".repeat(32)},
                        "accounts":[{"address":address(&[3; 64]),"storage_last_paid":1_234}],
                        "local_config":{"max_message_execution_fuel":10_000,"fuel_per_shell":3}});
                    return (axum::http::StatusCode::OK, Json(state));
                }
                let error = format!(
                    "call rejected canonical operation: {}",
                    crate::state::UNPAID
                );
                let refused = json!({"status":"error","error":error});
                (axum::http::StatusCode::BAD_REQUEST, Json(refused))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let chain =
            StandChain::new(endpoint, [[1; 32], [2; 32]].concat().try_into().unwrap()).unwrap();
        let call = WalletCall {
            to: support::STREAM,
            method: "close".into(),
            body: json!({"reason":0}),
            value: 0,
        };
        let error = chain.wallet_send(&[6; 32], 99_000_000, call).await;
        assert!(
            matches!(error, Err(SendError::Refused(text)) if text.contains(crate::state::UNPAID))
        );
        server.abort();
    }

    #[tokio::test]
    async fn p19_a_bridge_error_leaves_the_original_send_unknown() {
        let sent: Seen = Arc::default();
        let app = Router::new()
            .route(
                "/command",
                post(|State(sent): State<Seen>, Json(body): Json<Value>| async move {
                    if body["command"] == "inspect" {
                        let state = json!({"status":"ok","identities":{"package_owner":"06".repeat(32)},
                            "accounts":[{"storage_last_paid":1_234}],
                            "local_config":{"max_message_execution_fuel":10_000,"fuel_per_shell":3}});
                        return (axum::http::StatusCode::OK, Json(state));
                    }
                    sent.lock().unwrap().push(body);
                    let error = json!({"status":"error","error":"the stand command timed out"});
                    (axum::http::StatusCode::BAD_REQUEST, Json(error))
                }),
            )
            .with_state(sent.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let chain = StandChain::new(endpoint, support::SELLER_WALLET).unwrap();
        let call = WalletCall {
            to: support::STREAM,
            method: "stream.close".into(),
            body: json!({"reason":0}),
            value: 0,
        };

        let result = chain.wallet_send(&[6; 32], 1_234_000, call).await;
        assert_eq!(result, Err(SendError::unknown()));
        assert_eq!(sent.lock().unwrap().len(), 1);
        server.abort();
    }

    #[test]
    fn p19_a_committed_stand_failure_identifies_the_original_execution() {
        let mut reply = json!({
            "status":"error", "command":"call", "error":"execution_failed",
            "state_committed":true, "status_code":1006, "detail":"closed",
            "receipt":{"message_id":"11".repeat(32),"charged_shells":"3"}
        });
        assert_eq!(native_refusal("call", &reply), Some("closed"));
        reply["receipt"] = Value::Null;
        assert_eq!(native_refusal("call", &reply), None);
    }

    /// P19, G11: the seller wallet's two events in its contract's own form,
    /// `tee.wallet.sent{nonce u64, to address, value u128}` and
    /// `tee.call.failed{nonce u64, status u64, to address}`, of a `close`
    /// that its stream refused with `VM_ACCOUNT_FROZEN`: the close goes out
    /// again at the first newer block after the stream's next event.
    #[test]
    fn p19_the_wallets_events_in_its_contracts_form_send_a_refused_close_again() {
        let mut s = test_seller();
        let clock = crate::state::MemoryClock::default();
        let block_ms = support::NOW * 1000;
        let stream = support::STREAM;
        let close = WalletCall {
            to: stream,
            method: "close".into(),
            body: json!({"reason":0}),
            value: 0,
        };
        let nonce = block_ms + 1;
        let to = || {
            Field::Address([
                stream[..32].try_into().unwrap(),
                stream[32..].try_into().unwrap(),
            ])
        };
        let events = [
            (
                support::SELLER_WALLET,
                "tee.wallet.sent",
                vec![
                    ("nonce", Field::U64(nonce)),
                    ("to", to()),
                    ("value", Field::U128(0)),
                ],
            ),
            (
                support::SELLER_WALLET,
                "tee.call.failed",
                vec![
                    ("nonce", Field::U64(nonce)),
                    ("status", Field::U64(12)),
                    ("to", to()),
                ],
            ),
            (stream, "tee.unused", vec![]),
        ];
        let events = (1..).zip(events).map(|(seq, (source, name, fields))| {
            decode_event(&hex::decode(frame(source, seq, name, &fields)).unwrap()).unwrap()
        });
        s.0.apply_update(block_ms, Vec::new(), &clock).unwrap();
        s.0.flight_sent(&close, nonce);
        s.0.apply_update(block_ms, events.collect(), &clock)
            .unwrap();
        let wallet = |s: &mut Seller| -> Vec<WalletCall> {
            let actions = s.tick().into_iter();
            actions
                .filter_map(|action| match action {
                    crate::Action::Wallet(call) => Some(call),
                    _ => None,
                })
                .collect()
        };
        assert!(wallet(&mut s).is_empty(), "the same block");
        s.0.apply_update(block_ms + 1000, Vec::new(), &clock)
            .unwrap();
        let again = wallet(&mut s);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].send_body(1).unwrap(), close.send_body(1).unwrap());
    }

    /// P7, K1, K2: the deploy of a book names its published code, the salt of its model, the
    /// package ids and the GOSH DApp, and the seller's key signs it.
    #[tokio::test]
    async fn a_book_is_deployed_with_the_sellers_key() {
        let (endpoint, seen, server) = bridge(Vec::new(), Vec::new()).await;
        let chain = StandChain::new(endpoint, [9; 64]).unwrap();
        assert!(chain.deploy_book(&[7; 32], "canonical").await.is_err());
        let chain = chain.with_books(BookCode {
            gosh: [0x0a; 32],
            packages: k1::PackageIds::Legacy([0x0b; 320]),
            selected_code_id: [0x0c; 32],
        });
        assert!(chain.deploy_book(&[6; 32], "canonical").await.is_err());
        seen.lock().unwrap().clear();
        chain.deploy_book(&[7; 32], "canonical").await.unwrap();
        let salt = [&b"market.book"[..], &Sha256::digest("canonical"), &[0; 8]].concat();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen[1],
            json!({"command":"deploy","args":[
                "--selected-code-id","0c".repeat(32),
                "--salt-hex",hex::encode(salt),
                "--init-json",json!(format!("0x{}", "0b".repeat(320))).to_string(),
                "--owner-id","0a".repeat(32),
                "--block-time","1234","--created-at","1234","--expire-at","1534",
                "--fuel-fee-shells","3334"]})
        );
        assert_eq!(seen.len(), 2);
        server.abort();
    }

    /// P7: the book's account as the stand's `inspect --account` shows it: an error naming an
    /// absent account, a funded address without code (selected code id all zeros), or code.
    #[tokio::test]
    async fn a_funded_book_without_code_is_uninitialized() {
        let app = Router::new().route(
            "/command",
            post(|Json(body): Json<Value>| async move {
                let account = body["args"][1].as_str().unwrap_or_default().to_owned();
                Json(match account.as_bytes().first() {
                    Some(b'a') => json!({"status":"error",
                        "error":format!("invalid arguments: account is absent: {account}")}),
                    Some(b'b') => json!({"status":"ok","selected_code_id":"00".repeat(32)}),
                    _ => json!({"status":"ok","selected_code_id":"0c".repeat(32)}),
                })
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let chain = StandChain::new(endpoint, [9; 64]).unwrap();
        assert_eq!(chain.account_code(&[0xaa; 64]).await, Ok(None));
        assert_eq!(chain.account_code(&[0xbb; 64]).await, Ok(Some(false)));
        assert_eq!(chain.account_code(&[0xcc; 64]).await, Ok(Some(true)));
        server.abort();
    }

    /// The stand draws the nonce of a call; in the `tee.wallet.sent` of the
    /// program's own call the program reads the nonce that it gave the call.
    #[tokio::test]
    async fn the_sent_event_of_a_call_has_the_programs_nonce() {
        let wallet = [9; 64];
        let sent = |source, seq, nonce| {
            frame(
                source,
                seq,
                "tee.wallet.sent",
                &[("nonce", Field::U64(nonce))],
            )
        };
        let own = sent(wallet, 2, 7);
        let other_wallet = sent([8; 64], 3, 7);
        let events = vec![sent(wallet, 1, 7), own.clone(), other_wallet.clone()];
        let (endpoint, _, server) = bridge(events, vec![own, other_wallet]).await;
        let chain = StandChain::new(endpoint, wallet).unwrap();
        let call = WalletCall {
            to: [3; 64],
            method: "challenge".into(),
            body: json!({}),
            value: 0,
        };
        chain.wallet_send(&[6; 32], 99_000_000, call).await.unwrap();
        let update = chain.next_events().await.unwrap();
        let nonces: Vec<_> = update.events.iter().map(|e| &e.data["nonce"]).collect();
        assert_eq!(nonces, [7, 99_000_000, 7]);
        server.abort();
    }

    #[tokio::test]
    async fn p19_stand_callback_resolves_the_call_after_its_http_reply_is_lost() {
        let wallet = support::SELLER_WALLET;
        let nonce = 1_001_123;
        let call = WalletCall {
            to: support::STREAM,
            method: "close".into(),
            body: json!({"reason": 0}),
            value: 0,
        };
        let to = Field::Address([
            support::STREAM[..32].try_into().unwrap(),
            support::STREAM[32..].try_into().unwrap(),
        ]);
        let sent = frame(
            wallet,
            2,
            "tee.wallet.sent",
            &[("nonce", Field::U64(7)), ("to", to.clone())],
        );
        let unrelated = frame(wallet, 1, "tee.wallet.sent", &[("nonce", Field::U64(6))]);
        let failed = frame(
            wallet,
            3,
            "tee.call.failed",
            &[
                ("to", to),
                ("nonce", Field::U64(7)),
                ("status", Field::U64(1006)),
            ],
        );
        let submitted = Arc::new(StdMutex::new(None::<Value>));
        let app = Router::new().route(
            "/command",
            post(move |Json(request): Json<Value>| {
                let (submitted, sent, failed, unrelated) = (
                    submitted.clone(),
                    sent.clone(),
                    failed.clone(),
                    unrelated.clone(),
                );
                async move {
                    use axum::{body::Body, response::IntoResponse};
                    match request["command"].as_str().unwrap() {
                        "inspect" => Json(json!({
                            "status": "ok",
                            "identities": {"package_owner": "06".repeat(32)},
                            "accounts": [{"storage_last_paid": 1_003}],
                            "local_config": {"max_message_execution_fuel": 10_000, "fuel_per_shell": 3}
                        }))
                        .into_response(),
                        "call" => {
                            *submitted.lock().unwrap() = Some(request);
                            // The stand has executed the call, but the HTTP body never arrives.
                            let dropped = futures_util::stream::once(async {
                                Err::<String, _>(std::io::Error::from(
                                    std::io::ErrorKind::ConnectionReset,
                                ))
                            });
                            axum::http::Response::new(Body::from_stream(dropped))
                        }
                        "events" => {
                            let submitted = submitted.lock().unwrap();
                            let receipt = &submitted.as_ref().expect("wallet call ran")["nonce"];
                            let mut receipts = Map::new();
                            if receipt.is_u64() {
                                receipts.insert(sent.clone(), receipt.clone());
                            }
                            Json(json!({"status": "ok", "events": [unrelated, sent, failed],
                                "_stand_version": "11".repeat(32), "_wallet_nonces": receipts}))
                            .into_response()
                        }
                        other => panic!("unexpected stand command {other}"),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut seller = test_seller();
        seller.flight_sent(&call, nonce);
        let chain = StandChain::new(endpoint, wallet).unwrap();
        assert_eq!(
            chain.wallet_send(&[6; 32], nonce, call.clone()).await,
            Err(SendError::unknown())
        );
        let update = chain.next_events().await.unwrap();
        assert_eq!(update.events[0].data["nonce"], 6);
        let clock = crate::state::MemoryClock::default();
        seller
            .0
            .apply_update(update.block_time_ms, update.events, &clock)
            .unwrap();
        let resolved = seller.0.flight_nonce(&call) == 0;
        let past_expiry = (nonce.div_ceil(1000) + crate::state::EXTERNAL_EXPIRE_S + 1) * 1000;
        seller.0.apply_update(past_expiry, vec![], &clock).unwrap();
        assert!(!seller.tick().into_iter().any(|action| {
            matches!(action, crate::Action::Wallet(retried) if retried.to == call.to && retried.method == call.method)
        }));
        assert!(
            resolved,
            "the wallet's callback must resolve the original flight"
        );
        server.abort();
    }

    /// GOSH Sandbox Security Protocol S2, M G11 and W1 on the stand: the bridge runs the
    /// program's `sandbox.configure` send under the ordinary wallet's own rule
    /// (`contracts/wallet` `send`: a native callback whose handler is the ingress nonce for
    /// `miner.order.order`, `boosts.buy` or a nonzero signed `fuel`), with a stand-assigned
    /// nonce. The Service's configured event names the caller's nonce from that native handler
    /// of its inbound message, not from a value of the event row.
    #[tokio::test]
    async fn a_configured_event_names_the_configure_send_by_its_native_handler() {
        type Trace = Arc<StdMutex<(Value, Vec<String>)>>;
        let (key, wallet) = ([7; 32], [5; 64]);
        let release = sandbox_records::NetworkRelease {
            network: [1; 32],
            market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN],
            service_package: [3; 32],
            order_package: [4; 32],
            sponsor: [0; 64],
            order_selected_code_id: [5; 32],
            order_code_hash: [6; 32],
            order_descriptor_hash: [7; 32],
        };
        let service = crate::sandbox::service_address(&release, &key).unwrap();
        let seen: Seen = Arc::default();
        let trace: Trace = Arc::new(StdMutex::new((json!({}), Vec::new())));
        let commands = {
            let (seen, trace) = (seen.clone(), trace.clone());
            post(move |Json(body): Json<Value>| async move {
                seen.lock().unwrap().push(body.clone());
                Json(match body["command"].as_str() {
                    Some("inspect") => json!({"status":"ok",
                        "identities":{"developer":hex::encode(key)},
                        "accounts":[{"address":address(&wallet),"storage_last_paid":1_234}],
                        "local_config":{"max_message_execution_fuel":10_000,"fuel_per_shell":3}}),
                    Some("events") => trace.lock().unwrap().0.clone(),
                    _ => json!({"status":"ok","events":[]}),
                })
            })
        };
        let executions = {
            let trace = trace.clone();
            get(move |uri: Uri| async move {
                let after: usize = uri.query().unwrap()["after=".len()..].parse().unwrap();
                let inputs = trace.lock().unwrap().1.clone();
                let rest = inputs[after.min(inputs.len())..].to_vec();
                Json(json!({"inputs":rest,"next":inputs.len()}))
            })
        };
        let app = Router::new()
            .route("/command", commands)
            .route("/executions", executions);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let chain = StandChain::new(endpoint, wallet).unwrap();
        chain.observe_seller(wallet, &key, Some(&release));
        let config = sandbox_records::SandboxConfigure {
            enabled: true,
            profile: sandbox_records::Profile {
                vcpu: 2,
                ram_mib: 4096,
                disk_mib: 20480,
            },
            min_price_per_minute: 5,
            slots: 1,
        };
        let call = crate::sandbox::configure_call(&release, &key, &config).unwrap();
        let requested = 1_797_558_106_912;
        chain.wallet_send(&key, requested, call).await.unwrap();

        // The signed W1 send: to, method, no currency, fuel, then the forwarded body.
        let sent = seen.lock().unwrap().clone();
        let args = sent.iter().find(|c| c["command"] == "call").unwrap()["args"]
            .as_array()
            .unwrap()
            .clone();
        let at = args.iter().position(|a| a == "--args-json").unwrap();
        let hex_body: String = serde_json::from_str(args[at + 1].as_str().unwrap()).unwrap();
        let send = hex::decode(&hex_body[2..]).unwrap();
        assert_eq!(&send[..64], &service[..]);
        let method_id = u64::from_le_bytes(send[64..72].try_into().unwrap());
        assert_eq!(method_id, crate::method_id("sandbox.configure"));
        assert_eq!(send[72..76], [0; 4]);
        let fuel = u128::from_le_bytes(send[76..92].try_into().unwrap());
        // The ordinary wallet's rule for this method: only a nonzero signed fuel requests the
        // native callback, whose handler is the ingress nonce that the stand assigns.
        let native = 41;
        let handler = (fuel != 0).then_some(native);
        assert!(handler.is_some(), "the program signs a nonzero fuel");
        let to = |a: &[u8; 64]| avm_types::AccountAddress {
            dapp_id: a[..32].try_into().unwrap(),
            account_id: a[32..].try_into().unwrap(),
        };
        let message = avm_message_codec::build_internal_message(
            &avm_message_codec::OutboundIntentView {
                input_index: 0,
                is_deploy: false,
                dst_account_address: to(&service),
                fuel_fee_shells: fuel,
                extra_currencies: avm_message_codec::ExtraCurrencyCollectionView {
                    canonical_bytes: &[],
                    count: 0,
                    offset: 0,
                },
                internal_event_reads: avm_message_codec::InternalEventReadSectionView {
                    canonical_bytes: &[],
                    count: 0,
                    offset: None,
                },
                method_id,
                body: &sandbox_records::Record::to_canonical(&config),
            },
            &avm_message_codec::InternalMessageBuildContext {
                source_account_address: to(&wallet),
                created_lt: 1,
                created_at: 1_234,
                callback_header: None,
            },
            handler
                .map(|handler_method_id| avm_message_codec::CallbackRequest { handler_method_id }),
            &avm_config::network_execution_config([0; 32]),
        )
        .unwrap();
        // One traced execution's ACMI input, in the layout that `execution_message` reads.
        let mut input = b"ACMI".to_vec();
        input.extend([0; 48 + 8 + 64 + 32 + 64 + 32 + 8 + 2 + 4]);
        input.extend(u32::try_from(message.bytes.len()).unwrap().to_le_bytes());
        input.extend(&message.bytes);
        let sent_frame = frame(
            wallet,
            1,
            "tee.wallet.sent",
            &[("nonce", Field::U64(native))],
        );
        let configured = frame_of(
            service,
            2,
            message.message_hash,
            crate::sandbox::CONFIGURED,
            &[("slots", Field::U64(1)), ("sandbox_nonce", Field::U64(7))],
        );
        *trace.lock().unwrap() = (
            json!({"status":"ok","events":[configured],"_stand_version":"11".repeat(32),
                "_wallet_nonces":{sent_frame:requested}}),
            vec![hex::encode(input)],
        );

        let update = chain.next_events().await.unwrap();
        let [event] = update.events.as_slice() else {
            panic!("one configured event: {:?}", update.events)
        };
        assert_eq!(
            (event.source, event.name.as_str()),
            (service, crate::sandbox::CONFIGURED)
        );
        assert_eq!(event.data["sandbox_nonce"], json!(requested));
        // The same message shows whether the event answers a call of the wallet.
        for (nonce, events) in [(None, 1), (Some(requested), 1), (Some(native), 0)] {
            let read = chain.account_events(service, crate::sandbox::CONFIGURED, 0, nonce);
            assert_eq!(read.await.unwrap().len(), events, "{nonce:?}");
        }
        server.abort();
    }
}
