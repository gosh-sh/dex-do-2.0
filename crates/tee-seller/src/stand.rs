//! Technical section 15, "Local stand wiring (`test-certificates` only)": in
//! these test builds the market seller program reads account balances and events and
//! sends its calls through the pinned AVM SDK local stand, at the endpoint
//! and contract addresses fixed at build time in the measured tool record.
//! The stand is reached through the bridge of `tests/e2e/stand_bridge.py`,
//! which transports the stand CLI's `events`, `inspect`, `call` and `deploy`
//! commands. This is not a network-node or standard-wallet implementation; a
//! normal build has no stand path.

use crate::{
    avm_events, event_log_capnp,
    event_log_capnp::event_value,
    k1,
    network::{field_form, Form},
    state::{decode_hex, strict_json},
    stream_opening::{ExtendedStream, S1_FIELD},
    BookAccount, Chain, ChainUpdate, Event, Fees, Funds, Identities, NativeAccount, Runtime,
    Seller, SendError, SystemClock, WalletCall,
};
use async_trait::async_trait;
use capnp::message::{Reader, ReaderOptions, SegmentArray};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};
use tee_market_api::{external_fuel, wallet_send_fuel, DEPLOY_FUEL};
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
    let mut wallet_id = None;
    let (mut wallet, mut parameters, mut verifier, mut releases, mut platform) =
        (None, None, None, None, None);
    let mut fees = BTreeMap::new();
    let mut books = BTreeMap::new();
    let address = |text: &str| decode_hex::<64>(text).map_err(|_| "invalid stand address");
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing stand argument")?;
        let slot = match flag.as_str() {
            "--wallet" => &mut wallet,
            "--wallet-id" if wallet_id.is_none() => {
                wallet_id = Some(decode_hex::<32>(&value).map_err(|_| "invalid Wallet ID")?);
                continue;
            }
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
    let book: crate::BookOf = Arc::new(move |model: &str, _| {
        books
            .get(&<[u8; 32]>::from(Sha256::digest(model.as_bytes())))
            .copied()
    });
    let wallet_id = wallet_id.ok_or_else(missing)?;
    let seller = |tls_spki_sha256, wallet, miner| {
        if wallet != wallet_id {
            return Err("stand Wallet ID mismatch".into());
        }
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
                invoice_report: Fees::market().invoice_report,
                work,
                deploy,
            },
        )
    };
    let chain = Arc::new(StandChain::new(endpoint, wallet_address)?);
    let socket = PathBuf::from("/run/miner/seller/miner.sock");
    // P1, P17: a fresh start of the miner ends the serving; start again.
    loop {
        let runtime = Runtime::start(
            socket.clone(),
            chain.clone(),
            &seller,
            Arc::new(SystemClock),
        )
        .await?;
        runtime.serve(None).await?;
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
    /// The rent state read last of each account and the account hash that has it: only the slow
    /// `inspect` of the whole stand gives it.
    rents: Mutex<BTreeMap<[u8; 64], (Value, crate::sandbox::Rent)>>,
    books: Option<BookCode>,
    seller_sandbox: std::sync::OnceLock<(Box<StandEvents>, sandbox_records::NetworkRelease)>,
}

/// The SHELL in the stand's answer about one account.
fn shell(account: &Value) -> Option<u128> {
    let shell = tee_market_api::SHELL_CURRENCY_ID.to_string();
    match account["balances"].as_object()?.get(&shell) {
        Some(amount) => amount.as_str()?.parse().ok(),
        None => Some(0),
    }
}

/// K1, K2: what the deploy of a book names.
pub struct BookCode {
    pub gosh: [u8; 32],
    pub packages: k1::PackageIds,
    /// The selection of its published code.
    pub selected_code_id: [u8; 32],
}

impl StandChain {
    async fn wallet_state(
        &self,
        address: [u8; 64],
    ) -> Result<
        (
            Box<tee_market_api::WalletState>,
            tee_market_api::wallet_account::MultisigAuthority,
        ),
        String,
    > {
        use tee_market_api::{wallet_account::WalletAccount, Decode as _};
        let native = self
            .account_data(address)
            .await?
            .ok_or("stand Wallet not initialized")?;
        let Ok(WalletAccount::MultisigWallet(state, auth)) = WalletAccount::from_bytes(&native)
        else {
            return Err("invalid stand Wallet".into());
        };
        if tee_market_api::k1::wallet(&state.shared, &state.key).0 != address {
            return Err("stand Wallet identity mismatch".into());
        }
        Ok((state, auth))
    }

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
            rents: Mutex::default(),
            books: None,
            seller_sandbox: std::sync::OnceLock::new(),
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

    /// The money, the storage rent and the data of the account `account`.
    async fn account_state(
        &self,
        account: &[u8; 64],
    ) -> Option<(u128, crate::sandbox::Rent, Vec<u8>)> {
        let reply = self.inspect_account(account).await.ok()??;
        let last = self.rents.lock().await.get(account).cloned();
        let rent = match last.filter(|(hash, _)| *hash == reply["account_hash"]) {
            Some((_, rent)) => rent,
            None => self.rent(account).await.ok()??,
        };
        let data = hex::decode(reply["raw_state"].as_str()?).ok()?;
        Some((shell(&reply)?, rent, data))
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
        shell(&self.inspect_account(account).await.ok()??)
    }

    /// GOSH Sandbox S8.4: the storage rent state of `account` in the stand's committed state.
    async fn rent(&self, id: &[u8; 64]) -> Result<Option<crate::sandbox::Rent>, String> {
        let state = self.command("inspect", vec![]).await?;
        let accounts = state["accounts"].as_array();
        let account = address(id);
        let accounts = accounts.ok_or("invalid stand accounts")?;
        let Some(info) = accounts.iter().find(|a| a["address"] == account) else {
            return Ok(None);
        };
        let number = |value: &Value| value.as_u64().and_then(|n| n.try_into().ok());
        let due = info["storage_due_payment"].as_str();
        let unpaid = info["storage_unpaid_tx_count"].as_u64();
        let limit = &state["local_config"]["storage_unpaid_tx_freeze_threshold"];
        let rent = crate::sandbox::Rent {
            last_paid: number(&info["storage_last_paid"]).ok_or("invalid stand account time")?,
            due: due
                .and_then(|due| due.parse().ok())
                .ok_or("invalid stand account debt")?,
            bytes: number(&info["canonical_byte_length"]).ok_or("invalid stand account size")?,
            frozen: unpaid
                .zip(limit.as_u64())
                .is_some_and(|(unpaid, limit)| unpaid >= limit),
        };
        let read = (info["account_hash"].clone(), rent);
        self.rents.lock().await.insert(*id, read);
        Ok(Some(rent))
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

    /// The stand's chain time and its identities. The stand has no
    /// wall clock: its chain time is the latest storage time of its accounts,
    /// as the deployment module's `local_stand` reads it.
    async fn inspect(&self) -> Result<(u64, Value), String> {
        let mut state = self.command("inspect", vec![]).await?;
        let time = chain_time(&state)?;
        Ok((time, state["identities"].take()))
    }

    /// An external message that the stand identity with the wallet's key signs, with the
    /// FUEL reserve `fuel`. It runs at the stand's time, or at `made`, the
    /// second of the call's nonce, when that is later: as on the network, no block is older than
    /// a message that it runs, so the message's accept event ends it. A call's message is signed
    /// in the second of its nonce and expires 300 s after it, so it never runs after the call's
    /// `expire_at`; a deploy, which has no nonce, is signed at the stand's time (P19).
    async fn submit(
        &self,
        command: &str,
        wallet: &[u8],
        nonce_ms: Option<u64>,
        fuel: u128,
        args: impl Fn(&str) -> Result<Vec<String>, String>,
    ) -> Result<Value, SendError> {
        let made = nonce_ms.map(|nonce| nonce / 1000);
        loop {
            // Nothing is sent before the stand's answer is asked for.
            let (time, identities) = self.inspect().await.map_err(SendError::Refused)?;
            let (_, active) = self
                .wallet_binding(self.wallet_address)
                .await
                .map_err(SendError::Refused)?;
            if active.as_ref().map(|key| key.as_slice()) != Some(wallet) {
                return Err(SendError::Refused(
                    "stand signer is no longer operational".into(),
                ));
            }
            let key = json!(hex::encode(wallet));
            let identity = ["developer", "package_owner", "user"]
                .into_iter()
                .find(|name| identities[*name] == key)
                .ok_or_else(|| {
                    SendError::Refused("the stand has no identity of this wallet".into())
                })?;
            let mut args = args(&identity.replace('_', "-")).map_err(SendError::Refused)?;
            let block = time.max(made.unwrap_or(0));
            let created = made.unwrap_or(block);
            for (name, value) in [
                ("--block-time", block),
                ("--created-at", created),
                ("--expire-at", created + crate::state::EXTERNAL_EXPIRE_S),
                ("--fuel-fee-shells", fuel as u64),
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
        let (time, _) = self.inspect().await?;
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
    async fn wallet_binding(
        &self,
        address: [u8; 64],
    ) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        let (state, auth) = self.wallet_state(address).await?;
        Ok((
            state.key,
            (auth.operational_key != [0; 32]).then_some(auth.operational_key),
        ))
    }

    async fn working_balance(&self) -> Result<Option<String>, String> {
        let wallet = self.wallet_address;
        let (state, _) = self.wallet_state(wallet).await?;
        let address = tee_market_api::k1::boosts(&state.shared, &tee_market_api::Address(wallet)).0;
        let native = self
            .native_account(address)
            .await?
            .ok_or("Boosts not initialized")?;
        let rent = self.rent(&address).await?.ok_or("missing Boosts rent")?;
        crate::mining::Boosts::read(&native.data)
            .map_err(|_| "invalid Boosts state")?
            .working_balance(native.shell, rent.due)
    }

    fn wallet_address(&self, _: &[u8; 32]) -> Option<[u8; 64]> {
        Some(self.wallet_address)
    }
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
        if let Some(release) =
            release.filter(|release| crate::sandbox::service_address(release, key).is_ok())
        {
            if wallet == self.wallet_address {
                let events = StandEvents::new(self.endpoint.clone()).expect("stand event reader");
                let _ = self.seller_sandbox.set((Box::new(events), *release));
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
        if let Some((orders, release)) = self.seller_sandbox.get() {
            // As on a network, an order gives no event before it is verified, thus funded; the next
            // read has all of them again.
            let mut unverified = Vec::new();
            let created = events.iter_mut();
            for event in created.filter(|event| event.name == crate::sandbox::ORDER_CREATED) {
                let (rows, _) = orders
                    .account_events(Some(&event.source), None, None)
                    .await?;
                let mut rows = rows;
                let (bindings, _) = orders
                    .account_events(
                        None,
                        Some(tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT),
                        None,
                    )
                    .await?;
                rows.extend(bindings);
                match crate::sandbox::verify(&rows, release) {
                    Ok(order) => crate::sandbox::open_created(event, &order),
                    Err(_) => unverified.push(event.source),
                }
            }
            events.retain(|event| !unverified.contains(&event.source));
        }
        let update = self.update(events).await?;
        *self.version.lock().await = version.into();
        Ok(update)
    }
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        self.account_balance(&stream).await
    }
    async fn funds(&self, account: [u8; 64]) -> Option<Funds> {
        let (shell, rent, data) = self.account_state(&account).await?;
        Some(Funds::new(shell, rent, &data))
    }

    async fn close_funding(&self, stream: [u8; 64], now: u64) -> Option<u128> {
        let (shell, rent, data) = self.account_state(&stream).await?;
        crate::stream_opening::close_funding(&data, shell, &rent, now)
    }

    /// W1: the wallet's `send`, signed by the stand identity with the
    /// wallet's key in the second of its nonce and run at the stand's time or
    /// in that second.
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), SendError> {
        let (body, _) = call
            .funded_send()
            .map_err(|_| SendError::Refused("invalid wallet call".into()))?;
        let args = |identity: &str| {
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
        let reply = self
            .submit(
                "call",
                wallet,
                Some(nonce_ms),
                wallet_send_fuel(&body[4..]),
                args,
            )
            .await?;
        // P19: the stand ran the message.
        decode_events(&reply, &self.wallet_address)
            .map(|_| ())
            .map_err(|_| SendError::unknown())
    }
    /// K4: the stand signs the wallet's own upgrade with a command of its own.
    async fn code_upgrade(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        to: [u8; 64],
        code: &tee_market_api::StreamCode,
    ) -> Result<(), SendError> {
        let own = to == self.wallet_address;
        let (_, body) =
            crate::update::upgrade_call(&self.wallet_address, &to, code, tee_market_api::FUEL);
        let args = |identity: &str| {
            let selected = hex::encode(code.selected_code_id);
            let call = match own {
                true => [
                    "--selected-code-id",
                    &selected,
                    "--migration-payload-hex",
                    "",
                ],
                // The stand adds the length of the body (G12).
                false => [
                    "--method",
                    "wallet.send",
                    "--args-json",
                    &json!(format!("0x{}", hex::encode(&body[4..]))).to_string(),
                ],
            };
            let from = ["--address", &address(&self.wallet_address)];
            let signer = ["--identity", identity];
            let args = from.into_iter().chain(call).chain(signer);
            Ok(args.map(str::to_owned).collect())
        };
        let (command, nonce) = match own {
            true => ("upgrade", None),
            false => ("call", Some(nonce_ms)),
        };
        self.submit(command, wallet, nonce, external_fuel(body.len()), args)
            .await
            .map(|_| ())
    }
    /// P7: the account at the model's book address, as the stand shows it.
    async fn book_account(&self, model: &str, method: u64) -> Result<BookAccount, String> {
        let book = self.books.as_ref().ok_or("no code of the book")?;
        let address = k1::book(&book.packages, &book.gosh, model, method);
        Ok(match self.inspect_account(&address).await? {
            None => BookAccount::Absent,
            Some(account) if has_code(&account) => BookAccount::Initialized,
            Some(account) => BookAccount::Uninitialized {
                shell: shell(&account).ok_or("no SHELL balance of the book")?,
            },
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
        // The registry entry of a selection: its id and its package, code and descriptor hashes.
        let selected = reply["selected_code_id"].as_str().ok_or_else(invalid)?;
        let state = self.command("inspect", vec![]).await?;
        let mut entries = state["registry_entries"].as_array().into_iter().flatten();
        let entry = entries.find(|entry| entry["key"] == format!("02{selected}"));
        let code = entry.and_then(|entry| entry["value"].as_str()?.get(128..192));
        Ok(Some(NativeAccount {
            code: code
                .and_then(|hash| decode_hex(hash).ok())
                .ok_or_else(invalid)?,
            shell: balance(tee_market_api::SHELL_CURRENCY_ID).ok_or_else(invalid)?,
            nackl: balance(tee_market_api::NACKL_CURRENCY_ID).ok_or_else(invalid)?,
            data: data.and_then(Result::ok).ok_or_else(invalid)?,
            time_ms: u64::MAX,
        }))
    }

    /// The nonces of the stand's wallet map to the caller's like the wallet's `tee.wallet.sent`.
    async fn account_events(
        &self,
        account: [u8; 64],
        name: &str,
        from: u64,
        nonce: Option<u64>,
    ) -> Result<Vec<Event>, String> {
        let reply = self.command("events", vec![]).await?;
        let nonces = wallet_nonces(&reply, &self.wallet_address)?;
        let mut events = decode_events(&reply, &self.wallet_address)?;
        events.retain(|event| {
            let native = event.data["nonce"].as_u64();
            let of = native.map(|native| nonces.get(&native).copied().unwrap_or(native));
            event.source == account
                && event.name == name
                && event.block_time >= from
                && (nonce.is_none() || nonce == of)
        });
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
    async fn deploy_book(&self, wallet: &[u8], model: &str, method: u64) -> Result<(), SendError> {
        let no_code = || SendError::Refused("no code of the book".into());
        let book = self.books.as_ref().ok_or_else(no_code)?;
        let args = |identity: &str| {
            if identity != "developer" {
                return Err("the stand signs no deploy with this wallet".into());
            }
            Ok(vec![
                "--selected-code-id".into(),
                hex::encode(book.selected_code_id),
                "--salt-hex".into(),
                hex::encode(k1::book_salt(model, method)),
                "--init-json".into(),
                json!(format!("0x{}", hex::encode(book.packages))).to_string(),
                "--owner-id".into(),
                hex::encode(book.gosh),
            ])
        };
        self.submit("deploy", wallet, None, DEPLOY_FUEL, args)
            .await
            .map(|_| ())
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
        let args = |identity: &str| {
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
        self.submit("deploy", wallet, None, DEPLOY_FUEL, args)
            .await
            .map(|_| ())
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
/// GOSH Sandbox §§2, 5 on the stand: the events of an emitter with their parts, from the event
/// frames of the bridge's `events`. The cursor is the count of the stand's events read.
pub struct StandEvents {
    stand: StandChain,
}

impl StandEvents {
    pub fn new(endpoint: String) -> Result<Self, String> {
        Ok(Self {
            stand: StandChain::new(endpoint, [0; 64])?,
        })
    }

    /// The events over the caller's connection to the bridge.
    pub fn through(client: reqwest::Client, endpoint: String) -> Result<Self, String> {
        let mut events = Self::new(endpoint)?;
        events.stand.client = client;
        Ok(events)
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

    /// M C2, S1: the package and the original terms of the Stream that `book` deployed with
    /// `counter`, from the Stream's `avm.account.init` and its state.
    pub async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        let name = Some(crate::daughter_chain::ACCOUNT_INIT);
        let (events, _) = self.account_events(Some(&stream), name, None).await.ok()?;
        let owner = book[32..].try_into().ok()?;
        let (package, hash) = events
            .iter()
            .find_map(|event| crate::stream_opening::stream_package(event, &owner, counter))?;
        let init = ExtendedStream::committed_init(&self.stand.account_data(stream).await.ok()??)?;
        (tee_market_api::blake3::hash(&init) == hash).then_some((package, init))
    }

    /// The events of `source` (any emitter if `None`) named `name` (any if `None`) after the
    /// cursor `after` with their parts, and the cursor after the last row read.
    /// An exact `tee.call.failed` read for a wallet uses the same nonce mapping as its caller.
    pub async fn account_events(
        &self,
        source: Option<&[u8; 64]>,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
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
        let mut events = Vec::new();
        for mut event in events_of(frames.get(from..).unwrap_or(&[]))? {
            let emitter = [&event.src_dapp_id[..], &event.src_account[..]].concat();
            if source.is_some_and(|source| emitter != hex::encode(source))
                || name.is_some_and(|name| event.event_name != name)
            {
                continue;
            }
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
            events.push(event);
        }
        Ok((events, Some(from.max(frames.len()).to_string())))
    }
}

/// The events of the canonical `frames` of a stand reply with their parts.
pub fn events_of(frames: &[Value]) -> Result<Vec<avm_events::Event>, String> {
    let rows = frames.iter().map(|frame| {
        let bytes = hex::decode(frame.as_str().ok_or("invalid stand event")?)
            .map_err(|_| "invalid stand event hex")?;
        event_row(&bytes).map_err(|_| "invalid stand event frame")
    });
    let rows = rows.collect::<Result<_, _>>()?;
    let events = avm_events::with_parts(rows, Vec::new()).0.into_iter();
    let event = |row| serde_json::from_value(row).map_err(|_| "invalid stand event".into());
    events.map(event).collect()
}

/// One canonical event frame of the stand in the form of an `avm_events` row. The stand has no
/// blocks, so the block id is zero.
pub fn event_row(bytes: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
    use event_value::{Address, BoolValue, DataValue, I64Value, NullValue, TextValue};
    use event_value::{I128Value, U128Value, U64Value};
    let segments = [bytes];
    let reader = event_reader(&segments)?;
    let event = reader.get_root::<event_log_capnp::avm_event::Reader<'_>>()?;
    let mut fields = Vec::new();
    for field in event.get_fields()?.iter() {
        let (kind, value) = match field.get_value()?.which()? {
            NullValue(()) => ("null", None),
            BoolValue(v) => ("bool", Some(v.to_string())),
            U64Value(v) => ("u64", Some(v.to_string())),
            I64Value(v) => ("i64", Some(v.to_string())),
            U128Value(v) => {
                let v = v?;
                let value = u128::from(v.get_hi()) << 64 | u128::from(v.get_lo());
                ("u128", Some(value.to_string()))
            }
            I128Value(v) => {
                let v = v?;
                let value = i128::from(v.get_hi()) << 64 | i128::from(v.get_lo());
                ("i128", Some(value.to_string()))
            }
            TextValue(v) => ("text", Some(v?.to_str()?.to_owned())),
            DataValue(v) => ("data", Some(hex::encode(v?))),
            Address(v) => {
                let v = v?;
                let (dapp, account) = (v.get_dapp_id()?, v.get_account_id()?);
                let value = format!("{}:{}", hex::encode(dapp), hex::encode(account));
                ("address", Some(value))
            }
        };
        fields.push(json!({"name": field.get_name()?.to_str()?, "type": kind, "value": value}));
    }
    let topics: Vec<_> = event.get_topics()?.iter().collect::<Result<_, _>>()?;
    Ok(json!({
        "block_id": "00".repeat(32),
        "src_dapp_id": hex::encode(event.get_src_dapp()?),
        "src_account": hex::encode(event.get_src_account()?),
        "tx_hash": hex::encode(event.get_tx_hash()?),
        "lt": event.get_lt().to_string(),
        "time": event.get_time(),
        "seq": event.get_seq(),
        "kind": match event.get_kind()? {
            event_log_capnp::EventKind::External => "EXTERNAL",
            event_log_capnp::EventKind::Internal => "INTERNAL",
        },
        "event_class": event.get_event_class().to_string(),
        "event_name": event.get_event_name()?.to_str()?,
        "topics": topics.iter().map(hex::encode).collect::<Vec<_>>(),
        "fields": fields,
    }))
}

/// The reader of one canonical event frame.
fn event_reader<'a>(
    segments: &'a [&'a [u8]; 1],
) -> Result<Reader<SegmentArray<'a>>, Box<dyn std::error::Error>> {
    let bytes = segments[0];
    if bytes.is_empty() || !bytes.len().is_multiple_of(8) || bytes.len() > 8 * 1024 * 1024 {
        return Err("invalid event size".into());
    }
    let options = ReaderOptions {
        traversal_limit_in_words: Some(1024 * 1024),
        nesting_limit: 64,
    };
    let reader = Reader::new(SegmentArray::new(segments), options);
    if !reader.is_canonical()? {
        return Err("noncanonical event".into());
    }
    Ok(reader)
}

/// GOSH Sandbox §§2-5 on the stand: the chain, the seller wallet and the measured signer of the
/// seller program's Sandbox run, as `network::SandboxMarket` reaches them on a network. The
/// block production time is the stand's block interval, which its runner sets.
pub struct StandSandboxMarket {
    pub events: StandEvents,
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
    fn assignments(&self) -> &crate::sandbox_run::Assignments {
        self.runtime.assignments()
    }
    async fn save_assignments(&self) -> bool {
        self.runtime.save_assignments().await
    }

    async fn orders(
        &self,
        after: Option<String>,
    ) -> Result<(Vec<crate::sandbox::VerifiedOrder>, Option<String>), String> {
        let (rows, after) = self
            .events
            .account_events(None, Some(crate::sandbox::ORDER_FUNDED), after)
            .await?;
        let mut orders = Vec::new();
        for event in rows {
            let (Some(order), Some(payer)) = (
                crate::sandbox::funded_address(&event),
                crate::sandbox::funding_payer(&event),
            ) else {
                continue;
            };
            let (mut rows, _) = self.events.account_events(Some(&order), None, None).await?;
            rows.extend(
                self.events
                    .account_events(Some(&payer), None, None)
                    .await?
                    .0,
            );
            if let Ok(verified) = crate::sandbox::verify(&rows, &self.release) {
                if verified.order == order && verified.payer == payer {
                    orders.push(verified)
                }
            }
        }
        Ok((orders, after))
    }
    async fn order_events(
        &self,
        order: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
        self.events.account_events(Some(order), None, after).await
    }
    async fn call_failures(
        &self,
        wallet: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
        self.events
            .account_events(Some(wallet), Some(crate::sandbox::CALL_FAILED), after)
            .await
    }
    async fn configured(
        &self,
        service: &[u8; 64],
        after: Option<String>,
    ) -> Result<(Vec<avm_events::Event>, Option<String>), String> {
        self.events
            .account_events(Some(service), Some(crate::sandbox::CONFIGURED), after)
            .await
    }
    async fn registration(&self, wallet: &[u8; 64]) -> Option<crate::sandbox::Registered> {
        // Security Protocol S4: the newest `tee.registration_v2` of this seller wallet.
        let rows = self
            .events
            .account_events(Some(wallet), Some(crate::sandbox::REGISTRATION), None)
            .await
            .ok()?
            .0;
        rows.iter()
            .rev()
            .find_map(|event| crate::sandbox::registration(event, wallet))
    }
    async fn buyer_wallet_init(&self, key: &[u8; 32]) -> Option<sandbox_records::Checkpoint> {
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        let wallet = sandbox_records::sbc3::wallet(network, vector, key).ok()?;
        let (rows, _) = self
            .events
            .account_events(Some(&wallet), None, None)
            .await
            .ok()?;
        crate::daughter_chain::buyer_wallet_init(&self.release, key, &rows)
    }
    async fn current_nitro_epoch(&self) -> Option<u64> {
        use crate::daughter_chain as dc;
        let nitro = dc::verifier(&self.release, "nitro")?;
        let now = self.events.newest_block_time().await.ok()?;
        let mut rows = Vec::new();
        for name in [dc::ACCOUNT_INIT, dc::CODE_SELECTED] {
            rows.extend(
                self.events
                    .account_events(Some(&nitro), Some(name), None)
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
    async fn funded_before(
        &self,
        wallet: &[u8; 64],
        to: &[u8; 64],
        since: u64,
    ) -> Result<bool, String> {
        let reply = self.events.stand.command("events", vec![]).await?;
        let rows = decode_events(&reply, wallet)?;
        Ok(rows.iter().any(|e| {
            e.block_time >= since
                && e.source == *wallet
                && e.name == "tee.wallet.sent"
                && e.data["to"] == hex::encode(to)
        }))
    }
    async fn executed(
        &self,
        wallet: &[u8; 64],
        (nonce, _): (u64, &[u8; 64]),
        _from: u64,
    ) -> Result<Option<bool>, String> {
        let reply = self.events.stand.command("events", vec![]).await?;
        let executed: Vec<_> = wallet_nonces(&reply, wallet)?.into_values().collect();
        let own = executed.contains(&nonce);
        Ok((own || executed.iter().any(|later| *later > nonce)).then_some(own))
    }
    async fn rent(&self, account: &[u8; 64]) -> Result<Option<crate::sandbox::Rent>, String> {
        self.events.rent(account).await
    }
    async fn funds(
        &self,
        order: &[u8; 64],
    ) -> Result<Option<(u128, crate::sandbox::Rent)>, String> {
        self.events.funds(order).await
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        self.events.newest_block_time().await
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
    let mut rows = Vec::new();
    for encoded in reply["events"].as_array().ok_or("invalid stand events")? {
        let frame = encoded.as_str().ok_or("invalid stand event")?;
        let bytes = hex::decode(frame).map_err(|_| "invalid stand event hex")?;
        let mut row = event_row(&bytes).map_err(|_| "invalid stand event frame")?;
        row["frame"] = json!(frame);
        rows.push(row);
    }
    for row in avm_events::with_parts(rows, Vec::new()).0 {
        let frame = row["frame"].as_str().ok_or("invalid stand event")?;
        let bytes = hex::decode(frame).map_err(|_| "invalid stand event hex")?;
        let mut event = decode_event(&bytes).map_err(|_| "invalid stand event frame")?;
        if let Value::Object(data) = &mut event.data {
            let row = serde_json::from_value(row.clone()).map_err(|_| "invalid stand event")?;
            crate::network::joined_fields(&row, data);
        }
        // K4, Extensions X12: the Init of the verifier is its first code selection.
        if event.name == crate::daughter_chain::ACCOUNT_INIT && event.data.is_object() {
            event.data["selected_code_id"] = event.data["selected_code"].clone();
        }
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
    let segments = [bytes];
    let reader = event_reader(&segments)?;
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
        chain_order: String::new(),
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
                (
                    "model_name",
                    Field::Data(support::MODEL.as_bytes().to_vec()),
                ),
                ("market", market),
                (
                    "model_hash",
                    Field::Data(Sha256::digest(support::MODEL).to_vec()),
                ),
            ],
        )
    }
    /// K3, B2: an event of the stand comes with the values of its parts, which are no events of
    /// their own; one without all its parts lacks the value.
    #[test]
    fn k3_b2_an_event_of_the_stand_takes_the_values_of_its_parts() {
        let body = |seq, part, bytes: &[u8]| {
            let fields = [
                ("data", Field::Data(bytes.to_vec())),
                ("part", Field::U64(part)),
                ("parts", Field::U64(2)),
            ];
            frame_of(support::RELEASES, seq, [1; 32], "tee.release.body", &fields)
        };
        let release = [("release_id", Field::Data(vec![9; 32]))];
        let release = |tx| frame_of(support::RELEASES, 1, tx, "tee.release.admitted", &release);
        let stored = [("seller_wallet", Field::Data(vec![7; 64]))];
        let stored = frame_of(support::BOOK, 5, [3; 32], "tee.offer.stored", &stored);
        let endpoint = [("endpoint", data("https://seller.example"))];
        let endpoint = frame_of(support::BOOK, 6, [3; 32], "tee.offer.endpoint", &endpoint);
        let list = [
            ("part", Field::U64(1)),
            ("parts", Field::U64(1)),
            ("data", Field::Data(vec![0xab])),
        ];
        let list = frame_of(support::BOOK, 7, [3; 32], "tee.offer.list", &list);
        let rows_of = |seq, part, bytes: &[u8]| {
            let fields = [
                ("part", Field::U64(part)),
                ("parts", Field::U64(2)),
                ("rows", Field::Data(bytes.to_vec())),
            ];
            frame_of(support::BOOK, seq, [4; 32], "tee.request.rows", &fields)
        };
        let closed = [("seller_wallet", Field::Data(vec![7; 64]))];
        let closed = frame_of(support::BOOK, 7, [4; 32], "tee.request.closed", &closed);
        let rows = [
            release([1; 32]),
            body(2, 1, b"{\"a\""),
            body(3, 2, b":1}"),
            release([2; 32]),
            stored,
            endpoint,
            list,
            closed,
            rows_of(8, 1, b"first "),
            rows_of(9, 2, b"second"),
        ];
        let events = decode_events(&json!({"events": rows}), &[9; 64]).unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].data["body"], hex::encode(b"{\"a\":1}"));
        assert!(events[1].data.get("body").is_none());
        assert_eq!(events[2].data["endpoint"], "https://seller.example");
        assert_eq!(events[2].data["list"], "ab");
        assert_eq!(events[3].data["rows"], hex::encode(b"first second"));
    }
    /// K4, Extensions X12: the Init of the verifier in the stand is its first code selection.
    #[test]
    fn x12_the_init_of_the_verifier_selects_its_first_code() {
        let init = [
            ("package", Field::Data(vec![1; 32])),
            ("selected_code", Field::Data(vec![2; 32])),
        ];
        let name = crate::daughter_chain::ACCOUNT_INIT;
        let rows = [frame(support::VERIFIER, 1, name, &init)];
        let mut events = decode_events(&json!({"events": rows}), &[9; 64]).unwrap();
        let event = events.remove(0);
        assert_eq!(event.data["selected_code_id"], "02".repeat(32));
        assert_eq!(event.data["selected_code"], "02".repeat(32));
        test_seller().observe(event).unwrap();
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
                    r#"{"pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5},"recovery_share_percent":5,"rank_window_s":1800}"#,
                ),
            )],
        );
        assert_eq!(event.data["tuning"]["pause_threshold"]["margin_points"], 5);
        test_seller().observe(event).unwrap();
    }
    /// N2: the starting values of the books.
    const MARKET: &str = r#"{"offer_lifetime_s":300,"invoice_s":60,"book_keep":0,"top_up":0,"commission_bp":50,"referral_bp":0}"#;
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
            ("tee.registration_v2", support::SELLER_WALLET),
            ("tee.book.created", support::BOOK),
            ("tee.offer.stored", support::BOOK),
            ("tee.offer.deleted", support::BOOK),
            ("tee.stream.deployed", support::BOOK),
            ("tee.stream.extended", support::BOOK),
            ("tee.stream.handover", support::STREAM),
            ("tee.stream.funded", support::STREAM),
            ("tee.request.closed", support::BOOK),
            ("tee.stream.closing", support::STREAM),
            ("tee.stream.empty_invoice", support::STREAM),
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
                    let closing = [("requested_at", Field::U64(1))];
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
                    "method":"invoice","cert":support::certificate(support::STREAM,1,1),"cost":"1",
                    "due":false,"completed_ms":0,"sequence":1,"settled":false}]}),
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
                chain_order: String::new(),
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
            let report = support::report(support::STREAM, n, 1, 1);
            let mut event = decoded(
                support::BOOK,
                "tee.request.closed",
                &[
                    ("amount", Field::U128(1 << 127)),
                    ("commission", Field::U128(39)),
                    ("report_hash", Field::Data(report.report_hash.to_vec())),
                    ("count", Field::U64(1)),
                    (
                        "seller_wallet",
                        Field::Data(support::SELLER_WALLET.to_vec()),
                    ),
                    ("stream", Field::Data(support::STREAM.to_vec())),
                ],
            );
            event.data["rows"] = json!(support::rows(&report.list));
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
            ("tee.registration_v2", "issued_at", number(), json!(7)),
            ("tee.registration_v2", "expires_at", number(), json!(7)),
            (
                "tee.registration_v2",
                "miner_pubkey",
                bytes(),
                hexes.clone(),
            ),
            ("tee.registration_v2", "release_id", bytes(), hexes.clone()),
            (
                "tee.registration_v2",
                "platform",
                data("snp"),
                json!("736e70"),
            ),
            ("tee.registration_v2", "wallet_id", bytes(), hexes.clone()),
            (
                "tee.registration_v2",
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
                "tee.wallet.sent",
                "to",
                Field::Address([[1; 32], [2; 32]]),
                json!("01".repeat(32) + &"02".repeat(32)),
            ),
            ("tee.wallet.sent", "value", Field::U128(7), json!("7")),
            (
                "tee.call.failed",
                "to",
                Field::Address([[1; 32], [2; 32]]),
                json!("01".repeat(32) + &"02".repeat(32)),
            ),
            ("tee.call.failed", "nonce", number(), json!(7)),
            ("tee.call.failed", "status", number(), json!(7)),
            ("tee.book.created", "model_hash", bytes(), hexes.clone()),
            (
                "tee.book.created",
                "model_name",
                data("Org/Model"),
                json!("Org/Model"),
            ),
            ("tee.book.created", "flags", number(), json!(7)),
            ("tee.offer.stored", "seller_wallet", bytes(), hexes.clone()),
            ("tee.offer.stored", "miner_pubkey", bytes(), hexes.clone()),
            ("tee.offer.stored", "signed_at", number(), json!(7)),
            ("tee.offer.stored", "expires_at", number(), json!(7)),
            ("tee.offer.stored", "provider", data("a"), json!("61")),
            ("tee.offer.deleted", "seller_wallet", bytes(), hexes.clone()),
            ("tee.offer.deleted", "provider", data("a"), json!("61")),
            ("tee.offer.deleted", "signed_at", number(), json!(7)),
            ("tee.stream.deployed", "terms", bytes(), hexes.clone()),
            ("tee.stream.rates", "rates", bytes(), hexes.clone()),
            ("tee.stream.rates", "stream", bytes(), hexes.clone()),
            ("tee.offer.stored", "rates_sha256", bytes(), hexes.clone()),
            ("tee.offer.list", "data", bytes(), hexes.clone()),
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
            (
                "tee.stream.empty_invoice",
                "last_activity",
                number(),
                json!(7),
            ),
            ("tee.request.closed", "stream", bytes(), hexes.clone()),
            (
                "tee.request.closed",
                "seller_wallet",
                bytes(),
                hexes.clone(),
            ),
            ("tee.request.closed", "count", number(), json!(7)),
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
                between(state, "pub(crate) fn created_book(", "#[test]"),
                "tee.book.created",
            ),
            (
                between(state, "fn apply(&mut self, event: &Event)", "fn resume("),
                "",
            ),
            (between(state, "fn apply_event(&self", "fn deployed("), ""),
            (
                between(state, "fn report_numbers(", "pub(crate) fn amount("),
                "tee.request.closed",
            ),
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
                        let key = rest.split('"').next().unwrap();
                        // The rows and the price list come in the parts of the event.
                        match (event, key) {
                            ("tee.request.closed", "rows") => continue,
                            ("tee.offer.stored", "list") => read.insert(("tee.offer.list", "data")),
                            field => read.insert(field),
                        };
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
                "tee.registration_v2",
                &[("issued_at", value)],
            );
            assert_eq!(event.data, json!({ "issued_at": read }));
            assert_eq!(test_seller().observe(event).unwrap_err().code, "malformed");
        }
        for (name, source, field) in [
            ("tee.release.admitted", support::RELEASES, "platform"),
            ("tee.verified", support::VERIFIER, "hw_identity"),
            ("tee.request.closed", support::BOOK, "amount"),
        ] {
            for value in [Field::Text("1"), Field::Null, Field::Bool] {
                refused(decoded(source, name, &[(field, value)]));
            }
        }
    }

    /// W1: a stand account with an owner and a separately installed test identity.
    fn authorized(public: u8) -> ([u8; 64], Value) {
        use tee_market_api::{
            wallet_account::{multisig_wallet, MultisigAuthority, WalletAccount},
            Address, Encode,
        };
        let state = tee_market_api::WalletState {
            shared: tee_market_api::k1::shared_from_init(&[1; 32], &[2; 352]).unwrap(),
            key: [0; 32],
            nonce: 0,
            registration: None,
            machine: None,
            proven_hw: None,
            module: None,
            boosts_at: 0,
            boosts_portions: [0; 3],
            boosts_epoch: 0,
            boosts_offers: 0,
            boosts_deals: 0,
            boosts_counts_due: false,
            boosts_purchase_receipts: 0,
            pending_deployment: None,
            paid_deployment: None,
            migrate_boosts: false,
        };
        let owner = Address([public; 64]);
        let address = multisig_wallet(&state.shared, owner, &[5; 32], false).0;
        let data = WalletAccount::MultisigWallet(
            Box::new(state),
            MultisigAuthority {
                owner,
                deployment_nonce: [5; 32],
                operational_key: [public; 32],
                registration_current: false,
                key_generation: 1,
                module_current: false,
            },
        )
        .to_bytes();

        (
            address,
            json!({"status":"ok","raw_state":hex::encode(data)}),
        )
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
                        if body["command"]=="inspect" && body["args"][0]=="--account"{
                            for signer in [6,7]{
                                let (id,account)=authorized(signer);
                                if body["args"][1]==address(&id) {return Json(account)}
                            }
                        }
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
                                    {"address":address(&[4; 64]),"storage_last_paid":1_234}]}),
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
                "tee.code.selected",
                &[
                    ("code_hash", Field::Data(vec![1; 32])),
                    ("selected_code_id", Field::Data(vec![2; 32])),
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
            (verifier, "tee.code.selected")
        );
        assert_eq!(
            policy.data,
            json!({"code_hash":"01".repeat(32),"selected_code_id":"02".repeat(32)})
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

    /// X11.1: a covered deploy on the stand is opened from its exact v8 Stream state.
    #[tokio::test]
    async fn a_covered_deal_is_opened_in_the_stand_view() {
        use crate::stream_opening::stream_state;
        use tee_market_api::provider_minutes::MinuteBuckets;
        use tee_market_api::{Address, CoveredTerms, Encode, StreamState, StreamTerms};

        let stream = support::STREAM;
        let s1 = StreamTerms {
            flags: 0,
            model_hash: Sha256::digest(support::MODEL).into(),
            model_name: tee_market_api::ModelName::new(b"canonical").unwrap(),
            buyer_wallet: Address(support::BUYER_WALLET),
            buyer_pubkey: support::buyer().verifying_key().to_bytes(),
            buyer_box_pubkey: support::BUYER_BOX,
            seller: tee_market_api::Seller {
                wallet: Address(support::SELLER_WALLET),
                miner_pubkey: support::miner_key(),
                tls_spki_sha256: support::TLS,
                rates: support::read_rates(&json!(support::one_row(
                    &json!([1_000_000, 250_000, 2_000_000]),
                    100
                ))),
                provider: support::PROVIDER.as_bytes().to_vec(),
            },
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
        // B §5: the Stream keeps the minutes of its mining report after S1.
        let account = |minutes: MinuteBuckets| {
            let state = [&[tee_market_api::ROLE_STREAM], state.to_bytes().as_slice()].concat();
            [state, b"MINS".to_vec(), minutes.to_bytes()].concat()
        };
        let raw_state = account(MinuteBuckets::default());
        assert!(stream_state(&raw_state).is_some_and(|read| read == state));
        assert!(stream_state(&raw_state[..raw_state.len() - 1]).is_none());
        let mut more = MinuteBuckets::default();
        more.0[0].amount = 1;
        assert!(
            stream_state(&account(more)).is_none(),
            "not the report's total"
        );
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
        let openings: Vec<_> = view
            .events
            .iter()
            .filter(|e| e.data.get(S1_FIELD).is_some())
            .collect();
        let [event] = openings.as_slice() else {
            panic!("the event view requires the one matching S1 opening");
        };
        assert_eq!(event.name, "tee.stream.extended");
        assert_eq!(event.data["s1"], hex::encode(init));
        let seller = test_seller();
        let clock = support::FakeClock::default();
        let applied = seller
            .0
            .apply_update(view.block_time_ms, view.events, &clock);
        applied.unwrap();
        let (_, book, provider, model) = seller.0.deal_parties(&stream).expect("opened deal");
        assert_eq!(
            (book, provider.as_str(), model.as_str()),
            (support::BOOK, support::PROVIDER, support::MODEL)
        );
        server.abort();
    }

    /// G6: the check of a report and of a signature needs more FUEL than an ordinary call.
    #[tokio::test]
    async fn a_verification_and_a_bill_carry_the_fuel_reserve_of_their_methods() {
        for (method, body, fuel) in [
            ("verify", json!({}), tee_market_api::VERIFIER_FUEL),
            (
                "bill",
                json!({"last":true,"sig":"00".repeat(64)}),
                tee_market_api::SIGNATURE_FUEL,
            ),
            ("close", json!({}), tee_market_api::FUEL),
        ] {
            let (endpoint, seen, server) = bridge(Vec::new(), Vec::new()).await;
            let chain = StandChain::new(endpoint, authorized(6).0).unwrap();
            let call = WalletCall {
                to: [3; 64],
                method: method.into(),
                body,
                value: 0,
            };
            let expected = hex::encode(&call.send_body(fuel).unwrap()[4..]);
            chain.wallet_send(&[6; 32], 1_234_000, call).await.unwrap();
            let sent = seen.lock().unwrap()[1]["args"][5].clone();
            assert_eq!(sent, json!(format!("0x{expected}")).to_string(), "{method}");
            server.abort();
        }
    }

    /// W1, G12: a wallet call is the wallet's `send`, signed by the stand
    /// identity with the wallet's key, at the stand time of `inspect` and with
    /// the FUEL reserves of the market.
    #[tokio::test]
    async fn a_wallet_call_is_the_wallets_send() {
        let (endpoint, seen, server) = bridge(Vec::new(), Vec::new()).await;
        let chain = StandChain::new(endpoint, authorized(6).0).unwrap();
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
            // The carried 5, the Book's tariff and the funding of its two answers, once.
            &(5 + tee_market_api::BOOK_FEE + tee_market_api::BOOK_WITHDRAW_NATIVE).to_le_bytes(),
            &tee_market_api::FUEL.to_le_bytes(),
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
                "--address",address(&authorized(6).0),
                "--method","wallet.send",
                "--args-json",json!(format!("0x{}", hex::encode(&send))).to_string(),
                "--identity","package-owner",
                "--block-time","1234","--created-at","1234","--expire-at","1534",
                "--fuel-fee-shells",wallet_send_fuel(&send).to_string()]})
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
        let chain = StandChain::new(endpoint, authorized(6).0).unwrap();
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
                        if body["args"][0]=="--account"{return Json(authorized(6).1)}
                        return Json(json!({"status":"ok",
                            "identities":{"package_owner":"06".repeat(32)},
                            "accounts":[{"address":address(&[3; 64]),"storage_last_paid":2_000}]}));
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
        let chain = StandChain::new(endpoint, authorized(6).0).unwrap();
        let call = WalletCall {
            to: support::STREAM,
            method: "close".into(),
            body: json!({}),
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
                    if body["args"][0] == "--account" {
                        return (axum::http::StatusCode::OK, Json(authorized(6).1));
                    }
                    let state = json!({"status":"ok","identities":{"package_owner":"06".repeat(32)},
                        "accounts":[{"address":address(&[3; 64]),"storage_last_paid":1_234}]});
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
        let chain = StandChain::new(endpoint, authorized(6).0).unwrap();
        let call = WalletCall {
            to: support::STREAM,
            method: "close".into(),
            body: json!({}),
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
                        if body["args"][0]=="--account"{return (axum::http::StatusCode::OK, Json(authorized(6).1))}
                    let state = json!({"status":"ok","identities":{"package_owner":"06".repeat(32)},
                            "accounts":[{"storage_last_paid":1_234}]});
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
        let chain = StandChain::new(endpoint, authorized(6).0).unwrap();
        let call = WalletCall {
            to: support::STREAM,
            method: "stream.close".into(),
            body: json!({}),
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
    /// again at the first newer block after the stream can pay (P7).
    #[test]
    fn p19_the_wallets_events_in_its_contracts_form_send_a_refused_close_again() {
        let mut s = test_seller();
        let clock = crate::state::MemoryClock::default();
        let block_ms = support::NOW * 1000;
        let stream = support::STREAM;
        let close = WalletCall {
            to: stream,
            method: "close".into(),
            body: json!({}),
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
        ];
        let events = (1..).zip(events).map(|(seq, (source, name, fields))| {
            decode_event(&hex::decode(frame(source, seq, name, &fields)).unwrap()).unwrap()
        });
        s.0.apply_update(block_ms, Vec::new(), &clock).unwrap();
        s.0.flight_sent(&close, nonce);
        s.0.apply_update(block_ms, events.collect(), &clock)
            .unwrap();
        assert!(s.0.account_funds(&stream, &Funds::default()));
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
        let chain = StandChain::new(endpoint, authorized(7).0).unwrap();
        assert!(chain.deploy_book(&[7; 32], "canonical", 0).await.is_err());
        let chain = chain.with_books(BookCode {
            gosh: [0x0a; 32],
            packages: k1::PackageIds::fresh([0x0b; 352]),
            selected_code_id: [0x0c; 32],
        });
        assert!(chain.deploy_book(&[6; 32], "canonical", 0).await.is_err());
        seen.lock().unwrap().clear();
        chain.deploy_book(&[7; 32], "canonical", 0).await.unwrap();
        let salt = [&b"market.book"[..], b"canonical", &[0; 8]].concat();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen[1],
            json!({"command":"deploy","args":[
                "--selected-code-id","0c".repeat(32),
                "--salt-hex",hex::encode(salt),
                "--init-json",json!(format!("0x{}", "0b".repeat(352))).to_string(),
                "--owner-id","0a".repeat(32),
                "--block-time","1234","--created-at","1234","--expire-at","1534",
                "--fuel-fee-shells",DEPLOY_FUEL.to_string()]})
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
        let wallet = authorized(6).0;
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
        let wallet = authorized(6).0;
        let nonce = 1_001_123;
        let call = WalletCall {
            to: support::STREAM,
            method: "close".into(),
            body: json!({}),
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
                        "inspect" if request["args"][0] == "--account" => {
                            Json(authorized(6).1).into_response()
                        }
                        "inspect" => Json(json!({
                            "status": "ok",
                            "identities": {"package_owner": "06".repeat(32)},
                            "accounts": [{"storage_last_paid": 1_003}]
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
        seller.0.identities.wallet_address = wallet;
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
}
