//! K4: the executable of a verifier contract, read from the network. A Block Manager serves no code
//! by its hash, but the code is in the block of the deployment that published it. The
//! `avm.account.init` of that deployment names the selected code id and that block. None of the
//! answers is trusted: the bytes count only when their BLAKE3 is the code hash that the contract's
//! selection and, of the code that runs now, its finalized state name.

use super::*;
use std::io::Read as _;
use tokio::task::JoinSet;

/// The deployments of the network up to a time, the newest 1,000 before a cursor.
const DEPLOYMENTS: &str = "query($until: Int, $before: String) { blockchain { avm_events( \
    event_name: \"avm.account.init\", last: 1000, time_to: $until, before: $before) { \
    edges { node { block_id fields { name value } } } \
    pageInfo { startCursor hasPreviousPage } gaps { after_chain_order } } } }";
const BLOCK: &str = "query($hash: String!) { blockchain { block(hash: $hash) { height data } } }";

/// A code and the block that published it.
pub struct Published {
    pub code: Arc<[u8]>,
    pub block: String,
    pub height: u64,
}

/// One code by its package. It is read once and then kept.
#[derive(Default)]
struct Slot {
    code: Option<Arc<[u8]>>,
    /// The contract's state named this code as the one that runs.
    current: bool,
    reading: JoinSet<Option<Published>>,
    since: Option<Instant>,
    failed: bool,
}

#[derive(Default)]
pub(super) struct Codes(Mutex<BTreeMap<[u8; 32], Arc<AsyncMutex<Slot>>>>);

/// A code that a verifier contract selected, by its Init or by a later selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selected {
    /// The package of the code itself (`daughter_chain::package`).
    pub package: [u8; 32],
    /// The selected code id, which the Init of the deployment that published the code names too. That
    /// Init can name the package of an earlier code.
    pub id: [u8; 32],
    /// The block time of the selection.
    pub at: u64,
}

impl Selected {
    /// The code that the event with the fields `data` at the time `at` selects.
    pub fn of(data: &Value, at: u64) -> Option<Self> {
        let id = data["selected_code_id"].as_str();
        let id = id.or(data["selected_code"].as_str())?;
        Some(Self {
            package: dc::selected_package(data)?,
            id: decode_hex(id).ok()?,
            at,
        })
    }

    fn by(event: &avm_events::Event) -> Option<Self> {
        if ![dc::ACCOUNT_INIT, dc::CODE_SELECTED].contains(&event.event_name.as_str()) {
            return None;
        }
        let fields = event.fields.iter();
        let fields = fields.map(|field| (field.name.clone(), json!(field.value)));
        Self::of(&Value::Object(fields.collect()), event.time)
    }
}

/// The last selection among the events `rows` of a verifier.
pub fn current(rows: &[avm_events::Event]) -> &[avm_events::Event] {
    let last = rows.iter().rposition(|row| Selected::by(row).is_some());
    last.map_or(&[], |at| &rows[at..=at])
}

impl NetworkChain {
    /// K4: the executables of the selections `rows` of the verifier `contract`, the last of which is
    /// the code that it runs. It waits for the network; one of the release's `files` takes the place
    /// of a code that the network does not give. A code that is not known yet fails the read.
    pub async fn codes(
        &self,
        contract: &[u8; 64],
        rows: &[avm_events::Event],
        files: &[&[u8]],
    ) -> Result<Vec<Arc<[u8]>>, String> {
        let mut codes = Vec::new();
        for (at, event) in rows.iter().enumerate() {
            let Some(selected) = Selected::by(event) else {
                continue;
            };
            let runs = (at + 1 == rows.len()).then_some(contract);
            let file = || {
                let named =
                    |file: &&&[u8]| dc::package(blake3::hash(file).as_bytes()) == selected.package;
                files.iter().find(named).map(|file| Arc::from(*file))
            };
            let code = self.code(selected, runs, file, true).await?;
            codes.push(code.ok_or("no Block Manager gives the code of a verifier")?);
        }
        Ok(codes)
    }

    /// `codes` for the one code `selected` that `contract` runs, for a reader that asks again with its next pass: it waits for no block, and gives none while the
    /// network is still read.
    pub async fn running_code(&self, contract: &[u8; 64], selected: Selected) -> Option<Arc<[u8]>> {
        let file = || self.verifiers.get(&selected.package).cloned();
        let code = self.code(selected, Some(contract), file, false).await;
        code.ok().flatten()
    }

    /// `running_code` for a code that the contract ran before `selected` was replaced: its state names
    /// a later one.
    pub async fn earlier_code(&self, selected: Selected) -> Option<Arc<[u8]>> {
        let file = || self.verifiers.get(&selected.package).cloned();
        self.code(selected, None, file, false).await.ok().flatten()
    }

    /// Reads the code of each verifier of the market whose selection is among `events`, in chain
    /// order, for `verifier_code`.
    pub async fn read_verifiers(&self, events: &[Event]) {
        let (packages, gosh) = (&self.settings.packages, &self.settings.gosh);
        let of = |platform| k1::verifier(packages, gosh, platform);
        let nitro = Some(k1::nitro_verifier(packages, gosh));
        for contract in [of("snp"), of("tdx"), nitro].into_iter().flatten() {
            let selects = |event: &&Event| {
                event.source == contract
                    && [dc::ACCOUNT_INIT, dc::CODE_SELECTED].contains(&event.name.as_str())
            };
            let Some(event) = events.iter().rev().find(selects) else {
                continue;
            };
            if let Some(selected) = Selected::of(&event.data, event.block_time) {
                self.running_code(&contract, selected).await;
            }
        }
    }

    /// What each Block Manager gives alone for the code that `contract` selected last, by its origin.
    /// The state of the contract must name that code.
    pub async fn published_code(
        &self,
        contract: &[u8; 64],
    ) -> Result<Vec<(String, Option<Published>)>, String> {
        let mut rows = Vec::new();
        for name in [dc::ACCOUNT_INIT, dc::CODE_SELECTED] {
            rows.extend(self.events(Some(contract), Some(name), None).await?.0);
        }
        let selected = current(&rows).first().and_then(Selected::by);
        let selected = selected.ok_or("the contract selected no code")?;
        let state = self.native_account(*contract).await?;
        if !state.is_some_and(|state| dc::package(&state.code) == selected.package) {
            return Err("the state of the contract does not name the code of its events".into());
        }
        let mut published = Vec::new();
        for manager in &self.managers {
            let network = self.network(std::slice::from_ref(manager));
            published.push((manager.origin.clone(), network.published(selected).await));
        }
        Ok(published)
    }

    fn network(&self, managers: &[Manager]) -> Network {
        let managers = managers.iter().map(|manager| Manager {
            origin: manager.origin.clone(),
            client: manager.client.clone(),
            line: manager.line.clone(),
            newest: Mutex::default(),
        });
        Network {
            managers: managers.collect(),
            pause: self.block_production(),
        }
    }

    fn slot(&self, package: &[u8; 32]) -> Arc<AsyncMutex<Slot>> {
        let mut codes = self.codes.0.lock().unwrap();
        codes.entry(*package).or_default().clone()
    }

    /// The code of `package` that was read from the network, and whether it is still being read.
    pub(super) fn code_read(&self, package: &[u8; 32]) -> (Option<Arc<[u8]>>, bool) {
        match self.slot(package).try_lock() {
            Ok(slot) => (slot.code.clone(), !slot.failed && !slot.reading.is_empty()),
            Err(_) => (None, true),
        }
    }

    /// The code `selected`, which the contract `runs`, if given, has to run now.
    async fn code(
        &self,
        selected: Selected,
        runs: Option<&[u8; 64]>,
        file: impl Fn() -> Option<Arc<[u8]>>,
        wait: bool,
    ) -> Result<Option<Arc<[u8]>>, String> {
        let package = selected.package;
        let slot = self.slot(&package);
        let mut slot = match wait {
            true => slot.lock().await,
            false => match slot.try_lock() {
                Ok(slot) => slot,
                Err(_) => return Ok(None),
            },
        };
        if let Some(contract) = runs.filter(|_| !slot.current) {
            let state = self.native_account(*contract).await?;
            if !state.is_some_and(|state| dc::package(&state.code) == package) {
                return Ok(None);
            }
            slot.current = true;
        }
        if slot.code.is_some() {
            return Ok(slot.code.clone());
        }
        if slot.reading.is_empty() {
            let network = self.network(&self.managers);
            let again = slot.failed;
            slot.reading.spawn(async move {
                if again {
                    // 3.1: "again once per block production time".
                    tokio::time::sleep(network.pause).await;
                }
                network.published(selected).await
            });
            slot.since = Some(Instant::now());
        }
        let file = file();
        // 3.1: every Block Manager had a block production time for its answer.
        let asked = self.block_production() * self.managers.len() as u32;
        let asked = slot.since.map_or_else(Instant::now, |since| since + asked);
        let read = match (wait, &file) {
            (false, _) => slot.reading.try_join_next(),
            (true, None) => slot.reading.join_next().await,
            (true, Some(_)) => {
                let read = tokio::time::timeout_at(asked, slot.reading.join_next());
                read.await.ok().flatten()
            }
        };
        Ok(match read {
            Some(read) => {
                let read = read.ok().flatten();
                slot.failed = read.is_none();
                slot.code = read.map(|read| read.code).or(file);
                slot.code.clone()
            }
            None => file.filter(|_| Instant::now() >= asked),
        })
    }
}

/// The Block Managers for a reading that holds up nothing else.
struct Network {
    managers: Vec<Manager>,
    pause: Duration,
}

impl Network {
    /// What `take` finds in the first answer of use, as 3.1 has it: an answer of no use sends the
    /// request on at once, no answer after one block production time, and once every Block Manager
    /// has it, the ones without an answer get it again after pauses that double.
    async fn ask<T>(
        &self,
        query: &str,
        variables: Value,
        take: impl Fn(&Value) -> Option<T>,
    ) -> Option<T> {
        let variables = &variables;
        let mut asked = FuturesUnordered::new();
        let mut useless = BTreeSet::new();
        let mut pause = self.pause;
        for turn in 0.. {
            if useless.len() == self.managers.len() {
                break;
            }
            let at = turn % self.managers.len();
            if !useless.contains(&at) {
                let manager = &self.managers[at];
                let request = manager.graphql(query, variables);
                let line = manager.line.clone();
                asked.push(async move { (at, sent(line, request).await) });
            }
            if turn >= self.managers.len() {
                pause = pause.saturating_mul(2);
            }
            let Ok(Some((at, answer))) = tokio::time::timeout(pause, asked.next()).await else {
                continue;
            };
            let answer = answer.ok().filter(|(status, _)| status.is_success());
            let reply = answer.and_then(|(_, body)| serde_json::from_slice(&body).ok());
            let found = reply.and_then(|reply| take(&reply));
            if found.is_some() {
                return found;
            }
            useless.insert(at);
        }
        None
    }

    /// The code `selected` from the block that published it, which is not later than the selection.
    /// Only the first deployment of a code carries it, so the search goes back from the newest one.
    async fn published(&self, selected: Selected) -> Option<Published> {
        let named = hex::encode(selected.id);
        let mut before = Value::Null;
        loop {
            let variables = json!({"until": selected.at, "before": before});
            let page = |gaps: bool| {
                move |reply: &Value| {
                    let page = &reply["data"]["blockchain"]["avm_events"];
                    let whole = page["gaps"].as_array().is_none_or(Vec::is_empty);
                    (page["edges"].is_array() && (gaps || whole)).then(|| page.clone())
                }
            };
            let mut found = self.ask(DEPLOYMENTS, variables.clone(), page(false)).await;
            if found.is_none() {
                found = self.ask(DEPLOYMENTS, variables, page(true)).await;
            }
            let mut page = found?;
            for edge in page["edges"].as_array()?.iter().rev() {
                let event = &edge["node"];
                if !has_field(event, "selected_code", &named) {
                    continue;
                }
                let block = json!({"hash": event["block_id"]});
                let code = |reply: &Value| {
                    Some(Published {
                        code: code_in(&unpacked(reply)?, &selected.package)?,
                        block: event["block_id"].as_str()?.to_owned(),
                        height: reply["data"]["blockchain"]["block"]["height"].as_u64()?,
                    })
                };
                let published = self.ask(BLOCK, block, code).await;
                if published.is_some() {
                    return published;
                }
            }
            let next = page["pageInfo"]["startCursor"].take();
            if page["pageInfo"]["hasPreviousPage"] != true || !next.is_string() || next == before {
                return None;
            }
            before = next;
        }
    }
}

/// The bytes of the block in the reply to `BLOCK`.
fn unpacked(reply: &Value) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let data = reply["data"]["blockchain"]["block"]["data"].as_str()?;
    let data = base64::engine::general_purpose::STANDARD
        .decode(data)
        .ok()?;
    let mut block = Vec::new();
    let mut unpacked = ruzstd::StreamingDecoder::new(&data[..]).ok()?;
    unpacked.read_to_end(&mut block).ok()?;
    Some(block)
}

/// The code of `package` in a block: its BLAKE3, its length with the four bytes of the next field,
/// that length as two little-endian u32, and the module.
fn code_in(block: &[u8], package: &[u8; 32]) -> Option<Arc<[u8]>> {
    const HEAD: usize = 40;
    let starts = block.windows(8).enumerate().skip(HEAD);
    let starts = starts.filter(|(_, bytes)| *bytes == b"\0asm\x01\0\0\0");
    for (start, _) in starts {
        let (hash, lengths) = block[start - HEAD..start].split_at(32);
        let hash: &[u8; 32] = hash.try_into().ok()?;
        let length = |at: usize| lengths[at..at + 4].try_into().map(u32::from_le_bytes).ok();
        let size = length(4)?;
        if dc::package(hash) != *package || length(0)? != size.wrapping_add(4) {
            continue;
        }
        let code = block.get(start..start + size as usize);
        if let Some(code) = code.filter(|code| blake3::hash(code).as_bytes() == hash) {
            return Some(code.into());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The block of Shellnet at height 3270623 of thread 0, as a Block Manager gives it: the
    /// deployment that published the code of the name root.
    const PUBLISHED: &[u8] = include_bytes!("../../tests/data/published_code_block.zst");
    const CODE: &str = "37a19aa04e7e75689d12c18c64fd9f0e8486bb25f005838cb65b772969d53537";

    fn reply(data: &[u8]) -> Value {
        use base64::Engine as _;
        let data = base64::engine::general_purpose::STANDARD.encode(data);
        json!({"data": {"blockchain": {"block": {"data": data}}}})
    }

    #[test]
    fn k4_the_code_is_cut_out_of_the_real_block_that_published_it() {
        let hash = decode_hex(CODE).unwrap();
        // The Init of that deployment names this package.
        let package = dc::package(&hash);
        assert_eq!(
            hex::encode(package),
            "c70141ff5cb1b1693ca4d8604eb8f9bce6946ce689954e1dfac0d79861eca72b"
        );
        let block = unpacked(&reply(PUBLISHED)).unwrap();
        let code = code_in(&block, &package).unwrap();
        assert_eq!(code.len(), 65_093);
        assert_eq!(blake3::hash(&code).as_bytes(), &hash);
        assert_eq!(code_in(&block, &dc::package(&[7; 32])), None);
        // Another byte of the code, a cut block and a block that is not there give nothing.
        let mut other = block.clone();
        other[5_000] ^= 1;
        assert_eq!(code_in(&other, &package), None);
        assert_eq!(code_in(&block[..60_000], &package), None);
        assert_eq!(unpacked(&reply(&PUBLISHED[..9_000])), None);
        assert_eq!(
            unpacked(&json!({"data": {"blockchain": {"block": null}}})),
            None
        );
    }
}
