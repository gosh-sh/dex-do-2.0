//! The provider's `usage` of each finished answer, as the seller passed it on: no signed fact. It is
//! kept beside the record of its deal (C9) and goes with it, or, for a request with the
//! application's own ID, in a record of its own until the application acknowledges it.

use crate::{field, private, sdk::Request, write_record, Buyer, Open};
use bytes::Bytes;
use hyper::body::{Body, Frame};
use serde_json::{json, value::RawValue, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{ready, Context, Poll},
};
use tee_miner_provider_api::form;
use tee_seller::network::INCOMPLETE;
use tokio::runtime::Handle;

/// The provider's `usage` of one request, as the seller passed it on: no signed fact. A number is
/// none when the provider did not report it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Usage {
    /// The object exactly as the provider sent it.
    pub reported: String,
    /// `prompt_tokens`: the whole input, with `cached` and `cache_write`.
    pub input: Option<u64>,
    /// `prompt_tokens_details.cached_tokens`: the input read from the provider's cache.
    pub cached: Option<u64>,
    /// `prompt_tokens_details.cache_write_tokens`: the input written to it.
    pub cache_write: Option<u64>,
    /// `completion_tokens`.
    pub output: Option<u64>,
    /// `input`, `cached`, `output`, `write_short` and `write_long` of the request's
    /// row in the report linked by `tee.request.closed`, which the seller's TEE signed and which the deal pays; none before that
    /// event.
    pub certified: Option<[u64; 5]>,
}

impl Usage {
    /// Whether the certified numbers are others than the reported ones. Tokens read from or written
    /// to the cache that the provider did not report are certified as 0 (T §11.2).
    pub fn differs(&self) -> bool {
        // Numbers and files have no output tokens; then 0 is certified.
        let [read, written, answered] =
            [self.cached, self.cache_write, self.output].map(|count| count.or(Some(0)));
        self.certified
            .is_some_and(|[input, cached, output, short, long]| {
                [
                    Some(input),
                    Some(cached),
                    short.checked_add(long),
                    Some(output),
                ] != [self.input, read, written, answered]
            })
    }
}

impl fmt::Display for Usage {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [input, cached, write, output] =
            [self.input, self.cached, self.cache_write, self.output]
                .map(|count| count.map_or("not reported".into(), |count| count.to_string()));
        write!(
            out,
            "tokens: input {input} (cached {cached}, cache writes {write}), output {output}"
        )
    }
}

/// One attempt of a call with the application's own ID, from before it went out until
/// `Client::acknowledge`. A call that moved to another seller has one for each attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The application's ID of the call. It never leaves this computer.
    pub id: String,
    pub request: Request,
    pub usage: RecordedUsage,
    /// The numbers of its signed row in the report linked by `tee.request.closed`, as in `Usage::certified`.
    pub certified: Option<[u64; 5]>,
    /// What the deal paid for it with the commission, in SHELL base units; none while the seller can
    /// still bill it, a report is unverified or a part of the deal's history is missing. It is 0 for a request that the seller
    /// refused, and for one that was not billed when its deal ended.
    pub paid: Option<u128>,
}

/// The provider's usage of a recorded request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordedUsage {
    /// The client still waits for the answer or reads it.
    Pending,
    Kept(Usage),
    /// None will come: the seller refused the request, the answer had none or broke off, or the
    /// process ended before the end of the answer. `Client::receipt` can still have the package of a
    /// protected request.
    Lost,
}

pub(crate) fn file(disk: &Path, stream: &[u8; 64]) -> PathBuf {
    disk.join(hex::encode(stream)).with_extension("usage")
}

/// The record of a request with the application's ID: its ID and Book, and then the line of its
/// usage as in `file`.
const RECORD: &str = "record";

fn record_file(disk: &Path, request: &Request) -> PathBuf {
    let name = format!("{}-{}", hex::encode(request.stream), request.n);
    disk.join(name).with_extension(RECORD)
}

/// The request whose record `path` is.
pub(crate) fn recorded(path: &Path) -> Option<Request> {
    let name = path.file_stem()?.to_str()?;
    let (stream, n) = name.split_once('-')?;
    let request = Request {
        stream: hex::decode(stream).ok()?.try_into().ok()?,
        n: n.parse().ok()?,
    };
    (path.extension()? == RECORD).then_some(request)
}

/// What the file of a record holds: the Book of its request, the application's ID, and the bytes with
/// the line of its usage.
type Stored = ([u8; 64], String, Vec<u8>);

/// The record at `path`, in one read; none once it is gone.
pub(crate) fn read_record(path: &Path) -> io::Result<Option<Stored>> {
    let kept = match fs::read(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        kept => kept?,
    };
    let first = kept.split(|byte| *byte == b'\n').next();
    let record: Value = serde_json::from_slice(first.unwrap_or_default())?;
    let book = field(&record, "book").try_into();
    let id = record["id"].as_str().map(str::to_owned);
    let Some((book, id)) = book.ok().zip(id) else {
        let text = format!("{}: not a record of a request", path.display());
        return Err(io::Error::new(io::ErrorKind::InvalidData, text));
    };
    Ok(Some((book, id, kept)))
}

/// A dependency may enable arbitrary_precision for the whole graph. Apply the
/// same finite JSON number range to every field before using any count.
fn readable_usage(value: &Value) -> bool {
    match value {
        Value::Number(number) => number.as_f64().is_some_and(f64::is_finite),
        Value::Array(values) => values.iter().all(readable_usage),
        Value::Object(fields) => fields.values().all(readable_usage),
        _ => true,
    }
}

/// The usage of the request `n` in the lines of `kept`, with the numbers of its `closed` event.
fn usage_in(kept: &[u8], n: u64, closed: Option<&Value>) -> Option<Usage> {
    let lines = kept.split(|byte| *byte == b'\n');
    let mut lines = lines.filter_map(|line| serde_json::from_slice(line).ok());
    let of = |(of, _): &(u64, Box<RawValue>)| *of == n;
    let (_, usage) = lines.find(of)?;
    // An object that cannot be read has no numbers. It hides no other record.
    let value = serde_json::from_str(usage.get())
        .ok()
        .filter(readable_usage)
        .unwrap_or_default();
    // Chat, and the operations beside it, have two names for each number.
    let first = |names: [&str; 2]| names.into_iter().find_map(|name| value[name].as_u64());
    let details = match &value["prompt_tokens_details"] {
        Value::Null => &value["input_tokens_details"],
        details => details,
    };
    Some(Usage {
        reported: usage.get().into(),
        // A ranking has only the total.
        input: first(["prompt_tokens", "input_tokens"]).or(value["total_tokens"].as_u64()),
        cached: details["cached_tokens"].as_u64(),
        cache_write: details["cache_write_tokens"].as_u64(),
        output: first(["completion_tokens", "output_tokens"]),
        certified: closed.and_then(certified),
    })
}

/// Adds the line `[n,usage]`. A line cut by a full disk ends with the next one. A `record` that is
/// gone was acknowledged and stays away.
fn keep(path: &Path, record: bool, n: u64, usage: &RawValue) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.append(true).create(!record);
    private(&mut options);
    let mut file = match options.open(path) {
        Err(error) if record && error.kind() == io::ErrorKind::NotFound => return Ok(()),
        file => file?,
    };
    file.write_all(format!("\n[{n},{usage}]").as_bytes())?;
    file.sync_all()
}

/// A recorded request whose answer can still bring its usage.
pub(crate) struct Attempt {
    buyer: Arc<Buyer>,
    request: Request,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let mut attempts = self.buyer.attempts.lock().unwrap();
        attempts.remove(&(self.request.stream, self.request.n));
    }
}

impl Buyer {
    /// C8, C9: the durable record of the request `n` with the application's `id`, before it goes out.
    pub(crate) fn record_attempt(self: &Arc<Self>, deal: &Open, n: u64, id: &str) -> Attempt {
        let request = Request {
            stream: deal.deal.stream,
            n,
        };
        self.attempts.lock().unwrap().insert((request.stream, n));
        let record = json!({"id":id,"book":hex::encode(deal.book)});
        write_record(&record_file(&self.disk, &request), &record)
            .expect("cannot persist buyer request");
        Attempt {
            buyer: self.clone(),
            request,
        }
    }

    fn keep_usage(&self, deal: &Arc<Open>, n: u64, recorded: bool, usage: &RawValue) {
        let running = self.running.lock().unwrap();
        let deals = self.deals.lock().unwrap();
        let stream = deal.deal.stream;
        let path = if recorded {
            record_file(&self.disk, &Request { stream, n })
        } else {
            file(&self.disk, &stream)
        };
        if *running && (recorded || deals.iter().any(|open| Arc::ptr_eq(open, deal))) {
            if let Err(error) = keep(&path, recorded, n, usage) {
                eprintln!("cannot keep the usage of request {n}: {error}");
            }
        }
    }

    pub(crate) fn usage(&self, request: &Request) -> io::Result<Option<Usage>> {
        let mut kept = fs::read(record_file(&self.disk, request));
        if matches!(&kept, Err(error) if error.kind() == io::ErrorKind::NotFound) {
            kept = fs::read(file(&self.disk, &request.stream));
        }
        let kept = match kept {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            kept => kept?,
        };
        let stream = hex::encode(request.stream);
        let view = self.view.lock().unwrap().clone();
        let mut events = view.events.iter().rev();
        let closed = events.find(|event| {
            event.name == "tee.request.closed"
                && event.data["stream"] == stream
                && event.data["n"] == request.n
        });
        let data = match closed {
            Some(e)
                if crate::evidence::matches_report(
                    &self.disk,
                    &request.stream,
                    request.n,
                    &e.data,
                )? =>
            {
                Some(&e.data)
            }
            _ => None,
        };
        Ok(usage_in(&kept, request.n, data))
    }

    pub(crate) fn records(&self) -> io::Result<Vec<Record>> {
        let mut kept = BTreeMap::new();
        for file in fs::read_dir(&self.disk)? {
            let path = file?.path();
            let Some(Request { stream, n }) = recorded(&path) else {
                continue;
            };
            // In this order: an answer that ends meanwhile has written its usage first.
            let pending = self.attempts.lock().unwrap().contains(&(stream, n));
            if let Some(record) = read_record(&path)? {
                kept.insert((stream, n), (record, pending));
            }
        }
        let view = self.view.lock().unwrap().clone();
        let books = kept
            .iter()
            .map(|((stream, _), ((book, ..), _))| (*stream, *book));
        let (mut closed, mut ended) = (BTreeMap::new(), BTreeSet::new());
        let mut incomplete = BTreeSet::new();
        for (stream, events) in view.of_deals(books) {
            for event in events {
                match (event.name.as_str(), event.data["n"].as_u64()) {
                    ("tee.request.closed", Some(n)) => {
                        closed.insert((stream, n), &event.data);
                    }
                    ("tee.request.closed", None) => {
                        incomplete.insert(stream);
                    }
                    ("tee.stream.ended", _) => {
                        ended.insert(stream);
                        if event.data[INCOMPLETE] == true {
                            incomplete.insert(stream);
                        }
                    }
                    _ => {}
                }
            }
        }
        let records = kept
            .into_iter()
            .map(|((stream, n), ((_, id, kept), pending))| {
                let found = closed.get(&(stream, n)).copied();
                let closed = match found {
                    Some(data)
                        if crate::evidence::matches_report(&self.disk, &stream, n, data)? =>
                    {
                        Some(data)
                    }
                    _ => None,
                };
                let usage = match usage_in(&kept, n, closed) {
                    Some(usage) => RecordedUsage::Kept(usage),
                    None if pending => RecordedUsage::Pending,
                    None => RecordedUsage::Lost,
                };
                let paid = match closed {
                    Some(closed) => {
                        let money = |name: &str| closed[name].as_str()?.parse::<u128>().ok();
                        money("amount").and_then(|amount| amount.checked_add(money("commission")?))
                    }
                    None => (found.is_none()
                        && ended.contains(&stream)
                        && !incomplete.contains(&stream))
                    .then_some(0),
                };
                Ok(Record {
                    id,
                    request: Request { stream, n },
                    usage,
                    certified: closed.and_then(certified),
                    paid,
                })
            });
        records.collect()
    }

    pub(crate) fn acknowledge(&self, request: &Request) -> io::Result<()> {
        match fs::remove_file(record_file(&self.disk, request)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

/// The certified numbers of one authenticated result in a Book report.
fn certified(closed: &Value) -> Option<[u64; 5]> {
    // Work that is not priced by tokens certifies none, whatever the provider reported.
    if closed["tokens"] == false {
        return None;
    }
    let number = |name: &str| closed[name].as_u64();
    Some([
        number("input")?,
        number("cached")?,
        number("output")?,
        number("write_short")?,
        number("write_long")?,
    ])
}

/// The last `usage` of an answer's events.
#[derive(Default)]
struct Reported {
    event: Event,
    usage: Option<Box<RawValue>>,
    /// Reads the answer of an operation beside chat in place of the lines.
    operation: Option<form::Reader>,
}

impl Reported {
    fn read(&mut self, bytes: &[u8]) {
        if let Some(reader) = &mut self.operation {
            return reader.read(bytes);
        }
        for &byte in bytes {
            if byte == b'\n' {
                self.event = Event::default();
            } else if self.event.push(byte) {
                let usage = std::mem::take(&mut self.event.usage);
                let usage = serde_json::from_slice::<Box<RawValue>>(&usage).ok();
                if let Some(usage) = usage.filter(|usage| usage.get().starts_with('{')) {
                    self.usage = Some(usage);
                }
            }
        }
    }

    /// The answer ended.
    fn end(&mut self) {
        if let Some(reader) = &mut self.operation {
            reader.finish();
            self.usage = reader.usage();
        }
    }
}

const DATA: &[u8] = b"data: ";
const USAGE: &[u8] = b"\"usage\"";

/// One line of an answer. Only the value of its top-level `usage` is kept, so the rest of the
/// line needs no memory however long it is.
#[derive(Default)]
struct Event {
    /// The number of bytes of `DATA` already read.
    start: usize,
    /// The line starts otherwise or its object is complete.
    over: bool,
    depth: usize,
    text: bool,
    escaped: bool,
    /// The beginning of the last string at the top level, long enough to know `USAGE`.
    name: Vec<u8>,
    wanted: bool,
    usage: Vec<u8>,
}

impl Event {
    /// Whether `byte` completes the event.
    fn push(&mut self, byte: u8) -> bool {
        if self.over {
            return false;
        }
        if let Some(&expected) = DATA.get(self.start) {
            self.start += 1;
            self.over = byte != expected;
            return false;
        }
        let top = self.depth == 1;
        if self.text {
            if top && self.name.len() <= USAGE.len() {
                self.name.push(byte);
            }
            self.text = self.escaped || byte != b'"';
            self.escaped = !self.escaped && byte == b'\\';
        } else {
            match byte {
                b'"' => {
                    self.text = true;
                    if top {
                        self.name = vec![byte];
                    }
                }
                b'{' | b'[' => self.depth += 1,
                b'}' | b']' => {
                    self.depth = self.depth.saturating_sub(1);
                    self.over = self.depth == 0;
                }
                b':' if top => {
                    self.wanted = self.name == USAGE;
                    if self.wanted {
                        self.usage.clear();
                    }
                    return false;
                }
                b',' if top => self.wanted = false,
                _ => {}
            }
        }
        if self.wanted && !self.over {
            self.usage.push(byte);
        }
        self.over
    }
}

/// An answer after its first token.
struct Rest {
    body: reqwest::Body,
    reported: Reported,
    buyer: Arc<Buyer>,
    deal: Arc<Open>,
    n: u64,
    attempt: Option<Attempt>,
    /// C6: this answer runs.
    _runs: Arc<()>,
}

impl Rest {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, reqwest::Error>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        match &frame {
            Some(Ok(frame)) => {
                let bytes = frame.data_ref();
                self.reported.read(bytes.map_or(&[], |bytes| bytes));
            }
            Some(Err(_)) => {}
            None => {
                self.reported.end();
                if let Some(usage) = &self.reported.usage {
                    let recorded = self.attempt.is_some();
                    self.buyer.keep_usage(&self.deal, self.n, recorded, usage);
                }
            }
        }
        Poll::Ready(frame)
    }
}

/// §2, C1: the rest of an answer for its caller; its break is a failure of the seller, unless the
/// buyer's own view `ended` it.
///
/// The deal pays for an admitted answer also when its caller goes away, so the client then reads it
/// to its end. Not on the connection of a protected deal, which its next request needs: there the
/// package of the request (X6.2) has the usage.
pub(crate) struct Watched {
    rest: Option<Rest>,
    ended: Arc<AtomicBool>,
    read_on: Option<Handle>,
}

impl Watched {
    /// `read` is what came before `rest`.
    pub(crate) fn answer(
        (buyer, deal, n): (Arc<Buyer>, Arc<Open>, u64),
        attempt: Option<Attempt>,
        ended: Arc<AtomicBool>,
        protected: bool,
        operation: bool,
        read: &[u8],
        rest: reqwest::Response,
    ) -> reqwest::Response {
        let content_type = rest.headers().get(http::header::CONTENT_TYPE);
        let content_type = content_type.and_then(|value| value.to_str().ok());
        let operation = operation.then(|| form::Reader::new(form::TOKENS.clone(), content_type));
        let rest = http::Response::from(rest).map(|body| {
            let mut reported = Reported {
                operation,
                ..Reported::default()
            };
            reported.read(read);
            let rest = Some(Rest {
                body,
                reported,
                buyer,
                _runs: deal.runs.clone(),
                deal,
                n,
                attempt,
            });
            let watched = Self {
                rest,
                ended,
                read_on: (!protected).then(Handle::current),
            };
            reqwest::Body::wrap_stream(http_body_util::BodyDataStream::new(watched))
        });
        rest.into()
    }
}

impl Body for Watched {
    type Data = Bytes;
    type Error = reqwest::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, reqwest::Error>>> {
        let Some(rest) = &mut self.rest else {
            return Poll::Ready(None);
        };
        let frame = ready!(rest.poll(cx));
        if !matches!(frame, Some(Ok(_))) {
            let rest = self.rest.take().expect("the rest that ended");
            if frame.is_some() && !self.ended.load(Ordering::SeqCst) {
                rest.buyer.saw_failure(&rest.deal, rest.n);
            }
        }
        Poll::Ready(frame)
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        if let (Some(mut rest), Some(runtime)) = (self.rest.take(), &self.read_on) {
            // An answer can be dropped outside of the runtime.
            runtime.spawn(async move {
                let (buyer, deal) = (rest.buyer.clone(), rest.deal.clone());
                let end = async {
                    while let Some(Ok(_)) = std::future::poll_fn(|cx| rest.poll(cx)).await {}
                };
                tokio::select! {
                    () = end => {}
                    () = buyer.over(&deal) => {}
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reported(parts: &[&[u8]]) -> Option<String> {
        let mut reported = Reported::default();
        parts.iter().for_each(|part| reported.read(part));
        reported.usage.map(|usage| usage.get().to_owned())
    }

    /// The last usage object of the events, byte for byte, wherever the answer was cut in parts.
    #[test]
    fn the_usage_is_that_of_the_last_event_with_one() {
        let first = r#"{"usage":{"prompt_tokens":1}}"#;
        let usage = r#"{"prompt_tokens": 9,  "cost":1.50, "x":null}"#;
        let last = format!("data: {{\"usage\":{usage},\"choices\":[]}}");
        let events = format!(": note\ndata: {first}\n\n{last}\r\n\r\ndata: {{\"usage\":null}}\n");
        for end in ["", "data: {\"usage\":7}\n\ndata: [DONE]\n\n", "data: {"] {
            let events = format!("{events}{end}");
            for cut in 0..=events.len() {
                let (head, tail) = events.as_bytes().split_at(cut);
                assert_eq!(reported(&[head, tail]).as_deref(), Some(usage), "{cut}");
            }
        }
        assert_eq!(reported(&[last.as_bytes()]).as_deref(), Some(usage));
        assert_eq!(reported(&[b"data: {\"usage\":null}\n\n"]), None);
        assert_eq!(reported(&[]), None);
    }

    /// The usage of the other operations, in one JSON answer with a large file or in events.
    #[test]
    fn the_usage_of_an_operation_is_read_beside_a_large_file() {
        let usage = r#"{"input_tokens":50,"output_tokens":7}"#;
        let file = "A".repeat(5 << 20);
        let whole = format!(r#"{{"data":[{{"b64_json":"{file}"}}],"usage":{usage}}}"#);
        let events = format!("data: {{\"type\":\"speech.audio.done\",\"usage\":{usage}}}\n\n");
        for (content_type, text) in [("application/json", whole), ("text/event-stream", events)] {
            let mut reported = Reported {
                operation: Some(form::Reader::new(form::TOKENS.clone(), Some(content_type))),
                ..Reported::default()
            };
            text.as_bytes()
                .chunks(9_999)
                .for_each(|part| reported.read(part));
            reported.end();
            assert_eq!(reported.usage.unwrap().get(), usage, "{content_type}");
        }
        for (usage, numbers) in [
            (usage, [Some(50), Some(7)]),
            (r#"{"total_tokens":815}"#, [Some(815), None]),
            (
                r#"{"prompt_tokens":11,"total_tokens":11}"#,
                [Some(11), None],
            ),
        ] {
            let kept = usage_in(format!("\n[3,{usage}]").as_bytes(), 3, None);
            let kept = kept.unwrap();
            assert_eq!([kept.input, kept.output], numbers);
            let certified = [kept.input.unwrap(), 0, kept.output.unwrap_or(0), 0, 0];
            let certified = Some(certified);
            assert!(!Usage { certified, ..kept }.differs());
        }
    }

    #[test]
    fn usage_survives_a_large_unrelated_field() {
        let part = vec![b'x'; 1 << 20];
        for (start, end) in [
            (
                br#"data: {"usage":{},"text":""#.as_slice(),
                br#""}"#.as_slice(),
            ),
            (br#"data: {"text":""#, br#"","usage":{}}"#),
        ] {
            let mut reader = Reported::default();
            reader.read(start);
            for _ in 0..5 {
                reader.read(&part);
            }
            reader.read(end);
            assert_eq!(reader.usage.as_deref().map(RawValue::get), Some("{}"));
        }
    }

    #[test]
    fn only_a_complete_event_reports_top_level_usage() {
        let line = br#"data: {"text":"\"usage\"","inner":{"usage":{}},"usage":{"s":"\"}"}}"#;
        for i in 0..=line.len() {
            let (left, right) = line.split_at(i);
            assert_eq!(reported(&[left, right]).as_deref(), Some(r#"{"s":"\"}"}"#));
        }
        assert_eq!(
            reported(&[br#"data: {"text":"usage","inner":{"usage":{}}}"#]),
            None
        );
        assert_eq!(reported(&[br#"data: {"usage":{}"#]), None);
    }

    #[test]
    fn a_usage_that_cannot_be_read_keeps_its_text_and_has_no_numbers() {
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(200), "]".repeat(200));
        for usage in [deep.as_str(), r#"{"prompt_tokens":1,"cost":1e999}"#] {
            let line = format!("data: {{\"usage\":{usage}}}\n");
            assert_eq!(reported(&[line.as_bytes()]).as_deref(), Some(usage));
            let kept = usage_in(format!("\n[1,{usage}]").as_bytes(), 1, None).unwrap();
            assert_eq!(kept.reported, usage);
            assert_eq!((kept.input, kept.output), (None, None));
        }
    }

    /// 0 reported, not reported and another number than the certified one.
    #[test]
    fn a_difference_is_another_number_and_no_missing_cached_one() {
        let written = |cached, cache_write, certified| Usage {
            reported: String::new(),
            input: Some(9),
            cached,
            cache_write,
            output: Some(4),
            certified,
        };
        let usage = |cached, certified: Option<[u64; 3]>| {
            let certified = certified.map(|[input, cached, output]| [input, cached, output, 0, 0]);
            written(cached, None, certified)
        };
        for (usage, differs) in [
            (usage(None, None), false),
            // The provider reports all written tokens in one number, the certificate in two.
            (written(None, Some(3), Some([9, 0, 4, 2, 1])), false),
            (written(None, Some(3), Some([9, 0, 4, 3, 0])), false),
            (written(None, Some(3), Some([9, 0, 4, 2, 2])), true),
            (written(None, Some(3), Some([9, 0, 4, 0, 0])), true),
            (written(None, Some(0), Some([9, 0, 4, 0, 0])), false),
            (written(None, None, Some([9, 0, 4, 0, 1])), true),
            (usage(None, Some([9, 0, 4])), false),
            (usage(Some(0), Some([9, 0, 4])), false),
            (usage(Some(2), Some([9, 2, 4])), false),
            (usage(Some(2), Some([9, 0, 4])), true),
            (usage(None, Some([9, 2, 4])), true),
            (usage(None, Some([10, 0, 4])), true),
            (usage(None, Some([9, 0, 5])), true),
        ] {
            assert_eq!(usage.differs(), differs, "{usage:?}");
        }
        let mut usage = usage(Some(0), None);
        let told = "tokens: input 9 (cached 0, cache writes not reported), output 4";
        assert_eq!(usage.to_string(), told);
        usage.input = None;
        assert!(Usage {
            certified: Some([0; 5]),
            ..usage
        }
        .differs());
    }
}
