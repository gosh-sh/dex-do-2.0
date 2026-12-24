//! The provider's `usage` of each finished answer, as the seller passed it on: no signed fact. It is
//! kept beside the record of its deal (C9) and goes with it, or, for a request with the
//! application's own ID, in a record of its own until the application acknowledges it.

use crate::{field, sdk::Request, write_record, Buyer, Open};
use bytes::Bytes;
use hyper::body::{Body, Frame};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::runtime::Handle;

/// T §17: the limit of a whole request, which its streamed answer follows.
const REQUEST: Duration = Duration::from_secs(600);

/// T §17: the delivery buffer of a request. No usage is read from a longer line of an answer.
const LINE: usize = 4 << 20;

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
    /// `input`, `cached` and `output` of the request's `tee.request.closed`, which the seller's TEE
    /// signed and which the deal pays; none before that event.
    pub certified: Option<[u64; 3]>,
}

impl Usage {
    /// Whether the certified numbers are others than the reported ones. Cached tokens that the
    /// provider did not report are certified as 0 (T §11.2).
    pub fn differs(&self) -> bool {
        let reported = [self.input, self.cached.or(Some(0)), self.output];
        self.certified
            .is_some_and(|certified| certified.map(Some) != reported)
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
    /// `input`, `cached` and `output` of its `tee.request.closed`, as in `Usage::certified`.
    pub certified: Option<[u64; 3]>,
    /// What the deal paid for it with the commission, in SHELL base units; none while the seller can
    /// still bill it or the client has not read the chain. It is 0 for a request that the seller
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

/// The usage of the request `n` in the lines of `kept`, with the numbers of its `closed` event.
fn usage_in(kept: &[u8], n: u64, closed: Option<&Value>) -> io::Result<Option<Usage>> {
    let lines = kept.split(|byte| *byte == b'\n');
    let mut lines = lines.filter_map(|line| serde_json::from_slice(line).ok());
    let of = |(of, _): &(u64, Box<RawValue>)| *of == n;
    let Some((_, usage)) = lines.find(of) else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(usage.get())?;
    let details = &value["prompt_tokens_details"];
    Ok(Some(Usage {
        reported: usage.get().into(),
        input: value["prompt_tokens"].as_u64(),
        cached: details["cached_tokens"].as_u64(),
        cache_write: details["cache_write_tokens"].as_u64(),
        output: value["completion_tokens"].as_u64(),
        certified: closed.and_then(certified),
    }))
}

/// Adds the line `[n,usage]`. A line cut by a full disk ends with the next one. A `record` that is
/// gone was acknowledged and stays away.
fn keep(path: &Path, record: bool, n: u64, usage: &RawValue) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.append(true).create(!record).mode(0o600);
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
        usage_in(&kept, request.n, closed.map(|event| &event.data))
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
        for (stream, events) in view.of_deals(books) {
            for event in events {
                match (event.name.as_str(), event.data["n"].as_u64()) {
                    ("tee.request.closed", Some(n)) => {
                        closed.insert((stream, n), &event.data);
                    }
                    ("tee.stream.ended", _) => {
                        ended.insert(stream);
                    }
                    _ => {}
                }
            }
        }
        let records = kept
            .into_iter()
            .map(|((stream, n), ((_, id, kept), pending))| {
                let closed = closed.get(&(stream, n)).copied();
                let usage = match usage_in(&kept, n, closed)? {
                    Some(usage) => RecordedUsage::Kept(usage),
                    None if pending => RecordedUsage::Pending,
                    None => RecordedUsage::Lost,
                };
                let paid = match closed {
                    Some(closed) => {
                        let money = |name: &str| closed[name].as_str()?.parse::<u128>().ok();
                        money("amount").and_then(|amount| amount.checked_add(money("commission")?))
                    }
                    None => ended.contains(&stream).then_some(0),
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

/// The certified numbers of a `tee.request.closed`.
fn certified(closed: &Value) -> Option<[u64; 3]> {
    let number = |name: &str| closed[name].as_u64();
    Some([number("input")?, number("cached")?, number("output")?])
}

/// The last `usage` of an answer's events.
#[derive(Default)]
struct Reported {
    line: Vec<u8>,
    usage: Option<Box<RawValue>>,
}

impl Reported {
    fn read(&mut self, bytes: &[u8]) {
        for part in bytes.split_inclusive(|byte| *byte == b'\n') {
            if self.line.len() <= LINE {
                self.line.extend_from_slice(part);
            }
            if part.ends_with(b"\n") {
                self.end_line();
            }
        }
    }

    fn end_line(&mut self) {
        #[derive(Deserialize)]
        struct Event {
            usage: Option<Box<RawValue>>,
        }
        let event = self.line.strip_prefix(b"data: ");
        let event = event.and_then(|event| serde_json::from_slice::<Event>(event).ok());
        let usage = event.and_then(|event| event.usage);
        if let Some(usage) = usage.filter(|usage| usage.get().starts_with('{')) {
            self.usage = Some(usage);
        }
        self.line.clear();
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
                self.reported.end_line();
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
        read: &[u8],
        rest: reqwest::Response,
    ) -> reqwest::Response {
        let rest = http::Response::from(rest).map(|body| {
            let mut reported = Reported::default();
            reported.read(read);
            let rest = Some(Rest {
                body,
                reported,
                buyer,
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
            let end = async move {
                while let Some(Ok(_)) = std::future::poll_fn(|cx| rest.poll(cx)).await {}
            };
            // The timer needs the runtime, and an answer can be dropped outside of it.
            runtime.spawn(async move { tokio::time::timeout(REQUEST, end).await });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reported(parts: &[&[u8]]) -> Option<String> {
        let mut reported = Reported::default();
        parts.iter().for_each(|part| reported.read(part));
        reported.end_line();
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

    /// T §17: a line beyond the delivery buffer is not kept, and the next event is read.
    #[test]
    fn a_line_beyond_the_delivery_buffer_is_dropped() {
        let mut reported = Reported::default();
        reported.read(b"data: {\"usage\":{},\"x\":\"");
        let part = vec![b'a'; 1 << 20];
        for _ in 0..16 {
            reported.read(&part);
            assert!(reported.line.len() <= LINE + part.len());
        }
        reported.read(b"\"}\n");
        assert!(reported.usage.is_none());
        reported.read(b"data: {\"usage\":{\"prompt_tokens\":1}}\n");
        assert_eq!(reported.usage.unwrap().get(), "{\"prompt_tokens\":1}");
    }

    /// 0 reported, not reported and another number than the certified one.
    #[test]
    fn a_difference_is_another_number_and_no_missing_cached_one() {
        let usage = |cached, certified| Usage {
            reported: String::new(),
            input: Some(9),
            cached,
            cache_write: None,
            output: Some(4),
            certified,
        };
        for (usage, differs) in [
            (usage(None, None), false),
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
            certified: Some([0; 3]),
            ..usage
        }
        .differs());
    }
}
