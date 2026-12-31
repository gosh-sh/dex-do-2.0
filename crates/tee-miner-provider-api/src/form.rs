//! The operations of a provider beside chat (technical section 11.3): where the counts stand in
//! an answer is data, so one reader serves every operation. It keeps only the named members of an
//! answer, and an answer of any length needs the same memory.

use crate::{
    Body, Head, Origins, Outcome, Parser, Progress, ProviderError, Session, RECEIPT_ENVELOPE_BYTES,
};
use async_trait::async_trait;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{value::RawValue, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock},
};

/// A request of an operation: its path under the base URL and its body as the buyer sent it.
pub struct Call {
    pub path: String,
    pub content_type: String,
    pub body: Vec<u8>,
    /// What the deal sells; none for a probe of the usual operations.
    pub sale: Option<Arc<crate::sale::Sale>>,
}

/// What is sold and how its answer is counted. A place is a JSON pointer into the answer or into
/// an event of its stream.
#[derive(Clone, Debug, Deserialize)]
pub struct Form {
    /// The paths under the base URL of the provider.
    pub op: Vec<String>,
    pub units: Vec<Unit>,
    /// Where the answer names its model.
    #[serde(default)]
    pub model: Vec<String>,
    /// The types of the events that end a stream, beside `[DONE]`.
    #[serde(default)]
    pub ends: Vec<String>,
    /// Further places of the answer that the reader gives; of a list its length.
    #[serde(default)]
    pub answer: Vec<String>,
}

/// One count: the first of the places in `usage` that holds a number, or else `else`.
#[derive(Clone, Debug, Deserialize)]
pub struct Unit {
    pub unit: String,
    #[serde(default)]
    pub usage: Vec<String>,
    #[serde(default, rename = "else")]
    pub otherwise: Option<u64>,
}

/// The operations whose providers report tokens. The first count has the cached one in it, as in
/// a certificate (technical section 12.3).
pub static TOKENS: LazyLock<Arc<Form>> = LazyLock::new(|| {
    Arc::new(
        serde_json::from_str(
            r#"{
"op":["/responses","/completions","/embeddings","/rerank","/images/generations","/images/edits",
 "/audio/speech","/audio/transcriptions","/audio/translations"],
"units":[
 {"unit":"input token","usage":["/response/usage/input_tokens","/usage/input_tokens",
  "/usage/prompt_tokens","/usage/total_tokens"]},
 {"unit":"cached input token","usage":["/response/usage/input_tokens_details/cached_tokens",
  "/usage/input_tokens_details/cached_tokens","/usage/prompt_tokens_details/cached_tokens"],"else":0},
 {"unit":"output token","usage":["/response/usage/output_tokens","/usage/output_tokens",
  "/usage/completion_tokens"],"else":0}],
"model":["/response/model","/model"],
"ends":["response.completed","response.incomplete","image_generation.completed",
 "image_edit.completed","speech.audio.done","transcript.text.done"]}"#,
        )
        .expect("the form of the token operations"),
    )
});

/// The form that reads the answers of `sale`.
pub fn of(sale: Option<&crate::sale::Sale>) -> Arc<Form> {
    match sale {
        None => TOKENS.clone(),
        Some(sale) => Arc::new(Form {
            answer: sale.places(),
            ..Form::clone(&TOKENS)
        }),
    }
}

/// The members of an answer that the reader keeps beside the counts and the model.
const KEPT: [&str; 6] = [
    "/usage",
    "/response/usage",
    "/error",
    "/response/error",
    "/type",
    "/id",
];

/// The deepest nesting that a reader follows, the recursion limit of the JSON parser.
const DEPTH: usize = 128;

struct Frame {
    object: bool,
    /// The place of this value, when a wanted one can lie in it.
    place: Option<String>,
    /// The next string of an object is a key.
    at_key: bool,
    key: Option<String>,
    index: u64,
    /// The values in it.
    count: u64,
    /// The place of a list whose length is asked for.
    counted: Option<usize>,
}

enum State {
    Between,
    Text { escaped: bool, key: bool },
    Literal,
}

/// Reads one JSON text in parts of any size and keeps the values at `places`.
struct Picker {
    places: Arc<[String]>,
    /// Places at which a list is counted and not kept.
    lists: Arc<[String]>,
    frames: Vec<Frame>,
    state: State,
    key: Vec<u8>,
    /// The value that is being kept: its place, its bytes and the depth at which it began.
    kept: Option<(usize, Vec<u8>, usize)>,
    /// The kept values; `None` for one over the receipt's bound.
    found: BTreeMap<usize, Option<Vec<u8>>>,
    ended: bool,
    broken: bool,
}

impl Picker {
    fn new(places: Arc<[String]>, lists: Arc<[String]>) -> Self {
        Self {
            places,
            lists,
            frames: Vec::new(),
            state: State::Between,
            key: Vec::new(),
            kept: None,
            found: BTreeMap::new(),
            ended: false,
            broken: false,
        }
    }

    fn keep(&mut self, bytes: &[u8]) {
        if let Some((_, kept, _)) = &mut self.kept {
            // One byte more than the bound tells that the value is over it.
            let room = (RECEIPT_ENVELOPE_BYTES + 1).saturating_sub(kept.len());
            kept.extend_from_slice(&bytes[..bytes.len().min(room)]);
        }
    }

    /// A value begins; returns its place when a wanted one can lie in it.
    fn begin(&mut self, list: bool) -> (Option<String>, Option<usize>) {
        let place = match self.frames.last_mut() {
            None => String::new(),
            Some(frame) => {
                frame.count += 1;
                let key = match frame.object {
                    true => frame.key.take(),
                    false => Some(frame.index.to_string()),
                };
                match (frame.place.as_ref(), key) {
                    (Some(of), Some(key)) => format!("{of}/{key}"),
                    _ => return (None, None),
                }
            }
        };
        let wanted = self.places.iter().position(|wanted| *wanted == place);
        let counted = wanted.filter(|_| list && self.lists.contains(&place));
        if let Some(at) = wanted.filter(|_| self.kept.is_none() && counted.is_none()) {
            self.kept = Some((at, Vec::new(), self.frames.len()));
        }
        let within = |wanted: &String| {
            wanted
                .strip_prefix(&place)
                .is_some_and(|rest| rest.starts_with('/'))
        };
        (self.places.iter().any(within).then_some(place), counted)
    }

    fn end(&mut self) {
        let depth = self.frames.len();
        if let Some((at, bytes, _)) = self.kept.take_if(|(.., began)| *began == depth) {
            let fits = bytes.len() <= RECEIPT_ENVELOPE_BYTES;
            self.found.insert(at, fits.then_some(bytes));
        }
        self.ended = depth == 0;
    }

    fn read(&mut self, bytes: &[u8]) {
        let mut at = 0;
        while at < bytes.len() && !self.broken {
            let byte = bytes[at];
            match &mut self.state {
                State::Text { escaped, key } => {
                    let key = *key;
                    let rest = &bytes[at..];
                    let mut length = 0;
                    let mut closed = false;
                    while length < rest.len() && !closed {
                        match rest[length] {
                            _ if *escaped => *escaped = false,
                            b'\\' => *escaped = true,
                            b'"' => closed = true,
                            _ => {}
                        }
                        length += 1;
                    }
                    let part = &rest[..length];
                    if key {
                        let room = 256usize.saturating_sub(self.key.len());
                        self.key.extend_from_slice(&part[..part.len().min(room)]);
                    }
                    self.keep(part);
                    at += length;
                    if closed {
                        self.state = State::Between;
                        match self.frames.last_mut().filter(|_| key) {
                            Some(frame) => {
                                frame.key = serde_json::from_slice(&self.key).ok();
                                frame.at_key = false;
                            }
                            None => self.end(),
                        }
                    }
                }
                State::Literal => {
                    if matches!(byte, b',' | b']' | b'}') || byte.is_ascii_whitespace() {
                        self.state = State::Between;
                        self.end();
                    } else {
                        self.keep(&[byte]);
                        at += 1;
                    }
                }
                State::Between => {
                    at += 1;
                    if byte.is_ascii_whitespace() {
                        continue;
                    }
                    if self.ended {
                        self.broken = true;
                        return;
                    }
                    let object = self.frames.last().is_some_and(|frame| frame.object);
                    let at_key = object && self.frames.last().is_some_and(|frame| frame.at_key);
                    match byte {
                        b':' if object && !at_key => self.keep(b":"),
                        b',' => match self.frames.last_mut() {
                            Some(frame) => {
                                frame.at_key = frame.object;
                                frame.index += 1;
                                self.keep(b",");
                            }
                            None => self.broken = true,
                        },
                        b'"' if at_key => {
                            self.key.clear();
                            self.key.push(b'"');
                            self.keep(b"\"");
                            self.state = State::Text {
                                escaped: false,
                                key: true,
                            };
                        }
                        b'}' | b']' => match self.frames.pop() {
                            Some(frame) if frame.object == (byte == b'}') => {
                                if let Some(at) = frame.counted {
                                    let count = frame.count.to_string().into_bytes();
                                    self.found.insert(at, Some(count));
                                }
                                self.keep(&[byte]);
                                self.end();
                            }
                            _ => self.broken = true,
                        },
                        _ if at_key => self.broken = true,
                        b'{' | b'[' => {
                            if self.frames.len() == DEPTH {
                                self.broken = true;
                                return;
                            }
                            let (place, counted) = self.begin(byte == b'[');
                            self.keep(&[byte]);
                            self.frames.push(Frame {
                                object: byte == b'{',
                                place,
                                at_key: byte == b'{',
                                key: None,
                                index: 0,
                                count: 0,
                                counted,
                            });
                        }
                        b'"' => {
                            self.begin(false);
                            self.keep(b"\"");
                            self.state = State::Text {
                                escaped: false,
                                key: false,
                            };
                        }
                        _ => {
                            self.begin(false);
                            self.keep(&[byte]);
                            self.state = State::Literal;
                        }
                    }
                }
            }
        }
    }

    /// The text is over: whether it was one whole value.
    fn finish(&mut self) -> bool {
        if matches!(self.state, State::Literal) {
            self.state = State::Between;
            self.end();
        }
        self.ended && !self.broken
    }
}

/// The lines of an event stream; the data of an event goes to a `Picker` as it comes.
#[derive(Default)]
struct Lines {
    /// The beginning of the line up to its field name, then nothing of a `data` line.
    line: Vec<u8>,
    data: bool,
    /// The first bytes of the event's data.
    first: Vec<u8>,
    /// The value of the event's `event` field.
    name: String,
    /// The last byte was `\r`, whose `\n` ends no second line.
    returned: bool,
}

/// Reads an answer: one JSON text, or the events of a stream.
pub struct Reader {
    form: Arc<Form>,
    places: Arc<[String]>,
    picker: Picker,
    lines: Option<Lines>,
    /// A file, whose bytes hold no count.
    file: bool,
    lists: Arc<[String]>,
    /// The kept values of the answer; of a stream the last one of each place.
    found: BTreeMap<usize, Option<Vec<u8>>>,
    pub terminated: bool,
    /// The error that the provider reported, or an unreadable answer.
    pub error: Option<ProviderError>,
}

impl Reader {
    pub fn new(form: Arc<Form>, content_type: Option<&str>) -> Self {
        let mut places: Vec<String> = KEPT.iter().map(|place| (*place).to_owned()).collect();
        places.extend(form.model.iter().chain(&form.answer).cloned());
        for unit in &form.units {
            places.extend(unit.usage.iter().cloned());
        }
        // A place within another one is read from it.
        let within = |place: &String| {
            let inside = |of: &String| {
                place
                    .strip_prefix(of.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            };
            places.iter().any(inside)
        };
        let places: Arc<[String]> = places
            .iter()
            .filter(|place| !within(place))
            .cloned()
            .collect();
        let lists: Arc<[String]> = form.answer.clone().into();
        let kind = content_type.unwrap_or("json").to_ascii_lowercase();
        Self {
            form,
            picker: Picker::new(places.clone(), lists.clone()),
            places,
            lists,
            file: !is_events(content_type) && !kind.contains("json"),
            lines: is_events(content_type).then(Lines::default),
            found: BTreeMap::new(),
            terminated: false,
            error: None,
        }
    }

    pub fn read(&mut self, bytes: &[u8]) {
        if self.file {
            return;
        }
        let Some(mut lines) = self.lines.take() else {
            self.picker.read(bytes);
            return;
        };
        for part in bytes.split_inclusive(|byte| matches!(byte, b'\n' | b'\r')) {
            let (text, end) = match part.last() {
                Some(end @ (b'\n' | b'\r')) => (&part[..part.len() - 1], Some(*end)),
                _ => (part, None),
            };
            if std::mem::take(&mut lines.returned) && text.is_empty() && end == Some(b'\n') {
                continue;
            }
            lines.returned = end == Some(b'\r');
            self.line(&mut lines, text, end.is_some());
        }
        self.lines = Some(lines);
    }

    fn line(&mut self, lines: &mut Lines, mut text: &[u8], ended: bool) {
        if !lines.data {
            let room = 256usize.saturating_sub(lines.line.len());
            let taken = text.len().min(room);
            lines.line.extend_from_slice(&text[..taken]);
            if let Some(data) = lines.line.strip_prefix(b"data:") {
                let data = data.to_vec();
                text = &text[taken..];
                lines.data = true;
                self.data(lines, &data);
            }
        }
        if lines.data {
            self.data(lines, text);
        }
        if ended {
            if lines.data {
                // Two data lines of an event are two lines of its JSON text.
                self.picker.read(b"\n");
            } else if lines.line.is_empty() {
                self.event(lines);
            } else if let Some(name) = lines.line.strip_prefix(b"event:") {
                lines.name = String::from_utf8_lossy(name).trim().to_owned();
            }
            lines.line.clear();
            lines.data = false;
        }
    }

    fn data(&mut self, lines: &mut Lines, bytes: &[u8]) {
        let room = 16usize.saturating_sub(lines.first.len());
        lines
            .first
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
        self.picker.read(bytes);
    }

    /// An empty line ends an event.
    fn event(&mut self, lines: &mut Lines) {
        let first = std::mem::take(&mut lines.first);
        let name = std::mem::take(&mut lines.name);
        let mut picker = std::mem::replace(
            &mut self.picker,
            Picker::new(self.places.clone(), self.lists.clone()),
        );
        if first.is_empty() {
            return;
        }
        if first.trim_ascii() == b"[DONE]" {
            self.terminated = true;
            return;
        }
        let whole = picker.finish();
        self.take(picker, whole);
        let named = self
            .places
            .iter()
            .position(|place| place == "/type")
            .and_then(|at| self.found.remove(&at).flatten());
        let kind = named
            .and_then(|kind| serde_json::from_slice(&kind).ok())
            .unwrap_or(name);
        if matches!(kind.as_str(), "error" | "response.failed") && self.error.is_none() {
            self.error = Some(ProviderError {
                provider_code: None,
                raw: kind.clone(),
            });
        }
        self.terminated |= self.form.ends.contains(&kind);
    }

    fn take(&mut self, picker: Picker, whole: bool) {
        self.found.extend(picker.found);
        let error = ["/error", "/response/error"]
            .into_iter()
            .find_map(|place| self.value(place).filter(|error| !error.is_null()));
        if self.error.is_none() && (error.is_some() || !whole) {
            let error = error.unwrap_or_default();
            self.error = Some(ProviderError {
                provider_code: error["code"]
                    .as_u64()
                    .and_then(|code| u32::try_from(code).ok()),
                raw: error["message"].as_str().unwrap_or_default().to_owned(),
            });
        }
    }

    /// The answer is over.
    pub fn finish(&mut self) {
        match self.lines.take() {
            None if self.file => self.terminated = true,
            // An event without its empty line is not whole.
            Some(_) => {}
            None => {
                let mut picker = std::mem::replace(
                    &mut self.picker,
                    Picker::new(self.places.clone(), self.lists.clone()),
                );
                let whole = picker.finish();
                self.take(picker, whole);
                self.terminated = whole;
            }
        }
    }

    fn raw(&self, place: &str) -> Option<&[u8]> {
        let at = self.places.iter().position(|kept| kept == place)?;
        self.found.get(&at)?.as_deref()
    }

    /// The value at `place`, which may lie in a kept one.
    fn value(&self, place: &str) -> Option<Value> {
        self.places.iter().enumerate().find_map(|(at, kept)| {
            let rest = place.strip_prefix(kept.as_str())?;
            if !rest.is_empty() && !rest.starts_with('/') {
                return None;
            }
            let value: Value = serde_json::from_slice(self.found.get(&at)?.as_deref()?).ok()?;
            value.pointer(rest).cloned()
        })
    }

    /// The provider's usage, byte for byte.
    pub fn usage(&self) -> Option<Box<RawValue>> {
        ["/response/usage", "/usage"].into_iter().find_map(|place| {
            let usage = self.raw(place).filter(|raw| raw.starts_with(b"{"))?;
            serde_json::from_slice(usage).ok()
        })
    }

    /// The counts in the order of the units; `None` for one that the answer does not give.
    pub fn counts(&self) -> Vec<Option<u64>> {
        let count = |unit: &Unit| {
            let stated = unit.usage.iter().find_map(|place| self.value(place));
            match stated.filter(|value| !value.is_null()) {
                Some(value) => value.as_u64(),
                None => unit.otherwise,
            }
        };
        self.form.units.iter().map(count).collect()
    }

    pub fn outcome(&self) -> Outcome {
        let counts = self.counts();
        let text = |place: &String| {
            let text = self.value(place)?.as_str()?.to_owned();
            (!text.is_empty()).then_some(text)
        };
        Outcome {
            terminated: self.terminated,
            error: self.error.is_some(),
            upstream_id: text(&"/id".to_owned()),
            model_reported: self.form.model.iter().find_map(text),
            usage: self.usage(),
            input_tokens: counts[0],
            cached_tokens: counts[1],
            output_tokens: counts[2],
            write_short_tokens: Some(0),
            write_long_tokens: Some(0),
            answer: (self.form.answer.iter())
                .filter_map(|place| Some((place.clone(), self.value(place)?)))
                .collect(),
            oversized: self.found.values().any(Option::is_none),
            ..Outcome::default()
        }
    }
}

pub fn is_events(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|value| {
        let kind = value.split(';').next().unwrap_or_default();
        kind.trim().eq_ignore_ascii_case("text/event-stream")
    })
}

/// The parser of the token operations (technical section 11.2).
pub struct FormParser {
    pub form: Arc<Form>,
    /// Of a job, whose last state has the counts and whose result is only delivered.
    pub known: Option<Outcome>,
}

#[async_trait]
impl Parser for FormParser {
    async fn parse(
        &mut self,
        _net: &Origins,
        _session: &Session,
        head: &Head,
        mut body: Body,
        progress: &mut dyn Progress,
    ) -> Outcome {
        let content_type = head
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        let mut reader = Reader::new(self.form.clone(), content_type);
        let mut told = (false, false);
        while let Some(chunk) = body.next().await {
            reader.read(&chunk);
            tell(&mut reader, progress, &mut told);
            progress.content();
        }
        reader.finish();
        tell(&mut reader, progress, &mut told);
        match self.known.take() {
            Some(known) => Outcome {
                terminated: reader.terminated,
                error: reader.error.is_some(),
                ..known
            },
            None => reader.outcome(),
        }
    }
}

/// Gives the error and the end to the core, each once.
fn tell(reader: &mut Reader, progress: &mut dyn Progress, told: &mut (bool, bool)) {
    if let Some(error) = reader.error.as_ref().filter(|_| !told.0) {
        told.0 = true;
        progress.provider_error(ProviderError {
            provider_code: error.provider_code,
            raw: error.raw.clone(),
        });
    }
    if reader.terminated && !told.1 {
        told.1 = true;
        progress.terminated();
    }
}

/// The fields of a `multipart/form-data` body: the name, whether it is a file, and the bytes.
pub type Fields<'a> = Vec<(&'a str, bool, &'a [u8])>;

/// The fields of `body`. Only the plain form that every reader takes the same way is accepted:
/// otherwise the provider could read another model than the one that the deal sells.
pub fn fields<'a>(content_type: &str, body: &'a [u8]) -> Option<Fields<'a>> {
    let mut parameters = content_type.split(';');
    let kind = parameters.next()?.trim();
    let boundary = parameters.next()?.trim().strip_prefix("boundary=")?;
    let boundary = boundary
        .strip_prefix('"')
        .and_then(|quoted| quoted.strip_suffix('"'))
        .unwrap_or(boundary);
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&byte);
    if !kind.eq_ignore_ascii_case("multipart/form-data")
        || parameters.next().is_some()
        || !(1..=70).contains(&boundary.len())
        || !boundary.bytes().all(plain)
    {
        return None;
    }
    let find = |within: &[u8], what: &[u8]| {
        (0..=within.len().checked_sub(what.len())?)
            .find(|at| within[*at] == what[0] && within[*at..].starts_with(what))
    };
    let line = format!("\r\n--{boundary}");
    let mut rest = body.strip_prefix(&line.as_bytes()[2..])?;
    let mut fields = Fields::new();
    loop {
        if let Some(end) = rest.strip_prefix(b"--") {
            return (end.is_empty() || end == b"\r\n").then_some(fields);
        }
        rest = rest.strip_prefix(b"\r\n")?;
        let head = find(rest, b"\r\n\r\n")?;
        let (mut name, mut file) = (None, false);
        for header in std::str::from_utf8(&rest[..head]).ok()?.split("\r\n") {
            let (field, value) = header.split_once(':')?;
            if field.eq_ignore_ascii_case("content-type") {
                continue;
            }
            if !field.eq_ignore_ascii_case("content-disposition") || name.is_some() {
                return None;
            }
            let quoted = value.trim().strip_prefix("form-data; name=\"")?;
            let (found, more) = quoted.split_once('"')?;
            let filename = |more: &str| {
                let file = more.strip_prefix("; filename=\"")?.strip_suffix('"')?;
                (!file.contains(['"', '\r', '\n'])).then_some(())
            };
            if !more.is_empty() {
                filename(more)?;
                file = true;
            }
            name = Some(found).filter(|name| !name.contains(['\\', '\r', '\n']));
        }
        let name = name?;
        rest = &rest[head + 4..];
        let end = find(rest, line.as_bytes())?;
        // An array of a form repeats its name.
        if !name.ends_with("[]") && fields.iter().any(|(other, ..)| *other == name) {
            return None;
        }
        fields.push((name, file, &rest[..end]));
        rest = &rest[end + line.len()..];
    }
}

/// The text of the one field `name`.
pub fn field<'a>(fields: &Fields<'a>, name: &str) -> Option<&'a str> {
    let (_, _, bytes) = fields
        .iter()
        .find(|(other, file, _)| *other == name && !file)?;
    std::str::from_utf8(bytes).ok()
}

/// The model that a request names in its JSON or multipart body.
pub fn model(content_type: &str, body: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Named {
        model: String,
    }
    if is_json(content_type) {
        return Some(serde_json::from_slice::<Named>(body).ok()?.model);
    }
    field(&fields(content_type, body)?, "model").map(str::to_owned)
}

pub fn is_json(content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or_default();
    kind.trim().eq_ignore_ascii_case("application/json")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(content_type: &str, answer: &str, part: usize) -> Reader {
        let mut reader = Reader::new(TOKENS.clone(), Some(content_type));
        for part in answer.as_bytes().chunks(part) {
            reader.read(part);
        }
        reader.finish();
        reader
    }

    const JSON: &str = "application/json";
    const EVENTS: &str = "text/event-stream; charset=utf-8";

    #[test]
    fn the_counts_of_each_operation_are_read_wherever_the_answer_is_cut() {
        let cases = [
            (JSON, r#"{"object":"list","data":[{"embedding":[0.1,-2e-3],"usage":{"prompt_tokens":77}}],"model":"m","usage":{"prompt_tokens":2,"total_tokens":2}}"#, [2, 0, 0], Some("m")),
            (JSON, r#"{"created":1,"data":[{"b64_json":"a\"}]\\"}],"usage":{"total_tokens":100,"input_tokens":50,"output_tokens":50,"input_tokens_details":{"text_tokens":10,"image_tokens":40}}}"#, [50, 0, 50], None),
            (JSON, r#"{"model":"m","usage":{"total_tokens":815},"results":[{"index":3,"relevance_score":0.9}]}"#, [815, 0, 0], Some("m")),
            (JSON, r#"{"id":"r","status":"completed","error":null,"model":"m","output":[{"content":[{"text":"{}"}]}],"usage":{"input_tokens":36,"input_tokens_details":{"cached_tokens":6},"output_tokens":87,"total_tokens":123}}"#, [36, 6, 87], Some("m")),
            (JSON, r#"{"text":"Hi","usage":{"type":"tokens","input_tokens":14,"output_tokens":45,"total_tokens":59}}"#, [14, 0, 45], None),
            (EVENTS, "event: response.created\r\ndata: {\"type\":\"response.created\",\"response\":{\"model\":\"m\",\"usage\":null}}\r\n\r\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"m\",\"error\":null,\"usage\":{\"input_tokens\":3,\"output_tokens\":4}}}\r\n\r\n", [3, 0, 4], Some("m")),
            (EVENTS, "data: {\"model\":\"m\",\"choices\":[{\"text\":\"a\"}],\"usage\":null}\n\ndata: {\"model\":\"m\",\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":6}}\n\ndata: [DONE]\n\n", [5, 0, 6], Some("m")),
            (EVENTS, ": note\n\nevent: image_generation.completed\ndata: {\"b64_json\":\"aa\",\ndata: \"usage\":{\"input_tokens\":7,\"output_tokens\":8}}\n\n", [7, 0, 8], None),
        ];
        for (content_type, answer, counts, model) in cases {
            for part in [1, 2, 3, 7, 64, 4096] {
                let reader = read(content_type, answer, part);
                let outcome = reader.outcome();
                let read = [
                    outcome.input_tokens,
                    outcome.cached_tokens,
                    outcome.output_tokens,
                ];
                assert_eq!(read, counts.map(Some), "{part} {answer}");
                assert!(outcome.terminated && !outcome.error, "{part} {answer}");
                assert_eq!(outcome.model_reported.as_deref(), model, "{answer}");
                assert!(outcome.usage.is_some() && !outcome.oversized, "{answer}");
            }
        }
    }

    #[test]
    fn a_broken_or_failed_answer_is_an_error_and_one_without_usage_has_no_counts() {
        for (content_type, answer, terminated) in [
            (JSON, r#"{"usage":{"input_tokens":1}"#, false),
            (JSON, r#"{"usage":{"input_tokens":1}]"#, false),
            (JSON, r#"{"usage":{"input_tokens":1}} {}"#, false),
            (JSON, "", false),
            (
                JSON,
                r#"{"error":{"message":"no"},"usage":{"input_tokens":1}}"#,
                true,
            ),
            (EVENTS, "data: {\"type\":\"error\",\"code\":\"x\"}\n\n", false),
            (
                EVENTS,
                "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"message\":\"x\"}}}\n\n",
                false,
            ),
        ] {
            let outcome = read(content_type, answer, 5).outcome();
            assert!(outcome.error, "{answer}");
            assert_eq!(outcome.terminated, terminated, "{answer}");
        }
        // The end is missing.
        let cut = "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":1}}}\n";
        assert!(!read(EVENTS, cut, 9).outcome().terminated);
        // Time of a file is no count of tokens.
        let whisper = r#"{"text":"a","usage":{"type":"duration","seconds":9}}"#;
        let outcome = read(JSON, whisper, 9).outcome();
        assert_eq!((outcome.input_tokens, outcome.error), (None, false));
        assert_eq!(
            read(JSON, r#"{"usage":{"input_tokens":-1}}"#, 9).counts()[0],
            None
        );
    }

    #[test]
    fn the_memory_does_not_grow_with_the_answer() {
        let mut reader = Reader::new(TOKENS.clone(), Some(JSON));
        reader.read(br#"{"data":[{"b64_json":""#);
        let part = vec![b'A'; 1 << 20];
        for _ in 0..64 {
            reader.read(&part);
        }
        reader.read(br#""}],"numbers":["#);
        for _ in 0..200_000 {
            reader.read(b"0.25,");
        }
        assert!(reader.picker.kept.is_none() && reader.picker.found.is_empty());
        reader.read(br#"1],"usage":{"input_tokens":9,"output_tokens":4096}}"#);
        reader.finish();
        assert_eq!(reader.counts(), [Some(9), Some(0), Some(4096)]);
        // Metadata over the bound of a receipt is dropped and told.
        let mut reader = Reader::new(TOKENS.clone(), Some(JSON));
        reader.read(br#"{"usage":{"input_tokens":1,"x":""#);
        reader.read(&part);
        reader.read(br#""}}"#);
        reader.finish();
        assert!(reader.outcome().oversized);
        assert_eq!(reader.outcome().input_tokens, None);
    }

    #[test]
    fn a_multipart_body_has_one_reading_or_none() {
        let kind = "multipart/form-data; boundary=XX";
        let part = |head: &str, value: &str| format!("--XX\r\n{head}\r\n\r\n{value}\r\n");
        let named = |name: &str, value: &str| {
            part(
                &format!("Content-Disposition: form-data; name=\"{name}\""),
                value,
            )
        };
        let file = part(
            "Content-Disposition: form-data; name=\"file\"; filename=\"a.mp3\"\r\nContent-Type: audio/mpeg",
            "\r\n--X\r\nbytes",
        );
        let body = format!("{file}{}--XX--\r\n", named("model", "whisper"));
        let read = fields(kind, body.as_bytes()).unwrap();
        assert_eq!(read[0], ("file", true, &b"\r\n--X\r\nbytes"[..]));
        assert_eq!(model(kind, body.as_bytes()).as_deref(), Some("whisper"));
        let quoted = "multipart/form-data; boundary=\"XX\"";
        assert_eq!(model(quoted, body.as_bytes()).as_deref(), Some("whisper"));
        let two = named("image[]", "1") + &named("image[]", "2") + "--XX--";
        assert_eq!(fields(kind, two.as_bytes()).unwrap().len(), 2);
        for bad in [
            // A second model, which another reader could take.
            format!("{}{}--XX--", named("model", "a"), named("model", "b")),
            format!("note\r\n{}--XX--", named("model", "a")),
            named("model", "a"),
            format!("{}--XX--more", named("model", "a")),
            part("Content-Disposition: form-data; name=model", "a") + "--XX--",
            part(
                "Content-Disposition: form-data; name=\"a\"; name=\"model\"",
                "a",
            ) + "--XX--",
            part(
                "Content-Disposition: form-data; name=\"a\"; filename*=utf-8''b",
                "a",
            ) + "--XX--",
            part("Content-Disposition: form-data; name=\"a\"\r\nX: 1", "a") + "--XX--",
        ] {
            assert_eq!(fields(kind, bad.as_bytes()), None, "{bad}");
        }
        for kind in [
            "multipart/form-data",
            "text/plain; boundary=XX",
            "multipart/form-data; boundary=XX; boundary=YY",
        ] {
            assert_eq!(fields(kind, body.as_bytes()), None, "{kind}");
        }
    }
}
