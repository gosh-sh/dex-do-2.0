//! What an offer sells: its price list and its text (market G10, technical section 11.2). The list
//! says what a line is, the text says how the line is counted. The miner counts with it, the seller
//! and the buyer know from it what a request will cost.

use crate::prices::{key, kind, Counts, PriceList};
use crate::Outcome;
use serde::{Deserialize, Serialize};
use serde_json::{value::RawValue, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tee_market_api::{Decode, InvoiceRow, LineCount, Rates};

/// The sizes of a film by number; a request names them in `resolution` or `size`.
const SIZES: [&str; 9] = [
    "", "360p", "480p", "720p", "768p", "1080p", "2k", "4k", "4k_hdr",
];

/// The places of a request that name its size.
const SIZE_PLACES: [&str; 2] = ["/resolution", "/size"];

/// The text of an offer. Members that this version does not know are ignored.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct Text {
    /// The paths under the provider's URL.
    #[serde(default)]
    pub op: Vec<String>,
    /// The lifetimes of a short and a long cache write in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_s: Option<[u32; 2]>,
    /// How each line is counted, in the order of the list. Lines after the last one here, and
    /// those with `{}`, are counted in the usual way of their kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Source>,
    /// How a result is fetched that the provider makes after its first answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<Job>,
    /// What the model can do; for the buyer's choice only.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub can: Map<String, Value>,
}

/// Where the count of a line stands. The first place that holds one counts. A place is a JSON
/// pointer; a list counts its elements, and a number can be written as text.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Places in the answer of the provider.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answer: Vec<String>,
    /// Places in the request of the buyer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request: Vec<String>,
    /// Texts of the request whose characters count.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub characters: Vec<String>,
    /// The number when no place holds one: what the provider documents.
    #[serde(default, rename = "else", skip_serializing_if = "Option::is_none")]
    pub otherwise: Option<f64>,
    /// How many units of the line one unit of the source is: 1000 for seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<f64>,
    /// The least count that the provider bills for a request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub least: Option<u32>,
    /// The members of the request, with their values, for which the line applies.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub when: Map<String, Value>,
}

/// A job of the provider: `{id}` in a path is the id of the job.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// The place of the id in the first answer.
    pub id: String,
    /// The path that answers with the state of the job.
    pub ask: String,
    /// The place of the state, and its last values.
    pub state: String,
    pub done: Vec<String>,
    pub failed: Vec<String>,
    /// The path of the result; without one the last state is the result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
}

impl Source {
    fn default_of(kind: u8) -> Self {
        let places = |places: &[&str]| places.iter().map(|place| (*place).to_owned()).collect();
        let mut source = Self::default();
        match kind {
            kind::PICTURE => {
                source.answer = places(&["/data"]);
                source.request = places(&["/n"]);
                source.otherwise = Some(1.0);
            }
            kind::FILM | kind::SOUND | kind::FILM_IN => {
                source.request = places(&["/seconds", "/duration"]);
                source.scale = Some(1000.0);
            }
            kind::SOUND_IN => {
                source.answer = places(&["/usage/seconds", "/duration"]);
                source.scale = Some(1000.0);
            }
            kind::CHARACTERS => source.characters = places(&["/input"]),
            kind::REQUEST => source.otherwise = Some(1.0),
            _ => {}
        }
        source
    }
    fn is_default(&self) -> bool {
        Self {
            when: Map::new(),
            ..self.clone()
        } == Self::default()
    }
    /// The count; `None` when no place holds a number.
    fn count(&self, asked: &Asked, answer: Option<&BTreeMap<String, Value>>) -> Option<u64> {
        let first = |places: &[String], of: &BTreeMap<String, Value>| {
            places.iter().find_map(|place| number(of.get(place)?))
        };
        let characters = || self.characters.iter().find_map(|p| asked.characters.get(p));
        let number = answer
            .and_then(|answer| first(&self.answer, answer))
            .or_else(|| first(&self.request, &asked.values))
            .or_else(|| characters().map(|count| *count as f64))
            .or(self.otherwise)?;
        let count = (number * self.scale.unwrap_or(1.0)).round();
        if !(0.0..=f64::from(u32::MAX)).contains(&count) {
            return None;
        }
        Some((count as u64).max(self.least.unwrap_or(0).into()))
    }
}

/// A number, or one in a text.
fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim_end_matches('s').parse().ok(),
        _ => None,
    }
}

/// The tokens of an answer by kind. The parts that a provider states inside a whole are taken out
/// of it, so no token is in two kinds.
pub fn tokens(outcome: &Outcome) -> Option<Vec<(u8, u64)>> {
    let usage: Value = outcome
        .usage
        .as_ref()
        .and_then(|usage| serde_json::from_str(usage.get()).ok())
        .unwrap_or_default();
    let part = |side: [&str; 3], name: &str| {
        side.iter()
            .find_map(|details| usage[*details][name].as_u64())
            .unwrap_or(0)
    };
    let sent = [
        "prompt_tokens_details",
        "input_tokens_details",
        "input_token_details",
    ];
    let made = [
        "completion_tokens_details",
        "output_tokens_details",
        "output_token_details",
    ];
    let cached_of = |name: &str| {
        sent.iter()
            .find_map(|details| usage[*details]["cached_tokens_details"][name].as_u64())
            .unwrap_or(0)
    };
    let mut counts = Vec::new();
    // Takes a part out of what is left of its whole.
    let mut take = |left: &mut u64, kind: u8, count: u64| {
        let count = count.min(*left);
        *left -= count;
        counts.push((kind, count));
    };
    let input = outcome.input_tokens?;
    let mut cached = outcome.cached_tokens.unwrap_or(0);
    let short = outcome.write_short_tokens.unwrap_or(0);
    let long = outcome.write_long_tokens.unwrap_or(0);
    let mut plain = input
        .checked_sub(cached)?
        .checked_sub(short)?
        .checked_sub(long)?;
    for (kind, cached_kind, name) in [
        (
            kind::PICTURE_TOKENS_IN,
            kind::CACHED_PICTURE,
            "image_tokens",
        ),
        (kind::SOUND_TOKENS_IN, kind::CACHED_SOUND, "audio_tokens"),
        (kind::FILM_TOKENS_IN, kind::CACHED_FILM, "video_tokens"),
    ] {
        let of_cache = cached_of(name).min(cached);
        take(&mut cached, cached_kind, of_cache);
        take(&mut plain, kind, part(sent, name).saturating_sub(of_cache));
    }
    let mut output = outcome.output_tokens?;
    for (kind, name) in [
        (kind::REASONING, "reasoning_tokens"),
        (kind::PICTURE_TOKENS, "image_tokens"),
        (kind::SOUND_TOKENS, "audio_tokens"),
        (kind::FILM_TOKENS, "video_tokens"),
    ] {
        take(&mut output, kind, part(made, name));
    }
    counts.extend([
        (kind::INPUT, plain),
        (kind::CACHED, cached),
        (kind::WRITE_SHORT, short),
        (kind::WRITE_LONG, long),
        (kind::OUTPUT, output),
    ]);
    Some(counts)
}

/// What a request says about its lines: the values at the places that a sale names, a list as its
/// length, and the lengths of its texts.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Asked {
    values: BTreeMap<String, Value>,
    characters: BTreeMap<String, u64>,
}

/// The price list of an offer with its text.
#[derive(Clone, Debug, PartialEq)]
pub struct Sale {
    pub rates: Rates,
    pub text: Text,
}

impl Sale {
    /// The list and the text of an offer; `None` unless they belong together and every line can be
    /// counted.
    pub fn read(rates: &[u8], text: &[u8]) -> Option<Self> {
        let rates = Rates::from_bytes(rates).ok()?;
        if rates.text_sha256 != <[u8; 32]>::from(Sha256::digest(text)) {
            return None;
        }
        let text = serde_json::from_slice(text).ok()?;
        let sale = Self { rates, text };
        sale.valid().then_some(sale)
    }

    /// The sale of `rates` with `text`, whose hash is put into the list.
    pub fn new(rates: Rates, text: Text) -> Option<Self> {
        let mut sale = Self { rates, text };
        sale.rates.text_sha256 = Sha256::digest(sale.text_bytes()).into();
        (sale.rates.valid() && sale.valid()).then_some(sale)
    }

    /// The bytes of the text, whose hash is in the list.
    pub fn text_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&self.text).unwrap_or_default()
    }

    /// The operations that the deal sells; `None` is a chat completion.
    pub fn sells(&self, operation: Option<&str>) -> bool {
        let path = operation.unwrap_or("/chat/completions");
        self.text.op.iter().any(|op| op == path)
    }

    /// The lifetime of a long cache write in seconds.
    pub fn cache_long_s(&self) -> u32 {
        self.text.cache_s.map_or(0, |[_, long]| long)
    }

    /// The five usual prices of tokens, by the number of their kind, for a request without a list.
    pub fn usual() -> Self {
        Self {
            rates: Rates::chat([0; 32], &[(u32::MAX, [0; 5])]),
            text: Text {
                op: vec!["/chat/completions".into()],
                ..Text::default()
            },
        }
    }

    fn valid(&self) -> bool {
        let countable = |(at, line): (usize, &tee_market_api::RateLine)| {
            let source = self.source(at);
            let counted = key(line.kind, 0, 0).is_token()
                || !source.answer.is_empty()
                || !source.request.is_empty()
                || !source.characters.is_empty()
                || source.otherwise.is_some();
            let named = line.variant == 0 && (line.size == 0 || line.kind != kind::PICTURE);
            counted && (named || !source.when.is_empty())
        };
        !self.text.op.is_empty()
            && self.text.op.iter().all(|path| plain_path(path))
            && self.text.lines.len() <= self.rates.lines.len()
            && self.text.job.as_ref().is_none_or(|job| {
                plain_path(&job.ask)
                    && job.result.as_deref().is_none_or(plain_path)
                    && !job.done.is_empty()
            })
            && self.rates.method().is_some()
            && self.rates.lines.iter().enumerate().all(countable)
    }

    /// Whether every price is one of tokens, so that the usual operations count it.
    pub fn is_tokens(&self) -> bool {
        self.rates.method() == Some(0)
    }

    fn source(&self, line: usize) -> Source {
        let stated = self.text.lines.get(line).cloned().unwrap_or_default();
        if !stated.is_default() {
            return stated;
        }
        Source {
            when: stated.when,
            ..Source::default_of(self.rates.lines[line].kind)
        }
    }

    /// The places of the answer from which lines are counted.
    pub fn places(&self) -> Vec<String> {
        let places: BTreeSet<String> = (0..self.rates.lines.len())
            .flat_map(|line| self.source(line).answer)
            .collect();
        places.into_iter().collect()
    }

    /// The places of a request from which this sale is counted.
    fn request_places(&self) -> BTreeSet<String> {
        let sources = (0..self.rates.lines.len()).map(|line| self.source(line));
        let places = sources.flat_map(|source| {
            let when = source.when.into_iter().map(|(place, _)| place);
            source
                .request
                .into_iter()
                .chain(source.characters)
                .chain(when)
        });
        places.chain(SIZE_PLACES.map(str::to_owned)).collect()
    }

    /// What the request with this body says about the lines of this sale.
    pub fn asked(&self, content_type: &str, body: &[u8]) -> Option<Asked> {
        Some(self.asked_of(&members(self, content_type, body)?))
    }

    /// `asked` of a request that is read already.
    pub fn asked_of(&self, request: &Value) -> Asked {
        let mut asked = Asked::default();
        for place in self.request_places() {
            let value = match request.pointer(&place) {
                Some(Value::Array(list)) => list.len().into(),
                Some(Value::String(text)) => {
                    let count = text.chars().count() as u64;
                    asked.characters.insert(place.clone(), count);
                    Value::String(text.clone())
                }
                Some(value) if !value.is_object() => value.clone(),
                _ => continue,
            };
            asked.values.insert(place, value);
        }
        asked
    }

    /// The line of `kind` for the size and the variant of a request: the one with the most
    /// conditions, all of which hold.
    fn chosen(&self, kind: u8, asked: &Asked) -> Option<usize> {
        let equal = |(place, value): (&String, &Value)| match asked.values.get(place) {
            // The fields of a form are texts.
            Some(Value::String(text)) if !value.is_string() => {
                let written = value.to_string();
                *text == written
            }
            Some(sent) => sent == value,
            None => value.is_null(),
        };
        let mut best: Option<(usize, usize)> = None;
        for (line, row) in self.rates.lines.iter().enumerate() {
            let when = self.source(line).when;
            let named = || {
                SIZE_PLACES
                    .iter()
                    .filter_map(|place| asked.values.get(*place)?.as_str())
                    .any(|size| size.eq_ignore_ascii_case(SIZES[usize::from(row.size)]))
            };
            let weight = match when.len() {
                0 if row.size == 0 => 0,
                0 if named() => 1,
                0 => continue,
                conditions if when.iter().all(equal) => 1 + conditions,
                _ => continue,
            };
            if row.kind == kind && best.is_none_or(|(most, _)| weight > most) {
                best = Some((weight, line));
            }
        }
        best.map(|(_, line)| line)
    }

    /// The used lines of a request: from its answer, or before it from what the request says.
    /// `None` when a count is missing or the list has no price for the request.
    fn counts(
        &self,
        asked: &Asked,
        answer: Option<&BTreeMap<String, Value>>,
        tokens: Vec<(u8, u64)>,
    ) -> Option<Counts> {
        let method = self.rates.method()?;
        let kinds: BTreeSet<u8> = self.rates.lines.iter().map(|line| line.kind).collect();
        let results = kinds
            .iter()
            .map(|kind| key(*kind, 0, 0))
            .any(|k| k.is_result() && k.unit() == method);
        // What is sold: a request without it has no price.
        let sold =
            |kind: u8| key(kind, 0, 0).unit() == method && key(kind, 0, 0).is_result() == results;
        let of = |line: usize| {
            let line = self.rates.lines[line];
            (line.kind, line.size, line.variant)
        };
        let mut parts = Vec::new();
        for (kind, count) in tokens {
            let chosen = self.chosen(kind, asked);
            parts.push((chosen.map_or((kind, 0, 0), of), count));
        }
        for kind in kinds
            .into_iter()
            .filter(|kind| !key(*kind, 0, 0).is_token())
        {
            let chosen = self.chosen(kind, asked);
            let source = chosen.map(|line| self.source(line));
            let count = source
                .as_ref()
                .and_then(|source| source.count(asked, answer));
            match (chosen, count) {
                (Some(line), Some(count)) => parts.push((of(line), count)),
                // The answer will say it.
                (Some(_), None)
                    if answer.is_none() && source.is_some_and(|s| !s.answer.is_empty()) => {}
                _ if sold(kind) => return None,
                // An input that the request does not have.
                _ => {}
            }
        }
        let used = |length: u64| -> Option<Counts> {
            let mut used: BTreeMap<u16, u64> = BTreeMap::new();
            for ((kind, size, variant), count) in &parts {
                match self.rates.find(key(*kind, *size, *variant), length) {
                    Some((line, _)) => *used.entry(line).or_default() += count,
                    // Tokens for which the list has no price at all are free.
                    None if key(*kind, 0, 0).is_token() => {}
                    None => return None,
                }
            }
            used.into_iter()
                .filter(|(_, count)| *count > 0)
                .map(|(line, count)| {
                    Some(LineCount {
                        line,
                        count: u32::try_from(count).ok()?,
                    })
                })
                .collect()
        };
        // The contracts say the length of a request, which does not depend on the step.
        let row = InvoiceRow {
            n: 0,
            first_token_ms: 0,
            generation_ms: 0,
            status: 1,
            code: 200,
            usage: used(0)?,
        };
        used(row.request_length(&self.rates)?)
    }

    /// The used lines of an answered request. Without a usage only a list without tokens counts.
    pub fn count(&self, asked: &Asked, outcome: &Outcome) -> Option<Counts> {
        let tokens = tokens(outcome);
        if tokens.is_none()
            && self
                .rates
                .lines
                .iter()
                .any(|l| key(l.kind, 0, 0).is_token())
        {
            return None;
        }
        let mut answer = outcome.answer.clone();
        // The usage of a chat answer, which is not read by places.
        let usage = outcome.usage.as_ref().and_then(|usage| {
            let usage: Value = serde_json::from_str(usage.get()).ok()?;
            Some(serde_json::json!({ "usage": usage }))
        });
        for place in self.places() {
            if let Some(value) = usage.as_ref().and_then(|usage| usage.pointer(&place)) {
                answer.entry(place).or_insert_with(|| value.clone());
            }
        }
        self.counts(asked, Some(&answer), tokens.unwrap_or_default())
    }

    /// Whether every price is one of tokens, which no request states itself.
    pub fn only_tokens(rates: &Rates) -> bool {
        rates
            .lines
            .iter()
            .all(|line| key(line.kind, 0, 0).is_token())
    }

    /// `ordered` of the request with this body.
    pub fn ordered_in(&self, content_type: &str, body: &[u8]) -> Option<u128> {
        if Self::only_tokens(&self.rates) {
            return Some(0);
        }
        self.ordered(&self.asked(content_type, body)?)
    }

    /// What a request costs beside its tokens as far as it says it itself; `None` when the list
    /// has no price for it.
    pub fn ordered(&self, asked: &Asked) -> Option<u128> {
        self.rates.price(&self.counts(asked, None, Vec::new())?)
    }
}

/// A path under the provider's URL.
fn plain_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| matches!(part, "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.{}".contains(&b))
}

/// The members of a request that `sale` reads: of the JSON object, or the text fields of a form. A
/// list is counted and not kept.
fn members(sale: &Sale, content_type: &str, body: &[u8]) -> Option<Value> {
    let mut members = Map::new();
    if crate::form::is_json(content_type) {
        let all: BTreeMap<String, &RawValue> = serde_json::from_slice(body).ok()?;
        for place in sale.request_places() {
            let name = place.trim_start_matches('/');
            let member = name.split('/').next().unwrap_or_default();
            let Some(raw) = all.get(member) else {
                continue;
            };
            let value = if name == member && raw.get().starts_with('[') {
                let list: Vec<serde::de::IgnoredAny> = serde_json::from_str(raw.get()).ok()?;
                list.len().into()
            } else {
                serde_json::from_str(raw.get()).ok()?
            };
            members.insert(member.to_owned(), value);
        }
        return Some(Value::Object(members));
    }
    for (name, file, text) in crate::form::fields(content_type, body)? {
        if let Some(text) = std::str::from_utf8(text).ok().filter(|_| !file) {
            members.insert(name.to_owned(), text.into());
        }
    }
    Some(Value::Object(members))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tee_market_api::{Encode, RateLine};

    fn counted(sale: &Sale, asked: &Asked, outcome: &Outcome) -> Option<Vec<(u16, u32)>> {
        Some(crate::prices::pairs(&sale.count(asked, outcome)?))
    }

    fn sale(lines: &[(u8, u8, u8, u32, u64)], text: Value) -> Sale {
        let text = text.to_string();
        let line = |&(kind, size, variant, up_to, price): &(u8, u8, u8, u32, u64)| RateLine {
            kind,
            size,
            variant,
            up_to,
            price,
        };
        let rates = Rates {
            text_sha256: Sha256::digest(&text).into(),
            lines: lines.iter().map(line).collect(),
        };
        Sale::read(&rates.to_bytes(), text.as_bytes()).expect("a sale")
    }
    fn outcome(answer: Value, usage: Option<Value>) -> Outcome {
        let number = |name: &str| usage.as_ref().and_then(|usage| usage[name].as_u64());
        Outcome {
            input_tokens: number("prompt_tokens"),
            output_tokens: number("completion_tokens"),
            cached_tokens: number("cached"),
            usage: usage
                .as_ref()
                .map(|usage| serde_json::from_str(&usage.to_string()).unwrap()),
            answer: answer
                .as_object()
                .unwrap()
                .iter()
                .map(|(place, value)| (place.clone(), value.clone()))
                .collect(),
            ..Outcome::default()
        }
    }
    const MAX: u32 = u32::MAX;

    #[test]
    fn tokens_of_each_kind_go_to_their_line_or_to_the_plain_one() {
        let usage = json!({"prompt_tokens":100,"completion_tokens":50,"cached":30,
            "prompt_tokens_details":{"audio_tokens":40,"image_tokens":5,"cached_tokens_details":{"audio_tokens":10}},
            "completion_tokens_details":{"reasoning_tokens":7,"audio_tokens":20}});
        let answered = outcome(json!({}), Some(usage));
        let text = json!({"op":["/chat/completions"]});
        let plain = sale(&[(0, 0, 0, MAX, 1), (4, 0, 0, MAX, 2)], text.clone());
        assert_eq!(
            counted(&plain, &plain.asked_of(&json!({})), &answered),
            Some(vec![(0, 100), (1, 50)])
        );
        let live = sale(
            &[
                (0, 0, 0, MAX, 1),
                (1, 0, 0, MAX, 1),
                (4, 0, 0, MAX, 2),
                (5, 0, 0, MAX, 9),
                (8, 0, 0, MAX, 3),
                (9, 0, 0, MAX, 1),
                (13, 0, 0, MAX, 4),
            ],
            text,
        );
        // 70 new tokens, of them 30 of sound and 5 of a picture without a price of its own.
        assert_eq!(
            counted(&live, &live.asked_of(&json!({})), &answered),
            Some(vec![
                (0, 40),
                (1, 20),
                (2, 23),
                (3, 7),
                (4, 30),
                (5, 10),
                (6, 20)
            ])
        );
        assert_eq!(
            counted(&live, &live.asked_of(&json!({})), &outcome(json!({}), None)),
            None
        );
    }

    #[test]
    fn without_a_result_line_the_input_in_the_unit_of_the_method_is_the_length() {
        // The free text line is no result in the unit of the method.
        let heard = sale(
            &[(4, 0, 0, MAX, 0), (20, 0, 0, 60_000, 9), (20, 0, 0, MAX, 5)],
            json!({"op":["/audio/transcriptions"],
                "lines":[{},{"answer":["/duration"],"scale":1000},{"answer":["/duration"],"scale":1000}]}),
        );
        assert_eq!(heard.rates.method(), Some(3));
        for (seconds, expected) in [(60, (1, 60_000)), (61, (2, 61_000))] {
            let usage = json!({"prompt_tokens":0,"completion_tokens":0});
            let answered = outcome(json!({"/duration":seconds}), Some(usage));
            assert_eq!(
                counted(&heard, &heard.asked_of(&json!({})), &answered),
                Some(vec![expected])
            );
        }
    }

    #[test]
    fn a_film_is_counted_by_size_variant_and_length() {
        let film = sale(
            &[
                (16, 0, 0, MAX, 7),
                (17, 0, 0, MAX, 1),
                (17, 3, 0, 5_000, 2),
                (17, 3, 0, MAX, 3),
                (17, 3, 1, MAX, 4),
                (18, 0, 0, MAX, 5),
            ],
            json!({"op":["/videos"],"lines":[
                {"request":["/input_references"]}, {}, {}, {},
                {"request":["/duration"],"scale":1000,"when":{"/generate_audio":true,"/resolution":"720p"}},
                {"request":["/input_seconds"],"scale":1000}]}),
        );
        assert_eq!(film.rates.method(), Some(2));
        let none = outcome(json!({}), None);
        for (request, expected) in [
            (json!({"duration":4}), vec![(1, 4_000)]),
            (
                json!({"duration":"4","resolution":"720p"}),
                vec![(2, 4_000)],
            ),
            (
                json!({"duration":5.5,"resolution":"720P"}),
                vec![(3, 5_500)],
            ),
            (
                json!({"duration":8,"resolution":"720p","generate_audio":true}),
                vec![(4, 8_000)],
            ),
            (
                json!({"duration":8,"input_references":["a","b"],"input_seconds":2}),
                vec![(0, 2), (1, 8_000), (5, 2_000)],
            ),
        ] {
            assert_eq!(
                counted(&film, &film.asked_of(&request), &none),
                Some(expected),
                "{request}"
            );
        }
        // Without a length there is no price, and nothing to bill.
        assert_eq!(counted(&film, &film.asked_of(&json!({})), &none), None);
        let two = json!({"duration":4,"input_references":["a","b"]});
        assert_eq!(
            film.ordered(&film.asked_of(&two)),
            Some((2 * 7 + 4_000) / 1_000_000)
        );
    }

    #[test]
    fn pictures_sound_characters_and_requests() {
        let one = |kind, op: &str| sale(&[(kind, 0, 0, MAX, 1_000_000)], json!({"op":[op]}));
        let picture = one(15, "/images/generations");
        let came = outcome(json!({"/data":2}), None);
        assert_eq!(
            counted(&picture, &picture.asked_of(&json!({"n":3})), &came),
            Some(vec![(0, 2)])
        );
        assert_eq!(picture.ordered(&picture.asked_of(&json!({"n":3}))), Some(3));
        let speech = one(21, "/audio/speech");
        let none = outcome(json!({}), None);
        let sent = json!({"input":"\u{44f}\u{44f} a"});
        assert_eq!(
            counted(&speech, &speech.asked_of(&sent), &none),
            Some(vec![(0, 4)])
        );
        let rerank = one(24, "/rerank");
        assert_eq!(
            counted(&rerank, &Asked::default(), &none),
            Some(vec![(0, 1)])
        );
        let heard = sale(
            &[(20, 0, 0, MAX, 1)],
            json!({"op":["/audio/transcriptions"],"lines":[
                {"answer":["/duration"],"scale":1000,"least":10000}]}),
        );
        for (seconds, expected) in [(3.25, 10_000), (61.5, 61_500)] {
            let answered = outcome(json!({"/duration":seconds}), None);
            assert_eq!(
                counted(&heard, &heard.asked_of(&json!({})), &answered),
                Some(vec![(0, expected)])
            );
        }
    }

    #[test]
    fn a_list_and_its_text_belong_together() {
        let text = br#"{"op":["/videos"],"new member":1}"#;
        let rates = |lines: Vec<RateLine>, text: &[u8]| {
            Rates {
                text_sha256: Sha256::digest(text).into(),
                lines,
            }
            .to_bytes()
        };
        let film = vec![crate::prices::line(17, 1)];
        assert!(Sale::read(&rates(film.clone(), text), text).is_some());
        assert!(Sale::read(&rates(film.clone(), b"{}"), text).is_none());
        for bad in [
            r#"{"op":[]}"#,
            r#"{"op":["videos"]}"#,
            r#"{"op":["/../videos"]}"#,
            r#"{"op":["/videos"],"lines":[{},{}]}"#,
        ] {
            assert!(
                Sale::read(&rates(film.clone(), bad.as_bytes()), bad.as_bytes()).is_none(),
                "{bad}"
            );
        }
        // Run time has no usual place; a variant needs its condition.
        let variant = vec![RateLine {
            variant: 1,
            ..crate::prices::line(17, 1)
        }];
        for lines in [vec![crate::prices::line(23, 1)], variant] {
            assert!(Sale::read(&rates(lines, text), text).is_none());
        }
    }
}
