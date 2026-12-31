//! The events of a contract as the Block Manager serves them (market 3.1). A value that does not
//! fit one event comes in further events of the same transaction, the parts of that event: one
//! named companion, or numbered events of one name with `part` (from 1) and `parts`. A program acts
//! on such an event only with all its parts.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// An `avm_events` row and the parts of its event.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Event {
    pub block_id: String,
    pub src_dapp_id: String,
    pub src_account: String,
    pub tx_hash: String,
    pub lt: String,
    pub time: u64,
    pub seq: u32,
    pub kind: String,
    pub event_class: String,
    pub event_name: String,
    pub topics: Vec<String>,
    pub fields: Vec<EventField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Event>,
}

/// A row's field; an `address` value is `<dapp>:<account>`, a number is decimal.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct EventField {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: Option<String>,
}

const REPORT_ROWS: &str = "tee.request.rows";

/// 3.1: the events that have parts, with the names of these.
const PARTS: [(&str, &[&str]); 13] = [
    (
        "tee.offer.stored",
        &["tee.offer.endpoint", "tee.offer.list"],
    ),
    ("tee.offer.protected", &["tee.offer.evidence"]),
    ("tee.request.closed", &[REPORT_ROWS]),
    ("tee.sandbox.order_created", &["tee.sandbox.order_init"]),
    (
        "tee.sandbox.lease_delivered",
        &["tee.sandbox.delivery_carrier", "tee.sandbox.delivery"],
    ),
    ("tee.sandbox.rekey", &["tee.sandbox.session"]),
    ("tee.release.admitted", &["tee.release.body"]),
    (
        "tee.daughter_release.admitted",
        &["tee.daughter_release.body"],
    ),
    ("miner.order.hosting_v2", &["miner.order.hosting_list"]),
    (
        "deploy.daughter.ordered",
        &["deploy.daughter.terms_v2", "deploy.daughter.authority_v2"],
    ),
    ("deploy.result", &["deploy.answer_v2"]),
    ("deploy.daughter.rechecked", &["deploy.answer_v2"]),
    ("deploy.delete.result", &["deploy.answer_v2"]),
];

/// The names of the parts of the event `name`.
pub fn parts_of(name: &str) -> &'static [&'static str] {
    let of = PARTS.iter().find(|(event, _)| *event == name);
    of.map_or(&[], |(_, parts)| parts)
}

/// Whether `row` is a part of another event.
pub(crate) fn is_part(row: &Value) -> bool {
    let name = row["event_name"].as_str();
    PARTS
        .iter()
        .any(|(_, parts)| name.is_some_and(|name| parts.contains(&name)))
}

/// Whether the event of `row` has parts.
pub(crate) fn has_parts(row: &Value) -> bool {
    !parts_of(row["event_name"].as_str().unwrap_or("")).is_empty()
}

impl Event {
    /// The value of the event's one field `name` of the type `kind`.
    pub fn field(&self, name: &str, kind: &str) -> Option<&str> {
        let mut named = self.fields.iter().filter(|field| field.name == name);
        let field = named.next().filter(|field| field.kind == kind)?;
        named.next().is_none().then_some(field.value.as_deref())?
    }

    fn number(&self, name: &str) -> Option<u64> {
        self.field(name, "u64")?.parse().ok()
    }

    /// The one part `name` of an event whose part is not numbered.
    pub fn part(&self, name: &str) -> Option<&Event> {
        let mut named = self.parts.iter().filter(|part| part.event_name == name);
        let part = named.next()?;
        named
            .all(|other| other.fields == part.fields)
            .then_some(part)
    }

    /// The joined value of the numbered parts `name`, their field `data` (`rows` of a report): each
    /// number from 1 to `parts` is there, a repeated one with the same value, and all agree in
    /// their other fields.
    pub fn joined(&self, name: &str) -> Option<Vec<u8>> {
        let field = if name == REPORT_ROWS { "rows" } else { "data" };
        let named = || self.parts.iter().filter(|part| part.event_name == name);
        let first = named().next()?;
        let count = first.number("parts")?;
        let mut values = BTreeMap::new();
        for part in named() {
            let shared = |event: &Event| -> Vec<EventField> {
                let own = [field, "part"];
                let shared = event.fields.iter();
                let shared = shared.filter(|f| !own.contains(&f.name.as_str()));
                shared.cloned().collect()
            };
            let value = part.field(field, "data")?;
            let number = part.number("part")?;
            if shared(part) != shared(first)
                || !(1..=count).contains(&number)
                || *values.entry(number).or_insert(value) != value
            {
                return None;
            }
        }
        (values.len() as u64 == count).then_some(())?;
        let values = values.into_values().map(hex::decode);
        Some(values.collect::<Result<Vec<_>, _>>().ok()?.concat())
    }

    /// Whether the parts `name` are numbered.
    pub(crate) fn numbered(&self, name: &str) -> bool {
        let mut named = self.parts.iter().filter(|part| part.event_name == name);
        named.any(|part| part.field("part", "u64").is_some())
    }

    /// Whether the event has all its parts.
    pub(crate) fn is_whole(&self) -> bool {
        parts_of(&self.event_name).iter().all(|name| {
            if self.numbered(name) {
                return self.joined(name).is_some();
            }
            self.part(name).is_some()
        })
    }
}

/// The contract and the transaction of a row.
pub(crate) fn transaction(row: &Value) -> [String; 3] {
    ["src_dapp_id", "src_account", "tx_hash"].map(|name| row[name].as_str().unwrap_or("").into())
}

/// Whether `part` belongs to `event`, two events of one transaction: they agree in the fields that
/// both have. One transaction can admit several releases.
fn belongs(part: &Event, event: &Event) -> bool {
    let same = |field: &EventField| {
        let mut named = event.fields.iter().filter(|f| f.name == field.name);
        named.all(|f| f == field)
    };
    parts_of(&event.event_name).contains(&part.event_name.as_str()) && part.fields.iter().all(same)
}

/// 3.1: the rows of one read of a contract in chain order with their parts, which are among the
/// `rows` or, read by their own name, in `parts`. A part is no row of its own. While an event of the
/// last transaction has not all its parts, the read ends before that transaction, and the next read
/// begins with it: the cursor is then the order of the row before it, or that of the last read
/// without one. An older event keeps the parts that it has: no more come.
pub(crate) fn with_parts(
    rows: Vec<Value>,
    parts: Vec<Value>,
) -> (Vec<Value>, Option<Option<String>>) {
    let mut found: BTreeMap<_, Vec<Event>> = BTreeMap::new();
    for row in rows.iter().chain(&parts).filter(|row| is_part(row)) {
        if let Ok(part) = serde_json::from_value(row.clone()) {
            found.entry(transaction(row)).or_default().push(part);
        }
    }
    let last = rows.last().map(transaction);
    let (mut whole, mut before) = (Vec::with_capacity(rows.len()), None);
    // The rows and the cursor before the last transaction.
    let mut start = None;
    let mut waits = false;
    for mut row in rows {
        let of = transaction(&row);
        if start.is_none() && Some(&of) == last.as_ref() {
            start = Some((whole.len(), before.clone()));
        }
        before = row["chain_order"].as_str().map(str::to_owned);
        if is_part(&row) {
            continue;
        }
        if has_parts(&row) {
            if let Ok(mut event) = serde_json::from_value::<Event>(row.clone()) {
                let parts = found.get(&of).into_iter().flatten();
                event.parts = parts
                    .filter(|part| belongs(part, &event))
                    .cloned()
                    .collect();
                waits |= start.is_some() && !event.is_whole();
                row["parts"] = json!(event.parts);
            }
        }
        whole.push(row);
    }
    match start.filter(|_| waits) {
        Some((rows, before)) => {
            whole.truncate(rows);
            (whole, Some(before))
        }
        None => (whole, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, kind: &str, value: &str) -> Value {
        json!({"name": name, "type": kind, "value": value})
    }

    fn row(order: u32, tx: &str, name: &str, fields: Vec<Value>) -> Value {
        json!({"chain_order": format!("{order:04}"), "block_id": "b", "src_dapp_id": "d",
            "src_account": "a", "tx_hash": tx, "lt": "1", "time": 1, "seq": order,
            "kind": "EXTERNAL", "event_class": "1300", "event_name": name, "topics": [],
            "fields": fields})
    }

    fn body(order: u32, tx: &str, data: &str, part: u32, parts: u32, admission: u32) -> Value {
        let fields = vec![
            field("admission", "u64", &admission.to_string()),
            field("data", "data", data),
            field("part", "u64", &part.to_string()),
            field("parts", "u64", &parts.to_string()),
        ];
        row(order, tx, "tee.release.body", fields)
    }

    fn admitted(order: u32, tx: &str, admission: u32) -> Value {
        let fields = vec![field("admission", "u64", &admission.to_string())];
        row(order, tx, "tee.release.admitted", fields)
    }

    fn joined(row: &Value) -> Option<Vec<u8>> {
        let event: Event = serde_json::from_value(row.clone()).unwrap();
        event.joined("tee.release.body")
    }

    #[test]
    fn parts_in_any_order_repeated_and_of_two_events_of_one_transaction_are_joined() {
        let rows = vec![
            admitted(1, "t", 1),
            body(2, "t", "03", 3, 3, 1),
            body(3, "t", "01", 1, 3, 1),
            body(4, "t", "02", 2, 3, 1),
            body(5, "t", "01", 1, 3, 1),
            admitted(6, "t", 2),
            body(7, "t", "0a", 1, 1, 2),
        ];
        let (rows, cut) = with_parts(rows, Vec::new());
        assert_eq!(cut, None);
        let values: Vec<_> = rows.iter().map(joined).collect();
        assert_eq!(values, [Some(vec![1, 2, 3]), Some(vec![10])]);
    }

    #[test]
    fn a_foreign_part_completes_nothing() {
        let mut other = body(3, "t", "02", 2, 2, 1);
        other["src_account"] = json!("other");
        for foreign in [
            other,
            body(3, "u", "02", 2, 2, 1),
            body(3, "t", "02", 2, 2, 7),
        ] {
            let rows = vec![
                admitted(1, "t", 1),
                body(2, "t", "01", 1, 2, 1),
                foreign,
                row(4, "v", "tee.release.added", vec![]),
            ];
            let (rows, cut) = with_parts(rows, Vec::new());
            assert_eq!((rows.len(), cut), (2, None));
            assert_eq!(joined(&rows[0]), None);
        }
    }

    #[test]
    fn a_contradicting_missing_or_extra_part_gives_no_value() {
        for parts in [
            vec![body(2, "t", "01", 1, 2, 1)],
            vec![body(2, "t", "01", 1, 1, 1), body(3, "t", "02", 1, 1, 1)],
            vec![body(2, "t", "01", 1, 2, 1), body(3, "t", "02", 2, 3, 1)],
            vec![body(2, "t", "01", 0, 1, 1)],
            vec![body(2, "t", "01", 1, 1, 1), body(3, "t", "02", 2, 1, 1)],
            vec![],
        ] {
            let later = row(9, "v", "tee.release.added", vec![]);
            let rows = [vec![admitted(1, "t", 1)], parts, vec![later]].concat();
            let (rows, cut) = with_parts(rows, Vec::new());
            assert_eq!((rows.len(), cut), (2, None));
            assert_eq!(joined(&rows[0]), None);
        }
    }

    #[test]
    fn a_read_ends_before_an_event_whose_parts_are_not_all_served_yet() {
        let first = row(1, "s", "tee.release.added", vec![]);
        let begun = vec![
            first.clone(),
            admitted(2, "t", 1),
            body(3, "t", "01", 1, 2, 1),
        ];
        let (rows, cut) = with_parts(begun, Vec::new());
        assert_eq!((rows, cut), (vec![first], Some(Some("0001".into()))));
        let (rows, cut) = with_parts(vec![admitted(2, "t", 1)], Vec::new());
        assert_eq!((rows.len(), cut), (0, Some(None)));
        let parts = vec![body(3, "t", "01", 1, 2, 1), body(4, "t", "02", 2, 2, 1)];
        let (rows, cut) = with_parts(vec![admitted(2, "t", 1)], parts);
        assert_eq!((joined(&rows[0]), cut), (Some(vec![1, 2]), None));
    }
}
