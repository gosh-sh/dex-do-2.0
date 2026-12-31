//! The tasks of the channel probes (technical section 10.9). The module with the router's
//! own tasks takes the place of `next` and `finished`: the one gives each probe its question,
//! the other gets each ended probe. Here `next` goes through a short list, and `finished`
//! keeps nothing.

use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tee_miner_provider_api::sale::Sale;

/// What the seller sells by a price list with a text, and the members of a probe's request that he
/// adds to its question.
pub(crate) type Sold = (Arc<Sale>, Map<String, Value>);

/// The question of a probe: the `messages` of a chat and the output limit of the answer, or the
/// request of another operation.
#[derive(Clone)]
pub(crate) struct Task {
    pub id: String,
    pub messages: Value,
    pub limit: u32,
    /// The members of the request of another operation.
    request: Value,
}

/// The operations beside chat that a probe asks for, in this order (section 10.9).
pub(crate) const OPERATIONS: [&str; 7] = [
    "/responses",
    "/completions",
    "/embeddings",
    "/rerank",
    "/images/generations",
    "/audio/speech",
    "/audio/transcriptions",
];

impl Task {
    /// The body of the operation's request for `model`, with its content type.
    pub fn body(&self, model: &str, sold: Option<&Sold>) -> (&'static str, Vec<u8>) {
        if let Value::Object(mut request) = self.request.clone() {
            request.insert("model".into(), json!(model));
            if let Some((sale, members)) = sold {
                // Only the count of tokens needs the events of a speech.
                if !sale.is_tokens() {
                    request.remove("stream_format");
                }
                request.extend(members.clone());
            }
            let request = Value::Object(request);
            return ("application/json", request.to_string().into_bytes());
        }
        let members = sold.iter().flat_map(|(_, members)| members);
        let mut body: String = members
            .map(|(name, value)| {
                let value = value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned);
                format!(
                    "--probe\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                )
            })
            .collect();
        body += &format!(
            "--probe\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n{model}\r\n--probe\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"sound.wav\"\r\n\
             Content-Type: audio/wav\r\n\r\n"
        );
        let mut body = body.into_bytes();
        body.extend(sound());
        body.extend(b"\r\n--probe--\r\n");
        ("multipart/form-data; boundary=probe", body)
    }
}

/// Two seconds of a melody as a WAV file of 16,000 samples a second.
fn sound() -> Vec<u8> {
    let samples = 32_000_u32;
    let mut wav = b"RIFF".to_vec();
    wav.extend((36 + 2 * samples).to_le_bytes());
    wav.extend(b"WAVEfmt \x10\0\0\0\x01\0\x01\0");
    wav.extend(16_000_u32.to_le_bytes());
    wav.extend(32_000_u32.to_le_bytes());
    wav.extend(b"\x02\0\x10\0data");
    wav.extend((2 * samples).to_le_bytes());
    for at in 0..samples {
        let tone = [262.0, 330.0, 392.0, 523.0][at as usize / 8_000];
        let wave = (f64::from(at) * tone * std::f64::consts::TAU / 16_000.0).sin();
        wav.extend(((wave * 12_000.0) as i16).to_le_bytes());
    }
    wav
}

/// Pictures to draw.
const PICTURES: [&str; 3] = [
    "A small red fishing boat beside a stone pier at sunrise, watercolour.",
    "A wooden desk with an open notebook, a brass lamp and a cup of tea, seen from above.",
    "Three paper birds in blue, yellow and green on a white background.",
];

/// Sentences to speak.
const SENTENCES: [&str; 3] = [
    "The ferry leaves from pier four at a quarter past nine.",
    "Please turn left after the bridge and wait at the yellow door.",
    "Tomorrow will be cloudy in the north and sunny in the south.",
];

/// What a probe brought, whether it passed or not; never a text of the answer or a buyer's request.
#[allow(dead_code)] // Only the tests read it until the router's module is here.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct FinishedProbe {
    /// The `id` of its task.
    pub task: String,
    pub provider: String,
    pub model: String,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    /// The times and the HTTP status of its certificate (section 12.3).
    pub first_token_ms: u32,
    pub duration_ms: u32,
    pub code: u16,
    /// The answer meets every condition of section 10.6, step 13.
    pub certified: bool,
}

/// The length of the answer that each task of the list asks for, which is also its limit.
pub(crate) const LIMIT: u32 = 200;

/// Each asks for an answer as long as the others, because the speed is measured over it.
const TASKS: [(&str, &str); 8] = [
    (
        "story",
        "Write a story about a lighthouse keeper who finds an old map.",
    ),
    (
        "letter",
        "Write a polite letter that asks a town library to open on Sundays, with three reasons.",
    ),
    (
        "code-merge",
        "Write a Python function that merges two sorted lists into one sorted list without a \
         library, and explain how it works.",
    ),
    (
        "code-defect",
        "This JavaScript function fails for some arrays: function largest(a) { let m = 0; \
         for (const x of a) if (x > m) m = x; return m; } Say for which ones and why, and write \
         a correct one.",
    ),
    (
        "reasoning-train",
        "A train leaves at 09:40, drives 150 km at 60 km/h, waits 25 minutes and drives 90 km at \
         90 km/h. When does it arrive? Explain each step.",
    ),
    (
        "reasoning-boxes",
        "Three boxes are labelled apples, oranges, and apples and oranges. Every label is wrong. \
         You may take one fruit out of one box. How do you find the right labels? Explain why it \
         works.",
    ),
    (
        "extraction-facts",
        "List each date, place and amount in this text and say what it stands for: The harbour \
         museum in Bergen opened on 3 May 1998 and cost 2.4 million euros. A storm on 12 January \
         2005 damaged its roof; the repair took 7 months and cost 310,000 euros. In 2019 it moved \
         to Stavanger, where 86,000 people visited it in the first year.",
    ),
    (
        "extraction-json",
        "Turn this order into a JSON object with a list of items and a total, and explain each \
         field: 3 boxes of A4 paper at 4.50 each, 12 blue pens at 0.80 each, 1 desk lamp at 27.90, \
         delivery 5.00, paid by bank transfer, to be delivered on a Tuesday before noon.",
    ),
];

#[derive(Default)]
pub(crate) struct ProbeTasks {
    next: AtomicUsize,
    #[cfg(test)]
    pub seen: std::sync::Mutex<Vec<FinishedProbe>>,
}

impl ProbeTasks {
    /// The task of the next probe of chat or of the other `operation`, in turn over the whole
    /// miner.
    pub fn next(&self, operation: Option<&str>) -> Task {
        let at = self.next.fetch_add(1, Ordering::Relaxed);
        operation.map_or_else(|| task(at), |operation| operation_task(at, operation))
    }

    pub fn finished(&self, _probe: FinishedProbe) {
        #[cfg(test)]
        self.seen.lock().unwrap().push(_probe);
    }
}

/// The task of the probe number `at`.
pub(crate) fn task(at: usize) -> Task {
    let (id, text) = TASKS[at % TASKS.len()];
    Task {
        id: id.to_owned(),
        messages: json!([{"role": "user", "content": format!(
            "{text} Write an answer of {LIMIT} tokens. Do not call a function."
        )}]),
        limit: LIMIT,
        request: Value::Null,
    }
}

#[cfg(any(test, feature = "test-market"))]
pub(crate) fn is_task(messages: &Value) -> bool {
    (0..TASKS.len()).any(|i| *messages == task(i).messages)
}

/// The task number `at` of an operation beside chat.
fn operation_task(at: usize, operation: &str) -> Task {
    let (id, text) = TASKS[at % TASKS.len()];
    let request = match operation {
        "/responses" => json!({"input":text, "max_output_tokens":LIMIT}),
        "/completions" => json!({"prompt":text, "max_tokens":LIMIT}),
        "/embeddings" => json!({"input":[text, SENTENCES[at % SENTENCES.len()]]}),
        "/rerank" => json!({"query":SENTENCES[at % SENTENCES.len()],
            "documents":TASKS.map(|(_, text)| text)}),
        "/images/generations" => json!({"prompt":PICTURES[at % PICTURES.len()]}),
        "/audio/speech" => json!({"input":SENTENCES[at % SENTENCES.len()], "voice":"alloy",
            "stream_format":"sse"}),
        // The body has the sound of `sound`.
        "/audio/transcriptions" | "/audio/translations" => Value::Null,
        // What a price list sells elsewhere; the seller's own members say the rest.
        _ => json!({"prompt":PICTURES[at % PICTURES.len()]}),
    };
    Task {
        id: format!("{}-{id}", operation.trim_start_matches('/')),
        messages: Value::Null,
        limit: LIMIT,
        request,
    }
}

#[cfg(test)]
#[test]
fn t10_9_the_tasks_go_round_and_each_asks_for_200_tokens() {
    let tasks = ProbeTasks::default();
    let mut ids = std::collections::BTreeSet::new();
    let first: Vec<Task> = TASKS.iter().map(|_| tasks.next(None)).collect();
    for task in &first {
        let text = task.messages[0]["content"].as_str().unwrap();
        assert!(text.contains("200 tokens") && text.is_ascii(), "{text}");
        assert_eq!(task.limit, 200);
        assert!(ids.insert(task.id.clone()), "{}", task.id);
    }
    for task in &first {
        assert_eq!(tasks.next(None).messages, task.messages);
    }
}

#[cfg(test)]
#[test]
fn t10_9_each_plugin_preserves_the_question_and_limit() {
    for plugin in crate::runtime::plugins() {
        for index in 0..TASKS.len() {
            let task = task(index);
            for limit in [task.limit, 6000] {
                assert_eq!(
                    plugin.probe_body(task.messages.clone(), limit),
                    json!({"messages":task.messages,"max_tokens":limit}),
                    "{}",
                    plugin.name()
                );
            }
        }
    }
}

#[cfg(test)]
#[test]
fn t10_9_each_operation_has_changing_tasks_that_name_the_model() {
    use tee_miner_provider_api::form;
    let tasks = ProbeTasks::default();
    for path in OPERATIONS {
        assert!(form::TOKENS.op.iter().any(|op| op == path), "{path}");
        let [first, second] = [(); 2].map(|()| tasks.next(Some(path)));
        assert_ne!(first.id, second.id);
        let (content_type, body) = first.body("the/model", None);
        assert_eq!(
            form::model(content_type, &body).as_deref(),
            Some("the/model")
        );
        if form::is_json(content_type) {
            assert_ne!(body, second.body("the/model", None).1, "{path}");
        } else {
            let fields = form::fields(content_type, &body).unwrap();
            let (name, file, sound) = fields[1];
            assert_eq!((name, file, sound.len()), ("file", true, 44 + 64_000));
            assert_eq!(&sound[..4], b"RIFF");
        }
    }
}
