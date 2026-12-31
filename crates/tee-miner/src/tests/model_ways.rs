//! Technical sections 4, 10.6, 10.9 and 11.3: one test provider plays the ways
//! in which providers and models differ; the miner sells and answers without
//! any step of the operator.
use super::endpoint_grant::{encoded, Stand, BROKEN, MODEL, SILENT, UNSELECTED, URL};
use super::*;
use std::{collections::BTreeMap, sync::atomic::AtomicU64};
use tee_miner_provider_openai::OpenAiCompatible;

/// Where a refusal names its cause.
#[derive(Clone, Copy, PartialEq)]
enum Names {
    /// `error.param` with this `error.code`.
    Param(&'static str),
    /// The last place in `detail[0].loc`.
    Place,
    /// Only the text of the message.
    Text,
    Nothing,
}

/// The way of one model at the test provider.
#[derive(Clone)]
struct Way {
    /// The fields of its entry in `GET /models` beside its id.
    listed: Value,
    /// The model that its answers name.
    named: String,
    /// Whether its answers have token counts.
    usage: bool,
    /// Whether each of its events has `"error": null`.
    null_error: bool,
    /// The name of the output limit that it takes; `None`: both.
    limit: Option<&'static str>,
    /// The other members that it refuses.
    refuses: Vec<&'static str>,
    names: Names,
    /// The tokens of its reasoning before the visible answer.
    reasoning: u64,
    /// The largest output limit that it accepts.
    longest: Option<u64>,
    /// The statuses of its next answers, before it answers its usual way.
    failing: Vec<u16>,
    /// Its answer to a buyer, in place of the usual one.
    held: Option<String>,
}

impl Way {
    fn new(model: &str) -> Self {
        Self {
            listed: json!({"context_length":8192}),
            named: model.to_owned(),
            usage: true,
            null_error: false,
            limit: None,
            refuses: Vec::new(),
            names: Names::Param("unsupported_parameter"),
            reasoning: 0,
            longest: None,
            failing: Vec::new(),
            held: None,
        }
    }

    fn refusal(&self, name: &str, code: Option<&str>) -> (u16, String) {
        let body = match self.names {
            Names::Param(usual) => json!({"error":{"message":"refused","param":name,
                "code":code.unwrap_or(usual)}}),
            Names::Place => {
                return (
                    422,
                    json!({"detail":[{"loc":["body",name],"msg":"extra"}]}).to_string(),
                )
            }
            Names::Text => json!({"error":{"message":format!("`{name}` is not supported")}}),
            Names::Nothing => json!({"error":{"message":"Bad request"}}),
        };
        (400, body.to_string())
    }

    fn answer(&mut self, request: &Value) -> (u16, String) {
        if let (Some(held), false) = (
            &self.held,
            crate::probe_tasks::is_task(&request["messages"]),
        ) {
            return (200, held.clone());
        }
        if !self.failing.is_empty() {
            let status = self.failing.remove(0);
            return (status, json!({"error":{"message":"later"}}).to_string());
        }
        for name in ["max_tokens", "max_completion_tokens"] {
            if self.limit.is_some_and(|taken| taken != name) && request.get(name).is_some() {
                return self.refusal(name, None);
            }
        }
        for name in &self.refuses {
            if request.get(name).is_some() {
                return self.refusal(name, None);
            }
        }
        let limit = ["max_tokens", "max_completion_tokens"]
            .iter()
            .find_map(|name| Some((*name, request[*name].as_u64()?)));
        if let (Some((name, limit)), Some(longest)) = (limit, self.longest) {
            if limit > longest {
                return self.refusal(name, Some("invalid_value"));
            }
        }
        let mut events = Vec::new();
        if self.reasoning > 0 {
            events.push(json!({"id":"up-1","model":self.named,
                "choices":[{"index":0,"delta":{"reasoning_content":"hm"}}]}));
        }
        let cut = limit.is_some_and(|(_, limit)| limit <= self.reasoning);
        if !cut {
            events.push(json!({"id":"up-1","model":self.named,
                "choices":[{"index":0,"delta":{"content":"OK"}}]}));
        }
        events.push(
            json!({"id":"up-1","model":self.named,"choices":[{"index":0,"delta":{},
            "finish_reason":if cut { "length" } else { "stop" }}]}),
        );
        if self.usage {
            events.push(json!({"id":"up-1","model":self.named,"choices":[],
                "usage":{"prompt_tokens":80,"completion_tokens":2}}));
        }
        let mut body = String::new();
        for mut event in events {
            if self.null_error {
                event["error"] = Value::Null;
            }
            body.push_str(&format!("data: {event}\n\n"));
        }
        body.push_str("data: [DONE]\n\n");
        (200, body)
    }
}

/// A stand whose provider answers by `ways`, with every chat request it got.
struct Provider {
    stand: Stand,
    ways: Arc<Mutex<BTreeMap<String, Way>>>,
    chats: Arc<Mutex<Vec<Value>>>,
    claim: AtomicU64,
    /// The path, the status and the answer of its account request.
    account: Arc<Mutex<(String, u16, Value)>>,
    /// The other read-only requests that it got.
    asked: Arc<Mutex<Vec<String>>>,
}

impl Provider {
    async fn start(ways: impl IntoIterator<Item = (&'static str, Way)>) -> Self {
        let ways: BTreeMap<_, _> = ways.into_iter().map(|(m, w)| (m.to_owned(), w)).collect();
        let selected: serde_json::Map<_, _> = ways
            .keys()
            .map(|model| (model.clone(), json!({URL:{"prices":[1,1,1],"deals":1}})))
            .collect();
        let provider = Self {
            stand: Stand::start_with(br#"{"v":1,"profiles":{}}"#, |_| {
                vec![Box::new(OpenAiCompatible)]
            })
            .await,
            ways: Arc::new(Mutex::new(ways)),
            chats: Arc::default(),
            claim: AtomicU64::new(0),
            // No account request of its own.
            account: Arc::new(Mutex::new((String::new(), 404, Value::Null))),
            asked: Arc::default(),
        };
        let (ways, chats) = (provider.ways.clone(), provider.chats.clone());
        let (account, asked) = (provider.account.clone(), provider.asked.clone());
        *provider.stand.script.lock().unwrap() = Some(Box::new(move |line, body| {
            let mut ways = ways.lock().unwrap();
            let path = line.split(' ').nth(1).unwrap();
            if line.starts_with("GET ") && !path.ends_with("/models") {
                asked.lock().unwrap().push(path.to_owned());
                let account = account.lock().unwrap();
                if account.1 == 0 {
                    // It never finishes this answer.
                    return (200, "\0".to_owned());
                }
                return match path == account.0 {
                    true => (account.1, account.2.to_string()),
                    false => (404, "{}".to_owned()),
                };
            }
            if line.starts_with("GET ") {
                let list = ways.iter().map(|(model, way)| {
                    let mut entry = way.listed.clone();
                    entry["id"] = json!(model);
                    entry
                });
                return (200, json!({"data":list.collect::<Vec<_>>()}).to_string());
            }
            chats.lock().unwrap().push(body.clone());
            ways.get_mut(body["model"].as_str().unwrap())
                .unwrap()
                .answer(body)
        }));
        let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
            "models":selected});
        let stand = &provider.stand;
        let accepted = stand
            .secret("tool_data", "seller/config", config.to_string().as_bytes())
            .await;
        assert_eq!(accepted, 200);
        stand.apply_config().await;
        assert_eq!(stand.grant(URL, URL, Some("synthetic-user-key")).await, 200);
        provider
    }

    fn change(&self, model: &str, change: impl FnOnce(&mut Way)) {
        change(self.ways.lock().unwrap().get_mut(model).unwrap());
    }

    /// One claim of the seller program, as it makes one while the pair is not
    /// qualified or due; whether the group passed.
    async fn probe(&self, model: &str) -> bool {
        let id = self.claim.fetch_add(1, Ordering::SeqCst) + 1;
        finish_probe_claim(&self.stand.seller, URL, model, id, 1, 1).await["ok"] == true
    }

    async fn state(&self, model: &str) -> Value {
        self.stand.status().await["profiles"][URL]["probe"][model].clone()
    }

    async fn window(&self, model: &str) -> Value {
        self.stand.status().await["profiles"][URL]["context_lengths"][model].clone()
    }

    /// The buyer's request `body`: its status, its bytes and its receipt.
    async fn ask(&self, model: &str, body: Value) -> (u16, String, Value) {
        let response = self
            .stand
            .seller
            .post(format!(
                "http://miner/v1/infer?profile={}&model={}&context={}&stream=true",
                encoded(URL),
                encoded(model),
                "07".repeat(32)
            ))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let id = response.headers()["miner-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = response.text().await.unwrap();
        (status, bytes, self.stand.receipt(&id).await.0)
    }

    /// The chat requests since the last call.
    fn new_chats(&self) -> Vec<Value> {
        std::mem::take(&mut self.chats.lock().unwrap())
    }

    /// The buyer's `question()` gets its certified answer after `requests`
    /// requests to the provider.
    async fn answers(&self, model: &str, requests: usize) {
        self.new_chats();
        let (status, bytes, receipt) = self.ask(model, question()).await;
        assert_eq!(status, 200, "{bytes}");
        assert!(bytes.contains("\"OK\""), "{bytes}");
        assert!(!bytes.contains("refused"), "{bytes}");
        assert_eq!(receipt["certified"], true, "{receipt}");
        assert_eq!(self.new_chats().len(), requests);
    }
}

fn question() -> Value {
    json!({"messages":[{"role":"user","content":"hello"}],"max_tokens":16})
}

/// T §4, §11.3: the context length under each documented name; of several the
/// smallest is the actual limit.
#[tokio::test]
async fn the_context_length_is_read_under_every_documented_name() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    for (listed, window) in [
        (json!({"context_window":131072}), json!(131072)),
        (json!({"max_model_len":32768}), json!(32768)),
        (json!({"max_context_length":65536}), json!(65536)),
        (
            json!({"context_length":400,"top_provider":{"context_length":300}}),
            json!(300),
        ),
        (json!({"context_length":0,"top_provider":null}), Value::Null),
    ] {
        provider.change(MODEL, |way| way.listed = listed.clone());
        let granted = provider.stand.grant(URL, URL, Some("another-user-key"));
        assert_eq!(granted.await, 200);
        assert_eq!(provider.window(MODEL).await, window, "{listed}");
    }
}

/// T §4, §10.9: a provider that changes the context length while it serves
/// changes the status with the next group of the pair; an answer without the
/// length changes nothing.
#[tokio::test]
async fn a_changed_context_length_is_seen_without_a_new_credential() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, 8192);
    provider.change(MODEL, |way| way.listed = json!({"context_length":4096}));
    assert!(provider.probe(MODEL).await);
    while provider.window(MODEL).await != 4096 {
        tokio::task::yield_now().await;
    }
    provider.change(MODEL, |way| way.listed = json!({}));
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, 4096);
}

/// T §4, §10.6 (step 13): an answer that names the dated version of the model,
/// or has `"error": null`, is certified; another model is not.
#[tokio::test]
async fn a_dated_version_and_a_null_error_are_certified() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    for (named, certified) in [
        ("provider/model-2024-08-06", true),
        ("provider/model-20240806", true),
        ("provider/model-mini", false),
        ("provider/model-mini-2024-08-06", false),
        ("provider/model-2024-08", false),
        ("provider/model2024-08-06", false),
    ] {
        provider.change(MODEL, |way| way.named = named.to_owned());
        assert_eq!(provider.probe(MODEL).await, certified, "{named}");
    }
    provider.change(MODEL, |way| *way = Way::new(MODEL));
    provider.change(MODEL, |way| way.null_error = true);
    assert!(provider.probe(MODEL).await);
    let (status, _, receipt) = provider.ask(MODEL, question()).await;
    assert_eq!((status, &receipt["certified"]), (200, &json!(true)));
}

/// T §9.1: the reason names what is wrong with the answer, only for the pair
/// concerned, and the pair comes back by itself.
#[tokio::test]
async fn the_reason_names_missing_counts_and_another_model() {
    let provider =
        Provider::start([(MODEL, Way::new(MODEL)), (UNSELECTED, Way::new(UNSELECTED))]).await;
    assert!(provider.probe(UNSELECTED).await);
    provider.change(MODEL, |way| way.usage = false);
    assert!(!provider.probe(MODEL).await);
    assert_eq!(provider.state(MODEL).await["failure"], "probe_usage");
    provider.change(MODEL, |way| *way = Way::new("another/model"));
    assert!(!provider.probe(MODEL).await);
    assert_eq!(provider.state(MODEL).await["failure"], "probe_model");
    assert_eq!(provider.state(UNSELECTED).await["ok"], true);
    provider.change(MODEL, |way| *way = Way::new(MODEL));
    assert!(provider.probe(MODEL).await);
}

/// T §10.6 (step 6), §11.3: each way to refuse a spelling, whether the refusal
/// names it or not, is learned by the probe; the model sells and the buyer's
/// request goes out once, in the learned spelling.
#[tokio::test]
async fn every_refused_spelling_is_learned_by_the_probe() {
    for names in [
        Names::Param("unsupported_parameter"),
        Names::Place,
        Names::Text,
        Names::Nothing,
    ] {
        for (limit, refuses) in [
            (Some("max_completion_tokens"), vec![]),
            (None, vec!["stream_options"]),
            (Some("max_completion_tokens"), vec!["n", "stream_options"]),
        ] {
            // Without a name, one change at a time is tried.
            if names == Names::Nothing && refuses.len() > 1
                || names == Names::Text && refuses.len() > 1
            {
                continue;
            }
            let mut way = Way::new(MODEL);
            (way.limit, way.refuses, way.names) = (limit, refuses.clone(), names);
            let provider = Provider::start([(MODEL, way)]).await;
            assert!(provider.probe(MODEL).await, "{limit:?} {refuses:?}");
            provider.answers(MODEL, 1).await;
        }
    }
}

/// T §11.3: the learned spelling belongs to one model of a provider.
#[tokio::test]
async fn two_models_of_a_provider_have_their_own_ways() {
    let mut other = Way::new(UNSELECTED);
    other.limit = Some("max_completion_tokens");
    let mut first = Way::new(MODEL);
    first.limit = Some("max_tokens");
    let provider = Provider::start([(MODEL, first), (UNSELECTED, other)]).await;
    for model in [MODEL, UNSELECTED] {
        assert!(provider.probe(model).await);
        provider.answers(model, 1).await;
    }
    provider.answers(MODEL, 1).await;
}

/// T §10.6 (step 6): a provider that changes its way during operation is
/// followed inside the buyer's request, which has one certificate; the next
/// request goes out in the new spelling. A new grant learns again.
#[tokio::test]
async fn a_changed_way_is_followed_inside_the_running_request() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    assert!(provider.probe(MODEL).await);
    provider.answers(MODEL, 1).await;
    provider.change(MODEL, |way| way.limit = Some("max_completion_tokens"));
    provider.answers(MODEL, 2).await;
    provider.answers(MODEL, 1).await;
    provider.change(MODEL, |way| way.limit = Some("max_tokens"));
    provider.answers(MODEL, 2).await;
    provider.change(MODEL, |way| way.limit = Some("max_completion_tokens"));
    let granted = provider.stand.grant(URL, URL, Some("another-user-key"));
    assert_eq!(granted.await, 200);
    assert!(provider.probe(MODEL).await);
    provider.answers(MODEL, 1).await;
}

/// T §10.6 (step 6): each spelling is sent once; a refusal for the buyer's own
/// value reaches the buyer, and an answer that is no definite refusal is
/// never followed by another request.
#[tokio::test]
async fn no_spelling_is_sent_twice_and_other_answers_pass() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    assert!(provider.probe(MODEL).await);
    for status in [429, 500, 503, 404, 401] {
        provider.change(MODEL, |way| way.failing = vec![status]);
        provider.new_chats();
        let (seen, _, receipt) = provider.ask(MODEL, question()).await;
        assert_eq!((seen, &receipt["certified"]), (status, &json!(false)));
        assert_eq!(provider.new_chats().len(), 1, "{status}");
        if status == 401 {
            break;
        }
    }
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    assert!(provider.probe(MODEL).await);
    provider.new_chats();
    // The buyer's own value.
    provider.change(MODEL, |way| way.refuses = vec!["temperature"]);
    let mut body = question();
    body["temperature"] = json!(3);
    let (status, bytes, _) = provider.ask(MODEL, body).await;
    assert_eq!((status, provider.new_chats().len()), (400, 1));
    assert!(bytes.contains("temperature"));
    // A provider that refuses every spelling.
    provider.change(MODEL, |way| {
        way.refuses = vec!["n", "max_tokens", "max_completion_tokens"]
    });
    let (status, bytes, receipt) = provider.ask(MODEL, question()).await;
    assert_eq!((status, &receipt["certified"]), (400, &json!(false)));
    assert!(bytes.contains("max_tokens"), "{bytes}");
    let chats = provider.new_chats();
    let distinct: std::collections::BTreeSet<_> = chats.iter().map(Value::to_string).collect();
    assert_eq!(distinct.len(), chats.len());
    // The buyer's limit above the maximum is no wrong name.
    provider.change(MODEL, |way| {
        way.refuses.clear();
        way.longest = Some(1000);
    });
    let mut body = question();
    body["max_tokens"] = json!(5000);
    assert_eq!(provider.ask(MODEL, body).await.0, 400);
    assert_eq!(provider.new_chats().len(), 1);
}

/// T §10.9: a model that reasons longer than the probe's limit gets a doubled
/// limit until it answers, and the next group starts there; at the provider's
/// maximum it stays on sale.
#[tokio::test]
async fn the_probe_grows_until_the_model_answers() {
    for (longest, limits) in [
        (None, vec![200, 400, 800, 1600]),
        (Some(1000), vec![200, 400, 800, 1600]),
    ] {
        let mut way = Way::new(MODEL);
        (way.reasoning, way.longest) = (1500, longest);
        let provider = Provider::start([(MODEL, way)]).await;
        assert!(provider.probe(MODEL).await);
        let sent = |chats: Vec<Value>| -> Vec<_> {
            chats
                .iter()
                .map(|chat| chat["max_tokens"].as_u64().unwrap())
                .collect()
        };
        assert_eq!(sent(provider.new_chats()), limits);
        assert!(provider.probe(MODEL).await);
        let again = match longest {
            None => 1600,
            Some(_) => 800,
        };
        assert_eq!(sent(provider.new_chats()), [again]);
    }
}

/// T §10.9, §11.3: a provider that names no context length is asked for its
/// largest limit; a busy answer proves nothing and the next claim goes on
/// from there; one that accepts every limit leaves the length unknown.
#[tokio::test]
async fn an_unnamed_context_length_is_found_by_the_probe() {
    let mut way = Way::new(MODEL);
    (way.listed, way.longest) = (json!({}), Some(32_768));
    let provider = Provider::start([(MODEL, way)]).await;
    provider.change(MODEL, |way| way.failing = vec![]);
    assert!(provider.probe(MODEL).await);
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, 32_768);
    let chats = provider.new_chats().len();
    assert!(chats < 64, "{chats}");
    // The next group asks for the found length and for one token more.
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.new_chats().len(), 3);
    provider.change(MODEL, |way| way.longest = Some(8192));
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, 8192);

    let mut way = Way::new(MODEL);
    way.listed = json!({});
    let provider = Provider::start([(MODEL, way)]).await;
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, Value::Null);
    assert!(provider.probe(MODEL).await);
    provider.new_chats();
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.new_chats().len(), 1);
}

/// T section 10.9: a probe declares no function, so a model without functions
/// is sold, however its provider refuses them; the buyer who sends a function
/// gets the provider's own refusal, once.
#[tokio::test]
async fn a_model_without_functions_is_sold() {
    for names in [
        Names::Param("unsupported_parameter"),
        Names::Place,
        Names::Text,
        Names::Nothing,
    ] {
        let mut way = Way::new(MODEL);
        (way.refuses, way.names) = (vec!["tools"], names);
        let provider = Provider::start([(MODEL, way), (UNSELECTED, Way::new(UNSELECTED))]).await;
        assert!(provider.probe(MODEL).await);
        let chats = provider.new_chats();
        assert_eq!(chats.len(), 1);
        assert!(chats[0].get("tools").is_none() && chats[0].get("tool_choice").is_none());
        assert!(provider.probe(MODEL).await);
        assert_eq!(provider.new_chats().len(), 1);
        provider.answers(MODEL, 1).await;
        let mut body = question();
        body["tools"] = json!([{"type":"function","function":{"name":"f","parameters":{}}}]);
        let (status, bytes, _) = provider.ask(MODEL, body.clone()).await;
        assert!(matches!(status, 400 | 422), "{status}");
        assert!(
            names == Names::Nothing || bytes.contains("tools"),
            "{bytes}"
        );
        let chats = provider.new_chats();
        assert_eq!(chats.len(), 1);
        assert_eq!(chats[0]["tools"], body["tools"]);
        // Still on sale.
        assert_eq!(provider.state(MODEL).await["ok"], true);
        assert!(provider.probe(UNSELECTED).await);
    }
}

/// The answer to a buyer in parts; the provider waits between them.
fn held(parts: &[&str]) -> Option<String> {
    let event = |delta: Value, usage: Value| {
        let event = json!({"id":"up-1","model":MODEL,"choices":[{"index":0,"delta":delta}],
            "usage":usage});
        format!("data: {event}\n\n")
    };
    let mut body: Vec<_> = parts
        .iter()
        .map(|part| match *part {
            "reasoning" => event(json!({"reasoning_content":"hm"}), Value::Null),
            "content" => event(json!({"content":"OK"}), Value::Null),
            other => other.to_owned(),
        })
        .collect();
    let usage = json!({"prompt_tokens":8,"completion_tokens":2});
    body.push(event(json!({}), usage) + "data: [DONE]\n\n");
    Some(body.join("\0"))
}

impl Provider {
    /// Waits until the status counts `requests` running requests of the model.
    async fn requests(&self, requests: Value) {
        while self.stand.status().await["profiles"][URL]["requests"] != requests {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Waits until the failed probe of `model` has the reason `failure`.
    async fn named(&self, model: &str, failure: &str) {
        while self.state(model).await["failure"] != failure {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(self.state(model).await["ok"], false);
    }
}

/// T sections 9.1 and 10.6 (step 8): the state of a running request is what
/// arrived last; the buyer's stream has it as a comment, and it ends nothing.
#[tokio::test]
async fn the_state_of_a_request_is_what_arrived() {
    let mut way = Way::new(MODEL);
    way.held = held(&["reasoning", "content", ": ping\n\n"]);
    let provider = Provider::start([(MODEL, way)]).await;
    assert!(provider.probe(MODEL).await);
    let watch = async {
        for state in ["thinking", "writing", "silent", "working"] {
            provider.requests(json!({MODEL:{state:1}})).await;
            if state == "silent" {
                // Until the next comment.
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            if state != "writing" {
                provider.stand.go.add_permits(1);
            }
        }
    };
    let (asked, ()) = tokio::join!(provider.ask(MODEL, question()), watch);
    let (status, bytes, receipt) = asked;
    assert_eq!((status, &receipt["certified"]), (200, &json!(true)));
    let silent = bytes.find(": keep-alive silent\n\n").unwrap();
    assert!(bytes.find("OK").unwrap() < silent, "{bytes}");
    assert!(silent < bytes.find(": ping").unwrap(), "{bytes}");
    provider.requests(json!({})).await;
}

/// T section 11.3: the provider names the account or the key as used up, in
/// each documented form: a refused probe shows this reason, not the amount.
#[tokio::test]
async fn a_refused_probe_names_an_account_without_money() {
    let base = &URL[URL
        .match_indices('/')
        .nth(2)
        .map_or(URL.len(), |(at, _)| at)..];
    for (path, empty, filled) in [
        (
            "/user/balance".to_owned(),
            json!({"is_available":false,"balance_infos":[]}),
            json!({"is_available":true}),
        ),
        (
            format!("{base}/users/me/balance"),
            json!({"data":{"available_balance":-0.17}}),
            json!({"data":{"available_balance":0.17}}),
        ),
        (
            format!("{base}/accounts"),
            json!({"object":"account","type":"prepaid","balance":0.0,"total_voucher_balance":0}),
            json!({"object":"account","type":"postpaid","balance":0.0,"total_voucher_balance":0}),
        ),
        (
            format!("{base}/user/info"),
            json!({"data":{"totalBalance":"0.00"}}),
            json!({"data":{"totalBalance":"0.17"}}),
        ),
        (
            format!("{base}/key"),
            json!({"data":{"limit_remaining":0}}),
            json!({"data":{"limit_remaining":null}}),
        ),
        (
            format!("{base}/credits"),
            json!({"balance":"0","total_used":"4.17"}),
            json!({"balance":"0.17","total_used":"4.17"}),
        ),
    ] {
        let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
        *provider.account.lock().unwrap() = (path.clone(), 200, empty);
        assert!(provider.probe(MODEL).await, "{path}");
        assert!(provider.asked.lock().unwrap().is_empty());
        provider.change(MODEL, |way| way.failing = vec![402, 402]);
        assert!(!provider.probe(MODEL).await, "{path}");
        provider.named(MODEL, "account").await;
        assert!(!provider.stand.status().await.to_string().contains("0.17"));
        // Only the known request is asked again; money is no reason.
        provider.asked.lock().unwrap().clear();
        provider.account.lock().unwrap().2 = filled;
        assert!(!provider.probe(MODEL).await, "{path}");
        while provider.asked.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(*provider.asked.lock().unwrap(), [path]);
        assert_eq!(provider.state(MODEL).await["failure"], "probe_quota");
        assert!(provider.probe(MODEL).await);
    }
}

/// T section 11.3: a model that answers without money is sold, also next to a
/// refused one of the same key.
#[tokio::test]
async fn a_free_model_on_an_empty_account_is_sold() {
    let provider =
        Provider::start([(MODEL, Way::new(MODEL)), (UNSELECTED, Way::new(UNSELECTED))]).await;
    *provider.account.lock().unwrap() = (
        "/user/balance".to_owned(),
        200,
        json!({"is_available":false}),
    );
    assert!(provider.probe(MODEL).await);
    provider.change(UNSELECTED, |way| way.failing = vec![402]);
    assert!(!provider.probe(UNSELECTED).await);
    provider.named(UNSELECTED, "account").await;
    assert_eq!(provider.state(MODEL).await["ok"], true);
    provider.answers(MODEL, 1).await;
    assert!(provider.probe(MODEL).await);
}

/// T section 11.3: no answer, a refusal or a foreign form names no reason and
/// holds up nothing; the question after the next refused probe names it.
#[tokio::test]
async fn an_account_question_without_a_clear_answer_changes_nothing() {
    let empty = json!({"is_available":false});
    for (status, answer) in [
        (500, empty.clone()),
        (429, empty.clone()),
        (401, empty.clone()),
        (200, json!({"is_available":"no"})),
        (BROKEN, Value::Null),
    ] {
        let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
        let account = Arc::new(Mutex::new((status, answer)));
        let refused = Arc::new(Mutex::new(true));
        let asked = Arc::new(AtomicU64::new(0));
        let (state, refuses, count) = (account.clone(), refused.clone(), asked.clone());
        provider.scripted(
            move |request| match *refuses.lock().unwrap() {
                true => later(402),
                false => Way::new(MODEL).answer(request),
            },
            move |path| match path {
                path if path.ends_with("/models") => unlisted(path),
                "/user/balance" => {
                    let (status, answer) = state.lock().unwrap().clone();
                    (status, answer.to_string())
                }
                path => {
                    // The last one that the adapter knows.
                    count.fetch_add(u64::from(path.ends_with("/credits")), Ordering::SeqCst);
                    (500, String::new())
                }
            },
        );
        assert!(!provider.probe(MODEL).await, "{status}");
        while asked.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(provider.state(MODEL).await["failure"], "probe_quota");
        *refused.lock().unwrap() = false;
        assert!(provider.probe(MODEL).await, "{status}");
        *refused.lock().unwrap() = true;
        // These two say that the provider has no such request.
        if matches!(status, 200 | 401) {
            continue;
        }
        // The former question may still run when the probe is refused.
        *account.lock().unwrap() = (200, empty.clone());
        while provider.state(MODEL).await["failure"] != "account" {
            provider.probe(MODEL).await;
        }
    }
}

/// T section 11.3: each refused probe asks for the account state. A provider
/// that is silent for long holds up neither probe nor sale, its unanswered
/// questions do not pile up, and the reason is named once it answers.
#[tokio::test]
async fn a_long_silence_to_the_account_question_ends_nothing() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    let refused = Arc::new(Mutex::new(true));
    let silent = Arc::new(Mutex::new(true));
    let asked = Arc::new(AtomicU64::new(0));
    let (refuses, stays, count) = (refused.clone(), silent.clone(), asked.clone());
    provider.scripted(
        move |request| match *refuses.lock().unwrap() {
            true => later(402),
            false => Way::new(MODEL).answer(request),
        },
        move |path| match path.ends_with("/models") {
            true => unlisted(path),
            false => {
                count.fetch_add(1, Ordering::SeqCst);
                match *stays.lock().unwrap() {
                    true => (SILENT, String::new()),
                    false => (200, json!({"is_available":false}).to_string()),
                }
            }
        },
    );
    for round in 1..=40 {
        assert!(!provider.probe(MODEL).await);
        assert_eq!(provider.state(MODEL).await["failure"], "probe_quota");
        while asked.load(Ordering::SeqCst) < round {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    // Only the last question is still open and sent again.
    let before = asked.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let again = asked.load(Ordering::SeqCst) - before;
    assert!((1..10).contains(&again), "{again}");
    *refused.lock().unwrap() = false;
    assert!(provider.probe(MODEL).await);
    provider.answers(MODEL, 1).await;
    *refused.lock().unwrap() = true;
    *silent.lock().unwrap() = false;
    assert!(!provider.probe(MODEL).await);
    provider.named(MODEL, "account").await;
}

/// A refusal that says nothing about the request.
fn later(status: u16) -> (u16, String) {
    let body = json!({"error":{"message":"try again later"}});
    (status, body.to_string())
}

/// The list of one model without a context length.
fn unlisted(_: &str) -> (u16, String) {
    (200, json!({"data":[{"id":MODEL}]}).to_string())
}

impl Provider {
    /// `chat` answers each chat request, `read` each `GET` of a path.
    fn scripted(
        &self,
        mut chat: impl FnMut(&Value) -> (u16, String) + Send + 'static,
        mut read: impl FnMut(&str) -> (u16, String) + Send + 'static,
    ) {
        let chats = self.chats.clone();
        *self.stand.script.lock().unwrap() = Some(Box::new(move |line, body| {
            if line.starts_with("GET ") {
                return read(line.split(' ').nth(1).unwrap());
            }
            chats.lock().unwrap().push(body.clone());
            chat(body)
        }));
    }

    /// One claim, whose request may stay without an answer: the next claim
    /// comes once `fault` is taken and ends it.
    async fn probe_with(&self, fault: &Mutex<Option<(usize, u16)>>) -> bool {
        let id = self.claim.fetch_add(2, Ordering::SeqCst) + 1;
        let claim = |id| send_probe_claim(&self.stand.seller, URL, MODEL, id, 1, 1);
        let silent = matches!(*fault.lock().unwrap(), Some((_, SILENT)));
        loop {
            let state = claim(id).await;
            if state["done"] == true {
                return state["ok"] == true;
            }
            if silent && fault.lock().unwrap().is_none() {
                claim(id + 1).await;
                let ended = finish_probe_claim(&self.stand.seller, URL, MODEL, id, 1, 1);
                return ended.await["ok"] == true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// The output limit of a chat request.
fn limit(chat: &Value) -> u64 {
    let limit = chat.get("max_tokens").or(chat.get("max_completion_tokens"));
    limit.unwrap().as_u64().unwrap()
}

/// T sections 10.9 and 11.3: no request is guaranteed. One failed request never
/// changes what the miner finds for long, and after a certified probe it
/// never stops the sale. Each request of a first and of a later group fails
/// once, in each way.
#[tokio::test]
async fn any_request_of_a_group_may_fail_once() {
    let mut way = Way::new(MODEL);
    (way.limit, way.reasoning) = (Some("max_completion_tokens"), 300);
    way.longest = Some(1000);
    let provider = Provider::start([(MODEL, way.clone())]).await;
    // The requests before the failing one, and how it fails.
    let fault: Arc<Mutex<Option<(usize, u16)>>> = Arc::default();
    let next = fault.clone();
    provider.scripted(
        move |request| {
            let mut next = next.lock().unwrap();
            match &mut *next {
                Some((0, status)) => {
                    let answer = later(*status);
                    *next = None;
                    return answer;
                }
                Some((before, _)) => *before -= 1,
                None => {}
            }
            way.answer(request)
        },
        unlisted,
    );
    let mut faults = 0;
    for group in 0..3 {
        let first = group == 0;
        for status in [400, 429, 500, BROKEN, SILENT] {
            for at in 0.. {
                // A new grant learns again.
                let granted = provider.stand.grant(URL, URL, Some("synthetic-user-key"));
                assert_eq!(granted.await, 200);
                for _ in 0..group {
                    assert!(provider.probe(MODEL).await);
                }
                provider.new_chats();
                *fault.lock().unwrap() = Some((at, status));
                let passed = provider.probe_with(&fault).await;
                let case = format!("group {group}, request {at}, {status}");
                if fault.lock().unwrap().take().is_some() {
                    // The group has no more requests.
                    assert!(passed && at > 0, "{case}");
                    break;
                }
                faults += 1;
                let further = match first {
                    true => limit(&provider.new_chats()[at]) > 200,
                    false => at > 0,
                };
                assert!(passed || !further, "{case}");
                // M P2: only a clear refusal gives a length.
                let window = provider.window(MODEL).await;
                assert!(
                    status == 400 || window.is_null() || window == 1000,
                    "{case}: {window}"
                );
                let mut claims = 0;
                while provider.state(MODEL).await["ok"] != true
                    || provider.window(MODEL).await != 1000
                {
                    claims += 1;
                    assert!(claims <= 3, "{case}");
                    provider.probe(MODEL).await;
                }
                let mut order = question();
                order["max_tokens"] = json!(500);
                let (status, bytes, receipt) = provider.ask(MODEL, order).await;
                assert_eq!(status, 200, "{case}");
                assert!(bytes.contains("\"OK\""), "{case}: {bytes}");
                assert_eq!(receipt["certified"], true, "{case}");
            }
        }
    }
    assert!(faults > 50, "{faults}");
}

/// T section 11.3: a spelling is learned from a certified answer only. This
/// provider states its token counts when the request asks for them.
#[tokio::test]
async fn a_spelling_without_a_certified_answer_is_not_learned() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    let refusals = Arc::new(Mutex::new(vec![later(400), later(400)]));
    let next = refusals.clone();
    provider.scripted(
        move |request| {
            if let Some(refusal) = next.lock().unwrap().pop() {
                return refusal;
            }
            let mut way = Way::new(MODEL);
            way.usage = request.get("stream_options").is_some();
            way.answer(request)
        },
        unlisted,
    );
    // The answer without the counts is not certified, so the next probe asks
    // for them again.
    assert!(!provider.probe(MODEL).await);
    assert!(provider.probe(MODEL).await);
    let asks_for_counts = |chat: &Value| chat.get("stream_options").is_some();
    assert!(asks_for_counts(provider.new_chats().last().unwrap()));
    // Nor from a buyer's request.
    let refusal = Way::new(MODEL).refusal("stream_options", None);
    refusals.lock().unwrap().push(refusal);
    let (status, _, receipt) = provider.ask(MODEL, question()).await;
    assert_eq!((status, &receipt["certified"]), (200, &json!(false)));
    assert!(!asks_for_counts(provider.new_chats().last().unwrap()));
    assert!(provider.probe(MODEL).await);
    assert!(asks_for_counts(&provider.new_chats()[0]));
}

/// T section 10.9: the pair passed and its length is known; a busy answer to
/// the further question stops no sale and changes no length.
#[tokio::test]
async fn a_busy_further_question_changes_nothing() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    let busy = Arc::new(Mutex::new(false));
    let now_busy = busy.clone();
    let mut way = Way::new(MODEL);
    way.longest = Some(32_768);
    provider.scripted(
        move |request| match *now_busy.lock().unwrap() && limit(request) > 200 {
            true => later(429),
            false => way.answer(request),
        },
        unlisted,
    );
    let granted = provider.stand.grant(URL, URL, Some("another-user-key"));
    assert_eq!(granted.await, 200);
    assert!(provider.probe(MODEL).await);
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, 32_768);
    *busy.lock().unwrap() = true;
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, 32_768);
    provider.answers(MODEL, 1).await;
}

/// T section 10.9, M P2: a provider that counts the requested output against its
/// tokens per minute answers a larger one with 429. Such an open search gives
/// no context length; the next group goes on from there, and a clear refusal
/// ends it.
#[tokio::test]
async fn an_open_search_gives_no_context_length() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    let refusal = Arc::new(AtomicU64::new(429));
    let status = refusal.clone();
    provider.scripted(
        move |request| match limit(request) > 30_000 {
            true => later(status.load(Ordering::SeqCst) as u16),
            false => Way::new(MODEL).answer(request),
        },
        unlisted,
    );
    let granted = provider.stand.grant(URL, URL, Some("another-user-key"));
    assert_eq!(granted.await, 200);
    assert!(provider.probe(MODEL).await);
    for round in 0..3 {
        provider.new_chats();
        assert!(provider.probe(MODEL).await);
        assert_eq!(provider.window(MODEL).await, Value::Null);
        assert_eq!(provider.state(MODEL).await["context_open"], true);
        let chats = provider.new_chats();
        assert_eq!(limit(chats.last().unwrap()), 51_200);
        assert!(round == 0 || chats.len() == 2, "{}", chats.len());
    }
    refusal.store(400, Ordering::SeqCst);
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, 30_000);
    assert_eq!(provider.state(MODEL).await.get("context_open"), None);
    // A found length that is refused now goes, while the search is open again.
    let mut tight = Way::new(MODEL);
    tight.longest = Some(20_000);
    provider.scripted(
        move |request| match limit(request) {
            0..=200 | 30_000 => tight.answer(request),
            _ => later(429),
        },
        unlisted,
    );
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, Value::Null);
    assert_eq!(provider.state(MODEL).await["context_open"], true);
    provider.answers(MODEL, 1).await;
}

/// T section 10.9: a long outage of the provider ends nothing. The next groups
/// go on, and the model is sold with its whole length.
#[tokio::test]
async fn a_long_outage_ends_nothing() {
    for found in [false, true] {
        let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
        let outage = Arc::new(AtomicU64::new(200));
        let (chat, list) = (outage.clone(), outage.clone());
        let mut way = Way::new(MODEL);
        way.longest = Some(1000);
        provider.scripted(
            move |request| match chat.load(Ordering::SeqCst) as u16 {
                200 => way.answer(request),
                status => later(status),
            },
            move |path| match list.load(Ordering::SeqCst) as u16 {
                200 => unlisted(path),
                status => later(status),
            },
        );
        let granted = provider.stand.grant(URL, URL, Some("another-user-key"));
        assert_eq!(granted.await, 200);
        assert!(provider.probe(MODEL).await);
        assert!(!found || provider.probe(MODEL).await);
        for status in [503, 429, BROKEN].into_iter().cycle().take(60) {
            outage.store(status.into(), Ordering::SeqCst);
            assert!(!provider.probe(MODEL).await);
        }
        outage.store(200, Ordering::SeqCst);
        assert!(provider.probe(MODEL).await);
        assert_eq!(provider.window(MODEL).await, 1000);
        provider.answers(MODEL, 1).await;
    }
}

/// M P2: a length found by the search counts only while the operator names none.
#[tokio::test]
async fn the_operators_context_length_replaces_a_found_one() {
    let mut way = Way::new(MODEL);
    (way.listed, way.longest) = (json!({}), Some(16_384));
    let provider = Provider::start([(MODEL, way)]).await;
    assert!(provider.probe(MODEL).await);
    assert!(provider.probe(MODEL).await);
    for (bound, found) in [(json!(131_072), Value::Null), (Value::Null, json!(16_384))] {
        assert_ne!(provider.window(MODEL).await, found);
        let mut pair = json!({"prices":[1,1,1],"deals":1});
        if !bound.is_null() {
            pair["context_length"] = bound;
        }
        let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
            "models":{MODEL:{URL:pair}}});
        let stand = &provider.stand;
        let config = config.to_string();
        let accepted = stand.secret("tool_data", "seller/config", config.as_bytes());
        assert_eq!(accepted.await, 200);
        stand.apply_config().await;
        assert_eq!(provider.window(MODEL).await, found);
    }
}

/// T section 10.9: a long answer passes, and nothing of its text is kept.
#[tokio::test]
async fn the_answer_of_a_probe_is_not_kept() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    provider.scripted(
        |request| {
            let text = "x".repeat(64 * 1024);
            let event = json!({"id":"up-1","model":MODEL,
                "choices":[{"index":0,"delta":{"content":text}}]});
            let (status, rest) = Way::new(MODEL).answer(request);
            let rest = rest.replace("\"completion_tokens\":2", "\"completion_tokens\":2000000");
            (status, format!("data: {event}\n\n").repeat(128) + &rest)
        },
        unlisted,
    );
    assert!(provider.probe(MODEL).await);
    let seen = provider.stand.miner.probe_tasks.seen.lock().unwrap();
    let probe = seen.first().unwrap();
    assert!(probe.certified);
    assert!(!format!("{probe:?}").contains("xxxx"));
}

/// T section 10.9: the reading of the metadata after a group may fail: the old
/// length stays, and the next group reads the new one.
#[tokio::test]
async fn a_failed_reading_of_the_metadata_changes_nothing() {
    let provider = Provider::start([(MODEL, Way::new(MODEL))]).await;
    // The length in the list, and how the next reading fails.
    let list = Arc::new(Mutex::new((8192, None)));
    let reads = list.clone();
    provider.scripted(
        |request| Way::new(MODEL).answer(request),
        move |_| {
            let mut list = reads.lock().unwrap();
            let body = json!({"data":[{"id":MODEL,"context_length":list.0}]});
            (list.1.take().unwrap_or(200), body.to_string())
        },
    );
    assert!(provider.probe(MODEL).await);
    let mut old = 8192;
    for status in [500, BROKEN, SILENT] {
        let new = old / 2;
        *list.lock().unwrap() = (new, Some(status));
        assert!(provider.probe(MODEL).await);
        while list.lock().unwrap().1.is_some() {
            tokio::task::yield_now().await;
        }
        assert_eq!(provider.window(MODEL).await, old, "{status}");
        assert!(provider.probe(MODEL).await);
        while provider.window(MODEL).await != new {
            tokio::task::yield_now().await;
        }
        old = new;
    }
}

/// T 10.9: the other model gets its first probe before the search.
#[tokio::test]
async fn the_search_of_one_model_follows_the_first_probe_of_the_others() {
    const OTHER: &str = "provider/other";
    let mut open = Way::new(MODEL);
    open.listed = json!({});
    open.longest = Some(1_000_000);
    let mut other = Way::new(OTHER);
    other.named = OTHER.to_owned();
    let provider = Provider::start([(MODEL, open), (OTHER, other)]).await;
    provider.new_chats();
    let seller = &provider.stand.seller;
    send_probe_claim(seller, URL, MODEL, 1001, 1, 1).await;
    let mut deferred = 0;
    let mut id = 2000;
    while provider.state(OTHER).await["ok"] != true {
        id += 1;
        let state = send_probe_claim(seller, URL, OTHER, id, 1, 1).await;
        deferred += usize::from(state["done"] == true && state["ok"] != true);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let chats = provider.new_chats();
    let first = chats
        .iter()
        .position(|chat| chat["model"] == OTHER)
        .unwrap();
    assert_eq!(first, 1, "{deferred} deferred claims");
    assert_eq!(provider.state(MODEL).await["context_open"], true);
    assert!(provider.probe(MODEL).await);
    assert_eq!(provider.window(MODEL).await, 1_000_000);
}
