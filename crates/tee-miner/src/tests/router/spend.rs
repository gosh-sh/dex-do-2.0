//! Technical sections 9.5 and 10.3 (T19): a purchase report is one query of its own to the provider.

use super::retirement_fence::bound;
use super::retirement_review::response_json;
use super::*;
use std::{collections::VecDeque, future::Future};

/// The queries of `spend`: each stays open until `ends` lets it take the next of `answers`.
struct Queries {
    open: Mutex<BTreeMap<String, usize>>,
    ends: Semaphore,
    answers: Mutex<VecDeque<Result<u64, PluginError>>>,
}

impl Queries {
    fn open(&self) -> [usize; 2] {
        let open = self.open.lock().unwrap();
        [ROUTER_A, ROUTER_B].map(|profile| open.get(profile).copied().unwrap_or_default())
    }
}

struct SpendingPlugin(Arc<Queries>);

#[async_trait]
impl ProviderPlugin for SpendingPlugin {
    fn name(&self) -> &'static str {
        RouterPlugin.name()
    }
    fn stream_format(&self) -> StreamFormat {
        RouterPlugin.stream_format()
    }
    fn probe_body(&self, messages: Value, limit: u32) -> Value {
        RouterPlugin.probe_body(messages, limit)
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        RouterPlugin.check_profile(profile)
    }
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        RouterPlugin.activate(net, profile, credential).await
    }
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: Value,
        stream: bool,
        cache_long_s: u32,
        operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        RouterPlugin
            .prepare(
                net,
                profile,
                session,
                model,
                body,
                stream,
                cache_long_s,
                operation,
            )
            .await
    }
    async fn spend(
        &self,
        _: &Origins,
        profile: &Profile,
        _: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        let open = |change: fn(&mut usize)| {
            let mut open = self.0.open.lock().unwrap();
            change(open.entry(profile.id.clone()).or_default());
        };
        open(|count| *count += 1);
        self.0.ends.acquire().await.unwrap().forget();
        open(|count| *count -= 1);
        let spent = self.0.answers.lock().unwrap().pop_front().unwrap()?;
        Ok(Some(Spend {
            scope: SpendScope::Key,
            data: RawValue::from_string(json!({"spent":spent}).to_string()).unwrap(),
        }))
    }
}

/// A bound miner with a session for each of two profiles.
async fn miner() -> (Arc<Miner>, Arc<Queries>) {
    let queries = Arc::new(Queries {
        open: Mutex::default(),
        ends: Semaphore::new(0),
        answers: Mutex::default(),
    });
    let profiles = json!({"v":1,"profiles":{ROUTER_A:router_profile(1, &["m1"], 4),
        ROUTER_B:router_profile(1, &["m1"], 4)}});
    let miner = Miner::new_for_test(
        &serde_json::to_vec(&profiles).unwrap(),
        vec!["seller".to_owned(), "alpha".to_owned()],
        vec![Box::new(SpendingPlugin(queries.clone()))],
        Arc::new(MockAttestor::default()),
        reqwest::Client::new(),
    )
    .unwrap();
    bound(&miner).await;
    for profile in [ROUTER_A, ROUTER_B] {
        let profile = miner.profile(profile).unwrap();
        let credential = Zeroizing::new(br#"{"token":"fixture"}"#.to_vec());
        let session = RouterPlugin.activate(&profile.net, &profile.profile, credential);
        *profile.session.write().unwrap() = Some(Arc::new(session.await.unwrap()));
    }
    (miner, queries)
}

/// One purchase report on the operator port or on the socket of a seller program.
fn report(
    miner: &Arc<Miner>,
    operator: bool,
    profile: &str,
) -> impl Future<Output = axum::response::Response> {
    let mut router = match operator {
        true => miner.clone().operator_router(),
        false => miner.clone().tool_router("alpha"),
    };
    let request = axum::http::Request::builder()
        .uri(format!("/v1/purchase-report?profile={profile}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let call = tower_service::Service::call(&mut router, request);
    async move { call.await.unwrap() }
}

/// The spend that a signed report states.
async fn spent(miner: &Miner, response: axum::response::Response) -> Value {
    assert_eq!(response.status(), 200);
    let envelope = response_json(response).await;
    let sign = miner.keys.sign_public;
    verify_envelope(envelope, sign, b"tee-miner/v1/purchase\0").1["data"]["spent"].clone()
}

/// Every report asks the provider anew, so it states the spend of its own moment. The calls for one
/// profile run one at a time on whichever interface they come; a call for another profile does not
/// wait for them.
#[tokio::test(flavor = "current_thread")]
async fn t19_every_purchase_report_is_a_new_query_and_one_at_a_time_for_its_profile() {
    let (miner, queries) = miner().await;
    queries
        .answers
        .lock()
        .unwrap()
        .extend([Ok(7), Ok(5), Ok(9)]);
    let first = report(&miner, true, ROUTER_A);
    let second = report(&miner, false, ROUTER_A);
    let other = report(&miner, false, ROUTER_B);
    tokio::pin!(first, second, other);
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut second).is_pending());
    assert!(futures_util::poll!(&mut other).is_pending());
    assert_eq!(queries.open(), [1, 1]);
    queries.ends.add_permits(1);
    assert_eq!(spent(&miner, bounded(first).await).await, 7);
    assert_eq!(queries.open(), [0, 1]);
    assert!(futures_util::poll!(&mut second).is_pending());
    assert_eq!(queries.open(), [1, 1]);
    queries.ends.add_permits(2);
    assert_eq!(spent(&miner, bounded(other).await).await, 5);
    assert_eq!(spent(&miner, bounded(second).await).await, 9);
    assert_eq!(queries.open(), [0, 0]);
}

/// A provider that refuses, breaks off or does not answer in time gives 502 or 504 and nothing signed;
/// the next call asks it again.
#[tokio::test(flavor = "current_thread")]
async fn t19_a_failed_spend_query_gives_502_or_504_and_no_report() {
    let (miner, queries) = miner().await;
    for operator in [true, false] {
        for (failure, status, code) in [
            (PluginError::Provider(401), 502, "provider_error"),
            (
                PluginError::Transport("cut off".into()),
                502,
                "provider_error",
            ),
            (PluginError::Timeout, 504, "provider_timeout"),
        ] {
            queries.answers.lock().unwrap().push_back(Err(failure));
            queries.ends.add_permits(1);
            let response = bounded(report(&miner, operator, ROUTER_A)).await;
            assert_eq!(response.status(), status, "{code}");
            error_body(&response_json(response).await, code);
        }
        queries.answers.lock().unwrap().push_back(Ok(3));
        queries.ends.add_permits(1);
        let response = bounded(report(&miner, operator, ROUTER_A)).await;
        assert_eq!(spent(&miner, response).await, 3);
    }
}
