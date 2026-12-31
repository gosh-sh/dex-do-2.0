//! External load stand adapter. This module only exists in `cargo test`.
use super::*;
use tee_miner_provider_api::form;
use tee_miner_provider_openrouter::OpenRouter;

#[derive(Default)]
pub(super) struct BenchPlugin {
    pub(super) before_probe_send: Option<Arc<dyn Fn() + Send + Sync>>,
    pub(super) operations: bool,
}

#[async_trait]
impl ProviderPlugin for BenchPlugin {
    fn name(&self) -> &'static str {
        "bench"
    }
    fn stream_format(&self) -> tee_miner_provider_api::StreamFormat {
        OpenRouter.stream_format()
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        if profile.origins.len() == 1 && profile.params == json!({}) {
            Ok(())
        } else {
            Err("invalid local bench profile".into())
        }
    }
    async fn activate(
        &self,
        _: &Origins,
        _: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        let key = String::from_utf8(credential.to_vec())
            .map_err(|_| PluginError::BadCredential("invalid local key".into()))?;
        Ok(Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(Zeroizing::new(key)),
        })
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
        operation: tee_miner_provider_api::OperationHandle,
    ) -> Result<Prepared, PluginError> {
        if body.get("script").is_none() {
            if let Some(observe) = &self.before_probe_send {
                observe();
            }
        }
        OpenRouter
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
    fn operations(&self) -> bool {
        self.operations
    }
    async fn prepare_call(
        &self,
        _: &Origins,
        _: &Profile,
        _: &Session,
        _: &ModelEntry,
        call: form::Call,
    ) -> Result<Prepared, PluginError> {
        Ok(Prepared {
            request: tee_miner_provider_api::Request {
                origin: "api".into(),
                subdomain: None,
                method: reqwest::Method::POST,
                path: format!("/v1{}", call.path),
                headers: vec![(
                    reqwest::header::CONTENT_TYPE,
                    call.content_type.parse().unwrap(),
                )],
                body: call.body,
            },
            stream: false,
            decoder: None,
            parser: Box::new(form::FormParser {
                form: form::TOKENS.clone(),
                known: None,
            }),
        })
    }
    async fn spend(
        &self,
        _: &Origins,
        _: &Profile,
        _: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        Ok(None)
    }
}

#[test]
#[ignore = "launched by bench/run.sh with a local HTTPS dummy; never hardware evidence"]
fn serve_real_miner() {
    tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap()
        .block_on(async {
            let socket = std::env::var("TEE_MINER_BENCH_SOCKET").unwrap();
            let port: u16 = std::env::var("TEE_MINER_BENCH_PORT").unwrap().parse().unwrap();
            let ca = std::fs::read(std::env::var("TEE_MINER_BENCH_CA").unwrap()).unwrap();
            let ready = std::env::var("TEE_MINER_BENCH_READY").unwrap();
            let client = reqwest::Client::builder().https_only(true).no_proxy()
                .redirect(reqwest::redirect::Policy::none()).tls_info(true)
                .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap())
                .resolve("provider.test", ([127,0,0,1], port).into()).build().unwrap();
            let model = "deepseek/deepseek-chat-v3.1";
            let profiles = json!({"v":1,"profiles":{"bench":{
                "plugin":"bench", "origins":{"api":format!("https://provider.test:{port}")}, "params":{},
                "request_overrides":{"models":null}, "data_policy":"unspecified",
                "models":{model:{"provider_model":model,"reported":[model]}}
            }}});
            let miner = Miner::new_for_test(&serde_json::to_vec(&profiles).unwrap(), vec!["bench".into()],
                vec![Box::new(BenchPlugin::default())], Arc::new(MockAttestor::default()), client).unwrap();
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let router = miner.clone().operator_router();
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap(); });
            let listener = UnixListener::bind(&socket).unwrap();
            let router = miner.clone().tool_router("bench");
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap(); });
            let operator = reqwest::Client::builder().no_proxy().build().unwrap();
            let status:Value = operator.get(format!("http://{address}/v1/status")).send().await.unwrap()
                .error_for_status().unwrap().json().await.unwrap();
            let sign = decode32(status["key_manifest"]["sign"].as_str().unwrap());
            let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
            let operator_key = SigningKey::from_bytes(&[0x69;32]);
            operator.put(format!("http://{address}/v1/operator"))
                .json(&owner_binding::signed_operator_request(&operator_key, &status))
                .send().await.unwrap().error_for_status().unwrap();
            let secret = secret_request(&operator_key, sign, kem, "provider_credential", "bench", 1, b"LOCAL_BENCH_KEY");
            operator.post(format!("http://{address}/v1/secrets")).json(&secret)
                .send().await.unwrap().error_for_status().unwrap();
            // Prove the real production parser can certify this dummy stream before load starts.
            let tool = reqwest::Client::builder().unix_socket(socket.as_str()).no_proxy().build().unwrap();
            let context = [1u8;32];
            let response = tool.post(format!("http://miner/v1/infer?profile=bench&model={model}&context={}&stream=true", hex::encode(context)))
                .json(&json!({"messages":[]})).send().await.unwrap().error_for_status().unwrap();
            let id = response.headers()["miner-request-id"].to_str().unwrap().to_owned();
            response.bytes().await.unwrap();
            let receipt:Value = tool.get(format!("http://miner/v1/receipts/{id}")).send().await.unwrap()
                .error_for_status().unwrap().json().await.unwrap();
            let receipt = verify_envelope(receipt, sign, b"tee-miner/v1/receipt\0").1;
            assert_eq!(receipt["certified"], true);
            std::fs::write(ready, b"LOCAL DUMMY: real miner core and OpenRouter parser ready; not TEE evidence\n").unwrap();
            std::future::pending::<()>().await;
        });
}
