//! Opt-in manual-test safety transport. Never compiled in ordinary builds.
use super::*;

#[derive(Clone)]
pub(super) struct PurchaseGuard {
    client: reqwest::Client,
    endpoint: String,
}

impl PurchaseGuard {
    async fn check(&self, payload: Value) -> Result<(), PluginError> {
        let refused = || invalid_response("test purchase guard refused mutation");
        let mut response = self
            .client
            .post(format!("{}/purchase-guard", self.endpoint))
            .timeout(Duration::from_secs(15))
            .json(&payload)
            .send()
            .await
            .map_err(|_| refused())?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(refused());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| refused())? {
            if chunk.len() > 1024 - bytes.len() {
                return Err(refused());
            }
            bytes.extend_from_slice(&chunk);
        }
        let mut parser = serde_json::Deserializer::from_slice(&bytes);
        let ack = StrictValue::deserialize(&mut parser)
            .map_err(|_| refused())?
            .0;
        parser.end().map_err(|_| refused())?;
        if ack != json!({"ok":true}) {
            return Err(refused());
        }
        Ok(())
    }

    pub(super) async fn before(
        &self,
        method: &Method,
        path: &str,
        body: &[u8],
        content_type: Option<&str>,
    ) -> Result<(), PluginError> {
        let mut metadata: Value = if content_type == Some("application/json") {
            serde_json::from_slice(body)
                .map_err(|_| invalid_response("test guard JSON is invalid"))?
        } else if path == "/v1/measured-boot-images" && method == Method::POST {
            let end = body
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .ok_or_else(|| invalid_response("test guard upload metadata is invalid"))?;
            let header = std::str::from_utf8(&body[..end])
                .map_err(|_| invalid_response("test guard upload metadata is invalid"))?;
            let filename = header
                .split("filename=\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .ok_or_else(|| invalid_response("test guard upload metadata is invalid"))?;
            json!({"filename":filename})
        } else {
            Value::Null
        };
        if method == Method::POST && (path == "/v1/servers" || path.ends_with("/reinstall")) {
            if let Some(object) = metadata.as_object_mut() {
                if let Some(Value::String(secret)) = object.remove("password") {
                    let _secret = Zeroizing::new(secret);
                }
            }
        }
        self.check(json!({"phase":"before","method":method.as_str(),"path":path,"body":metadata}))
            .await
    }

    pub(super) async fn after(
        &self,
        method: &Method,
        path: &str,
        status: Option<u16>,
        body: Option<&[u8]>,
        token: &[u8],
        bootstrap: Option<&str>,
    ) -> Result<(), PluginError> {
        let value = body.and_then(|body| {
            let mut parser = serde_json::Deserializer::from_slice(body);
            let value = StrictValue::deserialize(&mut parser).ok()?.0;
            parser.end().ok()?;
            Some(value)
        });
        let id = value.as_ref().and_then(|value| {
            if method == Method::POST && path == "/v1/servers" {
                let rows = value["data"].as_array().filter(|rows| rows.len() == 1)?;
                positive_id(&rows[0]["id"])
            } else if method == Method::POST && path == "/v1/measured-boot-images" {
                positive_id(&value["id"])
            } else {
                None
            }
        });
        let mut payload =
            json!({"phase":"after","method":method.as_str(),"path":path,"status":status,"id":id});
        if method == Method::POST && path == "/v1/servers" {
            payload["response_body"] = body
                .map(|body| {
                    let output = if let Some(password) = bootstrap {
                        // Unparseable text can hide escaped secrets outside valid
                        // string boundaries. Keep status/ID, withhold that body.
                        let masked = Zeroizing::new(if value.is_some() {
                            redacted_response(body, password.as_bytes(), value)
                        } else {
                            "[REDACTED]".to_owned()
                        });
                        redacted_response(masked.as_bytes(), token, None)
                    } else {
                        redacted_response(body, token, value)
                    };
                    Value::String(output)
                })
                .unwrap_or(Value::Null);
        }
        self.check(payload).await
    }
}

// Invalid UTF-8 is represented by replacement characters instead of truncating
// diagnostic text. JSON secrets and literal credential occurrences are redacted.
fn redacted_response(body: &[u8], token: &[u8], parsed: Option<Value>) -> String {
    let token = std::str::from_utf8(token).expect("activated credentials are ASCII");
    // Absent boundary characters prevent a replacement from recreating a token.
    // A single-character fallback also cannot expand the transport body.
    let marker = if token.len() >= 10 && !token.contains('[') && !token.contains(']') {
        "[REDACTED]"
    } else if !token.contains('*') {
        "*"
    } else if !token.contains('#') {
        "#"
    } else if !token.contains('?') {
        "?"
    } else {
        "\u{7f}"
    };
    let raw = Zeroizing::new(String::from_utf8_lossy(body).into_owned());
    if let Some(mut value) = parsed {
        let output = Zeroizing::new(if redact_response_value(&mut value, token, marker) {
            value.to_string()
        } else {
            raw.to_string()
        });
        return output.replace(token, marker);
    }

    // Even a malformed document can contain complete JSON-escaped strings.
    // Locate their boundaries once; serde_json handles their actual decoding.
    let mut output = Zeroizing::new(String::with_capacity(raw.len()));
    let mut cursor = 0;
    while let Some(offset) = raw[cursor..].find('"') {
        let start = cursor + offset;
        output.push_str(&raw[cursor..start]);
        let mut end = start + 1;
        while end < raw.len() && raw.as_bytes()[end] != b'"' {
            end += if raw.as_bytes()[end] == b'\\' { 2 } else { 1 };
        }
        if end >= raw.len() {
            // An incomplete string may contain an escaped credential that cannot
            // be decoded safely. Omit its tail rather than forwarding it.
            output.push_str(marker);
            cursor = raw.len();
            break;
        }
        let quoted = &raw[start..=end];
        let decoded = serde_json::from_str::<String>(quoted)
            .ok()
            .map(Zeroizing::new);
        match decoded {
            Some(decoded) if decoded.contains(token) => {
                output.push_str(&json!(decoded.replace(token, marker)).to_string());
            }
            Some(_) => output.push_str(quoted),
            // Invalid escapes may follow a complete escaped credential.
            None => output.push_str(marker),
        }
        cursor = end + 1;
    }
    output.push_str(&raw[cursor..]);
    output.replace(token, marker)
}

fn redact_response_value(value: &mut Value, token: &str, marker: &str) -> bool {
    match value {
        Value::String(value) if value.contains(token) => {
            *value = Zeroizing::new(std::mem::take(value)).replace(token, marker);
            true
        }
        Value::Array(values) => {
            let mut changed = false;
            for value in values {
                changed |= redact_response_value(value, token, marker);
            }
            changed
        }
        Value::Object(values) => {
            let mut changed = false;
            for (key, mut value) in std::mem::take(values) {
                if matches!(
                    key.to_ascii_lowercase().as_str(),
                    "token"
                        | "access_token"
                        | "refresh_token"
                        | "secret"
                        | "secrets"
                        | "client_secret"
                        | "password"
                        | "authorization"
                        | "credential"
                        | "credentials"
                        | "private_key"
                        | "api_key"
                        | "api-key"
                ) {
                    if let Value::String(text) = &mut value {
                        let _original = Zeroizing::new(std::mem::take(text));
                    }
                    value = Value::String(marker.to_owned());
                    changed = true;
                } else {
                    changed |= redact_response_value(&mut value, token, marker);
                }
                let key = if key.contains(token) {
                    changed = true;
                    Zeroizing::new(key).replace(token, marker)
                } else {
                    key
                };
                values.insert(key, value);
            }
            changed
        }
        _ => false,
    }
}

/// Installs a synchronous guard only in the manual test runtime's sessions.
pub struct GuardedVpsbg(PurchaseGuard);

impl GuardedVpsbg {
    pub fn new(client: reqwest::Client, endpoint: String) -> Self {
        Self(PurchaseGuard { client, endpoint })
    }
}

#[async_trait]
impl ConsolePlugin for GuardedVpsbg {
    fn name(&self) -> &'static str {
        Vpsbg.name()
    }
    fn adapter(&self) -> &'static [u8] {
        Vpsbg.adapter()
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        Vpsbg.check_profile(profile)
    }
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<(Session, Option<[u8; 32]>), PluginError> {
        let (mut session, tenant) = Vpsbg.activate(net, profile, credential).await?;
        session
            .state
            .downcast_mut::<Credential>()
            .ok_or_else(|| invalid_response("test guard session is invalid"))?
            .guard = Some(self.0.clone());
        Ok((session, tenant))
    }
    async fn deploy(
        &self,
        net: &Origins,
        session: &Session,
        image: &[u8],
        plan: &Value,
        label: OrderLabel<'_>,
        progress: &dyn DeployProgress,
    ) -> Result<Machine, DeployFailure> {
        Vpsbg
            .deploy(net, session, image, plan, label, progress)
            .await
    }
    async fn inspect(
        &self,
        net: &Origins,
        session: &Session,
        id: &str,
    ) -> Result<Machine, PluginError> {
        Vpsbg.inspect(net, session, id).await
    }
    async fn stop(&self, net: &Origins, session: &Session, id: &str) -> Result<(), PluginError> {
        Vpsbg.stop(net, session, id).await
    }
    async fn check_reuse(
        &self,
        net: &Origins,
        session: &Session,
        id: &str,
    ) -> Result<(), PluginError> {
        Vpsbg.check_reuse(net, session, id).await
    }
    async fn find(
        &self,
        net: &Origins,
        session: &Session,
        label: &str,
    ) -> Result<ConsoleResources, PluginError> {
        Vpsbg.find(net, session, label).await
    }
    async fn delete_machine(
        &self,
        net: &Origins,
        session: &Session,
        id: &str,
    ) -> Result<(), PluginError> {
        Vpsbg.delete_machine(net, session, id).await
    }
    async fn delete_image(
        &self,
        net: &Origins,
        session: &Session,
        id: &str,
    ) -> Result<(), PluginError> {
        Vpsbg.delete_image(net, session, id).await
    }
}

#[cfg(test)]
mod malformed_tests {
    use super::*;

    #[test]
    fn malformed_unterminated_or_invalid_json_strings_cannot_preserve_escaped_credentials() {
        let secret = "SyntheticBootstrapCredential0123";
        let escaped = secret
            .chars()
            .map(|c| format!("\\u{:04x}", c as u32))
            .collect::<String>();
        for suffix in ["", "\\q\"", "\\"] {
            let body = format!("{{\"unrelated\":\"{escaped}{suffix}");
            let output = redacted_response(body.as_bytes(), secret.as_bytes(), None);
            assert!(
                !output.contains(secret) && !output.contains(&escaped),
                "escaped credential survived malformed response"
            );
        }
    }
}
