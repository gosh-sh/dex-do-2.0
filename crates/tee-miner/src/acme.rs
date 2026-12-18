//! Fixed-origin ACME IP issuance and the memory-only certificate lifecycle.

use crate::{
    key_mark::until_retired,
    tls::{CertificateState, CertificateValidity, TlsIdentity},
};
use axum::{
    extract::State,
    http::{Method, Uri},
    response::{IntoResponse, Response},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use futures_util::StreamExt;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use reqwest::{
    header::{HeaderMap, CONTENT_TYPE, LOCATION},
    Client, Url,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
#[cfg(test)]
use zeroize::Zeroizing;

const ORIGIN: &str = "https://acme-v02.api.letsencrypt.org";
const BODY_LIMIT: usize = 4 * 1024 * 1024;

fn token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

pub struct ChallengeState {
    active: Mutex<Option<(String, String)>>,
    /// Woken by each fetch of the active token by the CA (T §8.1).
    fetched: tokio::sync::Notify,
}
pub(crate) struct ChallengeGuard {
    state: Arc<ChallengeState>,
    token: String,
}
impl Drop for ChallengeGuard {
    fn drop(&mut self) {
        let mut active = self.state.active.lock().unwrap_or_else(|e| e.into_inner());
        if active
            .as_ref()
            .is_some_and(|(token, _)| token == &self.token)
        {
            *active = None;
        }
    }
}
impl ChallengeState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(None),
            fetched: tokio::sync::Notify::new(),
        })
    }
    pub fn router(self: Arc<Self>) -> Router {
        Router::new().fallback(challenge).with_state(self)
    }
    pub(crate) fn activate(
        self: &Arc<Self>,
        value: &str,
        thumbprint: &str,
    ) -> Result<ChallengeGuard, String> {
        if !token(value, 256) || !token(thumbprint, 43) || thumbprint.len() != 43 {
            return Err("invalid HTTP-01 token".to_owned());
        }
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if active.is_some() {
            return Err("HTTP-01 authorization already pending".to_owned());
        }
        *active = Some((value.to_owned(), format!("{value}.{thumbprint}")));
        Ok(ChallengeGuard {
            state: self.clone(),
            token: value.to_owned(),
        })
    }
}
async fn challenge(State(state): State<Arc<ChallengeState>>, method: Method, uri: Uri) -> Response {
    if method == Method::GET && uri.query().is_none() {
        let active = state.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((token, body)) = active.as_ref() {
            if uri.path() == format!("/.well-known/acme-challenge/{token}") {
                state.fetched.notify_one();
                return ([(CONTENT_TYPE, "text/plain")], body.clone()).into_response();
            }
        }
    }
    // Every other request gets the one error form of technical section 8.2.
    crate::ApiError::not_found().into_response()
}

#[derive(Debug)]
pub(crate) struct AcmeError {
    pub(crate) code: &'static str,
    pub(crate) retry_after: Option<Duration>,
}
impl AcmeError {
    fn new(code: &'static str) -> Self {
        Self {
            code,
            retry_after: None,
        }
    }
    #[cfg(test)]
    pub(crate) fn for_test(retry_after: Option<Duration>) -> Self {
        Self {
            code: "test failure",
            retry_after,
        }
    }
}
impl std::fmt::Display for AcmeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}
impl std::error::Error for AcmeError {}

struct Reply {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}
impl Reply {
    fn json(&self) -> Result<Value, AcmeError> {
        serde_json::from_slice(&self.body).map_err(|_| AcmeError::new("invalid ACME response"))
    }
}

pub struct AcmeClient {
    origin: Url,
    client: Client,
    key: Arc<SigningKey>,
    jwk: Value,
    thumbprint: String,
    nonce: Option<String>,
    account: Option<String>,
    #[cfg(test)]
    test_now: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl AcmeClient {
    /// A client with the miner's ACME account key (section 6.1).
    pub fn new(key: Arc<SigningKey>) -> Result<Self, String> {
        Self::build(ORIGIN, Self::http_client()?, key)
    }

    /// The HTTP client of every ACME request.
    pub(crate) fn http_client() -> Result<Client, String> {
        // T §8.1: a connect to the CA and an ACME request have no time of their
        // own; TCP keepalive is off (any one setting would turn it on).
        Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .tls_built_in_webpki_certs(true)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .tcp_keepalive(None)
            .tcp_keepalive_interval(None)
            .tcp_keepalive_retries(None)
            .build()
            .map_err(|_| "cannot initialize ACME client".to_owned())
    }

    fn build(origin: &str, client: Client, key: Arc<SigningKey>) -> Result<Self, String> {
        let origin = Url::parse(origin).map_err(|_| "invalid ACME origin")?;
        if origin.scheme() != "https"
            || origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.fragment().is_some()
            || origin.query().is_some()
            || origin.path() != "/"
        {
            return Err("invalid ACME origin".to_owned());
        }
        let point = key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let jwk = json!({"crv":"P-256","kty":"EC","x":B64.encode(&point[1..33]),"y":B64.encode(&point[33..65])});
        let thumbprint = B64.encode(Sha256::digest(
            serde_json::to_vec(&jwk).map_err(|_| "cannot encode ACME key")?,
        ));
        Ok(Self {
            origin,
            client,
            key,
            jwk,
            thumbprint,
            nonce: None,
            account: None,
            #[cfg(test)]
            test_now: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        origin: &str,
        client: Client,
        account_secret: [u8; 32],
        now: Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<Self, String> {
        let secret = Zeroizing::new(account_secret);
        let key = SigningKey::from_slice(secret.as_ref()).map_err(|_| "invalid test ACME key")?;
        let mut result = Self::build(origin, client, Arc::new(key))?;
        result.test_now = Some(now);
        Ok(result)
    }

    fn now_seconds(&self) -> u64 {
        #[cfg(test)]
        if let Some(now) = &self.test_now {
            return now.load(std::sync::atomic::Ordering::SeqCst);
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn resource(&self, value: &str) -> Result<Url, AcmeError> {
        let url = Url::parse(value).map_err(|_| AcmeError::new("invalid ACME resource"))?;
        if url.scheme() != "https"
            || url.origin() != self.origin.origin()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(AcmeError::new("ACME resource left fixed origin"));
        }
        Ok(url)
    }

    fn retry_after(&self, reply: &Reply) -> Option<Duration> {
        let value = reply.headers.get("retry-after")?.to_str().ok()?;
        if let Ok(seconds) = value.parse::<u64>() {
            return Some(Duration::from_secs(seconds));
        }
        let target = httpdate::parse_http_date(value)
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs();
        Some(Duration::from_secs(
            target.saturating_sub(self.now_seconds()),
        ))
    }

    async fn request(
        &mut self,
        method: Method,
        url: Url,
        body: Option<Value>,
    ) -> Result<Reply, AcmeError> {
        // Validate again at the dispatch boundary, including internally retained URLs.
        let url = self.resource(url.as_str())?;
        let result = async {
            let mut request = self.client.request(method, url);
            if let Some(body) = body {
                request = request
                    .header(CONTENT_TYPE, "application/jose+json")
                    .json(&body);
            }
            let response = request
                .send()
                .await
                .map_err(|_| AcmeError::new("ACME transport unavailable"))?;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let mut stream = response.bytes_stream();
            let mut body = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|_| AcmeError::new("ACME response unavailable"))?;
                if chunk.len() > BODY_LIMIT - body.len() {
                    return Err(AcmeError::new("ACME response too large"));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Reply {
                status,
                headers,
                body,
            })
        }
        .await?;
        self.nonce = result
            .headers
            .get("replay-nonce")
            .and_then(|value| value.to_str().ok())
            .filter(|value| token(value, 512))
            .map(str::to_owned);
        Ok(result)
    }

    fn success(&self, reply: Reply) -> Result<Reply, AcmeError> {
        if (200..300).contains(&reply.status) {
            Ok(reply)
        } else {
            Err(AcmeError {
                code: "ACME request rejected",
                retry_after: self.retry_after(&reply),
            })
        }
    }

    async fn jws(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        new_nonce: &str,
        use_jwk: bool,
    ) -> Result<Reply, AcmeError> {
        let url = self.resource(url)?;
        for attempt in 0..3 {
            if self.nonce.is_none() {
                let reply = self
                    .request(Method::HEAD, self.resource(new_nonce)?, None)
                    .await?;
                self.success(reply)?;
            }
            let nonce = self
                .nonce
                .take()
                .ok_or_else(|| AcmeError::new("ACME nonce unavailable"))?;
            let mut protected = json!({"alg":"ES256","nonce":nonce,"url":url.as_str()});
            if use_jwk {
                protected["jwk"] = self.jwk.clone();
            } else {
                protected["kid"] = json!(self
                    .account
                    .as_deref()
                    .ok_or_else(|| AcmeError::new("ACME account unavailable"))?);
            }
            let protected = B64.encode(
                serde_json::to_vec(&protected)
                    .map_err(|_| AcmeError::new("cannot encode ACME request"))?,
            );
            let payload = match payload {
                Some(value) => B64.encode(
                    serde_json::to_vec(value)
                        .map_err(|_| AcmeError::new("cannot encode ACME request"))?,
                ),
                None => String::new(),
            };
            let signature: Signature = self.key.sign(format!("{protected}.{payload}").as_bytes());
            let request = json!({"protected":protected,"payload":payload,"signature":B64.encode(signature.to_bytes())});
            let reply = self
                .request(Method::POST, url.clone(), Some(request))
                .await?;
            if reply.status == 400
                && attempt < 2
                && reply
                    .json()
                    .ok()
                    .and_then(|value| value["type"].as_str().map(str::to_owned))
                    .is_some_and(|kind| kind == "urn:ietf:params:acme:error:badNonce")
            {
                continue;
            }
            return self.success(reply);
        }
        Err(AcmeError::new("ACME nonce retries exhausted"))
    }

    fn location(&self, reply: &Reply) -> Result<String, AcmeError> {
        let value = reply
            .headers
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| AcmeError::new("missing ACME resource location"))?;
        Ok(self.resource(value)?.to_string())
    }

    /// T §8.1: polling of the order's pending authorization or of the order
    /// ends at the order's `expires` (RFC 8555 §7.1.3) or at `invalid`; the
    /// next poll follows each HTTP-01 fetch by the CA, or the CA's Retry-After.
    async fn pause(
        &self,
        reply: &Reply,
        expires: u64,
        attempt: u32,
        fetched: Option<&ChallengeState>,
    ) -> Result<(), AcmeError> {
        let left = expires.saturating_sub(self.now_seconds());
        if left == 0 {
            return Err(AcmeError::new("ACME object expired"));
        }
        // T §8.1: without a fetch or a Retry-After, polls keep the bounded
        // exponential backoff.
        let wait = self
            .retry_after(reply)
            .unwrap_or_else(|| retry_delay(attempt, None))
            .min(Duration::from_secs(left));
        match fetched {
            Some(state) => tokio::select! {
                _ = state.fetched.notified() => {}
                _ = sleep_delay(wait) => {}
            },
            None => sleep_delay(wait).await,
        }
        Ok(())
    }

    /// T §8.1: a poll of the order's pending authorization or of the order
    /// ends at the order's `expires`, also while its request is in flight.
    async fn poll(&mut self, url: &str, new_nonce: &str, expires: u64) -> Result<Reply, AcmeError> {
        let left = Duration::from_secs(expires.saturating_sub(self.now_seconds()));
        let poll = self.jws(url, None, new_nonce, false);
        match tokio::time::Instant::now().checked_add(left) {
            Some(deadline) => tokio::time::timeout_at(deadline, poll)
                .await
                .unwrap_or_else(|_| Err(AcmeError::new("ACME object expired"))),
            None => poll.await,
        }
    }

    pub(crate) async fn issue(
        &mut self,
        ip: IpAddr,
        tls: &TlsIdentity,
        challenges: Arc<ChallengeState>,
    ) -> Result<Vec<Vec<u8>>, AcmeError> {
        let directory_url = self
            .origin
            .join("directory")
            .map_err(|_| AcmeError::new("invalid ACME directory"))?;
        let reply = self.request(Method::GET, directory_url, None).await?;
        let directory = self.success(reply)?.json()?;
        let field = |name: &str| -> Result<String, AcmeError> {
            let value = directory[name]
                .as_str()
                .ok_or_else(|| AcmeError::new("incomplete ACME directory"))?;
            self.resource(value).map(|url| url.to_string())
        };
        let new_nonce = field("newNonce")?;
        let new_account = field("newAccount")?;
        let new_order = field("newOrder")?;
        if directory["meta"]["profiles"]["shortlived"].is_null() {
            return Err(AcmeError::new("ACME shortlived profile unavailable"));
        }
        if self.account.is_none() {
            let reply = self
                .jws(
                    &new_account,
                    Some(&json!({"termsOfServiceAgreed":true})),
                    &new_nonce,
                    true,
                )
                .await?;
            self.account = Some(self.location(&reply)?);
        }
        let reply = self.jws(&new_order, Some(&json!({"identifiers":[{"type":"ip","value":ip.to_string()}],"profile":"shortlived"})), &new_nonce, false).await?;
        let order_url = self.location(&reply)?;
        let order = reply.json()?;
        // RFC 8555 §7.1.3: a pending order carries its `expires`.
        let expires = order["expires"]
            .as_str()
            .and_then(|text| {
                time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .and_then(|time| u64::try_from(time.unix_timestamp()).ok())
            .ok_or_else(|| AcmeError::new("invalid ACME expiry"))?;
        let authorization = order["authorizations"]
            .as_array()
            .filter(|a| a.len() == 1)
            .and_then(|a| a[0].as_str())
            .ok_or_else(|| AcmeError::new("invalid ACME authorizations"))?;
        let authorization = self.resource(authorization)?.to_string();
        let finalize = self
            .resource(
                order["finalize"]
                    .as_str()
                    .ok_or_else(|| AcmeError::new("missing ACME finalize resource"))?,
            )?
            .to_string();
        let reply = self.jws(&authorization, None, &new_nonce, false).await?;
        let authorization_value = reply.json()?;
        check_identifier(&authorization_value, ip)?;
        if authorization_value["status"] != "valid" {
            if authorization_value["status"] != "pending" {
                return Err(AcmeError::new("ACME authorization rejected"));
            }
            let mut offered = authorization_value["challenges"]
                .as_array()
                .ok_or_else(|| AcmeError::new("missing ACME challenge"))?
                .iter()
                .filter(|c| c["type"] == "http-01");
            let challenge = offered
                .next()
                .ok_or_else(|| AcmeError::new("HTTP-01 unavailable"))?;
            if offered.next().is_some() {
                return Err(AcmeError::new("ambiguous HTTP-01 challenge"));
            }
            let challenge_url = self
                .resource(
                    challenge["url"]
                        .as_str()
                        .ok_or_else(|| AcmeError::new("invalid challenge resource"))?,
                )?
                .to_string();
            let token = challenge["token"]
                .as_str()
                .ok_or_else(|| AcmeError::new("invalid HTTP-01 token"))?;
            let guard = challenges
                .activate(token, &self.thumbprint)
                .map_err(|_| AcmeError::new("invalid HTTP-01 challenge"))?;
            self.jws(&challenge_url, Some(&json!({})), &new_nonce, false)
                .await?;
            for attempt in 0u32.. {
                let reply = self.poll(&authorization, &new_nonce, expires).await?;
                let value = reply.json()?;
                check_identifier(&value, ip)?;
                if value["status"] == "valid" {
                    break;
                }
                if !matches!(value["status"].as_str(), Some("pending" | "processing")) {
                    return Err(AcmeError::new("ACME authorization rejected"));
                }
                self.pause(&reply, expires, attempt, Some(&challenges))
                    .await?;
            }
            drop(guard);
        }
        let csr = tls
            .csr_der(ip)
            .map_err(|_| AcmeError::new("cannot create TLS CSR"))?;
        let mut reply = self
            .jws(
                &finalize,
                Some(&json!({"csr":B64.encode(csr)})),
                &new_nonce,
                false,
            )
            .await?;
        for attempt in 0u32.. {
            let value = reply.json()?;
            match value["status"].as_str() {
                Some("valid") => {
                    let url = self
                        .resource(
                            value["certificate"]
                                .as_str()
                                .ok_or_else(|| AcmeError::new("missing issued certificate"))?,
                        )?
                        .to_string();
                    let reply = self.jws(&url, None, &new_nonce, false).await?;
                    let blocks = pem::parse_many(reply.body)
                        .map_err(|_| AcmeError::new("invalid ACME certificate chain"))?;
                    if blocks.is_empty()
                        || blocks.len() > 8
                        || blocks.iter().any(|block| {
                            block.tag() != "CERTIFICATE" || block.contents().len() > 128 * 1024
                        })
                    {
                        return Err(AcmeError::new("invalid ACME certificate chain"));
                    }
                    return Ok(blocks
                        .into_iter()
                        .map(|block| block.into_contents())
                        .collect());
                }
                Some("pending" | "processing" | "ready") => {}
                _ => return Err(AcmeError::new("ACME order rejected")),
            }
            self.pause(&reply, expires, attempt, None).await?;
            reply = self.poll(&order_url, &new_nonce, expires).await?;
        }
        unreachable!("the order poll ends only by returning")
    }
}

fn check_identifier(value: &Value, ip: IpAddr) -> Result<(), AcmeError> {
    if value["identifier"]["type"] != "ip"
        || value["identifier"]["value"]
            .as_str()
            .and_then(|value| value.parse::<IpAddr>().ok())
            != Some(ip)
    {
        return Err(AcmeError::new("ACME identifier mismatch"));
    }
    Ok(())
}

pub(crate) fn renewal_at(validity: CertificateValidity) -> u64 {
    validity.not_before + validity.not_after.saturating_sub(validity.not_before) / 2
}
pub(crate) fn retry_delay(attempt: u32, retry_after: Option<Duration>) -> Duration {
    Duration::from_secs((1u64 << attempt.min(12)).min(3600)).max(retry_after.unwrap_or_default())
}
async fn sleep_delay(delay: Duration) {
    if let Some(deadline) = tokio::time::Instant::now().checked_add(delay) {
        tokio::time::sleep_until(deadline).await;
    } else {
        std::future::pending::<()>().await;
    }
}

pub async fn maintain(
    client: AcmeClient,
    ip: IpAddr,
    tls: Arc<TlsIdentity>,
    certificates: Arc<CertificateState>,
    challenges: Arc<ChallengeState>,
    stop: watch::Receiver<bool>,
) -> Result<(), String> {
    maintain_inner(client, ip, tls, certificates, challenges, stop, sleep_delay).await
}

async fn maintain_inner<F, Fut>(
    mut client: AcmeClient,
    ip: IpAddr,
    tls: Arc<TlsIdentity>,
    certificates: Arc<CertificateState>,
    challenges: Arc<ChallengeState>,
    mut stop: watch::Receiver<bool>,
    sleep: F,
) -> Result<(), String>
where
    F: Fn(Duration) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut attempt = 0;
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let result = tokio::select! {
            changed = stop.changed() => { if changed.is_err() || *stop.borrow() { return Ok(()); } continue; }
            // Section 6.1: a retired generation's issuance signs and sends
            // nothing more.
            result = until_retired(&tls.retired, bounded_attempt(&certificates, client.issue(ip, &tls, challenges.clone()))) => match result {
                Some(result) => result,
                None => return Ok(()),
            },
        };
        if matches!(&result, Err(error) if error.code == RENEWAL_CUT) {
            // T §8.1: the cut attempt ended at the time of its next retry.
            continue;
        }
        let delay = lifecycle_delay(result, &certificates, ip, &mut attempt);
        tokio::select! {
            _ = sleep(delay) => {}
            changed = stop.changed() => { if changed.is_err() || *stop.borrow() { return Ok(()); } }
        }
    }
}

const RENEWAL_CUT: &str = "ACME renewal attempt timed out";

/// T §8.1: a renewal attempt ends at the time of its next retry, half of the
/// installed certificate's remaining validity at the attempt's start; a first
/// issuance has no time of its own.
async fn bounded_attempt(
    certificates: &CertificateState,
    attempt: impl std::future::Future<Output = Result<Vec<Vec<u8>>, AcmeError>>,
) -> Result<Vec<Vec<u8>>, AcmeError> {
    let Some(not_after) = certificates.valid_until() else {
        return attempt.await;
    };
    let left = not_after.saturating_sub(certificates.now_seconds());
    tokio::time::timeout(Duration::from_secs(left.div_ceil(2)), attempt)
        .await
        .unwrap_or_else(|_| Err(AcmeError::new(RENEWAL_CUT)))
}

pub(crate) fn lifecycle_delay(
    result: Result<Vec<Vec<u8>>, AcmeError>,
    certificates: &CertificateState,
    ip: IpAddr,
    attempt: &mut u32,
) -> Duration {
    match result {
        Ok(chain) => match certificates.install(chain, ip) {
            Ok(validity) => {
                *attempt = 0;
                Duration::from_secs(
                    renewal_at(validity)
                        .saturating_sub(certificates.now_seconds())
                        .max(1),
                )
            }
            Err(_) => failure_delay(certificates, attempt, None),
        },
        Err(error) => failure_delay(certificates, attempt, error.retry_after),
    }
}

/// T §8.1: a failed renewal retries at half of the installed certificate's
/// remaining validity, then half of what remains, unless a later CA
/// Retry-After; a failed first issuance keeps the bounded backoff.
fn failure_delay(
    certificates: &CertificateState,
    attempt: &mut u32,
    retry_after: Option<Duration>,
) -> Duration {
    if let Some(not_after) = certificates.valid_until() {
        let left = not_after.saturating_sub(certificates.now_seconds());
        return Duration::from_secs(left.div_ceil(2)).max(retry_after.unwrap_or_default());
    }
    let delay = retry_delay(*attempt, retry_after);
    *attempt = attempt.saturating_add(1);
    delay
}

#[cfg(test)]
pub(crate) type TestSleep = Arc<
    dyn Fn(Duration) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

#[cfg(test)]
pub(crate) async fn maintain_for_test(
    client: AcmeClient,
    ip: IpAddr,
    tls: Arc<TlsIdentity>,
    certificates: Arc<CertificateState>,
    challenges: Arc<ChallengeState>,
    stop: watch::Receiver<bool>,
    sleep: TestSleep,
) -> Result<(), String> {
    maintain_inner(
        client,
        ip,
        tls,
        certificates,
        challenges,
        stop,
        move |delay| sleep(delay),
    )
    .await
}
