//! The key mark of technical section 6.1. Without a restored state the miner
//! creates `sign`, `kem` and `tls` only when the first body of section 10.13
//! arrives, with `sign_mark` = that body's `critical_at`, and seals them before
//! any use. Until then its public API is not open and every tool endpoint
//! except `PUT /v1/tool/admitted` answers `503 not_ready`, so no attestation is
//! made without that body (section 9.3). A body whose `critical_at` is greater
//! than `sign_mark` erases both slots and starts fresh the same way: new keys,
//! and none of the state of the old ones.

use crate::{
    admitted_input, handoff,
    seal::{self, Disk, Found},
    tls::CertificateState,
    Admitted, ApiError, Miner, Seed,
};
use axum::{
    body::{Body, HttpBody},
    extract::State,
    http::{Method, Request, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use futures_util::future::BoxFuture;
use hyper::body::{Frame, SizeHint};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fmt,
    future::{poll_fn, Future},
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
};
use tokio::sync::{mpsc, watch, Mutex, Notify, OwnedRwLockReadGuard, RwLock as AsyncRwLock};
use tower_http::catch_panic::CatchPanicLayer;
use tower_service::Service;

/// A new miner with new keys, its certificate state, and the task that keeps
/// its IP certificate until its stop signal.
pub(crate) type Started = (
    Arc<Miner>,
    Arc<CertificateState>,
    BoxFuture<'static, Result<(), String>>,
);
pub(crate) type Start =
    dyn Fn(Seed, watch::Receiver<bool>) -> Result<Started, String> + Send + Sync;

/// Runs `future` until a greater `critical_at` retires its keys: every poll is
/// ordered with the retirement (section 6.1).
pub(crate) async fn until_retired<F: Future>(
    retired: &RwLock<bool>,
    future: F,
) -> Option<F::Output> {
    tokio::pin!(future);
    poll_fn(|cx| {
        let retired = retired.read().unwrap_or_else(|e| e.into_inner());
        if *retired {
            return Poll::Ready(None);
        }
        future.as_mut().poll(cx).map(Some)
    })
    .await
}

type HandoffResult<E> = (Result<Response, E>, Option<OwnedRwLockReadGuard<()>>);

/// This response head does not transfer the bytes still queued in the miner.
#[derive(Clone)]
pub(crate) struct Streaming;

/// The response future owned by the connection server.
pub(crate) struct Handoff<F> {
    inner: Pin<Box<F>>,
    /// Hyper consumes the response before dropping its completed service
    /// future, and drops that future before waiting on response writes.
    permit: Option<OwnedRwLockReadGuard<()>>,
}

impl<F, E> Handoff<F>
where
    F: Future<Output = Result<Response, E>>,
{
    pub(crate) fn new(inner: F) -> Handoff<impl Future<Output = HandoffResult<E>>> {
        Handoff {
            inner: Box::pin(async move {
                let mut response = match inner.await {
                    Ok(response) => response,
                    Err(error) => return (Err(error), None),
                };
                let Some(generation) = response.extensions_mut().remove::<Arc<Generation>>() else {
                    return (Ok(response), None);
                };
                // No handler poll guard is held while this waits. A queued
                // rotation may be cancelled, so contention alone is no refusal.
                let permit = generation.handoff_gate.clone().read_owned().await;
                let retired = *generation
                    .miner
                    .retired
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                if retired {
                    (Ok(ApiError::not_ready().into_response()), None)
                } else {
                    if response.extensions_mut().remove::<Streaming>().is_some() {
                        response = response.map(|inner| {
                            Body::new(HandoffBody {
                                inner,
                                gate: generation.handoff_gate.clone(),
                                retired: generation.miner.retired.clone(),
                                waiting: None,
                                permit: std::sync::Mutex::new(None),
                            })
                        });
                    }
                    (Ok(response), Some(permit))
                }
            }),
            permit: None,
        }
    }
}

impl<F, E> Future for Handoff<F>
where
    F: Future<Output = HandoffResult<E>>,
{
    type Output = Result<Response, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let (response, permit) = match this.inner.as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(response) => response,
        };
        this.permit = permit;
        Poll::Ready(response)
    }
}

/// The pinned Hyper HTTP/1 and HTTP/2 drivers take a data frame, then call
/// is_end_stream before any write or flow-control wait. Keep the generation
/// permit across the return from poll_frame to that ownership boundary.
struct HandoffBody {
    inner: Body,
    gate: Arc<AsyncRwLock<()>>,
    retired: Arc<RwLock<bool>>,
    waiting: Option<BoxFuture<'static, OwnedRwLockReadGuard<()>>>,
    permit: std::sync::Mutex<Option<OwnedRwLockReadGuard<()>>>,
}

impl HttpBody for HandoffBody {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        // Asking for another frame also acknowledges the previous one.
        this.permit
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let waiting = this
            .waiting
            .get_or_insert_with(|| Box::pin(this.gate.clone().read_owned()));
        let permit = match waiting.as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(permit) => permit,
        };
        this.waiting = None;
        let retired = *this.retired.read().unwrap_or_else(|e| e.into_inner());
        if retired {
            this.inner = Body::empty();
            return Poll::Ready(None);
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                *this.permit.get_mut().unwrap_or_else(|e| e.into_inner()) = Some(permit);
                Poll::Ready(Some(Ok(frame)))
            }
            // No permit is kept while waiting for the next provider bytes.
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.permit.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// One set of keys and the miner state that depends on them.
pub(crate) struct Generation {
    pub(crate) miner: Arc<Miner>,
    certificates: Arc<CertificateState>,
    sign_mark: u64,
    stop: watch::Sender<bool>,
    /// Orders each handler poll before retirement, without recursively
    /// taking the miner's signing and publication guard.
    poll_gate: RwLock<()>,
    /// Orders buffered response intake and each streaming frame with retirement.
    handoff_gate: Arc<AsyncRwLock<()>>,
    operator: Router,
    tools: BTreeMap<String, Router>,
    #[cfg(test)]
    response_ready_hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Generation {
    #[cfg(test)]
    pub(crate) fn set_response_ready_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .response_ready_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
    }

    fn end(&self) {
        self.stop.send_replace(true);
        self.miner.shutdown();
    }

    async fn retire(&self) {
        self.retire_if(|| true).await;
    }

    /// Retires these keys if `ready` holds once no handler is polled and no
    /// response is taken in.
    async fn retire_if(&self, ready: impl FnOnce() -> bool) -> bool {
        let _handoff = self.handoff_gate.write().await;
        let _poll = self.poll_gate.write().unwrap_or_else(|e| e.into_inner());
        let ready = ready();
        if ready {
            self.miner.retire();
            self.stop.send_replace(true);
        }
        ready
    }

    async fn dispatch(self: &Arc<Self>, mut router: Router, request: Request<Body>) -> Response {
        let mut stop = self.stop.subscribe();
        let retirement = async {
            loop {
                let retired = *self.miner.retired.read().unwrap_or_else(|e| e.into_inner());
                if retired {
                    return;
                }
                // The generation retains the sender. Ordinary shutdown only
                // wakes this wait; it does not abandon a completed outcome.
                let _ = stop.changed().await;
            }
        };
        let handler = router.call(request);
        tokio::pin!(handler);
        let response = poll_fn(|cx| {
            let _poll = self.poll_gate.read().unwrap_or_else(|e| e.into_inner());
            let retired = *self.miner.retired.read().unwrap_or_else(|e| e.into_inner());
            if retired {
                return Poll::Ready(ApiError::not_ready().into_response());
            }
            // Drop the poll gate on Pending; no old handler is polled again
            // after retirement, even when its body or provider becomes ready.
            handler.as_mut().poll(cx).map(|result| match result {
                Ok(response) => response,
                Err(never) => match never {},
            })
        });
        let mut response = tokio::select! {
            biased;
            _ = retirement => ApiError::not_ready().into_response(),
            response = response => response,
        };
        #[cfg(test)]
        {
            let hook = self
                .response_ready_hook
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }
        response.extensions_mut().insert(self.clone());
        response
    }
}

pub(crate) struct KeyMark {
    start: Box<Start>,
    /// The disk of the sealed state; `None` without sealing.
    disk: Option<Arc<Disk>>,
    current: watch::Sender<Option<Arc<Generation>>>,
    /// Bodies of section 10.13 and imports (section 6.2) are applied one at
    /// a time.
    serial: Mutex<()>,
    failed: mpsc::UnboundedSender<String>,
    /// Notified once the answer of a finished handoff is written (section 6.2).
    exit: Arc<Notify>,
}

impl fmt::Debug for KeyMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyMark")
    }
}

impl KeyMark {
    /// A restored state starts its generation at once. The receiver gets the
    /// error of a generation that cannot start or of its certificate task; the
    /// miner then stops.
    pub(crate) fn new(
        found: Found,
        start: impl Fn(Seed, watch::Receiver<bool>) -> Result<Started, String> + Send + Sync + 'static,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<String>) {
        let (failed, receiver) = mpsc::unbounded_channel();
        let (current, _) = watch::channel(None);
        let key_mark = Arc::new(Self {
            start: Box::new(start),
            disk: found.disk,
            current,
            serial: Mutex::new(()),
            failed,
            exit: Arc::default(),
        });
        if let Some(state) = found.state {
            let generation = key_mark.generation(state.sign_mark, Some(state));
            if let Ok((generation, certificate_task)) = generation {
                tokio::spawn(certificate_task);
                key_mark.current.send_replace(Some(generation));
            }
        }
        (key_mark, receiver)
    }

    pub(crate) fn current(&self) -> Option<Arc<Generation>> {
        self.current.borrow().clone()
    }

    /// Waits until the current keys have their IP certificate (section 6,
    /// start step 4). Keys replaced before theirs is issued are not waited for.
    pub(crate) async fn wait_ready(&self) -> Result<(), String> {
        let mut current = self.current.subscribe();
        loop {
            let generation = current
                .wait_for(Option::is_some)
                .await
                .map_err(|_| "key mark stopped".to_owned())?
                .clone()
                .ok_or("key mark stopped")?;
            tokio::select! {
                ready = generation.certificates.wait_ready() => return ready,
                changed = current.changed() => changed.map_err(|_| "key mark stopped".to_owned())?,
            }
        }
    }

    pub(crate) fn shutdown(&self) {
        if let Some(generation) = self.current() {
            generation.end();
        }
    }

    /// Returns once a handoff has handed the keys over and answered.
    pub(crate) async fn exited(&self) {
        self.exit.notified().await;
    }

    async fn admitted(&self, tool: &str, request: Request<Body>) -> Result<Response, ApiError> {
        let input = match self.current() {
            Some(generation) => generation.miner.checked_admitted(tool, request).await?,
            None => admitted_input(tool, request).await?,
        };
        let input = match input {
            Admitted::Releases(input) => input,
            Admitted::ClearReleaseView => {
                if let Some(generation) = self.current() {
                    generation.miner.clear_release_view();
                }
                return Ok(Json(json!({})).into_response());
            }
            Admitted::SaleCapacity(observation) => {
                let generation = self.current().ok_or_else(ApiError::not_ready)?;
                generation.miner.set_sale_capacity(observation);
                return Ok(Json(json!({})).into_response());
            }
            Admitted::ProbeClaim {
                provider,
                model,
                id,
                total,
                slots,
            } => {
                let generation = self.current().ok_or_else(ApiError::not_ready)?;
                let outcome = crate::inference::probe_claim(
                    &generation.miner,
                    &provider,
                    &model,
                    id,
                    total,
                    slots,
                );
                return Ok(Json(json!({ "probe_claim": outcome })).into_response());
            }
            Admitted::LocalOpening(opening) => {
                let generation = self.current().ok_or_else(ApiError::not_ready)?;
                generation.miner.set_local_opening(opening);
                return Ok(Json(json!({})).into_response());
            }
        };
        let _serial = self.serial.lock().await;
        let generation = match self.current() {
            Some(generation) if input.critical_at <= generation.sign_mark => generation,
            old => {
                if let Some(old) = old {
                    old.retire().await;
                    if let Some(disk) = &self.disk {
                        disk.erase().await;
                    }
                }
                self.begin(input.critical_at, None).await?
            }
        };
        generation.miner.set_admitted(input);
        Ok(Json(json!({})).into_response())
    }

    /// Makes the keys of `restored`, or new keys with `sign_mark`, current. New
    /// keys are sealed before any use, the certificate task included; where
    /// that fails, they stay in memory only.
    async fn begin(
        &self,
        sign_mark: u64,
        restored: Option<Box<seal::State>>,
    ) -> Result<Arc<Generation>, ApiError> {
        let fresh = restored.is_none();
        let (generation, certificate_task) = self.generation(sign_mark, restored)?;
        if fresh && generation.miner.seal().await.is_err() {
            if let Some(disk) = &self.disk {
                disk.stop();
            }
        }
        tokio::spawn(certificate_task);
        self.current.send_replace(Some(generation.clone()));
        Ok(generation)
    }

    /// `POST /v1/import/finish` (section 6.2, step 4): B takes the keys only
    /// while it has no operator key, and seals them before it answers; a
    /// write that fails is a machine error (section 6.1, when): B keeps the
    /// keys in memory only and refuses.
    async fn import(&self, request: Request<Body>) -> Result<Response, ApiError> {
        let body = handoff::finish_body(request).await?;
        let _serial = self.serial.lock().await;
        let old = self.current().ok_or_else(ApiError::not_ready)?;
        let state = handoff::check_finish(&old.miner, &body)?;
        let disk = self.disk.as_ref().ok_or_else(ApiError::unsupported)?;
        let encoded = state.encode();
        // Section 6.1 applies to B's reconstructed state, including its own
        // tool entries. Check it before retiring the current generation.
        if encoded.len() > disk.room {
            return Err(ApiError::too_large());
        }
        let identity = &old.miner.identity;
        let unbound = || {
            identity
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .operator
                .is_none()
        };
        if !old.retire_if(unbound).await {
            return Err(ApiError::new(StatusCode::CONFLICT, "operator_set"));
        }
        let admitted = old
            .miner
            .admitted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let written = disk.write(encoded).await;
        let generation = self.begin(state.sign_mark, Some(state)).await?;
        if let Some(admitted) = admitted {
            generation.miner.set_admitted(admitted);
        }
        if !written {
            return Err(ApiError::internal());
        }
        Ok(Json(json!({})).into_response())
    }

    /// A generation and its certificate task, which starts once its keys are
    /// sealed.
    fn generation(
        &self,
        sign_mark: u64,
        restored: Option<Box<seal::State>>,
    ) -> Result<(Arc<Generation>, BoxFuture<'static, ()>), ApiError> {
        let (stop, receiver) = watch::channel(false);
        let seed = Seed {
            sign_mark,
            disk: self.disk.clone().filter(|disk| disk.sealing()),
            restored,
            policy: None,
            exit: self.exit.clone(),
            #[cfg(test)]
            budgets: None,
        };
        let failed = self.failed.clone();
        let (miner, certificates, maintain) = (self.start)(seed, receiver).map_err(|error| {
            let _ = failed.send(error);
            ApiError::internal()
        })?;
        let certificate_task = Box::pin(async move {
            if let Err(error) = maintain.await {
                let _ = failed.send(error);
            }
        });
        let tools = miner
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .tool_keys
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let tools = tools
            .into_iter()
            .map(|tool| (tool.clone(), miner.clone().tool_router(&tool)))
            .collect();
        let generation = Arc::new(Generation {
            operator: miner.clone().operator_router(),
            tools,
            miner,
            certificates,
            sign_mark,
            stop,
            poll_gate: RwLock::new(()),
            handoff_gate: Arc::new(AsyncRwLock::new(())),
            #[cfg(test)]
            response_ready_hook: std::sync::Mutex::new(None),
        });
        Ok((generation, certificate_task))
    }

    /// `PUT /v1/tool/admitted` is handled here, so a panic in it is caught
    /// here as in the miner's routers (section 16).
    pub(crate) fn tool_router(self: Arc<Self>, tool: &str) -> Router {
        Router::new()
            .fallback(tool_request)
            .with_state((self, tool.to_owned()))
            .layer(CatchPanicLayer::custom(|_| {
                ApiError::internal().into_response()
            }))
    }

    /// `POST /v1/import/finish` is handled here, so a panic in it is caught
    /// here as in the miner's routers (section 16).
    pub(crate) fn operator_router(self: Arc<Self>) -> Router {
        Router::new()
            .fallback(operator_request)
            .with_state(self)
            .layer(CatchPanicLayer::custom(|_| {
                ApiError::internal().into_response()
            }))
    }
}

async fn tool_request(
    State((key_mark, tool)): State<(Arc<KeyMark>, String)>,
    request: Request<Body>,
) -> Response {
    if request.method() == Method::PUT && request.uri().path() == "/v1/tool/admitted" {
        return key_mark
            .admitted(&tool, request)
            .await
            .unwrap_or_else(IntoResponse::into_response);
    }
    match key_mark.current().and_then(|generation| {
        let router = generation.tools.get(&tool)?.clone();
        Some((generation, router))
    }) {
        Some((generation, router)) => generation.dispatch(router, request).await,
        None => ApiError::not_ready().into_response(),
    }
}

async fn operator_request(
    State(key_mark): State<Arc<KeyMark>>,
    request: Request<Body>,
) -> Response {
    if request.method() == Method::POST && request.uri().path() == "/v1/import/finish" {
        return key_mark
            .import(request)
            .await
            .unwrap_or_else(IntoResponse::into_response);
    }
    match key_mark.current() {
        Some(generation) => {
            generation
                .dispatch(generation.operator.clone(), request)
                .await
        }
        None => ApiError::not_ready().into_response(),
    }
}

/// The TLS server presents the IP certificate of the current keys; once they
/// retire, it presents none, as without a valid certificate (section 8.1).
impl ResolvesServerCert for KeyMark {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let generation = self.current()?;
        let retired = &generation.miner.retired;
        if *retired.read().unwrap_or_else(|e| e.into_inner()) {
            return None;
        }
        generation.certificates.resolve(hello)
    }
}
