//! The open provider connections of one CVM (technical section 10.6, "Actual CVM capacity").

use reqwest::{Client, ClientBuilder};
use std::{
    future::{poll_fn, Future},
    sync::{Arc, Mutex, MutexGuard, RwLock},
};
use tokio::sync::Notify;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

tokio::task_local! {
    /// Set while a request waits for its connection.
    pub(crate) static REQUEST: ();
}

/// Counts the open connections of all profiles, the idle ones included, and
/// keeps them within one limit. Each client holds at most one connection.
pub struct Connections {
    limit: usize,
    open: Mutex<Open>,
    released: Notify,
}

#[derive(Default)]
struct Open {
    count: usize,
    /// The connection released last is last.
    idle: Vec<Connection>,
}

struct Connection {
    /// The write authority of its profile generation.
    profile: Arc<RwLock<bool>>,
    origin: String,
    client: Client,
}

/// One counted connection of a running request; without `finish` it closes.
pub(crate) struct Slot {
    connections: Arc<Connections>,
    connection: Option<Connection>,
}

impl Connections {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            open: Mutex::default(),
            released: Notify::new(),
        })
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The idle connection of `profile` to `origin`, or a new one. At the limit
    /// a new one closes the longest idle one of the others first, and waits
    /// only when every connection serves a request.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        profile: &Arc<RwLock<bool>>,
        origin: String,
        make: impl Fn() -> reqwest::Result<Client>,
    ) -> reqwest::Result<Slot> {
        let mut released = std::pin::pin!(self.released.notified());
        loop {
            released.as_mut().enable();
            if let Some(idle) = self.take(profile, &origin) {
                let mut slot = Slot {
                    connections: self.clone(),
                    connection: idle,
                };
                if slot.connection.is_none() {
                    slot.connection = Some(Connection {
                        profile: profile.clone(),
                        origin,
                        client: make()?,
                    });
                }
                return Ok(slot);
            }
            released.as_mut().await;
            released.set(self.released.notified());
        }
    }

    /// The idle connection to reuse, `Some(None)` for a counted new one, or
    /// `None` when every connection serves a request.
    fn take(&self, profile: &Arc<RwLock<bool>>, origin: &str) -> Option<Option<Connection>> {
        let mut open = self.open();
        let same = |idle: &Connection| Arc::ptr_eq(&idle.profile, profile) && idle.origin == origin;
        if let Some(at) = open.idle.iter().rposition(same) {
            return Some(Some(open.idle.remove(at)));
        }
        if open.count < self.limit {
            open.count += 1;
        } else if open.idle.is_empty() {
            return None;
        } else {
            open.idle.remove(0);
        }
        Some(None)
    }

    /// Closes the idle connections of a removed profile.
    pub(crate) fn forget(&self, profile: &Arc<RwLock<bool>>) {
        let mut open = self.open();
        let before = open.idle.len();
        open.idle
            .retain(|idle| !Arc::ptr_eq(&idle.profile, profile));
        open.count -= before - open.idle.len();
        drop(open);
        self.released.notify_waiters();
    }
}

impl Slot {
    /// Runs `send` with this connection's client.
    pub(crate) async fn send<F: Future>(&self, send: impl FnOnce(&Client) -> F) -> F::Output {
        let connection = self.connection.as_ref().expect("a slot has its connection");
        REQUEST.scope((), send(&connection.client)).await
    }

    /// The response has been read to its end: the connection stays open.
    pub(crate) fn finish(mut self) {
        let connection = self.connection.take().expect("a slot has its connection");
        let mut open = self.connections.open();
        if *connection.profile.read().unwrap_or_else(|e| e.into_inner()) {
            open.idle.push(connection);
            // `drop` takes back this count.
            open.count += 1;
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // Close it before another connection takes its place.
        self.connection = None;
        self.connections.open().count -= 1;
        self.connections.released.notify_one();
    }
}

/// A client of `builder` with at most one connection. The pool may start a new
/// connection beside one that is just coming back to it; when the request took
/// the latter, the new one is dropped instead of finished in the background.
pub(crate) fn single(builder: ClientBuilder) -> reqwest::Result<Client> {
    builder
        .pool_max_idle_per_host(1)
        .connector_layer(tower::util::MapFutureLayer::new(wanted))
        .build()
}

pub(crate) fn wanted<F, T>(connect: F) -> impl Future<Output = Result<T, BoxError>> + Send
where
    F: Future<Output = Result<T, BoxError>> + Send + Unpin,
{
    let mut connect = connect;
    poll_fn(move |cx| match REQUEST.try_with(|()| ()) {
        Ok(()) => std::pin::Pin::new(&mut connect).poll(cx),
        Err(_) => std::task::Poll::Ready(Err("the request has another connection".into())),
    })
}
