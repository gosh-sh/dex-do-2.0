use socket2::{SockRef, Socket, TcpKeepalive};
use std::{
    io,
    net::Shutdown,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{sleep_until, timeout_at, Instant},
};

fn look(
    last: &mut Option<&'static str>,
    ack: bool,
    fresh: bool,
    other: bool,
    peer: &'static str,
) -> Option<&'static str> {
    if ack {
        *last = None;
        return None;
    }
    let cause = if fresh {
        "connection_lost"
    } else if other {
        peer
    } else {
        "own_network_down"
    };
    let previous = last.replace(cause);
    if previous != Some(cause) {
        eprintln!("silent connection: {cause}");
    }
    (previous == Some(cause) && cause != "own_network_down").then_some(cause)
}

// Linux UAPI struct tcp_info: tcpi_segs_in follows tcpi_segs_out.
// It includes pure ACKs, unlike the byte counters and the application stream.
#[cfg(target_os = "linux")]
fn incoming(socket: &Socket) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let mut info = [0u32; 36];
    let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
    // SAFETY: the initialized, aligned buffer has exactly len writable bytes.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (result == 0 && len as usize == std::mem::size_of_val(&info)).then_some(info[35])
}

#[cfg(not(target_os = "linux"))]
fn incoming(_: &Socket) -> Option<u32> {
    None
}

fn arm(socket: &Socket, pause: Duration) -> io::Result<()> {
    // Start a fresh kernel probe cycle. No application retry count or data deadline.
    socket.set_keepalive(false)?;
    socket.set_tcp_keepalive(&TcpKeepalive::new().with_time(pause).with_interval(pause))?;
    // The looks alone decide: the kernel's own counts of unanswered probes and of repeated data
    // break nothing. This is the largest value that it takes.
    #[cfg(target_os = "linux")]
    socket.set_tcp_user_timeout(Some(Duration::from_millis(i32::MAX as u64)))?;
    Ok(())
}

async fn answers(authority: &str, public: bool, peer: std::net::SocketAddr) -> bool {
    let Ok(addresses) = tokio::net::lookup_host(authority).await else {
        return false;
    };
    for address in addresses {
        if address.ip() != peer.ip()
            && (!public || crate::select_public_ip([address.ip()]).is_some())
            && TcpStream::connect(address).await.is_ok()
        {
            return true;
        }
    }
    false
}

/// Owned by the exchange, including the TLS handshake. Dropping it releases the duplicate fd.
pub struct Watch {
    task: tokio::task::JoinHandle<()>,
    reason: Arc<OnceLock<&'static str>>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Watch {
    /// The control is an existing authority (host:port), never a request destination supplied by a client.
    pub fn start(
        stream: &TcpStream,
        peer: &'static str,
        control: impl Fn() -> Option<String> + Send + 'static,
    ) -> io::Result<Self> {
        Self::observe(stream, peer, control, incoming)
    }

    /// The relay can learn a different working destination after this dial.
    pub fn relay(
        stream: &TcpStream,
        control: impl Fn() -> Option<std::net::SocketAddr> + Send + 'static,
    ) -> io::Result<Self> {
        Self::observe(
            stream,
            "destination_unreachable",
            move || control().map(|addr| addr.to_string()),
            incoming,
        )
    }

    fn observe(
        stream: &TcpStream,
        peer: &'static str,
        control: impl Fn() -> Option<String> + Send + 'static,
        sample: fn(&Socket) -> Option<u32>,
    ) -> io::Result<Self> {
        let address = stream.peer_addr()?;
        let socket = SockRef::from(stream).try_clone()?;
        let reason = Arc::new(OnceLock::new());
        let result = reason.clone();
        arm(&socket, Duration::from_secs(1))?;
        let task = tokio::spawn(async move {
            let mut last = None;
            let mut pause = Duration::from_secs(1);
            let mut before = sample(&socket);

            loop {
                let next = Instant::now() + pause;
                // Sample pending handshakes at the next look. A refusal lets
                // the control start immediately. If the previous SYN was still
                // pending, check both routes during this pause.
                let mut fresh = false;
                let mut other = None;
                let control = last.and_then(|_| control());
                if last.is_some() {
                    let control_probe = async {
                        let host = control.as_ref()?;
                        Some(answers(host, peer == "provider_unreachable", address).await)
                    };
                    let connect = timeout_at(next, TcpStream::connect(address));
                    let check = timeout_at(next, control_probe);
                    if matches!(last, Some("unknown" | "connection_lost")) {
                        match connect.await {
                            Ok(Ok(_)) => fresh = true,
                            Ok(Err(_)) => other = check.await.unwrap_or(Some(false)),
                            Err(_) => (),
                        }
                    } else {
                        let (opened, reachable) = tokio::join!(connect, check);
                        fresh = matches!(opened, Ok(Ok(_)));
                        other = reachable.unwrap_or(Some(false));
                    }
                }
                sleep_until(next).await;
                pause += Duration::from_secs(1);
                // TCP_KEEPIDLE and TCP_KEEPINTVL have a kernel representation
                // ceiling. A refused clock change must never end observation.
                if let Err(error) = arm(&socket, pause) {
                    if error.kind() != io::ErrorKind::InvalidInput {
                        eprintln!("TCP probe clock: {error}");
                    }
                }
                let Some(now) = sample(&socket) else { return };
                let ack = before.replace(now) != Some(now);

                if !ack && !fresh && other.is_none() {
                    if control.is_none() && last != Some("unknown") {
                        eprintln!("silent connection: unknown");
                    }
                    last = Some(if last.is_some() && control.is_some() {
                        "pending"
                    } else {
                        "unknown"
                    });
                    continue;
                }
                if let Some(cause) = look(&mut last, ack, fresh, other == Some(true), peer) {
                    let _ = result.set(cause);
                    eprintln!("connection closed: {cause}");
                    let _ = socket.shutdown(Shutdown::Both);
                    return;
                }
            }
        });
        Ok(Self { task, reason })
    }

    /// Preserve a socket diagnosis across TLS and HTTP error wrapping.
    pub fn error(&self, error: impl std::fmt::Display) -> String {
        self.reason()
            .map(str::to_owned)
            .unwrap_or_else(|| error.to_string())
    }

    /// The observed break, if it preceded the transport error.
    pub fn reason(&self) -> Option<&'static str> {
        self.reason.get().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_missing_ack_and_long_thinking() {
        let mut last = None;
        for _ in 0..100 {
            assert_eq!(
                look(&mut last, true, false, false, "provider_unreachable"),
                None
            );
        }
        assert_eq!(
            look(&mut last, false, true, false, "provider_unreachable"),
            None
        );
        assert_eq!(
            look(&mut last, true, false, false, "provider_unreachable"),
            None
        );
        assert_eq!(last, None);
    }

    #[test]
    fn only_a_repeated_diagnosis_breaks_the_request() {
        for peer in [
            "provider_unreachable",
            "sandbox_unreachable",
            "hoster_unreachable",
        ] {
            let mut last = None;
            assert_eq!(look(&mut last, false, true, false, peer), None);
            assert_eq!(look(&mut last, false, false, true, peer), None);
            assert_eq!(look(&mut last, false, false, true, peer), Some(peer));
            assert_eq!(look(&mut last, false, true, false, peer), None);
            assert_eq!(
                look(&mut last, false, true, false, peer),
                Some("connection_lost")
            );
        }
    }

    #[test]
    fn outage_and_recovery() {
        let mut last = None;
        for _ in 0..5 {
            assert_eq!(
                look(&mut last, false, false, false, "provider_unreachable"),
                None
            );
            assert_eq!(last, Some("own_network_down"));
        }
        assert_eq!(
            look(&mut last, true, false, false, "provider_unreachable"),
            None
        );
        assert_eq!(last, None);
        assert_eq!(
            look(&mut last, false, false, true, "provider_unreachable"),
            None
        );
        assert_eq!(
            look(&mut last, false, false, true, "provider_unreachable"),
            Some("provider_unreachable")
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn kernel_ack_on_an_idle_stream_keeps_the_answer_open() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let socket = SockRef::from(&client);
        let before = incoming(&socket).unwrap();
        let watch = Watch::start(&client, "provider_unreachable", || None).unwrap();
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert_ne!(before, incoming(&socket).unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), Duration::from_secs(4));
        let own_limit = Some(Duration::from_millis(i32::MAX as u64));
        assert_eq!(socket.tcp_user_timeout().unwrap(), own_limit);
        assert!(watch.reason().is_none());
        server.write_all(b"answer").await.unwrap();
        let mut answer = [0; 6];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"answer");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn losing_only_the_established_path_wakes_the_reader() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_peer, _) = listener.accept().await.unwrap();
        // Only the old connection's receive counter is frozen. The probes,
        // new handshakes, shutdown and blocked application read use real TCP.
        let watch = Watch::observe(&client, "provider_unreachable", || None, |_| Some(0)).unwrap();
        let mut byte = [0];
        let read = client.read(&mut byte).await;
        assert!(matches!(read, Ok(0) | Err(_)));
        assert_eq!(watch.reason(), Some("connection_lost"));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_waits_for_an_independent_answer_during_an_outage() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        drop(listener);
        let control = tokio::net::TcpSocket::new_v4().unwrap();
        control.bind(([127, 0, 0, 2], 0).into()).unwrap();
        let address = control.local_addr().unwrap();
        let watch = Watch::observe(
            &client,
            "destination_unreachable",
            move || Some(address.to_string()),
            |_| Some(0),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_secs(15)).await;
        assert_eq!(watch.reason(), None);
        server.write_all(b"a").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'a');

        // With the same frozen sample, only the control route recovers.
        let _reachable = control.listen(1).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(30), client.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(watch.reason(), Some("destination_unreachable"));
    }
}
