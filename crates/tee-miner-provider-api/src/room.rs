//! Memory for bytes whose sender does not say how many come: no number bounds them, but each
//! growth needs memory that is really free.

use bytes::Bytes;
use futures_core::Stream;
use futures_util::StreamExt;
use std::sync::atomic::{AtomicUsize, Ordering};

/// What all rooms of this process hold together.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// The memory of one read.
pub struct Room {
    free: fn() -> usize,
    held: usize,
}

impl Default for Room {
    fn default() -> Self {
        Self::of(free)
    }
}

impl Room {
    /// A room in the memory whose free bytes `free` names.
    pub fn of(free: fn() -> usize) -> Self {
        Self { free, held: 0 }
    }

    /// Whether `length` bytes have their memory. The room doubles, as a growing buffer does,
    /// while the free memory covers it beside the other rooms.
    pub fn holds(&mut self, length: usize) -> bool {
        if length <= self.held {
            return true;
        }
        let Some(next) = length.checked_next_power_of_two() else {
            return false;
        };
        let more = next - self.held;
        let available = (self.free)();
        if HELD
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                held.checked_add(more).filter(|sum| *sum <= available)
            })
            .is_err()
        {
            return false;
        }
        self.held = next;
        true
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        HELD.fetch_sub(self.held, Ordering::Relaxed);
    }
}

/// The guest and the memory group can each run out before the other.
fn free() -> usize {
    let guest = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|meminfo| {
            let line = meminfo
                .lines()
                .find_map(|line| line.strip_prefix("MemAvailable:"))?;
            let kib: usize = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
            kib.checked_mul(1024)
        });
    let bytes = |path| {
        std::fs::read_to_string(path)
            .ok()?
            .trim()
            .parse::<usize>()
            .ok()
    };
    let group = bytes("/sys/fs/cgroup/memory.max")
        .zip(bytes("/sys/fs/cgroup/memory.current"))
        .map(|(limit, used)| limit.saturating_sub(used));
    guest.into_iter().chain(group).min().unwrap_or(0)
}

/// The whole of `body`; `None` when it breaks or the free memory does not cover it.
pub async fn collect<E>(
    body: impl Stream<Item = Result<Bytes, E>>,
    mut room: Room,
) -> Option<Bytes> {
    let mut body = std::pin::pin!(body);
    let mut whole = Vec::new();
    while let Some(chunk) = body.next().await {
        let chunk = chunk.ok()?;
        if !room.holds(whole.len().checked_add(chunk.len())?) {
            return None;
        }
        whole.try_reserve(chunk.len()).ok()?;
        whole.extend_from_slice(&chunk);
    }
    Some(whole.into())
}

/// `body` up to the chunk with which its reader could hold more than the free memory covers.
pub fn covered(body: impl Stream<Item = Bytes>, room: Room) -> impl Stream<Item = Bytes> {
    body.scan((room, 0), |(room, length), chunk| {
        *length += chunk.len();
        std::future::ready(room.holds(*length).then_some(chunk))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;
    use std::convert::Infallible;

    const MIB: usize = 1 << 20;

    fn endless() -> impl Stream<Item = Bytes> {
        stream::repeat(Bytes::from(vec![b'x'; 64 << 10]))
    }

    #[tokio::test]
    async fn a_body_without_an_end_ends_with_the_free_memory_and_gives_it_back() {
        let whole = collect(endless().map(Ok::<_, Infallible>), Room::of(|| 8 * MIB)).await;
        assert!(whole.is_none());
        let given = covered(endless(), Room::of(|| 8 * MIB)).count().await;
        assert!((1..=128).contains(&given));
        // The next read has the same memory again.
        let body = endless().take(64).map(Ok::<_, Infallible>);
        let whole = collect(body, Room::of(|| 8 * MIB)).await.unwrap();
        assert_eq!(whole.len(), 4 * MIB);
        // Rooms that grow together share it.
        let mut first = Room::of(|| usize::MAX / 2);
        let mut second = Room::of(|| usize::MAX / 2);
        assert!(first.holds(usize::MAX / 4));
        assert!(!second.holds(usize::MAX / 4));
        drop(first);
        assert!(second.holds(usize::MAX / 4));
    }

    #[tokio::test]
    async fn a_broken_body_is_not_a_short_one() {
        let body = stream::iter([Ok(Bytes::from_static(b"[]")), Err(())]);
        assert!(collect(body, Room::default()).await.is_none());
    }
}
