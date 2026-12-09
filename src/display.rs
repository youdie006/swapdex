//! What a display that redraws every second may reuse between frames.
//!
//! The account picker rebuilds its rows each second so it follows pause,
//! resume and selection changes made elsewhere. Rebuilding also re-read every
//! account's login files and every running session, which nothing on screen
//! needs more than every few seconds: an idle picker spent most of a tenth of a
//! core and read 7 MB a second doing it. Inside [`reading`], a [`reuse`] call
//! returns what the same key read less than five seconds earlier. Outside it,
//! every read is fresh, so nothing that decides a switch or a renewal reuses
//! anything.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};

const REUSE_FOR: Duration = Duration::from_secs(5);

struct Kept {
    key: String,
    taken: Instant,
    value: Box<dyn Any>,
}

thread_local! {
    static NOW: Cell<Option<Instant>> = const { Cell::new(None) };
    static KEPT: RefCell<Vec<Kept>> = const { RefCell::new(Vec::new()) };
}

/// Run `read` as a display at `now`: its [`reuse`] calls may return readings
/// kept from less than five seconds earlier.
pub(crate) fn reading<T>(now: Instant, read: impl FnOnce() -> T) -> T {
    struct Restore(Option<Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            NOW.with(|cell| cell.set(self.0));
        }
    }
    let _restore = Restore(NOW.with(|cell| cell.replace(Some(now))));
    read()
}

/// Whether the caller runs inside [`reading`].
pub(crate) fn active() -> bool {
    NOW.with(Cell::get).is_some()
}

/// Drop every kept reading, so the next display frame reads afresh. For a
/// reload after the user acted: the row they changed must not show its old
/// state for the rest of the window.
pub(crate) fn forget() {
    KEPT.with(|kept| kept.borrow_mut().clear());
}

/// `read()`, or inside [`reading`] the value the same `key` read less than five
/// seconds earlier. The key names everything the reading depends on.
pub(crate) fn reuse<T: Clone + 'static>(key: String, read: impl FnOnce() -> T) -> T {
    let Some(now) = NOW.with(Cell::get) else {
        return read();
    };
    let kept = KEPT.with(|kept| {
        kept.borrow()
            .iter()
            .find(|k| k.key == key && now.saturating_duration_since(k.taken) < REUSE_FOR)
            .and_then(|k| k.value.downcast_ref::<T>().cloned())
    });
    if let Some(value) = kept {
        return value;
    }
    let value = read();
    KEPT.with(|kept| {
        let mut kept = kept.borrow_mut();
        kept.retain(|k| k.key != key);
        kept.push(Kept {
            key,
            taken: now,
            value: Box::new(value.clone()),
        });
    });
    value
}

#[cfg(test)]
mod tests {
    use super::{forget, reading, reuse};
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    #[test]
    fn a_display_reuses_a_reading_for_five_seconds_and_nothing_else_does() {
        let reads = Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            reads.get()
        };
        let start = Instant::now();
        assert_eq!(reading(start, || reuse("k".into(), read)), 1);
        assert_eq!(
            reuse("k".into(), read),
            2,
            "outside a display, reads are fresh"
        );
        assert_eq!(
            reading(start + Duration::from_millis(4_900), || reuse(
                "k".into(),
                read
            )),
            1,
            "within five seconds the display keeps its reading"
        );
        assert_eq!(
            reading(start + Duration::from_secs(5), || reuse("k".into(), read)),
            3,
            "a five-second-old reading is read again"
        );
    }

    #[test]
    fn forgetting_makes_the_next_frame_read_afresh() {
        let reads = Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            reads.get()
        };
        let start = Instant::now();
        assert_eq!(reading(start, || reuse("k".into(), read)), 1);
        forget();
        assert_eq!(
            reading(start + Duration::from_secs(1), || reuse("k".into(), read)),
            2
        );
    }

    #[test]
    fn each_key_keeps_its_own_reading() {
        let start = Instant::now();
        reading(start, || {
            assert_eq!(reuse("a".into(), || 1), 1);
            assert_eq!(reuse("b".into(), || 2), 2);
            assert_eq!(reuse("a".into(), || 3), 1);
        });
    }
}
