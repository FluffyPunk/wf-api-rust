//! The game's log lines as it writes them, for `GET /log`.
//!
//! Warframe sends every EE.log line through `OutputDebugStringA` too, while
//! EE.log itself reaches the disk in batches ~10 s late. Without a debugger
//! attached, Windows (and Wine, inside one prefix) hands debug strings to
//! whoever listens on the session's `DBWIN_BUFFER` (what Sysinternals
//! DebugView reads): a 4 KB shared buffer, the sender's process id then the
//! text, passed with two events.
//!
//! While a listener exists, every `OutputDebugString` call in the session
//! waits (up to 10 s) for it to free the buffer, so the capture thread does
//! nothing but copy the text into a ring and free the buffer again; anything
//! slow (such as finding which pid is the game) happens when `/log` is read.
//! When another listener already owns the buffer (DebugView open), the
//! capture stays off rather than fight over it.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Most strings kept for readers that fall behind; older ones are dropped.
const CAPACITY: usize = 10_000;

/// The captured strings, numbered from 0 in arrival order.
#[derive(Default)]
pub struct DebugLog {
    ring: Mutex<Ring>,
}

#[derive(Default)]
struct Ring {
    /// (sender's process id, text); the last one is number `next - 1`.
    entries: VecDeque<(u32, String)>,
    next: u64,
}

/// The strings after a reader's cursor.
pub struct Page {
    /// The cursor to pass next time.
    pub next: u64,
    /// Strings between the cursor and `entries` were dropped, or the cursor is
    /// from an earlier run of the server.
    pub missed: bool,
    pub entries: Vec<(u32, String)>,
}

impl DebugLog {
    // Only the Windows capture thread pushes outside tests.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn push(&self, pid: u32, text: String) {
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        if ring.entries.len() == CAPACITY {
            ring.entries.pop_front();
        }
        ring.entries.push_back((pid, text));
        ring.next += 1;
    }

    /// The strings numbered `after` and up. A cursor past the end (the server
    /// restarted) reads from the oldest kept string.
    pub fn since(&self, after: u64) -> Page {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let oldest = ring.next - ring.entries.len() as u64;
        let (start, missed) = if after > ring.next { (oldest, true) } else { (after.max(oldest), after < oldest) };
        let skip = (start - oldest) as usize;
        Page { next: ring.next, missed, entries: ring.entries.iter().skip(skip).cloned().collect() }
    }
}

/// Starts capturing, or says why it can't.
#[cfg(windows)]
pub fn start() -> Result<Arc<DebugLog>, String> {
    let channel = imp::Channel::open()?;
    let log = Arc::new(DebugLog::default());
    let sink = log.clone();
    std::thread::Builder::new()
        .name("game-debug-output".into())
        .spawn(move || channel.run(|pid, text| sink.push(pid, text)))
        .map_err(|e| format!("starting the capture thread: {e}"))?;
    Ok(log)
}

#[cfg(not(windows))]
pub fn start() -> Result<Arc<DebugLog>, String> {
    Err("log capture needs the Windows build, run in the game's Wine prefix (on Linux, use PROTON_LOG=1)".into())
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Memory::{CreateFileMappingW, FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile};
    use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForSingleObject};

    /// The shared buffer: a `u32` process id, then up to 4092 bytes of text.
    const BUFFER_SIZE: usize = 4096;

    fn wide(name: &str) -> Vec<u16> {
        name.encode_utf16().chain([0]).collect()
    }

    /// The buffer, its view and the two events, closed on drop.
    pub struct Channel {
        buffer_ready: HANDLE,
        data_ready: HANDLE,
        mapping: HANDLE,
        view: MEMORY_MAPPED_VIEW_ADDRESS,
    }

    // The handles and view are only used by the capture thread they move to.
    unsafe impl Send for Channel {}

    impl Channel {
        pub fn open() -> Result<Self, String> {
            unsafe {
                // Auto-reset events: each signal wakes one waiter once.
                let buffer_ready = CreateEventW(std::ptr::null(), 0, 0, wide("DBWIN_BUFFER_READY").as_ptr());
                if buffer_ready.is_null() {
                    return Err(format!("creating DBWIN_BUFFER_READY (error {})", GetLastError()));
                }
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    CloseHandle(buffer_ready);
                    return Err("another program (DebugView?) is already listening to debug output".into());
                }
                let mut channel =
                    Self { buffer_ready, data_ready: std::ptr::null_mut(), mapping: std::ptr::null_mut(), view: Default::default() };
                channel.data_ready = CreateEventW(std::ptr::null(), 0, 0, wide("DBWIN_DATA_READY").as_ptr());
                if channel.data_ready.is_null() {
                    return Err(format!("creating DBWIN_DATA_READY (error {})", GetLastError()));
                }
                channel.mapping = CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    BUFFER_SIZE as u32,
                    wide("DBWIN_BUFFER").as_ptr(),
                );
                if channel.mapping.is_null() {
                    return Err(format!("creating DBWIN_BUFFER (error {})", GetLastError()));
                }
                channel.view = MapViewOfFile(channel.mapping, FILE_MAP_READ, 0, 0, BUFFER_SIZE);
                if channel.view.Value.is_null() {
                    return Err(format!("mapping DBWIN_BUFFER (error {})", GetLastError()));
                }
                Ok(channel)
            }
        }

        /// Frees the buffer, waits for a string, hands it to `sink`, forever
        /// (the server never stops listening).
        pub fn run(self, mut sink: impl FnMut(u32, String)) {
            loop {
                unsafe {
                    SetEvent(self.buffer_ready);
                    if WaitForSingleObject(self.data_ready, INFINITE) != WAIT_OBJECT_0 {
                        return;
                    }
                    let base = self.view.Value.cast::<u8>().cast_const();
                    let pid = std::ptr::read_unaligned(base.cast::<u32>());
                    let text = std::slice::from_raw_parts(base.add(4), BUFFER_SIZE - 4);
                    let len = text.iter().position(|&b| b == 0).unwrap_or(text.len());
                    sink(pid, String::from_utf8_lossy(&text[..len]).into_owned());
                }
            }
        }
    }

    impl Drop for Channel {
        fn drop(&mut self) {
            unsafe {
                if !self.view.Value.is_null() {
                    UnmapViewOfFile(self.view);
                }
                for handle in [self.mapping, self.data_ready, self.buffer_ready] {
                    if !handle.is_null() {
                        CloseHandle(handle);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(page: &Page) -> Vec<&str> {
        page.entries.iter().map(|(_, t)| t.as_str()).collect()
    }

    #[test]
    fn cursor_reads_only_new_strings() {
        let log = DebugLog::default();
        log.push(1, "a".into());
        log.push(1, "b".into());
        let first = log.since(0);
        assert_eq!((texts(&first), first.next, first.missed), (vec!["a", "b"], 2, false));
        log.push(1, "c".into());
        let second = log.since(first.next);
        assert_eq!((texts(&second), second.next, second.missed), (vec!["c"], 3, false));
        assert!(log.since(3).entries.is_empty());
    }

    #[test]
    fn reports_dropped_and_foreign_cursors() {
        let log = DebugLog::default();
        for i in 0..CAPACITY + 2 {
            log.push(1, i.to_string());
        }
        let behind = log.since(0);
        assert!(behind.missed);
        assert_eq!(behind.entries.len(), CAPACITY);
        assert_eq!(behind.entries[0].1, "2");

        let restarted = DebugLog::default();
        restarted.push(1, "x".into());
        let page = restarted.since(500);
        assert!(page.missed);
        assert_eq!((texts(&page), page.next), (vec!["x"], 1));
    }
}
