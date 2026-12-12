//! Library behind wf-api-rust (a Rust port of Sainan's `warframe-api-helper`),
//! also vendored by FluffyFrame as its `wf-api` crate.
//!
//! It finds the running Warframe process, scans its memory for the
//! `?accountId=…&nonce=…` auth string the game uses for its own API calls,
//! and downloads the account inventory with it.
//!
//! Failures are a typed [`ApiError`] whose [`ApiError::exit_code`] is the CLI's
//! exit code, so callers can tell the failure modes apart.
//! Since game build 2026.12.08.23.26 the `?accountId=` query only lives in the
//! buffer of a request in flight, so it is usually gone by the time we scan; the
//! response of `login.php`, which holds the same account id and the nonce the
//! game sends, stays in memory for the session and is the fallback
//! (the same fix as WFHelper's `gameMemoryAuthz.ts`).

mod process;

use std::fmt;
use std::time::Duration;

pub use process::{ProcessHandle, Region, find_pid};

/// Process names to look for. Linux truncates names to 15 characters.
pub const PROCESS_NAMES: [&str; 2] = ["Warframe.x64.exe", "Warframe.x64.ex"];

const PATTERN: &[u8; 11] = b"?accountId=";
const ACCOUNT_ID_LEN: usize = 24;
const NONCE_PREFIX: &[u8; 7] = b"&nonce=";
/// Fields of the login response: `…"Nonce":<digits>,"BuildLabel":"…`, with
/// `"id":"<account id>"` nearby. The `BuildLabel` tail tells it apart from
/// other JSON with a `Nonce` key.
const LOGIN_NONCE: &[u8; 8] = b"\"Nonce\":";
const LOGIN_NONCE_TAIL: &[u8; 15] = b",\"BuildLabel\":\"";
const LOGIN_ID: &[u8; 6] = b"\"id\":\"";
/// How far from `"Nonce"` the `"id"` of the same response is looked for
/// (it was ~750 bytes after it in build 2026.12.08).
const LOGIN_WINDOW: usize = 8 * 1024;
/// A single structurally valid occurrence is enough: the live buffer isn't
/// guaranteed to be duplicated in memory at scan time.
const REQUIRED_CONFIRMATIONS: u32 = 1;
/// Inventory hosts, tried in order.
const INVENTORY_HOSTS: [&str; 2] = ["mobile.warframe.com", "api.warframe.com"];
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Failure modes; each is one of the CLI's exit codes.
#[derive(Debug)]
pub enum ApiError {
    /// Exit 1: Warframe is not running.
    GameNotRunning,
    /// Exit 2: the process could not be opened (e.g. game runs elevated).
    AccessDenied(std::io::Error),
    /// Exit 3: no auth string in memory (login screen, or scan missed it).
    TokenNotFound,
    /// Exit 4: process opened, but memory reads are denied (Linux ptrace_scope).
    ReadDenied(std::io::Error),
    /// Exit 5: the inventory request failed.
    Request(String),
    /// Exit 6: the server answered with something that is not JSON.
    InvalidResponse(String),
}

impl ApiError {
    pub fn exit_code(&self) -> u8 {
        match self {
            ApiError::GameNotRunning => 1,
            ApiError::AccessDenied(_) => 2,
            ApiError::TokenNotFound => 3,
            ApiError::ReadDenied(_) => 4,
            ApiError::Request(_) => 5,
            ApiError::InvalidResponse(_) => 6,
        }
    }

    /// Errors that resolve on their own within minutes (game starting, logging in).
    pub fn is_local_transient(&self) -> bool {
        matches!(self, ApiError::GameNotRunning | ApiError::TokenNotFound)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::GameNotRunning => write!(f, "Warframe is not running"),
            ApiError::AccessDenied(e) => write!(f, "could not open the Warframe process ({e})"),
            ApiError::TokenNotFound => write!(f, "login token not found in game memory"),
            ApiError::ReadDenied(e) => {
                write!(f, "reading game memory was denied ({e})")?;
                #[cfg(unix)]
                write!(
                    f,
                    ". On Linux this is usually Yama ptrace_scope: run \
                     `sudo setcap cap_sys_ptrace+ep <path to the binary>` or \
                     `sudo sysctl kernel.yama.ptrace_scope=0`"
                )?;
                Ok(())
            }
            ApiError::Request(e) => write!(f, "inventory request failed: {e}"),
            ApiError::InvalidResponse(e) => write!(f, "invalid inventory response: {e}"),
        }
    }
}

impl std::error::Error for ApiError {}

/// The `?accountId=<24 hex>&nonce=<digits>` query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authz(pub String);

impl Authz {
    pub fn account_id(&self) -> Option<&str> {
        self.0
            .strip_prefix("?accountId=")
            .and_then(|rest| rest.get(..ACCOUNT_ID_LEN))
    }
}

fn is_plausible_account_id(bytes: &[u8]) -> bool {
    bytes.len() == ACCOUNT_ID_LEN && bytes.iter().all(u8::is_ascii_hexdigit)
}

/// The PID of the running game, if any.
pub fn game_pid() -> Option<u32> {
    find_pid(&PROCESS_NAMES)
}

/// Opens the game process and verifies its memory is readable.
pub fn open_game() -> Result<ProcessHandle, ApiError> {
    let pid = game_pid().ok_or(ApiError::GameNotRunning)?;
    let mut handle = ProcessHandle::open(pid).map_err(ApiError::AccessDenied)?;
    handle.probe_read().map_err(ApiError::ReadDenied)?;
    Ok(handle)
}

/// The account id and nonce from a login response in `data`. The id is looked
/// for after the nonce first, then before it, never across a NUL byte (the end
/// of that response's buffer).
fn login_authz(data: &[u8]) -> Option<Authz> {
    memchr::memmem::find_iter(data, LOGIN_NONCE).find_map(|nonce_at| {
        let digits_at = nonce_at + LOGIN_NONCE.len();
        let digits = data[digits_at..].iter().take_while(|b| b.is_ascii_digit()).count();
        let tail_at = digits_at + digits;
        if digits == 0 || !data[tail_at..].starts_with(LOGIN_NONCE_TAIL) {
            return None;
        }
        let account_id_at = |at: usize| {
            data.get(at..at + ACCOUNT_ID_LEN + 1)
                .is_some_and(|v| is_plausible_account_id(&v[..ACCOUNT_ID_LEN]) && v[ACCOUNT_ID_LEN] == b'"')
        };
        let after = &data[tail_at..(tail_at + LOGIN_WINDOW).min(data.len())];
        let after = &after[..memchr::memchr(0, after).unwrap_or(after.len())];
        let before = &data[nonce_at.saturating_sub(LOGIN_WINDOW)..nonce_at];
        let before_start = nonce_at - before.len() + memchr::memrchr(0, before).map_or(0, |nul| nul + 1);
        let id_at = memchr::memmem::find_iter(after, LOGIN_ID)
            .map(|offset| tail_at + offset + LOGIN_ID.len())
            .find(|&at| account_id_at(at))
            .or_else(|| {
                memchr::memmem::rfind_iter(&data[before_start..nonce_at], LOGIN_ID)
                    .map(|offset| before_start + offset + LOGIN_ID.len())
                    .find(|&at| account_id_at(at))
            })?;
        let id = std::str::from_utf8(&data[id_at..id_at + ACCOUNT_ID_LEN]).ok()?.to_ascii_lowercase();
        let nonce = std::str::from_utf8(&data[digits_at..tail_at]).ok()?;
        Some(Authz(format!("?accountId={id}&nonce={nonce}")))
    })
}

/// Scans every readable region for the auth string (`gruzzleAuthz` before),
/// falling back to the login response when no request string is left in memory.
pub fn find_authz(handle: &mut ProcessHandle) -> Result<Authz, ApiError> {
    let mut candidates: std::collections::HashMap<String, u32> = Default::default();
    let mut from_login = None;
    for region in handle.regions() {
        let Some(data) = handle.read_vec(region.base, region.size) else {
            continue;
        };
        if from_login.is_none() {
            from_login = login_authz(&data);
        }
        for match_offset in memchr::memmem::find_iter(&data, PATTERN) {
            let account_id_addr = region.base + match_offset + PATTERN.len();
            let Some(account_id_bytes) = handle.read_vec(account_id_addr, ACCOUNT_ID_LEN) else {
                continue;
            };
            if !is_plausible_account_id(&account_id_bytes) {
                continue;
            }
            let account_id = String::from_utf8_lossy(&account_id_bytes);

            let mut authz = format!("?accountId={account_id}&nonce=");
            let mut addr = account_id_addr + ACCOUNT_ID_LEN + NONCE_PREFIX.len();
            let mut nonce_digits = 0u32;
            while let Some(c) = handle.read_u8(addr) {
                addr += 1;
                if c.is_ascii_digit() {
                    authz.push(c as char);
                    nonce_digits += 1;
                } else {
                    break;
                }
            }
            if nonce_digits == 0 {
                continue;
            }
            let count = candidates.entry(authz.clone()).or_insert(0);
            *count += 1;
            if *count == REQUIRED_CONFIRMATIONS {
                return Ok(Authz(authz));
            }
        }
    }
    from_login.ok_or(ApiError::TokenNotFound)
}

/// Downloads `inventory.php` with the given auth string. Returns the raw JSON text,
/// validated to parse.
pub fn download_inventory(authz: &Authz) -> Result<String, ApiError> {
    let client = reqwest::blocking::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|e| ApiError::Request(e.to_string()))?;
    let mut last_err = String::new();
    for host in INVENTORY_HOSTS {
        let url = format!("https://{host}/api/inventory.php{}", authz.0);
        match client.get(&url).send().and_then(|r| r.error_for_status()) {
            Ok(response) => {
                let text = response.text().map_err(|e| ApiError::Request(e.to_string()))?;
                serde_json::from_str::<serde_json::Value>(&text)
                    .map_err(|e| ApiError::InvalidResponse(e.to_string()))?;
                return Ok(text);
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(ApiError::Request(last_err))
}

/// The whole pipeline: find the game, scan for the token, download the inventory.
pub fn fetch_inventory() -> Result<String, ApiError> {
    let mut handle = open_game()?;
    let authz = find_authz(&mut handle)?;
    download_inventory(&authz)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plausible_account_id_accepts_24_hex_chars() {
        assert!(is_plausible_account_id(b"5a4766b43ade7f7aa7dfabc5"));
    }

    #[test]
    fn plausible_account_id_rejects_template_string_leftovers() {
        assert!(!is_plausible_account_id(b"&squadCount={\"nonce\":\"%s"));
    }

    /// A login response, assembled at run time so the self-scan test below
    /// doesn't find it in the test binary's data.
    fn login(before: &str, nonce: &str, after: &str) -> Vec<u8> {
        [before, "\"Nonce\":", nonce, ",\"BuildLabel\":\"2026.12.08\"", after].concat().into_bytes()
    }

    /// Run by the self-scan test once its scan is done: these checks leave
    /// `?accountId=` strings on the heap (freed memory isn't wiped), which a scan
    /// running in parallel or later in this process would find instead of its own.
    fn login_authz_reads_the_login_response() {
        let id = ["0123456789ABCDEF", "01234567"].concat();
        let expected = Some(Authz(format!("?accountId={}&nonce=42", id.to_lowercase())));
        // The id after the nonce wins over one before it.
        let other = ["fedcba9876543210", "fedcba98"].concat();
        assert_eq!(login_authz(&login(&format!("{{\"id\":\"{other}\""), "42", &format!(",\"id\":\"{id}\"}}"))), expected);
        // Before it, when there's none after.
        assert_eq!(login_authz(&login(&format!("{{\"id\":\"{id}\","), "42", "}")), expected);
        // Not across a NUL, nor from other JSON with a "Nonce" key, nor with an id that isn't 24 hex.
        assert_eq!(login_authz(&login("{", "42", &format!("}}\0{{\"id\":\"{id}\"}}"))), None);
        assert_eq!(login_authz(format!("{{\"id\":\"{id}\",\"Nonce\":42}}").as_bytes()), None);
        assert_eq!(login_authz(&login("{", "42", ",\"id\":\"not-an-account-id-at-all!\"}")), None);
    }

    #[test]
    fn find_authz_succeeds_on_a_single_valid_occurrence_and_reads_the_login_response() {
        // The token is assembled on the heap rather than kept as a static literal:
        // `#[used]` only keeps a static in the object file, and MSVC's linker
        // (`/OPT:REF`) still drops it, leaving nothing to find on Windows. No piece
        // contains the whole pattern, and the buffer never reallocates, so no stale
        // partial token is left in freed memory to become a different hit.
        let pieces: [&[u8]; 8] = [
            b"noise before ",
            b"?account",
            b"Id=",
            b"0123456789abcdef",
            b"01234567",
            b"&nonce=",
            b"123456789",
            b" trailing noise",
        ];
        let mut buffer = Vec::with_capacity(128);
        for piece in pieces {
            buffer.extend_from_slice(piece);
        }
        let buffer = std::hint::black_box(buffer);

        let pid = std::process::id();
        let mut handle = ProcessHandle::open(pid).expect("should open own process");
        let authz = find_authz(&mut handle).expect("should find the embedded candidate");
        drop(std::hint::black_box(buffer));

        let id = ["0123456789abcdef", "01234567"].concat();
        let expected = format!("?account{}={id}&nonce={}", "Id", 123_456_789);
        assert_eq!(authz.0, expected);
        assert_eq!(authz.account_id(), Some(id.as_str()));

        login_authz_reads_the_login_response();
    }
}
