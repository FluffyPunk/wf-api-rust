//! `serve` mode: a small loopback HTTP endpoint for tools that can't scan the
//! game's memory themselves.
//!
//! The case it is built for is Warframe in a Wine / CrossOver bottle on macOS (or
//! any Wine prefix): the Windows build runs in the same bottle as the game, where
//! `ReadProcessMemory` reaches it through wineserver, and Wine's sockets are the
//! host's sockets, so native tools outside the bottle read
//! `http://127.0.0.1:<port>/inventory`.
//!
//! Routes (GET only):
//! - `/inventory`: the raw `inventory.php` JSON. The auth string found by the
//!   first request is reused; when it stops yielding an inventory (the game
//!   logged in again) memory is scanned again.
//! - `/health`: `{"game_running": bool}`, cheap, no memory scan.
//!
//! Errors are JSON `{"error": "...", "code": <CLI exit code>}`.
//!
//! The response holds the account's data, so the endpoint refuses any `Host`
//! other than loopback or the address it's bound to: a web page can't use DNS
//! rebinding to read it, and no CORS headers are sent. Requests are handled one
//! at a time, which also keeps two memory scans from running at once.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use wf_api_rust::{ApiError, Authz};

pub const DEFAULT_ADDR: &str = "127.0.0.1:8742";

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEAD: usize = 8 * 1024;

pub fn run(addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    println!("Serving on http://{local}  (GET /inventory, GET /health)");
    if !local.ip().is_loopback() {
        println!("Warning: bound to a non-loopback address; anyone who can reach it can read the inventory.");
    }

    let mut authz = None;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if let Err(e) = handle(stream, local, &mut authz) {
            eprintln!("connection error: {e}");
        }
    }
    Ok(())
}

struct Response {
    status: &'static str,
    body: String,
}

impl Response {
    fn json(status: &'static str, body: String) -> Self {
        Self { status, body }
    }

    fn error(status: &'static str, message: &str, code: u8) -> Self {
        Self::json(status, serde_json::json!({ "error": message, "code": code }).to_string())
    }

    fn from_api_error(e: &ApiError) -> Self {
        let status = match e {
            ApiError::GameNotRunning | ApiError::TokenNotFound => "503 Service Unavailable",
            ApiError::AccessDenied(_) | ApiError::ReadDenied(_) => "500 Internal Server Error",
            ApiError::Request(_) | ApiError::InvalidResponse(_) => "502 Bad Gateway",
        };
        Self::error(status, &e.to_string(), e.exit_code())
    }
}

fn handle(mut stream: TcpStream, local: SocketAddr, authz: &mut Option<Authz>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let response = match read_head(&stream) {
        Ok(head) => route(&head, local, authz),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Response::error("400 Bad Request", &e.to_string(), 0),
        Err(e) => return Err(e),
    };
    write!(
        stream,
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        response.status,
        response.body.len()
    )?;
    stream.write_all(response.body.as_bytes())?;
    stream.flush()
}

struct Head {
    method: String,
    path: String,
    host: Option<String>,
}

/// Reads the request line and headers (a GET has no body to read).
fn read_head(stream: &TcpStream) -> std::io::Result<Head> {
    let bad = |msg: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string());
    let mut reader = BufReader::new(stream.take(MAX_HEAD as u64));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Err(bad("malformed request line"));
    };
    let method = method.to_string();
    let path = target.split('?').next().unwrap_or("").to_string();

    let mut host = None;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Err(bad("request head too large or truncated"));
        }
        let header = line.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            host = Some(value.trim().to_string());
        }
    }
    Ok(Head { method, path, host })
}

fn route(head: &Head, local: SocketAddr, authz: &mut Option<Authz>) -> Response {
    if !head.host.as_deref().is_some_and(|h| host_allowed(h, local.ip())) {
        return Response::error("421 Misdirected Request", "Host header must name this machine's loopback address", 0);
    }
    if head.method != "GET" {
        return Response::error("405 Method Not Allowed", "only GET is supported", 0);
    }
    match head.path.as_str() {
        "/inventory" => match inventory(authz) {
            Ok(text) => Response::json("200 OK", text),
            Err(e) => Response::from_api_error(&e),
        },
        "/health" => Response::json(
            "200 OK",
            serde_json::json!({ "game_running": wf_api_rust::game_pid().is_some() }).to_string(),
        ),
        _ => Response::error("404 Not Found", "unknown path; try /inventory or /health", 0),
    }
}

/// Whether the `Host` header names loopback or the IP the server is bound to.
fn host_allowed(host: &str, bound: IpAddr) -> bool {
    // Strip the port: "[::1]:8742" -> "::1", "localhost:8742" -> "localhost".
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => host.rsplit_once(':').map_or(host, |(name, _)| name),
    };
    if name.eq_ignore_ascii_case("localhost") {
        return true;
    }
    name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip == bound)
}

/// Downloads the inventory, reusing the last auth string while it still works.
fn inventory(authz: &mut Option<Authz>) -> Result<String, ApiError> {
    if let Some(known) = authz.as_ref()
        && let Ok(text) = wf_api_rust::download_inventory(known)
        && looks_like_inventory(&text)
    {
        return Ok(text);
    }
    *authz = None;
    let found = wf_api_rust::find_authz(&mut wf_api_rust::open_game()?)?;
    let text = wf_api_rust::download_inventory(&found)?;
    if !looks_like_inventory(&text) {
        return Err(ApiError::InvalidResponse("the response is not an inventory".into()));
    }
    *authz = Some(found);
    Ok(text)
}

/// A stale auth string can still be answered with JSON (an error object), so
/// "parses" isn't enough to keep reusing it.
fn looks_like_inventory(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v.as_object().map(|o| o.contains_key("Suits") || o.contains_key("MiscItems")))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_check_accepts_loopback_and_bound_ip_only() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(host_allowed("127.0.0.1:8742", lo));
        assert!(host_allowed("localhost:8742", lo));
        assert!(host_allowed("LOCALHOST", lo));
        assert!(host_allowed("[::1]:8742", lo));
        assert!(!host_allowed("evil.example:8742", lo));
        assert!(!host_allowed("192.168.1.5:8742", lo));
        assert!(host_allowed("192.168.1.5:8742", "192.168.1.5".parse().unwrap()));
    }

    #[test]
    fn inventory_shape() {
        assert!(looks_like_inventory(r#"{"Suits":[],"MiscItems":[]}"#));
        assert!(!looks_like_inventory(r#"{"error":"expired"}"#));
        assert!(!looks_like_inventory("not json"));
    }

    fn request(addr: SocketAddr, raw: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn serves_health_and_rejects_foreign_hosts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut authz = None;
            for stream in listener.incoming().take(4) {
                let _ = handle(stream.unwrap(), local, &mut authz);
            }
        });

        let ok = request(local, &format!("GET /health HTTP/1.1\r\nHost: {local}\r\n\r\n"));
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("\"game_running\":"), "{ok}");

        let rebind = request(local, "GET /inventory HTTP/1.1\r\nHost: attacker.example\r\n\r\n");
        assert!(rebind.starts_with("HTTP/1.1 421"), "{rebind}");

        let post = request(local, &format!("POST /health HTTP/1.1\r\nHost: {local}\r\n\r\n"));
        assert!(post.starts_with("HTTP/1.1 405"), "{post}");

        let missing = request(local, &format!("GET /nope HTTP/1.1\r\nHost: {local}\r\n\r\n"));
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    }
}
