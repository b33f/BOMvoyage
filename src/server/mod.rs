//! The explorer web server: hand-rolled HTTP/1.1 on std::net (no web
//! framework — the binary stays self-contained, mirroring relate-http),
//! thread-per-connection, static UI embedded in the binary.

pub mod api;
pub mod http;

use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use relate::Database;

use crate::server::api::Api;
use crate::server::http::{read_request, respond, Request};

pub const INDEX_HTML: &str = include_str!("../ui/index.html");
pub const APP_JS: &str = include_str!("../ui/app.js");
pub const SEARCH_JS: &str = include_str!("../ui/search.js");
pub const STYLE_CSS: &str = include_str!("../ui/style.css");
pub const CYTOSCAPE_JS: &[u8] = include_bytes!("../ui/vendor/cytoscape.min.js");
/// The in-browser backend for generated static sites (`bomvoyage site`);
/// unused by this server's routes but embedded so the site exporter and
/// the parse/wiring tests share one source of truth.
pub const WASM_BACKEND_JS: &str = include_str!("../ui/wasm-backend.js");
/// On-demand GitHub scan for static sites (only meaningful with
/// WASM_BACKEND_JS; embedded for the same single-source reason).
pub const ONDEMAND_JS: &str = include_str!("../ui/ondemand.js");

/// Set by the first Ctrl+C; the serve loop polls it between accepts.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Install the Ctrl+C / SIGTERM handler (the serve path only). First press
/// requests a graceful shutdown: the explorer stops accepting and waits,
/// bounded, for the background history walk to finish — a deliberate exit
/// instead of the default signal kill, which is the safer mid-WAL-write
/// default. A second press force-quits.
pub fn install_shutdown_handler() {
    let result = ctrlc::set_handler(|| {
        if SHUTDOWN.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
        eprintln!("shutting down — press Ctrl+C again to force quit");
    });
    if let Err(e) = result {
        eprintln!("warning: could not install the Ctrl+C handler ({e}); default kill applies");
    }
}

/// Serve until SIGINT/SIGTERM (or `SHUTDOWN`, which the tests set directly).
/// One thread per connection; each request opens its own engine connection
/// from the shared `Database`.
///
/// `history_done` is the completion signal of the background history walker
/// (see `scan_and_serve`); when shutting down we wait, bounded, for the walk
/// to finish so its last batches and the final checkpoint land in the file.
/// In-flight connection threads are not joined — each already has a 30s
/// read timeout, and the process exit reclaims them.
pub fn serve(
    listener: TcpListener,
    db: Arc<Database>,
    db_path: &std::path::Path,
    repo_spec: Option<String>,
    repo_name: &str,
    history_done: Option<mpsc::Receiver<()>>,
    // The background walker's current phase (set by main.rs's walker) —
    // shown in place during the shutdown wait.
    walk_phase: Option<Arc<std::sync::Mutex<String>>>,
) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    eprintln!("BOMvoyage explorer: http://127.0.0.1:{}", addr.port());
    let api = Arc::new(Api {
        db: std::sync::RwLock::new(db),
        db_path: db_path.to_path_buf(),
        repo_spec: std::sync::RwLock::new(repo_spec),
        walk_phase: walk_phase.clone(),
        repo_name: repo_name.to_string(),
    });
    // Non-blocking accept + poll: the blocking `incoming()` iterator cannot
    // observe the shutdown flag while it waits.
    listener.set_nonblocking(true)?;
    loop {
        if SHUTDOWN.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                // A stream accepted from a non-blocking listener inherits
                // O_NONBLOCK on macOS (Linux clears it) — without this every
                // request dies with EAGAIN on its first read.
                let _ = stream.set_nonblocking(false);
                let api = Arc::clone(&api);
                std::thread::spawn(move || handle_connection(stream, &api, addr.port()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(e),
        }
    }
    eprintln!("explorer stopped");
    if let Some(done) = history_done {
        use std::io::IsTerminal as _;
        use std::io::Write as _;
        let is_tty = std::io::stderr().is_terminal();
        eprintln!("waiting up to 2 minutes for the background history walk to finish …");
        let start = std::time::Instant::now();
        loop {
            match done.recv_timeout(Duration::from_millis(1000)) {
                Ok(()) => {
                    if is_tty {
                        eprint!("\x1b[2K\r");
                        let _ = std::io::stderr().flush();
                    }
                    eprintln!("history walk finished — everything is saved");
                    break;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    eprintln!("history walk was interrupted — progress committed so far is saved");
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    // In-place liveness: elapsed seconds + the walker's
                    // current phase. Skipped while the detailed pass owns
                    // the line with its own progress; piped runs stay quiet.
                    let secs = start.elapsed().as_secs();
                    let phase = walk_phase
                        .as_ref()
                        .and_then(|p| p.lock().ok().map(|g| g.clone()))
                        .unwrap_or_default();
                    if is_tty && !phase.starts_with("fetching deps.dev") {
                        eprint!("\x1b[2K\r  waiting for the history walk — {secs}s: {phase}   ");
                        let _ = std::io::stderr().flush();
                    }
                    if start.elapsed() > Duration::from_secs(120) {
                        if is_tty {
                            eprint!("\x1b[2K\r");
                            let _ = std::io::stderr().flush();
                        }
                        eprintln!(
                            "warning: the history walk is still running — progress committed so far is \
                             saved, and the next scan completes the rest"
                        );
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream, api: &Api, port: u16) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let result = read_request(&mut stream).and_then(|req| route(&mut stream, &req, api, port));
    if let Err(e) = result {
        eprintln!("request failed: {e}");
        let _ = respond(
            &mut stream,
            500,
            "application/json",
            br#"{"error": "internal server error"}"#,
        );
    }
}

/// The only `Host` values a request to this loopback server may carry.
/// Anything else means a DNS-rebinding page is trying to look local.
pub fn is_loopback_host(host: &str, port: u16) -> bool {
    let (host, host_port) = match host.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
        _ => (host, None),
    };
    if !matches!(host, "127.0.0.1" | "localhost") {
        return false;
    }
    match host_port {
        Some(p) => p.parse::<u16>().ok() == Some(port),
        None => false,
    }
}

/// Whether an Origin/Referer URL belongs to this server's own page.
pub fn is_own_origin(url: &str, port: u16) -> bool {
    let rest = match url.strip_prefix("http://") {
        Some(r) => r,
        None => return false,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    is_loopback_host(authority, port)
}

/// Cross-origin / DNS-rebinding guard, checked before any handler runs.
/// GETs are protected by the Host check alone (a rebound page cannot read
/// responses until it can look like our host). State-changing POSTs to the
/// API additionally need a browser Origin/Referer pointing at this server
/// (or no browser headers at all, for curl and the like), and the two
/// JSON endpoints need a JSON Content-Type — a simple cross-origin form or
/// `text/plain` fetch cannot satisfy both.
fn check_request(req: &Request, port: u16) -> Option<&'static str> {
    let host = match req.header("host") {
        Some(h) => h,
        None => return Some("forbidden: missing Host"),
    };
    if !is_loopback_host(host, port) {
        return Some("forbidden: non-loopback Host");
    }
    if req.method == "POST" && req.path.starts_with("/api/") {
        match req.header("origin") {
            Some(origin) => {
                if !is_own_origin(origin, port) {
                    return Some("forbidden: cross-origin request");
                }
            }
            None => {
                // No Origin: a browser POST always sends one, so an absent
                // Origin with a foreign Referer is still a browser request.
                if let Some(referer) = req.header("referer") {
                    if !is_own_origin(referer, port) {
                        return Some("forbidden: cross-origin request");
                    }
                }
            }
        }
        if matches!(req.path.as_str(), "/api/query" | "/api/scan-repo") {
            let ct = req.header("content-type").unwrap_or("");
            if !ct.to_ascii_lowercase().starts_with("application/json") {
                return Some("forbidden: expected application/json");
            }
        }
    }
    None
}

fn route(stream: &mut TcpStream, req: &Request, api: &Api, port: u16) -> std::io::Result<()> {
    if let Some(reason) = check_request(req, port) {
        return respond(
            stream,
            403,
            "application/json",
            format!(r#"{{"error": "{reason}"}}"#).as_bytes(),
        );
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => respond(
            stream,
            200,
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes(),
        ),
        ("GET", "/app.js") => respond(stream, 200, "application/javascript", APP_JS.as_bytes()),
        ("GET", "/search.js") => {
            respond(stream, 200, "application/javascript", SEARCH_JS.as_bytes())
        }
        ("GET", "/ondemand.js") => respond(
            stream,
            200,
            "application/javascript",
            ONDEMAND_JS.as_bytes(),
        ),
        ("GET", "/style.css") => respond(stream, 200, "text/css", STYLE_CSS.as_bytes()),
        ("GET", "/cytoscape.min.js") => {
            respond(stream, 200, "application/javascript", CYTOSCAPE_JS)
        }
        ("GET", "/favicon.ico") => respond(stream, 404, "text/plain", b""),
        (_, p) if p.starts_with("/api/") => api.handle(stream, req),
        _ => respond(
            stream,
            404,
            "application/json",
            br#"{"error": "not found"}"#,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The embedded UI is hand-rolled JS with no build step or bundler, so a
    /// syntax error ships silently and blanks the explorer (a premature
    /// array close once did exactly that — empty UI, stuck on "Loading…").
    /// When `node` is available, parse-check every embedded script exactly
    /// as a browser would. CI runners always have node; a machine without
    /// one skips rather than fails.
    #[test]
    fn embedded_ui_scripts_parse() {
        let node = match std::process::Command::new("node").arg("--version").output() {
            Ok(out) if out.status.success() => "node".to_string(),
            _ => {
                eprintln!("node not available — skipping UI parse check");
                return;
            }
        };
        for (name, source) in [("app.js", APP_JS), ("search.js", SEARCH_JS)] {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join(name);
            std::fs::write(&path, source).expect("write script");
            let out = std::process::Command::new(&node)
                .arg("--check")
                .arg(&path)
                .output()
                .expect("node runs");
            assert!(
                out.status.success(),
                "embedded {name} has a syntax error:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// The static UI must stay wired to the server: every script/style the
    /// page loads must be among the embedded, routed files (relative asset
    /// URLs — they resolve against the page URL, so the same index serves
    /// at server root AND under a subpath of a static site).
    #[test]
    fn index_references_only_embedded_assets() {
        for src in ["app.js", "search.js", "style.css", "cytoscape.min.js"] {
            assert!(
                INDEX_HTML.contains(&format!("src=\"{src}\""))
                    || INDEX_HTML.contains(&format!("href=\"{src}\"")),
                "index.html references {src} but the check didn't find it"
            );
        }
        assert!(
            !INDEX_HTML.contains("src=\"/") && !INDEX_HTML.contains("href=\"/"),
            "index.html must use relative asset URLs (subpath hosting)"
        );
        // The motion legend's static swatches must carry the same colors as
        // the arrival-flourish constants in app.js (yellow = version update,
        // purple = newly added dependency).
        for hex in ["f2cc60", "a371f7"] {
            assert!(
                INDEX_HTML.contains(hex) && APP_JS.contains(hex),
                "motion legend color #{hex} must appear in both index.html and app.js"
            );
        }
    }

    /// Behavior, not just syntax: run the real app.js in node against a
    /// stubbed DOM + fetch and assert the wiring — most notably that the
    /// detailed-mode vulnerable-deps console preset exists exactly once
    /// (a double-insert once shipped: the preset was both spliced into the
    /// array and button-injected, and the wiring loop appended it again).
    #[test]
    fn embedded_ui_wiring_smoke() {
        let node = match std::process::Command::new("node").arg("--version").output() {
            Ok(out) if out.status.success() => "node".to_string(),
            _ => {
                eprintln!("node not available — skipping UI wiring smoke");
                return;
            }
        };
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ui_smoke.mjs");
        let out = std::process::Command::new(&node)
            .arg(&script)
            .output()
            .expect("node runs");
        assert!(
            out.status.success(),
            "embedded UI wiring smoke failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The serve loop must observe the shutdown flag and return promptly —
    /// this is what makes Ctrl+C a clean stop instead of a signal kill.
    /// (No signals in the test: the flag is set directly, CI-portably.)
    #[test]
    fn serve_shuts_down_on_flag() {
        let worker = std::thread::spawn(|| {
            let db = relate::Database::open_with(
                ":memory:",
                relate::OpenOptions {
                    mode: relate::OpenMode::Ephemeral,
                    ..relate::OpenOptions::default()
                },
            )
            .expect("ephemeral db opens");
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
            super::serve(
                listener,
                std::sync::Arc::new(db),
                std::path::Path::new("shutdown-test.rl"),
                None,
                "shutdown-test",
                None,
                None,
            )
            .expect("serve returns cleanly on shutdown");
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        SHUTDOWN.store(true, Ordering::SeqCst);
        worker.join().expect("serve returns on shutdown");
    }

    #[test]
    fn host_and_origin_checks() {
        assert!(is_loopback_host("127.0.0.1:8334", 8334));
        assert!(is_loopback_host("localhost:8334", 8334));
        assert!(!is_loopback_host("127.0.0.1:9999", 8334));
        assert!(!is_loopback_host("127.0.0.1", 8334));
        assert!(!is_loopback_host("evil.example.com:8334", 8334));
        assert!(!is_loopback_host("127.0.0.1.evil.example.com:8334", 8334));
        assert!(is_own_origin("http://127.0.0.1:8334/", 8334));
        assert!(is_own_origin("http://localhost:8334/api/graph", 8334));
        assert!(!is_own_origin("http://evil.example.com/", 8334));
        assert!(!is_own_origin("https://127.0.0.1:8334/", 8334));
    }

    fn route_request(req: Request, port: u16) -> (u16, String) {
        let db = relate::Database::open_with(
            ":memory:",
            relate::OpenOptions {
                mode: relate::OpenMode::Ephemeral,
                ..relate::OpenOptions::default()
            },
        )
        .expect("ephemeral db opens");
        let api = Api {
            db: std::sync::RwLock::new(std::sync::Arc::new(db)),
            db_path: std::path::PathBuf::from("route-test.rl"),
            repo_name: "route-test".into(),
            repo_spec: std::sync::RwLock::new(None),
            walk_phase: None,
        };
        // Real socket pair via a throwaway listener (TcpStream::pair is
        // Unix-only; CI runs on Windows too).
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut server, _) = listener.accept().unwrap();
            route(&mut server, &req, &api, port).unwrap();
        });
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut client, &mut buf).unwrap();
        handle.join().unwrap();
        let text = String::from_utf8_lossy(&buf).to_string();
        let status: u16 = text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("status line");
        (status, text)
    }

    fn req_with(method: &str, path: &str, headers: &[(&str, &str)]) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            body: Vec::new(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn route_rejects_dns_rebinding_and_cross_origin_posts() {
        // Rebound host: even a GET must not be served.
        let (status, _) = route_request(
            req_with("GET", "/api/update", &[("host", "evil.example.com:8334")]),
            8334,
        );
        assert_eq!(status, 403);
        // Missing Host on HTTP/1.1 is not a loopback request either.
        let (status, _) = route_request(req_with("GET", "/api/update", &[]), 8334);
        assert_eq!(status, 403);
        // Cross-origin POST from another site.
        let (status, _) = route_request(
            req_with(
                "POST",
                "/api/query",
                &[
                    ("host", "127.0.0.1:8334"),
                    ("origin", "http://evil.example.com"),
                    ("content-type", "application/json"),
                ],
            ),
            8334,
        );
        assert_eq!(status, 403);
        // Simple-request Content-Type smuggling: no JSON, no access.
        let (status, _) = route_request(
            req_with(
                "POST",
                "/api/query",
                &[
                    ("host", "127.0.0.1:8334"),
                    ("origin", "http://127.0.0.1:8334"),
                    ("content-type", "text/plain"),
                ],
            ),
            8334,
        );
        assert_eq!(status, 403);
        // The legitimate browser flow: loopback Host + Origin, JSON body.
        let mut legit = req_with(
            "POST",
            "/api/query",
            &[
                ("host", "127.0.0.1:8334"),
                ("origin", "http://127.0.0.1:8334"),
                ("content-type", "application/json"),
            ],
        );
        legit.body = br#"{"cypher": "RETURN 1 AS x"}"#.to_vec();
        let (status, body) = route_request(legit, 8334);
        assert_eq!(status, 200, "expected handler response, got: {body}");
        // Plain loopback GET.
        let (status, _) = route_request(
            req_with("GET", "/api/update", &[("host", "127.0.0.1:8334")]),
            8334,
        );
        assert_eq!(status, 200);
    }
}
