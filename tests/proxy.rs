mod common;
use common::{copy_executable, executable, output_of_a_launch};

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_swapdex")
}

/// What the fake upstream saw for one request.
#[derive(Clone, Debug, PartialEq)]
struct Seen {
    auth: String,
    /// `metadata.user_id` from the body, when the body carried one.
    user_id: Option<String>,
}

/// How long a test waits for something that has to happen. Only a run that
/// hangs gets there: a test that gives the machine a fixed time to get somewhere
/// fails when the machine is busy, which is when a release waits on it.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

fn wait_until(what: &str, mut happened: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + PATIENCE;
    while !happened() {
        assert!(
            std::time::Instant::now() < deadline,
            "never happened: {what}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// What `--ensure` prints. It gives the proxy it starts two seconds and then
/// exits 1 with nothing printed while that proxy is still coming up; the next
/// launch asks again, and so does this.
fn ensured(
    root: &std::path::Path,
    ensure: impl Fn() -> std::process::Output,
) -> std::process::Output {
    let started = std::time::Instant::now();
    let out = ensure();
    // Only when it really gave those two seconds: exiting early without a port
    // is a fault, and asking again would hide it.
    if out.status.code() != Some(1)
        || !out.stdout.is_empty()
        || started.elapsed() < std::time::Duration::from_millis(1900)
    {
        return out;
    }
    let paths = swapdex::paths::Paths::rooted(root);
    wait_until("the proxy `--ensure` started came up", || {
        swapdex::proxy::running_proxy_for(&paths, "claude-code")
            .is_some_and(|(_, _, build)| build != "0.0.0-old")
    });
    ensure()
}

/// `--ensure` leaves its proxy running on its own. This stops the one the marker
/// names, also when an assertion unwinds.
struct StopsMarkedProxy(std::path::PathBuf);

impl Drop for StopsMarkedProxy {
    fn drop(&mut self) {
        let paths = swapdex::paths::Paths::rooted(&self.0);
        if let Some((pid, _, _)) = swapdex::proxy::running_proxy_for(&paths, "claude-code") {
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
    }
}

/// Whether a proxy that has to refuse exits by itself. One that starts to serve
/// instead writes its marker, so that is seen at once and only a slow start has
/// to be waited for.
fn exits_by_itself(child: &mut std::process::Child, marker: &std::path::Path) -> bool {
    let deadline = std::time::Instant::now() + PATIENCE;
    while std::time::Instant::now() < deadline && !marker.exists() {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

/// A fake upstream that can be stopped and joined before a test returns.
///
/// Most proxy tests predate graceful fake-server cleanup and leave their
/// listener thread for the test process to reap. Timing tests and state-machine
/// regressions need a stronger boundary: nothing from one test may keep running
/// while the next one measures a deadline or observes a pointer.
struct ControlledUpstream {
    url: String,
    server: Arc<tiny_http::Server>,
    thread: Option<std::thread::JoinHandle<()>>,
    workers: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
}

/// A spawned proxy that is killed and waited even if an assertion unwinds.
struct ReapedChild(Option<std::process::Child>);

impl ReapedChild {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn stop(mut self) {
        if let Some(mut child) = self.0.take() {
            child.kill().ok();
            child.wait().unwrap();
        }
    }

    fn stop_with_stdout(mut self) -> String {
        let Some(mut child) = self.0.take() else {
            return String::new();
        };
        let mut stdout = child.stdout.take().unwrap();
        child.kill().ok();
        child.wait().unwrap();
        let mut output = String::new();
        stdout.read_to_string(&mut output).unwrap();
        output
    }
}

impl Drop for ReapedChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            child.kill().ok();
            child.wait().ok();
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_native_cli(
    root: &std::path::Path,
    comm: &str,
    env: &[(&str, &std::path::Path)],
) -> ReapedChild {
    let binary = root.join(comm);
    // To the shell, blocked reading a stdin pipe the test holds open:
    // Ubuntu 26.04's sleep is a uutils multicall binary that refuses to
    // run under another name. comm still comes from the link.
    std::os::unix::fs::symlink("/bin/sh", &binary).unwrap();
    let mut command = Command::new(&binary);
    command
        .args(["-c", "read _"])
        .stdin(std::process::Stdio::piped())
        .env_clear();
    for (key, value) in env {
        command.env(key, value);
    }
    let child = command.spawn().unwrap();
    let pid = child.id();
    let child = ReapedChild::new(child);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        != comm
    {
        assert!(
            std::time::Instant::now() < deadline,
            "fake native {comm} process did not become ready"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    child
}

impl ControlledUpstream {
    fn start(mut respond: impl FnMut(tiny_http::Request) + Send + 'static) -> Self {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let port = server.server_addr().to_ip().unwrap().port();
        let serving = Arc::clone(&server);
        let thread = std::thread::spawn(move || {
            for request in serving.incoming_requests() {
                respond(request);
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}"),
            server,
            thread: Some(thread),
            workers: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// A controllable upstream whose requests may complete out of order.
    fn start_concurrent(respond: impl Fn(tiny_http::Request) + Send + Sync + 'static) -> Self {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let port = server.server_addr().to_ip().unwrap().port();
        let serving = Arc::clone(&server);
        let respond = Arc::new(respond);
        let workers = Arc::new(Mutex::new(Vec::new()));
        let spawned = Arc::clone(&workers);
        let thread = std::thread::spawn(move || {
            for request in serving.incoming_requests() {
                let respond = Arc::clone(&respond);
                spawned
                    .lock()
                    .unwrap()
                    .push(std::thread::spawn(move || respond(request)));
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}"),
            server,
            thread: Some(thread),
            workers,
        }
    }

    fn join_workers(&self) {
        for worker in self.workers.lock().unwrap().drain(..) {
            worker.join().unwrap();
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn close(mut self) {
        self.server.unblock();
        self.thread.take().unwrap().join().unwrap();
        self.join_workers();
    }
}

impl Drop for ControlledUpstream {
    fn drop(&mut self) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        self.server.unblock();
        // A second panic while a failed test unwinds aborts the whole binary,
        // and every other test in it with their proxies left running.
        if std::thread::panicking() {
            thread.join().ok();
            return;
        }
        thread.join().unwrap();
        self.join_workers();
    }
}

/// A raw loopback upstream that fully reads each request, resets the first TCP
/// connection, then answers later requests. This distinguishes an ambiguous
/// post-send failure from a connect failure without involving a real API.
type RawRequest = (String, Vec<u8>);

struct ResetAfterReadUpstream {
    url: String,
    seen: Arc<Mutex<Vec<RawRequest>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ResetAfterReadUpstream {
    fn start() -> Self {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                // macOS inherits the listener's nonblocking mode on accept.
                // Wait for the body before simulating a post-send reset.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .unwrap();
                let Some((method, body)) = read_http_request(&mut stream) else {
                    continue;
                };
                let first = {
                    let mut seen = sink.lock().unwrap();
                    seen.push((method, body));
                    seen.len() == 1
                };
                if first {
                    use std::os::fd::AsRawFd;
                    let linger = libc::linger {
                        l_onoff: 1,
                        l_linger: 0,
                    };
                    unsafe {
                        libc::setsockopt(
                            stream.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_LINGER,
                            (&linger as *const libc::linger).cast(),
                            std::mem::size_of::<libc::linger>() as libc::socklen_t,
                        );
                    }
                    drop(stream);
                    continue;
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                    )
                    .ok();
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}"),
            seen,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn seen(&self) -> Vec<RawRequest> {
        self.seen.lock().unwrap().clone()
    }

    fn close(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}

impl Drop for ResetAfterReadUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.join().ok();
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..read]);
        if let Some(at) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8_lossy(&bytes[..head_end]);
    let method = head.split_whitespace().next()?.to_string();
    let content_length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while bytes.len() - head_end < content_length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    Some((method, bytes[head_end..head_end + content_length].to_vec()))
}

/// A fake upstream API: records the Authorization header and the body's account
/// identity, then answers with a small body. No test ever reaches the real API.
fn fake_upstream(sink: Arc<Mutex<Vec<Seen>>>) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut body = Vec::new();
            rq.as_reader().read_to_end(&mut body).ok();
            let user_id = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| {
                    v["metadata"]["user_id"]
                        .as_str()
                        .map(std::string::ToString::to_string)
                });
            sink.lock().unwrap().push(Seen { auth, user_id });
            let _ = rq.respond(tiny_http::Response::from_string("{\"ok\":true}"));
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// A Claude upstream that records the untouched request and refuses it. The
/// refusal is intentional: passthrough must return that one answer directly,
/// never retry with a managed credential.
fn refusing_claude_upstream(sink: Arc<Mutex<Vec<Seen>>>) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut body = Vec::new();
            rq.as_reader().read_to_end(&mut body).ok();
            let user_id = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["metadata"]["user_id"].as_str().map(str::to_string));
            sink.lock().unwrap().push(Seen { auth, user_id });
            let _ = rq.respond(
                tiny_http::Response::from_string("{\"error\":\"client refused\"}")
                    .with_status_code(401),
            );
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// The Authorization values the upstream saw, in order.
fn auths(sink: &Arc<Mutex<Vec<Seen>>>) -> Vec<String> {
    sink.lock()
        .unwrap()
        .iter()
        .map(|s| s.auth.clone())
        .collect()
}

/// A controllable wall: the next request made with account A is refused as
/// spent, while B and later A requests succeed. This makes an automatic A -> B
/// rotation deterministic without involving a real service.
fn rotating_upstream(
    sink: Arc<Mutex<Vec<Seen>>>,
    reject_next_a: Arc<AtomicBool>,
) -> ControlledUpstream {
    ControlledUpstream::start(move |mut request| {
        let auth = request
            .headers()
            .iter()
            .find(|h| h.field.equiv("authorization"))
            .map(|h| h.value.as_str().to_string())
            .unwrap_or_default();
        let mut body = Vec::new();
        request.as_reader().read_to_end(&mut body).ok();
        let user_id = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["metadata"]["user_id"].as_str().map(str::to_string));
        sink.lock().unwrap().push(Seen {
            auth: auth.clone(),
            user_id,
        });
        let spent = auth == "Bearer AT-A" && reject_next_a.swap(false, Ordering::SeqCst);
        let mut response = tiny_http::Response::from_string("{\"ok\":true}");
        if spent {
            let reset = (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 30)
                .to_string();
            response = response
                .with_status_code(429)
                .with_header(
                    tiny_http::Header::from_bytes(
                        &b"anthropic-ratelimit-unified-status"[..],
                        &b"rejected"[..],
                    )
                    .unwrap(),
                )
                // This fake refuses A once, then accepts its next turn. Give the
                // proxy a reset already past, with room for a clock stepped back,
                // so this fixture exercises a stale rotation rather than a
                // still-live quota bench.
                .with_header(
                    tiny_http::Header::from_bytes(
                        &b"anthropic-ratelimit-unified-reset"[..],
                        reset.as_bytes(),
                    )
                    .unwrap(),
                );
        }
        let _ = request.respond(response);
    })
}

fn serve_as(root: &std::path::Path, name: &str) {
    let output = Command::new(bin())
        .args(["serve", name])
        .env("SWAPDEX_ROOT", root)
        .output()
        .unwrap();
    assert!(output.status.success(), "serve {name} failed: {output:?}");
}

fn serve_off(root: &std::path::Path) {
    let output = Command::new(bin())
        .args(["serve", "--off"])
        .env("SWAPDEX_ROOT", root)
        .output()
        .unwrap();
    assert!(output.status.success(), "serve --off failed: {output:?}");
}

/// Write a slot with a known token and make it the default account.
fn seed_slot(root: &std::path::Path, name: &str, id: &str, token: &str, make_default: bool) {
    let store = root.join(".local/share/swapdex");
    let slot = store.join("slots").join(id);
    std::fs::create_dir_all(&slot).unwrap();
    // The slot's own connected identity, as Claude records it after a login.
    std::fs::write(
        slot.join(".claude.json"),
        format!(
            r#"{{"oauthAccount":{{"accountUuid":"uuid-of-{name}","emailAddress":"{name}@x.com"}}}}"#
        ),
    )
    .unwrap();
    std::fs::write(
        slot.join(".credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"{token}","refreshToken":"R","expiresAt":9999999999999}}}}"#
        ),
    )
    .unwrap();
    let mut recs: Vec<serde_json::Value> = std::fs::read(store.join("slots.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    recs.push(serde_json::json!({
        "name": name, "id": id, "config_dir": slot, "adopted": false
    }));
    std::fs::write(
        store.join("slots.json"),
        serde_json::to_vec_pretty(&recs).unwrap(),
    )
    .unwrap();
    if make_default {
        std::fs::write(
            store.join("active-claude"),
            slot.to_string_lossy().as_bytes(),
        )
        .unwrap();
    }
}

/// The port out of the proxy's announcement line, wherever in it the address
/// sits. A stricter parser meant a reworded first line panicked the test BEFORE
/// it could kill the child, stranding one proxy per test.
fn parse_port(line: &str) -> Option<u16> {
    line.split_whitespace()
        .filter_map(|w| w.rsplit(':').next())
        .find_map(|p| p.trim().parse::<u16>().ok())
}

/// Start `swapdex proxy --port 0` and return (child, port) once it announces.
fn start_proxy(
    root: &std::path::Path,
    upstream: &str,
    extra: &[&str],
) -> (std::process::Child, u16) {
    start_proxy_with_env(root, upstream, extra, &[])
}

fn start_proxy_with_env(
    root: &std::path::Path,
    upstream: &str,
    extra: &[&str],
    env: &[(&str, &str)],
) -> (std::process::Child, u16) {
    let mut args = vec!["proxy", "--port", "0"];
    args.extend_from_slice(extra);
    let mut child = Command::new(bin())
        .args(&args)
        .env("SWAPDEX_ROOT", root)
        .env("SWAPDEX_UPSTREAM", upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        // Individual fixtures replace this with their fake usage endpoint.
        // Streaming/routing tests must not wait on external provider usage.
        .env("SWAPDEX_CURL", "/bin/false")
        .envs(env.iter().copied())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.as_mut().unwrap();
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while out.read(&mut b).unwrap_or(0) == 1 {
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    let line = String::from_utf8_lossy(&line).to_string();
    let port = parse_port(&line).unwrap_or_else(|| {
        child.kill().ok();
        child.wait().ok();
        panic!("proxy did not announce a port: {line}")
    });
    (child, port)
}

/// Post a turn through the proxy and read the body. Non-2xx is a normal answer
/// here (a real client sees the upstream's status verbatim), so the agent must not
/// treat it as an error.
fn post_through(port: u16, body: &str) -> String {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .header("authorization", "Bearer CLIENT-TOKEN")
        .header("content-type", "application/json")
        .send(body.as_bytes())
        .expect("proxy answered");
    let mut out = String::new();
    resp.body_mut()
        .as_reader()
        .read_to_string(&mut out)
        .unwrap();
    out
}

/// The old proxy answers for a moment longer after an update, and says to try again, which
/// Claude Code does.
fn status_after_an_update(port: u16, body: &str) -> u16 {
    for _ in 0..200 {
        let status = post_through_status(port, body);
        if status != 503 {
            return status;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    503
}

fn post_through_status(port: u16, body: &str) -> u16 {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    agent
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .header("authorization", "Bearer CLIENT-TOKEN")
        .header("content-type", "application/json")
        .send(body.as_bytes())
        .expect("proxy answered")
        .status()
        .as_u16()
}

/// Repoint the default account, the way `swapdex use <name>` does.
fn point_default_at(root: &std::path::Path, id: &str) {
    let store = root.join(".local/share/swapdex");
    let slot = store.join("slots").join(id);
    std::fs::write(
        store.join("active-claude"),
        slot.to_string_lossy().as_bytes(),
    )
    .unwrap();
}

/// The whole point of proxy mode: a conversation that is ALREADY running moves to
/// another account when the pointer changes. No restart, no resume - the next
/// turn simply carries the other account's token.
#[test]
fn a_running_session_follows_a_pointer_change_to_another_account() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "bureau", "bbbb2222", "AT-BUREAU", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());

    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);
    post_through(port, "{\"turn\":1}");
    // Mid-conversation: the user switches accounts.
    point_default_at(root.path(), "bbbb2222");
    post_through(port, "{\"turn\":2}");
    child.kill().ok();

    assert_eq!(
        auths(&sink),
        vec!["Bearer AT-RND".to_string(), "Bearer AT-BUREAU".to_string()],
        "the second turn of the same session was served by the newly chosen account"
    );
}

#[test]
fn proxy_injects_the_slots_token_and_streams_the_response_back() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "aaaa1111", "AT-SLOT", true);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());

    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);
    let body = post_through(port, "{\"model\":\"x\"}");
    child.kill().ok();

    assert!(
        body.contains("\"ok\":true"),
        "response streamed back: {body}"
    );
    assert_eq!(
        auths(&sink),
        vec!["Bearer AT-SLOT".to_string()],
        "the slot's token replaced the client's"
    );
}

/// After a switch the client still names the account the conversation started
/// with; the forwarded body must name the account whose token is serving it, or
/// the request contradicts itself.
#[test]
fn the_forwarded_body_names_the_account_actually_serving_the_turn() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "bureau", "bbbb2222", "AT-BUREAU", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());

    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);
    // The client's body carries rnd's identity, the way Claude wrote it.
    let turn = r#"{"model":"m","metadata":{"user_id":"{\"account_uuid\":\"uuid-of-rnd\"}"}}"#;
    post_through(port, turn);
    point_default_at(root.path(), "bbbb2222");
    post_through(port, turn);
    child.kill().ok();

    let seen = sink.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "two turns reached the upstream");
    assert!(
        seen[0].user_id.as_deref().unwrap().contains("uuid-of-rnd"),
        "turn 1 served by rnd keeps rnd's identity: {:?}",
        seen[0]
    );
    assert!(
        seen[1]
            .user_id
            .as_deref()
            .unwrap()
            .contains("uuid-of-bureau")
            && !seen[1].user_id.as_deref().unwrap().contains("uuid-of-rnd"),
        "turn 2 served by bureau carries bureau's identity: {:?}",
        seen[1]
    );
}

/// `serve --off` is an explicit, durable passthrough mode. It outranks a proxy
/// pin, survives a proxy restart and pruning, and a failed upstream request is
/// forwarded once with the client's auth and body identity untouched.
#[test]
fn claude_serve_off_is_durable_passthrough_and_beats_a_pin() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "bureau", "bbbb2222", "AT-BUREAU", false);
    let off = Command::new(bin())
        .args(["serve", "--off"])
        .env("SWAPDEX_ROOT", root.path())
        .output()
        .unwrap();
    assert!(off.status.success(), "serve --off failed: {off:?}");

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = refusing_claude_upstream(sink.clone());
    let body = r#"{"metadata":{"user_id":"{\"account_uuid\":\"uuid-of-rnd\"}"}}"#;
    let (mut first, port) = start_proxy(root.path(), &upstream, &["--auto", "--account", "bureau"]);
    assert_eq!(post_through_status(port, body), 401);
    first.kill().ok();
    first.wait().ok();

    // Pruning invalid account pointers must preserve the explicit off marker.
    swapdex::slots::Slots::open_for(&swapdex::paths::Paths::rooted(root.path()), "claude-code")
        .unwrap()
        .prune_serving();
    let marker = root.path().join(".local/share/swapdex/serving-claude");
    assert!(marker.exists(), "off was represented as pointer absence");

    let (mut restarted, port) =
        start_proxy(root.path(), &upstream, &["--auto", "--account", "bureau"]);
    assert_eq!(post_through_status(port, body), 401);
    restarted.kill().ok();
    restarted.wait().ok();

    let seen = sink.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "a failed passthrough was retried: {seen:?}");
    assert!(
        seen.iter().all(|r| r.auth == "Bearer CLIENT-TOKEN"),
        "managed auth overrode passthrough: {seen:?}"
    );
    assert!(
        seen.iter().all(|r| r
            .user_id
            .as_deref()
            .is_some_and(|id| id.contains("uuid-of-rnd") && !id.contains("uuid-of-bureau"))),
        "the client's body identity was substituted: {seen:?}"
    );
}

/// Serving state is independent of the account registry. Once passthrough was
/// explicitly selected, a corrupt registry and a pin naming no account must not
/// make the proxy look for a managed credential before it honours that choice.
#[test]
fn serve_off_works_with_no_readable_slots_and_a_missing_pin() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join(".local/share/swapdex");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join("serving-claude"), b"off").unwrap();
    std::fs::write(store.join("slots.json"), b"not json").unwrap();

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = ControlledUpstream::start({
        let sink = Arc::clone(&sink);
        move |mut request| {
            let auth = request
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut body = Vec::new();
            request.as_reader().read_to_end(&mut body).unwrap();
            let user_id = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["metadata"]["user_id"].as_str().map(str::to_string));
            sink.lock().unwrap().push(Seen { auth, user_id });
            let _ = request.respond(tiny_http::Response::from_string("{\"ok\":true}"));
        }
    });

    let (proxy, port) = start_proxy(root.path(), upstream.url(), &["--account", "missing"]);
    let proxy = ReapedChild::new(proxy);
    let body = r#"{"metadata":{"user_id":"client-body"}}"#;
    assert_eq!(post_through_status(port, body), 200);
    proxy.stop();
    upstream.close();

    let seen = sink.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        1,
        "passthrough was not a single attempt: {seen:?}"
    );
    assert_eq!(seen[0].auth, "Bearer CLIENT-TOKEN");
    assert_eq!(seen[0].user_id.as_deref(), Some("client-body"));
}

/// An unreadable or malformed state marker is not legacy pointer absence. The
/// proxy must fail the request locally instead of silently spending a managed
/// account, and must not retry that state-read failure upstream.
#[test]
fn unreadable_or_invalid_serving_state_never_uses_managed_auth() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = ControlledUpstream::start({
        let sink = Arc::clone(&sink);
        move |mut request| {
            let auth = request
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut body = Vec::new();
            request.as_reader().read_to_end(&mut body).ok();
            sink.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            let _ = request.respond(tiny_http::Response::from_string("unexpected"));
        }
    });
    let (proxy, port) = start_proxy(root.path(), upstream.url(), &[]);
    let proxy = ReapedChild::new(proxy);
    let marker = root.path().join(".local/share/swapdex/serving-claude");

    std::fs::write(&marker, [0xff]).unwrap();
    assert_eq!(post_through_status(port, "{}"), 502);
    std::fs::write(&marker, b"relative-marker").unwrap();
    assert_eq!(post_through_status(port, "{}"), 502);

    proxy.stop();
    upstream.close();
    assert!(
        sink.lock().unwrap().is_empty(),
        "a serving-state error reached managed upstream auth"
    );
}

/// The proxy may rotate from A to B, but spelling `serve A` again is a new
/// human decision even though the pointer text is byte-for-byte unchanged.
#[test]
fn repeating_the_same_explicit_account_resets_a_stale_rotation() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let reject_next_a = Arc::new(AtomicBool::new(true));
    let upstream = rotating_upstream(Arc::clone(&sink), reject_next_a);
    let (proxy, port) = start_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);

    assert_eq!(post_through_status(port, "{}"), 200);
    serve_as(root.path(), "a");
    assert_eq!(post_through_status(port, "{}"), 200);

    proxy.stop();
    upstream.close();
    assert_eq!(
        auths(&sink),
        ["Bearer AT-A", "Bearer AT-B", "Bearer AT-A"],
        "the repeated explicit choice lost to the old automatic rotation"
    );
}

/// The entire off -> on transition can happen between two requests. Observing
/// only pointer text would miss both writes and leave B in control.
#[test]
fn off_then_same_account_on_between_requests_resets_a_stale_rotation() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let reject_next_a = Arc::new(AtomicBool::new(true));
    let upstream = rotating_upstream(Arc::clone(&sink), reject_next_a);
    let (proxy, port) = start_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);

    assert_eq!(post_through_status(port, "{}"), 200);
    serve_off(root.path());
    serve_as(root.path(), "a");
    assert_eq!(post_through_status(port, "{}"), 200);

    proxy.stop();
    upstream.close();
    assert_eq!(
        auths(&sink),
        ["Bearer AT-A", "Bearer AT-B", "Bearer AT-A"],
        "off -> on between requests left the old rotation in control"
    );
}

/// A fake upstream whose FIRST answer reports the account spent, then answers
/// normally - the shape of hitting a limit mid-conversation.
fn fake_upstream_spent_once(sink: Arc<Mutex<Vec<Seen>>>) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        let mut first = true;
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut body = Vec::new();
            rq.as_reader().read_to_end(&mut body).ok();
            sink.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            let status = if first { "rejected" } else { "allowed" };
            first = false;
            let resp = tiny_http::Response::from_string("{\"ok\":true}").with_header(
                tiny_http::Header::from_bytes(
                    &b"anthropic-ratelimit-unified-status"[..],
                    status.as_bytes(),
                )
                .unwrap(),
            );
            let _ = rq.respond(resp);
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// --auto: when a turn comes back marked spent, the NEXT turn of the same session
/// continues on another account by itself. The spent turn still reaches the
/// client intact - rotation happens at the boundary, never mid-answer.
#[test]
fn auto_continues_the_session_on_another_account_when_one_is_spent() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "bureau", "bbbb2222", "AT-BUREAU", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream_spent_once(sink.clone());

    let (mut child, port) = start_proxy(root.path(), &upstream, &["--auto"]);
    let first = post_through(port, "{\"turn\":1}");
    let second = post_through(port, "{\"turn\":2}");
    child.kill().ok();

    assert!(
        first.contains("\"ok\":true"),
        "the spent turn still reached the client: {first}"
    );
    assert!(
        second.contains("\"ok\":true"),
        "second turn served: {second}"
    );
    assert_eq!(
        auths(&sink),
        vec!["Bearer AT-RND".to_string(), "Bearer AT-BUREAU".to_string()],
        "the session continued on the other account with no user action"
    );
}

/// Without --auto nothing rotates: a spent account keeps serving (and failing),
/// because moving accounts by itself is opt-in.
#[test]
fn without_auto_a_spent_account_is_not_rotated_away_from() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "bureau", "bbbb2222", "AT-BUREAU", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream_spent_once(sink.clone());

    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);
    post_through(port, "{\"turn\":1}");
    post_through(port, "{\"turn\":2}");
    child.kill().ok();

    assert_eq!(
        auths(&sink),
        vec!["Bearer AT-RND".to_string(), "Bearer AT-RND".to_string()],
        "no rotation without --auto"
    );
}

/// A stale slot login is refused by the API (401). That is not a quota problem,
/// so --auto must move the session on and the reason must be actionable rather
/// than a bare 401.
#[test]
fn auto_moves_on_when_an_accounts_login_is_refused() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "bureau", "bbbb2222", "AT-BUREAU", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    // First answer 401 (stale login), then serve normally.
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port_up = server.server_addr().to_ip().unwrap().port();
    let s2 = sink.clone();
    std::thread::spawn(move || {
        let mut first = true;
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut b = Vec::new();
            rq.as_reader().read_to_end(&mut b).ok();
            s2.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            let code = if first { 401 } else { 200 };
            first = false;
            let _ = rq.respond(
                tiny_http::Response::from_string("{}")
                    .with_status_code(tiny_http::StatusCode(code)),
            );
        }
    });

    let (mut child, port) = start_proxy(
        root.path(),
        &format!("http://127.0.0.1:{port_up}"),
        &["--auto"],
    );
    let first = post_through(port, "{\"turn\":1}");
    post_through(port, "{\"turn\":2}");
    child.kill().ok();

    assert!(
        !first.is_empty(),
        "the turn was re-served on another account instead of failing"
    );
    assert_eq!(
        auths(&sink),
        vec![
            "Bearer AT-RND".to_string(),
            "Bearer AT-BUREAU".to_string(),
            "Bearer AT-BUREAU".to_string()
        ],
        "a refused login re-serves the turn elsewhere, and stays out of the way after"
    );
}

/// A throttle 429 (x-should-retry, no unified headers - the real shape) is fixed
/// by waiting and retrying the SAME account, not by abandoning it. The client
/// sees the eventual success, never the throttle.
#[test]
fn a_throttled_turn_is_retried_on_the_same_account() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "bureau", "bbbb2222", "AT-BUREAU", false);
    let sink = Arc::new(Mutex::new(Vec::new()));

    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port_up = server.server_addr().to_ip().unwrap().port();
    let s2 = sink.clone();
    std::thread::spawn(move || {
        let mut first = true;
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut b = Vec::new();
            rq.as_reader().read_to_end(&mut b).ok();
            s2.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            let resp = if first {
                first = false;
                tiny_http::Response::from_string("{\"type\":\"error\"}")
                    .with_status_code(tiny_http::StatusCode(429))
                    .with_header(
                        tiny_http::Header::from_bytes(&b"x-should-retry"[..], &b"true"[..])
                            .unwrap(),
                    )
            } else {
                tiny_http::Response::from_string("{\"ok\":true}")
                    .with_status_code(tiny_http::StatusCode(200))
                    .with_header(
                        tiny_http::Header::from_bytes(&b"x-should-retry"[..], &b"false"[..])
                            .unwrap(),
                    )
            };
            let _ = rq.respond(resp);
        }
    });

    let (mut child, port) = start_proxy(
        root.path(),
        &format!("http://127.0.0.1:{port_up}"),
        &["--auto"],
    );
    let body = post_through(port, "{\"turn\":1}");
    child.kill().ok();

    assert!(
        body.contains("\"ok\":true"),
        "the client got the retried success, not the throttle: {body}"
    );
    assert_eq!(
        auths(&sink),
        vec!["Bearer AT-RND".to_string(), "Bearer AT-RND".to_string()],
        "retried on the SAME account - a throttle is not exhaustion"
    );
}

/// A 429 that is NOT a passing throttle (no retry hint) is the wall: --auto must
/// continue the session on another account. Before this, a 429 carried no unified
/// headers, so nothing marked the account spent and the user stayed stuck on it.
#[test]
fn auto_continues_the_session_when_a_turn_is_rate_limited() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "bureau", "bbbb2222", "AT-BUREAU", false);
    let sink = Arc::new(Mutex::new(Vec::new()));

    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port_up = server.server_addr().to_ip().unwrap().port();
    let s2 = sink.clone();
    std::thread::spawn(move || {
        let mut first = true;
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut b = Vec::new();
            rq.as_reader().read_to_end(&mut b).ok();
            s2.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            // A hard 429: no x-should-retry, so it is the wall, not a throttle.
            let resp = if first {
                first = false;
                tiny_http::Response::from_string(
                    "{\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\"}}",
                )
                .with_status_code(tiny_http::StatusCode(429))
            } else {
                tiny_http::Response::from_string("{\"ok\":true}")
            };
            let _ = rq.respond(resp);
        }
    });

    let (mut child, port) = start_proxy(
        root.path(),
        &format!("http://127.0.0.1:{port_up}"),
        &["--auto"],
    );
    let first = post_through(port, "{\"turn\":1}");
    post_through(port, "{\"turn\":2}");
    child.kill().ok();

    assert!(
        first.contains("\"ok\":true"),
        "the client never saw the rate limit - the turn was re-served elsewhere: {first}"
    );
    assert_eq!(
        auths(&sink),
        vec![
            "Bearer AT-RND".to_string(),
            "Bearer AT-BUREAU".to_string(),
            "Bearer AT-BUREAU".to_string()
        ],
        "turn 1 hit the wall on rnd and was immediately re-served by bureau, \
         which then serves turn 2 as well"
    );
}

/// Rotation must not hand the session to a slot that was never signed into - that
/// just fails the next turn. Here only "rnd" (spent) and "fresh" have logins;
/// "empty" has none, so it must be skipped even though it is listed first.
#[test]
fn rotation_skips_a_slot_that_has_no_login() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    // A slot in the registry with NO credential file at all.
    let store = root.path().join(".local/share/swapdex");
    let empty = store.join("slots").join("cccc3333");
    std::fs::create_dir_all(&empty).unwrap();
    let mut recs: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(store.join("slots.json")).unwrap()).unwrap();
    recs.push(serde_json::json!({
        "name": "empty", "id": "cccc3333", "config_dir": empty, "adopted": false
    }));
    std::fs::write(
        store.join("slots.json"),
        serde_json::to_vec_pretty(&recs).unwrap(),
    )
    .unwrap();
    seed_slot(root.path(), "fresh", "dddd4444", "AT-FRESH", false);

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream_spent_once(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &["--auto"]);
    post_through(port, "{\"turn\":1}");
    post_through(port, "{\"turn\":2}");
    child.kill().ok();

    assert_eq!(
        auths(&sink),
        vec!["Bearer AT-RND".to_string(), "Bearer AT-FRESH".to_string()],
        "the loginless slot was skipped in favour of one that can actually serve"
    );
}

/// A disabled account is one the user said not to pick automatically, so
/// rotation must skip it - while an explicit priority decides who is reached for
/// first among the rest.
#[test]
fn rotation_skips_disabled_accounts_and_follows_priority() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "skipme", "bbbb2222", "AT-SKIP", false);
    seed_slot(root.path(), "wanted", "cccc3333", "AT-WANTED", false);
    // skipme is out of rotation; wanted is ranked ahead of everything else.
    std::fs::write(
        root.path().join(".local/share/swapdex/settings.json"),
        br#"{"disabled":["skipme"],"priority":["wanted"]}"#,
    )
    .unwrap();

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream_spent_once(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &["--auto"]);
    post_through(port, "{\"turn\":1}");
    post_through(port, "{\"turn\":2}");
    child.kill().ok();

    let seen = auths(&sink);
    assert!(
        !seen.iter().any(|a| a.contains("AT-SKIP")),
        "the disabled account was never picked: {seen:?}"
    );
    assert!(
        seen.contains(&"Bearer AT-WANTED".to_string()),
        "the ranked account was reached for first: {seen:?}"
    );
}

/// A stand-in for curl that answers the usage endpoint: the account whose token
/// matches is reported near its limit, everyone else comfortably below. `quota`
/// shells out and reads the body followed by the status code on the last line,
/// so the fixture matches that shape exactly.
fn fake_curl(root: &std::path::Path, full_token: &str) -> std::path::PathBuf {
    let dir = root.join("fakebin");
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("curl");
    executable(
        &f,
        format!(
            "#!/bin/sh\ncfg=$(cat)\nif echo \"$cfg\" | grep -q '{full_token}'; then\n\
             printf '{{\"five_hour\":{{\"utilization\":99.0}}}}\\n200'\n\
             else\n\
             printf '{{\"five_hour\":{{\"utilization\":4.0}}}}\\n200'\n\
             fi\n"
        ),
    );
    f
}

/// With a threshold set, an account measured at or past it does not get the next
/// turn at all - the conversation steps across BEFORE anything is refused, so no
/// turn is ever spent discovering the wall.
#[test]
fn a_threshold_steps_off_before_the_account_refuses() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "nearly", "aaaa1111", "AT-NEARLY", true);
    seed_slot(root.path(), "fresh", "bbbb2222", "AT-FRESH", false);
    let curl = fake_curl(root.path(), "AT-NEARLY");
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());

    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0", "--auto", "--threshold", "0.98"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM", &upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", &curl)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let port = {
        let out = child.stdout.as_mut().unwrap();
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while out.read(&mut b).unwrap_or(0) == 1 {
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
        }
        String::from_utf8_lossy(&line)
            .rsplit(':')
            .next()
            .and_then(|p| p.trim().parse::<u16>().ok())
            .expect("port")
    };

    post_through(port, "{\"turn\":1}");
    child.kill().ok();
    child.wait().ok(); // reap it, so the test leaves no zombie behind

    assert_eq!(
        auths(&sink),
        vec!["Bearer AT-FRESH".to_string()],
        "the near-limit account never served a turn: it was stepped over"
    );
}

fn assert_subpercent_threshold_routes(pinned: bool, consume_first: bool) {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "nearly", "aaaa1111", "AT-NEARLY", true);
    seed_slot(root.path(), "fresh", "bbbb2222", "AT-FRESH", false);
    let paths = swapdex::paths::Paths::rooted(root.path());
    swapdex::settings::save(
        &paths,
        &swapdex::settings::Settings {
            proxy_threshold: (!pinned).then_some(0.005),
            proxy_strategy: Some(
                if consume_first {
                    "consume-first"
                } else {
                    "roomiest"
                }
                .into(),
            ),
            ..Default::default()
        },
    )
    .unwrap();
    let curl = fake_curl(root.path(), "AT-NEARLY");
    let script = std::fs::read_to_string(&curl)
        .unwrap()
        .replace("99.0", "1.0")
        .replace("4.0", "0.1");
    executable(&curl, script);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.to_string());
        sink.lock().unwrap().push(auth);
        request
            .respond(tiny_http::Response::from_string("{\"ok\":true}"))
            .unwrap();
    });
    let extra: &[&str] = if pinned {
        &["--auto", "--threshold", "0.005"]
    } else {
        &["--auto"]
    };
    let curl_value = curl.to_string_lossy().into_owned();
    let (child, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        extra,
        &[("SWAPDEX_CURL", &curl_value)],
    );
    let proxy = ReapedChild::new(child);
    post_through(port, "{\"turn\":1}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    let expected = if consume_first {
        "Bearer AT-FRESH"
    } else {
        "Bearer AT-NEARLY"
    };
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Some(expected.to_string())],
        "0.5% threshold, pinned={pinned}, consume_first={consume_first}: {output}"
    );
    assert!(
        output.contains("at 0.5% used"),
        "threshold display differs: {output}"
    );
    if !consume_first {
        assert!(
            !output.contains("every account is refusing turns"),
            "a 10-point movement margin is not a provider refusal: {output}"
        );
        assert!(
            output.contains("no eligible alternative account"),
            "{output}"
        );
    }
}

#[test]
fn a_saved_subpercent_threshold_rotates_at_the_configured_value() {
    assert_subpercent_threshold_routes(false, true);
}

#[test]
fn a_pinned_subpercent_threshold_rotates_at_the_configured_value() {
    assert_subpercent_threshold_routes(true, true);
}

#[test]
fn a_threshold_movement_margin_does_not_claim_healthy_accounts_are_refusing() {
    assert_subpercent_threshold_routes(false, false);
}

/// A missing reading must not disappear from the evidence for "every account".
#[test]
fn a_threshold_corner_keeps_unmeasured_alternatives_in_its_diagnosis() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "nearly", "aaaa1111", "AT-NEARLY", true);
    seed_slot(root.path(), "full", "bbbb2222", "AT-FULL", false);
    seed_slot(root.path(), "unknown", "cccc3333", "AT-UNKNOWN", false);
    let curl = fake_curl(root.path(), "AT-UNKNOWN");
    let script = std::fs::read_to_string(&curl)
        .unwrap()
        .replace("99.0", "null")
        .replace("4.0", "99.0");
    executable(&curl, script);
    let upstream = ControlledUpstream::start(|request| {
        request
            .respond(tiny_http::Response::from_string("{}"))
            .unwrap();
    });
    let (child, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto", "--threshold", "0.98"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(child);
    post_through(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert!(
        !output.contains("every account is past the threshold"),
        "{output}"
    );
    assert!(
        output.contains("no eligible alternative account"),
        "{output}"
    );
}

/// One refusal cannot establish what a disabled alternative would have done.
#[test]
fn a_refusal_corner_does_not_count_a_disabled_account_as_refusing() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    seed_slot(root.path(), "disabled", "bbbb2222", "AT-DISABLED", false);
    let paths = swapdex::paths::Paths::rooted(root.path());
    swapdex::settings::save(
        &paths,
        &swapdex::settings::Settings {
            disabled: vec!["disabled".into()],
            fallback_model: Some("claude-sonnet-5".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let curl = fake_curl(root.path(), "UNUSED");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.to_string())
            .unwrap();
        sink.lock().unwrap().push(auth);
        request
            .respond(tiny_http::Response::from_string("{}").with_status_code(403))
            .unwrap();
    });
    let (child, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(child);
    for _ in 0..2 {
        post_through(port, r#"{"model":"claude-opus-5","messages":[]}"#);
    }
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["Bearer AT-ONE", "Bearer AT-ONE"]
    );
    assert!(
        !output.contains("every account is refusing turns"),
        "{output}"
    );
    assert!(
        output.contains("one: no other account can serve this turn"),
        "{output}"
    );
    // It accepts no login, so another model would not get further.
    assert!(!output.contains("asking for"), "{output}");
}

#[test]
fn invalid_proxy_thresholds_fail_before_a_listener_is_started() {
    for value in ["0", "-0.1", "1.01", "NaN", "inf", "-inf"] {
        let root = tempfile::tempdir().unwrap();
        let child = Command::new(bin())
            .args(["proxy", "--port", "0", &format!("--threshold={value}")])
            .env("SWAPDEX_ROOT", root.path())
            .env("SWAPDEX_UPSTREAM", "http://127.0.0.1:1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut child = ReapedChild::new(child);
        let marker = root.path().join(".local/share/swapdex/proxy");
        let child = child.0.as_mut().unwrap();
        assert!(
            exits_by_itself(child, &marker),
            "proxy accepted invalid threshold {value} and kept running"
        );
        assert_eq!(
            child.wait().unwrap().code(),
            Some(2),
            "invalid threshold {value}"
        );
        assert!(!marker.exists());
    }
}

/// A quota read happens outside the choice lock and may take long enough for a
/// human to turn managed serving off. The old request must stop rather than
/// repeatedly reselecting the now-inapplicable account or forwarding its token.
#[test]
fn serving_off_during_a_blocked_preemptive_choice_exits_without_forwarding() {
    struct ReleaseOnDrop(std::path::PathBuf);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            std::fs::write(&self.0, b"release").ok();
        }
    }

    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    let started = root.path().join("measurement-started");
    let release = root.path().join("measurement-release");
    let _release_on_drop = ReleaseOnDrop(release.clone());
    let curl = root.path().join("blocking-curl");
    executable(&curl, format!(
            "#!/bin/sh\ncat >/dev/null\n: > '{}'\nwhile [ ! -e '{}' ]; do sleep 0.01; done\nprintf '{{\"five_hour\":{{\"utilization\":99.0}}}}\\n200'\n",
            started.display(),
            release.display()
        ));

    let forwarded = Arc::new(AtomicBool::new(false));
    let saw_forward = Arc::clone(&forwarded);
    let upstream = ControlledUpstream::start(move |request| {
        saw_forward.store(true, Ordering::SeqCst);
        request
            .respond(tiny_http::Response::from_string("{\"ok\":true}"))
            .ok();
    });
    let curl_value = curl.to_string_lossy().into_owned();
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto", "--threshold", "0.98"],
        &[("SWAPDEX_CURL", curl_value.as_str())],
    );
    let proxy = ReapedChild::new(proxy);
    let request = std::thread::spawn(move || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let mut response = agent
            .post(format!("http://127.0.0.1:{port}/v1/messages"))
            .header("authorization", "Bearer CLIENT-TOKEN")
            .header("content-type", "application/json")
            .send(b"{\"turn\":1}".as_slice())
            .expect("proxy answered");
        let status = response.status().as_u16();
        let mut body = String::new();
        response
            .body_mut()
            .as_reader()
            .read_to_string(&mut body)
            .unwrap();
        (status, body)
    });
    let deadline = std::time::Instant::now() + PATIENCE;
    while !started.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if !started.exists() {
        std::fs::write(&release, b"release").ok();
        let _ = request.join();
        proxy.stop();
        upstream.close();
        panic!("the quota fixture never blocked account selection");
    }

    swapdex::slots::Slots::open(&swapdex::paths::Paths::rooted(root.path()))
        .unwrap()
        .set_serving_off()
        .unwrap();
    std::fs::write(&release, b"release").unwrap();
    let (status, response_body) = request.join().unwrap();
    let output = proxy.stop_with_stdout();
    upstream.close();

    assert_eq!(status, 502, "{output}");
    assert!(!forwarded.load(Ordering::SeqCst), "{output}");
    assert!(
        response_body.contains("serving changed to passthrough"),
        "{response_body}"
    );
}

/// When swapdex has no usable login to offer, it must get out of the way: the
/// turn goes upstream with the CLIENT's own Authorization, which is what Claude
/// would have sent with no proxy at all. Being unable to help is not a reason to
/// break the tool.
#[test]
fn an_unusable_selected_account_does_not_send_the_clients_other_login() {
    let root = tempfile::tempdir().unwrap();
    // A slot in the registry whose credential is unreadable - and a second one
    // that IS readable, because a proxy able to read nothing at all now refuses
    // to start rather than answer every turn with the client's own login and
    // never say so. The account under test is the one the pointer names.
    seed_slot(root.path(), "healthy", "bbbb2222", "AT-HEALTHY", false);
    let store = root.path().join(".local/share/swapdex");
    let slot = store.join("slots").join("aaaa1111");
    std::fs::create_dir_all(&slot).unwrap();
    std::fs::write(slot.join(".credentials.json"), b"not json").unwrap();
    let mut recs: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(store.join("slots.json")).unwrap()).unwrap();
    recs.push(serde_json::json!({
        "name": "broken", "id": "aaaa1111", "config_dir": slot, "adopted": false
    }));
    std::fs::write(
        store.join("slots.json"),
        serde_json::to_vec_pretty(&recs).unwrap(),
    )
    .unwrap();
    std::fs::write(
        store.join("active-claude"),
        slot.to_string_lossy().as_bytes(),
    )
    .unwrap();

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);
    let body = post_through(port, "{\"turn\":1}");
    child.kill().ok();
    child.wait().ok();

    assert!(body.contains("swapdex_proxy_error"), "{body}");
    assert!(
        auths(&sink).is_empty(),
        "no credential was authorized to serve"
    );
}

/// An expired slot token is stepped over BEFORE the request goes out: sending it
/// would earn a 401 that nothing here can fix, so the client's own login is used
/// instead and the turn succeeds.
#[test]
fn an_expired_slot_token_never_reaches_upstream() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join(".local/share/swapdex");
    let slot = store.join("slots").join("aaaa1111");
    std::fs::create_dir_all(&slot).unwrap();
    // Signed in once, long ago: readable, and long past its expiry.
    std::fs::write(
        slot.join(".credentials.json"),
        br#"{"claudeAiOauth":{"accessToken":"AT-STALE","expiresAt":1}}"#,
    )
    .unwrap();
    std::fs::write(
        store.join("slots.json"),
        format!(
            r#"[{{"name":"lapsed","id":"aaaa1111","config_dir":"{}","adopted":false}}]"#,
            slot.display()
        ),
    )
    .unwrap();
    std::fs::write(
        store.join("active-claude"),
        slot.to_string_lossy().as_bytes(),
    )
    .unwrap();

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);
    let body = post_through(port, "{\"turn\":1}");
    child.kill().ok();
    child.wait().ok();

    assert!(body.contains("swapdex_proxy_error"), "{body}");
    let seen = auths(&sink);
    assert!(
        !seen.iter().any(|a| a.contains("AT-STALE")),
        "the lapsed token was never sent: {seen:?}"
    );
    assert!(
        seen.is_empty(),
        "no implicit client-account fallback: {seen:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_stale_claude_slot_uses_its_verified_native_login_without_copying_or_refreshing() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "selected", "selected-slot", "OLD-ACCESS", true);
    let slot = root.path().join(".local/share/swapdex/slots/selected-slot");
    let native = root.path().join(".claude");
    std::fs::create_dir_all(&native).unwrap();
    let identity = br#"{"oauthAccount":{"accountUuid":"same-user","organizationUuid":"same-org"}}"#;
    std::fs::write(slot.join(".claude.json"), identity).unwrap();
    std::fs::write(root.path().join(".claude.json"), identity).unwrap();
    // The default CLI's identity lives beside .claude, not inside it.
    let old = br#"{"claudeAiOauth":{"accessToken":"OLD-ACCESS","refreshToken":"OLD-REFRESH","expiresAt":1}}"#;
    let live = br#"{"claudeAiOauth":{"accessToken":"NATIVE-ACCESS","refreshToken":"NATIVE-REFRESH","expiresAt":9999999999999}}"#;
    std::fs::write(slot.join(".credentials.json"), old).unwrap();
    std::fs::write(native.join(".credentials.json"), live).unwrap();

    let fake_cli = root.path().join("claude");
    std::os::unix::fs::symlink("/bin/sh", &fake_cli).unwrap();
    let cli = Command::new(&fake_cli)
        .args(["-c", "read _"])
        .stdin(std::process::Stdio::piped())
        .env("HOME", root.path())
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("CLAUDE_CODE_OAUTH_TOKEN")
        .spawn()
        .unwrap();
    let pid = cli.id();
    let _cli = ReapedChild::new(cli);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        != "claude"
    {
        assert!(
            std::time::Instant::now() < deadline,
            "fake native process did not become ready"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let calls = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&calls);
    let upstream = ControlledUpstream::start(move |rq| {
        let auth = rq
            .headers()
            .iter()
            .find(|h| h.field.equiv("authorization"))
            .map(|h| h.value.as_str().to_owned())
            .unwrap_or_default();
        sink.lock().unwrap().push(auth);
        rq.respond(tiny_http::Response::from_string("{\"ok\":true}"))
            .unwrap();
    });
    let curl = root.path().join("curl-no-oauth");
    executable(
        &curl,
        r#"#!/bin/sh
config=$(cat)
case "$config" in
  *'/oauth/token'*) printf x >> "$SWAPDEX_ROOT/oauth-calls" ;;
esac
printf '%s\n' '{}' '400'
"#,
    );
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &[],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    assert!(post_through(port, "{}").contains("\"ok\":true"));
    assert_eq!(*calls.lock().unwrap(), vec!["Bearer NATIVE-ACCESS"]);
    assert_eq!(std::fs::read(slot.join(".credentials.json")).unwrap(), old);
    assert_eq!(
        std::fs::read(native.join(".credentials.json")).unwrap(),
        live
    );
    assert!(!root.path().join("oauth-calls").exists());

    let list = Command::new(bin())
        .args(["ls", "--json"])
        .env("SWAPDEX_ROOT", root.path())
        .output()
        .unwrap();
    assert!(list.status.success());
    let rows: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let row = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "selected")
        .unwrap();
    assert!(
        !row["warning"]
            .as_str()
            .unwrap_or_default()
            .contains("expired"),
        "{row}"
    );
    assert_eq!(row["renewal_owner"]["claude-code"], "native");
    proxy.stop();
    upstream.close();
}

/// A slot served by a verified native login is that login, for its deadline as
/// for its bearer. `ls` read the end from the slot's own stale copy: it said
/// "login ended" while the native sign-in serving every turn had weeks left,
/// and would have missed that sign-in's own end.
#[cfg(target_os = "linux")]
#[test]
fn a_slot_served_by_its_native_login_is_given_that_logins_end() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "selected", "selected-slot", "OLD-ACCESS", true);
    let slot = root.path().join(".local/share/swapdex/slots/selected-slot");
    let native = root.path().join(".claude");
    std::fs::create_dir_all(&native).unwrap();
    // An account no other test here uses, since native logins are matched by
    // identity across every running process.
    let identity =
        br#"{"oauthAccount":{"accountUuid":"login-end-user","organizationUuid":"login-end-org"}}"#;
    std::fs::write(slot.join(".claude.json"), identity).unwrap();
    std::fs::write(root.path().join(".claude.json"), identity).unwrap();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let day = 86_400_000i64;
    let credential = |access: &str, expires: i64, end: i64| {
        serde_json::to_vec(&serde_json::json!({"claudeAiOauth":{
            "accessToken": access, "refreshToken": "R", "expiresAt": expires,
            "refreshTokenExpiresAt": end}}))
        .unwrap()
    };
    // The slot's copy is past its end; the native login is the one in use.
    std::fs::write(
        slot.join(".credentials.json"),
        credential("OLD-ACCESS", 1, now_ms - 3_600_000),
    )
    .unwrap();
    let native_ending = |end: i64| {
        std::fs::write(
            native.join(".credentials.json"),
            credential("NATIVE-ACCESS", now_ms + 6 * 3_600_000, end),
        )
        .unwrap();
    };

    let fake_cli = root.path().join("claude");
    std::os::unix::fs::symlink("/bin/sh", &fake_cli).unwrap();
    let cli = Command::new(&fake_cli)
        .args(["-c", "read _"])
        .stdin(std::process::Stdio::piped())
        .env("HOME", root.path())
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("CLAUDE_CODE_OAUTH_TOKEN")
        .spawn()
        .unwrap();
    let pid = cli.id();
    let _cli = ReapedChild::new(cli);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        != "claude"
    {
        assert!(
            std::time::Instant::now() < deadline,
            "fake native process did not become ready"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let row = || -> serde_json::Value {
        let list = Command::new(bin())
            .args(["ls", "--json"])
            .env("SWAPDEX_ROOT", root.path())
            .output()
            .unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "selected")
            .unwrap()
            .clone()
    };

    native_ending(now_ms + 20 * day);
    let healthy = row();
    assert_eq!(
        healthy["renewal_owner"]["claude-code"], "native",
        "{healthy}"
    );
    assert!(
        !healthy["warning"]
            .as_str()
            .unwrap_or_default()
            .contains("login end"),
        "the stale copy's end was reported for a native login with weeks left: {healthy}"
    );
    let doctor = Command::new(bin())
        .args(["doctor"])
        .env("SWAPDEX_ROOT", root.path())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        !said
            .lines()
            .any(|l| l.starts_with("slot:selected") && l.contains("login end")),
        "doctor reports the stale copy's end:\n{said}"
    );

    native_ending(now_ms + 2 * day);
    let ending = row();
    assert!(
        ending["warning"]
            .as_str()
            .unwrap_or_default()
            .contains("login ends"),
        "the native login's own end is not named: {ending}"
    );
}

/// Exhausting the managed accounts must surface failure without silently billing
/// the unrelated login the client supplied.
#[test]
fn all_accounts_refused_does_not_authorize_the_clients_own_login() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let sink = Arc::new(Mutex::new(Vec::new()));

    // Upstream refuses the managed token (401) and accepts the client's own.
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port_up = server.server_addr().to_ip().unwrap().port();
    let s2 = sink.clone();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut b = Vec::new();
            rq.as_reader().read_to_end(&mut b).ok();
            let refused = auth.contains("AT-ONE");
            s2.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            let resp = if refused {
                tiny_http::Response::from_string("{}").with_status_code(tiny_http::StatusCode(401))
            } else {
                tiny_http::Response::from_string("{\"ok\":true}")
            };
            let _ = rq.respond(resp);
        }
    });

    let (mut child, port) = start_proxy(
        root.path(),
        &format!("http://127.0.0.1:{port_up}"),
        &["--auto"],
    );
    let body = post_through(port, "{\"turn\":1}");
    child.kill().ok();
    child.wait().ok();

    assert!(!body.contains("\"ok\":true"), "{body}");
    assert!(
        !auths(&sink).contains(&"Bearer CLIENT-TOKEN".to_string()),
        "unselected client login was sent: {:?}",
        auths(&sink)
    );
}

/// Two accounts either side of the threshold must not trade the session back and
/// forth: after a pre-emptive move, the next turns stay put until the cooldown
/// passes. Every hop costs the prompt cache, so a flapping proxy is worse than a
/// slightly full account.
#[test]
fn a_preemptive_move_does_not_flap_between_two_full_accounts() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "first", "aaaa1111", "AT-FIRST", true);
    seed_slot(root.path(), "second", "bbbb2222", "AT-SECOND", false);
    // Both accounts read as near their limit, which is exactly the shape that
    // makes a naive threshold switch oscillate.
    let dir = root.path().join("fakebin");
    std::fs::create_dir_all(&dir).unwrap();
    let curl = dir.join("curl");
    executable(
        &curl,
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"five_hour\":{\"utilization\":99.0}}\\n200'\n",
    );

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0", "--auto", "--threshold", "0.98"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM", &upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", &curl)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let port = {
        let out = child.stdout.as_mut().unwrap();
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while out.read(&mut b).unwrap_or(0) == 1 {
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
        }
        String::from_utf8_lossy(&line)
            .rsplit(':')
            .next()
            .and_then(|p| p.trim().parse::<u16>().ok())
            .expect("port")
    };

    for _ in 0..4 {
        post_through(port, "{\"t\":1}");
    }
    child.kill().ok();
    child.wait().ok();

    // Whatever it settled on, it must have stayed there: at most one change of
    // account across four turns.
    let seen = auths(&sink);
    let hops = seen.windows(2).filter(|w| w[0] != w[1]).count();
    assert!(
        hops <= 1,
        "the session should not bounce between accounts, saw {hops} changes: {seen:?}"
    );
}

/// The UI marks the account that is actually taking turns, so the proxy has to
/// record it: after a rotation the pointer and the server differ, and a marker
/// showing the pointer sits on an account that cannot serve.
#[test]
fn the_proxy_records_which_account_is_serving() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "spare", "bbbb2222", "AT-SPARE", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    // The first account is spent; the turn moves to the other one.
    let upstream = fake_upstream_spent_once(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &["--auto"]);

    post_through(port, "{\"t\":1}");
    let serving = root.path().join(".local/share/swapdex/proxy-serving");
    let first = std::fs::read_to_string(&serving).unwrap_or_default();
    assert_eq!(first.trim(), "rnd", "it starts on the pointed-at account");

    post_through(port, "{\"t\":2}");
    let after = std::fs::read_to_string(&serving).unwrap_or_default();
    child.kill().ok();
    child.wait().ok();
    assert_eq!(
        after.trim(),
        "spare",
        "after rotating, the record follows the account actually serving"
    );
}

/// Updating swapdex does not update a proxy that is already running, so a fix can
/// be installed, verified, and still not be what answers the next request. The
/// marker records which build is serving, and --ensure replaces an outdated one on
/// the SAME port - sessions already point there.
#[test]
fn ensure_replaces_a_proxy_from_an_older_build() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);

    let marker = root.path().join(".local/share/swapdex/proxy");
    let before = std::fs::read_to_string(&marker).unwrap();
    let mut parts = before.split_whitespace();
    let pid: i32 = parts.next().unwrap().parse().unwrap();
    assert_eq!(
        parts.next().unwrap().parse::<u16>().unwrap(),
        port,
        "the marker carries the port"
    );
    assert!(
        parts.next().is_some_and(|b| !b.is_empty()),
        "and which build is serving: {before}"
    );

    // Pretend it is an older build.
    std::fs::write(&marker, format!("{pid} {port} 0.0.0-old\n")).unwrap();
    let _stops = StopsMarkedProxy(root.path().to_path_buf());
    let out = ensured(root.path(), || {
        output_of_a_launch(
            Command::new(bin())
                .args(["proxy", "--ensure"])
                .env("SWAPDEX_ROOT", root.path())
                .env("SWAPDEX_UPSTREAM", &upstream)
                .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
                .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
        )
    });
    let printed: u16 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("a port was printed");
    assert_eq!(printed, port, "the replacement keeps the port sessions use");

    let after = std::fs::read_to_string(&marker).unwrap();
    let new_pid: i32 = after.split_whitespace().next().unwrap().parse().unwrap();
    assert_ne!(new_pid, pid, "it is a different process: {after}");
    assert!(
        !after.contains("0.0.0-old"),
        "and the current build: {after}"
    );

    child.kill().ok();
    child.wait().ok();
}

/// The port may go to something else the moment the old proxy lets go of it. The
/// next one then says so at once, instead of naming that port to every launch for
/// as long as it would wait for an old proxy.
#[test]
fn a_port_lost_to_something_else_is_not_waited_for() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    // Any process that has come and gone.
    let mut gone = Command::new(bin())
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    gone.wait().unwrap();
    let proxy = Command::new(bin())
        .args(["proxy", "--port", &port.to_string()])
        .args(["--after", &gone.id().to_string()])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM", "http://127.0.0.1:9")
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut proxy = ReapedChild::new(proxy);
    let child = proxy.0.as_mut().unwrap();
    wait_until("it gave up", || child.try_wait().unwrap().is_some());
    let mut said = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    assert!(said.contains("cannot bind"), "{said}");
    assert!(!root.path().join(".local/share/swapdex/proxy").exists());
}

/// An upstream whose first answer comes in two parts, the second one when
/// `finish` is set. Every other request is answered at once.
fn upstream_finishing_its_first_answer_on(finish: Arc<AtomicBool>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for (turn, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { continue };
            let finish = finish.clone();
            std::thread::spawn(move || {
                use std::io::Write as _;
                let _ = read_http_request(&mut stream);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n6\r\nfirst \r\n",
                );
                let _ = stream.flush();
                if turn == 0 {
                    wait_until("the test let the answer finish", || {
                        finish.load(Ordering::SeqCst)
                    });
                }
                let _ = stream.write_all(b"6\r\nsecond\r\n0\r\n\r\n");
            });
        }
    });
    upstream
}

/// An upgrade reaches a running proxy when the next `claude` starts, and by then
/// another session may be in the middle of an answer. The old proxy finishes it
/// before it lets go of the port. The new one could not bind meanwhile and gave
/// up: that launch failed, and once the answer was done nothing listened on the
/// port the open sessions use.
#[test]
fn an_upgrade_during_an_answer_keeps_the_port_served() {
    for tool in ["claude-code", "codex"] {
        let root = tempfile::tempdir().unwrap();
        if tool == "codex" {
            seed_codex_slot(root.path(), "one", "aaaa1111", "AT-ONE", "acct-one", true);
        } else {
            seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
        }
        let finish = Arc::new(AtomicBool::new(false));
        let upstream = upstream_finishing_its_first_answer_on(finish.clone());
        let (child, port) = if tool == "codex" {
            start_codex_proxy(root.path(), &upstream, &[])
        } else {
            start_proxy(root.path(), &upstream, &[])
        };
        let old = child.id();
        // Reaped as soon as it exits, as init would a detached proxy.
        let reaper = std::thread::spawn(move || {
            let mut child = child;
            let _ = child.wait();
        });
        let short = if tool == "codex" { "codex" } else { "claude" };
        let turn = move || {
            if tool == "codex" {
                post_codex_turn(port)
            } else {
                let body = post_through(port, "{}");
                (200, body)
            }
        };
        let first = std::thread::spawn(turn);
        let paths = swapdex::paths::Paths::rooted(root.path());
        let marker = swapdex::shim::proxy_marker_for(&paths, tool);
        let ensure = || {
            output_of_a_launch(
                Command::new(bin())
                    .args(["proxy", "--ensure", "--tool", short])
                    .env("SWAPDEX_ROOT", root.path())
                    .env("SWAPDEX_UPSTREAM", &upstream)
                    .env("SWAPDEX_UPSTREAM_CODEX", &upstream)
                    .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
                    .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
                    .env("SWAPDEX_CURL", "/bin/false"),
            )
        };
        // Wait for the answer to be under way, then make the proxy an older build.
        let serving = root.path().join(format!(
            ".local/share/swapdex/proxy-serving{}",
            if tool == "codex" { "-codex" } else { "" }
        ));
        wait_until("the first turn is being answered", || serving.exists());
        make_older(&marker);

        let _stops = StopsMarkedProxy(root.path().to_path_buf());
        let launched = ensure();
        let again = ensure();
        let usage_route = swapdex::proxy::usage_port_for(&paths, tool);
        finish.store(true, Ordering::SeqCst);
        let (_, answer) = first.join().unwrap();
        reaper.join().unwrap();

        for out in [launched, again] {
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                port.to_string(),
                "{tool}: a launch during the answer is given the port: {out:?}"
            );
        }
        // A Codex window reads the address for its usage once, when it starts.
        let expected = port.checked_add(10_000).filter(|_| tool == "codex");
        assert_eq!(usage_route, expected, "{tool}");
        assert!(answer.contains("second"), "{tool}: it was cut: {answer}");
        wait_until("the new proxy serves the port", || {
            swapdex::proxy::running_proxy_for(&paths, tool)
                .is_some_and(|(pid, _, _)| pid != old as i32)
                && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        assert_eq!(turn().0, 200, "{tool}");
        if let Some((pid, _, _)) = swapdex::proxy::running_proxy_for(&paths, tool) {
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
    }
}

/// A proxy on `root` that nobody waits for with `wait`, as a detached one.
struct Detached {
    pid: i32,
    port: u16,
    reaper: Option<std::thread::JoinHandle<()>>,
}

impl Detached {
    fn start(root: &std::path::Path, upstream: &str, how: &[&str]) -> Self {
        let (mut child, port) = start_proxy(root, upstream, how);
        let pid = child.id() as i32;
        let reaper = Some(std::thread::spawn(move || {
            let _ = child.wait();
        }));
        Detached { pid, port, reaper }
    }

    fn signal(&self, signal: i32) {
        unsafe { libc::kill(self.pid, signal) };
    }

    fn end(&mut self, signal: i32) {
        self.signal(signal);
        self.reaper.take().unwrap().join().unwrap();
    }

    fn runs(&self) -> bool {
        unsafe { libc::kill(self.pid, 0) == 0 }
    }
}

impl Drop for Detached {
    fn drop(&mut self) {
        if self.reaper.is_some() {
            self.end(libc::SIGKILL);
        }
    }
}

/// A port that nobody has. Not one that the system hands out: another test could be given
/// it before this one uses it.
fn unused_port() -> u16 {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    loop {
        let next = std::process::id() as usize + NEXT.fetch_add(1, Ordering::SeqCst);
        let port = 20_000 + (next % 10_000) as u16;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// `proxy --ensure`, as a plain `claude` runs it.
fn ensure_on(root: &std::path::Path, upstream: &str) -> std::process::Output {
    // Port 1 cannot be had: these all find a proxy and go on with its port.
    ensure_at(root, upstream, 1)
}

fn ensure_at(root: &std::path::Path, upstream: &str, port: u16) -> std::process::Output {
    ensured(root, || {
        output_of_a_launch(&mut a_launch_at(root, upstream, port))
    })
}

fn a_launch_at(root: &std::path::Path, upstream: &str, port: u16) -> Command {
    let mut launch = Command::new(bin());
    launch
        .args(["proxy", "--ensure", "--port", &port.to_string()])
        .env("SWAPDEX_ROOT", root)
        .env("SWAPDEX_UPSTREAM", upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", "/bin/false");
    launch
}

fn port_in(out: &std::process::Output) -> Option<u16> {
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// Say that the running proxy is of an older build.
fn make_older(marker: &std::path::Path) {
    let now = std::fs::read_to_string(marker).unwrap();
    let mut fields: Vec<&str> = now.split_whitespace().collect();
    fields[2] = "0.0.0-old";
    std::fs::write(marker, fields.join(" ")).unwrap();
}

/// The marker of the proxy that plain launches go to.
fn shared_marker(root: &std::path::Path) -> std::path::PathBuf {
    root.join(".local/share/swapdex/proxy")
}

/// Two launches right after an update each ask the old proxy to stop. The second signal
/// ended it at once and cut the answer. Only a second Ctrl-C is meant that way.
#[test]
fn a_second_request_to_stop_does_not_cut_the_answer() {
    for (signal, cut) in [(libc::SIGTERM, false), (libc::SIGINT, true)] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
        let finish = Arc::new(AtomicBool::new(false));
        let upstream = upstream_finishing_its_first_answer_on(finish.clone());
        let mut proxy = Detached::start(root.path(), &upstream, &[]);
        let port = proxy.port;
        let turn = std::thread::spawn(move || {
            std::panic::catch_unwind(|| post_through(port, "{}")).unwrap_or_default()
        });
        let serving = root.path().join(".local/share/swapdex/proxy-serving");
        wait_until("the turn is being answered", || serving.exists());
        for _ in 0..2 {
            proxy.signal(signal);
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        assert_eq!(proxy.runs(), !cut, "{signal}");
        finish.store(true, Ordering::SeqCst);
        let answer = turn.join().unwrap();
        assert_eq!(answer.contains("second"), !cut, "{signal}: {answer}");
        proxy.end(libc::SIGKILL);
    }
}

/// A marker left by a hard kill, and its pid has gone to another process. A launch was
/// given a dead port, and an update sent that process the SIGTERM.
#[test]
fn a_reused_pid_is_not_taken_for_the_proxy() {
    for build in ["same", "0.0.0-old"] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
        let mut other = Command::new("sleep").arg("60").spawn().unwrap();
        let port = unused_port();
        let build = match build {
            "same" => swapdex::proxy::build_id(),
            old => old.to_string(),
        };
        let marker = root.path().join(".local/share/swapdex/proxy");
        std::fs::write(&marker, format!("{} {port} {build}\n", other.id())).unwrap();
        let _stops = StopsMarkedProxy(root.path().to_path_buf());
        let out = ensure_at(root.path(), "http://127.0.0.1:1", port);
        let unharmed = other.try_wait().unwrap().is_none();
        other.kill().ok();
        other.wait().ok();
        assert!(unharmed, "{build}: it was stopped");
        assert_eq!(port_in(&out), Some(port), "{build}: {out:?}");
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
    }
}

/// A second proxy, started by hand on another port, takes plain launches over. When it
/// ended nothing named the first one any more, which held the default port all the same,
/// and every launch failed until somebody killed it.
#[test]
fn the_first_proxy_is_found_again_when_a_second_one_ends() {
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
        let upstream = fake_upstream(Arc::new(Mutex::new(Vec::new())));
        let mut first = Detached::start(root.path(), &upstream, &[]);
        let mut second = Detached::start(root.path(), &upstream, &[]);
        assert_eq!(marker_owner(root.path()).unwrap().1, second.port);
        second.end(signal);
        let out = ensure_at(root.path(), &upstream, first.port);
        assert_eq!(port_in(&out), Some(first.port), "{signal}: {out:?}");
        assert_eq!(marker_owner(root.path()).unwrap().0 as i32, first.pid);
        first.end(libc::SIGTERM);
        assert_eq!(marker_owner(root.path()), None, "nobody is left");
    }
}

/// A proxy that serves one account only is not for plain launches. If it has their port,
/// they are told so, and what it serves is not shown as who pays for them.
#[test]
fn a_pinned_proxy_is_not_named_when_another_one_ends() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    seed_slot(root.path(), "kilo", "bbbb2222", "AT-KILO", false);
    let upstream = fake_upstream(Arc::new(Mutex::new(Vec::new())));
    let pinned = Detached::start(root.path(), &upstream, &["--account", "kilo"]);
    let mut plain = Detached::start(root.path(), &upstream, &[]);
    assert_eq!(marker_owner(root.path()).unwrap().1, plain.port);
    plain.end(libc::SIGTERM);
    assert_eq!(post_through_status(pinned.port, "{}"), 200);
    let serving = root.path().join(".local/share/swapdex/proxy-serving");
    assert!(!serving.exists());
    let out = ensure_at(root.path(), &upstream, pinned.port);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("serves one account only"), "{said}");
    assert_eq!(marker_owner(root.path()), None);
    // Without switching a launch needs no proxy, whoever has the port.
    let off = Command::new(bin())
        .args(["serve", "--off"])
        .env("SWAPDEX_ROOT", root.path())
        .env("HOME", root.path())
        .status();
    assert!(off.unwrap().success());
    let out = ensure_at(root.path(), &upstream, pinned.port);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(pinned.runs());
}

/// What says that a proxy has a port can be left from before, and its pid be that of a
/// proxy on another port.
#[test]
fn a_stale_record_of_a_port_is_not_believed() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let upstream = fake_upstream(Arc::new(Mutex::new(Vec::new())));
    let other = Detached::start(root.path(), &upstream, &[]);
    let port = unused_port();
    let store = root.path().join(".local/share/swapdex");
    let text = std::fs::read_to_string(shared_marker(root.path())).unwrap();
    let text = text.replace(&other.port.to_string(), &port.to_string());
    std::fs::write(store.join(format!("proxies/claude-code-{port}")), text).unwrap();
    std::fs::remove_file(shared_marker(root.path())).unwrap();
    let _stops = StopsMarkedProxy(root.path().to_path_buf());
    let out = ensure_at(root.path(), &upstream, port);
    assert_eq!(port_in(&out), Some(port), "{out:?}");
    assert_eq!(post_through_status(port, "{}"), 200);
    assert!(other.runs());
}

/// The binary under a name of the user's own, as one that keeps several builds has it.
#[test]
fn a_proxy_is_recognised_under_another_name() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let upstream = fake_upstream(Arc::new(Mutex::new(Vec::new())));
    // Where the program of a process can be asked for, it need not say so in its name.
    let names: &[_] = if cfg!(target_os = "linux") {
        &["swapdex-next", "sx"]
    } else {
        &["swapdex-next"]
    };
    for name in names {
        let named = root.path().join(name);
        if *name == "sx" {
            std::os::unix::fs::symlink(bin(), &named).unwrap();
        } else {
            copy_executable(bin(), &named);
        }
        let proxy = Command::new(&named)
            .args(["proxy", "--port", "0"])
            .env("SWAPDEX_ROOT", root.path())
            .env("SWAPDEX_UPSTREAM", &upstream)
            .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
            .env("SWAPDEX_CURL", "/bin/false")
            .stdout(std::process::Stdio::null())
            .spawn();
        let proxy = ReapedChild::new(proxy.unwrap());
        wait_until("it serves", || marker_owner(root.path()).is_some());
        let port = marker_owner(root.path()).unwrap().1;
        let out = output_of_a_launch(
            Command::new(&named)
                .args(["proxy", "--ensure", "--port", "1"])
                .env("SWAPDEX_ROOT", root.path()),
        );
        assert_eq!(port_in(&out), Some(port), "{name}: {out:?}");
        proxy.stop();
        std::fs::remove_file(shared_marker(root.path())).unwrap();
    }
}

/// Several launches right after an update, while two proxies run. They got into each
/// other's way: one stopped the proxy that another one had just started, or waited for a
/// port that somebody else had.
#[test]
fn launches_after_an_update_wait_for_each_other() {
    for on_the_port_is_named in [true, false] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
        let upstream = fake_upstream(Arc::new(Mutex::new(Vec::new())));
        let first = Detached::start(root.path(), &upstream, &[]);
        let named = Detached::start(root.path(), &upstream, &[]);
        let proxies = root.path().join(".local/share/swapdex/proxies");
        for marker in [
            shared_marker(root.path()),
            proxies.join(format!("claude-code-{}", first.port)),
            proxies.join(format!("claude-code-{}", named.port)),
        ] {
            make_older(&marker);
        }
        let launch_port = if on_the_port_is_named {
            named.port
        } else {
            first.port
        };
        let _stops = StopsMarkedProxy(root.path().to_path_buf());
        let launch = |after: u64| {
            std::thread::sleep(std::time::Duration::from_millis(after));
            ensure_at(root.path(), &upstream, launch_port)
        };
        let ports: Vec<_> = std::thread::scope(|scope| {
            let launches = [0, 0, 40, 80, 120].map(|after| scope.spawn(move || launch(after)));
            launches
                .map(|launch| port_in(&launch.join().unwrap()))
                .into()
        });
        assert_eq!(ports, [Some(named.port); 5], "{on_the_port_is_named}");
        assert_eq!(post_through_status(named.port, "{}"), 200);
        assert!(first.runs(), "nobody asked it to stop");
    }
}

/// The old proxy goes for an update, and another one that was started by hand is named in
/// its place. The open sessions are on the port of the old one.
#[test]
fn an_update_keeps_the_port_whoever_else_runs() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let upstream = fake_upstream(Arc::new(Mutex::new(Vec::new())));
    let by_hand = Detached::start(root.path(), &upstream, &[]);
    let old = Detached::start(root.path(), &upstream, &[]);
    make_older(&shared_marker(root.path()));
    let _stops = StopsMarkedProxy(root.path().to_path_buf());
    let out = ensure_on(root.path(), &upstream);
    assert_eq!(port_in(&out), Some(old.port), "{out:?}");
    // It is shown on the terminal of whoever starts a session.
    assert!(out.stderr.is_empty(), "nothing to say: {out:?}");
    assert_eq!(status_after_an_update(old.port, "{}"), 200);
    assert!(by_hand.runs());
}

/// A launch after an update asks the old proxy to stop, and is ended before it has started the
/// next one: Ctrl-C, or its terminal is closed. The old one is in the middle of an answer and
/// keeps the port until that is done. No launch knew that, and each of them failed.
#[test]
fn a_launch_that_is_killed_during_an_update_leaves_the_next_one_a_proxy() {
    // On the port that a launch asks for, and on another one that only the marker named. And
    // with switching off: the open sessions are on that port all the same.
    for (asks_for_it, off) in [(true, false), (false, false), (true, true)] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
        let finish = Arc::new(AtomicBool::new(false));
        let upstream = upstream_finishing_its_first_answer_on(finish.clone());
        let mut old = Detached::start(root.path(), &upstream, &[]);
        let port = old.port;
        let turn = std::thread::spawn(move || post_through(port, "{}"));
        let serving = root.path().join(".local/share/swapdex/proxy-serving");
        wait_until("the turn is being answered", || serving.exists());
        if off {
            switch_off(root.path());
        }
        make_older(&shared_marker(root.path()));
        // The old one does not get to its answer to the launch before that is gone.
        old.signal(libc::SIGSTOP);
        let mut killed = a_launch_at(root.path(), &upstream, port)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        wait_until("the launch is about to stop it", || {
            let marker = std::fs::read_to_string(shared_marker(root.path()));
            marker.is_ok_and(|marker| marker.trim_end().ends_with(" update"))
        });
        killed.kill().unwrap();
        killed.wait().unwrap();
        // It may have been killed before it had sent this.
        old.signal(libc::SIGTERM);
        old.signal(libc::SIGCONT);
        wait_until("nobody is named", || marker_owner(root.path()).is_none());
        let _stops = StopsMarkedProxy(root.path().to_path_buf());
        for _ in 0..2 {
            let out = ensure_at(root.path(), &upstream, if asks_for_it { port } else { 1 });
            assert_eq!(port_in(&out), Some(port), "{out:?}");
        }
        let next = marker_owner(root.path()).unwrap().0 as i32;
        assert!(old.runs() && next != old.pid);
        finish.store(true, Ordering::SeqCst);
        assert!(turn.join().unwrap().contains("second"), "it was cut");
        old.reaper.take().unwrap().join().unwrap();
        wait_until("the port is served", || {
            std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        assert_eq!(post_through_status(port, "{}"), 200);
        assert_eq!(marker_owner(root.path()), Some((next as u32, port)));
    }
}

/// The same with Codex. A window reads once, at its start, where to ask for the usage, and the
/// next proxy has its listener where the one before it had it.
#[test]
fn a_codex_window_after_a_killed_launch_is_told_where_to_read_the_usage() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(root.path(), "one", "cx1", "AT-ONE", "acct-one", true);
    let finish = Arc::new(AtomicBool::new(false));
    let upstream = upstream_finishing_its_first_answer_on(finish.clone());
    let port = unused_port();
    let run = |args: &[&str]| {
        let mut command = Command::new(bin());
        command
            .args(["proxy", "--tool", "codex", "--port", &port.to_string()])
            .args(args)
            .env("SWAPDEX_ROOT", root.path())
            .env("SWAPDEX_UPSTREAM_CODEX", &upstream)
            .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
            .env("SWAPDEX_CURL", "/bin/false");
        command
    };
    let old = run(&[]).stdout(std::process::Stdio::null()).spawn();
    let old = ReapedChild::new(old.unwrap());
    let marker = root.path().join(".local/share/swapdex/proxy-codex");
    let field = |n: usize| {
        let text = std::fs::read_to_string(&marker).unwrap_or_default();
        text.split_whitespace().nth(n).map(str::to_string)
    };
    wait_until("it serves", || field(1) == Some(port.to_string()));
    let usage = field(3);
    assert_eq!(usage, Some((port + 10_000).to_string()));
    let turn = std::thread::spawn(move || post_codex_turn(port));
    let serving = root.path().join(".local/share/swapdex/proxy-serving-codex");
    wait_until("the turn is being answered", || serving.exists());
    mark_for_update(&marker);
    let asked = Command::new("kill")
        .arg(field(0).unwrap())
        .status()
        .unwrap();
    assert!(asked.success());
    wait_until("it is stopping", || is_stopping(&marker));
    let out = output_of_a_launch(&mut run(&["--ensure"]));
    assert_eq!(port_in(&out), Some(port), "{out:?}");
    assert_eq!(field(3), usage, "the next one waits, and says so already");
    let next: i32 = field(0).unwrap().parse().unwrap();
    finish.store(true, Ordering::SeqCst);
    assert_eq!(turn.join().unwrap().0, 200);
    drop(old);
    unsafe { libc::kill(next, libc::SIGTERM) };
}

/// `service install` has written its units and stopped the proxy that is on their port. It
/// waits for that to finish, and the supervisor is to have the port then. A launch meanwhile
/// started a proxy that waited as well, and was there first.
#[test]
fn a_launch_while_the_service_is_installed_leaves_it_the_port() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let finish = Arc::new(AtomicBool::new(false));
    let upstream = upstream_finishing_its_first_answer_on(finish.clone());
    let mut old = Detached::start(root.path(), &upstream, &[]);
    let port = old.port;
    let turn = std::thread::spawn(move || post_through(port, "{}"));
    let serving = root.path().join(".local/share/swapdex/proxy-serving");
    wait_until("the turn is being answered", || serving.exists());
    install_held_service(root.path(), port);
    old.signal(libc::SIGTERM);
    wait_until("nobody is named", || marker_owner(root.path()).is_none());
    let _stops = StopsMarkedProxy(root.path().to_path_buf());
    let out = output_of_a_launch(&mut a_launch_at(root.path(), &upstream, port));
    assert_eq!(port_in(&out), Some(port), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    assert_eq!(marker_owner(root.path()), None, "it started a proxy");
    finish.store(true, Ordering::SeqCst);
    assert!(turn.join().unwrap().contains("second"), "it was cut");
    old.reaper.take().unwrap().join().unwrap();
    assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_ok());
}

/// What a proxy leaves behind while it finishes goes with it. That it had the turns is said
/// only if it was stopped for an update. One that serves a single account leaves nothing:
/// another one on its port would have its clients paid for by somebody else.
#[test]
fn a_proxy_that_has_stopped_leaves_no_record() {
    for (pinned, update, left) in [
        (false, true, [true, true]),
        (false, false, [false, true]),
        (true, true, [false, false]),
    ] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
        let finish = Arc::new(AtomicBool::new(false));
        let upstream = upstream_finishing_its_first_answer_on(finish.clone());
        let how: &[&str] = if pinned { &["--account", "one"] } else { &[] };
        let mut old = Detached::start(root.path(), &upstream, how);
        let port = old.port;
        let turn = std::thread::spawn(move || post_through(port, "{}"));
        wait_until("it is named", || marker_owner(root.path()).is_some());
        std::thread::sleep(std::time::Duration::from_millis(300));
        let store = root.path().join(".local/share/swapdex");
        let own = store.join(format!("proxies/claude-code-{port}"));
        let records = || [&shared_marker(root.path()), &own].map(|record| record.exists());
        assert_eq!(records(), [true, true]);
        if update {
            mark_for_update(&shared_marker(root.path()));
        }
        old.signal(libc::SIGTERM);
        wait_until("nobody is named", || marker_owner(root.path()).is_none());
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(old.runs(), "it is in the middle of an answer");
        assert_eq!(records(), left, "{pinned} {update}");
        finish.store(true, Ordering::SeqCst);
        assert!(turn.join().unwrap().contains("second"), "it was cut");
        old.reaper.take().unwrap().join().unwrap();
        assert_eq!(records(), [false, false]);
    }
}

/// A proxy that somebody ends by hand is wanted no more. The next launch has one on its own
/// port at once, and not after the last answer of the other. With `serve --off` it needs none.
#[test]
fn a_proxy_that_is_ended_by_hand_does_not_draw_the_next_launch() {
    for off in [false, true] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
        let finish = Arc::new(AtomicBool::new(false));
        let upstream = upstream_finishing_its_first_answer_on(finish.clone());
        let mut old = Detached::start(root.path(), &upstream, &[]);
        let port = old.port;
        let turn = std::thread::spawn(move || post_through(port, "{}"));
        let serving = root.path().join(".local/share/swapdex/proxy-serving");
        wait_until("the turn is being answered", || serving.exists());
        if off {
            switch_off(root.path());
        }
        old.signal(libc::SIGINT);
        wait_until("nobody is named", || marker_owner(root.path()).is_none());
        let _stops = StopsMarkedProxy(root.path().to_path_buf());
        if off {
            let out = ensure_at(root.path(), &upstream, port);
            assert_eq!(out.status.code(), Some(3), "{out:?}");
        } else {
            let other = unused_port();
            let out = ensure_at(root.path(), &upstream, other);
            assert_eq!(port_in(&out), Some(other), "{out:?}");
            assert_eq!(post_through_status(other, "{}"), 200);
        }
        assert!(old.runs());
        finish.store(true, Ordering::SeqCst);
        assert!(turn.join().unwrap().contains("second"), "it was cut");
        old.reaper.take().unwrap().join().unwrap();
    }
}

/// The unit files of the service are there and the supervisor does not hold the port. The
/// old proxy still answers on it while it finishes, and was taken for the supervisor: no
/// proxy was started, and once the answer was done nothing listened.
#[test]
fn an_update_does_not_take_the_leaving_proxy_for_the_service() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let finish = Arc::new(AtomicBool::new(false));
    let upstream = upstream_finishing_its_first_answer_on(finish.clone());
    let mut old = Detached::start(root.path(), &upstream, &[]);
    let port = old.port;
    install_held_service(root.path(), port);
    // The real one must not be asked: it knows the units of this machine by their names.
    let tools = root.path().join("tools");
    std::fs::create_dir_all(&tools).unwrap();
    let asked = root.path().join("supervisor-asked");
    for tool in ["systemctl", "launchctl"] {
        let script = format!("#!/bin/sh\necho \"$*\" >> '{}'\nexit 1\n", asked.display());
        executable(tools.join(tool), script);
    }
    let turn = std::thread::spawn(move || post_through(port, "{}"));
    let serving = root.path().join(".local/share/swapdex/proxy-serving");
    wait_until("the turn is being answered", || serving.exists());
    make_older(&shared_marker(root.path()));
    let _stops = StopsMarkedProxy(root.path().to_path_buf());
    let out = output_of_a_launch(
        Command::new(bin())
            .args(["proxy", "--ensure", "--port", "1"])
            .env("SWAPDEX_ROOT", root.path())
            .env("SWAPDEX_UPSTREAM", &upstream)
            .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
            .env("SWAPDEX_CURL", "/bin/false")
            .env("PATH", format!("{}:/usr/bin:/bin", tools.display())),
    );
    finish.store(true, Ordering::SeqCst);
    assert!(turn.join().unwrap().contains("second"), "it was cut");
    old.reaper.take().unwrap().join().unwrap();
    assert_eq!(port_in(&out), Some(port), "{out:?}");
    assert!(!asked.exists(), "{:?}", std::fs::read_to_string(&asked));
    wait_until("the port is served", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    });
    assert_eq!(post_through_status(port, "{}"), 200);
}

/// With `serve --off` a launch goes straight to the provider and starts no proxy. After an
/// update it still stopped the running one, and the sessions that were open on it had
/// nobody to talk to.
#[test]
fn an_update_while_switching_is_off_keeps_the_open_sessions_served() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let upstream = fake_upstream(Arc::new(Mutex::new(Vec::new())));
    let old = Detached::start(root.path(), &upstream, &[]);
    let off = Command::new(bin())
        .args(["serve", "--off"])
        .env("SWAPDEX_ROOT", root.path())
        .env("HOME", root.path())
        .status();
    assert!(off.unwrap().success());
    make_older(&shared_marker(root.path()));
    let _stops = StopsMarkedProxy(root.path().to_path_buf());
    let out = ensure_on(root.path(), &upstream);
    assert_eq!(port_in(&out), Some(old.port), "{out:?}");
    assert_ne!(marker_owner(root.path()).unwrap().0 as i32, old.pid);
    assert_eq!(status_after_an_update(old.port, "{}"), 200);
}

/// An update replaced a proxy that is pinned to one account by one that is not, on the
/// same port: its clients were paid for by another account from then on.
#[test]
fn an_update_does_not_replace_a_proxy_that_is_pinned_to_an_account() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    seed_slot(root.path(), "kilo", "bbbb2222", "AT-KILO", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let pinned = Detached::start(root.path(), &upstream, &["--account", "kilo"]);
    make_older(&shared_marker(root.path()));
    let _stops = StopsMarkedProxy(root.path().to_path_buf());
    let out = ensure_on(root.path(), &upstream);
    assert_eq!(port_in(&out), Some(pinned.port), "{out:?}");
    assert!(pinned.runs(), "{out:?}");
    post_through(pinned.port, "{}");
    let paid = sink.lock().unwrap().last().map(|seen| seen.auth.clone());
    assert_eq!(paid.as_deref(), Some("Bearer AT-KILO"));
}

/// What happens to a proxy that waits for the port while the old one finishes an answer.
#[test]
fn a_waiting_proxy_that_dies_or_is_overtaken_leaves_no_launch_without_one() {
    for what in ["dies", "overtaken", "alone again"] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
        let finish = Arc::new(AtomicBool::new(false));
        let upstream = upstream_finishing_its_first_answer_on(finish.clone());
        let mut old = Detached::start(root.path(), &upstream, &[]);
        let port = old.port;
        let turn = std::thread::spawn(move || post_through(port, "{}"));
        let serving = root.path().join(".local/share/swapdex/proxy-serving");
        wait_until("the turn is being answered", || serving.exists());
        make_older(&shared_marker(root.path()));
        let _stops = StopsMarkedProxy(root.path().to_path_buf());
        assert_eq!(port_in(&ensure_on(root.path(), &upstream)), Some(port));
        let waiting = marker_owner(root.path()).unwrap().0 as i32;
        assert_ne!(waiting, old.pid);
        let by_hand = if what == "dies" {
            unsafe { libc::kill(waiting, libc::SIGKILL) };
            wait_until("it is gone", || {
                !swapdex::proxy::running_proxy_for(
                    &swapdex::paths::Paths::rooted(root.path()),
                    "claude-code",
                )
                .is_some_and(|(pid, _, _)| pid == waiting)
            });
            let again = ensure_on(root.path(), &upstream);
            assert_eq!(port_in(&again), Some(port), "{again:?}");
            None
        } else if what == "alone again" {
            // One started by hand comes and goes while the answer is being written.
            Detached::start(root.path(), &upstream, &[]).end(libc::SIGTERM);
            assert_eq!(marker_owner(root.path()), None);
            let again = ensure_at(root.path(), &upstream, port);
            assert_eq!(port_in(&again), Some(port), "{again:?}");
            assert_eq!(marker_owner(root.path()).unwrap().0 as i32, waiting);
            None
        } else {
            Some(Detached::start(root.path(), &upstream, &[]))
        };
        finish.store(true, Ordering::SeqCst);
        assert!(
            turn.join().unwrap().contains("second"),
            "{what}: it was cut"
        );
        old.reaper.take().unwrap().join().unwrap();
        wait_until("the port is served", || {
            std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        assert_eq!(post_through_status(port, "{}"), 200, "{what}");
        if let Some(mut by_hand) = by_hand {
            // It was started later, and plain launches are its own.
            std::thread::sleep(std::time::Duration::from_millis(300));
            let named = marker_owner(root.path()).unwrap();
            assert_eq!(named, (by_hand.pid as u32, by_hand.port));
            // So is the record of who pays for them, and it goes with them.
            assert!(!serving.exists(), "nobody has asked it yet");
            by_hand.end(libc::SIGTERM);
            let again = ensure_at(root.path(), &upstream, port);
            assert_eq!(port_in(&again), Some(port), "{again:?}");
            assert_eq!(marker_owner(root.path()).unwrap().0 as i32, waiting);
            assert_eq!(post_through_status(port, "{}"), 200);
            assert_eq!(std::fs::read_to_string(&serving).unwrap(), "one");
            unsafe { libc::kill(waiting, libc::SIGKILL) };
        }
    }
}

/// The service holds the port and its proxy has no login to serve with. A launch was given
/// the port at once, and the session hung. The reason was only in the log.
#[test]
fn a_launch_is_told_why_the_service_does_not_serve() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    install_held_service(root.path(), port);
    let record = root.path().join(".local/share/swapdex/proxy.refused");
    std::fs::write(&record, "no account has a login that works").unwrap();
    let login = root
        .path()
        .join(".local/share/swapdex/slots/aaaa1111/.credentials.json");
    let signed_in = std::fs::read(&login).unwrap();
    std::fs::remove_file(&login).unwrap();
    let out = ensure(root.path());
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("no account has a login that works"), "{said}");
    // Signed in since. The proxy sees that within seconds, and clears the record then.
    std::fs::write(&login, signed_in).unwrap();
    assert_eq!(port_in(&ensure(root.path())), Some(port));
}

/// Another proxy started on that port meanwhile takes it from the one that is
/// waiting. It has to wait for the same answer: the port is still the old
/// proxy's, not that of the one it replaced.
#[test]
fn a_take_over_during_an_upgrade_waits_for_the_same_answer() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let finish = Arc::new(AtomicBool::new(false));
    let upstream = upstream_finishing_its_first_answer_on(finish.clone());
    let (old, port) = start_proxy(root.path(), &upstream, &[]);
    let old_pid = old.id() as i32;
    let reaper = std::thread::spawn(move || {
        let mut old = old;
        let _ = old.wait();
    });
    let first = std::thread::spawn(move || post_through(port, "{}"));
    let serving = root.path().join(".local/share/swapdex/proxy-serving");
    wait_until("the first turn is being answered", || serving.exists());

    // As `--ensure` starts it once it has asked the old one to stop.
    unsafe { libc::kill(old_pid, libc::SIGTERM) };
    let marker = root.path().join(".local/share/swapdex/proxy");
    wait_until("the stop began", || is_stopping(&marker));
    let start = |after: &[&str]| {
        Command::new(bin())
            .args(["proxy", "--port", &port.to_string()])
            .args(after)
            .env("SWAPDEX_ROOT", root.path())
            .env("SWAPDEX_UPSTREAM", &upstream)
            .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
            .env("SWAPDEX_CURL", "/bin/false")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    let paths = swapdex::paths::Paths::rooted(root.path());
    let named = |pid: u32| {
        swapdex::proxy::running_proxy_for(&paths, "claude-code")
            .is_some_and(|(named, _, _)| named == pid as i32)
    };
    // Detached in life, so gone the moment it is killed.
    let mut waiting = start(&["--after", &old_pid.to_string()]);
    let waiting_pid = waiting.id();
    let waiting = std::thread::spawn(move || {
        let _ = waiting.wait();
    });
    wait_until("the next one waits for the port", || named(waiting_pid));
    let mut last = ReapedChild::new(start(&[]));
    let last = last.0.as_mut().unwrap();
    wait_until("another one takes its place", || {
        assert!(last.try_wait().unwrap().is_none(), "it gave up on the port");
        named(last.id())
    });
    waiting.join().unwrap();
    // Time in which one that waits for the wrong process would have given up.
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(last.try_wait().unwrap().is_none(), "it gave up on the port");

    finish.store(true, Ordering::SeqCst);
    assert!(first.join().unwrap().contains("second"), "it was cut");
    reaper.join().unwrap();
    wait_until("it serves the port", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    });
    assert_eq!(post_through_status(port, "{}"), 200);
    last.kill().ok();
    last.wait().ok();
}

fn switch_off(root: &std::path::Path) {
    let off = Command::new(bin())
        .args(["serve", "--off"])
        .env("SWAPDEX_ROOT", root)
        .env("HOME", root)
        .status();
    assert!(off.unwrap().success());
}

/// As a launch does, before it asks the proxy that is named to stop for an update.
fn mark_for_update(marker: &std::path::Path) {
    let now = std::fs::read_to_string(marker).unwrap();
    let mut fields: Vec<&str> = now.split_whitespace().collect();
    fields.resize(6, "-");
    fields.push("update");
    std::fs::write(marker, fields.join(" ")).unwrap();
}

/// A proxy that has been asked to stop names nobody, and keeps its port until it is done.
fn is_stopping(marker: &std::path::Path) -> bool {
    std::fs::read_to_string(marker).map_or(true, |text| text.starts_with("- "))
}

/// The pid and port the shim's marker names, if any.
fn marker_owner(root: &std::path::Path) -> Option<(u32, u16)> {
    let raw = std::fs::read_to_string(root.join(".local/share/swapdex/proxy")).ok()?;
    let mut it = raw.split_whitespace();
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

fn stop(child: &mut std::process::Child) {
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    child.wait().ok();
}

/// A proxy pinned to one account on its own port is a side route: an OpenRig
/// seat started one with `--account kilo` while the service proxy ran, it took
/// the marker, and every new plain `claude` on the machine would have run on
/// kilo. Its exit then deleted the marker, leaving the service unannounced.
#[test]
fn a_pinned_side_proxy_leaves_the_shared_marker_alone() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    seed_slot(root.path(), "kilo", "bbbb2222", "AT-KILO", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut service, sport) = start_proxy(root.path(), &upstream, &[]);
    let (mut side, kport) = start_proxy(root.path(), &upstream, &["--account", "kilo"]);

    let owner = marker_owner(root.path());
    post_through(kport, "{\"turn\":1}");
    let serving = std::fs::read_to_string(root.path().join(".local/share/swapdex/proxy-serving"));
    stop(&mut side);
    let after_side = marker_owner(root.path());
    stop(&mut service);
    let paid = sink.lock().unwrap().last().map(|seen| seen.auth.clone());

    assert_eq!(
        paid.as_deref(),
        Some("Bearer AT-KILO"),
        "the side route served kilo"
    );
    assert_eq!(
        owner,
        Some((service.id(), sport)),
        "the service keeps plain claude"
    );
    assert!(
        !serving.is_ok_and(|s| s.trim() == "kilo"),
        "the side route's account is not shown as serving plain claude"
    );
    assert_eq!(
        after_side,
        Some((service.id(), sport)),
        "its exit kept the marker"
    );
}

/// The stop hook also drains the responses in flight, so a side route that
/// leaves the marker alone still finishes what it is streaming when stopped.
#[test]
fn a_stopped_side_proxy_finishes_its_streaming_response() {
    use std::io::Write as _;
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    seed_slot(root.path(), "kilo", "bbbb2222", "AT-KILO", false);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let _ = read_http_request(&mut stream);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
                );
                let _ = stream.write_all(b"6\r\nfirst \r\n");
                let _ = stream.flush();
                std::thread::sleep(std::time::Duration::from_millis(1500));
                let _ = stream.write_all(b"6\r\nsecond\r\n0\r\n\r\n");
                let _ = stream.flush();
            });
        }
    });
    let (mut service, _) = start_proxy(root.path(), &upstream, &[]);
    let (side, port) = start_proxy(root.path(), &upstream, &["--account", "kilo"]);
    let pid = side.id() as libc::pid_t;
    let mut side = ReapedChild::new(side);

    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let body = "{\"model\":\"x\"}";
    write!(
        client,
        "POST /v1/messages HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&got).contains("first") {
        let n = std::io::Read::read(&mut client, &mut buf).unwrap();
        assert!(n > 0, "the stream closed before its first part");
        got.extend_from_slice(&buf[..n]);
    }
    unsafe { libc::kill(pid, libc::SIGTERM) };
    while !String::from_utf8_lossy(&got).contains("0\r\n\r\n") {
        match std::io::Read::read(&mut client, &mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    if let Some(mut child) = side.0.take() {
        child.wait().ok();
    }
    stop(&mut service);

    let text = String::from_utf8_lossy(&got);
    assert!(text.contains("second"), "the response was cut: {text}");
}

/// A side route's own clients may pin Claude to its port in settings.json. Left
/// behind after it stops, the pin names a dead port, so it is withdrawn like
/// any proxy's.
#[test]
fn a_stopped_side_proxy_withdraws_a_pin_to_its_port() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    seed_slot(root.path(), "kilo", "bbbb2222", "AT-KILO", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut service, _) = start_proxy(root.path(), &upstream, &[]);
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let settings = root.path().join(".claude/settings.json");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    std::fs::write(
        &settings,
        format!(r#"{{"env":{{"ANTHROPIC_BASE_URL":"http://127.0.0.1:{port}"}}}}"#),
    )
    .unwrap();
    let side = Command::new(bin())
        .args(["proxy", "--port", &port.to_string(), "--account", "kilo"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM", &upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", "/bin/false")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut side = ReapedChild::new(side);
    // The kernel accepts from the moment the proxy listens; it handles SIGTERM
    // only a little later, and says where it listens after that.
    let mut announced = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(side.0.as_mut().unwrap().stdout.as_mut().unwrap()),
        &mut announced,
    )
    .unwrap();
    assert!(announced.contains(&format!(":{port}")), "{announced}");
    if let Some(mut child) = side.0.take() {
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        child.wait().ok();
    }
    stop(&mut service);

    let after = std::fs::read_to_string(&settings).unwrap();
    assert!(
        !after.contains(&format!(":{port}")),
        "the pin outlived the proxy: {after}"
    );
}

/// An unpinned proxy started on another port still takes the marker, as it
/// always has; the proxy it took it from does not delete the new owner's on
/// its way out.
#[test]
fn a_proxy_removes_only_its_own_marker() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut first, _) = start_proxy(root.path(), &upstream, &[]);
    let (mut second, sport) = start_proxy(root.path(), &upstream, &[]);
    let taken = marker_owner(root.path());
    stop(&mut first);
    let after_first = marker_owner(root.path());
    stop(&mut second);
    let after_second = marker_owner(root.path());

    assert_eq!(taken, Some((second.id(), sport)));
    assert_eq!(
        after_first,
        Some((second.id(), sport)),
        "not the stopped proxy's to remove"
    );
    assert_eq!(after_second, None, "its own marker goes with it");
}

/// Claude Code rewrites `.claude.json` in its config dir all the time (project
/// state, counters) without changing who is signed in. The proxy compared the
/// whole file before and after reading the token, so a rewrite in between
/// answered the turn with 403 "has no usable login" - nine times in one day on
/// a real machine, for an account that served every turn around them.
#[test]
fn rewriting_the_slots_claude_json_does_not_fail_a_turn() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);

    let slot = root.path().join(".local/share/swapdex/slots/aaaa1111");
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let done = done.clone();
        std::thread::spawn(move || {
            let mut n = 0u64;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                n += 1;
                let tmp = slot.join(format!(".claude.json.tmp.{n}"));
                std::fs::write(
                    &tmp,
                    format!(
                        r#"{{"numStartups":{n},"oauthAccount":{{"accountUuid":"uuid-of-home","emailAddress":"home@x.com"}}}}"#
                    ),
                )
                .unwrap();
                std::fs::rename(&tmp, slot.join(".claude.json")).unwrap();
            }
        })
    };
    let statuses: Vec<u16> = (0..200)
        .map(|i| post_through_status(port, &format!("{{\"turn\":{i}}}")))
        .collect();
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    writer.join().unwrap();
    child.kill().ok();
    child.wait().ok();

    let refused = statuses.iter().filter(|&&s| s != 200).count();
    assert_eq!(
        refused, 0,
        "turns refused while only the file changed: {statuses:?}"
    );
}

/// The check that made those turns fail is still needed: a token read while
/// the slot's signed-in account changes may belong to either account, so such a
/// turn is refused rather than sent under the wrong name.
#[test]
fn a_turn_read_while_the_slots_account_changes_is_refused() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);

    let slot = root.path().join(".local/share/swapdex/slots/aaaa1111");
    // Each account's file is written once and then linked into place. Writing a
    // new file for every switch tied the switches to the disk, and on a busy CI
    // runner none landed between the proxy's two reads in 200 turns (#178).
    let versions = tempfile::tempdir().unwrap();
    for who in ["home", "other"] {
        std::fs::write(
            versions.path().join(who),
            format!(
                r#"{{"oauthAccount":{{"accountUuid":"uuid-of-{who}","emailAddress":"{who}@x.com"}}}}"#
            ),
        )
        .unwrap();
    }
    let done = Arc::new(AtomicBool::new(false));
    let writer = {
        let done = done.clone();
        let versions = versions.path().to_path_buf();
        std::thread::spawn(move || {
            let tmp = slot.join(".claude.json.tmp");
            let mut n = 0u64;
            while !done.load(Ordering::SeqCst) {
                n += 1;
                let who = if n.is_multiple_of(2) { "home" } else { "other" };
                std::fs::hard_link(versions.join(who), &tmp).unwrap();
                std::fs::rename(&tmp, slot.join(".claude.json")).unwrap();
            }
        })
    };
    // The proxy logs every turn; left unread, its pipe fills and stalls it.
    let mut log = child.stdout.take().unwrap();
    std::thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
    // The window between the two reads is a few microseconds, so send turns
    // until one lands in it rather than a fixed number.
    let refused =
        (0..2000).any(|turn| post_through_status(port, &format!("{{\"turn\":{turn}}}")) == 403);
    done.store(true, Ordering::SeqCst);
    writer.join().unwrap();
    child.kill().ok();
    child.wait().ok();

    assert!(
        refused,
        "no turn of 2000 was refused while the account kept changing"
    );
}

/// Start the proxy the way systemd socket activation does: the listening
/// socket arrives as fd 3, named by LISTEN_FDS for this very pid.
#[cfg(target_os = "linux")]
fn start_activated_proxy(
    root: &std::path::Path,
    upstream: &str,
    listener: &std::net::TcpListener,
) -> std::process::Child {
    start_activated_proxy_logging(root, upstream, listener, std::process::Stdio::null())
}

#[cfg(target_os = "linux")]
fn start_activated_proxy_logging(
    root: &std::path::Path,
    upstream: &str,
    listener: &std::net::TcpListener,
    log: std::process::Stdio,
) -> std::process::Child {
    use std::os::unix::process::CommandExt;
    let fd = listener.as_raw_fd();
    let mut command = Command::new("/bin/sh");
    command
        .args([
            "-c",
            r#"export LISTEN_PID=$$ LISTEN_FDS=1; exec "$0" proxy --port "$1""#,
        ])
        .arg(bin())
        .arg(listener.local_addr().unwrap().port().to_string())
        .env("SWAPDEX_ROOT", root)
        .env("SWAPDEX_UPSTREAM", upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", "/bin/false")
        .stdout(std::process::Stdio::null())
        .stderr(log);
    unsafe {
        command.pre_exec(move || {
            // dup2 onto itself would keep close-on-exec, so clear it instead.
            let ok = if fd == 3 {
                libc::fcntl(3, libc::F_SETFD, 0) == 0
            } else {
                libc::dup2(fd, 3) == 3
            };
            if ok {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    command.spawn().unwrap()
}

/// Every Claude session on a machine showed "Connection refused - retrying in
/// 15s" whenever swapdex was updated: the proxy exited, and for the five
/// seconds before systemd restarted it nothing listened on 8787. With the
/// socket held by the supervisor, a restart has to be invisible: the response
/// in flight finishes, and turns that arrive meanwhile are neither refused nor
/// told to retry - they wait for the next instance.
#[cfg(target_os = "linux")]
#[test]
fn a_restart_behind_a_held_socket_turns_nothing_away() {
    use std::io::Write as _;
    use std::sync::atomic::AtomicUsize;
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    // An upstream that answers at once, or for a turn marked slow only when the
    // test says so, so the stopping proxy has something to finish.
    let upstream_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = format!("http://{}", upstream_listener.local_addr().unwrap());
    let slow_arrived = Arc::new(AtomicBool::new(false));
    let finish_slow = Arc::new(AtomicBool::new(false));
    {
        let (slow_arrived, finish_slow) = (slow_arrived.clone(), finish_slow.clone());
        std::thread::spawn(move || {
            for stream in upstream_listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let (slow_arrived, finish_slow) = (slow_arrived.clone(), finish_slow.clone());
                std::thread::spawn(move || {
                    let Some((_, body)) = read_http_request(&mut stream) else {
                        return;
                    };
                    if String::from_utf8_lossy(&body).contains("slow") {
                        slow_arrived.store(true, Ordering::SeqCst);
                        wait_until("the test let the slow turn finish", || {
                            finish_slow.load(Ordering::SeqCst)
                        });
                    }
                    // This upstream closes after every answer and has to say
                    // so: without it the proxy could send the next turn on a
                    // connection about to close, and one lost turn failed the
                    // test.
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: 2\r\n\r\n{}",
                    );
                });
            }
        });
    }
    // This test holds the socket, as systemd would.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut first = start_activated_proxy(root.path(), &upstream, &listener);

    let turn = move |body: &'static str| {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(std::time::Duration::from_secs(90)))
            .build()
            .into();
        agent
            .post(format!("http://127.0.0.1:{port}/v1/messages"))
            .header("authorization", "Bearer CLIENT-TOKEN")
            .header("connection", "close")
            .send(body.as_bytes())
            .map(|r| r.status().as_u16())
            .map_err(|e| e.to_string())
    };
    // One client sends turn after turn, each on a new connection, and retries a
    // 503 after its Retry-After as Claude Code does. A turn asked and not yet
    // answered is one that is waiting.
    let done = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(AtomicUsize::new(0));
    let answered = Arc::new(AtomicUsize::new(0));
    let client = {
        let (done, asked, answered) = (done.clone(), asked.clone(), answered.clone());
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            while !done.load(Ordering::SeqCst) {
                let mut refusals = 0;
                asked.fetch_add(1, Ordering::SeqCst);
                let answer = loop {
                    let answer = turn("{}");
                    if answer != Ok(503) || refusals == 5 {
                        break answer;
                    }
                    refusals += 1;
                    std::thread::sleep(std::time::Duration::from_secs(1));
                };
                seen.push((answer, refusals));
                answered.fetch_add(1, Ordering::SeqCst);
            }
            seen
        })
    };
    let a_turn_waits = || asked.load(Ordering::SeqCst) > answered.load(Ordering::SeqCst);

    wait_until("the first proxy answered turns", || {
        answered.load(Ordering::SeqCst) >= 3
    });
    let slow = std::thread::spawn(move || turn(r#"{"slow":true}"#));
    wait_until("the slow turn reached the upstream", || {
        slow_arrived.load(Ordering::SeqCst)
    });
    // The marker goes when the stop begins; the slow turn keeps it from ending.
    let marker = root.path().join(".local/share/swapdex/proxy");
    assert!(marker.exists(), "the proxy announces itself");
    unsafe { libc::kill(first.id() as i32, libc::SIGTERM) };
    wait_until("the stop began", || is_stopping(&marker));
    // The supervisor has the port, and nobody waits for this one to leave it.
    let own = marker.with_file_name(format!("proxies/claude-code-{port}"));
    assert_eq!([marker.exists(), own.exists()], [false, false]);
    // Long enough for a proxy that went on taking turns while it stops to tell
    // this client to retry twice, a second apart.
    std::thread::sleep(std::time::Duration::from_millis(2500));
    finish_slow.store(true, Ordering::SeqCst);
    first.wait().unwrap();
    // Nobody is left to answer: this one waits in the held socket.
    wait_until("a turn arrived with no proxy running", a_turn_waits);
    let before_the_second = answered.load(Ordering::SeqCst);
    let mut second = start_activated_proxy(root.path(), &upstream, &listener);
    wait_until("the second proxy answered turns", || {
        answered.load(Ordering::SeqCst) >= before_the_second + 3
    });
    done.store(true, Ordering::SeqCst);
    let seen = client.join().unwrap();
    let slow = slow.join().unwrap();
    unsafe { libc::kill(second.id() as i32, libc::SIGTERM) };
    second.wait().ok();

    let failed: Vec<_> = seen.iter().filter(|(a, _)| *a != Ok(200)).collect();
    let refusals: u32 = seen.iter().map(|(_, r)| r).sum();
    assert_eq!(slow, Ok(200), "the turn in flight was finished");
    assert!(
        failed.is_empty(),
        "{} of {} turns failed: {failed:?}",
        failed.len(),
        seen.len()
    );
    // A connection accepted just before the stop can still be told to retry;
    // one that arrives while the proxy finishes the slow turn must wait.
    assert!(
        refusals <= 1,
        "turns were told to retry {refusals} times while it stopped"
    );
}

/// An answer is done when its last bytes have left the proxy. It counted as done
/// once they were queued for the socket, and a stop that found nothing else
/// running exited with them still in the queue: the session saw its connection
/// close mid-response, at the very end.
#[cfg(target_os = "linux")]
#[test]
fn a_stop_waits_until_the_end_of_an_answer_has_left() {
    use std::io::Write as _;
    const SIZE: usize = 200 * 1024;
    let shrink = |fd: std::os::fd::RawFd, buffer: libc::c_int| {
        let bytes: libc::c_int = 4096;
        let done = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                buffer,
                std::ptr::from_ref(&bytes).cast(),
                std::mem::size_of_val(&bytes) as libc::socklen_t,
            )
        };
        assert_eq!(done, 0);
    };
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    let upstream_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = format!("http://{}", upstream_listener.local_addr().unwrap());
    let sent = Arc::new(AtomicBool::new(false));
    let all_sent = sent.clone();
    std::thread::spawn(move || {
        for stream in upstream_listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = read_http_request(&mut stream);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {SIZE}\r\n\r\n"
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&vec![b'x'; SIZE]);
            all_sent.store(true, Ordering::SeqCst);
        }
    });
    // The kernel may hold only a little of the answer, on either side, so nearly
    // all of it waits in the proxy until the client reads. The connections the
    // proxy accepts take this from the socket the test holds.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    shrink(listener.as_raw_fd(), libc::SO_SNDBUF);
    let port = listener.local_addr().unwrap().port();
    let mut proxy = start_activated_proxy(root.path(), &upstream, &listener);
    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    shrink(client.as_raw_fd(), libc::SO_RCVBUF);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client
        .write_all(b"POST /v1/messages HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}")
        .unwrap();
    wait_until("the upstream sent its answer", || {
        sent.load(Ordering::SeqCst)
    });

    let marker = root.path().join(".local/share/swapdex/proxy");
    unsafe { libc::kill(proxy.id() as i32, libc::SIGTERM) };
    wait_until("the stop began", || is_stopping(&marker));
    // Time in which a proxy that takes the answer for done would be gone.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let mut wire = Vec::new();
    let _ = client.read_to_end(&mut wire);
    proxy.wait().unwrap();
    // Relayed in chunks, whose size lines hold no `x`.
    let head = wire.windows(4).position(|end| end == b"\r\n\r\n");
    let body = head.map_or(&[][..], |at| &wire[at + 4..]);
    let arrived = body.iter().filter(|byte| **byte == b'x').count();
    assert_eq!(arrived, SIZE, "the end of the answer was cut");
    assert!(body.ends_with(b"0\r\n\r\n"), "it was not ended");
}

/// The proxy holds live credentials and listens on loopback only. A socket
/// unit edited to listen on every address must not quietly expose it.
#[cfg(target_os = "linux")]
#[test]
fn a_passed_socket_off_loopback_is_refused() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let mut proxy = start_activated_proxy(root.path(), "http://127.0.0.1:1", &listener);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let status = loop {
        if let Some(status) = proxy.try_wait().unwrap() {
            break Some(status);
        }
        if std::time::Instant::now() > deadline {
            proxy.kill().ok();
            proxy.wait().ok();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(
        status.is_some_and(|s| !s.success()),
        "the proxy served a socket on every address: {status:?}"
    );
}

/// A supervised proxy with nothing to serve with waits instead of exiting.
///
/// On a Mac whose only Claude login had ended, the agent exited at every start
/// and launchd started it again every 10 s: 12,624 runs in 35 hours, each one
/// logging the same line (#194). Under a supervisor the proxy now records why,
/// looks again every few seconds, and starts by itself once a login appears.
#[cfg(target_os = "linux")]
#[test]
fn a_supervised_proxy_with_no_login_waits_and_starts_once_one_appears() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    let store = root.path().join(".local/share/swapdex");
    let credentials = store.join("slots/aaaa1111/.credentials.json");
    let login = std::fs::read(&credentials).unwrap();
    std::fs::remove_file(&credentials).unwrap();
    let log = root.path().join("proxy.log");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut proxy = ReapedChild::new(start_activated_proxy_logging(
        root.path(),
        "http://127.0.0.1:1",
        &listener,
        std::fs::File::create(&log).unwrap().into(),
    ));
    let child = proxy.0.as_mut().unwrap();
    // It says why it is not serving, and stays. An exit had the supervisor
    // start it again.
    let refused = store.join("proxy.refused");
    wait_until("the proxy recorded why it is not serving", || {
        assert!(child.try_wait().unwrap().is_none(), "it exited");
        std::fs::read_to_string(&refused)
            .is_ok_and(|why| why.contains("no account has a readable login"))
    });

    std::fs::write(&credentials, login).unwrap();
    let pid = child.id().to_string();
    wait_until("the same process serves once the login is back", || {
        assert!(child.try_wait().unwrap().is_none(), "it exited");
        std::fs::read_to_string(store.join("proxy"))
            .unwrap_or_default()
            .split_whitespace()
            .next()
            == Some(pid.as_str())
    });
    wait_until("a proxy that serves has nothing to refuse", || {
        !refused.exists()
    });
    proxy.stop();
    let said = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        said.matches("no account has a readable login").count(),
        1,
        "said once, not at every look: {said}"
    );
}

/// Turning serving off is enough to start a waiting proxy. `serve --off`
/// does not restart it, and a proxy that went on waiting for a managed login
/// left sessions on the held socket unanswered for minutes.
#[cfg(target_os = "linux")]
#[test]
fn a_waiting_proxy_starts_when_serving_is_turned_off() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    let store = root.path().join(".local/share/swapdex");
    std::fs::remove_file(store.join("slots/aaaa1111/.credentials.json")).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut proxy = ReapedChild::new(start_activated_proxy(
        root.path(),
        "http://127.0.0.1:1",
        &listener,
    ));
    let child = proxy.0.as_mut().unwrap();
    // Recorded when it starts to wait. Turned off any earlier, it would start
    // as a passthrough without having waited at all.
    let refused = store.join("proxy.refused");
    wait_until("the proxy is waiting for a login", || {
        assert!(child.try_wait().unwrap().is_none(), "it exited");
        refused.exists()
    });

    serve_off(root.path());
    let pid = child.id().to_string();
    wait_until("it serves with serving off", || {
        assert!(child.try_wait().unwrap().is_none(), "it exited");
        std::fs::read_to_string(store.join("proxy"))
            .unwrap_or_default()
            .split_whitespace()
            .next()
            == Some(pid.as_str())
    });
    proxy.stop();
}

/// The reason is logged once, not once per start. A supervisor that starts
/// the proxy again finds the same reason already recorded and says nothing.
#[cfg(target_os = "linux")]
#[test]
fn a_supervised_refusal_is_not_logged_again_by_the_next_start() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    std::fs::remove_file(
        root.path()
            .join(".local/share/swapdex/slots/aaaa1111/.credentials.json"),
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut said = Vec::new();
    let mut first_took = std::time::Duration::ZERO;
    for start in 0..2 {
        let log = root.path().join(format!("proxy-{start}.log"));
        let started = std::time::Instant::now();
        let proxy = ReapedChild::new(start_activated_proxy_logging(
            root.path(),
            "http://127.0.0.1:1",
            &listener,
            std::fs::File::create(&log).unwrap().into(),
        ));
        if start == 0 {
            wait_until("the first start said why", || {
                std::fs::read_to_string(&log)
                    .unwrap()
                    .contains("no account has a readable login")
            });
            first_took = started.elapsed();
        } else {
            // It has nothing to say, so there is nothing to wait for: it gets
            // ten times what the first one needed.
            std::thread::sleep((first_took * 10).max(std::time::Duration::from_millis(1500)));
        }
        proxy.stop();
        said.push(std::fs::read_to_string(&log).unwrap());
    }
    assert!(
        said[0].contains("no account has a readable login"),
        "{said:?}"
    );
    assert!(
        !said[1].contains("no account has a readable login"),
        "the second start repeated it: {said:?}"
    );
}

/// `service install` reports the reason the proxy it starts records, never
/// one left from before: a record from yesterday's refusal on a machine where
/// the account has since signed in would blame a login that works.
#[test]
fn service_install_does_not_report_an_old_refusal() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    let record = root.path().join(".local/share/swapdex/proxy.refused");
    std::fs::write(&record, "an old reason nobody should see").unwrap();
    let out = Command::new(bin())
        .args(["service", "install", "--tool", "claude"])
        .env("SWAPDEX_ROOT", root.path())
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!said.contains("an old reason"), "{said}");
    assert!(!record.exists(), "the old record is gone");
}

/// Write the unit files of a service whose supervisor holds `port`.
fn install_held_service(root: &std::path::Path, port: u16) {
    let home = swapdex::paths::Paths::rooted(root);
    let unit = swapdex::service::unit_path(&home, "claude-code");
    std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
    if cfg!(target_os = "macos") {
        let body = swapdex::service::launchd_plist(
            std::path::Path::new("/x/swapdex"),
            "claude-code",
            std::path::Path::new("/l"),
        )
        .replace(
            "<key>SockServiceName</key><string>8787</string>",
            &format!("<key>SockServiceName</key><string>{port}</string>"),
        );
        std::fs::write(&unit, body).unwrap();
    } else {
        std::fs::write(&unit, "[Service]\n").unwrap();
        let socket = swapdex::service::systemd_socket_path(root, "claude-code");
        std::fs::write(socket, format!("[Socket]\nListenStream=127.0.0.1:{port}\n")).unwrap();
    }
}

fn ensure(root: &std::path::Path) -> std::process::Output {
    output_of_a_launch(
        Command::new(bin())
            .args(["proxy", "--ensure", "--port", "0"])
            .env("SWAPDEX_ROOT", root)
            .env("SWAPDEX_UPSTREAM", "http://127.0.0.1:1")
            .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
            .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
            .env("SWAPDEX_CURL", "/bin/false"),
    )
}

/// With the service's supervisor holding the port, the shim must not start a
/// proxy of its own: it could not bind the port, and taking the port over
/// would stop the service's proxy. It names the port; the supervisor starts
/// the proxy on the first connection.
#[test]
fn ensure_leaves_a_held_port_to_the_supervisor() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    // This test plays the supervisor holding the socket.
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    install_held_service(root.path(), port);

    let out = ensure(root.path());

    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        port.to_string()
    );
    assert!(
        !root.path().join(".local/share/swapdex/proxy").exists(),
        "no proxy of its own was started"
    );
}

/// Unit files are not a listening socket: if loading them failed, or the
/// socket was stopped, naming its port would point every launch at nothing.
/// The shim starts a proxy itself instead, as it did before there was one.
#[test]
fn ensure_does_not_name_a_socket_nobody_listens_on() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    // A port found free and let go can be taken by the next test meanwhile.
    let dead = 1;
    install_held_service(root.path(), dead);

    let _stops = StopsMarkedProxy(root.path().to_path_buf());
    let out = ensured(root.path(), || ensure(root.path()));
    let started = swapdex::proxy::running_proxy_for(
        &swapdex::paths::Paths::rooted(root.path()),
        "claude-code",
    );

    let printed = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_ne!(
        printed,
        dead.to_string(),
        "it named a port nobody listens on"
    );
    let (_, running, _) = started.expect("it started a proxy of its own");
    assert_eq!(printed, running.to_string());
}

/// Units written once but never loaded leave the port to a proxy the shim
/// started itself. Installing again must stop that proxy, or the socket
/// cannot open and the service, which requires it, cannot start.
#[test]
fn installing_over_unloaded_units_stops_the_shims_proxy() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut proxy, port) = start_proxy(root.path(), &upstream, &[]);
    install_held_service(root.path(), port);
    // Reap it the moment it exits, as its real parent would: `service install`
    // waits for the process, and a zombie still answers kill(pid, 0).
    let reaper = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if proxy.try_wait().unwrap().is_some() {
                return true;
            }
            if std::time::Instant::now() > deadline {
                proxy.kill().ok();
                proxy.wait().ok();
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });

    let out = Command::new(bin())
        .args(["service", "install", "--tool", "claude"])
        .env("SWAPDEX_ROOT", root.path())
        .output()
        .unwrap();
    let stopped = reaper.join().unwrap();

    assert!(stopped, "the shim's proxy still holds the port: {out:?}");
}

/// A fake Codex backend: records the Authorization and ChatGPT-Account-ID it was
/// given, plus the path, then answers. No test ever reaches the real backend.
fn fake_codex_upstream(sink: Arc<Mutex<Vec<(String, String, String)>>>) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let head = |name: &'static str| {
                rq.headers()
                    .iter()
                    .find(|h| h.field.equiv(name))
                    .map(|h| h.value.as_str().to_string())
                    .unwrap_or_default()
            };
            let seen = (
                head("authorization"),
                head("chatgpt-account-id"),
                rq.url().to_string(),
            );
            let mut body = Vec::new();
            rq.as_reader().read_to_end(&mut body).ok();
            sink.lock().unwrap().push(seen);
            let _ = rq.respond(tiny_http::Response::from_string("{\"ok\":true}"));
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// Write a Codex slot holding its own ChatGPT login, and optionally make it the
/// default Codex account.
fn seed_codex_slot(
    root: &std::path::Path,
    name: &str,
    id: &str,
    token: &str,
    account_id: &str,
    make_default: bool,
) {
    let store = root.join(".local/share/swapdex");
    let slot = store.join("slots").join(id);
    std::fs::create_dir_all(&slot).unwrap();
    std::fs::write(
        slot.join("auth.json"),
        format!(
            r#"{{"auth_mode":"chatgpt","tokens":{{"access_token":"{token}",
               "refresh_token":"RT","account_id":"{account_id}"}}}}"#
        ),
    )
    .unwrap();
    let mut recs: Vec<serde_json::Value> = std::fs::read(store.join("slots.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    recs.push(serde_json::json!({
        "name": name, "id": id, "config_dir": slot, "adopted": false, "tool": "codex"
    }));
    std::fs::write(
        store.join("slots.json"),
        serde_json::to_vec_pretty(&recs).unwrap(),
    )
    .unwrap();
    if make_default {
        std::fs::write(
            store.join("active-codex"),
            slot.to_string_lossy().as_bytes(),
        )
        .unwrap();
    }
}

// Codex sends its own OAuth bearer and ChatGPT-Account-ID on every turn, so
// changing accounts mid-conversation is a rewrite of that pair - and it has to be
// BOTH, from the same slot, or the backend refuses the request.
#[test]
fn a_running_codex_session_follows_a_pointer_change() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    seed_codex_slot(
        root.path(),
        "home",
        "dddd2222",
        "AT-HOME",
        "acct-home",
        false,
    );
    let sink: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream(sink.clone());

    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0", "--tool", "codex"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM_CODEX", &upstream)
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let port = {
        let out = child.stdout.as_mut().unwrap();
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while out.read(&mut b).unwrap_or(0) == 1 {
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
        }
        let line = String::from_utf8_lossy(&line).to_string();
        line.rsplit(':')
            .next()
            .and_then(|p| p.trim().parse::<u16>().ok())
            .unwrap_or_else(|| panic!("codex proxy did not announce a port: {line}"))
    };

    let post = || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let mut resp = agent
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            // What Codex itself sends: its own pair, which swapdex replaces.
            .header("authorization", "Bearer CLIENT-TOKEN")
            .header("chatgpt-account-id", "acct-client")
            .header("content-type", "application/json")
            .send(b"{\"input\":[]}".as_slice())
            .expect("proxy answered");
        let mut out = String::new();
        resp.body_mut()
            .as_reader()
            .read_to_string(&mut out)
            .unwrap();
        out
    };

    post();
    // Mid-conversation, the user switches Codex accounts.
    let store = root.path().join(".local/share/swapdex");
    std::fs::write(
        store.join("active-codex"),
        store
            .join("slots")
            .join("dddd2222")
            .to_string_lossy()
            .as_bytes(),
    )
    .unwrap();
    post();
    child.kill().ok();
    child.wait().ok();

    let seen = sink.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "both turns reached the backend: {seen:?}");
    assert_eq!(
        (seen[0].0.as_str(), seen[0].1.as_str()),
        ("Bearer AT-WORK", "acct-work"),
        "the first turn used the default account's own pair, not the client's"
    );
    assert_eq!(
        (seen[1].0.as_str(), seen[1].1.as_str()),
        ("Bearer AT-HOME", "acct-home"),
        "the running session moved to the other account, token AND account-id"
    );
    assert!(
        seen[0].2.ends_with("/responses"),
        "forwarded to the backend's responses path: {:?}",
        seen[0].2
    );
}

/// A `/backend-api/...` request that reaches the proxy is answered with the
/// paying account's credentials and sent to the ChatGPT root, like a turn.
///
/// The shim does not route Codex's `chatgpt_base_url` here - Codex refuses a
/// non-HTTPS workspace backend (0.166.0 tried, and fresh launches failed) - so
/// this pins the proxy's own behaviour for such paths, not a shim guarantee.
#[test]
fn codex_usage_is_asked_of_the_account_that_pays() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    let sink: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream(sink.clone());

    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0", "--tool", "codex"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM_CODEX", &upstream)
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let port = {
        let out = child.stdout.as_mut().unwrap();
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while out.read(&mut b).unwrap_or(0) == 1 {
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
        }
        let line = String::from_utf8_lossy(&line).to_string();
        line.rsplit(':')
            .next()
            .and_then(|p| p.trim().parse::<u16>().ok())
            .unwrap_or_else(|| panic!("codex proxy did not announce a port: {line}"))
    };

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let status = agent
        .get(format!("http://127.0.0.1:{port}/backend-api/wham/usage"))
        .header("authorization", "Bearer CLIENT-TOKEN")
        .header("chatgpt-account-id", "acct-client")
        .call()
        .expect("proxy answered")
        .status();
    child.kill().ok();
    child.wait().ok();

    assert_eq!(status.as_u16(), 200, "the usage lookup was not served");
    let seen = sink.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        1,
        "the lookup reached the backend once: {seen:?}"
    );
    assert_eq!(
        (seen[0].0.as_str(), seen[0].1.as_str()),
        ("Bearer AT-WORK", "acct-work"),
        "usage was asked with the session's own login, not the payer's"
    );
    assert_eq!(
        seen[0].2, "/backend-api/wham/usage",
        "the lookup did not land on the ChatGPT backend root"
    );
}

/// Codex reads its usage to draw a status line. That endpoint throttles on its
/// own account, and the proxy took its 429 for the account refusing a turn: the
/// conversation moved to another account, and lost its prompt cache, over a
/// status line.
#[test]
fn a_refused_usage_read_does_not_move_the_session() {
    for refusal in [429, 403] {
        let root = tempfile::tempdir().unwrap();
        seed_codex_slot(root.path(), "a", "codex-a-id", "AT-A", "acct-a", true);
        seed_codex_slot(root.path(), "b", "codex-b-id", "AT-B", "acct-b", false);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let upstream = ControlledUpstream::start(move |request| {
            let account = request
                .headers()
                .iter()
                .find(|header| header.field.equiv("chatgpt-account-id"))
                .map(|header| header.value.as_str().to_string())
                .unwrap_or_default();
            let usage = request.url().ends_with("/wham/usage");
            sink.lock().unwrap().push((usage, account));
            let status = if usage { refusal } else { 200 };
            request
                .respond(tiny_http::Response::from_string("{}").with_status_code(status))
                .unwrap();
        });
        let (proxy, port) = start_codex_proxy(root.path(), upstream.url(), &["--auto"]);
        let proxy = ReapedChild::new(proxy);
        assert_eq!(post_codex_turn(port).0, 200);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let answer = agent
            .get(format!("http://127.0.0.1:{port}/backend-api/wham/usage"))
            .header("authorization", "Bearer CLIENT-TOKEN")
            .header("chatgpt-account-id", "acct-client")
            .call()
            .expect("proxy answered");
        assert_eq!(answer.status().as_u16(), refusal, "Codex is told as it is");
        assert_eq!(post_codex_turn(port).0, 200);
        let output = proxy.stop_with_stdout();
        upstream.close();
        assert_eq!(
            *seen.lock().unwrap(),
            [
                (false, "acct-a".to_string()),
                (true, "acct-a".to_string()),
                (false, "acct-a".to_string()),
            ],
            "{refusal}: {output}"
        );
    }
}

/// A 401 is the login's, not the endpoint's. Left where it was, every repaint of
/// the status line sent the refused refresh token to the login server again.
#[test]
fn a_usage_read_that_finds_a_dead_login_moves_on() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(root.path(), "a", "codex-a-id", "AT-A", "acct-a", true);
    seed_codex_slot(root.path(), "b", "codex-b-id", "AT-B", "acct-b", false);
    swapdex::settings::save(
        &swapdex::paths::Paths::rooted(root.path()),
        &swapdex::settings::Settings {
            proxy_auto: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let exchanges = root.path().join("exchanges");
    let curl = fake_oauth_curl(root.path(), r#"{"error":"invalid_grant"}"#, 400);
    let upstream = ControlledUpstream::start(move |request| {
        let of_a = request.headers().iter().any(|header| {
            header.field.equiv("chatgpt-account-id") && header.value.as_str() == "acct-a"
        });
        let status = if of_a { 401 } else { 200 };
        request
            .respond(tiny_http::Response::from_string("{}").with_status_code(status))
            .unwrap();
    });
    let (proxy, port) = start_codex_proxy_env(
        root.path(),
        upstream.url(),
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", exchanges.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let read = || {
        agent
            .get(format!("http://127.0.0.1:{port}/backend-api/wham/usage"))
            .header("authorization", "Bearer CLIENT-TOKEN")
            .header("chatgpt-account-id", "acct-client")
            .call()
            .expect("proxy answered")
            .status()
            .as_u16()
    };
    let seen = [(); 4].map(|()| read());
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(seen, [200; 4], "b answers: {output}");
    let exchanges = std::fs::read(&exchanges).unwrap_or_default().len();
    assert_eq!(exchanges, 1, "a's refresh token was sent again: {output}");
}

/// Over the usage listener, only the usage read is answered as the payer.
///
/// Measured against the live backend: answering Codex's workspace discovery
/// (`wham/accounts/check`) with the paying account's workspaces stopped Codex
/// at startup - "selected workspace missing from routing discovery". So the
/// usage read gets the payer's pair and every other call keeps the client's.
#[test]
fn the_usage_listener_answers_only_usage_as_the_payer() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    let sink: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream(sink.clone());
    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0", "--tool", "codex"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM_CODEX", &upstream)
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Wait for the announcement, then read the usage port the way the shim does.
    {
        let out = child.stdout.as_mut().unwrap();
        let mut b = [0u8; 1];
        while out.read(&mut b).unwrap_or(0) == 1 && b[0] != b'\n' {}
    }
    let usage = Command::new(bin())
        .args(["proxy", "--usage-port", "--tool", "codex"])
        .env("SWAPDEX_ROOT", root.path())
        .output()
        .unwrap();
    let usage_port: u16 = String::from_utf8_lossy(&usage.stdout)
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no usage port: {usage:?}"));

    let ca = std::fs::read(root.path().join(".local/share/swapdex/codex-tls/ca.pem")).unwrap();
    let ca = ureq::tls::Certificate::from_pem(&ca).unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::new_with_certs(&[ca]))
                .unversioned_rustls_crypto_provider(swapdex::util::tls_provider())
                .build(),
        )
        .build()
        .into();
    for path in [
        "/backend-api/wham/usage",
        "/backend-api/wham/accounts/check",
    ] {
        let status = agent
            .get(format!("https://127.0.0.1:{usage_port}{path}"))
            .header("authorization", "Bearer CLIENT-TOKEN")
            .header("chatgpt-account-id", "acct-client")
            .call()
            .unwrap_or_else(|e| panic!("{path}: {e}"))
            .status();
        assert_eq!(status.as_u16(), 200, "{path}");
    }
    child.kill().ok();
    child.wait().ok();

    let seen = sink.lock().unwrap().clone();
    let pair = |path: &str| {
        seen.iter()
            .find(|(_, _, p)| p == path)
            .map(|(a, b, _)| (a.clone(), b.clone()))
            .unwrap_or_else(|| panic!("{path} never reached the backend: {seen:?}"))
    };
    assert_eq!(
        pair("/backend-api/wham/usage"),
        ("Bearer AT-WORK".into(), "acct-work".into()),
        "the usage read was not asked of the paying account"
    );
    assert_eq!(
        pair("/backend-api/wham/accounts/check"),
        ("Bearer CLIENT-TOKEN".into(), "acct-client".into()),
        "workspace discovery was answered with the payer's workspaces"
    );
}

/// A fake Codex backend that refuses ONE account and serves every other. Records
/// the (authorization, account-id) pair of each request it saw.
fn fake_codex_upstream_refusing(
    sink: Arc<Mutex<Vec<(String, String)>>>,
    refuse_token: &'static str,
    status: u16,
) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let head = |name: &'static str| {
                rq.headers()
                    .iter()
                    .find(|h| h.field.equiv(name))
                    .map(|h| h.value.as_str().to_string())
                    .unwrap_or_default()
            };
            let auth = head("authorization");
            let acct = head("chatgpt-account-id");
            let mut body = Vec::new();
            rq.as_reader().read_to_end(&mut body).ok();
            sink.lock().unwrap().push((auth.clone(), acct));
            let refused = auth.contains(refuse_token);
            let (code, text) = if refused {
                (status, "{\"error\":\"no\"}")
            } else {
                (200, "{\"ok\":true}")
            };
            let _ = rq.respond(
                tiny_http::Response::from_string(text)
                    .with_status_code(tiny_http::StatusCode(code)),
            );
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// Start a Codex proxy against `upstream` and return (child, port).
fn start_codex_proxy(
    root: &std::path::Path,
    upstream: &str,
    extra: &[&str],
) -> (std::process::Child, u16) {
    let mut args = vec!["proxy", "--port", "0", "--tool", "codex"];
    args.extend_from_slice(extra);
    let mut child = Command::new(bin())
        .args(&args)
        .env("SWAPDEX_ROOT", root)
        .env("SWAPDEX_UPSTREAM_CODEX", upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", "/bin/false")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.as_mut().unwrap();
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while out.read(&mut b).unwrap_or(0) == 1 {
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    let line = String::from_utf8_lossy(&line).to_string();
    let port =
        parse_port(&line).unwrap_or_else(|| panic!("codex proxy did not announce a port: {line}"));
    (child, port)
}

/// Post one Codex turn through the proxy and return (status, body).
fn post_codex_turn(port: u16) -> (u16, String) {
    post_codex_body(port, "{\"input\":[]}")
}

fn post_codex_body(port: u16, body: &str) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent
        .post(format!("http://127.0.0.1:{port}/v1/responses"))
        .header("authorization", "Bearer CLIENT-TOKEN")
        .header("chatgpt-account-id", "acct-client")
        .header("content-type", "application/json")
        .send(body.as_bytes())
        .expect("proxy answered");
    let status = resp.status().as_u16();
    let mut out = String::new();
    resp.body_mut()
        .as_reader()
        .read_to_string(&mut out)
        .unwrap();
    (status, out)
}

/// Several windows, and the account that takes the turns off the paused one runs out in the
/// middle of them. Codex puts no refusal on record: only the first turn knew the way back.
#[test]
fn codex_windows_go_on_with_the_paused_account_together() {
    for refusal in [429, 401] {
        let root = tempfile::tempdir().unwrap();
        for (i, name) in ["chosen", "on", "b"].iter().enumerate() {
            let (id, token) = (format!("cx{i}"), format!("AT-{name}"));
            seed_codex_slot(
                root.path(),
                name,
                &id,
                &token,
                &format!("acct-{name}"),
                i == 0,
            );
        }
        let out = Arc::new(AtomicBool::new(false));
        let spent = out.clone();
        let upstream = ControlledUpstream::start(move |request| {
            let auth = request
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"));
            let auth = auth
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let status = match auth.trim_start_matches("Bearer AT-") {
                "chosen" => 429,
                "b" if spent.load(Ordering::SeqCst) => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    refusal
                }
                _ => 200,
            };
            let answer = tiny_http::Response::from_string(auth).with_status_code(status);
            request.respond(answer).unwrap();
        });
        let (proxy, port) = start_codex_proxy(root.path(), upstream.url(), &["--auto"]);
        let proxy = ReapedChild::new(proxy);
        assert_eq!(post_codex_turn(port).1, "Bearer AT-on");
        let paused = Command::new(bin())
            .args(["pause", "on"])
            .env("SWAPDEX_ROOT", root.path())
            .env("HOME", root.path())
            .status();
        assert!(paused.unwrap().success());
        post_codex_turn(port);
        assert_eq!(post_codex_turn(port).1, "Bearer AT-b");
        out.store(true, Ordering::SeqCst);
        let windows = || {
            let turns: Vec<_> = (0..4)
                .map(|_| std::thread::spawn(move || post_codex_turn(port)))
                .collect();
            turns.into_iter().map(|turn| turn.join().unwrap())
        };
        for _ in 0..3 {
            for turn in windows() {
                assert_eq!(turn, (200, "Bearer AT-on".to_string()), "{refusal}");
            }
        }
        upstream.close();
        drop(proxy);
    }
}

/// The account that has the turns now does not have a model that the paused one has. The
/// turns for it go back there, and the other one is asked for it once.
#[test]
fn a_codex_model_that_the_next_account_lacks_stays_with_the_paused_one() {
    let root = tempfile::tempdir().unwrap();
    for (i, name) in ["chosen", "on", "b"].iter().enumerate() {
        let (id, token) = (format!("cx{i}"), format!("AT-{name}"));
        seed_codex_slot(
            root.path(),
            name,
            &id,
            &token,
            &format!("acct-{name}"),
            i == 0,
        );
    }
    let asked = Arc::new(Mutex::new(Vec::new()));
    let sink = asked.clone();
    let out = Arc::new(AtomicBool::new(false));
    let spent = out.clone();
    let upstream = ControlledUpstream::start(move |mut request| {
        let auth = request
            .headers()
            .iter()
            .find(|h| h.field.equiv("authorization"));
        let auth = auth
            .map(|h| h.value.as_str().to_string())
            .unwrap_or_default();
        let name = auth.trim_start_matches("Bearer AT-").to_string();
        let mut body = String::new();
        request.as_reader().read_to_string(&mut body).unwrap();
        let status = match name.as_str() {
            "chosen" => 429,
            "on" if spent.load(Ordering::SeqCst) => 429,
            "b" if body.contains("large") => 404,
            _ => 200,
        };
        sink.lock().unwrap().push(name);
        let answer = tiny_http::Response::from_string("{}").with_status_code(status);
        request.respond(answer).unwrap();
    });
    let (proxy, port) = start_codex_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);
    let turns = |models: &[&str]| {
        for model in models {
            let body = format!(r#"{{"model":"{model}","input":[]}}"#);
            assert_eq!(post_codex_body(port, &body).0, 200, "{model}");
        }
        std::mem::take(&mut *asked.lock().unwrap()).join(" ")
    };
    assert_eq!(turns(&["small", "small"]), "chosen on on");
    let paused = Command::new(bin())
        .args(["pause", "on"])
        .env("SWAPDEX_ROOT", root.path())
        .env("HOME", root.path())
        .status();
    assert!(paused.unwrap().success());
    assert_eq!(turns(&["small", "small", "small"]), "chosen on b b");
    assert_eq!(turns(&["large", "large", "small", "large"]), "b on on b on");
    // Paused as well, it takes a turn that would fail otherwise.
    let paused = Command::new(bin())
        .args(["pause", "b"])
        .env("SWAPDEX_ROOT", root.path())
        .env("HOME", root.path())
        .status();
    assert!(paused.unwrap().success());
    assert_eq!(turns(&["small"]), "on");
    out.store(true, Ordering::SeqCst);
    // What it says instead of serving is no answer. The refusal before it is.
    let (status, _) = post_codex_body(port, r#"{"model":"large","input":[]}"#);
    assert_eq!(status, 429);
    assert!(turns(&["small", "small", "small"]).ends_with(" b"));
    upstream.close();
    drop(proxy);
}

/// Codex says nothing about its limits, so that a refusal is not on record. A pause of the
/// account that the proxy had moved the turns to did nothing for hours, and asking the
/// spent accounts first at every turn would be no better.
#[test]
fn a_paused_codex_account_is_left_for_one_that_answers() {
    let root = tempfile::tempdir().unwrap();
    for (i, name) in ["chosen", "on", "spent", "b"].iter().enumerate() {
        let (id, token) = (format!("cx{i}"), format!("AT-{name}"));
        seed_codex_slot(
            root.path(),
            name,
            &id,
            &token,
            &format!("acct-{name}"),
            i == 0,
        );
    }
    let asked = Arc::new(Mutex::new(Vec::new()));
    let spent = Arc::new(Mutex::new(vec!["chosen", "spent", "b"]));
    let (sink, refuses) = (asked.clone(), spent.clone());
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|h| h.field.equiv("authorization"));
        let auth = auth
            .map(|h| h.value.as_str().to_string())
            .unwrap_or_default();
        let name = auth.trim_start_matches("Bearer AT-").to_string();
        let status = if refuses.lock().unwrap().contains(&name.as_str()) {
            429
        } else {
            200
        };
        sink.lock().unwrap().push(name);
        let answer = tiny_http::Response::from_string("{}").with_status_code(status);
        request.respond(answer).unwrap();
    });
    let (proxy, port) = start_codex_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);
    let turns = |n: usize| {
        for _ in 0..n {
            assert_eq!(post_codex_turn(port).0, 200);
        }
        std::mem::take(&mut *asked.lock().unwrap()).join(" ")
    };
    let first = turns(3);
    assert!(first.ends_with("on on on"), "{first}");
    let paused = Command::new(bin())
        .args(["pause", "on"])
        .env("SWAPDEX_ROOT", root.path())
        .env("HOME", root.path())
        .status();
    assert!(paused.unwrap().success());
    // Each of the others is asked once, one in a turn, and the turn is served.
    assert_eq!(turns(5), "chosen on spent on b on on on");
    let pause = |how: &str| {
        let done = Command::new(bin())
            .args([how, "on"])
            .env("SWAPDEX_ROOT", root.path())
            .env("HOME", root.path())
            .status();
        assert!(done.unwrap().success());
    };
    pause("resume");
    turns(1);
    pause("pause");
    spent.lock().unwrap().retain(|name| *name != "b");
    assert_eq!(turns(5), "chosen on spent on b b b");
    // It refuses as well, and nobody is asked again and again.
    spent.lock().unwrap().push("b");
    assert_eq!(turns(4), "b on on on on");
    upstream.close();
    drop(proxy);
}

fn seed_signal_test_account(root: &std::path::Path, tool: &str) {
    if tool == "codex" {
        seed_codex_slot(root, "work", "codex-work", "AT-WORK", "acct-work", true);
    } else {
        seed_slot(root, "work", "claude-work", "AT-WORK", true);
    }
}

fn start_signal_test_proxy(
    root: &std::path::Path,
    tool: &str,
    upstream: &str,
) -> (ReapedChild, u16) {
    let mut command = Command::new(bin());
    command
        .args(["proxy", "--port", "0"])
        .env("SWAPDEX_ROOT", root)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", "/bin/false")
        // Keep stdout open without relying on a blocking read for readiness.
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if tool == "codex" {
        command
            .args(["--tool", "codex"])
            .env("SWAPDEX_UPSTREAM_CODEX", upstream);
    } else {
        command.env("SWAPDEX_UPSTREAM", upstream);
    }
    let child = command.spawn().unwrap();
    let pid = child.id();
    let mut proxy = ReapedChild::new(child);
    let paths = swapdex::paths::Paths::rooted(root);
    let deadline = std::time::Instant::now() + PATIENCE;
    loop {
        if let Some(status) = proxy.0.as_mut().unwrap().try_wait().unwrap() {
            panic!("{tool} proxy exited during startup: {status}");
        }
        if let Some((marker_pid, port, build)) = swapdex::proxy::running_proxy_for(&paths, tool) {
            assert_eq!(marker_pid, pid as i32, "proxy marker named another process");
            assert!(!build.is_empty(), "proxy marker omitted its build identity");
            return (proxy, port);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{tool} proxy did not become ready"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn post_signal_test_turn(tool: &str, port: u16) -> u16 {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(PATIENCE))
        .build()
        .into();
    let (path, body) = if tool == "codex" {
        ("/v1/responses", r#"{"input":[]}"#)
    } else {
        ("/v1/messages", r#"{"turn":1}"#)
    };
    let mut request = agent
        .post(format!("http://127.0.0.1:{port}{path}"))
        .header("authorization", "Bearer CLIENT-TOKEN")
        .header("content-type", "application/json");
    if tool == "codex" {
        request = request.header("chatgpt-account-id", "acct-client");
    }
    let mut response = request
        .send(body.as_bytes())
        .expect("proxy answered within the test deadline");
    let status = response.status().as_u16();
    let mut response_body = Vec::new();
    response
        .body_mut()
        .as_reader()
        .read_to_end(&mut response_body)
        .expect("proxy response completed within the test deadline");
    status
}

fn assert_proxy_stays_running(
    proxy: &mut ReapedChild,
    duration: std::time::Duration,
    context: &str,
) {
    let deadline = std::time::Instant::now() + duration;
    loop {
        let status = proxy.0.as_mut().unwrap().try_wait().unwrap();
        assert!(
            status.is_none(),
            "proxy exited {context}: {}",
            status.unwrap()
        );
        if std::time::Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn executable_proxy_ignores_sigpipe_and_keeps_serving(tool: &str) {
    let root = tempfile::tempdir().unwrap();
    seed_signal_test_account(root.path(), tool);
    let upstream = ControlledUpstream::start(|mut request| {
        let mut body = Vec::new();
        request.as_reader().read_to_end(&mut body).ok();
        request
            .respond(tiny_http::Response::from_string(r#"{"ok":true}"#))
            .ok();
    });
    let (mut proxy, port) = start_signal_test_proxy(root.path(), tool, upstream.url());
    let pid = proxy.0.as_ref().unwrap().id();

    let sent = unsafe { libc::kill(pid as libc::pid_t, libc::SIGPIPE) };
    assert_eq!(sent, 0, "could not send SIGPIPE to the {tool} proxy");
    assert_proxy_stays_running(
        &mut proxy,
        std::time::Duration::from_millis(500),
        "after SIGPIPE",
    );
    assert_eq!(
        post_signal_test_turn(tool, port),
        200,
        "the same {tool} proxy did not answer after SIGPIPE"
    );
    assert_eq!(proxy.0.as_ref().unwrap().id(), pid);

    proxy.stop();
    upstream.close();
}

#[test]
fn executable_claude_proxy_ignores_sigpipe_and_keeps_serving() {
    executable_proxy_ignores_sigpipe_and_keeps_serving("claude-code");
}

#[test]
fn executable_codex_proxy_ignores_sigpipe_and_keeps_serving() {
    executable_proxy_ignores_sigpipe_and_keeps_serving("codex");
}

fn open_turn_for_disconnect(port: u16, tool: &str) -> std::net::TcpStream {
    let (path, body, identity) = if tool == "codex" {
        (
            "/v1/responses",
            r#"{"input":[]}"#,
            "Authorization: Bearer CLIENT-TOKEN\r\nChatGPT-Account-ID: acct-client\r\n",
        )
    } else {
        (
            "/v1/messages",
            r#"{"turn":1}"#,
            "Authorization: Bearer CLIENT-TOKEN\r\n",
        )
    };
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{identity}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut client = std::net::TcpStream::connect_timeout(&address, PATIENCE).unwrap();
    client.set_write_timeout(Some(PATIENCE)).unwrap();
    client.write_all(request.as_bytes()).unwrap();
    client
}

fn reset_client_connection(client: std::net::TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let set = unsafe {
        libc::setsockopt(
            client.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&linger as *const libc::linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(set, 0, "could not configure a reset-on-close client");
    drop(client);
}

fn executable_proxy_survives_a_disconnected_client(tool: &str) {
    let root = tempfile::tempdir().unwrap();
    seed_signal_test_account(root.path(), tool);
    let (received_tx, received_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (responded_tx, responded_rx) = std::sync::mpsc::channel();
    let mut first = true;
    let upstream = ControlledUpstream::start(move |mut request| {
        let mut body = Vec::new();
        request.as_reader().read_to_end(&mut body).ok();
        let was_first = std::mem::replace(&mut first, false);
        let released = if was_first {
            received_tx.send(()).is_ok() && release_rx.recv_timeout(PATIENCE).is_ok()
        } else {
            true
        };
        let answered = released
            && request
                .respond(tiny_http::Response::from_string(r#"{"ok":true}"#))
                .is_ok();
        if was_first {
            responded_tx.send(answered).ok();
        }
    });
    let (mut proxy, port) = start_signal_test_proxy(root.path(), tool, upstream.url());
    let pid = proxy.0.as_ref().unwrap().id();

    let client = open_turn_for_disconnect(port, tool);
    received_rx
        .recv_timeout(PATIENCE)
        .expect("the upstream did not receive the abandoned turn");
    reset_client_connection(client);
    release_tx.send(()).unwrap();
    assert!(
        responded_rx
            .recv_timeout(PATIENCE)
            .expect("the upstream did not finish the abandoned turn"),
        "the upstream could not answer the abandoned turn"
    );
    assert_proxy_stays_running(
        &mut proxy,
        std::time::Duration::from_millis(500),
        "after a client disconnected before its response",
    );
    assert_eq!(
        post_signal_test_turn(tool, port),
        200,
        "the same {tool} proxy did not answer after a client disconnected"
    );
    assert_eq!(proxy.0.as_ref().unwrap().id(), pid);

    proxy.stop();
    upstream.close();
}

#[test]
fn executable_claude_proxy_survives_a_disconnected_client() {
    executable_proxy_survives_a_disconnected_client("claude-code");
}

#[test]
fn executable_codex_proxy_survives_a_disconnected_client() {
    executable_proxy_survives_a_disconnected_client("codex");
}

fn select_serving(root: &std::path::Path, tool: &str, name: &str) {
    let paths = swapdex::paths::Paths::rooted(root);
    swapdex::slots::Slots::open_for(&paths, tool)
        .unwrap()
        .set_serving(name)
        .unwrap();
}

/// A Codex proxy must never search Claude's registry when its selected account
/// is already benched. That produces neither a valid fallback nor a useful
/// error; it attempts to load a Claude home as a Codex login.
#[test]
fn codex_preemptive_fallback_stays_in_the_codex_registry() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(
        root.path(),
        "claude-only",
        "claude-only-id",
        "AT-CLAUDE",
        true,
    );
    seed_codex_slot(root.path(), "a", "codex-a-id", "AT-A", "acct-a", true);
    seed_codex_slot(root.path(), "b", "codex-b-id", "AT-B", "acct-b", false);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream_refusing(Arc::clone(&seen), "AT-A", 401);
    let (proxy, port) = start_codex_proxy(root.path(), &upstream, &["--auto"]);
    let proxy = ReapedChild::new(proxy);

    assert_eq!(post_codex_turn(port).0, 200, "A refused, then B served");
    // Selecting it again asks for one more try, which it refuses too.
    select_serving(root.path(), "codex", "a");
    assert_eq!(post_codex_turn(port).0, 200, "refused again, B served");
    // A lapsed login with nothing to renew it is known not to serve before
    // anything is sent: this is the choice that has to stay within Codex.
    std::fs::write(
        root.path()
            .join(".local/share/swapdex/slots/codex-a-id/auth.json"),
        format!(r#"{{"tokens":{{"access_token":"{CODEX_JWT_LAPSED}","account_id":"acct-a"}}}}"#),
    )
    .unwrap();
    select_serving(root.path(), "codex", "a");
    assert_eq!(
        post_codex_turn(port).0,
        200,
        "a Codex selection that cannot serve should fall back within Codex"
    );

    proxy.stop();
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .all(|(auth, account)| auth != "Bearer AT-CLAUDE" && account.starts_with("acct-")),
        "Codex fallback crossed into a Claude slot: {seen:?}"
    );
    assert_eq!(
        seen,
        vec![
            ("Bearer AT-A".into(), "acct-a".into()),
            ("Bearer AT-B".into(), "acct-b".into()),
            ("Bearer AT-A".into(), "acct-a".into()),
            ("Bearer AT-B".into(), "acct-b".into()),
            ("Bearer AT-B".into(), "acct-b".into()),
        ]
    );
}

fn set_codex_id_token(root: &std::path::Path, id: &str, id_token: Option<String>) {
    let auth = root
        .join(".local/share/swapdex/slots")
        .join(id)
        .join("auth.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&auth).unwrap()).unwrap();
    let tokens = value["tokens"].as_object_mut().unwrap();
    match id_token {
        Some(token) => {
            tokens.insert("id_token".into(), token.into());
        }
        None => {
            tokens.remove("id_token");
        }
    }
    std::fs::write(auth, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

fn controlled_codex_upstream_refusing(
    sink: Arc<Mutex<Vec<(String, String)>>>,
    refuse_token: &str,
) -> ControlledUpstream {
    let refuse_token = refuse_token.to_string();
    ControlledUpstream::start(move |mut request| {
        let header = |name: &'static str| {
            request
                .headers()
                .iter()
                .find(|header| header.field.equiv(name))
                .map(|header| header.value.as_str().to_string())
                .unwrap_or_default()
        };
        let auth = header("authorization");
        let account = header("chatgpt-account-id");
        let mut body = Vec::new();
        request.as_reader().read_to_end(&mut body).ok();
        sink.lock().unwrap().push((auth.clone(), account));
        let refused = auth == format!("Bearer {refuse_token}");
        request
            .respond(
                tiny_http::Response::from_string(if refused {
                    "{\"error\":\"spent\"}"
                } else {
                    "{\"ok\":true}"
                })
                .with_status_code(if refused { 429 } else { 200 }),
            )
            .ok();
    })
}

#[test]
fn codex_failover_skips_a_twin_subject_and_workspace() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(root.path(), "a", "id-a", "AT-A", "workspace", true);
    seed_codex_slot(
        root.path(),
        "a-twin",
        "id-a-twin",
        "AT-TWIN",
        "workspace",
        false,
    );
    seed_codex_slot(root.path(), "c", "id-c", "AT-C", "workspace-c", false);
    let subject = codex_id_token("subject-a");
    set_codex_id_token(root.path(), "id-a", Some(subject.clone()));
    set_codex_id_token(root.path(), "id-a-twin", Some(subject));
    set_codex_id_token(root.path(), "id-c", Some(codex_id_token("subject-c")));

    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = controlled_codex_upstream_refusing(Arc::clone(&seen), "AT-A");
    let (proxy, port) = start_codex_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_codex_turn(port).0, 200);
    proxy.stop();
    upstream.close();
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            ("Bearer AT-A".into(), "workspace".into()),
            ("Bearer AT-C".into(), "workspace-c".into()),
        ],
        "the refused payer's twin must not receive the same turn"
    );
}

#[test]
fn codex_failover_keeps_distinct_subjects_in_one_workspace() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(root.path(), "a", "id-a", "AT-A", "workspace", true);
    seed_codex_slot(root.path(), "b", "id-b", "AT-B", "workspace", false);
    set_codex_id_token(root.path(), "id-a", Some(codex_id_token("subject-a")));
    set_codex_id_token(root.path(), "id-b", Some(codex_id_token("subject-b")));

    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = controlled_codex_upstream_refusing(Arc::clone(&seen), "AT-A");
    let (proxy, port) = start_codex_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_codex_turn(port).0, 200);
    proxy.stop();
    upstream.close();
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            ("Bearer AT-A".into(), "workspace".into()),
            ("Bearer AT-B".into(), "workspace".into()),
        ],
        "workspace membership alone must not merge distinct users"
    );
}

#[test]
fn codex_failover_uses_workspace_for_opaque_id_tokens() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(root.path(), "a", "id-a", "AT-A", "workspace", true);
    seed_codex_slot(
        root.path(),
        "a-twin",
        "id-a-twin",
        "AT-TWIN",
        "workspace",
        false,
    );
    seed_codex_slot(root.path(), "c", "id-c", "AT-C", "workspace-c", false);
    set_codex_id_token(root.path(), "id-a", Some("not-a-jwt".into()));
    set_codex_id_token(root.path(), "id-a-twin", None);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = controlled_codex_upstream_refusing(Arc::clone(&seen), "AT-A");
    let (proxy, port) = start_codex_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_codex_turn(port).0, 200);
    proxy.stop();
    upstream.close();
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            ("Bearer AT-A".into(), "workspace".into()),
            ("Bearer AT-C".into(), "workspace-c".into()),
        ],
        "opaque credentials keep the workspace fallback instead of retrying a twin"
    );
}

/// A refusal from an older in-flight request must not install a rotation after
/// a newer explicit serving choice, whether or not another turn has observed it.
/// The late request receives its own refusal; the selected account serves every
/// subsequent turn. Exercise both protocols and both auto policies.
#[test]
fn late_inflight_refusal_cannot_override_a_newer_human_selection() {
    for tool in ["claude-code", "codex"] {
        for auto in [false, true] {
            for choice_observed_by_request in [false, true] {
                let root = tempfile::tempdir().unwrap();
                if tool == "codex" {
                    for (name, id, token, account, default) in [
                        ("a", "codex-a", "AT-A", "acct-a", true),
                        ("b", "codex-b", "AT-B", "acct-b", false),
                        ("c", "codex-c", "AT-C", "acct-c", false),
                    ] {
                        seed_codex_slot(root.path(), name, id, token, account, default);
                    }
                } else {
                    for (name, id, token, default) in [
                        ("a", "claude-a", "AT-A", true),
                        ("b", "claude-b", "AT-B", false),
                        ("c", "claude-c", "AT-C", false),
                    ] {
                        seed_slot(root.path(), name, id, token, default);
                    }
                }

                let seen = Arc::new(Mutex::new(Vec::new()));
                let sink = Arc::clone(&seen);
                let first_a = Arc::new(AtomicBool::new(true));
                let reject_a = Arc::clone(&first_a);
                let started = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
                let started_by_upstream = Arc::clone(&started);
                let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
                let release_upstream = Arc::clone(&release);
                let upstream = ControlledUpstream::start_concurrent(move |mut request| {
                    let auth = request
                        .headers()
                        .iter()
                        .find(|header| header.field.equiv("authorization"))
                        .map(|header| header.value.as_str().to_string())
                        .unwrap_or_default();
                    let mut body = Vec::new();
                    request.as_reader().read_to_end(&mut body).ok();
                    sink.lock().unwrap().push(auth.clone());
                    let late = auth == "Bearer AT-A" && reject_a.swap(false, Ordering::SeqCst);
                    if late {
                        let (ready, wake) = &*started_by_upstream;
                        *ready.lock().unwrap() = true;
                        wake.notify_all();
                        let (go, wake) = &*release_upstream;
                        let guard = go.lock().unwrap();
                        let _ = wake.wait_timeout_while(guard, PATIENCE, |go| !*go).unwrap();
                    }
                    let status: u16 = if late { 401 } else { 200 };
                    request
                        .respond(
                            tiny_http::Response::from_string(if late {
                                "{\"error\":\"rejected A\"}"
                            } else {
                                "{\"ok\":true}"
                            })
                            .with_status_code(status),
                        )
                        .ok();
                });
                let extra = if auto {
                    vec!["--auto"]
                } else {
                    vec!["--no-auto"]
                };
                let (proxy, port) = if tool == "codex" {
                    start_codex_proxy(root.path(), upstream.url(), &extra)
                } else {
                    start_proxy_with_env(
                        root.path(),
                        upstream.url(),
                        &extra,
                        &[("SWAPDEX_CURL", "/bin/false")],
                    )
                };
                let proxy = ReapedChild::new(proxy);

                let request_one = std::thread::spawn(move || {
                    if tool == "codex" {
                        post_codex_turn(port).0
                    } else {
                        post_through_status(port, "{\"turn\":1}")
                    }
                });
                let (ready, wake) = &*started;
                let guard = ready.lock().unwrap();
                let (guard, timeout) = wake
                    .wait_timeout_while(guard, PATIENCE, |ready| !*ready)
                    .unwrap();
                assert!(*guard && !timeout.timed_out(), "A never reached upstream");
                drop(guard);

                select_serving(root.path(), tool, "c");
                if choice_observed_by_request {
                    let second = if tool == "codex" {
                        post_codex_turn(port).0
                    } else {
                        post_through_status(port, "{\"turn\":2}")
                    };
                    assert_eq!(second, 200, "new human choice C should serve immediately");
                }
                let (go, wake) = &*release;
                *go.lock().unwrap() = true;
                wake.notify_all();
                let first = request_one.join().unwrap();
                let third = if tool == "codex" {
                    post_codex_turn(port).0
                } else {
                    post_through_status(port, "{\"turn\":3}")
                };
                let output = proxy.stop_with_stdout();
                upstream.close();
                let seen = seen.lock().unwrap().clone();
                // The payer's refusal comes back as a 403 the client shows, never
                // as a 401 that would make it renew the window's own login.
                let refused = 403;
                assert_eq!(
                    first, refused,
                    "tool={tool} auto={auto} preobserved={choice_observed_by_request}: late A did not keep its own result; seen={seen:?}\n{output}"
                );
                assert_eq!(
                    third, 200,
                    "tool={tool} auto={auto} preobserved={choice_observed_by_request}: {output}"
                );
                let mut expected = vec!["Bearer AT-A".to_string()];
                if choice_observed_by_request {
                    expected.push("Bearer AT-C".to_string());
                }
                expected.push("Bearer AT-C".to_string());
                assert_eq!(
                    seen,
                    expected,
                    "tool={tool} auto={auto} preobserved={choice_observed_by_request}: a late refusal displaced C"
                );
            }
        }
    }
}

/// Once an upstream has fully accepted a body, a TCP reset does not reveal
/// whether the operation ran. Replaying that POST can duplicate a paid turn.
#[test]
fn accepted_post_is_not_replayed_after_an_ambiguous_transport_failure() {
    for tool in ["claude-code", "codex"] {
        let root = tempfile::tempdir().unwrap();
        if tool == "codex" {
            seed_codex_slot(root.path(), "a", "codex-a", "AT-A", "acct-a", true);
        } else {
            seed_slot(root.path(), "a", "claude-a", "AT-A", true);
        }
        let upstream = ResetAfterReadUpstream::start();
        let (proxy, port) = if tool == "codex" {
            start_codex_proxy(root.path(), upstream.url(), &[])
        } else {
            start_proxy(root.path(), upstream.url(), &[])
        };
        let proxy = ReapedChild::new(proxy);
        let status = if tool == "codex" {
            post_codex_turn(port).0
        } else {
            post_through_status(port, "{\"turn\":1}")
        };
        assert_eq!(status, 502, "an ambiguous {tool} result must surface");
        proxy.stop();
        let seen = upstream.seen();
        upstream.close();
        assert_eq!(
            seen.len(),
            1,
            "the accepted {tool} POST was replayed: {seen:?}"
        );
        assert_eq!(seen[0].0, "POST");
        assert!(!seen[0].1.is_empty());
    }
}

#[test]
fn bodyless_get_still_retries_after_a_transport_reset() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "claude-a", "AT-A", true);
    let upstream = ResetAfterReadUpstream::start();
    let (proxy, port) = start_proxy(root.path(), upstream.url(), &[]);
    let proxy = ReapedChild::new(proxy);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let response = agent
        .get(format!("http://127.0.0.1:{port}/v1/messages"))
        .header("authorization", "Bearer CLIENT-TOKEN")
        .call()
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    proxy.stop();
    let seen = upstream.seen();
    upstream.close();
    assert_eq!(seen.len(), 2, "the safe GET retry was removed: {seen:?}");
    assert!(seen
        .iter()
        .all(|(method, body)| method == "GET" && body.is_empty()));
}

/// Codex carries account identity in a header instead of Claude's body field.
/// Explicit off must preserve both client headers, beat `--account`, survive a
/// restart, and return one upstream failure without rotating or retrying.
#[test]
fn codex_serve_off_is_durable_passthrough_and_beats_a_pin() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    let off = Command::new(bin())
        .args(["serve", "--off", "--tool", "codex"])
        .env("SWAPDEX_ROOT", root.path())
        .output()
        .unwrap();
    assert!(off.status.success(), "serve --off failed: {off:?}");

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream_refusing(sink.clone(), "", 403);
    for _ in 0..2 {
        let (mut proxy, port) =
            start_codex_proxy(root.path(), &upstream, &["--auto", "--account", "work"]);
        let (status, _) = post_codex_turn(port);
        assert_eq!(status, 403, "the client's upstream failure was replaced");
        proxy.kill().ok();
        proxy.wait().ok();
    }

    let marker = root.path().join(".local/share/swapdex/serving-codex");
    assert!(marker.exists(), "off did not survive the proxy restart");
    let seen = sink.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "a failed passthrough was retried: {seen:?}");
    assert!(
        seen.iter()
            .all(|(auth, account)| auth == "Bearer CLIENT-TOKEN" && account == "acct-client"),
        "managed Codex identity overrode the client: {seen:?}"
    );
}

/// Every command surface that labels a payer must distinguish explicit off
/// from legacy pointer absence. The default is still where sessions launch,
/// but it must not be presented as paying while passthrough is selected.
#[test]
fn cli_payer_labels_do_not_claim_the_default_while_off() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    let run = |args: &[&str]| {
        let out = Command::new(bin())
            .args(args)
            .env("SWAPDEX_ROOT", root.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?} failed: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    run(&["serve", "--off", "--tool", "codex"]);

    let list = run(&["ls"]);
    assert!(
        !list.contains("<- pays"),
        "ls claimed a managed account pays while off:\n{list}"
    );
    let status = run(&["status", "--short"]);
    assert!(
        !status.contains("codex:work"),
        "status claimed the default pays while off:\n{status}"
    );
    let serving = run(&["serve", "--tool", "codex"]);
    assert!(
        serving.contains("passthrough") || serving.contains("off"),
        "serve did not report the durable off state:\n{serving}"
    );
    let quiet = run(&["serve", "--quiet", "--tool", "codex"]);
    assert!(
        !quiet.contains("work"),
        "the payer label named the default while off:\n{quiet}"
    );
}

// The point of --auto for Codex: a turn the current account cannot serve is
// handed to another one and served THERE, rather than handed back as a failure.
// Codex has no zero-spend usage endpoint to read ahead of the wall, so this
// refusal is the only signal there is - if it is not acted on, nothing is.
#[test]
fn a_refused_codex_turn_is_re_served_on_another_account() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    seed_codex_slot(
        root.path(),
        "home",
        "dddd2222",
        "AT-HOME",
        "acct-home",
        false,
    );
    let sink: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream_refusing(sink.clone(), "AT-WORK", 429);

    let (mut child, port) = start_codex_proxy(root.path(), &upstream, &["--auto"]);
    let (status, body) = post_codex_turn(port);
    child.kill().ok();
    child.wait().ok();

    let seen = sink.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        2,
        "the same turn was tried twice - once refused, once served: {seen:?}"
    );
    assert_eq!(
        (seen[0].0.as_str(), seen[0].1.as_str()),
        ("Bearer AT-WORK", "acct-work"),
        "the default account went first"
    );
    assert_eq!(
        (seen[1].0.as_str(), seen[1].1.as_str()),
        ("Bearer AT-HOME", "acct-home"),
        "and the pair moved together to the account that could serve it"
    );
    assert_eq!(status, 200, "the client got the answer, not the refusal");
    assert!(body.contains("ok"), "body relayed from the serving account");
}

/// A refused Codex turn goes to the account with the most Codex quota left. The
/// order came from the proxy's own measurements, which on a Codex proxy are
/// Claude's - seeded from Claude's cache by account name, since nothing
/// measures Codex that way - so the turn went to whichever account had the
/// roomiest Claude window, here one with 2% of its Codex week left.
#[test]
fn a_refused_codex_turn_goes_to_the_account_with_codex_quota_left() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    seed_codex_slot(
        root.path(),
        "near",
        "dddd2222",
        "AT-NEAR",
        "acct-near",
        false,
    );
    seed_codex_slot(
        root.path(),
        "fresh",
        "eeee3333",
        "AT-FRESH",
        "acct-fresh",
        false,
    );
    let store = root.path().join(".local/share/swapdex");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (hour, week) = (now + 3600, now + 5 * 86400);
    // The Claude accounts of the same names, the other way round.
    std::fs::write(
        store.join("quota-cache.json"),
        format!(
            r#"{{"near": {{"five_h": 1.0, "five_h_reset": {hour}, "at": {now}}},
                "fresh": {{"five_h": 99.0, "five_h_reset": {hour}, "at": {now}}}}}"#
        ),
    )
    .unwrap();
    std::fs::write(
        store.join("codex-quota-cache.json"),
        format!(
            r#"{{"near": {{"seven_d": 98.0, "seven_d_reset": {week}, "at": {now}}},
                "fresh": {{"seven_d": 10.0, "seven_d_reset": {week}, "at": {now}}}}}"#
        ),
    )
    .unwrap();
    let sink: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream_refusing(sink.clone(), "AT-WORK", 429);

    let (mut child, port) = start_codex_proxy(root.path(), &upstream, &["--auto"]);
    let (status, _body) = post_codex_turn(port);
    child.kill().ok();
    child.wait().ok();

    let seen = sink.lock().unwrap().clone();
    assert_eq!(status, 200, "{seen:?}");
    assert_eq!(
        seen.get(1).map(|s| s.0.as_str()),
        Some("Bearer AT-FRESH"),
        "the refused turn went past the account with Codex quota left: {seen:?}"
    );
}

// Without --auto the refusal is the answer. Moving a session on by itself is a
// decision the user opts into, and a proxy that quietly reached for another
// account would spend quota nobody asked it to spend.
#[test]
fn without_auto_a_refused_codex_turn_is_returned_as_is() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "eeee1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    seed_codex_slot(
        root.path(),
        "home",
        "ffff2222",
        "AT-HOME",
        "acct-home",
        false,
    );
    let sink: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream_refusing(sink.clone(), "AT-WORK", 429);

    let (mut child, port) = start_codex_proxy(root.path(), &upstream, &[]);
    let (status, _) = post_codex_turn(port);
    child.kill().ok();
    child.wait().ok();

    assert_eq!(status, 429, "the upstream's answer, verbatim");
    assert_eq!(
        sink.lock().unwrap().len(),
        1,
        "no other account was touched"
    );
}

// A 401 is not a quota problem, but it is equally a turn this account cannot
// serve - so with --auto it moves too, and the refused account is kept out of
// the rest of the run rather than tried again on the next turn.
#[test]
fn a_rejected_codex_login_also_hands_the_turn_on() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "aaaa9999",
        "AT-WORK",
        "acct-work",
        true,
    );
    seed_codex_slot(
        root.path(),
        "home",
        "bbbb9999",
        "AT-HOME",
        "acct-home",
        false,
    );
    let sink: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream_refusing(sink.clone(), "AT-WORK", 401);

    let (mut child, port) = start_codex_proxy(root.path(), &upstream, &["--auto"]);
    let (first, _) = post_codex_turn(port);
    // A second turn must not walk back into the account that just refused.
    let (second, _) = post_codex_turn(port);
    child.kill().ok();
    child.wait().ok();

    assert_eq!((first, second), (200, 200), "both turns were served");
    let tokens: Vec<String> = sink
        .lock()
        .unwrap()
        .iter()
        .map(|(a, _)| a.clone())
        .collect();
    assert_eq!(
        tokens,
        vec![
            "Bearer AT-WORK".to_string(),
            "Bearer AT-HOME".to_string(),
            "Bearer AT-HOME".to_string(),
        ],
        "the rejected account is tried once, then left alone: {tokens:?}"
    );
}

// The goal the tool exists for: conversations stay in one place, accounts swap
// underneath as they run out. `serve` says who pays without moving where
// sessions start, so a running conversation changes account and its store - and
// therefore everything `claude -r` can offer - is untouched.
#[test]
fn serve_moves_who_pays_without_moving_where_sessions_live() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    seed_slot(root.path(), "payer", "bbbb2222", "AT-PAYER", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);

    post_through(port, "{\"turn\":1}");

    // Hand turns to the other account, the way `swapdex serve payer` does.
    let store = root.path().join(".local/share/swapdex");
    let payer_dir = store.join("slots").join("bbbb2222");
    std::fs::write(
        store.join("serving-claude"),
        payer_dir.to_string_lossy().as_bytes(),
    )
    .unwrap();
    post_through(port, "{\"turn\":2}");
    child.kill().ok();
    child.wait().ok();

    assert_eq!(
        auths(&sink),
        vec!["Bearer AT-HOME".to_string(), "Bearer AT-PAYER".to_string()],
        "the running conversation changed account mid-flight"
    );
    // And where sessions start never moved: that pointer is what decides which
    // conversations exist for `-r`, and nothing touched it.
    let launch = std::fs::read_to_string(store.join("active-claude")).unwrap();
    assert!(
        launch.trim().ends_with("aaaa1111"),
        "the conversation store is untouched: {launch}"
    );
}

// An authentication exchange is between the user and the vendor. swapdex has no
// business rewriting it - and it did: the client's own Authorization was replaced
// with a slot's token, so a sign-in typed INSIDE a running session (where the
// proxy address is already in the environment and no shim guard can see it) came
// back "successful" as whichever account the proxy happened to hold.
#[test]
fn an_authentication_request_passes_through_untouched() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    for path in ["/v1/oauth/token", "/oauth/authorize", "/v1/oauth/revoke"] {
        let _ = agent
            .post(format!("http://127.0.0.1:{port}{path}"))
            .header("authorization", "Bearer CLIENT-OWN")
            .header("content-type", "application/json")
            .send(b"{\"code\":\"abc\"}".as_slice());
    }
    // A normal turn still gets the slot's token - the exemption is narrow.
    post_through(port, "{\"turn\":1}");
    child.kill().ok();
    child.wait().ok();

    let seen = auths(&sink);
    assert_eq!(seen.len(), 4, "all four reached upstream: {seen:?}");
    assert!(
        seen[..3].iter().all(|a| a == "Bearer CLIENT-OWN"),
        "an auth exchange carries the user's own credential, not a slot's: {seen:?}"
    );
    assert_eq!(
        seen[3], "Bearer AT-HOME",
        "and ordinary traffic is still served by the account: {seen:?}"
    );
}

// Two proxies, two markers. They shared one file, so whichever answered a turn
// last decided what BOTH dashboards read - a Codex account appeared as the one
// serving Claude's turns, and no Claude row matched it.
#[test]
fn each_tools_proxy_records_its_own_serving_account() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "home", "aaaa1111", "AT-HOME", true);
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut claude, cport) = start_proxy(root.path(), &upstream, &[]);

    let csink: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let cupstream = fake_codex_upstream(csink.clone());
    let (mut codex, xport) = start_codex_proxy(root.path(), &cupstream, &[]);

    post_through(cport, "{\"turn\":1}");
    post_codex_turn(xport);
    // Claude again, last: with one shared file the Codex name would have stuck.
    post_through(cport, "{\"turn\":2}");

    let store = root.path().join(".local/share/swapdex");
    let claude_says = std::fs::read_to_string(store.join("proxy-serving")).unwrap();
    let codex_says = std::fs::read_to_string(store.join("proxy-serving-codex")).unwrap();
    claude.kill().ok();
    claude.wait().ok();
    codex.kill().ok();
    codex.wait().ok();

    assert_eq!(claude_says.trim(), "home", "claude's own account");
    assert_eq!(codex_says.trim(), "work", "codex's own, kept apart");
}

// The same arrangement for Codex: conversations stay in one home, accounts swap
// underneath. Without this, changing accounts meant changing CODEX_HOME, which
// is where Codex keeps its transcripts - so every switch split the history, and
// a machine ended up with 256 conversations in one account and 2 in the other.
#[test]
fn serve_moves_who_pays_for_codex_without_moving_its_transcripts() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "home",
        "aaaa1111",
        "AT-HOME",
        "acct-home",
        true,
    );
    seed_codex_slot(
        root.path(),
        "payer",
        "bbbb2222",
        "AT-PAYER",
        "acct-payer",
        false,
    );
    let sink: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream(sink.clone());
    let (mut child, port) = start_codex_proxy(root.path(), &upstream, &[]);

    post_codex_turn(port);
    // Hand turns to the other account, the way `swapdex serve payer --tool codex`
    // does - without touching where sessions start.
    let store = root.path().join(".local/share/swapdex");
    std::fs::write(
        store.join("serving-codex"),
        store
            .join("slots")
            .join("bbbb2222")
            .to_string_lossy()
            .as_bytes(),
    )
    .unwrap();
    post_codex_turn(port);
    child.kill().ok();
    child.wait().ok();

    let seen = sink.lock().unwrap().clone();
    assert_eq!(
        (seen[0].1.as_str(), seen[1].1.as_str()),
        ("acct-home", "acct-payer"),
        "the running conversation changed account: {seen:?}"
    );
    // And the home new sessions start in - which is where the transcripts go -
    // never moved.
    let launch = std::fs::read_to_string(store.join("active-codex")).unwrap();
    assert!(
        launch.trim().ends_with("aaaa1111"),
        "the transcript store is untouched: {launch}"
    );
}

/// Environment variables must not override the shim's routing decision.
mod codex_routing_ignores_inherited_shell_state {
    use super::common::executable;
    use swapdex::shim::codex_shim_script;

    #[derive(Debug, Eq, PartialEq)]
    struct Launch {
        home: String,
        args: Vec<String>,
    }

    /// Run the generated shim with stubs and return exactly what the real tool
    /// receives. `env` arrives the way a caller's exported variables would.
    fn tool_receives(nonce: &str, env: &[(&str, &str)], args: &[&str]) -> Launch {
        let prefix = format!("sx-guard-{nonce}-");
        let tmp = tempfile::Builder::new().prefix(&prefix).tempdir().unwrap();
        let root = tmp.path();
        let pointer = root.join("ptr");
        let pointed_home = root.join("pointed-home");
        std::fs::write(&pointer, pointed_home.to_string_lossy().as_bytes()).unwrap();
        let sx = root.join("swapdex");
        executable(&sx, "#!/bin/sh\nfor a in \"$@\"; do\n\tcase \"$a\" in\n\t--ensure) echo 8788; exit 0 ;;\n\tserve) shift; printf '%s' work; exit 0 ;;\n\tesac\ndone\nexit 0\n");
        let tool = root.join("tool");
        executable(&tool, "#!/bin/sh\nprintf 'home=%s\\n' \"$CODEX_HOME\"\nfor a in \"$@\"; do printf 'arg=%s\\n' \"$a\"; done\n");
        let shim = root.join("shim");
        executable(&shim, codex_shim_script(&pointer, &tool, &sx));
        let mut cmd = std::process::Command::new("sh");
        cmd.arg(&shim).args(args);
        cmd.env_remove("CODEX_HOME");
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "shim failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let mut lines = stdout.lines();
        let home = lines
            .next()
            .and_then(|line| line.strip_prefix("home="))
            .expect("tool reported CODEX_HOME")
            .to_owned();
        let args = lines
            .map(|line| {
                line.strip_prefix("arg=")
                    .expect("tool reported one argument per line")
                    .to_owned()
            })
            .collect();
        Launch { home, args }
    }

    fn managed_args(original: &[&str]) -> Vec<String> {
        ["-c", "openai_base_url=http://127.0.0.1:8788/v1"]
            .into_iter()
            .chain(original.iter().copied())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn resume_uses_the_reported_proxy_without_changing_provider() {
        let got = tool_receives("resume", &[("port", "3000")], &["resume"]);
        assert!(!got.args.iter().any(|arg| arg.contains("model_provider")));
        assert_eq!(got.args, managed_args(&["resume"]));
    }

    #[test]
    fn an_inherited_port_does_not_reopen_the_override_on_login() {
        let got = tool_receives("login", &[("port", "3000")], &["login"]);
        assert!(
            !got.args.iter().any(|arg| arg.contains("model_provider")),
            "a sign-in must reach the real backend, got: {got:?}"
        );
    }

    /// The other direction: a turn that DOES talk to the model still gets the
    /// override, so the fix cannot be "never apply it".
    #[test]
    fn a_talking_turn_still_gets_the_override() {
        let got = tool_receives("talk", &[("port", "3000")], &["hello"]);
        assert!(
            got.args
                .iter()
                .any(|arg| arg == "openai_base_url=http://127.0.0.1:8788/v1"),
            "a turn routes through the proxy swapdex reported, got: {got:?}"
        );
    }

    #[test]
    fn profile_forms_stay_managed_and_preserve_arguments_and_home() {
        for (nonce, profile) in [
            ("profile-short", vec!["-p", "worker"]),
            ("profile-long", vec!["--profile", "worker"]),
            ("profile-short-attached", vec!["-pworker"]),
            ("profile-long-attached", vec!["--profile=worker"]),
        ] {
            let mut original = vec!["--strict-config", "exec"];
            original.extend(profile);
            original.extend(["resume", "thread-42"]);
            let got = tool_receives(nonce, &[("CODEX_HOME", "/keep/codex-home")], &original);
            assert_eq!(got.home, "/keep/codex-home", "profile form: {original:?}");
            assert_eq!(
                got.args,
                managed_args(&original),
                "profile form: {original:?}"
            );
        }
    }

    #[test]
    fn a_profile_value_named_login_is_not_an_auth_command() {
        let original = ["-p", "login", "exec", "hello"];
        let got = tool_receives("profile-named-login", &[], &original);
        assert_eq!(got.args, managed_args(&original));
    }

    #[test]
    fn explicit_provider_config_with_a_profile_still_bypasses_routing() {
        let original = [
            "--profile=worker",
            "exec",
            "-c",
            "model_provider=company",
            "hello",
        ];
        let got = tool_receives("profile-explicit-provider", &[], &original);
        assert_eq!(got.args, original.map(str::to_owned));
    }

    #[test]
    fn auth_commands_with_a_profile_still_bypass_routing() {
        for (nonce, command) in [
            ("profile-auth-login", "login"),
            ("profile-auth-logout", "logout"),
        ] {
            let original = ["--profile=worker", command];
            let got = tool_receives(nonce, &[], &original);
            assert_eq!(got.args, original.map(str::to_owned));
        }
    }
}

/// The proxy, handed an account with no login, gets out of the way: it forwards
/// the CLIENT's own credential so the turn still works. That is right for a turn
/// and wrong for everything around it - the dashboard, `serve`, and the Codex
/// status line all go on naming an account that is not paying, while the user's
/// own account quietly is. swapdex exists to make the account you think is
/// paying be the one paying, so this state must not be reachable, and where it
/// is reachable anyway it must not be reported as if it were fine.
mod an_account_that_cannot_pay {
    use swapdex::commands::{self, ToolSel};
    use swapdex::paths::Paths;
    use swapdex::slots::Slots;

    #[test]
    fn cannot_be_handed_the_turns() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        {
            let mut s = Slots::open_for_update(&paths, "codex").unwrap();
            s.create("work").unwrap();
        }
        let code = commands::serve(&paths, Some("work"), false, Some(ToolSel::Codex), false)
            .expect("serve returns a code rather than failing");
        assert_eq!(code, 6, "refused");
        assert_eq!(
            Slots::open_for(&paths, "codex").unwrap().serving_dir(),
            None,
            "and nothing was pointed at it"
        );
    }

    /// Reachable anyway: a default pointer can name a slot that was created and
    /// never signed into. The label then has to say so rather than claim it pays.
    #[test]
    fn is_labelled_as_one_when_it_is_the_default() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        {
            let mut s = Slots::open_for_update(&paths, "codex").unwrap();
            s.create("work").unwrap();
            s.set_default("work").unwrap();
        }
        assert_eq!(
            commands::payer_label(&paths, "codex").as_deref(),
            Some("work (no login)")
        );
    }

    #[test]
    fn and_plainly_when_the_login_is_there() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let dir = {
            let mut s = Slots::open_for_update(&paths, "codex").unwrap();
            let rec = s.create("work").unwrap();
            s.set_default("work").unwrap();
            rec.config_dir
        };
        std::fs::write(
            dir.join("auth.json"),
            br#"{"tokens":{"access_token":"a","account_id":"acc"}}"#,
        )
        .unwrap();
        assert_eq!(
            commands::payer_label(&paths, "codex").as_deref(),
            Some("work")
        );
    }
}

/// On macOS a Claude login lives in the Keychain, not in a file, and a Keychain
/// that will not open reads exactly like an account that was never signed into.
/// The difference matters: one is "sign in", the other is "you are signed in,
/// this shell just cannot see it". A guard that confuses them refuses a working
/// account and sends the user to fix something that is not broken.
mod a_locked_keychain_is_not_a_missing_login {
    use swapdex::proxy::creds::TokenUnavailable;
    use swapdex::proxy::login_present;

    #[test]
    fn locked_still_counts_as_signed_in() {
        assert!(login_present(Err(TokenUnavailable::KeychainLocked)));
    }

    #[test]
    fn only_a_missing_one_counts_as_absent() {
        assert!(!login_present(Err(TokenUnavailable::NoLogin)));
    }
}

/// The dashboard marks one row per tool as the active one. Claude's rows asked
/// the proxy who was serving and fell back to the pointer; Codex's rows asked
/// only the pointer. So on the Codex side, pressing Enter - which hands turns to
/// that account - moved who pays and left the mark exactly where it was, and the
/// change read as nothing having happened.
mod the_active_mark_follows_who_pays {
    use swapdex::commands::active_slot_name;
    use swapdex::paths::Paths;
    use swapdex::slots::Slots;

    #[test]
    fn on_codex_as_much_as_on_claude() {
        for tool in ["codex", "claude-code"] {
            let root = tempfile::tempdir().unwrap();
            let paths = Paths::rooted(root.path());
            {
                let mut s = Slots::open_for_update(&paths, tool).unwrap();
                s.create("first").unwrap();
                s.create("second").unwrap();
                s.set_default("first").unwrap();
            }
            assert_eq!(
                active_slot_name(&paths, tool).as_deref(),
                Some("first"),
                "{tool}: with nobody serving, the pointer decides"
            );
            Slots::open_for(&paths, tool)
                .unwrap()
                .set_serving("second")
                .unwrap();
            assert_eq!(
                active_slot_name(&paths, tool).as_deref(),
                Some("second"),
                "{tool}: and handing turns over moves the mark"
            );
        }
    }
}

/// A bare `swapdex` opens the dashboard when there are accounts to show. It
/// decided that by counting saved PROFILES and live logins - and never the
/// slots, which is what `run`, `adopt`, and `onboard` all create. So the model
/// swapdex steers people into did not count as having accounts, and a user whose
/// accounts are all slots got a banner where the picker should have been.
mod accounts_worth_opening_the_dashboard_for {
    use swapdex::commands::has_any_account;
    use swapdex::paths::Paths;
    use swapdex::slots::Slots;

    #[test]
    fn a_slot_is_an_account() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        assert!(!has_any_account(&paths), "nothing yet");
        Slots::open_for_update(&paths, "codex")
            .unwrap()
            .create("work")
            .unwrap();
        assert!(has_any_account(&paths), "a slot counts");
    }

    #[test]
    fn and_so_is_a_claude_one() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        Slots::open_for_update(&paths, "claude-code")
            .unwrap()
            .create("work")
            .unwrap();
        assert!(has_any_account(&paths));
    }
}

/// `serve` is the action that changes who PAYS, and it left no record at all -
/// only `use` and `restore` were written to the timeline. So there was no way to
/// answer "who was paying when this ran", which is what Codex usage attribution
/// needs: the numbers in a Codex transcript come from the token that served
/// those turns, not from the account whose home the file sits in.
///
/// Adding the event is only half of it. The timeline reader dropped the `action`
/// field entirely, so a serve event would have been read as a switch and started
/// answering "which account holds this conversation" - a different question with
/// a different answer.
mod who_was_paying_is_its_own_history {
    use swapdex::commands::{self, ToolSel};
    use swapdex::paths::Paths;
    use swapdex::session_link::{attribute, payer_at, read_timeline};
    use swapdex::slots::Slots;
    use swapdex::store::Store;

    /// Far enough ahead that a real clock reading is behind it. `serve` stamps
    /// its event with the wall clock, so a synthetic query time in the past would
    /// filter out the very event under test.
    const LATER: i64 = 4_000_000_000;

    fn store_with_two_codex_accounts(root: &std::path::Path) -> Paths {
        let paths = Paths::rooted(root);
        let mut s = Slots::open_for_update(&paths, "codex").unwrap();
        for name in ["home", "payer"] {
            let rec = s.create(name).unwrap();
            std::fs::write(
                rec.config_dir.join("auth.json"),
                br#"{"tokens":{"access_token":"a","account_id":"acc"}}"#,
            )
            .unwrap();
        }
        paths
    }

    #[test]
    fn serving_records_the_payer_without_moving_the_session_attribution() {
        let root = tempfile::tempdir().unwrap();
        let paths = store_with_two_codex_accounts(root.path());
        let store = Store::open(&paths).unwrap();
        store
            .append_timeline_at("codex", "home", "use", 100)
            .unwrap();

        commands::serve(&paths, Some("payer"), false, Some(ToolSel::Codex), false).unwrap();

        let events = read_timeline(&paths);
        assert_eq!(
            attribute(&events, "codex", LATER).as_deref(),
            Some("home"),
            "the conversation still lives where `use` put it"
        );
        assert_eq!(
            payer_at(&events, "codex", LATER).as_deref(),
            Some("payer"),
            "and the turns are paid for by the account handed them"
        );
    }

    /// With nobody ever handed the turns, the account whose home the session runs
    /// in is the one paying - which is exactly what no proxy means.
    #[test]
    fn with_nobody_served_the_home_account_pays() {
        let root = tempfile::tempdir().unwrap();
        let paths = store_with_two_codex_accounts(root.path());
        let store = Store::open(&paths).unwrap();
        store
            .append_timeline_at("codex", "home", "use", 100)
            .unwrap();
        let events = read_timeline(&paths);
        assert_eq!(payer_at(&events, "codex", LATER).as_deref(), Some("home"));
    }

    /// Off is a durable state and a timeline event, not deletion of the serving
    /// pointer. Its event contract is consumed by sessionwiki too, so both the
    /// action spelling and empty account are pinned here. Naming an account
    /// afterwards intentionally re-enables managed serving.
    #[test]
    fn serve_off_records_unknown_payer_and_serve_name_reenables() {
        let root = tempfile::tempdir().unwrap();
        let paths = store_with_two_codex_accounts(root.path());
        let slots = Slots::open_for(&paths, "codex").unwrap();
        slots.set_default("home").unwrap();

        commands::serve(&paths, None, true, Some(ToolSel::Codex), false).unwrap();
        let events = read_timeline(&paths);
        let off = events.last().expect("serve --off appended an event");
        assert_eq!(off.action, "serve-off");
        assert_eq!(off.account, "");
        assert_eq!(off.tool, "codex");
        assert_eq!(payer_at(&events, "codex", LATER), None);
        assert_eq!(
            Slots::open_for(&paths, "codex").unwrap().payer(),
            None,
            "explicit off must not fall through to the default"
        );
        assert_eq!(commands::payer_label(&paths, "codex"), None);
        assert_eq!(commands::active_slot_name(&paths, "codex"), None);

        commands::use_account(&paths, "home", Some(ToolSel::Codex), false, false).unwrap();
        assert_eq!(
            Slots::open_for(&paths, "codex").unwrap().payer().as_deref(),
            Some("home"),
            "use intentionally re-enables the selected default"
        );
        commands::use_account(&paths, "payer", Some(ToolSel::Codex), false, false).unwrap();
        commands::serve(&paths, None, true, Some(ToolSel::Codex), false).unwrap();
        commands::restore(&paths, Some(ToolSel::Codex), false).unwrap();
        assert_eq!(
            Slots::open_for(&paths, "codex").unwrap().payer().as_deref(),
            Some("home"),
            "restore intentionally re-enables the restored default"
        );

        commands::serve(&paths, None, true, Some(ToolSel::Codex), false).unwrap();
        commands::serve(&paths, Some("payer"), false, Some(ToolSel::Codex), false).unwrap();
        assert_eq!(
            Slots::open_for(&paths, "codex").unwrap().payer().as_deref(),
            Some("payer")
        );
        assert_eq!(
            payer_at(&read_timeline(&paths), "codex", LATER).as_deref(),
            Some("payer")
        );
    }
}

/// A hermetic store means a hermetic run. `serve` starts the proxy its setting
/// needs, and that proxy is deliberately detached - it has to outlive the shell
/// that asked for it. Under SWAPDEX_ROOT that is wrong twice over: the daemon
/// outlives the temporary store it was pointed at, and it keeps the port, so a
/// test run leaves a listener bound to 127.0.0.1 answering for a directory that
/// no longer exists. One was found still running hours after its store was gone.
mod a_sandboxed_run_starts_no_daemon {
    use swapdex::commands::{self, ToolSel};
    use swapdex::paths::Paths;
    use swapdex::slots::Slots;

    #[test]
    fn serve_under_a_test_root_leaves_nothing_running() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let rec = Slots::open_for_update(&paths, "codex")
            .unwrap()
            .create("work")
            .unwrap();
        std::fs::write(
            rec.config_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"a","account_id":"acc"}}"#,
        )
        .unwrap();

        commands::serve(&paths, Some("work"), false, Some(ToolSel::Codex), false).unwrap();
        assert!(
            swapdex::proxy::running_proxy_for(&paths, "codex").is_none(),
            "no daemon was left behind"
        );
        // `--ensure` opens this log before it starts a proxy.
        assert!(
            !paths.proxy_log("codex").exists(),
            "and none was started and waited for"
        );
    }
}

/// The proxy writes down which account is serving, and every screen reads it -
/// the dashboard's active mark, and the name Codex prints on /status. It wrote
/// that mark as soon as it CHOSE a slot, before finding out whether that slot
/// could pay. When it cannot, the proxy forwards the client's own credential
/// instead, and the mark stays on an account that paid for nothing - not for one
/// turn, but for as long as that account is chosen.
#[test]
fn the_serving_mark_names_who_actually_paid() {
    let root = tempfile::tempdir().unwrap();
    // Registered, pointed at, and never signed into - beside one that IS signed
    // in, so the proxy has something to serve with and starts at all.
    seed_slot(root.path(), "healthy", "bbbb2222", "AT-HEALTHY", false);
    let store = root.path().join(".local/share/swapdex");
    let slot = store.join("slots").join("cccc3333");
    std::fs::create_dir_all(&slot).unwrap();
    let mut recs: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(store.join("slots.json")).unwrap()).unwrap();
    recs.push(serde_json::json!({
        "name": "nologin", "id": "cccc3333", "config_dir": slot, "adopted": false
    }));
    std::fs::write(
        store.join("slots.json"),
        serde_json::to_vec_pretty(&recs).unwrap(),
    )
    .unwrap();
    std::fs::write(
        store.join("active-claude"),
        slot.to_string_lossy().as_bytes(),
    )
    .unwrap();

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);
    post_through(port, "{\"t\":1}");
    let mark = std::fs::read_to_string(store.join("proxy-serving")).unwrap_or_default();
    child.kill().ok();
    child.wait().ok();

    assert_ne!(
        mark.trim(),
        "nologin",
        "the client's own login paid for that turn, so nothing may claim 'nologin' did"
    );
}

/// Codex records its rate limits into the session transcript of whichever HOME
/// it is running in - but under the proxy those numbers came back on the token
/// of the account SERVING the turns. So a conversation living in A while B pays
/// writes B's usage into A's transcript, and the dashboard showed it on A.
///
/// It also read one fixed directory and required a matching legacy profile, so
/// an account that is only a slot - which is what run, adopt and onboard create -
/// got no usage bar at all.
mod codex_usage_belongs_to_whoever_paid {
    use swapdex::codex_limits;
    use swapdex::paths::Paths;
    use swapdex::slots::Slots;

    fn transcript(dir: &std::path::Path, used_pct: f64) {
        let sessions = dir.join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        std::fs::write(
            sessions.join("rollout.jsonl"),
            format!(
                r#"{{"payload":{{"rate_limits":{{"primary":{{"used_percent":{used_pct},"window_minutes":300,"resets_at":4000000000}}}}}}}}"#
            ),
        )
        .unwrap();
    }

    #[test]
    fn a_slot_only_account_still_gets_its_numbers() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let rec = Slots::open_for_update(&paths, "codex")
            .unwrap()
            .create("work")
            .unwrap();
        transcript(&rec.config_dir, 42.0);

        let got = codex_limits::for_slot(&rec.config_dir, 0, u64::MAX)
            .expect("the slot's own sessions dir is read");
        assert_eq!(got.short.unwrap().used_pct, 42.0);
    }

    /// And the fixed home is no longer the only place looked at: two accounts,
    /// two homes, two different readings.
    #[test]
    fn each_home_reports_its_own() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut s = Slots::open_for_update(&paths, "codex").unwrap();
        let a = s.create("a").unwrap();
        let b = s.create("b").unwrap();
        transcript(&a.config_dir, 10.0);
        transcript(&b.config_dir, 90.0);
        assert_eq!(
            codex_limits::for_slot(&a.config_dir, 0, u64::MAX)
                .unwrap()
                .short
                .unwrap()
                .used_pct,
            10.0
        );
        assert_eq!(
            codex_limits::for_slot(&b.config_dir, 0, u64::MAX)
                .unwrap()
                .short
                .unwrap()
                .used_pct,
            90.0
        );
    }
}

/// A Codex upstream that refuses the first turn with 429 and the header that
/// says the refusal is temporary, then serves.
fn fake_codex_throttle_once(sink: Arc<Mutex<Vec<(String, String, String)>>>) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        let mut first = true;
        for mut rq in server.incoming_requests() {
            let head = |name: &'static str| {
                rq.headers()
                    .iter()
                    .find(|h| h.field.equiv(name))
                    .map(|h| h.value.as_str().to_string())
                    .unwrap_or_default()
            };
            let auth = head("authorization");
            let acct = head("chatgpt-account-id");
            let mut body = Vec::new();
            rq.as_reader().read_to_end(&mut body).ok();
            sink.lock().unwrap().push((auth, acct, String::new()));
            let throttled = first;
            first = false;
            let resp = if throttled {
                tiny_http::Response::from_string("{\"error\":\"slow down\"}")
                    .with_status_code(429)
                    .with_header(
                        tiny_http::Header::from_bytes(&b"x-should-retry"[..], &b"true"[..])
                            .unwrap(),
                    )
                    .with_header(
                        tiny_http::Header::from_bytes(&b"retry-after"[..], &b"1"[..]).unwrap(),
                    )
            } else {
                tiny_http::Response::from_string("{\"ok\":true}").with_status_code(200)
            };
            let _ = rq.respond(resp);
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn post_codex(port: u16) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let _ = agent
        .post(format!("http://127.0.0.1:{port}/v1/responses"))
        .header("authorization", "Bearer CLIENT-OWN")
        .header("chatgpt-account-id", "acct-client")
        .send("{\"t\":1}");
}

/// `--account` pins the proxy to one account: every turn is that account's, and
/// a refusal is that account's answer to give. Claude's retry path checks the
/// pin before rotating; Codex's did not, so a pinned run quietly billed a
/// different account the moment the pinned one was refused.
#[test]
fn a_pinned_codex_account_is_never_rotated_away_from() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    seed_codex_slot(
        root.path(),
        "home",
        "dddd2222",
        "AT-HOME",
        "acct-home",
        false,
    );
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_throttle_once(sink.clone());
    let (mut child, port) =
        start_codex_proxy(root.path(), &upstream, &["--auto", "--account", "work"]);

    post_codex(port);
    child.kill().ok();
    child.wait().ok();

    let seen = sink.lock().unwrap().clone();
    assert!(
        seen.iter()
            .all(|(auth, acct, _)| auth.contains("AT-WORK") && acct == "acct-work"),
        "the pinned account served every attempt, saw: {seen:?}"
    );
}

/// A 429 wears two meanings, and Codex's path only knew one. Every 429 marked
/// the account spent and moved the turn elsewhere - so "slow down for a second",
/// which the response says explicitly, cost the user their account for the life
/// of the proxy.
#[test]
fn a_throttled_codex_turn_stays_on_the_same_account() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    seed_codex_slot(
        root.path(),
        "home",
        "dddd2222",
        "AT-HOME",
        "acct-home",
        false,
    );
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_throttle_once(sink.clone());
    let (mut child, port) = start_codex_proxy(root.path(), &upstream, &["--auto"]);

    post_codex(port);
    child.kill().ok();
    child.wait().ok();

    let seen = sink.lock().unwrap().clone();
    assert!(seen.len() >= 2, "the throttled turn was retried: {seen:?}");
    assert!(
        seen.iter().all(|(auth, _, _)| auth.contains("AT-WORK")),
        "and on the same account, not by giving it away: {seen:?}"
    );
}

/// `observed_at` is what the dashboard uses to say how old a Codex reading is -
/// there is no endpoint to ask, so the age IS the caveat. It was taken from the
/// transcript's mtime, which moves every time Codex writes anything at all. A
/// conversation that keeps running without the API restating the windows made an
/// hours-old snapshot look like it had just been taken.
#[test]
fn a_codex_reading_is_as_old_as_the_record_not_the_file() {
    let root = tempfile::tempdir().unwrap();
    let sessions = root.path().join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    // One record carrying limits, stamped long ago; then later chatter with no
    // limits at all, which is what keeps moving the file's mtime.
    std::fs::write(
        sessions.join("rollout.jsonl"),
        concat!(
            r#"{"timestamp":"2026-03-10T11:53:41.974Z","type":"event_msg","payload":{"info":{"rate_limits":{"primary":{"used_percent":12.5,"window_minutes":300,"resets_at":4000000000}}}}}"#,
            "\n",
            r#"{"timestamp":"2026-03-10T23:00:00.000Z","type":"event_msg","payload":{"type":"agent_message"}}"#,
            "\n"
        ),
    )
    .unwrap();

    let got = swapdex::codex_limits::for_slot(root.path(), 0, u64::MAX).expect("limits found");
    let stamped = swapdex::session_link::rfc3339_to_secs("2026-03-10T11:53:41.974Z").unwrap();
    assert_eq!(
        got.observed_at,
        Some(stamped),
        "the reading is as old as the moment the API stated it"
    );
}

/// Enter hands turns to an account, and the mark has to follow - that is the
/// only thing on screen saying it worked. Slot rows were taught the full order
/// of authority (a running proxy's own record, else the serving pointer, else
/// the default); PROFILE rows were not, and still asked only "is this the
/// DEFAULT account?". An account that is both - a saved profile and a slot -
/// draws as one row, and when the profile half won that merge, pressing Enter
/// moved who pays and left the row reading "ready".
mod the_mark_follows_serve_on_every_kind_of_row {
    use swapdex::commands::active_slot_name;
    use swapdex::paths::Paths;
    use swapdex::slots::Slots;

    #[test]
    fn one_resolver_answers_for_slots_and_profiles_alike() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        {
            let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
            s.create("bureau").unwrap();
            s.create("rnd").unwrap();
            s.set_default("bureau").unwrap();
        }
        assert_eq!(
            active_slot_name(&paths, "claude-code").as_deref(),
            Some("bureau")
        );
        Slots::open_for(&paths, "claude-code")
            .unwrap()
            .set_serving("rnd")
            .unwrap();
        assert_eq!(
            active_slot_name(&paths, "claude-code").as_deref(),
            Some("rnd"),
            "serve moved the payer, so the mark moves - with no proxy running too"
        );
    }
}

/// The order of authority had the past outranking the instruction. `serve` is
/// what the user just asked for; `proxy-serving` is what the proxy last actually
/// did - and until the next turn goes out, that is the OLD account. So pressing
/// Enter changed who pays and the row went on naming the previous one, with
/// nothing to say the key had worked.
///
/// A rotation still shows: it happens when nobody asked for anything, which is
/// exactly when the proxy's own record is the only answer there is.
mod an_instruction_outranks_what_already_happened {
    use swapdex::commands::active_slot_name;
    use swapdex::paths::Paths;
    use swapdex::slots::Slots;

    #[test]
    fn serve_shows_at_once_even_before_a_turn_goes_out() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        {
            let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
            s.create("bureau").unwrap();
            s.create("rnd").unwrap();
            s.set_default("bureau").unwrap();
            s.set_serving("rnd").unwrap();
        }
        // What the proxy last did, which is still the previous account.
        std::fs::write(paths.store_dir().join("proxy-serving"), b"bureau").unwrap();

        assert_eq!(
            active_slot_name(&paths, "claude-code").as_deref(),
            Some("rnd"),
            "the account just handed the turns is the one marked"
        );
    }

    /// The order itself, without needing a live proxy to observe it.
    #[test]
    fn asked_for_beats_what_happened_beats_the_default() {
        let n = |s: &str| Some(s.to_string());
        use swapdex::commands::pick_active;
        assert_eq!(
            pick_active(n("rnd"), n("bureau"), n("bureau"), false),
            n("rnd"),
            "the instruction wins even though the proxy has not caught up"
        );
        assert_eq!(
            pick_active(None, n("spare"), n("bureau"), true),
            n("spare"),
            "nobody asked, so a rotation is the only thing that knows"
        );
        assert_eq!(
            pick_active(None, n("spare"), n("bureau"), false),
            n("bureau"),
            "unless `use` has named the default since"
        );
        assert_eq!(
            pick_active(None, None, n("bureau"), false),
            n("bureau"),
            "and otherwise, where sessions start"
        );
        assert_eq!(pick_active(None, None, None, false), None);
        // ...but once the proxy has served someone else since the ask, the ask
        // is demonstrably not being honoured and reality is what to show.
        assert_eq!(
            pick_active(n("rnd"), n("bureau"), n("bureau"), true),
            n("bureau"),
            "an ask the proxy has already refused is not what is happening"
        );
    }
}

/// A refusal we cannot rotate around still goes back as a 429 - that is true.
/// But Claude Code reads a `Retry-After` over 20s as "cool down for thirty
/// minutes", so relaying a spent window's hour-long wait sidelines the user for
/// half an hour over something they could step around by pressing Enter. When
/// another account could take the turn, the wait handed back is capped.
fn upstream_refusing_with_a_long_wait(sink: Arc<Mutex<Vec<Seen>>>) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut body = Vec::new();
            rq.as_reader().read_to_end(&mut body).ok();
            sink.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            let resp = tiny_http::Response::from_string("{\"error\":\"spent\"}")
                .with_status_code(429)
                .with_header(
                    tiny_http::Header::from_bytes(&b"retry-after"[..], &b"3600"[..]).unwrap(),
                )
                .with_header(
                    tiny_http::Header::from_bytes(
                        &b"anthropic-ratelimit-unified-status"[..],
                        &b"rejected"[..],
                    )
                    .unwrap(),
                );
            let _ = rq.respond(resp);
        }
    });
    format!("http://127.0.0.1:{port}")
}

#[test]
fn a_refusal_does_not_cool_the_client_down_for_half_an_hour() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "spare", "bbbb2222", "AT-SPARE", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = upstream_refusing_with_a_long_wait(sink.clone());
    // --no-auto: the proxy will not rotate, so the refusal reaches the client.
    let (mut child, port) = start_proxy(root.path(), &upstream, &["--no-auto"]);

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .header("authorization", "Bearer CLIENT-OWN")
        .send("{\"t\":1}")
        .unwrap();
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap_or("").to_string());
    child.kill().ok();
    child.wait().ok();

    assert_eq!(status, 429, "the refusal is still a refusal");
    assert_eq!(
        retry_after.as_deref(),
        Some("20"),
        "capped, because `spare` could have taken this turn"
    );
}

/// An upstream that refuses the FIRST account it sees with 403 (a lapsed
/// subscription) and serves anybody else.
fn upstream_refusing_one_account(sink: Arc<Mutex<Vec<Seen>>>, unentitled: &'static str) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut body = Vec::new();
            rq.as_reader().read_to_end(&mut body).ok();
            let barred = auth.contains(unentitled);
            sink.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            let resp = if barred {
                tiny_http::Response::from_string("{\"error\":\"not entitled\"}")
                    .with_status_code(403)
            } else {
                tiny_http::Response::from_string("{\"ok\":true}").with_status_code(200)
            };
            let _ = rq.respond(resp);
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// One account whose subscription lapsed used to answer for the whole fleet:
/// every turn landed on it, got a 403, and stopped - while accounts with quota
/// sat unused. 403 says "this ACCOUNT cannot serve", the same shape as 401 and
/// 429, so the turn moves along.
#[test]
fn a_lapsed_subscription_does_not_block_the_fleet() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "lapsed", "aaaa1111", "AT-LAPSED", true);
    seed_slot(root.path(), "good", "bbbb2222", "AT-GOOD", false);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = upstream_refusing_one_account(sink.clone(), "AT-LAPSED");
    let (mut child, port) = start_proxy(root.path(), &upstream, &["--auto"]);

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .header("authorization", "Bearer CLIENT-OWN")
        .send("{\"t\":1}")
        .unwrap();
    let status = resp.status();
    child.kill().ok();
    child.wait().ok();

    let seen = auths(&sink);
    assert_eq!(status, 200, "the turn was served, not abandoned: {seen:?}");
    assert!(
        seen.iter().any(|a| a.contains("AT-GOOD")),
        "it moved to the account that could serve: {seen:?}"
    );
}

/// A proxy that can read no credential still binds the port, still answers, and
/// forwards the CLIENT's own login on every turn - looking like it works while
/// doing nothing it exists to do. Started from an ssh session with a locked
/// Keychain, that state served for a full day before anyone noticed.
///
/// Refusing is the better failure: the shim asks for a port, gets none, and the
/// tool runs with no proxy - which is the login the user already has.
#[test]
fn a_proxy_with_nothing_to_serve_with_refuses_to_start() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join(".local/share/swapdex");
    let slot = store.join("slots").join("aaaa1111");
    std::fs::create_dir_all(&slot).unwrap();
    // Registered, never signed into.
    std::fs::write(
        store.join("slots.json"),
        serde_json::to_vec_pretty(&serde_json::json!([{
            "name": "nologin", "id": "aaaa1111", "config_dir": slot, "adopted": false
        }]))
        .unwrap(),
    )
    .unwrap();

    // Spawned rather than run to completion: a proxy that DOES start never
    // returns, so `output()` would hang instead of failing - and a test that
    // hangs when the behaviour regresses is a test nobody reads.
    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM", "http://127.0.0.1:9")
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    if !exits_by_itself(&mut child, &store.join("proxy")) {
        child.kill().ok();
        child.wait().ok();
        panic!("the proxy started even though it can read no credential");
    }
    let out = child.wait_with_output().unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "it must not start: {said}");
    assert!(
        said.contains("swapdex run"),
        "and it says what to do about it: {said}"
    );
    assert!(
        !store.join("proxy").exists(),
        "no marker either - nothing should think a proxy is up"
    );
}

/// An upstream that reports every account as nearly spent and echoes back the
/// model it was asked for.
fn upstream_reporting_full(sink: Arc<Mutex<Vec<String>>>) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let url = rq.url().to_string();
            let mut body = Vec::new();
            rq.as_reader().read_to_end(&mut body).ok();
            if url.contains("usage") {
                let _ = rq.respond(tiny_http::Response::from_string(
                    r#"{"five_hour":{"utilization":99.0},"seven_day":{"utilization":99.0}}"#,
                ));
                continue;
            }
            let model = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["model"].as_str().map(str::to_string))
                .unwrap_or_default();
            let fallback = model == "claude-sonnet-5";
            sink.lock().unwrap().push(model);
            // Refuse everything except the fallback: that is what "every account
            // is out" looks like from here, and it needs no usage endpoint.
            let resp = if fallback {
                tiny_http::Response::from_string("{\"ok\":true}").with_status_code(200)
            } else {
                tiny_http::Response::from_string("{\"error\":\"spent\"}").with_status_code(429)
            };
            let _ = rq.respond(resp);
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// Changing the model gives the user something other than what they asked for,
/// so it is the LAST thing swapdex does: only once every account is past the
/// threshold and there is nowhere left to rotate. With room anywhere, the model
/// they asked for goes through untouched.
#[test]
fn the_fallback_model_is_asked_for_only_when_there_is_nowhere_left() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "one", "aaaa1111", "AT-ONE", true);
    seed_slot(root.path(), "two", "bbbb2222", "AT-TWO", false);
    std::fs::write(
        root.path().join(".local/share/swapdex/settings.json"),
        br#"{"fallback_model":"claude-sonnet-5","proxy_threshold":0.9}"#,
    )
    .unwrap();

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = upstream_reporting_full(sink.clone());
    let (mut child, port) = start_proxy(root.path(), &upstream, &["--auto"]);

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    for _ in 0..2 {
        let _ = agent
            .post(format!("http://127.0.0.1:{port}/v1/messages"))
            .header("authorization", "Bearer CLIENT-OWN")
            .send(r#"{"model":"claude-opus-5","messages":[]}"#);
    }
    child.kill().ok();
    child.wait().ok();

    let seen = sink.lock().unwrap().clone();
    assert!(
        seen.iter().any(|m| m == "claude-sonnet-5"),
        "with every account past the threshold it asked for the fallback: {seen:?}"
    );
}

/// A proxy started by the shim outlives its shell, gets reparented to launchd,
/// and keeps the port. The supervised agent then cannot bind, exits 1, and
/// KeepAlive restarts it into that same failure for as long as the machine is
/// on - 166 times on a real Mac before anyone looked at it. The new one takes
/// the port from the old instead.
#[test]
fn a_second_proxy_for_the_same_tool_takes_the_port_rather_than_failing() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    let sink = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());

    let (first, port) = start_proxy(root.path(), &upstream, &[]);
    // The squatter is up and holds a real port; now ask for that exact one.
    let second = Command::new(bin())
        .args(["proxy", "--port", &port.to_string()])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM", &upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let (mut first, mut second) = (ReapedChild::new(first), ReapedChild::new(second));
    // It must come up on that port, and the first must be gone.
    wait_until("the second proxy took the port from the first", || {
        if let Ok(Some(st)) = second.0.as_mut().unwrap().try_wait() {
            panic!("the second proxy exited ({st}) instead of taking the port");
        }
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
            && matches!(first.0.as_mut().unwrap().try_wait(), Ok(Some(_)))
    });
}

/// A spent fleet actually WAITS, rather than the setting merely parsing.
///
/// `hold_seconds` is only worth anything if the turn is really held, so this
/// drives a proxy against an upstream that answers 429 forever and measures the
/// wall clock. The reset is seconds away and the ceiling is generous, so the
/// proxy should sleep and try again rather than return at once.
#[test]
fn hold_seconds_actually_delays_a_spent_turn() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path();
    std::fs::create_dir_all(root.join(".local/share/swapdex")).unwrap();
    seed_slot(root, "acct", "uuid-a", "AT", true);

    let d = root.join(".local/share/swapdex");
    std::fs::write(
        d.join("settings.json"),
        // A ceiling of 10s: enough to prove the wait happens, short enough that
        // a wrong reset cannot hold the suite for a quarter of an hour.
        serde_json::to_vec(&serde_json::json!({"hold_seconds": 10})).unwrap(),
    )
    .unwrap();
    // An upstream that is always out of quota.
    let upstream = ControlledUpstream::start(|request| {
        let body = br#"{"type":"error","error":{"type":"rate_limit_error"}}"#;
        let _ =
            request.respond(tiny_http::Response::from_data(body.to_vec()).with_status_code(429));
    });
    let (child, pport) = start_proxy(root, upstream.url(), &[]);
    let child = ReapedChild::new(child);

    // Set the deadline only after the proxy is listening. Startup time used to
    // consume most of a reset fixed at setup, so a loaded runner could leave
    // only milliseconds to wait and fail the elapsed-time assertion without a
    // product error.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let reset = now + 5;
    let reset_deadline = std::time::UNIX_EPOCH + std::time::Duration::from_secs(reset as u64);
    std::fs::write(
        d.join("quota-cache.json"),
        serde_json::to_vec(&serde_json::json!({"acct": {
            "five_h": 100.0, "five_h_reset": reset,
            "seven_d": 100.0, "seven_d_reset": now + 900, "at": now}}))
        .unwrap(),
    )
    .unwrap();

    let started = std::time::Instant::now();
    let _ = post_through(pport, r#"{"model":"claude-sonnet-5","messages":[]}"#);
    let waited = started.elapsed();
    let returned_at = std::time::SystemTime::now();
    child.stop();
    upstream.close();

    // A clock stepped back during the hold reads the return early by that
    // much; a turn that was never held is still seconds short.
    assert!(
        returned_at + std::time::Duration::from_millis(2500) >= reset_deadline,
        "the turn came back in {waited:?}, before reset deadline {reset}"
    );
    assert!(
        waited < std::time::Duration::from_secs(60),
        "the turn was held {waited:?} - far past the reset it was waiting for"
    );
}

const CODEX_JWT_LAPSED: &str = "eyJhbGciOiJub25lIn0.eyJleHAiOjEwMDAwMDAwMDB9.sig";
const CODEX_JWT_LIVE: &str = "eyJhbGciOiJub25lIn0.eyJleHAiOjQxMDI0NDQ4MDB9.sig";
const CODEX_JWT_LIVE_NEW: &str = "eyJhbGciOiJub25lIn0.eyJleHAiOjQxNDI0NDQ4MDB9.new";
const CODEX_JWT_LIVE_B: &str = "eyJhbGciOiJub25lIn0.eyJleHAiOjQxNDI0NDQ4MDB9.account-b";
const CODEX_JWT_LIVE_B_NEW: &str = "eyJhbGciOiJub25lIn0.eyJleHAiOjQxNDI0NDQ4MDB9.account-b-renewed";

fn codex_id_token(subject: &str) -> String {
    use base64::Engine;
    let payload = serde_json::to_vec(&serde_json::json!({ "sub": subject })).unwrap();
    format!(
        "eyJhbGciOiJub25lIn0.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    )
}

/// A fake curl standing in for the OAuth token endpoint.
fn fake_oauth_curl(root: &std::path::Path, answer: &str, status: u16) -> std::path::PathBuf {
    let p = root.join("fake-oauth-curl");
    executable(&p, format!(
            "#!/bin/sh\nconfig=$(cat)\n\
             case \"$config\" in\n\
               *'/oauth/token'*) if [ -n \"$FAKE_OAUTH_COUNT\" ]; then printf x >> \"$FAKE_OAUTH_COUNT\"; fi ;;\n\
             esac\n\
             printf '{answer}\\n{status}'\n"
        ));
    p
}

/// A fake login server that, like the real one, answers every exchange with a
/// new access token and a new refresh token.
fn rotating_oauth_curl(root: &std::path::Path) -> std::path::PathBuf {
    let p = root.join("rotating-oauth-curl");
    executable(&p, format!(
            "#!/bin/sh\ncat >/dev/null\n\
             printf x >> \"$FAKE_OAUTH_COUNT\"\n\
             n=$(wc -c < \"$FAKE_OAUTH_COUNT\")\n\
             printf '{{\"access_token\":\"{CODEX_JWT_LIVE_NEW}%s\",\"refresh_token\":\"RT-%s\"}}\\n200' $n $n\n"
        ));
    p
}

fn start_codex_proxy_env(
    root: &std::path::Path,
    upstream: &str,
    envs: &[(&str, &str)],
) -> (std::process::Child, u16) {
    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0", "--tool", "codex"])
        .env("SWAPDEX_ROOT", root)
        .env("SWAPDEX_UPSTREAM_CODEX", upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .envs(envs.iter().copied())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.as_mut().unwrap();
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while out.read(&mut b).unwrap_or(0) == 1 {
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    let line = String::from_utf8_lossy(&line).to_string();
    let port =
        parse_port(&line).unwrap_or_else(|| panic!("codex proxy did not announce a port: {line}"));
    (child, port)
}

#[test]
fn claude_401_renews_the_same_account_before_returning_success() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "AT-OLD", true);
    let curl = fake_oauth_curl(
        root.path(),
        r#"{"access_token":"AT-NEW","refresh_token":"R2","expires_in":3600}"#,
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().to_string())
            .unwrap_or_default();
        sink.lock().unwrap().push(auth.clone());
        let status = if auth == "Bearer AT-NEW" { 200 } else { 401 };
        request
            .respond(
                tiny_http::Response::from_string("{}")
                    .with_status_code(tiny_http::StatusCode(status)),
            )
            .unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto", "--account", "work"],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["Bearer AT-OLD".to_string(), "Bearer AT-NEW".to_string()],
        "the refused turn is retried on the same selected account"
    );
    assert_eq!(std::fs::read(&count).unwrap(), b"x", "one OAuth exchange");
    proxy.stop();
    upstream.close();
}

/// Of two requests refused together, one renews the login, and the answer to the other
/// comes in after that. It was taken for a refusal of the new login: the turns left a
/// good account for ten minutes, and their prompt cache with it.
#[test]
fn a_401_for_a_login_that_was_replaced_meanwhile_is_not_one_for_the_new() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "AT-OLD", true);
    seed_slot(root.path(), "other", "id-other", "AT-OTHER", false);
    let curl = fake_oauth_curl(
        root.path(),
        r#"{"access_token":"AT-NEW","refresh_token":"R2","expires_in":3600}"#,
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new((Mutex::new(Vec::<String>::new()), std::sync::Condvar::new()));
    let shared = seen.clone();
    let upstream = ControlledUpstream::start_concurrent(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().trim_start_matches("Bearer ").into())
            .unwrap_or_default();
        let (seen, changed) = &*shared;
        let mut tokens = seen.lock().unwrap();
        tokens.push(auth);
        changed.notify_all();
        let old = |tokens: &[String]| tokens.iter().filter(|t| *t == "AT-OLD").count();
        let status = if tokens.last().unwrap() != "AT-OLD" {
            200
        } else {
            // The first is refused once both are under way, the second only after the
            // new login has been used.
            let first = old(&tokens) == 1;
            let wait = std::time::Duration::from_secs(20);
            let ready = |tokens: &mut Vec<String>| match first {
                true => old(tokens) < 2,
                false => !tokens.iter().any(|t| t == "AT-NEW"),
            };
            drop(changed.wait_timeout_while(tokens, wait, ready).unwrap());
            401
        };
        let answer = tiny_http::Response::from_string("{}").with_status_code(status);
        request.respond(answer).unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);
    let statuses: Vec<u16> = std::thread::scope(|scope| {
        let turns: Vec<_> = (0..2)
            .map(|_| scope.spawn(|| post_through_status(port, "{}")))
            .collect();
        turns.into_iter().map(|turn| turn.join().unwrap()).collect()
    });
    assert_eq!(statuses, [200, 200]);
    assert_eq!(post_through_status(port, "{}"), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    let tokens = seen.0.lock().unwrap().clone();
    assert!(
        !tokens.iter().any(|t| t == "AT-OTHER"),
        "{tokens:?}: {output}"
    );
    assert_eq!(std::fs::read(&count).unwrap(), b"x", "one OAuth exchange");
}

#[test]
fn claude_repeated_401_is_bounded_to_one_same_account_recovery() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "AT-OLD", true);
    let curl = fake_oauth_curl(
        root.path(),
        r#"{"access_token":"AT-NEW","refresh_token":"R2","expires_in":3600}"#,
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().to_string())
            .unwrap_or_default();
        sink.lock().unwrap().push(auth);
        request
            .respond(tiny_http::Response::from_string("{}").with_status_code(401))
            .unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &[],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    assert_eq!(post_through_status(port, "{}"), 403);
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["Bearer AT-OLD".to_string(), "Bearer AT-NEW".to_string()],
        "the replacement's 401 is returned without a recovery loop"
    );
    assert_eq!(std::fs::read(&count).unwrap(), b"x", "one OAuth exchange");
    proxy.stop();
    upstream.close();
}

/// Claude Code answers a 401 by renewing its OWN login (measured: only a 401,
/// not a 400 or 403, sends it to the token endpoint). Behind the proxy that
/// login did not make the request, so relaying the payer's 401 spent the
/// window's refresh token for nothing.
#[test]
fn a_refusal_of_the_paying_login_is_not_handed_to_claude_as_its_own() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "AT-WORK", true);
    let curl = fake_oauth_curl(root.path(), r#"{"error":"invalid_grant"}"#, 400);
    let upstream = ControlledUpstream::start(move |request| {
        request
            .respond(
                tiny_http::Response::from_string(
                    r#"{"type":"error","error":{"type":"authentication_error","message":"Invalid bearer token"}}"#,
                )
                .with_status_code(401),
            )
            .unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &[],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    let status = post_through_status(port, "{}");
    let body = post_through(port, "{}");
    assert_eq!(
        status, 403,
        "the payer's refusal went back as the window's own: {body}"
    );
    assert!(
        body.contains("'work' was refused by the provider"),
        "the answer does not name the account that was refused: {body}"
    );
    proxy.stop();
    upstream.close();
}

#[test]
fn claude_401_does_not_refresh_after_the_selected_identity_is_replaced() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "account-a", "id-work", "AT-OLD", true);
    let slot = root.path().join(".local/share/swapdex/slots/id-work");
    let identity_path = slot.join(".claude.json");
    let identity_a = br#"{"oauthAccount":{"accountUuid":"account-a","organizationUuid":"org-a"}}"#;
    let identity_b = br#"{"oauthAccount":{"accountUuid":"account-b","organizationUuid":"org-b"}}"#;
    std::fs::write(&identity_path, identity_a).unwrap();
    let original_credential = std::fs::read(slot.join(".credentials.json")).unwrap();
    let curl = fake_oauth_curl(
        root.path(),
        r#"{"access_token":"AT-NEW","refresh_token":"RT-NEW","expires_in":3600}"#,
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let replace_path = identity_path.clone();
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().to_string())
            .unwrap_or_default();
        sink.lock().unwrap().push(auth.clone());
        let status = if auth == "Bearer AT-OLD" {
            std::fs::write(&replace_path, identity_b).unwrap();
            401
        } else {
            200
        };
        request
            .respond(
                tiny_http::Response::from_string("{}")
                    .with_status_code(tiny_http::StatusCode(status)),
            )
            .unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto", "--account", "account-a"],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    let status = post_through_status(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();

    // A's refusal comes back as A's, not as the window's own 401.
    assert_eq!(status, 403, "replacement account B must not carry A's turn");
    assert_eq!(*seen.lock().unwrap(), vec!["Bearer AT-OLD".to_string()]);
    assert!(
        !count.exists(),
        "account B's selected chain must not be spent"
    );
    assert_eq!(
        std::fs::read(slot.join(".credentials.json")).unwrap(),
        original_credential
    );
    assert_eq!(std::fs::read(&identity_path).unwrap(), identity_b);
    assert!(
        !output.contains("account-a: renewed its login after upstream rejected it"),
        "account A must not be credited with an exchange after B replaced it: {output}"
    );
}

#[test]
fn codex_401_renews_the_same_account_before_returning_success() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "id-work",
        CODEX_JWT_LIVE,
        "acct-work",
        true,
    );
    let curl = fake_oauth_curl(
        root.path(),
        &format!(r#"{{"access_token":"{CODEX_JWT_LIVE_NEW}","refresh_token":"RT2"}}"#),
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let upstream = ControlledUpstream::start(move |request| {
        let header = |name: &'static str| {
            request
                .headers()
                .iter()
                .find(|candidate| candidate.field.equiv(name))
                .map(|candidate| candidate.value.as_str().to_string())
                .unwrap_or_default()
        };
        let auth = header("authorization");
        sink.lock()
            .unwrap()
            .push((auth.clone(), header("chatgpt-account-id")));
        let status = if auth == format!("Bearer {CODEX_JWT_LIVE_NEW}") {
            200
        } else {
            401
        };
        request
            .respond(
                tiny_http::Response::from_string("{}")
                    .with_status_code(tiny_http::StatusCode(status)),
            )
            .unwrap();
    });
    let (proxy, port) = start_codex_proxy_env(
        root.path(),
        upstream.url(),
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    assert_eq!(post_codex_turn(port).0, 200);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            (format!("Bearer {CODEX_JWT_LIVE}"), "acct-work".into()),
            (format!("Bearer {CODEX_JWT_LIVE_NEW}"), "acct-work".into()),
        ],
        "the bearer changes while the selected account-id stays coherent"
    );
    assert_eq!(std::fs::read(&count).unwrap(), b"x", "one OAuth exchange");
    proxy.stop();
    upstream.close();
}

#[test]
fn codex_repeated_401_is_bounded_to_one_same_account_recovery() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "id-work",
        CODEX_JWT_LIVE,
        "acct-work",
        true,
    );
    let curl = fake_oauth_curl(
        root.path(),
        &format!(r#"{{"access_token":"{CODEX_JWT_LIVE_NEW}","refresh_token":"RT2"}}"#),
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().to_string())
            .unwrap_or_default();
        sink.lock().unwrap().push(auth);
        request
            .respond(tiny_http::Response::from_string("{}").with_status_code(401))
            .unwrap();
    });
    let (proxy, port) = start_codex_proxy_env(
        root.path(),
        upstream.url(),
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    assert_eq!(post_codex_turn(port).0, 403);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            format!("Bearer {CODEX_JWT_LIVE}"),
            format!("Bearer {CODEX_JWT_LIVE_NEW}"),
        ],
        "the replacement's 401 is returned without a recovery loop"
    );
    assert_eq!(std::fs::read(&count).unwrap(), b"x", "one OAuth exchange");
    proxy.stop();
    upstream.close();
}

/// An outage refuses a freshly renewed login exactly as it refused the old one.
/// Renewing again on later turns only spends refresh tokens: during a provider
/// outage one account was renewed every few minutes while every login was
/// refused alike, until the login server refused one exchange and the account
/// was reported as needing a new sign-in it did not need.
#[test]
fn a_renewed_login_that_is_still_refused_is_not_renewed_again_on_later_turns() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "id-work",
        CODEX_JWT_LIVE,
        "acct-work",
        true,
    );
    // The real login server rotates both tokens on every exchange.
    let curl = rotating_oauth_curl(root.path());
    let count = root.path().join("oauth-count");
    // The outage flapped: the same login was served and refused seconds apart.
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream = ControlledUpstream::start(move |request| {
        let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let status = if n.is_multiple_of(2) { 401 } else { 200 };
        request
            .respond(tiny_http::Response::from_string("{}").with_status_code(status))
            .unwrap();
    });
    let (proxy, port) = start_codex_proxy_env(
        root.path(),
        upstream.url(),
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    post_codex_turn(port);
    // Past the window in which one exchange's result is shared, so a second
    // exchange is what the next refusal would cost.
    std::thread::sleep(std::time::Duration::from_secs(31));
    post_codex_turn(port);
    assert_eq!(
        std::fs::read(&count).unwrap(),
        b"x",
        "a login renewed moments ago and still refused was renewed again"
    );
    let output = proxy.stop_with_stdout();
    assert!(
        !output.contains("signs it in again"),
        "a refusal that survives a fresh login was blamed on the login: {output}"
    );
    upstream.close();
}

/// Codex answers a 401 by renewing the login in its OWN home. Behind the proxy
/// that login did not make the request - the paying account's did - so relaying
/// the payer's 401 spent the window's refresh token for nothing, and when that
/// token had rotated elsewhere Codex told the user to sign that account in again.
#[test]
fn a_refusal_of_the_paying_login_is_not_handed_to_codex_as_its_own() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "id-work",
        CODEX_JWT_LIVE,
        "acct-work",
        true,
    );
    let curl = fake_oauth_curl(root.path(), r#"{"error":"refresh_token_reused"}"#, 401);
    let upstream = ControlledUpstream::start(move |request| {
        request
            .respond(
                tiny_http::Response::from_string(
                    r#"{"error":{"message":"Incorrect API key provided"}}"#,
                )
                .with_status_code(401),
            )
            .unwrap();
    });
    let (proxy, port) = start_codex_proxy_env(
        root.path(),
        upstream.url(),
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    let (status, body) = post_codex_turn(port);
    assert_eq!(
        status, 403,
        "the payer's refusal went back as the window's own: {body}"
    );
    assert!(
        body.contains("'work' was refused by the provider"),
        "the answer does not name the account that was refused: {body}"
    );
    // A window whose own login is the one refused gets the 401: renewing it
    // is that window's job, and Codex does it on a 401 only.
    let own: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let status = own
        .post(format!("http://127.0.0.1:{port}/v1/responses"))
        .header("authorization", format!("Bearer {CODEX_JWT_LIVE}"))
        .header("chatgpt-account-id", "acct-work")
        .header("content-type", "application/json")
        .send(b"{\"input\":[]}".as_slice())
        .expect("proxy answered")
        .status()
        .as_u16();
    assert_eq!(status, 401, "the window's own refusal was withheld");
    proxy.stop();
    upstream.close();
}

#[test]
fn codex_401_does_not_refresh_a_replacement_subject_in_the_same_workspace() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "account-a",
        "id-work",
        CODEX_JWT_LIVE,
        "workspace-shared",
        true,
    );
    let auth_path = root
        .path()
        .join(".local/share/swapdex/slots/id-work/auth.json");
    std::fs::write(
        &auth_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": CODEX_JWT_LIVE,
                "refresh_token": "RT-A",
                "id_token": codex_id_token("subject-a"),
                "account_id": "workspace-shared"
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let replacement = serde_json::to_vec_pretty(&serde_json::json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": CODEX_JWT_LIVE_B,
            // Keep the fingerprint inputs equal to account A. The optional
            // ID-token subject must be the field that rejects this replacement.
            "refresh_token": "RT-A",
            "id_token": codex_id_token("subject-b"),
            "account_id": "workspace-shared"
        }
    }))
    .unwrap();
    let curl = fake_oauth_curl(
        root.path(),
        &format!(r#"{{"access_token":"{CODEX_JWT_LIVE_B_NEW}","refresh_token":"RT-B2"}}"#),
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let replace_path = auth_path.clone();
    let replacement_for_upstream = replacement.clone();
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().to_string())
            .unwrap_or_default();
        sink.lock().unwrap().push(auth.clone());
        let status = if auth == format!("Bearer {CODEX_JWT_LIVE}") {
            std::fs::write(&replace_path, &replacement_for_upstream).unwrap();
            401
        } else {
            200
        };
        request
            .respond(
                tiny_http::Response::from_string("{}")
                    .with_status_code(tiny_http::StatusCode(status)),
            )
            .unwrap();
    });
    let (proxy, port) = start_codex_proxy_env(
        root.path(),
        upstream.url(),
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    let status = post_codex_turn(port).0;
    let output = proxy.stop_with_stdout();
    upstream.close();

    // A's refusal comes back as A's, not as the window's own 401.
    assert_eq!(status, 403, "replacement account B must not carry A's turn");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![format!("Bearer {CODEX_JWT_LIVE}")]
    );
    assert!(
        !count.exists(),
        "account B's refresh token must not be spent"
    );
    assert_eq!(std::fs::read(&auth_path).unwrap(), replacement);
    assert!(
        !output.contains("account-a: renewed its login after upstream rejected it"),
        "account A must not be credited with renewing account B: {output}"
    );
}

#[test]
fn codex_401_retries_a_same_account_replacement_without_oauth() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "id-work",
        CODEX_JWT_LIVE,
        "workspace-a",
        true,
    );
    let auth_path = root
        .path()
        .join(".local/share/swapdex/slots/id-work/auth.json");
    let auth = |access_token: &str| {
        serde_json::to_vec_pretty(&serde_json::json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": access_token,
                "refresh_token": "RT-A",
                "id_token": codex_id_token("subject-a"),
                "account_id": "workspace-a"
            }
        }))
        .unwrap()
    };
    std::fs::write(&auth_path, auth(CODEX_JWT_LIVE)).unwrap();
    let replacement = auth(CODEX_JWT_LIVE_B);
    let curl = fake_oauth_curl(
        root.path(),
        &format!(r#"{{"access_token":"{CODEX_JWT_LIVE_B_NEW}","refresh_token":"RT-A2"}}"#),
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let replace_path = auth_path.clone();
    let replacement_for_upstream = replacement.clone();
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().to_string())
            .unwrap_or_default();
        sink.lock().unwrap().push(auth.clone());
        let status = if auth == format!("Bearer {CODEX_JWT_LIVE}") {
            std::fs::write(&replace_path, &replacement_for_upstream).unwrap();
            401
        } else if auth == format!("Bearer {CODEX_JWT_LIVE_B}") {
            200
        } else {
            401
        };
        request
            .respond(
                tiny_http::Response::from_string("{}")
                    .with_status_code(tiny_http::StatusCode(status)),
            )
            .unwrap();
    });
    let (proxy, port) = start_codex_proxy_env(
        root.path(),
        upstream.url(),
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    assert_eq!(post_codex_turn(port).0, 200);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            format!("Bearer {CODEX_JWT_LIVE}"),
            format!("Bearer {CODEX_JWT_LIVE_B}"),
        ]
    );
    assert!(!count.exists(), "a replacement bearer needs no OAuth call");
    assert_eq!(std::fs::read(&auth_path).unwrap(), replacement);
    proxy.stop();
    upstream.close();
}

#[cfg(target_os = "linux")]
#[test]
fn claude_startup_refuses_an_unresolved_association_and_recovers_after_unlock() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "AT-OLD", true);
    let store = root.path().join(".local/share/swapdex");
    let slot = store.join("slots/id-work");
    let native = root.path().join(".claude");
    std::fs::create_dir(&native).unwrap();
    let identity = br#"{"oauthAccount":{"accountUuid":"same-user","organizationUuid":"same-org"}}"#;
    std::fs::write(slot.join(".claude.json"), identity).unwrap();
    std::fs::write(root.path().join(".claude.json"), identity).unwrap();
    let credentials = std::fs::read(slot.join(".credentials.json")).unwrap();
    std::fs::write(native.join(".credentials.json"), &credentials).unwrap();
    let _holder = spawn_native_cli(
        root.path(),
        "claude",
        &[
            ("HOME", root.path()),
            (
                "SWAPDEX_TEST_NATIVE_REFRESH_LOCKS",
                std::path::Path::new("1"),
            ),
        ],
    );
    let held = slot.join(".oauth_refresh.lock");
    std::fs::create_dir(&held).unwrap();
    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM", "http://127.0.0.1:9")
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    if !exits_by_itself(&mut child, &store.join("proxy")) {
        child.kill().ok();
        child.wait().ok();
        panic!("startup announced readiness while the copied login remained unbound");
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot reconcile Claude login"));
    assert!(!store.join("proxy").exists());
    assert!(!slot.join(".swapdex-claude-authority.json").exists());
    assert_eq!(
        std::fs::read(slot.join(".credentials.json")).unwrap(),
        credentials
    );
    assert_eq!(
        std::fs::read(native.join(".credentials.json")).unwrap(),
        credentials
    );
    std::fs::remove_dir(held).unwrap();
    let (proxy, _) = start_proxy_with_env(root.path(), "http://127.0.0.1:9", &[], &[]);
    let proxy = ReapedChild::new(proxy);
    assert!(slot.join(".swapdex-claude-authority.json").exists());
    proxy.stop();
}

#[cfg(target_os = "linux")]
#[test]
fn a_bound_claude_authority_recovers_401_with_and_without_its_native_holder() {
    for holder_alive in [true, false] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "work", "id-work", "AT-OLD", true);
        let slot = root.path().join(".local/share/swapdex/slots/id-work");
        let native = root.path().join(".claude");
        std::fs::create_dir_all(&native).unwrap();
        let identity =
            br#"{"oauthAccount":{"accountUuid":"same-user","organizationUuid":"same-org"}}"#;
        std::fs::write(slot.join(".claude.json"), identity).unwrap();
        std::fs::write(root.path().join(".claude.json"), identity).unwrap();
        let old_copy = std::fs::read(slot.join(".credentials.json")).unwrap();
        std::fs::write(native.join(".credentials.json"), &old_copy).unwrap();
        let holder = spawn_native_cli(
            root.path(),
            "claude",
            &[
                ("HOME", root.path()),
                (
                    "SWAPDEX_TEST_NATIVE_REFRESH_LOCKS",
                    std::path::Path::new("1"),
                ),
            ],
        );
        if !holder_alive {
            let paths = swapdex::paths::Paths::rooted(root.path());
            let (_, failed) = swapdex::refresh::keep_alive_sweep(
                &paths,
                &[("work".into(), slot.clone())],
                1_800_000_000_000,
            );
            assert!(failed.is_empty(), "{failed:?}");
            assert!(slot.join(".swapdex-claude-authority.json").is_file());
        }
        let _holder = if holder_alive {
            Some(holder)
        } else {
            holder.stop();
            None
        };
        let native_locks = holder_alive.then(|| {
            let custom = native.join(".oauth_refresh.lock");
            let legacy = root.path().join(".claude.lock");
            std::fs::create_dir(&custom).unwrap();
            std::fs::create_dir(&legacy).unwrap();
            (custom, legacy)
        });
        let curl = fake_oauth_curl(
            root.path(),
            r#"{"access_token":"AT-NEW","refresh_token":"RT-NEW","expires_in":3600}"#,
            200,
        );
        let count = root.path().join("oauth-count");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let upstream = ControlledUpstream::start(move |request| {
            let auth = request
                .headers()
                .iter()
                .find(|header| header.field.equiv("authorization"))
                .map(|header| header.value.as_str().to_string())
                .unwrap_or_default();
            let status = if auth == "Bearer AT-NEW" { 200 } else { 401 };
            sink.lock().unwrap().push(auth);
            request
                .respond(tiny_http::Response::from_string("{}").with_status_code(status))
                .unwrap();
        });
        let (proxy, port) = start_proxy_with_env(
            root.path(),
            upstream.url(),
            &["--account", "work"],
            &[
                ("SWAPDEX_CURL", curl.to_str().unwrap()),
                ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
                ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
            ],
        );
        let proxy = ReapedChild::new(proxy);
        assert!(
            slot.join(".swapdex-claude-authority.json").is_file(),
            "startup must reconcile before the first request or next native launch"
        );
        if let Some((custom, legacy)) = native_locks {
            assert!(
                custom.is_dir() && legacy.is_dir(),
                "association touched native locks"
            );
            std::fs::remove_dir(custom).unwrap();
            std::fs::remove_dir(legacy).unwrap();
        }
        assert_eq!(
            post_through_status(port, "{}"),
            200,
            "holder alive: {holder_alive}"
        );
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["Bearer AT-OLD", "Bearer AT-NEW"]
        );
        assert_eq!(std::fs::read(&count).unwrap(), b"x");
        assert_eq!(
            std::fs::read(slot.join(".credentials.json")).unwrap(),
            old_copy
        );
        let renewed: serde_json::Value =
            serde_json::from_slice(&std::fs::read(native.join(".credentials.json")).unwrap())
                .unwrap();
        assert_eq!(renewed["claudeAiOauth"]["refreshToken"], "RT-NEW");
        proxy.stop();
        upstream.close();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_unchanged_native_bearer_401_never_spends_its_refresh_token() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "SLOT-ACCESS", true);
    let slot = root.path().join(".local/share/swapdex/slots/id-work");
    let native = root.path().join(".claude");
    std::fs::create_dir_all(&native).unwrap();
    let identity = br#"{"oauthAccount":{"accountUuid":"same-user","organizationUuid":"same-org"}}"#;
    std::fs::write(slot.join(".claude.json"), identity).unwrap();
    std::fs::write(root.path().join(".claude.json"), identity).unwrap();
    std::fs::write(
        native.join(".credentials.json"),
        br#"{"claudeAiOauth":{"accessToken":"NATIVE-SAME","refreshToken":"NATIVE-RT","expiresAt":9999999999999}}"#,
    )
    .unwrap();
    let _native = spawn_native_cli(root.path(), "claude", &[("HOME", root.path())]);
    let curl = fake_oauth_curl(
        root.path(),
        r#"{"access_token":"MUST-NOT-BE-USED","expires_in":3600}"#,
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().to_string())
            .unwrap_or_default();
        sink.lock().unwrap().push(auth);
        request
            .respond(tiny_http::Response::from_string("{}").with_status_code(401))
            .unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &[],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);
    // A window on another login is not told its own login was refused.
    assert_eq!(post_through_status(port, "{}"), 403);
    // The native session itself sent that bearer: the refusal is its own, and
    // renewing is its job, so it gets the 401.
    let own: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let status = own
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .header("authorization", "Bearer NATIVE-SAME")
        .header("content-type", "application/json")
        .send(b"{}".as_slice())
        .expect("proxy answered")
        .status()
        .as_u16();
    assert_eq!(status, 401, "the native login's own refusal was withheld");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            "Bearer NATIVE-SAME".to_string(),
            "Bearer NATIVE-SAME".to_string()
        ]
    );
    assert!(
        !count.exists(),
        "native ownership must spend zero OAuth calls"
    );
    proxy.stop();
    upstream.close();
}

#[cfg(target_os = "linux")]
#[test]
fn a_native_replacement_after_401_retries_without_oauth() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "SLOT-ACCESS", true);
    let slot = root.path().join(".local/share/swapdex/slots/id-work");
    let native = root.path().join(".claude");
    std::fs::create_dir_all(&native).unwrap();
    let identity = br#"{"oauthAccount":{"accountUuid":"same-user","organizationUuid":"same-org"}}"#;
    std::fs::write(slot.join(".claude.json"), identity).unwrap();
    std::fs::write(root.path().join(".claude.json"), identity).unwrap();
    std::fs::write(
        native.join(".credentials.json"),
        br#"{"claudeAiOauth":{"accessToken":"NATIVE-OLD","refreshToken":"NATIVE-RT","expiresAt":9999999999999}}"#,
    )
    .unwrap();
    let _native = spawn_native_cli(root.path(), "claude", &[("HOME", root.path())]);
    let curl = fake_oauth_curl(
        root.path(),
        r#"{"access_token":"MUST-NOT-BE-USED","expires_in":3600}"#,
        200,
    );
    let count = root.path().join("oauth-count");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let replacement = native.join(".credentials.json");
    let upstream = ControlledUpstream::start(move |request| {
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().to_string())
            .unwrap_or_default();
        sink.lock().unwrap().push(auth.clone());
        let status = if auth == "Bearer NATIVE-OLD" {
            std::fs::write(
                &replacement,
                br#"{"claudeAiOauth":{"accessToken":"NATIVE-NEW","refreshToken":"NATIVE-RT2","expiresAt":9999999999999}}"#,
            )
            .unwrap();
            401
        } else {
            200
        };
        request
            .respond(
                tiny_http::Response::from_string("{}")
                    .with_status_code(tiny_http::StatusCode(status)),
            )
            .unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &[],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
            ("FAKE_OAUTH_COUNT", count.to_str().unwrap()),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            "Bearer NATIVE-OLD".to_string(),
            "Bearer NATIVE-NEW".to_string()
        ]
    );
    assert!(
        !count.exists(),
        "native replacement must spend zero OAuth calls"
    );
    proxy.stop();
    upstream.close();
}

/// The serving path asked only "is a login there".
///
/// swapdex already learned this once: `has_usable_login` says in as many words
/// that "asking only 'is a login there' sent turns to a slot whose token had
/// expired days earlier and reported the 401 that came back as a rejected
/// account". That lesson reached the ROTATION candidates and not the account
/// actually serving, so a lapsed Codex slot kept putting its dead bearer on
/// every turn - which is exactly what a machine here did for days.
#[test]
fn a_lapsed_codex_slot_renews_itself_before_serving_a_turn() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "id-work",
        CODEX_JWT_LAPSED,
        "acct-work",
        true,
    );
    let curl = fake_oauth_curl(
        root.path(),
        &format!(r#"{{"access_token":"{CODEX_JWT_LIVE}","refresh_token":"RT2"}}"#),
        200,
    );
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream(sink.clone());
    let (mut proxy, port) = start_codex_proxy_env(
        root.path(),
        &upstream,
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
        ],
    );
    let (status, _) = post_codex_turn(port);
    proxy.kill().ok();
    proxy.wait().ok();
    assert_eq!(status, 200);

    let seen = sink.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "one turn reached the upstream: {seen:?}");
    assert_eq!(
        seen[0].0,
        format!("Bearer {CODEX_JWT_LIVE}"),
        "the renewed token served the turn, not the dead one: {seen:?}"
    );
}

/// A Claude account with no usable login cannot serve a turn, and retrying
/// will not change that. Claude Code retries a 5xx ten times over more than
/// two and a half minutes (measured) before it shows anything, so the answer
/// has to be one it shows at once.
#[test]
fn a_claude_slot_that_cannot_be_renewed_is_answered_at_once() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "AT-WORK", true);
    let slot = root.path().join(".local/share/swapdex/slots/id-work");
    std::fs::write(
        slot.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"AT-WORK","refreshToken":"R","expiresAt":1000}}"#,
    )
    .unwrap();
    let curl = fake_oauth_curl(root.path(), r#"{"error":"invalid_grant"}"#, 400);
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        "http://127.0.0.1:1",
        &[],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    let status = post_through_status(port, "{}");
    let body = post_through(port, "{}");
    proxy.stop();
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("'work'"), "{body}");
}

/// A slot whose credential can no longer be read is in the same position: no
/// retry reads it, so the client is answered at once.
#[test]
fn a_claude_slot_with_an_unreadable_login_is_answered_at_once() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "AT-WORK", true);
    let slot = root.path().join(".local/share/swapdex/slots/id-work");
    let (proxy, port) = start_proxy(root.path(), "http://127.0.0.1:1", &[]);
    let proxy = ReapedChild::new(proxy);
    // It became unreadable while the proxy was serving.
    std::fs::write(slot.join(".credentials.json"), b"not json").unwrap();

    let status = post_through_status(port, "{}");
    let body = post_through(port, "{}");
    proxy.stop();
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("'work'"), "{body}");
}

/// Every account refused and held out: nothing left to try, and a retry only
/// asks the same accounts again.
#[test]
fn a_fleet_whose_every_login_was_refused_is_answered_at_once() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "id-work", "AT-WORK", true);
    let curl = fake_oauth_curl(root.path(), r#"{"error":"invalid_grant"}"#, 400);
    let upstream = ControlledUpstream::start(move |request| {
        request
            .respond(tiny_http::Response::from_string("{}").with_status_code(401))
            .unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
        ],
    );
    let proxy = ReapedChild::new(proxy);

    let _ = post_through_status(port, "{}");
    let status = post_through_status(port, "{}");
    let body = post_through(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(status, 403, "{body}\n{output}");
    assert!(
        body.contains("credentials were rejected"),
        "{body}\n{output}"
    );
}

/// When renewal cannot help, the honest answer is to get out of the way - the
/// same thing the Claude path does one branch above, and for the same reason:
/// serving a turn with a token known to be dead earns a 401 and names this
/// account as having paid for it.
#[test]
fn a_codex_slot_that_cannot_be_renewed_does_not_send_another_login() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "id-work",
        CODEX_JWT_LAPSED,
        "acct-work",
        true,
    );
    // The refresh token is spent too: only a sign-in fixes this.
    let curl = fake_oauth_curl(root.path(), r#"{"error":"invalid_grant"}"#, 400);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream(sink.clone());
    let (mut proxy, port) = start_codex_proxy_env(
        root.path(),
        &upstream,
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token"),
        ],
    );
    let (status, body) = post_codex_turn(port);
    proxy.kill().ok();
    proxy.wait().ok();
    // Retrying cannot fix a login that is gone, and Codex retries a 5xx for
    // over a minute before saying anything: this has to be an answer it shows.
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("'work'"), "{body}");

    let seen = sink.lock().unwrap().clone();
    assert!(
        seen.is_empty(),
        "no implicit client-account fallback: {seen:?}"
    );
}

/// Run a proxy that is expected to REFUSE, with a deadline.
///
/// The deadline is the point: if the refusal is missing the proxy binds a port
/// and serves forever, and a test that simply waited would hang rather than
/// report the defect.
fn proxy_refusal(root: &std::path::Path, args: &[&str]) -> String {
    let child = Command::new(bin())
        .args(args)
        .env("SWAPDEX_ROOT", root)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(std::time::Duration::from_secs(20)) {
        Ok(Ok(out)) => {
            assert!(
                !out.status.success(),
                "a proxy with nothing to serve must not report success"
            );
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        }
        Ok(Err(e)) => panic!("could not run the proxy: {e}"),
        Err(_) => {
            let _ = Command::new("kill").arg(pid.to_string()).status();
            panic!("the proxy STARTED instead of refusing - it would forward your own login on every turn and never say so")
        }
    }
}

/// Register a Codex slot with no readable login at all.
fn seed_codex_slot_without_login(root: &std::path::Path, name: &str, id: &str) {
    seed_codex_slot(root, name, id, "T", "acct", true);
    std::fs::remove_file(
        root.join(".local/share/swapdex/slots")
            .join(id)
            .join("auth.json"),
    )
    .unwrap();
}

/// The startup refusal had no Codex half.
///
/// Its own note says a proxy that can read nothing "looks like it is working
/// while doing nothing it exists to do", and that the state "cost a full day".
/// The check reads Claude's credential, so it was skipped for Codex entirely -
/// a Codex proxy with nothing readable bound the port and forwarded the client's
/// own login on every turn, which is the very thing the refusal exists to stop.
#[test]
fn a_codex_proxy_with_nothing_readable_refuses_to_start() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot_without_login(root.path(), "work", "id-work");
    let out = proxy_refusal(root.path(), &["proxy", "--port", "0", "--tool", "codex"]);
    assert!(
        out.contains("nothing to serve turns with"),
        "and says why: {out}"
    );
}

/// One readable Codex login is enough - the refusal must not lock out a machine
/// that has a working account beside a signed-out one.
#[test]
fn a_codex_proxy_starts_when_one_account_is_readable() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot_without_login(root.path(), "dead", "id-dead");
    seed_codex_slot(
        root.path(),
        "work",
        "id-work",
        CODEX_JWT_LIVE,
        "acct-work",
        true,
    );
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream(sink.clone());
    let (mut proxy, port) = start_codex_proxy(root.path(), &upstream, &[]);
    let (status, _) = post_codex_turn(port);
    proxy.kill().ok();
    proxy.wait().ok();
    assert_eq!(status, 200, "the readable account served the turn");
}

/// Managed requests use one selected credential; passthrough and native auth
/// exchanges preserve the client's authentication, including duplicate keys.
fn assert_api_key_boundary(tool: &str, passthrough: bool, auth_exchange: bool) {
    let root = tempfile::tempdir().unwrap();
    if tool == "codex" {
        seed_codex_slot(
            root.path(),
            "selected",
            "abc12345",
            "AT-SELECTED",
            "acct-selected",
            true,
        );
    } else {
        seed_slot(root.path(), "selected", "abc12345", "AT-SELECTED", true);
    }
    let paths = swapdex::paths::Paths::rooted(root.path());
    if passthrough {
        swapdex::slots::Slots::open_for(&paths, tool)
            .unwrap()
            .set_serving_off()
            .unwrap();
    }
    let preserve = passthrough || auth_exchange;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let upstream = ControlledUpstream::start(move |request| {
        let keys: Vec<_> = request
            .headers()
            .iter()
            .filter(|header| header.field.equiv("x-api-key"))
            .map(|header| header.value.to_string())
            .collect();
        let auth = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.to_string());
        let status = if !preserve && !keys.is_empty() {
            401
        } else {
            200
        };
        sink.lock().unwrap().push((keys, auth));
        request
            .respond(tiny_http::Response::from_string("{}").with_status_code(status))
            .unwrap();
    });
    let curl = fake_curl(root.path(), "unused");
    let (child, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--tool", tool],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_UPSTREAM_CODEX", upstream.url()),
        ],
    );
    let proxy = ReapedChild::new(child);
    let path = if auth_exchange {
        "/v1/oauth/token"
    } else if tool == "codex" {
        "/v1/responses"
    } else {
        "/v1/messages"
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut statuses = Vec::new();
    for spelling in ["x-api-key", "X-API-Key"] {
        let mut response = agent
            .post(format!("http://127.0.0.1:{port}{path}"))
            .header("authorization", "Bearer CLIENT-TOKEN")
            .header(spelling, "CLIENT-KEY-ONE")
            .header(spelling, "CLIENT-KEY-TWO")
            .header("content-type", "application/json")
            .send(b"{}".as_slice())
            .unwrap();
        statuses.push(response.status().as_u16());
        response.body_mut().read_to_string().unwrap();
    }
    proxy.stop();
    upstream.close();
    assert_eq!(
        statuses,
        vec![200, 200],
        "{tool}: foreign keys must not reject the managed account"
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "one provider request per client request");
    for (keys, auth) in seen.iter() {
        if preserve {
            assert_eq!(keys, &["CLIENT-KEY-ONE", "CLIENT-KEY-TWO"]);
            assert_eq!(auth.as_deref(), Some("Bearer CLIENT-TOKEN"));
        } else {
            assert!(keys.is_empty(), "client API keys survived managed routing");
            assert_eq!(auth.as_deref(), Some("Bearer AT-SELECTED"));
        }
    }
}

#[test]
fn managed_claude_removes_client_api_key_headers() {
    assert_api_key_boundary("claude-code", false, false);
}

#[test]
fn managed_codex_removes_client_api_key_headers() {
    assert_api_key_boundary("codex", false, false);
}

#[test]
fn claude_passthrough_preserves_client_api_key_headers() {
    assert_api_key_boundary("claude-code", true, false);
}

#[test]
fn codex_passthrough_preserves_client_api_key_headers() {
    assert_api_key_boundary("codex", true, false);
}

#[test]
fn claude_auth_exchange_preserves_client_api_key_headers() {
    assert_api_key_boundary("claude-code", false, true);
}

#[test]
fn codex_auth_exchange_preserves_client_api_key_headers() {
    assert_api_key_boundary("codex", false, true);
}

mod streaming_delivery {
    use super::*;
    use std::io::Write;
    use std::net::TcpStream;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const PING: &[u8] = b"event: ping\ndata: {}\n\n";
    const STOP: &[u8] = b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

    fn start_stream_proxy(
        root: &std::path::Path,
        upstream: &str,
        tool: &str,
    ) -> (std::process::Child, u16) {
        start_proxy_with_env(
            root,
            upstream,
            &["--tool", tool],
            &[
                ("SWAPDEX_CURL", "/bin/false"),
                ("SWAPDEX_UPSTREAM_CODEX", upstream),
            ],
        )
    }

    /// Time for any healthy answer. Less than the 30 s after which the proxy
    /// closes an idle connection by itself, which would hide one it left open.
    const ANSWER: Duration = Duration::from_secs(20);

    fn received_body(wire: &[u8]) -> Vec<u8> {
        let Some(start) = wire.windows(4).position(|part| part == b"\r\n\r\n") else {
            return Vec::new();
        };
        let mut chunks = &wire[start + 4..];
        let mut body = Vec::new();
        while let Some(end) = chunks.windows(2).position(|part| part == b"\r\n") {
            let Ok(size) = usize::from_str_radix(std::str::from_utf8(&chunks[..end]).unwrap(), 16)
            else {
                break;
            };
            chunks = &chunks[end + 2..];
            if size == 0 || chunks.len() < size + 2 {
                break;
            }
            body.extend_from_slice(&chunks[..size]);
            assert_eq!(&chunks[size..size + 2], b"\r\n");
            chunks = &chunks[size + 2..];
        }
        body
    }

    fn receive_until(
        client: &mut TcpStream,
        wire: &mut Vec<u8>,
        ready: impl Fn(&[u8]) -> bool,
    ) -> bool {
        let deadline = Instant::now() + ANSWER;
        while !ready(wire) {
            if Instant::now() >= deadline {
                return false;
            }
            let mut buffer = [0; 4096];
            match client.read(&mut buffer) {
                Ok(0) => return false,
                Ok(count) => wire.extend_from_slice(&buffer[..count]),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("stream read failed: {error}"),
            }
        }
        true
    }

    fn assert_unbuffered_sse(tool: &str) {
        let root = tempfile::tempdir().unwrap();
        let (advance, next) = mpsc::channel();
        let (announced, sent) = mpsc::channel();
        let upstream = ControlledUpstream::start(move |mut request| {
            let mut body = Vec::new();
            request.as_reader().read_to_end(&mut body).unwrap();
            let mut writer = request.into_writer();
            writer.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: Text/Event-Stream; charset=utf-8\r\nX-Relay-Test: preserved\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").unwrap();
            writer.flush().unwrap();
            announced.send(()).unwrap();
            for event in [PING, STOP] {
                next.recv_timeout(PATIENCE).unwrap();
                write!(writer, "{:x}\r\n", event.len()).unwrap();
                writer.write_all(event).unwrap();
                writer.write_all(b"\r\n").unwrap();
                writer.flush().unwrap();
                announced.send(()).unwrap();
            }
            next.recv_timeout(PATIENCE).unwrap();
            writer.write_all(b"0\r\n\r\n").unwrap();
            writer.flush().unwrap();
        });
        let (child, port) = if tool == "codex" {
            seed_codex_slot(root.path(), "a", "slot-a", "AT-A", "ACCT-A", true);
            start_stream_proxy(root.path(), upstream.url(), "codex")
        } else {
            seed_slot(root.path(), "a", "slot-a", "AT-A", true);
            start_stream_proxy(root.path(), upstream.url(), "claude-code")
        };
        let proxy = ReapedChild::new(child);
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        client.write_all(b"POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").unwrap();
        sent.recv_timeout(PATIENCE).unwrap();
        let mut wire = Vec::new();
        let headers_early = receive_until(&mut client, &mut wire, |wire| {
            wire.windows(4).any(|part| part == b"\r\n\r\n")
        });
        advance.send(()).unwrap();
        sent.recv_timeout(PATIENCE).unwrap();
        let ping_early = receive_until(&mut client, &mut wire, |wire| received_body(wire) == PING);
        advance.send(()).unwrap();
        sent.recv_timeout(PATIENCE).unwrap();
        let expected = [PING, STOP].concat();
        let stop_early = receive_until(&mut client, &mut wire, |wire| {
            received_body(wire) == expected
        });
        advance.send(()).unwrap();
        client.set_read_timeout(Some(ANSWER)).unwrap();
        client.read_to_end(&mut wire).unwrap();
        proxy.stop();
        upstream.close();
        assert!(String::from_utf8_lossy(&wire).starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(String::from_utf8_lossy(&wire)
            .to_ascii_lowercase()
            .contains("x-relay-test: preserved\r\n"));
        assert_eq!(
            received_body(&wire),
            expected,
            "SSE bytes changed in transit"
        );
        assert!(wire.ends_with(b"0\r\n\r\n"));
        assert!(headers_early && ping_early && stop_early,
            "{tool} withheld SSE while upstream remained open: headers={headers_early}, ping={ping_early}, completion={stop_early}");
    }

    #[test]
    fn claude_sse_is_delivered_while_upstream_remains_open() {
        assert_unbuffered_sse("claude");
    }

    #[test]
    fn codex_sse_is_delivered_while_upstream_remains_open() {
        assert_unbuffered_sse("codex");
    }

    #[test]
    fn sse_and_json_responses_can_share_a_keep_alive_connection() {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "a", "slot-a", "AT-A", true);
        let mut count = 0;
        let upstream = ControlledUpstream::start(move |mut request| {
            request.as_reader().read_to_end(&mut Vec::new()).unwrap();
            count += 1;
            let (body, content_type) = if count == 1 {
                (PING.to_vec(), "text/event-stream")
            } else {
                (b"{\"ok\":true}".to_vec(), "application/json")
            };
            request
                .respond(tiny_http::Response::from_data(body).with_header(
                    tiny_http::Header::from_bytes("content-type", content_type).unwrap(),
                ))
                .unwrap();
        });
        let (child, port) = start_stream_proxy(root.path(), upstream.url(), "claude-code");
        let proxy = ReapedChild::new(child);
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        client
            .write_all(
                b"POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
            )
            .unwrap();
        let mut first = Vec::new();
        let complete = receive_until(&mut client, &mut first, |wire| wire.ends_with(b"0\r\n\r\n"));
        client.write_all(b"POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").unwrap();
        let mut second = Vec::new();
        client.set_read_timeout(Some(ANSWER)).unwrap();
        client.read_to_end(&mut second).unwrap();
        proxy.stop();
        upstream.close();
        assert!(complete, "first SSE response did not finish");
        assert_eq!(received_body(&first), PING);
        assert_eq!(received_body(&second), b"{\"ok\":true}");
        assert!(String::from_utf8_lossy(&second).starts_with("HTTP/1.1 200 OK\r\n"));
    }

    #[test]
    fn head_and_bodyless_sse_responses_never_forward_a_body() {
        for (method, status) in [("HEAD", 200), ("GET", 204), ("GET", 205), ("GET", 304)] {
            let root = tempfile::tempdir().unwrap();
            seed_slot(root.path(), "a", "slot-a", "AT-A", true);
            let upstream = ControlledUpstream::start(move |request| {
                request
                    .respond(
                        tiny_http::Response::empty(tiny_http::StatusCode(status)).with_header(
                            tiny_http::Header::from_bytes("content-type", "text/event-stream")
                                .unwrap(),
                        ),
                    )
                    .unwrap();
            });
            let (child, port) = start_stream_proxy(root.path(), upstream.url(), "claude-code");
            let proxy = ReapedChild::new(child);
            let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client.set_read_timeout(Some(ANSWER)).unwrap();
            write!(
                client,
                "{method} /v1/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).unwrap();
            proxy.stop();
            upstream.close();
            let text = String::from_utf8(wire).unwrap();
            assert!(text.starts_with(&format!("HTTP/1.1 {status} ")));
            assert!(
                text.split_once("\r\n\r\n").unwrap().1.is_empty(),
                "{method} {status} sent a body"
            );
        }
    }

    #[test]
    fn invalid_upstream_sse_does_not_report_a_complete_http_body() {
        assert_invalid_upstream_closes(false);
    }

    #[test]
    fn invalid_upstream_sse_closes_a_keep_alive_connection() {
        assert_invalid_upstream_closes(true);
    }

    fn assert_invalid_upstream_closes(keep_alive: bool) {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "a", "slot-a", "AT-A", true);
        let upstream = ControlledUpstream::start(move |mut request| {
            request.as_reader().read_to_end(&mut Vec::new()).unwrap();
            let mut writer = request.into_writer();
            writer.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
            write!(writer, "{:x}\r\n", PING.len()).unwrap();
            writer.write_all(PING).unwrap();
            writer.write_all(b"\r\nnot-hex\r\n").unwrap();
            writer.flush().unwrap();
        });
        let (child, port) = start_stream_proxy(root.path(), upstream.url(), "claude-code");
        let proxy = ReapedChild::new(child);
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.set_read_timeout(Some(ANSWER)).unwrap();
        let connection = if keep_alive { "keep-alive" } else { "close" };
        write!(client, "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: {connection}\r\n\r\n{{}}").unwrap();
        let mut wire = Vec::new();
        let closed = client.read_to_end(&mut wire).is_ok();
        client.shutdown(std::net::Shutdown::Both).ok();
        proxy.stop();
        upstream.close();
        assert!(closed, "failed SSE left the downstream connection open");
        assert!(String::from_utf8_lossy(&wire).starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(
            !wire.ends_with(b"0\r\n\r\n"),
            "upstream failure was turned into successful EOF"
        );
    }

    #[test]
    fn upstream_connection_headers_are_removed_from_sse() {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "a", "slot-a", "AT-A", true);
        let upstream = ControlledUpstream::start(move |mut request| {
            request.as_reader().read_to_end(&mut Vec::new()).unwrap();
            let mut writer = request.into_writer();
            writer.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: keep-alive, X-Private-Hop\r\nX-Private-Hop: hidden\r\nKeep-Alive: timeout=100\r\nTE: trailers\r\nTrailer: X-Trailer\r\nUpgrade: h2c\r\nProxy-Authenticate: Basic realm=upstream\r\nX-End-To-End: preserved\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").unwrap();
            writer.flush().unwrap();
        });
        let (child, port) = start_stream_proxy(root.path(), upstream.url(), "claude-code");
        let proxy = ReapedChild::new(child);
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.set_read_timeout(Some(ANSWER)).unwrap();
        client.write_all(b"POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").unwrap();
        let mut wire = String::new();
        client.read_to_string(&mut wire).unwrap();
        proxy.stop();
        upstream.close();
        let headers = wire.split_once("\r\n\r\n").unwrap().0.to_ascii_lowercase();
        assert!(headers.contains("x-end-to-end: preserved\r\n"));
        for name in [
            "x-private-hop",
            "keep-alive",
            "te",
            "trailer",
            "upgrade",
            "proxy-authenticate",
        ] {
            assert!(
                !headers.contains(&format!("\r\n{name}:")),
                "forwarded connection header {name}"
            );
        }
    }
}

/// On one Mac a plain `claude` had started on a dead native login of the same
/// account as the serving slot. The slot's access token lapsed, renewal waited
/// for that session to exit, and the proxy refused every turn: "selected
/// account has no usable Claude access token: renewal deferred". That session
/// held a different, emptied login and nothing renewing the slot could retire,
/// so the turn renews the slot and is served.
#[cfg(target_os = "linux")]
#[test]
fn a_dead_native_login_of_the_same_account_does_not_stop_the_slot_serving() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "aaaa1111", "AT-OLD", true);
    let slot = root.path().join(".local/share/swapdex/slots/aaaa1111");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    std::fs::write(
        slot.join(".credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"AT-OLD","refreshToken":"RT-OLD","expiresAt":{}}}}}"#,
            now_ms - 3_600_000
        ),
    )
    .unwrap();
    // The same account in its own store, emptied by Claude Code after its own
    // renewal was refused, with a session still running on it.
    let native = root.path().join(".claude-native");
    std::fs::create_dir_all(&native).unwrap();
    std::fs::copy(slot.join(".claude.json"), native.join(".claude.json")).unwrap();
    std::fs::write(
        native.join(".credentials.json"),
        br#"{"claudeAiOauth":{"accessToken":"","refreshToken":"","expiresAt":0}}"#,
    )
    .unwrap();
    let fake_cli = root.path().join("bin/claude");
    std::fs::create_dir_all(fake_cli.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/bin/sh", &fake_cli).unwrap();
    let cli = Command::new(&fake_cli)
        .args(["-c", "read _"])
        .stdin(std::process::Stdio::piped())
        .env("HOME", root.path())
        .env("CLAUDE_CONFIG_DIR", &native)
        .spawn()
        .unwrap();
    let pid = cli.id();
    let _cli = ReapedChild::new(cli);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        != "claude"
    {
        assert!(
            std::time::Instant::now() < deadline,
            "fake claude not ready"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let curl = root.path().join("fakebin/curl");
    std::fs::create_dir_all(curl.parent().unwrap()).unwrap();
    executable(&curl, "#!/bin/sh\ncfg=$(cat)\ncase \"$cfg\" in\n  *RT-OLD*) printf '{\"access_token\":\"AT-NEW\",\"refresh_token\":\"RT-NEW\",\"expires_in\":28800}\\n200' ;;\n  *) exit 7 ;;\nesac\n");

    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());
    let (child, port) = start_proxy_with_env(
        root.path(),
        &upstream,
        &[],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(child);
    let body = post_through(port, "{\"turn\":1}");
    let output = proxy.stop_with_stdout();
    assert_eq!(
        auths(&sink),
        vec!["Bearer AT-NEW".to_string()],
        "the turn was not served on the renewed slot: {body}\n{output}"
    );
}

/// Each turn an upstream was sent, by the token that paid.
type Turns = Arc<Mutex<Vec<String>>>;

/// An upstream that refuses the week of the tokens in `spent` and serves the
/// rest. The week resets in 2100.
fn upstream_refusing(spent: Arc<Mutex<Vec<&'static str>>>) -> (ControlledUpstream, Turns) {
    let turns = Turns::default();
    let seen = turns.clone();
    let upstream = ControlledUpstream::start(move |mut request| {
        request.as_reader().read_to_end(&mut Vec::new()).ok();
        let token = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().trim_start_matches("Bearer "))
            .unwrap_or_default()
            .to_string();
        let refused = spent.lock().unwrap().iter().any(|t| *t == token);
        seen.lock().unwrap().push(token);
        let (status, week) = if refused {
            (429, "rejected")
        } else {
            (200, "allowed")
        };
        let mut answer = tiny_http::Response::from_string("{}").with_status_code(status);
        for (name, value) in [
            ("status", week),
            ("7d-status", week),
            ("7d-reset", "4102444800"),
        ] {
            answer.add_header(
                tiny_http::Header::from_bytes(
                    format!("anthropic-ratelimit-unified-{name}").as_bytes(),
                    value.as_bytes(),
                )
                .unwrap(),
            );
        }
        request.respond(answer).unwrap();
    });
    (upstream, turns)
}

/// Who paid for the turns since the last call.
fn payers(turns: &Turns) -> Vec<String> {
    std::mem::take(&mut *turns.lock().unwrap())
}

/// `swapdex serve <name>` is the user saying which account pays. It lost to what
/// an earlier turn had put on record: an account reset by hand on claude.ai
/// answered "is benched" until the reset its refusal had named, days away.
#[test]
fn naming_an_account_again_ends_its_hold() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    let spent = Arc::new(Mutex::new(vec!["AT-B"]));
    let (upstream, turns) = upstream_refusing(spent.clone());
    let (proxy, port) = start_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);

    serve_as(root.path(), "b");
    post_through(port, "{}");
    assert_eq!(payers(&turns), ["AT-B", "AT-A"], "refused, and handed on");
    // The owner resets it by hand. Turns stay where the refusal moved them.
    spent.lock().unwrap().clear();
    post_through(port, "{}");
    assert_eq!(payers(&turns), ["AT-A"]);

    serve_as(root.path(), "b");
    post_through(port, "{}");
    post_through(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-B", "AT-B"], "{output}");
}

/// Named while it still refuses, an account gets one try and is held out again:
/// not a refused request on every turn.
#[test]
fn naming_an_account_that_still_refuses_costs_one_try() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    let (upstream, turns) = upstream_refusing(Arc::new(Mutex::new(vec!["AT-B"])));
    let (proxy, port) = start_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);
    for _ in 0..2 {
        serve_as(root.path(), "b");
        for _ in 0..3 {
            assert_eq!(post_through_status(port, "{}"), 200);
        }
        assert_eq!(payers(&turns), ["AT-B", "AT-A", "AT-A", "AT-A"]);
    }
    proxy.stop();
    upstream.close();
}

/// A model can have a weekly allowance of its own (`7d_oi` here, as captured from
/// the real API). With that gone, the fallback model still serves on the same
/// account, and its answers say nothing about the model that was refused: taken
/// for room, they had the client's model asked again, and refused, on every
/// second turn.
#[test]
fn the_fallback_model_stays_while_the_asked_one_is_refused() {
    for accounts in [1, 2] {
        let root = tempfile::tempdir().unwrap();
        seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
        if accounts == 2 {
            seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
        }
        swapdex::settings::save(
            &swapdex::paths::Paths::rooted(root.path()),
            &swapdex::settings::Settings {
                fallback_model: Some("claude-cheap".into()),
                ..Default::default()
            },
        )
        .unwrap();
        // Every reading shows room.
        let curl = fake_curl(root.path(), "UNUSED");
        let models = Arc::new(Mutex::new(Vec::new()));
        let asked = models.clone();
        let upstream = ControlledUpstream::start(move |mut request| {
            let mut body = String::new();
            request.as_reader().read_to_string(&mut body).ok();
            let refused = body.contains("claude-opus-5");
            asked.lock().unwrap().push(refused);
            let (status, own, word) = if refused {
                (429, "rejected", "rejected")
            } else {
                (200, "allowed", "allowed")
            };
            let mut answer = tiny_http::Response::from_string("{}").with_status_code(status);
            for (name, value) in [
                ("status", word),
                ("7d-status", "allowed"),
                ("7d-utilization", "0.62"),
                ("7d-reset", "4102444800"),
                ("7d_oi-status", own),
                ("7d_oi-reset", "4102444800"),
            ] {
                answer.add_header(
                    tiny_http::Header::from_bytes(
                        format!("anthropic-ratelimit-unified-{name}").as_bytes(),
                        value.as_bytes(),
                    )
                    .unwrap(),
                );
            }
            request.respond(answer).unwrap();
        });
        let (proxy, port) = start_proxy_with_env(
            root.path(),
            upstream.url(),
            &["--auto"],
            &[("SWAPDEX_CURL", curl.to_str().unwrap())],
        );
        let proxy = ReapedChild::new(proxy);
        let turn = r#"{"model":"claude-opus-5","messages":[]}"#;
        let seen: Vec<u16> = (0..6).map(|_| post_through_status(port, turn)).collect();
        let output = proxy.stop_with_stdout();
        upstream.close();
        assert_eq!(seen, [200; 6], "{accounts} account(s): {output}");
        let mut asked = vec![true; accounts];
        asked.extend([false; 6]);
        assert_eq!(
            *models.lock().unwrap(),
            asked,
            "the refused model is asked for once at each account: {output}"
        );
        assert_eq!(output.matches("asking for claude-cheap").count(), 1);
    }
}

/// `swapdex serve <name>` with a threshold set. The last reading of the account
/// is older than that, and the owner may have reset it by hand since: what it
/// says must not send the turn elsewhere.
#[test]
fn naming_an_account_outranks_an_older_reading() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", false);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", true);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let week = now + 4 * 86_400;
    let reading = |used: f64| {
        format!(
            r#"{{"seven_d": {used}, "seven_d_reset": {week}, "at": {}}}"#,
            now - 600
        )
    };
    std::fs::write(
        root.path().join(".local/share/swapdex/quota-cache.json"),
        format!(r#"{{"a": {}, "b": {}}}"#, reading(99.0), reading(20.0)),
    )
    .unwrap();
    let (upstream, turns) = upstream_refusing(Arc::default());
    // No reading can be taken: what the proxy knows is ten minutes old.
    let (proxy, port) = start_proxy(
        root.path(),
        upstream.url(),
        &["--auto", "--threshold", "0.98"],
    );
    let proxy = ReapedChild::new(proxy);
    post_through(port, "{}");
    serve_as(root.path(), "a");
    post_through(port, "{}");
    post_through(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-B", "AT-A", "AT-A"], "{output}");
}

/// Seed an account nobody has used since yesterday: its access token lapsed an
/// hour ago and its sign-in is good for weeks. Its renewals go through a fake
/// curl that runs `answer` and counts them in the returned file.
fn seed_idle_slot(
    root: &std::path::Path,
    answer: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    seed_slot(root, "cold", "cccc3333", "AT-COLD", false);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    std::fs::write(
        root.join(".local/share/swapdex/slots/cccc3333/.credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"AT-COLD","refreshToken":"RT-COLD","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
            now_ms - 3_600_000,
            now_ms + 20 * 86_400_000
        ),
    )
    .unwrap();
    let renewals = root.join("cold-renewals");
    let curl = root.join("counting-curl");
    executable(&curl, format!(
            "#!/bin/sh\ncfg=$(cat)\ncase \"$cfg\" in\n  *RT-COLD*) printf x >> '{}'; {answer} ;;\n  *) exit 7 ;;\nesac\n",
            renewals.display()
        ));
    (curl, renewals)
}

/// An access token lives eight hours, so an account left alone since yesterday
/// has a lapsed one as a matter of course, and the turn that goes to it renews
/// it. With automatic switching on it counted as spent instead: `swapdex serve`
/// said it would pay, every turn went elsewhere, and nothing else renews it.
#[test]
fn an_idle_account_that_is_named_is_renewed_and_serves() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "warm", "aaaa1111", "AT-WARM", true);
    let (curl, _) = seed_idle_slot(
        root.path(),
        r#"printf '{"access_token":"AT-COLD-2","refresh_token":"RT-COLD-2","expires_in":28800}\n200'"#,
    );
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    serve_as(root.path(), "cold");
    post_through(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-COLD-2"], "{output}");
}

/// When that renewal fails the turn goes to an account that can take it, and
/// the turns after it do not each try the renewal again.
#[test]
fn a_named_account_that_cannot_be_renewed_hands_its_turns_on() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "warm", "aaaa1111", "AT-WARM", true);
    let (curl, renewals) = seed_idle_slot(root.path(), "exit 7");
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    let tried = || std::fs::read(&renewals).unwrap_or_default().len();
    serve_as(root.path(), "cold");
    assert_eq!(post_through_status(port, "{}"), 200);
    let first = tried();
    assert!(first > 0, "the renewal was tried");
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(tried(), first, "a renewal on every turn");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-WARM"; 3], "{output}");
    assert_eq!(
        output.matches("has no usable login right now").count(),
        1,
        "held out after the first turn, not tried on each: {output}"
    );
}

/// Give the account `seed_idle_slot` seeded a login that is good for hours, as a
/// session of its own or a new sign-in would.
fn sign_idle_slot_in_again(root: &std::path::Path, token: &str) {
    std::fs::write(
        root.join(".local/share/swapdex/slots/cccc3333/.credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"{token}","refreshToken":"RT-NEW","expiresAt":9999999999999}}}}"#
        ),
    )
    .unwrap();
}

/// A renewal fails for passing reasons: a network that is not up yet when the
/// laptop wakes, a busy login server. It said nothing about the login the account
/// got next, and yet kept the account out for ten minutes, renewed or not.
#[test]
fn a_new_login_ends_the_wait_after_a_failed_renewal() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "warm", "aaaa1111", "AT-WARM", true);
    let (curl, _) = seed_idle_slot(root.path(), "exit 7");
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    serve_as(root.path(), "cold");
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-WARM"], "the renewal failed");

    sign_idle_slot_in_again(root.path(), "AT-COLD-3");
    assert_eq!(post_through_status(port, "{}"), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-COLD-3"], "{output}");
}

/// Skipping an account after a failed renewal is for turns somebody else can
/// take. With the others out it is the only way left, and it works again more
/// often than not.
#[test]
fn an_account_whose_renewal_failed_is_tried_when_nobody_else_is_left() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "warm", "aaaa1111", "AT-WARM", true);
    let up = root.path().join("the-login-server-is-up");
    let (curl, _) = seed_idle_slot(
        root.path(),
        &format!(
            r#"[ -e '{}' ] || exit 7; printf '{{"access_token":"AT-COLD-2","refresh_token":"RT-COLD-2","expires_in":28800}}\n200'"#,
            up.display()
        ),
    );
    let spent = Arc::new(Mutex::new(Vec::new()));
    let (upstream, turns) = upstream_refusing(spent.clone());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    serve_as(root.path(), "cold");
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-WARM"], "the renewal failed");

    std::fs::write(&up, b"").unwrap();
    // A failed exchange is shared for half a minute with whoever asks again.
    std::thread::sleep(std::time::Duration::from_secs(31));
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-WARM"], "somebody else can take it");
    spent.lock().unwrap().push("AT-WARM");
    let status = post_through_status(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(status, 200, "{output}");
    assert_eq!(payers(&turns), ["AT-WARM", "AT-COLD-2"], "{output}");
}

/// An account whose renewal failed was not asked, so it has not refused. With
/// nobody else left the turn fails, and the next one goes out as it was asked
/// for: "every account is refusing turns" would have the cheaper model asked for
/// from then on, on an account that serves.
#[test]
fn a_failed_renewal_is_not_a_refusal_that_calls_for_the_fallback_model() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "warm", "aaaa1111", "AT-WARM", true);
    let (curl, _) = seed_idle_slot(root.path(), "exit 7");
    std::fs::write(
        root.path().join(".local/share/swapdex/settings.json"),
        br#"{"fallback_model":"claude-cheap"}"#,
    )
    .unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let upstream = ControlledUpstream::start(move |mut request| {
        let out = request
            .headers()
            .iter()
            .any(|h| h.field.equiv("authorization") && h.value.as_str().ends_with("AT-WARM"));
        let mut body = String::new();
        request.as_reader().read_to_string(&mut body).ok();
        seen.lock()
            .unwrap()
            .push((out, body.contains("claude-cheap")));
        let mut answer = tiny_http::Response::from_string("{}");
        if out {
            answer = answer.with_status_code(429);
            for (name, value) in [("7d-status", "rejected"), ("7d-reset", "4102444800")] {
                answer.add_header(
                    tiny_http::Header::from_bytes(
                        format!("anthropic-ratelimit-unified-{name}").as_bytes(),
                        value.as_bytes(),
                    )
                    .unwrap(),
                );
            }
        }
        request.respond(answer).unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    let turn = r#"{"model":"claude-opus-5","messages":[]}"#;
    serve_as(root.path(), "cold");
    assert_ne!(post_through_status(port, turn), 200, "nobody can serve it");
    sign_idle_slot_in_again(root.path(), "AT-COLD-3");
    assert_eq!(post_through_status(port, turn), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(
        asked.lock().unwrap().last(),
        Some(&(false, false)),
        "the account with the fresh login, and the model that was asked for: {output}"
    );
}

/// A refusal moves the turns to another account, and they stay there while it can
/// go on. Next morning its access token has lapsed and the account the user chose
/// has a whole new window: 0.167.57 went back to that one. Renewing the other one
/// instead keeps the turns on an account nobody chose, for as long as it lasts,
/// while `ls` and the status line name the chosen one.
#[test]
fn turns_go_back_to_the_chosen_account_once_the_other_ones_token_has_lapsed() {
    the_other_ones_token_has_lapsed(false, "AT-A");
}

/// Going back is a choice of the proxy's own too, and `pause` rules that out.
#[test]
fn turns_do_not_go_back_to_an_account_that_is_paused() {
    the_other_ones_token_has_lapsed(true, "AT-COLD-2");
}

fn the_other_ones_token_has_lapsed(paused: bool, next: &str) {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    let (curl, _) = seed_idle_slot(
        root.path(),
        r#"printf '{"access_token":"AT-COLD-2","refresh_token":"RT-COLD-2","expires_in":28800}\n200'"#,
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Good for four more seconds: a token counts as lapsed a minute early.
    std::fs::write(
        root.path()
            .join(".local/share/swapdex/slots/cccc3333/.credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"AT-COLD","refreshToken":"RT-COLD","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
            (now + 64) * 1000,
            (now + 20 * 86_400) * 1000
        ),
    )
    .unwrap();
    let turns = Turns::default();
    let seen = turns.clone();
    let upstream = ControlledUpstream::start(move |request| {
        let token = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().trim_start_matches("Bearer "))
            .unwrap_or_default()
            .to_string();
        // The first turn finds a's window closed for another three seconds.
        let refused = seen.lock().unwrap().is_empty();
        seen.lock().unwrap().push(token);
        let (status, word) = if refused {
            (429, "rejected")
        } else {
            (200, "allowed")
        };
        let mut answer = tiny_http::Response::from_string("{}").with_status_code(status);
        for (name, value) in [
            ("status", word.to_string()),
            ("5h-status", word.to_string()),
            ("5h-reset", (now + 3).to_string()),
        ] {
            answer.add_header(
                tiny_http::Header::from_bytes(
                    format!("anthropic-ratelimit-unified-{name}").as_bytes(),
                    value.as_bytes(),
                )
                .unwrap(),
            );
        }
        request.respond(answer).unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_through_status(port, "{}"), 200);
    if paused {
        std::fs::write(
            root.path().join(".local/share/swapdex/settings.json"),
            br#"{"disabled":["a"]}"#,
        )
        .unwrap();
    }
    std::thread::sleep(std::time::Duration::from_secs(6));
    assert_eq!(post_through_status(port, "{}"), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-A", "AT-COLD", next], "{output}");
}

/// Seed accounts nobody has used since yesterday, named by one letter each, and one
/// fake login server for all of them: it writes the name of the account to the
/// returned file and answers with `answer`, a piece of shell that can use `$name`.
fn seed_idle_accounts(
    root: &std::path::Path,
    names: &[&str],
    answer: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    for (i, name) in names.iter().enumerate() {
        let id = format!("idle000{i}");
        seed_slot(root, name, &id, &format!("AT-{name}"), i == 0);
        std::fs::write(
            root.join(format!(".local/share/swapdex/slots/{id}/.credentials.json")),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"AT-{name}","refreshToken":"RT-{name}","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
                now_ms - 3_600_000,
                now_ms + 20 * 86_400_000
            ),
        )
        .unwrap();
    }
    let exchanges = root.join("exchanges");
    let curl = root.join("login-server-curl");
    executable(&curl, format!(
            "#!/bin/sh\nname=$(sed -n 's/.*RT-\\([a-z]\\).*/\\1/p' | head -1)\n[ -n \"$name\" ] || exit 7\nprintf \"$name\" >> '{}'\n{answer}\n",
            exchanges.display()
        ));
    (curl, exchanges)
}

/// A refresh token is good once, and a login server in trouble can carry out a
/// renewal and still answer with an error. Every idle account has lapsed by the
/// morning, so a turn that went from one failed renewal to the next account's put
/// every login at risk at once, for a reason that was none of the accounts' own.
#[test]
fn a_login_server_in_trouble_costs_a_turn_one_renewal() {
    let root = tempfile::tempdir().unwrap();
    let (curl, exchanges) =
        seed_idle_accounts(root.path(), &["a", "b", "c", "d"], r"printf '{}\n503'");
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    let sent = || std::fs::read(&exchanges).unwrap_or_default().len();
    assert_eq!(post_through_status(port, "{}"), 403, "nobody can serve it");
    assert_eq!(sent(), 1, "one renewal for one turn");
    assert_eq!(post_through_status(port, "{}"), 403);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(sent(), 1, "and no other account's after it: {output}");
    assert!(payers(&turns).is_empty());
}

/// The same when two accounts have failed already: a turn tries one of them.
#[test]
fn a_turn_tries_one_of_the_renewals_that_failed_before() {
    let root = tempfile::tempdir().unwrap();
    let (curl, exchanges) = seed_idle_accounts(root.path(), &["a", "b"], r"printf '{}\n503'");
    let (upstream, _) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    let sent = || std::fs::read(&exchanges).unwrap_or_default().len();
    for name in ["a", "b"] {
        serve_as(root.path(), name);
        assert_eq!(post_through_status(port, "{}"), 403);
    }
    assert_eq!(sent(), 2, "each was named once");
    // A failed exchange is shared for half a minute with whoever asks again.
    std::thread::sleep(std::time::Duration::from_secs(31));
    assert_eq!(post_through_status(port, "{}"), 403);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(sent(), 3, "{output}");
}

/// Nor is another account's renewal tried because the one that took over refuses:
/// the login server is still in trouble. The last resort is the account whose
/// token has been at risk already.
#[test]
fn a_refusal_meanwhile_puts_no_other_login_at_risk() {
    let root = tempfile::tempdir().unwrap();
    let (curl, exchanges) = seed_idle_accounts(root.path(), &["a", "b", "c"], r"printf '{}\n503'");
    seed_slot(root.path(), "fine", "ffff0000", "AT-FINE", false);
    let spent = Arc::new(Mutex::new(Vec::new()));
    let (upstream, turns) = upstream_refusing(spent.clone());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_through_status(port, "{}"), 200);
    spent.lock().unwrap().push("AT-FINE");
    let status = post_through_status(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_ne!(status, 200, "{output}");
    assert_eq!(payers(&turns), ["AT-FINE"; 2], "{output}");
    assert_eq!(
        std::fs::read(&exchanges).unwrap_or_default().len(),
        1,
        "{output}"
    );
}

/// Nor do the turns go back to the chosen account while its login would have to be
/// renewed for that and the login server is still in trouble.
#[test]
fn turns_do_not_go_back_to_be_renewed_by_a_server_in_trouble() {
    let root = tempfile::tempdir().unwrap();
    let (curl, exchanges) = seed_idle_accounts(root.path(), &["a", "b"], r"printf '{}\n503'");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Both good for four more seconds: a token counts as lapsed a minute early.
    for (id, name) in [("idle0000", "a"), ("idle0001", "b")] {
        std::fs::write(
            root.path()
                .join(format!(".local/share/swapdex/slots/{id}/.credentials.json")),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"AT-{name}","refreshToken":"RT-{name}","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
                (now + 64) * 1000,
                (now + 20 * 86_400) * 1000
            ),
        )
        .unwrap();
    }
    // a's window is closed for another nine seconds.
    let upstream = ControlledUpstream::start(move |request| {
        let of_a = request
            .headers()
            .iter()
            .any(|h| h.field.equiv("authorization") && h.value.as_str().ends_with("AT-a"));
        let (status, word) = if of_a {
            (429, "rejected")
        } else {
            (200, "allowed")
        };
        let mut answer = tiny_http::Response::from_string("{}").with_status_code(status);
        for (name, value) in [
            ("5h-status", word.to_string()),
            ("5h-reset", (now + 9).to_string()),
        ] {
            answer.add_header(
                tiny_http::Header::from_bytes(
                    format!("anthropic-ratelimit-unified-{name}").as_bytes(),
                    value.as_bytes(),
                )
                .unwrap(),
            );
        }
        request.respond(answer).unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    let sent = || std::fs::read(&exchanges).unwrap_or_default().len();
    let at = |secs: u64| {
        let due = std::time::UNIX_EPOCH + std::time::Duration::from_secs(now + secs);
        if let Ok(left) = due.duration_since(std::time::SystemTime::now()) {
            std::thread::sleep(left);
        }
    };
    assert_eq!(post_through_status(port, "{}"), 200, "b takes over");
    at(6);
    assert_eq!(post_through_status(port, "{}"), 403, "b cannot be renewed");
    assert_eq!(sent(), 1);
    at(11);
    assert_eq!(post_through_status(port, "{}"), 403);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(sent(), 1, "a's login was put at risk too: {output}");
}

/// A login server that hangs holds a renewal for a quarter of a minute. The turn
/// that finds the login lapsed waits for it once; after that it is tried on the
/// side, and the turns go to the account that can take them.
#[test]
fn no_turn_waits_for_a_renewal_that_failed_before() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "warm", "aaaa1111", "AT-WARM", true);
    let go = root.path().join("the-login-server-answers");
    let gave_up = root.path().join("the-renewal-ran-out-of-time");
    let (curl, renewals) = seed_idle_slot(
        root.path(),
        &format!(
            r#"[ "$(wc -c < '{}')" -gt 1 ] || exit 7; n=0; while [ ! -e '{}' ]; do n=$((n+1)); [ $n -lt 400 ] || {{ : > '{}'; exit 7; }}; sleep 0.05; done; printf '{{"access_token":"AT-COLD-2","refresh_token":"RT-COLD-2","expires_in":28800}}\n200'"#,
            root.path().join("cold-renewals").display(),
            go.display(),
            gave_up.display()
        ),
    );
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_RENEWAL_PAUSE_MS", "1"),
        ],
    );
    let proxy = ReapedChild::new(proxy);
    serve_as(root.path(), "cold");
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-WARM"], "the renewal failed");
    // A failed exchange is shared for half a minute with whoever asks again.
    std::thread::sleep(std::time::Duration::from_secs(31));
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-WARM"]);
    assert!(!gave_up.exists(), "the turn waited for the renewal");
    wait_until("it is tried again on the side", || {
        std::fs::read(&renewals).is_ok_and(|tries| tries.len() == 2)
    });
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-WARM"], "nor does the next one wait");
    assert!(!gave_up.exists());
    std::fs::write(&go, b"").unwrap();
    wait_until("the turns go to the account that was chosen", || {
        assert_eq!(post_through_status(port, "{}"), 200);
        payers(&turns) == ["AT-COLD-2"]
    });
    let output = proxy.stop_with_stdout();
    upstream.close();
    let tries = std::fs::read(&renewals).unwrap().len();
    assert_eq!(tries, 2, "one attempt at a time: {output}");
}

/// A stop waits for that attempt as it does for a turn. A refresh token is good
/// once: cut between spending it and saving its successor, the account would be
/// signed out by a restart.
#[test]
fn a_stop_waits_for_a_renewal_on_the_side() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "warm", "aaaa1111", "AT-WARM", true);
    let go = root.path().join("the-login-server-answers");
    let curl_pid = root.path().join("curl-pid");
    let (curl, renewals) = seed_idle_slot(
        root.path(),
        &format!(
            r#"[ "$(wc -c < '{}')" -gt 1 ] || exit 7; echo $$ > '{}'; n=0; while [ ! -e '{}' ] && [ $n -lt 600 ]; do n=$((n+1)); sleep 0.05; done; printf '{{"access_token":"AT-COLD-2","refresh_token":"RT-COLD-2","expires_in":28800}}\n200'"#,
            root.path().join("cold-renewals").display(),
            curl_pid.display(),
            go.display()
        ),
    );
    let (upstream, _) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_RENEWAL_PAUSE_MS", "1"),
        ],
    );
    let mut proxy = ReapedChild::new(proxy);
    serve_as(root.path(), "cold");
    assert_eq!(post_through_status(port, "{}"), 200);
    // A failed exchange is shared for half a minute with whoever asks again.
    std::thread::sleep(std::time::Duration::from_secs(31));
    assert_eq!(post_through_status(port, "{}"), 200);
    wait_until("the renewal is tried again on the side", || {
        std::fs::read(&renewals).is_ok_and(|tries| tries.len() == 2)
    });

    let child = proxy.0.as_mut().unwrap();
    let marker = root.path().join(".local/share/swapdex/proxy");
    // systemd stops a service by signalling every process in it, curl included.
    let mut curl = 0;
    wait_until("curl runs", || {
        curl = std::fs::read_to_string(&curl_pid)
            .ok()
            .and_then(|pid| pid.trim().parse().ok())
            .unwrap_or(0);
        curl > 0
    });
    for pid in [child.id() as i32, curl] {
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    wait_until("the stop began", || is_stopping(&marker));
    // Time in which a proxy that sees nothing in flight would be gone.
    std::thread::sleep(std::time::Duration::from_millis(500));
    std::fs::write(&go, b"").unwrap();
    child.wait().unwrap();
    upstream.close();
    let saved = std::fs::read_to_string(
        root.path()
            .join(".local/share/swapdex/slots/cccc3333/.credentials.json"),
    )
    .unwrap();
    assert!(
        saved.contains("RT-COLD-2"),
        "the new login was lost: {saved}"
    );
}

/// The trouble can also be one account's: part of the login servers is down, or
/// its slot cannot be written. The other accounts do not wait for it forever.
#[test]
fn one_account_that_cannot_be_renewed_does_not_stop_the_others() {
    let root = tempfile::tempdir().unwrap();
    let (curl, exchanges) = seed_idle_accounts(
        root.path(),
        &["a", "b"],
        r#"if [ $name = a ]; then printf '{}\n503'; else printf '{"access_token":"AT-b-2","refresh_token":"RT-b-2","expires_in":28800}\n200'; fi"#,
    );
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_RENEWAL_PAUSE_MS", "2000"),
        ],
    );
    let proxy = ReapedChild::new(proxy);
    // One turn only: how far apart two failures are is up to the machine.
    assert_eq!(post_through_status(port, "{}"), 403);
    let sent = std::fs::read_to_string(&exchanges).unwrap();
    assert_eq!(sent, "a", "b is left alone at first");
    std::thread::sleep(std::time::Duration::from_millis(2100));
    // The first turn after that finds a still failing, the next one asks b.
    let after = [(); 3].map(|()| post_through_status(port, "{}"));
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(after, [403, 200, 200], "{output}");
    assert_eq!(payers(&turns), ["AT-b-2", "AT-b-2"], "{output}");
}

/// Nothing was sent, or the server answered about this login: no reason to be
/// careful with the next one, and the same turn has it renewed.
#[test]
fn a_fault_of_one_account_does_not_cost_the_turn() {
    for (case, answer_for_a) in [
        ("a slot that cannot be written", "exit 9"),
        ("a refusal that is not on the list", r"printf '{}\n403'"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let (curl, exchanges) = seed_idle_accounts(
            root.path(),
            &["a", "b"],
            &format!(
                r#"if [ $name = a ]; then {answer_for_a}; else printf '{{"access_token":"AT-b-2","refresh_token":"RT-b-2","expires_in":28800}}\n200'; fi"#
            ),
        );
        let slot = root.path().join(".local/share/swapdex/slots/idle0000");
        let locked = answer_for_a == "exit 9";
        if locked {
            std::fs::set_permissions(&slot, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        let (upstream, turns) = upstream_refusing(Arc::default());
        let (proxy, port) = start_proxy_with_env(
            root.path(),
            upstream.url(),
            &["--auto"],
            &[("SWAPDEX_CURL", curl.to_str().unwrap())],
        );
        let proxy = ReapedChild::new(proxy);
        let status = post_through_status(port, "{}");
        let output = proxy.stop_with_stdout();
        upstream.close();
        std::fs::set_permissions(&slot, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sent = std::fs::read_to_string(&exchanges).unwrap_or_default();
        assert_eq!(status, 200, "{case}: {output}");
        assert_eq!(sent, if locked { "b" } else { "ab" }, "{case}: {output}");
        assert_eq!(payers(&turns), ["AT-b-2"], "{case}: {output}");
        assert!(!output.contains("could not reach"), "{case}: {output}");
    }
}

/// On some days the provider refuses every login and cannot renew one either. A
/// message goes through all accounts then, and must not take their logins along.
#[test]
fn an_outage_that_refuses_every_login_costs_a_message_one_renewal() {
    for lapsed in ["", "a", "bcd"] {
        let root = tempfile::tempdir().unwrap();
        let (curl, exchanges) =
            seed_idle_accounts(root.path(), &["a", "b", "c", "d"], r"printf '{}\n503'");
        for (i, name) in ["a", "b", "c", "d"].iter().enumerate() {
            if lapsed.contains(name) {
                continue;
            }
            std::fs::write(
                root.path().join(format!(
                    ".local/share/swapdex/slots/idle000{i}/.credentials.json"
                )),
                format!(
                    r#"{{"claudeAiOauth":{{"accessToken":"AT-{name}","refreshToken":"RT-{name}","expiresAt":9999999999999}}}}"#
                ),
            )
            .unwrap();
        }
        let asked = Arc::new(Mutex::new(0));
        let count = asked.clone();
        let upstream = ControlledUpstream::start(move |request| {
            *count.lock().unwrap() += 1;
            let answer = tiny_http::Response::from_string("{}").with_status_code(401);
            request.respond(answer).unwrap();
        });
        let (proxy, port) = start_proxy_with_env(
            root.path(),
            upstream.url(),
            &["--auto"],
            &[("SWAPDEX_CURL", curl.to_str().unwrap())],
        );
        let proxy = ReapedChild::new(proxy);
        for _ in 0..3 {
            assert_ne!(post_through_status(port, "{}"), 200);
        }
        let output = proxy.stop_with_stdout();
        upstream.close();
        assert!(*asked.lock().unwrap() >= 3, "{output}");
        let sent = std::fs::read_to_string(&exchanges).unwrap();
        assert_eq!(sent, "a", "had lapsed before: {lapsed:?}: {output}");
    }
}

/// The stand-in is signed out and nobody else is left. The account the user chose
/// may have been signed in again since it was refused, so it is asked; the other
/// one cannot serve for certain.
#[test]
fn with_the_stand_in_gone_the_chosen_account_is_asked_again() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    let turns = Turns::default();
    let seen = turns.clone();
    let upstream = ControlledUpstream::start(move |request| {
        let token = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("authorization"))
            .map(|header| header.value.as_str().trim_start_matches("Bearer "))
            .unwrap_or_default()
            .to_string();
        let status = if token == "AT-A" { 401 } else { 200 };
        seen.lock().unwrap().push(token);
        let answer = tiny_http::Response::from_string("{}").with_status_code(status);
        request.respond(answer).unwrap();
    });
    let (proxy, port) = start_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-A", "AT-B"]);

    let slots = root.path().join(".local/share/swapdex/slots");
    std::fs::write(
        slots.join("aaaa1111/.credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"AT-A-NEW","refreshToken":"RT-A-NEW","expiresAt":9999999999999}}"#,
    )
    .unwrap();
    std::fs::remove_file(slots.join("bbbb2222/.credentials.json")).unwrap();
    let status = post_through_status(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(status, 200, "{output}");
    assert_eq!(payers(&turns), ["AT-A-NEW"], "{output}");
}

/// Choosing an account is a reason to try it, whatever happened to another one a
/// moment ago.
#[test]
fn a_named_account_is_renewed_although_another_one_could_not_be() {
    let root = tempfile::tempdir().unwrap();
    let (curl, exchanges) = seed_idle_accounts(
        root.path(),
        &["a", "b"],
        r#"if [ $name = a ]; then printf '{}\n503'; else printf '{"access_token":"AT-b-2","refresh_token":"RT-b-2","expires_in":28800}\n200'; fi"#,
    );
    for (i, name) in ["a", "b"].iter().enumerate() {
        std::fs::write(
            root.path().join(format!(
                ".local/share/swapdex/slots/idle000{i}/.credentials.json"
            )),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"AT-{name}","refreshToken":"RT-{name}","expiresAt":9999999999999}}}}"#
            ),
        )
        .unwrap();
    }
    // Both access tokens are rejected, though they look good for hours.
    let upstream = ControlledUpstream::start(move |request| {
        let renewed = request
            .headers()
            .iter()
            .any(|h| h.field.equiv("authorization") && h.value.as_str().ends_with("AT-b-2"));
        let answer = tiny_http::Response::from_string("{}").with_status_code(if renewed {
            200
        } else {
            401
        });
        request.respond(answer).unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &[],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    assert_ne!(post_through_status(port, "{}"), 200);
    serve_as(root.path(), "b");
    let status = post_through_status(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(status, 200, "{output}");
    assert_eq!(std::fs::read_to_string(&exchanges).unwrap(), "ab");
}

/// `pause` keeps an account out of the automatic choice. One that has the turns goes on
/// while nobody else can take them, but renewing it for them would be a choice.
#[test]
fn turns_leave_a_paused_account_when_its_token_has_lapsed() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "c", "bbbb2222", "AT-C", false);
    let (curl, _) = seed_idle_slot(
        root.path(),
        r#"printf '{"access_token":"AT-COLD-2","refresh_token":"RT-COLD-2","expires_in":28800}\n200'"#,
    );
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let cold_lapses_in = |ms: i64| {
        std::fs::write(
            root.path()
                .join(".local/share/swapdex/slots/cccc3333/.credentials.json"),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"AT-COLD","refreshToken":"RT-COLD","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
                now_ms + ms,
                now_ms + 20 * 86_400_000
            ),
        )
        .unwrap();
    };
    cold_lapses_in(8 * 3_600_000);
    let settings = |json: &str| {
        std::fs::write(
            root.path().join(".local/share/swapdex/settings.json"),
            json.as_bytes(),
        )
        .unwrap();
    };
    settings(r#"{"priority":["cold","c"]}"#);
    let (upstream, turns) = upstream_refusing(Arc::new(Mutex::new(vec!["AT-A"])));
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_through_status(port, "{}"), 200);
    settings(r#"{"disabled":["cold","c"]}"#);
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-A", "AT-COLD", "AT-COLD"]);
    cold_lapses_in(-1);
    settings(r#"{"disabled":["cold"]}"#);
    assert_eq!(post_through_status(port, "{}"), 200);
    // Better a paused account than none.
    settings(r#"{"disabled":["cold","c"]}"#);
    assert_eq!(post_through_status(port, "{}"), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-C", "AT-COLD-2"], "{output}");
}

/// One page of HTML instead of an answer, or a sign-in that was over and has been
/// made good: with the failure held against it for good, the chosen account never
/// got its turns back.
#[test]
fn a_failure_of_its_own_does_not_keep_an_account_from_its_turns() {
    let root = tempfile::tempdir().unwrap();
    let (curl, _) = seed_idle_accounts(
        root.path(),
        &["a"],
        r#"if [ $name = a ] && [ ! -e "$0.a" ]; then : > "$0.a"; printf '{}\n403'; else printf '{"access_token":"AT-%s-2","refresh_token":"RT-%s-2","expires_in":28800}\n200' $name $name; fi"#,
    );
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    seed_slot(root.path(), "c", "cccc3333", "AT-C", false);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let c_lapses_in = |ms: i64| {
        std::fs::write(
            root.path()
                .join(".local/share/swapdex/slots/cccc3333/.credentials.json"),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"AT-C","refreshToken":"RT-c","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
                now_ms + ms,
                now_ms + 20 * 86_400_000
            ),
        )
        .unwrap();
    };
    c_lapses_in(8 * 3_600_000);
    std::fs::write(
        root.path().join(".local/share/swapdex/settings.json"),
        br#"{"priority":["b","c"]}"#,
    )
    .unwrap();
    let spent = Arc::new(Mutex::new(Vec::new()));
    let (upstream, turns) = upstream_refusing(spent.clone());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_RENEWAL_PAUSE_MS", "4000"),
        ],
    );
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_through_status(port, "{}"), 200);
    spent.lock().unwrap().push("AT-B");
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-B", "AT-B", "AT-C"]);
    // A failed exchange is shared for half a minute with whoever asks again.
    std::thread::sleep(std::time::Duration::from_secs(31));
    c_lapses_in(-1);
    assert_eq!(post_through_status(port, "{}"), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-a-2"], "{output}");
}

/// A refusal keeps an account out until it is signed in again. A login server that
/// refuses everybody for a moment would take them all out with one message.
#[test]
fn a_turn_has_two_renewals_refused_at_most() {
    let root = tempfile::tempdir().unwrap();
    let (curl, exchanges) = seed_idle_accounts(
        root.path(),
        &["a", "b", "c", "d"],
        r#"printf '{"error":"invalid_grant"}\n400'"#,
    );
    let (upstream, _) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    // It names b, and a has been tried as well.
    let said = post_through(port, "{}");
    assert!(said.contains("'b' could not be renewed"), "{said}");
    assert!(said.contains(LEFT_ALONE), "{said}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    let sent = std::fs::read_to_string(&exchanges).unwrap();
    assert_eq!(sent.len(), 2, "{sent}: {output}");
}

/// What a failed message says of the accounts that were left alone on purpose.
const LEFT_ALONE: &str = "Accounts not tried this time were left alone on purpose; a later \
                          message may try one, and `swapdex serve <name>` tries one at once";

/// The message that fails says that nobody else was tried and what gets around that.
/// A user with one account is not told about others, nor is one who does not switch.
#[test]
fn a_failed_turn_says_that_the_others_were_left_alone() {
    let both = &["a", "b"][..];
    for (names, how, others) in [
        (both, &["--auto"][..], true),
        (&both[..1], &["--auto"], false),
        (both, &["--no-auto"], false),
        (both, &["--auto", "--account", "a"], false),
    ] {
        let root = tempfile::tempdir().unwrap();
        let (curl, _) = seed_idle_accounts(root.path(), names, r"printf '{}\n503'");
        let (upstream, _) = upstream_refusing(Arc::default());
        let (proxy, port) = start_proxy_with_env(
            root.path(),
            upstream.url(),
            how,
            &[("SWAPDEX_CURL", curl.to_str().unwrap())],
        );
        let proxy = ReapedChild::new(proxy);
        let said = post_through(port, "{}");
        let output = proxy.stop_with_stdout();
        upstream.close();
        assert!(
            said.contains("'a' could not be renewed: HTTP 503"),
            "{how:?}: {said}"
        );
        assert_eq!(
            said.contains(LEFT_ALONE),
            others,
            "{how:?}: {said}: {output}"
        );
    }
}

/// The same for Codex, whose accounts are named with `--tool codex`.
#[test]
fn a_failed_codex_turn_names_the_command_for_codex() {
    let root = tempfile::tempdir().unwrap();
    for (id, name) in [("idle0000", "a"), ("idle0001", "b")] {
        let account = format!("acct-{name}");
        let default = name == "a";
        seed_codex_slot(root.path(), name, id, CODEX_JWT_LAPSED, &account, default);
        let auth = root
            .path()
            .join(format!(".local/share/swapdex/slots/{id}/auth.json"));
        let login = std::fs::read_to_string(&auth).unwrap();
        let own = login.replace("\"RT\"", &format!("\"RT-{name}\""));
        std::fs::write(&auth, own).unwrap();
    }
    let (upstream, _) = upstream_refusing(Arc::default());
    let (proxy, port) = start_codex_proxy_with(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", "/bin/false")],
    );
    let proxy = ReapedChild::new(proxy);
    let (status, said) = post_codex_turn(port);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(status, 403, "{said}: {output}");
    assert!(
        said.contains("`swapdex serve <name> --tool codex` tries one at once"),
        "{said}: {output}"
    );
}

/// Codex: `a` is out of its limit, and `b` has no login that works. The client gets the
/// refusal, which it can wait for, and not the 403 about `b`.
#[test]
fn a_codex_refusal_is_worth_more_than_a_login_that_fails() {
    for (login, what) in [
        (CODEX_JWT_LAPSED, "cannot be renewed"),
        (CODEX_JWT_LIVE_B, "is not accepted"),
    ] {
        let root = tempfile::tempdir().unwrap();
        seed_codex_slot(root.path(), "a", "codex-a", CODEX_JWT_LIVE, "acct-a", true);
        seed_codex_slot(root.path(), "b", "codex-b", login, "acct-b", false);
        let upstream = ControlledUpstream::start(|request| {
            let of_a = request.headers().iter().any(|h| {
                h.field.equiv("authorization") && h.value.as_str().ends_with(CODEX_JWT_LIVE)
            });
            let status = if of_a { 429 } else { 401 };
            let answer = tiny_http::Response::from_string("{}").with_status_code(status);
            request.respond(answer).unwrap();
        });
        let (proxy, port) = start_codex_proxy_with(
            root.path(),
            upstream.url(),
            &["--auto"],
            &[("SWAPDEX_CURL", "/bin/false")],
        );
        let proxy = ReapedChild::new(proxy);
        let (status, said) = post_codex_turn(port);
        let output = proxy.stop_with_stdout();
        upstream.close();
        assert_eq!(status, 429, "b's login {what}: {said}: {output}");
        assert!(output.contains("continuing on b"), "{output}");
    }
}

/// However long the outage and however many messages, two accounts are asked: the
/// second one to find out whose trouble it is.
#[test]
fn a_long_outage_puts_two_logins_at_risk_at_most() {
    let root = tempfile::tempdir().unwrap();
    let names = ["a", "b", "c", "d", "e"];
    let (curl, exchanges) = seed_idle_accounts(root.path(), &names, r"printf '{}\n503'");
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[
            ("SWAPDEX_CURL", curl.to_str().unwrap()),
            ("SWAPDEX_RENEWAL_PAUSE_MS", "1500"),
        ],
    );
    let proxy = ReapedChild::new(proxy);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(12);
    while std::time::Instant::now() < end {
        assert_eq!(post_through_status(port, "{}"), 403);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let output = proxy.stop_with_stdout();
    upstream.close();
    let mut asked: Vec<char> = std::fs::read_to_string(&exchanges)
        .unwrap()
        .chars()
        .collect();
    asked.sort();
    asked.dedup();
    assert_eq!(asked.len(), 2, "{asked:?}: {output}");
    assert!(payers(&turns).is_empty());
}

/// `swapdex refresh` and the sweeps went on to the next account after each error, and put
/// every login at risk in one go. Two failures in a row are the server's.
#[test]
fn a_sweep_stops_when_the_login_server_is_in_trouble() {
    let names = ["a", "b", "c", "d", "e"];
    let fails = r"printf '{}\n503'";
    let renews = r#"printf '{"access_token":"AT-%s-2","refresh_token":"RT-%s-2","expires_in":28800}\n200' $name $name"#;
    let one_fails = format!("case $name in a|c) {fails} ;; *) {renews} ;; esac");
    let refused = r#"printf '{"error":"invalid_grant"}\n400'"#;
    for (answer, asked, left) in [
        (fails, "ab", "c, d, e"),
        // Accounts that keep failing do not starve the others.
        (&one_fails, "abcde", ""),
        (refused, "abcde", ""),
    ] {
        for codex in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let (curl, exchanges) = seed_idle_accounts(root.path(), &names, answer);
            if codex {
                std::fs::remove_file(root.path().join(".local/share/swapdex/slots.json")).unwrap();
                for (i, name) in names.iter().enumerate() {
                    let (id, account) = (format!("cx{i}"), format!("acct-{name}"));
                    seed_codex_slot(root.path(), name, &id, CODEX_JWT_LAPSED, &account, i == 0);
                    let auth = root
                        .path()
                        .join(format!(".local/share/swapdex/slots/{id}/auth.json"));
                    let login = std::fs::read_to_string(&auth).unwrap();
                    let own = login.replace("\"RT\"", &format!("\"RT-{name}\""));
                    std::fs::write(&auth, own).unwrap();
                }
            }
            for sweep in [&["refresh"][..], &["refresh", "--keep-alive"]] {
                if sweep.len() == 2 && !codex {
                    // Not due for weeks.
                    continue;
                }
                std::fs::remove_file(&exchanges).ok();
                std::fs::remove_dir_all(root.path().join(".local/share/swapdex/.refresh-locks"))
                    .ok();
                let out = Command::new(bin())
                    .args(sweep)
                    .env("SWAPDEX_ROOT", root.path())
                    .env("HOME", root.path())
                    .env("SWAPDEX_CURL", &curl)
                    .output()
                    .unwrap();
                let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
                let sent = std::fs::read_to_string(&exchanges).unwrap_or_default();
                let what = format!("{sweep:?}, codex {codex}: {said}");
                if answer == refused && sweep.len() == 2 {
                    // Refused before, which stands for a day.
                    assert_eq!(sent, "", "{what}");
                    continue;
                }
                if codex && answer != fails && sweep.len() == 2 {
                    // The first sweep has renewed them.
                    continue;
                }
                assert_eq!(sent, asked, "{what}");
                assert_eq!(said.contains("left alone"), !left.is_empty(), "{what}");
                assert!(said.contains(left), "{what}");
                assert_eq!(out.status.code(), Some(4), "{what}");
            }
        }
    }
}

/// `swapdex refresh` over lapsed accounts, of which the login server always fails for some.
/// Returns whose tokens were sent, and what it said.
struct Refreshes {
    root: tempfile::TempDir,
    curl: std::path::PathBuf,
    exchanges: std::path::PathBuf,
}

impl Refreshes {
    fn new(names: &[&str], fail: &str) -> Self {
        let answer = format!(
            r#"case $name in {fail}) printf '{{}}\n503' ;; *) printf '{{"access_token":"AT-%s-2","refresh_token":"RT-%s-2","expires_in":28800}}\n200' $name $name ;; esac"#
        );
        Self::answering(names, &answer)
    }

    fn answering(names: &[&str], answer: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let (curl, exchanges) = seed_idle_accounts(root.path(), names, answer);
        Refreshes {
            root,
            curl,
            exchanges,
        }
    }

    /// One that leaves something undone.
    fn run(&self, names: &[&str]) -> (String, String) {
        let (sent, said) = self.run_any(names);
        assert!(said.contains("exit 4"), "{said}");
        (sent, said)
    }

    fn run_any(&self, names: &[&str]) -> (String, String) {
        std::fs::remove_file(&self.exchanges).ok();
        let out = Command::new(bin())
            .arg("refresh")
            .args(names)
            .env("SWAPDEX_ROOT", self.root.path())
            .env("HOME", self.root.path())
            .env("SWAPDEX_CURL", &self.curl)
            .output()
            .unwrap();
        let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        let said = format!("{said}exit {}", out.status.code().unwrap());
        let sent = std::fs::read_to_string(&self.exchanges).unwrap_or_default();
        (sent, said)
    }
}

/// Without a network no token leaves the machine, and nobody is at risk. The accounts were
/// left alone for the next hour all the same.
#[test]
fn a_moment_without_a_network_is_no_outage() {
    // No such host, and no answer within the time limit: that one may have been sent.
    for (exit, first, second) in [(6, "abc", "abc"), (28, "ab", "")] {
        let answer = format!(
            r#"[ ! -e "$0.down" ] || exit {exit}; printf '{{"access_token":"AT-%s-2","refresh_token":"RT-%s-2","expires_in":28800}}\n200' $name $name"#
        );
        let all = Refreshes::answering(&["a", "b", "c"], &answer);
        let down = format!("{}.down", all.curl.display());
        std::fs::write(&down, "").unwrap();
        let (sent, said) = all.run(&[]);
        assert_eq!(sent, first, "{exit}: {said}");
        std::fs::remove_file(&down).unwrap();
        let (sent, said) = all.run_any(&[]);
        assert_eq!(sent, second, "{exit}: {said}");
        assert_eq!(said.contains("left alone"), second.is_empty(), "{said}");
    }
}

/// A renewal that works says that the server does. The failures before it were taken for
/// an outage in the next pass all the same, and every account was left alone.
#[test]
fn failures_before_a_renewal_that_works_are_no_outage() {
    let all = Refreshes::new(&["a", "b", "c", "d"], "a|c");
    assert_eq!(all.run(&[]).0, "abcd");
    let (sent, said) = all.run(&[]);
    assert_eq!(sent, "ac", "{said}");
}

/// Two accounts for which the login server always fails, first in the list. Stopping at
/// two in every pass, the ones after them were never renewed again. For an idle Codex
/// account the sweep is the only thing that does that.
#[test]
fn accounts_that_keep_failing_do_not_starve_the_ones_after_them() {
    let all = Refreshes::new(&["a", "b", "c", "d"], "a|b");
    assert_eq!(all.run(&[]).0, "ab");
    // The next pass is within the outage, for all that is known.
    let (sent, said) = all.run(&[]);
    assert_eq!(sent, "", "{said}");
    assert!(
        said.contains("a, b, c, d") || said.contains("c, d, a, b"),
        "{said}"
    );
    assert!(said.contains("`swapdex refresh <name>`"), "{said}");
    // An hour later it starts with those that have not failed.
    let locks = all.root.path().join(".local/share/swapdex/.refresh-locks");
    for lock in std::fs::read_dir(&locks).unwrap().flatten() {
        let text = std::fs::read_to_string(lock.path()).unwrap();
        let Ok(mut last) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let at = last["completed_at_ms"].as_i64().unwrap();
        last["completed_at_ms"] = (at - 3_600_000).into();
        std::fs::write(lock.path(), last.to_string()).unwrap();
    }
    assert_eq!(all.run(&[]).0, "cdab");
    // Named, one is tried whatever is on record.
    assert_eq!(all.run(&["a"]).0, "a");
}

/// `serve` while the proxy is off or has just started is a choice like any other: what is
/// on record from before does not keep the account out.
#[test]
fn a_choice_after_a_pause_in_serving_puts_the_account_back() {
    for how in ["off", "restart", "restored"] {
        let root = tempfile::tempdir().unwrap();
        let works = r#"printf '{"access_token":"AT-%s-2","refresh_token":"RT-%s-2","expires_in":28800}\n200' $name $name"#;
        let answer = format!("if [ -e \"$0.down\" ]; then exit 7; else {works}; fi");
        let (curl, _) = seed_idle_accounts(root.path(), &["a"], &answer);
        seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
        let down = std::path::PathBuf::from(format!("{}.down", curl.display()));
        let (upstream, turns) = upstream_refusing(Arc::default());
        let start = || {
            let env = [("SWAPDEX_CURL", curl.to_str().unwrap())];
            let how = ["--auto"];
            let (proxy, port) = start_proxy_with_env(root.path(), upstream.url(), &how, &env);
            (ReapedChild::new(proxy), port)
        };
        let serve = |how: &str| {
            let done = Command::new(bin())
                .args(["serve", how])
                .env("SWAPDEX_ROOT", root.path())
                .env("HOME", root.path())
                .status();
            assert!(done.unwrap().success());
        };
        std::fs::write(&down, "").unwrap();
        let (mut proxy, mut port) = start();
        post_through_status(port, "{}");
        assert_eq!(post_through_status(port, "{}"), 200);
        assert!(payers(&turns).iter().all(|payer| payer == "AT-B"));
        std::fs::remove_file(&down).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        if how == "restart" {
            drop(proxy);
            (proxy, port) = start();
        } else if how == "off" {
            serve("--off");
            post_through_status(port, "{}");
            payers(&turns);
        }
        serve("a");
        if how == "restored" {
            // As a backup puts it back, with the time it had.
            let file = root.path().join(".local/share/swapdex/serving-claude");
            let file = std::fs::File::options().append(true).open(file).unwrap();
            let days = std::time::Duration::from_secs(3 * 86_400);
            file.set_modified(std::time::SystemTime::now() - days)
                .unwrap();
        }
        assert_eq!(post_through_status(port, "{}"), 200);
        let output = proxy.stop_with_stdout();
        assert_eq!(payers(&turns), ["AT-a-2"], "{how}: {output}");
        upstream.close();
    }
}

/// A proxy that is started again in the middle of an outage took the refusal of the token
/// that had been spent for the account's own, and put the next one at risk in the same
/// turn.
#[test]
fn an_outage_is_not_forgotten_when_the_proxy_starts_again() {
    for since in ["", "nobody chosen", "signed in again", "chosen again"] {
        let root = tempfile::tempdir().unwrap();
        let (curl, exchanges) = seed_idle_accounts(
            root.path(),
            &["a", "b", "c"],
            r#"if [ -e "$0.$name" ]; then printf '{"error":"invalid_grant"}\n400'; else : > "$0.$name"; printf '{}\n503'; fi"#,
        );
        let (upstream, _) = upstream_refusing(Arc::default());
        let message = || {
            let env = [("SWAPDEX_CURL", curl.to_str().unwrap())];
            let (proxy, port) =
                start_proxy_with_env(root.path(), upstream.url(), &["--auto"], &env);
            let proxy = ReapedChild::new(proxy);
            assert_eq!(post_through_status(port, "{}"), 403);
            let output = proxy.stop_with_stdout();
            (std::fs::read_to_string(&exchanges).unwrap(), output)
        };
        if since == "nobody chosen" {
            // The first one in the list takes the turns.
            let store = root.path().join(".local/share/swapdex");
            std::fs::remove_file(store.join("active-claude")).unwrap();
        }
        assert_eq!(message().0, "a");
        std::thread::sleep(std::time::Duration::from_millis(20));
        match since {
            "signed in again" => {
                let file = root
                    .path()
                    .join(".local/share/swapdex/slots/idle0000/.credentials.json");
                let login = std::fs::read_to_string(&file).unwrap();
                std::fs::write(&file, login.replace("RT-a", "RT-a-new")).unwrap();
            }
            "chosen again" => {
                let served = Command::new(bin())
                    .args(["serve", "a"])
                    .env("SWAPDEX_ROOT", root.path())
                    .env("HOME", root.path())
                    .status();
                assert!(served.unwrap().success());
            }
            _ => {}
        }
        let (sent, output) = message();
        if ["", "nobody chosen"].contains(&since) {
            // It has been at risk, and is asked again first. The server refuses it.
            assert_eq!(sent, "aa", "{output}");
            // That is a verdict: the next one is asked, and one only.
            let (sent, output) = message();
            assert!(sent == "aab" || sent == "aaab", "{sent}: {output}");
        } else {
            // What is on record is older than that. A refusal is the account's own.
            assert_eq!(sent, "aab", "{since}: {output}");
        }
        upstream.close();
    }
}

/// The server refuses a token it had spent while it answered with errors. That is
/// not the end of the outage yet, so this turn does not put the next one at risk;
/// the one after it does, as somebody has to be asked. The same whether a's access
/// token had lapsed or is rejected, and for a message that is several requests at
/// once, as one of Claude Code's is while it has no title yet.
#[test]
fn a_token_spent_in_an_outage_ends_the_turn_that_finds_out() {
    let case = |rejected: bool, at_once: usize| {
        let root = tempfile::tempdir().unwrap();
        let (curl, exchanges) = seed_idle_accounts(
            root.path(),
            &["a", "b"],
            r#"sleep 2; if [ -e "$0.$name" ]; then printf '{"error":"invalid_grant"}\n400'; else : > "$0.$name"; printf '{}\n503'; fi"#,
        );
        if rejected {
            std::fs::write(
                root.path()
                    .join(".local/share/swapdex/slots/idle0000/.credentials.json"),
                r#"{"claudeAiOauth":{"accessToken":"AT-a","refreshToken":"RT-a","expiresAt":9999999999999}}"#,
            )
            .unwrap();
        }
        let upstream = ControlledUpstream::start(move |request| {
            let answer = tiny_http::Response::from_string("{}").with_status_code(401);
            request.respond(answer).unwrap();
        });
        let (proxy, port) = start_proxy_with_env(
            root.path(),
            upstream.url(),
            &["--auto"],
            &[("SWAPDEX_CURL", curl.to_str().unwrap())],
        );
        let proxy = ReapedChild::new(proxy);
        let message = || -> Vec<String> {
            std::thread::scope(|scope| {
                let requests: Vec<_> = (0..at_once)
                    .map(|_| scope.spawn(|| post_through(port, "{}")))
                    .collect();
                requests.into_iter().map(|r| r.join().unwrap()).collect()
            })
        };
        let sent = || std::fs::read_to_string(&exchanges).unwrap_or_default();
        let what = format!("rejected: {rejected}, {at_once} at once");
        for said in message() {
            assert!(said.contains(LEFT_ALONE), "{what}: {said}");
        }
        assert_eq!(sent(), "a", "{what}");
        // A failed exchange is shared for half a minute with whoever asks again.
        std::thread::sleep(std::time::Duration::from_secs(31));
        for said in message() {
            assert!(said.contains(LEFT_ALONE), "{what}: {said}");
        }
        assert_eq!(sent(), "aa", "a's is gone, b's was not sent: {what}");
        message();
        let output = proxy.stop_with_stdout();
        upstream.close();
        assert_eq!(sent(), "aab", "{what}: {output}");
    };
    std::thread::scope(|scope| {
        for rejected in [false, true] {
            for at_once in [1, 2] {
                scope.spawn(move || case(rejected, at_once));
            }
        }
    });
}

/// An account that is not renewed because the login server is in trouble has not
/// refused. The model that was asked for stays, the turn is not held for the others'
/// windows, and the client is told to come back soon instead of cooling down for
/// half an hour.
#[test]
fn an_account_left_alone_in_an_outage_has_not_refused() {
    let root = tempfile::tempdir().unwrap();
    let (curl, exchanges) = seed_idle_accounts(root.path(), &["c", "b"], r"printf '{}\n503'");
    seed_slot(root.path(), "a", "aaaa1111", "AT-a", false);
    let settings = root.path().join(".local/share/swapdex/settings.json");
    std::fs::write(&settings, br#"{"fallback_model":"claude-cheap"}"#).unwrap();
    let reset = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    std::fs::write(
        root.path().join(".local/share/swapdex/quota-cache.json"),
        format!(
            r#"{{"a": {{"seven_d": 100.0, "seven_d_reset": {reset}, "at": {}}}}}"#,
            reset - 60
        ),
    )
    .unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let spent = Arc::new(Mutex::new(false));
    let refuses = spent.clone();
    let upstream = ControlledUpstream::start(move |mut request| {
        let of_a = request
            .headers()
            .iter()
            .any(|h| h.field.equiv("authorization") && h.value.as_str().ends_with("AT-a"));
        let mut body = String::new();
        request.as_reader().read_to_string(&mut body).ok();
        seen.lock().unwrap().push(body.contains("claude-cheap"));
        let mut answer = tiny_http::Response::from_string("{}");
        if of_a && *refuses.lock().unwrap() {
            answer = answer.with_status_code(429);
            for (name, value) in [
                ("anthropic-ratelimit-unified-status", "rejected"),
                ("anthropic-ratelimit-unified-reset", &reset.to_string()),
                ("anthropic-ratelimit-unified-7d-status", "rejected"),
                ("anthropic-ratelimit-unified-7d-utilization", "1.0"),
                ("anthropic-ratelimit-unified-7d-reset", &reset.to_string()),
                ("retry-after", "7200"),
            ] {
                answer.add_header(
                    tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap(),
                );
            }
        }
        request.respond(answer).unwrap();
    });
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    let turn = r#"{"model":"claude-opus-5","messages":[]}"#;
    // c is tried and cannot be renewed, a takes the turn. c is paused after that.
    assert_eq!(post_through_status(port, turn), 200);
    std::fs::write(
        &settings,
        br#"{"fallback_model":"claude-cheap","hold_seconds":600,"disabled":["c"]}"#,
    )
    .unwrap();
    serve_as(root.path(), "a");
    *spent.lock().unwrap() = true;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let sent = std::time::Instant::now();
    let refused = agent
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .send(turn)
        .unwrap();
    assert_eq!(refused.status().as_u16(), 429);
    let held = sent.elapsed().as_secs();
    let wait: u64 = refused.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(std::fs::read_to_string(&exchanges).unwrap(), "c");
    // b gets a login that works.
    std::fs::write(
        root.path()
            .join(".local/share/swapdex/slots/idle0001/.credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"AT-b-9","refreshToken":"RT-b-9","expiresAt":9999999999999}}"#,
    )
    .unwrap();
    assert_eq!(post_through_status(port, turn), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(asked.lock().unwrap().last(), Some(&false), "{output}");
    assert!(wait <= 20, "the client waits {wait} s: {output}");
    assert!(held < 30, "held for {held} s: {output}");
}

/// Nobody has sent a message for hours, so the last reading of the chosen account is
/// about a window that has closed since. It is no reason to stay away from it.
#[test]
fn a_reading_does_not_outlive_its_window() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    let (curl, _) = seed_idle_slot(
        root.path(),
        r#"printf '{"access_token":"AT-COLD-2","refresh_token":"RT-COLD-2","expires_in":28800}\n200'"#,
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let store = root.path().join(".local/share/swapdex");
    // Good for five more seconds: a token counts as lapsed a minute early.
    std::fs::write(
        store.join("slots/cccc3333/.credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"AT-COLD","refreshToken":"RT-COLD","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
            (now + 65) * 1000,
            (now + 20 * 86_400) * 1000
        ),
    )
    .unwrap();
    std::fs::write(
        store.join("quota-cache.json"),
        format!(
            r#"{{"a": {{"five_h": 99.0, "five_h_reset": {}, "at": {now}}}, "cold": {{"five_h": 20.0, "five_h_reset": {}, "at": {now}}}}}"#,
            now + 4,
            now + 14_400
        ),
    )
    .unwrap();
    std::fs::File::open(store.join("active-claude"))
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto", "--threshold", "0.98"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-COLD"], "a is nearly full");
    std::thread::sleep(std::time::Duration::from_secs(6));
    assert_eq!(post_through_status(port, "{}"), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-A"], "{output}");
}

/// A sign-in, or a session of its own, can be faster than the renewal. Nothing has
/// failed then, and nobody else is held back for it.
#[test]
fn a_login_replaced_during_its_renewal_is_no_failure() {
    let root = tempfile::tempdir().unwrap();
    // p is chosen and signed out.
    seed_slot(root.path(), "p", "ffff0000", "AT-P", false);
    let (curl, _) = seed_idle_accounts(
        root.path(),
        &["a", "b"],
        r#"if [ $name = a ]; then cp "$0.login" "$SWAPDEX_ROOT/.local/share/swapdex/slots/idle0000/.credentials.json"; printf '{}\n503'; else printf '{"access_token":"AT-b-2","refresh_token":"RT-b-2","expires_in":28800}\n200'; fi"#,
    );
    std::fs::write(
        root.path().join("login-server-curl.login"),
        r#"{"claudeAiOauth":{"accessToken":"AT-A-NEW","refreshToken":"RT-a-2","expiresAt":9999999999999}}"#,
    )
    .unwrap();
    std::fs::write(
        root.path().join(".local/share/swapdex/settings.json"),
        br#"{"priority":["a","b"]}"#,
    )
    .unwrap();
    let spent = Arc::new(Mutex::new(Vec::new()));
    let (upstream, turns) = upstream_refusing(spent.clone());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    serve_as(root.path(), "p");
    std::fs::remove_file(
        root.path()
            .join(".local/share/swapdex/slots/ffff0000/.credentials.json"),
    )
    .unwrap();
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-A-NEW"]);
    spent.lock().unwrap().push("AT-A-NEW");
    let status = post_through_status(port, "{}");
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(status, 200, "{output}");
    assert_eq!(payers(&turns), ["AT-A-NEW", "AT-b-2"], "{output}");
}

/// A renewal that failed says nothing about the login the account got since. The
/// turns go back to it like to any account that can take them.
#[test]
fn turns_go_back_to_a_chosen_account_that_was_signed_in_again() {
    let root = tempfile::tempdir().unwrap();
    // c could be renewed and go on.
    let (curl, _) = seed_idle_accounts(
        root.path(),
        &["a"],
        r#"if [ $name = a ]; then printf '{}\n503'; else printf '{"access_token":"AT-C-2","refresh_token":"RT-c-2","expires_in":28800}\n200'; fi"#,
    );
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    seed_slot(root.path(), "c", "cccc3333", "AT-C", false);
    let slots = root.path().join(".local/share/swapdex/slots");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let login = |id: &str, token: &str, for_ms: i64| {
        std::fs::write(
            slots.join(id).join(".credentials.json"),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"{token}","refreshToken":"RT-c","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
                now_ms + for_ms,
                now_ms + 20 * 86_400_000
            ),
        )
        .unwrap();
    };
    // Good for six more seconds: a token counts as lapsed a minute early.
    login("cccc3333", "AT-C", 66_000);
    let spent = Arc::new(Mutex::new(Vec::new()));
    let (upstream, turns) = upstream_refusing(spent.clone());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    std::fs::write(
        root.path().join(".local/share/swapdex/settings.json"),
        br#"{"priority":["b","c"]}"#,
    )
    .unwrap();
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-B"], "a could not be renewed");
    spent.lock().unwrap().push("AT-B");
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-B", "AT-C"]);

    login("idle0000", "AT-A-NEW", 8 * 3_600_000);
    std::thread::sleep(std::time::Duration::from_secs(7));
    assert_eq!(post_through_status(port, "{}"), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-A-NEW"], "{output}");
}

/// The account whose login works takes the turn, however little room it has: the
/// ones with more would have to be renewed first.
#[test]
fn after_a_failed_renewal_a_working_login_comes_first() {
    let root = tempfile::tempdir().unwrap();
    let (curl, exchanges) = seed_idle_accounts(root.path(), &["a", "b", "c"], r"printf '{}\n503'");
    seed_slot(root.path(), "fine", "ffff0000", "AT-FINE", false);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let reading = |used: f64| {
        format!(
            r#"{{"seven_d": {used}, "seven_d_reset": {}, "at": {}}}"#,
            now + 4 * 86_400,
            now - 60
        )
    };
    std::fs::write(
        root.path().join(".local/share/swapdex/quota-cache.json"),
        format!(
            r#"{{"a": {0}, "b": {0}, "c": {0}, "fine": {1}}}"#,
            reading(10.0),
            reading(80.0)
        ),
    )
    .unwrap();
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    let seen = [(); 3].map(|()| post_through_status(port, "{}"));
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(seen, [200; 3], "{output}");
    assert_eq!(payers(&turns), ["AT-FINE"; 3], "{output}");
    assert_eq!(
        std::fs::read(&exchanges).unwrap_or_default().len(),
        1,
        "only the chosen account was tried: {output}"
    );
}

/// The account the proxy moved to keeps the turns when its token lapses, unless
/// the one the user chose can take them. Leaving it for whoever has the most room
/// at the moment had the conversation change accounts every few turns.
#[test]
fn a_stand_in_whose_token_lapses_keeps_the_turns_while_the_chosen_one_is_out() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    let (curl, _) = seed_idle_slot(
        root.path(),
        r#"printf '{"access_token":"AT-COLD-2","refresh_token":"RT-COLD-2","expires_in":28800}\n200'"#,
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // Good for four more seconds: a token counts as lapsed a minute early.
    std::fs::write(
        root.path()
            .join(".local/share/swapdex/slots/cccc3333/.credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"AT-COLD","refreshToken":"RT-COLD","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
            (now + 64) * 1000,
            (now + 20 * 86_400) * 1000
        ),
    )
    .unwrap();
    // cold has the most room when a refuses, so the turns move there.
    let reading = |used: f64| {
        format!(
            r#"{{"seven_d": {used}, "seven_d_reset": {}, "at": {}}}"#,
            now + 4 * 86_400,
            now - 60
        )
    };
    std::fs::write(
        root.path().join(".local/share/swapdex/quota-cache.json"),
        format!(
            r#"{{"a": {}, "b": {}, "cold": {}}}"#,
            reading(90.0),
            reading(50.0),
            reading(10.0)
        ),
    )
    .unwrap();
    let (upstream, turns) = upstream_refusing(Arc::new(Mutex::new(vec!["AT-A"])));
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_through_status(port, "{}"), 200);
    assert_eq!(payers(&turns), ["AT-A", "AT-COLD"]);
    // From here b is the one that would be picked.
    std::fs::write(
        root.path().join(".local/share/swapdex/settings.json"),
        br#"{"priority":["b"]}"#,
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(5));
    let seen = [(); 2].map(|()| post_through_status(port, "{}"));
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(seen, [200; 2], "{output}");
    assert_eq!(payers(&turns), ["AT-COLD-2"; 2], "{output}");
}

/// An account that is signed out takes no turn. With switching on, its turns go
/// to one that can, as those of an account that refuses do.
#[test]
fn a_signed_out_account_hands_its_turns_on() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy(root.path(), upstream.url(), &["--auto"]);
    let proxy = ReapedChild::new(proxy);
    assert_eq!(post_through_status(port, "{}"), 200);
    std::fs::remove_file(
        root.path()
            .join(".local/share/swapdex/slots/aaaa1111/.credentials.json"),
    )
    .unwrap();
    let after = [(); 3].map(|()| post_through_status(port, "{}"));
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(after, [200; 3], "{output}");
    assert_eq!(payers(&turns), ["AT-A", "AT-B", "AT-B", "AT-B"], "{output}");
    assert_eq!(
        output.matches(" - turns go to b").count(),
        1,
        "said once: {output}"
    );
}

/// The other half of `naming_an_account_outranks_an_older_reading`: a reading that
/// shows room counts whenever it was taken. Thrown away with the rest, it left the
/// account just chosen on the fallback model until its next reading.
#[test]
fn an_older_reading_with_room_ends_the_fallback_of_a_named_account() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    let store = root.path().join(".local/share/swapdex");
    // a was chosen an hour ago: both readings are newer than that.
    std::fs::File::open(store.join("active-claude"))
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();
    // b is kept for choosing by hand, so a has nowhere to go.
    std::fs::write(
        store.join("settings.json"),
        br#"{"disabled":["b"],"fallback_model":"claude-cheap"}"#,
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let week = now + 4 * 86_400;
    let reading = |used: f64| {
        format!(
            r#"{{"seven_d": {used}, "seven_d_reset": {week}, "at": {}}}"#,
            now - 600
        )
    };
    std::fs::write(
        store.join("quota-cache.json"),
        format!(r#"{{"a": {}, "b": {}}}"#, reading(99.0), reading(40.0)),
    )
    .unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let models = asked.clone();
    let upstream = ControlledUpstream::start(move |mut request| {
        let mut body = String::new();
        request.as_reader().read_to_string(&mut body).ok();
        models
            .lock()
            .unwrap()
            .push(body.contains("claude-cheap").then_some("the fallback"));
        request
            .respond(tiny_http::Response::from_string("{}"))
            .unwrap();
    });
    let (proxy, port) = start_proxy(
        root.path(),
        upstream.url(),
        &["--auto", "--threshold", "0.98"],
    );
    let proxy = ReapedChild::new(proxy);
    let turn = r#"{"model":"claude-opus-5","messages":[]}"#;
    post_through(port, turn);
    serve_as(root.path(), "b");
    post_through(port, turn);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(
        *asked.lock().unwrap(),
        [Some("the fallback"), None],
        "a is full and alone, b has room: {output}"
    );
}

/// A renewal can take a while, and the user may choose another account in the
/// meantime. When it then fails, the turn goes to the account just chosen, not to
/// one that neither choice named.
#[test]
fn a_failed_renewal_does_not_override_a_newer_choice() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "warm", "aaaa1111", "AT-WARM", true);
    seed_slot(root.path(), "c", "dddd4444", "AT-C", false);
    let go = root.path().join("let-the-renewal-fail");
    let (curl, renewals) = seed_idle_slot(
        root.path(),
        &format!(
            "while [ ! -e '{}' ]; do sleep 0.05; done; exit 7",
            go.display()
        ),
    );
    let (upstream, turns) = upstream_refusing(Arc::default());
    let (proxy, port) = start_proxy_with_env(
        root.path(),
        upstream.url(),
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    serve_as(root.path(), "cold");
    let turn = std::thread::spawn(move || post_through_status(port, "{}"));
    wait_until("the renewal began", || renewals.exists());
    serve_as(root.path(), "c");
    std::fs::write(&go, b"").unwrap();
    assert_eq!(turn.join().unwrap(), 200);
    assert_eq!(post_through_status(port, "{}"), 200);
    let output = proxy.stop_with_stdout();
    upstream.close();
    assert_eq!(payers(&turns), ["AT-C", "AT-C"], "{output}");
}

/// Choosing the next account must not renew the accounts it does not choose.
/// The candidate check renewed every idle Claude slot whose access token had
/// lapsed - an idle account's normal state since keep-alive renews by the
/// refresh token's end - so each rotation rotated every idle account's
/// refresh token, silently, even one paused out of rotation. Each renewal is
/// a chance to strand the token on a 5xx; only the account that serves the
/// turn needs one, and the send path renews it.
#[test]
fn choosing_the_next_account_does_not_renew_the_others() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "bureau", "bbbb2222", "AT-BUREAU", false);
    seed_slot(root.path(), "cold", "cccc3333", "AT-COLD", false);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    std::fs::write(
        root.path()
            .join(".local/share/swapdex/slots/cccc3333/.credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"AT-COLD","refreshToken":"RT-COLD","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
            now_ms - 3_600_000,
            now_ms + 20 * 86_400_000
        ),
    )
    .unwrap();
    // Out of rotation: it can never be the one chosen.
    std::fs::write(
        root.path().join(".local/share/swapdex/settings.json"),
        br#"{"disabled":["cold"]}"#,
    )
    .unwrap();
    // Every renewal goes through curl; count the exchanges that send the
    // paused account's refresh token, and answer like the login server.
    let attempts = root.path().join("cold-renewals");
    let curl = root.path().join("fakebin/curl");
    std::fs::create_dir_all(curl.parent().unwrap()).unwrap();
    executable(&curl, format!(
            "#!/bin/sh\ncfg=$(cat)\ncase \"$cfg\" in\n  *RT-COLD*) printf x >> '{}';\n    printf '{{\"access_token\":\"AT-COLD-2\",\"refresh_token\":\"RT-COLD-2\",\"expires_in\":28800}}\\n200' ;;\n  *) exit 7 ;;\nesac\n",
            attempts.display()
        ));

    // The path from the journal: a turn refused with 429, so the proxy looks
    // for another account to carry it.
    let sink = Arc::new(Mutex::new(Vec::new()));
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let upstream = format!(
        "http://127.0.0.1:{}",
        server.server_addr().to_ip().unwrap().port()
    );
    let seen = sink.clone();
    std::thread::spawn(move || {
        let mut first = true;
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut b = Vec::new();
            rq.as_reader().read_to_end(&mut b).ok();
            seen.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            let resp = if std::mem::take(&mut first) {
                tiny_http::Response::from_string(
                    "{\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\"}}",
                )
                .with_status_code(tiny_http::StatusCode(429))
            } else {
                tiny_http::Response::from_string("{\"ok\":true}")
            };
            let _ = rq.respond(resp);
        }
    });
    let (mut child, port) = start_proxy_with_env(
        root.path(),
        &upstream,
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    post_through(port, "{\"turn\":1}");
    post_through(port, "{\"turn\":2}");
    child.kill().ok();
    child.wait().ok();

    assert!(
        auths(&sink).contains(&"Bearer AT-BUREAU".to_string()),
        "the refused turn moved to the other account: {:?}",
        auths(&sink)
    );
    let renewed = std::fs::read(&attempts).unwrap_or_default().len();
    assert_eq!(
        renewed, 0,
        "an account that was not chosen had its login renewed {renewed} time(s)"
    );
}

/// The over-correction: an idle account whose access lapsed is still a
/// candidate, and when it is the one chosen it is renewed before its turn goes
/// out - a lapsed token never reaches upstream.
#[test]
fn an_idle_account_that_is_chosen_is_renewed_before_it_serves() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "rnd", "aaaa1111", "AT-RND", true);
    seed_slot(root.path(), "cold", "cccc3333", "AT-COLD", false);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    std::fs::write(
        root.path()
            .join(".local/share/swapdex/slots/cccc3333/.credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"AT-COLD","refreshToken":"RT-COLD","expiresAt":{},"refreshTokenExpiresAt":{}}}}}"#,
            now_ms - 3_600_000,
            now_ms + 20 * 86_400_000
        ),
    )
    .unwrap();
    // Every renewal goes through curl; count the exchanges that send the
    // paused account's refresh token, and answer like the login server.
    let attempts = root.path().join("cold-renewals");
    let curl = root.path().join("fakebin/curl");
    std::fs::create_dir_all(curl.parent().unwrap()).unwrap();
    executable(&curl, format!(
            "#!/bin/sh\ncfg=$(cat)\ncase \"$cfg\" in\n  *RT-COLD*) printf x >> '{}';\n    printf '{{\"access_token\":\"AT-COLD-2\",\"refresh_token\":\"RT-COLD-2\",\"expires_in\":28800}}\\n200' ;;\n  *) exit 7 ;;\nesac\n",
            attempts.display()
        ));

    // The path from the journal: a turn refused with 429, so the proxy looks
    // for another account to carry it.
    let sink = Arc::new(Mutex::new(Vec::new()));
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let upstream = format!(
        "http://127.0.0.1:{}",
        server.server_addr().to_ip().unwrap().port()
    );
    let seen = sink.clone();
    std::thread::spawn(move || {
        let mut first = true;
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut b = Vec::new();
            rq.as_reader().read_to_end(&mut b).ok();
            seen.lock().unwrap().push(Seen {
                auth,
                user_id: None,
            });
            let resp = if std::mem::take(&mut first) {
                tiny_http::Response::from_string(
                    "{\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\"}}",
                )
                .with_status_code(tiny_http::StatusCode(429))
            } else {
                tiny_http::Response::from_string("{\"ok\":true}")
            };
            let _ = rq.respond(resp);
        }
    });
    let (mut child, port) = start_proxy_with_env(
        root.path(),
        &upstream,
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    post_through(port, "{\"turn\":1}");
    post_through(port, "{\"turn\":2}");
    child.kill().ok();
    child.wait().ok();

    let seen = auths(&sink);
    assert!(
        seen.contains(&"Bearer AT-COLD-2".to_string()),
        "the idle account was chosen but did not serve on a renewed token: {seen:?}"
    );
    assert!(
        !seen.contains(&"Bearer AT-COLD".to_string()),
        "a lapsed token was sent upstream: {seen:?}"
    );
}

/// `start_codex_proxy` with both extra arguments and environment.
fn start_codex_proxy_with(
    root: &std::path::Path,
    upstream: &str,
    extra: &[&str],
    envs: &[(&str, &str)],
) -> (std::process::Child, u16) {
    let mut args = vec!["proxy", "--port", "0", "--tool", "codex"];
    args.extend_from_slice(extra);
    let mut child = Command::new(bin())
        .args(&args)
        .env("SWAPDEX_ROOT", root)
        .env("SWAPDEX_UPSTREAM_CODEX", upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .envs(envs.iter().copied())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.as_mut().unwrap();
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while out.read(&mut b).unwrap_or(0) == 1 {
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    let line = String::from_utf8_lossy(&line).to_string();
    let port = parse_port(&line).unwrap_or_else(|| {
        child.kill().ok();
        child.wait().ok();
        panic!("proxy did not announce a port: {line}")
    });
    (child, port)
}

/// The Codex half of `choosing_the_next_account_does_not_renew_the_others`:
/// the candidate check renewed every Codex slot whose access token had
/// lapsed, chosen or not, even one paused out of rotation. The serving path
/// renews the slot it uses before forwarding.
#[test]
fn choosing_the_next_codex_account_does_not_renew_the_others() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(root.path(), "a", "codex-a-id", "AT-A", "acct-a", true);
    seed_codex_slot(root.path(), "b", "codex-b-id", "AT-B", "acct-b", false);
    seed_codex_slot(
        root.path(),
        "cold",
        "codex-cold-id",
        CODEX_JWT_LAPSED,
        "acct-cold",
        false,
    );
    let cold_auth = root
        .path()
        .join(".local/share/swapdex/slots/codex-cold-id/auth.json");
    let auth = std::fs::read_to_string(&cold_auth)
        .unwrap()
        .replace("\"RT\"", "\"RT-COLD\"");
    std::fs::write(&cold_auth, auth).unwrap();
    std::fs::write(
        root.path().join(".local/share/swapdex/settings.json"),
        br#"{"disabled":["cold"]}"#,
    )
    .unwrap();
    let attempts = root.path().join("cold-renewals");
    let curl = root.path().join("fakebin/curl");
    std::fs::create_dir_all(curl.parent().unwrap()).unwrap();
    executable(&curl, format!(
            "#!/bin/sh\ncfg=$(cat)\ncase \"$cfg\" in\n  *RT-COLD*) printf x >> '{}';\n    printf '{{\"access_token\":\"{CODEX_JWT_LIVE}\",\"refresh_token\":\"RT-COLD-2\"}}\\n200' ;;\n  *) exit 7 ;;\nesac\n",
            attempts.display()
        ));

    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream_refusing(Arc::clone(&seen), "AT-A", 429);
    let (proxy, port) = start_codex_proxy_with(
        root.path(),
        &upstream,
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    post_codex_turn(port);
    proxy.stop();

    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter().any(|(auth, _)| auth == "Bearer AT-B"),
        "the refused turn moved to b: {seen:?}"
    );
    let renewed = std::fs::read(&attempts).unwrap_or_default().len();
    assert_eq!(
        renewed, 0,
        "a Codex account that was not chosen had its login renewed {renewed} time(s)"
    );
}

/// The over-correction: a lapsed Codex slot is still a candidate, and when it
/// is the one chosen it is renewed before its turn goes out.
#[test]
fn an_idle_codex_account_that_is_chosen_is_renewed_before_it_serves() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(root.path(), "a", "codex-a-id", "AT-A", "acct-a", true);
    seed_codex_slot(
        root.path(),
        "cold",
        "codex-cold-id",
        CODEX_JWT_LAPSED,
        "acct-cold",
        false,
    );
    let cold_auth = root
        .path()
        .join(".local/share/swapdex/slots/codex-cold-id/auth.json");
    let auth = std::fs::read_to_string(&cold_auth)
        .unwrap()
        .replace("\"RT\"", "\"RT-COLD\"");
    std::fs::write(&cold_auth, auth).unwrap();
    let attempts = root.path().join("cold-renewals");
    let curl = root.path().join("fakebin/curl");
    std::fs::create_dir_all(curl.parent().unwrap()).unwrap();
    executable(&curl, format!(
            "#!/bin/sh\ncfg=$(cat)\ncase \"$cfg\" in\n  *RT-COLD*) printf x >> '{}';\n    printf '{{\"access_token\":\"{CODEX_JWT_LIVE}\",\"refresh_token\":\"RT-COLD-2\"}}\\n200' ;;\n  *) exit 7 ;;\nesac\n",
            attempts.display()
        ));

    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_codex_upstream_refusing(Arc::clone(&seen), "AT-A", 429);
    let (proxy, port) = start_codex_proxy_with(
        root.path(),
        &upstream,
        &["--auto"],
        &[("SWAPDEX_CURL", curl.to_str().unwrap())],
    );
    let proxy = ReapedChild::new(proxy);
    post_codex_turn(port);
    proxy.stop();

    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(auth, _)| auth == &format!("Bearer {CODEX_JWT_LIVE}")),
        "the idle account was chosen but did not serve on a renewed token: {seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|(auth, _)| auth == &format!("Bearer {CODEX_JWT_LAPSED}")),
        "a lapsed token was sent upstream: {seen:?}"
    );
}

/// The usage a Codex window shows is the answer to its usage read, which the
/// proxy forwarded without keeping any of it. After a limit reset the
/// windows read the old number for hours, and the journal could not say
/// whether the backend had answered stale or a window had read elsewhere: it
/// held "200" and nothing else. Each change of an account's usage is now one
/// line - the first reading and every change, never a repeat - and the
/// window still receives the backend's body byte for byte.
#[test]
fn a_change_in_codex_usage_is_logged_once() {
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "cccc1111",
        "AT-WORK",
        "acct-work",
        true,
    );
    let body = |used: u32, reset_at: i64| {
        format!(
            r#"{{"plan_type":"pro","rate_limit":{{"allowed":true,"limit_reached":false,"primary_window":{{"used_percent":{used},"limit_window_seconds":604800,"reset_after_seconds":100,"reset_at":{reset_at}}},"secondary_window":null}}}}"#
        )
    };
    let answers = vec![
        body(95, 4_102_444_800),
        body(95, 4_102_444_800),
        body(5, 4_103_049_600),
    ];
    let served = Arc::new(Mutex::new(answers.clone()));
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let upstream = format!(
        "http://127.0.0.1:{}",
        server.server_addr().to_ip().unwrap().port()
    );
    let next = served.clone();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let mut b = Vec::new();
            rq.as_reader().read_to_end(&mut b).ok();
            let text = {
                let mut q = next.lock().unwrap();
                if q.is_empty() {
                    "{}".to_string()
                } else {
                    q.remove(0)
                }
            };
            let _ = rq.respond(tiny_http::Response::from_string(text));
        }
    });
    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0", "--tool", "codex"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM_CODEX", &upstream)
        .env("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", "/bin/false")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        let out = child.stdout.as_mut().unwrap();
        let mut b = [0u8; 1];
        while out.read(&mut b).unwrap_or(0) == 1 && b[0] != b'\n' {}
    }
    let usage = Command::new(bin())
        .args(["proxy", "--usage-port", "--tool", "codex"])
        .env("SWAPDEX_ROOT", root.path())
        .output()
        .unwrap();
    let usage_port: u16 = String::from_utf8_lossy(&usage.stdout)
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no usage port: {usage:?}"));
    let ca = std::fs::read(root.path().join(".local/share/swapdex/codex-tls/ca.pem")).unwrap();
    let ca = ureq::tls::Certificate::from_pem(&ca).unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::new_with_certs(&[ca]))
                .unversioned_rustls_crypto_provider(swapdex::util::tls_provider())
                .build(),
        )
        .build()
        .into();
    let mut received = Vec::new();
    for _ in 0..3 {
        let mut resp = agent
            .get(format!(
                "https://127.0.0.1:{usage_port}/backend-api/wham/usage"
            ))
            .header("authorization", "Bearer CLIENT-TOKEN")
            .header("chatgpt-account-id", "acct-client")
            .call()
            .unwrap();
        received.push(resp.body_mut().read_to_string().unwrap());
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    child.kill().ok();
    let mut log = String::new();
    child.stdout.as_mut().unwrap().read_to_string(&mut log).ok();
    child.wait().ok();

    assert_eq!(
        received, answers,
        "the window must get the backend's body unchanged"
    );
    let usage_lines: Vec<&str> = log.lines().filter(|l| l.contains("work: usage")).collect();
    assert_eq!(
        usage_lines.len(),
        2,
        "first reading and the change, no repeat:\n{log}"
    );
    assert!(usage_lines[0].contains("7d 5% left"), "{}", usage_lines[0]);
    assert!(
        usage_lines[1].contains("7d 95% left") && usage_lines[1].contains("was 7d 5% left"),
        "{}",
        usage_lines[1]
    );
}

/// An idle account's access token lapses between renewals, and the usage
/// endpoint rejects a lapsed one. The proxy sent it anyway on every round - for
/// two days, every two minutes, for each idle account - because its "lapsed"
/// check looked only at whether the token could be quoted. Each round earned a
/// 401 and then a 429, and the log blamed the endpoint for throttling.
#[test]
fn a_lapsed_token_is_not_sent_to_the_usage_endpoint() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "live", "aaaa1111", "AT-LIVE", true);
    seed_slot(root.path(), "idle", "bbbb2222", "AT-IDLE", false);
    std::fs::write(
        root.path()
            .join(".local/share/swapdex/slots/bbbb2222/.credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"AT-IDLE","refreshToken":"R","expiresAt":1000}}"#,
    )
    .unwrap();
    let asked = root.path().join("usage-asked");
    let dir = root.path().join("fakebin");
    std::fs::create_dir_all(&dir).unwrap();
    let curl = dir.join("curl");
    executable(
        &curl,
        format!(
            "#!/bin/sh\ncat >> '{}'\nprintf '{{\"five_hour\":{{\"utilization\":4.0}}}}\\n200'\n",
            asked.display()
        ),
    );
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());

    let mut child = Command::new(bin())
        .args(["proxy", "--port", "0", "--auto", "--threshold", "0.98"])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM", &upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", &curl)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let port = {
        let out = child.stdout.as_mut().unwrap();
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while out.read(&mut b).unwrap_or(0) == 1 && b[0] != b'\n' {
            line.push(b[0]);
        }
        String::from_utf8_lossy(&line)
            .rsplit(':')
            .next()
            .and_then(|p| p.trim().parse::<u16>().ok())
            .expect("port")
    };
    post_through(port, "{\"turn\":1}");
    child.kill().ok();
    let mut log = String::new();
    child.stdout.as_mut().unwrap().read_to_string(&mut log).ok();
    child.wait().ok();

    let asked = std::fs::read_to_string(&asked).unwrap_or_default();
    assert!(
        asked.contains("AT-LIVE"),
        "the live account was not measured:\n{log}"
    );
    assert!(
        !asked.contains("AT-IDLE"),
        "a lapsed token was sent to the usage endpoint:\n{log}"
    );
    assert!(
        log.contains("token lapsed"),
        "the log does not say why:\n{log}"
    );
}

/// `b` has been paying, the user chooses `a`, and `a` turns out to be signed out. The
/// record of who pays said `b` already and was not written again, so that every screen
/// took it for older than the choice and named `a`.
#[test]
fn the_record_of_who_pays_is_newer_than_a_choice_that_did_not_take() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "a", "aaaa1111", "AT-A", true);
    seed_slot(root.path(), "b", "bbbb2222", "AT-B", false);
    let ended = r#"{"claudeAiOauth":{"accessToken":"AT-A","refreshToken":"R","expiresAt":1000,
        "refreshTokenExpiresAt":2000}}"#;
    let store = root.path().join(".local/share/swapdex");
    std::fs::write(store.join("slots/aaaa1111/.credentials.json"), ended).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(bin())
            .args(args)
            .env("SWAPDEX_ROOT", root.path())
            .env("HOME", root.path())
            .output()
            .unwrap();
        String::from_utf8([out.stdout, out.stderr].concat()).unwrap()
    };
    run(&["serve", "b"]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(seen);
    let curl = fake_curl(root.path(), "UNUSED");
    let env = [("SWAPDEX_CURL", curl.to_str().unwrap())];
    let (child, port) = start_proxy_with_env(root.path(), &upstream, &["--auto"], &env);
    let proxy = ReapedChild::new(child);
    let pays = || {
        let listed = run(&["ls"]);
        let row = listed.lines().find(|line| line.contains("<- pays"));
        row.unwrap_or(&listed)
            .trim_start_matches(['*', ' '])
            .to_string()
    };
    assert_eq!(post_through_status(port, "{}"), 200);
    assert!(pays().starts_with('b'), "{}", pays());
    std::thread::sleep(std::time::Duration::from_millis(20));
    let chosen = run(&["serve", "a"]);
    assert!(pays().starts_with('a'), "{chosen}: {}", pays());
    assert_eq!(post_through_status(port, "{}"), 200);
    let now = pays();
    let output = proxy.stop_with_stdout();
    assert!(now.starts_with('b'), "{now}: {output}");
}

/// An account that nobody uses has a lapsed access token, and measuring does not renew
/// it. A session over ssh cannot see that for itself, so the proxy writes it down, for
/// one that only sleeps and not for one whose sign-in has ended.
#[test]
fn the_proxy_notes_which_accounts_are_idle() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "live", "aaaa1111", "AT-LIVE", true);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let store = root.path().join(".local/share/swapdex");
    let sign_in = |id: &str, access: i64, ends: i64| {
        let login = serde_json::json!({"claudeAiOauth": {"accessToken": "AT",
            "refreshToken": "RT", "expiresAt": (now + access) * 1000,
            "refreshTokenExpiresAt": (now + ends) * 1000}});
        let file = store.join(format!("slots/{id}/.credentials.json"));
        std::fs::write(file, login.to_string()).unwrap();
    };
    for (name, id, ends) in [
        ("asleep", "bbbb2222", 900_000),
        ("ended", "cccc3333", -50),
        ("refused", "dddd4444", 900_000),
    ] {
        seed_slot(root.path(), name, id, "AT", false);
        sign_in(id, -100, ends);
    }
    // The login server has turned this one down.
    let refuses = fake_oauth_curl(root.path(), r#"{"error":"invalid_grant"}"#, 400);
    let said = Command::new(bin())
        .args(["refresh", "refused"])
        .env("SWAPDEX_ROOT", root.path())
        .env("HOME", root.path())
        .env("SWAPDEX_CURL", refuses)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .output()
        .unwrap();
    let status = store.join("slots/dddd4444/.swapdex-claude-refresh-status.json");
    assert!(status.exists(), "{said:?}");
    let curl = fake_curl(root.path(), "UNUSED");
    let upstream = fake_upstream(Arc::new(Mutex::new(Vec::new())));
    let start = || {
        start_proxy_with_env(
            root.path(),
            &upstream,
            &["--auto"],
            &[("SWAPDEX_CURL", curl.to_str().unwrap())],
        )
    };
    let until = |name: &str| -> Option<i64> {
        let cache = std::fs::read(store.join("quota-cache.json")).unwrap_or_default();
        let cache: serde_json::Value = serde_json::from_slice(&cache).unwrap_or_default();
        cache[name]["idle_until"].as_i64()
    };
    let (child, port) = start();
    let proxy = ReapedChild::new(child);
    post_through(port, "{}");
    wait_until("the account that sleeps is noted", || {
        until("asleep").is_some()
    });
    assert_eq!(
        until("asleep"),
        Some(now + 900_000),
        "as long as its sign-in"
    );
    for name in ["ended", "refused", "live"] {
        assert_eq!(until(name), None, "{name}");
    }
    proxy.stop();
    // Used again, it has a token and a reading, and is not idle any more.
    sign_in("bbbb2222", 900_000, 900_000);
    let (child, port) = start();
    let proxy = ReapedChild::new(child);
    post_through(port, "{}");
    wait_until("the note is gone with the next reading", || {
        until("asleep").is_none()
    });
    proxy.stop();
}

/// A reading is about a window, and once the window resets the number is about
/// nothing. When an account could not be re-read - its token had lapsed, or the
/// endpoint throttled - the proxy kept its last reading as it was, so an idle
/// account whose 5h window reset at 99% stayed over the threshold and the
/// rotation would not step onto it, though an idle account is the one with
/// quota left. A real machine logged "5h 69% left, resets now".
#[test]
fn a_reading_whose_window_has_reset_does_not_hold_an_account_out() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "live", "aaaa1111", "AT-LIVE", true);
    seed_slot(root.path(), "idle", "bbbb2222", "AT-IDLE", false);
    let store = root.path().join(".local/share/swapdex");
    std::fs::write(
        store.join("slots/bbbb2222/.credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"AT-IDLE","refreshToken":"R","expiresAt":1000}}"#,
    )
    .unwrap();
    let unix_secs = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    };
    let now = unix_secs();
    let week = now + 5 * 86400;
    let dir = root.path().join("fakebin");
    std::fs::create_dir_all(&dir).unwrap();
    let curl = dir.join("curl");
    executable(&curl, format!(
            "#!/bin/sh\ncat >/dev/null\nprintf '{{\"five_hour\":{{\"utilization\":99.0,\"resets_at\":{}}},\"seven_day\":{{\"utilization\":10.0,\"resets_at\":{week}}}}}\\n200'\n",
            now + 3600
        ));
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = fake_upstream(sink.clone());

    // What idle read before it went quiet: its 5h window all but spent, and
    // about to reset. The proxy has to have taken that in before the reset, or
    // there is no stale number left to end; a slow start gets a later one.
    let mut lead = 2;
    let (mut child, port, reset) = loop {
        let reset = unix_secs() + lead;
        std::fs::write(
            store.join("quota-cache.json"),
            format!(
                r#"{{"idle": {{"five_h": 99.5, "five_h_reset": {reset}, "seven_d": 10.0, "seven_d_reset": {week}, "at": {now}}}}}"#
            ),
        )
        .unwrap();
        let (mut child, port) = start_proxy_with_env(
            root.path(),
            &upstream,
            &["--auto", "--threshold", "0.98"],
            &[("SWAPDEX_CURL", curl.to_str().unwrap())],
        );
        // Passed through without choosing an account. An answer means the proxy
        // serves, which it does only once it has read its cache.
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        agent
            .post(format!("http://127.0.0.1:{port}/v1/oauth/token"))
            .send("{}")
            .expect("proxy answered");
        if unix_secs() < reset {
            break (child, port, reset);
        }
        child.kill().ok();
        child.wait().ok();
        lead *= 4;
        assert!(lead < 600, "the proxy never read its cache in time");
    };
    // Past idle's reset, so the first turn's reading round finds it outlived.
    wait_until("idle's window has reset", || unix_secs() > reset);
    post_through(port, "{\"turn\":1}");
    child.kill().ok();
    let mut log = String::new();
    child.stdout.as_mut().unwrap().read_to_string(&mut log).ok();
    child.wait().ok();

    assert!(
        log.contains("live is near its limit - starting this turn on idle"),
        "idle's 5h window has reset, so it is not over the threshold:\n{log}"
    );
    assert!(
        !log.contains("resets now"),
        "a window that has reset is still shown:\n{log}"
    );
}

/// A burst throttle (429, x-should-retry, no window named) that outlasts the
/// retries is not a spent fleet. With `hold_seconds` set the proxy said "every
/// account is spent; holding 421s for the earliest window to reset" and held
/// the turn for minutes - while the accounts had 97% and 100% left - waiting
/// on a reset that had nothing to do with the throttle.
#[test]
fn a_burst_throttle_is_not_held_as_a_spent_fleet() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "solo", "aaaa1111", "AT-SOLO", true);
    let store = root.path().join(".local/share/swapdex");
    std::fs::write(store.join("settings.json"), r#"{"hold_seconds": 3600}"#).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    std::fs::write(
        store.join("quota-cache.json"),
        format!(
            r#"{{"solo": {{"five_h": 3.0, "five_h_reset": {}, "at": {now}}}}}"#,
            now + 120
        ),
    )
    .unwrap();

    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port_up = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let mut b = Vec::new();
            rq.as_reader().read_to_end(&mut b).ok();
            let _ = rq.respond(
                tiny_http::Response::from_string("{\"type\":\"error\"}")
                    .with_status_code(tiny_http::StatusCode(429))
                    .with_header(
                        tiny_http::Header::from_bytes(&b"x-should-retry"[..], &b"true"[..])
                            .unwrap(),
                    ),
            );
        }
    });

    let (mut child, port) = start_proxy(root.path(), &format!("http://127.0.0.1:{port_up}"), &[]);
    let started = std::time::Instant::now();
    let body = post_through(port, "{\"turn\":1}");
    let took = started.elapsed();
    child.kill().ok();
    let mut log = String::new();
    child.stdout.as_mut().unwrap().read_to_string(&mut log).ok();
    child.wait().ok();

    assert!(
        took < std::time::Duration::from_secs(30),
        "the throttled turn was held for {took:?}:\n{log}"
    );
    assert!(
        body.contains("error"),
        "the client gets the throttle: {body}"
    );
    assert!(!log.contains("every account is spent"), "{log}");
}

/// A 429 naming a spent window, from upstream that answers `first` for the
/// first bearer and 200 for every other.
fn spent_then_ok_upstream(spent_bearer: &'static str, sink: Arc<Mutex<Vec<Seen>>>) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port_up = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let auth = rq
                .headers()
                .iter()
                .find(|h| h.field.equiv("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let mut b = Vec::new();
            rq.as_reader().read_to_end(&mut b).ok();
            sink.lock().unwrap().push(Seen {
                auth: auth.clone(),
                user_id: None,
            });
            let resp = if auth == spent_bearer {
                tiny_http::Response::from_string("{\"type\":\"error\"}")
                    .with_status_code(tiny_http::StatusCode(429))
                    .with_header(
                        tiny_http::Header::from_bytes(
                            &b"anthropic-ratelimit-unified-status"[..],
                            &b"rejected"[..],
                        )
                        .unwrap(),
                    )
            } else {
                tiny_http::Response::from_string("{\"ok\":true}")
                    .with_status_code(tiny_http::StatusCode(200))
            };
            let _ = rq.respond(resp);
        }
    });
    format!("http://127.0.0.1:{port_up}")
}

fn hold_settings(root: &std::path::Path, reset_in: i64) {
    let store = root.join(".local/share/swapdex");
    std::fs::write(store.join("settings.json"), r#"{"hold_seconds": 3600}"#).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    std::fs::write(
        store.join("quota-cache.json"),
        format!(
            r#"{{"solo": {{"five_h": 3.0, "five_h_reset": {}, "at": {now}}}}}"#,
            now + reset_in
        ),
    )
    .unwrap();
}

/// With --auto and another account free, a spent account's turn moves over
/// at once. The hold ran before rotation was considered, so a configured hold
/// kept the turn waiting on the spent account's reset instead.
#[test]
fn a_spent_account_rotates_before_any_hold() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "solo", "aaaa1111", "AT-SOLO", true);
    seed_slot(root.path(), "spare", "bbbb2222", "AT-SPARE", false);
    hold_settings(root.path(), 120);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = spent_then_ok_upstream("Bearer AT-SOLO", sink.clone());

    let (mut child, port) = start_proxy(root.path(), &upstream, &["--auto"]);
    let started = std::time::Instant::now();
    let body = post_through(port, "{\"turn\":1}");
    let took = started.elapsed();
    child.kill().ok();
    child.wait().ok();

    assert!(
        took < std::time::Duration::from_secs(30),
        "held for {took:?}"
    );
    assert!(body.contains("\"ok\":true"), "{body}");
    assert_eq!(
        auths(&sink).last().map(String::as_str),
        Some("Bearer AT-SPARE"),
        "the turn was not moved to the free account"
    );
}

/// The Claude half of `a_refused_codex_turn_goes_to_the_account_with_codex_quota_left`:
/// a refused Claude turn is ordered by Claude's readings, never by the Codex
/// account of the same name.
#[test]
fn a_refused_claude_turn_goes_to_the_account_with_claude_quota_left() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "aaaa1111", "AT-WORK", true);
    seed_slot(root.path(), "near", "bbbb2222", "AT-NEAR", false);
    seed_slot(root.path(), "fresh", "cccc3333", "AT-FRESH", false);
    let store = root.path().join(".local/share/swapdex");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (hour, week) = (now + 3600, now + 5 * 86400);
    std::fs::write(
        store.join("quota-cache.json"),
        format!(
            r#"{{"near": {{"five_h": 98.0, "five_h_reset": {hour}, "at": {now}}},
                "fresh": {{"five_h": 10.0, "five_h_reset": {hour}, "at": {now}}}}}"#
        ),
    )
    .unwrap();
    // The Codex accounts of the same names, the other way round.
    std::fs::write(
        store.join("codex-quota-cache.json"),
        format!(
            r#"{{"near": {{"seven_d": 1.0, "seven_d_reset": {week}, "at": {now}}},
                "fresh": {{"seven_d": 99.0, "seven_d_reset": {week}, "at": {now}}}}}"#
        ),
    )
    .unwrap();
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = spent_then_ok_upstream("Bearer AT-WORK", sink.clone());

    let (mut child, port) = start_proxy(root.path(), &upstream, &["--auto"]);
    let body = post_through(port, "{\"turn\":1}");
    child.kill().ok();
    child.wait().ok();

    assert!(body.contains("\"ok\":true"), "{body}");
    assert_eq!(
        auths(&sink).last().map(String::as_str),
        Some("Bearer AT-FRESH"),
        "the refused turn went past the account with Claude quota left"
    );
}

/// The hold itself still works: one account, its window spent, a reset due.
#[test]
fn a_spent_fleet_is_still_held_until_the_reset() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "solo", "aaaa1111", "AT-SOLO", true);
    // Most of an hour off, so it cannot pass while the proxy starts.
    hold_settings(root.path(), 3000);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = spent_then_ok_upstream("Bearer AT-SOLO", sink.clone());

    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);
    let log = std::io::BufReader::new(child.stdout.take().unwrap());
    let proxy = ReapedChild::new(child);
    let (tx, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufRead::lines(log).map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    // Not joined: the turn is held until the proxy is killed below.
    std::thread::spawn(move || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let _ = agent
            .post(format!("http://127.0.0.1:{port}/v1/messages"))
            .header("authorization", "Bearer CLIENT-TOKEN")
            .send(b"{\"turn\":1}".as_slice());
    });

    // Rotation is off, so the hold is for solo's own window. The proxy says so
    // before it waits.
    let mut said = Vec::new();
    while let Ok(line) = lines.recv_timeout(PATIENCE) {
        if line.contains("solo /v1/messages -> spent, and this turn cannot move") {
            assert!(line.contains("for its window to reset"), "{line}");
            proxy.stop();
            return;
        }
        said.push(line);
    }
    panic!("the turn was not held: {said:?}");
}

/// With rotation off, the retry after a hold goes back to the same account, so
/// only that account's reset can end the wall. The hold waited for the earliest
/// reset of ANY account: on a real machine it held a turn 18 minutes for
/// another account's 7d reset, sent it back to the spent one, and returned the
/// same 429.
#[test]
fn without_auto_a_hold_waits_only_for_the_spent_accounts_own_reset() {
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "solo", "aaaa1111", "AT-SOLO", true);
    seed_slot(root.path(), "spare", "bbbb2222", "AT-SPARE", false);
    let store = root.path().join(".local/share/swapdex");
    std::fs::write(store.join("settings.json"), r#"{"hold_seconds": 3600}"#).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // solo is out for two hours, past the hour a hold may last; spare's window
    // turns over in ten minutes, which does nothing for a turn that cannot move.
    std::fs::write(
        store.join("quota-cache.json"),
        format!(
            r#"{{"solo": {{"five_h": 99.0, "five_h_reset": {}, "at": {now}}},
                "spare": {{"five_h": 99.0, "five_h_reset": {}, "at": {now}}}}}"#,
            now + 7200,
            now + 600
        ),
    )
    .unwrap();
    let sink = Arc::new(Mutex::new(Vec::new()));
    let upstream = spent_then_ok_upstream("Bearer AT-SOLO", sink.clone());

    let (mut child, port) = start_proxy(root.path(), &upstream, &[]);
    let (tx, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        post_through(port, "{\"turn\":1}");
        let _ = tx.send(());
    });
    let answered = answered.recv_timeout(PATIENCE).is_ok();
    child.kill().ok();
    let mut log = String::new();
    child.stdout.as_mut().unwrap().read_to_string(&mut log).ok();
    child.wait().ok();

    assert!(
        answered && !log.contains("holding"),
        "held for a reset that cannot free this turn:\n{log}"
    );
    assert_eq!(
        auths(&sink),
        ["Bearer AT-SOLO"],
        "rotation is off, so the turn stays on solo"
    );
}

/// The proxy refuses a bound slot whose authority no longer resolves, so
/// `doctor` must not call that slot healthy. It read the obsolete copy instead
/// and reported a paying account the proxy was refusing every turn as fine.
#[cfg(target_os = "linux")]
#[test]
fn doctor_reports_a_bound_slot_the_proxy_cannot_use() {
    let root = tempfile::tempdir().unwrap();
    let (slot, native) = bound_claude_slot(root.path());
    std::fs::write(
        slot.join(".credentials.json"),
        br#"{"claudeAiOauth":{"accessToken":"AT2","refreshToken":"signed-in-again","expiresAt":4102444800000}}"#,
    )
    .unwrap();
    // Only the slot may be at fault here.
    use std::os::unix::fs::PermissionsExt;
    for f in [
        slot.join(".credentials.json"),
        native.join(".credentials.json"),
        root.path().join(".claude.json"),
    ] {
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let out = Command::new(bin())
        .arg("doctor")
        .env("HOME", root.path())
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("has no usable login") && !text.contains("everything looks healthy"),
        "{text}"
    );
}

/// A `work` slot bound to the native `~/.claude` login, as the keep-alive
/// sweep binds it. Returns (slot dir, native dir).
#[cfg(target_os = "linux")]
fn bound_claude_slot(root: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    seed_slot(root, "work", "id-work", "AT", true);
    let slot = root.join(".local/share/swapdex/slots/id-work");
    let native = root.join(".claude");
    std::fs::create_dir_all(&native).unwrap();
    let identity = br#"{"oauthAccount":{"accountUuid":"same-user","organizationUuid":"same-org"}}"#;
    std::fs::write(slot.join(".claude.json"), identity).unwrap();
    std::fs::write(root.join(".claude.json"), identity).unwrap();
    std::fs::copy(
        slot.join(".credentials.json"),
        native.join(".credentials.json"),
    )
    .unwrap();
    let holder = spawn_native_cli(
        root,
        "claude",
        &[
            ("HOME", root),
            (
                "SWAPDEX_TEST_NATIVE_REFRESH_LOCKS",
                std::path::Path::new("1"),
            ),
        ],
    );
    let paths = swapdex::paths::Paths::rooted(root);
    let (_, failed) = swapdex::refresh::keep_alive_sweep(
        &paths,
        &[("work".into(), slot.clone())],
        1_800_000_000_000,
    );
    assert!(failed.is_empty(), "{failed:?}");
    holder.stop();
    assert!(slot.join(".swapdex-claude-authority.json").is_file());
    (slot, native)
}

/// A slot bound to the native `~/.claude` login is served from that login; its
/// own copy stops being renewed the day it is bound. `doctor` read the copy, so
/// a paying account serving every day was reported as "login idle ~31d" with
/// advice to run it from the obsolete copy.
#[cfg(target_os = "linux")]
#[test]
fn doctor_reads_a_bound_slots_login_from_its_authority() {
    let root = tempfile::tempdir().unwrap();
    let (slot, native) = bound_claude_slot(root.path());

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    // Half a day past 40 days: a clock stepped back between this read and
    // doctor's would otherwise make it 39.
    let forty_days_ago = now_ms - 40 * 86_400_000 - 12 * 3_600_000;
    let creds = |expires: i64| {
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"AT","refreshToken":"R","expiresAt":{expires}}}}}"#
        )
    };
    std::fs::write(slot.join(".credentials.json"), creds(forty_days_ago)).unwrap();
    std::fs::write(native.join(".credentials.json"), creds(now_ms + 3_600_000)).unwrap();

    let out = Command::new(bin())
        .arg("doctor")
        .env("HOME", root.path())
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let row = text
        .lines()
        .find(|l| l.starts_with("slot:work"))
        .unwrap_or("");
    assert!(!row.contains("idle"), "{text}");

    // The native login itself gone idle is still reported.
    std::fs::write(native.join(".credentials.json"), creds(forty_days_ago)).unwrap();
    let out = Command::new(bin())
        .arg("doctor")
        .env("HOME", root.path())
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.lines()
            .any(|l| l.starts_with("slot:work") && l.contains("login idle ~40d")),
        "{text}"
    );
}

/// Every swapdex release restarts the proxy, and the proxy exited on SIGTERM at
/// once: every response still streaming through it was cut, and each running
/// Claude session showed "API Error: Connection lost mid-response". On one
/// machine the error appeared minutes after almost every release for two months.
/// Stopping now finishes the responses already streaming, and a request that
/// arrives meanwhile is told to retry instead of being started.
#[test]
fn stopping_the_proxy_finishes_the_responses_already_streaming() {
    use std::io::Write as _;
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "aaaa1111", "AT-SLOT", true);

    // An upstream whose response arrives in two parts, the second one when the
    // test asks for it.
    let finish = Arc::new(AtomicBool::new(false));
    let go = finish.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let go = go.clone();
            std::thread::spawn(move || {
                let _ = read_http_request(&mut stream);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
                );
                let _ = stream.write_all(b"6\r\nfirst \r\n");
                let _ = stream.flush();
                wait_until("the test let the stream finish", || {
                    go.load(Ordering::SeqCst)
                });
                let _ = stream.write_all(b"6\r\nsecond\r\n0\r\n\r\n");
                let _ = stream.flush();
            });
        }
    });

    let (child, port) = start_proxy(root.path(), &upstream, &[]);
    let pid = child.id() as libc::pid_t;
    let child = ReapedChild::new(child);

    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let body = "{\"model\":\"x\"}";
    write!(
        client,
        "POST /v1/messages HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&got).contains("first") {
        let n = std::io::Read::read(&mut client, &mut buf).unwrap();
        assert!(n > 0, "the stream closed before its first part");
        got.extend_from_slice(&buf[..n]);
    }

    let marker = root.path().join(".local/share/swapdex/proxy");
    assert!(marker.exists(), "the proxy announces itself");
    unsafe { libc::kill(pid, libc::SIGTERM) };
    wait_until("the stop began", || is_stopping(&marker));

    // A request that arrives while the proxy stops is turned away, retryably.
    let mut late = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    late.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(
        late,
        "POST /v1/messages HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    let _ = std::io::Read::read_to_string(&mut late, &mut answer);
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert!(
        answer.to_ascii_lowercase().contains("retry-after: 1"),
        "{answer}"
    );
    finish.store(true, Ordering::SeqCst);

    loop {
        match std::io::Read::read(&mut client, &mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(error) => panic!("the stream broke: {error}"),
        }
        if String::from_utf8_lossy(&got).contains("0\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&got);
    assert!(text.contains("second"), "the response was cut: {text}");

    let mut child = child;
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.0.as_mut().unwrap().try_wait().unwrap() {
            break status;
        }
        assert!(
            // Well under the minute after which it gives up waiting anyway.
            started.elapsed() < std::time::Duration::from_secs(30),
            "the proxy kept running after its last response"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(!status.success(), "it still exits as a stopped process");
}

/// Codex does not ride out a refusal the way Claude Code does: it retries a
/// 503 a few times within seconds and then shows "unexpected status 503 ...
/// swapdex proxy is restarting", while the drain lasts up to a minute. So the
/// Codex proxy keeps answering new requests while it stops; only Claude's
/// are turned away to be retried.
#[test]
fn a_stopping_codex_proxy_still_answers_new_requests() {
    use std::io::Write as _;
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "codex-work",
        "AT-WORK",
        "acct-work",
        true,
    );

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    // The first turn streams until the test has its answer; the rest at once.
    let finish_first = Arc::new(AtomicBool::new(false));
    let hold = finish_first.clone();
    std::thread::spawn(move || {
        for (turn, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { continue };
            let hold = hold.clone();
            std::thread::spawn(move || {
                let _ = read_http_request(&mut stream);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
                );
                let _ = stream.write_all(b"6\r\nfirst \r\n");
                let _ = stream.flush();
                if turn == 0 {
                    wait_until("the test let the first turn finish", || {
                        hold.load(Ordering::SeqCst)
                    });
                }
                let _ = stream.write_all(b"6\r\nsecond\r\n0\r\n\r\n");
                let _ = stream.flush();
            });
        }
    });

    let (child, port) = start_codex_proxy(root.path(), &upstream, &[]);
    let pid = child.id() as libc::pid_t;
    let _child = ReapedChild::new(child);

    // One turn streaming, so the proxy has something to finish.
    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(90)))
        .unwrap();
    let body = "{\"input\":[]}";
    write!(
        client,
        "POST /v1/responses HTTP/1.1\r\nhost: x\r\nauthorization: Bearer CLIENT-TOKEN\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&got).contains("first") {
        let n = std::io::Read::read(&mut client, &mut buf).unwrap();
        assert!(n > 0, "the stream closed before its first part");
        got.extend_from_slice(&buf[..n]);
    }

    // The marker goes when the stop begins, and the stream above keeps the
    // proxy from ending it.
    let marker = root.path().join(".local/share/swapdex/proxy-codex");
    assert!(marker.exists(), "the proxy announces itself");
    unsafe { libc::kill(pid, libc::SIGTERM) };
    wait_until("the stop began", || is_stopping(&marker));

    let (status, answer) = post_codex_turn(port);
    finish_first.store(true, Ordering::SeqCst);
    assert_eq!(
        status, 200,
        "a Codex turn during the stop was refused: {answer}"
    );
}

/// A request still uploading its body counts as in flight. The counter went up
/// only once the body had arrived, so a stop that found nothing else running
/// exited while the request was being read and cut it.
#[test]
fn a_request_still_uploading_keeps_a_stopping_proxy_alive() {
    use std::io::Write as _;
    let root = tempfile::tempdir().unwrap();
    seed_codex_slot(
        root.path(),
        "work",
        "codex-work",
        "AT-WORK",
        "acct-work",
        true,
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = read_http_request(&mut stream);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}",
            );
        }
    });

    let (child, port) = start_codex_proxy(root.path(), &upstream, &[]);
    let pid = child.id() as libc::pid_t;
    let mut child = ReapedChild::new(child);

    let body = "{\"input\":[],\"x\":1}";
    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(90)))
        .unwrap();
    write!(
        client,
        "POST /v1/responses HTTP/1.1\r\nhost: x\r\nauthorization: Bearer CLIENT-TOKEN\r\ncontent-type: application/json\r\nexpect: 100-continue\r\ncontent-length: {}\r\n\r\n{}",
        body.len(),
        &body[..5]
    )
    .unwrap();
    client.flush().unwrap();
    // "100 Continue" is sent once the proxy waits for the rest of the body.
    let mut interim = [0u8; 25];
    std::io::Read::read_exact(&mut client, &mut interim).unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");

    let marker = root.path().join(".local/share/swapdex/proxy-codex");
    unsafe { libc::kill(pid, libc::SIGTERM) };
    wait_until("the stop began", || is_stopping(&marker));
    // Time in which a proxy that sees nothing in flight would be gone.
    std::thread::sleep(std::time::Duration::from_millis(400));
    assert!(
        child.0.as_mut().unwrap().try_wait().unwrap().is_none(),
        "the proxy exited while a request was still uploading"
    );

    client.write_all(&body.as_bytes()[5..]).unwrap();
    let mut answer = String::new();
    let _ = std::io::Read::read_to_string(&mut client, &mut answer);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

/// A proxy that finds the port held by another swapdex proxy for its tool asks
/// that one to stop and takes the port. The stopping one now finishes the
/// responses it is streaming first, which outlasted the taker's two-second
/// retry: the taker gave up, and under a supervisor kept restarting into it.
#[test]
fn taking_over_the_port_waits_for_the_holder_to_finish_streaming() {
    use std::io::{BufRead as _, Write as _};
    let root = tempfile::tempdir().unwrap();
    seed_slot(root.path(), "work", "aaaa1111", "AT-SLOT", true);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    let finish = Arc::new(AtomicBool::new(false));
    let go = finish.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let go = go.clone();
            std::thread::spawn(move || {
                let _ = read_http_request(&mut stream);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n6\r\nfirst \r\n",
                );
                let _ = stream.flush();
                wait_until("the test let the stream finish", || {
                    go.load(Ordering::SeqCst)
                });
                let _ = stream.write_all(b"6\r\nsecond\r\n0\r\n\r\n");
            });
        }
    });
    let (mut holder, port) = start_proxy(root.path(), &upstream, &[]);
    let holder_pid = holder.id() as i32;
    // Reaped as soon as it exits, as a supervisor would: an unreaped child stays
    // a zombie, and a zombie still answers "alive" to the taker's check.
    std::thread::spawn(move || {
        let _ = holder.wait();
    });

    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let body = "{\"model\":\"x\"}";
    write!(
        client,
        "POST /v1/messages HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&got).contains("first") {
        let n = std::io::Read::read(&mut client, &mut buf).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&buf[..n]);
    }

    let taker = Command::new(bin())
        .args(["proxy", "--port", &port.to_string()])
        .env("SWAPDEX_ROOT", root.path())
        .env("SWAPDEX_UPSTREAM", &upstream)
        .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
        .env("SWAPDEX_CURL", "/bin/false")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut taker = ReapedChild::new(taker);
    let stdout = taker.0.as_mut().unwrap().stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            let _ = tx.send(line);
        }
    });

    // The marker names the taker once it has signalled the holder. From there the
    // stream outlasts the two seconds a take-over used to try for.
    let paths = swapdex::paths::Paths::rooted(root.path());
    wait_until("the taker asked the holder to stop", || {
        swapdex::proxy::running_proxy_for(&paths, "claude-code")
            .is_some_and(|(pid, _, _)| pid != holder_pid)
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    finish.store(true, Ordering::SeqCst);
    loop {
        match std::io::Read::read(&mut client, &mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(error) => panic!("the stream broke: {error}"),
        }
        if String::from_utf8_lossy(&got).contains("0\r\n\r\n") {
            break;
        }
    }
    assert!(
        String::from_utf8_lossy(&got).contains("second"),
        "the holder's response was cut: {}",
        String::from_utf8_lossy(&got)
    );

    // Under the minute after which a holder lets go whatever it still counts.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut said = Vec::new();
    while std::time::Instant::now() < deadline {
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(line) if line.contains("listening on") => return,
            Ok(line) => said.push(line),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
    }
    panic!("the taker never took the port: {said:?}");
}

/// An account on its 1-year token cannot be measured: the usage endpoint
/// refuses a token without `user:profile`. The responses it serves state its
/// windows anyway, as fractions, and those are its reading.
#[test]
fn an_account_on_its_1_year_token_is_measured_from_the_turns_it_serves() {
    let root = tempfile::tempdir().unwrap();
    let token = "sk-ant-oat01-LONGLIVEDTESTTOKENxxxxxxxxxxxxxxxxxxxxxxxxxx";
    seed_slot(root.path(), "solo", "aaaa1111", token, true);
    let slot = root.path().join(".local/share/swapdex/slots/aaaa1111");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    for (file, value) in [
        (
            ".credentials.json",
            serde_json::json!({"claudeAiOauth": {"accessToken": token, "refreshToken": null,
                "expiresAt": null, "scopes": ["user:inference"]}}),
        ),
        (
            ".swapdex-long-token.json",
            serde_json::json!({"version": 1, "token": token, "saved_at_ms": now * 1000}),
        ),
    ] {
        let path = slot.join(file);
        std::fs::write(&path, value.to_string()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (hour, week) = ((now + 3600).to_string(), (now + 86_400).to_string());
    let upstream = ControlledUpstream::start(move |mut request| {
        let mut body = Vec::new();
        request.as_reader().read_to_end(&mut body).ok();
        let mut response = tiny_http::Response::from_string("{\"ok\":true}");
        for (name, value) in [
            ("anthropic-ratelimit-unified-status", "allowed"),
            ("anthropic-ratelimit-unified-5h-utilization", "0.42"),
            ("anthropic-ratelimit-unified-5h-reset", hour.as_str()),
            ("anthropic-ratelimit-unified-7d-utilization", "0.17"),
            ("anthropic-ratelimit-unified-7d-reset", week.as_str()),
        ] {
            response = response.with_header(
                tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap(),
            );
        }
        let _ = request.respond(response);
    });
    let (proxy, port) = start_proxy(root.path(), upstream.url(), &[]);
    let proxy = ReapedChild::new(proxy);
    let body = post_through(port, "{\"turn\":1}");
    assert!(body.contains("\"ok\":true"), "{body}");

    let cache = root.path().join(".local/share/swapdex/quota-cache.json");
    let started = std::time::Instant::now();
    let entry = loop {
        let entry = std::fs::read(&cache)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .map(|v| v["solo"].clone())
            .unwrap_or_default();
        if entry["five_h"].is_number() || started.elapsed() > std::time::Duration::from_secs(5) {
            break entry;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let log = proxy.stop_with_stdout();
    assert_eq!(entry["five_h"], 42.0, "{entry}\n{log}");
    assert_eq!(entry["seven_d"], 17.0, "{entry}\n{log}");
    assert_eq!(entry["five_h_reset"], now + 3600, "{entry}");
    assert!(
        !log.contains("solo (could not reach the endpoint)"),
        "the usage endpoint was asked about a token it refuses:\n{log}"
    );
}
