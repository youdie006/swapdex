//! Which account a turn goes to, and which model it asks for there, while accounts run
//! out of a window or of a single model.
//!
//! The rules, for any order of events:
//! 1. A turn fails only if no account could have served it, with the model the client
//!    asked for or with the fallback.
//! 2. The fallback is asked for only while no account can serve the client's model.
//! 3. A refusal is not run into twice before it ends, unless nothing else is left.

mod common;
use common::executable;

use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// To play the same scripts against another build.
fn bin() -> String {
    std::env::var("SWAPDEX_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_swapdex").into())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

const FAR: i64 = 100_000;
const FABLE: &str = "claude-fable-5-1";
const OPUS: &str = "claude-opus-5-5";
const HAIKU: &str = "claude-haiku-4-5";

/// What the provider will serve. A window is closed until the second named.
#[derive(Default)]
struct Provider {
    week: BTreeMap<String, i64>,
    model: BTreeMap<(String, String), i64>,
    /// Asked for one of these, it calls the request malformed.
    unknown: BTreeSet<String>,
    /// An account whose plan does not have the model.
    lacks: BTreeSet<(String, String)>,
    /// What an account answers next, whatever it is asked.
    once: BTreeMap<String, u16>,
    /// Its refusals name the limit they turn on, and no window.
    terse: bool,
    /// Refuses these without a word, and without asking to be tried again.
    bare: BTreeSet<(String, String)>,
    /// Extra usage is on for these: they serve past a closed window, for money.
    extra: BTreeSet<String>,
    /// Their logins are not accepted.
    revoked: BTreeSet<String>,
    /// These are told to come back later, each time.
    busy: BTreeSet<String>,
    /// A request that names this account is malformed.
    names: Option<String>,
    /// These take five seconds to answer.
    slow: BTreeSet<String>,
    /// The connection ends without an answer to these.
    hangs_up: BTreeSet<String>,
    asked: Vec<(String, String, u16)>,
}

impl Provider {
    fn serves(&self, account: &str, model: &str) -> bool {
        let open = |until: Option<&i64>| until.is_none_or(|until| now() >= *until);
        let one = (account.to_string(), model.to_string());
        open(self.week.get(account)) && open(self.model.get(&one))
    }

    fn answer(&mut self, account: &str, model: &str) -> (u16, Vec<(String, String)>) {
        let week = self.week.get(account).copied().unwrap_or(0);
        let one = (account.to_string(), model.to_string());
        let own = self.model.get(&one).copied().unwrap_or(0);
        if self.revoked.contains(account) {
            self.asked.push((one.0, one.1, 401));
            return (401, Vec::new());
        }
        let busy = self.busy.contains(account).then_some(529);
        if let Some(status) = busy.or_else(|| self.once.remove(account)) {
            self.asked.push((one.0, one.1, status));
            return (status, Vec::new());
        }
        let status = if self.unknown.contains(model) {
            400
        } else if self.lacks.contains(&one) {
            404
        } else if self.bare.contains(&one) {
            self.asked.push((one.0, one.1, 429));
            return (429, Vec::new());
        } else if self.serves(account, model) || self.extra.contains(account) {
            200
        } else {
            429
        };
        let word = |closed: bool| if closed { "rejected" } else { "allowed" }.to_string();
        let mut said = vec![
            ("status", word(status == 429)),
            ("7d-status", word(week > now())),
            (
                "7d-reset",
                if week > now() { week } else { now() + FAR }.to_string(),
            ),
        ];
        if self.terse && status == 429 {
            said = vec![
                ("status", "rejected".into()),
                ("representative-claim", "seven_day_overage_included".into()),
                ("reset", own.max(week).to_string()),
            ];
        }
        // Only an answer about the model speaks of its window.
        if own > 0 && !(self.terse && status == 429) {
            said.push(("7d_oi-status", word(own > now())));
            said.push(("7d_oi-reset", own.max(now() + 1).to_string()));
        }
        self.asked
            .push((account.to_string(), model.to_string(), status));
        let said = said
            .into_iter()
            .map(|(name, value)| (format!("anthropic-ratelimit-unified-{name}"), value))
            .collect();
        (status, said)
    }
}

/// Give the slot a login whose access token is good for so many seconds.
fn sign_in(dir: &std::path::Path, name: &str, seconds: i64) {
    let login = serde_json::json!({"claudeAiOauth": {
        "accessToken": format!("AT-{name}"),
        "refreshToken": format!("RT-{name}"),
        "expiresAt": (now() + seconds) * 1000,
        "refreshTokenExpiresAt": (now() + 20 * FAR) * 1000,
    }});
    std::fs::write(dir.join(".credentials.json"), login.to_string()).unwrap();
}

/// Past the end of its sign-in: nothing renews it.
fn sign_out(dir: &std::path::Path, name: &str) {
    sign_in(dir, name, -100);
    let file = dir.join(".credentials.json");
    let mut login: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    login["claudeAiOauth"]["refreshTokenExpiresAt"] = ((now() - 50) * 1000).into();
    std::fs::write(file, login.to_string()).unwrap();
}

struct Rig {
    root: tempfile::TempDir,
    provider: Arc<Mutex<Provider>>,
    proxy: Child,
    port: u16,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.proxy.kill().ok();
        self.proxy.wait().ok();
    }
}

impl Rig {
    /// The first of `names` is the account the user chose.
    fn new(names: &[&str], settings: serde_json::Value, readings: &[(&str, f64)]) -> Rig {
        Rig::with(names, settings, readings, &[])
    }

    fn with(
        names: &[&str],
        settings: serde_json::Value,
        readings: &[(&str, f64)],
        env: &[(&str, &str)],
    ) -> Rig {
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join(".local/share/swapdex");
        let mut slots = Vec::new();
        for name in names {
            let dir = store.join("slots").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            sign_in(&dir, name, FAR);
            std::fs::write(
                dir.join(".claude.json"),
                format!(
                    r#"{{"oauthAccount":{{"accountUuid":"uuid-of-{name}","emailAddress":"{name}@example.com"}}}}"#
                ),
            )
            .unwrap();
            slots.push(serde_json::json!({
                "name": name, "id": name, "config_dir": dir, "adopted": false
            }));
        }
        std::fs::write(
            store.join("slots.json"),
            serde_json::to_vec(&slots).unwrap(),
        )
        .unwrap();
        std::fs::write(store.join("settings.json"), settings.to_string()).unwrap();
        let readings: serde_json::Map<String, serde_json::Value> = readings
            .iter()
            .map(|(name, used)| {
                let reading = serde_json::json!({
                    "seven_d": used, "seven_d_reset": now() + FAR, "at": now()
                });
                (name.to_string(), reading)
            })
            .collect();
        std::fs::write(
            store.join("quota-cache.json"),
            serde_json::to_vec(&readings).unwrap(),
        )
        .unwrap();
        std::fs::write(
            store.join("active-claude"),
            store
                .join("slots")
                .join(names[0])
                .to_string_lossy()
                .as_bytes(),
        )
        .unwrap();
        // Chosen an hour ago: the readings are newer than that.
        std::fs::File::open(store.join("active-claude"))
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();

        // The login server renews everybody. Nothing answers for the usage endpoint.
        let curl = root.path().join("curl");
        executable(&curl, "#!/bin/sh\nname=$(sed -n 's/.*RT-\\([a-z]\\).*/\\1/p' | head -1)\n[ -n \"$name\" ] || exit 7\n\
             printf '{\"access_token\":\"AT-%s\",\"refresh_token\":\"RT-%s\",\"expires_in\":28800}\\n200' $name $name\n");

        let provider = Arc::new(Mutex::new(Provider::default()));
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let upstream = server.server_addr().to_ip().unwrap().port();
        for _ in 0..4 {
            let (server, provider) = (server.clone(), provider.clone());
            std::thread::spawn(move || {
                for mut request in server.incoming_requests() {
                    let mut body = String::new();
                    request.as_reader().read_to_string(&mut body).ok();
                    let account = request
                        .headers()
                        .iter()
                        .find(|header| header.field.equiv("authorization"))
                        .and_then(|header| header.value.as_str().strip_prefix("Bearer AT-"))
                        .unwrap_or("nobody")
                        .to_string();
                    let named = provider.lock().unwrap().names.clone();
                    if named.is_some_and(|named| body.contains(&named)) {
                        let answer = tiny_http::Response::from_string("{}").with_status_code(400);
                        let _ = request.respond(answer);
                        continue;
                    }
                    let body: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                    let model = body["model"].as_str().unwrap_or_default().to_string();
                    if provider.lock().unwrap().slow.contains(&account) {
                        std::thread::sleep(Duration::from_secs(5));
                    }
                    if provider.lock().unwrap().hangs_up.contains(&account) {
                        // Nothing that HTTP knows, which ends it for the proxy as well.
                        let mut writer = request.into_writer();
                        writer.write_all(b"\r\nnone\r\n\r\n").ok();
                        writer.flush().ok();
                        drop(writer);
                        continue;
                    }
                    let (status, said) = provider.lock().unwrap().answer(&account, &model);
                    let text = serde_json::json!({"account": account, "model": model});
                    let mut answer =
                        tiny_http::Response::from_string(text.to_string()).with_status_code(status);
                    for (name, value) in said {
                        let header = tiny_http::Header::from_bytes(name, value).unwrap();
                        answer.add_header(header);
                    }
                    let _ = request.respond(answer);
                }
            });
        }

        let mut proxy = Command::new(bin())
            .args(["proxy", "--port", "0"])
            .args((settings["proxy_auto"] != false).then_some("--auto"))
            .env("SWAPDEX_ROOT", root.path())
            .env("HOME", root.path())
            .env("SWAPDEX_UPSTREAM", format!("http://127.0.0.1:{upstream}"))
            .env("SWAPDEX_OAUTH_URL", "http://127.0.0.1:1/oauth/token")
            .env("SWAPDEX_CURL", &curl)
            .envs(env.iter().copied())
            .stdout(Stdio::from(
                std::fs::File::create(root.path().join("log")).unwrap(),
            ))
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let port = loop {
            let log = std::fs::read_to_string(root.path().join("log")).unwrap_or_default();
            let said = log.split("127.0.0.1:").nth(1).map(|rest| {
                rest.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
            });
            if let Some(port) = said.and_then(|port| port.parse().ok()) {
                break port;
            }
            if proxy.try_wait().unwrap().is_some() || std::time::Instant::now() > deadline {
                proxy.kill().ok();
                panic!("the proxy did not start: {log}");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        Rig {
            root,
            provider,
            proxy,
            port,
        }
    }

    fn next_answer(&self, name: &str, status: u16) {
        let mut provider = self.provider.lock().unwrap();
        provider.once.insert(name.into(), status);
    }

    fn slot(&self, name: &str) -> std::path::PathBuf {
        let slots = self.root.path().join(".local/share/swapdex/slots");
        slots.join(name)
    }

    /// What is on file about the accounts' next resets.
    fn knows(&self, resets: serde_json::Value) {
        let file = self
            .root
            .path()
            .join(".local/share/swapdex/quota-cache.json");
        std::fs::write(file, resets.to_string()).unwrap();
    }

    fn wait_for_the_hold(&self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !self.log().contains("; holding ") {
            assert!(std::time::Instant::now() < deadline, "{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.root.path().join("log")).unwrap_or_default()
    }

    /// The status a turn came back with, and the account and model that served it.
    fn turn(&self, model: &str) -> (u16, String, String) {
        self.post("/v1/messages", model)
    }

    fn post(&self, path: &str, model: &str) -> (u16, String, String) {
        self.send(path, &serde_json::json!({"model": model, "messages": []}))
    }

    fn send(&self, path: &str, body: &serde_json::Value) -> (u16, String, String) {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into();
        let mut answer = agent
            .post(format!("http://127.0.0.1:{}{path}", self.port))
            .header("authorization", "Bearer CLIENT-TOKEN")
            .header("content-type", "application/json")
            .send(body.to_string())
            .expect("the proxy answers");
        let status = answer.status().as_u16();
        let body = answer.body_mut().read_to_string().unwrap();
        let body: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        let field = |name: &str| body[name].as_str().unwrap_or_default().to_string();
        (status, field("account"), field("model"))
    }

    fn served(&self, model: &str) -> String {
        let (status, account, model) = self.turn(model);
        format!("{status} {account} {model}")
    }

    fn serve(&self, name: &str) {
        self.run(&["serve", name]);
    }

    fn run(&self, args: &[&str]) {
        let done = Command::new(bin())
            .args(args)
            .env("SWAPDEX_ROOT", self.root.path())
            .env("HOME", self.root.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(done.success());
    }

    fn close_week(&self, name: &str, seconds: i64) {
        let mut provider = self.provider.lock().unwrap();
        provider.week.insert(name.into(), now() + seconds);
    }

    fn close_model(&self, name: &str, model: &str, seconds: i64) {
        let mut provider = self.provider.lock().unwrap();
        provider
            .model
            .insert((name.into(), model.into()), now() + seconds);
    }

    fn asked(&self) -> Vec<String> {
        let asked = std::mem::take(&mut self.provider.lock().unwrap().asked);
        asked
            .into_iter()
            .map(|(account, model, status)| format!("{status} {account} {model}"))
            .collect()
    }
}

/// As reported: `a` is out of one model, then `b` out of its week. A turn for another
/// model came back with a 429, and `a` was never asked.
#[test]
fn an_account_that_is_out_of_one_model_goes_on_serving_the_others() {
    let rig = Rig::new(&["a", "b"], serde_json::json!({}), &[]);
    rig.close_model("a", FABLE, FAR);
    assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"));
    rig.close_week("b", FAR);
    assert_eq!(rig.served(OPUS), format!("200 a {OPUS}"), "{}", rig.log());
    // Nobody can serve that one, and no other was allowed.
    assert_eq!(rig.turn(FABLE).0, 429);
    rig.asked();
    assert_eq!(rig.served(OPUS), format!("200 a {OPUS}"));
    assert_eq!(rig.asked(), [format!("200 a {OPUS}")]);
}

/// The fallback model goes to an account that can serve it, chosen or not, within the
/// turn that finds out.
#[test]
fn the_fallback_model_is_asked_of_whoever_can_serve_it() {
    let cheaper = serde_json::json!({"fallback_model": HAIKU});
    let rig = Rig::new(&["a", "b"], cheaper, &[]);
    rig.close_week("a", FAR);
    rig.close_model("b", FABLE, FAR);
    for _ in 0..3 {
        assert_eq!(rig.served(FABLE), format!("200 b {HAIKU}"), "{}", rig.log());
    }
    let asked = rig.asked();
    let refused = [format!("429 a {FABLE}"), format!("429 b {FABLE}")];
    assert_eq!(asked[..2], refused, "each once");
    assert_eq!(asked[2..], vec![format!("200 b {HAIKU}"); 3]);
    assert_eq!(rig.log().matches("asking for").count(), 1, "{}", rig.log());
    // Another model is not touched by any of this.
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
}

/// It went on for good: after an account was back, until the proxy restarted.
#[test]
fn the_clients_model_is_asked_for_again_once_somebody_can_serve_it() {
    let cheaper = serde_json::json!({"fallback_model": HAIKU});
    let rig = Rig::new(&["a", "b"], cheaper, &[]);
    rig.close_model("a", FABLE, FAR);
    rig.close_week("b", 3);
    assert_eq!(rig.served(FABLE), format!("200 a {HAIKU}"), "{}", rig.log());
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"), "{}", rig.log());
    // Reset by hand, which no reading tells: naming the account does.
    rig.provider.lock().unwrap().model.clear();
    rig.serve("a");
    assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"), "{}", rig.log());
}

/// With a threshold set, a reading with room ended the fallback after one turn: the
/// refused model was asked for again on every second one.
#[test]
fn a_reading_with_room_says_nothing_about_a_refused_model() {
    let settings = serde_json::json!({"fallback_model": HAIKU, "proxy_threshold": 0.9});
    let rig = Rig::new(&["a"], settings, &[("a", 40.0)]);
    rig.close_model("a", FABLE, FAR);
    for _ in 0..4 {
        assert_eq!(rig.served(FABLE), format!("200 a {HAIKU}"), "{}", rig.log());
    }
    assert_eq!(rig.asked()[0], format!("429 a {FABLE}"));
    assert_eq!(rig.asked().len(), 0);
}

/// Past the threshold everywhere, the fallback saves what is left. One account below
/// it, and the client gets what it asked for.
#[test]
fn the_threshold_asks_for_the_fallback_only_when_everybody_is_past_it() {
    let settings = serde_json::json!({"fallback_model": HAIKU, "proxy_threshold": 0.9});
    for (b, model) in [(95.0, HAIKU), (89.0, FABLE)] {
        let rig = Rig::new(&["a", "b"], settings.clone(), &[("a", 92.0), ("b", b)]);
        // Three points of room are not worth throwing the prompt cache away for.
        assert_eq!(rig.served(FABLE), format!("200 a {model}"), "{}", rig.log());
    }
    // Refused by one, it goes to nobody past the threshold while there is a fallback.
    let rig = Rig::new(&["a", "b"], settings, &[("a", 20.0), ("b", 95.0)]);
    rig.close_model("a", FABLE, FAR);
    for _ in 0..2 {
        assert_eq!(rig.served(FABLE), format!("200 a {HAIKU}"), "{}", rig.log());
    }
    // And without one it is served as long as anybody serves it.
    let settings = serde_json::json!({"proxy_threshold": 0.9});
    let rig = Rig::new(&["a", "b"], settings, &[("a", 20.0), ("b", 95.0)]);
    rig.close_model("a", FABLE, FAR);
    assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"), "{}", rig.log());
}

/// An account nobody can sign in to is no reason to spend what the threshold saves.
#[test]
fn a_signed_out_account_does_not_keep_the_fallback_away() {
    let settings = serde_json::json!({"fallback_model": HAIKU, "proxy_threshold": 0.9});
    for readings in [&[("a", 92.0)][..], &[("a", 92.0), ("b", 89.0)]] {
        let rig = Rig::new(&["a", "b"], settings.clone(), readings);
        sign_out(&rig.slot("b"), "b");
        for _ in 0..2 {
            assert_eq!(rig.served(FABLE), format!("200 a {HAIKU}"), "{}", rig.log());
        }
    }
    // One that is there and was never measured takes the turn as it was asked.
    let rig = Rig::new(&["a", "b"], settings, &[("a", 92.0)]);
    for _ in 0..2 {
        assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"), "{}", rig.log());
    }
    let said = "a is near its limit - turns go to b";
    assert_eq!(rig.log().matches(said).count(), 1, "{}", rig.log());
    assert!(!rig.log().contains("staying on a"), "{}", rig.log());
}

/// Extra usage costs money. What is included goes first, and with a threshold set the
/// fallback as well: past its window, an account is past the threshold.
#[test]
fn what_is_included_goes_before_extra_usage() {
    let settings = serde_json::json!({"fallback_model": HAIKU, "proxy_threshold": 0.9});
    let rig = Rig::new(&["a", "b"], settings, &[("a", 92.0), ("b", 20.0)]);
    rig.provider.lock().unwrap().extra.insert("b".into());
    rig.close_model("b", FABLE, FAR);
    assert_eq!(rig.turn(FABLE).0, 200);
    for _ in 0..3 {
        let (status, _, model) = rig.turn(FABLE);
        assert_eq!((status, model.as_str()), (200, HAIKU), "{}", rig.log());
    }
    let said = format!("every account that has {FABLE} left is past the threshold");
    assert!(rig.log().contains(&said), "{}", rig.log());
    // With nobody who has it included, extra usage is what serves the model.
    let settings = serde_json::json!({"fallback_model": HAIKU, "proxy_threshold": 0.9});
    let rig = Rig::new(&["a"], settings, &[("a", 62.0)]);
    rig.provider.lock().unwrap().extra.insert("a".into());
    rig.close_model("a", FABLE, FAR);
    for _ in 0..3 {
        assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"), "{}", rig.log());
    }
    let cheaper = serde_json::json!({"fallback_model": HAIKU});
    let rig = Rig::new(&["a", "b"], cheaper, &[]);
    rig.provider.lock().unwrap().extra.insert("a".into());
    rig.close_model("a", FABLE, FAR);
    rig.close_model("b", FABLE, FAR);
    assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"));
    for _ in 0..2 {
        assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"), "{}", rig.log());
    }
    let log = rig.log();
    assert!(!log.contains("a refuses"), "it served every one: {log}");
}

/// Paused is paused: the proxy does not go back to it, however the others do.
#[test]
fn turns_do_not_go_back_to_an_account_that_was_paused() {
    for settings in [
        serde_json::json!({}),
        serde_json::json!({"fallback_model": HAIKU}),
    ] {
        let rig = Rig::new(&["a", "b"], settings.clone(), &[]);
        rig.close_model("a", FABLE, FAR);
        assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"));
        let mut settings = settings;
        settings["disabled"] = serde_json::json!(["a"]);
        let file = rig.root.path().join(".local/share/swapdex/settings.json");
        std::fs::write(file, settings.to_string()).unwrap();
        rig.close_week("b", 3);
        rig.asked();
        assert_eq!(rig.turn(OPUS).0, 429, "{}", rig.log());
        assert!(!rig.asked().iter().any(|one| one.contains(" a ")));
        std::thread::sleep(Duration::from_secs(4));
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
    }
}

/// Two models with two stand-ins: "a is benched - turns go to ..." was logged each time
/// that turns for the one followed turns for the other.
#[test]
fn where_the_turns_go_is_said_once_for_each_model() {
    let settings = serde_json::json!({"disabled": ["b"]});
    let rig = Rig::new(&["a", "b", "c"], settings, &[("b", 10.0), ("c", 30.0)]);
    sign_out(&rig.slot("a"), "a");
    assert_eq!(rig.served(HAIKU), format!("200 c {HAIKU}"));
    let file = rig.root.path().join(".local/share/swapdex/settings.json");
    std::fs::write(file, "{}").unwrap();
    for _ in 0..3 {
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
        assert_eq!(rig.served(HAIKU), format!("200 c {HAIKU}"));
    }
    let said = [
        "a is benched - turns go to c until it comes back".to_string(),
        format!("a is benched - turns for {OPUS} go to b until it comes back"),
    ];
    let log = rig.log();
    let lines: Vec<&str> = log.lines().filter(|l| l.contains("is benched")).collect();
    assert_eq!(lines, said, "{log}");
}

/// `chosen` is out of its week, so that the proxy has moved the turns to `on` by itself, and
/// the user pauses that one.
fn paused_while_it_has_the_turns(others: &[&str], env: &[(&str, &str)]) -> Rig {
    let names = [&["chosen", "on"][..], others].concat();
    let mut readings = vec![("chosen", 5.0), ("on", 10.0)];
    readings.extend(others.iter().map(|name| (*name, 30.0)));
    let rig = Rig::with(&names, serde_json::json!({}), &readings, env);
    rig.close_week("chosen", FAR);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    rig.run(&["pause", "on"]);
    rig
}

/// The turns went on there until its token lapsed or it refused, hours later.
#[test]
fn a_pause_moves_the_turns_that_the_proxy_had_moved_there() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    for model in [OPUS, HAIKU, OPUS] {
        assert_eq!(rig.served(model), format!("200 b {model}"), "{}", rig.log());
    }
    // What goes on beside the turns goes where they are.
    let (_, account, _) = rig.post("/v1/messages/count_tokens", OPUS);
    assert_eq!(account, "b");
    // It serves what nobody else can, as it did before.
    rig.close_model("b", OPUS, FAR);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    assert_eq!(rig.served(HAIKU), format!("200 b {HAIKU}"), "{}", rig.log());
    // Also once it has refused another model.
    rig.close_model("on", FABLE, FAR);
    rig.close_model("b", FABLE, FAR);
    assert!(rig.served(FABLE).starts_with("429"), "{}", rig.log());
    rig.close_week("b", FAR);
    for model in [HAIKU, OPUS] {
        let got = rig.served(model);
        assert_eq!(got, format!("200 on {model}"), "{}", rig.log());
    }
    // Chosen anew, it is no longer where the turns had been.
    rig.serve("chosen");
    assert!(rig.served(HAIKU).starts_with("429"), "{}", rig.log());
}

/// It is left only for one that has answered. Until then every turn is served, and the
/// others are not asked again and again.
#[test]
fn a_paused_account_goes_on_until_another_one_has_answered() {
    type Set = fn(&Rig);
    let cases: [(&str, Set, usize); 6] = [
        ("out of its week", |rig| rig.close_week("b", FAR), 1),
        ("out of the model", |rig| rig.close_model("b", OPUS, FAR), 1),
        (
            "refuses without a word",
            |rig| {
                let mut provider = rig.provider.lock().unwrap();
                provider.bare.insert(("b".into(), OPUS.into()));
            },
            1,
        ),
        (
            "does not have the model",
            |rig| {
                let mut provider = rig.provider.lock().unwrap();
                provider.lacks.insert(("b".into(), OPUS.into()));
            },
            1,
        ),
        (
            "is not accepted",
            |rig| {
                rig.provider.lock().unwrap().revoked.insert("b".into());
            },
            1,
        ),
        ("is signed out", |rig| sign_out(&rig.slot("b"), "b"), 0),
    ];
    for (what, set, asked) in cases {
        let rig = paused_while_it_has_the_turns(&["b"], &[]);
        set(&rig);
        for _ in 0..4 {
            let got = rig.served(OPUS);
            assert_eq!(got, format!("200 on {OPUS}"), "{what}: {}", rig.log());
        }
        let all = rig.asked();
        let times = all.iter().filter(|a| a.contains(" b ")).count();
        assert_eq!(times, asked, "{what}: {all:?}");
    }
}

/// The other one is paused as well. The turns are still with the first, as if nobody had
/// taken any off it.
#[test]
fn turns_go_on_with_the_paused_account_whoever_has_taken_them_off_it() {
    let rig = paused_while_it_has_the_turns(&["b", "c"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.run(&["pause", "b"]);
    assert_eq!(rig.served(OPUS), format!("200 c {OPUS}"), "{}", rig.log());
    // Neither has a model that the first one has.
    for name in ["b", "c"] {
        let one = (name.to_string(), FABLE.to_string());
        rig.provider.lock().unwrap().lacks.insert(one);
    }
    for _ in 0..3 {
        assert_eq!(
            rig.served(FABLE),
            format!("200 on {FABLE}"),
            "{}",
            rig.log()
        );
        assert_eq!(rig.served(OPUS), format!("200 c {OPUS}"), "{}", rig.log());
    }
    // Resumed, it has its turns.
    rig.run(&["resume", "on"]);
    for model in [FABLE, OPUS] {
        assert_eq!(
            rig.served(model),
            format!("200 on {model}"),
            "{}",
            rig.log()
        );
    }
}

/// It is asked again some time later, and later still after each time that it does not serve.
#[test]
fn an_account_that_did_not_serve_is_asked_again_later() {
    let rig = paused_while_it_has_the_turns(&["b"], &[("SWAPDEX_RELIEF_PAUSE_MS", "1000")]);
    let one = ("b".to_string(), OPUS.to_string());
    rig.provider.lock().unwrap().lacks.insert(one.clone());
    let began = std::time::Instant::now();
    let mut asked = 0;
    while began.elapsed() < Duration::from_millis(5000) {
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
        asked += rig
            .asked()
            .iter()
            .filter(|a| a.starts_with("404 b"))
            .count();
        std::thread::sleep(Duration::from_millis(50));
    }
    // At the start, after one second, and after two more.
    assert_eq!(asked, 3, "{}", rig.log());
    rig.provider.lock().unwrap().lacks.remove(&one);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while rig.served(OPUS) != format!("200 b {OPUS}") {
        assert!(std::time::Instant::now() < deadline, "{}", rig.log());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The one that takes the turns off the paused account is paused as well, and the first is
/// out. Better a paused account than none, but the turns stay where they are.
#[test]
fn one_that_has_taken_the_turns_and_is_paused_is_the_last_resort() {
    for rejected in [false, true] {
        let rig = paused_while_it_has_the_turns(&["b"], &[]);
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
        if rejected {
            // The login server here goes by the first letter.
            let on = ["on", "o"].map(String::from);
            rig.provider.lock().unwrap().revoked.extend(on);
        } else {
            rig.close_week("on", 5);
        }
        rig.run(&["pause", "b"]);
        for model in [OPUS, HAIKU] {
            let got = rig.served(model);
            assert_eq!(got, format!("200 b {model}"), "{}", rig.log());
        }
        // It is waited for when it is busy, like any account that serves.
        rig.next_answer("b", 529);
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
        if !rejected {
            // The first one is back, and the other cannot serve any more.
            std::thread::sleep(Duration::from_secs(5));
            rig.close_week("b", FAR);
            for model in [OPUS, HAIKU, FABLE] {
                let got = rig.served(model);
                assert_eq!(got, format!("200 on {model}"), "{}", rig.log());
            }
            rig.close_week("on", FAR);
            rig.provider.lock().unwrap().week.remove("b");
        }
        // Once the user has chosen another one, it is paused like any other.
        rig.provider.lock().unwrap().week.remove("chosen");
        rig.run(&["use", "chosen"]);
        let got = rig.served(OPUS);
        assert_eq!(got, format!("200 chosen {OPUS}"), "{}", rig.log());
        rig.close_week("chosen", FAR);
        assert!(rig.served(OPUS).starts_with("429"), "{}", rig.log());
    }
    // One that had no turns when it was paused is left alone, as ever.
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    rig.run(&["pause", "b"]);
    rig.close_week("on", FAR);
    for _ in 0..2 {
        assert!(rig.served(OPUS).starts_with("429"), "{}", rig.log());
    }
}

/// Its login lapses after some hours. No turn waits for that, but one of the next has it.
#[test]
fn the_login_of_the_last_resort_is_renewed() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.run(&["pause", "b"]);
    // It has the turns then, and the other one is the last resort.
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    rig.close_week("on", FAR);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
    sign_in(&rig.slot("b"), "b", -1);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while rig.served(OPUS) != format!("200 b {OPUS}") {
        assert!(std::time::Instant::now() < deadline, "{}", rig.log());
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `on` runs out while `b` takes its turns, and nobody notices. Then `b` is paused as well. If
/// the turns had not been offered, they would have moved to `b` before that, and it goes on
/// like any account that has them.
#[test]
fn one_that_is_paused_with_the_last_turn_has_the_turns_if_the_first_is_out() {
    type Set = fn(&Rig);
    let nothing: Set = |_| {};
    let both_out: Set = |rig| {
        sign_out(&rig.slot("chosen"), "chosen");
        sign_out(&rig.slot("on"), "on");
    };
    let model_only: Set = |rig| {
        let mut provider = rig.provider.lock().unwrap();
        provider.week.remove("chosen");
        provider
            .model
            .insert(("chosen".into(), OPUS.into()), now() + FAR);
    };
    let cases: [(&str, Set, Set, &str); 9] = [
        (
            "the first one is signed out, and the chosen one is out of the model",
            |rig| {
                sign_out(&rig.slot("on"), "on");
                let mut provider = rig.provider.lock().unwrap();
                provider.week.remove("chosen");
                provider
                    .model
                    .insert(("chosen".into(), OPUS.into()), now() + FAR);
            },
            nothing,
            OPUS,
        ),
        (
            "the login of the first one cannot be renewed",
            |rig| sign_in(&rig.slot("on"), "on", -1),
            |rig| {
                executable(
                    rig.root.path().join("curl"),
                    "#!/bin/sh\ncat > /dev/null\nprintf '{}\\n503'\n",
                );
            },
            OPUS,
        ),
        (
            "its token is rejected, and a new one is not",
            nothing,
            |rig| {
                let file = rig.slot("b").join(".credentials.json");
                let login = std::fs::read_to_string(&file).unwrap();
                std::fs::write(&file, login.replace("AT-b", "AT-x")).unwrap();
                rig.provider.lock().unwrap().revoked.insert("x".into());
            },
            OPUS,
        ),
        ("nothing else", nothing, nothing, OPUS),
        (
            "the chosen one is out of the model",
            model_only,
            nothing,
            OPUS,
        ),
        (
            "it is out of the model",
            nothing,
            |rig| rig.close_model("b", OPUS, FAR),
            HAIKU,
        ),
        ("both have no login", both_out, nothing, OPUS),
        (
            "its login has lapsed",
            nothing,
            |rig| sign_in(&rig.slot("b"), "b", -1),
            OPUS,
        ),
        (
            "its reset is near",
            nothing,
            |rig| rig.close_week("b", 4),
            OPUS,
        ),
    ];
    for (what, before, after, model) in cases {
        let hold = if what == "its reset is near" { 60 } else { 0 };
        let settings = serde_json::json!({ "fallback_model": HAIKU, "hold_seconds": hold });
        let readings = [("chosen", 5.0), ("on", 10.0), ("b", 30.0)];
        let rig = Rig::new(&["chosen", "on", "b"], settings, &readings);
        rig.close_week("chosen", FAR);
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
        rig.run(&["pause", "on"]);
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
        rig.close_week("on", FAR);
        before(&rig);
        rig.run(&["pause", "b"]);
        after(&rig);
        if what == "its login has lapsed" {
            // No turn waits for the renewal, but one of the next has it.
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while !rig.served(OPUS).starts_with("200") {
                assert!(std::time::Instant::now() < deadline, "{}", rig.log());
            }
        }
        for _ in 0..3 {
            let got = rig.served(OPUS);
            assert_eq!(got, format!("200 b {model}"), "{what}: {}", rig.log());
        }
    }
}

/// The login of the first one has only lapsed, as it does every few hours. It is renewed, and
/// the turns stay there: the other one may cost money by now.
#[test]
fn a_lapsed_login_does_not_hand_the_turns_on() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.run(&["pause", "b"]);
    sign_in(&rig.slot("on"), "on", -1);
    // The login server here goes by the first letter.
    for _ in 0..3 {
        assert_eq!(rig.served(OPUS), format!("200 o {OPUS}"), "{}", rig.log());
    }
}

/// An account serves from extra usage only, and says so with its first answer. It is not
/// offered another turn hours later either, before the reset that it named.
#[test]
fn nobody_is_offered_a_turn_for_money_twice() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    rig.close_week("b", FAR);
    rig.provider.lock().unwrap().extra.insert("b".into());
    for _ in 0..4 {
        rig.served(OPUS);
    }
    let paid = |rig: &Rig| rig.asked().iter().filter(|a| a.contains(" b ")).count();
    assert_eq!(paid(&rig), 1, "{}", rig.log());
    assert!(rig.log().contains("extra usage"), "{}", rig.log());
}

/// What is asked beside the turns goes to it as well, for as long as it has the last one.
#[test]
fn what_comes_beside_the_turns_goes_to_the_last_resort() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    let count = || rig.post("/v1/messages/count_tokens", OPUS).1;
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    assert_eq!(count(), "b");
    rig.run(&["pause", "b"]);
    assert_eq!(
        rig.served(HAIKU),
        format!("200 on {HAIKU}"),
        "{}",
        rig.log()
    );
    assert_eq!(count(), "on");
    rig.close_model("on", FABLE, FAR);
    assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"), "{}", rig.log());
    assert_eq!(count(), "b");
    assert_eq!(
        rig.served(HAIKU),
        format!("200 on {HAIKU}"),
        "{}",
        rig.log()
    );
    assert_eq!(count(), "on");
}

/// The chosen one has no login, so that another one stands in from the first turn on. Those
/// that had turns before the choice are paused like any other.
#[test]
fn a_new_choice_ends_what_was_before_also_without_a_login() {
    let rig = paused_while_it_has_the_turns(&["b", "c"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.run(&["pause", "b"]);
    rig.run(&["use", "chosen"]);
    sign_out(&rig.slot("chosen"), "chosen");
    assert_eq!(rig.served(OPUS), format!("200 c {OPUS}"), "{}", rig.log());
    rig.close_week("c", FAR);
    for _ in 0..3 {
        let (_, account, _) = rig.turn(OPUS);
        assert!(!["on", "b"].contains(&account.as_str()), "{}", rig.log());
    }
}

/// Its account is named in the request, and it calls that wrong. It is tried as the client
/// wrote it before the turn is given up.
#[test]
fn the_last_resort_gets_the_request_as_the_client_wrote_it_too() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.run(&["pause", "b"]);
    rig.close_week("on", FAR);
    rig.provider.lock().unwrap().names = Some("uuid-of-b".into());
    let user = "user_x_account_uuid-of-on_session_y";
    let body = serde_json::json!({
        "model": OPUS, "messages": [], "metadata": { "user_id": user }
    });
    let (status, account, _) = rig.send("/v1/messages", &body);
    assert_eq!((status, account.as_str()), (200, "b"), "{}", rig.log());
}

/// The refusal that stands is one of the paused account's login. The client has to know it
/// from one of its own, also if the last resort was sent with that.
#[test]
fn a_refusal_that_stands_is_about_the_login_that_it_was_for() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    let file = rig.slot("b").join(".credentials.json");
    let login = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, login.replace("AT-b", "CLIENT-TOKEN")).unwrap();
    assert_eq!(rig.served(OPUS), format!("200 nobody {OPUS}"));
    rig.run(&["pause", "b"]);
    let on = ["on", "o"].map(String::from);
    rig.provider.lock().unwrap().revoked.extend(on);
    rig.next_answer("nobody", 404);
    let got = rig.served(OPUS);
    assert!(got.starts_with("403"), "{got}: {}", rig.log());
}

/// What it answers from extra usage costs money, and is known from the first answer on.
#[test]
fn the_last_resort_is_paid_for_once_at_most() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.run(&["pause", "b"]);
    rig.close_week("on", FAR);
    rig.close_week("b", FAR);
    rig.provider.lock().unwrap().extra.insert("b".into());
    rig.asked();
    for _ in 0..4 {
        rig.served(OPUS);
    }
    let paid = rig
        .asked()
        .iter()
        .filter(|a| a.starts_with("200 b"))
        .count();
    assert!(paid <= 1, "{paid}: {}", rig.log());
}

/// The turns have moved on from the paused account, as it refused one model, and the other one
/// is out by now. The first serves what it has.
#[test]
fn the_account_that_the_turns_were_on_is_a_last_resort_as_well() {
    let rig = paused_while_it_has_the_turns(&["b", "c"], &[]);
    rig.close_model("on", FABLE, FAR);
    for name in ["b", "c"] {
        rig.close_model(name, FABLE, FAR);
    }
    assert!(rig.served(FABLE).starts_with("429"), "{}", rig.log());
    for name in ["b", "c"] {
        rig.close_week(name, FAR);
    }
    for model in [HAIKU, OPUS] {
        let got = rig.served(model);
        assert_eq!(got, format!("200 on {model}"), "{}", rig.log());
    }
    // Two of them, and the first does not have the model.
    let rig = paused_while_it_has_the_turns(&["b", "c"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.run(&["pause", "b"]);
    rig.next_answer("c", 500);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    rig.close_model("on", FABLE, FAR);
    // It does not take the offer, so that the turns move to it.
    rig.next_answer("c", 500);
    assert_eq!(rig.served(FABLE), format!("200 c {FABLE}"), "{}", rig.log());
    rig.close_week("c", FAR);
    let one = ("on".to_string(), OPUS.to_string());
    rig.provider.lock().unwrap().lacks.insert(one);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
}

/// Another account has refused an offer, and then the paused one turns out to have no login.
/// The other one is asked as if nobody had been, and with `hold_seconds` its reset is waited
/// for.
#[test]
fn an_offer_that_was_refused_changes_nothing_after_it() {
    for hold in [0, 60] {
        let settings = serde_json::json!({ "hold_seconds": hold });
        let readings = [("chosen", 5.0), ("on", 10.0), ("b", 30.0)];
        let rig = Rig::new(&["chosen", "on", "b"], settings, &readings);
        rig.close_week("chosen", FAR);
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
        rig.run(&["pause", "on"]);
        rig.close_week("b", 4);
        let on = ["on", "o"].map(String::from);
        rig.provider.lock().unwrap().revoked.extend(on);
        let got = rig.served(OPUS);
        if hold == 0 {
            assert!(got.starts_with("429"), "{got}: {}", rig.log());
        } else {
            assert_eq!(got, format!("200 b {OPUS}"), "{}", rig.log());
        }
    }
}

/// What the last resort says is no answer if it does not serve. The refusal before it is, and
/// with `hold_seconds` the turn waits for that one's reset. Nothing is spent on it: no
/// money, no login, and no time.
#[test]
fn the_last_resort_does_not_take_the_place_of_a_refusal() {
    type Set = fn(&Rig);
    let cases: [(&str, Set); 8] = [
        ("404", |rig| rig.next_answer("b", 404)),
        ("slow", |rig| {
            rig.provider.lock().unwrap().slow.insert("b".into());
            rig.next_answer("b", 500);
        }),
        ("529", |rig| rig.next_answer("b", 529)),
        ("401", |rig| {
            rig.provider.lock().unwrap().revoked.insert("b".into());
        }),
        ("403", |rig| rig.next_answer("b", 403)),
        ("busy", |rig| {
            rig.provider.lock().unwrap().busy.insert("b".into());
        }),
        ("lapsed", |rig| {
            sign_in(&rig.slot("b"), "b", -1);
            executable(
                rig.root.path().join("curl"),
                "#!/bin/sh\ncat > /dev/null\nprintf '{}\\n503'\n",
            );
        }),
        ("extra usage", |rig| {
            let mut provider = rig.provider.lock().unwrap();
            provider.extra.insert("b".into());
            provider.week.insert("b".into(), now() + FAR);
        }),
    ];
    for (what, set) in cases {
        let settings = serde_json::json!({ "hold_seconds": 60 });
        let readings = [("chosen", 5.0), ("on", 10.0), ("b", 30.0)];
        let rig = Rig::new(&["chosen", "on", "b"], settings, &readings);
        rig.close_week("chosen", FAR);
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
        rig.run(&["pause", "on"]);
        assert_eq!(rig.served(HAIKU), format!("200 b {HAIKU}"), "{}", rig.log());
        if what == "extra usage" {
            // Known since a turn that it served.
            set(&rig);
            rig.served(HAIKU);
        }
        rig.run(&["pause", "b"]);
        rig.close_week("on", 4);
        if what != "extra usage" {
            set(&rig);
        }
        let began = std::time::Instant::now();
        let got = rig.served(OPUS);
        assert_eq!(got, format!("200 on {OPUS}"), "{what}: {}", rig.log());
        assert!(rig.log().contains("; holding "), "{what}: {}", rig.log());
        assert!(began.elapsed() < Duration::from_secs(12), "{what}");
    }
}

/// The one that takes the turns off the paused account is paused as well. They go on with the
/// first, and what that one refuses is no reason to take the others from it.
#[test]
fn two_paused_accounts_do_not_stop_the_turns() {
    for rejected in [false, true] {
        let rig = paused_while_it_has_the_turns(&["b"], &[]);
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
        rig.run(&["pause", "b"]);
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
        rig.close_model("on", FABLE, FAR);
        if rejected {
            rig.provider.lock().unwrap().revoked.insert("b".into());
        } else {
            rig.close_week("b", FAR);
        }
        for _ in 0..3 {
            assert!(rig.served(FABLE).starts_with("429"), "{}", rig.log());
            assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
        }
    }
    // One that serves the refused model has the turns for that one only.
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.run(&["pause", "b"]);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    rig.close_model("on", FABLE, FAR);
    for _ in 0..2 {
        assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"), "{}", rig.log());
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    }
    // It is waited for when it is busy, once it has served.
    assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"), "{}", rig.log());
    rig.next_answer("b", 529);
    assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"), "{}", rig.log());
}

/// The turns go to the second paused account, which refuses them as well. With `hold_seconds`
/// they wait for the reset of the first one, that is nearer.
#[test]
fn a_turn_waits_for_the_last_resort() {
    let settings = serde_json::json!({ "hold_seconds": 60 });
    let readings = [("chosen", 5.0), ("on", 10.0), ("b", 30.0)];
    let rig = Rig::new(&["chosen", "on", "b"], settings, &readings);
    rig.close_week("chosen", FAR);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    rig.run(&["pause", "on"]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
    rig.run(&["pause", "b"]);
    rig.close_week("on", 4);
    rig.close_week("b", FAR);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
}

/// The connection to it is lost after the request has gone out. That is not sent to another
/// account, who would be charged for the same turn. But the next one is not lost as well.
#[test]
fn a_lost_connection_costs_one_turn_at_most() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    rig.provider.lock().unwrap().hangs_up.insert("b".into());
    assert!(rig.served(OPUS).starts_with("502"), "{}", rig.log());
    for _ in 0..3 {
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    }
}

/// A question beside the turns says nothing about them, also if nobody answers it.
#[test]
fn a_lost_connection_beside_the_turns_does_not_move_them() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.provider.lock().unwrap().hangs_up.insert("b".into());
    assert_eq!(rig.post("/v1/messages/count_tokens", OPUS).0, 502);
    rig.provider.lock().unwrap().hangs_up.clear();
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
}

/// What it says at a bad moment counts only here. When the paused account is out as well, it
/// serves the model that the client asked for.
#[test]
fn a_bad_moment_is_no_word_about_the_model() {
    for status in [500, 529] {
        let settings = serde_json::json!({ "fallback_model": HAIKU });
        let readings = [("chosen", 5.0), ("on", 10.0), ("b", 30.0)];
        let rig = Rig::new(&["chosen", "on", "b"], settings, &readings);
        rig.close_week("chosen", FAR);
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"));
        rig.run(&["pause", "on"]);
        let one = ("b".to_string(), status);
        rig.provider.lock().unwrap().once.insert(one.0, one.1);
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
        rig.close_week("on", FAR);
        for _ in 0..2 {
            assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
        }
    }
    // Once it has the turns, it is waited for, but not for long.
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    rig.provider.lock().unwrap().once.insert("b".into(), 529);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
    rig.provider.lock().unwrap().busy.insert("b".into());
    let began = std::time::Instant::now();
    for _ in 0..2 {
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    }
    assert!(began.elapsed() < Duration::from_secs(15), "{}", rig.log());
}

/// The one that the user has chosen goes first, whoever has more room.
#[test]
fn turns_leave_a_paused_account_for_the_chosen_one_first() {
    let readings = [("chosen", 50.0), ("on", 1.0), ("b", 5.0)];
    let rig = Rig::new(&["chosen", "on", "b"], serde_json::json!({}), &readings);
    rig.close_week("chosen", 2);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "they stay");
    rig.run(&["pause", "on"]);
    let got = rig.served(OPUS);
    assert_eq!(got, format!("200 chosen {OPUS}"), "{}", rig.log());
}

/// Whoever has them keeps them, also when the chosen one is back: its prompt cache is there.
#[test]
fn turns_stay_with_the_one_that_has_taken_them() {
    let readings = [("chosen", 50.0), ("on", 1.0), ("b", 5.0)];
    let rig = Rig::new(&["chosen", "on", "b"], serde_json::json!({}), &readings);
    rig.close_week("chosen", 3);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"));
    rig.run(&["pause", "on"]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
    std::thread::sleep(Duration::from_secs(4));
    for model in [OPUS, HAIKU] {
        assert_eq!(rig.served(model), format!("200 b {model}"), "{}", rig.log());
    }
}

/// A question about the length of a prompt says nothing about who serves.
#[test]
fn only_a_turn_shows_whether_an_account_serves() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    let (_, account, _) = rig.post("/v1/messages/count_tokens", OPUS);
    assert_eq!(account, "on");
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
}

/// Not for the fallback model, not for extra usage, and not for one that is past the
/// threshold.
#[test]
fn a_paused_account_is_not_left_for_something_worse() {
    let fallback = serde_json::json!({ "fallback_model": HAIKU });
    let threshold = serde_json::json!({ "proxy_threshold": 0.9 });
    for (what, settings, used) in [("fallback", fallback, 30.0), ("threshold", threshold, 95.0)] {
        let readings = [("chosen", 5.0), ("on", 10.0), ("b", used)];
        let rig = Rig::new(&["chosen", "on", "b"], settings, &readings);
        rig.close_week("chosen", FAR);
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{what}");
        if what == "fallback" {
            // Known since a turn that `b` refused.
            rig.close_model("b", OPUS, FAR);
        }
        rig.run(&["pause", "on"]);
        for _ in 0..3 {
            let got = rig.served(OPUS);
            assert_eq!(got, format!("200 on {OPUS}"), "{what}: {}", rig.log());
        }
    }
}

/// Moved for one model, the turns for another one can be had from the paused account alone.
/// They stay there: a pause is no reason to answer with the fallback model, or to spend
/// money on extra usage.
#[test]
fn what_nobody_else_serves_as_well_stays_with_the_paused_account() {
    let settings = serde_json::json!({ "fallback_model": HAIKU });
    let readings = [("chosen", 5.0), ("on", 10.0), ("b", 30.0)];
    let rig = Rig::new(&["chosen", "on", "b"], settings, &readings);
    rig.close_week("chosen", FAR);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"));
    rig.run(&["pause", "on"]);
    assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"), "{}", rig.log());
    rig.close_model("b", OPUS, FAR);
    rig.provider.lock().unwrap().extra.insert("b".into());
    for _ in 0..2 {
        rig.served(OPUS);
    }
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"), "{}", rig.log());
}

/// The first of the others cannot be renewed: it has no way to, or the login server refuses
/// it. That is no reason to leave the next one alone.
#[test]
fn one_login_that_is_gone_does_not_stand_before_the_next() {
    for refused in [false, true] {
        let rig = paused_while_it_has_the_turns(&["b", "c"], &[]);
        for name in ["b", "c"] {
            sign_in(&rig.slot(name), name, -1);
        }
        if refused {
            let curl = rig.root.path().join("curl");
            let works = std::fs::read_to_string(&curl).unwrap();
            let works = works.trim_start_matches("#!/bin/sh\n");
            let text = format!(
                "#!/bin/sh\nin=$(cat)\ncase \"$in\" in *RT-b*) printf '{{\"error\":\"invalid_grant\"}}\\n400'; exit ;; esac\nprintf '%s' \"$in\" | {{\n{works}\n}}\n"
            );
            executable(&curl, text);
        } else {
            let file = rig.slot("b").join(".credentials.json");
            let mut login: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            login["claudeAiOauth"]["refreshToken"] = "".into();
            std::fs::write(file, login.to_string()).unwrap();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while rig.served(OPUS) != format!("200 c {OPUS}") {
            assert!(
                std::time::Instant::now() < deadline,
                "{refused}: {}",
                rig.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Its plan can lack a model that the paused account's has. The first turn for each model
/// shows that, and is no failure.
#[test]
fn a_model_that_the_next_account_lacks_stays_with_the_paused_one() {
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    let one = ("b".to_string(), FABLE.to_string());
    rig.provider.lock().unwrap().lacks.insert(one);
    rig.asked();
    for _ in 0..3 {
        assert_eq!(
            rig.served(FABLE),
            format!("200 on {FABLE}"),
            "{}",
            rig.log()
        );
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{}", rig.log());
    }
    let asked = rig.asked();
    let count = |rig: &Rig| rig.post("/v1/messages/count_tokens", OPUS).1;
    assert_eq!(count(&rig), "b");
    // The paused one has had it at once, and what comes beside the turns goes there.
    assert_eq!(rig.served(FABLE), format!("200 on {FABLE}"));
    assert_eq!(count(&rig), "on");
    let lacking = asked.iter().filter(|a| a.starts_with("404")).count();
    assert_eq!(lacking, 1, "{asked:?}");
    // A request that is wrong for everybody says nothing about the account.
    rig.provider.lock().unwrap().unknown.insert(HAIKU.into());
    assert!(rig.served(HAIKU).starts_with("400"), "{}", rig.log());
    rig.provider.lock().unwrap().unknown.clear();
    assert_eq!(rig.served(HAIKU), format!("200 b {HAIKU}"), "{}", rig.log());
}

/// The same where the turn is sent on, as the account that has the turns refuses the model.
#[test]
fn a_model_that_a_third_account_lacks_stays_with_the_paused_one() {
    let readings = [("chosen", 5.0), ("on", 10.0), ("c", 30.0)];
    let rig = Rig::new(&["chosen", "on", "c"], serde_json::json!({}), &readings);
    rig.close_model("chosen", OPUS, FAR);
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"));
    let one = ("c".to_string(), OPUS.to_string());
    rig.provider.lock().unwrap().lacks.insert(one);
    rig.run(&["pause", "on"]);
    assert_eq!(rig.served(HAIKU), format!("200 chosen {HAIKU}"));
    for _ in 0..3 {
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
        assert_eq!(rig.served(HAIKU), format!("200 chosen {HAIKU}"));
    }
}

/// The others were idle and have to be renewed, and the login server is in trouble. One of
/// them finds that out, and no turn waits for it.
#[test]
fn a_pause_puts_one_login_at_risk_at_most() {
    let rig = paused_while_it_has_the_turns(&["b", "c", "d"], &[]);
    let sent = rig.root.path().join("sent");
    let curl = rig.root.path().join("curl");
    let works = std::fs::read_to_string(&curl).unwrap();
    let down = format!(
        "#!/bin/sh\nsleep 1\nsed -n 's/.*RT-\\([a-z]\\).*/\\1/p' | tr -d '\\n' >> '{}'\nprintf '{{}}\\n503'\n",
        sent.display()
    );
    executable(&curl, down);
    for name in ["b", "c", "d"] {
        sign_in(&rig.slot(name), name, -1);
    }
    let began = std::time::Instant::now();
    assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    assert!(
        began.elapsed() < Duration::from_millis(900),
        "it has waited"
    );
    while began.elapsed() < Duration::from_secs(4) {
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    }
    assert_eq!(
        std::fs::read_to_string(&sent).unwrap(),
        "b",
        "{}",
        rig.log()
    );
    // Nor is the next one tried when that one is paused.
    rig.run(&["pause", "b"]);
    while began.elapsed() < Duration::from_secs(7) {
        assert_eq!(rig.served(OPUS), format!("200 on {OPUS}"), "{}", rig.log());
    }
    assert_eq!(
        std::fs::read_to_string(&sent).unwrap(),
        "b",
        "{}",
        rig.log()
    );

    // The same with a login server that works.
    let rig = paused_while_it_has_the_turns(&["b"], &[]);
    executable(rig.root.path().join("curl"), works);
    sign_in(&rig.slot("b"), "b", -1);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while rig.served(OPUS) != format!("200 b {OPUS}") {
        assert!(std::time::Instant::now() < deadline, "{}", rig.log());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `pause` says that an account can still be used by name. Once a turn had moved on from
/// one that was, it was paused like any other, and turns failed that it serves.
#[test]
fn an_account_chosen_by_name_after_its_pause_stays_in() {
    let fallback = serde_json::json!({ "fallback_model": HAIKU });
    for (then, stays) in [
        // It refuses `OPUS`, and `b` runs out.
        (&[][..], true),
        (&["pause a", "use a"], true),
        (&["pause a", "serve a", "serve b", "serve a"], true),
        // Paused after the choice, it is out. The later word counts.
        (&["pause a"], false),
        (&["pause a", "resume a", "pause a"], false),
        // `restore` puts back the choice that was there before, and names nobody.
        (&["use a", "pause a", "use c", "restore"], false),
        (&["use a", "use c", "restore"], false),
        // What a file says of a choice is said of the one on the machine it is from.
        (&["export FILE", "pause a", "import FILE"], false),
    ] {
        let rig = Rig::new(&["a", "b", "c"], fallback.clone(), &[]);
        rig.close_week("c", FAR);
        rig.run(&["pause", "a"]);
        rig.serve("a");
        assert_eq!(rig.served(OPUS), format!("200 a {OPUS}"));
        rig.close_model("a", OPUS, FAR);
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
        let file = rig.root.path().join("accounts.json");
        for command in then {
            let command = command.replace("FILE", file.to_str().unwrap());
            rig.run(&command.split(' ').collect::<Vec<_>>());
        }
        // Where the choice has been written anew, `a` refuses again.
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "{then:?}");
        rig.close_week("b", FAR);
        for model in [HAIKU, OPUS] {
            let got = rig.served(model);
            let expected = if stays { "200 a" } else { "429" };
            assert!(got.starts_with(expected), "{then:?}: {got}: {}", rig.log());
        }
    }
}

/// It is one like the others then: the turns that had moved on come back to it, and they
/// go to nobody else who is paused.
#[test]
fn turns_come_back_to_an_account_chosen_after_its_pause() {
    let rig = Rig::new(&["a", "b", "c"], serde_json::json!({}), &[]);
    for name in ["a", "c"] {
        rig.run(&["pause", name]);
    }
    rig.serve("a");
    rig.close_week("a", 3);
    assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"));
    std::thread::sleep(Duration::from_secs(4));
    rig.close_week("b", FAR);
    assert_eq!(rig.served(OPUS), format!("200 a {OPUS}"));
    rig.close_week("a", FAR);
    assert!(rig.served(OPUS).starts_with("429"), "{}", rig.log());
}

/// A failed renewal is shared for half a minute, so that a burst of requests is not a
/// burst of renewals. `serve` got the same old failure in that time.
#[test]
fn a_choice_by_name_tries_a_failed_renewal_again() {
    for bound in [false, true] {
        let rig = Rig::new(&["a"], serde_json::json!({}), &[]);
        let home = rig.root.path();
        sign_in(&rig.slot("a"), "a", -1);
        if bound {
            // The slot's login is the one in `~/.claude`.
            let who = r#"{"oauthAccount":{"accountUuid":"uuid","organizationUuid":"org"}}"#;
            let native = home.join(".claude");
            std::fs::create_dir_all(&native).unwrap();
            sign_in(&native, "a", -1);
            for file in [
                rig.slot("a").join(".claude.json"),
                home.join(".claude.json"),
            ] {
                std::fs::write(file, who).unwrap();
            }
            let token: String = sha2::Sha256::digest(b"RT-a")
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let record = serde_json::json!({
                "version": 1, "storage_dir": native,
                "identity_path": home.join(".claude.json"), "securestorage_key": null,
                "account_uuid": "uuid", "organization_uuid": "org",
                "linked_refresh_fingerprint": format!("refresh-token:claude-code:{token}"),
            });
            let file = rig.slot("a").join(".swapdex-claude-authority.json");
            std::fs::write(&file, record.to_string()).unwrap();
            let private = std::os::unix::fs::PermissionsExt::from_mode(0o600);
            std::fs::set_permissions(&file, private).unwrap();
        }
        let curl = home.join("curl");
        let works = std::fs::read(&curl).unwrap();
        executable(&curl, "#!/bin/sh\nexit 7\n");
        assert_eq!(rig.turn(OPUS).0, 403, "{bound}: {}", rig.log());
        executable(&curl, works);
        assert_eq!(
            rig.turn(OPUS).0,
            403,
            "it is shared: {bound}: {}",
            rig.log()
        );
        rig.serve("a");
        assert_eq!(
            rig.served(OPUS),
            format!("200 a {OPUS}"),
            "{bound}: {}",
            rig.log()
        );
    }
}

/// The turns are on `b` when the user pauses it, and go on there. One that is sent
/// elsewhere first, to save extra usage, may come back, after everybody else.
#[test]
fn a_turn_comes_back_to_the_paused_account_the_turns_are_on() {
    for names in [&["a", "b"][..], &["a", "b", "c"]] {
        let rig = Rig::new(names, serde_json::json!({}), &[]);
        // Both serve it from extra usage, and `b` is where the turns are.
        for name in names[1..].iter().rev() {
            rig.provider.lock().unwrap().extra.insert(name.to_string());
            rig.close_model(name, HAIKU, FAR);
            rig.serve(name);
            assert_eq!(rig.served(HAIKU), format!("200 {name} {HAIKU}"));
        }
        let file = rig.root.path().join(".local/share/swapdex/settings.json");
        std::fs::write(file, r#"{"disabled":["b"]}"#).unwrap();
        rig.close_model("a", HAIKU, FAR);
        let next = names.last().unwrap();
        assert_eq!(
            rig.served(HAIKU),
            format!("200 {next} {HAIKU}"),
            "{}",
            rig.log()
        );
        assert_eq!(rig.asked().last().unwrap(), &format!("200 {next} {HAIKU}"));
    }
}

/// A refusal without any reason is asked about again after a quarter of an hour, and
/// not on every turn while there is a fallback.
#[test]
fn an_unexplained_refusal_is_not_run_into_on_every_turn() {
    let cheaper = serde_json::json!({"fallback_model": HAIKU});
    for settings in [cheaper, serde_json::json!({})] {
        let rig = Rig::new(&["a"], settings.clone(), &[]);
        let one = ("a".to_string(), FABLE.to_string());
        rig.provider.lock().unwrap().bare.insert(one);
        let fallback = settings["fallback_model"].is_string();
        for _ in 0..3 {
            assert_eq!(rig.turn(FABLE).0, if fallback { 200 } else { 429 });
        }
        let refused = format!("429 a {FABLE}");
        let times = rig.asked().iter().filter(|one| **one == refused).count();
        assert_eq!(times, if fallback { 1 } else { 3 }, "{}", rig.log());
    }
}

/// With the fallback refused as well, the client is told what became of its own model.
#[test]
fn the_answer_is_the_refusal_of_what_was_asked_for() {
    let cheaper = serde_json::json!({"fallback_model": HAIKU});
    let rig = Rig::new(&["a"], cheaper, &[]);
    rig.close_model("a", FABLE, FAR);
    rig.close_model("a", HAIKU, FAR);
    assert_eq!(rig.served(FABLE), format!("429 a {FABLE}"), "{}", rig.log());
    let asked = rig.asked();
    assert_eq!(asked, [format!("429 a {FABLE}"), format!("429 a {HAIKU}")]);
}

/// The turns are on `b` for `a`'s refusal of one model. When `b`'s token lapses they go
/// back to `a`, which the user chose, but not one for that model.
#[test]
fn turns_do_not_go_back_to_an_account_that_refuses_their_model() {
    for (model, next) in [(FABLE, "b"), (OPUS, "a")] {
        let rig = Rig::new(&["a", "b"], serde_json::json!({}), &[]);
        rig.close_model("a", FABLE, FAR);
        assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"));
        assert_eq!(rig.served(OPUS), format!("200 b {OPUS}"), "they moved");
        sign_in(&rig.slot("b"), "b", -1);
        assert_eq!(rig.served(model), format!("200 {next} {model}"));
        let log = rig.log();
        assert_eq!(log.contains("b: renewed its login"), next == "b", "{log}");
        assert_eq!(log.contains("a can take turns again"), next == "a", "{log}");
        assert_eq!(rig.served(OPUS), format!("200 {next} {OPUS}"), "they stay");
    }
}

/// `hold_seconds` waits for the window that refused. The account's own are open, and
/// waiting for the next of those to turn over would not bring the model back.
#[test]
fn a_held_turn_waits_for_the_window_of_its_model() {
    let settings = serde_json::json!({"hold_seconds": 30});
    let rig = Rig::new(&["a"], settings, &[]);
    rig.close_model("a", FABLE, 4);
    let start = std::time::Instant::now();
    assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"), "{}", rig.log());
    let waited = start.elapsed().as_secs();
    assert!((2..12).contains(&waited), "{waited} s: {}", rig.log());
    // With somebody who can serve the fallback there is nothing to wait for.
    let settings = serde_json::json!({"hold_seconds": 30, "fallback_model": HAIKU});
    let rig = Rig::new(&["a"], settings, &[]);
    rig.close_model("a", FABLE, 20);
    let start = std::time::Instant::now();
    assert_eq!(rig.served(FABLE), format!("200 a {HAIKU}"), "{}", rig.log());
    assert!(start.elapsed().as_secs() < 10, "{}", rig.log());
}

/// A refusal that names no window has one reset, of the limit it turns on.
#[test]
fn a_turn_is_held_for_a_reset_that_names_no_window() {
    let rig = Rig::new(&["a"], serde_json::json!({"hold_seconds": 30}), &[]);
    rig.provider.lock().unwrap().terse = true;
    rig.close_model("a", FABLE, 4);
    assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"), "{}", rig.log());
}

/// `a` serves the model again in seconds and `b` in days, whichever refused last.
#[test]
fn a_turn_is_held_for_the_first_account_that_serves_its_model_again() {
    for (soon, late) in [("a", "b"), ("b", "a")] {
        let rig = Rig::new(&["a", "b"], serde_json::json!({"hold_seconds": 30}), &[]);
        rig.close_model(soon, FABLE, 4);
        rig.close_model(late, FABLE, FAR);
        assert_eq!(
            rig.served(FABLE),
            format!("200 {soon} {FABLE}"),
            "{}",
            rig.log()
        );
        assert_eq!(
            rig.asked().len(),
            3,
            "each once, and then the one that is back"
        );
    }
}

/// After the wait the turn begins anew: refused by the first, it goes to the other.
#[test]
fn a_held_turn_goes_to_whoever_is_back() {
    let rig = Rig::new(&["a", "b"], serde_json::json!({"hold_seconds": 30}), &[]);
    rig.close_model("a", FABLE, 6);
    rig.close_model("b", FABLE, 6);
    let served = std::thread::scope(|scope| {
        let turn = scope.spawn(|| rig.served(FABLE));
        rig.wait_for_the_hold();
        // The one that was asked last, which is where the turns are now.
        rig.close_model("b", FABLE, FAR);
        turn.join().unwrap()
    });
    assert_eq!(served, format!("200 a {FABLE}"), "{}", rig.log());
}

/// A client asks again after a 429 and gives up on a 403, so the refusal of the first
/// account is the better answer when the next one turns out to have no login.
#[test]
fn a_refusal_in_hand_is_worth_more_than_a_login_that_fails() {
    for renewal_fails in [true, false] {
        let rig = Rig::new(&["a", "b"], serde_json::json!({}), &[]);
        rig.close_week("a", FAR);
        if renewal_fails {
            sign_in(&rig.slot("b"), "b", -1);
            executable(rig.root.path().join("curl"), "#!/bin/sh\nexit 7\n");
        } else {
            rig.provider.lock().unwrap().revoked.insert("b".into());
        }
        let answer = rig.served(OPUS);
        assert_eq!(
            answer,
            format!("429 a {OPUS}"),
            "{renewal_fails}: {}",
            rig.log()
        );
    }
}

/// With a threshold, "staying on a" was logged for turns that went to `b`.
#[test]
fn the_log_does_not_say_that_a_turn_stays_when_it_goes() {
    let settings = serde_json::json!({"proxy_threshold": 0.9});
    let rig = Rig::new(&["a", "b"], settings, &[("a", 92.0), ("b", 95.0)]);
    rig.provider.lock().unwrap().extra.insert("a".into());
    rig.close_model("a", FABLE, FAR);
    assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"));
    let stays = rig.log().matches("staying on a").count();
    assert_eq!(stays, 1, "{}", rig.log());
    assert_eq!(rig.served(FABLE), format!("200 b {FABLE}"));
    assert_eq!(
        rig.log().matches("staying on a").count(),
        1,
        "{}",
        rig.log()
    );
}

/// A paused account takes no turn when it is back, so there is nothing to wait for.
#[test]
fn a_turn_is_not_held_for_a_paused_account() {
    let settings = serde_json::json!({"hold_seconds": 30, "disabled": ["b"]});
    let rig = Rig::new(&["a", "b"], settings, &[]);
    rig.close_model("b", FABLE, 4);
    rig.serve("b");
    // Asked by hand and refused, the turns go to a.
    assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"), "{}", rig.log());
    rig.close_model("b", FABLE, 20);
    rig.serve("b");
    assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"), "{}", rig.log());
    rig.serve("a");
    rig.close_model("a", FABLE, FAR);
    let start = std::time::Instant::now();
    assert_eq!(rig.turn(FABLE).0, 429, "{}", rig.log());
    assert!(start.elapsed().as_secs() < 10, "{}", rig.log());
}

/// Nothing in these comes back within the limit, whatever is on file.
#[test]
fn a_turn_is_not_held_when_waiting_does_not_help() {
    let hold = serde_json::json!({"hold_seconds": 30});
    let fails_at_once = |rig: &Rig, what: &str| {
        let start = std::time::Instant::now();
        assert_eq!(rig.turn(FABLE).0, 429, "{what}: {}", rig.log());
        let waited = start.elapsed().as_secs();
        assert!(waited < 5, "{what}, {waited} s: {}", rig.log());
    };
    let soon = || serde_json::json!({"b": {"five_h_reset": now() + 8, "at": now()}});

    let rig = Rig::new(&["a", "b"], hold.clone(), &[]);
    sign_out(&rig.slot("b"), "b");
    rig.close_model("a", FABLE, FAR);
    rig.knows(soon());
    fails_at_once(&rig, "the other one is signed out");

    let rig = Rig::new(&["a", "b"], hold.clone(), &[]);
    let who = ".claude.json";
    std::fs::copy(rig.slot("a").join(who), rig.slot("b").join(who)).unwrap();
    rig.close_model("a", FABLE, FAR);
    rig.close_model("b", FABLE, FAR);
    rig.knows(soon());
    fails_at_once(&rig, "the other one is the same account");

    let mut alone = hold.clone();
    alone["proxy_auto"] = false.into();
    for (settings, what) in [(hold, "switching"), (alone, "switching off")] {
        let rig = Rig::new(&["a"], settings, &[]);
        rig.close_week("a", 8);
        rig.close_model("a", FABLE, FAR);
        fails_at_once(
            &rig,
            &format!("the week ends and the model's own does not, {what}"),
        );
    }
}

/// Switched off during the wait, the turn still ends where it was.
#[test]
fn a_held_turn_survives_that_switching_is_turned_off() {
    let rig = Rig::new(&["a"], serde_json::json!({"hold_seconds": 30}), &[]);
    rig.close_week("a", 6);
    let served = std::thread::scope(|scope| {
        let turn = scope.spawn(|| rig.served(FABLE));
        rig.wait_for_the_hold();
        rig.serve("--off");
        turn.join().unwrap()
    });
    assert_eq!(served, format!("200 a {FABLE}"), "{}", rig.log());
}

/// Out of its week altogether, an account has nothing left for the fallback either:
/// the turn is held for the reset, and not failed at once.
#[test]
fn a_turn_is_held_when_the_fallback_would_be_refused_as_well() {
    let settings = serde_json::json!({"hold_seconds": 30, "fallback_model": HAIKU});
    let rig = Rig::new(&["a"], settings, &[]);
    rig.close_week("a", 4);
    rig.knows(serde_json::json!({"a": {"seven_d_reset": now() + 4, "at": now()}}));
    assert_eq!(rig.served(FABLE), format!("200 a {FABLE}"), "{}", rig.log());
    let asked = rig.asked();
    assert_eq!(asked, [format!("429 a {FABLE}"), format!("200 a {FABLE}")]);
}

/// A fallback model the provider does not know: the request goes out once more as the
/// client wrote it, and the turn does without the fallback. It went round for ever.
#[test]
fn a_fallback_the_provider_rejects_is_asked_for_once() {
    let settings = serde_json::json!({"fallback_model": HAIKU, "hold_seconds": 30});
    let rig = Rig::new(&["a", "b"], settings, &[]);
    rig.provider.lock().unwrap().unknown.insert(HAIKU.into());
    rig.close_model("a", FABLE, FAR);
    rig.close_model("b", FABLE, FAR);
    // The account's own next reset does not make the model known either.
    rig.knows(serde_json::json!({"a": {"five_h_reset": now() + 8, "at": now()}}));
    let start = std::time::Instant::now();
    let (status, _, model) = rig.turn(FABLE);
    assert_eq!((status, model.as_str()), (429, FABLE), "{}", rig.log());
    assert!(start.elapsed().as_secs() < 5, "{}", rig.log());
    let asked = rig.asked();
    let rejected = asked.iter().filter(|one| one.starts_with("400")).count();
    assert_eq!((rejected, asked.len()), (1, 4), "{asked:?}");
}

/// A small generator, so that a script is known by its number.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: u64) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n) as usize
    }
}

/// What the proxy has been told and has no reason to doubt yet: refusals that have not
/// ended, for accounts that have neither served nor been named since.
#[derive(Default)]
struct Told(BTreeMap<(String, Option<String>), i64>);

impl Told {
    fn hear(&mut self, provider: &Provider, from: usize) {
        for (account, model, status) in &provider.asked[from..] {
            if *status != 429 {
                self.0.remove(&(account.clone(), None));
                self.0.remove(&(account.clone(), Some(model.clone())));
                continue;
            }
            // An answer states the week and the model's own window, open or closed.
            let one = (account.clone(), model.clone());
            let closed = |until: Option<&i64>| until.copied().filter(|until| *until > now());
            let week = ((account.clone(), None), closed(provider.week.get(account)));
            let own = (
                (account.clone(), Some(model.clone())),
                closed(provider.model.get(&one)),
            );
            for (window, until) in [week, own] {
                match until {
                    Some(until) => self.0.insert(window, until),
                    None => self.0.remove(&window),
                };
            }
        }
    }

    fn holds(&self, account: &str, model: &str) -> bool {
        [None, Some(model.to_string())].into_iter().any(|model| {
            self.0
                .get(&(account.to_string(), model))
                .is_some_and(|until| now() < *until)
        })
    }
}

fn play(seed: u64) {
    let mut dice = Dice(0x9E37_79B9_7F4A_7C15 ^ (seed + 1).wrapping_mul(0x2545_F491_4F6C_DD1D));
    let names = &["a", "b", "c"][..2 + dice.below(2)];
    let fallback = dice.below(3) > 0;
    let settings = if fallback {
        serde_json::json!({"fallback_model": HAIKU})
    } else {
        serde_json::json!({})
    };
    let rig = Rig::new(names, settings, &[]);
    let mut told = Told::default();
    let mut script = Vec::new();
    let mut waits = 0;
    // Named by the user, which the proxy sees when a turn comes in. Two names in a row
    // are one: nobody has asked the first.
    let mut named = None;
    for _ in 0..30 {
        let name = names[dice.below(names.len() as u64)];
        let model = [FABLE, OPUS, HAIKU][dice.below(3)];
        let seconds = [2, FAR][dice.below(2)];
        match dice.below(20) {
            0..=1 => {
                script.push(format!("{name}'s week closes for {seconds} s"));
                rig.close_week(name, seconds);
            }
            2..=5 => {
                script.push(format!("{name} is out of {model} for {seconds} s"));
                rig.close_model(name, model, seconds);
            }
            6 => {
                script.push(format!("{name} is reset by hand"));
                let mut provider = rig.provider.lock().unwrap();
                provider.week.remove(name);
                provider.model.retain(|(account, _), _| account != name);
            }
            7..=8 => {
                script.push(format!("serve {name}"));
                rig.serve(name);
                named = Some(name);
            }
            9 if waits < 2 => {
                waits += 1;
                script.push("three seconds".to_string());
                std::thread::sleep(Duration::from_secs(3));
            }
            roll => {
                let at_once = if roll > 17 { 3 } else { 1 };
                script.push(format!("{at_once} x {model}"));
                if let Some(name) = named.take() {
                    told.0.retain(|(account, _), _| account != name);
                }
                turns(&rig, &mut told, fallback, model, at_once, seed, &script);
            }
        }
    }
}

fn turns(
    rig: &Rig,
    told: &mut Told,
    fallback: bool,
    model: &str,
    at_once: usize,
    seed: u64,
    script: &[String],
) {
    // Nothing the provider knows changes in a second at the turn of which it might.
    let soon = |until: &i64| (now()..now() + 2).contains(until);
    loop {
        let provider = rig.provider.lock().unwrap();
        if !provider
            .week
            .values()
            .chain(provider.model.values())
            .any(soon)
        {
            break;
        }
        drop(provider);
        std::thread::sleep(Duration::from_millis(200));
    }
    let names: BTreeSet<String> =
        std::fs::read_dir(rig.root.path().join(".local/share/swapdex/slots"))
            .unwrap()
            .map(|dir| dir.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
    let mut able: Vec<(String, &str)> = Vec::new();
    let from = {
        let provider = rig.provider.lock().unwrap();
        for name in &names {
            for model in [FABLE, OPUS, HAIKU] {
                if provider.serves(name, model) && !told.holds(name, model) {
                    able.push((name.clone(), model));
                }
            }
        }
        provider.asked.len()
    };
    let can = |model: &str| -> Vec<&String> {
        let able = able.iter().filter(|(_, m)| *m == model);
        able.map(|(name, _)| name).collect()
    };
    let held: Vec<(String, String)> = names
        .iter()
        .flat_map(|name| [FABLE, OPUS, HAIKU].map(|m| (name.clone(), m.to_string())))
        .filter(|(name, m)| told.holds(name, m))
        .collect();
    let answers: Vec<(u16, String, String)> = std::thread::scope(|scope| {
        let turns: Vec<_> = (0..at_once)
            .map(|_| scope.spawn(|| rig.turn(model)))
            .collect();
        turns.into_iter().map(|turn| turn.join().unwrap()).collect()
    });
    let provider = rig.provider.lock().unwrap();
    let asked = provider.asked[from..].to_vec();
    told.hear(&provider, from);
    drop(provider);
    let story = || {
        let log = rig.log();
        let last: Vec<&str> = log.lines().rev().take(14).collect();
        format!(
            "script {seed}: {script:#?}\nasked {asked:?}\nanswered {answers:?}\nlog, newest first {last:#?}"
        )
    };
    let cheaper = if fallback { can(HAIKU) } else { Vec::new() };
    for (status, _, served) in &answers {
        if *status != 200 {
            assert!(
                can(model).is_empty() && cheaper.is_empty(),
                "1. failed, though {:?} serve it and {cheaper:?} the fallback\n{}",
                can(model),
                story()
            );
        } else if served != model {
            assert_eq!(served, HAIKU, "{}", story());
            assert!(
                can(model).is_empty(),
                "2. {:?} serve it\n{}",
                can(model),
                story()
            );
        }
    }
    // Turns that overlap can meet a refusal before it is known.
    if at_once == 1 && !(can(model).is_empty() && cheaper.is_empty()) {
        let again = asked
            .iter()
            .find(|(name, m, _)| held.contains(&(name.clone(), m.clone())));
        assert_eq!(again, None, "3. that refusal had not ended\n{}", story());
    }
}

#[test]
fn the_rules_hold_for_any_order_of_events() {
    let scripts = std::env::var("SWAPDEX_TEST_SCRIPTS").unwrap_or_else(|_| "0..24".into());
    let (from, to) = scripts.split_once("..").unwrap();
    let next = std::sync::atomic::AtomicU64::new(from.parse().unwrap());
    let to: u64 = to.parse().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| loop {
                let seed = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if seed >= to {
                    break;
                }
                play(seed);
            });
        }
    });
}
