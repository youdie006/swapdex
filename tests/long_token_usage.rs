//! An account on its 1-year token has usage too.
//!
//! The usage endpoint answers such a token 403 ("OAuth token does not meet
//! scope requirement user:profile"), so an account on it showed no usage at all
//! unless it happened to be serving turns. A one-token request with the token
//! carries the same `anthropic-ratelimit-unified-*` headers as any served turn.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

const TOKEN: &str = "sk-ant-oat01-FIXTURELONGTOKENFIXTURELONGTOKENFIXTURELONGTOKEN";

struct Fixture {
    root: tempfile::TempDir,
    curl: PathBuf,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join(".local/share/swapdex");
        let slot = store.join("slots/current");
        std::fs::create_dir_all(&slot).unwrap();
        std::fs::write(
            slot.join(".claude.json"),
            serde_json::json!({"oauthAccount": {
                "accountUuid": "fixture-user",
                "organizationUuid": "fixture-org",
                "emailAddress": "fixture@example.com"
            }})
            .to_string(),
        )
        .unwrap();
        // The token has taken over the login, as the proxy's sweep leaves it.
        std::fs::write(
            slot.join(".credentials.json"),
            serde_json::json!({"claudeAiOauth": {"accessToken": TOKEN}}).to_string(),
        )
        .unwrap();
        std::fs::write(
            slot.join(".swapdex-long-token.json"),
            serde_json::json!({"version": 1, "token": TOKEN, "saved_at_ms": now() * 1000})
                .to_string(),
        )
        .unwrap();
        register(&store, "fixture");
        std::fs::write(store.join("active-claude"), slot.to_str().unwrap()).unwrap();

        let curl = root.path().join("fake-curl");
        std::fs::write(
            &curl,
            format!(
                r#"#!/bin/sh
cfg=$(cat)
case "$cfg" in
  *'https://api.anthropic.com/api/oauth/usage'*)
    printf x >> "$SWAPDEX_ROOT/usage-calls"
    printf '{{"type":"error","error":{{"type":"permission_error"}}}}\n403'
    exit 0 ;;
  *'https://api.anthropic.com/v1/messages'*'Authorization: Bearer {TOKEN}'*) ;;
  *) exit 91 ;;
esac
body_file=$(printf '%s\n' "$cfg" | sed -n 's/^data-binary = "@\(.*\)"$/\1/p')
grep -q '"max_tokens":1[,}}]' "$body_file" || exit 93
printf x >> "$SWAPDEX_ROOT/probe-calls"
header_file=$(printf '%s\n' "$cfg" | sed -n 's/^dump-header = "\(.*\)"$/\1/p')
if [ -f "$SWAPDEX_ROOT/probe-headers" ]; then
  cat "$SWAPDEX_ROOT/probe-headers" > "$header_file"
else
  printf 'HTTP/2 401\r\n\r\n' > "$header_file"
fi
printf '{{"type":"message"}}\n%s' "$(cat "$SWAPDEX_ROOT/probe-status" 2>/dev/null || echo 401)"
"#
            ),
        )
        .unwrap();
        std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { root, curl }
    }

    fn answer(&self, status: u32, headers: &str) {
        std::fs::write(self.root.path().join("probe-status"), status.to_string()).unwrap();
        std::fs::write(self.root.path().join("probe-headers"), headers).unwrap();
    }

    fn calls(&self, file: &str) -> usize {
        std::fs::read(self.root.path().join(file))
            .map(|b| b.len())
            .unwrap_or(0)
    }

    fn swapdex(&self, args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_swapdex"))
            .args(args)
            .env("SWAPDEX_ROOT", self.root.path())
            .env("HOME", self.root.path())
            .env("SWAPDEX_CURL", &self.curl)
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
            .output()
            .unwrap()
    }

    fn quota(&self) -> serde_json::Value {
        self.quota_of("fixture")
    }

    fn quota_of(&self, name: &str) -> serde_json::Value {
        let output = Command::new(env!("CARGO_BIN_EXE_swapdex"))
            .args(["quota", "--json"])
            .env("SWAPDEX_ROOT", self.root.path())
            .env("HOME", self.root.path())
            .env("SWAPDEX_CURL", &self.curl)
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "quota exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        value["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap_or_else(|| panic!("{name} in quota output: {value}"))
            .clone()
    }
}

/// Register the slot under NAME, as `swapdex add` leaves it.
fn register(store: &std::path::Path, name: &str) {
    std::fs::write(
        store.join("slots.json"),
        serde_json::json!([{
            "name": name, "id": "current", "tool": "claude-code",
            "adopted": false, "config_dir": store.join("slots/current")
        }])
        .to_string(),
    )
    .unwrap();
}

/// The headers of a real one-token response on 2026-12-16: a seven-day window
/// only, no five-hour one.
fn served(seven_d: &str, reset: i64) -> String {
    format!(
        "HTTP/2 200\r\n\
         anthropic-ratelimit-unified-status: allowed\r\n\
         anthropic-ratelimit-unified-7d-status: allowed\r\n\
         anthropic-ratelimit-unified-7d-utilization: {seven_d}\r\n\
         anthropic-ratelimit-unified-7d-reset: {reset}\r\n\
         anthropic-ratelimit-unified-representative-claim: seven_day\r\n\r\n"
    )
}

#[test]
fn an_idle_token_account_is_measured_by_a_one_token_request() {
    let f = Fixture::new();
    f.answer(200, &served("0.28", now() + 3 * 86400));

    let row = f.quota();
    assert_eq!(row["status"], "ok", "{row}");
    assert_eq!(row["seven_day"]["used_pct"], 28.0, "{row}");
    assert_eq!(f.calls("probe-calls"), 1);
    assert_eq!(
        f.calls("usage-calls"),
        0,
        "the usage endpoint refuses this token"
    );

    // A fresh reading is used as it is; the account is not asked again.
    let row = f.quota();
    assert_eq!(row["seven_day"]["used_pct"], 28.0, "{row}");
    assert_eq!(f.calls("probe-calls"), 1, "asked again within minutes");
}

#[test]
fn a_probe_that_fails_says_why() {
    let f = Fixture::new();
    f.answer(401, "HTTP/2 401\r\n\r\n");

    let row = f.quota();
    assert_ne!(row["status"], "ok", "{row}");
    let detail = row["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("1-year token"), "{row}");
    assert!(
        detail.contains("401"),
        "say what the request got back: {row}"
    );
    assert_eq!(f.calls("usage-calls"), 0);
}

/// A failed request is not sent again on every refresh: the dashboard reads
/// every 45 s and the proxy every 60 s, and an account answering 429 or 529
/// would be asked each time. The reason stays on screen meanwhile.
#[test]
fn a_failed_probe_waits_before_the_next_one() {
    let f = Fixture::new();
    f.answer(529, "HTTP/2 529\r\n\r\n");
    f.quota();
    let row = f.quota();
    assert_eq!(f.calls("probe-calls"), 1, "asked again at once: {row}");
    let detail = row["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("529"), "the reason is kept: {row}");

    // Once the wait is over it is asked again, and a good answer clears it.
    let holds = f
        .root
        .path()
        .join(".local/share/swapdex/long-token-probes.json");
    let mut held: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&holds).expect("the wait is recorded")).unwrap();
    held["fixture"]["retry_at"] = (now() - 1).into();
    std::fs::write(&holds, held.to_string()).unwrap();
    f.answer(200, &served("0.5", now() + 86400));
    let row = f.quota();
    assert_eq!(f.calls("probe-calls"), 2);
    assert_eq!(row["seven_day"]["used_pct"], 50.0, "{row}");
}

/// A 429 that names a longer wait than the usual one is honoured.
#[test]
fn a_probe_honours_retry_after() {
    let f = Fixture::new();
    f.answer(429, "HTTP/2 429\r\nretry-after: 7200\r\n\r\n");
    f.quota();
    let holds = f
        .root
        .path()
        .join(".local/share/swapdex/long-token-probes.json");
    let held: serde_json::Value = serde_json::from_slice(&std::fs::read(&holds).unwrap()).unwrap();
    let retry_at = held["fixture"]["retry_at"].as_i64().unwrap();
    assert!(retry_at >= now() + 7200 - 60, "{held}");
}

/// One swapdex asks at a time. The proxy and a dashboard can both find an
/// account due in the same second; while one holds the probe lock the other
/// sends nothing, rather than a second request for the same reading.
#[test]
fn a_probe_already_in_flight_is_not_doubled() {
    use fs2::FileExt;
    let f = Fixture::new();
    f.answer(200, &served("0.28", now() + 86400));
    let store = f.root.path().join(".local/share/swapdex");
    std::fs::create_dir_all(&store).unwrap();
    let lock = std::fs::File::create(store.join(".long-token-probes.lock")).unwrap();
    lock.lock_exclusive().unwrap();

    let row = f.quota();
    assert_eq!(
        f.calls("probe-calls"),
        0,
        "a second request went out: {row}"
    );
    let detail = row["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("another swapdex"), "{row}");

    FileExt::unlock(&lock).unwrap();
    let row = f.quota();
    assert_eq!(f.calls("probe-calls"), 1);
    assert_eq!(row["seven_day"]["used_pct"], 28.0, "{row}");
}

/// A throttled answer can still carry the usage. The reading is kept, and the
/// wait it asks for is kept too: once the reading is old, the account is not
/// asked again before then.
#[test]
fn a_throttled_answer_with_usage_still_holds_off() {
    let f = Fixture::new();
    let headers = served("0.9", now() + 86400)
        .replace("HTTP/2 200\r\n", "HTTP/2 429\r\nretry-after: 7200\r\n");
    f.answer(429, &headers);
    let row = f.quota();
    assert_eq!(row["seven_day"]["used_pct"], 90.0, "{row}");

    // The reading ages past the quarter hour; the server's two hours have not.
    let cache = f.root.path().join(".local/share/swapdex/quota-cache.json");
    let mut c: serde_json::Value = serde_json::from_slice(&std::fs::read(&cache).unwrap()).unwrap();
    c["fixture"]["at"] = (now() - 20 * 60).into();
    std::fs::write(&cache, c.to_string()).unwrap();
    let row = f.quota();
    assert_eq!(
        f.calls("probe-calls"),
        1,
        "asked inside the server's wait: {row}"
    );
    assert_eq!(
        row["seven_day"]["used_pct"], 90.0,
        "the reading is still shown: {row}"
    );
}

/// A refusal that names a spent window asks to wait until the window's reset, which can
/// come sooner: the account was reset by hand. Every quarter of an hour shows that.
#[test]
fn a_spent_window_is_looked_at_again_before_its_reset() {
    let f = Fixture::new();
    let spent = served("1.0", now() + 7200)
        .replace("HTTP/2 200\r\n", "HTTP/2 429\r\nretry-after: 7200\r\n")
        .replace(
            "\r\n\r\n",
            "\r\nanthropic-ratelimit-unified-7d-status: rejected\r\n\r\n",
        );
    f.answer(429, &spent);
    let row = f.quota();
    assert_eq!(row["seven_day"]["used_pct"], 100.0, "{row}");
    f.answer(200, &served("0.0", now() + 86400));
    f.quota();
    assert_eq!(f.calls("probe-calls"), 1, "once in a quarter of an hour");
    let cache = f.root.path().join(".local/share/swapdex/quota-cache.json");
    let mut c: serde_json::Value = serde_json::from_slice(&std::fs::read(&cache).unwrap()).unwrap();
    c["fixture"]["at"] = (now() - 20 * 60).into();
    std::fs::write(&cache, c.to_string()).unwrap();
    let row = f.quota();
    assert_eq!(row["seven_day"]["used_pct"], 0.0, "{row}");
}

/// The wait follows the account through a rename. Keyed by name and left
/// behind, it let the renamed account be asked at once inside the server's
/// two hours.
#[test]
fn a_renamed_account_keeps_its_wait() {
    let f = Fixture::new();
    f.answer(429, "HTTP/2 429\r\nretry-after: 7200\r\n\r\n");
    f.quota();
    let out = f.swapdex(&["rename", "fixture", "renamed"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let row = f.quota_of("renamed");
    assert_eq!(f.calls("probe-calls"), 1, "asked inside the wait: {row}");
    let detail = row["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("429"), "the reason moved with it: {row}");
}

/// A removed account's wait goes with it. Left behind, the next account
/// registered under that name showed a stranger's 429 and was not asked.
#[test]
fn a_removed_accounts_wait_is_not_inherited() {
    let f = Fixture::new();
    f.answer(429, "HTTP/2 429\r\nretry-after: 7200\r\n\r\n");
    f.quota();
    let out = f.swapdex(&["rm", "fixture", "--yes"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    register(&f.root.path().join(".local/share/swapdex"), "fixture");
    f.answer(200, &served("0.3", now() + 86400));
    let row = f.quota();
    assert_eq!(
        f.calls("probe-calls"),
        2,
        "the new account was not asked: {row}"
    );
    assert_eq!(row["seven_day"]["used_pct"], 30.0, "{row}");
}
