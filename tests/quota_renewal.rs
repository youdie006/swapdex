//! Quota reads must never renew or rewrite a saved credential.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Child;
use std::process::{Command, Output};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
struct ReapedChild(Option<Child>);

#[cfg(target_os = "linux")]
impl Drop for ReapedChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(target_os = "linux")]
fn wait_for(path: &Path) {
    let started = Instant::now();
    while !path.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct Fixture {
    root: tempfile::TempDir,
    slot: PathBuf,
    curl: PathBuf,
}

impl Fixture {
    fn new(with_saved_profile: bool) -> Self {
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join(".local/share/swapdex");
        let slot = store.join("slots/current");
        std::fs::create_dir_all(&slot).unwrap();
        std::fs::write(
            slot.join(".claude.json"),
            serde_json::json!({
                "oauthAccount": {
                    "accountUuid": "current-user",
                    "organizationUuid": "current-org",
                    "emailAddress": "current@example.com"
                }
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            slot.join(".credentials.json"),
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "OLD-ACCESS",
                    "refreshToken": "OLD-REFRESH",
                    "expiresAt": 1,
                    "refreshTokenExpiresAt": 9_000_000_000_000_i64
                }
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            store.join("slots.json"),
            serde_json::json!([{
                "name": "work",
                "id": "current",
                "tool": "claude-code",
                "adopted": false,
                "config_dir": slot
            }])
            .to_string(),
        )
        .unwrap();
        std::fs::write(store.join("active-claude"), slot.to_str().unwrap()).unwrap();

        if with_saved_profile {
            let saved = store.join("accounts/work/claude-code");
            std::fs::create_dir_all(&saved).unwrap();
            std::fs::write(
                saved.join("oauth_account"),
                serde_json::json!({
                    "accountUuid": "old-snapshot-user",
                    "emailAddress": "old-snapshot@example.com"
                })
                .to_string(),
            )
            .unwrap();
            std::fs::write(
                saved.join("credentials"),
                serde_json::json!({
                    "claudeAiOauth": {
                        "accessToken": "OLD-SNAPSHOT-ACCESS",
                        "expiresAt": 9_000_000_000_000_i64
                    }
                })
                .to_string(),
            )
            .unwrap();
        }

        let curl = root.path().join("fake-curl");
        std::fs::write(
            &curl,
            r#"#!/bin/sh
cfg=$(cat)
case "$cfg" in
  *oauth.test*)
    printf x >> "$HOME/oauth-calls"
    case "$cfg" in *OLD-REFRESH*) ;; *) exit 92 ;; esac
    printf '{"access_token":"NEW-ACCESS","refresh_token":"NEW-REFRESH","expires_in":3600}\n200'
    ;;
  *OLD-ACCESS*)
    printf x >> "$HOME/old-usage-calls"
    printf '{"error":"old access rejected"}\n401'
    ;;
  *api/oauth/usage*sk-ant-oat01-LONG*)
    printf x >> "$HOME/long-token-usage-calls"
    printf '{"error":{"type":"permission_error","message":"OAuth token does not meet scope requirement user:profile"}}\n403'
    ;;
  *v1/messages*sk-ant-oat01-LONG*)
    # The one-token request swapdex reads such an account's usage with. This
    # fixture has no headers to give it, so the reading falls back.
    printf x >> "$HOME/long-token-probe-calls"
    printf '{"type":"error","error":{"type":"overloaded_error"}}\n529'
    ;;
  *VALID-ACCESS*)
    printf x >> "$HOME/valid-usage-calls"
    printf '{"five_hour":{"utilization":12}}\n200'
    ;;
  *OLD-SNAPSHOT-ACCESS*)
    printf x >> "$HOME/snapshot-usage-calls"
    printf '{"five_hour":{"utilization":99}}\n200'
    ;;
  *NEW-ACCESS*)
    printf x >> "$HOME/new-usage-calls"
    printf '{"five_hour":{"utilization":12}}\n200'
    ;;
  *NATIVE-ACCESS*)
    printf x >> "$HOME/native-usage-calls"
    printf '{"five_hour":{"utilization":23}}\n200'
    ;;
  *LIVE-EXPIRED-ACCESS*)
    printf x >> "$HOME/live-expired-usage-calls"
    printf '{"five_hour":{"utilization":77}}\n200'
    ;;
  *SAVED-ACCESS*)
    printf x >> "$HOME/saved-usage-calls"
    printf '{"five_hour":{"utilization":99}}\n200'
    ;;
  *) exit 91 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o700)).unwrap();

        Self { root, slot, curl }
    }

    fn quota_command_with_json(&self, json: bool) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_swapdex"));
        command
            .arg("quota")
            .env("SWAPDEX_ROOT", self.root.path())
            .env("HOME", self.root.path())
            .env("SWAPDEX_CURL", &self.curl)
            .env("SWAPDEX_OAUTH_URL", "https://oauth.test/token")
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
            .env_remove("SWAPDEX_TEST_REFRESH_COUNT")
            .env_remove("SWAPDEX_TEST_REFRESH_STARTED")
            .env_remove("SWAPDEX_TEST_REFRESH_RELEASE");
        if json {
            command.arg("--json");
        }
        command
    }

    fn quota_command(&self) -> Command {
        self.quota_command_with_json(true)
    }

    fn quota(&self) -> serde_json::Value {
        let out = self.quota_command().output().unwrap();
        self.output(out)
    }

    fn human_quota(&self) -> Output {
        self.quota_command_with_json(false).output().unwrap()
    }

    fn credential_bytes(&self) -> Vec<u8> {
        std::fs::read(self.slot.join(".credentials.json")).unwrap()
    }

    fn write_credential(&self, access_token: &str, expires_at: i64) {
        std::fs::write(
            self.slot.join(".credentials.json"),
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": access_token,
                    "refreshToken": "OLD-REFRESH",
                    "expiresAt": expires_at,
                    "refreshTokenExpiresAt": 9_000_000_000_000_i64
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    fn output(&self, out: Output) -> serde_json::Value {
        assert!(
            out.status.success(),
            "quota exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
            panic!(
                "quota returned invalid JSON ({error}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        })
    }

    fn calls(&self, name: &str) -> usize {
        std::fs::read(self.root.path().join(name))
            .map(|bytes| bytes.len())
            .unwrap_or(0)
    }

    fn row<'a>(&self, value: &'a serde_json::Value) -> &'a serde_json::Value {
        value["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == "work")
            .expect("work quota row")
    }

    fn assert_expired_read_was_read_only(
        &self,
        value: &serde_json::Value,
        credential_before: &[u8],
    ) {
        let row = self.row(value);
        assert_eq!(row["status"], "offline", "{row}");
        assert_eq!(row["email"], "current@example.com", "{row}");
        assert!(
            row["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("expired")),
            "expired state was hidden: {row}"
        );
        assert_eq!(self.calls("oauth-calls"), 0, "quota invoked OAuth");
        assert_eq!(self.calls("new-usage-calls"), 0, "renewed token was used");
        assert_eq!(self.calls("old-usage-calls"), 0, "expired token was used");
        assert_eq!(
            self.calls("snapshot-usage-calls"),
            0,
            "saved profile substituted for its backing slot"
        );
        assert_eq!(
            std::fs::read(self.slot.join(".credentials.json")).unwrap(),
            credential_before,
            "quota rewrote the saved credential"
        );
    }
}

#[test]
fn slot_only_quota_json_reports_expired_without_oauth_or_a_credential_write() {
    let fixture = Fixture::new(false);
    let credential_before = fixture.credential_bytes();

    let value = fixture.quota();

    fixture.assert_expired_read_was_read_only(&value, &credential_before);
    let detail = fixture.row(&value)["detail"].as_str().unwrap();
    // Its refresh token is live: idle, not a failed renewal.
    assert!(detail.contains("renews on next use"), "{detail}");
    assert!(!detail.contains("renewal deferred"), "{detail}");
}

#[test]
fn slot_only_human_quota_reports_expired_without_oauth_or_a_credential_write() {
    let fixture = Fixture::new(false);
    let credential_before = fixture.credential_bytes();

    let out = fixture.human_quota();
    assert!(
        out.status.success(),
        "quota exited {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("work (active)"),
        "account missing: {stdout}"
    );
    assert!(stdout.contains("expired"), "expired state hidden: {stdout}");
    assert_eq!(fixture.calls("oauth-calls"), 0, "quota invoked OAuth");
    assert_eq!(
        fixture.calls("old-usage-calls"),
        0,
        "expired token was used"
    );
    assert_eq!(fixture.credential_bytes(), credential_before);
}

/// The doctor row for a deferred Claude renewal must say what Claude does.
///
/// A native Claude session refreshes its own token about hourly, so swapdex
/// stands down while one holds the login - and the login stays fresh. Measured
/// on a real machine: authority file refreshed within the hour, holders with
/// hours of CPU time, nothing waiting on anything. The Codex wording "it
/// renews once that session exits" is false here - nothing renews on exit, the
/// session already is - and read literally it sends the reader to kill a
/// healthy session. `quota` already words the Claude case correctly.
#[cfg(target_os = "linux")]
#[test]
fn doctor_says_the_native_claude_session_renews_the_login_itself() {
    let fixture = Fixture::new(false);
    let claude = fixture.root.path().join("claude");
    // To the shell, blocked reading a stdin pipe the test holds open:
    // Ubuntu 26.04's sleep is a uutils multicall binary that refuses to
    // run under another name. comm still comes from the link.
    std::os::unix::fs::symlink("/bin/sh", &claude).unwrap();
    let held = ReapedChild(Some(
        Command::new(&claude)
            .args(["-c", "read _"])
            .stdin(std::process::Stdio::piped())
            .env("CLAUDE_CONFIG_DIR", &fixture.slot)
            .spawn()
            .unwrap(),
    ));
    wait_for(Path::new(&format!(
        "/proc/{}/environ",
        held.0.as_ref().unwrap().id()
    )));

    // Same environment the quota command runs under, but `doctor` - the
    // quota builder pins its own subcommand.
    let out = Command::new(env!("CARGO_BIN_EXE_swapdex"))
        .arg("doctor")
        .env("SWAPDEX_ROOT", fixture.root.path())
        .env("HOME", fixture.root.path())
        .env("SWAPDEX_CURL", &fixture.curl)
        .env("SWAPDEX_OAUTH_URL", "https://oauth.test/token")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
        .output()
        .unwrap();
    drop(held);
    let said =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("renewal deferred"),
        "doctor stopped reporting the deferral, so this measures nothing:\n{said}"
    );
    assert!(
        !said.contains("renews once that session exits"),
        "doctor tells a Claude user the login renews on exit - it renews itself:\n{said}"
    );
    assert!(
        said.contains("native session") || said.contains("refreshes this login itself"),
        "doctor does not say the session is doing the renewing:\n{said}"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn an_expired_slot_owned_by_native_claude_is_still_only_reported() {
    let fixture = Fixture::new(false);
    let credential_before = fixture.credential_bytes();
    let claude = fixture.root.path().join("claude");
    std::os::unix::fs::symlink("/bin/sh", &claude).unwrap();
    let mut held = ReapedChild(Some(
        Command::new(&claude)
            .args(["-c", "read _"])
            .stdin(std::process::Stdio::piped())
            .env("CLAUDE_CONFIG_DIR", &fixture.slot)
            .spawn()
            .unwrap(),
    ));
    wait_for(Path::new(&format!(
        "/proc/{}/environ",
        held.0.as_ref().unwrap().id()
    )));

    let value = fixture.quota();
    let row = fixture.row(&value);

    assert_eq!(row["status"], "offline", "{row}");
    assert!(
        row["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("expired")
                && detail.contains("renewal deferred")
                && detail.contains("native session")),
        "expired state was hidden: {row}"
    );
    let human = fixture.human_quota();
    assert!(human.status.success(), "{human:?}");
    assert!(
        String::from_utf8_lossy(&human.stdout).contains("renewal deferred to native session"),
        "native ownership missing from human quota: {human:?}"
    );
    assert_eq!(fixture.calls("oauth-calls"), 0, "quota invoked OAuth");
    assert_eq!(
        fixture.calls("old-usage-calls"),
        0,
        "expired token was used"
    );
    assert_eq!(fixture.credential_bytes(), credential_before);
    held.0.as_mut().unwrap().kill().unwrap();
    held.0.as_mut().unwrap().wait().unwrap();
    held.0 = None;
}

#[test]
#[cfg(target_os = "linux")]
fn a_current_native_owner_supplies_only_the_same_accounts_credential() {
    let fixture = Fixture::new(false);
    let credential_before = fixture.credential_bytes();
    let native = fixture.root.path().join(".claude");
    std::fs::create_dir_all(&native).unwrap();
    std::fs::write(
        fixture.root.path().join(".claude.json"),
        serde_json::json!({
            "oauthAccount": {
                "accountUuid": "current-user",
                "organizationUuid": "current-org",
                "emailAddress": "current@example.com"
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        native.join(".credentials.json"),
        serde_json::json!({
            "claudeAiOauth": {
                "accessToken": "NATIVE-ACCESS",
                "refreshToken": "NATIVE-REFRESH",
                "expiresAt": 9_000_000_000_000_i64
            }
        })
        .to_string(),
    )
    .unwrap();
    let claude = fixture.root.path().join("native-bin/claude");
    std::fs::create_dir_all(claude.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/bin/sh", &claude).unwrap();
    let mut held = ReapedChild(Some(
        Command::new(&claude)
            .args(["-c", "read _"])
            .stdin(std::process::Stdio::piped())
            .env_clear()
            .env("HOME", fixture.root.path())
            .spawn()
            .unwrap(),
    ));
    let pid = held.0.as_ref().unwrap().id();
    wait_for(Path::new(&format!("/proc/{pid}/environ")));

    let value = fixture.quota();
    let row = fixture.row(&value);

    assert_eq!(row["status"], "ok", "{row}");
    assert_eq!(row["email"], "current@example.com", "{row}");
    assert_eq!(row["five_hour"]["used_pct"], 23.0, "{row}");
    assert_eq!(fixture.calls("native-usage-calls"), 1);
    assert_eq!(fixture.calls("oauth-calls"), 0, "native token was rotated");
    assert_eq!(
        fixture.calls("old-usage-calls"),
        0,
        "slot token substituted"
    );
    assert_eq!(fixture.credential_bytes(), credential_before);
    held.0.as_mut().unwrap().kill().unwrap();
    held.0.as_mut().unwrap().wait().unwrap();
    held.0 = None;
}

#[test]
fn a_valid_slot_token_is_read_without_oauth_or_a_credential_write() {
    let fixture = Fixture::new(false);
    fixture.write_credential("VALID-ACCESS", 9_000_000_000_000_i64);
    let credential_before = fixture.credential_bytes();

    let value = fixture.quota();
    let row = fixture.row(&value);

    assert_eq!(row["status"], "ok", "{row}");
    assert_eq!(row["email"], "current@example.com", "{row}");
    assert_eq!(row["five_hour"]["used_pct"], 12.0, "{row}");
    assert_eq!(fixture.calls("oauth-calls"), 0, "quota invoked OAuth");
    assert_eq!(fixture.calls("valid-usage-calls"), 1, "usage was not read");
    assert_eq!(fixture.credential_bytes(), credential_before);
}

#[test]
fn saved_profile_quota_reads_its_expired_authoritative_slot_without_oauth_or_a_write() {
    let fixture = Fixture::new(true);
    let credential_before = fixture.credential_bytes();
    let snapshot = fixture
        .root
        .path()
        .join(".local/share/swapdex/accounts/work/claude-code/credentials");
    let snapshot_before = std::fs::read(&snapshot).unwrap();

    let value = fixture.quota();

    fixture.assert_expired_read_was_read_only(&value, &credential_before);
    assert_eq!(
        std::fs::read(snapshot).unwrap(),
        snapshot_before,
        "quota rewrote the saved profile credential"
    );
}

#[test]
fn matching_unslotted_profile_does_not_send_an_expired_live_credential() {
    let fixture = Fixture::new(true);
    let store = fixture.root.path().join(".local/share/swapdex");
    std::fs::remove_file(store.join("slots.json")).unwrap();
    std::fs::remove_file(store.join("active-claude")).unwrap();

    let profile = store.join("accounts/work/claude-code");
    std::fs::write(
        profile.join("oauth_account"),
        serde_json::json!({
            "accountUuid": "current-user",
            "emailAddress": "current@example.com"
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        profile.join("credentials"),
        serde_json::json!({
            "claudeAiOauth": {
                "accessToken": "SAVED-ACCESS",
                "expiresAt": 9_000_000_000_000_i64
            }
        })
        .to_string(),
    )
    .unwrap();

    let native = fixture.root.path().join(".claude");
    std::fs::create_dir_all(&native).unwrap();
    std::fs::write(
        fixture.root.path().join(".claude.json"),
        serde_json::json!({
            "oauthAccount": {
                "accountUuid": "current-user",
                "organizationUuid": "current-org",
                "emailAddress": "current@example.com"
            }
        })
        .to_string(),
    )
    .unwrap();
    let live_credential = native.join(".credentials.json");
    std::fs::write(
        &live_credential,
        serde_json::json!({
            "claudeAiOauth": {
                "accessToken": "LIVE-EXPIRED-ACCESS",
                "refreshToken": "LIVE-EXPIRED-REFRESH",
                "expiresAt": 1,
                "refreshTokenExpiresAt": 9_000_000_000_000_i64
            }
        })
        .to_string(),
    )
    .unwrap();
    let live_before = std::fs::read(&live_credential).unwrap();
    let saved_before = std::fs::read(profile.join("credentials")).unwrap();

    let value = fixture.quota();
    let row = fixture.row(&value);

    assert_eq!(row["status"], "offline", "{row}");
    assert!(
        row["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("expired")),
        "expired live credential was hidden: {row}"
    );
    assert_eq!(fixture.calls("oauth-calls"), 0, "quota invoked OAuth");
    assert_eq!(
        fixture.calls("live-expired-usage-calls"),
        0,
        "expired live token reached the usage endpoint"
    );
    assert_eq!(
        fixture.calls("saved-usage-calls"),
        0,
        "saved snapshot substituted for the matching live login"
    );
    assert_eq!(std::fs::read(live_credential).unwrap(), live_before);
    assert_eq!(
        std::fs::read(profile.join("credentials")).unwrap(),
        saved_before
    );
}

/// A 1-year token is for model requests only, and the usage endpoint answers
/// it 403 for want of `user:profile`. Read as a rejected login, that told the
/// user to sign in again on every screen, about an account serving fine. Its
/// usage is what the proxy saw on the responses it served.
#[test]
fn an_account_on_its_1_year_token_is_not_asked_and_not_called_expired() {
    let fixture = Fixture::new(false);
    let token = "sk-ant-oat01-LONGLIVEDTESTTOKENxxxxxxxxxxxxxxxxxxxxxxxxxx";
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let write = |path: PathBuf, value: serde_json::Value| {
        std::fs::write(&path, value.to_string()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    write(
        fixture.slot.join(".credentials.json"),
        serde_json::json!({"claudeAiOauth": {
            "accessToken": token, "refreshToken": null, "expiresAt": null,
            "scopes": ["user:inference"], "subscriptionType": "max"}}),
    );
    write(
        fixture.slot.join(".swapdex-long-token.json"),
        serde_json::json!({"version": 1, "token": token, "saved_at_ms": now_ms}),
    );

    let row = fixture.row(&fixture.quota()).clone();
    assert!(
        !fixture.root.path().join("long-token-usage-calls").exists(),
        "the usage endpoint was asked about a token it cannot answer: {row}"
    );
    assert_ne!(row["status"], "expired", "{row}");
    assert!(
        row["detail"]
            .as_str()
            .is_some_and(|d| d.contains("1-year token")),
        "{row}"
    );

    // It was read the only way it can be, with a one-token request.
    assert!(
        fixture.root.path().join("long-token-probe-calls").exists(),
        "{row}"
    );

    // What the proxy recorded from served responses is shown, however old,
    // when no newer reading can be taken.
    let now = now_ms / 1000;
    write(
        fixture
            .root
            .path()
            .join(".local/share/swapdex/quota-cache.json"),
        serde_json::json!({"work": {"five_h": 42.0, "five_h_reset": now + 3600,
            "seven_d": 17.0, "seven_d_reset": now + 86_400, "at": now - 1800}}),
    );
    let row = fixture.row(&fixture.quota()).clone();
    assert!(
        !fixture.root.path().join("long-token-usage-calls").exists(),
        "{row}"
    );
    assert_eq!(row["status"], "ok", "{row}");
    assert_eq!(row["five_hour"]["used_pct"], 42.0, "{row}");
}
