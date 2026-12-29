//! macOS does not open the login keychain to a session that came in over ssh. That says
//! something about the session and nothing about the account: the proxy reads and serves
//! it.

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// One signed-in slot, `work`, and a curl that notes when it is asked.
fn machine() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join(".local/share/swapdex");
    let slot = store.join("slots/work");
    std::fs::create_dir_all(&slot).unwrap();
    let who = serde_json::json!({"oauthAccount":
        {"accountUuid": "uuid-of-work", "emailAddress": "work@example.com"}});
    std::fs::write(slot.join(".claude.json"), who.to_string()).unwrap();
    let login = serde_json::json!({"claudeAiOauth":
        {"accessToken": "AT", "refreshToken": "RT", "expiresAt": 9_000_000_000_000_i64}});
    std::fs::write(slot.join(".credentials.json"), login.to_string()).unwrap();
    let slots = serde_json::json!([{
        "name": "work", "id": "work", "tool": "claude-code", "adopted": false,
        "config_dir": slot
    }]);
    std::fs::write(store.join("slots.json"), slots.to_string()).unwrap();
    std::fs::write(store.join("active-claude"), slot.to_str().unwrap()).unwrap();
    let curl = root.path().join("curl");
    let asked = root.path().join("asked");
    let script = format!("#!/bin/sh\ntouch '{}'\nexit 7\n", asked.display());
    std::fs::write(&curl, script).unwrap();
    std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
    root
}

/// As the proxy leaves it: 40% of the week, so many seconds ago.
fn proxy_read(root: &std::path::Path, seconds: i64) -> i64 {
    let at = now() - seconds;
    let cache = serde_json::json!({"work":
        {"seven_d": 40.0, "seven_d_reset": now() + 300_000, "at": at, "on_credits": true}});
    let file = root.join(".local/share/swapdex/quota-cache.json");
    std::fs::write(file, cache.to_string()).unwrap();
    at
}

fn run(root: &std::path::Path, locked: bool, args: &[&str]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_swapdex"));
    command
        .args(args)
        .env("SWAPDEX_ROOT", root)
        .env("HOME", root)
        .env("SWAPDEX_CURL", root.join("curl"))
        .env_remove("CLAUDE_CONFIG_DIR");
    if locked {
        command.env("SWAPDEX_LOCKED_KEYCHAIN", "1");
    }
    let out = command.output().unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn row(root: &std::path::Path, args: &[&str]) -> serde_json::Value {
    let said: serde_json::Value = serde_json::from_str(&run(root, true, args)).unwrap();
    let rows = said.get("accounts").unwrap_or(&said).as_array().unwrap();
    let rows: Vec<_> = rows.iter().filter(|row| row["name"] == "work").collect();
    assert_eq!(rows.len(), 1, "{said}");
    rows[0].clone()
}

#[test]
fn the_proxys_reading_stands_in_for_a_login_this_session_cannot_read() {
    let root = machine();
    let at = proxy_read(root.path(), 300);
    for args in [
        &["quota", "--json"][..],
        &["quota", "--json", "--fresh-within", "60"],
    ] {
        let row = row(root.path(), args);
        assert_eq!(row["status"], "ok", "{row}");
        assert_eq!(row["seven_day"]["remaining_pct"], 60.0, "{row}");
        assert_eq!(row["observed_at"], at, "its age goes with it: {row}");
        assert_eq!(row["on_credits"], true, "{row}");
    }
    assert!(
        !root.path().join("asked").exists(),
        "there is no token to ask with"
    );
    let said = run(root.path(), true, &["quota"]);
    for part in [
        "cannot read the keychain",
        "last reading, 5m ago",
        "60% left",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

/// An old number is shown as old, and none as none. Neither is the network's fault.
#[test]
fn without_a_recent_reading_it_is_unreadable_and_not_offline() {
    let root = machine();
    let none = row(root.path(), &["quota", "--json"]);
    assert_eq!(none["status"], "unreadable", "{none}");
    assert!(none["seven_day"].is_null(), "{none}");
    let why = none["detail"].as_str().unwrap();
    assert!(why.contains("cannot read the keychain"), "{none}");

    let at = proxy_read(root.path(), 3 * 3600);
    let old = row(root.path(), &["quota", "--json"]);
    assert_eq!(old["status"], "unreadable", "{old}");
    assert_eq!(old["seven_day"]["remaining_pct"], 60.0, "{old}");
    assert_eq!(old["observed_at"], at, "{old}");
    assert_eq!(
        old["on_credits"], true,
        "extra usage goes on after it: {old}"
    );
}

/// Nobody has used the account since yesterday, so its access token has lapsed and the
/// proxy takes no new reading either. It notes that, and nothing is wrong.
#[test]
fn an_idle_account_is_idle_and_not_unreadable() {
    let root = machine();
    let at = now() - 9 * 3600;
    let file = root.path().join(".local/share/swapdex/quota-cache.json");
    // The note is good until the sign-in ends. A proxy that has stopped takes none back.
    for (ends, status) in [(-60, "unreadable"), (900_000, "idle")] {
        let cache = serde_json::json!({"work": {"seven_d": 40.0,
            "seven_d_reset": now() + 300_000, "at": at, "idle_until": now() + ends}});
        std::fs::write(&file, cache.to_string()).unwrap();
        let row = row(root.path(), &["quota", "--json", "--fresh-within", "60"]);
        assert_eq!(row["status"], status, "{row}");
        assert_eq!(row["seven_day"]["remaining_pct"], 60.0, "{row}");
        assert_eq!(row["observed_at"], at, "{row}");
    }
    let said = run(root.path(), true, &["quota"]);
    for part in ["renews on next use", "last reading, 9h ago"] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

/// The proxy started after the account had gone to sleep, or its windows have reset since:
/// there is a note and no reading. "last reading, 499000h ago" was made of that.
#[test]
fn a_note_without_a_reading_has_no_age() {
    let root = machine();
    let cache = serde_json::json!({"work": {"at": 0, "idle_until": now() + 900_000}});
    let file = root.path().join(".local/share/swapdex/quota-cache.json");
    std::fs::write(file, cache.to_string()).unwrap();
    let row = row(root.path(), &["quota", "--json"]);
    assert_eq!(row["status"], "idle", "{row}");
    assert!(row["observed_at"].is_null(), "{row}");
    assert!(row["seven_day"].is_null(), "{row}");
    let said = run(root.path(), true, &["quota"]);
    assert!(said.contains("renews on next use"), "{said}");
    assert!(!said.contains("last reading"), "{said}");
    let said = run(root.path(), true, &["serve", "--tool", "claude", "--quiet"]);
    assert!(
        said.contains("usage unread") && !said.contains("old"),
        "{said}"
    );
}

#[test]
fn only_the_network_is_offline() {
    let root = machine();
    let said: serde_json::Value =
        serde_json::from_str(&run(root.path(), false, &["quota", "--json"])).unwrap();
    assert!(root.path().join("asked").exists());
    assert_eq!(said["accounts"][0]["status"], "offline", "{said}");
    assert!(said["offline"].is_string(), "{said}");

    // A saved copy that nothing renews has run out, which is known without asking.
    let root = tempfile::tempdir().unwrap();
    let saved = root
        .path()
        .join(".local/share/swapdex/accounts/work/claude-code");
    std::fs::create_dir_all(&saved).unwrap();
    let who = serde_json::json!({"accountUuid": "uuid", "emailAddress": "work@example.com"});
    std::fs::write(saved.join("oauth_account"), who.to_string()).unwrap();
    let login = serde_json::json!({"claudeAiOauth": {"accessToken": "AT", "expiresAt": 1000}});
    std::fs::write(saved.join("credentials"), login.to_string()).unwrap();
    let row = row(root.path(), &["quota", "--json"]);
    assert_eq!(row["status"], "expired", "{row}");
    let why = row["detail"].as_str().unwrap();
    assert!(why.contains("saved token expired"), "{row}");
}

/// A warning is about the account.
#[test]
fn a_locked_keychain_is_a_note_and_no_warning() {
    let root = machine();
    let row = row(root.path(), &["ls", "--json"]);
    assert_eq!(row["warning"], serde_json::Value::Null, "{row}");
    let note = row["note"].as_str().unwrap();
    assert!(note.contains("cannot read the keychain"), "{row}");
    let said = run(root.path(), true, &["ls"]);
    assert!(said.contains("cannot read the keychain"), "{said}");
    let readable: serde_json::Value =
        serde_json::from_str(&run(root.path(), false, &["ls", "--json"])).unwrap();
    assert_eq!(readable[0]["note"], serde_json::Value::Null, "{readable}");
}
