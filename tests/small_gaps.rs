//! Small things that were wrong and hurt nobody for long (#213).

use std::process::Command;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Signed-in Claude slots. The first is where sessions start.
fn machine(names: &[&str]) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join(".local/share/swapdex");
    let mut slots = Vec::new();
    for name in names {
        let dir = store.join("slots").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let login = serde_json::json!({"claudeAiOauth":
            {"accessToken": "AT", "refreshToken": "RT", "expiresAt": 9_000_000_000_000_i64}});
        std::fs::write(dir.join(".credentials.json"), login.to_string()).unwrap();
        slots.push(serde_json::json!({
            "name": name, "id": name, "tool": "claude-code", "adopted": false,
            "config_dir": dir
        }));
    }
    std::fs::write(
        store.join("slots.json"),
        serde_json::json!(slots).to_string(),
    )
    .unwrap();
    let first = store.join("slots").join(names[0]);
    std::fs::write(store.join("active-claude"), first.to_str().unwrap()).unwrap();
    root
}

fn run(root: &std::path::Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_swapdex"))
        .args(args)
        .env("SWAPDEX_ROOT", root)
        .env("HOME", root)
        .env("SWAPDEX_CURL", "/bin/false")
        .env_remove("CLAUDE_CONFIG_DIR")
        .output()
        .unwrap();
    let said = [out.stdout, out.stderr].concat();
    let code = out.status.code().unwrap();
    (code, String::from_utf8(said).unwrap())
}

fn payer(root: &std::path::Path) -> String {
    let (_, said) = run(root, &["serve", "--tool", "claude", "--quiet"]);
    said.split_whitespace().next().unwrap_or("nobody").into()
}

/// The dashboard's `r`, "back to last account", runs this, and it knew no `-`.
#[test]
fn serve_dash_goes_back_to_who_paid_before() {
    let root = machine(&["a", "b", "c"]);
    for name in ["b", "c"] {
        assert_eq!(run(root.path(), &["serve", name]).0, 0);
    }
    for back in ["b", "c", "b"] {
        let (code, said) = run(root.path(), &["serve", "-", "--tool", "claude"]);
        assert_eq!((code, payer(root.path()).as_str()), (0, back), "{said}");
    }
    // With two accounts it is the other one, whatever the record says.
    let root = machine(&["a", "b"]);
    let (code, said) = run(root.path(), &["serve", "-"]);
    assert_eq!((code, payer(root.path()).as_str()), (0, "b"), "{said}");
    // Nobody paid before.
    let root = machine(&["a", "b", "c"]);
    let (code, said) = run(root.path(), &["serve", "-"]);
    assert_eq!((code, payer(root.path()).as_str()), (5, "a"), "{said}");
    assert!(said.contains("swapdex serve <a|b|c>"), "{said}");
}

/// "5h 100% left (read 2447h31m ago)": the reading named no reset, and only a reset
/// ended one.
#[test]
fn a_reading_without_a_reset_ends_with_its_window() {
    let root = machine(&["a"]);
    let file = root.path().join(".local/share/swapdex/quota-cache.json");
    for (hours, five_h, seven_d) in [(4, true, true), (6, false, true), (169, false, false)] {
        let at = now() - hours * 3600;
        let cache = serde_json::json!({"a": {"five_h": 0.0, "seven_d": 10.0, "at": at}});
        std::fs::write(&file, cache.to_string()).unwrap();
        let (_, said) = run(root.path(), &["serve", "--tool", "claude", "--quiet"]);
        assert_eq!(said.contains("5h"), five_h, "{hours} h: {said}");
        assert_eq!(said.contains("7d"), seven_d, "{hours} h: {said}");
    }
}

/// An account without a 5-hour window, out of its week: "usage unread". A reading of 100%
/// in every window it has was dropped as a misreading of a version long gone.
#[test]
fn a_spent_week_is_shown_as_spent() {
    let root = machine(&["a"]);
    let cache = serde_json::json!({"a":
        {"seven_d": 100.0, "seven_d_reset": now() + 90_000, "at": now() - 60}});
    let file = root.path().join(".local/share/swapdex/quota-cache.json");
    std::fs::write(file, cache.to_string()).unwrap();
    let (_, said) = run(root.path(), &["serve", "--tool", "claude", "--quiet"]);
    assert!(said.contains("7d 0%"), "{said}");
}

/// The account the user chose is held out and the proxy serves from another one. Only
/// the dashboard said so; `ls`, `serve` and the status line named the chosen one.
#[test]
fn every_screen_names_the_account_that_pays() {
    let root = machine(&["a", "b"]);
    let store = root.path().join(".local/share/swapdex");
    let cache = serde_json::json!({"a": {"seven_d": 90.0, "at": now()},
        "b": {"seven_d": 20.0, "at": now()}});
    std::fs::write(store.join("quota-cache.json"), cache.to_string()).unwrap();
    assert_eq!(run(root.path(), &["serve", "a"]).0, 0);
    let marked = |root: &std::path::Path| -> Vec<String> {
        let (_, listed) = run(root, &["ls"]);
        let pays = listed.lines().filter(|line| line.contains("<- pays"));
        pays.map(|line| {
            line.trim_start_matches(['*', ' '])
                .chars()
                .take(1)
                .collect()
        })
        .collect()
    };
    let quiet = &["serve", "--tool", "claude", "--quiet"][..];
    assert_eq!(marked(root.path()), ["a"]);
    // A proxy runs, and has served from `b` since.
    let me = std::process::id();
    std::fs::write(store.join("proxy"), format!("{me} 8787 test")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(store.join("proxy-serving"), "b").unwrap();
    assert_eq!(marked(root.path()), ["b"]);
    let (_, said) = run(root.path(), quiet);
    assert!(said.starts_with("b ") && said.contains("7d 80%"), "{said}");
    let (_, said) = run(root.path(), &["serve", "--tool", "claude"]);
    assert!(
        said.contains("served by 'b'") && said.contains("you chose 'a'"),
        "{said}"
    );
    // `serve a` is a new choice, and stands until the proxy has served again.
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(run(root.path(), &["serve", "a"]).0, 0);
    assert_eq!(marked(root.path()), ["a"]);
    // So is `use b`, which takes the earlier choice back.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (code, said) = run(root.path(), &["use", "b", "--tool", "claude"]);
    assert_eq!((code, marked(root.path())), (0, vec!["b".into()]), "{said}");
    let (_, said) = run(root.path(), quiet);
    assert!(said.starts_with("b "), "{said}");
    std::fs::write(store.join("proxy-serving"), "a").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(run(root.path(), &["use", "b", "--tool", "claude"]).0, 0);
    assert_eq!(
        marked(root.path()),
        ["b"],
        "the proxy served from a before that"
    );
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(store.join("proxy-serving"), "a").unwrap();
    assert_eq!(marked(root.path()), ["a"], "and has since");
    // An account that is gone pays for nothing.
    assert_eq!(run(root.path(), &["serve", "a"]).0, 0);
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(store.join("proxy-serving"), "gone").unwrap();
    assert_eq!(marked(root.path()), ["a"]);
}
