//! An npm update can unlink the ELF while its picker is still open on Linux.
#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::{fs::PermissionsExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Picker {
    child: Child,
    terminal: File,
    output: String,
}

impl Picker {
    fn start(binary: &Path, root: &Path, curl: &Path) -> Self {
        let (mut master, mut slave) = (-1, -1);
        let size = libc::winsize {
            ws_row: 35,
            ws_col: 170,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    &size,
                )
            },
            0
        );
        let terminal = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let mut command = Command::new(binary);
        command
            .arg("ui")
            .env("SWAPDEX_ROOT", root)
            .env("SWAPDEX_CURL", curl)
            .env("TERM", "xterm-256color")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        let fd = terminal.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            assert_ne!(flags, -1);
            assert_ne!(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK), -1);
        }
        Self {
            child,
            terminal,
            output: String::new(),
        }
    }

    fn wait_until(&mut self, predicate: impl Fn(&str) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            let mut buf = [0u8; 65536];
            match self.terminal.read(&mut buf) {
                Ok(n) if n > 0 => {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.contains("\x1b[6n") {
                        self.terminal.write_all(b"\x1b[1;1R").unwrap();
                    }
                    self.output.push_str(&text);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Ok(_) => {}
                Err(e) => panic!("picker terminal: {e}\n{}", self.output),
            }
            if predicate(&self.output) {
                return;
            }
            assert!(self.child.try_wait().unwrap().is_none(), "picker exited");
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("picker did not reach expected state:\n{}", self.output);
    }
}

impl Drop for Picker {
    fn drop(&mut self) {
        // The child owns this session, including its short-lived quota helpers.
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGTERM) };
        let _ = self.child.wait();
    }
}

/// One signed-in Claude slot, and a usage endpoint that is always busy.
fn seed(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let store = root.join(".local/share/swapdex");
    let slot = store.join("slots/rnd");
    std::fs::create_dir_all(&slot).unwrap();
    std::fs::write(
        slot.join(".credentials.json"),
        br#"{"claudeAiOauth":{"accessToken":"FAKE","refreshToken":"FAKE","expiresAt":9999999999000}}"#,
    ).unwrap();
    std::fs::write(
        slot.join(".claude.json"),
        br#"{"oauthAccount":{"accountUuid":"synthetic-rnd","emailAddress":"rnd@example.com"}}"#,
    )
    .unwrap();
    std::fs::write(
        store.join("slots.json"),
        serde_json::to_vec(&serde_json::json!([{
            "name":"rnd", "id":"rnd", "tool":"claude-code",
            "config_dir":slot, "adopted":false
        }]))
        .unwrap(),
    )
    .unwrap();
    let curl = root.join("fake-curl");
    std::fs::write(&curl, "#!/bin/sh\ncat >/dev/null\nprintf '{}\\n503'\n").unwrap();
    std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o700)).unwrap();
    (store, slot, curl)
}

/// Start the picker from a copy of the binary, so a test can remove it.
fn launch(root: &Path, curl: &Path) -> (Picker, PathBuf) {
    let binary = root.join("swapdex");
    // `pre_exec` makes spawn fork. A parallel test can inherit the writable
    // descriptor from this copy until it execs, making our exec fail with
    // ETXTBSY even after fs::copy has returned. Protect only copy + spawn;
    // the picker scenarios can still exercise their terminals concurrently.
    static COPY_AND_START: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _launch = COPY_AND_START.lock().unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_swapdex"), &binary).unwrap();
    (Picker::start(&binary, root, curl), binary)
}

fn exercise_picker(unlink: bool) {
    let root = tempfile::tempdir().unwrap();
    let (store, slot, curl) = seed(root.path());
    let (mut picker, binary) = launch(root.path(), &curl);
    picker.wait_until(|s| s.contains("rnd@example.com"));
    if unlink {
        std::fs::remove_file(&binary).unwrap();
    }
    picker.terminal.write_all(b"\r").unwrap();
    if unlink {
        picker.wait_until(|s| s.contains("failed: close this screen") || s.contains("os error 2"));
        assert!(
            picker
                .output
                .contains("failed: close this screen and reopen swapdex"),
            "an updated picker must explain how to recover:\n{}",
            picker.output
        );
        assert!(!store.join("serving-claude").exists());
    } else {
        picker.wait_until(|_| store.join("serving-claude").is_file());
        assert_eq!(
            std::fs::read_to_string(store.join("serving-claude"))
                .unwrap()
                .trim(),
            slot.to_str().unwrap()
        );
    }
}

#[test]
fn updated_picker_explains_restart_without_changing_the_selected_account() {
    exercise_picker(true);
}

#[test]
fn freshly_opened_picker_can_select_the_account() {
    exercise_picker(false);
}

/// The user chose `rnd`, and the proxy has served from another account since.
#[test]
fn the_picker_says_that_turns_go_elsewhere() {
    let root = tempfile::tempdir().unwrap();
    let (store, slot, curl) = seed(root.path());
    let other = store.join("slots/other");
    std::fs::create_dir_all(&other).unwrap();
    let slots = serde_json::json!([
        {"name": "rnd", "id": "rnd", "tool": "claude-code", "adopted": false, "config_dir": slot},
        {"name": "other", "id": "other", "tool": "claude-code", "adopted": false,
            "config_dir": other},
    ]);
    std::fs::write(store.join("slots.json"), slots.to_string()).unwrap();
    std::fs::write(store.join("serving-claude"), slot.to_str().unwrap()).unwrap();
    let me = std::process::id();
    std::fs::write(store.join("proxy"), format!("{me} 8787 test")).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    std::fs::write(store.join("proxy-serving"), "other").unwrap();
    let (mut picker, _) = launch(root.path(), &curl);
    picker.wait_until(|s| s.contains("asked for rnd, but turns moved to other"));
}

/// Google suspends accounts after such switches, so the dashboard asks first. A second
/// press was the answer, told from a key held down by the time between them: with a slow
/// redraw a single long press switched the account.
#[test]
fn an_antigravity_switch_is_answered_with_y_and_not_by_a_key_held_down() {
    let root = tempfile::tempdir().unwrap();
    let (_, _, curl) = seed(root.path());
    let live = root
        .path()
        .join(".gemini/antigravity-cli/antigravity-oauth-token");
    std::fs::create_dir_all(live.parent().unwrap()).unwrap();
    for name in ["one", "two"] {
        let login = serde_json::json!({"auth_method": "consumer", "token": {
            "access_token": "AT", "token_type": "Bearer", "refresh_token": format!("RT-{name}"),
            "expiry": "2026-07-06T10:09:19.638+09:00"}});
        std::fs::write(&live, login.to_string()).unwrap();
        std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o600)).unwrap();
        let added = Command::new(env!("CARGO_BIN_EXE_swapdex"))
            .args(["add", name, "--tool", "antigravity"])
            .env("SWAPDEX_ROOT", root.path())
            .output()
            .unwrap();
        assert!(added.status.success(), "{added:?}");
    }
    let uses = |name: &str| {
        let login = std::fs::read_to_string(&live).unwrap();
        login.contains(&format!("RT-{name}"))
    };
    let (mut picker, _) = launch(root.path(), &curl);
    picker.wait_until(|s| s.contains("rnd@example.com") && s.contains("two"));
    // Row 2 is `one`: after the Claude account, in the order of their names.
    let held = |picker: &mut Picker, seconds: u64| {
        let end = Instant::now() + Duration::from_secs(seconds);
        while Instant::now() < end {
            picker.terminal.write_all(b"2").unwrap();
            picker.wait_until(|_| true);
            std::thread::sleep(Duration::from_millis(30));
        }
    };
    held(&mut picker, 2);
    picker.wait_until(|s| s.contains("suspensions") && s.contains("y / N"));
    assert!(uses("two"), "one long press switched the account");
    // What arrives with the press was not typed as an answer to the question.
    picker.terminal.write_all(b"n").unwrap();
    std::thread::sleep(Duration::from_millis(400));
    picker.terminal.write_all(b"2y").unwrap();
    picker.wait_until(|s| s.contains("too fast"));
    assert!(uses("two"));
    let asked = picker.output.matches("suspensions").count();
    picker.terminal.write_all(b"2").unwrap();
    picker.wait_until(|s| s.matches("suspensions").count() > asked);
    std::thread::sleep(Duration::from_millis(400));
    picker.terminal.write_all(b"y").unwrap();
    picker.wait_until(|_| uses("one"));

    // The answer is for the account in the question, also if the mouse has moved to
    // another one since: here from `two` up to the Claude account.
    let serving = root.path().join(".local/share/swapdex/serving-claude");
    let asked = picker.output.matches("suspensions").count();
    picker.terminal.write_all(b"jjjj\r").unwrap();
    picker.wait_until(|s| s.matches("suspensions").count() > asked);
    std::thread::sleep(Duration::from_millis(400));
    picker
        .terminal
        .write_all(b"\x1b[<64;10;10M\x1b[<64;10;10M\x1b[<64;10;10M")
        .unwrap();
    std::thread::sleep(Duration::from_millis(400));
    picker.terminal.write_all(b"y").unwrap();
    picker.wait_until(|_| uses("two") || serving.exists());
    assert!(
        uses("two") && !serving.exists(),
        "another account was switched"
    );
}

/// Nothing pressed: the usage bars refresh on their own, and every refresh runs
/// the executable npm just removed. The bars kept their last numbers with no
/// age and no reason, and never moved again.
#[test]
fn updated_picker_says_why_its_usage_stopped_refreshing() {
    let root = tempfile::tempdir().unwrap();
    let (store, _, curl) = seed(root.path());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    std::fs::write(
        store.join("quota-cache.json"),
        serde_json::to_vec(&serde_json::json!({
            "rnd": {"seven_d": 37.0, "seven_d_reset": now + 86_400, "at": now - 600}
        }))
        .unwrap(),
    )
    .unwrap();
    let (mut picker, binary) = launch(root.path(), &curl);
    std::fs::remove_file(&binary).unwrap();
    picker.wait_until(|s| s.contains("rnd@example.com") && s.contains("reopen swapdex"));
    assert!(
        picker.output.contains("as of 10m"),
        "the remembered numbers must carry their age:\n{}",
        picker.output
    );
    assert!(!picker.output.contains("failed: close this screen"));
}
