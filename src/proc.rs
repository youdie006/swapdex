//! Best-effort detection of a running `claude` / `codex` process, used to warn
//! before a switch that could disrupt a live session (a running session holds
//! the old token and can overwrite the just-switched login on its next refresh).
//!
//! Local only - never the network. Matching is on the exact process name so a
//! stray `~/.claude/...` path in some unrelated command line never trips it: we
//! would rather miss a node-wrapped session (safe) than raise a false alarm.

/// Command names of currently-running processes (best-effort; empty on failure).
pub fn running_process_names() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        linux_comms()
    }
    #[cfg(not(target_os = "linux"))]
    {
        ps_comms()
    }
}

#[cfg(target_os = "linux")]
fn linux_comms() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let is_pid = e
                .file_name()
                .to_str()
                .map(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .unwrap_or(false);
            if is_pid {
                if let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) {
                    out.push(comm.trim().to_string());
                }
            }
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn ps_comms() -> Vec<String> {
    match std::process::Command::new("ps")
        .args(["-Ao", "comm="])
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|l| l.trim().rsplit('/').next().unwrap_or("").to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// A running Claude Code process and the login "slot" it uses. The slot is the
/// `CLAUDE_CONFIG_DIR` (or `CLAUDE_SECURESTORAGE_CONFIG_DIR`) it was launched
/// with - the same thing that decides its Keychain item. `env_read == false`
/// means its environment could not be inspected, so its slot is UNKNOWN and the
/// guard must fail closed (it might be the very slot being swapped).
#[derive(Debug, Clone)]
pub struct ClaudeProc {
    pub securestorage_dir: Option<String>,
    pub config_dir: Option<String>,
    /// The `HOME` it was launched with - what a bare session's config dir
    /// resolves from. `None` means it could not be read.
    pub home: Option<String>,
    pub env_read: bool,
}

/// The Keychain key for a Claude process/environment, mirroring how the service
/// name is derived: `CLAUDE_SECURESTORAGE_CONFIG_DIR` wins when set (empty
/// string means the bare/default service), else `CLAUDE_CONFIG_DIR`, else the
/// bare service. `None` == the bare service. Deliberately NOT path-normalized:
/// the service name is a hash of the raw string, so two spellings really are
/// two Keychain items. The FILES under the config dir are a separate axis -
/// see `same_login_slot`.
fn slot_key(securestorage: Option<&str>, config: Option<&str>) -> Option<String> {
    match securestorage {
        Some(s) if s.trim().is_empty() => None,
        Some(s) => Some(s.trim().to_string()),
        None => match config {
            Some(c) if !c.trim().is_empty() => Some(c.trim().to_string()),
            _ => None,
        },
    }
}

/// The login-slot inputs of one environment: swapdex's own, or a running
/// process's.
#[derive(Debug, Clone, Copy)]
struct SlotEnv<'a> {
    securestorage: Option<&'a str>,
    config: Option<&'a str>,
    home: Option<&'a str>,
}

/// The config directory an environment actually reads: `CLAUDE_CONFIG_DIR` when
/// set and non-empty, else `<HOME>/.claude`. `None` when neither is known.
fn config_dir_of(e: &SlotEnv) -> Option<std::path::PathBuf> {
    fn nonempty(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|x| !x.is_empty())
    }
    if let Some(c) = nonempty(e.config) {
        return Some(std::path::PathBuf::from(c));
    }
    nonempty(e.home).map(|h| std::path::Path::new(h).join(".claude"))
}

/// Are these two environments on the same login slot - would a switch on one
/// overwrite what the other holds?
///
/// A login lives in two places, so there are two axes. The config dir holds
/// files - `.credentials.json` on Linux, `.claude.json` (the identity) on every
/// platform - so equal DIRECTORIES are one login however the env spells them,
/// and a bare session's directory is `<HOME>/.claude`. The macOS Keychain item
/// is the other: its service name is a hash of the raw env string, and the BARE
/// service is shared across HOMEs because the login keychain belongs to the OS
/// user, not to `HOME` - that is what `keychain_shared` stands for.
///
/// When a directory cannot be resolved on either side, fall back to comparing
/// the raw keys: knowing less must not make the guard quieter.
fn same_login_slot(a: &SlotEnv, b: &SlotEnv, keychain_shared: bool) -> bool {
    let raw_equal = slot_key(a.securestorage, a.config) == slot_key(b.securestorage, b.config);
    if keychain_shared && raw_equal {
        return true;
    }
    match (config_dir_of(a), config_dir_of(b)) {
        (Some(x), Some(y)) => x == y,
        _ => raw_equal,
    }
}

/// The verdict of the pre-switch guard for one tool.
#[derive(Debug, PartialEq, Eq)]
pub enum GuardVerdict {
    /// No running session uses the slot being swapped - safe to switch.
    Clear,
    /// A running session uses this exact slot; switching will clobber the new
    /// login and revoke the outgoing account's snapshot on its next refresh.
    SameSlot,
    /// A running Claude session's slot could not be determined - fail closed
    /// (it might be this slot).
    Unknown,
}

/// Decide whether swapping the Claude slot `my` (swapdex's own
/// securestorage/config dir, `None` = bare) is safe, given the running Claude
/// processes. A CONFIRMED same-slot session wins over any Unknown; Unknown wins
/// over Clear (fail closed).
pub fn claude_switch_guard(
    my_securestorage: Option<&str>,
    my_config: Option<&str>,
    my_home: Option<&str>,
    running: &[ClaudeProc],
) -> GuardVerdict {
    let mine = SlotEnv {
        securestorage: my_securestorage,
        config: my_config,
        home: my_home,
    };
    let shared = cfg!(target_os = "macos");
    let mut unknown = false;
    for p in running {
        if !p.env_read {
            unknown = true;
            continue;
        }
        let theirs = SlotEnv {
            securestorage: p.securestorage_dir.as_deref(),
            config: p.config_dir.as_deref(),
            home: p.home.as_deref(),
        };
        if same_login_slot(&mine, &theirs, shared) {
            return GuardVerdict::SameSlot;
        }
    }
    if unknown {
        GuardVerdict::Unknown
    } else {
        GuardVerdict::Clear
    }
}

/// Every running Claude Code process with the login slot it uses (best-effort;
/// empty on failure). Feeds `claude_switch_guard`.
pub fn running_claude_procs() -> Vec<ClaudeProc> {
    #[cfg(target_os = "linux")]
    {
        linux_claude_procs()
    }
    #[cfg(not(target_os = "linux"))]
    {
        macos_claude_procs()
    }
}

/// Read one process's login slot out of a NUL-separated `/proc/<pid>/environ`
/// blob (Linux). `HOME` counts: a session with no `CLAUDE_CONFIG_DIR` reads
/// `<HOME>/.claude`. Reaching this at all means the environ was readable, so
/// `env_read` is true. Pure, so it is unit-tested directly.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn config_dirs_from_environ(bytes: &[u8]) -> ClaudeProc {
    let mut p = ClaudeProc {
        securestorage_dir: None,
        config_dir: None,
        home: None,
        env_read: true,
    };
    for kv in bytes.split(|&b| b == 0) {
        let Ok(s) = std::str::from_utf8(kv) else {
            continue;
        };
        if let Some(v) = s.strip_prefix("CLAUDE_SECURESTORAGE_CONFIG_DIR=") {
            p.securestorage_dir = Some(v.to_string());
        } else if let Some(v) = s.strip_prefix("CLAUDE_CONFIG_DIR=") {
            p.config_dir = Some(v.to_string());
        } else if let Some(v) = s.strip_prefix("HOME=") {
            p.home = Some(v.to_string());
        }
    }
    p
}

#[cfg(target_os = "linux")]
fn linux_claude_procs() -> Vec<ClaudeProc> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let is_pid = e
            .file_name()
            .to_str()
            .map(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false);
        if !is_pid {
            continue;
        }
        let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
        if comm.trim() != "claude" {
            continue;
        }
        // environ is readable only for our own processes; a failure (EACCES for
        // another user's claude, or a race) means "slot unknown" -> fail closed.
        match std::fs::read(e.path().join("environ")) {
            Ok(bytes) => out.push(config_dirs_from_environ(&bytes)),
            Err(_) => out.push(ClaudeProc {
                securestorage_dir: None,
                config_dir: None,
                home: None,
                env_read: false,
            }),
        }
    }
    out
}

/// Read one process's login slot out of a `ps eww` line, which appends the
/// environment after the command as space-separated `KEY=VALUE`. `env_read`
/// reports whether the environment was actually included (a sentinel like
/// `PATH=`/`HOME=` is present): on macOS `ps e` shows the env only for our own
/// processes, so its ABSENCE must be treated as "unknown", not "bare slot".
/// `HOME` is both that sentinel and a value we need - a session with no
/// `CLAUDE_CONFIG_DIR` reads `<HOME>/.claude`. Pure, so it is unit-tested
/// directly.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn config_dirs_from_ps(line: &str) -> ClaudeProc {
    let mut p = ClaudeProc {
        securestorage_dir: None,
        config_dir: None,
        home: None,
        env_read: false,
    };
    for tok in line.split_ascii_whitespace() {
        if tok.starts_with("PATH=") || tok.starts_with("USER=") {
            p.env_read = true;
        }
        if let Some(v) = tok.strip_prefix("CLAUDE_SECURESTORAGE_CONFIG_DIR=") {
            p.securestorage_dir = Some(v.to_string());
            p.env_read = true;
        } else if let Some(v) = tok.strip_prefix("CLAUDE_CONFIG_DIR=") {
            p.config_dir = Some(v.to_string());
            p.env_read = true;
        } else if let Some(v) = tok.strip_prefix("HOME=") {
            p.home = Some(v.to_string());
            p.env_read = true;
        }
    }
    p
}

#[cfg(not(target_os = "linux"))]
fn macos_claude_procs() -> Vec<ClaudeProc> {
    // 1) claude pids (exact binary name, mirroring tool_running).
    let listing = match std::process::Command::new("ps")
        .args(["-Ao", "pid=,comm="])
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => return Vec::new(),
    };
    let pids: Vec<String> = listing
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let (pid, comm) = l.split_once(char::is_whitespace)?;
            let name = comm.trim().rsplit('/').next().unwrap_or("");
            (name == "claude").then(|| pid.trim().to_string())
        })
        .collect();
    // 2) per pid: `ps eww` appends the environment for our own processes.
    let mut out = Vec::new();
    for pid in pids {
        match std::process::Command::new("ps")
            .args(["eww", "-o", "command=", "-p", &pid])
            .output()
        {
            Ok(o) if o.status.success() => {
                let line = String::from_utf8_lossy(&o.stdout);
                out.push(config_dirs_from_ps(&line));
            }
            // Could not read env for a claude we know is running -> unknown slot.
            _ => out.push(ClaudeProc {
                securestorage_dir: None,
                config_dir: None,
                home: None,
                env_read: false,
            }),
        }
    }
    out
}

/// Does a process for `tool` (an adapter id) appear to be running? Best-effort:
/// exact-match the tool's binary name against the collected process names.
pub fn tool_running(tool: &str, comms: &[String]) -> bool {
    let want = match tool {
        "claude-code" => "claude",
        "codex" => "codex",
        "gemini" => "gemini",
        "antigravity" => "agy",
        _ => return false,
    };
    comms.iter().any(|c| c == want)
}

/// The environment a tool reads its login slot from: the variable that names
/// the slot outright, and the directory under `HOME` a session that sets
/// nothing falls back to.
struct SlotVars {
    comm: &'static str,
    config: &'static str,
    bare: &'static str,
}

const CLAUDE_SLOT: SlotVars = SlotVars {
    comm: "claude",
    config: "CLAUDE_CONFIG_DIR",
    bare: ".claude",
};

const CODEX_SLOT: SlotVars = SlotVars {
    comm: "codex",
    config: "CODEX_HOME",
    bare: ".codex",
};

/// One exact native CLI process's on-disk OAuth source.
///
/// This is intentionally narrower than [`running_config_dirs`]. The refresh
/// guard includes children that inherit a slot variable because they can still
/// hold a retired token in memory. A native login authority must itself have
/// the exact `claude` or `codex` process name - or be a native Claude release
/// running as its version number - and must not be using an alternate
/// environment credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeLoginProcess {
    pub(crate) source_dir: std::path::PathBuf,
    pub(crate) identity_path: std::path::PathBuf,
    /// Claude's raw secure-storage key. `None` is the bare Keychain service;
    /// `Some` is hashed by the adapter. Unused for Codex.
    pub(crate) claude_keychain_key: Option<String>,
    /// The running file, where the platform names it.
    pub(crate) executable: Option<std::path::PathBuf>,
    /// A sandboxed fixture standing in for a verified native release.
    pub(crate) test_refresh_locks: bool,
}

impl NativeLoginProcess {
    /// Only native releases whose lock and reread protocol has been verified.
    /// The answer can mean reading the whole executable, so only a renewal or
    /// binding decision asks.
    pub(crate) fn supports_refresh_locks(&self) -> bool {
        self.test_refresh_locks
            || self
                .executable
                .as_deref()
                .is_some_and(known_refresh_lock_executable)
    }

    /// Both read the same login, whichever release each runs.
    pub(crate) fn same_login(&self, other: &Self) -> bool {
        self.source_dir == other.source_dir
            && self.identity_path == other.identity_path
            && self.claude_keychain_key == other.claude_keychain_key
    }
}

#[derive(Default)]
struct NativeProcessEnv {
    home: Option<String>,
    claude_config: Option<String>,
    claude_securestorage: Option<String>,
    codex_home: Option<String>,
    alternate_credential: bool,
}

fn nonempty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn native_process_env(text: &str, sep: char, tool: &str) -> NativeProcessEnv {
    let mut env = NativeProcessEnv::default();
    for field in text.split([sep, '\n']) {
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        match key {
            "HOME" => env.home = Some(value.to_string()),
            "CLAUDE_CONFIG_DIR" => env.claude_config = Some(value.to_string()),
            "CLAUDE_SECURESTORAGE_CONFIG_DIR" => env.claude_securestorage = Some(value.to_string()),
            "CODEX_HOME" => env.codex_home = Some(value.to_string()),
            // These bypass the native OAuth store. Seeing a matching file next
            // to such a process does not prove that the process owns it.
            "ANTHROPIC_API_KEY" | "ANTHROPIC_AUTH_TOKEN" | "CLAUDE_CODE_OAUTH_TOKEN"
                if tool == "claude-code" && !value.is_empty() =>
            {
                env.alternate_credential = true
            }
            "OPENAI_API_KEY" | "CODEX_API_KEY" if tool == "codex" && !value.is_empty() => {
                env.alternate_credential = true
            }
            _ => {}
        }
    }
    env
}

fn native_process_from_env(
    paths: &crate::paths::Paths,
    tool: &str,
    comm: &str,
    text: &str,
    sep: char,
) -> Option<NativeLoginProcess> {
    let vars = slot_vars(tool)?;
    if comm != vars.comm {
        return None;
    }
    let env = native_process_env(text, sep, tool);
    if env.alternate_credential {
        return None;
    }
    let home = nonempty(env.home.as_deref()).map(std::path::PathBuf::from);
    let (source_dir, identity_path, claude_keychain_key) = match tool {
        "claude-code" => {
            let config = nonempty(env.claude_config.as_deref());
            let config_dir = config
                .map(std::path::PathBuf::from)
                .or_else(|| home.as_ref().map(|home| home.join(".claude")))?;
            let identity = match config {
                Some(_) => config_dir.join(".claude.json"),
                None => home.as_ref()?.join(".claude.json"),
            };
            let source = match env.claude_securestorage.as_deref() {
                Some("") => home.as_ref()?.join(".claude"),
                Some(storage) => std::path::PathBuf::from(storage),
                None => config_dir,
            };
            let key = slot_key(
                env.claude_securestorage.as_deref(),
                env.claude_config.as_deref(),
            );
            (source, identity, key)
        }
        "codex" => {
            let source = nonempty(env.codex_home.as_deref())
                .map(std::path::PathBuf::from)
                .or_else(|| home.as_ref().map(|home| home.join(".codex")))?;
            let identity = source.join("auth.json");
            (source, identity, None)
        }
        _ => return None,
    };
    if !native_path_allowed(paths, &source_dir) || !native_path_allowed(paths, &identity_path) {
        return None;
    }
    Some(NativeLoginProcess {
        source_dir,
        identity_path,
        claude_keychain_key,
        executable: None,
        test_refresh_locks: paths.sandboxed()
            && text
                .split([sep, '\n'])
                .any(|field| field == "SWAPDEX_TEST_NATIVE_REFRESH_LOCKS=1"),
    })
}

fn known_refresh_lock_executable(path: &std::path::Path) -> bool {
    // Standalone native installs retain their release number as the basename.
    if path
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|p| p == "versions")
    {
        return refresh_lock_release(path.file_name().and_then(|name| name.to_str()), path);
    }
    // The native npm package uses bin/claude.exe on macOS as well as Linux.
    // Node wrappers and unrelated executables never inherit this capability.
    let Some(package) = path
        .parent()
        .filter(|p| p.file_name().is_some_and(|n| n == "bin"))
        .and_then(|p| p.parent())
    else {
        return false;
    };
    if path.file_name().is_none_or(|name| name != "claude.exe")
        || package.file_name().is_none_or(|name| name != "claude-code")
        || package
            .parent()
            .and_then(|p| p.file_name())
            .is_none_or(|name| name != "@anthropic-ai")
    {
        return false;
    }
    let Some(manifest) = crate::atomic::read_regular(&package.join("package.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return false;
    };
    manifest["name"] == "@anthropic-ai/claude-code"
        && manifest["bin"]["claude"] == "bin/claude.exe"
        && refresh_lock_release(manifest["version"].as_str(), path)
}

/// 2.1.271-2.1.274 were checked against the stock binaries. A later release
/// counts while its executable still spells Claude's lock options the same
/// way: releases ship faster than a list can follow, and a list that had
/// fallen behind deferred every renewal while any session was open.
fn refresh_lock_release(version: Option<&str>, executable: &std::path::Path) -> bool {
    match version.and_then(claude_release) {
        Some((2, 1, 271..=274)) => true,
        Some(release) if release > (2, 1, 274) => carries_lock_settings(executable),
        _ => false,
    }
}

fn claude_release(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.split('.').map(|part| {
        (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse::<u32>().ok())
            .flatten()
    });
    let release = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(release)
}

/// Started by its resolved path, a native release runs as `2.1.317` rather
/// than `claude`. Only the installer's `versions/<that number>` file counts.
fn runs_as_its_release(comm: &str, executable: &std::path::Path) -> bool {
    executable.file_name().is_some_and(|name| name == comm)
        && executable
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|p| p == "versions")
}

/// The lock directory, its unresolved path and the 60 s stale / 5 s update
/// timing `claude_refresh_lock` mirrors, as Claude's executable spells them.
const LOCK_SETTINGS: &[u8] = br#"".oauth_refresh.lock"),realpath:!1,stale:60000,update:5000"#;
const SCAN_CHUNK: usize = 1 << 20;

/// Scanned once per executable file in a process.
fn carries_lock_settings(executable: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    type FileKey = (u64, u64, u64, i64, i64);
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<FileKey, bool>>> =
        std::sync::OnceLock::new();
    let Ok(meta) = std::fs::metadata(executable) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let key = (
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
    );
    let mut seen = SEEN
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *seen
        .entry(key)
        .or_insert_with(|| file_contains(executable, LOCK_SETTINGS))
}

fn file_contains(path: &std::path::Path, needle: &[u8]) -> bool {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let finder = memchr::memmem::Finder::new(needle);
    let overlap = needle.len().saturating_sub(1);
    let mut window = Vec::with_capacity(overlap + SCAN_CHUNK);
    loop {
        let before = window.len();
        if (&mut file)
            .take(SCAN_CHUNK as u64)
            .read_to_end(&mut window)
            .is_err()
            || window.len() == before
        {
            return false;
        }
        if finder.find(&window).is_some() {
            return true;
        }
        window.drain(..window.len().saturating_sub(overlap));
    }
}

#[cfg(target_os = "macos")]
fn macos_executable(pid: &str) -> Option<std::path::PathBuf> {
    let pid = pid.parse::<i32>().ok()?;
    let mut bytes = vec![0u8; 4096];
    let count = unsafe { libc::proc_pidpath(pid, bytes.as_mut_ptr().cast(), bytes.len() as u32) };
    if count <= 0 {
        return None;
    }
    let path = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
    std::str::from_utf8(path).ok().map(std::path::PathBuf::from)
}

#[cfg(test)]
mod secure_storage_root_tests {
    use super::*;

    #[test]
    fn verified_npm_native_install_participates_but_unknown_versions_do_not() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("node_modules/@anthropic-ai/claude-code");
        std::fs::create_dir_all(package.join("bin")).unwrap();
        let binary = package.join("bin/claude.exe");
        std::fs::write(&binary, b"fixture-native").unwrap();
        let manifest = package.join("package.json");
        std::fs::write(&manifest, br#"{"name":"@anthropic-ai/claude-code","version":"2.1.274","bin":{"claude":"bin/claude.exe"}}"#).unwrap();
        assert!(known_refresh_lock_executable(&binary));
        std::fs::write(&manifest, br#"{"name":"@anthropic-ai/claude-code","version":"2.1.999","bin":{"claude":"bin/claude.exe"}}"#).unwrap();
        assert!(!known_refresh_lock_executable(&binary));
        std::fs::write(
            &manifest,
            br#"{"name":"another-package","version":"2.1.274","bin":{"claude":"bin/claude.exe"}}"#,
        )
        .unwrap();
        assert!(!known_refresh_lock_executable(&binary));
        assert!(!known_refresh_lock_executable(&root.path().join("2.1.274")));
    }

    /// Claude 2.1.317's lock options as its executable spells them.
    const NATIVE_LOCK_OPTIONS: &[u8] =
        br#"lockfilePath:Wp(e,".oauth_refresh.lock"),realpath:!1,stale:60000,update:5000,"#;

    #[test]
    fn a_later_release_participates_while_it_carries_claudes_lock_settings() {
        let root = tempfile::tempdir().unwrap();
        let versions = root.path().join("versions");
        std::fs::create_dir_all(&versions).unwrap();
        let release = |version: &str, body: &[u8]| {
            let path = versions.join(version);
            std::fs::write(&path, [b"native ".as_slice(), body, b" rest"].concat()).unwrap();
            path
        };
        assert!(known_refresh_lock_executable(&release(
            "2.1.317",
            NATIVE_LOCK_OPTIONS
        )));
        assert!(!known_refresh_lock_executable(&release(
            "2.1.318",
            br#"lockfilePath:Wp(e,".oauth_refresh.lock"),realpath:!1,stale:30000,update:5000,"#
        )));
        assert!(!known_refresh_lock_executable(&release(
            "2.1.319",
            b"fixture-native"
        )));
        // Older than any checked release, and not a release number at all.
        assert!(!known_refresh_lock_executable(&release(
            "2.1.270",
            NATIVE_LOCK_OPTIONS
        )));
        assert!(!known_refresh_lock_executable(&release(
            "latest",
            NATIVE_LOCK_OPTIONS
        )));
        let elsewhere = root.path().join("bin");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("2.1.317"), NATIVE_LOCK_OPTIONS).unwrap();
        assert!(!known_refresh_lock_executable(&elsewhere.join("2.1.317")));

        let package = root.path().join("node_modules/@anthropic-ai/claude-code");
        std::fs::create_dir_all(package.join("bin")).unwrap();
        std::fs::write(
            package.join("package.json"),
            br#"{"name":"@anthropic-ai/claude-code","version":"2.1.317","bin":{"claude":"bin/claude.exe"}}"#,
        )
        .unwrap();
        let binary = package.join("bin/claude.exe");
        std::fs::write(&binary, b"fixture-native").unwrap();
        assert!(!known_refresh_lock_executable(&binary));
        std::fs::write(
            &binary,
            [b"npm native ".as_slice(), NATIVE_LOCK_OPTIONS].concat(),
        )
        .unwrap();
        assert!(known_refresh_lock_executable(&binary));
    }

    #[test]
    fn only_the_installers_release_file_runs_as_its_version_number() {
        let path = std::path::Path::new;
        assert!(runs_as_its_release("2.1.317", path("/x/versions/2.1.317")));
        assert!(!runs_as_its_release("2.1.317", path("/x/bin/2.1.317")));
        assert!(!runs_as_its_release("2.1.317", path("/x/versions/2.1.316")));
    }

    #[test]
    fn lock_settings_split_across_reads_are_still_found() {
        let root = tempfile::tempdir().unwrap();
        let versions = root.path().join("versions");
        std::fs::create_dir_all(&versions).unwrap();
        // Only the last byte past the first read, only the first byte
        // before it, and a straddle at the second read.
        let starts = [
            SCAN_CHUNK + 1 - LOCK_SETTINGS.len(),
            SCAN_CHUNK - 1,
            2 * SCAN_CHUNK - 7,
        ];
        for (patch, start) in starts.into_iter().enumerate() {
            let mut bytes = vec![b'.'; start];
            bytes.extend_from_slice(LOCK_SETTINGS);
            let path = versions.join(format!("2.1.{}", 400 + patch));
            std::fs::write(&path, bytes).unwrap();
            assert!(known_refresh_lock_executable(&path), "start {start}");
        }
    }

    #[test]
    fn explicit_secure_storage_keeps_identity_in_the_session_config() {
        let root = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(root.path());
        let config = root.path().join("session-config");
        let storage = root.path().join("shared-auth");
        let text = format!(
            "HOME={}\0CLAUDE_CONFIG_DIR={}\0CLAUDE_SECURESTORAGE_CONFIG_DIR={}\0",
            root.path().display(),
            config.display(),
            storage.display()
        );
        let process =
            native_process_from_env(&paths, "claude-code", "claude", &text, '\0').unwrap();
        assert_eq!(process.source_dir, storage);
        assert_eq!(process.identity_path, config.join(".claude.json"));
    }

    #[test]
    fn explicit_empty_secure_storage_uses_default_auth_with_slot_identity() {
        let root = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(root.path());
        let config = root.path().join("session-config");
        let text = format!(
            "HOME={}\0CLAUDE_CONFIG_DIR={}\0CLAUDE_SECURESTORAGE_CONFIG_DIR=\0",
            root.path().display(),
            config.display()
        );
        let process =
            native_process_from_env(&paths, "claude-code", "claude", &text, '\0').unwrap();
        assert_eq!(process.source_dir, root.path().join(".claude"));
        assert_eq!(process.identity_path, config.join(".claude.json"));
        assert_eq!(process.claude_keychain_key, None);
    }
}

/// A sandbox may only inspect native sources inside its own rooted HOME.
///
/// The lexical check happens before `canonicalize`, so a real user's path is
/// rejected without even resolving it. Canonical containment then catches a
/// directory symlink that lexically starts inside the sandbox but escapes it.
pub(crate) fn native_path_allowed(paths: &crate::paths::Paths, path: &std::path::Path) -> bool {
    if !paths.sandboxed() {
        return path.is_absolute();
    }
    let root = paths.home();
    if !path.is_absolute()
        || !path.starts_with(root)
        || path.strip_prefix(root).ok().is_none_or(|relative| {
            relative
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        })
    {
        return false;
    }
    let Some(existing) = path.ancestors().find(|candidate| candidate.exists()) else {
        return false;
    };
    let (Ok(real_root), Ok(real_existing)) =
        (std::fs::canonicalize(root), std::fs::canonicalize(existing))
    else {
        return false;
    };
    real_existing.starts_with(real_root)
}

/// Locate the NUL-delimited environment inside a macOS `KERN_PROCARGS2` blob.
///
/// Layout: native-endian `argc`, executable path, alignment NULs, `argc` argv
/// strings, then environment `KEY=VALUE` strings. Returning the original byte
/// slice keeps spaces in paths intact and never formats or logs the environment.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn kern_procargs2_environ(blob: &[u8]) -> Option<&[u8]> {
    let argc_bytes: [u8; std::mem::size_of::<i32>()] =
        blob.get(..std::mem::size_of::<i32>())?.try_into().ok()?;
    let argc = i32::from_ne_bytes(argc_bytes);
    if !(0..=1_000_000).contains(&argc) {
        return None;
    }
    let mut position = std::mem::size_of::<i32>();

    // Executable path.
    position += blob.get(position..)?.iter().position(|byte| *byte == 0)? + 1;
    // Kernel alignment padding before argv[0].
    while blob.get(position) == Some(&0) {
        position += 1;
    }
    // Exactly argc NUL-terminated arguments. Spaces are ordinary bytes here.
    for _ in 0..argc {
        position += blob.get(position..)?.iter().position(|byte| *byte == 0)? + 1;
    }
    Some(blob.get(position..).unwrap_or_default())
}

#[cfg(target_os = "macos")]
fn macos_process_environ(pid: i32) -> Option<Vec<u8>> {
    const MAX_PROCARGS: usize = 4 * 1024 * 1024;
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size = 0usize;
    let size_status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if size_status != 0 || size == 0 || size > MAX_PROCARGS {
        return None;
    }
    let mut blob = vec![0u8; size];
    let read_status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            blob.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if read_status != 0 || size > blob.len() {
        return None;
    }
    blob.truncate(size);
    kern_procargs2_environ(&blob).map(ToOwned::to_owned)
}

/// How long a display may reuse one reading of the native-login processes.
/// Reading them walks every process and reads each Claude and Codex
/// environment; the open account picker did that for every row every second,
/// spending 17% of a core and reading 10 MB/s while nothing on screen changed.
const DISPLAY_READING_SECS: u64 = 5;

struct DisplayReading {
    home: std::path::PathBuf,
    tool: String,
    taken: std::time::Instant,
    processes: Vec<NativeLoginProcess>,
}

thread_local! {
    static DISPLAY_NOW: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
    static DISPLAY_READINGS: std::cell::RefCell<Vec<DisplayReading>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Run `read` for a display at `now`: its reads of the native-login processes
/// reuse one reading until it is five seconds old. Only a display runs here; a
/// guard deciding a switch or a renewal reads the processes as they are.
pub(crate) fn reusing_process_readings<T>(now: std::time::Instant, read: impl FnOnce() -> T) -> T {
    struct Restore(Option<std::time::Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DISPLAY_NOW.with(|cell| cell.set(self.0));
        }
    }
    let _restore = Restore(DISPLAY_NOW.with(|cell| cell.replace(Some(now))));
    read()
}

/// Exact native Claude/Codex processes whose OAuth source can be identified.
///
/// This accessor is read-only. Unreadable environments, alternate credentials,
/// relative paths and foreign sandbox paths are skipped conservatively.
pub(crate) fn running_native_login_processes(
    paths: &crate::paths::Paths,
    tool: &str,
) -> Vec<NativeLoginProcess> {
    let Some(now) = DISPLAY_NOW.with(std::cell::Cell::get) else {
        return read_native_login_processes(paths, tool);
    };
    let home = paths.home();
    let fresh = |reading: &DisplayReading| {
        reading.home == home
            && reading.tool == tool
            && now.saturating_duration_since(reading.taken)
                < std::time::Duration::from_secs(DISPLAY_READING_SECS)
    };
    let kept = DISPLAY_READINGS.with(|readings| {
        readings
            .borrow()
            .iter()
            .find(|reading| fresh(reading))
            .map(|reading| reading.processes.clone())
    });
    if let Some(processes) = kept {
        return processes;
    }
    let processes = read_native_login_processes(paths, tool);
    DISPLAY_READINGS.with(|readings| {
        let mut readings = readings.borrow_mut();
        readings.retain(|reading| !(reading.home == home && reading.tool == tool));
        readings.push(DisplayReading {
            home: home.to_path_buf(),
            tool: tool.to_string(),
            taken: now,
            processes: processes.clone(),
        });
    });
    processes
}

fn read_native_login_processes(paths: &crate::paths::Paths, tool: &str) -> Vec<NativeLoginProcess> {
    let Some(vars) = slot_vars(tool) else {
        return Vec::new();
    };
    let mut processes = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
            let comm = comm.trim();
            if comm != vars.comm && (tool != "claude-code" || claude_release(comm).is_none()) {
                continue;
            }
            let executable = std::fs::read_link(entry.path().join("exe")).ok();
            if comm != vars.comm
                && !executable
                    .as_deref()
                    .is_some_and(|path| runs_as_its_release(comm, path))
            {
                continue;
            }
            let Ok(bytes) = std::fs::read(entry.path().join("environ")) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            if let Some(mut process) = native_process_from_env(paths, tool, vars.comm, &text, '\0')
            {
                process.executable = executable;
                processes.push(process);
            }
        }
        return processes;
    }

    let comms = ps_comm_by_pid();
    #[cfg(target_os = "macos")]
    {
        for (pid, comm) in comms {
            if comm != vars.comm && (tool != "claude-code" || claude_release(&comm).is_none()) {
                continue;
            }
            let executable = macos_executable(&pid);
            if comm != vars.comm
                && !executable
                    .as_deref()
                    .is_some_and(|path| runs_as_its_release(&comm, path))
            {
                continue;
            }
            let Some(bytes) = pid.parse::<i32>().ok().and_then(macos_process_environ) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if let Some(mut process) = native_process_from_env(paths, tool, vars.comm, text, '\0') {
                process.executable = executable;
                processes.push(process);
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        for (pid, comm) in comms {
            if comm != vars.comm {
                continue;
            }
            let Ok(output) = std::process::Command::new("ps")
                .args(["eww", "-o", "command=", "-p", &pid])
                .output()
            else {
                continue;
            };
            if !output.status.success() {
                continue;
            }
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(process) = native_process_from_env(paths, tool, &comm, &text, ' ') {
                processes.push(process);
            }
        }
    }
    processes
}

/// The slot variables for an adapter id. `None` for a tool with no renewal
/// path - gemini and antigravity are never refreshed, so hold no slot.
fn slot_vars(tool: &str) -> Option<&'static SlotVars> {
    match tool {
        "claude-code" => Some(&CLAUDE_SLOT),
        "codex" => Some(&CODEX_SLOT),
        _ => None,
    }
}

/// The slot directory one process holds, read from its environment (`sep`
/// separated `KEY=VALUE`) and its process name.
///
/// The tool's own variable names the slot for ANY process carrying it: a
/// session exports it to every child, and the shim sets it before exec.
/// Without it, only a process that IS the tool is on a slot, and that slot is
/// `<HOME>/<bare>` - every process has a `HOME`, so honouring a stranger's
/// would pin the default slot permanently.
fn slot_dir_in(text: &str, sep: char, comm: &str, vars: &SlotVars) -> Option<std::path::PathBuf> {
    let mut home = None;
    for field in text.split([sep, '\n']) {
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        if key == vars.config {
            return Some(std::path::PathBuf::from(value));
        }
        if key == "HOME" {
            home = Some(value);
        }
    }
    if comm != vars.comm {
        return None;
    }
    home.map(|h| std::path::Path::new(h).join(vars.bare))
}

/// pid -> process name, from one `ps` listing. Pairs with the `ps -E` listing,
/// which prints the environment but not the bare binary name.
fn ps_comm_by_pid() -> std::collections::HashMap<String, String> {
    let Ok(out) = std::process::Command::new("ps")
        .args(["-Ao", "pid=,comm="])
        .output()
    else {
        return std::collections::HashMap::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let (pid, comm) = l.trim().split_once(char::is_whitespace)?;
            let name = comm.trim().rsplit('/').next()?.to_string();
            Some((pid.trim().to_string(), name))
        })
        .collect()
}

/// Every config directory held by a running process for `tool`.
///
/// Renewing a credential retires the refresh token the running process holds in
/// memory, and its next renewal would then fail - the logout this project exists
/// to prevent. The environment of the live processes is what decides which
/// credential each one holds, so that is what is returned to refresh safety.
pub fn running_config_dirs(tool: &str) -> Vec<std::path::PathBuf> {
    let Some(vars) = slot_vars(tool) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            // Readable only for our own processes; a foreign session's slot is
            // unknowable, and treating that as in-use would refuse every
            // renewal on a shared machine.
            let Ok(bytes) = std::fs::read(e.path().join("environ")) else {
                continue;
            };
            let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
            let text = String::from_utf8_lossy(&bytes);
            if let Some(dir) = slot_dir_in(&text, '\0', comm.trim(), vars) {
                dirs.push(dir);
            }
        }
        return dirs;
    }
    // macOS: `ps -E` prints each process's environment after its command, so the
    // slot a process actually holds is readable there too. An earlier version
    // fell back to "is any claude running at all", which refused to renew EVERY
    // account whenever one session was open - on the machine this is used from
    // that is always, so the whole feature was dead on arrival.
    let Ok(out) = std::process::Command::new("ps")
        .args(["-E", "-ww", "-o", "pid=,command="])
        .output()
    else {
        return dirs;
    };
    let comms = ps_comm_by_pid();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let l = line;
        let Some((pid, rest)) = l.trim().split_once(char::is_whitespace) else {
            continue;
        };
        let comm = comms.get(pid).map(String::as_str).unwrap_or_default();
        if let Some(dir) = slot_dir_in(rest, ' ', comm, vars) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Whether a Codex command line was launched through swapdex's proxy but not
/// with its usage route. Such a window pays through the proxy while its status
/// line reads its OWN account, whose numbers do not move. A window not started
/// through the proxy pays with its own account, so its own numbers are right,
/// and helpers (codex app-server, mcp, exec-server) have no status line.
pub(crate) fn proxied_without_usage_route(command_line: &str) -> bool {
    let line = command_line.replace('"', "");
    let helper = [" app-server", " mcp", "exec-server"]
        .iter()
        .any(|h| line.contains(h));
    !helper
        && line.contains("openai_base_url=http://127.0.0.1")
        && !line.contains("chatgpt_base_url=https://127.0.0.1")
}

/// The running Codex windows that pay through the proxy while their status line
/// shows their own account, by pid. Under a test store only processes started
/// for that store count, so a sandboxed run reports on the sandbox.
pub fn codex_windows_without_usage_route(paths: &crate::paths::Paths) -> Vec<u32> {
    let root = paths
        .sandboxed()
        .then(|| paths.home().to_string_lossy().into_owned());
    let mut found = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
            if comm.trim() != "codex" {
                continue;
            }
            let Ok(cmdline) = std::fs::read(e.path().join("cmdline")) else {
                continue;
            };
            if let Some(root) = &root {
                let env = std::fs::read(e.path().join("environ")).unwrap_or_default();
                let wanted = format!("SWAPDEX_ROOT={root}");
                if !env.split(|b| *b == 0).any(|v| v == wanted.as_bytes()) {
                    continue;
                }
            }
            let line = String::from_utf8_lossy(&cmdline).replace('\0', " ");
            if proxied_without_usage_route(&line) {
                found.push(pid);
            }
        }
        found.sort_unstable();
        return found;
    }
    // macOS: `ps` gives each command line. A sandboxed run cannot tell its own
    // processes from the machine's there, so it reports none.
    if root.is_some() {
        return found;
    }
    let Ok(out) = std::process::Command::new("ps")
        .args(["-ww", "-o", "pid=,comm=,command="])
        .output()
    else {
        return found;
    };
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid), Some(comm)) = (parts.next(), parts.next()) else {
            continue;
        };
        if !comm.ends_with("/codex") && comm != "codex" {
            continue;
        }
        let rest: Vec<&str> = parts.collect();
        if proxied_without_usage_route(&rest.join(" ")) {
            if let Ok(pid) = pid.parse() {
                found.push(pid);
            }
        }
    }
    found.sort_unstable();
    found
}

/// Whether one exact config directory is held by a running tool process.
pub fn config_dir_in_use(dir: &std::path::Path, tool: &str) -> bool {
    running_config_dirs(tool).into_iter().any(|d| d == dir)
}

#[cfg(test)]
mod tests {
    use super::proxied_without_usage_route;

    /// Only a window paying through the proxy without the usage route reads the
    /// wrong account: one with the route reads the payer, one launched without
    /// the proxy pays with (and reads) its own, and helpers have no status line.
    #[test]
    fn a_proxied_window_without_the_usage_route_is_named() {
        let proxied = "codex -c openai_base_url=http://127.0.0.1:8788/v1 resume";
        assert!(proxied_without_usage_route(proxied));
        assert!(proxied_without_usage_route(
            "codex -c openai_base_url=\"http://127.0.0.1:8788/v1\""
        ));
        assert!(!proxied_without_usage_route(&format!(
            "{proxied} -c chatgpt_base_url=https://127.0.0.1:18788/backend-api/"
        )));
        assert!(!proxied_without_usage_route("codex resume"));
        assert!(!proxied_without_usage_route(
            "codex app-server -c openai_base_url=http://127.0.0.1:8788/v1"
        ));
    }

    use super::*;

    // The slot a process holds is what decides whose credential a renewal would
    // pull out from under it. Reading "is the tool running at all" instead
    // refused every account whenever one session was open.
    #[test]
    fn a_slot_is_found_per_process_not_per_tool() {
        // macOS `ps -E`: command, then environment, space separated.
        let ps = "/usr/bin/claude PATH=/usr/bin CLAUDE_CONFIG_DIR=/home/me/.claude-work TERM=xterm";
        assert_eq!(
            slot_dir_in(ps, ' ', "claude", &CLAUDE_SLOT),
            Some("/home/me/.claude-work".into())
        );
        // Linux `/proc/<pid>/environ`: NUL separated.
        let environ = "PATH=/usr/bin\0CLAUDE_CONFIG_DIR=/home/me/.claude\0TERM=xterm\0";
        assert_eq!(
            slot_dir_in(environ, '\0', "claude", &CLAUDE_SLOT),
            Some("/home/me/.claude".into())
        );
        // Each tool reads its own variable, and a slot of one is never a slot
        // of the other - so a session must not be looked for under both.
        assert_eq!(slot_dir_in(environ, '\0', "claude", &CODEX_SLOT), None);
        assert_eq!(
            slot_dir_in(
                "CODEX_HOME=/home/me/.codex-alt\0",
                '\0',
                "codex",
                &CODEX_SLOT
            ),
            Some("/home/me/.codex-alt".into())
        );
        // No variable: the tool is on its default, anything else is on nothing.
        assert_eq!(
            slot_dir_in("HOME=/home/me\0", '\0', "claude", &CLAUDE_SLOT),
            Some("/home/me/.claude".into())
        );
        assert_eq!(
            slot_dir_in("HOME=/home/me\0", '\0', "bash", &CLAUDE_SLOT),
            None
        );
        assert_eq!(slot_dir_in("TERM=xterm", ' ', "claude", &CLAUDE_SLOT), None);
        // A named slot counts whoever carries it: a session exports it to every
        // child it spawns, and each of those holds the same credential.
        assert_eq!(
            slot_dir_in(
                "CLAUDE_CONFIG_DIR=/home/me/.claude-work\0",
                '\0',
                "node",
                &CLAUDE_SLOT
            ),
            Some("/home/me/.claude-work".into())
        );
    }

    // A tool swapdex never renews holds no slot to protect.
    #[test]
    fn only_the_renewable_tools_have_slot_vars() {
        assert!(slot_vars("claude-code").is_some());
        assert!(slot_vars("codex").is_some());
        assert!(slot_vars("gemini").is_none());
        assert!(slot_vars("antigravity").is_none());
    }

    #[test]
    fn matches_exact_binary_name_only() {
        let comms = vec![
            "codex".to_string(),
            "bash".to_string(),
            "some-claude-helper".to_string(), // must NOT match claude
        ];
        assert!(tool_running("codex", &comms));
        assert!(!tool_running("claude-code", &comms), "no exact 'claude'");
        assert!(!tool_running("unknown", &comms));
    }

    #[test]
    fn matches_claude_when_present() {
        let comms = vec!["claude".to_string(), "node".to_string()];
        assert!(tool_running("claude-code", &comms));
        assert!(!tool_running("codex", &comms));
    }

    fn proc(config: Option<&str>) -> ClaudeProc {
        proc_home(config, None)
    }

    fn proc_home(config: Option<&str>, home: Option<&str>) -> ClaudeProc {
        ClaudeProc {
            securestorage_dir: None,
            config_dir: config.map(str::to_string),
            home: home.map(str::to_string),
            env_read: true,
        }
    }

    fn env<'a>(config: Option<&'a str>, home: Option<&'a str>) -> SlotEnv<'a> {
        SlotEnv {
            securestorage: None,
            config,
            home,
        }
    }

    #[test]
    fn slot_key_derivation_matches_keychain_rules() {
        // bare slot: nothing set, or empty strings.
        assert_eq!(slot_key(None, None), None);
        assert_eq!(slot_key(None, Some("")), None);
        assert_eq!(slot_key(Some(""), Some("/x")), None); // securestorage empty = bare, wins
                                                          // config dir sets the slot.
        assert_eq!(
            slot_key(None, Some("/home/u/.claude-company")).as_deref(),
            Some("/home/u/.claude-company")
        );
        // securestorage wins over config.
        assert_eq!(slot_key(Some("/ss"), Some("/cfg")).as_deref(), Some("/ss"));
    }

    #[test]
    fn guard_flags_only_a_session_on_the_same_slot() {
        // swapdex swaps the BARE slot; a company-slot session is irrelevant.
        let company = proc(Some("/home/u/.claude-company"));
        assert_eq!(
            claude_switch_guard(None, None, None, std::slice::from_ref(&company)),
            GuardVerdict::Clear
        );
        // A plain `claude` (bare slot) running while we swap the bare slot: danger.
        let bare = proc(None);
        assert_eq!(
            claude_switch_guard(None, None, None, &[company.clone(), bare]),
            GuardVerdict::SameSlot
        );
        // Swapping the company slot while only a bare session runs: safe.
        assert_eq!(
            claude_switch_guard(None, Some("/home/u/.claude-company"), None, &[proc(None)]),
            GuardVerdict::Clear
        );
        // Swapping the company slot while a company session runs: danger.
        assert_eq!(
            claude_switch_guard(None, Some("/home/u/.claude-company"), None, &[company]),
            GuardVerdict::SameSlot
        );
    }

    /// The bare slot spelled out is still the bare slot.
    ///
    /// A session launched with `CLAUDE_CONFIG_DIR=$HOME/.claude` reads exactly
    /// the files a bare session reads. Comparing raw env strings calls that two
    /// slots and clears the switch that is about to overwrite them.
    #[test]
    fn guard_sees_the_bare_slot_spelled_out() {
        assert_eq!(
            claude_switch_guard(
                None,
                None,
                Some("/home/u"),
                &[proc_home(Some("/home/u/.claude"), None)]
            ),
            GuardVerdict::SameSlot
        );
        // The same collision from the other side: swapdex holds the explicit
        // spelling, the session is bare.
        assert_eq!(
            claude_switch_guard(
                None,
                Some("/home/u/.claude"),
                None,
                &[proc_home(None, Some("/home/u"))]
            ),
            GuardVerdict::SameSlot
        );
    }

    /// Two HOMEs share a Keychain but not a config dir.
    #[test]
    fn a_second_home_is_a_second_slot_only_where_the_files_are() {
        let a = env(None, Some("/home/a"));
        let b = env(None, Some("/home/b"));
        // Linux: the credential is `<config_dir>/.credentials.json`, so these
        // are two logins and flagging them would be a false alarm.
        assert!(!same_login_slot(&a, &b, false));
        // macOS: the bare Keychain service is one item for the OS user whatever
        // HOME says, so a switch really would clobber the other session.
        assert!(same_login_slot(&a, &b, true));
    }

    /// One directory spelled two ways is one directory.
    ///
    /// The credential a switch overwrites is a FILE under the config dir
    /// (`.credentials.json` on Linux) and the identity file `.claude.json` is
    /// one on every platform, so a trailing slash does not make a second slot -
    /// it makes the same file, and the guard has to say so.
    #[test]
    fn guard_sees_through_two_spellings_of_one_dir() {
        assert_eq!(
            claude_switch_guard(
                None,
                Some("/home/u/.claude-company"),
                None,
                &[proc(Some("/home/u/.claude-company/"))]
            ),
            GuardVerdict::SameSlot
        );
    }

    /// A bare session's HOME has to survive the parse.
    ///
    /// With no `CLAUDE_CONFIG_DIR` a session reads `<HOME>/.claude`. Drop HOME
    /// at the parser and every bare session reaches the guard as "no dirs at
    /// all", so the collision `guard_sees_the_bare_slot_spelled_out` describes
    /// can never fire on a real process.
    #[test]
    fn parsers_keep_the_home_a_bare_session_reads_from() {
        // Linux: the NUL-separated /proc/<pid>/environ blob.
        let bare = config_dirs_from_environ(b"PATH=/usr/bin\0HOME=/home/u\0");
        assert_eq!(bare.config_dir, None);
        assert_eq!(bare.home.as_deref(), Some("/home/u"));
        assert!(bare.env_read);

        // macOS: `ps eww`, which already reads HOME= as its proof the
        // environment was included - it just threw the value away.
        let bare_ps = config_dirs_from_ps("/opt/homebrew/bin/node claude HOME=/home/u");
        assert_eq!(bare_ps.config_dir, None);
        assert_eq!(bare_ps.home.as_deref(), Some("/home/u"));
        assert!(bare_ps.env_read);
    }

    #[test]
    fn environ_blob_yields_the_config_dirs() {
        // NUL-separated KEY=VALUE, as in /proc/<pid>/environ.
        let blob = b"PATH=/usr/bin\0CLAUDE_CONFIG_DIR=/home/u/.claude-company\0TERM=xterm\0";
        let p = config_dirs_from_environ(blob);
        assert_eq!(p.securestorage_dir, None);
        assert_eq!(p.config_dir.as_deref(), Some("/home/u/.claude-company"));
        // A bare-slot claude: no CONFIG_DIR set.
        let p2 = config_dirs_from_environ(b"PATH=/usr/bin\0HOME=/home/u\0");
        assert_eq!(p2.config_dir, None);
        // securestorage present.
        let p3 = config_dirs_from_environ(
            b"CLAUDE_SECURESTORAGE_CONFIG_DIR=/ss\0CLAUDE_CONFIG_DIR=/c\0",
        );
        assert_eq!(p3.securestorage_dir.as_deref(), Some("/ss"));
    }

    #[test]
    fn ps_line_parses_env_and_flags_visibility() {
        // `ps eww` line: command then env tokens. PATH= present -> env visible.
        let line = "/opt/homebrew/bin/node claude PATH=/usr/bin CLAUDE_CONFIG_DIR=/home/u/.claude-company TERM=xterm";
        let p = config_dirs_from_ps(line);
        assert_eq!(p.securestorage_dir, None);
        assert_eq!(p.config_dir.as_deref(), Some("/home/u/.claude-company"));
        assert!(
            p.env_read,
            "PATH= present means the environment was included"
        );
        // No env tokens at all (env NOT visible) -> must not be read as bare slot.
        let p2 = config_dirs_from_ps("/opt/homebrew/bin/node claude");
        assert_eq!(p2.config_dir, None);
        assert!(!p2.env_read, "no env visible -> caller must fail closed");
    }

    /// Link `sleep` under `name` so the spawned process's `comm` is that name.
    #[cfg(target_os = "linux")]
    fn stub_binary(root: &std::path::Path, name: &str) -> std::path::PathBuf {
        std::fs::create_dir_all(root).unwrap();
        let bin = root.join(name);
        // Keep the requested comm without executing a freshly written file,
        // which can produce ETXTBSY while concurrent tests spawn children. The
        // link goes to the shell, not to sleep: Ubuntu 26.04's sleep is a
        // uutils multicall binary that refuses to run under another name
        // ("Requested utility `claude` does not match executable name").
        std::os::unix::fs::symlink("/bin/sh", &bin).unwrap();
        bin
    }

    /// Arguments that keep a `stub_binary` process alive under its own name,
    /// with no child process: the shell blocks reading a stdin pipe (spawn it
    /// with `Stdio::piped()`) until it is killed or the test exits. A child
    /// sleep would outlive a kill holding the same environment, and read as a
    /// session still on the slot.
    #[cfg(target_os = "linux")]
    const STUB_ARGS: [&str; 2] = ["-c", "read _"];

    /// The guard sees a real bare session, not just a synthetic one.
    ///
    /// `guard_sees_the_bare_slot_spelled_out` proves the comparison; this proves
    /// the wiring. A bare session sets no `CLAUDE_CONFIG_DIR`, so the only thing
    /// naming its login is `HOME` - drop it in the /proc parse and the guard is
    /// handed an empty environment and clears the switch that overwrites it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_live_bare_session_reaches_the_guard() {
        let dir = std::env::temp_dir().join(format!("swapdex_bare_test_{}", std::process::id()));
        let bin = stub_binary(&dir, "claude");

        // A HOME no other process on this machine can be holding, so finding it
        // proves we found OUR child.
        let home = dir.join("home").to_string_lossy().into_owned();
        let mut child = std::process::Command::new(&bin)
            .args(STUB_ARGS)
            .stdin(std::process::Stdio::piped())
            .env("HOME", &home)
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
            .spawn()
            .unwrap();
        let mut mine = None;
        let mut last = Vec::new();
        for _ in 0..150 {
            last = running_claude_procs();
            if let Some(p) = last
                .iter()
                .find(|p| p.home.as_deref() == Some(home.as_str()))
            {
                mine = Some(p.clone());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);

        let mine = mine.unwrap_or_else(|| {
            panic!("a bare session's HOME should survive the /proc parse; got {last:?}")
        });
        assert_eq!(mine.config_dir, None, "the child set no CLAUDE_CONFIG_DIR");
        // swapdex on the same HOME: switching would overwrite that session's login.
        assert_eq!(
            claude_switch_guard(None, None, Some(&home), std::slice::from_ref(&mine)),
            GuardVerdict::SameSlot
        );
        // A different HOME is a different `<HOME>/.claude` on Linux, so flagging
        // it would be a false alarm.
        assert_eq!(
            claude_switch_guard(None, None, Some("/home/somebody-else"), &[mine]),
            GuardVerdict::Clear
        );
    }

    // End-to-end on Linux (also WSL): spawn a process whose `comm` is exactly
    // "claude" with CLAUDE_CONFIG_DIR set, and confirm running_claude_procs()
    // enumerates it and reads its slot. Proves the /proc/<pid>/{comm,environ}
    // path the guard relies on. (macOS `ps eww` path is verified on a Mac.)
    #[cfg(target_os = "linux")]
    #[test]
    fn running_claude_procs_reads_a_live_sessions_config_dir() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("swapdex_proc_test_{}", std::process::id()));
        // A binary literally named `claude` so /proc/<pid>/comm == "claude".
        let bin = stub_binary(&dir, "claude");

        let mut child = std::process::Command::new(&bin)
            .args(STUB_ARGS)
            .stdin(std::process::Stdio::piped())
            .env("CLAUDE_CONFIG_DIR", "/home/tester/.claude-company")
            .spawn()
            .unwrap();
        // Retry the whole detection, not just a /proc existence poll: on a loaded
        // CI runner the child can take a moment to be published in /proc with a
        // readable environ, and a single shot after the poll can still race.
        let mut mine = None;
        let mut last = Vec::new();
        for _ in 0..150 {
            last = running_claude_procs();
            if let Some(p) = last
                .iter()
                .find(|p| p.config_dir.as_deref() == Some("/home/tester/.claude-company"))
            {
                mine = Some(p.clone());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);

        let mine = mine.unwrap_or_else(|| {
            panic!(
                "the spawned claude session's CLAUDE_CONFIG_DIR should be detected; got {last:?}"
            )
        });
        assert!(mine.env_read, "env was readable for our own process");
        let _ = std::io::stdout().flush();
    }

    #[test]
    fn guard_fails_closed_on_unreadable_env() {
        let unknown = ClaudeProc {
            securestorage_dir: None,
            config_dir: None,
            home: None,
            env_read: false,
        };
        // An unreadable session could be on this slot - do not clear it.
        assert_eq!(
            claude_switch_guard(None, None, None, std::slice::from_ref(&unknown)),
            GuardVerdict::Unknown
        );
        // No running claude at all: nothing to guard against.
        assert_eq!(
            claude_switch_guard(None, None, None, &[]),
            GuardVerdict::Clear
        );
        // A confirmed same-slot session outweighs an unknown one.
        assert_eq!(
            claude_switch_guard(None, None, None, &[unknown, proc(None)]),
            GuardVerdict::SameSlot
        );
    }

    /// A live Codex session holds its slot against a renewal.
    ///
    /// `refresh_codex_slot` documents that it never renews while Codex is
    /// running in that slot, because the session holds the refresh token the
    /// renewal retires. Codex is pinned by `CODEX_HOME`, and a Codex slot dir is
    /// never a Claude slot dir, so a reader that knows only `CLAUDE_CONFIG_DIR`
    /// never sees one and the guard it documents cannot fire.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_live_codex_session_holds_its_slot() {
        let root = std::env::temp_dir().join(format!("swapdex_cx_use_{}", std::process::id()));
        let bin = stub_binary(&root, "codex");

        // A slot dir no other process on this machine can be holding.
        let slot = root.join("slot");
        let mut child = std::process::Command::new(&bin)
            .args(STUB_ARGS)
            .stdin(std::process::Stdio::piped())
            .env("CODEX_HOME", &slot)
            .spawn()
            .unwrap();
        let mut held = false;
        for _ in 0..150 {
            if config_dir_in_use(&slot, "codex") {
                held = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let other = config_dir_in_use(&root.join("other-slot"), "codex");
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&root);

        assert!(
            held,
            "a running session pins its slot with CODEX_HOME; renewing it \
             retires the refresh token that session holds"
        );
        assert!(!other, "a slot no session is on is free to renew");
    }

    /// A session on the default slot holds it too.
    ///
    /// Nothing forces a session to name its slot: run the tool with no variable
    /// set and it reads `<HOME>/.claude`, which `swapdex adopt` accepts as a
    /// slot like any other. Such a session holds the refresh token that a
    /// renewal of that slot retires, so it has to be seen.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_bare_session_holds_its_default_slot() {
        let root = std::env::temp_dir().join(format!("swapdex_bare_use_{}", std::process::id()));
        let bin = stub_binary(&root, "claude");
        let mut child = std::process::Command::new(&bin)
            .args(STUB_ARGS)
            .stdin(std::process::Stdio::piped())
            .env("HOME", &root)
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
            .spawn()
            .unwrap();
        let environ = format!("/proc/{}/environ", child.id());
        for _ in 0..300 {
            if std::fs::read(&environ).is_ok_and(|b| !b.is_empty()) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let held = config_dir_in_use(&root.join(".claude"), "claude-code");
        let other = config_dir_in_use(&root.join(".claude-work"), "claude-code");
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&root);

        assert!(held, "a session with no variable set is on <HOME>/.claude");
        assert!(!other, "and only on that one");
    }

    /// One directory spelled two ways is one slot.
    ///
    /// The variable carries whatever the shell put there - a trailing slash, a
    /// doubled separator - while the slot is stored as a clean path. Comparing
    /// the two as text reads one live session as being on some other slot, and
    /// the renewal goes ahead.
    #[cfg(target_os = "linux")]
    #[test]
    fn two_spellings_of_one_slot_are_one_slot() {
        let root = std::env::temp_dir().join(format!("swapdex_spell_use_{}", std::process::id()));
        let bin = stub_binary(&root, "claude");
        let slot = root.join("slot");
        let mut child = std::process::Command::new(&bin)
            .args(STUB_ARGS)
            .stdin(std::process::Stdio::piped())
            .env("CLAUDE_CONFIG_DIR", format!("{}//", slot.display()))
            .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
            .spawn()
            .unwrap();
        let environ = format!("/proc/{}/environ", child.id());
        for _ in 0..300 {
            if std::fs::read(&environ).is_ok_and(|b| !b.is_empty()) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let held = config_dir_in_use(&slot, "claude-code");
        let other = config_dir_in_use(&root.join("slot2"), "claude-code");
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&root);

        assert!(held, "`<slot>//` and `<slot>` are the same directory");
        assert!(!other, "a neighbouring slot is still free");
    }

    #[test]
    fn kern_procargs2_keeps_native_paths_with_spaces_and_securestorage_precedence() {
        let root = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(root.path());
        let config = root
            .path()
            .join("Library/Application Support/swapdex/claude-personal");
        let secure = root
            .path()
            .join("Library/Application Support/Claude Secure Storage");
        std::fs::create_dir_all(&config).unwrap();

        let mut blob = Vec::new();
        blob.extend_from_slice(&2i32.to_ne_bytes());
        blob.extend_from_slice(b"/opt/homebrew/bin/claude\0\0\0");
        blob.extend_from_slice(b"claude\0--resume with spaces\0");
        blob.extend_from_slice(format!("HOME={}\0", root.path().display()).as_bytes());
        blob.extend_from_slice(format!("CLAUDE_CONFIG_DIR={}\0", config.display()).as_bytes());
        blob.extend_from_slice(
            format!("CLAUDE_SECURESTORAGE_CONFIG_DIR={}\0", secure.display()).as_bytes(),
        );

        let environ = kern_procargs2_environ(&blob).expect("valid KERN_PROCARGS2 payload");
        let text = std::str::from_utf8(environ).unwrap();
        let process = native_process_from_env(&paths, "claude-code", "claude", text, '\0')
            .expect("path with spaces remains one environment value");
        assert_eq!(process.source_dir, secure);
        assert_eq!(process.identity_path, config.join(".claude.json"));
        assert_eq!(
            process.claude_keychain_key.as_deref(),
            secure.to_str(),
            "securestorage overrides CLAUDE_CONFIG_DIR for the Keychain service"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sysctl_reads_only_the_spawned_child_environment_with_spaces() {
        const CHILD_MARKER: &str = "SWAPDEX_NATIVE_ENV_TEST_CHILD";
        if std::env::var_os(CHILD_MARKER).is_some() {
            std::thread::sleep(std::time::Duration::from_secs(30));
            return;
        }
        struct ReapedChild(std::process::Child);

        impl Drop for ReapedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("Home With Spaces");
        let config = home.join("Library/Application Support/Claude Work");
        std::fs::create_dir_all(&config).unwrap();
        let paths = crate::paths::Paths::rooted(&home);
        // macOS can omit the environment of protected system binaries such as
        // /bin/sleep. Re-exec this ordinary test executable as the owned fixture.
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "proc::tests::macos_sysctl_reads_only_the_spawned_child_environment_with_spaces",
            ])
            .env_clear()
            .env(CHILD_MARKER, "1")
            .env("HOME", &home)
            .env("CLAUDE_CONFIG_DIR", &config)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let child = ReapedChild(child);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let environ = loop {
            if let Some(environ) = macos_process_environ(child.0.id() as i32) {
                break environ;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the spawned child's KERN_PROCARGS2 environment remained unreadable"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let text = std::str::from_utf8(&environ).unwrap();
        let parsed = native_process_env(text, '\0', "claude-code");
        assert_eq!(parsed.home.as_deref(), home.to_str());
        assert_eq!(parsed.claude_config.as_deref(), config.to_str());

        let process = native_process_from_env(&paths, "claude-code", "claude", text, '\0')
            .expect("the owned child maps to its exact native source");
        assert_eq!(process.source_dir, config);
        assert_eq!(process.identity_path, config.join(".claude.json"));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod display_reading_tests {
    use super::{reusing_process_readings, running_native_login_processes};
    use crate::live_login::tests::NativeChild;
    use crate::paths::Paths;
    use std::time::{Duration, Instant};

    #[test]
    fn a_display_reuses_its_process_reading_for_five_seconds_and_guards_never_do() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let count = || running_native_login_processes(&paths, "claude-code").len();
        let start = Instant::now();
        assert_eq!(reusing_process_readings(start, count), 0);

        let _claude = NativeChild::spawn(root.path(), "bin", "claude", root.path(), &[], &[]);
        assert_eq!(count(), 1, "a guard reads the processes as they are");
        assert_eq!(
            reusing_process_readings(start + Duration::from_millis(4_900), count),
            0,
            "a display reuses its reading within five seconds"
        );
        assert_eq!(
            reusing_process_readings(start + Duration::from_secs(5), count),
            1,
            "a display reads again once its reading is five seconds old"
        );
    }
}
