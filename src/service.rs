//! Run the proxy as a managed service, so it outlives a terminal and comes back
//! by itself.
//!
//! The proxy is started by the shim on demand today, which has two costs. It dies
//! with whatever shell started it, and - the one that actually bit - it inherits
//! that shell's ability to read credentials. Started from an ssh session on macOS,
//! it cannot open the Keychain, so it answers every turn by forwarding the
//! client's own login. A launchd AGENT runs in the user's own login session and
//! has that access, which is the whole point of using one.

use crate::paths::Paths;
use std::path::{Path, PathBuf};

/// The reverse-DNS label launchd knows the agent by, one per tool.
pub fn launchd_label(tool: &str) -> String {
    format!("io.github.youdie006.swapdex.{}", short_tool(tool))
}

/// The systemd unit name, one per tool.
pub fn systemd_unit(tool: &str) -> String {
    format!("swapdex-{}.service", short_tool(tool))
}

/// The socket unit that holds the proxy's port. It shares the service's name,
/// which is how systemd knows to hand the socket to it.
pub fn systemd_socket_unit(tool: &str) -> String {
    format!("swapdex-{}.socket", short_tool(tool))
}

/// The short name in a unit file or launchd label, one per tool.
///
/// `claude` and `codex` are fixed: units under those names are already
/// installed on real machines and renaming them would orphan them. The other
/// two used to fall through to "claude", so `service install --tool gemini`
/// overwrote the Claude service with one that ran the Gemini proxy.
fn short_tool(tool: &str) -> &'static str {
    match tool {
        "codex" => "codex",
        "gemini" => "gemini",
        "antigravity" => "antigravity",
        _ => "claude",
    }
}

/// A launchd agent that keeps one tool's proxy up.
///
/// `KeepAlive` restarts it if it stops, which is what makes killing the proxy a
/// recoverable mistake rather than a day of confusion. Output goes to a file
/// rather than nowhere: a proxy that logs to /dev/null is one whose reasons
/// cannot be read afterwards, and that is how a broken one went unnoticed.
pub fn launchd_plist(exe: &Path, tool: &str, log_dir: &Path) -> String {
    let label = launchd_label(tool);
    let port = crate::commands::default_port_for(tool);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>proxy</string>
    <string>--tool</string>
    <string>{tool}</string>
    <string>--port</string>
    <string>{port}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Sockets</key>
  <dict>
    <key>Listeners</key>
    <dict>
      <key>SockNodeName</key><string>127.0.0.1</string>
      <key>SockServiceName</key><string>{port}</string>
      <key>SockType</key><string>stream</string>
      <key>SockFamily</key><string>IPv4</string>
    </dict>
  </dict>
  <key>ProcessType</key><string>Background</string>
  <key>ExitTimeOut</key><integer>{stop_wait}</integer>
  <key>StandardOutPath</key><string>{log}/{label}.log</string>
  <key>StandardErrorPath</key><string>{log}/{label}.log</string>
</dict>
</plist>
"#,
        exe = xml_text(&exe.to_string_lossy()),
        log = xml_text(&log_dir.to_string_lossy()),
        tool = xml_text(tool),
        stop_wait = STOP_WAIT_SECS,
    )
}

/// How long the supervisor lets a stopping proxy finish the responses it is
/// streaming before killing it: the proxy's own wait, plus room to exit.
const STOP_WAIT_SECS: u64 = crate::proxy::LONGEST_STOP_SECS + 10;

/// A systemd USER unit - not a system one. The proxy holds one person's
/// credentials and must run as that person, never as root.
pub fn systemd_service(exe: &Path, tool: &str) -> String {
    let port = crate::commands::default_port_for(tool);
    format!(
        "[Unit]\n\
         Description=swapdex {tool} proxy\n\
         After=network-online.target {socket}\n\
         Requires={socket}\n\
         \n\
         [Service]\n\
         ExecStart={exe} proxy --tool {tool} --port {port}\n\
         Restart=always\n\
         RestartSec=5\n\
         TimeoutStopSec={stop_wait}\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        exe = systemd_executable(&exe.to_string_lossy()),
        stop_wait = STOP_WAIT_SECS,
        socket = systemd_socket_unit(tool),
    )
}

/// The socket systemd keeps open for the proxy. While the proxy restarts,
/// connections wait in it rather than being refused: before it, every Claude
/// session showed "Connection refused - retrying in 15s" at each update.
pub fn systemd_socket(tool: &str) -> String {
    let port = crate::commands::default_port_for(tool);
    format!(
        "[Unit]\n\
         Description=swapdex {tool} proxy socket\n\
         \n\
         [Socket]\n\
         ListenStream=127.0.0.1:{port}\n\
         \n\
         [Install]\n\
         WantedBy=sockets.target\n"
    )
}

fn xml_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// ExecStart uses systemd quoting, not shell quoting. Percent specifiers are
/// expanded even inside quotes; dollars in the executable token are literal.
fn systemd_executable(path: &str) -> String {
    let mut out = String::from("\"");
    for c in path.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '%' => out.push_str("%%"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Where the agent file belongs on macOS.
pub fn launchd_path(home: &Path, tool: &str) -> PathBuf {
    home.join("Library/LaunchAgents")
        .join(format!("{}.plist", launchd_label(tool)))
}

/// Where the unit belongs on Linux.
pub fn systemd_path(home: &Path, tool: &str) -> PathBuf {
    home.join(".config/systemd/user").join(systemd_unit(tool))
}

/// Where the socket unit belongs on Linux.
pub fn systemd_socket_path(home: &Path, tool: &str) -> PathBuf {
    home.join(".config/systemd/user")
        .join(systemd_socket_unit(tool))
}

/// Whether an installed service has its supervisor hold the proxy's port.
pub fn holds_socket(home: &Path, tool: &str) -> bool {
    held_port(home, tool).is_some()
}

/// The loopback port an installed service's supervisor holds, as its socket
/// unit or launchd agent states it.
pub fn held_port(home: &Path, tool: &str) -> Option<u16> {
    if cfg!(target_os = "macos") {
        let plist = std::fs::read_to_string(launchd_path(home, tool)).ok()?;
        let (_, rest) = plist.split_once("<key>SockServiceName</key><string>")?;
        rest.split_once("</string>")?.0.parse().ok()
    } else {
        if !systemd_path(home, tool).exists() {
            return None;
        }
        let unit = std::fs::read_to_string(systemd_socket_path(home, tool)).ok()?;
        unit.lines()
            .find_map(|line| line.trim().strip_prefix("ListenStream=127.0.0.1:"))?
            .trim()
            .parse()
            .ok()
    }
}

/// Whether the supervisor has the service's socket open right now.
pub fn socket_active(tool: &str) -> bool {
    let status = if cfg!(target_os = "macos") {
        let target = format!("gui/{}/{}", unsafe { libc::getuid() }, launchd_label(tool));
        std::process::Command::new("launchctl")
            .args(["print", &target])
            .output()
    } else {
        std::process::Command::new("systemctl")
            .args(["--user", "is-active", "--quiet", &systemd_socket_unit(tool)])
            .output()
    };
    status.is_ok_and(|o| o.status.success())
}

/// Ask the supervisor to open an installed service's socket that is not
/// listening, say because loading the unit failed or someone stopped it.
pub fn start_socket(tool: &str) -> bool {
    let status = if cfg!(target_os = "macos") {
        let target = format!("gui/{}/{}", unsafe { libc::getuid() }, launchd_label(tool));
        std::process::Command::new("launchctl")
            .args(["kickstart", &target])
            .output()
    } else {
        std::process::Command::new("systemctl")
            .args(["--user", "start", &systemd_socket_unit(tool)])
            .output()
    };
    status.is_ok_and(|o| o.status.success())
}

/// Where a managed proxy writes what it says.
pub fn log_dir(paths: &Paths) -> PathBuf {
    paths.store_dir().join("logs")
}

/// Where this machine's supervisor keeps one tool's unit, derived from the
/// paths in hand rather than the ambient home.
///
/// `install` used to ask `dirs::home_dir()`, which `SWAPDEX_ROOT` cannot
/// redirect - a sandboxed run would have written a real launchd agent or
/// systemd unit into the user's home.
pub fn unit_path(paths: &Paths, tool: &str) -> PathBuf {
    if cfg!(target_os = "macos") {
        launchd_path(paths.home(), tool)
    } else {
        systemd_path(paths.home(), tool)
    }
}

/// Whether these paths describe the real machine, rather than a test root.
///
/// Writing the unit somewhere harmless is not containment on its own: asking
/// launchctl or systemctl to load it would still reach the real supervisor.
pub fn manages_the_real_machine(paths: &Paths) -> bool {
    dirs::home_dir().is_some_and(|h| h == paths.home())
}

/// Prefer Homebrew's formula-scoped stable path when it names this executable.
///
/// `current_exe` resolves a Homebrew launch to its versioned Cellar path, which
/// `brew cleanup` removes after an upgrade. Deriving the corresponding `opt`
/// path avoids PATH lookup, and resolving it back to the running executable
/// prevents an unrelated or stale candidate from entering a service unit.
fn service_executable(exe: PathBuf) -> PathBuf {
    let resolved = std::fs::canonicalize(&exe).unwrap_or(exe);
    let Some(stable) = homebrew_opt_executable(&resolved) else {
        return resolved;
    };
    match std::fs::canonicalize(&stable) {
        Ok(target) if target == resolved => stable,
        _ => resolved,
    }
}

fn homebrew_opt_executable(exe: &Path) -> Option<PathBuf> {
    use std::ffi::OsStr;

    if exe.file_name()? != OsStr::new("swapdex") {
        return None;
    }
    let bin = exe.parent()?;
    if bin.file_name()? != OsStr::new("bin") {
        return None;
    }
    let version = bin.parent()?;
    let formula = version.parent()?;
    if formula.file_name()? != OsStr::new("swapdex") {
        return None;
    }
    let cellar = formula.parent()?;
    if cellar.file_name()? != OsStr::new("Cellar") {
        return None;
    }
    Some(
        cellar
            .parent()?
            .join("opt")
            .join("swapdex")
            .join("bin")
            .join("swapdex"),
    )
}

/// The program a service unit will run, read back from the unit itself.
///
/// The proxy is the one part whose failure takes every session down at once, so
/// the health check has to be able to see what the unit actually points at. The
/// path is resolved at install time; for an npm install it contains the Node
/// version, so upgrading Node deletes it and the proxy silently never starts
/// again - the service still reads as installed.
pub fn unit_program(body: &str) -> Option<String> {
    if let Some(line) = body
        .lines()
        .find_map(|l| l.trim().strip_prefix("ExecStart="))
    {
        return systemd_program(line);
    }
    // launchd: the first <string> after <key>ProgramArguments</key>.
    let rest = body.split("ProgramArguments").nth(1)?;
    let open = rest.find("<string>")? + "<string>".len();
    let close = rest[open..].find("</string>")? + open;
    let mut text = &rest[open..close];
    let mut out = String::new();
    while let Some((before, entity)) = text.split_once('&') {
        out.push_str(before);
        let (entity, after) = entity.split_once(';')?;
        out.push(match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => return None,
        });
        text = after;
    }
    out.push_str(text);
    (!out.is_empty()).then_some(out)
}

/// Decode the executable written by this version and legacy unquoted units.
/// Unknown escapes/specifiers cannot identify a concrete on-disk program.
fn systemd_program(line: &str) -> Option<String> {
    let mut chars = line.trim_start().chars().peekable();
    let quote = chars.next_if(|c| matches!(c, '\'' | '"'));
    let mut closed = quote.is_none();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if quote == Some(c) {
            closed = true;
            if chars.peek().is_some_and(|c| !c.is_whitespace()) {
                return None;
            }
            break;
        }
        if quote.is_none() && c.is_whitespace() {
            break;
        }
        out.push(match c {
            '\\' => match chars.next()? {
                '\\' => '\\',
                '"' => '"',
                '\'' => '\'',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                's' => ' ',
                _ => return None,
            },
            '%' => {
                if chars.next()? != '%' {
                    return None;
                }
                '%'
            }
            c => c,
        });
    }
    (closed && !out.is_empty()).then_some(out)
}

/// The command that asks this machine's supervisor to restart one tool's proxy.
///
/// Pure, and takes the platform rather than reading it, so both shapes are
/// tested on either machine.
pub fn restart_argv(tool: &str, macos: bool, uid: u32) -> Vec<String> {
    if macos {
        vec![
            "launchctl".into(),
            "kickstart".into(),
            // Without -k an already-running job is left exactly as it is.
            "-k".into(),
            format!("gui/{uid}/{}", launchd_label(tool)),
        ]
    } else {
        vec![
            "systemctl".into(),
            "--user".into(),
            "restart".into(),
            systemd_unit(tool),
        ]
    }
}

/// Ask the supervisor to restart the proxy.
///
/// `Err` carries WHY it could not, because the caller then falls back to
/// signalling the proxy - which costs the supervisor's restart delay and a
/// counted crash. That fallback used to happen in silence, so a machine where
/// it always fired looked exactly like one where it never did.
pub fn restart_via_supervisor(home: Option<&Path>, tool: &str) -> Result<(), String> {
    let macos = cfg!(target_os = "macos");
    let Some(home) = home else {
        return Err("no home directory to look for a service in".into());
    };
    let unit = if macos {
        launchd_path(home, tool)
    } else {
        systemd_path(home, tool)
    };
    if !unit.exists() {
        return Err(format!("no service installed at {}", unit.display()));
    }
    // The supervisor knows the units by name only. Asked for a home that is not the
    // user's own, it would restart the proxy that they are using.
    if dirs::home_dir().as_deref() != Some(home) {
        return Err(format!("{} is not this user's home", home.display()));
    }
    let argv = restart_argv(tool, macos, unsafe { libc::getuid() });
    match std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
    {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => {
            let e = String::from_utf8_lossy(&o.stderr);
            let e = e.trim();
            Err(format!(
                "{} refused: {}",
                argv[0],
                if e.is_empty() { "no reason given" } else { e }
            ))
        }
        Err(e) => Err(format!("could not run {}: {e}", argv[0])),
    }
}

/// `systemctl show -p NRestarts --value` prints the count, or nothing at all
/// for a unit it does not know. Empty is not zero: a supervisor that did not
/// answer has not told us the proxy is fine.
pub fn parse_nrestarts(out: &str) -> Option<u32> {
    out.trim().parse().ok()
}

/// `launchctl list <label>` prints a plist-ish block holding LastExitStatus,
/// or an error line when the job is not loaded. launchd keeps no restart
/// count, so this is the whole of what it can say.
pub fn parse_launchctl_last_exit(out: &str) -> Option<i32> {
    out.lines()
        .find_map(|l| l.split_once("\"LastExitStatus\" = "))
        .and_then(|(_, rest)| rest.trim().trim_end_matches(';').parse().ok())
}

/// What `launchctl print` says about a job launchd was just asked to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchdStart {
    /// A process is running.
    Running,
    /// The last start failed before the binary ran: macOS refused the binary
    /// (`OS_REASON_CODESIGNING`), or launchd could not set the job up (exit 78,
    /// EX_CONFIG), which is how a stale launch constraint shows (#191).
    Refused,
    /// Neither yet, or launchd does not know the job.
    Pending,
}

/// Read the job's state from `launchctl print`. The job's own fields come
/// before those of its sockets, which have a `state` of their own, so the
/// first match is the job's.
pub fn parse_launchd_start(print_output: &str) -> LaunchdStart {
    let field = |key: &str| {
        print_output
            .lines()
            .find_map(|l| l.trim().strip_prefix(key).map(str::trim))
    };
    if field("state = ") == Some("running") {
        return LaunchdStart::Running;
    }
    let codesigning =
        field("last exit reason = ").is_some_and(|r| r.starts_with("OS_REASON_CODESIGNING"));
    let ex_config = field("last exit code = ").is_some_and(|c| c.starts_with("78"));
    if codesigning || ex_config {
        LaunchdStart::Refused
    } else {
        LaunchdStart::Pending
    }
}

/// Ask launchd whether the last start of this tool's agent failed before the
/// binary ran. False off macOS, and under a test root, whose agent is not the
/// one launchd runs.
pub fn launch_refused(paths: &Paths, tool: &str) -> bool {
    if !cfg!(target_os = "macos") || !manages_the_real_machine(paths) {
        return false;
    }
    let target = format!("gui/{}/{}", unsafe { libc::getuid() }, launchd_label(tool));
    std::process::Command::new("launchctl")
        .args(["print", &target])
        .output()
        .is_ok_and(|o| {
            parse_launchd_start(&String::from_utf8_lossy(&o.stdout)) == LaunchdStart::Refused
        })
}

/// Ask whichever supervisor is on this machine. Both answers stay None when
/// the supervisor could not be reached, so silence is never read as health.
pub fn supervisor_report(tool: &str) -> (Option<u32>, Option<i32>, Option<u64>) {
    if cfg!(target_os = "macos") {
        let out = std::process::Command::new("launchctl")
            .args(["list", &launchd_label(tool)])
            .output()
            .ok();
        let text = out
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        (
            None,
            parse_launchctl_last_exit(&text),
            launchd_uptime_secs(&text),
        )
    } else {
        let out = std::process::Command::new("systemctl")
            .args([
                "--user",
                "show",
                &systemd_unit(tool),
                "-p",
                "NRestarts",
                "--value",
            ])
            .output()
            .ok();
        let text = out
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        (parse_nrestarts(&text), None, systemd_uptime_secs(tool))
    }
}

/// `ps -o etime=` as seconds. The format is `[[DD-]HH:]MM:SS`, right-padded.
///
/// `etime` and not `etimes`: the seconds form is a Linux procps extension and
/// does not exist on macOS, which is the only platform that reaches the
/// launchd path at all.
pub fn parse_etime(out: &str) -> Option<u64> {
    let t = out.trim();
    if t.is_empty() {
        return None;
    }
    let (days, rest) = match t.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().ok()?, r),
        None => (0, t),
    };
    let mut parts = rest.split(':').rev();
    let secs: u64 = parts.next()?.parse().ok()?;
    let mins: u64 = parts.next()?.parse().ok()?;
    let hours: u64 = match parts.next() {
        Some(h) => h.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(days * 86400 + hours * 3600 + mins * 60 + secs)
}

/// How long the running job has been up, via the PID launchctl reports. None
/// when it is not running or `ps` will not say - which keeps a note that
/// cannot be dated in its present-tense form rather than guessing.
pub fn launchd_uptime_secs(list_output: &str) -> Option<u64> {
    let pid: i32 = list_output
        .lines()
        .find_map(|l| l.split_once("\"PID\" = "))
        .and_then(|(_, r)| r.trim().trim_end_matches(';').parse().ok())?;
    let out = std::process::Command::new("ps")
        .args(["-o", "etime=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    parse_etime(&String::from_utf8_lossy(&out.stdout))
}

/// The same for systemd, from the unit's own activation timestamp.
pub fn systemd_uptime_secs(tool: &str) -> Option<u64> {
    let out = std::process::Command::new("systemctl")
        .args([
            "--user",
            "show",
            &systemd_unit(tool),
            "-p",
            "ActiveEnterTimestampMonotonic",
            "--value",
        ])
        .output()
        .ok()?;
    let entered: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    if entered == 0 {
        return None;
    }
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return None;
    }
    let now_us = ts.tv_sec as u64 * 1_000_000 + ts.tv_nsec as u64 / 1_000;
    now_us.checked_sub(entered).map(|d| d / 1_000_000)
}

/// What the supervisor knows about a proxy that is not staying up.
///
/// `service status` used to answer one question - is something listening - so a
/// proxy that had crashed and been restarted five times that day printed the
/// same line as one that had been up for a week. The supervisor was counting
/// the whole time; nothing asked it.
///
/// The two supervisors know different things, so each says only its own:
/// systemd keeps a restart count, launchd keeps only the last exit status.
///
/// Both are HISTORY, and history is not a claim about now. A codex proxy on a
/// real machine had been up for twenty-five hours with launchd still holding a
/// `9` from the run before; saying "last exit 9" flat made a healthy proxy
/// read as a broken one. So the uptime decides the wording: still short means
/// the alarm is live, long enough means it is something that happened once.
pub fn supervision_note(
    restarts: Option<u32>,
    last_exit: Option<i32>,
    uptime_secs: Option<u64>,
) -> Option<String> {
    // An hour: long enough that a proxy replaced on an upgrade, or restarted
    // once overnight, is plainly running now; short enough that a crash loop
    // never reaches it.
    let settled = uptime_secs.is_some_and(|u| u >= 3600);
    let since = uptime_secs.map(for_how_long).unwrap_or_default();

    if let Some(n) = restarts {
        if n > 0 {
            let how = if n == 1 {
                "once".to_string()
            } else {
                format!("{n} times")
            };
            return Some(if settled {
                format!("restarted {how}, but up {since} since")
            } else {
                format!("restarted {how} - it is not staying up")
            });
        }
    }
    match last_exit {
        Some(0) | None => None,
        Some(c) if settled => Some(format!("a previous run exited {c}; up {since} since")),
        Some(c) => Some(format!("last exit {c}")),
    }
}

/// A duration a person reads at a glance, not a precise one.
fn for_how_long(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

pub fn install(paths: &Paths, tool: &str) -> anyhow::Result<PathBuf> {
    use anyhow::Context;
    let exe = std::env::current_exe().context("cannot find swapdex's own path")?;
    let exe = service_executable(exe);
    let logs = log_dir(paths);
    std::fs::create_dir_all(&logs).ok();

    let path = unit_path(paths, tool);
    let (path, body) = if cfg!(target_os = "macos") {
        (path, launchd_plist(&exe, tool, &logs))
    } else {
        (path, systemd_service(&exe, tool))
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).context("create the service directory")?;
    }
    // Read before writing: a service whose supervisor already holds the port
    // is restarted through it, and nothing refuses a connection. The files
    // alone are not enough: if loading them failed, a shim may have started a
    // proxy on the port itself, and the socket cannot open until it stops.
    let held =
        holds_socket(paths.home(), tool) && manages_the_real_machine(paths) && socket_active(tool);
    let unchanged = std::fs::read_to_string(&path).is_ok_and(|old| old == body);
    std::fs::write(&path, body).with_context(|| format!("write {}", path.display()))?;
    if !cfg!(target_os = "macos") {
        let socket = systemd_socket_path(paths.home(), tool);
        std::fs::write(&socket, systemd_socket(tool))
            .with_context(|| format!("write {}", socket.display()))?;
    }
    if held {
        restart_held(&path, tool, unchanged);
        return Ok(path);
    }
    // Stop whatever the shim already started, or the agent's own proxy cannot
    // bind the port - and with KeepAlive set, the supervisor would restart it into
    // that same failure for as long as the machine is on. This is the last
    // time a proxy releases the port itself; from here the supervisor holds it.
    stop_running(paths, tool);
    // Only the real machine's supervisor gets driven. Under a test root the
    // unit now lands inside the sandbox, but handing that path to launchctl or
    // systemctl would still load it for real.
    if manages_the_real_machine(paths) {
        load(&path, tool);
    }
    Ok(path)
}

/// Restart a launchd agent with `kickstart -k`, and register it again if
/// macOS refuses the new binary. Returns whether it registered it again.
///
/// -k sends SIGTERM, so the old proxy drains while launchd keeps the socket.
/// After an upgrade, macOS refuses the new binary's first start under the
/// approved agent. At 0.167.52 launchd's retry 10 s later worked (#189). At
/// 0.167.53 launchd kept asking for the agent's old background-item record and
/// failed every retry with exit 78; booting the agent out and bootstrapping it
/// again registered the new binary at once (#191). Doing that as soon as the
/// refusal shows also saves the 10 s wait.
///
/// `launchctl` runs launchctl with these arguments and returns its output, or
/// None when it fails; `print` fails for a job launchd does not hold.
fn kickstart_or_reregister(
    uid: u32,
    tool: &str,
    plist: &Path,
    launchctl: &mut dyn FnMut(&[&str]) -> Option<String>,
    pause: &mut dyn FnMut(),
) -> Reregister {
    let domain = format!("gui/{uid}");
    let service = format!("{domain}/{}", launchd_label(tool));
    launchctl(&["kickstart", "-k", &service]);
    let mut refused = false;
    for _ in 0..10 {
        match launchctl(&["print", &service]).map(|o| parse_launchd_start(&o)) {
            Some(LaunchdStart::Running) => return Reregister::NotNeeded,
            Some(LaunchdStart::Refused) => {
                refused = true;
                break;
            }
            _ => pause(),
        }
    }
    if !refused {
        return Reregister::NotNeeded;
    }
    launchctl(&["bootout", &service]);
    // bootout returns before launchd lets go of the job, and bootstrap fails
    // on a label it still holds. No process runs at this point, so it lets go
    // quickly; if it has not after 10 s, keep trying the bootstrap anyway:
    // once the bootout lands, an agent nobody bootstrapped is not supervised.
    for _ in 0..50 {
        if launchctl(&["print", &service]).is_none() {
            break;
        }
        pause();
    }
    let plist = plist.display().to_string();
    for _ in 0..25 {
        if launchctl(&["bootstrap", &domain, &plist]).is_some() {
            return Reregister::Done;
        }
        pause();
    }
    Reregister::Failed
}

/// What [`kickstart_or_reregister`] had to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reregister {
    /// The new proxy started, or launchd is still on it.
    NotNeeded,
    /// macOS refused the binary and the agent was registered again.
    Done,
    /// The agent was booted out but no bootstrap took: launchd no longer
    /// supervises it, and `service install` has to load it again.
    Failed,
}

/// Restart a service whose supervisor holds the port. The proxy stops
/// accepting, finishes what it is streaming and exits; the next one takes the
/// connections that waited meanwhile.
fn restart_held(path: &Path, tool: &str, unchanged: bool) {
    let run = |prog: &str, args: &[&str]| {
        if let Ok(o) = std::process::Command::new(prog).args(args).output() {
            let e = String::from_utf8_lossy(&o.stderr);
            if !o.status.success() && !e.trim().is_empty() {
                eprintln!("swapdex: {prog} said: {}", e.trim());
            }
        }
    };
    if cfg!(target_os = "macos") {
        if !unchanged {
            // A changed agent has to be loaded again, which closes its socket
            // for a moment. Only a new binary path or a new port does that.
            load(path, tool);
            return;
        }
        let mut launchctl = |args: &[&str]| {
            let o = std::process::Command::new("launchctl")
                .args(args)
                .output()
                .ok()?;
            if o.status.success() {
                return Some(String::from_utf8_lossy(&o.stdout).into_owned());
            }
            let e = String::from_utf8_lossy(&o.stderr);
            // A failed print is how a job that is gone answers; say nothing.
            if args.first() != Some(&"print") && !e.trim().is_empty() {
                eprintln!("swapdex: launchctl said: {}", e.trim());
            }
            None
        };
        let mut pause = || std::thread::sleep(std::time::Duration::from_millis(200));
        let uid = unsafe { libc::getuid() };
        match kickstart_or_reregister(uid, tool, path, &mut launchctl, &mut pause) {
            Reregister::NotNeeded => {}
            Reregister::Done => {
                println!("  macOS refused the new binary's first start; registered the agent again")
            }
            Reregister::Failed => eprintln!(
                "swapdex: macOS refused the new binary and launchd would not take the agent \
                 back; run `swapdex service install --tool {tool}` again to load it"
            ),
        }
    } else {
        run("systemctl", &["--user", "daemon-reload"]);
        run(
            "systemctl",
            &["--user", "enable", "--now", &systemd_socket_unit(tool)],
        );
        run("systemctl", &["--user", "enable", &systemd_unit(tool)]);
        run("systemctl", &["--user", "restart", &systemd_unit(tool)]);
    }
}

/// Stop a proxy the shim started, so the supervised one can take the port.
fn stop_running(paths: &Paths, tool: &str) {
    let named = crate::proxy::running_proxy_for(paths, tool).map(|(pid, _, _)| pid);
    let named = named.filter(|pid| crate::proxy::is_a_proxy(*pid));
    // The one that has the port need not be the one that is named.
    let port = crate::commands::default_port_for(tool);
    let on_the_port = crate::proxy::plain_proxy_on(paths, tool, port);
    let mut pids: Vec<i32> = named.into_iter().chain(on_the_port).collect();
    pids.dedup();
    // And one that waits for it has another one before it, which was asked to stop then. A
    // second time would cut its answers, in a release before 0.167.61.
    let finishing = crate::proxy::waiting_for(paths, tool)
        .or_else(|| crate::proxy::finishing_on(paths, tool, port));
    for pid in &pids {
        unsafe { libc::kill(*pid, libc::SIGTERM) };
    }
    pids.extend(finishing.filter(|pid| crate::proxy::is_a_proxy(*pid)));
    let runs = |pid: &i32| unsafe { libc::kill(*pid, 0) } == 0;
    // A stopping proxy withdraws its marker at once and then finishes the
    // responses it is streaming, so wait for the process rather than the marker.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(STOP_WAIT_SECS);
    let started = std::time::Instant::now();
    let mut said = false;
    while pids.iter().any(runs) && std::time::Instant::now() < deadline {
        if !said && started.elapsed() >= std::time::Duration::from_secs(1) {
            println!("  waiting for the running proxy to finish the responses it is streaming");
            said = true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Hand the unit to the supervisor. Failures are reported, never fatal: the file
/// is written either way, and `launchctl`/`systemctl` can be run by hand.
fn load(path: &Path, tool: &str) {
    // `quiet` marks a step whose failure is the NORMAL case - booting out an
    // agent that was never loaded. Printing launchctl's "Input/output error"
    // there made a clean first install read as if something had gone wrong.
    let run = |prog: &str, args: &[&str], quiet: bool| {
        let out = std::process::Command::new(prog).args(args).output();
        match out {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                let e = String::from_utf8_lossy(&o.stderr);
                let e = e.trim();
                if !e.is_empty() && !quiet {
                    eprintln!("swapdex: {prog} said: {e}");
                }
                false
            }
            Err(e) => {
                eprintln!("swapdex: could not run {prog}: {e}");
                false
            }
        }
    };
    if cfg!(target_os = "macos") {
        let p = path.display().to_string();
        // Replace rather than add: bootstrap fails outright on an already-loaded
        // label, and "already there" is the normal case on a re-install. Nothing
        // to boot out is equally normal, which is why that step says nothing.
        let target = format!("gui/{}", unsafe { libc::getuid() });
        run("launchctl", &["bootout", &target, &p], true);
        run("launchctl", &["bootstrap", &target, &p], false);
    } else {
        run("systemctl", &["--user", "daemon-reload"], false);
        // The socket first: it takes the port, and the service gets it from
        // there. Restart rather than start, so a service still running from
        // the old unit comes back holding the socket.
        run(
            "systemctl",
            &["--user", "enable", "--now", &systemd_socket_unit(tool)],
            false,
        );
        run(
            "systemctl",
            &["--user", "enable", &systemd_unit(tool)],
            false,
        );
        run(
            "systemctl",
            &["--user", "restart", &systemd_unit(tool)],
            false,
        );
    }
}

/// Remove the agent and stop it.
pub fn uninstall(paths: &Paths, tool: &str) -> anyhow::Result<Option<PathBuf>> {
    use anyhow::Context;
    let path = unit_path(paths, tool);
    if !path.exists() {
        return Ok(None);
    }
    if manages_the_real_machine(paths) {
        if cfg!(target_os = "macos") {
            let target = format!("gui/{}", unsafe { libc::getuid() });
            let _ = std::process::Command::new("launchctl")
                .args(["bootout", &target, &path.display().to_string()])
                .output();
        } else {
            for unit in [systemd_unit(tool), systemd_socket_unit(tool)] {
                let _ = std::process::Command::new("systemctl")
                    .args(["--user", "disable", "--now", &unit])
                    .output();
            }
        }
    }
    std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    if !cfg!(target_os = "macos") {
        let _ = std::fs::remove_file(systemd_socket_path(paths.home(), tool));
    }
    Ok(Some(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_restarts_the_proxy_and_keeps_its_output() {
        let p = launchd_plist(
            Path::new("/opt/homebrew/bin/swapdex"),
            "claude-code",
            Path::new("/tmp/logs"),
        );
        assert!(
            p.contains("<key>KeepAlive</key><true/>"),
            "it comes back: {p}"
        );
        assert!(
            p.contains("<key>RunAtLoad</key><true/>"),
            "and starts at login"
        );
        assert!(
            p.contains("/opt/homebrew/bin/swapdex"),
            "the real binary, not a name off PATH"
        );
        assert!(
            p.contains("--tool") && p.contains("claude-code"),
            "one agent per tool: {p}"
        );
        assert!(
            p.contains("/tmp/logs/io.github.youdie006.swapdex.claude.log"),
            "its output is kept, because a proxy that logs nowhere cannot be diagnosed: {p}"
        );
    }

    /// The supervisor holds the port, on loopback only, so a restart refuses
    /// no connection: the proxy holds a live credential and never listens
    /// beyond this machine.
    #[test]
    fn the_supervisor_holds_each_proxys_port_on_loopback() {
        let claude = systemd_socket("claude-code");
        assert!(claude.contains("ListenStream=127.0.0.1:8787\n"), "{claude}");
        assert!(systemd_socket("codex").contains("ListenStream=127.0.0.1:8788\n"));
        let unit = systemd_service(Path::new("/x/swapdex"), "claude-code");
        assert!(unit.contains("Requires=swapdex-claude.socket\n"), "{unit}");
        let plist = launchd_plist(Path::new("/x/swapdex"), "codex", Path::new("/l"));
        assert!(plist.contains("<key>Listeners</key>"), "{plist}");
        assert!(plist.contains("<key>SockNodeName</key><string>127.0.0.1</string>"));
        assert!(plist.contains("<key>SockServiceName</key><string>8788</string>"));
    }

    #[test]
    fn only_an_installed_socket_counts_as_held() {
        let home = tempfile::tempdir().unwrap();
        assert!(!holds_socket(home.path(), "claude-code"));
        if cfg!(target_os = "macos") {
            let plist = launchd_path(home.path(), "claude-code");
            std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
            std::fs::write(&plist, "<plist><dict></dict></plist>").unwrap();
            assert!(
                !holds_socket(home.path(), "claude-code"),
                "an agent from before sockets"
            );
            let body = launchd_plist(Path::new("/x/swapdex"), "claude-code", Path::new("/l"));
            std::fs::write(&plist, body).unwrap();
        } else {
            let unit = systemd_path(home.path(), "claude-code");
            std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
            std::fs::write(&unit, "[Service]\n").unwrap();
            assert!(
                !holds_socket(home.path(), "claude-code"),
                "a unit from before sockets"
            );
            std::fs::write(systemd_socket_path(home.path(), "claude-code"), "").unwrap();
            assert!(
                !holds_socket(home.path(), "claude-code"),
                "a socket unit that names no port"
            );
            std::fs::write(
                systemd_socket_path(home.path(), "claude-code"),
                systemd_socket("claude-code"),
            )
            .unwrap();
        }
        assert!(holds_socket(home.path(), "claude-code"));
        assert_eq!(held_port(home.path(), "claude-code"), Some(8787));
        assert!(!holds_socket(home.path(), "codex"), "per tool");
    }

    /// Each agent must name its OWN port. Without one the unit takes the CLI
    /// default, which is Claude's - so the Codex agent tried to bind a port the
    /// Claude agent already held, exited 1, and was restarted into that failure
    /// by the supervisor. `proxy --ensure` knew to add one for Codex; the unit
    /// did not, because it does not go through `--ensure`.
    #[test]
    fn each_agent_carries_the_port_it_should_bind() {
        let claude = launchd_plist(Path::new("/x/swapdex"), "claude-code", Path::new("/l"));
        let codex = launchd_plist(Path::new("/x/swapdex"), "codex", Path::new("/l"));
        assert!(claude.contains("<string>8787</string>"), "{claude}");
        assert!(codex.contains("<string>8788</string>"), "{codex}");
        let u = systemd_service(Path::new("/x/swapdex"), "codex");
        assert!(u.contains("--port 8788"), "{u}");
    }

    /// A stopping proxy finishes the responses already streaming, for up to
    /// `DRAIN_SECS`. launchd kills a job 20 seconds after asking it to stop
    /// unless told otherwise, which would cut those responses anyway.
    #[test]
    fn the_supervisor_waits_for_a_stopping_proxy() {
        let want = crate::proxy::DRAIN_SECS + 30;
        let p = launchd_plist(Path::new("/x/swapdex"), "claude-code", Path::new("/l"));
        assert!(
            p.contains(&format!("<key>ExitTimeOut</key><integer>{want}</integer>")),
            "{p}"
        );
        let u = systemd_service(Path::new("/x/swapdex"), "claude-code");
        assert!(u.contains(&format!("TimeoutStopSec={want}\n")), "{u}");
    }

    /// A stopping proxy withdraws its marker at once and then finishes the
    /// responses it is streaming. Waiting for the marker let `install` restart
    /// the service while it was still finishing, and that second signal makes
    /// it leave at once - cutting the responses after all.
    #[test]
    fn stopping_waits_for_the_proxy_to_exit_not_for_its_marker() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let marker = crate::shim::proxy_marker_for(&paths, "claude-code");
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        let ready = root.path().join("trap-set");
        // Detached, like a supervised proxy: its exit is reaped by someone else,
        // so it leaves no zombie that would look alive.
        let script = format!(
            "trap 'rm -f {m}; sleep 1; exit 0' TERM; echo \\$\\$ 8787 x > {m}; : > {r}; \
             while :; do sleep 0.05; done",
            m = marker.display(),
            r = ready.display()
        );
        std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "sh -c \"{script}\" swapdex proxy >/dev/null 2>&1 &"
            ))
            .status()
            .unwrap();
        while !ready.exists() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let (pid, _, _) = crate::proxy::running_proxy_for(&paths, "claude-code").unwrap();
        stop_running(&paths, "claude-code");
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        if alive {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        assert!(
            !alive,
            "stop_running returned while the proxy was still finishing"
        );
    }

    /// One that is finishing has been asked already. It is waited for if it has the service's
    /// port, and not if it has another one.
    #[test]
    fn stopping_waits_for_whoever_is_finishing_on_the_port() {
        for port in [8787, 9000] {
            let root = tempfile::tempdir().unwrap();
            let paths = Paths::rooted(root.path());
            let marker = crate::shim::proxy_marker_for(&paths, "claude-code");
            let proxies = paths.store_dir().join("proxies");
            std::fs::create_dir_all(&proxies).unwrap();
            let mut child = std::process::Command::new("sh")
                .args(["-c", "sleep 1; true", "swapdex", "proxy"])
                .spawn()
                .unwrap();
            let pid = child.id() as i32;
            while crate::proc::command_line(pid).is_none_or(|line| !line.contains("proxy")) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let reaper = std::thread::spawn(move || child.wait().unwrap());
            let text = format!("- {port} x - {pid}\n");
            std::fs::write(&marker, &text).unwrap();
            std::fs::write(proxies.join(format!("claude-code-{port}")), &text).unwrap();
            stop_running(&paths, "claude-code");
            let runs = unsafe { libc::kill(pid, 0) } == 0;
            assert_eq!(runs, port != 8787, "{port}");
            assert!(reaper.join().unwrap().success(), "it was asked twice");
        }
    }

    /// The proxy that is named is not always the one that has the port, and the service
    /// could not bind it then. Another one is only waited for: it was asked to stop when
    /// the next one began to wait, and a second time cut its answers.
    #[test]
    fn stopping_reaches_the_one_that_has_the_port() {
        let start = |script: &str, args: &[&str]| {
            let mut child = std::process::Command::new("sh")
                .args(["-c", script])
                .args(args)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let (pid, stdin) = (child.id() as i32, child.stdin.take());
            while crate::proc::command_line(pid).is_none() {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // Reaped as soon as it is gone, as a detached one.
            let reaper = std::thread::spawn(move || {
                use std::os::unix::process::ExitStatusExt;
                child.wait().unwrap().signal()
            });
            (pid, stdin, reaper)
        };
        let proxy = ["swapdex", "proxy"];
        for (args, pinned, stopped) in [
            (&proxy[..], "", true),
            (&proxy[..], " - - pinned", false),
            // It has the pid of one that is gone.
            (&["sleep"][..], "", false),
        ] {
            let root = tempfile::tempdir().unwrap();
            let paths = Paths::rooted(root.path());
            let marker = crate::shim::proxy_marker_for(&paths, "claude-code");
            let proxies = paths.store_dir().join("proxies");
            std::fs::create_dir_all(&proxies).unwrap();
            let named = start("read _", &proxy);
            let finishing = start("sleep 0.5; true", &proxy);
            let on_the_port = start("read _", args);
            let text = format!("{} 9000 x - {}\n", named.0, finishing.0);
            std::fs::write(&marker, text).unwrap();
            let text = format!("{} 8787 x{pinned}\n", on_the_port.0);
            std::fs::write(proxies.join("claude-code-8787"), text).unwrap();
            stop_running(&paths, "claude-code");
            let runs = unsafe { libc::kill(finishing.0, 0) } == 0;
            assert!(!runs, "it has the time to finish");
            let term = Some(libc::SIGTERM);
            assert_eq!(finishing.2.join().unwrap(), None);
            assert_eq!(named.2.join().unwrap(), term);
            drop(on_the_port.1);
            let ended = on_the_port.2.join().unwrap();
            assert_eq!(ended, term.filter(|_| stopped), "{args:?}{pinned}");
        }
    }

    #[test]
    fn the_two_tools_get_separate_agents() {
        assert_ne!(launchd_label("claude-code"), launchd_label("codex"));
        assert_ne!(systemd_unit("claude-code"), systemd_unit("codex"));
    }

    /// A user unit, never a system one: this process holds one person's
    /// credentials, and running it as root would put them somewhere anyone with
    /// the machine could reach.
    #[test]
    fn systemd_runs_as_the_user_and_restarts() {
        let u = systemd_service(Path::new("/usr/local/bin/swapdex"), "codex");
        assert!(u.contains("Restart=always"), "{u}");
        assert!(u.contains("WantedBy=default.target"), "a user unit: {u}");
        assert!(!u.contains("multi-user.target"), "never a system unit: {u}");
        assert!(!u.contains("User="), "it runs as whoever enabled it: {u}");
    }

    #[test]
    fn the_files_land_where_the_supervisor_looks() {
        let home = Path::new("/Users/x");
        assert_eq!(
            launchd_path(home, "claude-code"),
            home.join("Library/LaunchAgents/io.github.youdie006.swapdex.claude.plist")
        );
        assert_eq!(
            systemd_path(home, "codex"),
            home.join(".config/systemd/user/swapdex-codex.service")
        );
    }
}

#[cfg(test)]
mod unit_program_tests {
    use super::*;

    #[test]
    fn systemd_keeps_spaces_and_literal_specifiers_in_the_executable_path() {
        let path = Path::new("/opt/Node Versions/100% ready/$tools/swapdex");
        let body = systemd_service(path, "codex");
        assert!(body.contains("ExecStart=\"/opt/Node Versions/100%% ready/$tools/swapdex\" proxy"));
        assert_eq!(unit_program(&body).as_deref(), path.to_str());
    }

    #[test]
    fn launchd_encodes_paths_as_xml_and_doctor_recovers_the_actual_path() {
        let path = Path::new("/Users/Research & Development/<tools>/swapdex");
        let log = Path::new("/Users/Research & Development/Logs");
        let body = launchd_plist(path, "codex", log);
        assert!(body
            .contains("<string>/Users/Research &amp; Development/&lt;tools&gt;/swapdex</string>"));
        assert!(body.contains("<string>/Users/Research &amp; Development/Logs/io.github.youdie006.swapdex.codex.log</string>"));
        assert_eq!(unit_program(&body).as_deref(), path.to_str());
    }

    #[test]
    fn malformed_unit_paths_are_not_reported_as_existing_programs() {
        assert_eq!(unit_program("ExecStart=\"/unfinished path proxy"), None);
        assert_eq!(
            unit_program(
                "<key>ProgramArguments</key><array><string>/bad&unknown;/swapdex</string></array>"
            ),
            None
        );
    }

    /// The health check must be able to see what a service unit will run.
    ///
    /// The proxy service is the one part whose failure takes every session down
    /// at once, and `doctor` did not look at it at all. The unit records an
    /// absolute path resolved at install time; for an npm install that path
    /// contains the Node version, so upgrading Node deletes it and the proxy
    /// silently never starts again. That is exactly the shape of the outage
    /// that took an hour to name: the service reads as installed, and nothing
    /// says the binary it points at is gone.
    #[test]
    fn the_program_a_unit_will_run_can_be_read_back() {
        let systemd = "[Unit]\nDescription=x\n[Service]\n\
                       ExecStart=/opt/swapdex/bin/swapdex proxy --tool claude-code --port 8787\n\
                       Restart=always\n";
        assert_eq!(
            unit_program(systemd).as_deref(),
            Some("/opt/swapdex/bin/swapdex")
        );

        let plist = "<plist><dict>\n<key>ProgramArguments</key>\n<array>\n\
                     <string>/usr/local/bin/swapdex</string>\n<string>proxy</string>\n\
                     </array>\n</dict></plist>\n";
        assert_eq!(
            unit_program(plist).as_deref(),
            Some("/usr/local/bin/swapdex")
        );

        assert_eq!(unit_program("nothing here"), None);
    }
}

#[cfg(test)]
mod supervision_note_tests {
    use super::*;

    #[test]
    fn a_proxy_that_stays_up_gets_no_note() {
        assert_eq!(supervision_note(Some(0), Some(0), None), None);
        assert_eq!(supervision_note(None, None, None), None);
    }

    /// A count is not a claim about now. On a real machine a codex proxy had
    /// been up for twenty-five hours with launchd still holding a `9` from the
    /// run before it - and the first version of this said "last exit 9" as
    /// though something were wrong at that moment. Same for a restart count
    /// that a long uptime has since outlived.
    #[test]
    fn history_is_not_reported_as_a_present_problem() {
        let day = 25 * 3600;
        let old_exit = supervision_note(None, Some(9), Some(day)).expect("still worth mentioning");
        assert!(
            old_exit.contains("previous") || old_exit.contains("since"),
            "must place it in the past: {old_exit}"
        );
        assert!(!old_exit.contains("not staying up"), "not now: {old_exit}");

        let old_restarts = supervision_note(Some(5), None, Some(day)).expect("worth mentioning");
        assert!(
            !old_restarts.contains("not staying up"),
            "it plainly is staying up: {old_restarts}"
        );
        assert!(
            old_restarts.contains('5'),
            "the count still shows: {old_restarts}"
        );
    }

    /// The alarm still fires when the uptime is short, which is what a proxy
    /// dying every few minutes actually looks like.
    #[test]
    fn a_short_uptime_with_restarts_is_still_an_alarm() {
        let note = supervision_note(Some(5), None, Some(90)).expect("this one is real");
        assert!(note.contains("not staying up"), "should alarm: {note}");
    }

    /// The whole point. `swapdex service status` said "proxy: running" for a
    /// proxy that had died and been restarted five times that day, because it
    /// asked whether one was listening and nothing else. systemd counts the
    /// restarts; swapdex simply never asked.
    #[test]
    fn systemd_restarts_are_reported() {
        let note = supervision_note(Some(5), Some(1), None).expect("five restarts is worth saying");
        assert!(note.contains('5'), "should name the count: {note}");
    }

    #[test]
    fn one_restart_reads_as_english() {
        let note =
            supervision_note(Some(1), None, None).expect("one restart is still worth saying");
        assert!(note.contains("once"), "not 'restarted 1 times': {note}");
    }

    /// launchd keeps no restart count, only the last exit status, so on macOS
    /// that is all there is to say - and saying it is better than silence.
    #[test]
    fn launchd_reports_the_last_exit_instead() {
        assert_eq!(supervision_note(None, Some(0), None), None);
        let note =
            supervision_note(None, Some(137), None).expect("a non-zero exit is worth saying");
        assert!(note.contains("137"), "should name the status: {note}");
    }
}

#[cfg(test)]
mod supervisor_parse_tests {
    use super::*;

    #[test]
    fn systemd_restart_count() {
        assert_eq!(parse_nrestarts("5\n"), Some(5));
        assert_eq!(parse_nrestarts("0\n"), Some(0));
        // A unit systemd does not know answers empty, and that is not zero.
        assert_eq!(parse_nrestarts("\n"), None);
        assert_eq!(parse_nrestarts("[not-set]"), None);
    }

    #[test]
    fn launchctl_last_exit_status() {
        let block = "{\n\t\"Label\" = \"io.github.youdie006.swapdex.claude\";\n\
                     \t\"LastExitStatus\" = 137;\n\t\"PID\" = 4242;\n}";
        assert_eq!(parse_launchctl_last_exit(block), Some(137));
        let ok = "{\n\t\"LastExitStatus\" = 0;\n}";
        assert_eq!(parse_launchctl_last_exit(ok), Some(0));
        // Not loaded: launchctl prints an error, not a block.
        assert_eq!(
            parse_launchctl_last_exit("Could not find service in domain"),
            None
        );
    }

    /// The blocks are from `launchctl print` on the M3: an agent looping on a
    /// stale launch constraint after the 0.167.53 upgrade (#191), one whose
    /// first start was refused at 0.167.52 (#189), and running agents, one of
    /// them still carrying the reason from a refusal before it started.
    #[test]
    fn launchd_start_states() {
        let looping = "gui/501/io.github.youdie006.swapdex.claude = {\n\
                       \tstate = spawn scheduled\n\
                       \truns = 7\n\
                       \tlast exit code = 78: EX_CONFIG\n\
                       \t\tstate = active\n}";
        assert_eq!(parse_launchd_start(looping), LaunchdStart::Refused);
        let refused = "gui/501/io.github.youdie006.swapdex.claude = {\n\
                       \tstate = spawn scheduled\n\
                       \truns = 2\n\
                       \tlast exit reason = OS_REASON_CODESIGNING\n}";
        assert_eq!(parse_launchd_start(refused), LaunchdStart::Refused);
        let recovered = "gui/501/io.github.youdie006.swapdex.claude = {\n\
                         \tstate = running\n\
                         \truns = 3\n\
                         \tpid = 35310\n\
                         \tlast exit reason = OS_REASON_CODESIGNING\n\
                         \t\tstate = active\n}";
        assert_eq!(parse_launchd_start(recovered), LaunchdStart::Running);
        let starting = "gui/501/io.github.youdie006.swapdex.codex = {\n\
                        \tstate = spawn scheduled\n\
                        \truns = 1\n\
                        \tlast exit code = (never exited)\n}";
        assert_eq!(parse_launchd_start(starting), LaunchdStart::Pending);
        let exited = "gui/501/local.probe = {\n\tstate = not running\n\tlast exit code = 1\n}";
        assert_eq!(parse_launchd_start(exited), LaunchdStart::Pending);
        assert_eq!(
            parse_launchd_start("Could not find service in domain"),
            LaunchdStart::Pending
        );
    }
}

#[cfg(test)]
mod restart_argv_tests {
    use super::*;

    /// Replacing a proxy the supervisor owns by signalling it makes the
    /// supervisor count a crash: every routine upgrade of swapdex added one to
    /// NRestarts, so the "it is not staying up" note would cry wolf on a
    /// machine where nothing was wrong. Ask the supervisor instead.
    #[test]
    fn systemd_is_asked_to_restart_its_own_unit() {
        let argv = restart_argv("claude-code", false, 1000);
        assert_eq!(
            argv,
            vec![
                "systemctl".to_string(),
                "--user".into(),
                "restart".into(),
                "swapdex-claude.service".into()
            ]
        );
    }

    /// launchd needs the -k so the running job is stopped first; a plain
    /// kickstart on an already-running job does nothing at all.
    #[test]
    fn launchd_kickstarts_the_agent_in_the_user_domain() {
        let argv = restart_argv("codex", true, 501);
        assert_eq!(
            argv,
            vec![
                "launchctl".to_string(),
                "kickstart".into(),
                "-k".into(),
                "gui/501/io.github.youdie006.swapdex.codex".into()
            ]
        );
    }
}

#[cfg(test)]
mod supervisor_sandbox_tests {
    use super::*;

    /// It must consult the home it is GIVEN, not the ambient one. The first
    /// wiring called `dirs::home_dir()`, which a `SWAPDEX_ROOT` sandbox cannot
    /// redirect, and the test suite restarted the developer's own proxy twice
    /// before anyone noticed.
    ///
    /// What this can check on a machine with no service installed is only that
    /// an empty home yields false; on a machine that has one, it also proves
    /// the ambient home was not consulted.
    #[test]
    fn an_empty_home_has_no_supervisor_to_ask() {
        let home = tempfile::tempdir().unwrap();
        assert!(restart_via_supervisor(Some(home.path()), "claude-code").is_err());
        assert!(restart_via_supervisor(Some(home.path()), "codex").is_err());
    }

    #[test]
    fn no_home_at_all_is_not_a_supervisor_either() {
        assert!(restart_via_supervisor(None, "claude-code").is_err());
    }
}

#[cfg(test)]
mod etime_tests {
    use super::*;

    /// macOS `ps` has no `etimes` - that is a Linux procps extension, and the
    /// first version asked for it on the one platform this code path serves,
    /// so it would have answered None forever and the stale note would have
    /// stayed. `etime` exists on both; these are its real shapes, copied from
    /// the machine that showed the bug.
    #[test]
    fn etime_is_parsed_in_every_shape_ps_prints() {
        assert_eq!(parse_etime("01-01:06:48"), Some(90408)); // 1d 1h 6m 48s
        assert_eq!(parse_etime("01-05:27:51"), Some(106071)); // 86400+18000+1620+51
        assert_eq!(parse_etime("   01:02:03"), Some(3723)); // padded HH:MM:SS
        assert_eq!(parse_etime("      12:34"), Some(754)); // padded MM:SS
        assert_eq!(parse_etime("00:00"), Some(0));
        assert_eq!(parse_etime(""), None);
        assert_eq!(parse_etime("not a duration"), None);
    }
}

#[cfg(test)]
mod sandbox_containment_tests {
    use super::*;

    /// `SWAPDEX_ROOT` promises that a run cannot touch the real machine, and
    /// `install` was computing the unit's location from `dirs::home_dir()` -
    /// so a sandboxed install would have written a real launchd agent or
    /// systemd unit into the user's home and asked the supervisor to load it.
    #[test]
    fn the_unit_lands_under_the_paths_home_not_the_ambient_one() {
        let root = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(root.path());
        for tool in ["claude-code", "codex"] {
            let p = unit_path(&paths, tool);
            assert!(
                p.starts_with(root.path()),
                "{tool} unit escaped the sandbox: {}",
                p.display()
            );
        }
    }

    /// And a sandboxed run must not drive the real supervisor either: writing
    /// the file somewhere harmless is no good if launchctl or systemctl is
    /// then asked to load it.
    #[test]
    fn a_sandboxed_run_does_not_drive_the_supervisor() {
        let root = tempfile::tempdir().unwrap();
        assert!(!manages_the_real_machine(&crate::paths::Paths::rooted(
            root.path()
        )));
    }
}

#[cfg(test)]
mod tool_identity_tests {
    use super::*;

    /// Four tools are offered on `--tool`, and every one that was not codex
    /// collapsed onto "claude". `service install --tool gemini` therefore wrote
    /// a file called `swapdex-claude.service` whose ExecStart ran the GEMINI
    /// proxy - replacing the user's Claude service, on the port Claude is
    /// pinned to.
    #[test]
    fn every_tool_gets_its_own_unit_and_label() {
        let tools = ["claude-code", "codex", "gemini", "antigravity"];
        let units: Vec<String> = tools.iter().map(|t| systemd_unit(t)).collect();
        let labels: Vec<String> = tools.iter().map(|t| launchd_label(t)).collect();
        for i in 0..tools.len() {
            for j in (i + 1)..tools.len() {
                assert_ne!(
                    units[i], units[j],
                    "{} and {} share a unit file",
                    tools[i], tools[j]
                );
                assert_ne!(
                    labels[i], labels[j],
                    "{} and {} share a launchd label",
                    tools[i], tools[j]
                );
            }
        }
    }

    /// The names already installed on real machines must not move.
    #[test]
    fn the_two_that_already_exist_keep_their_names() {
        assert_eq!(systemd_unit("claude-code"), "swapdex-claude.service");
        assert_eq!(systemd_unit("codex"), "swapdex-codex.service");
    }

    /// Two proxies cannot share a port, and the unit is written with one.
    #[test]
    fn every_tool_gets_its_own_port() {
        let tools = ["claude-code", "codex", "gemini", "antigravity"];
        let ports: Vec<u16> = tools
            .iter()
            .map(|t| crate::commands::default_port_for(t))
            .collect();
        for i in 0..tools.len() {
            for j in (i + 1)..tools.len() {
                assert_ne!(
                    ports[i], ports[j],
                    "{} and {} both want port {}",
                    tools[i], tools[j], ports[i]
                );
            }
        }
    }
}

#[cfg(test)]
mod reregister_tests {
    use super::*;
    use std::collections::VecDeque;

    const SPAWN_LOOP: &str = "\tstate = spawn scheduled\n\tlast exit code = 78: EX_CONFIG\n";
    const RUNNING: &str = "\tstate = running\n\tpid = 42709\n";
    const STARTING: &str = "\tstate = spawn scheduled\n\tlast exit code = (never exited)\n";

    /// Drive kickstart_or_reregister against scripted `launchctl` answers:
    /// `prints` for `print` (none left means launchd no longer holds the job)
    /// and `bootstraps` for `bootstrap` (none left means it takes). Every
    /// other command succeeds.
    fn drive_with(
        prints: &[Option<&str>],
        bootstraps: &[bool],
    ) -> (Reregister, Vec<String>, usize) {
        let mut prints: VecDeque<Option<String>> =
            prints.iter().map(|p| p.map(str::to_string)).collect();
        let mut bootstraps: VecDeque<bool> = bootstraps.iter().copied().collect();
        let mut calls = Vec::new();
        let mut pauses = 0;
        let did = kickstart_or_reregister(
            501,
            "claude-code",
            Path::new("/u/Library/LaunchAgents/io.github.youdie006.swapdex.claude.plist"),
            &mut |args: &[&str]| {
                calls.push(args.join(" "));
                match args[0] {
                    "print" => prints.pop_front().flatten(),
                    "bootstrap" => bootstraps.pop_front().unwrap_or(true).then(String::new),
                    _ => Some(String::new()),
                }
            },
            &mut || pauses += 1,
        );
        (did, calls, pauses)
    }

    fn drive(prints: &[Option<&str>]) -> (Reregister, Vec<String>, usize) {
        drive_with(prints, &[])
    }

    const SERVICE: &str = "gui/501/io.github.youdie006.swapdex.claude";

    #[test]
    fn a_running_proxy_is_left_alone() {
        let (did, calls, _) = drive(&[Some(STARTING), Some(RUNNING)]);
        assert_eq!(did, Reregister::NotNeeded);
        assert_eq!(
            calls,
            [
                format!("kickstart -k {SERVICE}"),
                format!("print {SERVICE}"),
                format!("print {SERVICE}"),
            ]
        );
    }

    /// The M3 at 0.167.53: the new binary is refused and launchd loops on
    /// exit 78. The agent is booted out, waited for until launchd lets go of
    /// it, and bootstrapped again from its plist, once.
    #[test]
    fn a_refused_start_registers_the_agent_again() {
        let (did, calls, pauses) = drive(&[Some(SPAWN_LOOP), Some(SPAWN_LOOP), Some(SPAWN_LOOP)]);
        assert_eq!(did, Reregister::Done);
        assert_eq!(
            calls,
            [
                format!("kickstart -k {SERVICE}"),
                format!("print {SERVICE}"),
                format!("bootout {SERVICE}"),
                format!("print {SERVICE}"),
                format!("print {SERVICE}"),
                format!("print {SERVICE}"),
                "bootstrap gui/501 /u/Library/LaunchAgents/io.github.youdie006.swapdex.claude.plist"
                    .to_string(),
            ]
        );
        assert_eq!(pauses, 2, "it waited while launchd still held the job");
    }

    /// A start that never settles is left to launchd and to the install's
    /// own wait; it is not booted out on a guess.
    #[test]
    fn a_start_that_never_settles_is_not_booted_out() {
        let (did, calls, _) = drive(&[Some(STARTING); 20]);
        assert_eq!(did, Reregister::NotNeeded);
        assert!(
            calls
                .iter()
                .all(|c| !c.starts_with("bootout") && !c.starts_with("bootstrap")),
            "{calls:?}"
        );
    }

    const BOOTSTRAP: &str =
        "bootstrap gui/501 /u/Library/LaunchAgents/io.github.youdie006.swapdex.claude.plist";

    /// launchd can hold a booted-out label longer than the wait. A bootstrap
    /// that fails then must be tried again, not reported as done: once the
    /// bootout lands, an agent nobody bootstrapped is not supervised at all.
    #[test]
    fn a_bootstrap_that_fails_is_tried_again() {
        let mut prints = vec![Some(SPAWN_LOOP)];
        prints.extend(std::iter::repeat_n(Some(SPAWN_LOOP), 60));
        let (did, calls, _) = drive_with(&prints, &[false, false, true]);
        assert_eq!(did, Reregister::Done);
        assert_eq!(calls.iter().filter(|c| *c == BOOTSTRAP).count(), 3);
        assert_eq!(calls.last().map(String::as_str), Some(BOOTSTRAP));
    }

    #[test]
    fn a_bootstrap_that_never_takes_is_reported() {
        let (did, calls, _) = drive_with(&[Some(SPAWN_LOOP)], &[false; 100]);
        assert_eq!(did, Reregister::Failed);
        assert!(
            calls.iter().filter(|c| *c == BOOTSTRAP).count() > 1,
            "{calls:?}"
        );
    }
}
