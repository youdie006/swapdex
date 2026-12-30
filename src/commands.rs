//! The subcommand handlers. Each returns an exit code; a hard error propagates
//! and `main` prints a redacted message + exits 1. Output is identity-based and
//! never prints a credential byte (the A11 egress guarantee) - the only reader
//! of a `Secret` is inside the adapters/store.

use crate::adapters::{self, Account, AuthTool};
use crate::paths::Paths;
use crate::store::Store;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::process::Command;

/// Is a CLI on PATH and runnable?
/// The `--tool` flag value for a tool name (claude-code -> claude).
fn pretty_tool_flag(tool: &str) -> &str {
    if tool == "claude-code" {
        "claude"
    } else {
        tool
    }
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Is `cmd` on PATH? Answered by LOOKING, never by running it.
///
/// This used to shell out to `cmd --version`, which meant `swapdex doctor` -
/// whose whole job is to observe - executed whatever `claude` resolved to. With
/// the shim installed that is the shim, and the shim starts a proxy: a
/// diagnostic that silently launched a daemon every time it ran.
fn command_exists(cmd: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| is_executable(&dir.join(cmd)))
}

#[cfg(unix)]
fn is_executable(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &std::path::Path) -> bool {
    p.is_file()
}

/// Which tool a `--tool` value targets. A clap `ValueEnum`, so an unknown or
/// miscased value (`--tool cluade`) is rejected with a did-you-mean instead of
/// silently falling through to "both" and switching a tool you meant to leave
/// alone. `None` (no `--tool`) means the default: act on whichever tools apply.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ToolSel {
    #[value(alias = "claude-code")]
    Claude,
    Codex,
    Gemini,
    Antigravity,
    /// Every tool - for commands that act on several, where it is also the
    /// default; a command that acts on one tool refuses it
    #[value(alias = "both")]
    All,
}

impl ToolSel {
    /// Asked through `one_tool`, so the selection maps to a tool name in exactly
    /// one place: a tool added to this enum cannot be wired into one of them and
    /// forgotten in the other.
    fn wants(self, tool: &str) -> bool {
        one_tool(self).is_none_or(|t| t == tool)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum MigrationToolSel {
    #[value(alias = "claude-code")]
    Claude,
    Codex,
}

impl MigrationToolSel {
    fn wants(self, tool: &str) -> bool {
        match self {
            MigrationToolSel::Claude => tool == "claude-code",
            MigrationToolSel::Codex => tool == "codex",
        }
    }
}

/// The adapters a command targets. `None` and `Some(Both)` mean all; an explicit
/// single tool narrows it.
fn selected_adapters(sel: Option<ToolSel>) -> Vec<Box<dyn AuthTool>> {
    adapters::all()
        .into_iter()
        .filter(|a| sel.map(|s| s.wants(a.name())).unwrap_or(true))
        .collect()
}

/// Whether the user explicitly asked for one tool (so a missing one is an error,
/// not a silent skip). `--tool both` is treated as the lenient default.
fn is_explicit(sel: Option<ToolSel>) -> bool {
    matches!(
        sel,
        Some(ToolSel::Claude)
            | Some(ToolSel::Codex)
            | Some(ToolSel::Gemini)
            | Some(ToolSel::Antigravity)
    )
}

fn migration_tools(sel: Option<MigrationToolSel>) -> Vec<&'static str> {
    crate::adapters::names()
        .into_iter()
        .filter(|tool| crate::slots::home_var(tool).is_some())
        .filter(|tool| sel.map(|selected| selected.wants(tool)).unwrap_or(true))
        .collect()
}

/// On macOS, Claude Code keeps its OAuth login in the Keychain rather than in
/// `~/.claude/.credentials.json`, so swapdex sees "not logged in" even when a
/// login exists. When the config file proves a login is present, explain that
/// instead of gaslighting the user. (`cfg!` keeps this type-checked on Linux.)
fn macos_keychain_note(_paths: &Paths, _tool: &str) -> Option<&'static str> {
    // Claude Code on macOS is now supported: the adapter reads and writes the
    // login Keychain via `security`. So there is no longer anything to skip or
    // warn about - this returns None everywhere and the old skip branches are
    // inert. (Kept as a single seam in case a future tool needs a similar
    // platform note.)
    None
}

/// The account_id inside a snapshot's blobs (works for stored profiles and
/// backups alike).
fn snapshot_account_id(snap: &crate::adapters::Snapshot, tool: &str) -> Option<String> {
    match tool {
        "codex" => {
            let v: Value = serde_json::from_slice(snap.part("auth")?.expose()).ok()?;
            v["tokens"]["account_id"].as_str().map(|s| s.to_string())
        }
        "claude-code" => {
            let v: Value = serde_json::from_slice(snap.part("oauth_account")?.expose()).ok()?;
            v["accountUuid"].as_str().map(|s| s.to_string())
        }
        "gemini" => {
            let v: Value = serde_json::from_slice(snap.part("oauth")?.expose()).ok()?;
            crate::adapters::gemini_jwt_claim(v["id_token"].as_str(), "sub")
        }
        "antigravity" => {
            let v: Value = serde_json::from_slice(snap.part("token")?.expose()).ok()?;
            let fp = crate::adapters::antigravity_fingerprint(&v);
            (!fp.is_empty()).then_some(fp)
        }
        _ => None,
    }
}

/// The account_id a stored profile's snapshot resolves to, for matching a live
/// identity back to a profile name (A2). Reads the snapshot, not `active.json`.
fn profile_account_id(store: &Store, name: &str, tool: &str) -> Option<String> {
    let snap = store.load(name, tool).ok()??;
    snapshot_account_id(&snap, tool)
}

const MIGRATED_ACCOUNT_MARKER: &str = ".swapdex-migrated-account";

/// The account a registered slot of `name` holds, if one is readable.
fn slot_account_under(paths: &Paths, tool: &str, name: &str) -> Option<String> {
    crate::slots::Slots::open_for(paths, tool)
        .ok()
        .and_then(|sl| {
            sl.list()
                .into_iter()
                .find(|r| r.name == name)
                .and_then(|r| slot_account_id_for(tool, &r.config_dir))
        })
}

/// The account that will come to hold the name being asked for.
struct NameHolder<'a> {
    paths: &'a Paths,
    tool: &'a str,
    account_id: &'a str,
}

fn slot_account_id_for(tool: &str, dir: &std::path::Path) -> Option<String> {
    let connected = match tool {
        "claude-code" => crate::proxy::creds::slot_account_uuid(dir),
        "codex" => crate::proxy::codex::slot_account_id(dir),
        _ => None,
    };
    connected.or_else(|| {
        std::fs::read_to_string(dir.join(MIGRATED_ACCOUNT_MARKER))
            .ok()
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MigrationClass {
    AlreadySlotted,
    CopyOfSlot(String),
    NeedsSlot,
    Unreadable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MigrationProfile {
    name: String,
    account_id: Option<String>,
    class: MigrationClass,
}

fn classify_migration_profile(
    profile_name: &str,
    profile_account: Option<&str>,
    slots: &[(String, Option<String>)],
) -> MigrationClass {
    let Some(account) = profile_account.filter(|id| !id.is_empty()) else {
        return MigrationClass::Unreadable;
    };
    if slots
        .iter()
        .any(|(name, id)| name == profile_name && id.as_deref() == Some(account))
    {
        return MigrationClass::AlreadySlotted;
    }
    if let Some((name, _)) = slots.iter().find(|(_, id)| id.as_deref() == Some(account)) {
        return MigrationClass::CopyOfSlot(name.clone());
    }
    MigrationClass::NeedsSlot
}

fn classify_migrations(
    store: &Store,
    slots: &crate::slots::Slots,
    tool: &str,
) -> Vec<MigrationProfile> {
    let slot_accounts: Vec<(String, Option<String>)> = slots
        .list()
        .into_iter()
        .map(|slot| {
            let account = slot_account_id_for(tool, &slot.config_dir).filter(|id| !id.is_empty());
            (slot.name, account)
        })
        .collect();
    store
        .list()
        .into_iter()
        .filter(|profile| profile.tools.iter().any(|saved| saved == tool))
        .map(|profile| {
            let account =
                profile_account_id(store, &profile.name, tool).filter(|id| !id.is_empty());
            let class =
                classify_migration_profile(&profile.name, account.as_deref(), &slot_accounts);
            MigrationProfile {
                name: profile.name,
                account_id: account,
                class,
            }
        })
        .collect()
}

/// Saved profile copies of an account a slot holds, keyed by (profile, tool),
/// valued by the slot's name.
fn copies_of_slots(
    paths: &Paths,
    store: &Store,
) -> std::collections::HashMap<(String, String), String> {
    let mut out = std::collections::HashMap::new();
    for tool in crate::adapters::names() {
        if crate::slots::home_var(tool).is_none() {
            continue;
        }
        if let Ok(slots) = crate::slots::Slots::open_for(paths, tool) {
            for p in classify_migrations(store, &slots, tool) {
                let MigrationClass::CopyOfSlot(slot) = p.class else {
                    continue;
                };
                // `rm <name> --tool` also unregisters a slot of that name, and
                // a migrated slot nobody signed into yet holds no login: in
                // either case dropping the copy is not safe advice.
                let holder_signed_in = slots.get(&slot).is_some_and(|r| {
                    match tool {
                        "claude-code" => crate::proxy::creds::slot_account_uuid(&r.config_dir),
                        _ => crate::proxy::codex::slot_account_id(&r.config_dir),
                    }
                    .is_some_and(|id| !id.is_empty())
                });
                if slots.get(&p.name).is_none() && holder_signed_in {
                    out.insert((p.name, tool.to_string()), slot);
                }
            }
        }
    }
    out
}

/// Find the stored profile name whose snapshot matches this live account_id.
pub(crate) fn matched_profile_name(store: &Store, tool: &str, live_id: &str) -> Option<String> {
    if live_id.is_empty() {
        return None;
    }
    store
        .list()
        .into_iter()
        .find(|p| {
            p.tools.iter().any(|t| t == tool)
                && profile_account_id(store, &p.name, tool).as_deref() == Some(live_id)
        })
        .map(|p| p.name)
}

/// Every profile holding this tool+account - refresh targets when the live
/// login (with its freshest, possibly rotated tokens) is switched away.
fn matching_profile_names(store: &Store, tool: &str, live_id: &str) -> Vec<String> {
    if live_id.is_empty() {
        return Vec::new();
    }
    store
        .list()
        .into_iter()
        .filter(|p| {
            p.tools.iter().any(|t| t == tool)
                && profile_account_id(store, &p.name, tool).as_deref() == Some(live_id)
        })
        .map(|p| p.name)
        .collect()
}

/// Reject a profile name that could escape the store (path traversal). Returns
/// the exit code to use if invalid.
fn reject_bad_name(name: &str) -> Option<i32> {
    if crate::store::valid_profile_name(name) {
        None
    } else {
        eprintln!(
            "swapdex: invalid profile name '{name}' (1-64 bytes, not all spaces; \
             no '/', '\\', leading '.', or control chars)"
        );
        Some(2)
    }
}

/// Additionally reject a leading "-" where a profile is CREATED - the same rule
/// `Slots::name_is_reserved` enforces one layer down, and for the same reasons:
/// `use -` toggles, and every remedy this tool prints reads a leading "-" as an
/// option. A legacy profile carrying one stays manageable.
fn reject_reserved_name(name: &str) -> Option<i32> {
    if name.trim().starts_with('-') {
        eprintln!(
            "swapdex: '{name}' cannot start with '-': every command that names a \
             profile reads it there as an option, and `swapdex use -` toggles to \
             the previous profile"
        );
        Some(2)
    } else if name.trim().is_empty() {
        // CREATION-time only (like '-'): a legacy all-whitespace profile from
        // 0.2.x must stay rm-able/renamable after an upgrade.
        eprintln!("swapdex: a profile name cannot be only whitespace");
        Some(2)
    } else {
        None
    }
}

pub fn add(paths: &Paths, name: Option<&str>, sel: Option<ToolSel>, update: bool) -> Result<i32> {
    crate::atomic::ensure_not_root()?;
    let store = Store::open(paths)?;
    // No name: on a terminal, suggest one from the live account (setup's flow);
    // non-interactively, error with the fix instead of a bare usage error.
    let asked;
    let name: &str = match name {
        Some(n) => n,
        None => {
            use std::io::IsTerminal;
            let tty =
                std::io::stdin().is_terminal() || std::env::var_os("SWAPDEX_ASSUME_TTY").is_some();
            if !tty {
                eprintln!(
                    "swapdex: a profile name is required: swapdex add <name> \
                     (or run `swapdex setup` for the guided flow)"
                );
                return Ok(2);
            }
            let suggestion = suggested_profile_name(paths);
            match ask_name(
                &store,
                &format!("name for this account [{suggestion}]: "),
                &suggestion,
                None,
            ) {
                Some(n) => {
                    asked = n;
                    &asked
                }
                None => {
                    println!("nothing saved.");
                    return Ok(0);
                }
            }
        }
    };
    if let Some(c) = reject_bad_name(name).or_else(|| reject_reserved_name(name)) {
        return Ok(c);
    }
    // Take the switch lock so `add --update` can't race a `use` into a torn
    // (mismatched credentials + identity) two-file Claude snapshot.
    let _lock = match store.lock() {
        Ok(g) => g,
        Err(crate::store::LockError::Busy) => {
            eprintln!(
                "swapdex: another swapdex is busy (a switch, or a `swapdex login` waiting \
                 for a sign-in). Finish or close it, then retry."
            );
            return Ok(4);
        }
        Err(crate::store::LockError::Unwritable(e)) => {
            eprintln!(
                "swapdex: the store is not writable ({e}) - check permissions/mount of \
                 the store directory"
            );
            return Ok(4);
        }
    };
    let mut saved = Vec::new();
    let mut skipped = Vec::new();
    let mut capture_failed: Vec<&str> = Vec::new();
    let mut declined: Vec<&str> = Vec::new(); // repoint prompt answered No
    for adapter in selected_adapters(sel) {
        let tool = adapter.name();
        if !adapter.present(paths) {
            let keychain =
                tool == "antigravity" && adapters::antigravity::login_is_in_the_keychain(paths);
            if is_explicit(sel) && keychain {
                let why = adapters::antigravity::IN_THE_KEYCHAIN;
                eprintln!("swapdex: {tool}: {why}, so it cannot be saved");
            } else if is_explicit(sel) {
                eprintln!("swapdex: not logged in to {tool}");
                if let Some(note) = macos_keychain_note(paths, tool) {
                    eprintln!("swapdex: note - {note}");
                }
                return Ok(3);
            }
            continue;
        }
        if update {
            // Updating must not silently REPOINT the profile to a different
            // account - that changes what the name means. Same-account
            // updates (the documented stale-token refresh) pass through.
            let stored_id = profile_account_id(&store, name, tool).filter(|s| !s.is_empty());
            let live_id = adapter
                .identity(paths)
                .ok()
                .flatten()
                .map(|i| i.account_id)
                .filter(|s| !s.is_empty());
            if let (Some(stored), Some(live)) = (&stored_id, &live_id) {
                if stored != live {
                    use std::io::IsTerminal;
                    let tty = std::io::stdin().is_terminal()
                        || std::env::var_os("SWAPDEX_ASSUME_TTY").is_some();
                    let msg = format!(
                        "profile '{name}' holds a different account for {tool} \
                         than the one you're logged into"
                    );
                    if !tty {
                        eprintln!("swapdex: {msg}.");
                        eprintln!(
                            "  keep both: swapdex add <new-name> --tool {}  |  really \
                             repoint: swapdex rm {name} && swapdex add {name}",
                            pretty_tool_flag(tool)
                        );
                        return Ok(7);
                    }
                    if !yes_no(
                        &format!("{msg}. Repoint '{name}' to the current login? [y/N]: "),
                        false,
                    ) {
                        println!("skipped {tool}.");
                        declined.push(tool);
                        continue;
                    }
                }
            }
        }
        if store.load(name, tool)?.is_some() && !update {
            // Explicit --tool on an already-saved tool is an error; in the
            // default case, just skip it and still attach the missing tool(s).
            if is_explicit(sel) {
                eprintln!(
                    "swapdex: profile '{name}' already has a {tool} login; pass --update to replace"
                );
                return Ok(6);
            }
            skipped.push(tool);
            continue;
        }
        // A slot holds the name as surely as a profile does: `use <name>` selects
        // it, and `ls` fills that row from the profile. Saving another account
        // under it mints the state `ls` warns about on every listing.
        let slot_id = slot_account_under(paths, tool, name);
        let live_id = adapter
            .identity(paths)
            .ok()
            .flatten()
            .map(|i| i.account_id)
            .filter(|s| !s.is_empty());
        if name_means_two_accounts(live_id.as_deref(), slot_id.as_deref()) {
            eprintln!(
                "swapdex: '{name}' is already a {tool} slot holding a different account \
                 than the one you're logged into."
            );
            eprintln!(
                "  keep both: swapdex add <new-name> --tool {}  |  free the name: \
                 swapdex rename {name} <other-name>",
                pretty_tool_flag(tool)
            );
            return Ok(7);
        }
        let snap = match adapter.capture(paths) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("swapdex: {tool}: could not read the live login ({e:#}) - skipped");
                capture_failed.push(tool);
                continue;
            }
        };
        store.save(name, &snap)?;
        // The mirror of the --update guard above: that one refuses to repoint a
        // NAME at another account, while a second name on the SAME account went
        // unremarked and listed as two logins to switch between.
        if let Some(id) = snapshot_account_id(&snap, tool) {
            let twin =
                store.list().into_iter().map(|p| p.name).find(|n| {
                    n != name && profile_account_id(&store, n, tool).as_deref() == Some(&id)
                });
            if let Some(twin) = twin {
                println!("  note: that account is already saved as '{twin}'");
            }
        }
        // Surface the captured identity so a stale oauthAccount (saving 'rnd'
        // while bureau is the live account) is caught at save, not discovered
        // later when `use` connects the wrong account.
        let email = adapter
            .identity(paths)
            .ok()
            .flatten()
            .and_then(|id| id.email);
        saved.push((tool, email));
    }
    if saved.is_empty() {
        if !declined.is_empty() {
            // The user was logged in but declined to repoint - nothing wrong,
            // nothing saved. NOT "not logged in" (exit 3 would be a lie).
            println!(
                "nothing saved for {} (you declined the repoint).",
                declined.join(", ")
            );
            return Ok(0);
        }
        if !skipped.is_empty() {
            eprintln!(
                "swapdex: profile '{name}' already has {}; pass --update to replace",
                skipped.join(", ")
            );
            return Ok(6);
        }
        if !capture_failed.is_empty() {
            // present() said the login IS there but capture failed - a corrupt
            // or unreadable live login (a hand-edited ~/.claude.json with a
            // JSON syntax error is the common one), NOT "not logged in". The
            // per-tool error above carries the fix; this is a hard error (1),
            // never exit 3 (which would send the user to re-log-in in vain).
            eprintln!(
                "swapdex: nothing saved - the live login for {} is present but could not be \
                 read (see the error above)",
                capture_failed.join(", ")
            );
            return Ok(1);
        }
        eprintln!("swapdex: not logged in to any selected tool");
        return Ok(3);
    }
    let note = if skipped.is_empty() {
        String::new()
    } else {
        format!(
            " ({} already saved; --update to replace)",
            skipped.join(", ")
        )
    };
    let saved_disp = saved
        .iter()
        .map(|(tool, email)| match email {
            Some(e) => format!("{tool} = {e}"),
            None => tool.to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ");
    println!("saved profile '{name}' ({saved_disp}){note}");
    if !capture_failed.is_empty() {
        eprintln!(
            "swapdex: {} tool(s) could not be read and were NOT saved: {}",
            capture_failed.len(),
            capture_failed.join(", ")
        );
    }
    let arg = crate::util::shell_word(name);
    if arg != name {
        println!("note: a shell needs this name quoted - type it as in `swapdex use {arg}`");
    }
    Ok(if capture_failed.is_empty() { 0 } else { 1 })
}

/// Whether a name-detectable, non-slotted tool (codex/gemini/antigravity) has a
/// live process - the rotation-logout guard input. A dry-run and SWAPDEX_ROOT
/// never scan real processes (an isolated root's credentials are not the ones a
/// real session uses); under SWAPDEX_ROOT a test hook names the tools to treat
/// as running, e.g. `SWAPDEX_TEST_RUNNING=codex,gemini`.
fn tool_session_running(tool: &str, running: &[String], dry_run: bool) -> bool {
    if dry_run {
        return false;
    }
    if std::env::var_os("SWAPDEX_ROOT").is_some() {
        return std::env::var("SWAPDEX_TEST_RUNNING")
            .map(|v| v.split(',').any(|t| t.trim() == tool))
            .unwrap_or(false);
    }
    crate::proc::tool_running(tool, running)
}

pub fn use_account(
    paths: &Paths,
    name: &str,
    sel: Option<ToolSel>,
    dry_run: bool,
    force: bool,
) -> Result<i32> {
    use_account_switch(paths, name, sel, dry_run, force, false, None)
}

/// The switch itself, with or without a launch after it. `--open` had its own
/// copy of this, which asked the snapshot store alone: it rejected the
/// slot-only accounts `use` switches fine, and for an account holding both a
/// slot and a snapshot it copied a credential over the slot it should have
/// repointed.
#[allow(clippy::too_many_arguments)]
fn use_account_switch(
    paths: &Paths,
    name: &str,
    sel: Option<ToolSel>,
    dry_run: bool,
    force: bool,
    open: bool,
    open_dir: Option<&std::path::Path>,
) -> Result<i32> {
    // Permanent-slot account: `use` just repoints that tool's default pointer
    // (the shim follows it) - no credential copy, so no rotation logout. EVERY
    // selected registry is asked, not Claude's alone: `ls` draws one row per
    // account across all of them, so asking one left a Codex-only account
    // listed and then rejected as "no profile named".
    // Resolve the NAME first: a prefix or `-` names an account, and asking the
    // registries about the raw argument answered for a name nobody has - which
    // sent an account that owns a slot down the copy-model path instead.
    let store = Store::open(paths)?;
    let name = match resolve_use_name(&store, paths, name, sel)? {
        Some(n) => n,
        None => return Ok(5),
    };
    let name = name.as_str();
    let wanted = |t: &str| sel.map(|s| s.wants(t)).unwrap_or(true);
    let held: Vec<&'static str> = crate::adapters::names()
        .into_iter()
        .filter(|t| wanted(t))
        .filter(|t| {
            crate::slots::Slots::open_for(paths, t)
                .map(|s| s.get(name).is_some())
                .unwrap_or(false)
        })
        .collect();
    let mut code = 0;
    if held.is_empty() {
        // A legacy copy-model profile (in no slot registry) falls through to
        // the old guarded switch.
        code = use_account_inner(paths, name, sel, dry_run, force, &[], false)?;
    }
    // Whether a slot switch actually moved a default, so a refused copy-model
    // half does not report the whole switch as having changed nothing.
    let mut moved = false;
    for tool in &held {
        let pointer = |t: &str| {
            crate::slots::Slots::open_for(paths, t)
                .ok()
                .and_then(|s| s.default_dir())
        };
        let before = pointer(tool);
        let c = use_slot_default(paths, name, tool, dry_run)?;
        moved |= pointer(tool) != before;
        if c != 0 {
            code = c;
        }
    }
    if !held.is_empty() {
        // A name can be a slot under one tool and a saved profile under
        // another, and `ls` draws that as one row. Fall through only when the
        // profile covers a tool no slot took: otherwise the copy-model switch
        // matches nothing and reports the account it just moved as unknown.
        // `held` is passed as skips - a credential copy onto a slot is what the
        // slot model exists to prevent.
        let rest: Vec<&str> = crate::adapters::names()
            .into_iter()
            .filter(|t| wanted(t) && !held.contains(t))
            .collect();
        let spans_more = store
            .list()
            .iter()
            .any(|p| p.name == name && p.tools.iter().any(|t| rest.contains(&t.as_str())));
        if spans_more {
            let c = use_account_inner(paths, name, sel, dry_run, force, &held, moved)?;
            if c != 0 {
                code = c;
            }
        }
    }
    // The launch belongs after the whole switch, and only to a switch that
    // worked: a tool that failed to switch would otherwise open on the account
    // the user was leaving.
    if open && code == 0 {
        if let Some(adapter) = selected_adapters(sel).into_iter().next() {
            let tool = adapter.name();
            println!("opening {}...", pretty_tool(tool));
            return Err(exec_tool(tool, open_dir));
        }
    }
    Ok(code)
}

/// `open`: after a successful switch, exec the tool (the --open flag; needs an
/// explicit --tool so there is never a guess about WHICH conversation opens).
pub fn use_account_open(
    paths: &Paths,
    name: &str,
    sel: Option<ToolSel>,
    dir: Option<&std::path::Path>,
    force: bool,
) -> Result<i32> {
    if !is_explicit(sel) {
        eprintln!("swapdex: --open needs --tool <claude|codex|gemini|antigravity> so it knows what to launch");
        return Ok(2);
    }
    if let Some(d) = dir {
        if !d.is_dir() {
            eprintln!("swapdex: --dir is not a directory: {}", d.display());
            return Ok(2);
        }
    }
    use_account_switch(paths, name, sel, false, force, true, dir)
}

/// `skip`: tools this switch has already handled as slots, so the copy-model
/// path leaves them alone.
fn use_account_inner(
    paths: &Paths,
    name: &str,
    sel: Option<ToolSel>,
    dry_run: bool,
    force: bool,
    skip: &[&str],
    moved: bool,
) -> Result<i32> {
    crate::atomic::ensure_not_root()?;
    let store = Store::open(paths)?;
    // Resolve the NAME first: `-` toggles to the previous/other profile and a
    // unique prefix expands, so the daily switch is two keystrokes.
    let name = match resolve_use_name(&store, paths, name, sel)? {
        Some(n) => n,
        None => return Ok(5),
    };
    let name = name.as_str();
    if let Some(c) = reject_bad_name(name) {
        return Ok(c);
    }
    let _lock = match store.lock() {
        Ok(g) => g,
        Err(crate::store::LockError::Busy) => {
            eprintln!(
                "swapdex: another swapdex is busy (a switch, or a `swapdex login` waiting \
                 for a sign-in). Finish or close it, then retry."
            );
            return Ok(4);
        }
        Err(crate::store::LockError::Unwritable(e)) => {
            eprintln!(
                "swapdex: the store is not writable ({e}) - check permissions/mount of \
                 the store directory"
            );
            return Ok(4);
        }
    };
    // A typo must be ONE line, not four "left unchanged" notes implying the
    // profile exists but lacks those tools.
    if !store.list().iter().any(|p| p.name == name) {
        eprintln!("swapdex: no profile named '{name}'");
        return Ok(5);
    }
    let mut matched = 0; // profile had a snapshot for this tool
    let mut changed = 0; // an actual switch was written
    let mut failed: Vec<&str> = Vec::new(); // tools whose switch errored

    // Snapshot running processes once (best-effort) so we can warn if a switch
    // pulls the login out from under a live session. Skipped on a dry-run.
    // Skip the scan on a dry-run, and under SWAPDEX_ROOT: an isolated root's
    // credentials are not the ones any running session uses, so the warning
    // would be a false positive there.
    let running = if dry_run || std::env::var_os("SWAPDEX_ROOT").is_some() {
        Vec::new()
    } else {
        crate::proc::running_process_names()
    };
    // Pre-switch guard for Claude: swapping the login slot while a `claude`
    // session is using THAT slot both clobbers the incoming login AND revokes
    // the outgoing account's just-saved snapshot on the session's next token
    // refresh (Claude's refresh tokens rotate - the saved copy dies). Compute
    // the verdict once (a process scan); enforced per-tool below unless --force.
    // Skipped on a dry-run and under SWAPDEX_ROOT (no real sessions in play).
    let claude_guard = if dry_run {
        crate::proc::GuardVerdict::Clear
    } else if std::env::var_os("SWAPDEX_ROOT").is_some() {
        // Sandbox: never scan real processes (they are not the ones an isolated
        // root's credentials belong to). A test hook - honored ONLY here - can
        // inject a verdict to exercise the enforcement path.
        match std::env::var("SWAPDEX_TEST_CLAUDE_GUARD").ok().as_deref() {
            Some("same-slot") => crate::proc::GuardVerdict::SameSlot,
            Some("unknown") => crate::proc::GuardVerdict::Unknown,
            _ => crate::proc::GuardVerdict::Clear,
        }
    } else {
        crate::proc::claude_switch_guard(
            std::env::var("CLAUDE_SECURESTORAGE_CONFIG_DIR")
                .ok()
                .as_deref(),
            std::env::var("CLAUDE_CONFIG_DIR").ok().as_deref(),
            std::env::var("HOME").ok().as_deref(),
            &crate::proc::running_claude_procs(),
        )
    };
    // One shared timestamp for every tool this invocation switches, so a later
    // bare `restore` can identify exactly this switch's tool set.
    let switch_ts = now_secs();
    let switch_inv = now_nanos();
    for adapter in selected_adapters(sel) {
        let tool = adapter.name();
        // Already repointed as a slot: copying a credential over it would undo
        // the very thing the slot model buys.
        if skip.contains(&tool) {
            continue;
        }
        // A Keychain-mode Claude install (macOS) cannot be switched yet. In
        // the default both-tools case SKIP it with a note so Codex still
        // switches; the adapter's own refusal stays for an explicit --tool.
        if !is_explicit(sel) && macos_keychain_note(paths, tool).is_some() {
            println!(
                "{tool}: skipped - the login lives in the macOS Keychain \
                 (github.com/youdie006/swapdex/issues/1); other tools continue"
            );
            continue;
        }
        let target = match store.load(name, tool)? {
            Some(s) => s,
            None => {
                if is_explicit(sel) {
                    eprintln!("swapdex: profile '{name}' has no {tool} login");
                    return Ok(5);
                }
                // Not an error in the default case, but if the user IS logged
                // into this tool, say so - a silent partial switch reads as a
                // full one and leaves the old account active unnoticed.
                if adapter.present(paths) {
                    println!("{tool}: profile '{name}' has no {tool} login - left unchanged");
                }
                continue;
            }
        };
        matched += 1;
        // Refuse when a slot is what the launch reads: an explicit home (which
        // the shim honors, and which is also where this copy would be written)
        // naming a slot, or else the default slot when the shim answers first
        // on PATH. Otherwise the copy takes effect. An empty home is unset.
        let same = |a: &std::path::Path, b: &std::path::Path| {
            a == b
                || matches!(
                    (std::fs::canonicalize(a), std::fs::canonicalize(b)),
                    (Ok(x), Ok(y)) if x == y
                )
        };
        let explicit_home = crate::slots::home_var(tool)
            .and_then(std::env::var_os)
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from);
        let launch_slot = crate::slots::home_var(tool).and_then(|_| {
            let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
            match &explicit_home {
                Some(home) => slots.list().into_iter().find(|r| same(home, &r.config_dir)),
                None if matches!(
                    crate::shim::resolved_on_path(tool_binary(tool)),
                    Some((_, true))
                ) =>
                {
                    let d = slots.default_dir()?;
                    slots.list().into_iter().find(|r| r.config_dir == d)
                }
                None => None,
            }
        });
        if let Some(slot) = launch_slot {
            {
                let own = match tool {
                    "claude-code" => Some(paths.claude_dir()),
                    "codex" => Some(paths.codex_dir()),
                    _ => None,
                };
                let effect =
                    if explicit_home.is_some() || own.is_some_and(|d| same(d, &slot.config_dir)) {
                        "would copy a credential over that slot"
                    } else {
                        "would change nothing"
                    };
                // A copy of an account a slot already holds needs no slot of its
                // own; `migrate` would say "nothing to do" about it.
                let next = match copies_of_slots(paths, &store)
                    .remove(&(name.to_string(), tool.to_string()))
                {
                    Some(holder) if holder == slot.name => {
                        format!("It is a copy of that slot's account, which {tool} already uses.")
                    }
                    Some(holder) => format!(
                        "It is a copy of slot '{holder}': `swapdex use {} --tool {}`.",
                        crate::util::shell_word(&holder),
                        pretty_tool_flag(tool)
                    ),
                    None => format!(
                        "`swapdex migrate --tool {}` gives it a slot of its own.",
                        pretty_tool_flag(tool)
                    ),
                };
                eprintln!(
                    "swapdex: {tool} runs from slot '{}', so switching to the saved copy \
                     '{name}' {effect}. {next}",
                    slot.name
                );
                failed.push(tool);
                continue;
            }
        }
        // Already-active is a no-op success. Ignore EMPTY ids: two accounts with
        // no account_id must never compare equal, or the switch would be skipped
        // and the WRONG account silently kept active. An UNREADABLE live file is
        // treated as unknown (not an abort): `use <good-profile>` is exactly the
        // command that can replace a corrupt login.
        let live = adapter.identity(paths).ok().flatten();
        let live_id = live
            .as_ref()
            .map(|i| i.account_id.clone())
            .filter(|s| !s.is_empty());
        let target_id = profile_account_id(&store, name, tool).filter(|s| !s.is_empty());
        if live_id.is_some() && live_id == target_id {
            println!("{tool}: '{name}' is already active");
            // Still a sync point: the live login IS this profile's account
            // and its tokens may have rotated since the last save. No backup
            // is needed. A timeline event is written only when this selection
            // ends a serving override and therefore changes who pays.
            if !dry_run {
                if let (Ok(snap), Some(id)) = (adapter.capture(paths), &live_id) {
                    for pname in matching_profile_names(&store, tool, id) {
                        store.save(&pname, &snap)?;
                    }
                }
                if clear_serving_choice(paths, tool)? {
                    store.append_timeline_inv(tool, name, "use", switch_ts, switch_inv)?;
                    changed += 1;
                }
            }
            continue;
        }
        if tool == "antigravity" && adapters::antigravity::login_is_in_the_keychain(paths) {
            let why = adapters::antigravity::IN_THE_KEYCHAIN;
            eprintln!("swapdex: {tool}: {why} - it was not switched. Sign in with `agy` itself.");
            failed.push(tool);
            continue;
        }
        warn_if_expired(&target, tool);
        // A retired token is not a stale one: restoring it does not give a
        // worse login, it gives a dead one, and the tool discovers that only
        // when its next renewal is refused.
        if let Some(slot) = snapshot_rotated_away(paths, &target, tool) {
            eprintln!(
                "swapdex: {tool}: this saved login's refresh token was retired when another \
                 holder of the same account renewed it - these tokens are single-use, so the \
                 copy that missed a renewal is dead. Restoring it would leave {tool} unable to \
                 renew. Slot '{slot}' holds the current token: `swapdex use {} --tool {}`.",
                crate::util::shell_word(&slot),
                pretty_tool_flag(tool)
            );
            failed.push(tool);
            continue;
        }
        if dry_run {
            match profile_detail(&store, name, tool).and_then(|(email, _, _)| email) {
                Some(email) => println!("would switch {tool} -> {name} ({email})"),
                None => println!("would switch {tool} -> {name}"),
            }
            continue;
        }
        // Pre-switch guard (Claude only): refuse to swap the slot while a claude
        // session is using it, or when a running session's slot is unknown
        // (fail closed). Doing so would clobber the incoming login and, on the
        // session's next refresh, revoke the outgoing account's snapshot ->
        // a later switch-back logs it out. `--force` overrides.
        if tool == "claude-code" && !force {
            match claude_guard {
                crate::proc::GuardVerdict::SameSlot => {
                    eprintln!(
                        "swapdex: {tool}: a Claude session is running on THIS login slot. \
                         Switching now would log that account out on its next token refresh \
                         (the refresh token rotates and the saved copy is revoked). Quit that \
                         `claude` and retry, or `swapdex use {} --tool claude --force` to \
                         switch anyway.",
                        crate::util::shell_word(name)
                    );
                    failed.push(tool);
                    continue;
                }
                crate::proc::GuardVerdict::Unknown => {
                    eprintln!(
                        "swapdex: {tool}: a Claude session is running but swapdex could not read \
                         which login slot it uses, so it can't rule out that switching would log \
                         it out. Quit `claude` and retry, or `--force` to switch anyway."
                    );
                    failed.push(tool);
                    continue;
                }
                crate::proc::GuardVerdict::Clear => {}
            }
        }
        // Pre-switch rotation-logout guard for the NON-slotted tools (codex,
        // gemini, antigravity), the running-session analog of Claude's guard.
        // They all rotate their OAuth token on refresh, and swapdex swaps their
        // shared credential files - so switching while the tool runs lets that
        // session's next refresh revoke the account being switched, logging it
        // out (e.g. a `codex` MCP server used from Claude). Claude is slot-
        // isolated and guarded above. Detection is by process name (no slot);
        // --force overrides.
        if matches!(tool, "codex" | "gemini" | "antigravity")
            && !force
            && tool_session_running(tool, &running, dry_run)
        {
            eprintln!(
                "swapdex: {tool}: a running {tool} session was detected. {tool} rotates its \
                 OAuth token on refresh, so switching now can log that account out on the \
                 session's next refresh. Quit it and retry, or `swapdex use {} --tool \
                 {} --force` to switch anyway.",
                crate::util::shell_word(name),
                pretty_tool_flag(tool)
            );
            failed.push(tool);
            continue;
        }
        // Exclude a concurrent `login` mid-sign-in on THIS tool: it holds the
        // per-tool credential lock across its interactive wait (while the store
        // lock is free), so switching now would race its sign-out/capture. Skip
        // this tool, keep switching the others. Held for the rest of this tool's
        // credential work.
        let _cred_lock = match store.lock_tool(tool) {
            Ok(g) => g,
            Err(_) => {
                eprintln!(
                    "swapdex: {tool}: a `swapdex login` is signing this tool in right now; \
                     skipped. Retry after it finishes."
                );
                failed.push(tool);
                continue;
            }
        };
        // Safe order (A6): back up the CURRENT live login first (atomic + fsync
        // inside write_secret); if the backup fails, `?` aborts BEFORE we touch
        // the live login. An unreadable live file only skips its own backup -
        // there is nothing usable to save.
        if adapter.present(paths) {
            match adapter.capture(paths) {
                Ok(live_snap) => {
                    store.backup(&live_snap)?;
                    // Refresh tokens ROTATE while an account is in use, so a
                    // profile snapshot goes stale the moment you work on that
                    // account. Write the live capture (the freshest known
                    // tokens) back into every profile holding this account -
                    // otherwise switching back later restores a refresh token
                    // the provider may have already revoked.
                    if let Some(id) = &live_id {
                        for pname in matching_profile_names(&store, tool, id) {
                            store.save(&pname, &live_snap)?;
                        }
                        if matched_profile_name(&store, tool, id).is_none() {
                            let who = live
                                .as_ref()
                                .map(identity_line)
                                .unwrap_or_else(|| "current".into());
                            // After the switch `add` saves the login switched
                            // TO, and with no `--tool` both commands act on
                            // every tool: bring it back first, this tool only.
                            let flag = add_tool_value(tool);
                            eprintln!(
                                "swapdex: note - the outgoing {tool} login ({who}) is not \
                                 saved as a profile; only the last 2 backups keep it. \
                                 `swapdex restore --tool {flag}` brings it back, then \
                                 `swapdex add <name> --tool {flag}` keeps it for good."
                            );
                        }
                    }
                }
                Err(e) if live.is_some() => {
                    // identity() SUCCEEDED but capture() failed: the login is
                    // valid and recoverable, only a sibling file is corrupt (a
                    // hand-edited ~/.claude.json, or a Gemini
                    // google_accounts.json). Applying now would OVERWRITE a
                    // recoverable login with NO backup - a lost login. Refuse
                    // for this tool (the others still switch) and point at the
                    // repair.
                    eprintln!(
                        "swapdex: {tool}: the current login is present but could not be backed \
                         up ({e:#}) - refusing to overwrite it without a backup. Repair the file \
                         named above (or re-login), then retry."
                    );
                    failed.push(tool);
                    continue;
                }
                Err(e) => eprintln!(
                    // identity() ALSO failed: the live login is genuinely
                    // broken (its primary credential is unparseable), so there
                    // is nothing recoverable to preserve - switching in a good
                    // profile IS the fix. Proceed, warning about the skipped
                    // backup.
                    "swapdex: note - the current {tool} login could not be read ({e:#}); \
                     switching without a backup of it"
                ),
            }
        }
        if let Err(e) = adapter.apply(paths, &target) {
            // Do NOT abort the whole multi-tool switch: the other tools can
            // still switch; a summary at the end says what failed.
            eprintln!(
                "swapdex: {tool}: switch failed - {:#}\n  (if the error is about the \
                 SNAPSHOT: log in to that account and re-save with `swapdex add {} \
                 --tool {} --update`)",
                e,
                crate::util::shell_word(name),
                pretty_tool_flag(tool)
            );
            failed.push(tool);
            continue;
        }
        warn_of_suspension(tool);
        clear_serving_choice(paths, tool)?;
        store.append_timeline_inv(tool, name, "use", switch_ts, switch_inv)?;
        if let Some(id) = adapter.identity(paths).ok().flatten() {
            println!("switched {tool} -> {}", identity_line(&id));
        }
        if crate::proc::tool_running(tool, &running) {
            eprintln!(
                "swapdex: note - a {tool} session looks like it's running. Restart it \
                 to use '{name}'; a live session can overwrite the switched login on \
                 its next token refresh."
            );
        }
        changed += 1;
    }
    if matched == 0 {
        eprintln!("swapdex: no profile named '{name}'");
        return Ok(5);
    }
    // Only when a login was actually written - not for a no-op or a dry-run.
    if changed > 0 {
        println!("(takes effect on your next message)");
    }
    if !failed.is_empty() {
        // `restore` undoes the last switch that wrote a login. With nothing
        // written here, that is an earlier switch, not this one.
        if changed > 0 || moved {
            eprintln!(
                "swapdex: {} tool(s) failed to switch ({}); the tools above did switch - \
                 `swapdex restore` undoes this switch entirely",
                failed.len(),
                failed.join(", ")
            );
        } else {
            eprintln!(
                "swapdex: {} tool(s) failed to switch ({}); nothing was changed",
                failed.len(),
                failed.join(", ")
            );
        }
        return Ok(1);
    }
    Ok(0)
}

/// `restore` - put back the login that was live before the last switch. `use`
/// backs up the outgoing login before every switch; this is the command that
/// brings a backup back, so a bad switch is a one-command recovery even when
/// the outgoing account was never saved as a profile. It backs up the current
/// login first, so running `restore` twice toggles between the two. A slot
/// switch moves no credential, so its undo is repointing the default back.
pub fn restore(paths: &Paths, sel: Option<ToolSel>, dry_run: bool) -> Result<i32> {
    crate::atomic::ensure_not_root()?;
    let store = Store::open(paths)?;
    let _lock = match store.lock() {
        Ok(g) => g,
        Err(crate::store::LockError::Busy) => {
            eprintln!(
                "swapdex: another swapdex is busy (a switch, or a `swapdex login` waiting \
                 for a sign-in). Finish or close it, then retry."
            );
            return Ok(4);
        }
        Err(crate::store::LockError::Unwritable(e)) => {
            eprintln!(
                "swapdex: the store is not writable ({e}) - check permissions/mount of \
                 the store directory"
            );
            return Ok(4);
        }
    };
    // Skip the scan on a dry-run, and under SWAPDEX_ROOT: an isolated root's
    // credentials are not the ones any running session uses, so the warning
    // would be a false positive there.
    let running = if dry_run || std::env::var_os("SWAPDEX_ROOT").is_some() {
        Vec::new()
    } else {
        crate::proc::running_process_names()
    };
    // Bare `restore` means "undo the LAST SWITCH" - scope it to the tool(s)
    // that switch touched, or a codex-only undo would also rewind claude-code
    // to some older, unrelated backup.
    let last_switch = last_switch_tools(paths);
    let restore_ts = now_secs();
    let restore_inv = now_nanos();
    let mut found = 0; // a backup existed for this tool
    let mut changed = 0; // an actual restore was written
    let mut repointed = 0; // a slot switch was put back (no credential moved)
    for adapter in selected_adapters(sel) {
        let tool = adapter.name();
        if !is_explicit(sel) {
            if let Some(tools) = &last_switch {
                if !tools.iter().any(|t| t == tool) {
                    continue;
                }
            }
            // Keychain-mode Claude (macOS): skip with a note, keep restoring
            // the other tool (mirror of the `use` skip).
            if macos_keychain_note(paths, tool).is_some() {
                println!(
                    "{tool}: skipped - the login lives in the macOS Keychain \
                     (github.com/youdie006/swapdex/issues/1); other tools continue"
                );
                continue;
            }
        }
        // A slot switch moved a pointer, not a credential, so its undo is
        // repointing the default back. The newest credential backup belongs to
        // some OLDER copy-model switch: reaching for it here would leave the
        // slot switch standing and write a third account over the live login.
        let names = switch_names_for(paths, tool);
        let last_dest = names.last().cloned().unwrap_or_default();
        let slot_undo = crate::slots::Slots::open_for(paths, tool)
            .ok()
            .filter(|s| !last_dest.is_empty() && s.get(&last_dest).is_some());
        if let Some(slots) = slot_undo {
            let bin = tool_binary(tool);
            let prev = names
                .iter()
                .rev()
                .skip(1)
                .find(|n| **n != last_dest && slots.get(n).is_some());
            let Some(prev) = prev else {
                eprintln!(
                    "swapdex: {tool}: the last switch repointed the default to {last_dest}, \
                     and no earlier slot is on record to put back"
                );
                if is_explicit(sel) {
                    return Ok(5);
                }
                repointed += 1;
                continue;
            };
            if dry_run {
                println!("would put the default {bin} account back to {prev}");
                repointed += 1;
                continue;
            }
            slots.set_default(prev)?;
            store.append_timeline_inv(tool, prev, "restore", restore_ts, restore_inv)?;
            println!(
                "{}",
                switch_outcome_line(
                    tool,
                    prev,
                    crate::proxy::running_proxy_for(paths, tool).is_some(),
                    crate::slots::history_is_shared(paths, tool)
                )
            );
            repointed += 1;
            continue;
        }
        let Some((stamp, target)) = store.load_backup(tool)? else {
            if is_explicit(sel) {
                eprintln!("swapdex: no backup for {tool} (a backup is taken on every `use`)");
                return Ok(5);
            }
            continue;
        };
        found += 1;
        // Restoring the already-live account is a no-op success. An unreadable
        // live file is treated as unknown, not an abort - restore is the
        // disaster-recovery command.
        let live_id = adapter
            .identity(paths)
            .ok()
            .flatten()
            .map(|i| i.account_id)
            .filter(|s| !s.is_empty());
        let backup_id = snapshot_account_id(&target, tool).filter(|s| !s.is_empty());
        if live_id.is_some() && live_id == backup_id {
            println!("{tool}: the newest backup is already the active login");
            if !dry_run && clear_serving_choice(paths, tool)? {
                let event_name = backup_id
                    .as_deref()
                    .and_then(|id| matched_profile_name(&store, tool, id))
                    .unwrap_or_else(|| crate::session_link::BACKUP.into());
                store.append_timeline_inv(tool, &event_name, "restore", restore_ts, restore_inv)?;
                changed += 1;
            }
            continue;
        }
        let age = age_line(stamp);
        if dry_run {
            println!("would restore {tool} from the backup taken {age}");
            continue;
        }
        // Same per-tool credential lock as `use`: a `login` mid-sign-in on this
        // tool holds it across its interactive wait, so restoring now would race
        // its sign-out/capture. Skip this tool, keep restoring the others.
        let _cred_lock = match store.lock_tool(tool) {
            Ok(g) => g,
            Err(_) => {
                eprintln!(
                    "swapdex: {tool}: a `swapdex login` is signing this tool in right now; \
                     skipped. Retry after it finishes."
                );
                continue;
            }
        };
        // Capture the CURRENT login first, but do NOT back it up yet: if
        // apply(target) fails, backing it up now would make it the NEWEST backup,
        // and a retry would see it as "already active" - stranding the very
        // backup we were asked to restore. Promote it only after apply succeeds.
        let live_snap = if adapter.present(paths) {
            match adapter.capture(paths) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!(
                        "swapdex: note - the current {tool} login could not be read ({e:#}); \
                         restoring without a backup of it"
                    );
                    None
                }
            }
        } else {
            None
        };
        // The same two questions `use` asks of a snapshot before applying it.
        // `use` refuses a retired token; this one restores anyway and says so,
        // because `restore` is the escape hatch and refusing to undo leaves
        // somebody with nowhere to go. Putting a dead credential back silently
        // is the part that is not acceptable: it replaces a working login with
        // one that cannot renew, and reports success.
        warn_if_expired(&target, tool);
        if snapshot_rotated_away(paths, &target, tool).is_some() {
            eprintln!(
                "swapdex: {tool}: this backup's refresh token was retired when another holder \
                 of the same account renewed it - these tokens are single-use. The account is \
                 going back, but it will need a fresh sign-in before it can renew \
                 (`swapdex run <name>` signs a slot in)."
            );
        }
        adapter.apply(paths, &target)?;
        clear_serving_choice(paths, tool)?;
        // apply(target) succeeded: NOW it is safe to record the outgoing login as
        // a backup (so `restore` toggles back) and refresh its profile(s) with
        // its freshest tokens - the same rotation invariant as `use`.
        if let Some(live_snap) = &live_snap {
            store.backup(live_snap)?;
            if let Some(id) = &live_id {
                for pname in matching_profile_names(&store, tool, id) {
                    store.save(&pname, live_snap)?;
                }
            }
        }
        // Attribute the timeline event to the restored account's profile name
        // when one matches, or `sessions` would blame "(backup)" forever after.
        let restored = adapter.identity(paths).ok().flatten();
        let event_name = restored
            .as_ref()
            .and_then(|id| matched_profile_name(&store, tool, &id.account_id))
            .unwrap_or_else(|| crate::session_link::BACKUP.into());
        store.append_timeline_inv(tool, &event_name, "restore", restore_ts, restore_inv)?;
        match restored {
            Some(id) => println!("restored {tool} -> {} (backup {age})", identity_line(&id)),
            None => println!("restored {tool} from the backup taken {age}"),
        }
        warn_of_suspension(tool);
        if crate::proc::tool_running(tool, &running) {
            eprintln!(
                "swapdex: note - a {tool} session looks like it's running. Restart it \
                 to pick up the restored login."
            );
        }
        changed += 1;
    }
    if found == 0 && repointed == 0 {
        eprintln!("swapdex: no backup to restore (a backup is taken on every `use`)");
        return Ok(5);
    }
    if changed > 0 {
        println!("(takes effect on your next message)");
    }
    Ok(0)
}

/// Every account `use` can name: the saved profiles plus each selected tool's
/// registered slots. `ls` draws one row per account across both registries, so
/// resolution has to see both - drawing candidates from the store alone left a
/// slot-only owner's prefix and `-` rejected as a profile that does not exist.
fn use_candidates(store: &Store, paths: &Paths, sel: Option<ToolSel>) -> Vec<String> {
    let mut names: Vec<String> = store.list().into_iter().map(|p| p.name).collect();
    for tool in crate::adapters::names() {
        if !sel.map(|s| s.wants(tool)).unwrap_or(true) {
            continue;
        }
        if let Ok(slots) = crate::slots::Slots::open_for(paths, tool) {
            names.extend(slots.list().into_iter().map(|r| r.name));
        }
    }
    names.sort();
    names.dedup();
    names
}

/// Resolve `use`'s NAME argument. `-` means "the profile I was on before":
/// with exactly two profiles it is simply the other one; otherwise the most
/// recent timeline switch to a profile that is not currently active. A unique
/// prefix expands (`use w` -> work); an ambiguous one refuses and lists the
/// candidates rather than guessing (switching is a write). `Ok(None)` means
/// "already reported, exit 5".
fn resolve_use_name(
    store: &Store,
    paths: &Paths,
    raw: &str,
    sel: Option<ToolSel>,
) -> Result<Option<String>> {
    // An empty name (an unset shell variable) must fall through to the
    // invalid-name rejection: every string starts with "", so prefix matching
    // would otherwise "uniquely" match a single-profile store and switch.
    if raw.is_empty() {
        return Ok(Some(raw.to_string()));
    }
    let profiles = use_candidates(store, paths, sel);
    if raw == "-" {
        // Scope "previous" to the selected tool(s): `use - --tool codex` asks
        // about codex history, not claude's.
        let mut act: Vec<String> = active_by_tool(store, paths)
            .into_iter()
            .filter(|(t, _)| sel.map(|s| s.wants(t)).unwrap_or(true))
            .map(|(_, n)| n)
            .collect();
        act.sort();
        act.dedup();
        // The overwhelmingly common case: two profiles, one active.
        if profiles.len() == 2 && act.len() == 1 {
            if let Some(other) = profiles.iter().find(|p| **p != act[0]) {
                eprintln!("swapdex: '-' -> '{other}'");
                return Ok(Some(other.clone()));
            }
        }
        // Otherwise: the most recent switch to a profile that is neither
        // active now nor the destination of the newest switch (when the live
        // identity is unreadable, that newest destination IS the current
        // profile - excluding it keeps '-' from re-picking where you already
        // are).
        if let Some(prev) = last_switch_name_excluding(paths, &act, &profiles, sel) {
            eprintln!("swapdex: '-' -> '{prev}'");
            return Ok(Some(prev));
        }
        if act.len() > 1 {
            eprintln!(
                "swapdex: both profiles are active ({}) - '-' is ambiguous here; \
                 say which: swapdex use <{}>",
                act.join(", "),
                profiles.join("|")
            );
        } else {
            eprintln!(
                "swapdex: can't tell which profile '-' means yet. \
                 Pick one: swapdex use <{}>",
                profiles.join("|")
            );
        }
        return Ok(None);
    }
    if profiles.iter().any(|p| p == raw) {
        return Ok(Some(raw.to_string()));
    }
    let cands: Vec<&String> = profiles.iter().filter(|p| p.starts_with(raw)).collect();
    match cands.len() {
        1 => {
            let n = cands[0].clone();
            eprintln!("swapdex: '{raw}' matched profile '{n}'");
            Ok(Some(n))
        }
        // No prefix match: fall through so the normal "no profile" error runs.
        0 => Ok(Some(raw.to_string())),
        _ => {
            eprintln!(
                "swapdex: '{raw}' is ambiguous: {}",
                cands
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            Ok(None)
        }
    }
}

/// The most recent `use`/`restore` timeline entry naming a profile that still
/// exists and is not in `exclude` - i.e. "the profile you were on before".
/// The destination of the NEWEST switch is also excluded (it is where you are
/// now, even when the live identity cannot be read), and `sel` scopes which
/// tools' events count.
fn last_switch_name_excluding(
    paths: &Paths,
    exclude: &[String],
    profiles: &[String],
    sel: Option<ToolSel>,
) -> Option<String> {
    let text = std::fs::read_to_string(paths.store_dir().join("timeline.jsonl")).ok()?;
    let mut events: Vec<(i64, String)> = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if !matches!(v["action"].as_str(), Some("use") | Some("restore")) {
            continue;
        }
        if let Some(tool) = v["tool"].as_str() {
            if !sel.map(|s| s.wants(tool)).unwrap_or(true) {
                continue;
            }
        }
        let (Some(ts), Some(name)) = (v["ts"].as_i64(), v["account"].as_str()) else {
            continue;
        };
        events.push((ts, name.to_string()));
    }
    // Where the newest switch went = where you are now; never "toggle" there.
    let newest = events
        .iter()
        .max_by_key(|(ts, _)| *ts)
        .map(|(_, n)| n.clone());
    let mut best: Option<(i64, String)> = None;
    for (ts, name) in events {
        if exclude.contains(&name)
            || newest.as_deref() == Some(name.as_str())
            || !profiles.contains(&name)
        {
            continue;
        }
        if best.as_ref().map(|(t, _)| ts >= *t).unwrap_or(true) {
            best = Some((ts, name.to_string()));
        }
    }
    best.map(|(_, n)| n)
}

/// Who paid for the turns before the account that does now, for `serve -`: the last one
/// the user chose, or with two accounts the other one.
fn paid_before(paths: &Paths, tool: &str, slots: &crate::slots::Slots) -> Option<String> {
    let payer = slots.payer();
    let mut others: Vec<String> = slots.list().into_iter().map(|r| r.name).collect();
    others.retain(|name| Some(name) != payer.as_ref());
    if let [other] = others.as_slice() {
        return Some(other.clone());
    }
    crate::session_link::read_timeline(paths)
        .into_iter()
        .rev()
        .filter(|event| event.tool == tool)
        .map(|event| event.account)
        .find(|name| others.contains(name))
}

/// The `use`/`restore` destinations recorded for one tool, oldest first.
fn switch_names_for(paths: &Paths, tool: &str) -> Vec<String> {
    let path = paths.store_dir().join("timeline.jsonl");
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| matches!(v["action"].as_str(), Some("use") | Some("restore")))
        .filter(|v| v["tool"].as_str() == Some(tool))
        .filter_map(|v| v["account"].as_str().map(str::to_string))
        .collect()
}

/// The tool(s) the most recent switch (`use` or `restore`) touched, from the
/// timeline. Every tool of one invocation is written with the SAME ts
/// (append_timeline_at), so strict ts equality identifies the invocation.
/// None when no switch is on record - the caller falls back to every tool.
fn last_switch_tools(paths: &Paths) -> Option<Vec<String>> {
    let path = paths.store_dir().join("timeline.jsonl");
    let text = std::fs::read_to_string(path).ok()?;
    let mut events: Vec<(i64, String, String)> = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if !matches!(v["action"].as_str(), Some("use") | Some("restore")) {
            continue;
        }
        if let (Some(ts), Some(tool)) = (v["ts"].as_i64(), v["tool"].as_str()) {
            let inv = v["inv"].as_str().unwrap_or("").to_string();
            events.push((ts, inv, tool.to_string()));
        }
    }
    // Group by the last event's INVOCATION id when it has one - whole-second
    // ts equality collides when two separate invocations run inside one
    // second. Legacy events (no inv) fall back to ts grouping.
    let (last_ts, last_inv) = events
        .iter()
        .map(|(ts, inv, _)| (*ts, inv.clone()))
        .next_back()?;
    let mut tools: Vec<String> = events
        .into_iter()
        .filter(|(ts, inv, _)| {
            if last_inv.is_empty() {
                *ts == last_ts && inv.is_empty()
            } else {
                *inv == last_inv
            }
        })
        .map(|(_, _, tool)| tool)
        .collect();
    tools.sort();
    tools.dedup();
    Some(tools)
}

/// "3m ago" / "2h ago" from a unix-nanos backup stamp.
fn age_line(stamp_nanos: u128) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let secs = (now.saturating_sub(stamp_nanos) / 1_000_000_000) as u64;
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86400)
    }
}

/// A saved snapshot ages out even before its access token expires, because the
/// refresh token can rotate; flag one that has not been refreshed in a while.
const STALE_DAYS: i64 = 30;

/// One name, two different accounts: the saved profile holds one and the slot
/// registered under that same name holds another.
///
/// It matters because the two are not interchangeable. `use <name>` moves the
/// slot pointer, so the account it selects is the SLOT's, while the listing
/// fills that row from the profile's snapshot - the row names one account and
/// switching produces the other. Unknown on either side is not a conflict:
/// swapdex does not condemn a pairing it could not read.
fn name_means_two_accounts(profile: Option<&str>, slot: Option<&str>) -> bool {
    matches!((profile, slot), (Some(a), Some(b)) if a != b)
}

/// Is a login's access token old enough for its lapse to mean anything?
///
/// A Claude access token lives about an hour and the tool refreshes it silently,
/// so "expired the moment it lapsed" is true for most of every hour and says
/// nothing about whether the account works - `ls`'s marker calls that "the
/// constant expired spam" and `status`'s note says the same. Past STALE_DAYS the
/// refresh token itself may be gone, which is worth reporting. `None` stays
/// None: a login with no deadline on it is not condemned.
fn login_is_ancient(expires_at_ms: Option<i64>, now_ms: i64) -> Option<bool> {
    expires_at_ms.map(|ms| now_ms - ms > STALE_DAYS * 86400 * 1000)
}

/// When a stored snapshot was last refreshed, in unix seconds.
///
/// Every tool records it somewhere different, and each reader used to work that
/// out for itself: `ls` marked all four "stale" past STALE_DAYS while the switch
/// warned about Claude alone, so `use` installed a login whose refresh token may
/// be long revoked and said only "switched".
fn snapshot_refreshed_at(snap: &crate::adapters::Snapshot, tool: &str) -> Option<i64> {
    let part = |n: &str| {
        snap.part(n)
            .and_then(|b| serde_json::from_slice::<Value>(b.expose()).ok())
    };
    match tool {
        "claude-code" => part("credentials")?["claudeAiOauth"]["expiresAt"]
            .as_i64()
            .map(|ms| ms / 1000),
        "codex" => part("auth")?["last_refresh"]
            .as_str()
            .and_then(crate::session_link::rfc3339_to_secs),
        "gemini" => part("oauth")?["expiry_date"].as_i64().map(|ms| ms / 1000),
        "antigravity" => part("token")?["token"]["expiry"]
            .as_str()
            .and_then(crate::session_link::rfc3339_to_secs),
        _ => None,
    }
}

/// The question [`snapshot_refreshed_at`] answers, asked of a LIVE slot.
///
/// Snapshots got one helper across every tool because readers working it out
/// for themselves disagreed. The per-slot walk still called Claude's, so a
/// Codex slot went unchecked entirely.
fn slot_login_of(
    paths: &Paths,
    tool: &str,
    dir: &std::path::Path,
) -> crate::adapters::claude::SlotLogin {
    use crate::adapters::claude::SlotLogin;
    // Claude's own reader also consults the Keychain, which no other tool uses.
    if tool == "claude-code" {
        // A slot bound to a native login is served from that login; its own
        // copy stopped being renewed when it was bound.
        if dir.join(crate::claude_authority::RECORD).exists() {
            if let Ok(credential) = crate::claude_authority::credential(paths, dir) {
                let expires = serde_json::from_slice::<Value>(credential.bytes())
                    .ok()
                    .and_then(|v| v["claudeAiOauth"]["expiresAt"].as_i64());
                return SlotLogin::Present(expires);
            }
        }
        return crate::adapters::claude::slot_login(dir);
    }
    let Some(p) = paths.try_with_tool_dir(tool, dir) else {
        return SlotLogin::Present(None);
    };
    let file = match tool {
        "codex" => p.codex_auth(),
        "gemini" => p.gemini_oauth(),
        "antigravity" => p.antigravity_token(),
        _ => return SlotLogin::Present(None),
    };
    let Ok(bytes) = std::fs::read(&file) else {
        return SlotLogin::Absent;
    };
    let secs = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| match tool {
            "codex" => v["last_refresh"]
                .as_str()
                .and_then(crate::session_link::rfc3339_to_secs),
            "gemini" => v["expiry_date"].as_i64().map(|ms| ms / 1000),
            _ => v["token"]["expiry"]
                .as_str()
                .and_then(crate::session_link::rfc3339_to_secs),
        });
    SlotLogin::Present(secs.map(|s| s * 1000))
}

/// Is renewal standing down for this slot because a live session owns the login?
///
/// `ls` asks this for Codex and `quota` asks it for Claude; the health screen
/// asked neither, so the one place whose job is to say whether a setup is sound
/// stayed silent while an account went days without a renewal.
fn renewal_deferred_for(paths: &Paths, tool: &str, dir: &std::path::Path) -> bool {
    match tool {
        "codex" => crate::refresh::codex_renewal_deferred(paths, dir, now_ms() / 1000),
        "claude-code" => crate::refresh::claude_renewal_deferred(paths, dir, now_ms()),
        _ => false,
    }
}

/// Whether a snapshot is old enough that its REFRESH token may itself be dead.
///
/// An access token that merely lapsed is not news for any of these tools - they
/// all refresh silently - which is why the threshold is days, not seconds.
fn snapshot_is_stale(snap: &crate::adapters::Snapshot, tool: &str) -> bool {
    snapshot_refreshed_at(snap, tool)
        .is_some_and(|secs| now_ms() / 1000 - secs > STALE_DAYS * 86400)
}

/// Identity extracted from a STORED snapshot (no live read, no secrets):
/// (email, tier, marker). marker is "stale" (a login snapshot older than
/// STALE_DAYS whose refresh token may
/// have rotated, so re-run `add --update`), else None.
fn profile_detail(
    store: &Store,
    name: &str,
    tool: &str,
) -> Option<(Option<String>, Option<String>, Option<&'static str>)> {
    let snap = store.load(name, tool).ok()??;
    // From here the snapshot EXISTS: a missing part or unparseable blob is an
    // UNREADABLE snapshot (surfaced as a marker), not silently "no data" - a
    // corrupt profile must be visible in `ls` before `use` trips over it.
    let unreadable = (None, None, Some("unreadable"));
    match tool {
        "claude-code" => {
            let (Some(cred_part), Some(oauth_part)) =
                (snap.part("credentials"), snap.part("oauth_account"))
            else {
                return Some(unreadable);
            };
            let (Ok(_), Ok(oauth)) = (
                serde_json::from_slice::<Value>(cred_part.expose()),
                serde_json::from_slice::<Value>(oauth_part.expose()),
            ) else {
                return Some(unreadable);
            };
            // Claude access tokens live ~1h and Claude Code refreshes them
            // silently with the refresh token, so "expired" the moment the
            // access token lapses is pure noise (this was the constant
            // "expired" spam). Only flag a snapshot whose access token is
            // ANCIENT (>30 days) - by then the refresh token itself may be
            // revoked. Same rule as Codex / Gemini / Antigravity.
            let marker = snapshot_is_stale(&snap, tool).then_some("stale");
            Some((
                oauth["emailAddress"].as_str().map(String::from),
                adapters::claude::plan_label(cred_part.expose()),
                marker,
            ))
        }
        "codex" => {
            let Some(auth_part) = snap.part("auth") else {
                return Some(unreadable);
            };
            let Ok(auth) = serde_json::from_slice::<Value>(auth_part.expose()) else {
                return Some(unreadable);
            };
            let email = crate::adapters::codex::decode_email_from_id_token(
                auth["tokens"]["id_token"].as_str(),
            );
            let marker = snapshot_is_stale(&snap, tool).then_some("stale");
            Some((email, auth["auth_mode"].as_str().map(String::from), marker))
        }
        "gemini" => {
            let oauth: Value = serde_json::from_slice(snap.part("oauth")?.expose()).ok()?;
            let email = snap
                .part("accounts")
                .and_then(|a| serde_json::from_slice::<Value>(a.expose()).ok())
                .and_then(|v| v["active"].as_str().map(String::from))
                .or_else(|| crate::adapters::gemini_jwt_claim(oauth["id_token"].as_str(), "email"));
            // Gemini access tokens live ~1h and the CLI refreshes them
            // silently, so "expired right now" is noise. Meaningful signal:
            // a snapshot whose expiry is ANCIENT was refreshed long ago and
            // its refresh token may be revoked - same idea as codex's stale.
            let marker = snapshot_is_stale(&snap, tool).then_some("stale");
            Some((email, None, marker))
        }
        "antigravity" => {
            let v: Value = serde_json::from_slice(snap.part("token")?.expose()).ok()?;
            // A snapshot whose token expiry is ancient was refreshed long ago;
            // its refresh token may be revoked - same idea as codex's stale.
            let marker = snapshot_is_stale(&snap, tool).then_some("stale");
            Some((None, v["auth_method"].as_str().map(String::from), marker))
        }
        _ => None,
    }
}

/// What to DO about the stale tools, and what still works despite them.
///
/// Naming the stale tool was half the job. The old hint said to re-run
/// `add --update`, which re-saves a snapshot FROM a live login - no help when
/// the login itself is what lapsed. The tool has to be signed into first, and
/// that is per-tool.
///
/// It also says which tools still serve. A lone marker beside an account reads
/// as "this account is broken" when Claude and Codex are working perfectly
/// well - which was the actual confusion it caused.
///
/// Empty when nothing is stale. When EVERYTHING is stale it promises nothing,
/// because there is nothing to reassure anyone about.
pub fn stale_hint(stale: &[&str], healthy: &[&str], resave: &[(&str, &str)]) -> String {
    if stale.is_empty() {
        return String::new();
    }
    // One exact command per stale copy. A bare `add --update` needs a name off
    // a terminal, and with no `--tool` it re-saves every tool from whatever is
    // live - overwriting the account's healthy copies with another account's
    // login.
    let commands: Vec<String> = resave
        .iter()
        .map(|(name, tool)| {
            format!(
                "`swapdex add {} --tool {} --update`",
                crate::util::shell_word(name),
                add_tool_value(tool)
            )
        })
        .collect();
    let save = if commands.is_empty() {
        "re-save it with `swapdex add <name> --tool <tool> --update`".to_string()
    } else {
        commands.join(", ")
    };
    let mut out = format!(
        "  ({}: this saved copy is old, so its token may no longer work - run that \
         tool once, then {save} saves whatever it signed in as)",
        stale.join(", ")
    );
    if !healthy.is_empty() {
        out.push_str(&format!(
            "\n  (the account still serves {} - a stale tool does not hold the others back)",
            healthy.join(", ")
        ));
    }
    out
}

/// The value `add --tool` takes for a tool: Claude is `claude` there, and the
/// flag cannot be left out, because leaving it out means every tool.
fn add_tool_value(tool: &str) -> &str {
    match tool {
        "claude-code" => "claude",
        other => other,
    }
}

/// The payer's remaining quota, short enough for a status bar.
///
/// Going through the proxy costs the tool its own `rate_limits` block, so a
/// status line that reads them prints "weekly N/A | 5h N/A" while swapdex holds
/// a reading from a minute ago. This renders that reading from cache: a bar
/// redraws constantly and cannot wait on a request.
///
/// Takes USED percentages and reports what is LEFT. Empty when nothing has been
/// measured, so the bar can omit the segment rather than print a placeholder
/// that looks like a reading.
/// How stale the status bar's number is, in the fewest characters that say it.
///
/// The bar reads the cache, which records when each number was taken, and threw
/// that away - so a reading taken before an account's window filled sat there
/// saying "5h 100%" while the account was refusing every turn. The bar is
/// refreshed about once a minute, so past ten minutes the readings have stopped
/// arriving, and that is worth a few characters.
fn bar_age(age_secs: i64, refresh_secs: i64) -> Option<String> {
    // Late means late for THIS account's own schedule. An account with plenty
    // left is re-read every fifteen minutes by design, so a flat ten-minute
    // threshold flagged it while everything was working - and a warning that
    // shows when nothing is wrong is one the reader learns to skip. Twice its
    // own interval means a refresh was due and did not come; the ten-minute
    // floor keeps a once-a-minute account from being nagged about at two.
    let overdue = refresh_secs.saturating_mul(2).max(600);
    if age_secs < overdue {
        return None;
    }
    let m = age_secs / 60;
    Some(if m < 60 {
        format!(" · {m}m old")
    } else {
        format!(" · {}h old", m / 60)
    })
}

/// What a display reading only the cache should say about one account.
///
/// It used to say the number and how old it was. "Old" and "not coming" are
/// different news: on a machine where the paying account's token was being
/// rejected, the bar read "7d 95% . 1h old" and would have gone on aging that
/// number forever, because no live read could ever replace it. A rejection is
/// about the account, so it replaces the number rather than annotating it -
/// and it matches what `swapdex quota` says about the same account, which is
/// where the reader goes next.
fn cached_brief(e: &crate::quota_cache::Entry, now: i64) -> String {
    // Only when the rejection is the LAST thing that happened. A reading
    // clears the stamp, but a cache written by an older swapdex can carry both.
    if e.token_rejected_at.is_some_and(|at| at >= e.at) {
        return "token rejected".to_string();
    }
    // Carry the number's age. Without it the bar showed a reading taken hours
    // earlier exactly like one taken now.
    let refresh =
        crate::proxy::pick::measure_after(crate::proxy::pick::headroom(e.five_h, e.seven_d))
            .as_secs() as i64;
    let age = e
        .read_at()
        .and_then(|at| bar_age(now.saturating_sub(at), refresh));
    let age = age.unwrap_or_default();
    format!("{}{age}", quota_brief(e.five_h, e.seven_d))
}

pub fn quota_brief(five_h_used: Option<f64>, seven_d_used: Option<f64>) -> String {
    let left = |u: f64| (100.0 - u).clamp(0.0, 100.0);
    match (five_h_used, seven_d_used) {
        (Some(a), Some(b)) => format!("5h {:.0}% | 7d {:.0}%", left(a), left(b)),
        (Some(a), None) => format!("5h {:.0}%", left(a)),
        (None, Some(b)) => format!("7d {:.0}%", left(b)),
        // Saying nothing is indistinguishable from a broken status bar. The
        // numbers vanish for two ordinary reasons - nothing measured yet, and a
        // window that passed its reset before a fresh read landed - and in both
        // the honest answer is that there is no reading, not blank space.
        (None, None) => "usage unread".to_string(),
    }
}

/// How to sign an account in, naming the tool it is about.
///
/// A Codex account that could not serve was told to run `swapdex run
/// codex-test`, and `run` defaults to Claude - so following the instruction
/// launched Claude for a Codex profile. Advice that names the wrong tool is
/// worse than none.
pub fn sign_in_remedy(name: &str, tool: &str) -> String {
    // Claude is `run`'s default; naming it would be noise.
    let flag = match tool {
        "claude-code" | "claude" => String::new(),
        other => format!(" --tool {other}"),
    };
    format!(
        "`swapdex run {}{flag}` signs it in once",
        crate::util::shell_word(name)
    )
}

/// What to say when a name matches no account.
///
/// A typo answered "no account named 'alicee' - `swapdex ui` lists them",
/// sending the user to open another screen to read four words. The list is
/// right here; and when one candidate is an obvious near-miss, naming it is the
/// whole answer.
pub fn unknown_account_or_unservable(
    asked: &str,
    servable: &[&str],
    saved: &[&str],
    tool: &str,
) -> String {
    // A name that IS saved but cannot serve is a different problem, and saying
    // "no account named X - you have: X" is worse than useless. Serving reads a
    // slot's own credential directory; a snapshot has none until it is run once.
    if saved.contains(&asked) && !servable.contains(&asked) {
        return format!(
            "'{asked}' is saved but has never been signed in on this machine, so it \
             cannot pay for turns - {}",
            sign_in_remedy(asked, tool)
        );
    }
    // Nothing can serve, but something IS saved: "no accounts saved yet" would
    // be a plain untruth about accounts `ls` is showing. Name them and say what
    // they still need.
    if servable.is_empty() && !saved.is_empty() {
        let flag = if tool == "claude-code" {
            String::new()
        } else {
            format!(" --tool {tool}")
        };
        return format!(
            "no account named '{asked}'. Saved, but not yet signed in on this machine: \
             {} - `swapdex run <name>{flag}` signs one in",
            saved.join(", ")
        );
    }
    unknown_account(asked, servable)
}

/// `pause` / `resume` - keep an account out of the proxy's rotation, or put it
/// back.
///
/// The setting existed and the proxy has honoured it all along; the only way to
/// SET it was a keystroke inside the full-screen picker. A headless machine, a
/// scripted setup, and anyone who does not open that screen could not say "never
/// rotate into this one" - and could not see that it had been said.
///
/// Pausing does not stop `use` or `serve`: this is about what the proxy reaches
/// for on its own, not about what the person can ask for by name.
pub fn pause_rotation(paths: &Paths, name: &str, pause: bool) -> Result<i32> {
    let store = Store::open(paths)?;
    let (profiles, _, _) = merged_accounts(paths, &store);
    if !profiles.iter().any(|p| p.name == name) {
        let known: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
        eprintln!("swapdex: {}", unknown_account(name, &known));
        return Ok(5);
    }
    // Through `update`, so a concurrent edit cannot be lost - the same reason
    // the picker stopped reading and writing the settings itself.
    crate::settings::update(paths, |cfg| {
        if pause {
            cfg.pause(name);
        } else if cfg.is_disabled(name) {
            cfg.toggle_disabled(name);
        }
    })?;
    // `use` resolves the tool from the name; `serve` does not, and defaults to
    // Claude, so naming it bare pointed a Codex-only account at a command that
    // answers "no account named '<name>'". Claude needs no flag: it is what
    // both default to.
    let serve_flag = profiles
        .iter()
        .find(|p| p.name == name)
        .filter(|p| !p.tools.iter().any(|t| t == "claude-code"))
        .and_then(|p| p.tools.first())
        .map(|t| format!(" --tool {t}"))
        .unwrap_or_default();
    if pause {
        let arg = crate::util::shell_word(name);
        println!(
            "{name} paused - the proxy will not pick it (`swapdex use {arg}` and \
             `swapdex serve {arg}{serve_flag}` still work)"
        );
    } else {
        println!("{name} back in rotation");
    }
    Ok(0)
}

/// `swapdex token <name>`: save the 1-year token `claude setup-token` printed
/// for this Claude account, so it keeps working when its sign-in ends.
pub fn long_token(paths: &Paths, name: &str, remove: bool) -> Result<i32> {
    use zeroize::Zeroize as _;
    let slots = crate::slots::Slots::open_for(paths, "claude-code")?;
    let Some(slot) = slots.get(name) else {
        let known: Vec<String> = slots.list().into_iter().map(|r| r.name).collect();
        let known: Vec<&str> = known.iter().map(String::as_str).collect();
        eprintln!("swapdex: {}", unknown_account(name, &known));
        return Ok(5);
    };
    let dir = &slot.config_dir;
    if remove {
        let in_use = crate::long_token::load(dir).is_some_and(|long| {
            crate::claude_authority::credential(paths, dir)
                .is_ok_and(|c| crate::long_token::installed(c.bytes(), &long))
        });
        if !crate::long_token::remove(dir)? {
            println!("{name} has no 1-year token saved");
        } else if in_use {
            println!(
                "{name} - 1-year token forgotten. The account still runs on it until a /login \
                 in a `swapdex run {}` session replaces it",
                crate::util::shell_word(name)
            );
        } else {
            println!("{name} - 1-year token forgotten");
        }
        return Ok(0);
    }
    let mut token = read_token()?;
    if !crate::long_token::well_formed(&token) {
        let length = token.chars().count();
        token.zeroize();
        eprintln!(
            "swapdex: that is not a token from `claude setup-token` ({length} characters \
             read) - it starts with sk-ant-oat; paste all of it, every line"
        );
        return Ok(2);
    }
    let length = token.len();
    let now = now_ms();
    let saved = crate::long_token::save(dir, &token, now);
    token.zeroize();
    saved?;
    let ends = crate::long_token::load(dir).map(|long| long.ends_at_ms());
    let until = ends
        .map(|at| {
            let (y, m, d) = crate::codex_tls::civil(at / 1000 + crate::proxy::tz_offset());
            format!(" until about {y}-{m:02}-{d:02}")
        })
        .unwrap_or_default();
    match crate::long_token::take_over(paths, dir, now) {
        Ok(crate::long_token::TakeOver::Done) => {
            println!("{name} - its sign-in had reached its end; it runs on this token now{until}")
        }
        Ok(_) => println!(
            "{name} - 1-year token saved ({length} characters). When the sign-in ends, swapdex \
             puts this token in its place, so the account keeps working{until}"
        ),
        Err(e) => {
            println!("{name} - 1-year token saved");
            eprintln!("swapdex: it could not take over yet: {e:#}");
        }
    }
    Ok(0)
}

/// The token from stdin, joined across lines and spaces.
///
/// Claude Code wraps the token it prints at the terminal's width with real
/// line breaks, so a copy of it arrives as two or three lines. Reading one line
/// kept a piece of the token and left the rest for the shell to run as a
/// command once swapdex exited. On a terminal the paste is read as it comes,
/// with echo off: a line break with more of the paste right behind it belongs
/// to the paste, and one followed by a pause is the Enter that ends it. A pipe
/// is read to its end.
fn read_token() -> Result<String> {
    use std::io::{IsTerminal as _, Read as _};
    use zeroize::Zeroize as _;
    let mut text = Vec::new();
    if std::io::stdin().is_terminal() {
        let quiet = QuietTerminal::new();
        eprint!("Paste the token `claude setup-token` printed, then press Enter: ");
        let read = if quiet.is_some() {
            read_paste(&mut text)
        } else {
            std::io::stdin()
                .lock()
                .take(MAX_TOKEN_INPUT)
                .read_to_end(&mut text)
                .map(drop)
        };
        drop(quiet);
        eprintln!();
        read.context("read the token from the terminal")?;
    } else {
        std::io::stdin()
            .lock()
            .take(MAX_TOKEN_INPUT)
            .read_to_end(&mut text)
            .context("read the token from stdin")?;
    }
    let joined = token_from_paste(&text);
    text.zeroize();
    Ok(joined)
}

const MAX_TOKEN_INPUT: u64 = 16 * 1024;

/// How long after a line break more of a paste may still be arriving. Longer
/// than a paste takes to cross an ssh link, shorter than a person takes to
/// press Enter after pasting.
const PASTE_GAP_MS: i32 = 300;

/// Every piece of the paste with what separates them taken out: the line
/// breaks the wrapping put in, the spaces a terminal pads lines with, and the
/// Ctrl-D a person may end with.
fn token_from_paste(text: &[u8]) -> String {
    String::from_utf8_lossy(text)
        .split(|c: char| c.is_whitespace() || c == '\u{4}')
        .collect()
}

fn read_paste(out: &mut Vec<u8>) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    loop {
        // SAFETY: reads into a buffer we own, at most its length.
        let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if n == 0 {
            return Ok(());
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.contains(&4) || out.len() as u64 > MAX_TOKEN_INPUT {
            return Ok(());
        }
        if out.ends_with(b"\n") || out.ends_with(b"\r") {
            let mut poll = libc::pollfd {
                fd: 0,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one pollfd we own.
            if unsafe { libc::poll(&mut poll, 1, PASTE_GAP_MS) } <= 0 {
                return Ok(());
            }
        }
    }
}

/// The terminal with echo and line editing off until dropped, so a paste is
/// neither shown nor held back line by line.
struct QuietTerminal(libc::termios);

impl QuietTerminal {
    fn new() -> Option<Self> {
        // SAFETY: tcgetattr/tcsetattr on fd 0 with a termios we own.
        unsafe {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut term) != 0 {
                return None;
            }
            let saved = term;
            term.c_lflag &= !(libc::ECHO | libc::ICANON);
            term.c_cc[libc::VMIN] = 1;
            term.c_cc[libc::VTIME] = 0;
            (libc::tcsetattr(0, libc::TCSANOW, &term) == 0).then_some(Self(saved))
        }
    }
}

impl Drop for QuietTerminal {
    fn drop(&mut self) {
        // SAFETY: restores the attributes read in `new`.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
    }
}

pub fn unknown_account(asked: &str, known: &[&str]) -> String {
    if known.is_empty() {
        return "no accounts saved yet - `swapdex add <name>` saves the login you are on"
            .to_string();
    }
    // A near-miss is a typo: one edit away, or one is a prefix of the other.
    let near = known.iter().find(|k| {
        let (a, b) = (asked.to_lowercase(), k.to_lowercase());
        a != b && (a.starts_with(&b) || b.starts_with(&a)) && a.len().abs_diff(b.len()) <= 2
    });
    match near {
        Some(hit) => {
            let others: Vec<&str> = known.iter().copied().filter(|k| k != hit).collect();
            if others.is_empty() {
                format!("no account named '{asked}' - did you mean '{hit}'?")
            } else {
                format!(
                    "no account named '{asked}' - did you mean '{hit}'? (also: {})",
                    others.join(", ")
                )
            }
        }
        None => format!(
            "no account named '{asked}' - you have: {}",
            known.join(", ")
        ),
    }
}

/// One line confirming a switch: who is paying now, and what they have left.
///
/// `serve` printed the destination and two lines of explanation, and said
/// nothing about the account itself - so every switch was followed by `ls` to
/// see whether it took, and by `usage` to see whether that account had any
/// room. Both answers belong in the switch that prompted them.
///
/// What is unknown is left unsaid: an account whose window has never been read
/// gets its name and nothing more, rather than a percentage nobody measured.
pub fn switch_line(name: &str, email: Option<&str>, week_left_pct: Option<f64>) -> String {
    let who = match email {
        Some(e) => format!("now {name} ({e})"),
        None => format!("now {name}"),
    };
    match week_left_pct {
        // Spent reads worse as "0% left" than as plain words.
        Some(p) if p < 0.5 => format!("{who} - no week left"),
        Some(p) => format!("{who} - {:.0}% of the week left", p),
        None => who,
    }
}

/// Whose account this row is, preferring what the snapshot recorded.
///
/// Identity was read from the saved snapshot only, so an account that exists as
/// a slot and was never snapshotted had an empty name column - the row was
/// there and switching worked, but nothing said which login it was. The slot's
/// own `.claude.json` answers when the snapshot cannot.
///
/// The snapshot wins when both speak: it is what this profile was SAVED as,
/// and a slot's config can be overwritten by whatever last ran in it.
pub fn best_identity(from_snapshot: Option<String>, from_slot: Option<String>) -> Option<String> {
    from_snapshot.or(from_slot)
}

/// Every account that can be switched to, snapshots and slots together.
///
/// `ls` listed saved snapshots only. On a machine whose accounts live as SLOTS,
/// `serve personal` moved the turns correctly and the list had no row for
/// `personal` at all - so the mark saying who pays had nowhere to appear, and
/// two of three switches looked like they did nothing.
///
/// Sorted and de-duplicated: an account with both a slot and a snapshot is one
/// account, and a stable order keeps the table from reshuffling between runs.
pub fn listable(snapshots: &[&str], slots: &[&str]) -> Vec<String> {
    let mut all: Vec<String> = snapshots
        .iter()
        .chain(slots.iter())
        .map(|s| s.to_string())
        .collect();
    all.sort();
    all.dedup();
    all
}

/// Who pays, when that is not who the tool is signed in as.
///
/// `ls` marks the account Claude holds a login for. When a proxy is paying with
/// a different one, that mark is true and misleading at once: the owner
/// switched to bureau, the proxy served every turn from bureau, and the list
/// went on starring kilo because that is whose login sits on disk. Both facts
/// are real; showing only one reads as the switch having failed.
///
/// `None` when there is nothing to disambiguate - same account, or nothing
/// paying - because an extra note on the common case is just noise.
pub fn payer_note(signed_in: Option<&str>, paying: Option<&str>) -> Option<String> {
    let paying = paying?;
    if signed_in == Some(paying) {
        return None;
    }
    Some(format!("{paying} pays"))
}

/// The staleness note for a profile, naming the tools it is about.
///
/// One tool going stale is not the account going stale. A profile holding four
/// logins was marked `(stale)` whole because gemini had not been refreshed in
/// 37 days, while the Codex login added minutes earlier answered the server
/// perfectly well - so the row said "unusable" about an account that worked,
/// and the owner reasonably read it as the add having failed.
///
/// `None` when nothing is wrong, which is the common case and needs no words.
pub fn stale_marker(per_tool: &[(&str, Option<&str>)]) -> Option<String> {
    let named: Vec<String> = per_tool
        .iter()
        .filter_map(|(tool, m)| m.map(|m| format!("{tool} {m}")))
        .collect();
    (!named.is_empty()).then(|| named.join(", "))
}

/// Summarize a profile across ALL its tools (not just the first): a marker if
/// ANY tool is stale/expired, and the first non-empty email/tier. `p.tools` is
/// alphabetical, so inspecting only the first would always be "claude-code" and
/// hide Codex entirely.
fn profile_summary(
    store: &Store,
    name: &str,
    tools: &[String],
) -> (Option<String>, Option<String>, Option<String>) {
    let mut email = None;
    let mut tier = None;
    let mut per_tool: Vec<(&str, Option<&str>)> = Vec::new();
    // Adapter order (Claude first), NOT the store's alphabetical order:
    // antigravity sorts first alphabetically and its auth_method ("consumer")
    // would mask claude's real plan tier ("max") on multi-tool profiles.
    for a in adapters::all() {
        let t = a.name();
        if !tools.iter().any(|x| x == t) {
            continue;
        }
        if let Some((e, ti, m)) = profile_detail(store, name, t) {
            email = email.or(e);
            tier = tier.or(ti);
            // Recorded per tool, so the note can say WHICH login is stale
            // rather than condemning the account.
            per_tool.push((t, m));
        }
    }
    (email, tier, stale_marker(&per_tool))
}

/// Provider-qualified health for the live slots represented by one account row.
///
/// A profile name is only unique within a tool: Claude and Codex can both have
/// a slot called `work`. Health therefore resolves `(tool, name)` directly from
/// that tool's registry instead of consulting the listing's legacy name-only
/// directory map. Snapshot warnings are carried through unchanged.
#[derive(Clone, Default)]
struct AccountHealth {
    warning: Option<String>,
    /// Said by `ls` beside the warning, but nothing that stops the account
    /// serving, so the picker's status column leaves it out.
    note: Option<String>,
    /// What this session cannot see for itself, which is no fault of the account.
    unseen: Option<String>,
    access_expired: bool,
    refresh_rejected_at_ms: std::collections::BTreeMap<String, i64>,
    renewal_owner: std::collections::BTreeMap<String, String>,
}

/// When this slot's renewal was definitively refused, read from the same
/// sources `ls` reads, so doctor and the listing cannot disagree about it.
/// " (refresh_token_reused)", or nothing when the server gave no code.
pub(crate) fn said(reason: Option<String>) -> String {
    reason.map(|r| format!(" ({r})")).unwrap_or_default()
}

fn refresh_rejected_at(
    paths: &Paths,
    tool: &str,
    dir: &std::path::Path,
    now_ms: i64,
) -> Option<i64> {
    match crate::live_login::resolve(paths, dir, tool, now_ms) {
        Some(login) => login.refresh_rejected_at_ms,
        None if tool == "codex" => crate::refresh_health::codex_rejection(dir),
        None if tool == "claude-code" => crate::refresh::claude_refresh_rejected_at(paths, dir),
        None => None,
    }
}

fn account_health(
    paths: &Paths,
    name: &str,
    tools: &[String],
    snapshot_warning: Option<String>,
    now_ms: i64,
) -> AccountHealth {
    let mut warnings: Vec<String> = snapshot_warning
        .into_iter()
        .flat_map(|warning| warning.split(", ").map(str::to_owned).collect::<Vec<_>>())
        .collect();
    let mut notes: Vec<String> = Vec::new();
    let mut access_expired = false;
    let mut refresh_rejected_at_ms = std::collections::BTreeMap::new();
    let mut renewal_owner = std::collections::BTreeMap::new();
    let mut unseen = None;

    for tool in tools {
        let Some(slot) = crate::slots::Slots::open_for(paths, tool)
            .ok()
            .and_then(|slots| slots.get(name))
        else {
            continue;
        };
        // A registered live slot supersedes its historical snapshot's status.
        // In particular an unreadable Mac Keychain is not an expired snapshot.
        warnings.retain(|warning| !warning.starts_with(&format!("{tool} ")));
        // With a 1-year token saved, sessions outlive the end; connectors do not.
        // An account plain `claude` does not run in only pays, and loses nothing.
        let covered =
            tool == "claude-code" && crate::long_token::current(&slot.config_dir, now_ms).is_some();
        let pays_only = tool == "claude-code" && only_pays(paths, name);
        let login_end_note = |end: &crate::refresh::LoginEnd| {
            if covered && pays_only {
                return None;
            }
            let tz = crate::proxy::tz_offset();
            let note = if covered {
                crate::long_token::covered_end_note(end, name, false, now_ms, tz)
            } else {
                crate::refresh::login_end_note(end, name, now_ms, tz)
            };
            Some(format!("{tool} {note}"))
        };
        // Past an end the token covers the account still serves, so it is a
        // note; a warning says the row cannot serve.
        let file_end = |end: &crate::refresh::LoginEnd,
                        warnings: &mut Vec<String>,
                        notes: &mut Vec<String>| {
            let said = login_end_note(end);
            if covered {
                notes.extend(said);
            } else {
                warnings.extend(said);
            }
        };
        if tool == "claude-code" {
            use crate::long_token::Asks;
            match crate::long_token::status_note(paths, &slot.config_dir, name, pays_only, now_ms) {
                Some((note, Asks::NewToken)) => warnings.push(format!("{tool} {note}")),
                Some((note, Asks::Login)) => notes.push(format!("{tool} {note}")),
                Some((_, Asks::Nothing)) | None => {}
            }
        }
        if let Some(login) = crate::live_login::resolve(paths, &slot.config_dir, tool, now_ms) {
            renewal_owner.insert(tool.clone(), "native".to_owned());
            if let Some(rejected_at) = login.refresh_rejected_at_ms {
                warnings.push(format!("{tool} refresh rejected - re-login required"));
                refresh_rejected_at_ms.insert(tool.clone(), rejected_at);
            } else if let Some(end) = &login.claude_login_end {
                // The native login serves this slot, so its end is the one
                // that matters - not the slot's own copy.
                file_end(end, &mut warnings, &mut notes);
            }
            continue;
        }
        // A sign-in's fixed end: the one deadline nothing but a sign-in moves.
        let login_end = (tool == "claude-code")
            .then(|| crate::refresh::claude_slot_login_end(paths, &slot.config_dir, now_ms))
            .flatten();
        match tool.as_str() {
            "codex" => {
                if let Some(rejected_at) = crate::refresh_health::codex_rejection(&slot.config_dir)
                {
                    warnings.push(format!(
                        "codex refresh rejected{} - re-login required",
                        said(crate::refresh_health::codex_rejection_reason(
                            &slot.config_dir
                        ))
                    ));
                    refresh_rejected_at_ms.insert("codex".to_string(), rejected_at);
                } else if crate::proxy::codex::slot_token_expired(&slot.config_dir, now_ms / 1000) {
                    warnings.push("codex expired - needs refresh".to_string());
                    access_expired = true;
                } else if crate::refresh::codex_renewal_deferred(
                    paths,
                    &slot.config_dir,
                    now_ms / 1000,
                ) {
                    warnings.push("codex renewal deferred - refresh unverified".to_string());
                }
            }
            // A refused refresh token needs a sign-in; so does one past its
            // stated end, or one with no stated end whose access has lapsed.
            // A lapsed ACCESS token alone does not: keep-alive now renews by
            // the refresh token's end, so an idle account's access lapses
            // between renewals and the next use renews it.
            "claude-code"
                if crate::refresh::claude_refresh_rejected_at(paths, &slot.config_dir)
                    .is_some() =>
            {
                let at = crate::refresh::claude_refresh_rejected_at(paths, &slot.config_dir)
                    .unwrap_or_default();
                warnings.push(format!(
                    "claude-code refresh rejected{} - re-login required",
                    said(crate::refresh::claude_refresh_rejection_reason(
                        paths,
                        &slot.config_dir
                    ))
                ));
                refresh_rejected_at_ms.insert("claude-code".to_string(), at);
            }
            // Past its end the access token in hand may still work for hours,
            // so this cannot wait for the token to lapse to be said.
            "claude-code" if matches!(login_end, Some(crate::refresh::LoginEnd::Ended(_))) => {
                if let Some(end) = &login_end {
                    file_end(end, &mut warnings, &mut notes);
                }
            }
            "claude-code"
                if crate::proxy::creds::slot_token_expired_for(paths, &slot.config_dir, now_ms)
                    && crate::refresh::claude_refresh_token_not_known_live(
                        paths,
                        &slot.config_dir,
                        now_ms,
                    ) =>
            {
                warnings.push("claude-code expired - needs refresh".to_string());
                access_expired = true;
            }
            "claude-code" => {
                if matches!(
                    crate::proxy::creds::slot_token_detail_for(paths, &slot.config_dir),
                    Err(crate::proxy::creds::TokenUnavailable::KeychainLocked)
                ) {
                    unseen = Some(format!("claude-code {LOCKED_LOGIN_NOTE}"));
                }
                if let Some(end @ crate::refresh::LoginEnd::Ends(_)) = &login_end {
                    file_end(end, &mut warnings, &mut notes);
                }
            }
            _ => {}
        }
    }

    AccountHealth {
        warning: (!warnings.is_empty()).then(|| warnings.join(", ")),
        note: (!notes.is_empty()).then(|| notes.join(", ")),
        unseen,
        // A definitive rejection is the stronger diagnosis. The TUI renders
        // `stale` before `warn`, so leaving this true would hide the re-login
        // verdict behind the weaker word "expired".
        access_expired: access_expired && refresh_rejected_at_ms.is_empty(),
        refresh_rejected_at_ms,
        renewal_owner,
    }
}

fn tui_row_names_tool(row: &crate::tui::Row, name: &str, tool: &str) -> bool {
    row.name == name
        && row
            .tools
            .split(',')
            .map(|listed| listed.trim().trim_end_matches('*'))
            .any(|listed| listed == tool)
}

#[cfg(test)]
mod token_paste_tests {
    use super::token_from_paste;

    #[test]
    fn a_token_wrapped_across_lines_is_put_back_together() {
        let pasted =
            b"sk-ant-oat01-AAAAAAAAAAAAAAAAAAAA\nBBBBBBBBBBBBBBBBBBBB\r\n  CCCCCC-DD\n\x04";
        assert_eq!(
            token_from_paste(pasted),
            "sk-ant-oat01-AAAAAAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBBBBBCCCCCC-DD"
        );
        assert_eq!(token_from_paste(b"  sk-ant-oat01-X  \n"), "sk-ant-oat01-X");
    }
}

#[cfg(test)]
mod picker_rows_tests {
    use super::*;
    use crate::display::reading;
    use std::time::{Duration, Instant};

    fn signed_in_as(dir: &std::path::Path, email: &str) {
        let identity = serde_json::json!({
            "oauthAccount": {
                "accountUuid": "account",
                "organizationUuid": "organization",
                "emailAddress": email
            }
        });
        std::fs::write(dir.join(".claude.json"), identity.to_string()).unwrap();
    }

    #[test]
    fn an_open_picker_rereads_accounts_every_five_seconds_and_after_a_reload() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let slot = crate::slots::Slots::open_for_update(&paths, "claude-code")
            .unwrap()
            .create("work")
            .unwrap();
        signed_in_as(&slot.config_dir, "first@example.com");
        let shown = || {
            picker_rows(&paths)
                .into_iter()
                .find(|row| row.name == "work")
                .map(|row| row.ident)
                .unwrap()
        };
        let start = Instant::now();
        assert_eq!(reading(start, shown), "first@example.com");

        signed_in_as(&slot.config_dir, "second@example.com");
        assert_eq!(
            reading(start + Duration::from_secs(1), shown),
            "first@example.com",
            "a frame within five seconds reuses what the last one read"
        );
        assert_eq!(
            reading(start + Duration::from_secs(5), shown),
            "second@example.com",
            "a frame five seconds later reads the account again"
        );

        signed_in_as(&slot.config_dir, "third@example.com");
        assert_eq!(
            shown(),
            "third@example.com",
            "the reload after an action reads the account as it is"
        );
        assert_eq!(
            reading(start + Duration::from_secs(6), shown),
            "third@example.com",
            "and the next frame does not bring back what was kept"
        );
    }
}

#[cfg(test)]
mod account_health_tests {
    use super::*;

    #[test]
    fn a_codex_row_does_not_hide_a_claude_slot_with_the_same_name() {
        let codex = crate::tui::Row {
            name: "shared".into(),
            ident: String::new(),
            tools: "codex".into(),
            active: false,
            warn: None,
            disabled: false,
            needs_login: false,
            stale: false,
            is_slot: true,
            also: Vec::new(),
            thwarted: None,
        };

        assert!(!tui_row_names_tool(&codex, "shared", "claude-code"));
        assert!(tui_row_names_tool(&codex, "shared", "codex"));
    }
}

/// Which profile is the LIVE account for each tool (from live identity, A2).
/// A mixed state (claude on profile X, codex on profile Y) is representable.
pub(crate) fn active_by_tool(store: &Store, paths: &Paths) -> Vec<(&'static str, String)> {
    adapters::all()
        .iter()
        .filter_map(|a| {
            let tool = a.name();
            // Under the slot model the pointer IS the answer: a switch repoints
            // it and deliberately never writes the tool's own config dir. So
            // reading that dir reports whatever an earlier copy-model switch
            // left behind - on a real machine an account abandoned six days
            // earlier, marked active while `serve`, the proxy and the serving
            // pointer all named a different one.
            if let Some(name) = slot_default_name(paths, tool) {
                return Some((tool, name));
            }
            a.identity(paths)
                .ok()
                .flatten()
                .and_then(|id| matched_profile_name(store, tool, &id.account_id))
                .map(|name| (tool, name))
        })
        .collect()
}

/// Whether a Claude account is not the one plain `claude` runs in. Sessions,
/// and the claude.ai connectors they reach, live in that one; the proxy needs
/// nothing from another account but model requests, which its token can make.
fn only_pays(paths: &Paths, name: &str) -> bool {
    slot_default_name(paths, "claude-code").as_deref() != Some(name)
}

/// The name of the slot a tool's default pointer names, when it has one.
pub(crate) fn slot_default_name(paths: &Paths, tool: &str) -> Option<String> {
    let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
    let dir = slots.default_dir()?;
    slots
        .list()
        .into_iter()
        .find(|r| r.config_dir == dir)
        .map(|r| r.name)
}

/// The account a tool's pointer names, with whatever identity the slot carries.
///
/// `status` is documented as the active account per tool, and under the slot
/// model that is the pointer: a switch repoints it and never writes the tool's
/// own config dir. Reading that dir answers a different question - what an
/// unshimmed launch would use, which on a slots-only machine is nothing at all
/// and on an older one is whatever a copy-model switch abandoned there.
pub(crate) fn slot_active_identity(paths: &Paths, tool: &str) -> Option<(String, Option<String>)> {
    slot_active_login(paths, tool).map(|(name, email, _)| (name, email))
}

/// The same, plus whether that slot holds a login at all.
///
/// The pointer naming an account and the account being signed in are different
/// facts, and reading the first as the second reported an EMPTY slot directory
/// as logged in - while `serve`, asking `proxy::has_login` about the very same
/// account, refused it for having no login. A missing credential is not an
/// unreadable one: the remedies differ.
pub(crate) fn slot_active_login(
    paths: &Paths,
    tool: &str,
) -> Option<(String, Option<String>, bool)> {
    let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
    let dir = slots.default_dir()?;
    let rec = slots.list().into_iter().find(|r| r.config_dir == dir)?;
    let email = crate::proxy::creds::any_slot_email(&rec.config_dir);
    let signed_in = crate::proxy::has_login(paths, tool, &rec.config_dir);
    Some((rec.name, email, signed_in))
}

/// The plan the login in a slot's dir names.
fn slot_plan(paths: &Paths, tool: &str, dir: &std::path::Path) -> Option<String> {
    if tool == "claude-code" {
        return crate::claude_authority::credential(paths, dir)
            .ok()
            .and_then(|c| adapters::claude::plan_label(c.bytes()));
    }
    let at = paths.try_with_tool_dir(tool, dir)?;
    adapters::by_name(tool)?.identity(&at).ok().flatten()?.tier
}

/// The plan of the slot the pointer names.
fn slot_active_plan(paths: &Paths, tool: &str) -> Option<String> {
    let dir = crate::slots::Slots::open_for(paths, tool)
        .ok()?
        .default_dir()?;
    slot_plan(paths, tool, &dir)
}

/// How a screen should describe the account a pointer names.
///
/// Three states, not two: signed in with a readable email, signed in but the
/// email cannot be read, and not signed in at all. Collapsing the last two into
/// "login unreadable in the slot" told somebody with an empty slot directory to
/// go looking for a damaged file.
fn slot_who(name: &str, email: Option<String>, signed_in: bool, tool: &str) -> String {
    match (signed_in, email) {
        (true, Some(e)) => e,
        (true, None) => "signed in, email unreadable in the slot".into(),
        (false, _) => format!(
            "selected but not signed in - `swapdex run {}{}` signs it in",
            crate::util::shell_word(name),
            tool_flag(tool)
        ),
    }
}

/// The profile whose login sits in the tool's OWN config dir, when that is not
/// the one the pointer names.
///
/// Both are true at once and they answer different questions: the pointer says
/// who swapdex serves, the tool's dir says who an unshimmed launch would use.
/// Reporting only the first hides exactly the state this returns.
pub(crate) fn tool_dir_disagrees(
    store: &Store,
    paths: &Paths,
    tool: &str,
    pointed_at: &str,
) -> Option<String> {
    // With the shim first on PATH a plain launch follows the pointer, so the
    // login left in the tool's own dir is not what launches.
    if matches!(
        crate::shim::resolved_on_path(tool_binary(tool)),
        Some((_, true))
    ) {
        return None;
    }
    let adapter = adapters::all().into_iter().find(|a| a.name() == tool)?;
    let id = adapter.identity(paths).ok().flatten()?;
    let live = matched_profile_name(store, tool, &id.account_id)?;
    (live != pointed_at).then_some(live)
}

/// Pad-or-truncate to `w` DISPLAY columns (CJK chars occupy two; counting
/// chars would shear the table); a longer value ends in one '…'.
fn fit(s: &str, w: usize) -> String {
    use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
    let n = UnicodeWidthStr::width(s);
    if n <= w {
        let mut out = String::from(s);
        out.extend(std::iter::repeat_n(' ', w - n));
        return out;
    }
    let mut out = String::new();
    let mut used = 0usize;
    for c in s.chars() {
        let cw = UnicodeWidthChar::width(c).unwrap_or(0);
        if used + cw > w.saturating_sub(1) {
            break;
        }
        out.push(c);
        used += cw;
    }
    out.push('…');
    // Pad if the truncation landed a column short (a wide char didn't fit).
    out.extend(std::iter::repeat_n(' ', w.saturating_sub(used + 1)));
    out
}

/// The account column: email if known, else just the tier (never a stray
/// leading-space " [tier]").
fn identity_column(email: Option<String>, tier: Option<String>) -> String {
    match (email.filter(|e| !e.is_empty()), tier) {
        (Some(e), Some(t)) => format!("{e} [{t}]"),
        (Some(e), None) => e,
        (None, Some(t)) => format!("[{t}]"),
        (None, None) => String::new(),
    }
}

/// Every account a switch can name: saved snapshots and registered slots in one
/// sorted list, plus the directory each slot lives in and the registries that
/// would not parse.
///
/// Slots are switchable too, and on a machine whose accounts live as slots they
/// are the only accounts there are. `ls` and the dashboard each learned that
/// separately and the numbered menu was left behind; one merge so they cannot
/// drift again. An unparseable registry is reported, not counted as empty.
pub(crate) fn merged_accounts(
    paths: &Paths,
    store: &Store,
) -> (
    Vec<crate::store::ProfileInfo>,
    std::collections::HashMap<String, std::path::PathBuf>,
    Vec<&'static str>,
) {
    let mut profiles = store.list();
    let mut slot_dirs: std::collections::HashMap<String, std::path::PathBuf> =
        std::collections::HashMap::new();
    let mut unreadable: Vec<&'static str> = Vec::new();
    for tool in crate::adapters::names() {
        let Ok(sl) = crate::slots::Slots::open_for(paths, tool) else {
            unreadable.push(tool);
            continue;
        };
        for r in sl.list() {
            match profiles.iter_mut().find(|p| p.name == r.name) {
                Some(p) => {
                    if !p.tools.iter().any(|t| t == tool) {
                        p.tools.push(tool.to_string());
                    }
                }
                None => profiles.push(crate::store::ProfileInfo {
                    name: r.name.clone(),
                    tools: vec![tool.to_string()],
                }),
            }
            // Remember where this slot lives, so a row with no snapshot can
            // still say whose login it is - the slot's own .claude.json knows,
            // and an empty name column left switching unverifiable.
            slot_dirs
                .entry(r.name.clone())
                .or_insert_with(|| r.config_dir.clone());
        }
    }
    profiles.sort_by(|a, b| a.name.cmp(&b.name));
    (profiles, slot_dirs, unreadable)
}

pub fn ls(paths: &Paths, json: bool, names: bool) -> Result<i32> {
    let store = Store::open(paths)?;
    let active = active_by_tool(&store, paths);
    let active_tools_for = |name: &str| -> Vec<&'static str> {
        active
            .iter()
            .filter(|(_, n)| n == name)
            .map(|(t, _)| *t)
            .collect()
    };

    let (profiles, _, unreadable_registry) = merged_accounts(paths, &store);
    if names {
        // The SAME accounts the listing shows, slot accounts included: this is
        // the form written for scripts and tab-completion, and it printed only
        // `store.list()` - so a name `use` accepts, and `ls` displays, could not
        // be completed. Every account `swapdex run <name>` makes is that shape.
        let mut out: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
        out.sort_unstable();
        for n in out {
            println!("{n}");
        }
        return Ok(0);
    }
    // Before the `--json` branch, not after it: that branch returns, so the
    // machine-readable listing was the one form that never said it was
    // incomplete - and every row carries `"warning": null`, which reads as
    // "nothing wrong". stderr, so stdout stays a parseable array.
    // A name that means two accounts: the row is built from the profile while
    // `use` selects the slot. swapdex already reports the harmless direction
    // (same account, two names) and said nothing about this one.
    let mut crossed: Vec<String> = Vec::new();
    let mut crossed_names = std::collections::HashSet::new();
    let mut crossed_tools = std::collections::HashSet::new();
    if let Ok(st) = Store::open(paths) {
        for tool in crate::adapters::names() {
            if let Ok(sl) = crate::slots::Slots::open_for(paths, tool) {
                for r in sl.list() {
                    let p_id = profile_account_id(&st, &r.name, tool);
                    let s_id = slot_account_id_for(tool, &r.config_dir);
                    if name_means_two_accounts(p_id.as_deref(), s_id.as_deref()) {
                        crossed.push(format!("{} ({tool})", r.name));
                        crossed_names.insert(r.name.clone());
                        crossed_tools.insert((r.name.clone(), tool));
                    }
                }
            }
        }
    }
    if !crossed.is_empty() {
        eprintln!(
            "swapdex: {} names a saved profile AND a slot holding a DIFFERENT \
             account. For that tool, listing and selection use the slot's identity. \
             `swapdex slots` shows which directory each one is.",
            crossed.join(", ")
        );
    }
    if !unreadable_registry.is_empty() {
        eprintln!(
            "swapdex: the account registry could not be read ({}) - \
             ~/.local/share/swapdex/slots.json is damaged, so accounts are missing \
             from this listing. The slot directories still hold their logins; \
             restore the file from a backup or re-register with `swapdex adopt`.",
            unreadable_registry.join(", ")
        );
    }
    let summary_for = |p: &crate::store::ProfileInfo| {
        let (_, _, marker) = profile_summary(&store, &p.name, &p.tools);
        let mut health = account_health(paths, &p.name, &p.tools, marker, now_ms());
        // `ls` says all of it, including what does not stop the account serving.
        health.warning = match (health.warning.take(), health.note.take()) {
            (Some(warning), Some(note)) => Some(format!("{warning}, {note}")),
            (warning, note) => warning.or(note),
        };
        // Legacy ls rows aggregate providers. Keep their displayed email and
        // tier together under one primary provider (adapter order), never an
        // arbitrary same-name directory from another tool.
        let primary = adapters::names()
            .into_iter()
            .find(|tool| p.tools.iter().any(|held| held == tool));
        let (mut email, mut tier) = primary
            .and_then(|tool| profile_detail(&store, &p.name, tool))
            .map(|(email, tier, _)| (email, tier))
            .unwrap_or_default();
        if let Some(tool) = primary {
            if let Some(slot) = crate::slots::Slots::open_for(paths, tool)
                .ok()
                .and_then(|slots| slots.get(&p.name))
            {
                email = match tool {
                    "claude-code" => crate::proxy::creds::slot_email(&slot.config_dir),
                    "codex" => codex_slot_email(&slot.config_dir),
                    _ => paths
                        .try_with_tool_dir(tool, &slot.config_dir)
                        .and_then(|at| adapters::by_name(tool)?.identity(&at).ok().flatten())
                        .and_then(|identity| identity.email),
                };
            }
            if crossed_tools.contains(&(p.name.clone(), tool)) {
                // The saved profile's plan describes a different account.
                tier = None;
            }
            // A slot's own login names its plan now; the saved copy's can be
            // months old, and a slot need not have a saved copy at all.
            if let Some(plan) = crate::slots::Slots::open_for(paths, tool)
                .ok()
                .and_then(|slots| slots.get(&p.name))
                .and_then(|slot| slot_plan(paths, tool, &slot.config_dir))
            {
                tier = Some(plan);
            }
        };
        if crossed_names.contains(&p.name) {
            let conflict =
                "saved profile and slot hold different accounts; selection uses that tool's slot";
            health.warning = Some(match health.warning {
                Some(warning) => format!("{warning}, {conflict}"),
                None => conflict.to_string(),
            });
        }
        (email, tier, health)
    };
    if json {
        let rows: Vec<Value> = profiles
            .iter()
            .map(|p| {
                let (email, tier, health) = summary_for(p);
                serde_json::json!({
                    "name": p.name,
                    "tools": p.tools,
                    "active_tools": active_tools_for(&p.name),
                    // Settable from the CLI, so readable from it: a script that
                    // can pause an account and not see that it is paused has
                    // half an interface.
                    "paused": crate::settings::load(paths).is_disabled(&p.name),
                    "email": email,
                    "tier": tier,
                    "warning": health.warning,
                    "note": health.unseen,
                    "refresh_rejected_at_ms": health.refresh_rejected_at_ms,
                    "renewal_owner": health.renewal_owner,
                })
            })
            .collect();
        println!("{}", serde_json::to_string(&rows)?);
        return Ok(0);
    }
    if profiles.is_empty() {
        if unreadable_registry.is_empty() {
            println!("No accounts saved yet.");
            println!("  guided setup:  swapdex setup");
            println!("  or add one:    swapdex login <name>");
        }
        return Ok(0);
    }
    // Two-pass so columns fit the actual content (with a sane cap).
    struct Row {
        name: String,
        ident: String,
        tools: String,
        warn: Option<String>,
        active: bool,
        /// Set when this row is the account PAYING and a different one holds
        /// the login. `serve` said "turns -> rnd" and the list starred another
        /// name, so the switch read as not having taken.
        /// The tools this account pays for, each marked on its own row.
        pays_for: Vec<&'static str>,
    }
    // Same resolution the proxy performs, so what this screen claims and what
    // the proxy does cannot drift apart.
    // Ask EVERY tool who pays. Asking Claude's registry alone meant serving a
    // Codex account moved the turns and the listing marked nobody - the same
    // "the switch did nothing" appearance fixed for Claude in 0.80.0.
    let payers: Vec<(&str, Option<String>)> = crate::adapters::names()
        .into_iter()
        .map(|t| (t, active_slot_name(paths, t)))
        .collect();
    // A selected account with no login cannot pay. Managed requests now fail
    // explicitly; selection alone must not imply it served a request.
    let payer_login = |tool: &str, who: &str| {
        crate::slots::Slots::open_for(paths, tool).is_ok_and(|s| {
            s.get(who)
                .is_some_and(|r| crate::proxy::has_login(paths, tool, &r.config_dir))
        })
    };
    let rows: Vec<Row> = profiles
        .iter()
        .map(|p| {
            let (email, tier, health) = summary_for(p);
            let at = active_tools_for(&p.name);
            let tools = p
                .tools
                .iter()
                .map(|t| {
                    if at.contains(&t.as_str()) {
                        format!("{t}*")
                    } else {
                        t.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            Row {
                pays_for: payers
                    .iter()
                    .filter(|(_, who)| who.as_deref() == Some(p.name.as_str()))
                    .map(|(t, _)| *t)
                    .collect(),
                name: p.name.clone(),
                ident: identity_column(email, tier),
                tools,
                warn: [health.warning, health.unseen]
                    .into_iter()
                    .flatten()
                    .reduce(|warning, unseen| format!("{warning}, {unseen}")),
                active: !at.is_empty(),
            }
        })
        .collect();
    // Widths in CHARS (not bytes - non-ASCII names must not shear the table),
    // and content longer than the cap is truncated with '…' so one long row
    // cannot un-align every other. Full values stay available in `ls --json`.
    let name_w = rows
        .iter()
        .map(|r| unicode_width::UnicodeWidthStr::width(r.name.as_str()))
        .max()
        .unwrap_or(4)
        .clamp(4, 24);
    let ident_w = rows
        .iter()
        .map(|r| unicode_width::UnicodeWidthStr::width(r.ident.as_str()))
        .max()
        .unwrap_or(0)
        .clamp(0, 40);
    let mut saw_refreshable = false;
    let mut saw_unreadable = false;
    // Which tools are stale, and which of that account's tools still serve.
    // A lone marker reads as "this account is broken" when the others work.
    let mut stale_tools: Vec<String> = Vec::new();
    let mut healthy_tools: Vec<String> = Vec::new();
    // Each stale copy by account, so the note can name the command for it.
    let mut resave: Vec<(String, String)> = Vec::new();
    // A stale copy of an account a slot holds: re-saving only mints another
    // copy for the slot's next renewal to retire.
    let copy_of = copies_of_slots(paths, &store);
    let mut drop_copies: Vec<(String, String, String)> = Vec::new();
    // Who the user has taken out of rotation; the proxy reads the same file.
    let cfg = crate::settings::load(paths);
    for r in &rows {
        let mark = if r.active { "* " } else { "  " };
        let warn = r
            .warn
            .as_deref()
            .map(|m| format!("  ({m})"))
            .unwrap_or_default();
        saw_unreadable |= r.warn.as_deref() == Some("unreadable");
        // The note now names the tool ("gemini stale"), so match on the
        // word rather than the whole string.
        saw_refreshable |= r
            .warn
            .as_deref()
            .is_some_and(|w| w.contains("expired") || w.contains("stale"));
        if let Some(w) = r.warn.as_deref() {
            for t in r.tools.split(',').map(|t| t.trim().trim_end_matches('*')) {
                if t.is_empty() {
                    continue;
                }
                // The note already names the tools ("gemini stale"), so it is
                // the authority on which side each one falls. Only an expired
                // or stale copy is re-saved; a refused login needs a sign-in,
                // which its own note says, and a deferred one is still fine.
                let notes: Vec<&str> = w
                    .split(", ")
                    .filter(|note| note.split_whitespace().next() == Some(t))
                    .collect();
                let lapsed = notes
                    .iter()
                    .any(|note| note.contains("expired") || note.contains("stale"));
                if lapsed {
                    if let Some(slot) = copy_of.get(&(r.name.clone(), t.to_string())) {
                        if !drop_copies.iter().any(|(n, x, _)| n == &r.name && x == t) {
                            drop_copies.push((r.name.clone(), t.to_string(), slot.clone()));
                        }
                        continue;
                    }
                }
                if lapsed && !resave.iter().any(|(n, x)| n == &r.name && x == t) {
                    resave.push((r.name.clone(), t.to_string()));
                }
                let bucket = if lapsed {
                    &mut stale_tools
                } else if notes.is_empty() {
                    &mut healthy_tools
                } else {
                    continue;
                };
                if !bucket.iter().any(|x| x == t) {
                    bucket.push(t.to_string());
                }
            }
        }
        // The paying account is named on its own row: `serve` moved the turns
        // there, and without this the list starred a different name and the
        // switch read as not having taken.
        // Every tool's payer is marked on its own row. Only one name used to
        // be marked, Claude's winning, so the Codex payer went unmarked on
        // exactly the machines that use both. A Claude-only payer keeps the
        // words it always had.
        let pays = if r.pays_for.is_empty() {
            String::new()
        } else {
            let mut notes: Vec<&str> = if r.pays_for == ["claude-code"] {
                Vec::new()
            } else {
                r.pays_for.clone()
            };
            // Same words `payer_line` uses, so the two screens cannot drift.
            if r.pays_for.iter().any(|t| !payer_login(t, &r.name)) {
                notes.push("no login");
            }
            if notes.is_empty() {
                "  <- pays".to_string()
            } else {
                format!("  <- pays ({})", notes.join(", "))
            }
        };
        // Being out of rotation is a thing somebody chose, and the screen that
        // lists accounts is where they would look to check. It was settable and
        // visible only inside the picker, so a paused account read here as an
        // ordinary one the proxy simply never reached.
        // Named, because this row can also say `<- pays` and carry the active
        // mark: what is paused is the proxy's own picking, not the account.
        let paused = if cfg.is_disabled(&r.name) {
            "  (rotation paused)"
        } else {
            ""
        };
        println!(
            "{mark}{} {} [{}]{warn}{pays}{paused}",
            fit(&r.name, name_w),
            fit(&r.ident, ident_w),
            r.tools
        );
    }
    for (name, tool, slot) in &drop_copies {
        println!(
            "  ({name}'s {tool} copy is the account slot '{slot}' keeps current - re-saving \
             it makes another copy to go stale; `swapdex rm {} --tool {}` drops it)",
            crate::util::shell_word(name),
            pretty_tool_flag(tool)
        );
    }
    if saw_refreshable && !(stale_tools.is_empty() && !drop_copies.is_empty()) {
        let stale: Vec<&str> = stale_tools.iter().map(String::as_str).collect();
        let healthy: Vec<&str> = healthy_tools.iter().map(String::as_str).collect();
        let pairs: Vec<(&str, &str)> = resave
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .collect();
        let hint = stale_hint(&stale, &healthy, &pairs);
        if hint.is_empty() {
            println!(
                "  (expired/stale: run that tool once and sign in - re-saving the profile \
                 cannot refresh a login that has already lapsed)"
            );
        } else {
            println!("{hint}");
        }
    }
    if saw_unreadable {
        println!(
            "  (unreadable: the saved snapshot is corrupt - log in to that account and \
             re-save it with `swapdex add <name> --update`)"
        );
    }
    if active
        .iter()
        .map(|(_, n)| n)
        .collect::<std::collections::HashSet<_>>()
        .len()
        > 1
    {
        println!("  (* marks the active account per tool)");
    }
    // The mark follows the pointer, so a login left behind in the tool's own
    // config dir would otherwise be invisible - and it is the one an unshimmed
    // launch still lands on. Saying both is the only honest answer here.
    for (tool, pointed_at) in &active {
        // Only the pointer can disagree with the tool's dir. Without one the
        // mark was READ from that dir, so comparing the two compares a value
        // with itself - and, since each side reads the file separately, a tool
        // rewriting it mid-listing made that self-comparison briefly fail.
        if slot_default_name(paths, tool).is_none() {
            continue;
        }
        if let Some(live) = tool_dir_disagrees(&store, paths, tool, pointed_at) {
            println!(
                "  (a plain `{}` would launch on '{live}', not the account marked here - \
                 run `swapdex shim` so it follows your switches)",
                tool_binary(tool)
            );
        }
    }
    Ok(0)
}

/// One compact line for shell prompts / statuslines: `claude:work codex:personal`.
/// The value per tool is the matched profile name, falling back to the email.
/// None when nothing is logged in (or nothing is readable).
/// What to say when `short_line` had nothing to report.
///
/// "Nothing is signed in" and "the logins cannot be read from here" are
/// different news, and a blank line says neither. A locked macOS Keychain over
/// SSH produces the second, and reporting it as the first is how a working
/// account gets called signed out.
fn absence_reason(any_unreadable: bool) -> &'static str {
    if any_unreadable {
        "logins unreadable from this shell"
    } else {
        "not signed in to any tool"
    }
}

pub fn short_line(paths: &Paths) -> Option<String> {
    let store = Store::open(paths).ok()?;
    let parts: Vec<String> = adapters::all()
        .iter()
        .filter_map(|a| {
            if crate::slots::Slots::open_for(paths, a.name())
                .is_ok_and(|slots| slots.serving_is_off())
            {
                return None;
            }
            let tool = match a.name() {
                "claude-code" => "claude",
                t => t,
            };
            // The pointer wherever there is one: this line goes in a prompt,
            // and a prompt naming the account swapdex is not serving is worse
            // than no line at all.
            // Only when that slot holds a login. The pointer governs a shimmed
            // launch, so an empty slot means swapdex has nothing to serve for
            // this tool - and naming it anyway is the case the line above warns
            // about, with the contract ("None when nothing is logged in")
            // broken on top.
            match slot_active_login(paths, a.name()) {
                Some((name, _, true)) => return Some(format!("{tool}:{name}")),
                Some((_, _, false)) => return None,
                None => {}
            }
            let id = a.identity(paths).ok().flatten()?;
            let who = matched_profile_name(&store, a.name(), &id.account_id)
                .or(id.email)
                .unwrap_or_else(|| "?".into());
            Some(format!("{tool}:{who}"))
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

pub fn status(paths: &Paths, json: bool, short: bool) -> Result<i32> {
    if short {
        println!(
            "{}",
            short_line(paths).unwrap_or_else(|| {
                let unreadable = adapters::all().iter().any(|a| a.identity(paths).is_err());
                absence_reason(unreadable).to_string()
            })
        );
        return Ok(0);
    }
    let store = Store::open(paths)?;
    if json {
        let rows: Vec<Value> = adapters::all()
            .iter()
            .map(|adapter| {
                let tool = adapter.name();
                // Stable shape: every key present on every row, null when
                // unknown, so `jq .[].email` never needs guards.
                if let Some((name, email, signed_in)) = slot_active_login(paths, tool) {
                    // `logged_in` follows the credential, not the pointer - an
                    // empty slot is selected, not signed in.
                    let tier = slot_active_plan(paths, tool);
                    return serde_json::json!({
                        "tool": tool, "logged_in": signed_in, "unreadable": false,
                        "email": email, "tier": tier, "profile": name, "expired": null,
                    });
                }
                match adapter.identity(paths) {
                    Err(_) => serde_json::json!({
                        "tool": tool, "logged_in": false, "unreadable": true,
                        "email": null, "tier": null, "profile": null, "expired": null,
                    }),
                    Ok(None) => serde_json::json!({
                        "tool": tool, "logged_in": false, "unreadable": false,
                        "email": null, "tier": null, "profile": null, "expired": null,
                    }),
                    Ok(Some(id)) => serde_json::json!({
                        "tool": tool,
                        "logged_in": true,
                        "unreadable": false,
                        "email": id.email,
                        "tier": id.tier,
                        "profile": matched_profile_name(&store, tool, &id.account_id),
                        "expired": login_is_ancient(id.expires_at, now_ms()),
                    }),
                }
            })
            .collect();
        println!("{}", serde_json::to_string(&rows)?);
        return Ok(0);
    }
    for adapter in adapters::all() {
        let tool = adapter.name();
        if let Some((name, email, signed_in)) = slot_active_login(paths, tool) {
            let who = with_plan(slot_who(&name, email, signed_in, tool), paths, tool);
            println!("{tool}: {who} (profile '{name}')");
            // The abandoned login is the one an unshimmed launch still uses, so
            // it belongs on the screen that claims to say who is active.
            if let Some(live) = tool_dir_disagrees(&store, paths, tool, &name) {
                println!(
                    "  (a plain `{}` would launch on '{live}' instead - `swapdex shim` \
                     makes it follow your switches)",
                    tool_binary(tool)
                );
            }
            continue;
        }
        match adapter.identity(paths) {
            Err(_) => println!(
                "{tool}: login file unreadable - `swapdex use <profile>` can replace it \
                 (or log in again in the tool)"
            ),
            Ok(None) => match macos_keychain_note(paths, tool) {
                Some(note) => println!("{tool}: not manageable - {note}"),
                None => println!("{tool}: not logged in"),
            },
            Ok(Some(id)) => {
                let name = matched_profile_name(&store, tool, &id.account_id);
                let saved = match &name {
                    Some(n) => format!("profile '{n}'"),
                    // Named per tool: `add` with no `--tool` saves every tool.
                    None => format!(
                        "not saved - run `swapdex add <name> --tool {}`",
                        add_tool_value(tool)
                    ),
                };
                let exp = expiry_note(id.expires_at, tool);
                println!("{tool}: {} ({saved}){exp}", identity_line(&id));
            }
        }
    }
    // A1: warn about the world-readable .claude.json (holds account PII).
    if let Ok(meta) = std::fs::metadata(paths.claude_config_json()) {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            println!(
                "note: {} is group/world-readable (holds your account email/org); `chmod 600` it",
                crate::util::redact_path(&paths.claude_config_json().display().to_string())
            );
        }
    }
    // Ecosystem: best-effort session count grouped by account (session_link).
    if let Some(line) = crate::session_link::status_line(paths) {
        println!("{line}");
    }
    Ok(0)
}

/// `proxy --usage-port` - the TLS port Codex's `chatgpt_base_url` should name,
/// read from the live proxy's marker. Silent and non-zero when there is none, so
/// the shim leaves Codex's usage reads alone rather than point them at nothing.
pub fn proxy_usage_port(paths: &Paths, sel: Option<ToolSel>) -> Result<i32> {
    match crate::proxy::usage_port_for(paths, single_tool(sel, "proxy")?) {
        Some(port) => {
            println!("{port}");
            Ok(0)
        }
        None => Ok(1),
    }
}

/// `proxy` - run proxy mode in the foreground. Claude Code pointed at it
/// (`ANTHROPIC_BASE_URL`) gets its account chosen per request, so a RUNNING
/// conversation can change accounts without a restart or a resume.
#[allow(clippy::too_many_arguments)]
pub fn proxy(
    paths: &Paths,
    port: u16,
    account: Option<String>,
    sel: Option<ToolSel>,
    auto: bool,
    no_auto: bool,
    ensure: bool,
    threshold: Option<f64>,
    after: Option<i32>,
) -> Result<i32> {
    // Refuse where the relay does not exist, rather than starting a Claude proxy
    // under another tool's name and port.
    let tool = single_tool(sel, "proxy")?;
    if !crate::proxy::carries(tool) {
        eprintln!("{}", crate::proxy::cannot_carry(tool));
        return Ok(2);
    }
    if threshold.is_some_and(|value| !crate::settings::valid_threshold(value)) {
        eprintln!("swapdex: --threshold expects a finite fraction greater than 0 and at most 1");
        return Ok(2);
    }
    if ensure {
        return proxy_ensure(paths, port, tool);
    }
    // A flag decides THIS run; no flag means "whatever the setting says", and the
    // proxy re-reads that on every request - so `swapdex auto on` reaches one that
    // is already running rather than waiting for a restart nobody performs.
    let auto = match (auto, no_auto) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    };
    // A threshold means "step off before the wall", which needs one usage read per
    // account; opt-in, so the proxy originates no traffic unless asked.
    let threshold_pinned = threshold.is_some();
    let opts = crate::proxy::Opts {
        port,
        account,
        tool: single_tool(sel, "proxy")?.to_string(),
        auto,
        threshold,
        threshold_pinned,
        after,
    };
    crate::proxy::serve(paths, &opts)?;
    // The serve loop has no exit of its own, so reaching here means something
    // ended it. A supervised proxy that exits 0 is restarted in silence -
    // systemd logs nothing for a clean exit - and this one did that twice in
    // six seconds with no record anywhere of why. Leave one.
    println!("  the proxy stopped serving and is exiting; nothing asked it to");
    std::io::Write::flush(&mut std::io::stdout()).ok();
    Ok(0)
}

/// The port `swapdex proxy` listens on unless told otherwise. Codex's proxy
/// takes the next one, so both tools' shims can start their own.
pub const DEFAULT_PROXY_PORT: u16 = 8787;

/// The port a tool's proxy binds when nobody names one. Codex takes the next
/// port so both can run at once - the rule `proxy --ensure` has always applied,
/// now stated once so anything else writing a proxy invocation agrees with it.
/// One port per tool. Two proxies cannot share one, and the port is written
/// into the service unit - gemini and antigravity both used to take Claude's.
pub fn default_port_for(tool: &str) -> u16 {
    match tool {
        "codex" => DEFAULT_PROXY_PORT + 1,
        "gemini" => DEFAULT_PROXY_PORT + 2,
        "antigravity" => DEFAULT_PROXY_PORT + 3,
        _ => DEFAULT_PROXY_PORT,
    }
}

/// `proxy --ensure` - print the port of a live proxy, starting one in the
/// background if there is none. This is what lets a plain `claude` (through the
/// shim) get proxy mode without the user running or remembering anything. The
/// private passthrough exit is reserved for a checked direct route; all other
/// failures stop the shim before the native client can use another login.
fn proxy_ensure(paths: &Paths, port: u16, tool: &str) -> Result<i32> {
    // A hermetic root is a sandbox, and the proxy is deliberately DETACHED so it
    // outlives the shell that asked for it. Under a temporary store that is wrong
    // twice: the daemon outlives the store it was pointed at, and it keeps the
    // port - so a run leaves a listener on 127.0.0.1 answering for a directory
    // that no longer exists. One was found still bound hours after its store had
    // been deleted.
    // Two proxies cannot share a port. Codex takes the next one, so the shim for
    // either tool can start its own without asking the user to pick.
    // Every shimmed launch comes through here, which makes it the one place an
    // upgrade can reach the launcher itself. Best effort: a shim that cannot be
    // rewritten still launches, as it did before.
    let _ = crate::shim::refresh_if_stale(paths, tool);
    let startup = crate::slots::proxy_startup_route(paths, tool)?;
    if startup == crate::slots::ProxyStartupRoute::Unmanaged {
        return Ok(crate::shim::PROXY_PASSTHROUGH_EXIT_STATUS);
    }

    let mut port = if tool == "codex" && port == DEFAULT_PROXY_PORT {
        port + 1
    } else {
        port
    };
    let mut leaving = None;
    let mut usage = None;
    let mut replaced = false;
    // The marker can name one that is gone, or a process that has its pid since.
    let named = || {
        let proxy = |(pid, _, _): &(i32, u16, String)| crate::proxy::is_a_proxy(*pid);
        crate::proxy::running_proxy_for(paths, tool).filter(proxy)
    };
    // One that is pinned to an account goes on in its older build: replaced by one that is
    // not, its clients would be paid for by another account.
    let good = |(_, _, build): &(i32, u16, String)| {
        *build == crate::proxy::build_id() || crate::proxy::marker_is_pinned(paths, tool)
    };
    if let Some((_, running, _)) = named().filter(good) {
        println!("{running}");
        return Ok(0);
    }
    // One launch at a time from here. Two that replace the same proxy get into each other's
    // way, and ask it twice to stop. Not with the service: its supervisor holds the port,
    // which a launch is given at once, while another one waits for a restart.
    let service = crate::service::unit_path(paths, tool).exists();
    let _turn = (!service).then(|| crate::proxy::one_launch_at_a_time(paths, tool));
    let mut known = named();
    if known.is_none() {
        // Nobody is named, but the port may be held all the same.
        match crate::proxy::who_has(paths, tool, port) {
            Some(crate::proxy::Has::Serves) => known = named(),
            // `service install` may wait for it, and the supervisor is to have the port then.
            // Asked anew: its units can have been written while this launch had to wait.
            Some(crate::proxy::Has::Finishes {
                for_an_update: false,
                ..
            }) if crate::service::unit_path(paths, tool).exists() => {}
            Some(crate::proxy::Has::Finishes {
                port: from,
                pid,
                usage: usage_was,
                for_an_update,
            }) => {
                port = from;
                usage = usage_was;
                leaving = Some(pid);
                replaced = for_an_update;
            }
            // Without switching a launch goes straight to the provider, whoever has it.
            Some(crate::proxy::Has::Pinned)
                if startup == crate::slots::ProxyStartupRoute::ExplicitPassthrough => {}
            Some(crate::proxy::Has::Pinned) => {
                eprintln!(
                    "swapdex: port {port} is held by a proxy that serves one account only \
                     (`swapdex proxy --account`). End that one, or run it on another port"
                );
                return Ok(1);
            }
            None => {}
        }
    }
    if let Some(found) = known {
        if good(&found) {
            println!("{}", found.1);
            return Ok(0);
        }
        let (pid, running, _) = found;
        replaced = true;
        usage = crate::proxy::usage_port_for(paths, tool);
        // Read before it goes: one that is itself still waiting for the port
        // has never had it.
        let ahead = crate::proxy::waiting_for(paths, tool);
        // A proxy from an older build is still answering: updating swapdex does
        // not update what is already running, so a fix can be installed, verified,
        // and still not be what serves the next request. Replace it on the SAME
        // port, because sessions already point at that port and would otherwise
        // be left talking to nothing.
        //
        // Through the supervisor when one owns it. Signalling a supervised proxy
        // makes the supervisor count a crash and wait out its restart delay -
        // five seconds on systemd - so every routine upgrade both dropped the
        // request in flight and added one to the restart count that `service
        // status` now reports as "it is not staying up". The supervisor's own
        // restart is orderly and immediate; the signal stays as the fallback,
        // because leaving a stale proxy serving is worse than either.
        // paths.home(), never dirs::home_dir(): under a test root the latter
        // still points at the real home, and asking the supervisor there
        // restarts the developer's own proxy from inside a sandboxed run.
        let restarted = {
            // It waits for the old one to finish what it is streaming.
            let (done, waits) = std::sync::mpsc::channel::<()>();
            std::thread::spawn(move || {
                let over = std::time::Duration::from_secs(2);
                if waits.recv_timeout(over) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                    eprintln!(
                        "swapdex: updated - waiting for the running proxy to finish its \
                         answers, up to a minute"
                    );
                }
            });
            let restarted = crate::service::restart_via_supervisor(Some(paths.home()), tool);
            drop(done);
            restarted
        };
        if let Err(why) = restarted {
            // Say it. The fallback is worse for the user - a five second gap
            // and a crash on the supervisor's record - so a machine that takes
            // it every time must not look like one that never does. Without a
            // service it is the only way, and nothing to tell at each update.
            if crate::service::unit_path(paths, tool).exists() {
                eprintln!("swapdex: replacing the proxy by signal instead ({why})");
            }
            crate::proxy::mark_for_update(paths, tool, pid, running);
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        // Two endings, and starting a proxy on the wrong one is how a pair of
        // them would displace each other for as long as the machine is on: the
        // supervisor puts the current build back (use it, start nothing), or
        // the old proxy simply goes (start one below).
        for _ in 0..60 {
            match crate::proxy::running_proxy_for(paths, tool) {
                None => break,
                // Another one has been started by hand. The open sessions are on this port.
                Some((_, p, _)) if p != running => break,
                Some((_, p, b)) if b == crate::proxy::build_id() => {
                    println!("{p}");
                    return Ok(0);
                }
                _ => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
        }
        port = running;
        // It takes its marker down at once but keeps the port until it has
        // finished the responses it is streaming, for up to a minute. The next
        // one has to know what it is waiting for.
        leaving = ahead.or(Some(pid)).filter(|p| crate::proxy::is_running(*p));
    }
    // A live proxy keeps explicit passthrough switchable: `serve <account>` can
    // move the next turn of the same session back onto a managed payer. Without
    // one, `off` intentionally authorizes the native client's own route and must
    // not start a new background service merely to pass traffic through. One that has
    // been stopped just now had sessions on it.
    if startup == crate::slots::ProxyStartupRoute::ExplicitPassthrough && !replaced {
        return Ok(crate::shim::PROXY_PASSTHROUGH_EXIT_STATUS);
    }
    // The service's supervisor holds the port and starts the proxy on the
    // first connection. A proxy started here could not bind it, and taking
    // the port over would stop the service's proxy instead. Only a socket that
    // answers counts: unit files alone do not mean the supervisor loaded them.
    if let Some(held) = crate::service::held_port(paths.home(), tool) {
        let real = crate::service::manages_the_real_machine(paths);
        let answers = || {
            // The one that is leaving still answers on it.
            if leaving.is_some() {
                return real && crate::service::socket_active(tool);
            }
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], held));
            std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500))
                .is_ok()
        };
        if answers() || (real && crate::service::start_socket(tool) && answers()) {
            // Its proxy looks for a login every few seconds, and answers nothing before
            // there is one. What it recorded may be older than the login.
            let signed_in = || {
                crate::slots::Slots::open_for(paths, tool).is_ok_and(|slots| {
                    let mut slots = slots.list().into_iter();
                    slots.any(|r| crate::proxy::login_read(paths, tool, &r.config_dir).is_ok())
                })
            };
            let refusal = crate::proxy::recorded_refusal(paths, tool);
            if let Some(why) = refusal.filter(|_| !signed_in()) {
                eprintln!(
                    "swapdex: the service's proxy does not serve: {}",
                    why.trim()
                );
                return Ok(1);
            }
            println!("{held}");
            return Ok(0);
        }
        eprintln!(
            "swapdex: the service does not say that it listens on {held}; starting a proxy here"
        );
    }
    let Ok(exe) = std::env::current_exe() else {
        return Ok(1);
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("proxy")
        .arg("--port")
        .arg(port.to_string())
        .arg("--tool")
        .arg(tool)
        .stdin(std::process::Stdio::null());
    if let Some(pid) = leaving {
        cmd.arg("--after").arg(pid.to_string());
    }
    if let Some(usage) = usage {
        cmd.env(crate::proxy::USAGE_WAS, usage.to_string());
    }
    // Send its voice to a file rather than /dev/null. Discarding it meant that
    // on a machine where the shim starts the proxy, nothing recorded which
    // account served which turn - and that silence made a real switching bug
    // undiagnosable: three wrong conclusions before the log was added by hand.
    let log = paths.proxy_log(tool);
    let piped = std::fs::create_dir_all(log.parent().unwrap_or(&log))
        .ok()
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log)
                .ok()
        });
    // A log we cannot open must not stop the proxy from starting: being unable
    // to record is bad, being unable to serve is worse.
    match piped.and_then(|f| f.try_clone().ok().map(|e| (f, e))) {
        Some((out, err)) => {
            cmd.stdout(std::process::Stdio::from(out))
                .stderr(std::process::Stdio::from(err));
        }
        None => {
            cmd.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }
    }
    // Detach: the proxy must outlive this short-lived helper and the shell that
    // started it, and must never take the terminal (it would fight `claude` for
    // stdin) or die with the session.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    if cmd.spawn().is_err() {
        return Ok(1);
    }
    // Wait briefly for it to announce itself; a proxy that cannot bind must not
    // hang the launch of Claude.
    for _ in 0..40 {
        if let Some((_, p, _)) = named() {
            println!("{p}");
            return Ok(0);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    eprintln!(
        "swapdex: the proxy for port {port} has not come up within two seconds; it says why in {}",
        crate::util::redact_path(&log.display().to_string())
    );
    Ok(1)
}

/// The instructions both assistants get. Kept deliberately small: run one swapdex
/// command and report what happened, so switching accounts does not mean leaving
/// the conversation for another terminal.
/// The switcher's instructions, written for ONE tool. A switcher offered inside
/// Claude that lists Codex accounts (or switches one) is answering a question
/// nobody asked - each assistant should only ever see, and only ever move, its
/// own accounts.
fn slash_body(tool: &str, host: &str) -> String {
    format!(
        "**If arguments were given**, run `swapdex serve $ARGUMENTS --tool {tool}`, then \
         report the result in one line.\n\
         \n\
         **If not**, do not make the user recall account names:\n\
         \n\
         1. Run `swapdex ls` and keep ONLY the accounts tagged `{tool}` - this is {host}, \
         so accounts for other tools are not offered and never switched.\n\
         2. Ask the user to choose one with the AskUserQuestion tool, so they can pick with \
         the arrow keys. One option per account, labelled with the account name, with its \
         email and current state as the description. Put the active one first and say it is \
         active. If there are more accounts than the tool allows, offer the ones not \
         currently active and let the rest come from free text.\n\
         3. Run `swapdex serve <the account they chose> --tool {tool}` and report the \
         result in one line. `serve` is the right verb here: it changes which account \
         pays for the turns and leaves this conversation exactly where it is. `use` \
         would move the store the conversation lives in, which is never what someone \
         asking mid-conversation means.\n\
         \n\
         Report what swapdex printed and nothing beyond it. Its last line says whether \
         anything running actually moved: with a proxy the next turn of THIS session is \
         served by the new account, and without one the change reaches only the next \
         launch while this conversation keeps the account it began with. Do not promise \
         the stronger of the two - a switch announced as live when it was not is worse \
         than no switch, because the work continues on the account the user thinks they \
         left. If the output says the shim is not taking effect, say so and stop.\n"
    )
}

/// `slash` - install the Claude Code slash command, so an account switch can be
/// typed into the conversation instead of another terminal.
/// The Claude Code form: a command file with the frontmatter its picker reads.
fn claude_command_body() -> String {
    format!(
        "---\ndescription: Switch the Claude account serving this session (swapdex)\n---\n\n{}",
        slash_body("claude-code", "Claude Code")
    )
}

/// The Codex form: a skill, with the frontmatter Codex reads.
fn codex_skill_body() -> String {
    format!(
        "---\nname: swap\ndescription: >-\n  Switch the Codex account serving this session \
         (swapdex). Use when the user asks to change accounts, says an account is out of \
         quota, or types /swap.\n---\n\n{}",
        slash_body("codex", "Codex")
    )
}

/// `threshold [<fraction>|off]` - read or set the point at which the proxy steps
/// off an account. A setting rather than a flag because the proxy the shim starts
/// takes no flags, and that is the one doing the work day to day.
pub fn threshold(paths: &Paths, value: Option<&str>) -> Result<i32> {
    let cfg = crate::settings::load(paths);
    let Some(value) = value else {
        match cfg.threshold() {
            Some(t) => println!(
                "stepping off an account at {} used",
                crate::settings::threshold_label(t)
            ),
            None => println!(
                "no threshold - the proxy waits for an account to refuse a turn \
                 (`swapdex threshold 0.9` steps off earlier)"
            ),
        }
        return Ok(0);
    };
    let v = value.trim();
    if v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("none") {
        crate::settings::update(paths, |c| c.proxy_threshold = None)?;
        println!("threshold off - the proxy waits for a refusal before moving");
        return Ok(0);
    }
    // Accept "0.9" and "90%"/"90" alike: both are how people say this.
    let percentage = v.strip_suffix('%');
    let parsed = percentage.unwrap_or(v).parse::<f64>().ok().map(|n| {
        if percentage.is_some() || n > 1.0 {
            n / 100.0
        } else {
            n
        }
    });
    let Some(t) = parsed.filter(|t| crate::settings::valid_threshold(*t)) else {
        eprintln!(
            "swapdex: expected a fraction like 0.9, a percentage like 90%, or `off` - got '{v}'"
        );
        return Ok(2);
    };

    crate::settings::update(paths, |c| c.proxy_threshold = Some(t))?;
    // Report what was just stored, not the value read before the write: `cfg`
    // is the pre-edit snapshot and would print the OLD threshold back.
    println!(
        "stepping off an account at {} used - it hands the session on before \
         being refused",
        crate::settings::threshold_label(t)
    );
    Ok(0)
}

/// `slash` - install the in-conversation switcher for both assistants, so an
/// account change can be typed where you already are rather than in another
/// terminal. Claude Code reads `~/.claude/commands`, Codex reads `~/.codex/skills`.
/// Hand the conversation you were just in to an account that still has room.
///
/// The proxy already moves a RUNNING session between accounts. This is the
/// other case: the turn is over, you are out, and the conversation lives in one
/// account's store. Under swapdex's slot model each account has its own
/// `CLAUDE_CONFIG_DIR` with its own `projects/`, so continuing elsewhere means
/// carrying the transcript across that boundary - which is sessionwiki's job,
/// and why this command orchestrates rather than implements.
///
/// Nothing here is silent. Each step says what it did, and a step that could
/// not run says so rather than letting the next one look like it worked.
/// Make every conversation reachable from every account.
///
/// Slots created before transcripts were shared keep their own `projects/`, so
/// a conversation started on one account is invisible from the others. This
/// carries those conversations into the shared store and points the slot at it.
///
/// Nothing is deleted. The slot's old directory is renamed aside, not removed,
/// because it holds real conversations and a rename is undoable while a delete
/// is not.
/// The files Codex keeps its conversation LIST in, beside the rollout files.
///
/// Sharing `sessions/` shares the transcripts. It does not share the store the
/// picker reads: Codex moved its conversation list into a paginated thread
/// history, so `share-history` reported success while a switched account still
/// opened an empty picker, and a slot that had never run Codex had no store at
/// all. Same defect the Claude side fixed for `projects/` - not lost, but
/// invisible, which for a resume list is the same thing.
const CODEX_THREAD_STORE: &[&str] = &["thread_history_1.sqlite", "session_index.jsonl"];

/// Link one slot's thread store to the shared one, and never over it.
///
/// A slot that already has its own store holds conversations the shared one may
/// not, and replacing it with a link would put them out of reach - the exact
/// harm this command exists to undo. Those are reported and left alone; merging
/// two sqlite stores is not something to do behind someone's back.
fn share_codex_thread_store(
    tool: &str,
    bare: &std::path::Path,
    slot: &std::path::Path,
    name: &str,
    dry_run: bool,
) -> usize {
    if tool != "codex" {
        return 0;
    }
    let mut touched = 0;
    for file in CODEX_THREAD_STORE {
        let src = bare.join(file);
        let own = slot.join(file);
        if !src.exists() {
            continue;
        }
        if std::fs::symlink_metadata(&own).is_ok_and(|m| m.file_type().is_symlink()) {
            continue;
        }
        if own.exists() {
            println!(
                "  {name} - keeps its own {file}; linking would hide the conversations \
                 only it has, so it was left alone"
            );
            continue;
        }
        if !dry_run {
            #[cfg(unix)]
            std::os::unix::fs::symlink(&src, &own).ok();
        }
        println!("  {name} - {file} linked to the shared history");
        touched += 1;
    }
    touched
}

pub fn share_history(paths: &Paths, tool: &str, dry_run: bool) -> Result<i32> {
    let bare = shared_source(paths, tool);
    let dir_name = if tool == "codex" {
        "sessions"
    } else {
        "projects"
    };
    let shared = bare.join(dir_name);

    let slots = crate::slots::Slots::open_for(paths, tool)
        .map(|s| s.list())
        .unwrap_or_default();
    let mut touched = 0;
    if !dry_run {
        let linked = link_missing_shared(paths, tool);
        report_linked(&linked);
        touched += linked.len();
    }
    for r in slots {
        // Before the transcript directory, because a slot whose `sessions` is
        // already a link exits below - and that is exactly the slot whose
        // thread store was never linked, on every machine already repaired.
        touched += share_codex_thread_store(tool, &bare, &r.config_dir, &r.name, dry_run);
        let own = r.config_dir.join(dir_name);
        if own == shared {
            continue;
        }
        if std::fs::symlink_metadata(&own).is_ok_and(|m| m.file_type().is_symlink()) {
            continue; // already shared
        }
        if !own.is_dir() {
            // Never linked and nothing of its own: just point it at the shared
            // store so the next session lands somewhere everyone can see.
            if !dry_run {
                std::fs::create_dir_all(&shared)?;
                #[cfg(unix)]
                std::os::unix::fs::symlink(&shared, &own).ok();
            }
            println!("  {} - linked to the shared history", r.name);
            touched += 1;
            continue;
        }
        let carried = crate::slots::carry_history_into_shared(&own, &shared, dry_run)?;
        println!(
            "  {} - {carried} conversation(s) only it had, carried over",
            r.name
        );
        if !dry_run {
            let aside = r.config_dir.join(format!("{dir_name}.before-sharing"));
            if aside.exists() {
                anyhow::bail!(
                    "{} already has {} - move it away first; nothing was changed for this account",
                    r.name,
                    aside.display()
                );
            }
            std::fs::rename(&own, &aside)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&shared, &own).ok();
            println!("    its old copy kept at {}", aside.display());
        }
        touched += 1;
    }
    if touched == 0 {
        println!("every account already shares its history - nothing to do");
    } else if dry_run {
        println!("(dry run - nothing changed)");
    } else {
        println!("done - every conversation is now reachable from every account");
    }
    Ok(0)
}

pub fn install_slash(paths: &Paths) -> Result<i32> {
    // The dirs belong to the assistants rather than to swapdex's store, but the
    // HOME they hang off is still the one `paths` names: asking `dirs` for it
    // meant a run under `SWAPDEX_ROOT` wrote into the real `~/.claude`, which is
    // the one thing that variable exists to prevent.
    let home = paths.home().to_path_buf();
    let mut installed = 0;

    let claude_dir = home.join(".claude").join("commands");
    match crate::atomic::write_managed(
        &claude_dir.join("swap.md"),
        claude_command_body().as_bytes(),
    ) {
        Ok(()) => {
            println!(
                "Claude Code: /swap  ({})",
                crate::util::redact_path(&claude_dir.join("swap.md").display().to_string())
            );
            installed += 1;
        }
        Err(e) => eprintln!("swapdex: could not install the Claude command: {e}"),
    }

    let codex_dir = home.join(".codex").join("skills").join("swap");
    match crate::atomic::write_managed(&codex_dir.join("SKILL.md"), codex_skill_body().as_bytes()) {
        Ok(()) => {
            println!(
                "Codex:       /swap  ({})",
                crate::util::redact_path(&codex_dir.join("SKILL.md").display().to_string())
            );
            installed += 1;
        }
        Err(e) => eprintln!("swapdex: could not install the Codex skill: {e}"),
    }

    if installed == 0 {
        return Ok(1);
    }
    println!("  type `/swap` to pick an account, or `/swap <name>` to go straight there");
    println!("  shell: `swapdex serve <name> --tool claude` or `--tool codex`");
    Ok(0)
}

/// `auto [on|off]` - read or set auto-continue: whether proxy mode may hand a
/// spent session to another account by itself. Kept as its own setting rather
/// than a flag you must remember, since the whole point is not having to think
/// about accounts.
pub fn auto(paths: &Paths, state: Option<&str>) -> Result<i32> {
    let s = crate::settings::load(paths);
    let Some(state) = state else {
        println!("auto-continue is {}", if s.auto() { "on" } else { "off" });
        return Ok(0);
    };
    let on = match state.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => true,
        "off" | "false" | "no" | "0" => false,
        other => {
            eprintln!("swapdex: expected `on` or `off`, got '{other}'");
            return Ok(2);
        }
    };

    crate::settings::update(paths, |c| c.proxy_auto = Some(on))?;
    println!(
        "auto-continue {}{}",
        if on { "on" } else { "off" },
        if on {
            " - a spent account hands the running session to another one"
        } else {
            " - the proxy stays on the account you chose"
        }
    );
    Ok(0)
}

/// `ui` - a numbered interactive picker: see every profile (active marked from
/// the live login), type a number, switch. Plain Enter cancels. Deliberately
/// stdin-only (no raw-mode/TUI crate pulls a socket library into the graph),
/// and the switch itself goes through the exact same `use` path - a human
/// picking a number IS the explicit `swapdex use <name>`.
pub fn ui(paths: &Paths) -> Result<i32> {
    use std::io::IsTerminal;
    let real_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let tty = real_tty || std::env::var_os("SWAPDEX_ASSUME_TTY").is_some();
    if !tty {
        eprintln!("swapdex: `ui` is interactive and needs a terminal (try `swapdex use <name>`)");
        return Ok(2);
    }
    // A real terminal gets the full-screen picker; the pipe-driven path (tests,
    // SWAPDEX_ASSUME_TTY) keeps the plain numbered prompt below. TERM=dumb /
    // empty (Emacs shell, some CI) cannot render ANSI - crossterm never checks
    // TERM, so we do.
    let dumb = std::env::var("TERM")
        .map(|t| t.is_empty() || t == "dumb")
        .unwrap_or(true);
    if real_tty && !dumb {
        return ui_tui(paths);
    }
    let store = Store::open(paths)?;
    let (profiles, slot_dirs, _) = merged_accounts(paths, &store);
    if profiles.is_empty() {
        println!("No accounts saved yet.");
        println!("  guided setup:  swapdex setup");
        return Ok(0);
    }
    let active = active_by_tool(&store, paths);
    let color = crate::util::color_enabled();
    println!();
    for (i, p) in profiles.iter().enumerate() {
        let (email, tier, marker) = profile_summary(&store, &p.name, &p.tools);
        // A slot-only row has no snapshot to name it; its own config does.
        let email = best_identity(
            email,
            slot_dirs
                .get(&p.name)
                .and_then(|d| crate::proxy::creds::any_slot_email(d)),
        );
        let at: Vec<&str> = active
            .iter()
            .filter(|(_, n)| n == &p.name)
            .map(|(t, _)| *t)
            .collect();
        let star = if at.is_empty() { "  " } else { "* " };
        let ident = identity_column(email, tier);
        let warn = marker.map(|m| format!("  ({m})")).unwrap_or_default();
        let line = format!(
            "  {}) {star}{} {} [{}]{warn}",
            i + 1,
            fit(&p.name, 16),
            fit(&ident, 32),
            p.tools.join(", ")
        );
        if color && !at.is_empty() {
            println!("\x1b[1m{line}\x1b[0m");
        } else {
            println!("{line}");
        }
    }
    if let Some(line) = crate::session_link::status_line(paths) {
        println!("\n  {line}");
    }
    println!();
    loop {
        let Some(ans) = prompt(
            &format!("switch to [1-{}] (Enter cancels): ", profiles.len()),
            "",
        ) else {
            println!("cancelled - nothing switched.");
            return Ok(0);
        };
        if ans.is_empty() || ans.eq_ignore_ascii_case("q") {
            println!("cancelled - nothing switched.");
            return Ok(0);
        }
        match ans.parse::<usize>() {
            Ok(n) if (1..=profiles.len()).contains(&n) => {
                let name = profiles[n - 1].name.clone();
                println!();
                // Said before the switch, as the full-screen picker does.
                if profiles[n - 1].tools.iter().any(|t| t == "antigravity")
                    && !active
                        .iter()
                        .any(|(tool, on)| *tool == "antigravity" && *on == name)
                    && !yes_no(
                        "People report suspensions after switching between their own \
                         Antigravity accounts. Switch anyway? [y/N]: ",
                        false,
                    )
                {
                    println!("cancelled - nothing switched.");
                    return Ok(0);
                }
                // Timeline state BEFORE the switch below appends its own
                // event - otherwise the first-ever switch would skip the
                // fallback written exactly for it.
                let first_time = crate::session_link::read_timeline(paths).is_empty();
                let rc = use_account(paths, &name, None, false, false)?;
                if rc == 0 {
                    ui_session_hints(paths, &name, first_time)?;
                }
                return Ok(rc);
            }
            _ => {
                println!(
                    "  pick a number between 1 and {} (Enter cancels)",
                    profiles.len()
                );
            }
        }
    }
}

/// One session row for the post-switch menu, whatever the source.
pub(crate) enum MenuSession {
    Wiki(crate::session_link::RecentSession),
    Native(crate::native_sessions::NativeSession),
}

impl MenuSession {
    pub(crate) fn describe(&self) -> (String, i64, String, String) {
        match self {
            MenuSession::Wiki(s) => (
                s.id.chars().take(6).collect(),
                s.started,
                s.tool.clone(),
                s.title.clone(),
            ),
            MenuSession::Native(s) => (
                s.id.chars().take(6).collect(),
                s.started,
                s.tool.to_string(),
                s.title.clone(),
            ),
        }
    }
}

/// Recent sessions for the just-switched profile - sessionwiki when present
/// (cross-tool, richer), the tools' own on-disk stores otherwise. Never
/// requires sessionwiki (real-use feedback).
pub(crate) fn recent_menu_sessions(
    paths: &Paths,
    name: &str,
    first_time: bool,
    n: usize,
) -> (Vec<MenuSession>, String) {
    recent_menu_sessions_for_tool(paths, name, first_time, n, None)
}

/// The picker has already selected a provider. Apply that filter before any
/// recent-session limit, including the any-account and native fallbacks.
pub(crate) fn recent_menu_sessions_for_tool(
    paths: &Paths,
    name: &str,
    first_time: bool,
    n: usize,
    tool: Option<&str>,
) -> (Vec<MenuSession>, String) {
    // sessionwiki path (attributed, then honest any-account fallback).
    if let Some(r) = crate::session_link::recent_sessions_for_tool(paths, name, n, tool) {
        if !r.is_empty() {
            return (
                r.into_iter().map(MenuSession::Wiki).collect(),
                format!("recent sessions on '{name}' (sessionwiki):"),
            );
        }
        // No sessions attributed to this account: still show recent ones so
        // the menu is useful (you can resume any). Attribution is best-effort;
        // an empty menu is worse than a broad one.
        if let Some(any) = crate::session_link::recent_sessions_any_for_tool(n, tool) {
            if !any.is_empty() {
                let label = if first_time {
                    "recent sessions (any account - attribution starts with your first switch):"
                } else {
                    "recent sessions (any account):"
                };
                return (
                    any.into_iter().map(MenuSession::Wiki).collect(),
                    label.to_string(),
                );
            }
        }
        // sessionwiki is present but returned NOTHING (installed yet never
        // `sessionwiki sync`ed, or a genuinely empty index). Do NOT stop here -
        // fall through to the native reader so the real on-disk sessions still
        // show, instead of a blank menu that hides sessions the user can see.
    }
    // Native path: straight from ~/.claude and ~/.codex.
    let events = crate::session_link::read_timeline(paths);
    let mine = crate::native_sessions::recent_for_tool_matching(paths, n, tool, |tool, started| {
        crate::session_link::active_at(&events, tool, started).as_deref() == Some(name)
    });
    if !mine.is_empty() {
        return (
            mine.into_iter().map(MenuSession::Native).collect(),
            format!("recent sessions on '{name}':"),
        );
    }
    let any: Vec<MenuSession> = crate::native_sessions::recent_for_tool(paths, n, tool)
        .into_iter()
        .map(MenuSession::Native)
        .collect();
    if !any.is_empty() {
        let label = if first_time {
            "recent sessions (any account - attribution starts with your first switch):"
        } else {
            "recent sessions (any account):"
        };
        return (any, label.to_string());
    }
    (Vec::new(), String::new())
}

/// Exec the resume for a picked menu session (never returns on success).
fn exec_menu_resume(s: &MenuSession) -> anyhow::Error {
    match s {
        MenuSession::Wiki(w) => {
            println!("opening session {} via sessionwiki...", w.id);
            exec_sessionwiki_resume(&w.id)
        }
        MenuSession::Native(nat) => {
            println!("resuming {} session {}...", pretty_tool(nat.tool), nat.id);
            crate::native_sessions::exec_resume(nat)
        }
    }
}

/// Post-switch continuity: recent sessions of the picked account + the
/// numbered resume handoff. Shared by the numbered picker and the TUI.
fn ui_session_hints(paths: &Paths, name: &str, first_time: bool) -> Result<()> {
    // `first_time` is captured by the CALLER before the switch writes its own
    // timeline event.
    let (recent, label) = recent_menu_sessions(paths, name, first_time, 3);
    // Offer "open a NEW X" only for tools THIS profile actually holds: launching
    // a tool that was NOT switched would open the user's unrelated live account
    // (the plain-picker twin of the TUI's new_conv_for filtering).
    let ptools = profile_tools(paths, name);
    let choices: Vec<(&str, &str, &str)> = [
        ("c", "claude-code", "claude"),
        ("x", "codex", "codex"),
        ("g", "gemini", "gemini"),
        ("a", "antigravity", "agy"),
    ]
    .into_iter()
    .filter(|(_, tool, _)| ptools.iter().any(|t| t == tool))
    .collect();
    let new_hint = if choices.is_empty() {
        String::new()
    } else {
        let keys = choices
            .iter()
            .map(|(k, _, p)| format!("{k} new {p}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(", {keys}")
    };
    let pick = |ans: &str| -> Option<&'static str> {
        launch_letter(ans).filter(|t| choices.iter().any(|(_, ct, _)| ct == t))
    };
    if !recent.is_empty() {
        println!("\n{label}");
        for (i, s) in recent.iter().enumerate() {
            let (id6, started, tool, title) = s.describe();
            let age = age_line((started.max(0) as u128) * 1_000_000_000);
            let line = format!(
                "  {}) {id6}  {:>7}  {}  {}",
                i + 1,
                age,
                fit(&format!("[{tool}]"), 13),
                fit(&title, 44)
            );
            println!("{}", line.trim_end());
        }
        if let Some(ans) = prompt(
            &format!(
                "open: [1-{}] resume that session{new_hint}, Enter skips: ",
                recent.len()
            ),
            "",
        ) {
            if let Ok(k) = ans.parse::<usize>() {
                if (1..=recent.len()).contains(&k) {
                    return Err(exec_menu_resume(&recent[k - 1]));
                }
            }
            if let Some(tool) = pick(&ans) {
                return Err(launch_in_folder(tool));
            }
        }
    } else if !choices.is_empty() {
        if let Some(ans) = prompt(&format!("open now?{new_hint} (Enter skips): "), "") {
            if let Some(tool) = pick(&ans) {
                return Err(launch_in_folder(tool));
            }
        }
    }
    Ok(())
}

/// The tools an account holds, however that account is registered.
fn profile_tools(paths: &Paths, name: &str) -> Vec<String> {
    Store::open(paths)
        .ok()
        .and_then(|s| {
            // The post-switch menu receives names from the merged picker. A
            // second snapshot-only lookup made every slot-only account lose
            // its "new conversation" action immediately after selection.
            merged_accounts(paths, &s)
                .0
                .into_iter()
                .find(|p| p.name == name)
                .map(|p| p.tools)
        })
        .unwrap_or_default()
}

/// Ask for the project folder (conversations are per-directory), then exec.
/// Enter keeps the current directory.
fn launch_in_folder(tool: &str) -> anyhow::Error {
    let dir = prompt("folder to open in [current dir]: ", "")
        .filter(|d| !d.is_empty())
        .map(|d| {
            if d == "~" {
                if let Some(home) = dirs::home_dir() {
                    return home;
                }
            }
            if let Some(rest) = d.strip_prefix("~/") {
                if let Some(home) = dirs::home_dir() {
                    return home.join(rest);
                }
            }
            std::path::PathBuf::from(d)
        });
    if let Some(d) = &dir {
        if !d.is_dir() {
            return anyhow::anyhow!("not a directory: {}", d.display());
        }
    }
    println!("opening {}...", pretty_tool(tool));
    exec_tool(tool, dir.as_deref())
}

/// c/x/g/a -> the tool a post-switch launch letter means.
fn launch_letter(ans: &str) -> Option<&'static str> {
    match ans.to_ascii_lowercase().as_str() {
        "c" => Some("claude-code"),
        "x" => Some("codex"),
        "g" => Some("gemini"),
        "a" => Some("antigravity"),
        _ => None,
    }
}

/// Retain the last successful Claude figures when the latest provider read
/// could only report a failure. The failure reason still belongs to this row.
fn merge_cached_claude_usage(
    claude: &mut Vec<(String, crate::tui::Usage)>,
    cached: crate::quota_cache::Cache,
) {
    for (name, e) in cached {
        if let Some((_, u)) = claude
            .iter_mut()
            .find(|(n, u)| *n == name && u.five_h.is_none() && u.seven_d.is_none())
        {
            u.five_h = e.five_h;
            u.five_h_reset = e.five_h_reset;
            u.seven_d = e.seven_d;
            u.seven_d_reset = e.seven_d_reset;
            u.observed_at = e.read_at();
            // The newer read failed. Keep its cause beside the old figures,
            // and preserve the extra-usage state recorded with those figures.
            u.on_credits = e.on_credits;
            continue;
        }
        if claude.iter().any(|(n, _)| *n == name) {
            continue;
        }
        claude.push((
            name,
            crate::tui::Usage {
                five_h: e.five_h,
                five_h_reset: e.five_h_reset,
                seven_d: e.seven_d,
                seven_d_reset: e.seven_d_reset,
                observed_at: e.read_at(),
                note: None,
                on_credits: e.on_credits,
                ident: None,
            },
        ));
    }
}

/// Claude's rows for the dashboard: one `quota --json` run, with the readings
/// remembered on disk filling whatever it could not report.
fn claude_dashboard_usage(
    reading: std::io::Result<std::process::Output>,
    cached: crate::quota_cache::Cache,
) -> Vec<(String, crate::tui::Usage)> {
    // A read that could not start, or ran and printed no answer, is a refresh
    // that failed: show what was read before, with its age and the reason. An
    // open dashboard whose executable an upgrade replaced kept its last
    // numbers with neither, and they never moved again.
    let (v, failed) = match reading {
        Ok(out) => match serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            Ok(v) => (v, None),
            Err(_) => {
                let said = String::from_utf8_lossy(&out.stderr);
                let why = match said.lines().map(str::trim).find(|l| !l.is_empty()) {
                    Some(line) => format!("usage read failed: {line}"),
                    None => format!("usage read failed ({})", out.status),
                };
                (serde_json::Value::Null, Some(why))
            }
        },
        Err(error) => (serde_json::Value::Null, Some(error.to_string())),
    };
    // Accept an array of account objects or {"accounts": [...]}.
    let arr = v
        .as_array()
        .cloned()
        .or_else(|| v.get("accounts").and_then(|a| a.as_array()).cloned())
        .unwrap_or_default();
    let mut claude: Vec<(String, crate::tui::Usage)> = arr
        .iter()
        .filter_map(|acc| {
            // `name` may carry an " (active)" marker; strip it to match Row.name.
            let name = acc
                .get("name")?
                .as_str()?
                .trim_end_matches(" (active)")
                .to_string();
            let win = |key: &str| -> (Option<f64>, Option<i64>) {
                let w = acc.get(key);
                (
                    w.and_then(|w| w.get("used_pct")).and_then(|v| v.as_f64()),
                    w.and_then(|w| w.get("resets_at")).and_then(|v| v.as_i64()),
                )
            };
            let (five_h, five_h_reset) = win("five_hour");
            let (seven_d, seven_d_reset) = win("seven_day");
            // No numbers is still worth a row: empty tracks alone cannot
            // say whether the account was never asked, could not answer,
            // or has nothing left, and that ambiguity is exactly what
            // makes a healthy account look broken. Carry the reason.
            let note = match acc.get("status").and_then(|s| s.as_str()) {
                Some("ok") | None => None,
                Some("throttled") => Some("usage lookup limited - retrying".to_string()),
                Some("unavailable") => acc
                    .get("detail")
                    .and_then(|detail| detail.as_str())
                    .map(|detail| format!("usage lookup coordination unavailable: {detail}")),
                Some(status) => {
                    // The long-form fix belongs in `swapdex quota`; the
                    // row has one column, so keep the first clause.
                    let why = acc.get("detail").and_then(|d| d.as_str());
                    let why = why.map(|d| d.split(" - ").next().unwrap_or(d));
                    match status {
                        "offline" => why.map(str::to_string),
                        "expired" => Some(why.unwrap_or("login expired").to_string()),
                        other => Some(why.unwrap_or(other).to_string()),
                    }
                }
            };
            if five_h.is_none() && seven_d.is_none() && note.is_none() {
                return None;
            }
            Some((
                name,
                crate::tui::Usage {
                    five_h,
                    five_h_reset,
                    seven_d,
                    seven_d_reset,
                    // A reused reading carries its age; a live one has none.
                    observed_at: acc.get("observed_at").and_then(|v| v.as_i64()),
                    note,
                    on_credits: acc
                        .get("on_credits")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    ident: None,
                },
            ))
        })
        .collect();
    // Fill the gaps from what was read before. The usage endpoint
    // rate-limits when several accounts are asked in a row, and an account
    // that could not be read this minute is not an account with no quota -
    // blanking it looks exactly like a broken one. The reading is recorded
    // by `quota` itself, where it is taken; a run that got nothing has
    // nothing to record and must not overwrite what it failed to refresh.
    merge_cached_claude_usage(&mut claude, cached);
    if let Some(why) = failed {
        for (_, u) in &mut claude {
            u.note = Some(why.clone());
        }
    }
    claude
}

/// The persistent full-screen ui: one alternate-screen session, everything
/// inside it. Switch/restore run this same binary as a subprocess (output
/// condensed into the status line - no second switching implementation);
/// opening a conversation is the one action that leaves.
/// Whether a row's slot has no login, reused like [`row_health`].
fn row_login_missing(paths: &Paths, tool: &str, dir: Option<&std::path::Path>) -> bool {
    crate::display::reuse(
        format!("login {} {tool} {dir:?}", paths.home().display()),
        || row_needs_login(paths, tool, dir),
    )
}

/// One row's health. Inside a display reading, the same row's health from the
/// last few seconds; everything else asks [`account_health`] directly.
fn row_health(
    paths: &Paths,
    name: &str,
    tools: &[String],
    snapshot_warning: Option<String>,
) -> AccountHealth {
    crate::display::reuse(
        format!(
            "health {} {name} {tools:?} {snapshot_warning:?}",
            paths.home().display()
        ),
        || account_health(paths, name, tools, snapshot_warning.clone(), now_ms()),
    )
}

/// The picker's rows. Inside a display reading the login files and running
/// sessions behind them are reused for a few seconds; a load outside one (the
/// reload after an action) reads everything again and drops what was kept.
fn picker_rows(paths: &Paths) -> Vec<crate::tui::Row> {
    if !crate::display::active() {
        crate::display::forget();
    }
    let Ok(store) = Store::open(paths) else {
        return Vec::new();
    };
    let active = active_by_tool(&store, paths);
    let cfg = crate::settings::load(paths);
    // Keep every registry provider-qualified. A name is reusable across
    // tools, so a flat name -> directory map lets a Claude slot lend its
    // health, active state, and switching semantics to a Codex snapshot.
    let slots_by_tool: Vec<(&'static str, Vec<crate::slots::SlotRecord>)> =
        crate::adapters::names()
            .into_iter()
            .map(|tool| {
                let rows = crate::slots::Slots::open_for(paths, tool)
                    .map(|slots| slots.list())
                    .unwrap_or_default();
                (tool, rows)
            })
            .collect();
    let active_by_provider: Vec<(&'static str, Option<String>)> = crate::adapters::names()
        .into_iter()
        .map(|tool| (tool, active_slot_name(paths, tool)))
        .collect();
    // The user asked for an account and the proxy is serving another. Say so on the row
    // they picked: resolving it silently leaves them looking at an account they did not
    // choose with no idea why.
    let thwarted = |tool: &str, name: &str| {
        let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
        let dir = slots.serving_dir()?;
        let asked = slots.list().into_iter().find(|r| r.config_dir == dir)?;
        let acted = crate::proxy::served_since_the_choice(paths, tool);
        let did = crate::proxy::serving_account_for(paths, tool);
        if asked.name != name || !acted || did.as_deref() == Some(name) {
            return None;
        }
        // A login whose renewal was refused is over too, however long its access token
        // has left: the row says so already.
        let works = crate::display::reuse(format!("works {tool} {}", dir.display()), || {
            crate::proxy::has_usable_login(paths, tool, &dir)
                && (tool != "claude-code"
                    || crate::refresh::claude_refresh_rejected_at(paths, &dir).is_none())
        });
        unhonoured_ask(Some(name), did.as_deref(), acted, works)
    };
    let slot_dir_of = |tool: &str, name: &str| {
        slots_by_tool
            .iter()
            .find(|(held, _)| *held == tool)
            .and_then(|(_, rows)| rows.iter().find(|row| row.name == name))
            .map(|row| row.config_dir.clone())
    };
    let pointer_active = |tool: &str, name: &str| {
        active_by_provider
            .iter()
            .find(|(held, _)| *held == tool)
            .and_then(|(_, active)| active.as_ref())
            .map(|active| active == name)
    };
    let read_slot_email = |tool: &str, dir: &std::path::Path| match tool {
        "claude-code" => crate::proxy::creds::slot_email(dir),
        "codex" => codex_slot_email(dir),
        _ => paths
            .try_with_tool_dir(tool, dir)
            .and_then(|at| {
                crate::adapters::by_name(tool)
                    .and_then(|adapter| adapter.identity(&at).ok().flatten())
            })
            .and_then(|identity| identity.email),
    };
    // The login files behind a row change rarely, and parsing them for every
    // row each second was most of what an open picker spent.
    let slot_email = |tool: &str, dir: &std::path::Path| {
        crate::display::reuse(
            format!("email {} {tool} {}", paths.home().display(), dir.display()),
            || read_slot_email(tool, dir),
        )
    };

    // A profile that holds several providers is several independent TUI
    // rows. The legacy `ls --json` aggregation remains unchanged; the
    // picker needs the provider as part of its selection and action key.
    let mut list: Vec<crate::tui::Row> = store
        .list()
        .iter()
        .flat_map(|profile| {
            profile.tools.iter().filter_map(|tool| {
                if !crate::adapters::names().contains(&tool.as_str()) {
                    return None;
                }
                let tools = vec![tool.clone()];
                let (snapshot_email, snapshot_tier, marker) =
                    profile_summary(&store, &profile.name, &tools);
                let slot_dir = slot_dir_of(tool, &profile.name);
                // The snapshot is only a saved copy once a slot exists.
                // Its stale/unreadable marker says nothing about the live
                // slot that serves this row; slot health is still checked
                // below by `account_health` through (tool, name).
                let snapshot_warning = if slot_dir.is_some() { None } else { marker };
                let health = row_health(paths, &profile.name, &tools, snapshot_warning);
                // A slot is the live account the row can serve. Once one
                // exists, its identity wins even when it is empty and
                // waiting for sign-in; showing a saved copy's old email
                // would label the live home as a different account.
                let ident = match slot_dir.as_deref() {
                    Some(dir) => identity_column(slot_email(tool, dir), None),
                    None => identity_column(snapshot_email, snapshot_tier),
                };
                let live = active
                    .iter()
                    .any(|(held, name)| *held == tool && name == &profile.name);
                let can_serve = matches!(tool.as_str(), "claude-code" | "codex");
                Some(crate::tui::Row {
                    is_slot: can_serve && slot_dir.is_some(),
                    disabled: cfg.is_disabled(&profile.name),
                    needs_login: row_login_missing(paths, tool, slot_dir.as_deref()),
                    name: profile.name.clone(),
                    ident,
                    tools: if live {
                        format!("{tool}*")
                    } else {
                        tool.clone()
                    },
                    active: pointer_active(tool, &profile.name).unwrap_or(live),
                    warn: health.warning,
                    also: Vec::new(),
                    thwarted: thwarted(tool, &profile.name),
                    stale: health.access_expired,
                })
            })
        })
        .collect();

    // Slot-only accounts use the same provider-qualified resolution. A
    // slot already represented by that provider's snapshot stays one row.
    for (tool, records) in &slots_by_tool {
        let can_serve = matches!(*tool, "claude-code" | "codex");
        for record in records {
            if list
                .iter()
                .any(|row| tui_row_names_tool(row, &record.name, tool))
            {
                continue;
            }
            let tools = vec![(*tool).to_string()];
            let health = row_health(paths, &record.name, &tools, None);
            let email = slot_email(tool, &record.config_dir);
            list.push(crate::tui::Row {
                is_slot: can_serve,
                disabled: cfg.is_disabled(&record.name),
                needs_login: row_login_missing(paths, tool, Some(&record.config_dir)),
                name: record.name.clone(),
                ident: identity_column(email, None),
                tools: (*tool).to_string(),
                active: pointer_active(tool, &record.name).unwrap_or(false),
                warn: health.warning,
                also: Vec::new(),
                thwarted: thwarted(tool, &record.name),
                stale: health.access_expired,
            });
        }
    }
    // One row per account (a snapshot and a slot for the same login are
    // one account), then grouped by tool so the four registries read as
    // separate sections rather than one mixed list.
    crate::tui::group_sorted(crate::tui::dedupe_by_identity(list))
}

fn ui_tui(paths: &Paths) -> Result<i32> {
    struct Ctx<'a> {
        paths: &'a Paths,
        last_sessions: Vec<MenuSession>,
        /// Timeline emptiness CAPTURED BEFORE the last switch wrote its own
        /// events - the only correct "first time" signal (audit).
        pre_switch_first: bool,
    }
    fn run_self(args: &[&str]) -> (bool, String) {
        match crate::self_exe::output(args) {
            Ok(out) => {
                let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
                text.push_str(&String::from_utf8_lossy(&out.stderr));
                let mut msg = text
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .collect::<Vec<_>>()
                    .join("  |  ");
                if msg.chars().count() > 160 {
                    msg = msg.chars().take(159).collect::<String>() + "…";
                }
                (out.status.success(), msg)
            }
            Err(e) => (false, format!("failed: {e}")),
        }
    }
    /// Read every account's usage. A free function so the dashboard can run it
    /// on a thread: doing it on the loop froze the screen for seconds.
    fn read_quota_usage(paths: &Paths) -> Vec<(crate::tui::AccountKey, crate::tui::Usage)> {
        // Every open dashboard refreshes on its own clock and the proxy reads on
        // another; a reading one of them took within the refresh interval is
        // the one this refresh would have got.
        let fresh = crate::tui::QUOTA_REFRESH_SECS.to_string();
        let claude = claude_dashboard_usage(
            crate::self_exe::output(&["quota", "--json", "--fresh-within", &fresh]),
            crate::quota_cache::load(paths),
        );
        // Codex usage comes from two places, and a row takes whichever answers.
        //
        // The account itself answers per CREDENTIAL and names itself. That is
        // the only source that can report a home holding no transcripts, which
        // is not a rare case - a saved account that has not been driven through
        // this machine has none, and its row was a permanent blank.
        //
        // Its transcripts answer for free and keep answering when the endpoint
        // is throttled or the machine is offline. A reading found there belongs
        // to the home it was read from; captioning it with whoever the switch
        // timeline said was PAYING moved real numbers onto the wrong row.
        //
        // This runs on a thread, off the render loop, which is what makes it
        // safe to put a network call here at all.
        let mut codex: Vec<(String, crate::tui::Usage)> = Vec::new();
        let codex_homes: Vec<(String, std::path::PathBuf)> =
            crate::slots::Slots::open_for(paths, "codex")
                .map(|s| {
                    s.list()
                        .into_iter()
                        .map(|r| (r.name, r.config_dir))
                        .collect()
                })
                .unwrap_or_default();
        // What the proxy recorded while serving. Windows past their reset are
        // dropped on load, so a turned-over window never lingers here.
        let codex_seen = crate::quota_cache::load_for(paths, "codex");
        // Read them concurrently, staggered: sequential reads made the numbers
        // arrive after the sum of every round trip.
        let fetched = fetch_codex_live(codex_homes.clone());
        let live_by_name: std::collections::HashMap<String, crate::codex_usage::Account> = fetched
            .iter()
            .filter_map(|(n, a, _)| a.clone().map(|a| (n.clone(), a)))
            .collect();
        // The accounts whose own token was rejected. Not the same as an account
        // the endpoint would not answer about, and the remembered reading must
        // not stand in for it: it would show a dead account as an unused one.
        let refused_names: std::collections::HashSet<String> = fetched
            .iter()
            .filter(|(_, _, refused)| *refused)
            .map(|(n, _, _)| n.clone())
            .collect();
        // Write the refusal down where a display that never fetches can see it.
        // The dashboard blanks the row itself; the status line reads only the
        // cache, and without this it went on aging a number that had stopped
        // arriving.
        for name in &refused_names {
            crate::quota_cache::note_token_rejected(paths, "codex", name, now_secs() as i64);
        }
        for (name, dir) in &codex_homes {
            let live = live_by_name.get(name).cloned();
            // Only when those transcripts are this account's alone. Codex slots
            // share `sessions/` by design, so on a normal machine every slot
            // reads the same file and the row would show one account's usage
            // under every name - which is exactly what was reported, on both
            // machines here.
            let all_dirs: Vec<std::path::PathBuf> =
                codex_homes.iter().map(|(_, d)| d.clone()).collect();
            let transcript = crate::codex_limits::transcript_is_private(dir, &all_dirs)
                .then(|| crate::codex_limits::for_slot(dir, now_secs(), 7 * 86_400))
                .flatten();
            let seen_by_proxy = if refused_names.contains(name) {
                None
            } else {
                codex_seen.get(name).cloned()
            };
            if let Some(row) = codex_row(
                name,
                live.as_ref(),
                codex_slot_email(dir).as_deref(),
                seen_by_proxy,
                transcript,
                now_secs() as i64,
            ) {
                // Remember it. Claude's numbers come from the cache and appear
                // the instant the dashboard opens; Codex's were read live every
                // time and never written down, so every open showed "checking…"
                // for as long as the network took. A remembered reading fills
                // the row immediately and the live one replaces it when it
                // lands.
                if !refused_names.contains(name) {
                    remember_codex_reading(paths, &row.0, &row.1);
                }
                codex.push(row);
            }
        }
        // Codex accounts that live only as a saved snapshot. The loop above
        // walks the slot registry, so these were never asked about and their
        // windows sat empty - while `swapdex quota`, which reads exactly this
        // case, printed real numbers for them. Two commands, one account, two
        // answers, and the silent one is the dashboard.
        {
            let slot_names: Vec<String> = codex_homes.iter().map(|(n, _)| n.clone()).collect();
            let stored: Vec<String> = Store::open(paths)
                .map(|st| {
                    st.list()
                        .into_iter()
                        .filter(|p| p.tools.iter().any(|t| t == "codex"))
                        .map(|p| p.name)
                        .collect()
                })
                .unwrap_or_default();
            let extra: Vec<String> = codex_names_without_a_slot(&stored, &slot_names)
                .into_iter()
                .filter(|n| !codex.iter().any(|(have, _)| have == n))
                .collect();
            // Same treatment as the slot reads: concurrent, staggered.
            let extra_live: std::collections::HashMap<String, crate::codex_usage::Account> = extra
                .iter()
                .map(|n| (n.clone(), snapshot_codex_auth(paths, n)))
                .filter_map(|(n, a)| a.map(|a| (n, a)))
                .collect::<Vec<_>>()
                .into_iter()
                .enumerate()
                .filter_map(|(i, (n, auth))| {
                    if i > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(
                            crate::quota::pace_ms(),
                        ));
                    }
                    let f = crate::codex_usage::fetch(&auth);
                    crate::codex_usage::note_token_outcome(paths, &n, &f, now_secs() as i64);
                    match f {
                        crate::codex_usage::Fetch::Ok(a) => Some((n, *a)),
                        _ => None,
                    }
                })
                .collect();
            for name in extra {
                if codex.iter().any(|(n, _)| *n == name) {
                    continue;
                }
                let live = extra_live.get(&name).cloned();
                let seen_by_proxy = codex_seen.get(&name).cloned();
                if let Some(row) = codex_row(
                    &name,
                    live.as_ref(),
                    None,
                    seen_by_proxy,
                    None,
                    now_secs() as i64,
                ) {
                    remember_codex_reading(paths, &row.0, &row.1);
                    codex.push(row);
                }
            }
        }
        // Disk caches and CLI schemas stay unchanged. Provider qualification is
        // attached only at the dashboard boundary, where same-named Claude and
        // Codex rows must never share a number or status.
        claude
            .into_iter()
            .map(|(name, usage)| (("claude-code".to_string(), name), usage))
            .chain(
                codex
                    .into_iter()
                    .map(|(name, usage)| (("codex".to_string(), name), usage)),
            )
            .collect()
    }
    impl crate::tui::TuiCtx for Ctx<'_> {
        fn rows(&mut self) -> Vec<crate::tui::Row> {
            picker_rows(self.paths)
        }
        fn asks_first(&mut self, name: &str, tool: &str) -> Option<&'static str> {
            let on_it = |r: &crate::tui::Row| r.active && r.tool() == tool && r.name == name;
            (tool == "antigravity" && !picker_rows(self.paths).iter().any(on_it))
                .then_some(ANTIGRAVITY_SWITCH_ASK)
        }
        fn switch(&mut self, name: &str, tool: &str, is_slot: bool) -> (bool, String) {
            self.pre_switch_first = crate::session_link::read_timeline(self.paths).is_empty();
            // Enter means "let this account serve me" - not "move where my
            // conversations live". Moving the store is what `use` does, and having
            // the most natural key do it split a history in two every time
            // somebody changed accounts, which is the opposite of the point.
            // A snapshot cannot pay for turns - serving reads a slot's own
            // credential directory - so `serve` on one only ever answered that
            // it had never been signed in here. Switching a snapshot means
            // copying its credentials into place, which is what `use` does.
            run_self(&[crate::tui::switch_verb(is_slot), name, "--tool", tool])
        }
        fn toggle_rotation(&mut self, name: &str) -> String {
            // Through `update`, not load-then-save: this was the last caller
            // reading and writing the settings unlocked, which is exactly the
            // lost update `update` exists to prevent.
            let mut paused = false;
            match crate::settings::update(self.paths, |cfg| paused = cfg.toggle_disabled(name)) {
                Ok(()) if paused => {
                    format!("{name} paused - the proxy will not pick it (Enter still switches)")
                }
                Ok(()) => format!("{name} back in rotation"),
                Err(e) => format!("could not save that: {e}"),
            }
        }
        fn delete(&mut self, name: &str, tool: &str) -> String {
            // Delegate to the command every other caller uses. Deleting here only
            // ever touched the STORE, and every account in this list is a slot -
            // so it answered "no profile named X" for exactly the accounts the
            // dashboard is made of. Renaming had the same fault and was fixed
            // without me looking at its neighbour.
            run_self(&["rm", name, "--yes", "--tool", pretty_tool_flag(tool)]).1
        }
        fn rename(&mut self, old: &str, new: &str) -> (bool, String) {
            // Delegate to the command every other caller uses. Renaming here only
            // ever touched the STORE, and every account in this list is a slot -
            // so renaming from the dashboard failed with "no profile named X" on
            // exactly the accounts the dashboard is made of.
            run_self(&["rename", old, new])
        }
        fn sign_in(&mut self, name: &str, tool: &str) -> (bool, String) {
            sign_in_child(self.paths, name, tool)
        }
        fn save_current(&mut self, name: &str) -> (bool, String) {
            // `add <name>` captures the CURRENT live logins (all tools) - no
            // sign-out, no interactive spawn - so it is safe to run in-loop.
            run_self(&["add", name])
        }
        fn doctor(&mut self) -> Vec<String> {
            match crate::self_exe::output(&["doctor"]) {
                Ok(out) => {
                    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
                    text.push_str(&String::from_utf8_lossy(&out.stderr));
                    text.lines().map(|l| l.to_string()).collect()
                }
                Err(e) => vec![format!("doctor failed: {e}")],
            }
        }
        fn usage(&mut self) -> Vec<String> {
            match crate::self_exe::output(&["usage"]) {
                Ok(out) => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
                    lines.push(String::new());
                    lines.push(
                        "swapdex is local: this is tokens USED here, not remaining quota."
                            .to_string(),
                    );
                    lines
                }
                Err(e) => vec![format!("usage failed: {e}")],
            }
        }
        fn quota(&mut self) -> Vec<String> {
            match crate::self_exe::output(&["quota"]) {
                Ok(out) => {
                    // stderr too (like doctor): a failed quota must show its
                    // error in the panel, not render blank.
                    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
                    text.push_str(&String::from_utf8_lossy(&out.stderr));
                    text.lines().map(|l| l.to_string()).collect()
                }
                Err(e) => vec![format!("quota failed: {e}")],
            }
        }
        fn usage_async(&mut self) -> crate::tui::PanelReceiver {
            crate::tui::PanelReceiver::command("usage")
        }
        fn quota_async(&mut self) -> crate::tui::PanelReceiver {
            crate::tui::PanelReceiver::command("quota")
        }
        fn cached_quota(&mut self) -> Vec<(crate::tui::AccountKey, crate::tui::Usage)> {
            // Every tool's cache, not just Claude's: a remembered reading that
            // nobody reads back leaves the row empty until the network answers.
            cached_quota_tools()
                .into_iter()
                .flat_map(|tool| {
                    crate::quota_cache::load_for(self.paths, tool)
                        .into_iter()
                        .map(move |(name, entry)| (tool, name, entry))
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|(tool, name, e)| {
                    (
                        crate::tui::account_key(tool, &name),
                        crate::tui::Usage {
                            five_h: e.five_h,
                            five_h_reset: e.five_h_reset,
                            seven_d: e.seven_d,
                            seven_d_reset: e.seven_d_reset,
                            // Shown with its age: a remembered number that looked
                            // live would be worse than no number at all.
                            observed_at: e.read_at(),
                            note: None,
                            on_credits: e.on_credits,
                            ident: None,
                        },
                    )
                })
                .collect()
        }
        fn quota_pct(&mut self) -> Vec<(crate::tui::AccountKey, crate::tui::Usage)> {
            read_quota_usage(self.paths)
        }
        /// Start a reading and hand back the channel it arrives on. The read is
        /// several network round trips with backoff; on the loop it froze the
        /// dashboard with no keys and no cursor, which reads as a broken tool.
        fn quota_pct_async(
            &mut self,
        ) -> std::sync::mpsc::Receiver<Vec<(crate::tui::AccountKey, crate::tui::Usage)>> {
            let (tx, rx) = std::sync::mpsc::channel();
            let paths = self.paths.clone();
            std::thread::spawn(move || {
                let _ = tx.send(read_quota_usage(&paths));
            });
            rx
        }
        fn proxy_running(&mut self, tool: &str) -> bool {
            crate::proxy::running_proxy_for(self.paths, tool).is_some()
        }
        fn paying_account(&mut self) -> Option<String> {
            crate::adapters::names()
                .into_iter()
                .find_map(|t| crate::proxy::serving_account_for(self.paths, t))
        }
        fn sessionwiki_present(&mut self) -> bool {
            command_exists("sessionwiki")
        }
        fn live_tools(&mut self) -> Vec<String> {
            adapters::all()
                .iter()
                .filter(|a| a.present(self.paths))
                .map(|a| pretty_tool(a.name()).to_string())
                .collect()
        }
        fn suggested_name(&mut self) -> String {
            suggested_profile_name(self.paths)
        }
        fn sessions(
            &mut self,
            name: &str,
            tool: &str,
        ) -> (String, Vec<crate::tui::SessionEntry>, Vec<&'static str>) {
            let first_time = self.pre_switch_first;
            let (sessions, label) =
                recent_menu_sessions_for_tool(self.paths, name, first_time, 5, Some(tool));
            let tools: Vec<&'static str> = ["claude-code", "codex", "gemini", "antigravity"]
                .into_iter()
                .filter(|held| *held == tool)
                .collect();
            let entries = sessions
                .iter()
                .map(|s| {
                    let (id6, started, tool, title) = s.describe();
                    let age = age_line((started.max(0) as u128) * 1_000_000_000);
                    crate::tui::SessionEntry {
                        line: format!(
                            "{id6}  {:>7}  {}  {}",
                            age,
                            fit(&format!("[{tool}]"), 13),
                            fit(&title, 44)
                        )
                        .trim_end()
                        .to_string(),
                    }
                })
                .collect();
            self.last_sessions = sessions;
            let label = if label.is_empty() {
                format!("open a conversation on '{name}'")
            } else {
                label.trim_end_matches(':').to_string()
            };
            (label, entries, tools)
        }
    }

    let mut ctx = Ctx {
        paths,
        last_sessions: Vec::new(),
        pre_switch_first: crate::session_link::read_timeline(paths).is_empty(),
    };
    loop {
        // An empty store is fine now: the TUI draws an onboarding welcome
        // (offers to save the accounts you're already logged into). Only fall
        // back to text if there is truly nothing to do AND nothing to save.
        // Slots count as accounts. Checking only the store and the live logins
        // meant a slot-only install - which is every install now - could not open
        // its own dashboard until something happened to be signed in, and the
        // dashboard is where you go to sign in.
        let has_slots = crate::adapters::names().iter().any(|t| {
            crate::slots::Slots::open_for(paths, t)
                .map(|s| !s.list().is_empty())
                .unwrap_or(false)
        });
        if Store::open(paths)?.list().is_empty()
            && !has_slots
            && adapters::all().iter().all(|a| !a.present(paths))
        {
            println!("No accounts saved yet, and you're not logged into any tool.");
            println!(
                "  sign in to Claude Code / Codex / Gemini / Antigravity, then run `swapdex`."
            );
            return Ok(0);
        }
        match crate::tui::run(&mut ctx)? {
            crate::tui::Outcome::Quit => return Ok(0),
            crate::tui::Outcome::OpenSession(i) => {
                let Some(sess) = ctx.last_sessions.get(i) else {
                    return Ok(0);
                };
                return Err(exec_menu_resume(sess));
            }
            crate::tui::Outcome::NewConv { tool, dir } => {
                println!("opening {}...", pretty_tool(tool));
                return Err(exec_tool(tool, dir.as_deref()));
            }

            crate::tui::Outcome::AddAccount(tool) => {
                let sel = match tool {
                    "claude-code" => Some(ToolSel::Claude),
                    "codex" => Some(ToolSel::Codex),
                    "gemini" => Some(ToolSel::Gemini),
                    _ => Some(ToolSel::Antigravity),
                };
                let store = Store::open(paths)?;
                let Some(name) = ask_name(&store, new_account_prompt(), "", None) else {
                    println!("nothing added.");
                    continue;
                };
                drop(store);
                let rc = login(paths, &name, sel)?;
                if rc != 0 {
                    return Ok(rc);
                }
                println!("(press Enter to go back to the picker)");
                let _ = prompt("", "");
            }
        }
    }
}

/// Replace this process with the official tool - the "switch and land in a
/// conversation" handoff. Only returns on exec failure.
fn exec_tool(tool: &str, dir: Option<&std::path::Path>) -> anyhow::Error {
    use std::os::unix::process::CommandExt;
    // One table, in tool_binary. An unknown name is refused here rather than
    // silently launching Claude.
    if !matches!(tool, "claude-code" | "codex" | "gemini" | "antigravity") {
        return anyhow::anyhow!("unknown tool '{tool}'");
    }
    let bin = tool_binary(tool);
    let mut cmd = Command::new(bin);
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    let err = cmd.exec();
    anyhow::anyhow!("could not launch `{bin}`: {err}")
}

/// Replace this process with `sessionwiki resume <id>` - a one-shot handoff to
/// the official reopen flow (sessionwiki launches the session's own tool).
/// exec(2) only returns on failure, so this returns the error to propagate.
fn exec_sessionwiki_resume(id: &str) -> anyhow::Error {
    use std::os::unix::process::CommandExt;
    let err = Command::new("sessionwiki")
        .args(["resume", "--no-sync", "--", id])
        .exec();
    anyhow::anyhow!("could not launch `sessionwiki resume {id}`: {err}")
}

/// Turn the macOS Keychain reality into a doctor verdict. `None` = nothing to
/// report (no Claude item found: not logged in, or a locked/headless keychain).
/// `computed` is the item swapdex's own env derives (bare when no env) - the
/// one a `claude` launched from this same shell would read.
///
/// The contract: swapdex manages the profile of the environment it runs in.
/// Other Claude items are OTHER profiles (CLAUDE_CONFIG_DIR aliases) or
/// leftovers - swapdex never touches them, and this verdict says so.
fn keychain_verdict(
    found: &[String],
    target: Option<&str>,
    computed: &str,
) -> Option<(bool, String)> {
    if found.is_empty() {
        return None;
    }
    let list = found
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let Some(t) = target else {
        // The derived item does not exist and several items are present:
        // refusing to guess is the safe behavior, and this is the remedy.
        return Some((
            false,
            format!(
                "this environment's profile item ('{computed}') does not exist; the items \
                 present ({list}) belong to other CLAUDE_CONFIG_DIR profiles, and swapdex \
                 refuses to guess between them. Run swapdex with the profile's \
                 CLAUDE_CONFIG_DIR, or log in once with plain `claude` to create '{computed}'."
            ),
        ));
    };
    if !found.iter().any(|s| s == t) {
        // Defensive: the two keychain reads disagreed (item vanished between).
        return Some((
            false,
            format!(
                "swapdex resolves '{t}' but the Keychain currently shows {list} - re-run \
                 `swapdex doctor`; if this persists, launch swapdex with the same \
                 CLAUDE_CONFIG_DIR you launch `claude` with."
            ),
        ));
    }
    if t != computed {
        // Single-item fallback: swapdex's env derives a missing item, so it
        // manages the only login that exists. Working alias-only setup.
        return Some((
            true,
            format!(
                "this environment derives '{computed}' (not present); managing the only \
                 Claude login, '{t}' - if your `claude` runs with a CLAUDE_CONFIG_DIR, \
                 launch swapdex with the same one"
            ),
        ));
    }
    let msg = if found.len() > 1 {
        format!(
            "managing this environment's profile ('{t}'); {} other Claude item(s) belong to \
             other CLAUDE_CONFIG_DIR profiles (or are leftovers) - swapdex never touches them",
            found.len() - 1
        )
    } else {
        format!("managing this environment's profile ('{t}')")
    };
    Some((true, msg))
}

/// `doctor` - local-only health check with a remedy per finding. Exit 0 when
/// healthy, 9 when any problem was found (scripts can gate on it). Checks the
/// store, every saved snapshot, both live logins, backups, and the CLIs on
/// PATH - and never touches the network.
/// What a switch can actually reach for this tool, given whether a proxy carries
/// its traffic.
///
/// swapdex reported the Codex login, listed three Codex accounts, and never said
/// that nothing was carrying Codex traffic. A session opened believing swapdex
/// was "on" for it went straight to the vendor, and switching accounts changed
/// nothing it could see. Running without a proxy is a legitimate way to use
/// swapdex - so this is a fact, not a fault - but it is a fact only swapdex
/// knows, and it was keeping it.
fn serving_reach(has_proxy: bool, accounts: usize) -> Option<String> {
    if accounts == 0 {
        return None;
    }
    Some(if has_proxy {
        format!("{accounts} account(s), proxy carrying traffic - a switch moves a running session")
    } else {
        format!(
            "{accounts} account(s), no proxy - a switch takes effect in the NEXT session, \
             not one already running (`swapdex service install --tool <tool>` to change that)"
        )
    })
}

/// Shim ENGAGEMENT, not mere existence: an installed shim that PATH never
/// reaches looks set up while a plain launch still runs bare - `swapdex use`
/// flips the pointer and nothing reads it.
fn shim_engagement(paths: &Paths, tool: &str) -> (bool, String) {
    let bin = tool_binary(tool);
    let shim_file = crate::shim::shim_path_for(paths, tool);
    if !shim_file.exists() {
        return (
            true,
            format!(
                "{bin} shim not installed - run `swapdex shim` so a plain \
                 `{bin}` follows `swapdex use`"
            ),
        );
    }
    let shim_dir_path = shim_file.parent().unwrap_or(&shim_file).to_path_buf();
    let shim_dir = shim_dir_path.display();
    let resolved = crate::shim::resolved_on_path(bin);
    let active = matches!(resolved, Some((_, true)));
    let profile = crate::shim::shell_profile_text_for(paths);
    // The shim directory already on this PATH, yet another binary answers
    // first: that is shadowing, not a shell that has yet to read its profile.
    // A new terminal repeats the same order - an nvm line after the shim's is
    // the usual cause - so "open a new terminal" sent people nowhere.
    let shadowed = !active
        && std::env::var_os("PATH")
            .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir == shim_dir_path));
    let reach = crate::shim::shim_reach_in(
        active,
        profile.as_ref().map(|(_, t)| t.as_str()),
        &shim_dir_path,
        Some(paths.home()),
        bin,
    );
    // Shadowed in this shell: say which profile line does it when one does,
    // since that is the line a new terminal would repeat.
    let reach = match reach {
        crate::shim::ShimReach::Shadowed { .. } => reach,
        _ if shadowed => crate::shim::ShimReach::Missing,
        _ => reach,
    };
    match reach {
        crate::shim::ShimReach::Active => (
            true,
            format!("{bin} shim active - plain `{bin}` follows `swapdex use`"),
        ),
        // Set up correctly; THIS shell has not picked it up. Two ordinary
        // causes - a shell that never reads the profile (a script, a cron job,
        // `ssh host cmd`), or one that started before the profile was edited.
        // Neither is a fault, and calling it one sends someone to fix a
        // configuration that is already right.
        crate::shim::ShimReach::ConfiguredElsewhere => {
            let p = profile
                .as_ref()
                .map(|(p, _)| crate::util::redact_path(&p.display().to_string()))
                .unwrap_or_else(|| "your shell profile".to_string());
            (
                true,
                format!(
                    "{bin} shim set up in {p} but not on THIS shell's PATH - \
                     open a new terminal (or `source {p}`); a shell that does \
                     not read that file, like a script or `ssh host cmd`, \
                     never will"
                ),
            )
        }
        // The profile is right up to a later line that undoes it. A new
        // terminal repeats that order, so "open a new terminal" sends people
        // nowhere, and `export PATH=...` in this shell fixes only this shell.
        crate::shim::ShimReach::Shadowed { line, found } => {
            let p = profile
                .as_ref()
                .map(|(p, _)| crate::util::redact_path(&p.display().to_string()))
                .unwrap_or_else(|| "your shell profile".to_string());
            (
                false,
                format!(
                    "{bin} shim set up in {p}, but line {line} comes after it and puts {} \
                     first, so a new terminal runs that {bin}, not the shim - \
                     `swapdex shim` adds swapdex's line again at the end of {p}",
                    crate::util::redact_path(&found.display().to_string()),
                ),
            )
        }
        crate::shim::ShimReach::Missing => (
            false,
            match resolved {
                Some((found, _)) => format!(
                    "{bin} shim installed but NOT taking effect - plain `{bin}` \
                     runs {} instead; add the shim first on PATH: \
                     export PATH=\"{shim_dir}:$PATH\"",
                    found.display()
                ),
                None => format!(
                    "{bin} shim installed but PATH has no `{bin}` at all - \
                     add it: export PATH=\"{shim_dir}:$PATH\""
                ),
            },
        ),
    }
}

pub fn doctor(paths: &Paths) -> Result<i32> {
    use std::os::unix::fs::PermissionsExt;
    // Stat BEFORE Store::open, which self-heals the mode to 0700 - otherwise
    // the permission check below could never observe a problem.
    let pre_mode = std::fs::metadata(paths.store_dir())
        .ok()
        .map(|m| m.permissions().mode() & 0o777);
    let store = Store::open(paths)?;
    let mut problems = 0u32;
    let color = crate::util::color_enabled();
    let mut report = |label: &str, ok: bool, msg: String| {
        let verdict = match (ok, color) {
            (true, true) => "\x1b[32mok\x1b[0m".to_string(),
            (false, true) => "\x1b[31mproblem\x1b[0m".to_string(),
            (true, false) => "ok".to_string(),
            (false, false) => "problem".to_string(),
        };
        println!("{label:<13} {verdict} - {msg}");
        if !ok {
            problems += 1;
        }
    };

    // Store directory. Store::open already tightened it to 0700; report what
    // it FOUND (pre_mode), or "ok" would paper over a store that sat
    // group-readable until this very run.
    let sd = paths.store_dir();
    let profiles = store.list();
    let count = format!(
        "{} profile{}",
        profiles.len(),
        if profiles.len() == 1 { "" } else { "s" }
    );
    match (pre_mode, std::fs::metadata(&sd)) {
        (Some(m), Ok(now)) if m & 0o077 != 0 && now.permissions().mode() & 0o077 == 0 => report(
            "store",
            true,
            format!("was mode {m:03o} - tightened to 0700 just now; {count}"),
        ),
        (_, Ok(now)) if now.permissions().mode() & 0o077 != 0 => report(
            "store",
            false,
            format!(
                "directory is group/world-accessible; run `chmod 700 {}`",
                crate::util::redact_path(&sd.display().to_string())
            ),
        ),
        (_, Ok(_)) => report("store", true, format!("0700, {count}")),
        (_, Err(e)) => report("store", false, format!("cannot stat store dir: {e}")),
    }

    // `settings::load` falls back to defaults when the file will not parse,
    // because every caller of it wants a value rather than an error. That makes
    // a corrupt file read as NO settings: every paused account is quietly back
    // in the proxy's rotation - the proxy reads this same file - the strategy
    // is back to default, and no listing looks any different. Nothing else can
    // say so, which leaves this screen.
    {
        let f = crate::settings::file(paths);
        match std::fs::read(&f) {
            Ok(bytes) if serde_json::from_slice::<serde_json::Value>(&bytes).is_err() => report(
                "settings",
                false,
                format!(
                    "{} will not parse, so it is being read as no settings at all - any \
                     account you paused is back in rotation. Fix the file, or delete it to \
                     start from defaults.",
                    crate::util::redact_path(&f.display().to_string())
                ),
            ),
            _ => {}
        }
    }

    // Live logins per tool.
    for adapter in adapters::all() {
        let tool = adapter.name();
        // The pointer first: this screen exists to tell somebody whether their
        // setup is sound, and reading the tool's own config dir made it print
        // "not logged in" four rows above its own "default -> 'work'".
        if let Some((name, email, signed_in)) = slot_active_login(paths, tool) {
            let who = with_plan(slot_who(&name, email, signed_in, tool), paths, tool);
            report(tool, true, format!("{who} (profile '{name}')"));
            if let Some(live) = tool_dir_disagrees(&store, paths, tool, &name) {
                report(
                    tool,
                    true,
                    format!("a plain `{}` would launch on '{live}'", tool_binary(tool)),
                );
            }
            continue;
        }
        match adapter.identity(paths) {
            Ok(Some(_)) if tool == "codex" && stale_codex_copy(paths).is_some() => {
                let name = stale_codex_copy(paths).unwrap_or_default();
                report(
                    tool,
                    false,
                    format!(
                        "{} holds an older copy of the login account '{name}' has - that \
                         account has refreshed in its own space since, so Codex cannot renew \
                         this copy and a plain `codex` asks to sign in. `swapdex use {} \
                         --tool codex` points it at the account.",
                        crate::util::redact_path(&paths.codex_dir().display().to_string()),
                        crate::util::shell_word(&name)
                    ),
                );
            }
            Ok(Some(id)) => {
                let saved = matched_profile_name(&store, tool, &id.account_id)
                    .map(|n| format!("profile '{n}'"))
                    .unwrap_or_else(|| {
                        format!(
                            "not saved - `swapdex add <name> --tool {}` keeps it",
                            add_tool_value(tool)
                        )
                    });
                report(
                    tool,
                    true,
                    format!("live login {} ({saved})", identity_line(&id)),
                );
            }
            Ok(None) => match macos_keychain_note(paths, tool) {
                Some(note) => report(tool, true, format!("not manageable - {note}")),
                None => report(tool, true, "not logged in".into()),
            },
            Err(_) => report(
                tool,
                false,
                "live login file unreadable; `swapdex use <profile>` can replace it, \
                 or log in again in the tool"
                    .into(),
            ),
        }
    }

    // macOS: swapdex swaps Claude's login INSIDE the Keychain, so a mismatch
    // between the item Claude reads and the one swapdex writes is the classic
    // "I switched but the old account is still active". Read-only; no-op off
    // macOS (Claude is file-based there).
    if let Some(diag) = crate::adapters::claude::keychain_diagnostic() {
        if let Some((ok, msg)) =
            keychain_verdict(&diag.found, diag.target.as_deref(), &diag.computed)
        {
            report("keychain", ok, msg);
        }
        if let Some(dir) = &diag.config_dir {
            report(
                "config-dir",
                true,
                format!(
                    "CLAUDE_CONFIG_DIR={} (swapdex must see the same value)",
                    crate::util::redact_path(dir)
                ),
            );
        }
    }

    // Permanent slots (the no-copy model): the slots, the default account the
    // claude shim follows, and whether the shim is installed.
    // Every check below lives inside this open. Skipping them when the registry
    // will not parse printed a SHORTER clean report, and a shorter clean report
    // reads as a healthier one - `doctor` said "everything looks healthy" about
    // a machine whose account registry `ls` was describing as damaged in a
    // paragraph. An absent check is not a passed one.
    let unreadable: Vec<&str> = crate::adapters::names()
        .into_iter()
        .filter(|t| crate::slots::Slots::open_for(paths, t).is_err())
        .collect();
    if !unreadable.is_empty() {
        // One file backs every tool, so name the tools once rather than
        // repeating the same path per tool - `ls` already words it this way.
        report(
            "registry",
            false,
            format!(
                "the account registry will not parse ({}), so the slot checks below were \
                 skipped - the slot directories still hold their logins. Restore {} from a \
                 backup, or re-register each with `swapdex adopt <name> <dir>`.",
                unreadable.join(", "),
                crate::util::redact_path(
                    &paths.store_dir().join("slots.json").display().to_string()
                )
            ),
        );
    }
    if let Ok(slots) = crate::slots::Slots::open(paths) {
        let list = slots.list();
        // An account whose copy of a shared file is its own file no longer
        // follows ~/.claude: an edit there (hooks, permissions, the status
        // line) never reaches that account's sessions, and nothing said so.
        let source = shared_source(paths, "claude-code");
        let mut private = Vec::new();
        let mut copies = Vec::new();
        for slot in &list {
            if slot.config_dir == source {
                continue;
            }
            let files = crate::slots::unshared_config(&slot.config_dir, &source, "claude-code");
            if files.is_empty() {
                continue;
            }
            private.push(format!(
                "'{}' keeps its own {}",
                slot.name,
                files.join(", ")
            ));
            for file in files {
                copies.push(crate::util::redact_path(
                    &slot.config_dir.join(file).display().to_string(),
                ));
            }
        }
        report(
            "sharing",
            private.is_empty(),
            if private.is_empty() {
                "Claude accounts share their settings and history".to_string()
            } else {
                format!(
                    "{}, so a change in {} does not reach those sessions - edit these too: {}{}",
                    private.join("; "),
                    crate::util::redact_path(&source.display().to_string()),
                    copies.join(", "),
                    if copies.iter().any(|c| c.ends_with("/settings.json")) {
                        ". `swapdex shim` links each settings.json back and keeps the copy"
                    } else {
                        ""
                    }
                )
            },
        );
        // Which swapdex the shims actually call. A shim embeds an ABSOLUTE
        // path to whichever swapdex wrote it, so with two copies installed -
        // npm and brew, say - updating one leaves the shims calling the
        // other. Nothing on screen says so: a fix ships, the user updates,
        // and the tool goes on running the old binary. That went unnoticed
        // for a full day here, and the check exists because of it.
        if let Ok(me) = std::env::current_exe() {
            let me = std::fs::canonicalize(&me).unwrap_or(me);
            let mut stale: Vec<(String, std::path::PathBuf)> = Vec::new();
            for tool in crate::adapters::names() {
                let f = crate::shim::shim_path_for(paths, tool);
                let Ok(text) = std::fs::read_to_string(&f) else {
                    continue;
                };
                let Some(called) = crate::shim::swapdex_path_in(&text) else {
                    continue;
                };
                let called = std::fs::canonicalize(&called).unwrap_or(called);
                if called != me {
                    stale.push((tool_binary(tool).to_string(), called));
                }
            }
            // Which binary a shim calls says nothing about what it does: a shim
            // an older build wrote calls this one and still runs the old
            // launcher, and this row said "the shims call this swapdex".
            let aged: Vec<&str> = ["claude-code", "codex"]
                .into_iter()
                .filter(|t| crate::shim::stale_shim(paths, t).is_some())
                .collect();
            report(
                "shim content",
                aged.is_empty(),
                if aged.is_empty() {
                    "the shims are the ones this swapdex writes".to_string()
                } else {
                    format!(
                        "the {} shim was written by an older swapdex - the next launch \
                         rewrites it, or run `swapdex shim` now",
                        tool_binary(aged[0])
                    )
                },
            );
            report(
                "shim target",
                stale.is_empty(),
                if stale.is_empty() {
                    format!("the shims call this swapdex ({})", me.display())
                } else {
                    format!(
                        "the {} shim calls a DIFFERENT swapdex ({}) - updating this one changes nothing it does; re-run `swapdex shim`",
                        stale[0].0,
                        stale[0].1.display()
                    )
                },
            );
        }

        // More than one real copy on PATH: one shadows the other, and
        // updating the shadowed one changes nothing anybody can see.
        let copies = crate::shim::swapdex_copies_on(&std::env::var("PATH").unwrap_or_default());
        report(
            "install",
            copies.len() < 2,
            match copies.len() {
                0 => "swapdex is not on PATH (running it by full path)".to_string(),
                1 => format!("one copy on PATH ({})", copies[0].display()),
                _ => format!(
                    "{} copies on PATH - `{}` wins and the rest are shadowed; keep one installer and remove the others",
                    copies.len(),
                    copies[0].display()
                ),
            },
        );
        // Whether this copy is the current one. The version check is the
        // only thing here that touches the network, and it is confined to
        // `doctor`: a check that ran on every command would be a request
        // nobody asked for. It exists because an install that silently did
        // NOTHING - a scope typo, a 404, no error the user kept - looks
        // exactly like an install that worked.
        let running = env!("CARGO_PKG_VERSION");
        match if paths.sandboxed() {
            None
        } else {
            crate::quota::latest_published()
        } {
            Some(latest) if crate::quota::is_behind(running, &latest) => report(
                "version",
                false,
                format!(
                    "running {running}, but {latest} is published - update, then check \
                     `swapdex --version` actually changed"
                ),
            ),
            Some(latest) => report("version", true, format!("{running} (latest is {latest})")),
            // Offline is not a fault: say what is known and move on.
            None => report(
                "version",
                true,
                format!("{running} - could not reach the registry to compare"),
            ),
        }

        if !list.is_empty() {
            report("slots", true, format!("{} account(s)", list.len()));
            match slots.default_dir() {
                Some(dir) => match list.iter().find(|r| r.config_dir == dir) {
                    Some(r) => report("default", true, format!("plain `claude` -> '{}'", r.name)),
                    // The shim exports this directory to CLAUDE_CONFIG_DIR without
                    // checking it, so an unresolvable pointer is not a cosmetic
                    // gap: a plain `claude` starts in a directory no account holds
                    // and asks for a fresh login. This arm used to print the name
                    // as "(unknown)" and still record the row as healthy.
                    None => report(
                        "default",
                        false,
                        format!(
                            "the default pointer names {}, which no account holds - a plain \
                             `claude` would start there and ask to log in again. Repoint it \
                             with `swapdex use <name>`.",
                            crate::util::redact_path(&dir.display().to_string())
                        ),
                    ),
                },
                // Name the tool the way the arm above does. Unqualified, this
                // read as "this machine has no default" on a machine whose
                // Codex default was reported two rows higher.
                None => report(
                    "default",
                    true,
                    "no default for a plain `claude` - `swapdex use <name>` sets it".into(),
                ),
            }
            // Conversations live inside the store they were started in, so
            // pointing `claude` at an account also decides which conversations
            // `-c` and `-r` can offer. When the default store holds work and is
            // not a registered account, that work becomes unreachable from a
            // plain `claude` with nothing to explain it - and swapdex is what
            // redirected it, so swapdex is what has to say so.
            {
                let bare = paths.claude_dir().to_path_buf();
                let registered = crate::slots::Slots::open_for(paths, "claude-code")
                    .map(|s| s.list().iter().any(|r| r.config_dir == bare))
                    .unwrap_or(false);
                let held = std::fs::read_dir(bare.join("projects"))
                    .map(|rd| rd.flatten().count())
                    .unwrap_or(0);
                // Out of reach only if `claude` is redirected somewhere that
                // does not list them: with no default it runs in ~/.claude
                // itself, and an account whose `projects` links into
                // ~/.claude/projects (what `share-history` sets up) lists them.
                let reachable = slots.default_dir().is_none_or(|dir| {
                    match (
                        std::fs::canonicalize(dir.join("projects")),
                        std::fs::canonicalize(bare.join("projects")),
                    ) {
                        (Ok(a), Ok(b)) => a == b,
                        _ => false,
                    }
                });
                if !registered && held > 0 && !reachable {
                    report(
                        "default store",
                        false,
                        format!(
                            "~/.claude holds {held} project(s) of conversations but is not a \
                             swapdex account, so a plain `claude -r` cannot reach them while \
                             another account is active - register it to switch back: \
                             `swapdex adopt personal {}`",
                            crate::util::redact_path(&bare.display().to_string())
                        ),
                    );
                }
            }
            // A name above another account's numbers is worse than no name: it
            // is not "missing information", it is wrong information, and every
            // figure on that row belongs to somebody else.
            {
                let mixed: Vec<String> = crate::slots::Slots::open_for(paths, "claude-code")
                    .map(|s| s.list())
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|r| {
                        crate::proxy::creds::identity_contradicts_login(&r.config_dir)
                            .map(|why| format!("'{}' is {why}", r.name))
                    })
                    .collect();
                // Stated, not counted as a problem: the evidence available here
                // cannot separate "two accounts got mixed" from "this person has
                // a personal plan and an organisation", and a problem count that
                // includes maybes is one people stop reading.
                for line in &mixed {
                    report("account identity", true, line.clone());
                }
            }
            // Two directories can hold ONE login. Nothing said so, and the
            // fleet then reads as more accounts than exist - while a rate limit
            // on one applies to its twin. Not a fault (keeping two directories
            // for one account is a fair thing to do), so it is stated rather
            // than counted as a problem.
            {
                let named: Vec<(String, Option<String>)> = crate::adapters::names()
                    .into_iter()
                    .flat_map(|t| {
                        crate::slots::Slots::open_for(paths, t)
                            .map(|s| s.list())
                            .unwrap_or_default()
                    })
                    .map(|r| {
                        (
                            r.name.clone(),
                            crate::proxy::creds::slot_account_uuid(&r.config_dir),
                        )
                    })
                    .collect();
                for group in crate::slots::slots_sharing_an_account(&named) {
                    report(
                        "shared account",
                        true,
                        format!(
                            "{} hold the same login in different directories - rotation \
                             counts them once, because a rate limit belongs to the account",
                            group.join(" and ")
                        ),
                    );
                }
            }
            // A slot named after a tool cannot be refused after the fact, but it
            // can be named: it reads as that tool's home and points elsewhere.
            {
                let colliding: Vec<String> = crate::slots::Slots::open_for(paths, "claude-code")
                    .map(|s| s.list())
                    .unwrap_or_default()
                    .into_iter()
                    .chain(
                        crate::slots::Slots::open_for(paths, "codex")
                            .map(|s| s.list())
                            .unwrap_or_default(),
                    )
                    .filter(|r| crate::slots::name_reads_as_a_tool_home(&r.name))
                    .map(|r| r.name)
                    .collect();
                if !colliding.is_empty() {
                    report(
                        "account names",
                        false,
                        format!(
                            "account '{}' reads as the tool's own home directory but points \
                             somewhere else - rename it so the two are not confused: \
                             `swapdex rename {} <name>` (the folder and login are untouched)",
                            colliding.join("', '"),
                            crate::util::shell_word(&colliding[0])
                        ),
                    );
                }
            }
            let (shim_ok, shim_msg) = shim_engagement(paths, "claude-code");
            report("shim", shim_ok, shim_msg);
        }
    }

    // The same question for Codex. Only Claude's shim was ever checked, so a
    // `codex` earlier on PATH than the shim left every switch unread with no
    // row to say so.
    if crate::slots::Slots::open_for(paths, "codex")
        .map(|s| !s.list().is_empty())
        .unwrap_or(false)
    {
        let (ok, msg) = shim_engagement(paths, "codex");
        report("shim:codex", ok, msg);
    }

    // Per-slot login health (read-only), for EVERY tool. Flag only a slot with
    // NO login yet, or one whose token sat unrefreshed past STALE_DAYS (by then
    // the refresh token itself may be revoked). Routine access-token expiry
    // (hours) is NOT flagged - every tool refreshes silently on the next run.
    // This walked Claude's registry alone, so a Codex slot that had never been
    // signed in produced no row, and no row reads as a passing one.
    use crate::adapters::claude::SlotLogin;
    for tool in crate::adapters::names() {
        let Ok(slots) = crate::slots::Slots::open_for(paths, tool) else {
            continue;
        };
        for r in slots.list() {
            let key = format!("slot:{}", r.name);
            // A bound slot is served from its authority. When that no longer
            // resolves the proxy refuses the account, whatever the old copy says.
            if tool == "claude-code"
                && r.config_dir.join(crate::claude_authority::RECORD).exists()
                && matches!(
                    crate::proxy::creds::slot_token_detail_for(paths, &r.config_dir),
                    Err(crate::proxy::creds::TokenUnavailable::NoLogin)
                )
            {
                report(
                    &key,
                    false,
                    crate::proxy::creds::TokenUnavailable::NoLogin.remedy(&r.name, tool),
                );
                continue;
            }
            match slot_login_of(paths, tool, &r.config_dir) {
                SlotLogin::Absent => report(
                    &key,
                    true,
                    format!(
                        "no login yet - `swapdex run {}{}` once signs it in",
                        crate::util::shell_word(&r.name),
                        tool_flag(tool)
                    ),
                ),
                SlotLogin::Present(Some(ts)) if now_ms() - ts > STALE_DAYS * 86_400_000 => {
                    let days = (now_ms() - ts) / 86_400_000;
                    report(
                        &key,
                        true,
                        format!(
                            "login idle ~{days}d - `swapdex run {}{}` once refreshes \
                             it (re-login if it asks)",
                            crate::util::shell_word(&r.name),
                            tool_flag(tool)
                        ),
                    );
                }
                // Fresh, or present-but-undeterminable: stay quiet - doctor
                // flags only what it can determine.
                SlotLogin::Present(_) => {}
            }
            let rejected = refresh_rejected_at(paths, tool, &r.config_dir, now_ms()).is_some();
            if tool == "claude-code" && !rejected {
                let now = now_ms();
                let covered = crate::long_token::current(&r.config_dir, now).is_some();
                let pays_only = only_pays(paths, &r.name);
                if let Some(end) = crate::refresh::claude_login_end(paths, &r.config_dir, now) {
                    let tz = crate::proxy::tz_offset();
                    report(
                        &key,
                        covered && pays_only,
                        if covered {
                            crate::long_token::covered_end_note(&end, &r.name, pays_only, now, tz)
                        } else {
                            crate::refresh::login_end_note(&end, &r.name, now, tz)
                        },
                    );
                }
                if let Some((note, asks)) =
                    crate::long_token::status_note(paths, &r.config_dir, &r.name, pays_only, now)
                {
                    report(&key, asks == crate::long_token::Asks::Nothing, note);
                }
            }
            if rejected {
                report(
                    &key,
                    false,
                    format!(
                        "the login server refused its renewal{} - it serves only until its \
                         current token lapses; `swapdex run {}{}` signs it in again",
                        said(crate::refresh::refusal_reason(paths, tool, &r.config_dir)),
                        crate::util::shell_word(&r.name),
                        tool_flag(tool)
                    ),
                );
            }
            // Not a fault: the guard is doing its job, and renewing under a
            // live session would retire the token that session is holding.
            // But it is why an account can sit days past its renewal, so the
            // screen that answers "is this sound" has to be able to say it.
            if renewal_deferred_for(paths, tool, &r.config_dir) {
                // The two tools defer for opposite reasons and one sentence
                // cannot serve both. A native Claude session refreshes its own
                // token hourly, so the login stays fresh and nothing waits on
                // exit - telling a Claude user it "renews once that session
                // exits" sends them to kill a healthy session. Codex renews only
                // when it runs, so there the session really is what stands in
                // the way, with a ceiling past which it no longer does.
                let why = match tool {
                    "claude-code" => "renewal deferred to native session - the running claude \
                                      session refreshes this login itself"
                        .to_string(),
                    _ => format!(
                        "renewal deferred - a running {} session holds this login; \
                         it renews once that session exits",
                        tool_binary(tool)
                    ),
                };
                report(&key, true, why);
            }
        }
    }

    // Live credential files hold refresh tokens - flag loose modes on ALL of
    // them, not just .claude.json (the store already self-tightens; the live
    // files are each tool's own, so we can only warn).
    // The bare paths, plus every slot: under the slot model each account keeps
    // its credential in its own directory, and this list checked only the file
    // a copy-model machine writes. On a machine set up with `run` or `migrate`
    // - the shape this tool steers people into - it therefore walked nothing
    // and reported a clean bill.
    let mut to_check = vec![
        paths.claude_credentials(),
        paths.codex_auth(),
        paths.gemini_oauth(),
        paths.antigravity_token(),
    ];
    for tool in crate::adapters::names() {
        if let Ok(slots) = crate::slots::Slots::open_for(paths, tool) {
            for r in slots.list() {
                if let Some(p) = paths.try_with_tool_dir(tool, &r.config_dir) {
                    to_check.extend([
                        p.claude_credentials(),
                        p.codex_auth(),
                        p.gemini_oauth(),
                        p.antigravity_token(),
                    ]);
                }
            }
        }
    }
    to_check.sort();
    to_check.dedup();
    for f in to_check {
        if let Ok(meta) = std::fs::metadata(&f) {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                report(
                    "perms",
                    false,
                    format!(
                        "{} is group/world-readable (holds tokens); run `chmod 600` on it",
                        crate::util::redact_path(&f.display().to_string())
                    ),
                );
            }
        }
    }
    // A corrupt live .claude.json breaks every claude switch with an error
    // users misread as a snapshot problem - diagnose it here by name.
    if paths.claude_config_json().exists() {
        if let Ok(bytes) = std::fs::read(paths.claude_config_json()) {
            if serde_json::from_slice::<Value>(&bytes).is_err() {
                report(
                    "claude-config",
                    false,
                    format!(
                        "{} is not valid JSON - claude switches will fail until it is \
                         repaired or removed (removing loses local settings like \
                         project trust)",
                        crate::util::redact_path(&paths.claude_config_json().display().to_string())
                    ),
                );
            }
        }
    }
    // .claude.json permissions (holds account PII).
    if let Ok(meta) = std::fs::metadata(paths.claude_config_json()) {
        if meta.permissions().mode() & 0o077 != 0 {
            report(
                "claude-config",
                false,
                format!(
                    "{} is group/world-readable; run `chmod 600` on it",
                    crate::util::redact_path(&paths.claude_config_json().display().to_string())
                ),
            );
        }
    }

    // Every saved snapshot must parse.
    let copy_of = copies_of_slots(paths, &store);
    for p in &profiles {
        for tool in &p.tools {
            match profile_detail(&store, &p.name, tool) {
                Some((_, _, Some("unreadable"))) => report(
                    &format!("profile:{}", p.name),
                    false,
                    format!(
                        "{tool} snapshot unreadable; log in to that account and run \
                         `swapdex add {} --tool {tool} --update`",
                        crate::util::shell_word(&p.name)
                    ),
                ),
                // The precondition matters: `add --update` snapshots whatever
                // is LIVE, so without "log in to that account first" the
                // remedy would overwrite this profile with the wrong account.
                Some((_, _, Some(m))) => match copy_of.get(&(p.name.clone(), tool.clone())) {
                    Some(slot) => report(
                        &format!("profile:{}", p.name),
                        true,
                        format!(
                            "{tool} snapshot {m}, a copy of the account slot '{slot}' keeps \
                             current - `swapdex rm {} --tool {}` drops it",
                            crate::util::shell_word(&p.name),
                            pretty_tool_flag(tool)
                        ),
                    ),
                    None => report(
                        &format!("profile:{}", p.name),
                        true,
                        format!(
                            "{tool} snapshot {m} - log in to that account and run \
                             `swapdex add {} --tool {tool} --update`",
                            crate::util::shell_word(&p.name)
                        ),
                    ),
                },
                _ => {}
            }
        }
    }

    // Backups: newest intact per tool (load_backup already skips torn ones).
    let mut kept = Vec::new();
    for tool in ["claude-code", "codex", "gemini", "antigravity"] {
        if let Ok(Some((stamp, _))) = store.load_backup(tool) {
            kept.push(format!("{tool} (newest {})", age_line(stamp)));
        }
    }
    if kept.is_empty() {
        report(
            "backups",
            true,
            "none yet (one is taken on every `use`; `swapdex restore` brings it back)".into(),
        );
    } else {
        report("backups", true, format!("intact - {}", kept.join(", ")));
    }

    // The proxy service. Its failure takes every session down at once, and this
    // check did not exist - so the outage that reads as "API error everywhere"
    // had nothing here to name it. The unit records an absolute path resolved at
    // install time; for an npm install that path carries the Node version, so
    // upgrading Node deletes it while the service still reads as installed.
    // A sandboxed run has no real service, and reading the machine's own unit
    // from a temporary store would report the developer's box, not the sandbox.
    let home = (!paths.sandboxed()).then(|| paths.home());
    // Every tool `service install --tool` accepts. It checked two of the four,
    // so a gemini or antigravity proxy could be down with doctor saying nothing.
    for tool in crate::store::KNOWN_TOOLS {
        let Some(path) = home.as_ref().map(|h| {
            if cfg!(target_os = "macos") {
                crate::service::launchd_path(h, tool)
            } else {
                crate::service::systemd_path(h, tool)
            }
        }) else {
            continue;
        };
        let Ok(body) = std::fs::read_to_string(&path) else {
            continue; // not installed for this tool: not a problem
        };
        let label = format!("service:{}", crate::commands::tool_binary(tool));
        match crate::service::unit_program(&body) {
            Some(prog) if std::path::Path::new(&prog).exists() => {
                let running = crate::proxy::running_proxy_for(paths, tool);
                if let Some((_, _, build)) = &running {
                    match stale_proxy_note(build, &crate::proxy::build_id(), tool) {
                        Some(note) => report(&label, false, note),
                        None => report(&label, true, "installed and running".into()),
                    }
                } else {
                    report(
                        &label,
                        false,
                        format!(
                            "installed but not running - `swapdex service install --tool {}` \
                             writes the unit and hands it back to the supervisor \
                             (sessions fall back to your own login until it is up)",
                            pretty_tool_flag(tool)
                        ),
                    );
                }
            }
            Some(prog) => report(
                &label,
                false,
                format!(
                    "points at {} which no longer exists - reinstall with \
                     `swapdex service install --tool {}` (an npm path carries the Node \
                     version, so upgrading Node breaks it)",
                    crate::util::redact_path(&prog),
                    pretty_tool_flag(tool)
                ),
            ),
            None => report(
                &label,
                false,
                format!("{} names no program - reinstall it", path.display()),
            ),
        }
    }

    // The pinned proxy address. `swapdex shim` refuses to write it unless a
    // proxy is alive, so pinning is safe - and then nothing watched it. When the
    // proxy went away, every session got "Connection refused" while the settings
    // still named an address nobody answered, and this health check said the
    // service was fine because it looked at the unit and the process, never at
    // the address. A pin nothing answers is a brick.
    {
        let settings_file = paths.claude_dir().join("settings.json");
        let pinned = std::fs::read_to_string(&settings_file)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| crate::shim::pinned_port(&v));
        if let Some(port) = pinned {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let answers =
                std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(700))
                    .is_ok();
            if answers {
                report(
                    "proxy pin",
                    true,
                    format!("Claude Code -> 127.0.0.1:{port}, answering"),
                );
            } else {
                report(
                    "proxy pin",
                    false,
                    format!(
                        "settings.json sends Claude Code to 127.0.0.1:{port} and nothing is \
                         answering there - every session gets 'Connection refused'. Start the \
                         proxy (`swapdex service install --tool claude`, from a terminal \
                         on this machine so it can read the Keychain), or remove the pin from \
                         {} to go direct.",
                        crate::util::redact_path(&settings_file.display().to_string())
                    ),
                );
            }
        }
    }

    // What a switch can actually reach, per tool. swapdex knew that nothing was
    // carrying a tool's traffic and never said so, so a session opened believing
    // swapdex was "on" for it was talking straight to the vendor.
    for tool in crate::adapters::names() {
        let accounts = crate::slots::Slots::open_for(paths, tool)
            .map(|s| s.list().len())
            .unwrap_or(0);
        let has_proxy = crate::proxy::running_proxy_for(paths, tool).is_some();
        if let Some(msg) = serving_reach(has_proxy, accounts) {
            report(&format!("reach:{}", tool_binary(tool)), true, msg);
        }
    }

    // Whether Codex's status line can show the account that pays. Every way the
    // route can be off is silent - the status line just goes back to the
    // window's own account - so name the state. Only with a Codex proxy up;
    // without one there is no payer to disagree with the window.
    if crate::proxy::running_proxy_for(paths, "codex").is_some() {
        let user_ca = ["CODEX_CA_CERTIFICATE", "SSL_CERT_FILE"]
            .into_iter()
            .find(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty()));
        let (ok, msg) = match (user_ca, crate::proxy::usage_port_for(paths, "codex")) {
            (Some(var), _) => (
                true,
                format!(
                    "{var} is set, so swapdex leaves Codex's CA alone - its status line \
                     shows each window's own account, not the one paying"
                ),
            ),
            // A window launched before the route pays through the proxy while
            // its status line reads its own account, whose numbers do not move
            // - so they sat still until a restart dropped them at once. Saying
            // "windows started before it" named none of them.
            (None, Some(port)) => {
                match crate::proc::codex_windows_without_usage_route(paths).as_slice() {
                    [] => (
                        true,
                        format!(
                            "Codex's status line reads the paying account (usage listener on \
                         127.0.0.1:{port})"
                        ),
                    ),
                    stale => (
                        false,
                        format!(
                            "{} Codex window(s) started before the usage route show their own \
                         account's usage, not the one paying - restart them: {}",
                            stale.len(),
                            stale
                                .iter()
                                .map(|pid| describe_pid(*pid))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ),
                }
            }
            (None, None) => (
                false,
                "the Codex proxy has no usage listener, so Codex's status line shows each \
                 window's own account - restart it (`swapdex service install --tool \
                 codex`) and read its log if the listener stays off"
                    .to_string(),
            ),
        };
        report("usage:codex", ok, msg);
    }

    // CLIs on PATH - informational (a codex-only user is not "broken").
    let mut found = Vec::new();
    for cli in ["claude", "codex", "gemini", "agy"] {
        if command_exists(cli) {
            found.push(cli);
        }
    }
    report(
        "tools",
        true,
        if found.is_empty() {
            "none of `claude`, `codex`, `gemini`, `agy` found on PATH".into()
        } else {
            format!("on PATH: {}", found.join(", "))
        },
    );

    if problems > 0 {
        println!(
            "\n{problems} problem{} found - each line above ends with its fix.",
            if problems == 1 { "" } else { "s" }
        );
        return Ok(9);
    }
    println!("\neverything looks healthy.");
    Ok(0)
}

pub fn rm(paths: &Paths, name: &str, yes: bool, sel: Option<ToolSel>) -> Result<i32> {
    // The parsed selection, like every other command's `--tool`. Taking a raw
    // string here meant `--tool claude` looked for `accounts/<name>/claude`
    // while the directory is `claude-code`, so the documented spelling could not
    // drop a Claude login - and any word at all was accepted.
    let tool = sel.and_then(one_tool);
    if let Some(c) = reject_bad_name(name) {
        return Ok(c);
    }
    let store = Store::open(paths)?;
    // A slot account is not a saved snapshot: removing it means "stop managing
    // this account", and the directory holding its login is left untouched, so
    // the account itself is never lost.
    // Both tools keep accounts here. Looking only in Claude's registry meant a
    // Codex account could not be removed at all, and the dashboard - which lists
    // both - reported "no account named X" for something it was showing.
    let is_slot = crate::adapters::names().into_iter().any(|t| {
        crate::slots::Slots::open_for(paths, t)
            .map(|s| s.get(name).is_some())
            .unwrap_or(false)
    });
    let is_profile = store.list().iter().any(|p| p.name == name);
    if !is_slot && !is_profile {
        eprintln!("swapdex: no account named '{name}'");
        return Ok(5);
    }
    // Naming a tool means "drop that tool", whatever else the name refers to.
    // The slot branch below used to run first, so on a name that was BOTH a
    // slot and a profile the flag was ignored and the whole account was
    // unregistered - the opposite of what was asked, and destructive.
    if let Some(t) = tool {
        // Both kinds: a tool can exist as a saved snapshot, as a registered
        // slot, or both. Looking only at snapshots answered "has no {t} login"
        // about a slot the listing was showing, and left no way to remove it
        // short of editing slots.json by hand.
        let dropped_snapshot = store.drop_tool(name, t)?;
        let dropped_slot = crate::slots::Slots::open_for_update(paths, t)
            .and_then(|mut sl| sl.remove(name))
            .unwrap_or(false);
        if !dropped_snapshot && !dropped_slot {
            eprintln!("swapdex: profile '{name}' has no {t} login");
            return Ok(5);
        }
        println!("dropped {t} from '{name}' (its live login keeps running, now unsaved)");
        if !name_still_known(paths, name) {
            drop_side_state(paths, name);
        }
        return Ok(0);
    }
    if is_slot {
        if !yes {
            use std::io::IsTerminal;
            let tty =
                std::io::stdin().is_terminal() || std::env::var_os("SWAPDEX_ASSUME_TTY").is_some();
            if !tty {
                eprintln!(
                    "swapdex: `rm {}` unregisters that account (its login and folder \
                     stay). Re-run with --yes to confirm.",
                    crate::util::shell_word(name)
                );
                return Ok(7);
            }
            if !yes_no(
                &format!(
                    "stop managing account '{name}'? Its login and folder stay, so \
                     `swapdex adopt` can bring it back. [y/N]: "
                ),
                false,
            ) {
                println!("kept '{name}'.");
                return Ok(0);
            }
        }
        // Every tool's registry, not the first one holding the name: one name
        // is one account across tools, and `mv` loops for the same reason.
        let mut dirs: Vec<std::path::PathBuf> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        for tool in crate::adapters::names() {
            let Ok(mut slots) = crate::slots::Slots::open_for_update(paths, tool) else {
                continue;
            };
            let Some(dir) = slots.get(name).map(|r| r.config_dir) else {
                continue;
            };
            // The removal takes the default pointer with it; a plain launch then
            // runs in the tool's own dir, on whatever login is left there.
            if slots.default_dir().as_deref() == Some(dir.as_path()) {
                warnings.push(format!(
                    "  '{name}' was the default for a plain `{bin}` - there is no default now, \
                     so it runs in {home} on whatever login is there. \
                     `swapdex use <name> --tool {bin}` picks one.",
                    bin = tool_binary(tool),
                    home =
                        crate::util::redact_path(&shared_source(paths, tool).display().to_string()),
                ));
            }
            slots.remove(name)?;
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
            if let Some(w) = last_slot_warning(
                crate::slots::Slots::open_for(paths, tool)
                    .map(|s| s.list().len())
                    .unwrap_or(0),
                crate::proxy::running_proxy_for(paths, tool).is_some(),
                tool,
            ) {
                warnings.push(w);
            }
        }
        println!("stopped managing '{name}'.");
        for d in &dirs {
            println!(
                "  its login is untouched at {}",
                crate::util::redact_path(&d.display().to_string())
            );
        }
        for w in &warnings {
            println!("{w}");
        }
        // A profile of the same name is a separate thing; leave it alone - but
        // say so, or the name stays listed and the removal reads as failed.
        if is_profile {
            println!(
                "  a saved profile named '{name}' is still here - `swapdex rm {} --yes` \
                 again removes it",
                crate::util::shell_word(name)
            );
        }
        // The preferences belong to whatever still answers to the name.
        if !name_still_known(paths, name) {
            drop_side_state(paths, name);
        }
        return Ok(0);
    }
    if !yes {
        // On a terminal, just ask; --yes stays for scripts (and remains the
        // only path when stdin is not a tty, exit 7 as documented).
        use std::io::IsTerminal;
        let tty =
            std::io::stdin().is_terminal() || std::env::var_os("SWAPDEX_ASSUME_TTY").is_some();
        if !tty {
            eprintln!(
                "swapdex: `rm {}` deletes the saved profile. Re-run with --yes to confirm.",
                crate::util::shell_word(name)
            );
            return Ok(7);
        }
        if !yes_no(
            &format!("delete saved profile '{name}'? The live login stays. [y/N]: "),
            false,
        ) {
            println!("kept '{name}'.");
            return Ok(0);
        }
    }
    let _lock = match store.lock() {
        Ok(g) => g,
        Err(crate::store::LockError::Busy) => {
            eprintln!(
                "swapdex: another swapdex is busy (a switch, or a `swapdex login` waiting \
                 for a sign-in). Finish or close it, then retry."
            );
            return Ok(4);
        }
        Err(crate::store::LockError::Unwritable(e)) => {
            eprintln!(
                "swapdex: the store is not writable ({e}) - check permissions/mount of \
                 the store directory"
            );
            return Ok(4);
        }
    };
    if !store.remove(name)? {
        eprintln!("swapdex: no profile named '{name}'");
        return Ok(5);
    }
    println!("removed profile '{name}' (any live login it matched keeps running, now unsaved)");
    // `settings::update` takes this same store lock, and a second open of it in
    // one process conflicts, so hand it back before forgetting the name.
    drop(_lock);
    if !name_still_known(paths, name) {
        drop_side_state(paths, name);
    }
    Ok(0)
}

/// Move everything an account is known by NAME to its new name.
///
/// Four stores key an account by name and match it exactly: its rotation
/// preferences (`disabled`, `priority`), its remembered usage readings, the
/// wait before its 1-year token is asked for usage again, and the timeline
/// that credits sessions and tokens. A rename that leaves the first behind
/// silently un-pauses the account; one that leaves the readings or the
/// timeline behind draws a row for a name nothing answers to, and one that
/// leaves the wait behind asks the account again inside a server's
/// `Retry-After`. They move together here
/// because the timeline used to move inside `Store::rename`, which the
/// slot-only rename never reaches. None of it is worth failing a rename that
/// already happened on disk.
fn carry_side_state(paths: &Paths, old: &str, new: &str) {
    if crate::settings::update(paths, |s| s.rename_account(old, new)).is_err() {
        eprintln!("swapdex: account renamed, but its rotation preferences could not be moved; check pause and order settings");
    }
    crate::long_token::rename_account(paths, old, new);
    crate::quota_cache::rename_account(paths, old, new);
    if let Ok(st) = Store::open(paths) {
        let _ = st.rename_timeline_account(old, new);
    }
}

/// Drop the same four stores. They outlive the account otherwise, and the next
/// account registered under that name inherits its pause, its rank and a
/// stranger's usage numbers.
///
/// The ledger is retired rather than dropped - see `retire_timeline_account`.
fn drop_side_state(paths: &Paths, name: &str) {
    if crate::settings::update(paths, |s| s.forget_account(name)).is_err() {
        eprintln!("swapdex: account removed, but its rotation preferences could not be cleared; check pause and order settings before reusing the name");
    }
    crate::long_token::forget_account(paths, name);
    crate::quota_cache::forget_account(paths, name);
    if let Ok(st) = Store::open(paths) {
        let _ = st.retire_timeline_account(name);
    }
}

/// Whether anything still answers to this name - a slot under any tool, or a
/// saved profile. A removal that leaves either behind is a partial one, and the
/// account's preferences still have an owner.
fn name_still_known(paths: &Paths, name: &str) -> bool {
    Store::open(paths).is_ok_and(|st| st.list().iter().any(|p| p.name == name))
        || crate::adapters::names()
            .into_iter()
            .any(|t| crate::slots::Slots::open_for(paths, t).is_ok_and(|s| s.get(name).is_some()))
}

pub fn rename(paths: &Paths, old: &str, new: &str) -> Result<i32> {
    if let Some(c) = reject_bad_name(old) {
        return Ok(c);
    }
    if let Some(c) = reject_bad_name(new).or_else(|| reject_reserved_name(new)) {
        return Ok(c);
    }
    // A slot account renames by mapping only: its directory (and so its Keychain
    // item, and so its login) must not move.
    //
    // Across every tool, not Claude's registry alone. Looking only there left a
    // Codex slot unfound: the snapshot was renamed and the slot kept its old
    // name, so one account answered to two - `ls` said one thing and the
    // registry another. `rm` already had this fix; rename did not.
    // An account can be BOTH a slot and a snapshot. Renaming the slot and
    // returning left the snapshot under the old name, so one account showed as
    // two rows - `after` and `before` side by side, each half of the same
    // login. Rename every kind that answers to this name.
    // EVERY tool's registry, not the first one `find_any_tool` happens to
    // name. Renaming one left the others behind, so an account holding both a
    // Claude and a Codex slot came out split in two - one login under two
    // names. 0.88.0 fixed the slot-vs-snapshot half of this; this is the
    // slot-vs-slot half.
    // Refuse BEFORE moving anything. The slot rename persists immediately, so
    // checking the profile collision afterwards left the slot renamed under a
    // message saying the rename had not happened. Only once the source is known
    // to exist: "there is nothing by that name" outranks "the new name is taken".
    let old_exists = Store::open(paths).is_ok_and(|st| st.list().iter().any(|p| p.name == old))
        || crate::adapters::names()
            .into_iter()
            .any(|t| crate::slots::Slots::open_for(paths, t).is_ok_and(|s| s.get(old).is_some()));
    if old_exists && Store::open(paths).is_ok_and(|st| st.profile_dir_exists(new)) {
        eprintln!("swapdex: a profile named '{new}' already exists");
        return Ok(6);
    }
    if old_exists {
        crate::store::claim_ledger_name(&paths.store_dir(), new);
    }
    let mut slot_renamed = false;
    for tool in adapters::all().iter().map(|a| a.name()) {
        if let Ok(mut slots) = crate::slots::Slots::open_for_update(paths, tool) {
            match slots.rename(old, new) {
                Ok(true) => slot_renamed = true,
                Ok(false) => {}
                Err(e) => {
                    eprintln!("swapdex: {e}");
                    return Ok(6);
                }
            }
        }
    }
    // No snapshot to move as well: the slot rename was the whole job.
    if slot_renamed
        && Store::open(paths)
            .map(|st| !st.list().iter().any(|p| p.name == old))
            .unwrap_or(true)
    {
        carry_side_state(paths, old, new);
        println!("renamed account '{old}' to '{new}'");
        return Ok(0);
    }
    let store = Store::open(paths)?;
    // Take the switch lock like every other store mutation, and make the
    // collision a first-class "already exists" (6) rather than a hard error -
    // a script must be able to tell "pick another name" from "disk broke".
    let _lock = match store.lock() {
        Ok(g) => g,
        Err(crate::store::LockError::Busy) => {
            eprintln!(
                "swapdex: another swapdex is busy (a switch, or a `swapdex login` waiting \
                 for a sign-in). Finish or close it, then retry."
            );
            return Ok(4);
        }
        Err(crate::store::LockError::Unwritable(e)) => {
            eprintln!(
                "swapdex: the store is not writable ({e}) - check permissions/mount of \
                 the store directory"
            );
            return Ok(4);
        }
    };
    // Source must be a REAL profile (ghost dirs with no known tools are
    // hidden from ls - acting on them here would contradict it)...
    if !store.list().iter().any(|p| p.name == old) {
        eprintln!("swapdex: no profile named '{old}'");
        return Ok(5);
    }
    // ...while the TARGET collision checks the directory itself: colliding
    // with a hidden ghost dir must still be a clean "exists" (6), not a
    // hard error from the rename syscall.
    if store.profile_dir_exists(new) {
        eprintln!("swapdex: a profile named '{new}' already exists");
        return Ok(6);
    }
    if store.rename(old, new)? {
        // `settings::update` takes this same store lock, and a second open of it
        // in one process conflicts, so hand it back before carrying the names.
        drop(_lock);
        carry_side_state(paths, old, new);
        println!("renamed profile '{old}' -> '{new}'");
        Ok(0)
    } else {
        eprintln!("swapdex: no profile named '{old}'");
        Ok(5)
    }
}

/// Onboarding in one step: run a tool's login flow, then save the result as a
/// named profile. Codex has a driveable CLI login; Claude Code signs in inside
/// the app, so for it swapdex guides the two-step manual path.
/// Repoint the default account at slot `name` (the `claude` shim follows this).
/// No credential is moved. Called by `use_account` when the name is a slot.
/// What a slot switch actually did, said plainly.
///
/// Moving the pointer is not the same as moving a conversation. Without a proxy
/// the change reaches the NEXT launch and nothing that is already running, and
/// reporting it as "this account now serves you" was simply false - the session
/// carried on with the old account while the line said otherwise.
pub fn switch_outcome_line(
    tool: &str,
    name: &str,
    proxy_running: bool,
    history_shared: bool,
) -> String {
    let bin = tool_binary(tool);
    if proxy_running {
        format!("{name} serves this session from the next turn ({bin} proxy is running)")
    } else {
        let mut out = format!("default {bin} account -> {name}\n");
        out.push_str(&format!(
            "  this applies to the NEXT {bin} you start; a session already open keeps the account it began with\n"
        ));
        // Only where a relay exists. Naming `swapdex proxy` for Gemini or
        // Antigravity pointed at a command that refuses to start, and without a
        // `--tool` the one it named starts Claude's.
        if crate::proxy::carries(tool) {
            out.push_str(&format!(
                "  to move one that is already running: swapdex proxy{}\n",
                tool_flag(tool)
            ));
        }
        // This used to warn that a switch changed which conversations `-c` and
        // `-r` could see, which was true and cost people time. Slots share their
        // history now, so it is no longer true - and a warning that has stopped
        // being true is worse than none, because it teaches a rule the tool no
        // longer follows. `share-history` repairs accounts made before that.
        if !history_shared {
            out.push_str(
                "  note: this account keeps its own conversation history - \
                 `swapdex share-history` makes them all reachable from every account",
            );
        }
        out
    }
}

/// Take the whole-store lock, or say which way it could not be taken.
///
/// `Err` carries the exit code the other store writers already use for both
/// causes, so a caller only has to hand it back.
fn store_lock_or_exit(store: &Store) -> std::result::Result<crate::store::LockGuard, i32> {
    match store.lock() {
        Ok(g) => Ok(g),
        Err(crate::store::LockError::Busy) => {
            eprintln!(
                "swapdex: another swapdex is busy (a switch, or a `swapdex login` waiting \
                 for a sign-in). Finish or close it, then retry."
            );
            Err(4)
        }
        Err(crate::store::LockError::Unwritable(e)) => {
            eprintln!(
                "swapdex: the store is not writable ({e}) - check permissions/mount of \
                 the store directory"
            );
            Err(4)
        }
    }
}

/// A direct `use` or `restore` intentionally selects the account again, so it
/// ends any prior serving override, including durable passthrough. The return
/// value says whether clearing it changed who pays and therefore needs its own
/// timeline event on an otherwise no-op credential selection.
fn clear_serving_choice(paths: &Paths, tool: &str) -> Result<bool> {
    let slots = crate::slots::Slots::open_for(paths, tool)?;
    let existed = slots.serving_pointer_file().exists();
    slots.clear_serving()?;
    Ok(existed)
}

fn use_slot_default(paths: &Paths, name: &str, tool: &str, dry_run: bool) -> Result<i32> {
    let bin = tool_binary(tool);
    if dry_run {
        println!("would set the default {bin} account -> {name}");
        return Ok(0);
    }
    let slots = crate::slots::Slots::open_for(paths, tool)?;
    // Slots share one conversation store, so nothing in a transcript says which
    // account produced it - the switch timeline is the only record, and `usage`
    // credits every token by it. Repointing the default IS a switch, so write
    // the same event `use <profile>` writes, under the same store lock.
    let store = Store::open(paths)?;
    let lock = match store_lock_or_exit(&store) {
        Ok(g) => g,
        Err(code) => return Ok(code),
    };
    crate::settings::note_choice(paths, &lock, tool, name);
    slots.set_default(name)?;
    store.append_timeline(tool, name, "use")?;
    drop(lock);
    let proxy = crate::proxy::running_proxy_for(paths, tool).is_some();
    println!(
        "{}",
        switch_outcome_line(
            tool,
            name,
            proxy,
            crate::slots::history_is_shared(paths, tool)
        )
    );
    // First-time nudge: without the shim, a plain launch won't follow this.
    // Only where both halves are true. `swapdex shim` installs the Claude and
    // Codex shims alone, and `run` refuses a tool with no per-account home, so
    // for Gemini and Antigravity this promised a shim that never arrives and a
    // command that cannot succeed. And `run` defaults to Claude: naming it
    // without the tool is the mistake `sign_in_remedy` was written to fix, so
    // following the tip after a Codex switch built a second account of the same
    // name under Claude.
    if crate::slots::home_var(tool).is_some() && !crate::shim::shim_path_for(paths, tool).exists() {
        println!(
            "  tip: run `swapdex shim` once so a plain `{bin}` follows your switches\n\
             \x20      (or launch directly with `swapdex run {}{}`)",
            crate::util::shell_word(name),
            tool_flag(tool)
        );
    }
    Ok(0)
}

/// Install shims for the supported clients that are present on this machine.
/// Each client is optional; finding one must not depend on finding the other.
pub fn install_shim(paths: &Paths) -> Result<i32> {
    install_requested_shims(paths, &["claude-code", "codex"])
}

fn install_requested_shims(paths: &Paths, requested: &[&str]) -> Result<i32> {
    let shim_dir = crate::shim::shim_bin_dir(paths);
    let mut installed = Vec::new();
    // Shims left as they are because this shell has no real binary to wrap,
    // as over ssh. Their PATH line can still be put right below.
    let mut kept = Vec::new();

    if requested.contains(&"claude-code") {
        match crate::shim::install_claude(paths)? {
            Some((shim, _)) => {
                println!("installed the claude shim at {}", shim.display());
                installed.push("claude");
            }
            None if crate::shim::installed_shim(paths, "claude-code").is_some() => {
                println!("  (no `claude` on PATH - kept the installed claude shim)");
                kept.push("claude");
            }
            None => println!("  (no `claude` on PATH - skipped its shim)"),
        }
    }
    if requested.contains(&"codex") {
        match crate::shim::install_codex(paths)? {
            Some(shim) => {
                println!("installed the codex shim at {}", shim.display());
                installed.push("codex");
            }
            None if crate::shim::installed_shim(paths, "codex").is_some() => {
                println!("  (no `codex` on PATH - kept the installed codex shim)");
                kept.push("codex");
            }
            None => println!("  (no `codex` on PATH - skipped its shim)"),
        }
    }
    if installed.is_empty() && kept.is_empty() {
        eprintln!(
            "swapdex: no `claude` or `codex` executable found on PATH - install Claude Code or \
             Codex, then rerun `swapdex shim`"
        );
        return Ok(1);
    }

    // Up to 0.167.37 this also pinned the proxy address into settings.json, so
    // a `claude` started outside the shim reached the proxy too. Claude reads
    // that address once, at startup, so a session started while the proxy was
    // down could not start at all. Run inside an account's session, the pin
    // also replaced that account's link to the shared settings with a copy,
    // and the copy stopped following ~/.claude - hooks and permissions
    // included. The shim hands the address to every session it starts, and
    // starts the proxy first. Undo what the older versions wrote.
    if installed.contains(&"claude") {
        unpin_shared_settings(paths);
        report_relinked(paths, &relink_own_settings(paths));
    }

    let in_place: Vec<&str> = installed.iter().chain(&kept).copied().collect();
    // Put it on PATH ourselves. Leaving that to the user is how the shim ends up
    // installed but never reached: `swapdex use` then flips a pointer nothing
    // reads, and the switch appears to work while changing nothing.
    let names: Vec<String> = in_place.iter().map(|name| format!("`{name}`")).collect();
    let names = names.join(" or ");
    match crate::shim::ensure_on_path_for(paths, &shim_dir)? {
        crate::shim::PathSetup::AlreadyThere => {
            // On the PATH is not the same as WINNING it. Reporting membership as
            // success is how the shim ends up installed and never reached: the
            // proxy is never used and `serve` silently does nothing, while the
            // install says everything is fine. Say which entry holds the name.
            let entries: Vec<String> = std::env::var("PATH")
                .unwrap_or_default()
                .split(':')
                .map(str::to_string)
                .collect();
            let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
            for binary in &in_place {
                match crate::shim::path_verdict_for(&shim_dir, &refs, binary) {
                    crate::shim::PathVerdict::Wins => println!(
                        "  it is already on your PATH - a plain `{binary}` goes through its shim"
                    ),
                    crate::shim::PathVerdict::Shadowed(winner) => println!(
                        "  it is on your PATH but {} comes first and holds `{binary}`, so the \
                         {binary} shim never runs - `swapdex serve` would change nothing.\n\
                         \x20     put the shim ahead of it:  export PATH=\"{}:$PATH\"",
                        crate::util::redact_path(&winner),
                        shim_dir.display()
                    ),
                    crate::shim::PathVerdict::Absent => println!(
                        "  add this to your shell profile so it wins over the real {binary}:\n\
                         \x20     export PATH=\"{}:$PATH\"",
                        shim_dir.display()
                    ),
                }
            }
        }
        crate::shim::PathSetup::Added(profile) => {
            println!(
                "  added it to {} - open a new terminal (or `source` that file) and a plain \
                 {names} goes through the installed shim",
                crate::util::redact_path(&profile.display().to_string()),
            );
        }
        crate::shim::PathSetup::InProfile(profile) => {
            println!(
                "  {} already has it - a plain {names} goes through the installed shim in a \
                 new terminal, or here after `source` of that file",
                crate::util::redact_path(&profile.display().to_string()),
            );
        }
        crate::shim::PathSetup::AddedAgain(profile) => {
            println!(
                "  a later line in {p} put another {names} ahead of the shim, so swapdex's \
                 line was added again at the end of {p} - open a new terminal",
                p = crate::util::redact_path(&profile.display().to_string()),
            );
        }
        crate::shim::PathSetup::Manual => {
            println!(
                "  add this to your shell profile so the installed shims win:\n\
                 \x20     export PATH=\"{}:$PATH\"",
                shim_dir.display()
            );
        }
    }
    Ok(0)
}

/// A [Y/n] prompt defaulting to yes. Non-interactive (no TTY) returns false so
/// onboarding never blocks a script - it prints guidance instead.
fn ask_yes(question: &str) -> bool {
    use std::io::IsTerminal;
    let tty = std::io::stdin().is_terminal() || std::env::var_os("SWAPDEX_ASSUME_TTY").is_some();
    if !tty {
        return false;
    }
    matches!(
        prompt(&format!("{question} [Y/n]"), "y").as_deref(),
        Some("y") | Some("Y") | Some("")
    )
}

/// The marker written once onboarding has been shown, so a bare `swapdex` does
/// not re-run the guided flow on every launch.
fn onboarded_marker(paths: &Paths) -> std::path::PathBuf {
    paths.store_dir().join("onboarded")
}

/// Installed native clients whose plain launch still bypasses Swapdex.
fn available_missing_shims(paths: &Paths) -> Vec<&'static str> {
    ["claude-code", "codex"]
        .into_iter()
        .filter(|tool| {
            !crate::shim::shim_path_for(paths, tool).exists()
                && crate::shim::real_tool(paths, tool).is_some()
        })
        .collect()
}

/// True when a bare `swapdex` has an available client to wrap, an unregistered
/// Claude dir, or an unslotted profile account.
pub fn needs_onboarding(paths: &Paths) -> bool {
    if onboarded_marker(paths).exists() {
        return false;
    }
    if !available_missing_shims(paths).is_empty() {
        return true;
    }
    let Ok(slots) = crate::slots::Slots::open(paths) else {
        return false;
    };
    let has_unregistered = paths
        .discover_claude_config_dirs()
        .iter()
        .any(|d| !slots.list().iter().any(|r| &r.config_dir == d));
    if has_unregistered {
        return true;
    }
    if let Ok(store) = Store::open(paths) {
        return migration_tools(None).into_iter().any(|tool| {
            crate::slots::Slots::open_for(paths, tool)
                .map(|tool_slots| {
                    classify_migrations(&store, &tool_slots, tool)
                        .iter()
                        .any(|profile| profile.class == MigrationClass::NeedsSlot)
                })
                .unwrap_or(false)
        });
    }
    false
}

/// Guided first-run: detect what the user already has and walk them to a safe
/// slot setup, one [Y/n] at a time. Explains the win, hides the machinery.
pub fn onboard(paths: &Paths) -> Result<i32> {
    println!("swapdex gives each account its own space, so switching never logs you out.\n");

    // State 3: existing ~/.claude-* dirs the user runs by hand, not yet registered.
    let slots_now = crate::slots::Slots::open(paths)?;
    let unregistered: Vec<std::path::PathBuf> = paths
        .discover_claude_config_dirs()
        .into_iter()
        .filter(|d| !slots_now.list().iter().any(|r| &r.config_dir == d))
        .collect();
    if !unregistered.is_empty() {
        println!("Found Claude config dirs you already use:");
        for d in &unregistered {
            println!("  {}", d.display());
        }
        if ask_yes("Register them as swapdex accounts?") {
            let mut s = crate::slots::Slots::open_for_update(paths, "claude-code")?;
            for d in &unregistered {
                let name = d
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.trim_start_matches(".claude-").to_string())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| "account".into());
                match s.adopt(&name, d) {
                    Ok(r) => println!("  registered '{}'", r.name),
                    Err(e) => eprintln!("  skipped {}: {e}", d.display()),
                }
            }
        }
        println!();
    }

    // State 2: copy-model profiles classified against slot account identities.
    if let Ok(store) = Store::open(paths) {
        let mut legacy = 0;
        let mut copies = 0;
        for tool in migration_tools(None) {
            let slots = crate::slots::Slots::open_for(paths, tool)?;
            for profile in classify_migrations(&store, &slots, tool) {
                match profile.class {
                    MigrationClass::NeedsSlot => legacy += 1,
                    MigrationClass::CopyOfSlot(_) => copies += 1,
                    MigrationClass::AlreadySlotted | MigrationClass::Unreadable => {}
                }
            }
        }
        let mut reported_copies = false;
        if legacy > 0 {
            let profile_label = if legacy == 1 {
                "profile login"
            } else {
                "profile logins"
            };
            println!(
                "You have {legacy} saved Claude/Codex {profile_label} on the old copy-switch model \
                 (the one that could log you out)."
            );
            if ask_yes("Give each its own space now?") {
                migrate(paths, None)?;
                reported_copies = true;
                println!();
            }
        }
        if copies > 0 && !reported_copies {
            let copy_label = if copies == 1 {
                "profile copy"
            } else {
                "profile copies"
            };
            println!(
                "You also have {copies} saved {copy_label} whose account already lives in a \
                 differently named slot; nothing needs to be migrated for those."
            );
        }
    }

    // Casual convenience: offer only shims that can wrap a client this machine
    // actually has. Each tool can arrive later, so explicit `onboard` checks
    // again even when an older shim is already present.
    let missing_shims = available_missing_shims(paths);
    let question = match missing_shims.as_slice() {
        ["claude-code"] => Some(
            "Make a plain `claude` follow `swapdex use`? (installs a small shim)",
        ),
        ["codex"] => Some(
            "Make a plain `codex` follow `swapdex use --tool codex`? (installs a small shim)",
        ),
        ["claude-code", "codex"] => Some(
            "Make plain `claude` and `codex` follow their `swapdex use` selections? (installs small shims)",
        ),
        _ => None,
    };
    if let Some(question) = question {
        if ask_yes(question) {
            install_requested_shims(paths, &missing_shims)?;
            println!();
        }
    }

    // Mark it shown so a bare `swapdex` does not re-run this every launch.
    let _ = crate::atomic::write_managed(&onboarded_marker(paths), b"1");

    // Wrap up from the same union every account-facing command uses. A person
    // may decline migration and keep a usable snapshot, and slots now exist
    // for four tools; counting two slot registries called both states empty.
    if !has_any_account(paths) {
        println!(
            "No accounts yet. Install your native client if needed, then sign in inside a new slot:\n\
             \x20 Codex:  swapdex run work --tool codex -- login --device-auth\n\
             \x20 Claude: swapdex run work --tool claude -- auth login\n\
             Use the command for your client; `work` is an example account name.\n\
             Continue with shim activation and launch selection:\n\
             \x20 https://github.com/youdie006/swapdex#quick-start"
        );
    } else {
        println!("You're set. `swapdex ui` shows your accounts and switches between them.");
    }
    Ok(0)
}

/// Create permanent slots for copy-model Claude and Codex profiles matched by
/// account, so they can be used via `run`/`use` with no credential copying.
///
/// Still does NOT import a token: a slot's login is created by a fresh sign-in,
/// and swapdex never writes a credential. What it writes for a slot it just made
/// is the account id that slot is FOR, which is an identifier, not a secret -
/// see the marker below.
pub fn migrate(paths: &Paths, sel: Option<MigrationToolSel>) -> Result<i32> {
    let store = Store::open(paths)?;
    let tools = migration_tools(sel);
    if tools.is_empty() {
        eprintln!("swapdex: migrate supports only claude and codex");
        return Ok(2);
    }
    for (index, tool) in tools.into_iter().enumerate() {
        if index > 0 {
            println!();
        }
        println!("{}:", pretty_tool(tool));
        let mut slots = crate::slots::Slots::open_for_update(paths, tool)?;
        let classified = classify_migrations(&store, &slots, tool);
        let mut created = Vec::new();
        let mut renamed = Vec::new();
        let mut copies = Vec::new();
        let mut unreadable = Vec::new();
        let mut assigned_accounts: Vec<(String, String)> = Vec::new();
        let taken: Vec<String> = slots.list().into_iter().map(|r| r.name).collect();
        let mut taken = taken;
        for profile in classified {
            match profile.class {
                MigrationClass::AlreadySlotted => {}
                MigrationClass::CopyOfSlot(slot_name) => {
                    copies.push((profile.name, slot_name));
                }
                MigrationClass::Unreadable => unreadable.push(profile.name),
                MigrationClass::NeedsSlot => {
                    if let Some((_, slot_name)) = assigned_accounts.iter().find(|(account, _)| {
                        profile.account_id.as_deref() == Some(account.as_str())
                    }) {
                        copies.push((profile.name, slot_name.clone()));
                        continue;
                    }
                    let collides = taken.iter().any(|name| name == &profile.name);
                    let name = if crate::slots::name_reads_as_a_tool_home(&profile.name)
                        || crate::slots::name_is_reserved(&profile.name)
                        || collides
                    {
                        crate::slots::suggest_non_colliding(&profile.name, &taken)
                    } else {
                        profile.name.clone()
                    };
                    if name != profile.name {
                        renamed.push((profile.name, name.clone()));
                    }
                    let account = profile.account_id.as_deref().ok_or_else(|| {
                        anyhow::anyhow!("migration account disappeared after classification")
                    })?;
                    // Which account this slot is FOR, before anyone has signed
                    // into it - otherwise the next run reads no account id here
                    // and offers to create the same slot again. Written with the
                    // secret writer for its atomicity, not its secrecy: a torn
                    // write would name the wrong account, and it is the only
                    // atomic writer there is. The id itself is an identifier,
                    // and a real login always outranks it when one arrives.
                    let rec = slots.create_initialized(&name, |dir| {
                        crate::atomic::write_secret(
                            &dir.join(MIGRATED_ACCOUNT_MARKER),
                            account.as_bytes(),
                        )
                    })?;
                    if let Some(account) = &profile.account_id {
                        assigned_accounts.push((account.clone(), name.clone()));
                    }
                    crate::slots::link_shared_config(
                        &rec.config_dir,
                        &shared_source(paths, tool),
                        tool,
                    );
                    taken.push(name.clone());
                    created.push(name);
                }
            }
        }
        if !created.is_empty() {
            for (profile, slot_name) in renamed {
                println!(
                    "  '{profile}' cannot be used as this slot name, so the account is named '{slot_name}'"
                );
            }
            println!("  Created slots for: {}", created.join(", "));
            println!("  Sign in to each once:");
            for name in &created {
                println!("    swapdex run {name} --tool {}", pretty_tool_flag(tool));
            }
        }
        for (profile, slot_name) in &copies {
            println!(
                "  Saved profile '{profile}' is a saved copy of slot '{slot_name}' - nothing to \
                 do; leave it alone or remove it with `swapdex rm {} --tool {}`.",
                crate::util::shell_word(profile),
                pretty_tool_flag(tool)
            );
        }
        for profile in &unreadable {
            println!(
                "  Could not read the account ID from saved profile '{profile}'; no slot was created."
            );
        }
        if created.is_empty() && copies.is_empty() && unreadable.is_empty() {
            println!("  Nothing to migrate.");
        }
    }
    Ok(0)
}

/// Share MCP servers across slots. Each Claude slot keeps its own `.claude.json`
/// (which mixes the per-account `oauthAccount` with the shareable `mcpServers`),
/// so MCP config cannot simply be symlinked like `settings.json`. This copies the
/// `mcpServers` block from the bare `~/.claude.json` into every slot's own
/// `.claude.json`, preserving each slot's account identity and other keys. Run it
/// after logging into your slots (a slot has no `.claude.json` until first login).
///
/// It merges: a server the bare config has is added or refreshed, and a server
/// only a slot has is kept. Replacing the whole block deleted servers accounts
/// had added for themselves. The source is always the bare `~/.claude.json`,
/// not `claude_config_json()`, which follows CLAUDE_CONFIG_DIR: run from a
/// session inside a slot, that copied the slot's own servers to every account.
pub fn sync_mcp(paths: &Paths) -> Result<i32> {
    let src_path = paths.home().join(".claude.json");
    let src: Value = if src_path.exists() {
        serde_json::from_slice(&crate::atomic::read_regular(&src_path)?).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let mcp = src
        .get("mcpServers")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let n = mcp.as_object().map(|o| o.len()).unwrap_or(0);
    if n == 0 {
        println!("No MCP servers in ~/.claude.json to share.");
        return Ok(0);
    }
    let shared = mcp.as_object().cloned().unwrap_or_default();
    let slots = crate::slots::Slots::open(paths)?;
    let mut synced = 0;
    let mut pending = 0;
    let mut kept = 0;
    for r in slots.list() {
        let target = r.config_dir.join(".claude.json");
        if !target.exists() {
            pending += 1;
            continue;
        }
        let mut cfg: Value =
            serde_json::from_slice(&crate::atomic::read_regular(&target)?).unwrap_or(Value::Null);
        let Some(obj) = cfg.as_object_mut() else {
            continue;
        };
        let servers = obj
            .entry("mcpServers")
            .or_insert_with(|| serde_json::json!({}));
        if !servers.is_object() {
            *servers = serde_json::json!({});
        }
        let servers = servers.as_object_mut().expect("mcpServers is an object");
        kept += servers.keys().filter(|k| !shared.contains_key(*k)).count();
        let mut changed = false;
        for (name, spec) in &shared {
            if servers.get(name) != Some(spec) {
                servers.insert(name.clone(), spec.clone());
                changed = true;
            }
        }
        if changed {
            crate::atomic::write_secret(&target, &serde_json::to_vec(&cfg)?)?;
        }
        synced += 1;
    }
    println!("shared {n} MCP server(s) into {synced} account(s).");
    if kept > 0 {
        println!("  kept {kept} server(s) that only an account has (sync-mcp never removes one).");
    }
    if pending > 0 {
        println!(
            "  {pending} account(s) have no login yet - sign them in from `swapdex ui` (the `l` key)."
        );
    }
    Ok(0)
}

/// Register an existing `CLAUDE_CONFIG_DIR` directory as a slot, in place.
pub fn adopt_slot(
    paths: &Paths,
    name: &str,
    dir: &std::path::Path,
    sel: Option<ToolSel>,
) -> Result<i32> {
    let tool = single_tool(sel, "adopt")?;
    let mut slots = crate::slots::Slots::open_for_update(paths, tool)?;
    let rec = slots.adopt(name, dir)?;
    println!(
        "registered '{}' ({tool}) -> {}",
        rec.name,
        rec.config_dir.display()
    );
    Ok(0)
}

/// An absent credential is the only unbound slot that may skip association.
/// On macOS the Keychain is authoritative; an old credential file cannot prove
/// the item exists. Query only the exact service's attributes, never its secret.
fn claude_slot_credential_absent(paths: &Paths, dir: &std::path::Path) -> Result<bool> {
    if cfg!(target_os = "macos") && !paths.sandboxed() && std::env::var_os("SWAPDEX_ROOT").is_none()
    {
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        let service = crate::adapters::claude::slot_service(dir);
        let mut check = std::process::Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", &service])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("check selected Claude Keychain service")?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = check.try_wait()? {
                return match status.code() {
                    Some(44) => Ok(true),
                    Some(0) => Ok(false),
                    _ => bail!("cannot verify whether the selected Claude Keychain item exists"),
                };
            }
            if Instant::now() >= deadline {
                check.kill().ok();
                check.wait().ok();
                bail!("timed out checking the selected Claude Keychain item");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    match std::fs::symlink_metadata(dir.join(".credentials.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error).context("inspect selected Claude credential"),
        Ok(_) => Ok(false),
    }
}

/// Guard a managed Claude launch before exec. A bound descriptor always wins;
/// otherwise a present slot login must be associated with a matching live
/// native store before either inference or a new explicit authentication.
fn prepare_claude_launch(
    paths: &Paths,
    dir: &std::path::Path,
    authentication: bool,
    known_slot: bool,
) -> Result<Option<crate::claude_authority::Authority>> {
    let marker = dir.join(crate::claude_authority::RECORD);
    let bound = match std::fs::symlink_metadata(&marker) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).context("inspect Claude authority marker"),
    };
    let registered = if known_slot || bound {
        true
    } else {
        let slots = crate::slots::Slots::open_for(paths, "claude-code")?;
        let mut directories: Vec<_> = slots
            .list()
            .into_iter()
            .map(|slot| slot.config_dir)
            .collect();
        directories.extend(slots.default_dir());
        if directories.iter().any(|registered| registered == dir) {
            true
        } else {
            if let Ok(actual) = std::fs::canonicalize(dir) {
                if directories.iter().any(|registered| {
                    std::fs::canonicalize(registered).is_ok_and(|registered| registered == actual)
                }) {
                    // Claude hashes the raw config path for its Keychain key.
                    // Neither treating this alias as independent nor silently
                    // rewriting it can safely select that authentication store.
                    bail!("Claude config aliases a managed account; use its registered config directory or `swapdex run <account>`");
                }
            }
            false
        }
    };
    if !bound && !registered {
        return Ok(None); // caller-chosen, unregistered CLAUDE_CONFIG_DIR
    }
    if !bound && !claude_slot_credential_absent(paths, dir)? {
        crate::claude_authority::reconcile_live(paths, dir)?;
    }
    let authority = if authentication {
        crate::claude_authority::resolve_for_authentication(paths, dir)?
    } else {
        crate::claude_authority::resolve(paths, dir)?
    };
    Ok(Some(authority))
}

/// Launch Claude in `<name>`'s permanent slot (create the slot on first use).
/// swapdex never writes the credential here - the tool's own login does, into
/// the slot's own `CLAUDE_CONFIG_DIR`. `exec` replaces this process, so this
/// only returns on failure.
pub fn run_account(
    paths: &Paths,
    name: &str,
    sel: Option<ToolSel>,
    no_launch: bool,
    args: &[String],
) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    let tool = single_tool(sel, "run")?;
    let Some(home_var) = crate::slots::home_var(tool) else {
        eprintln!(
            "swapdex: {tool} has no per-account home to launch into - only claude and codex do"
        );
        return Ok(2);
    };
    let mut slots = crate::slots::Slots::open_for_update(paths, tool)?;
    let rec = match slots.get(name) {
        Some(r) => r,
        None => slots.create(name)?,
    };
    crate::slots::link_shared_config(&rec.config_dir, &shared_source(paths, tool), tool);
    // The registry write is done. What follows launches the tool and never
    // returns, so the lock must be given back here rather than at a scope end
    // that `exec` will not reach.
    drop(slots);
    if tool == "claude-code" && crate::long_token::running_on(paths, &rec.config_dir) {
        eprintln!(
            "swapdex: '{name}' runs on its 1-year token, so claude.ai connectors are off \
             in this session - /login brings them back"
        );
    }
    if no_launch {
        println!("account '{name}' is ready ({tool})");
        println!(
            "  its home: {}",
            crate::util::redact_path(&rec.config_dir.display().to_string())
        );
        return Ok(0);
    }
    let bin = tool_binary(tool);
    if !command_exists(bin) {
        eprintln!("swapdex: `{bin}` isn't on your PATH. Install it, then retry.");
        return Ok(3);
    }
    // A named run is the direct path used to create or refresh this slot's own
    // login. If our shim wins PATH, invoking the bare name loops through managed
    // proxy startup before the new slot has a credential and the login client
    // never opens. Step over that shim exactly as the dashboard sign-in does.
    let Some(exe) = crate::shim::real_tool(paths, tool) else {
        eprintln!(
            "swapdex: real `{bin}` executable not found behind the installed shim. \
             Reinstall `{bin}`, then retry."
        );
        return Ok(3);
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args);
    configure_managed_tool_home(&mut cmd, tool, home_var, &rec.config_dir);
    if tool == "claude-code" {
        let authentication = crate::shim::claude_authentication_command(args);
        let authority = prepare_claude_launch(paths, &rec.config_dir, authentication, true)?
            .context("selected Claude account has no launch authority")?;
        authority.configure_launch(paths, &mut cmd, authentication)?;
    }
    // This is the path a sign-in takes, and signing in must reach the vendor
    // directly. An inherited proxy address both breaks the OAuth code exchange
    // and answers with whichever account the proxy already holds - so a fresh
    // slot appears to be signed in as somebody else, or its prompt takes no
    // input at all. A slot launched here serves itself, so the proxy has nothing
    // to add either way.
    for var in ["ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY"] {
        cmd.env_remove(var);
    }
    let err = cmd.exec();
    Err(anyhow::anyhow!("failed to launch {bin}: {err}"))
}

/// Called by the generated shim for every nonempty Claude config directory.
/// All text passed to the native executable remains individual argv elements.
pub fn launch_claude_authority(
    paths: &Paths,
    native: &std::path::Path,
    args: &[String],
) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    let dir = std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| {
            anyhow::anyhow!("a linked Claude launch requires its session config directory")
        })?;
    let authentication = crate::shim::claude_authentication_command(args);
    let mut cmd = Command::new(native);
    cmd.args(args);
    if let Some(authority) = prepare_claude_launch(paths, &dir, authentication, false)? {
        authority.configure_launch(paths, &mut cmd, authentication)?;
    }
    Err(anyhow::anyhow!("could not launch Claude: {}", cmd.exec()))
}

/// Why a token could not be used, without guessing which kind of failure it was.
///
/// `token_usable` rejects an empty token and a malformed one alike, so a
/// credential that came back EMPTY - on macOS, a Keychain that would not open
/// for this shell - was reported as a corrupt snapshot with `add --update`
/// offered as the fix. That would overwrite a perfectly good saved copy with
/// whatever this shell can see, which is nothing. Other accounts in the same
/// listing said plainly that the keychain could not be read; only this branch
/// guessed, and guessed destructively.
pub fn unusable_token_reason(token: &str, unreadable: Option<&str>) -> String {
    if !token.is_empty() {
        return "saved token unusable (corrupt snapshot?) - `swapdex add <name> --update` \
                re-saves it"
            .to_string();
    }
    match unreadable {
        Some(why) => why.to_string(),
        None => "its credential read back empty here - nothing was saved wrong; \
                 run this where the login can be read"
            .to_string(),
    }
}

/// Where a capture reads the credential from.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CaptureSource {
    /// The live login - what every capture has always read.
    LiveHome,
    /// The account's own slot directory.
    Slot,
}

/// Which one `--from-slot` selects.
///
/// A stale saved copy did not mean a bad login: the slot holds a good one, which
/// is why the account serves turns fine. Only the snapshot was old, and the sole
/// path that could refresh it ran inside the interactive sign-in key - so the
/// only way to clear the marker was to sign in again for no reason.
pub fn capture_source(from_slot: bool) -> CaptureSource {
    if from_slot {
        CaptureSource::Slot
    } else {
        CaptureSource::LiveHome
    }
}

pub(crate) fn sign_in_child(paths: &Paths, name: &str, tool: &str) -> (bool, String) {
    let Some(home_var) = crate::slots::home_var(tool) else {
        return (
            false,
            format!("{tool} has no per-account home to sign into"),
        );
    };
    let mut slots = match crate::slots::Slots::open_for_update(paths, tool) {
        Ok(s) => s,
        Err(e) => return (false, format!("cannot open the account list: {e}")),
    };
    let rec = match slots.get(name) {
        Some(r) => r,
        None => match slots.create(name) {
            Ok(r) => {
                crate::slots::link_shared_config(&r.config_dir, &shared_source(paths, tool), tool);
                r
            }
            Err(e) => return (false, format!("could not make a space for '{name}': {e}")),
        },
    };
    // The registry write is done, and the sign-in below waits on a human at a
    // browser. Holding the registry lock across that would stall every other
    // account registration for as long as the person takes.
    drop(slots);
    let bin = tool_binary(tool);
    if !command_exists(bin) {
        return (false, format!("`{bin}` isn't on your PATH"));
    }
    // Signing in must reach the vendor directly, and there are two ways it did
    // not. An inherited proxy ADDRESS answers with whichever account the proxy
    // already holds - that one is cleared below. And the shim itself puts the
    // proxy in front of any Codex run it does not recognise as plain: a bare
    // launch is not recognised, so pressing the sign-in key opened a session
    // served by the account that was already paying. An account with no login
    // came up looking signed in, and nothing about it was true. So: the REAL
    // binary, never the shim, and the subcommand that actually signs in.
    let Some(exe) = crate::shim::real_tool(paths, tool) else {
        return (
            false,
            format!(
                "real `{bin}` executable not found behind the installed shim; \
                 reinstall `{bin}`, then retry"
            ),
        );
    };
    match spawn_tool_login_in(
        paths,
        &exe,
        tool,
        Some((home_var, rec.config_dir.as_path())),
    ) {
        Ok(_) => {
            // Whether the sign-in succeeded is the credential's story, not the
            // exit code's: the tool exits 0 when the user simply quits it.
            //
            // Asked through has_login, which is the one place that knows what a
            // login looks like per tool. This was a third copy of that question
            // and it was wrong twice over: gemini and antigravity got Claude's
            // check, so a sign-in that worked was reported as failed, and it
            // used `slot_token` - the wrapper that throws away WHY - so a
            // Keychain that would not open also read as never signed in.
            let signed_in = crate::proxy::has_login(paths, tool, &rec.config_dir);
            if signed_in {
                // Re-capture from the slot this sign-in just landed in. The
                // marker the user is trying to clear is about the SAVED COPY,
                // and until now nothing could refresh it from the login they had
                // just made. Reading the default dir instead would file whoever
                // happens to be live under this account's name, so the paths are
                // pointed at the slot explicitly rather than through an
                // environment variable a sandbox would ignore.
                // A redirect that quietly did nothing is worse than none: the
                // capture below would then read the LIVE default dir and file
                // whoever is signed in there under this account's name.
                match paths
                    .try_with_tool_dir(tool, &rec.config_dir)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "cannot point '{tool}' at its slot, so a capture would \
                             read the live default instead"
                        )
                    })
                    .and_then(|at_slot| {
                        crate::adapters::by_name(tool)
                            .ok_or_else(|| anyhow::anyhow!("unknown tool"))
                            .and_then(|a| a.capture(&at_slot))
                    })
                    .and_then(|snap| {
                        crate::store::Store::open(paths)?.save(name, &snap)?;
                        Ok(())
                    }) {
                    Ok(()) => (
                        true,
                        format!("'{name}' is signed in, and its saved copy is fresh"),
                    ),
                    Err(e) => (
                        true,
                        format!(
                            "'{name}' is signed in, but its saved copy could not be \
                             refreshed ({e})"
                        ),
                    ),
                }
            } else {
                (
                    false,
                    format!("'{name}' still has no login - run it again and complete the sign-in"),
                )
            }
        }
        Err(e) => (false, format!("could not start {bin}: {e}")),
    }
}

/// The tool a slot command means. Slots exist for the two tools that can be
/// pointed at a per-account home; anything else is the caller's error to report.
/// The one tool a `--tool` selection names, or None for "every tool" - which is
/// what omitting the flag already means.
///
/// `slot_tool` answers a different question (which tool a SLOT defaults to, and
/// that default is Claude), so it cannot stand in here: it would turn `--tool
/// all` into `--tool claude`.
pub(crate) fn one_tool(sel: ToolSel) -> Option<&'static str> {
    match sel {
        ToolSel::Claude => Some("claude-code"),
        ToolSel::Codex => Some("codex"),
        ToolSel::Gemini => Some("gemini"),
        ToolSel::Antigravity => Some("antigravity"),
        ToolSel::All => None,
    }
}

/// The tool a command that acts on ONE tool was asked for. `--tool all` cannot
/// name one tool, and taking it for Claude switched only Claude while the user
/// believed every tool had moved - so it is refused, naming what to pass.
pub(crate) fn single_tool(sel: Option<ToolSel>, command: &str) -> Result<&'static str> {
    if matches!(sel, Some(ToolSel::All)) {
        return Err(anyhow::anyhow!(
            "`swapdex {command}` acts on one tool, so `--tool all` cannot apply - \
             name it: --tool claude or --tool codex"
        ));
    }
    Ok(slot_tool(sel))
}

/// For a command that exists for Claude and codex only: anything else is refused
/// rather than quietly read as Claude.
pub fn claude_or_codex(sel: Option<ToolSel>, command: &str) -> Result<&'static str> {
    match sel {
        None | Some(ToolSel::Claude) => Ok("claude-code"),
        Some(ToolSel::Codex) => Ok("codex"),
        Some(_) => Err(anyhow::anyhow!(
            "`swapdex {command}` works for Claude and Codex only - \
             name one: --tool claude or --tool codex"
        )),
    }
}

pub(crate) fn slot_tool(sel: Option<ToolSel>) -> &'static str {
    match sel {
        Some(ToolSel::Codex) => "codex",
        Some(ToolSel::Gemini) => "gemini",
        Some(ToolSel::Antigravity) => "antigravity",
        // Claude is the default: it is what slots were built for, and every
        // existing `swapdex run <name>` must keep meaning the same thing.
        _ => "claude-code",
    }
}

/// The executable each tool actually installs.
///
/// The one table. `exec_tool` had this right while this had everything that
/// was not codex answering "claude", and fourteen call sites read this one -
/// including the shim's search for the real binary, so for gemini and
/// antigravity swapdex went looking for Claude.
pub(crate) fn tool_binary(tool: &str) -> &'static str {
    match tool {
        "codex" => "codex",
        "gemini" => "gemini",
        "antigravity" => "agy",
        _ => "claude",
    }
}

/// The bare config dir a new slot borrows its shared, account-agnostic files
/// from.
fn shared_source(paths: &Paths, tool: &str) -> std::path::PathBuf {
    let (configured, bare) = match tool {
        "codex" => (paths.codex_dir(), ".codex"),
        // Their own tree, not Claude's. Nothing is linked from here for these
        // two today, but pointing the source at the wrong tool is how an empty
        // list becomes a wrong one the moment somebody fills it in.
        "gemini" | "antigravity" => return paths.gemini_dir().to_path_buf(),
        _ => (paths.claude_dir(), ".claude"),
    };
    // Run from a session swapdex launched, the configured dir is that
    // account's slot, which holds links at best and lacks whatever was never
    // linked into it. Its links name the dir they came from - which is not
    // `~/.claude` when the user keeps their config elsewhere.
    let slots = paths.store_dir().join("slots");
    let linked_from = |dir: &std::path::Path| {
        crate::slots::shared_files(tool).iter().find_map(|name| {
            let target = std::fs::read_link(dir.join(name)).ok()?;
            let from = target.parent()?;
            (target.file_name()? == *name && !from.starts_with(&slots)).then(|| from.to_path_buf())
        })
    };
    if configured.starts_with(&slots) {
        return linked_from(configured).unwrap_or_else(|| paths.home().join(bare));
    }
    // An adopted account keeps its dir where it already was, so a session for
    // it carries a dir outside the store that is still not the shared one. Its
    // own links may be the user's (dotfiles); the ones swapdex made in its
    // managed slots name the shared dir.
    let records = crate::slots::Slots::open_for(paths, tool)
        .map(|s| s.list())
        .unwrap_or_default();
    if records
        .iter()
        .any(|r| r.adopted && r.config_dir == configured)
    {
        return records
            .iter()
            .filter(|r| r.config_dir.starts_with(&slots))
            .find_map(|r| linked_from(&r.config_dir))
            .unwrap_or_else(|| paths.home().join(bare));
    }
    configured.to_path_buf()
}

/// Link whatever shared files each of `tool`'s accounts is missing - what a
/// slot made by an older swapdex never got. Never over a file or directory the
/// slot already has. Returns each account that gained links, with their names.
pub fn link_missing_shared(paths: &Paths, tool: &str) -> Vec<(String, Vec<String>)> {
    let source = shared_source(paths, tool);
    crate::slots::Slots::open_for(paths, tool)
        .map(|s| s.list())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let linked = crate::slots::link_shared_config(&r.config_dir, &source, tool);
            (!linked.is_empty()).then_some((r.name, linked))
        })
        .collect()
}

/// Take the proxy address an older `swapdex shim` pinned out of the shared
/// Claude settings. Only swapdex's own address; any other is the user's.
fn unpin_shared_settings(paths: &Paths) {
    let file = shared_source(paths, "claude-code").join("settings.json");
    let ours = std::fs::read_to_string(&file)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .is_some_and(|v| {
            crate::shim::pin_is_ours(crate::shim::pinned_port(&v), DEFAULT_PROXY_PORT)
        });
    if !ours {
        return;
    }
    let shown = crate::util::redact_path(&file.display().to_string());
    if crate::shim::withdraw_pin_from(&file, DEFAULT_PROXY_PORT) {
        println!("  removed the proxy address an older swapdex pinned in {shown}");
    } else {
        eprintln!(
            "swapdex: {shown} still pins the proxy address (env.ANTHROPIC_BASE_URL) and could \
             not be rewritten - remove that key by hand; the shim passes the address itself"
        );
    }
}

/// An account whose own settings.json was put aside and linked to the shared one.
struct Relinked {
    name: String,
    kept: std::path::PathBuf,
    /// What only the copy set, as dotted key paths; `None` when it did not parse.
    own: Option<Vec<String>>,
}

/// Link each Claude account's own copy of settings.json back to the shared file.
///
/// `link_shared_config` never replaces a name a slot already has, so a copy an
/// older version left behind never followed ~/.claude again. The copy is
/// renamed aside, not deleted, and what only it set is reported.
fn relink_own_settings(paths: &Paths) -> Vec<Relinked> {
    let source = shared_source(paths, "claude-code");
    let shared_file = source.join("settings.json");
    let Ok(text) = std::fs::read_to_string(&shared_file) else {
        return Vec::new();
    };
    let Ok(shared) = serde_json::from_str::<serde_json::Value>(&text) else {
        eprintln!(
            "swapdex: {} does not parse, so no account was linked back to it",
            crate::util::redact_path(&shared_file.display().to_string())
        );
        return Vec::new();
    };
    let mut relinked = Vec::new();
    for slot in crate::slots::Slots::open(paths)
        .map(|s| s.list())
        .unwrap_or_default()
    {
        let own_file = slot.config_dir.join("settings.json");
        if slot.config_dir == source
            || !std::fs::symlink_metadata(&own_file).is_ok_and(|m| m.is_file())
            || crate::slots::same_file(&own_file, &shared_file)
        {
            continue;
        }
        let kept = slot.config_dir.join("settings.json.before-sharing");
        if std::fs::symlink_metadata(&kept).is_ok() {
            eprintln!(
                "swapdex: '{}' keeps its own settings.json and {} already exists - move it \
                 away and rerun `swapdex shim`",
                slot.name,
                crate::util::redact_path(&kept.display().to_string())
            );
            continue;
        }
        let own = std::fs::read_to_string(&own_file)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .map(|v| {
                crate::slots::settings_only_in(
                    &crate::shim::without_pin(&v, DEFAULT_PROXY_PORT),
                    &shared,
                )
            });
        if let Err(e) = std::fs::rename(&own_file, &kept) {
            eprintln!(
                "swapdex: could not put '{}' settings.json aside: {e}",
                slot.name
            );
            continue;
        }
        #[cfg(unix)]
        if let Err(e) = std::os::unix::fs::symlink(&shared_file, &own_file) {
            let _ = std::fs::rename(&kept, &own_file);
            eprintln!(
                "swapdex: could not link '{}' settings.json back: {e}",
                slot.name
            );
            continue;
        }
        relinked.push(Relinked {
            name: slot.name,
            kept,
            own,
        });
    }
    relinked
}

fn report_relinked(paths: &Paths, relinked: &[Relinked]) {
    let shared = shared_source(paths, "claude-code").join("settings.json");
    let shared = crate::util::redact_path(&shared.display().to_string());
    for r in relinked {
        println!(
            "  {} - settings.json follows {shared} again; its own copy is kept at {}",
            r.name,
            crate::util::redact_path(&r.kept.display().to_string())
        );
        match &r.own {
            Some(keys) if !keys.is_empty() => println!(
                "    only the copy set {} - the shared values apply now",
                keys.join(", ")
            ),
            Some(_) => {}
            None => println!("    the copy did not parse"),
        }
    }
}

#[cfg(test)]
mod relink_settings_tests {
    use super::*;

    /// What older versions of `swapdex shim` left behind: the proxy address in
    /// the settings, and accounts holding their own copy of them. Running the
    /// shim now takes our address out, links every copy back, and keeps each
    /// copy aside - except where an older copy is already kept there.
    #[test]
    fn the_old_pin_goes_and_every_copy_follows_the_shared_file_again() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let shared_file = paths.claude_dir().join("settings.json");
        std::fs::create_dir_all(paths.claude_dir()).unwrap();
        let pin = "http://127.0.0.1:8787";
        let shared = serde_json::json!({
            "model": "opus[1m]",
            "permissions": {"allow": ["Read", "Edit"]},
            "env": {"KEEP": "1"}
        });
        let mut pinned_shared = shared.clone();
        pinned_shared["env"]["ANTHROPIC_BASE_URL"] = pin.into();
        std::fs::write(&shared_file, pinned_shared.to_string()).unwrap();

        let slot = |name: &str| {
            crate::slots::Slots::open_for_update(&paths, "claude-code")
                .unwrap()
                .create(name)
                .unwrap()
                .config_dir
        };
        let behind = serde_json::json!({
            "model": "opus",
            "permissions": {"allow": ["Read"]},
            "env": {"ANTHROPIC_BASE_URL": pin}
        });
        let bureau = slot("bureau");
        std::fs::write(bureau.join("settings.json"), behind.to_string()).unwrap();
        let kilo = slot("kilo");
        std::fs::write(kilo.join("settings.json"), pinned_shared.to_string()).unwrap();
        let held = slot("held");
        std::fs::write(held.join("settings.json"), "{}").unwrap();
        std::fs::write(held.join("settings.json.before-sharing"), "older").unwrap();
        let linked = slot("linked");
        std::os::unix::fs::symlink(&shared_file, linked.join("settings.json")).unwrap();

        unpin_shared_settings(&paths);
        let after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&shared_file).unwrap()).unwrap();
        assert_eq!(after, shared, "only our address left the shared file");

        let relinked = relink_own_settings(&paths);
        let mut names: Vec<&str> = relinked.iter().map(|r| r.name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["bureau", "kilo"]);
        for dir in [&bureau, &kilo] {
            assert_eq!(
                std::fs::read_link(dir.join("settings.json")).unwrap(),
                shared_file
            );
        }
        let own = |name: &str| {
            relinked
                .iter()
                .find(|r| r.name == name)
                .unwrap()
                .own
                .clone()
        };
        assert_eq!(own("bureau"), Some(vec!["model".to_string()]));
        assert_eq!(own("kilo"), Some(vec![]), "the pin alone is not a setting");
        assert_eq!(
            std::fs::read_to_string(bureau.join("settings.json.before-sharing")).unwrap(),
            behind.to_string(),
            "the copy is kept as it was"
        );
        assert!(std::fs::symlink_metadata(held.join("settings.json"))
            .unwrap()
            .is_file());
        assert_eq!(
            std::fs::read_to_string(held.join("settings.json.before-sharing")).unwrap(),
            "older"
        );
        assert!(
            relink_own_settings(&paths).is_empty(),
            "a second run has nothing to do"
        );
    }

    /// Another address in the settings is the user's: it stays.
    #[test]
    fn another_address_is_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        std::fs::create_dir_all(paths.claude_dir()).unwrap();
        let file = paths.claude_dir().join("settings.json");
        let theirs = r#"{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:9001"}}"#;
        std::fs::write(&file, theirs).unwrap();
        unpin_shared_settings(&paths);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), theirs);
    }

    /// `~/.claude` can be an alias of an account's own dir - a link to an
    /// adopted `~/.claude-work`. That account's settings.json IS the shared
    /// file; putting it aside and linking it to itself would leave every
    /// account a link that loops.
    #[test]
    fn an_account_whose_dir_is_the_shared_dir_by_another_name_is_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let slot = crate::slots::Slots::open_for_update(&paths, "claude-code")
            .unwrap()
            .create("work")
            .unwrap()
            .config_dir;
        std::fs::write(slot.join("settings.json"), r#"{"model":"opus"}"#).unwrap();
        std::os::unix::fs::symlink(&slot, paths.claude_dir()).unwrap();
        assert!(relink_own_settings(&paths).is_empty());
        assert_eq!(
            std::fs::read_to_string(slot.join("settings.json")).unwrap(),
            r#"{"model":"opus"}"#
        );
        assert!(
            crate::slots::unshared_config(
                &slot,
                &shared_source(&paths, "claude-code"),
                "claude-code"
            )
            .is_empty(),
            "doctor does not call it a copy either"
        );
    }

    /// A shared file Claude cannot read is no place to send an account whose
    /// own copy still works.
    #[test]
    fn a_shared_file_that_does_not_parse_is_not_linked_to() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        std::fs::create_dir_all(paths.claude_dir()).unwrap();
        std::fs::write(paths.claude_dir().join("settings.json"), "{\"model\":").unwrap();
        let slot = crate::slots::Slots::open_for_update(&paths, "claude-code")
            .unwrap()
            .create("work")
            .unwrap()
            .config_dir;
        std::fs::write(slot.join("settings.json"), "{}").unwrap();
        assert!(relink_own_settings(&paths).is_empty());
        assert!(std::fs::symlink_metadata(slot.join("settings.json"))
            .unwrap()
            .is_file());
    }
}

fn report_linked(linked: &[(String, Vec<String>)]) {
    for (name, files) in linked {
        println!("  {name} - now shares {}", files.join(", "));
    }
}

#[cfg(test)]
mod shared_source_in_slot_tests {
    use super::*;

    /// Every session swapdex launches carries its slot in CLAUDE_CONFIG_DIR /
    /// CODEX_HOME, so the configured dir there is an account's slot. Linking
    /// from it gave a new or repaired slot only what that slot happened to
    /// have - which never included `agents/`.
    #[test]
    fn a_session_inside_a_slot_still_links_from_the_bare_dir() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let slot = paths.store_dir().join("slots").join("8c84ee906652a79b");
        for (tool, bare) in [("claude-code", ".claude"), ("codex", ".codex")] {
            let inside = paths.with_tool_dir(tool, &slot);
            assert_eq!(
                shared_source(&inside, tool),
                root.path().join(bare),
                "{tool}"
            );
        }
        assert_eq!(
            shared_source(&paths, "claude-code"),
            root.path().join(".claude")
        );
        let own = root.path().join("my-claude");
        assert_eq!(
            shared_source(&paths.with_tool_dir("claude-code", &own), "claude-code"),
            own,
            "a config dir of the user's own is still honoured"
        );
        // A slot made from that custom dir links into it; a session in that
        // slot keeps linking from there rather than from ~/.claude.
        let custom_slot = paths.store_dir().join("slots").join("c076c1a5be746992");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::create_dir_all(&custom_slot).unwrap();
        std::fs::write(own.join("settings.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(own.join("settings.json"), custom_slot.join("settings.json"))
            .unwrap();
        assert_eq!(
            shared_source(
                &paths.with_tool_dir("claude-code", &custom_slot),
                "claude-code"
            ),
            own,
            "the source a slot's own links name"
        );
    }

    /// An adopted account keeps its dir where it already was, outside the
    /// store, and a session for it carries that dir. It is not the shared dir,
    /// and its own links may be the user's (dotfiles); the links swapdex made in
    /// its managed slots say which dir is shared.
    #[test]
    fn a_session_for_an_adopted_account_links_from_the_shared_dir() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let adopted = root.path().join(".claude-work");
        let dotfiles = root.path().join("dotfiles");
        for dir in [&adopted, &dotfiles] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(adopted.join("settings.json"), b"{}").unwrap();
        std::fs::write(dotfiles.join("CLAUDE.md"), b"mine").unwrap();
        std::os::unix::fs::symlink(dotfiles.join("CLAUDE.md"), adopted.join("CLAUDE.md")).unwrap();
        crate::slots::Slots::open_for_update(&paths, "claude-code")
            .unwrap()
            .adopt("work", &adopted)
            .unwrap();
        let inside = paths.with_tool_dir("claude-code", &adopted);
        assert_eq!(
            shared_source(&inside, "claude-code"),
            root.path().join(".claude")
        );

        let own = root.path().join("my-claude");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::write(own.join("settings.json"), b"{}").unwrap();
        let managed = crate::slots::Slots::open_for_update(&paths, "claude-code")
            .unwrap()
            .create("managed")
            .unwrap()
            .config_dir;
        std::os::unix::fs::symlink(own.join("settings.json"), managed.join("settings.json"))
            .unwrap();
        assert_eq!(
            shared_source(&inside, "claude-code"),
            own,
            "the dir a managed slot links into"
        );
    }
}

/// The Codex account whose own slot holds a newer login than the copy of it
/// in the Codex dir. Refresh tokens rotate, so the older copy cannot be
/// renewed: a launch there ends at the sign-in screen.
fn stale_codex_copy(paths: &Paths) -> Option<String> {
    let bare = paths.codex_dir();
    let live_fp = crate::refresh_health::codex_credential_fingerprint(bare)?;
    let read = |dir: &std::path::Path| std::fs::read(dir.join("auth.json")).ok();
    let refreshed = |bytes: &[u8]| {
        let v: Value = serde_json::from_slice(bytes).ok()?;
        crate::session_link::rfc3339_to_secs(v.get("last_refresh")?.as_str()?)
    };
    let live = read(bare)?;
    // The whole identity, not the workspace id: users of one workspace share
    // that id and hold separate logins.
    let who = crate::refresh::credential_identity(&live, "codex")?;
    let live_at = refreshed(&live)?;
    crate::slots::Slots::open_for(paths, "codex")
        .ok()?
        .list()
        .into_iter()
        .filter(|r| r.config_dir != bare)
        .find(|r| {
            read(&r.config_dir).is_some_and(|bytes| {
                crate::refresh::credential_identity(&bytes, "codex").as_ref() == Some(&who)
                    && refreshed(&bytes).is_some_and(|at| at > live_at)
                    && crate::refresh_health::codex_credential_fingerprint(&r.config_dir)
                        .is_some_and(|fp| fp != live_fp)
            })
        })
        .map(|r| r.name)
}

/// `swapdex whereis [project]` - which account's store holds a conversation.
///
/// Switching accounts also switches which conversations `claude -c` and
/// `claude -r` can see, because Claude keeps them inside the config dir it was
/// launched with. Nothing is lost, but "no conversation found" reads exactly
/// like it was, so this says where the conversation actually is and how to
/// reopen it from any account.
pub fn whereis(paths: &Paths, project: Option<&str>) -> Result<i32> {
    // Both tools: a conversation is lost the same way in either, and someone
    // looking for theirs does not know which store to ask about.
    let mut found = crate::whereis::find(paths, project, 15);
    found.extend(crate::whereis::find_codex(paths, project, 15));
    found.sort_by_key(|f| std::cmp::Reverse(f.modified));
    found.truncate(15);
    if found.is_empty() {
        match project {
            Some(p) => println!("No conversation under a path matching '{p}', in any account."),
            None => println!("No conversations found in any account's store yet."),
        }
        return Ok(0);
    }
    println!("conversations, newest first - the account column is whose store holds it\n");
    let width = found
        .iter()
        .map(|f| f.account.chars().count())
        .max()
        .unwrap_or(8);
    for f in &found {
        println!(
            "  {:<width$} {:>8}  {}",
            f.account,
            // age_line takes the moment itself, not how long ago it was.
            age_line(f.modified as u128 * 1_000_000_000),
            f.project,
        );
        println!("    {}", f.resume_command());
    }
    println!(
        "\nnaming the config dir is what makes these work from any account - the shim\n\
         only fills that variable in when it is unset, so an explicit one always wins."
    );
    Ok(0)
}

/// `swapdex serve [name]` - hand turns to an account without moving where new
/// sessions start.
///
/// This is the operation the whole tool exists for: one place where all your
/// conversations live, and accounts swapped underneath it as they run out. It is
/// what a credential-copying switcher gets for free by only ever having one
/// store - and what swapdex had to separate deliberately, because isolating
/// accounts is also what isolates their conversations.
/// Is there anything for the dashboard to show?
///
/// A bare `swapdex` opens the picker when the answer is yes. It used to ask only
/// about saved profiles and live logins, never about slots - which is what
/// `run`, `adopt`, and `onboard` create. So the model swapdex steers people into
/// did not count as having accounts, and a user whose accounts were all slots
/// got a banner where the picker should have been.
pub fn has_any_account(paths: &Paths) -> bool {
    if Store::open(paths)
        .map(|st| !st.list().is_empty())
        .unwrap_or(false)
    {
        return true;
    }
    crate::adapters::names().into_iter().any(|t| {
        crate::slots::Slots::open_for(paths, t)
            .map(|s| !s.list().is_empty())
            .unwrap_or(false)
    })
}

/// Which account a dashboard row should be marked active for.
///
/// A running proxy's own record wins, because after a rotation it may be
/// serving someone other than the one chosen; otherwise the pointers decide.
/// Claude's rows already asked this way and Codex's asked only its pointer, so
/// handing turns to a Codex account left the mark where it was and the change
/// read as nothing having happened. One resolution for both tools.
pub fn active_slot_name(paths: &Paths, tool: &str) -> Option<String> {
    let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
    if slots.serving_is_off() {
        return None;
    }
    let name_of = |dir: std::path::PathBuf| {
        slots
            .list()
            .into_iter()
            .find(|r| r.config_dir == dir)
            .map(|r| r.name)
    };
    // An account that has been removed since pays for nothing.
    let did = crate::proxy::serving_account_for(paths, tool);
    pick_active(
        slots.serving_dir().and_then(name_of),
        did.filter(|name| slots.get(name).is_some()),
        slots.default_dir().and_then(name_of),
        crate::proxy::served_since_the_choice(paths, tool),
    )
}

/// The order of authority behind that mark: what was ASKED FOR, then what
/// HAPPENED, then where sessions start.
///
/// It used to read the other way round, and the past outranked the instruction:
/// `proxy-serving` is what the proxy LAST did, which until the next turn goes
/// out is still the previous account. So pressing Enter changed who pays and the
/// row went on naming the old one, with nothing to say the key had worked.
///
/// A rotation still shows, because it happens when nobody asked for anything -
/// exactly when the proxy's own record is the only answer there is.
pub fn pick_active(
    asked_for: Option<String>,
    proxy_did: Option<String>,
    default: Option<String>,
    proxy_acted_since_ask: bool,
) -> Option<String> {
    // The ask wins until the proxy has served someone ELSE since it was made.
    // At that point the ask demonstrably did not take, and going on naming it
    // tells the user their key worked when it did not - seen on a real machine,
    // where an account asked for at 13:45 was still marked active half an hour
    // later while every turn went elsewhere because it refuses on overage.
    if proxy_acted_since_ask {
        if let (Some(a), Some(d)) = (asked_for.as_deref(), proxy_did.as_deref()) {
            if a != d {
                return proxy_did;
            }
        }
    }
    // `use` is a choice as well, where `serve` has not made one.
    let (first, then) = match proxy_acted_since_ask {
        true => (proxy_did, default),
        false => (default, proxy_did),
    };
    asked_for.or(first).or(then)
}

/// An ask the proxy is not honouring, in words - or `None` when there is none.
///
/// Resolving the disagreement silently would leave the user staring at an
/// account they did not choose with no idea why. They asked for something; the
/// screen owes them the reason it is not happening.
pub fn unhonoured_ask(
    asked_for: Option<&str>,
    proxy_did: Option<&str>,
    proxy_acted_since_ask: bool,
    has_a_login: bool,
) -> Option<String> {
    if !proxy_acted_since_ask {
        return None;
    }
    match (asked_for, proxy_did) {
        (Some(a), Some(d)) if a != d && has_a_login => Some(format!(
            "asked for {a}, but turns moved to {d} - choose {a} again to try it"
        )),
        // Choosing it again tries nothing: the row says how to sign it in.
        (Some(a), Some(d)) if a != d => Some(format!(
            "asked for {a}, but it has no login that works - turns are going to {d}"
        )),
        _ => None,
    }
}

/// The paying account's and the home account's Claude sign-ins that end
/// within the notice window or have ended, short enough for a status bar.
/// Reads only their credentials - no process scan - since a bar redraws often.
fn claude_logins_ending(paths: &Paths, payer: &str) -> Vec<String> {
    let Ok(slots) = crate::slots::Slots::open_for(paths, "claude-code") else {
        return Vec::new();
    };
    let home = slots.default_dir().and_then(|d| {
        slots
            .list()
            .into_iter()
            .find(|r| r.config_dir == d)
            .map(|r| r.name)
    });
    let now = now_ms();
    let mut names = vec![payer.to_string()];
    names.extend(home.clone().filter(|h| h != payer));
    names
        .iter()
        .filter_map(|name| {
            let slot = slots.get(name)?;
            // A saved 1-year token keeps sessions going past the end, so there
            // is nothing to do; what it costs connectors is `ls` and `doctor`'s.
            if crate::long_token::current(&slot.config_dir, now).is_some() {
                return None;
            }
            let credential = crate::claude_authority::credential(paths, &slot.config_dir).ok()?;
            let end = crate::refresh::login_end(credential.bytes(), now)?;
            Some(crate::refresh::login_end_brief(
                &end,
                name,
                now,
                crate::proxy::tz_offset(),
            ))
        })
        .collect()
}

/// What a screen should call the account paying the next turn.
///
/// Used by Swapdex's status surfaces and `serve --quiet`. Include login health
/// so an account without usable credentials is not represented as ready to pay.
pub fn payer_label(paths: &Paths, tool: &str) -> Option<String> {
    let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
    let who = active_slot_name(paths, tool)?;
    let rec = slots.get(&who)?;
    let email = match tool {
        "codex" => codex_slot_email(&rec.config_dir),
        _ => crate::proxy::creds::slot_email(&rec.config_dir),
    };
    // The DEFAULT pointer, not `active_slot_name` - that one consults the
    // serving pointer first, so it always agreed with the payer and the note
    // could never appear. `use` is what decides where a plain launch lands.
    let home = slots.default_dir().and_then(|d| {
        slots
            .list()
            .into_iter()
            .find(|r| r.config_dir == d)
            .map(|r| r.name)
    });
    Some(format!(
        "{}{}",
        payer_line(
            &who,
            email.as_deref(),
            crate::proxy::has_login(paths, tool, &rec.config_dir),
        ),
        home_note(&who, home.as_deref())
    ))
}

/// Where the session's files live, when that is NOT the account paying for it.
///
/// `serve` decides who pays; `use` decides where new sessions live. Include
/// the home in Swapdex's payer label when those choices differ.
pub fn home_note(payer: &str, home: Option<&str>) -> String {
    match home {
        Some(h) if h != payer => format!(" - home: {h}"),
        _ => String::new(),
    }
}

/// A compact payer label for Swapdex status. The email identifies the login
/// behind a user-chosen slot name such as `work`.
pub fn payer_line(name: &str, email: Option<&str>, has_login: bool) -> String {
    match (email.filter(|e| *e != name), has_login) {
        (Some(e), true) => format!("{name} ({e})"),
        (Some(e), false) => format!("{name} ({e}, no login)"),
        (None, true) => name.to_string(),
        // The shape callers already depended on, kept: a name with nothing
        // known about it still says plainly that it cannot pay.
        (None, false) => format!("{name} (no login)"),
    }
}

/// The `--tool` flag where it is needed, nothing where it is not.
///
/// Claude is every command's default, so naming it is noise. Knowing only
/// Codex was a trap: any caller reached with a third tool got an empty flag
/// and printed a command aimed at Claude. Same wording as `sign_in_remedy`.
fn tool_flag(tool: &str) -> String {
    match tool {
        "claude-code" | "claude" => String::new(),
        other => format!(" --tool {other}"),
    }
}

/// "pid 123 (started Sep 16 21:58)", or the bare pid when `ps` cannot say.
fn describe_pid(pid: u32) -> String {
    let started = std::process::Command::new("ps")
        .args(["-o", "lstart=", "-p", &pid.to_string()])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| {
            // "Tue Sep 16 21:58:59 2026" -> "Sep 16 21:58"
            let parts: Vec<&str> = s.split_whitespace().collect();
            match parts.as_slice() {
                [_, month, day, time, ..] => {
                    format!("{month} {day} {}", time.get(..5).unwrap_or(time))
                }
                _ => s,
            }
        });
    match started {
        Some(when) => format!("pid {pid} (started {when})"),
        None => format!("pid {pid}"),
    }
}

/// One tool's answer to "who pays for turns now".
fn serving_answer(paths: &Paths, slots: &crate::slots::Slots, tool: &str) -> String {
    let bin = tool_binary(tool);
    if slots.serving_is_off() {
        return format!("passthrough is on ({bin}) - each session pays with its own login");
    }
    match slots.serving_dir() {
        Some(dir) => {
            let who = slots
                .list()
                .into_iter()
                .find(|r| r.config_dir == dir)
                .map(|r| r.name)
                .unwrap_or_else(|| "(unknown)".into());
            match active_slot_name(paths, tool).filter(|pays| *pays != who) {
                Some(pays) => format!(
                    "turns are served by '{pays}' ({bin}) - you chose '{who}', which does not take them now"
                ),
                None => format!("turns are served by '{who}' ({bin})"),
            }
        }
        None => format!(
            "no account is directing turns ({bin}) - each session pays for itself\n  \
             `swapdex serve <name>{}` hands them to one without moving your conversations",
            tool_flag(tool)
        ),
    }
}

pub fn serve(
    paths: &Paths,
    name: Option<&str>,
    off: bool,
    sel: Option<ToolSel>,
    quiet: bool,
) -> Result<i32> {
    let tool = single_tool(sel, "serve")?;
    // Turns are paid through the relay, so where there is none there is no
    // payer to choose. `proxy` and `service install` already refuse these tools
    // by name; this one wrote a serving pointer, said "now <name>", and sent the
    // reader to a `swapdex proxy` that then refuses to start.
    if !crate::proxy::carries(tool) {
        eprintln!("{}", crate::proxy::cannot_carry(tool));
        return Ok(2);
    }
    let bin = tool_binary(tool);
    let slots = crate::slots::Slots::open_for(paths, tool)?;
    // A pointer naming an account that is gone is inert but not harmless: adopt
    // its directory back and it would start paying again. This is the command
    // that owns the pointer, so it is the one that clears it.
    slots.prune_serving();
    if off {
        let store = Store::open(paths)?;
        let _lock = match store_lock_or_exit(&store) {
            Ok(g) => g,
            Err(code) => return Ok(code),
        };
        slots.set_serving_off()?;
        store.append_timeline(tool, "", crate::session_link::SERVE_OFF)?;
        // A prior proxy result is no longer authoritative. The durable marker
        // also suppresses it on reads, while removing it keeps old readers
        // from claiming that managed account still pays.
        match std::fs::remove_file(crate::proxy::serving_record_file(paths, tool)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        println!("passthrough is on - each session pays with its own login ({bin})");
        return Ok(0);
    }
    // The bare answer, for a caller that puts it somewhere else - the codex shim
    // labels its provider with it. The question there is "who pays", so it takes
    // the default when nobody is directing turns; naming only the explicit case
    // would leave the common one anonymous. Silence means there is no account at
    // all, which is a real answer and not a failure, so it still exits 0.
    if quiet {
        if let Some(label) = payer_label(paths, tool) {
            // Append what that account has left, from cache. Going through the
            // proxy costs the tool its own rate_limits block, so a status line
            // reading those prints "N/A" while swapdex holds a reading from a
            // minute ago. No request is made: a bar redraws constantly.
            // From the registry, not the label: a name may hold spaces, and
            // the label's first word named a different account - or none.
            let who = active_slot_name(paths, tool).unwrap_or_else(|| {
                label
                    .split_whitespace()
                    .next()
                    .unwrap_or(&label)
                    .to_string()
            });
            let cache = crate::quota_cache::load_for(paths, tool);
            let mut brief = cache
                .get(&who)
                .map(|e| cached_brief(e, now_secs() as i64))
                // No entry at all is the same news as an entry with no numbers.
                .unwrap_or_else(|| quota_brief(None, None));
            // A Claude sign-in near its fixed end, for the account paying and
            // the one whose sessions these are: either ending stops a session,
            // and this bar is the one surface in view all day. It joins the
            // state after the last " - ", which status line scripts show.
            if tool == "claude-code" {
                let ending = claude_logins_ending(paths, &who);
                if !ending.is_empty() {
                    brief = [brief, ending.join(" · ")]
                        .into_iter()
                        .filter(|part| !part.is_empty())
                        .collect::<Vec<_>>()
                        .join(" · ");
                }
            }
            if brief.is_empty() {
                print!("{label}");
            } else {
                print!("{label} - {brief}");
            }
        }
        return Ok(0);
    }
    let Some(name) = name else {
        // "Who pays?" With no `--tool` it is asked of every tool that has a
        // payer to choose: answering for Claude alone - the default of a
        // command that switches ONE tool - left the Codex payer unnamed right
        // after its turns had moved.
        if sel.is_none() {
            for t in ["claude-code", "codex"] {
                if t == tool {
                    println!("{}", serving_answer(paths, &slots, t));
                } else {
                    let other = crate::slots::Slots::open_for(paths, t)?;
                    other.prune_serving();
                    println!("{}", serving_answer(paths, &other, t));
                }
            }
        } else {
            println!("{}", serving_answer(paths, &slots, tool));
        }
        return Ok(0);
    };
    let before;
    let name = if name == "-" {
        let Some(previous) = paid_before(paths, tool, &slots) else {
            let names: Vec<String> = slots.list().into_iter().map(|r| r.name).collect();
            eprintln!(
                "swapdex: nobody else has paid for {bin} turns yet. \
                 Pick one: swapdex serve <{}>{}",
                names.join("|"),
                tool_flag(tool)
            );
            return Ok(5);
        };
        before = previous;
        before.as_str()
    } else {
        name
    };
    let Some(rec) = slots.get(name) else {
        // Name the accounts here rather than sending the reader to another
        // screen to read four words - and name BOTH kinds. Listing only slots
        // answered "no accounts saved yet" about a profile `add` had just
        // saved and `ls` was already showing.
        let mut servable: Vec<String> = crate::slots::Slots::open_for(paths, tool)
            .map(|sl| sl.list().into_iter().map(|r| r.name).collect())
            .unwrap_or_default();
        servable.sort();
        let mut saved: Vec<String> = Store::open(paths)
            .map(|st| st.list().into_iter().map(|p| p.name).collect())
            .unwrap_or_default();
        saved.sort();
        let sv: Vec<&str> = servable.iter().map(String::as_str).collect();
        let sa: Vec<&str> = saved.iter().map(String::as_str).collect();
        eprintln!(
            "swapdex: {}",
            unknown_account_or_unservable(name, &sv, &sa, tool)
        );
        return Ok(5);
    };
    // Handing turns to an account with no login does not fail loudly: the proxy
    // steps aside and forwards the client's OWN credential, so the turn works
    // and somebody else pays for it while every screen names this account. Refuse
    // the state rather than report it after the fact.
    if !crate::proxy::has_login(paths, tool, &rec.config_dir) {
        eprintln!(
            "swapdex: '{name}' has no {bin} login, so it cannot pay for turns - your own account would, while every screen named '{name}'"
        );
        eprintln!(
            "  sign it in first: `swapdex run {}{}`",
            crate::util::shell_word(name),
            tool_flag(tool)
        );
        return Ok(6);
    }
    // Changing the payer is a store-global write, so take the store lock the way
    // every other writer of that record does. The timeline is read-modify-written
    // whole: a writer that skips the lock drops the event of one that took it.
    // `use` and `restore` take it, and `login` retries for it rather than write
    // the timeline unlocked.
    let store = Store::open(paths)?;
    let lock = match store_lock_or_exit(&store) {
        Ok(g) => g,
        Err(code) => return Ok(code),
    };
    crate::settings::note_choice(paths, &lock, tool, name);
    slots.set_serving(name)?;
    // Record WHO PAYS from here on. Only `use` and `restore` were written, so the
    // action that changes the payer left no trace - and Codex usage, which comes
    // out of a transcript written in whichever home was running, has no other way
    // to know whose token produced those numbers. Raise a failure here the way the
    // pointer write above does: a payer that changed with no record is the state
    // this event exists to prevent.
    store.append_timeline(tool, name, crate::session_link::SERVE)?;
    // Start the proxy this needs. Directing turns with nothing to carry them is
    // a setting that quietly does nothing, and telling someone to run a second
    // command to make the first one take effect is the same as not doing it.
    // Starting one is a convenience, and the proxy is DETACHED so it outlives
    // the shell that asked. Under a sandboxed root that daemon outlives the
    // temporary store itself and keeps the port, answering for a directory that
    // is deleted moments later - one was found still bound hours after. An
    // explicit `swapdex proxy` there is still honoured; this implicit one is not.
    if !paths.sandboxed() && crate::proxy::running_proxy_for(paths, tool).is_none() {
        let _ = proxy_ensure(paths, DEFAULT_PROXY_PORT, tool);
    }
    let live = crate::proxy::running_proxy_for(paths, tool).is_some();
    // Confirm the switch here rather than making the user run `ls` to see
    // whether it took and `usage` to see whether that account has room. What is
    // unknown stays unsaid - a window nobody has read gets no percentage.
    {
        let email = crate::slots::Slots::open_for(paths, tool)
            .ok()
            .and_then(|sl| sl.get(name).map(|r| r.config_dir.clone()))
            .and_then(|d| crate::proxy::creds::slot_email(&d));
        let left = crate::quota_cache::load_for(paths, tool)
            .get(name)
            .and_then(|e| e.seven_d)
            .map(|used| (100.0 - used).clamp(0.0, 100.0));
        println!("{}", switch_line(name, email.as_deref(), left));
    }
    if live {
        println!("  the session you have open moves from its next turn");
        if tool == "codex" {
            println!("  check the paying account with `swapdex serve --tool codex --quiet`");
        }
    } else {
        println!(
            "  but nothing is carrying them yet - `swapdex proxy{}` in another terminal",
            if tool == "codex" { " --tool codex" } else { "" }
        );
    }
    println!(
        "  your conversations stay where they are - this changed who pays, not where you work"
    );
    Ok(0)
}

/// A Codex row's identity label, and a warning when the two answers disagree.
///
/// Two things claim to name the account. The usage endpoint says whose token
/// the server just accepted; the home's saved `id_token` says whose the home
/// believes it is. They are normally the same, and when they are not, the live
/// answer is the true one and the disagreement is worth saying out loud: that
/// gap is the shape of the identity mix-up where signing in as one account
/// leaves another connected.
///
/// With no live answer the saved label stands unqualified. It is all there is,
/// and marking it suspect would be inventing a doubt rather than reporting one.
pub fn codex_identity(
    live_email: Option<&str>,
    live_plan: Option<&str>,
    saved_email: Option<&str>,
) -> String {
    fn clean(s: Option<&str>) -> Option<&str> {
        s.map(str::trim).filter(|s| !s.is_empty())
    }
    let (live, saved) = (clean(live_email), clean(saved_email));
    let mut out = identity_column(
        live.or(saved).map(str::to_string),
        clean(live_plan).map(str::to_string),
    );
    // Said in the identity column rather than the status word: a home that
    // disagrees with the server about whose it is still serves turns perfectly
    // well, so this is not a reason to call the account unusable. It is a
    // reason to doubt the NAME, and it belongs where the name is.
    if let (Some(l), Some(s)) = (live, saved) {
        if !l.eq_ignore_ascii_case(s) {
            out.push_str(&format!(" (saved as {s})"));
        }
    }
    out
}

/// One Codex account's row, from whichever source could answer.
///
/// Three can, and they fail in different places, which is why all three exist:
///
/// - The account itself, asked directly. Answers per CREDENTIAL, names itself,
///   and is the only one that answers for a home holding no transcripts - the
///   case where there is nothing local to read and the row was a permanent
///   blank. Needs the network and can be throttled.
/// - What the proxy read off a response it was already carrying. Free, and
///   bound to the account that served the turn. Only exists once that account
///   has served something.
/// - The home's transcripts. Free and always there, but bound to the home
///   rather than to a credential, and often hours old.
///
/// The live answer wins, being taken just now. Between the two local ones the
/// NEWER answers rather than a fixed rank: both are honest, and the stale one
/// is simply older. No source at all means no row - shown at zero, an account
/// nobody has measured reads as a full one.
pub fn codex_row(
    home: &str,
    live: Option<&crate::codex_usage::Account>,
    saved_email: Option<&str>,
    seen_by_proxy: Option<crate::quota_cache::Entry>,
    transcript: Option<crate::codex_limits::Limits>,
    now: i64,
) -> Option<(String, crate::tui::Usage)> {
    if let Some(a) = live {
        let mut l = a.limits;
        l.observed_at = Some(now);
        let (name, mut u) = codex_usage_row(home, &l);
        // Why it is refusing, in the account's own words. Beside a window with
        // room left, "out of quota" and "the workspace spend limit is reached"
        // send you to entirely different places.
        u.note = a.refused.as_deref().map(crate::codex_usage::refusal_words);
        // Credits carry an account past a full window, so a window at 100% is
        // not the end of it - unless the cap on those credits is reached too,
        // which is a way through that is closed.
        u.on_credits = a
            .credits
            .as_ref()
            .is_some_and(|c| (c.has_credits || c.unlimited) && !c.overage_limit_reached);
        u.ident = Some(codex_identity(
            a.email.as_deref(),
            a.plan.as_deref(),
            saved_email,
        ));
        return Some((name, u));
    }
    let from_transcript = transcript.map(|l| codex_usage_row(home, &l));
    let from_proxy = seen_by_proxy.map(|e| {
        (
            home.to_string(),
            crate::tui::Usage {
                five_h: e.five_h,
                five_h_reset: e.five_h_reset,
                seven_d: e.seven_d,
                seven_d_reset: e.seven_d_reset,
                observed_at: Some(e.at),
                on_credits: e.on_credits,
                // What the account said would clear it, when it said. A row
                // that can report a refusal and not its remedy sends the
                // reader looking in the wrong place.
                note: e.refused,
                ..Default::default()
            },
        )
    });
    match (from_proxy, from_transcript) {
        (Some(p), Some(t)) => Some(if p.1.observed_at >= t.1.observed_at {
            p
        } else {
            t
        }),
        (p, t) => p.or(t),
    }
}

/// One Codex account's row: the reading, under the name of the home it came from.
///
/// The name is the ONLY thing this can be keyed by, and taking it as the sole
/// argument is the point - a caller cannot substitute a different account for it.
/// An earlier version looked up whoever the switch timeline said was paying when
/// the reading was written, which moved real numbers onto an account that had no
/// transcripts at all.
/// Stored Codex accounts the slot registry does not cover.
///
/// The dashboard built its Codex rows by walking slots, so an account living
/// only as a saved snapshot was never asked about and its windows stayed empty.
/// `swapdex quota` reads that case through `snapshot_codex_auth` and prints real
/// numbers, so the two commands disagreed about the same account - and the one
/// people look at was the one saying nothing.
/// Write a Codex reading where the next dashboard open can find it instantly.
///
/// Claude's numbers come from the quota cache and fill the row the moment the
/// dashboard draws. Codex's were read live on every open and never written down,
/// so every open sat on "checking…" for as long as the network took - and if the
/// read failed, the row had nothing at all to show. Only the proxy wrote this
/// cache, and there is no Codex proxy on most machines.
fn remember_codex_reading(paths: &Paths, name: &str, u: &crate::tui::Usage) {
    if u.five_h.is_none() && u.seven_d.is_none() {
        return; // nothing read is not a reading
    }
    let entry = crate::quota_cache::Entry {
        from_responses: false,
        five_h: u.five_h,
        five_h_reset: u.five_h_reset,
        seven_d: u.seven_d,
        seven_d_reset: u.seven_d_reset,
        at: u.observed_at.unwrap_or(now_secs() as i64),
        on_credits: u.on_credits,
        refused: None,
        // A reading arrived, so the token works.
        token_rejected_at: None,
        idle_until: None,
    };
    crate::quota_cache::update_for(paths, "codex", &[(name.to_string(), entry)]);
}

/// The tool name Claude Code is registered under.
pub const CLAUDE_TOOL: &str = "claude-code";
/// The tool name Codex is registered under.
pub const CODEX_TOOL: &str = "codex";

/// Which tools' caches the dashboard's first frame reads.
///
/// It called `quota_cache::load`, which is hardcoded to Claude, so a remembered
/// reading for any other tool was written and never read back - those rows sat
/// empty until a live network read returned, and that wait is the delay. Making
/// the "checking" note go away made it quieter, not shorter.
pub fn cached_quota_tools() -> [&'static str; 2] {
    [CLAUDE_TOOL, CODEX_TOOL]
}

/// Read several Codex accounts concurrently, started one pace apart.
///
/// The reads were sequential, so the dashboard's numbers arrived after the SUM
/// of every account's round trip - which is the "usage shows up late" report.
/// Starting them all at once would be a burst, the thing `pace_between_accounts`
/// exists to prevent and the cause of the throttled, blank gauges this file
/// keeps having to fix. So they are staggered by that same gap and run
/// concurrently from there: wall clock becomes the slowest single read plus the
/// stagger, instead of the total.
fn fetch_codex_live(
    items: Vec<(String, std::path::PathBuf)>,
) -> Vec<(String, Option<crate::codex_usage::Account>, bool)> {
    let handles: Vec<_> = items
        .into_iter()
        .enumerate()
        .map(|(i, (name, dir))| {
            std::thread::spawn(move || {
                if i > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(
                        crate::quota::pace_ms() * i as u64,
                    ));
                }
                // Three outcomes, not two. A throttled or unreadable reply says
                // nothing about the account, so the remembered reading still
                // stands; a REJECTED token is a fact about the account, and
                // letting the remembered reading stand there shows a dead
                // account as a fresh one.
                let mut live = None;
                let mut refused = false;
                if let Some(auth) = crate::proxy::codex::slot_auth(&dir) {
                    let f = crate::codex_usage::fetch(&auth);
                    match crate::codex_usage::outcome_of(&f) {
                        crate::codex_usage::LiveOutcome::Reading => {
                            if let crate::codex_usage::Fetch::Ok(a) = f {
                                live = Some(*a);
                            }
                        }
                        crate::codex_usage::LiveOutcome::Refused => refused = true,
                        crate::codex_usage::LiveOutcome::KeepRemembered => {}
                    }
                }
                (name, live, refused)
            })
        })
        .collect();
    handles.into_iter().filter_map(|h| h.join().ok()).collect()
}

pub fn codex_names_without_a_slot(store: &[String], slots: &[String]) -> Vec<String> {
    store
        .iter()
        .filter(|n| !slots.contains(n))
        .cloned()
        .collect()
}

pub fn codex_usage_row(home: &str, l: &crate::codex_limits::Limits) -> (String, crate::tui::Usage) {
    let p = crate::codex_limits::place(l);
    let u = crate::tui::Usage {
        observed_at: l.observed_at,
        five_h: p.five_h.map(|w| w.used_pct),
        five_h_reset: p.five_h.and_then(|w| w.resets_at),
        seven_d: p.seven_d.map(|w| w.used_pct),
        seven_d_reset: p.seven_d.and_then(|w| w.resets_at),
        ..Default::default()
    };
    (home.to_string(), u)
}

/// Does this row have to say "no login"?
///
/// One place, because there were two and they disagreed. The slot rows asked
/// `has_login`, which knows a Keychain that will not open is not an account
/// nobody signed into; the profile rows asked `slot_token`, the wrapper that
/// throws that distinction away. A profile and a slot sharing a name leaves only
/// the profile row, so on a real machine `rnd` said "no login" beside its own
/// live usage figures.
///
/// A row with no slot behind it has nothing to sign into and never asks.
pub fn row_needs_login(paths: &Paths, tool: &str, dir: Option<&std::path::Path>) -> bool {
    dir.is_some_and(|d| !crate::proxy::has_login(paths, tool, d))
}

/// `swapdex export [file]` - this machine's account setup, without a single
/// secret in it.
pub fn export(paths: &Paths, out: Option<&std::path::Path>) -> Result<i32> {
    use anyhow::Context;
    let portable = crate::portable::export(paths);
    if !portable.unreadable.is_empty() {
        eprintln!(
            "swapdex: the account registry could not be read ({}) - this export is \
             INCOMPLETE and does not list every account.",
            portable.unreadable.join(", ")
        );
    }
    let text = serde_json::to_string_pretty(&portable)?;
    match out {
        Some(p) => {
            std::fs::write(p, format!("{text}\n"))
                .with_context(|| format!("write {}", p.display()))?;
            println!(
                "wrote {} - names and settings only; every account still signs in on its own machine",
                crate::util::redact_path(&p.display().to_string())
            );
        }
        None => println!("{text}"),
    }
    Ok(0)
}

/// `swapdex import <file>` - re-create that setup here.
pub fn import(paths: &Paths, file: &std::path::Path, dry_run: bool) -> Result<i32> {
    use anyhow::Context;
    let bytes = std::fs::read(file).with_context(|| format!("read {}", file.display()))?;
    let incoming: crate::portable::Portable =
        serde_json::from_slice(&bytes).context("that file is not a swapdex export")?;
    if incoming.version > crate::portable::FORMAT_VERSION {
        eprintln!(
            "swapdex: that export was written by a newer swapdex (format {}) - upgrade first",
            incoming.version
        );
        return Ok(2);
    }
    // Imported metadata cannot improve an account that is already local: it
    // carries no login. Include snapshots here too, or re-importing an export
    // builds an empty slot over the account whose local copy should win.
    let store = Store::open(paths)?;
    let here: Vec<(String, String)> = merged_accounts(paths, &store)
        .0
        .into_iter()
        .flat_map(|p| p.tools.into_iter().map(move |tool| (p.name.clone(), tool)))
        .collect();
    let settings = incoming.settings.clone();
    let todo = crate::portable::plan(&here, &incoming);
    if todo.is_empty() {
        println!("every account in that file is already here");
    }
    let mut unknown_tools: Vec<&str> = Vec::new();
    for a in &todo {
        // The tool name goes straight to the slot store, which does not check
        // it, and the display falls back to Claude for anything it does not
        // recognise - so a manifest naming a tool this build has never heard of
        // produced a slot that can never serve, announced as a Claude account.
        // swapdex ships four adapters and is built to grow; a file from a newer
        // build is the ordinary case, and FORMAT_VERSION cannot catch it because
        // adding an adapter is not a format change.
        if crate::adapters::by_name(&a.tool).is_none() {
            eprintln!(
                "swapdex: skipped '{}': this build does not know the tool '{}' - \
                 upgrade swapdex and import again",
                a.name, a.tool
            );
            unknown_tools.push(&a.tool);
            continue;
        }
        if dry_run {
            println!("would create {} ({})", a.name, tool_binary(&a.tool));
            continue;
        }
        match crate::slots::Slots::open_for_update(paths, &a.tool)
            .and_then(|mut s| s.create(&a.name))
        {
            Ok(rec) => {
                crate::slots::link_shared_config(
                    &rec.config_dir,
                    &shared_source(paths, &a.tool),
                    &a.tool,
                );
                println!("created {} ({})", a.name, tool_binary(&a.tool));
            }
            Err(e) => eprintln!("swapdex: could not create '{}': {e}", a.name),
        }
    }
    if let Some(mut s) = settings {
        // Said of the choices on the other machine. The pauses hold here.
        s.paused_but_chosen.clear();
        if !dry_run {
            crate::settings::save(paths, &s)?;
            println!("settings applied");
        }
    }
    if !todo.is_empty() && !dry_run {
        // The plan knows each account's tool, and `run` defaults to Claude, so
        // a bare `<name>` placeholder pointed every imported Codex account at
        // the wrong one. Print what to actually type.
        println!("  each one still needs its own sign-in:");
        for a in &todo {
            println!("    swapdex run {}{}", a.name, tool_flag(&a.tool));
        }
    }
    if !unknown_tools.is_empty() {
        // Non-zero so a script does not read a partial import as a clean one.
        return Ok(2);
    }
    Ok(0)
}

/// `swapdex fallback-model [<model>|off]` - what to ask for when no account can
/// serve the model a session asked for, or every one is past the threshold.
pub fn fallback_model(paths: &Paths, value: Option<&str>) -> Result<i32> {
    let cfg = crate::settings::load(paths);
    let Some(value) = value else {
        match cfg.fallback_model.as_deref() {
            Some(m) => {
                println!("{m}");
                println!(
                    "  asked for only while no account can serve the model a session asks for,"
                );
                println!("  or every account is past the threshold");
            }
            None => println!(
                "off - a turn with nowhere left to go gets the refusal, not a different model"
            ),
        }
        return Ok(0);
    };
    if value.eq_ignore_ascii_case("off") || value.is_empty() {
        crate::settings::update(paths, |c| c.fallback_model = None)?;
        println!("fallback model off");
        return Ok(0);
    }

    crate::settings::update(paths, |c| c.fallback_model = Some(value.to_string()))?;
    println!("fallback model: {value}");
    println!("  used ONLY while no account can serve the model you asked for, or every one is");
    println!("  past the threshold - switching to an account that can comes first");
    Ok(0)
}

/// `swapdex strategy [roomiest|consume-first]` - which account auto-continue
/// reaches for when the current one is full.
pub fn strategy(paths: &Paths, value: Option<&str>) -> Result<i32> {
    let cfg = crate::settings::load(paths);
    let Some(value) = value else {
        let s = cfg.strategy();
        println!("{}", s.as_str());
        println!(
            "{}",
            match s {
                crate::proxy::pick::Strategy::Roomiest =>
                    "  reaches for the account with the most left - the largest buffer for a burst",
                crate::proxy::pick::Strategy::ConsumeFirst =>
                    "  reaches for the window about to reset, so quota does not lapse unused",
            }
        );
        return Ok(0);
    };
    let Some(parsed) = crate::proxy::pick::Strategy::parse(value) else {
        eprintln!("swapdex: unknown strategy '{value}' - use `roomiest` or `consume-first`");
        return Ok(2);
    };

    crate::settings::update(paths, |c| {
        c.proxy_strategy = Some(parsed.as_str().to_string())
    })?;
    println!("strategy: {}", parsed.as_str());
    // Read per request, so a proxy already running follows without a restart.
    println!("  a running proxy follows this from its next turn");
    Ok(0)
}

/// `swapdex service install` - hand the proxy to launchd or systemd.
///
/// Two things this fixes, both learned the hard way. A proxy started by the shim
/// dies with the shell that started it, so killing a terminal quietly removes it;
/// and one started over ssh on macOS cannot open the Keychain, so it answers
/// every turn with the client's own login and never says so. An agent runs in the
/// user's own login session, has that access, and is restarted when it stops.
/// What to say after installing the service, once it is known whether it came up.
///
/// The install used to announce "it starts at login, comes back if it stops"
/// without checking that it had. On a Mac whose launchd context cannot open the
/// Keychain the proxy refuses to run - deliberately, because it would forward
/// the user's own login and never say so - so the unit failed every start while
/// swapdex called it installed. The only working proxy on that machine was one
/// started by hand, which is also why it never picked up an upgrade.
///
/// `refused` is launchd's record that macOS would not run the binary. That is
/// what an upgrade on a Mac looks like until the agent is registered again, and
/// blaming the Keychain for it sent people after the wrong thing (#189, #191).
///
/// `refusal` is what the proxy itself recorded for not serving, which is the
/// reason when there is one: guessing the Keychain sent a user to start from a
/// terminal a proxy whose login had ended, which fails the same way (#194).
fn install_verdict(
    came_up: bool,
    refused: bool,
    refusal: Option<&str>,
    log: &str,
    tool: &str,
) -> (bool, String) {
    if came_up {
        return (true, "installed and running".to_string());
    }
    if refused {
        return (
            false,
            format!(
                "the unit is written but macOS has not let the proxy start: launchd's \
                 last start ended before the binary ran (OS_REASON_CODESIGNING, or exit \
                 78 EX_CONFIG), even after the agent was registered again. Check that \
                 swapdex is allowed under System Settings > General > Login Items & \
                 Extensions, then run `swapdex service install --tool {tool}` again; \
                 `swapdex service status` shows when it is up"
            ),
        );
    }
    if let Some(why) = refusal {
        return (
            false,
            format!(
                "the unit is written, but the proxy is not serving: {}",
                why.trim()
            ),
        );
    }
    (
        false,
        format!(
            "the unit is written but the proxy did not start, and it recorded no \
             reason; its log in {log} says what happened. Meanwhile a proxy started \
             from a terminal on this machine works: `swapdex proxy --ensure --tool \
             {tool}`, then `swapdex shim`"
        ),
    )
}

/// How long launchd waits before it starts an agent again.
const LAUNCHD_THROTTLE: std::time::Duration = std::time::Duration::from_secs(10);

/// How long `service install` waits for the proxy before calling it down.
///
/// Longer on macOS, where an upgrade can take one launchd retry: macOS refuses
/// the first start of a binary that changed under an approved agent, and
/// launchd starts it again only once its throttle has passed. Four seconds
/// called a proxy that came up at ten a failure (#189).
fn install_wait(macos: bool) -> std::time::Duration {
    if macos {
        LAUNCHD_THROTTLE + std::time::Duration::from_secs(5)
    } else {
        std::time::Duration::from_secs(4)
    }
}

/// Poll until the proxy is up or `wait` runs out. Returns whether it came up
/// and, when it did not, whether launchd's last start was refused.
fn wait_for_install(
    wait: std::time::Duration,
    poll: std::time::Duration,
    ask_after: std::time::Duration,
    // Pauses for as long as it is told, and returns the time since the start.
    mut pause: impl FnMut(std::time::Duration) -> std::time::Duration,
    mut up: impl FnMut() -> bool,
    mut refused: impl FnMut() -> bool,
    mut note: impl FnMut(),
) -> (bool, bool) {
    let mut elapsed = std::time::Duration::ZERO;
    let mut asked = false;
    loop {
        if up() {
            return (true, false);
        }
        if elapsed >= wait {
            // Asked again: what launchd recorded last is the reason, not what
            // it recorded while the first start was being refused.
            return (false, refused());
        }
        // Once, so a slow start is explained without a launchctl call per poll.
        if !asked && elapsed >= ask_after {
            asked = true;
            if refused() {
                note();
            }
        }
        elapsed = pause(poll);
    }
}

pub fn service_install(paths: &Paths, sel: Option<ToolSel>) -> Result<i32> {
    let tool = single_tool(sel, "service install")?;
    // The unit runs `proxy --tool <tool>`. Installing one for a tool the proxy
    // cannot carry put a Claude proxy on that tool's port, under the supervisor,
    // restarted forever by KeepAlive.
    if !crate::proxy::carries(tool) {
        eprintln!("{}", crate::proxy::cannot_carry(tool));
        return Ok(2);
    }
    // Every upgrade passes through here, so slots an older swapdex made pick
    // up the files shared since.
    report_linked(&link_missing_shared(paths, tool));
    // The proxy this starts records its own reason if it will not serve, so an
    // older record must not stand in for it.
    crate::proxy::clear_refusal(paths, tool);
    let path = crate::service::install(paths, tool)?;
    println!(
        "the {} proxy is now a service: {}",
        tool_binary(tool),
        crate::util::redact_path(&path.display().to_string())
    );
    let log = crate::util::redact_path(&crate::service::log_dir(paths).display().to_string());
    println!("  it writes what it says to {log}");
    // Wait for it to actually come up. Announcing that it "starts at login and
    // comes back if it stops" without looking is how a machine ends up with a
    // unit that has failed every start since the day it was installed.
    let started = std::time::Instant::now();
    let (came_up, refused) = wait_for_install(
        install_wait(cfg!(target_os = "macos")),
        std::time::Duration::from_millis(400),
        std::time::Duration::from_secs(2),
        |poll| {
            std::thread::sleep(poll);
            started.elapsed()
        },
        || crate::proxy::running_proxy_for(paths, tool).is_some(),
        || crate::service::launch_refused(paths, tool),
        || println!("  macOS still refuses the new binary; waiting for launchd to try again"),
    );
    let refusal = crate::proxy::recorded_refusal(paths, tool);
    let (ok, msg) = install_verdict(came_up, refused, refusal.as_deref(), &log, tool);
    if ok {
        println!("  {msg}");
        Ok(0)
    } else {
        eprintln!("swapdex: {msg}");
        Ok(2)
    }
}

/// `swapdex service uninstall` - stop it and take the unit away.
pub fn service_uninstall(paths: &Paths, sel: Option<ToolSel>) -> Result<i32> {
    let tool = single_tool(sel, "service uninstall")?;
    let removed = crate::service::uninstall(paths, tool)?;
    crate::proxy::clear_refusal(paths, tool);
    match removed {
        Some(p) => println!(
            "removed {}",
            crate::util::redact_path(&p.display().to_string())
        ),
        None => println!("no {} service was installed", tool_binary(tool)),
    }
    Ok(0)
}

/// `swapdex service status` - what is installed, and whether it is up.
pub fn service_status(paths: &Paths) -> Result<i32> {
    // All four, not the two that were listed here. `install` now refuses a tool
    // the proxy cannot carry, but a machine that installed one BEFORE that
    // refusal still has the unit, and a supervised proxy nothing reports on is
    // exactly the one nobody removes. The unit's location comes from `paths` so
    // a sandboxed run reports on the sandbox rather than on the machine.
    let mut any_installed = false;
    for tool in ["claude-code", "codex", "gemini", "antigravity"] {
        let path = crate::service::unit_path(paths, tool);
        let installed = path.exists();
        any_installed |= installed;
        let running = crate::proxy::running_proxy_for(paths, tool).is_some();
        // A proxy that keeps dying and being restarted reads as "running" on
        // the instant this runs, which is how a crash every hour stayed
        // invisible. Ask the supervisor what it has been watching.
        let note = if installed {
            let (restarts, last_exit, uptime) = crate::service::supervisor_report(tool);
            crate::service::supervision_note(restarts, last_exit, uptime)
        } else {
            None
        };
        println!(
            "{:<12} service: {:<13} proxy: {}{}",
            tool_binary(tool),
            if installed {
                "installed"
            } else {
                "not installed"
            },
            if running { "running" } else { "not running" },
            note.map(|n| format!("  - {n}")).unwrap_or_default()
        );
    }
    let dir = crate::util::redact_path(&crate::service::log_dir(paths).display().to_string());
    // A launchd agent writes its log into that folder; a systemd unit names no
    // output file, so a supervised proxy logs to the journal and the folder
    // holds only what launch-started proxies wrote.
    if any_installed && !cfg!(target_os = "macos") {
        println!(
            "  logs: `journalctl --user -u 'swapdex-*'` (a proxy a launch started writes to {dir})"
        );
    } else {
        println!("  logs: {dir}");
    }
    Ok(0)
}

/// `swapdex refresh --keep-alive` - renew every idle account heading for expiry.
///
/// The same sweep the proxy runs on a timer, exposed so it can be run by hand or
/// from cron on a machine where the proxy is not always up. An account nobody
/// touches is the one that dies: its refresh token goes stale unused, and then
/// only a browser sign-in brings it back.
pub fn keep_alive(paths: &Paths) -> Result<i32> {
    let listed = |tool: &str| -> Vec<(String, std::path::PathBuf)> {
        crate::slots::Slots::open_for(paths, tool)
            .map(|s| {
                s.list()
                    .into_iter()
                    .map(|r| (r.name, r.config_dir))
                    .collect()
            })
            .unwrap_or_default()
    };
    let slots = listed("claude-code");
    // Codex was the tool this sweep was most needed for and the one it skipped:
    // its token lives ten days and only a Codex RUN renews it, so an account
    // nobody opens dies on a schedule with nothing watching.
    let codex = listed("codex");
    if slots.is_empty() && codex.is_empty() {
        println!("no accounts to keep alive");
        return Ok(0);
    }
    let now = now_ms();
    let mut claude = crate::refresh::keep_alive_sweep_report(paths, &slots, now);
    let codex = crate::refresh::keep_alive_sweep_codex_report(paths, &codex, now);
    claude.renewed.extend(codex.renewed);
    let native_managed: Vec<(String, &str)> = claude
        .native_managed
        .into_iter()
        .map(|name| (name, "Claude"))
        .chain(codex.native_managed.into_iter().map(|name| (name, "Codex")))
        .collect();
    // Which sweep produced a failure is the last place the tool is known;
    // merging the two lists first threw it away, and the remedy names `run`.
    let deferred: Vec<(String, &str)> = claude
        .deferred
        .into_iter()
        .map(|name| (name, "claude-code"))
        .chain(codex.deferred.into_iter().map(|name| (name, "codex")))
        .collect();
    let failed: Vec<(String, &str, crate::refresh::RefreshError)> = claude
        .failed
        .into_iter()
        .map(|(n, e)| (n, "claude-code", e))
        .chain(codex.failed.into_iter().map(|(n, e)| (n, "codex", e)))
        .collect();
    for name in &claude.long_token {
        println!("{name} reached the end of its sign-in - it runs on its 1-year token now");
    }
    for name in &claude.renewed {
        println!("renewed {name}");
    }
    for (name, tool) in &native_managed {
        println!("{name} uses a live {tool} login; renewal is managed by {tool}");
    }
    for (name, tool) in &deferred {
        println!("{}", crate::refresh::RefreshError::InUse.remedy(name, tool));
    }
    for (name, tool, why) in &failed {
        eprintln!("{}", why.remedy(name, tool));
    }
    let left_alone = !(claude.left_alone.is_empty() && codex.left_alone.is_empty());
    for left in [&claude.left_alone, &codex.left_alone] {
        if !left.is_empty() {
            eprintln!("{}", crate::refresh::Outage::left_alone(left));
        }
    }
    if claude.renewed.is_empty()
        && claude.long_token.is_empty()
        && native_managed.is_empty()
        && deferred.is_empty()
        && failed.is_empty()
        && !left_alone
    {
        println!("no scheduled renewals were needed");
    }
    // A sweep that could not renew something is worth an exit code, so cron can
    // notice; nothing to do is success.
    Ok(i32::from(!failed.is_empty() || left_alone) * 4)
}

/// `swapdex refresh [name]` - renew a lapsed access token so the account stays
/// usable without signing in again.
///
/// An access token lives about an hour; an account idle longer than that is not
/// broken, it just needs renewing, and only its own refresh token can do it.
pub fn refresh(paths: &Paths, name: Option<&str>) -> Result<i32> {
    let slots = crate::slots::Slots::open_for(paths, "claude-code")?;
    let list: Vec<_> = match name {
        Some(n) => slots.get(n).into_iter().collect(),
        None => slots.list(),
    };
    let codex = crate::slots::Slots::open_for(paths, "codex").ok();
    let codex_list: Vec<_> = match (&codex, name) {
        (Some(c), Some(n)) => c.get(n).into_iter().collect(),
        (Some(c), None) => c.list(),
        (None, _) => Vec::new(),
    };
    // A named account is unknown only when NEITHER tool has it. Asking Claude
    // alone meant `refresh <a codex account>` reported the name as unknown and
    // returned before the Codex half ever ran.
    if name.is_some() && list.is_empty() && codex_list.is_empty() {
        let mut known: Vec<String> = slots.list().into_iter().map(|r| r.name).collect();
        known.extend(codex.iter().flat_map(|c| c.list()).map(|r| r.name));
        let refs: Vec<&str> = known.iter().map(String::as_str).collect();
        eprintln!("swapdex: {}", unknown_account(name.unwrap_or(""), &refs));
        return Ok(5);
    }
    let now = now_ms();
    let mut renewed = 0;
    let mut failed = 0;
    if list.is_empty() && codex_list.is_empty() {
        println!("No accounts to renew.");
    }
    // One renewal per ACCOUNT, not per directory - see `already_renewed`.
    let mut done: Vec<String> = Vec::new();
    let mut list = list;
    let mut outage =
        crate::refresh::Outage::plan(paths, "claude-code", &mut list, |r| &r.config_dir);
    let mut left: Vec<String> = Vec::new();
    for r in &list {
        if !crate::proxy::has_login(paths, "claude-code", &r.config_dir) {
            println!(
                "  {}",
                crate::refresh::RefreshError::NoCredential.remedy(&r.name, "claude-code")
            );
            failed += 1;
            continue;
        }
        if !crate::proxy::creds::slot_token_expired_for(paths, &r.config_dir, now) {
            println!("  {} is already current", r.name);
            continue;
        }
        let account = slot_account_of(&r.config_dir, "claude-code");
        if let Some(note) = already_renewed(&account, &done, &r.name) {
            println!("  {note}");
            continue;
        }
        if !outage.go_on() {
            left.push(r.name.clone());
            continue;
        }
        let result = crate::refresh::refresh_slot(paths, &r.config_dir, now);
        outage.note(&result);
        match result {
            Ok(crate::refresh::RefreshOutcome::Renewed) => {
                println!("  {} renewed", r.name);
                if let Some(a) = account {
                    done.push(a);
                }
                renewed += 1;
            }
            Ok(crate::refresh::RefreshOutcome::NativeManaged) => {
                println!(
                    "  {} uses its live Claude login; renewal is managed by Claude",
                    r.name
                );
            }
            Err(why) => {
                println!("  {}", why.remedy(&r.name, "claude-code"));
                failed += 1;
            }
        }
    }
    if !left.is_empty() {
        println!("  {}", crate::refresh::Outage::left_alone(&left));
        failed += left.len();
    }
    let (codex_renewed, codex_failed) = refresh_codex(paths, &codex_list, now, &mut done);
    renewed += codex_renewed;
    failed += codex_failed;
    if renewed > 0 {
        println!("\n{renewed} account(s) renewed - no sign-in needed.");
    }
    // Explicit renewal must expose incomplete work to callers even when another
    // account succeeded. A safety deferral also leaves the requested renewal
    // incomplete; the scheduled keep-alive command has its own deferral policy.
    Ok(if failed == 0 { 0 } else { 4 })
}

/// The Codex half of `swapdex refresh`.
///
/// This command opened the claude-code slot list only, so a Codex login could
/// not be renewed by any means swapdex offered. Codex renews its own token when
/// Codex RUNS, which is fine for a slot in daily use and useless for one that
/// is not: measured across two machines, a slot dies exactly ten days after its
/// last run, and four of eight were already dead when this was written.
fn refresh_codex(
    paths: &Paths,
    list: &[crate::slots::SlotRecord],
    now: i64,
    done: &mut Vec<String>,
) -> (usize, usize) {
    let mut renewed = 0;
    let mut failed = 0;
    let mut list = list.to_vec();
    let mut outage = crate::refresh::Outage::plan(paths, "codex", &mut list, |r| &r.config_dir);
    let mut left: Vec<String> = Vec::new();
    for r in &list {
        if !crate::proxy::has_login(paths, "codex", &r.config_dir) {
            println!(
                "  {}",
                crate::refresh::RefreshError::NoCredential.remedy(&r.name, "codex")
            );
            failed += 1;
            continue;
        }
        // A recorded refusal can be wrong - one taken while the provider was down
        // - and the login keeps serving on its access token, so nothing else
        // tries it again before that lapses. Asked by name, try it now.
        if !crate::proxy::codex::slot_token_expired(&r.config_dir, now / 1000)
            && crate::refresh_health::codex_rejection(&r.config_dir).is_none()
        {
            println!("  {} is already current", r.name);
            continue;
        }
        let auth = std::fs::read(r.config_dir.join("auth.json")).ok();
        let account = auth
            .as_deref()
            .and_then(|bytes| crate::refresh::credential_identity(bytes, "codex"));
        let token_identity = auth
            .as_deref()
            .and_then(|bytes| crate::refresh::refresh_token_identity(bytes, "codex"));
        if let Some(note) = already_renewed(&account, done, &r.name)
            .or_else(|| already_renewed(&token_identity, done, &r.name))
        {
            println!("  {note}");
            continue;
        }
        if !outage.go_on() {
            left.push(r.name.clone());
            continue;
        }
        let result = crate::refresh::refresh_codex_slot(paths, &r.config_dir, now);
        outage.note(&result);
        match result {
            Ok(crate::refresh::RefreshOutcome::Renewed) => {
                println!("  {} renewed", r.name);
                if let Some(a) = account {
                    done.push(a);
                }
                if let Some(identity) = token_identity {
                    done.push(identity);
                }
                renewed += 1;
            }
            Ok(crate::refresh::RefreshOutcome::NativeManaged) => {
                println!(
                    "  {} uses its live Codex login; renewal is managed by Codex",
                    r.name
                );
            }
            Err(why) => {
                println!("  {}", why.remedy(&r.name, "codex"));
                failed += 1;
            }
        }
    }
    if !left.is_empty() {
        println!("  {}", crate::refresh::Outage::left_alone(&left));
        failed += left.len();
    }
    (renewed, failed)
}

/// The selected tool's account identity, namespaced by provider. A directory
/// may contain another tool's metadata, and provider IDs are not globally unique.
fn slot_account_of(dir: &std::path::Path, tool: &str) -> Option<String> {
    let file = match tool {
        "claude-code" => ".claude.json",
        "codex" => "auth.json",
        _ => return None,
    };
    crate::refresh::credential_identity(&std::fs::read(dir.join(file)).ok()?, tool)
}

/// Why this slot must be left alone, when its account was already renewed.
///
/// These refresh tokens are single-use: renewing one holder retires the copy
/// every other holder carries. Two directories for one login are a thing people
/// keep, and `doctor` reports them, so a renewal loop walks straight into
/// spending the retired copy - the double-spend this command's own remedy for
/// a concurrent renewal calls "what logs an account out". Same rule, and it was
/// enforced per directory instead of per account.
///
/// An unreadable identity is never grouped: two unknowns are not one account.
fn already_renewed(account: &Option<String>, done: &[String], name: &str) -> Option<String> {
    let a = account.as_ref()?;
    done.contains(a).then(|| {
        format!(
            "{name} holds the login just renewed - left alone rather than spending \
             the token that renewal retired; `swapdex run {}` signs this \
             directory in again if you want its own copy current",
            crate::util::shell_word(name)
        )
    })
}

/// List the permanent slots (name + the config dir each launches into).
pub fn list_slots(paths: &Paths) -> Result<i32> {
    // Both tools, each under its own heading. Listing only Claude's hid half the
    // accounts from the command whose whole job is to show them.
    let mut any = false;
    for tool in crate::adapters::names() {
        let slots = crate::slots::Slots::open_for(paths, tool)?;
        let list = slots.list();
        if list.is_empty() {
            continue;
        }
        let pointer = slots.default_dir();
        println!("{tool}:");
        for r in list {
            // The default is what a plain launch of that tool will use, which is
            // the one thing a list of directories cannot otherwise show.
            let mark = if pointer.as_deref() == Some(r.config_dir.as_path()) {
                "*"
            } else {
                " "
            };
            println!("{mark} {}  {}", r.name, r.config_dir.display());
        }
        if crate::slots::home_var(tool).is_some() {
            if let Ok(store) = Store::open(paths) {
                for profile in classify_migrations(&store, &slots, tool) {
                    if let MigrationClass::CopyOfSlot(slot_name) = profile.class {
                        println!(
                            "  saved profile '{}' is a copy of slot '{}'",
                            profile.name, slot_name
                        );
                    }
                }
            }
        }
        any = true;
    }
    if !any {
        println!("No accounts yet. Run `swapdex onboard` to set them up,");
        println!("  or launch one directly: swapdex run <name>");
        return Ok(0);
    }
    println!("  (* is the account a plain launch uses)");
    Ok(0)
}

pub fn login(paths: &Paths, name: &str, sel: Option<ToolSel>) -> Result<i32> {
    crate::atomic::ensure_not_root()?;
    if let Some(c) = reject_bad_name(name).or_else(|| reject_reserved_name(name)) {
        return Ok(c);
    }
    let tool = match sel {
        Some(ToolSel::Claude) => "claude-code",
        Some(ToolSel::Codex) => "codex",
        Some(ToolSel::Gemini) => "gemini",
        Some(ToolSel::Antigravity) => "antigravity",
        _ => {
            // Never guess which tool the user means (real-use feedback: the
            // old codex-if-installed default kept asking about the wrong
            // tool). On a terminal, ask; otherwise require --tool.
            use std::io::IsTerminal;
            let tty =
                std::io::stdin().is_terminal() || std::env::var_os("SWAPDEX_ASSUME_TTY").is_some();
            if !tty {
                eprintln!("swapdex: say which tool: swapdex login {name} --tool <claude|codex|gemini|antigravity>");
                return Ok(2);
            }
            println!("Which tool do you want to log '{name}' into?");
            println!("  1) Claude Code   2) Codex   3) Gemini CLI   4) Antigravity");
            loop {
                match prompt("pick [1-4] (Enter cancels): ", "").as_deref() {
                    Some("1") => break "claude-code",
                    Some("2") => break "codex",
                    Some("3") => break "gemini",
                    Some("4") => break "antigravity",
                    Some("") | None => {
                        println!("cancelled.");
                        return Ok(0);
                    }
                    _ => println!("pick a number between 1 and 4 (Enter cancels)"),
                }
            }
        }
    };

    // One flow for all four tools from here on.
    let bin = match tool {
        "claude-code" => "claude",
        "codex" => "codex",
        "gemini" => "gemini",
        _ => "agy",
    };
    if !command_exists(bin) {
        // stderr + exit 3: `login x && ...` in a script must not proceed as
        // if a login was saved.
        eprintln!("swapdex: `{bin}` isn't on your PATH. Install it, then retry.");
        return Ok(3);
    }
    let adapter = adapters::by_name(tool).expect("known tool");
    let flag = pretty_tool_flag(tool);

    let Some(cur) = adapter.identity(paths).ok().flatten() else {
        if Store::open(paths)?
            .list()
            .iter()
            .any(|p| p.name != name && p.tools.iter().any(|t| t == tool))
        {
            warn_of_suspension(tool);
            // The app takes over the screen next, and the warning with it.
            use std::io::IsTerminal;
            let tty =
                std::io::stdin().is_terminal() || std::env::var_os("SWAPDEX_ASSUME_TTY").is_some();
            if tty
                && tool == "antigravity"
                && !yes_no(
                    &format!("Sign in to another account as '{name}'? [Y/n]: "),
                    true,
                )
            {
                println!("cancelled - nothing changed.");
                return Ok(0);
            }
        }
        // Not logged in at all: run the tool's own sign-in, then capture.
        // (codex has a real `login` subcommand; the others sign in on first
        // run of the app itself.)
        println!(
            "Opening {} to sign in. Complete the login{}",
            pretty_tool(tool),
            if tool == "codex" {
                " in your browser.".to_string()
            } else {
                ", then exit it.".to_string()
            }
        );
        spawn_tool_login(paths, bin, tool)?;
        if adapter.identity(paths).ok().flatten().is_none() {
            eprintln!(
                "swapdex: no {} login was completed - nothing saved.",
                pretty_tool(tool)
            );
            return Ok(8);
        }
        println!();
        // update=true so re-running `login <name>` refreshes an existing profile.
        return add(paths, Some(name), sel_for_tool(tool), true);
    };

    // Already logged in - the user wants to ADD a different account. Do the
    // whole thing: save the current login, sign out locally, run the tool's
    // sign-in, capture the new account. The original login is stashed in the
    // store and restored on any failure, so this can never lose an account.
    use std::io::IsTerminal;
    let tty = std::io::stdin().is_terminal() || std::env::var_os("SWAPDEX_ASSUME_TTY").is_some();
    if !tty {
        // Scripts get guidance - this flow is interactive.
        println!(
            "You're already logged into {} ({}).",
            pretty_tool(tool),
            identity_line(&cur)
        );
        println!("  save the current account:  swapdex add {name} --tool {flag}");
        println!(
            "  add a DIFFERENT account:   swapdex login {name} --tool {flag}  (on a terminal)"
        );
        // Exit 3, not 0: `login x && use x` in a script must not proceed as
        // if a login was saved (nothing was).
        return Ok(3);
    }
    println!("Currently logged in as {}.", identity_line(&cur));
    warn_of_suspension(tool);
    if !yes_no(
        &format!(
            "Sign in to a DIFFERENT account as '{name}'? swapdex will save the \
             current login, sign you out locally, and open {} for the \
             new sign-in. [Y/n]: ",
            pretty_tool(tool)
        ),
        true,
    ) {
        println!("cancelled - nothing changed.");
        return Ok(0);
    }
    let store = Store::open(paths)?;
    let lock1 = match store.lock() {
        Ok(g) => g,
        Err(crate::store::LockError::Busy) => {
            eprintln!(
                "swapdex: another swapdex is busy (a switch, or a `swapdex login` waiting \
                 for a sign-in). Finish or close it, then retry."
            );
            return Ok(4);
        }
        Err(crate::store::LockError::Unwritable(e)) => {
            eprintln!(
                "swapdex: the store is not writable ({e}) - check permissions/mount of \
                 the store directory"
            );
            return Ok(4);
        }
    };
    // Take the per-tool credential lock and HOLD it across the whole flow -
    // including the interactive sign-in, during which the store lock (lock1) is
    // released so unrelated ops proceed. This is what stops a concurrent
    // `swapdex use` on THIS tool from interleaving with our sign-out/sign-in and
    // pairing the wrong token with the new account. Held to end of function.
    let _tool_lock = match store.lock_tool(tool) {
        Ok(g) => g,
        Err(_) => {
            eprintln!(
                "swapdex: another swapdex is signing {tool} in/out right now. \
                 Finish or close it, then retry."
            );
            return Ok(4);
        }
    };
    // 1) The current login, saved twice over: a store backup (restore can
    //    always bring it back) plus a refresh of every profile holding it -
    //    and, if unmatched, an offer to keep it under a name.
    let stash = adapter.capture(paths)?;
    store.backup(&stash)?;
    for pname in matching_profile_names(&store, tool, &cur.account_id) {
        store.save(&pname, &stash)?;
    }
    if matched_profile_name(&store, tool, &cur.account_id).is_none() {
        // No email on disk (antigravity): suggest a plain name instead of a
        // sanitized display string like "GoogleaccountAntigravity".
        let suggestion = match &cur.email {
            Some(e) => suggest_name(e),
            None => "main".to_string(),
        };
        while let Some(keep) = ask_name(
            &store,
            &format!("name to keep the CURRENT account under [{suggestion}]: "),
            &suggestion,
            Some(NameHolder {
                paths,
                tool,
                account_id: &cur.account_id,
            }),
        ) {
            if keep == name {
                // '{name}' is reserved for the NEW account - accepting it here
                // would let the new sign-in silently overwrite the current one.
                println!("'{name}' is the name for the NEW account - pick another.");
                continue;
            }
            store.save(&keep, &stash)?;
            println!("saved current login as '{keep}'.");
            break;
        }
    }
    // 2) Local sign-out, so the tool's own flow prompts a FRESH sign-in.
    sign_out_locally(paths, tool);
    // Verify the sign-out actually took. Two independent checks:
    // - identity: same account still resolvable (e.g. an aliased
    //   CLAUDE_CONFIG_DIR kept .claude.json's oauthAccount alive);
    // - present: a CREDENTIAL still lingers even with the identity gone
    //   (e.g. a second suffixed macOS Keychain item that keychain_delete's
    //   discovery did not target). Proceeding then is worse than the trust
    //   prompt: the eventual capture could pair the OLD token with the NEW
    //   account's identity - a profile that switches to the wrong login.
    // Either way: abort clearly and restore.
    let still_same = adapter
        .identity(paths)
        .ok()
        .flatten()
        .is_some_and(|still| still.account_id == cur.account_id);
    if still_same || adapter.managed_present(paths) {
        adapter.apply(paths, &stash)?;
        drop(lock1);
        eprintln!(
            "swapdex: couldn't sign {} out of the current account ({}), so a new \
             account can't be added this way - your login is unchanged.",
            pretty_tool(tool),
            identity_line(&cur)
        );
        eprintln!("  {}", sign_out_blocked_remedy(still_same, tool));
        // Exit 8 is the documented code for "login was started but the flow did
        // not complete" - nothing was added, and 0 told a script otherwise.
        return Ok(8);
    }
    // RELEASE the store lock before the interactive sign-in: it can take
    // minutes (or be left open), and holding it would block every other
    // swapdex - rename, use, everything - with "another swapdex is
    // mid-switch". The stash is already safe in the store's backups.
    drop(lock1);
    // 3) Fresh sign-in inside the official app.
    println!(
        "Opening {} - sign in with the OTHER account{}",
        pretty_tool(tool),
        if tool == "codex" {
            " in your browser.".to_string()
        } else {
            ", then exit it.".to_string()
        }
    );
    // Proactive warning: the tool may re-use a cached browser session and log
    // you straight back into the SAME account without asking. Tell them how to
    // avoid it BEFORE it happens.
    println!("  tip: {}", same_account_hint(tool));
    let spawn = spawn_tool_login(paths, bin, tool);
    // Re-take the STORE lock for the final store-global writes (timeline,
    // profile save). The per-tool credential lock above already excludes a
    // concurrent switch on THIS tool, so this only serializes with other-tool
    // ops - a bounded retry instead of the old single-shot best-effort that
    // could write the timeline unlocked. No other op holds the store lock for
    // long (only login has an interactive wait, and same-tool login is excluded
    // by the per-tool lock), so this settles in well under the bound; the None
    // fallback only avoids discarding the user's completed sign-in in the rare
    // case it truly can't be taken.
    let mut relock = store.lock().ok();
    for _ in 0..25 {
        if relock.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
        relock = store.lock().ok();
    }
    let _lock = relock;
    // 4) Capture, or restore the stash on any failure.
    let new_id = adapter.identity(paths).ok().flatten();
    match (spawn, new_id) {
        (Ok(status), Some(new)) if !new.account_id.is_empty() => {
            if new.account_id == cur.account_id {
                // The tool re-used its browser session and signed BACK INTO
                // the same account - swapdex removed the local login, but it
                // cannot force the tool's OAuth to offer an account picker.
                // Do NOT save a duplicate profile under a new name; explain
                // how to actually reach the other account, and restore the
                // stash so the login is exactly as it was.
                adapter.apply(paths, &stash)?;
                eprintln!(
                    "swapdex: you were signed back into the SAME account ({}), so \
                     nothing was saved as '{name}'.",
                    identity_line(&new)
                );
                eprintln!("  {}", same_account_hint(tool));
                eprintln!(
                    "  (to just save THIS account under a name, use `swapdex add {} \
                     --tool {}`.)",
                    crate::util::shell_word(name),
                    pretty_tool_flag(tool)
                );
                // 0, not 8: the login flow DID complete, it just landed on the
                // account already saved - the documented no-op case.
                return Ok(0);
            }
            // A slot owns its name as surely as a snapshot does, but saving a
            // snapshot cannot repoint that slot. Letting the fresh sign-in use
            // a name held by another slot would make `ls` describe one account
            // while `use` selects the other, so preserve both under distinct
            // names instead.
            let slot_id = slot_account_under(paths, tool, name);
            if name_means_two_accounts(Some(&new.account_id), slot_id.as_deref()) {
                println!("'{name}' is already a {tool} slot holding a different account.");
                if let Some(rescue) = ask_name(
                    &store,
                    "save the NEW account under a different name instead (Enter discards it): ",
                    "",
                    Some(NameHolder {
                        paths,
                        tool,
                        account_id: &new.account_id,
                    }),
                ) {
                    let snap = adapter.capture(paths)?;
                    store.save(&rescue, &snap)?;
                    println!(
                        "saved profile '{rescue}' ({}). '{name}' is untouched.",
                        identity_line(&new)
                    );
                    println!("switch back any time:  swapdex use <name>  (or `swapdex ui`)");
                    return Ok(0);
                }
                adapter.apply(paths, &stash)?;
                println!(
                    "the new sign-in was DISCARDED and your previous login restored - \
                     '{name}' is untouched. Re-run `swapdex login <other-name>` to \
                     redo it under another name."
                );
                return Ok(0);
            }
            // Same repoint rule as `add --update`: if '{name}' already has a
            // snapshot for this tool, changing what the name means must be
            // explicit. An UNREADABLE snapshot counts as "different" - corrupt
            // and absent must not be conflated, or the guard is bypassable.
            let has_tool_snapshot = store
                .list()
                .iter()
                .any(|p| p.name == name && p.tools.iter().any(|t| t == tool));
            let same_account = profile_account_id(&store, name, tool)
                .filter(|s| !s.is_empty())
                .as_deref()
                == Some(new.account_id.as_str());
            if has_tool_snapshot
                && !same_account
                && !yes_no(
                    &format!(
                        "profile '{name}' already holds a different (or unreadable) \
                         {tool} account. Repoint it to this new login? [y/N]: "
                    ),
                    false,
                )
            {
                // The user completed a REAL sign-in - never discard it
                // silently. Offer a different name; skipping restores the
                // stash and honestly says the new sign-in is gone.
                if let Some(rescue) = ask_name(
                    &store,
                    "save the NEW account under a different name instead (Enter discards it): ",
                    "",
                    Some(NameHolder {
                        paths,
                        tool,
                        account_id: &new.account_id,
                    }),
                ) {
                    if rescue != name {
                        let snap = adapter.capture(paths)?;
                        store.save(&rescue, &snap)?;
                        println!(
                            "saved profile '{rescue}' ({}). '{name}' is untouched.",
                            identity_line(&new)
                        );
                        println!("switch back any time:  swapdex use <name>  (or `swapdex ui`)");
                        return Ok(0);
                    }
                }
                adapter.apply(paths, &stash)?;
                println!(
                    "the new sign-in was DISCARDED and your previous login restored - \
                     '{name}' is untouched. Re-run `swapdex login <other-name>` to \
                     redo it under another name."
                );
                return Ok(0);
            }
            let snap = adapter.capture(paths)?;
            store.save(name, &snap)?;
            println!("saved profile '{name}' ({}).", identity_line(&new));
            if tool == "antigravity" {
                // Honesty over silence: the token file stores no email or
                // account id, so the same-account check above can never fire
                // here and ls cannot show WHO this is.
                println!(
                    "note: Antigravity stores no account identity on disk - swapdex \
                     cannot confirm WHICH Google account this is; verify inside agy."
                );
            }
            if !status.success() {
                println!(
                    "note: {} exited with an error after signing in - if anything \
                     looks off, `swapdex restore --tool {flag}` undoes this.",
                    pretty_tool(tool)
                );
            }
            println!("switch back any time:  swapdex use <name>  (or `swapdex ui`)");
            Ok(0)
        }
        _ => {
            adapter.apply(paths, &stash)?;
            eprintln!(
                "swapdex: no new {} login was completed - your previous \
                 login ({}) was restored.",
                pretty_tool(tool),
                identity_line(&cur)
            );
            Ok(8)
        }
    }
}

/// The ToolSel a canonical tool name maps back to.
fn sel_for_tool(tool: &str) -> Option<ToolSel> {
    match tool {
        "claude-code" => Some(ToolSel::Claude),
        "codex" => Some(ToolSel::Codex),
        "gemini" => Some(ToolSel::Gemini),
        "antigravity" => Some(ToolSel::Antigravity),
        _ => None,
    }
}

/// Run the tool's own sign-in command, terminal inherited. codex has a real
/// `login` subcommand; the other three sign in on first run of the app.
/// Whether `codex login` should get `--device-auth` (the device-code flow):
/// on by DEFAULT, opt out with `SWAPDEX_CODEX_LOGIN=browser`. Codex's default
/// login is a localhost-redirect browser flow, which needs a browser that can
/// reach localhost on the SAME machine - it fails over SSH / on a headless box
/// (swapdex's common remote use). Pure so the policy is unit-tested.
fn codex_device_auth(opt_out_browser: bool) -> bool {
    !opt_out_browser
}

/// Read the opt-out from the environment: `SWAPDEX_CODEX_LOGIN=browser`.
fn codex_login_opts_out_of_device() -> bool {
    std::env::var("SWAPDEX_CODEX_LOGIN").is_ok_and(|v| v.eq_ignore_ascii_case("browser"))
}

fn spawn_tool_login(paths: &Paths, bin: &str, tool: &str) -> Result<std::process::ExitStatus> {
    spawn_tool_login_in(paths, std::path::Path::new(bin), tool, None)
}

/// The same sign-in, optionally in one account's own home.
///
/// The dashboard used to build its own invocation here: a BARE launch of
/// whatever `codex` PATH resolved to. That is our shim, and the shim puts the
/// proxy in front of any Codex run it does not recognise as plain - a bare
/// launch is not recognised. So the sign-in talked to the proxy, which answered
/// with the account it was already serving, and an account with no login of its
/// own came up looking signed in. Two ways to build one command is how that
/// happened, so now there is one.
fn spawn_tool_login_in(
    paths: &Paths,
    bin: &std::path::Path,
    tool: &str,
    home: Option<(&str, &std::path::Path)>,
) -> Result<std::process::ExitStatus> {
    let mut cmd = Command::new(bin);
    if let Some((var, dir)) = home {
        configure_managed_tool_home(&mut cmd, tool, var, dir);
        if tool == "claude-code" {
            crate::claude_authority::resolve_for_authentication(paths, dir)?
                .configure_launch(paths, &mut cmd, true)?;
        }
    }
    // A shell Ctrl+C during the interactive sign-in hits the whole foreground
    // process group. With the default disposition it would kill swapdex before
    // the restore-stash branch runs - leaving the user locally signed out of
    // everything. A no-op HANDLER (not SIG_IGN: handlers reset to default
    // across exec, SIG_IGN would be inherited by the child) makes swapdex
    // ride it out; the child keeps normal Ctrl+C behavior.
    unsafe extern "C" fn ride_out(_: libc::c_int) {}
    #[allow(function_casts_as_integer)]
    let prev_int = unsafe { libc::signal(libc::SIGINT, ride_out as libc::sighandler_t) };
    #[allow(function_casts_as_integer)]
    let prev_quit = unsafe { libc::signal(libc::SIGQUIT, ride_out as libc::sighandler_t) };
    // A sign-in must reach the vendor directly: an inherited proxy address
    // answers with whichever account the proxy already holds.
    for var in ["ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY"] {
        cmd.env_remove(var);
    }
    match tool {
        // Codex has a `login` subcommand; Claude Code a proper `auth login`
        // that does JUST the OAuth sign-in (no workspace-trust / session
        // detour); Gemini / Antigravity sign in on first run of the app.
        "codex" => {
            cmd.arg("login");
            // Device-code flow by default so login works over SSH / headless
            // (opt out with SWAPDEX_CODEX_LOGIN=browser). A codex old enough to
            // lack the flag can opt out; current codex ships it.
            if codex_device_auth(codex_login_opts_out_of_device()) {
                cmd.arg("--device-auth");
            }
        }
        "claude-code" => {
            cmd.args(["auth", "login"]);
        }
        _ => {}
    }
    let status = cmd.status();
    unsafe {
        libc::signal(libc::SIGINT, prev_int);
        libc::signal(libc::SIGQUIT, prev_quit);
    }
    status.map_err(|e| anyhow::anyhow!("could not run {}: {e}", bin.display()))
}

/// Point a managed child at one account's home. Claude's secure-storage
/// override has higher precedence than CLAUDE_CONFIG_DIR, so inheriting it
/// would send login and renewal writes to another account's Keychain item.
fn configure_managed_tool_home(
    command: &mut Command,
    tool: &str,
    home_var: &str,
    dir: &std::path::Path,
) {
    command.env(home_var, dir);
    if tool == "claude-code" {
        command.env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR");
    }
}

#[cfg(test)]
mod managed_tool_home_tests {
    use super::configure_managed_tool_home;
    use std::ffi::{OsStr, OsString};
    use std::process::Command;

    fn command_env(command: &Command, key: &str) -> Option<Option<OsString>> {
        command
            .get_envs()
            .find(|(name, _)| *name == OsStr::new(key))
            .map(|(_, value)| value.map(OsStr::to_os_string))
    }

    #[test]
    fn a_managed_claude_login_targets_one_coherent_child_environment() {
        let slot = std::path::Path::new("/tmp/swapdex-managed-claude");
        let mut command = Command::new("claude");
        command.env(
            "CLAUDE_SECURESTORAGE_CONFIG_DIR",
            "/tmp/a-different-claude-login",
        );

        configure_managed_tool_home(&mut command, "claude-code", "CLAUDE_CONFIG_DIR", slot);

        assert_eq!(
            command_env(&command, "CLAUDE_CONFIG_DIR"),
            Some(Some(slot.as_os_str().to_os_string()))
        );
        assert_eq!(
            command_env(&command, "CLAUDE_SECURESTORAGE_CONFIG_DIR"),
            Some(None),
            "the conflicting higher-precedence source must be removed"
        );
    }

    #[test]
    fn another_tools_managed_home_does_not_rewrite_claude_storage() {
        let mut command = Command::new("codex");
        command.env("CLAUDE_SECURESTORAGE_CONFIG_DIR", "/tmp/intentional-live");

        configure_managed_tool_home(
            &mut command,
            "codex",
            "CODEX_HOME",
            std::path::Path::new("/tmp/swapdex-managed-codex"),
        );

        assert_eq!(
            command_env(&command, "CLAUDE_SECURESTORAGE_CONFIG_DIR"),
            Some(Some(OsString::from("/tmp/intentional-live")))
        );
    }
}

/// What `swapdex ui` asks before such a switch. It has one line, and the account and the
/// keys go with it, so this has to be short.
const ANTIGRAVITY_SWITCH_ASK: &str = "people report suspensions after such switches";

/// Using a second Antigravity account can cost both. In December 2026 people
/// reported on Google's own forum that their access was suspended after they
/// moved between their own accounts by hand in the official app, and Google's
/// support there would not confirm that it is allowed.
fn warn_of_suspension(tool: &str) {
    if tool == "antigravity" {
        eprintln!(
            "swapdex: warning - people report that Google suspended their Antigravity access \
             after they switched between their own accounts, even by hand. Staying on one \
             account is safer."
        );
    }
}

/// Remove the live credential files so the tool's next run prompts a fresh
/// sign-in. Claude keeps the rest of .claude.json (projects, settings) - only
/// the oauthAccount block goes.
fn sign_out_locally(paths: &Paths, tool: &str) {
    match tool {
        "claude-code" => {
            // Sign out LOCALLY only - deliberately NOT `claude auth logout`.
            // That command REVOKES the OAuth token server-side, which kills the
            // snapshot we captured one step earlier AND every saved profile
            // that shares this account - the "all my logins got signed out"
            // disaster. A safe switcher must never destroy a login it exists to
            // preserve. Clearing the local Keychain item + credential file is
            // enough for Claude to prompt a fresh sign-in for the NEW account,
            // and the stashed token stays valid so `restore` / switching back
            // still works. This matches what claude-swap and Symbioose do
            // (local `security delete`, never a server-revoking logout).
            std::fs::remove_file(paths.claude_credentials()).ok();
            crate::adapters::claude::keychain_delete();
            if let Ok(bytes) = std::fs::read(paths.claude_config_json()) {
                if let Ok(mut cfg) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(obj) = cfg.as_object_mut() {
                        obj.remove("oauthAccount");
                        if let Ok(out) = serde_json::to_vec(&cfg) {
                            let _ = crate::atomic::write_secret(&paths.claude_config_json(), &out);
                        }
                    }
                }
            }
        }
        "codex" => {
            std::fs::remove_file(paths.codex_auth()).ok();
        }
        "gemini" => {
            std::fs::remove_file(paths.gemini_oauth()).ok();
            std::fs::remove_file(paths.gemini_accounts()).ok();
        }
        _ => {
            std::fs::remove_file(paths.antigravity_token()).ok();
        }
    }
}

/// Ask a question and read a trimmed line; empty input yields `default`.
/// Ask on stdout, read a line. `None` means the input stream ENDED (Ctrl-D or
/// a closed pipe) - callers must stop asking, or the wizard would spin forever
/// re-prompting into a stream that can never answer.
fn prompt(question: &str, default: &str) -> Option<String> {
    use std::io::Write;
    print!("{question}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => return None, // EOF or broken stream
        Ok(_) => {}
    }
    let t = line.trim();
    Some(if t.is_empty() {
        default.to_string()
    } else {
        t.to_string()
    })
}

/// Why the sign-out did not take, and what actually fixes THAT.
///
/// Two independent checks guard it, and one remedy was printed for both. When a
/// CREDENTIAL is still readable the account is not signed in anywhere - it is
/// another profile's Keychain item answering - and sending the user to sign out
/// in their browser cannot help.
fn sign_out_blocked_remedy(identity_survived: bool, tool: &str) -> String {
    if identity_survived {
        return same_account_hint(tool);
    }
    "a credential is still readable after the sign-out, which usually means \
     another CLAUDE_CONFIG_DIR profile's Keychain item is answering - signing out \
     in a browser will not change that. `swapdex doctor` names what it found."
        .to_string()
}

/// What removing this slot costs, when it is the last one a running proxy has.
///
/// The proxy refuses a turn it has no slot for, and sessions are pinned to its
/// address rather than reaching the vendor directly - so the moment the last one
/// goes, every session on it fails. `rm` reported only what it did to the slot.
fn last_slot_warning(remaining: usize, proxy_running: bool, tool: &str) -> Option<String> {
    (remaining == 0 && proxy_running).then(|| {
        format!(
            "  the {} proxy has no account left to serve - sessions on it will fail \
             with \"no account slots yet\" until one is back (`swapdex run <name> \
             --tool {}`, or `swapdex adopt <name> <dir>`)",
            pretty_tool(tool),
            pretty_tool_flag(tool)
        )
    })
}

/// What `doctor` should say about a proxy still running an older build.
///
/// `install_verdict` already notes that a proxy started outside the service
/// "never picked up an upgrade" - and nothing checked. The build id sits beside
/// the pid in the marker, so the comparison costs a read that already happens.
fn stale_proxy_note(running: &str, current: &str, tool: &str) -> Option<String> {
    fn ver(b: &str) -> &str {
        b.rsplit_once('-').map_or(b, |(v, _)| v)
    }
    (!running.is_empty() && running != current).then(|| {
        // The comparison is on the build id; `ver` drops exactly the part that
        // differs. Printing only the version then contrasted two identical
        // strings - "running 0.165.9 while this swapdex is 0.165.9" - and left
        // the row unactionable for the case it matters most in: one version
        // installed twice.
        let difference = if ver(running) == ver(current) {
            format!("a different build of {}", ver(current))
        } else {
            format!("{} while this swapdex is {}", ver(running), ver(current))
        };
        format!(
            "running {difference} - an upgrade does not restart it, \
             so it still behaves like the older build: `swapdex service install \
             --tool {}`",
            crate::commands::tool_binary(tool)
        )
    })
}

/// What to offer as the name for an account you have NOT signed into yet.
///
/// Nothing. The only identity to hand is the login being signed out of, so a
/// suggestion built from it names the new profile after the old account - and
/// that name is usually already saved, so Enter answered "already exists -
/// replace it?" instead of adding anything.
fn new_account_prompt() -> &'static str {
    "name for the new account (e.g. personal): "
}

/// The name to offer for a profile that will hold the login you are signed into.
///
/// The CLI prompt worked this out inline and the dashboard's box had nothing, so
/// the same question came with an answer in one place and a blank in the other.
fn suggested_profile_name(paths: &Paths) -> String {
    let who = adapters::all()
        .iter()
        .find_map(|a| a.identity(paths).ok().flatten())
        .map(|id| id.email.unwrap_or(id.display))
        .unwrap_or_else(|| "account".into());
    suggest_name(&who)
}

/// A default profile name from an email/display (its local part, sanitized).
fn suggest_name(who: &str) -> String {
    let base = who.split('@').next().unwrap_or(who);
    let clean: String = base
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if crate::store::valid_profile_name(&clean) {
        clean
    } else {
        "account".to_string()
    }
}

/// A friendly tool label for prompts.
/// How to actually reach a DIFFERENT account when the tool keeps signing you
/// back into the same one from a cached browser session. swapdex removes the
/// local credential but cannot control the tool's own OAuth prompt.
fn same_account_hint(tool: &str) -> String {
    match tool {
        "claude-code" => "To add a different account: sign out at claude.ai in your browser \
             first (or use /logout then /login inside Claude Code and pick the other \
             account), then run this again."
            .to_string(),
        "codex" => "Codex re-used your ChatGPT browser session. Sign out at chatgpt.com \
             (or open the login in a different browser / private window), then run this \
             again."
            .to_string(),
        _ => "The tool re-used your signed-in Google account. Choose the OTHER account at \
             Google's account picker (or sign the first one out in your browser), then \
             run this again."
            .to_string(),
    }
}

fn pretty_tool(tool: &str) -> &str {
    match tool {
        "claude-code" => "Claude Code",
        "codex" => "Codex",
        "gemini" => "Gemini CLI",
        "antigravity" => "Antigravity",
        other => other,
    }
}

/// A yes/no prompt; empty input takes `default_yes`.
fn yes_no(question: &str, default_yes: bool) -> bool {
    // EOF answers "no": never take an irreversible step on a dead stream.
    let Some(a) = prompt(question, if default_yes { "y" } else { "n" }) else {
        return false;
    };
    matches!(a.to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Ask for a profile name, re-prompting until it is valid (or the user skips).
/// An existing name asks whether to replace it. Returns None on skip.
fn ask_name(
    store: &Store,
    question: &str,
    default: &str,
    holder: Option<NameHolder<'_>>,
) -> Option<String> {
    loop {
        let ans = prompt(question, default)?; // EOF -> skip, never loop
        if ans.eq_ignore_ascii_case("skip") || ans.is_empty() {
            return None;
        }
        if !crate::store::valid_profile_name(&ans) {
            println!("  '{ans}' can't be a name (1-64 bytes, not all spaces; no '/', '\\\\', leading '.', or control chars). Try again.");
            continue;
        }
        // ask_name only ever names a NEW profile, so reject the reserved "-"
        // here too - `valid_profile_name` intentionally allows it (legacy "-"
        // profiles must stay rm/rename-able), but CREATION must not, or setup
        // would mint a "-" that breaks `use -`. `add`/`rename` reject it via a
        // separate post-check; setup had none.
        if ans == "-" {
            println!(
                "  '-' is reserved (`swapdex use -` toggles to the previous profile). Try again."
            );
            continue;
        }
        // A slot holds a name as surely as a profile does, and `ls` warns on
        // every listing when one name means two accounts. Refuse and re-ask,
        // the way an invalid name is handled - aborting mid-wizard is worse.
        if let Some(h) = &holder {
            let mine = Some(h.account_id).filter(|s| !s.is_empty());
            let slot = slot_account_under(h.paths, h.tool, &ans);
            if name_means_two_accounts(mine, slot.as_deref()) {
                println!(
                    "  '{ans}' is already a {} slot holding a different account \
                     (`swapdex slots` shows it). Try again.",
                    pretty_tool(h.tool)
                );
                continue;
            }
        }
        if store.list().iter().any(|p| p.name == ans)
            && !yes_no(
                &format!("  '{ans}' already exists - replace it? [y/N]: "),
                false,
            )
        {
            continue;
        }
        return Some(ans);
    }
}

/// Guided first-run onboarding: save the accounts you're logged into, offer to
/// add more, and show how to switch. Interactive (needs a TTY).
pub fn setup(paths: &Paths) -> Result<i32> {
    use std::io::IsTerminal;
    crate::atomic::ensure_not_root()?;
    // SWAPDEX_ASSUME_TTY lets the test suite drive the prompts over a pipe.
    if !std::io::stdin().is_terminal() && std::env::var_os("SWAPDEX_ASSUME_TTY").is_none() {
        eprintln!(
            "swapdex setup is interactive - run it in a terminal, or use `swapdex login <name>`."
        );
        return Ok(1);
    }
    let store = Store::open(paths)?;
    println!(
        "swapdex keeps several Claude Code / Codex / Gemini / Antigravity logins and switches between them."
    );
    println!(
        "Let's save the accounts you use. Press Enter to accept a [default], Ctrl-C to quit.\n"
    );

    // 1) Save the accounts you're currently logged into.
    for adapter in adapters::all() {
        let tool = adapter.name();
        // A corrupt/unreadable login for ONE tool (e.g. a hand-edited
        // ~/.claude.json) must not abort the whole wizard before the other,
        // valid tools get saved. Treat an error like "not logged in": warn
        // and continue to the next tool.
        let id = match adapter.identity(paths) {
            Ok(Some(id)) => id,
            Ok(None) => {
                println!("{}: not logged in - skipping.\n", pretty_tool(tool));
                continue;
            }
            Err(e) => {
                println!(
                    "{}: login present but unreadable ({}) - skipping.\n",
                    pretty_tool(tool),
                    crate::util::redact_path(&format!("{e:#}"))
                );
                continue;
            }
        };
        if let Some(existing) = matched_profile_name(&store, tool, &id.account_id) {
            println!("{}: already saved as '{existing}'.\n", pretty_tool(tool));
            continue;
        }
        let who = id.email.clone().unwrap_or_else(|| id.display.clone());
        let default = suggest_name(&who);
        println!("{}: you're logged in as {who}.", pretty_tool(tool));
        // Attaching this tool to an existing profile of the same suggested
        // name is the NORMAL multi-tool case (`swapdex add <name>` semantics)
        // - never scare with "replace it?" for it, and never skip it.
        if let Some(p) = store.list().into_iter().find(|p| p.name == default) {
            // This early attach bypasses `ask_name`, so perform its slot guard
            // here too. Otherwise a profile holding another tool causes the
            // current login to be filed over a different slot account's name.
            let slot_id = slot_account_under(paths, tool, &default);
            let crosses_slot = name_means_two_accounts(Some(&id.account_id), slot_id.as_deref());
            if !p.tools.iter().any(|t| t == tool) && !crosses_slot {
                // One unreadable tool must not abort the whole wizard.
                match adapter.capture(paths) {
                    Ok(snap) => {
                        store.save(&default, &snap)?;
                        println!("  attached {} to '{default}'.\n", pretty_tool(tool));
                    }
                    Err(e) => {
                        eprintln!("  could not read this login ({e:#}) - skipped.\n");
                    }
                }
                continue;
            }
        }
        match ask_name(
            &store,
            &format!("  save it as [{default}] (Enter to accept, 'skip' to skip): "),
            &default,
            Some(NameHolder {
                paths,
                tool,
                account_id: &id.account_id,
            }),
        ) {
            Some(name) => match adapter.capture(paths) {
                Ok(snap) => {
                    store.save(&name, &snap)?;
                    println!("  saved as '{name}'.\n");
                }
                Err(e) => {
                    eprintln!("  could not read this login ({e:#}) - skipped.\n");
                }
            },
            None => println!("  skipped.\n"),
        }
    }

    // 2) Offer to add more accounts - ANY tool, through the same one-flow
    //    login (save current, sign out locally, fresh sign-in, capture).
    println!("You can keep several accounts per tool (e.g. work and personal).");
    loop {
        if !yes_no("  add another account now? [y/N]: ", false) {
            break;
        }
        println!("  which tool?  1) Claude Code   2) Codex   3) Gemini CLI   4) Antigravity");
        let sel = loop {
            match prompt("  pick [1-4] (Enter cancels): ", "").as_deref() {
                Some("1") => break Some(ToolSel::Claude),
                Some("2") => break Some(ToolSel::Codex),
                Some("3") => break Some(ToolSel::Gemini),
                Some("4") => break Some(ToolSel::Antigravity),
                Some("") | None => break None,
                _ => println!("  pick a number between 1 and 4 (Enter cancels)"),
            }
        };
        let Some(sel) = sel else {
            println!("  skipped.\n");
            continue;
        };
        let name = match ask_name(&store, "  name for it (e.g. personal): ", "", None) {
            Some(n) => n,
            None => {
                println!("  skipped.\n");
                continue;
            }
        };
        let _ = login(paths, &name, Some(sel))?;
        println!();
    }

    // 3) Summary. Existing slots are already usable accounts even when this
    // run captured no snapshot; calling that machine empty contradicts every
    // account-facing command the summary points at.
    let accounts = merged_accounts(paths, &store).0;
    let names: Vec<String> = accounts.iter().map(|p| p.name.clone()).collect();
    println!();
    if names.is_empty() {
        println!(
            "No accounts saved yet. Log into Claude Code or Codex, then run `swapdex setup` again."
        );
    } else {
        println!("You're set - saved: {}.", names.join(", "));
        println!("  switch:   swapdex use <name>");
        println!("  see all:  swapdex ls");
        if names.len() > 1 {
            let mut described_managed_session = false;
            for tool in ["claude-code", "codex"] {
                let has_slots = crate::slots::Slots::open_for(paths, tool)
                    .map(|slots| !slots.list().is_empty())
                    .unwrap_or(false);
                if !has_slots {
                    continue;
                }
                described_managed_session = true;
                let bin = tool_binary(tool);
                if crate::shim::shim_path_for(paths, tool).exists() {
                    println!(
                        "  {bin}: launch or relaunch a plain `{bin}` through its installed shim; \
                         that is a managed session."
                    );
                } else if crate::shim::real_tool(paths, tool).is_some() {
                    println!(
                        "  {bin}: run `swapdex shim`, then launch or relaunch a plain `{bin}`; \
                         a launch through the shim is a managed session."
                    );
                } else {
                    println!(
                        "  {bin}: install the client, run `swapdex shim`, then launch it through \
                         the shim to start a managed session."
                    );
                }
                println!(
                    "    choose the payer for managed sessions: `swapdex serve <name>{}`",
                    tool_flag(tool)
                );
                println!(
                    "    a `{bin}` session opened directly outside Swapdex keeps its own login; \
                     relaunch it through the shim once before `serve` can manage it."
                );
            }
            if !described_managed_session {
                println!(
                    "  saved profiles apply when you launch the client again; an already-running \
                     direct session keeps its current login."
                );
            }
        }
    }
    Ok(0)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn usage(paths: &Paths, json: bool) -> Result<i32> {
    let rows = crate::usage::tool_usage(paths);
    if json {
        let out: Vec<Value> = rows
            .iter()
            .map(|r| {
                let accounts: serde_json::Map<String, Value> = r
                    .accounts
                    .iter()
                    .map(|(name, (t5, t7))| {
                        (
                            name.clone(),
                            serde_json::json!({"last_5h_tokens": t5, "last_7d_tokens": t7}),
                        )
                    })
                    .collect();
                serde_json::json!({
                    "tool": r.tool,
                    "last_5h": {"sessions": r.w5h.sessions, "tokens": r.w5h.tokens},
                    "last_7d": {"sessions": r.w7d.sessions, "tokens": r.w7d.tokens},
                    "accounts": accounts,
                })
            })
            .collect();
        println!("{}", serde_json::to_string(&out)?);
        return Ok(0);
    }
    if rows.iter().all(|r| r.w7d.sessions == 0) {
        println!("No recent session activity found (reads ~/.claude and ~/.codex, locally).");
        return Ok(0);
    }
    println!("Local usage - this machine, approximate (not the billed quota):");
    // As wide as the longest name: "(removed: <name>)" outgrew a fixed 11.
    let width = rows
        .iter()
        .flat_map(|r| r.accounts.keys())
        .map(|n| n.chars().count())
        .max()
        .unwrap_or(0)
        .max(11);
    for r in &rows {
        if r.w7d.sessions == 0 {
            continue;
        }
        println!(
            "  {:<12} 5h: {:>7} tok / {} sess    7d: {:>8} tok / {} sess",
            r.tool,
            crate::usage::human(r.w5h.tokens),
            r.w5h.sessions,
            crate::usage::human(r.w7d.tokens),
            r.w7d.sessions,
        );
        // Per-account rows via the switch timeline; the untagged remainder is
        // whatever predates the first switch.
        for (name, (t5, t7)) in &r.accounts {
            println!(
                "    @{:<width$} 5h: {:>7} tok           7d: {:>8} tok",
                name,
                crate::usage::human(*t5),
                crate::usage::human(*t7),
            );
        }
        let attributed7: u64 = r.accounts.values().map(|(_, t7)| *t7).sum();
        let rest = r.w7d.tokens.saturating_sub(attributed7);
        if !r.accounts.is_empty() && rest > 0 {
            println!(
                "    {:<w$} 5h:                       7d: {:>8} tok (before your first switch)",
                "(untagged)",
                crate::usage::human(rest),
                w = width + 1,
            );
        }
    }
    // Honesty for the two tools usage CANNOT cover: they keep no token
    // transcripts on disk, so a gemini/antigravity-heavy user must not read
    // the silence as "no usage".
    let uncovered: Vec<&str> = ["gemini", "antigravity"]
        .into_iter()
        .filter(|t| {
            adapters::by_name(t)
                .map(|a| a.present(paths))
                .unwrap_or(false)
        })
        .collect();
    if !uncovered.is_empty() {
        println!(
            "note: {} not shown - those CLIs keep no local token transcripts to read",
            uncovered.join(" and ")
        );
    }
    println!("(summed locally from session transcripts; accounts via the switch timeline)");
    Ok(0)
}

/// The address a Codex home is signed in as - a label for the row, read with the
/// same decoder the adapter uses, which keeps only the `email` claim.
fn codex_slot_email(dir: &std::path::Path) -> Option<String> {
    let bytes = std::fs::read(dir.join("auth.json")).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    adapters::codex::decode_email_from_id_token(v["tokens"]["id_token"].as_str())
}

/// The config dir of the slot registered under `name`, if there is one.
fn slot_dir_named(paths: &Paths, name: &str) -> Option<std::path::PathBuf> {
    crate::slots::Slots::open(paths)
        .ok()?
        .list()
        .into_iter()
        .find(|r| r.name == name)
        .map(|r| r.config_dir)
}

/// `swapdex quota` reads each account's provider-reported usage without sending
/// a model message. Slot credentials remain authoritative, but quota never renews
/// or rewrites them: expired tokens are reported locally and are not sent. A
/// running native Claude owner may supply its current token for the same account.
/// Provider transport and response parsing live in the quota modules; this
/// function selects each credential and renders.
pub fn quota(paths: &Paths, json: bool, fresh_within: Option<u64>) -> Result<i32> {
    use crate::quota::{self as q, Fetch};

    struct Row {
        /// Display label (may carry an "(active)" marker).
        label: String,
        /// The plain profile name - what `--json` reports and `use` hints take.
        name: String,
        email: Option<String>,
        plan: Option<String>,
        token: Option<String>,
        active: bool,
        /// The saved token has already lapsed. Sending it earns a refusal that
        /// looks like the endpoint being busy, so it is never sent.
        expired: bool,
        /// Set when the login could not be READ, carrying why - a locked
        /// keychain is not an account without a login.
        unreadable: Option<String>,
    }

    struct SlotQuotaState {
        email: Option<String>,
        plan: Option<String>,
        uuid: Option<String>,
        identity: Option<crate::live_login::LoginIdentity>,
        token: Option<String>,
        expired: bool,
        unreadable: Option<String>,
    }

    struct SlotQuotaRead {
        email: Option<String>,
        plan: Option<String>,
        uuid: Option<String>,
        token: Option<String>,
        expired: bool,
        unreadable: Option<String>,
    }

    fn slot_quota_state(paths: &Paths, dir: &std::path::Path, now: i64) -> SlotQuotaState {
        use crate::adapters::claude::KeychainReadError as K;

        let identity_path = dir.join(".claude.json");
        let identity_before = std::fs::read(&identity_path).ok();
        let credential = crate::claude_authority::credential(paths, dir);
        let identity_after = std::fs::read(&identity_path).ok();
        let identity_value = identity_after
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
        let email = identity_value.as_ref().and_then(|value| {
            value["oauthAccount"]["emailAddress"]
                .as_str()
                .map(str::to_string)
        });
        let uuid = identity_value.as_ref().and_then(|value| {
            value["oauthAccount"]["accountUuid"]
                .as_str()
                .map(str::to_string)
        });
        let identity = identity_after
            .as_deref()
            .and_then(|bytes| crate::live_login::identity_from_credential(bytes, "claude-code"));
        if identity_before != identity_after {
            return SlotQuotaState {
                plan: None,
                email,
                uuid,
                identity,
                token: None,
                expired: false,
                unreadable: Some("slot identity changed while quota was reading its login".into()),
            };
        }
        match credential {
            Ok(credential) => SlotQuotaState {
                plan: adapters::claude::plan_label(credential.bytes()),
                email,
                uuid,
                identity,
                token: q::token_from_credentials(credential.bytes()),
                // Match the serving path's one-minute slack without reading a
                // second credential generation after the access token.
                expired: q::credentials_expired(credential.bytes(), now.saturating_add(60_000)),
                unreadable: None,
            },
            Err(error) => SlotQuotaState {
                plan: None,
                email,
                uuid,
                identity,
                token: None,
                expired: false,
                unreadable: Some(match error {
                    K::Locked => LOCKED_LOGIN_NOTE.into(),
                    K::Missing | K::NotApplicable => "no saved token".into(),
                }),
            },
        }
    }

    fn slot_quota_read(paths: &Paths, dir: &std::path::Path) -> SlotQuotaRead {
        let now = now_ms();
        let native = crate::live_login::resolve(paths, dir, "claude-code", now);
        let initial = slot_quota_state(paths, dir, now);
        if let Some(native) = native {
            if initial.identity.as_ref() == Some(&native.identity) {
                return SlotQuotaRead {
                    plan: initial.plan.clone(),
                    email: initial.email,
                    uuid: initial.uuid,
                    token: Some(String::from_utf8_lossy(native.access_token.expose()).to_string()),
                    expired: false,
                    unreadable: None,
                };
            }
            return SlotQuotaRead {
                plan: initial.plan.clone(),
                email: initial.email,
                uuid: initial.uuid,
                token: None,
                expired: false,
                unreadable: Some(
                    "slot identity changed while quota was reading its native login".into(),
                ),
            };
        }
        SlotQuotaRead {
            plan: initial.plan,
            email: initial.email,
            uuid: initial.uuid,
            token: initial.token,
            expired: initial.expired,
            unreadable: initial.unreadable,
        }
    }

    let live_id = adapters::claude::Claude.identity(paths).ok().flatten();
    let live_uuid = live_id
        .as_ref()
        .map(|a| a.account_id.clone())
        .filter(|s| !s.is_empty());
    let live_credential = adapters::claude::live_credentials(paths);
    let live_token = live_credential
        .as_deref()
        .and_then(q::token_from_credentials);
    let live_expired = live_credential
        .as_deref()
        .is_some_and(|credential| q::credentials_expired(credential, now_ms()));
    let live_plan = live_credential
        .as_deref()
        .and_then(adapters::claude::plan_label);

    let mut rows: Vec<Row> = Vec::new();
    let mut matched_live = false;
    if let Ok(store) = Store::open(paths) {
        for p in store.list() {
            if !p.tools.iter().any(|t| t == "claude-code") {
                continue;
            }
            let snap = store.load(&p.name, "claude-code").ok().flatten();
            let (mut email, mut uuid, mut token) = (None, None, None);
            let mut plan = None;
            let mut expired = false;
            if let Some(s) = &snap {
                if let Some(o) = s
                    .part("oauth_account")
                    .and_then(|o| serde_json::from_slice::<Value>(o.expose()).ok())
                {
                    email = o["emailAddress"].as_str().map(str::to_string);
                    uuid = o["accountUuid"].as_str().map(str::to_string);
                }
                token = s
                    .part("credentials")
                    .and_then(|c| q::token_from_credentials(c.expose()));
                plan = s
                    .part("credentials")
                    .and_then(|c| adapters::claude::plan_label(c.expose()));
                expired = s
                    .part("credentials")
                    .is_some_and(|c| q::credentials_expired(c.expose(), now_ms()));
            }
            // A profile and a slot can carry the same name: the profile is the
            // old copied snapshot, the slot is where that account lives now.
            // Only one of the two is alive - the tool refreshes the slot's
            // credential in place, while nothing refreshes a copy - so the slot
            // answers for the account and the snapshot is not consulted at all.
            let mut unreadable: Option<String> = None;
            let slot = slot_dir_named(paths, &p.name);
            if let Some(dir) = &slot {
                // The name can have been reused for a different account. Even
                // when the slot is unreadable, neither its credential nor its
                // identity may fall back to the old snapshot.
                let current = slot_quota_read(paths, dir);
                plan = current.plan;
                email = current.email;
                uuid = current.uuid;
                token = current.token;
                expired = current.expired;
                unreadable = current.unreadable;
            }
            let matches_live = live_uuid.is_some() && uuid == live_uuid;
            let active = if slot.is_some() {
                slot_default_name(paths, "claude-code")
                    .map_or(matches_live, |pointed| pointed == p.name)
            } else {
                matches_live
            };
            // A selected slot remains authoritative even if the native default
            // home holds the same identity or an older unrelated login.
            let use_live = slot.is_none() && matches_live;
            matched_live |= matches_live;
            rows.push(Row {
                label: if active {
                    format!("{} (active)", p.name)
                } else {
                    p.name.clone()
                },
                name: p.name.clone(),
                email: if use_live {
                    live_id.as_ref().and_then(|a| a.email.clone()).or(email)
                } else {
                    email
                },
                plan: if use_live { live_plan.clone() } else { plan },
                token: if use_live { live_token.clone() } else { token },
                active,
                expired: if use_live { live_expired } else { expired },
                unreadable,
            });
        }
    }
    // Slot accounts too: they hold their own credential (that is the point of the
    // model), so a quota list without them omits exactly the accounts the proxy
    // rotates between. Their token is read from the slot, never copied.
    if let Ok(slots) = crate::slots::Slots::open(paths) {
        for r in slots.list() {
            if rows.iter().any(|x| x.name == r.name) {
                continue;
            }
            let current = slot_quota_read(paths, &r.config_dir);
            let uuid = current.uuid;
            // The pointer decides this wherever there is one. Matching against
            // the tool's own config dir - which a slot switch never writes -
            // called every slot inactive on a machine that has only slots, so
            // the account paying for every turn lost its `(active)` marker and
            // a rejected token was explained as a dead snapshot curable with
            // `swapdex use <name>`, which for a slot moves a pointer and
            // refreshes nothing.
            let active = match slot_default_name(paths, "claude-code") {
                Some(pointed) => pointed == r.name,
                None => live_uuid.is_some() && uuid == live_uuid,
            };
            matched_live |= live_uuid.is_some() && uuid == live_uuid;
            rows.push(Row {
                label: if active {
                    format!("{} (active)", r.name)
                } else {
                    r.name.clone()
                },
                name: r.name.clone(),
                plan: current.plan,
                email: current.email,
                token: current.token,
                active,
                expired: current.expired,
                unreadable: current.unreadable,
            });
        }
    }
    // A live login that is not saved as any profile still deserves a line.
    if !matched_live && live_token.is_some() {
        rows.insert(
            0,
            Row {
                label: "(active login, not saved)".into(),
                name: "(active login, not saved)".into(),
                plan: live_plan.clone(),
                email: live_id.as_ref().and_then(|a| a.email.clone()),
                token: live_token.clone(),
                active: true,
                expired: live_expired,
                unreadable: None,
            },
        );
    }
    rows.sort_by_key(|r| !r.active);

    if rows.is_empty() {
        if json {
            // A machine can hold only Codex accounts. Reporting no accounts at
            // all on one of those was the JSON half of the same blind spot the
            // human path below fixed.
            let now = now_secs() as i64;
            let codex = codex_quota_json(&read_codex_accounts(paths, now), now);
            println!(
                "{}",
                serde_json::json!({"accounts": [], "codex": codex, "offline": null})
            );
        } else {
            println!(
                "No Claude accounts found. Log in with `claude`, or `swapdex add` to save one."
            );
            // A machine can hold only Codex accounts, and returning here left
            // it with nothing to show but a note about a tool it does not use.
            println!();
            print_codex_quota(paths, now_secs() as i64);
        }
        return Ok(0);
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    // Fetch each account. If the first attempt that actually leaves the machine
    // fails at the transport layer, we are almost certainly offline - stop
    // rather than fire every account's token at an unreachable endpoint.
    let mut results: Vec<(usize, Fetch)> = Vec::new();
    let mut to_fetch: Vec<(usize, String)> = Vec::new();
    let mut offline: Option<String> = None;
    // Readings another swapdex took moments ago, by row: used as they are, with
    // their age, so several open dashboards and the proxy do not each ask the
    // endpoint for the same account.
    let cached = crate::quota_cache::load(paths);
    let mut reused: std::collections::HashMap<usize, i64> = std::collections::HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        // A 1-year token makes model requests only. The usage endpoint wants
        // `user:profile` and refuses it, which read as a login to renew; its
        // readings come from rate-limit headers instead.
        if let Some(dir) =
            slot_dir_named(paths, &r.name).filter(|d| crate::long_token::running_on(paths, d))
        {
            match crate::long_token::usage(paths, &r.name, &dir) {
                Ok(e) => {
                    reused.insert(i, e.at);
                    results.push((i, Fetch::Ok(quota_from_cache(&e))));
                }
                Err(why) => results.push((i, Fetch::Offline(why))),
            }
            continue;
        }
        if let (Some(secs), Some(e)) = (fresh_within, cached.get(&r.name)) {
            if r.token.is_some()
                && !r.expired
                && (e.five_h.is_some() || e.seven_d.is_some())
                // A stamp from the future (a clock set back) has no known age.
                && (0..=secs as i64).contains(&(now - e.at))
            {
                reused.insert(i, e.at);
                results.push((i, Fetch::Ok(quota_from_cache(e))));
                continue;
            }
        }
        match &r.token {
            None if r.unreadable.as_deref() == Some(LOCKED_LOGIN_NOTE) => {
                // The proxy runs in the user's own session and reads this login, so a
                // recent reading of its own says that the account works.
                let recent = cached.get(&r.name).filter(|e| {
                    e.read_at()
                        .is_some_and(|at| (0..=PROXY_READING_SECS).contains(&(now - at)))
                });
                match recent {
                    Some(e) if json => {
                        reused.insert(i, e.at);
                        results.push((i, Fetch::Ok(quota_from_cache(e))));
                    }
                    // The proxy has seen that nobody uses it.
                    _ if cached.get(&r.name).is_some_and(|e| e.idle_until.is_some()) => {
                        results.push((i, Fetch::NotAsked("idle", IDLE_LOGIN_NOTE.into())));
                    }
                    _ => {
                        let why = Fetch::NotAsked("unreadable", LOCKED_LOGIN_NOTE.into());
                        results.push((i, why));
                    }
                }
            }
            None => {
                let why = r.unreadable.clone();
                let why = why.unwrap_or_else(|| "no saved token".into());
                results.push((i, Fetch::NotAsked("no login", why)));
            }
            // Do not ask on behalf of a token that has already lapsed. The
            // endpoint refuses it the same way it refuses a burst, so the answer
            // would read as "busy, try again in a moment" - advice that can never
            // come true, and three retries per dead account that make the
            // endpoint busier for the accounts that CAN answer.
            Some(_) if r.expired => {
                let (status, why) = match slot_dir_named(paths, &r.name) {
                    Some(dir) if crate::refresh::claude_renewal_deferred(paths, &dir, now_ms()) => {
                        (
                            "expired",
                            "login expired · renewal deferred to native session - \
                         wait for the owning Claude session to refresh this login or exit",
                        )
                    }
                    // Keep-alive renews by the refresh token's end, so an idle
                    // login's access lapses between renewals while the login
                    // is fine: the proxy renews it when the account is used.
                    Some(dir)
                        if crate::refresh::claude_idle_until(paths, &dir, now_ms()).is_some() =>
                    {
                        ("idle", IDLE_LOGIN_NOTE)
                    }
                    Some(_) => (
                        "expired",
                        "slot access expired - renewal has not completed; \
                         retry after background refresh or sign in to this slot",
                    ),
                    None => (
                        "expired",
                        "saved token expired - snapshots go stale as refresh tokens rotate; \
                         `swapdex run <name>` gives this account a slot that stays fresh",
                    ),
                };
                results.push((i, Fetch::NotAsked(status, why.into())));
            }
            // An unusable token is a PER-ACCOUNT problem (corrupt snapshot),
            // not a transport failure - it must never masquerade as "the
            // network is down" and abort the whole run.
            Some(t) if !q::token_usable(t) => results.push((
                i,
                Fetch::NotAsked(
                    "unusable",
                    unusable_token_reason(t, r.unreadable.as_deref()),
                ),
            )),
            // Collected and read together below: one round trip per account in
            // sequence was most of the wait.
            Some(t) => to_fetch.push((i, t.clone())),
        }
    }
    if !to_fetch.is_empty() {
        let got = q::fetch_many(paths, to_fetch);
        // If NOTHING reached the endpoint, this is the machine being offline
        // rather than a per-account problem, and saying so once beats saying it
        // per account.
        let any_reached = got.iter().any(|(_, f)| !matches!(f, Fetch::Offline(_)));
        if !any_reached {
            if let Some((_, Fetch::Offline(msg))) = got.first() {
                offline = Some(msg.clone());
            }
        }
        results.extend(got);
    }
    results.sort_by_key(|(i, _)| *i);

    // Remember what came back, here where the reading is actually taken - every
    // caller of this command then benefits, including the dashboard, which cannot
    // record a reading it never received.
    let remembered: Vec<(String, crate::quota_cache::Entry)> = results
        .iter()
        .filter(|(i, _)| !reused.contains_key(i))
        .filter_map(|(i, f)| match f {
            Fetch::Ok(qd) => Some((
                rows[*i].name.clone(),
                crate::quota_cache::Entry {
                    from_responses: false,
                    five_h: qd.five_hour.map(|w| w.used_pct),
                    five_h_reset: qd.five_hour.and_then(|w| w.resets_at),
                    seven_d: qd.seven_day.map(|w| w.used_pct),
                    seven_d_reset: qd.seven_day.and_then(|w| w.resets_at),
                    at: now,
                    on_credits: qd.can_serve_past_windows(),
                    refused: None,
                    // A reading arrived, so the token works.
                    token_rejected_at: None,
                    idle_until: None,
                },
            )),
            _ => None,
        })
        .collect();
    crate::quota_cache::update(paths, &remembered);

    if json {
        let accounts: Vec<Value> = results
            .iter()
            .map(|(i, f)| {
                let mut row = quota_json(
                    &rows[*i].name,
                    rows[*i].email.as_deref(),
                    rows[*i].active,
                    f,
                );
                if let (Some(at), Some(o)) = (reused.get(i), row.as_object_mut()) {
                    o.insert("observed_at".into(), Value::from(*at));
                }
                // What was read before is still a fact, with a time on it.
                if let Fetch::NotAsked("unreadable" | "idle", _) = f {
                    let last = cached.get(&rows[*i].name);
                    let last = last.and_then(|e| Some((e, e.read_at()?)));
                    if let (Some((e, at)), Some(o)) = (last, row.as_object_mut()) {
                        let was = Fetch::Ok(quota_from_cache(e));
                        let was = quota_json("", None, false, &was);
                        for part in ["five_hour", "seven_day", "on_credits"] {
                            o.insert(part.into(), was[part].clone());
                        }
                        o.insert("observed_at".into(), Value::from(at));
                    }
                }
                row
            })
            .collect();
        // The Codex rows point the reader at `--json` - a row with no windows
        // says so in as many words - so this is where those accounts have to be.
        let codex = codex_quota_json(&read_codex_accounts(paths, now), now);
        println!(
            "{}",
            serde_json::json!({"accounts": accounts, "codex": codex, "offline": offline})
        );
        return Ok(0);
    }

    if let Some(msg) = offline {
        println!("swapdex quota: could not reach api.anthropic.com - {msg}");
        println!(
            "(this live quota lookup needs the network; `swapdex usage` reads local activity)"
        );
        return Ok(0);
    }

    println!("quota - remaining on your Claude accounts");
    println!("live from Anthropic's usage endpoint; opt-in network, spends 0 message quota.\n");
    for (i, f) in &results {
        let r = &rows[*i];
        match identity_column(r.email.clone(), r.plan.clone()) {
            ident if ident.is_empty() => println!("{}", r.label),
            ident => println!("{}   {}", r.label, ident),
        }
        match f {
            Fetch::Ok(qd) => {
                let mut any = false;
                if let Some(w) = qd.five_hour {
                    println!("  {}", win_line("5h", &w, now));
                    any = true;
                }
                if let Some(w) = qd.seven_day {
                    println!("  {}", win_line("7d", &w, now));
                    any = true;
                }
                for (label, w) in &qd.scoped {
                    println!("  {}", win_line(label, w, now));
                    any = true;
                }
                if !any {
                    println!(
                        "  (endpoint reported no windows - `swapdex quota --json` to inspect)"
                    );
                }
            }
            Fetch::Unauthorized => {
                println!(
                    "  usage endpoint rejected this credential - check `swapdex doctor`; \
                     renew or sign in to this account before retrying"
                );
            }
            Fetch::Unexpected(code, _) => {
                println!(
                    "  unexpected response (HTTP {code}) - run `swapdex quota --json` to see it"
                );
            }
            Fetch::Offline(msg) => println!("  {msg}"),
            Fetch::NotAsked(why, msg) => {
                println!("  {msg}");
                if matches!(*why, "unreadable" | "idle") {
                    for line in last_reading(paths, &r.name, now) {
                        println!("  {line}");
                    }
                }
            }
            Fetch::Coordination(msg) => {
                println!("  usage lookup coordination unavailable - {msg}")
            }
            Fetch::Throttled => {
                println!("  {}", throttled_note());
                for line in last_reading(paths, &r.name, now) {
                    println!("  {line}");
                }
            }
        }
        println!();
    }
    print_codex_quota(paths, now);
    println!("quota reads provider usage; `swapdex usage` shows local session activity.");
    Ok(0)
}

/// The last reading taken for an account, dated. A declined read is no
/// reading, but the one before it is still a fact with a time on it: `quota`
/// showed nothing while the cache - and the proxy's own log - held numbers
/// from minutes earlier. Readings whose window has since reset are not kept.
/// An idle Claude slot: its access token lapsed between keep-alive renewals,
/// its refresh token is live, and nothing is wrong. Its usage cannot be read
/// until it renews, so the last reading stands in.
/// macOS keeps the login keychain closed to a session that came in over ssh. The proxy
/// runs in the user's own and reads the login there.
const LOCKED_LOGIN_NOTE: &str = "signed in, but this shell cannot read the keychain";

/// The proxy measures an account every five minutes at least, except while the endpoint
/// is throttled.
const PROXY_READING_SECS: i64 = 3600;

const IDLE_LOGIN_NOTE: &str =
    "idle - its access token expired and its login renews on next use; no new reading until then";

fn last_reading(paths: &Paths, name: &str, now: i64) -> Vec<String> {
    let Some(e) = crate::quota_cache::load_for(paths, "claude-code").remove(name) else {
        return Vec::new();
    };
    let Some(at) = e.read_at() else {
        return Vec::new();
    };
    let secs = (now - at).max(0);
    let age = if secs < 3600 {
        format!("{}m", secs / 60)
    } else {
        format!("{}h", secs / 3600)
    };
    let mut out = vec![format!("last reading, {age} ago:")];
    for (label, used, reset) in [
        ("5h", e.five_h, e.five_h_reset),
        ("7d", e.seven_d, e.seven_d_reset),
    ] {
        if let Some(used_pct) = used {
            let w = crate::quota::Window {
                used_pct,
                resets_at: reset,
            };
            out.push(win_line(label, &w, now));
        }
    }
    out
}

/// What to say when the usage endpoint declined to answer.
///
/// A 429 is the ENDPOINT being busy, and `quota.rs` classifies it that way with
/// a test named for it. This line then said "the account is fine" - the same
/// mistake mirrored: avoiding a false alarm by making a false reassurance. A
/// real account that was spent and refusing every turn printed exactly that
/// while the user tried to work out why nothing went through. A declined read
/// is no reading; it is not evidence in either direction.
fn throttled_note() -> &'static str {
    "usage endpoint declined to answer just now - that is no reading, \
     not a verdict on this account either way; try again in a moment"
}

/// The Codex login held in a saved snapshot, for accounts with no slot.
///
/// A snapshot is a copy, so its token can be older than the account's live one
/// and the endpoint may refuse it - which is reported as a refusal rather than
/// as an account with no numbers.
fn snapshot_codex_auth(paths: &Paths, name: &str) -> Option<crate::proxy::codex::Auth> {
    let snap = Store::open(paths).ok()?.load(name, "codex").ok()??;
    let v: Value = serde_json::from_slice(snap.part("auth")?.expose()).ok()?;
    let token = v["tokens"]["access_token"]
        .as_str()
        .filter(|s| !s.is_empty())?;
    let id = v["tokens"]["account_id"].as_str().unwrap_or_default();
    Some(crate::proxy::codex::Auth {
        token: crate::secret::Secret::new(token.as_bytes().to_vec()),
        account_id: id.to_string(),
    })
}

/// Every Codex account this machine knows, and where to read it from.
///
/// An account can be a SLOT (its own directory, the live login) or a saved
/// SNAPSHOT (a copy in swapdex's store). The report walked slots only, so a
/// machine that keeps its accounts as snapshots got no Codex section at all and
/// not a word saying why - found on a real one, where `ls` listed three Codex
/// accounts and `quota` printed nothing about any of them.
///
/// `Some(dir)` is a slot and is preferred where an account is held both ways:
/// the slot is what the tool refreshes, the snapshot a copy that goes stale.
pub fn codex_account_sources(
    slots: &[(String, std::path::PathBuf)],
    snapshots: &[String],
) -> Vec<(String, Option<std::path::PathBuf>)> {
    let mut out: Vec<(String, Option<std::path::PathBuf>)> = slots
        .iter()
        .map(|(n, d)| (n.clone(), Some(d.clone())))
        .collect();
    for n in snapshots {
        if !out.iter().any(|(have, _)| have == n) {
            out.push((n.clone(), None));
        }
    }
    out
}

/// What `quota` says about a Codex account that came back with no number.
///
/// "token rejected" is the endpoint's word, and for a token that has simply
/// LAPSED it reads as a broken account - which is how a machine with two dead
/// slots looked. The deadline is in the token itself, so when it has passed,
/// say the thing the reader can act on. Codex renews its own token when Codex
/// RUNS, so the remedy is to run it once in that slot.
fn codex_no_number(
    f: &crate::codex_usage::Fetch,
    name: &str,
    expired: bool,
    src: CodexSource<'_>,
) -> String {
    if !matches!(f, crate::codex_usage::Fetch::Unauthorized) {
        return f.why_no_number().unwrap_or("no reading").to_string();
    }
    match src {
        // The same login, signed in here under another name and answering. The
        // copy's token lapsed; the account did not, and saying "token rejected"
        // about a row directly above a healthy one condemns a working account.
        CodexSource::Snapshot { twin: Some(t) } => format!(
            "saved copy of the account signed in as '{t}' - this copy's token lapsed, \
             which says nothing about that account; re-saving it makes another copy to go \
             stale, so `swapdex rm {} --tool codex` drops it, or leave it",
            crate::util::shell_word(name)
        ),
        // A copy cannot renew itself: only the live login rotates the token,
        // and `swapdex run` on a name with no slot would build an empty one and
        // ask for a fresh sign-in rather than renewing anything.
        CodexSource::Snapshot { twin: None } if expired => format!(
            "saved login expired - log in to that account and \
             `swapdex add {} --tool codex --update` saves it again \
             (a saved copy cannot renew itself; only the live login does)",
            crate::util::shell_word(name)
        ),
        CodexSource::Slot if expired => format!(
            "login expired - `swapdex run {} --tool codex` once renews it \
             (Codex renews its token when it runs, and this slot has not been opened since)",
            crate::util::shell_word(name)
        ),
        _ => f.why_no_number().unwrap_or("no reading").to_string(),
    }
}

/// Where a Codex credential was read from - which decides what can renew it.
///
/// A SLOT is the copy Codex itself renews when it runs. A SNAPSHOT is a copy in
/// swapdex's store; nothing renews it, so it goes stale by design, and its
/// remedy is a fresh capture rather than a run. `twin` names another account on
/// this machine holding the SAME login that read fine.
#[derive(Clone, Copy)]
enum CodexSource<'a> {
    Slot,
    Snapshot { twin: Option<&'a str> },
}

/// The Codex half of `swapdex quota`.
///
/// Kept as its own pass rather than folded into the Claude loop above: the two
/// answer different endpoints with different shapes, and the only thing they
/// share is how a window is drawn. Silent when there are no Codex accounts, so
/// a Claude-only machine sees no empty heading.
/// One Codex account this machine knows, read once.
struct CodexRow {
    name: String,
    /// `Some` for a slot (the copy Codex itself renews), `None` for a saved
    /// snapshot in the store (a copy, which nothing renews).
    dir: Option<std::path::PathBuf>,
    auth: Option<crate::proxy::codex::Auth>,
    fetch: Option<crate::codex_usage::Fetch>,
}

/// Read every Codex account, then ask the endpoint about each.
///
/// Gathered before anything is rendered because a row's honest answer can depend
/// on ANOTHER row - a saved copy of a login that is signed in here under a
/// different name - which a single pass cannot see. Both `quota` and
/// `quota --json` read through here, so they cannot answer differently.
fn read_codex_accounts(paths: &Paths, now: i64) -> Vec<CodexRow> {
    let slots: Vec<(String, std::path::PathBuf)> = crate::slots::Slots::open_for(paths, "codex")
        .map(|s| {
            s.list()
                .into_iter()
                .map(|r| (r.name, r.config_dir))
                .collect()
        })
        .unwrap_or_default();
    let snapshots: Vec<String> = Store::open(paths)
        .map(|st| {
            st.list()
                .into_iter()
                .filter(|p| p.tools.iter().any(|t| t == "codex"))
                .map(|p| p.name)
                .collect()
        })
        .unwrap_or_default();
    codex_account_sources(&slots, &snapshots)
        .into_iter()
        .map(|(name, dir)| {
            // A slot reads from its own directory; a snapshot from the copy in
            // the store. Reading only the first left snapshot-only machines
            // with an empty section and no reason for it.
            let auth = match &dir {
                Some(d) => crate::proxy::codex::slot_auth(d),
                None => snapshot_codex_auth(paths, &name),
            };
            let fetch = auth.as_ref().map(crate::codex_usage::fetch);
            if let Some(f) = &fetch {
                // This command already says "token rejected" on screen. Writing
                // it down is what lets the status line say the same thing
                // without a network read of its own.
                crate::codex_usage::note_reading(paths, &name, f, now);
            }
            CodexRow {
                name,
                dir,
                auth,
                fetch,
            }
        })
        .collect()
}

/// The Codex half of `swapdex quota`.
///
/// Kept as its own pass rather than folded into the Claude loop above: the two
/// answer different endpoints with different shapes, and the only thing they
/// share is how a window is drawn. Silent when there are no Codex accounts, so
/// a Claude-only machine sees no empty heading.
fn print_codex_quota(paths: &Paths, now: i64) {
    let rows = read_codex_accounts(paths, now);
    if rows.is_empty() {
        return;
    }
    println!("codex - remaining on your Codex accounts");
    println!("live from ChatGPT's usage endpoint; opt-in network, spends 0 message quota.\n");
    let healthy = codex_healthy_by_account(&rows);

    for r in &rows {
        let name = &r.name;
        let saved = r.dir.as_deref().and_then(codex_slot_email);
        match (&r.auth, &r.fetch) {
            (None, _) | (_, None) => {
                println!("{name}");
                println!(
                    "  no readable Codex login - `swapdex run {} --tool codex` once signs it in",
                    crate::util::shell_word(name)
                );
            }
            (Some(_), Some(crate::codex_usage::Fetch::Ok(a))) => {
                println!(
                    "{name}   {}",
                    codex_identity(a.email.as_deref(), a.plan.as_deref(), saved.as_deref())
                );
                for line in codex_quota_lines(a, now) {
                    println!("  {line}");
                }
            }
            // Each failure keeps its own name for the same reason it does on
            // the Claude side: a busy endpoint and a dead login are different
            // news, and one silence for both hides whichever matters.
            (Some(auth), Some(f)) => {
                let (expired, src) = codex_row_source(r.dir.as_deref(), auth, name, &healthy, now);
                println!("{name}   {}", saved.unwrap_or_default());
                println!("  {}", codex_no_number(f, name, expired, src));
            }
        }
        println!();
    }
}

/// The same accounts as `quota`, for `quota --json`.
///
/// The Codex rows send the reader here - a row with no windows says "`swapdex
/// quota --json` to inspect", and `Fetch::Unexpected` is kept whole so this can
/// show what came back - but the JSON branch returned before Codex was read at
/// all, so a Codex-only machine reported no accounts and no reason.
fn codex_quota_json(rows: &[CodexRow], now: i64) -> Vec<Value> {
    fn win(w: &crate::codex_limits::Window) -> Value {
        serde_json::json!({
            "used_pct": (w.used_pct * 10.0).round() / 10.0,
            "remaining_pct": ((100.0 - w.used_pct).max(0.0) * 10.0).round() / 10.0,
            "window_minutes": w.window_minutes,
            "resets_at": w.resets_at,
        })
    }
    let healthy = codex_healthy_by_account(rows);
    rows.iter()
        .map(|r| {
            let name = &r.name;
            let saved = r.dir.as_deref().and_then(codex_slot_email);
            let mut o = serde_json::json!({
                "name": name,
                "email": saved,
                "slot": r.dir.is_some(),
            });
            let m = o.as_object_mut().expect("json object");
            match (&r.auth, &r.fetch) {
                (None, _) | (_, None) => {
                    m.insert("status".into(), Value::String("unreadable".into()));
                }
                (Some(_), Some(crate::codex_usage::Fetch::Ok(a))) => {
                    m.insert("status".into(), Value::String("ok".into()));
                    if let Some(e) = &a.email {
                        m.insert("email".into(), Value::String(e.clone()));
                    }
                    m.insert(
                        "plan".into(),
                        a.plan.clone().map(Value::String).unwrap_or(Value::Null),
                    );
                    let placed = crate::codex_limits::place(&a.limits);
                    m.insert(
                        "five_hour".into(),
                        placed.five_h.as_ref().map(win).unwrap_or(Value::Null),
                    );
                    m.insert(
                        "seven_day".into(),
                        placed.seven_d.as_ref().map(win).unwrap_or(Value::Null),
                    );
                    let scoped: Vec<Value> = a
                        .scoped
                        .iter()
                        .map(|(n, w)| {
                            let mut wj = win(w);
                            wj.as_object_mut()
                                .expect("json object")
                                .insert("label".into(), Value::String(n.clone()));
                            wj
                        })
                        .collect();
                    m.insert("scoped".into(), Value::Array(scoped));
                }
                (Some(auth), Some(f)) => {
                    let (expired, src) =
                        codex_row_source(r.dir.as_deref(), auth, name, &healthy, now);
                    match f {
                        crate::codex_usage::Fetch::Unauthorized => {
                            m.insert(
                                "status".into(),
                                Value::String(if expired { "expired" } else { "rejected" }.into()),
                            );
                        }
                        crate::codex_usage::Fetch::Throttled => {
                            m.insert("status".into(), Value::String("throttled".into()));
                            m.insert(
                                "note".into(),
                                Value::String(
                                    "the usage endpoint is rate-limited, not this account".into(),
                                ),
                            );
                        }
                        crate::codex_usage::Fetch::Unexpected(code, body) => {
                            m.insert("status".into(), Value::String("unexpected".into()));
                            m.insert("http".into(), Value::from(*code));
                            m.insert("raw".into(), Value::String(body.clone()));
                        }
                        crate::codex_usage::Fetch::Offline(msg) => {
                            m.insert("status".into(), Value::String("offline".into()));
                            m.insert("detail".into(), Value::String(msg.clone()));
                        }
                        crate::codex_usage::Fetch::Ok(_) => unreachable!("handled above"),
                    }
                    // A copy is not the account. Saying which login it copies is
                    // what keeps a stale copy from reading as a dead account.
                    if let CodexSource::Snapshot { twin: Some(t) } = src {
                        m.insert("copy_of".into(), Value::String(t.to_string()));
                    }
                }
            }
            o
        })
        .collect()
}

/// Whether this row's credential has lapsed, and what can renew it.
///
/// The deadline used to be read from the slot DIRECTORY, so a saved copy - which
/// has none - could never be seen to have expired, and the one source that goes
/// stale by design was the one that could not say so. The deadline lives in the
/// credential, and both sources hand one over.
fn codex_row_source<'a>(
    dir: Option<&std::path::Path>,
    auth: &crate::proxy::codex::Auth,
    name: &str,
    healthy: &std::collections::BTreeMap<&'a str, &'a str>,
    now: i64,
) -> (bool, CodexSource<'a>) {
    let expired = crate::proxy::codex::auth_token_expired(auth, now);
    let src = match dir {
        Some(_) => CodexSource::Slot,
        None => CodexSource::Snapshot {
            twin: healthy
                .get(auth.account_id.as_str())
                .filter(|t| ***t != *name)
                .copied(),
        },
    };
    (expired, src)
}

/// Which login on this machine answered, by account id.
///
/// A saved copy carries the same account id as the live login it was taken
/// from, so this is what lets a stale copy say whose account it is a copy OF
/// instead of reporting that account as rejected.
fn codex_healthy_by_account(rows: &[CodexRow]) -> std::collections::BTreeMap<&str, &str> {
    let mut out = std::collections::BTreeMap::new();
    for r in rows {
        if let (Some(auth), Some(crate::codex_usage::Fetch::Ok(_))) = (&r.auth, &r.fetch) {
            out.entry(auth.account_id.as_str())
                .or_insert(r.name.as_str());
        }
    }
    out
}

/// What `swapdex quota` prints for one Codex account, beyond its name.
///
/// A dashboard row is one line, so the endpoint's per-model windows, its credit
/// balance and its refusal reason had nowhere to go. They go here, on the
/// surface that already prints a line per window.
///
/// Nothing is claimed that the response did not say. An account it said nothing
/// about prints that it said nothing, rather than an encouraging blank.
fn codex_quota_lines(a: &crate::codex_usage::Account, now: i64) -> Vec<String> {
    let as_window = |w: &crate::codex_limits::Window| crate::quota::Window {
        used_pct: w.used_pct,
        resets_at: w.resets_at,
    };
    let mut out = Vec::new();
    let placed = crate::codex_limits::place(&a.limits);
    // Per-model names run far past the width a window label is normally given
    // ("GPT-5.3-Codex-Spark" against "7d"), so the labels are padded to the
    // widest of THIS account's before they are drawn. Without it the bars step
    // sideways down the block and stop reading as one column.
    let pad = a
        .scoped
        .iter()
        .map(|(l, _)| l.chars().count())
        .chain(std::iter::once(9))
        .max()
        .unwrap_or(9);
    let line = |label: &str, w: &crate::codex_limits::Window| {
        win_line(&format!("{label:<pad$}"), &as_window(w), now)
    };
    for (label, w) in [("5h", placed.five_h), ("7d", placed.seven_d)] {
        if let Some(w) = w {
            out.push(line(label, &w));
        }
    }
    for (label, w) in &a.scoped {
        out.push(line(label, w));
    }
    if out.is_empty() {
        out.push("(the endpoint reported no windows - `swapdex quota --json` to inspect)".into());
    }
    // Whether a full window is a pause or the end of this account.
    if let Some(c) = &a.credits {
        out.push(match c {
            _ if c.unlimited => "credits: unlimited".to_string(),
            _ if c.overage_limit_reached => {
                "credits: spend limit reached - a full window is the end until it is raised".into()
            }
            _ if c.has_credits => match &c.balance {
                Some(b) => format!(
                    "credits: {} - a full window is not the end",
                    crate::codex_usage::plain_balance(b)
                ),
                None => "credits available - a full window is not the end".into(),
            },
            _ => "no credits - a full window is the end of this account".to_string(),
        });
    }
    if let Some(kind) = &a.refused {
        out.push(format!(
            "refusing turns: {}",
            crate::codex_usage::refusal_words(kind)
        ));
    }
    out
}

/// Render one window as a remaining-percent bar with its reset countdown.
fn win_line(label: &str, w: &crate::quota::Window, now: i64) -> String {
    let rem = w.remaining_pct();
    let filled = ((rem / 100.0) * 10.0).round().clamp(0.0, 10.0) as usize;
    let bar: String = "\u{2593}".repeat(filled) + &"\u{2591}".repeat(10 - filled);
    // The time, not the wait. A countdown has to be recomputed to stay true, so
    // it decays the moment this output is scrolled back to or piped to a file,
    // while a clock stays right - and the hour it resets at stays in the head
    // better than the hours left do. Both first-party CLIs print reset times
    // this way.
    let reset = match w.resets_at {
        Some(ts) => format!(
            "   resets {}",
            crate::proxy::pick::reset_clock(ts, now, crate::proxy::tz_offset())
        ),
        None => String::new(),
    };
    format!("{label:<9} {bar}  {rem:>3.0}% left{reset}")
}

/// One account's quota as JSON (for `swapdex quota --json`). An unexpected shape
/// carries the raw body so the exact endpoint schema is never lost.
/// A remembered reading in the shape of a live one. The cache keeps the two
/// windows and whether the account bills past them, which is what a reused
/// reading is read for.
fn quota_from_cache(e: &crate::quota_cache::Entry) -> crate::quota::Quota {
    use crate::quota::{Extra, Quota, Window};
    let window = |used: Option<f64>, resets_at| {
        used.map(|used_pct| Window {
            used_pct,
            resets_at,
        })
    };
    Quota {
        five_hour: window(e.five_h, e.five_h_reset),
        seven_day: window(e.seven_d, e.seven_d_reset),
        scoped: Vec::new(),
        extra: e.on_credits.then_some(Extra {
            enabled: true,
            limit_reached: false,
            used_pct: None,
        }),
    }
}

fn quota_json(label: &str, email: Option<&str>, active: bool, f: &crate::quota::Fetch) -> Value {
    use crate::quota::{Fetch, Window};
    fn win(w: &Window) -> Value {
        serde_json::json!({
            "used_pct": (w.used_pct * 10.0).round() / 10.0,
            "remaining_pct": (w.remaining_pct() * 10.0).round() / 10.0,
            "resets_at": w.resets_at,
        })
    }
    let mut o = serde_json::json!({"name": label, "email": email, "active": active});
    let m = o.as_object_mut().expect("json object");
    match f {
        Fetch::Ok(q) => {
            m.insert("status".into(), Value::String("ok".into()));
            // Full windows are not the end of an account that can bill credits.
            m.insert("on_credits".into(), Value::Bool(q.can_serve_past_windows()));
            m.insert(
                "five_hour".into(),
                q.five_hour.as_ref().map(win).unwrap_or(Value::Null),
            );
            m.insert(
                "seven_day".into(),
                q.seven_day.as_ref().map(win).unwrap_or(Value::Null),
            );
            let scoped: Vec<Value> = q
                .scoped
                .iter()
                .map(|(n, w)| {
                    let mut wj = win(w);
                    wj.as_object_mut()
                        .unwrap()
                        .insert("label".into(), Value::String(n.clone()));
                    wj
                })
                .collect();
            m.insert("scoped".into(), Value::Array(scoped));
        }
        Fetch::Unauthorized => {
            m.insert("status".into(), Value::String("expired".into()));
        }
        Fetch::Unexpected(code, body) => {
            m.insert("status".into(), Value::String("unexpected".into()));
            m.insert("http".into(), Value::from(*code));
            m.insert("raw".into(), Value::String(body.clone()));
        }
        Fetch::Throttled => {
            m.insert("status".into(), Value::String("throttled".into()));
            m.insert(
                "note".into(),
                Value::String("the usage endpoint is rate-limited, not this account".into()),
            );
        }
        Fetch::Offline(msg) => {
            m.insert("status".into(), Value::String("offline".into()));
            m.insert("detail".into(), Value::String(msg.clone()));
        }
        Fetch::NotAsked(why, msg) => {
            m.insert("status".into(), Value::from(*why));
            m.insert("detail".into(), Value::String(msg.clone()));
        }
        Fetch::Coordination(msg) => {
            m.insert("status".into(), Value::String("unavailable".into()));
            m.insert("detail".into(), Value::String(msg.clone()));
        }
    }
    o
}

pub fn sessions(paths: &Paths, json: bool) -> Result<i32> {
    if json {
        // Scripting parity with the human view: {"accounts": {...}, "total": N}.
        // available=false distinguishes "no sessionwiki" from "zero sessions".
        let out = match crate::session_link::sessions_by_account(paths) {
            None => serde_json::json!({"available": false, "accounts": {}, "total": 0}),
            Some(counts) => {
                let total: usize = counts.values().sum();
                serde_json::json!({"available": true, "accounts": counts, "total": total})
            }
        };
        println!("{}", serde_json::to_string(&out)?);
        return Ok(0);
    }
    match crate::session_link::sessions_by_account(paths) {
        None => {
            println!(
                "session data unavailable - install sessionwiki to group sessions by account \
                 (`swapdex ui` already lists your recent sessions without it)"
            );
        }
        Some(counts) if counts.is_empty() => {
            // sessionwiki responded but its index is empty - the fresh-install
            // landmine. Say the one command that fixes it.
            println!("no sessions found (sessionwiki index empty - run `sessionwiki sync` once)");
        }
        Some(counts) => {
            let width = counts
                .keys()
                .map(|a| a.chars().count())
                .max()
                .unwrap_or(0)
                .max(20);
            for (account, n) in &counts {
                println!("{:<width$} {n}", account);
            }
        }
    }
    Ok(0)
}

/// `who` with the active slot's plan, as `identity_line` puts it.
fn with_plan(who: String, paths: &Paths, tool: &str) -> String {
    match slot_active_plan(paths, tool) {
        Some(plan) => format!("{who} [{plan}]"),
        None => who,
    }
}

fn identity_line(id: &Account) -> String {
    let who = id.email.clone().unwrap_or_else(|| id.display.clone());
    match &id.tier {
        Some(t) => format!("{who} [{t}]"),
        None => who,
    }
}

fn expiry_note(expires_at: Option<i64>, tool: &str) -> String {
    // Codex is the exception the rest of this reasoning does not cover. Its
    // token lives about ten days, not an hour, and nothing renews it silently -
    // Codex renews only when Codex RUNS. So a lapsed Codex token is not noise
    // to be waited out; it is the reason turns are failing right now.
    if tool == "codex" {
        return match expires_at {
            Some(ms) if ms <= now_ms() => {
                " - login expired; `swapdex refresh` renews it (or run codex once)".to_string()
            }
            _ => String::new(),
        };
    }
    // expiresAt is epoch millis. An OAuth ACCESS token lapses about hourly and
    // the tool refreshes it silently, so "expired" for a just-lapsed token is
    // pure noise (this is the `status` twin of the 0.20.0 ls/marker fix that
    // this line was missed by). Only note a snapshot older than STALE_DAYS,
    // where the refresh token itself may be dead and a re-login is plausible.
    match expires_at {
        Some(ms) if now_ms() - ms > STALE_DAYS * 86400 * 1000 => {
            " - login is old; may re-prompt if its refresh token has expired".to_string()
        }
        _ => String::new(),
    }
}

/// The (account, refresh token) a Codex credential blob carries, when both read.
fn codex_cred_pair(bytes: &[u8]) -> Option<(String, String)> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    let t = v.get("tokens")?;
    Some((
        t["account_id"].as_str()?.to_string(),
        t["refresh_token"].as_str()?.to_string(),
    ))
}

/// Whether a rotation some live slot redeemed has already retired this
/// snapshot's refresh token.
///
/// These tokens are single-use: the server retires the outgoing one the moment
/// a holder redeems it. So two holders of ONE account that differ in the
/// refresh token are not two copies of a login - one of them is dead, and
/// restoring it hands the tool credentials it cannot renew. The slot need not
/// belong to this profile; what matters is that some slot redeemed a rotation
/// this copy did not get.
///
/// This is what the wall-clock staleness check cannot see. That one asks how
/// long ago the snapshot was written, and a rotation can retire a token minutes
/// later - a real machine sat six days between the rotation and the failure,
/// because the access token kept working until it lapsed and only the renewal
/// it then attempted was refused.
///
/// Claude and Codex both rotate, so both are checked. An unreadable file on
/// either side is not a verdict - a switch must never be blocked by something
/// that could not be parsed.
/// The slot whose renewal retired this snapshot's refresh token, if any.
fn snapshot_rotated_away(
    paths: &Paths,
    target: &crate::adapters::Snapshot,
    tool: &str,
) -> Option<String> {
    let (account, refresh) = snapshot_cred_pair(target, tool)?;
    let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
    slots
        .list()
        .into_iter()
        .find(|r| {
            slot_cred_pair(&r.config_dir, tool).is_some_and(|(a, rt)| a == account && rt != refresh)
        })
        .map(|r| r.name)
}

/// The (account, refresh token) a SNAPSHOT carries. Codex keeps both in one
/// blob; Claude splits them across two parts of the same snapshot.
fn snapshot_cred_pair(snap: &crate::adapters::Snapshot, tool: &str) -> Option<(String, String)> {
    match tool {
        "codex" => snap.part("auth").and_then(|s| codex_cred_pair(s.expose())),
        "claude-code" => {
            let id: Value = serde_json::from_slice(snap.part("oauth_account")?.expose()).ok()?;
            let cred: Value = serde_json::from_slice(snap.part("credentials")?.expose()).ok()?;
            claude_pair(&id["accountUuid"], &cred["claudeAiOauth"]["refreshToken"])
        }
        _ => None,
    }
}

/// The same pair, read out of a live slot directory.
fn slot_cred_pair(dir: &std::path::Path, tool: &str) -> Option<(String, String)> {
    match tool {
        "codex" => codex_cred_pair(&std::fs::read(dir.join("auth.json")).ok()?),
        "claude-code" => {
            let id: Value =
                serde_json::from_slice(&std::fs::read(dir.join(".claude.json")).ok()?).ok()?;
            let cred: Value =
                serde_json::from_slice(&std::fs::read(dir.join(".credentials.json")).ok()?).ok()?;
            claude_pair(
                &id["oauthAccount"]["accountUuid"],
                &cred["claudeAiOauth"]["refreshToken"],
            )
        }
        _ => None,
    }
}

fn claude_pair(account: &Value, refresh: &Value) -> Option<(String, String)> {
    let a = account.as_str().filter(|s| !s.is_empty())?;
    let r = refresh.as_str().filter(|s| !s.is_empty())?;
    Some((a.to_string(), r.to_string()))
}

fn warn_if_expired(target: &crate::adapters::Snapshot, tool: &str) {
    if !snapshot_is_stale(target, tool) {
        return;
    }
    let who = match tool {
        "claude-code" => "Claude",
        "codex" => "Codex",
        "gemini" => "Gemini",
        "antigravity" => "Antigravity",
        other => other,
    };
    eprintln!(
        "swapdex: note - this saved login is old; {who} may re-prompt for login if its \
         refresh token has expired"
    );
}

#[cfg(test)]
mod tests {
    use super::{
        best_identity, classify_migration_profile, codex_account_sources, codex_identity,
        codex_quota_lines, codex_row, codex_usage_row, home_note, keychain_verdict,
        last_slot_warning, listable, login_is_ancient, name_means_two_accounts, new_account_prompt,
        payer_line, payer_note, pick_active, quota_brief, row_needs_login, sign_in_remedy,
        sign_out_blocked_remedy, stale_hint, stale_marker, stale_proxy_note,
        suggested_profile_name, switch_line, unhonoured_ask, unknown_account, win_line,
        MigrationClass,
    };

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| i.to_string()).collect()
    }

    /// An upgrade replaces the executable under an open dashboard, so every read
    /// it starts fails to launch. The rows kept their last live numbers with no
    /// age and no reason, retried every half second, and never moved again.
    #[test]
    fn a_dashboard_whose_reader_fails_shows_remembered_usage_and_why() {
        use crate::quota_cache::Entry;
        use std::os::unix::process::ExitStatusExt;

        let cached = || {
            [(
                "kilo".to_string(),
                Entry {
                    seven_d: Some(14.0),
                    seven_d_reset: Some(1_794_207_600),
                    at: 1_793_749_683,
                    ..Default::default()
                },
            )]
            .into_iter()
            .collect()
        };
        let gone = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "close this screen and reopen swapdex; its executable is unavailable",
        );
        let no_json = std::process::Output {
            status: std::process::ExitStatus::from_raw(101 << 8),
            stdout: Vec::new(),
            stderr: b"thread 'main' panicked\nnote: run with RUST_BACKTRACE=1\n".to_vec(),
        };

        for (reading, why) in [
            (
                Err(gone),
                "close this screen and reopen swapdex; its executable is unavailable",
            ),
            (Ok(no_json), "usage read failed: thread 'main' panicked"),
        ] {
            let rows = super::claude_dashboard_usage(reading, cached());
            assert_eq!(rows.len(), 1, "{why}");
            let (name, u) = &rows[0];
            assert_eq!(name, "kilo");
            assert_eq!(u.seven_d, Some(14.0), "{why}");
            assert_eq!(u.seven_d_reset, Some(1_794_207_600), "{why}");
            assert_eq!(
                u.observed_at,
                Some(1_793_749_683),
                "the figures carry their age"
            );
            assert_eq!(u.note.as_deref(), Some(why));
        }

        // A read that answered is current: its numbers, no age, no reason.
        let answered = std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: br#"[{"name":"kilo","status":"ok","seven_day":{"used_pct":15.0,"resets_at":1794207600}}]"#
                .to_vec(),
            stderr: Vec::new(),
        };
        let rows = super::claude_dashboard_usage(Ok(answered), cached());
        assert_eq!(rows.len(), 1);
        let (_, u) = &rows[0];
        assert_eq!(u.seven_d, Some(15.0));
        assert_eq!(u.observed_at, None);
        assert_eq!(u.note, None);
    }

    #[test]
    fn a_note_in_the_cache_is_not_shown_as_an_old_reading() {
        let asleep = |name: &str| {
            let entry = crate::quota_cache::Entry {
                idle_until: Some(9_999_999_999),
                ..Default::default()
            };
            (name.to_string(), entry)
        };
        let idle = crate::tui::Usage {
            note: Some("idle".into()),
            ..Default::default()
        };
        let mut readings = vec![("a".to_string(), idle)];
        super::merge_cached_claude_usage(&mut readings, [asleep("a"), asleep("b")].into());
        assert_eq!(readings.len(), 2);
        assert!(readings.iter().all(|(_, u)| u.observed_at.is_none()));
        assert_eq!(readings[0].1.note.as_deref(), Some("idle"));
    }

    #[test]
    fn cached_claude_numbers_keep_the_failed_refresh_reason_and_original_time() {
        use crate::quota_cache::Entry;
        use crate::tui::Usage;

        let mut readings = vec![
            (
                "expired".to_string(),
                Usage {
                    note: Some("login expired".into()),
                    ..Default::default()
                },
            ),
            (
                "throttled".to_string(),
                Usage {
                    note: Some("endpoint busy".into()),
                    ..Default::default()
                },
            ),
            (
                "offline".to_string(),
                Usage {
                    note: Some("network offline".into()),
                    ..Default::default()
                },
            ),
            (
                "current".to_string(),
                Usage {
                    five_h: Some(12.0),
                    ..Default::default()
                },
            ),
        ];
        let cached = ["expired", "throttled", "offline", "current"]
            .into_iter()
            .map(|name| {
                (
                    name.to_string(),
                    Entry {
                        five_h: Some(93.0),
                        at: 123,
                        on_credits: name == "throttled",
                        ..Default::default()
                    },
                )
            })
            .collect();
        super::merge_cached_claude_usage(&mut readings, cached);

        for (name, reason) in [
            ("expired", "login expired"),
            ("throttled", "endpoint busy"),
            ("offline", "network offline"),
        ] {
            let u = &readings.iter().find(|(n, _)| n == name).unwrap().1;
            assert_eq!(u.five_h, Some(93.0), "{name}");
            assert_eq!(u.observed_at, Some(123), "{name}");
            assert_eq!(u.note.as_deref(), Some(reason), "{name}");
        }
        assert!(
            readings
                .iter()
                .find(|(n, _)| n == "throttled")
                .unwrap()
                .1
                .on_credits
        );
        let current = &readings.iter().find(|(n, _)| n == "current").unwrap().1;
        assert_eq!(current.five_h, Some(12.0));
        assert_eq!(current.observed_at, None);
        assert_eq!(current.note, None);
    }

    #[test]
    fn migration_classifier_matches_accounts_before_names() {
        let slots = vec![
            ("same".to_string(), Some("account-a".to_string())),
            ("slot-b".to_string(), Some("account-b".to_string())),
            ("unknown".to_string(), None),
        ];

        assert_eq!(
            classify_migration_profile("same", Some("account-a"), &slots),
            MigrationClass::AlreadySlotted
        );
        assert_eq!(
            classify_migration_profile("copy", Some("account-b"), &slots),
            MigrationClass::CopyOfSlot("slot-b".to_string())
        );
        assert_eq!(
            classify_migration_profile("same", Some("account-b"), &slots),
            MigrationClass::CopyOfSlot("slot-b".to_string())
        );
        assert_eq!(
            classify_migration_profile("new", Some("account-c"), &slots),
            MigrationClass::NeedsSlot
        );
        assert_eq!(
            classify_migration_profile("broken", None, &slots),
            MigrationClass::Unreadable
        );
        assert_eq!(
            classify_migration_profile("empty", Some(""), &slots),
            MigrationClass::Unreadable
        );
    }

    #[test]
    fn win_line_shows_remaining_bar_and_reset() {
        let w = crate::quota::Window {
            used_pct: 61.0,
            resets_at: Some(2 * 3600 + 14 * 60),
        };
        // A clock, not a countdown: this output is written once and may be
        // read, scrolled back to, or piped long after. "resets in 2h 14m" is
        // true for one second; the time it names stays true.
        let line = win_line("5h", &w, 0);
        assert!(line.contains("39% left"), "{line}");
        assert!(line.contains("resets"), "{line}");
        assert!(
            line.contains("am") || line.contains("pm"),
            "the reset is a time: {line}"
        );
        assert!(!line.contains("in 2h"), "no countdown: {line}");
        let full = crate::quota::Window {
            used_pct: 0.0,
            resets_at: None,
        };
        let line = win_line("7d", &full, 0);
        assert!(line.contains("100% left"), "{line}");
        assert!(!line.contains("resets"), "no reset when absent: {line}");
    }

    /// The check fails two ways; the remedy named only one of them.
    ///
    /// `still_same || managed_present` - the account still resolving, or a
    /// credential still readable - and the message printed the browser-session
    /// story for both. On a machine blocked by the second, signing out at
    /// claude.ai does nothing at all, which is the worst kind of advice: it
    /// looks like a fix and costs the user a round trip to find out it is not.
    #[test]
    fn the_sign_out_remedy_names_the_check_that_actually_failed() {
        let browser = sign_out_blocked_remedy(true, "claude-code");
        assert!(
            browser.contains("claude.ai") || browser.contains("browser"),
            "the account is still signed in, so the session is the thing: {browser}"
        );

        let leftover = sign_out_blocked_remedy(false, "claude-code");
        assert!(
            leftover.contains("Keychain") || leftover.contains("doctor"),
            "a credential still readable is not a browser session: {leftover}"
        );
        assert!(
            !leftover.contains("claude.ai"),
            "and must not send them somewhere that cannot help: {leftover}"
        );
    }

    /// Removing the last slot takes every session with it, in silence.
    ///
    /// The proxy refuses a turn it has no slot for - "no account slots yet" -
    /// and sessions are pinned to its address, so the moment the last slot goes
    /// every one of them fails with a 502. `rm` says "stopped managing 'x'. its
    /// login is untouched", which is true and is not the part that matters.
    /// swapdex knows both halves already: the registry says how many remain, and
    /// the marker file says whether a proxy is running.
    #[test]
    fn removing_the_last_slot_says_what_it_costs() {
        let w = last_slot_warning(0, true, "claude-code")
            .expect("the last one, with a proxy running on it");
        assert!(w.contains("502") || w.contains("no account slots"), "{w}");
        assert!(
            w.contains("swapdex run") || w.contains("adopt"),
            "and how to get one back: {w}"
        );

        assert_eq!(
            last_slot_warning(1, true, "claude-code"),
            None,
            "another slot remains - the proxy still has something to serve"
        );
        assert_eq!(
            last_slot_warning(0, false, "claude-code"),
            None,
            "no proxy running - nothing is pinned to it, so nothing breaks"
        );
    }

    /// The listing shows one account and `use` selects the other.
    ///
    /// A name can be a saved profile AND a registered slot. `use <name>` sets the
    /// slot pointer, so the account it selects is the SLOT's; `ls` fills the row
    /// from the profile's snapshot. When those two hold different accounts the
    /// row names one account and switching produces the other, silently. swapdex
    /// already reports the harmless direction - "saved profile 'k' is a copy of
    /// slot 'y'", the same account under two names - and said nothing about this
    /// one.
    #[test]
    fn a_name_that_means_two_accounts_is_worth_saying() {
        assert!(name_means_two_accounts(Some("uuid-a"), Some("uuid-b")));
        assert!(
            !name_means_two_accounts(Some("uuid-a"), Some("uuid-a")),
            "the same account under one name is the ordinary case"
        );
        assert!(
            !name_means_two_accounts(Some("uuid-a"), None),
            "a profile with no slot of that name is not a conflict"
        );
        assert!(
            !name_means_two_accounts(None, Some("uuid-b")),
            "nor a slot with no profile"
        );
        assert!(
            !name_means_two_accounts(None, None),
            "and unknown is never a conflict - swapdex does not condemn on a blank"
        );
    }

    /// The boundary the other two paths already use.
    #[test]
    fn a_login_is_only_ancient_past_the_stale_window() {
        let day = 86_400_000i64;
        let now = 1_800_000_000_000i64;
        assert_eq!(login_is_ancient(None, now), None, "no deadline, no verdict");
        assert_eq!(
            login_is_ancient(Some(now - 3_600_000), now),
            Some(false),
            "an hour ago is the ordinary state of a working login"
        );
        assert_eq!(
            login_is_ancient(Some(now - 29 * day), now),
            Some(false),
            "still inside the window"
        );
        assert_eq!(
            login_is_ancient(Some(now - 31 * day), now),
            Some(true),
            "past it the refresh token may be gone"
        );
    }

    /// A proxy that never picked up the upgrade is reported as healthy.
    ///
    /// `install_verdict`'s own note already says a hand-started proxy "never
    /// picked up an upgrade"; nothing checked for it. On a real machine the
    /// Codex proxy ran five days on the build from BEFORE the fix for the very
    /// symptom being reported, and `doctor` said "installed and running". The
    /// build id is already written down beside the pid - only the comparison was
    /// missing.
    #[test]
    fn a_proxy_running_an_older_build_is_not_called_healthy() {
        let note = stale_proxy_note("0.141.0-1788417540", "0.153.0-1788850863", "codex")
            .expect("an older build is worth saying out loud");
        assert!(note.contains("0.141.0"), "names what is running: {note}");
        assert!(note.contains("0.153.0"), "and what would start now: {note}");
        assert!(
            note.contains("swapdex service install --tool codex"),
            "and the command that replaces it: {note}"
        );

        assert_eq!(
            stale_proxy_note("0.153.0-1788850863", "0.153.0-1788850863", "codex"),
            None,
            "the current build is not news"
        );
        assert_eq!(
            stale_proxy_note("", "0.153.0-1788850863", "codex"),
            None,
            "a marker with no build id says nothing about age"
        );
    }

    /// Two builds of the SAME version are the case the table skipped.
    ///
    /// The comparison is on the build id and the sentence printed only the
    /// version, so `doctor` rendered "running 0.165.9 while this swapdex is
    /// 0.165.9" - it contrasts two values and prints them identically, leaving
    /// nothing to act on. Seen on a machine with the npm install and a local
    /// build of one version, which is the shape `one installer per machine`
    /// exists to warn about.
    #[test]
    fn a_different_build_of_one_version_says_what_actually_differs() {
        let note = stale_proxy_note("0.165.9-1700000000", "0.165.9-1800000000", "codex")
            .expect("a different build is still a different build");
        assert!(
            !note.contains("running 0.165.9 while this swapdex is 0.165.9"),
            "the sentence contrasts two values it prints identically: {note}"
        );
        assert!(
            note.contains("0.165.9"),
            "the version is still worth naming: {note}"
        );
        assert!(
            note.contains("swapdex service install --tool codex"),
            "and the command that replaces it: {note}"
        );
    }

    /// The dashboard's "add an account" prompt offered the account you are leaving.
    ///
    /// Pressing `a` leaves the dashboard and asks for a name, and the only
    /// identity to hand there is the CURRENT login - the one the new account is
    /// meant to sit beside. On a real machine that name was already saved, so
    /// Enter answered "'bureau' already exists - replace it? [y/N]" instead of
    /// adding anything, every time, because the suggestion never changed.
    #[test]
    fn the_new_account_prompt_does_not_offer_the_account_you_are_leaving() {
        let p = new_account_prompt();
        assert!(
            !p.contains('['),
            "no default, because the only one available is the wrong account: {p}"
        );
        assert!(
            p.contains("e.g."),
            "it still says what shape a name takes: {p}"
        );
    }

    /// The dashboard's name box and the CLI's name prompt ask the same question.
    ///
    /// The CLI computed a suggestion from the live login and took Enter as
    /// acceptance; the dashboard opened the same question with an empty box, and
    /// an empty box plus Enter closes without a word - which its own note already
    /// records people doing. One function now, so the answer cannot exist in one
    /// place and not the other.
    #[test]
    fn the_name_to_offer_comes_from_the_login_you_are_signed_into() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(dir.path());
        // Nobody signed in: a name is still offered, because the box has to
        // start somewhere.
        assert_eq!(suggested_profile_name(&paths), "account");

        std::fs::create_dir_all(dir.path().join(".claude")).unwrap();
        std::fs::write(
            dir.path().join(".claude/.credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"T","expiresAt":9999999999000}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join(".claude.json"),
            br#"{"oauthAccount":{"accountUuid":"u","emailAddress":"you@example.com"}}"#,
        )
        .unwrap();
        assert_eq!(
            suggested_profile_name(&paths),
            "you",
            "the local part of the address you are signed in as"
        );
    }

    /// The two row builders asked this question differently, and the lossy one
    /// won on any account with both a profile and a slot: `rnd` said "no login"
    /// beside its own live usage figures, because a Keychain that would not open
    /// read as an account nobody had signed into. One helper now, so they cannot
    /// drift apart again.
    #[test]
    fn a_row_with_a_readable_login_does_not_ask_for_one() {
        let dir = tempfile::tempdir().unwrap();
        // Nothing there yet: it needs a login, and says so.
        assert!(row_needs_login(
            &crate::paths::Paths::rooted(dir.path()),
            "claude-code",
            Some(dir.path())
        ));
        // A credential in the slot: nothing to ask for.
        std::fs::write(
            dir.path().join(".credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"T"}}"#,
        )
        .unwrap();
        assert!(!row_needs_login(
            &crate::paths::Paths::rooted(dir.path()),
            "claude-code",
            Some(dir.path())
        ));
        // A row with no slot behind it has nothing to sign into.
        assert!(!row_needs_login(
            &crate::paths::Paths::rooted(std::path::Path::new("/nonexistent")),
            "claude-code",
            None
        ));
    }

    /// Codex prints the provider name and nothing else about identity, so that
    /// one field has to answer "which account am I on". It carried the SLOT
    /// NAME - `swapdex: work` - which is a label its owner chose and says
    /// nothing about the login being billed. Its owner asked exactly that question
    /// looking straight at the line meant to answer it.
    #[test]
    fn the_payer_line_names_the_account_not_just_the_slot() {
        assert_eq!(
            payer_line("work", Some("work@example.com"), true),
            "work (work@example.com)"
        );
        // No email to show (Codex slot never signed in, or Claude before its
        // first read): the name alone, never a blank or a lie.
        assert_eq!(payer_line("work", None, true), "work");
        // A name that IS the address does not repeat itself.
        assert_eq!(payer_line("me@x.com", Some("me@x.com"), true), "me@x.com");
        // The state still rides along, in the shape callers already read.
        assert_eq!(
            payer_line("work", Some("a@b.c"), false),
            "work (a@b.c, no login)"
        );
        assert_eq!(payer_line("work", None, false), "work (no login)");
    }

    /// Two pointers on purpose - `serve` decides who pays, `use` decides where
    /// sessions live - but Codex shows ONE field, so a session billed to `work`
    /// while its history piled up in `codex-main` read as though it were running
    /// as `work`. Its owner asked whether it had actually gone into that slot.
    #[test]
    fn the_home_is_named_only_when_it_differs_from_the_payer() {
        assert_eq!(home_note("work", Some("codex-main")), " - home: codex-main");
        assert_eq!(
            home_note("work", Some("work")),
            "",
            "nothing to disambiguate when they agree"
        );
        assert_eq!(home_note("work", None), "", "no pointer, nothing to say");
    }

    /// A Codex account can be a slot OR a saved snapshot, and the report used
    /// to walk slots only - so a machine that keeps its accounts as snapshots
    /// got no Codex section at all, and not a word saying why. Found on a real
    /// one: `swapdex ls` listed three Codex accounts and `swapdex quota`
    /// printed nothing about any of them.
    #[test]
    fn codex_accounts_are_gathered_from_slots_and_snapshots_alike() {
        let got = codex_account_sources(
            &[("live".into(), std::path::PathBuf::from("/slots/live"))],
            &["saved".into(), "live".into()],
        );
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"live"), "{names:?}");
        assert!(
            names.contains(&"saved"),
            "a snapshot is an account too: {names:?}"
        );
        // An account held both ways is one account, listed once - and the slot
        // is the live copy, so it wins.
        assert_eq!(names.iter().filter(|n| **n == "live").count(), 1);
        assert!(
            got.iter().any(|(n, src)| n == "live" && src.is_some()),
            "the slot keeps its directory: {got:?}"
        );
        assert!(
            got.iter().any(|(n, src)| n == "saved" && src.is_none()),
            "a snapshot has no directory to read: {got:?}"
        );
    }

    /// The status bar needs the payer's remaining quota without a network call.
    ///
    /// Going through the proxy costs the tool its own `rate_limits` block, so a
    /// status line that reads them prints "weekly N/A | 5h N/A" while swapdex
    /// holds a reading from a minute ago. That reading should be available
    /// instantly - a bar redraws constantly and cannot wait on a request.
    #[test]
    fn the_payer_quota_renders_from_cache_without_a_request() {
        assert_eq!(quota_brief(Some(17.0), Some(98.0)), "5h 83% | 7d 2%");
        // One window unknown: report the one that is known.
        assert_eq!(quota_brief(None, Some(50.0)), "7d 50%");
        assert_eq!(quota_brief(Some(0.0), None), "5h 100%");
        // Nothing measured: empty, so the bar can omit the segment entirely
        // rather than print a placeholder that looks like a reading.
        // Silence here is indistinguishable from a broken status bar - which is
        // exactly how it read when the numbers stopped appearing.
        assert_eq!(quota_brief(None, None), "usage unread");
    }

    /// The remedy must name the TOOL, or it sends the reader to the wrong one.
    ///
    /// A Codex account that could not serve was told to run `swapdex run
    /// codex-test`, and `run` defaults to Claude - so following the instruction
    /// launched Claude for a Codex profile. The advice has to carry the tool it
    /// is about.
    #[test]
    fn the_sign_in_remedy_names_the_tool() {
        assert_eq!(
            sign_in_remedy("codex-test", "codex"),
            "`swapdex run codex-test --tool codex` signs it in once"
        );
        // Claude is the default, so naming it would be noise.
        assert_eq!(
            sign_in_remedy("alpha", "claude-code"),
            "`swapdex run alpha` signs it in once"
        );
        assert_eq!(
            sign_in_remedy("g", "gemini"),
            "`swapdex run g --tool gemini` signs it in once"
        );
    }

    /// A name that does not match should show the names that do.
    ///
    /// A typo answered "no account named 'alicee' - `swapdex ui` lists them",
    /// sending the user to open another screen to read four words. The list is
    /// right there; and when one candidate is an obvious near-miss, saying so
    /// is the whole answer.
    #[test]
    fn a_wrong_name_is_answered_with_the_right_ones() {
        // Near-miss: name it, because that is almost certainly the intent.
        assert_eq!(
            unknown_account("alicee", &["alice", "bob"]),
            "no account named 'alicee' - did you mean 'alice'? (also: bob)"
        );
        // No near-miss: just list them.
        assert_eq!(
            unknown_account("zzz", &["alice", "bob"]),
            "no account named 'zzz' - you have: alice, bob"
        );
        // Nothing saved at all: say that, not an empty list.
        assert_eq!(
            unknown_account("alice", &[]),
            "no accounts saved yet - `swapdex add <name>` saves the login you are on"
        );
    }

    /// Switching should not need a second command to confirm it.
    ///
    /// `serve rnd` printed "turns -> rnd" and two lines of explanation, and
    /// said nothing about the account itself - so every switch was followed by
    /// `ls` to see whether it took, and by `usage` to see whether that account
    /// had any room. The confirmation belongs in the switch.
    #[test]
    fn a_switch_confirms_itself_with_the_account_it_moved_to() {
        // Identity and room both known: one line carries both.
        assert_eq!(
            switch_line("rnd", Some("rnd@x.com"), Some(68.0)),
            "now rnd (rnd@x.com) - 68% of the week left"
        );
        // Room unknown - never measured, or the window has not been read.
        // Say the identity and stay silent about what is not known.
        assert_eq!(
            switch_line("rnd", Some("rnd@x.com"), None),
            "now rnd (rnd@x.com)"
        );
        // A slot with no config to name it: the name is all there is.
        assert_eq!(
            switch_line("bureau", None, Some(12.0)),
            "now bureau - 12% of the week left"
        );
        assert_eq!(switch_line("bureau", None, None), "now bureau");
        // Spent: worth saying plainly rather than printing "0% left".
        assert_eq!(
            switch_line("kilo", Some("k@x.com"), Some(0.0)),
            "now kilo (k@x.com) - no week left"
        );
    }

    /// An account listed from its slot still shows whose it is.
    ///
    /// Identity was read from the saved snapshot only, so an account that
    /// exists as a slot and was never snapshotted had an empty name column -
    /// the row was there and switching worked, but there was no way to tell
    /// which login it was. The slot's own `.claude.json` says.
    #[test]
    fn a_slot_only_account_still_shows_its_email() {
        // Snapshot knows: that answer stands.
        assert_eq!(
            best_identity(Some("snap@x.com".into()), Some("slot@x.com".into())).as_deref(),
            Some("snap@x.com")
        );
        // Snapshot silent, slot knows: use the slot.
        assert_eq!(
            best_identity(None, Some("slot@x.com".into())).as_deref(),
            Some("slot@x.com")
        );
        // Neither knows: still nothing, rather than a guess.
        assert_eq!(best_identity(None, None), None);
    }

    /// Every switchable account needs a row, or a switch to it shows nothing.
    ///
    /// `ls` listed saved snapshots only. On a machine whose accounts live as
    /// SLOTS, `serve personal` moved the turns correctly and the list had no
    /// row for `personal` at all - so the mark saying who pays had nowhere to
    /// appear, and two of three switches looked like they did nothing.
    #[test]
    fn every_switchable_account_gets_a_row() {
        // Snapshots and slots are merged, and neither is listed twice.
        assert_eq!(
            listable(&["claude", "rnd", "work"], &["rnd", "personal", "bureau"]),
            vec!["bureau", "claude", "personal", "rnd", "work"]
        );
        // Slots only: still a full list.
        assert_eq!(listable(&[], &["personal"]), vec!["personal"]);
        // Snapshots only: unchanged from before.
        assert_eq!(listable(&["claude"], &[]), vec!["claude"]);
        assert!(listable(&[], &[]).is_empty());
    }

    /// `ls` marks the account Claude is signed in AS. When a proxy is paying
    /// with a different one, that mark is true and misleading at once: the
    /// owner switched to bureau, the proxy served every turn from bureau, and
    /// the list went on starring kilo because that is whose login the tool
    /// holds locally. Both facts are real; showing only one reads as the switch
    /// having failed.
    #[test]
    fn the_list_separates_who_is_signed_in_from_who_pays() {
        // Different accounts: both are named, and which is which is explicit.
        assert_eq!(
            payer_note(Some("kilo"), Some("bureau")).as_deref(),
            Some("bureau pays")
        );
        // The same account: nothing to disambiguate, so nothing is added.
        assert_eq!(payer_note(Some("kilo"), Some("kilo")), None);
        // No proxy paying: the login is the whole story.
        assert_eq!(payer_note(Some("kilo"), None), None);
        // Signed into nothing, but a proxy is paying - still worth saying.
        assert_eq!(
            payer_note(None, Some("bureau")).as_deref(),
            Some("bureau pays")
        );
    }

    /// Naming the stale tool was half the job: the reader still has to know
    /// what to DO. `add --update` re-saves a snapshot from a live login, which
    /// is no help when the login itself is what has lapsed - the tool has to be
    /// signed into first, and that is per-tool.
    ///
    /// It also has to say the account is still usable for its OTHER tools,
    /// because a lone marker beside an account reads as "this account is
    /// broken" when Claude and Codex are working perfectly well.
    #[test]
    fn a_stale_hint_says_what_to_do_per_tool_and_what_still_works() {
        let h = stale_hint(
            &["gemini", "antigravity"],
            &["claude-code", "codex"],
            &[("work", "gemini"), ("work", "antigravity")],
        );
        assert!(h.contains("gemini"), "{h}");
        assert!(h.contains("antigravity"), "{h}");
        // Re-saving alone is not offered as the fix: running the tool comes
        // first, because that is what can produce a fresh login. (It used to
        // assert that re-saving "cannot refresh a login that has already
        // lapsed" - true only if it HAS lapsed, which is the thing swapdex
        // cannot know and `status` is careful not to claim.)
        assert!(
            h.contains("run that tool once"),
            "signing the tool in is the first step: {h}"
        );
        let (run_at, save_at) = (
            h.find("run that tool once").unwrap(),
            h.find("swapdex add work --tool gemini --update")
                .expect("and re-saving that copy, by name and tool, is the second"),
        );
        assert!(run_at < save_at, "in that order: {h}");
        // And it says the account still serves its healthy tools.
        assert!(
            h.contains("claude-code") && h.contains("codex"),
            "must say what still works: {h}"
        );
    }

    /// The command must be one `add` accepts and that touches only the stale
    /// copy: Claude is `--tool claude` there, and leaving the flag out means
    /// every tool.
    #[test]
    fn the_resave_command_names_a_tool_add_accepts() {
        let h = stale_hint(&["claude-code"], &["codex"], &[("work", "claude-code")]);
        assert!(
            h.contains("`swapdex add work --tool claude --update`"),
            "{h}"
        );
    }

    /// Nothing stale, nothing said.
    #[test]
    fn no_stale_tool_means_no_hint() {
        assert!(stale_hint(&[], &["claude-code"], &[]).is_empty());
    }

    /// It says the token is dead; it only knows the copy is old.
    ///
    /// `status`, looking at the same account, hedges - "login is old; MAY
    /// re-prompt if its refresh token has expired" - and `profile_detail`'s own
    /// note says the refresh token "may have rotated". Only the line the user
    /// actually reads asserted the lapse as fact, next to a Codex login that was
    /// answering the server perfectly well, which reads as "this account is
    /// broken" about one that works.
    #[test]
    fn the_stale_hint_does_not_assert_a_lapse_it_cannot_know() {
        let h = stale_hint(&["g-cli"], &["codex"], &[]);
        assert!(h.contains("g-cli"), "{h}");
        assert!(
            h.contains("may"),
            "what is known is that the copy is old, not that the token is dead: {h}"
        );
        assert!(
            !h.contains("has already lapsed"),
            "a lapse swapdex has not established: {h}"
        );
        // The reassurance still has to be there: this is the line that stops an
        // old login from reading as a broken account.
        assert!(h.contains("still serves codex"), "{h}");
    }

    /// Every tool stale: there is nothing to reassure the reader about, and
    /// claiming otherwise would be the opposite failure.
    #[test]
    fn all_tools_stale_promises_nothing() {
        let h = stale_hint(&["gemini"], &[], &[("work", "gemini")]);
        assert!(h.contains("gemini"), "{h}");
        assert!(!h.contains("still"), "nothing is still working: {h}");
    }

    /// One tool going stale is not the account going stale. A profile holding
    /// four logins was marked `(stale)` whole because gemini had not been
    /// refreshed in 37 days, while the Codex login added minutes earlier
    /// answered the server perfectly well - so the row said "unusable" about an
    /// account that was working.
    #[test]
    fn a_stale_marker_names_the_tool_it_belongs_to() {
        assert_eq!(
            stale_marker(&[("claude-code", None), ("gemini", Some("stale"))]).as_deref(),
            Some("gemini stale"),
            "name the one that is stale, not the account"
        );
        // Several: named together, so the reader knows the whole extent.
        assert_eq!(
            stale_marker(&[("gemini", Some("stale")), ("codex", Some("expired"))]).as_deref(),
            Some("gemini stale, codex expired")
        );
        // Every tool stale IS the account being stale, and says so plainly.
        assert_eq!(
            stale_marker(&[("gemini", Some("stale")), ("codex", Some("stale"))]).as_deref(),
            Some("gemini stale, codex stale")
        );
        // Nothing wrong: nothing said.
        assert_eq!(stale_marker(&[("claude-code", None)]), None);
        assert_eq!(stale_marker(&[]), None);
    }

    #[test]
    fn the_codex_report_prints_a_balance_without_its_scale() {
        let a = crate::codex_usage::Account {
            email: None,
            plan: Some("pro".into()),
            limits: crate::codex_limits::Limits {
                short: None,
                long: None,
                observed_at: None,
            },
            scoped: vec![],
            credits: Some(crate::codex_usage::Credits {
                has_credits: true,
                unlimited: false,
                overage_limit_reached: false,
                balance: Some("62500.0000000000".into()),
            }),
            refused: None,
        };
        let out = codex_quota_lines(&a, 1_786_600_000).join("\n");
        assert!(out.contains("credits: 62500 - "), "{out}");
    }

    /// Everything the endpoint says that a one-line row has no room for: the
    /// per-model windows, the credit balance, and the refusal reason.
    #[test]
    fn the_codex_report_prints_what_a_row_cannot_hold() {
        let w = |pct: f64, mins: i64| crate::codex_limits::Window {
            used_pct: pct,
            window_minutes: mins,
            resets_at: Some(1_787_196_620),
        };
        let a = crate::codex_usage::Account {
            email: Some("someone@example.com".into()),
            plan: Some("pro".into()),
            limits: crate::codex_limits::Limits {
                short: Some(w(84.0, 10080)),
                long: None,
                observed_at: None,
            },
            scoped: vec![("GPT-5.3-Codex-Spark".into(), w(40.0, 10080))],
            credits: Some(crate::codex_usage::Credits {
                has_credits: false,
                unlimited: false,
                overage_limit_reached: false,
                balance: Some("0".into()),
            }),
            refused: Some("workspace_member_credits_depleted".into()),
        };
        let out = codex_quota_lines(&a, 1_786_600_000).join("\n");

        // The plan window, labelled by its LENGTH rather than by which field
        // carried it.
        assert!(out.contains("7d"), "{out}");
        assert!(!out.contains("5h"), "a window Codex did not send: {out}");
        // The per-model window, under the name the endpoint gave it.
        assert!(out.contains("GPT-5.3-Codex-Spark"), "{out}");
        // Every bar starts at one column, whatever the labels' lengths.
        let starts: Vec<_> = out
            .lines()
            .filter(|l| l.contains('\u{2593}') || l.contains('\u{2591}'))
            .map(|l| l.find(['\u{2593}', '\u{2591}']).unwrap())
            .collect();
        assert_eq!(starts.len(), 2, "{out}");
        assert_eq!(starts[0], starts[1], "bars must line up: {out}");
        // A balance of zero is a fact worth printing: it is the difference
        // between a full window being a pause and being the end.
        assert!(out.contains("no credits"), "{out}");
        // And who can clear the refusal.
        assert!(out.contains("its owner has to top them up"), "{out}");
    }

    /// Silence is not the same as good news. An account the endpoint said
    /// nothing about must not print a reassuring blank.
    #[test]
    fn a_codex_report_with_no_windows_says_so() {
        let a = crate::codex_usage::Account::default();
        let out = codex_quota_lines(&a, 1_786_600_000).join("\n");
        assert!(out.contains("no windows"), "{out}");
        // Nothing was said about credits, so nothing is claimed about them.
        assert!(!out.contains("credits"), "{out}");
    }

    /// Asking for an account and getting it are different things. The ask wins
    /// at first, so pressing Enter shows the choice immediately instead of
    /// lagging a turn behind. But when the proxy has SERVED someone else since
    /// the ask, the ask did not take - and a row that goes on naming it is
    /// telling the user their key worked when it did not.
    ///
    /// Seen on a real machine: `rnd` was asked for at 13:45, every turn after
    /// went to `bureau` because rnd refuses on overage, and the dashboard said
    /// `rnd active 95% left` for half an hour.
    #[test]
    fn reality_outranks_the_ask_once_the_proxy_has_acted_on_it() {
        let ask = || Some("rnd".to_string());
        let did = || Some("bureau".to_string());

        // Just asked, proxy has not served since: show the choice.
        assert_eq!(
            pick_active(ask(), did(), None, false).as_deref(),
            Some("rnd")
        );
        // The proxy served someone else AFTER the ask: that is what is happening.
        assert_eq!(
            pick_active(ask(), did(), None, true).as_deref(),
            Some("bureau")
        );
        // Agreement needs no adjudication.
        assert_eq!(
            pick_active(ask(), ask(), None, true).as_deref(),
            Some("rnd")
        );
        // Nobody asked: the proxy's own record is the only answer there is.
        assert_eq!(
            pick_active(None, did(), Some("x".into()), true).as_deref(),
            Some("bureau")
        );
        // From before sessions were moved to start elsewhere: it is out of date.
        assert_eq!(
            pick_active(None, did(), Some("x".into()), false).as_deref(),
            Some("x")
        );
        // Nothing anywhere: fall back to where sessions start.
        assert_eq!(
            pick_active(None, None, Some("x".into()), false).as_deref(),
            Some("x")
        );
    }

    /// "choose a again to try it" came with the usage reading and stayed for up to 45
    /// seconds after somebody had done that.
    #[test]
    fn the_hint_to_choose_again_goes_with_the_choice() {
        let root = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(root.path());
        let mut slots = crate::slots::Slots::open_for_update(&paths, "claude-code").unwrap();
        for name in ["a", "b"] {
            let slot = slots.create(name).unwrap();
            let login = r#"{"claudeAiOauth":{"accessToken":"AT","refreshToken":"RT",
                "expiresAt":9000000000000}}"#;
            std::fs::write(slot.config_dir.join(".credentials.json"), login).unwrap();
        }
        let hint = || {
            let rows = super::picker_rows(&paths).into_iter();
            let mut hints = rows.filter_map(|row| row.thwarted.map(|why| (row.name, why)));
            let hint = hints.next();
            assert!(hints.next().is_none());
            hint
        };
        let pause = || std::thread::sleep(std::time::Duration::from_millis(20));
        slots.set_serving("a").unwrap();
        let marker = crate::shim::proxy_marker_for(&paths, "claude-code");
        std::fs::write(marker, format!("{} 8787 test", std::process::id())).unwrap();
        assert_eq!(hint(), None);
        pause();
        let served = crate::proxy::serving_record_file(&paths, "claude-code");
        std::fs::write(served, "b").unwrap();
        let (name, why) = hint().unwrap();
        assert_eq!(name, "a");
        assert!(why.contains("turns moved to b - choose a again"), "{why}");
        pause();
        slots.set_serving("a").unwrap();
        assert_eq!(hint(), None);
    }

    /// And the divergence is stated, not merely resolved silently: the user
    /// asked for something and needs to know it is not happening, and why the
    /// screen names a different account than the one they picked.
    #[test]
    fn a_thwarted_ask_is_said_out_loud() {
        assert_eq!(
            unhonoured_ask(Some("work"), Some("home"), true, true).as_deref(),
            Some("asked for work, but turns moved to home - choose work again to try it")
        );
        // With its sign-in over, choosing it again would try nothing.
        assert_eq!(
            unhonoured_ask(Some("work"), Some("home"), true, false).as_deref(),
            Some("asked for work, but it has no login that works - turns are going to home")
        );
        // Honoured, or not yet acted on: nothing to say.
        assert_eq!(
            unhonoured_ask(Some("work"), Some("home"), false, true),
            None
        );
        assert_eq!(unhonoured_ask(Some("work"), Some("work"), true, true), None);
        assert_eq!(unhonoured_ask(None, Some("home"), true, true), None);
    }

    /// The endpoint says whose token this is; the local `id_token` says whose
    /// the home believes it is. When they disagree the LIVE answer is the true
    /// one, and the disagreement itself is the news - it is the shape of the
    /// identity mix-up where signing in as one account leaves another connected.
    #[test]
    fn a_live_identity_outranks_the_saved_one_and_a_mismatch_is_reported() {
        assert_eq!(
            codex_identity(Some("a@example.com"), Some("pro"), Some("a@example.com")),
            "a@example.com [pro]"
        );
        assert_eq!(
            codex_identity(
                Some("live@example.com"),
                Some("pro"),
                Some("saved@example.com")
            ),
            "live@example.com [pro] (saved as saved@example.com)"
        );

        // With no live answer the saved label stands, unqualified - it is all
        // there is, and marking it as suspect would be inventing a doubt.
        assert_eq!(
            codex_identity(None, None, Some("saved@example.com")),
            "saved@example.com"
        );

        // A live answer with no saved one to compare is not a mismatch.
        assert_eq!(
            codex_identity(Some("live@example.com"), None, None),
            "live@example.com"
        );

        // The plan is the column Codex rows have always left empty; the
        // endpoint is the only thing that has ever stated it.
        assert!(codex_identity(Some("a@example.com"), Some("pro"), None).ends_with("[pro]"));
    }

    /// A reading the proxy took carries the refusal and the credits it came
    /// with, not just the numbers. Dropping them left a row able to say an
    /// account was refusing and unable to say what would clear it.
    #[test]
    fn a_proxy_reading_brings_its_reason_and_its_credits_along() {
        let seen = crate::quota_cache::Entry {
            seven_d: Some(100.0),
            at: 1_786_590_000,
            on_credits: true,
            refused: Some("out of quota".into()),
            ..Default::default()
        };
        let (_, u) =
            codex_row("work", None, None, Some(seen), None, 1_786_600_000).expect("a reading");
        assert_eq!(u.note.as_deref(), Some("out of quota"));
        assert!(u.on_credits);
    }

    /// Three sources can answer, and between the two LOCAL ones the newer wins
    /// rather than a fixed rank. A reading the proxy took off a response is
    /// bound to the account that served the turn; a transcript is bound to the
    /// home. Both are honest, and the stale one is simply older.
    #[test]
    fn between_two_local_readings_the_newer_one_answers() {
        let w = |pct: f64| crate::codex_limits::Window {
            used_pct: pct,
            window_minutes: 10080,
            resets_at: Some(1_787_011_538),
        };
        let transcript = crate::codex_limits::Limits {
            short: Some(w(12.0)),
            long: None,
            observed_at: Some(1_786_500_000),
        };
        let seen_by_proxy = crate::quota_cache::Entry {
            seven_d: Some(55.0),
            seven_d_reset: Some(1_787_011_538),
            at: 1_786_590_000,
            ..Default::default()
        };
        let now = 1_786_600_000;

        // The proxy saw it more recently than the transcript was written.
        let (_, u) = codex_row(
            "work",
            None,
            None,
            Some(seen_by_proxy.clone()),
            Some(transcript),
            now,
        )
        .expect("a reading");
        assert_eq!(u.seven_d, Some(55.0));
        assert_eq!(u.observed_at, Some(1_786_590_000));

        // ... and when the transcript is the newer of the two, it answers.
        let older_proxy = crate::quota_cache::Entry {
            at: 1_786_400_000,
            ..seen_by_proxy.clone()
        };
        let (_, u) = codex_row(
            "work",
            None,
            None,
            Some(older_proxy.clone()),
            Some(transcript),
            now,
        )
        .expect("a reading");
        assert_eq!(u.seven_d, Some(12.0));

        // A proxy reading alone still answers - this is the source that works
        // for a home holding no transcripts while the machine is offline.
        let (_, u) = codex_row("work", None, None, Some(seen_by_proxy.clone()), None, now)
            .expect("a reading");
        assert_eq!(u.seven_d, Some(55.0));

        // The live endpoint outranks both, being taken just now.
        let live = crate::codex_usage::Account {
            limits: crate::codex_limits::Limits {
                short: Some(w(84.0)),
                long: None,
                observed_at: None,
            },
            ..Default::default()
        };
        let (_, u) = codex_row(
            "work",
            Some(&live),
            None,
            Some(seen_by_proxy.clone()),
            Some(transcript),
            now,
        )
        .expect("a reading");
        assert_eq!(u.seven_d, Some(84.0));
        assert_eq!(u.observed_at, Some(now));
    }

    /// A live answer from the account beats a transcript, and the transcript
    /// still answers when there is no live one. An account with neither is
    /// absent rather than shown at zero - zero is a number, and it would read
    /// as a full account sitting idle.
    #[test]
    fn a_live_reading_wins_over_a_transcript_and_a_transcript_over_nothing() {
        let w = |pct: f64| crate::codex_limits::Window {
            used_pct: pct,
            window_minutes: 10080,
            resets_at: Some(1_787_011_538),
        };
        let live = crate::codex_usage::Account {
            email: Some("someone@example.com".into()),
            limits: crate::codex_limits::Limits {
                short: Some(w(84.0)),
                long: None,
                observed_at: None,
            },
            ..Default::default()
        };
        let stale = crate::codex_limits::Limits {
            short: Some(w(12.0)),
            long: None,
            observed_at: Some(1_786_000_000),
        };
        let now = 1_786_600_000;

        let (who, u) =
            codex_row("work", Some(&live), None, None, Some(stale), now).expect("live answers");
        assert_eq!(who, "work");
        assert_eq!(u.seven_d, Some(84.0));
        // A live answer is stamped now, not left to inherit the transcript age.
        assert_eq!(u.observed_at, Some(now));

        let (_, u) =
            codex_row("work", None, None, None, Some(stale), now).expect("transcript answers");
        assert_eq!(u.seven_d, Some(12.0));
        assert_eq!(u.observed_at, Some(1_786_000_000));

        // The case this whole change exists for: a home with no transcripts at
        // all, whose account can still answer for itself.
        let (_, u) =
            codex_row("work", Some(&live), None, None, None, now).expect("live alone answers");
        assert_eq!(u.seven_d, Some(84.0));

        assert!(codex_row("work", None, None, None, None, now).is_none());
    }

    /// A Codex reading is keyed by the home it was read from, and by nothing
    /// else. The previous version captioned it with whoever the switch timeline
    /// said was paying, which put a reading on an account holding no transcripts
    /// while the one holding every transcript showed none. Passing the home as the
    /// only argument is what makes that impossible to reintroduce here. A live
    /// reading from `codex_usage` names its own account and needs no such care;
    /// it comes through here only to share one shape with the transcript path.
    #[test]
    fn a_codex_reading_is_keyed_by_the_home_it_came_from() {
        let l = crate::codex_limits::Limits {
            short: None,
            long: Some(crate::codex_limits::Window {
                used_pct: 45.0,
                window_minutes: 10080,
                resets_at: Some(1_787_011_538),
            }),
            observed_at: Some(1_786_600_000),
        };
        let (who, u) = codex_usage_row("codex-main", &l);
        assert_eq!(who, "codex-main");
        // A weekly-only reading fills the weekly column and leaves 5h empty,
        // rather than being forced into the session slot.
        assert_eq!(u.seven_d, Some(45.0));
        assert_eq!(u.five_h, None);
        assert_eq!(u.seven_d_reset, Some(1_787_011_538));
    }

    const BARE: &str = "Claude Code-credentials";

    // The real-world multi-profile layout (one user, three CLAUDE_CONFIG_DIR
    // profiles): bare + two suffixed items, all LIVE logins.
    fn three_profiles() -> Vec<String> {
        s(&[
            BARE,
            "Claude Code-credentials-5953ba74",
            "Claude Code-credentials-feeb5ea6",
        ])
    }

    #[test]
    fn keychain_verdict_silent_when_no_item() {
        assert!(
            keychain_verdict(&[], Some(BARE), BARE).is_none(),
            "nothing to report if Claude has no Keychain item"
        );
    }

    #[test]
    fn keychain_verdict_manages_own_env_profile_among_aliased_siblings() {
        // No env -> swapdex manages the bare item; the suffixed items are
        // OTHER profiles (claude-work aliases) and must be called that - not
        // "stale strays" to delete.
        let (ok, msg) = keychain_verdict(&three_profiles(), Some(BARE), BARE).unwrap();
        assert!(ok, "coexisting aliased profiles are healthy: {msg}");
        assert!(msg.contains("other CLAUDE_CONFIG_DIR profiles"), "{msg}");
        assert!(msg.contains("never touches"), "{msg}");
    }

    #[test]
    fn keychain_verdict_single_profile_is_plain_ok() {
        let (ok, msg) = keychain_verdict(&s(&[BARE]), Some(BARE), BARE).unwrap();
        assert!(ok);
        assert!(msg.contains("managing this environment's profile"), "{msg}");
    }

    // Device-code login policy: on by default, SWAPDEX_CODEX_LOGIN=browser opts
    // out. (That the flag actually reaches `codex login` is the argv test below.)
    #[test]
    fn device_auth_policy() {
        use super::codex_device_auth;
        assert!(codex_device_auth(false), "device-auth by default");
        assert!(!codex_device_auth(true), "opt-out -> browser flow");
    }

    // #4: a restore whose apply FAILS must not strand the requested backup. The
    // outgoing login is backed up only AFTER apply succeeds; otherwise it becomes
    // the newest backup and a retry sees it as "already active", never restoring
    // the target we were asked for.
    #[test]
    fn failed_restore_keeps_the_requested_backup_newest() {
        use crate::adapters::claude::Claude;
        use crate::adapters::AuthTool;
        use crate::paths::Paths;
        use crate::store::Store;

        fn seed(p: &Paths, uuid: &str, email: &str) {
            std::fs::create_dir_all(p.claude_credentials().parent().unwrap()).unwrap();
            std::fs::write(
                p.claude_credentials(),
                serde_json::to_vec(&serde_json::json!({"claudeAiOauth": {
                    "accessToken": "AT", "refreshToken": "RT", "expiresAt": 9999999999999i64,
                    "scopes": ["x"], "subscriptionType": "max", "rateLimitTier": "default"}}))
                .unwrap(),
            )
            .unwrap();
            std::fs::write(
                p.claude_config_json(),
                serde_json::to_vec(&serde_json::json!({
                    "oauthAccount": {"accountUuid": uuid, "emailAddress": email}}))
                .unwrap(),
            )
            .unwrap();
        }

        // Backup A (the target) lives in the LIVE machine's store.
        let liveroot = tempfile::tempdir().unwrap();
        let plive = Paths::rooted(liveroot.path());
        let aroot = tempfile::tempdir().unwrap();
        let pa = Paths::rooted(aroot.path());
        seed(&pa, "uuid-A", "a@x.com");
        let snap_a = Claude.capture(&pa).unwrap();
        let store = Store::open(&plive).unwrap();
        store.backup(&snap_a).unwrap();

        // The live login is B (a different account).
        seed(&plive, "uuid-B", "b@y.com");

        // Force apply(A) to fail. Planting a directory at the atomic temp path
        // used to work, but that path now carries a pid and a counter so two
        // writers cannot collide - a test that knows the temp name is testing
        // the name. Make the DESTINATION unwritable, which is the condition
        // this test is actually about.
        let cfg = plive.claude_config_json();
        std::fs::remove_file(&cfg).ok();
        std::fs::create_dir(&cfg).unwrap();

        assert!(
            super::restore(&plive, None, false).is_err(),
            "apply must fail (planted temp dir)"
        );

        // A must still be the NEWEST backup: B was never promoted, so a retry
        // restores A instead of hitting "already active".
        let (_stamp, newest) = store.load_backup("claude-code").unwrap().unwrap();
        assert_eq!(
            super::snapshot_account_id(&newest, "claude-code").as_deref(),
            Some("uuid-A"),
            "a failed restore must not strand A by making B the newest backup"
        );
    }

    #[test]
    fn keychain_verdict_flags_refused_ambiguity() {
        // The derived item does not exist and several profiles are present:
        // resolution refuses to guess (target None) and doctor explains.
        let found = s(&[
            "Claude Code-credentials-5953ba74",
            "Claude Code-credentials-feeb5ea6",
        ]);
        let (ok, msg) = keychain_verdict(&found, None, BARE).unwrap();
        assert!(!ok, "refused ambiguity is a finding");
        assert!(msg.contains("refuses to guess"), "{msg}");
        assert!(msg.contains("CLAUDE_CONFIG_DIR"), "{msg}");
        assert!(msg.contains(BARE), "names the missing derived item: {msg}");
    }

    #[test]
    fn keychain_verdict_single_item_fallback_is_ok_with_note() {
        // Alias-only setup: env derives bare (missing), the only login is a
        // suffixed item - swapdex manages it, with a pointer to the env.
        let (ok, msg) = keychain_verdict(
            &s(&["Claude Code-credentials-5953ba74"]),
            Some("Claude Code-credentials-5953ba74"),
            BARE,
        )
        .unwrap();
        assert!(ok, "managing the only existing login works: {msg}");
        assert!(msg.contains("only"), "{msg}");
        assert!(msg.contains("CLAUDE_CONFIG_DIR"), "{msg}");
    }

    #[test]
    fn keychain_verdict_flags_target_not_in_found() {
        // Defensive: the two keychain reads disagreed.
        let (ok, msg) =
            keychain_verdict(&s(&["Claude Code-credentials-5953ba74"]), Some(BARE), BARE).unwrap();
        assert!(!ok);
        assert!(msg.contains("re-run"), "{msg}");
    }
}

#[cfg(test)]
mod short_absence_tests {
    use super::*;

    /// An empty short status must say which kind of nothing it is.
    ///
    /// `short_line` returns None both when no tool is signed in and when the
    /// logins cannot be read from this shell, and the caller printed a blank
    /// line for both. A locked macOS Keychain over SSH produces the second, and
    /// reading that as the first is exactly how a working account gets reported
    /// as signed out.
    #[test]
    fn an_empty_short_status_distinguishes_unreadable_from_signed_out() {
        assert_eq!(absence_reason(true), "logins unreadable from this shell");
        assert_eq!(absence_reason(false), "not signed in to any tool");
    }
}

#[cfg(test)]
mod bar_age_tests {
    use super::*;

    /// The status bar must not present an old number as the current one.
    ///
    /// The bar reads the cache, which carries the moment each number was taken,
    /// and threw that away. An account read before its window filled showed
    /// "5h 100%" for hours - the same shape as the reading that made a spent
    /// account look fine. The bar refreshes about once a minute, so anything
    /// past ten minutes means the readings stopped arriving, which is the one
    /// thing worth a few characters.
    #[test]
    fn the_bar_marks_a_number_that_stopped_being_refreshed() {
        // An account with plenty left is re-read every 15 minutes BY DESIGN, so
        // a flat ten-minute threshold flagged it during normal operation - a
        // warning that appears when nothing is wrong is one the reader learns
        // to skip. Late means late for THIS account's own schedule.
        let roomy = 900; // >50% headroom: read every 15 minutes
        assert_eq!(
            bar_age(840, roomy),
            None,
            "14m old on a 15m schedule is fine"
        );
        assert_eq!(bar_age(1_799, roomy), None);
        assert_eq!(bar_age(1_800, roomy), Some(" · 30m old".to_string()));

        // A spent account is re-read every minute, but never nag before ten.
        let tight = 60;
        assert_eq!(bar_age(300, tight), None);
        assert_eq!(bar_age(599, tight), None);
        assert_eq!(bar_age(600, tight), Some(" · 10m old".to_string()));
        assert_eq!(bar_age(9_000, tight), Some(" · 2h old".to_string()));
    }

    #[test]
    fn status_says_a_codex_login_has_lapsed_and_stays_quiet_for_claude() {
        let hour_ago = now_ms() - 3_600_000;
        let long_ago = now_ms() - 40 * 86_400 * 1000;

        // Codex: ten-day token, renewed only when Codex runs. An hour past its
        // deadline is not noise - it is why turns are failing.
        assert!(
            expiry_note(Some(hour_ago), "codex").contains("login expired"),
            "{}",
            expiry_note(Some(hour_ago), "codex")
        );
        assert_eq!(expiry_note(Some(now_ms() + 86_400_000), "codex"), "");
        assert_eq!(expiry_note(None, "codex"), "", "unknown is not expired");

        // Claude: hourly token the tool refreshes silently, so the same hour
        // must stay quiet - only a snapshot old enough to have a dead REFRESH
        // token is worth a word.
        assert_eq!(expiry_note(Some(hour_ago), "claude-code"), "");
        assert!(expiry_note(Some(long_ago), "claude-code").contains("login is old"));
    }

    #[test]
    fn a_lapsed_codex_login_is_not_reported_as_a_rejected_account() {
        use crate::codex_usage::Fetch;
        // Four slots on two machines were in exactly this state: the token had
        // simply run out - Codex renews it when Codex runs, and nobody had run
        // it - and `quota` called every one of them "token rejected".
        let lapsed = codex_no_number(&Fetch::Unauthorized, "work", true, CodexSource::Slot);
        assert!(lapsed.contains("login expired"), "{lapsed}");
        assert!(
            lapsed.contains("swapdex run work --tool codex"),
            "and names the remedy: {lapsed}"
        );

        // A 401 on a token that has NOT expired is a different fact, and the
        // endpoint's own word is the honest one for it.
        assert_eq!(
            codex_no_number(&Fetch::Unauthorized, "work", false, CodexSource::Slot),
            "token rejected"
        );
        // Everything else is untouched by the deadline either way.
        for expired in [true, false] {
            assert_eq!(
                codex_no_number(&Fetch::Throttled, "work", expired, CodexSource::Slot),
                "usage endpoint throttled"
            );
        }
    }

    /// Every tool records its last refresh somewhere different, and one reader
    /// now answers for all four. A field name that drifts in any one of them
    /// silently turns that tool's staleness off - in `ls` AND in the note the
    /// switch prints, since both read through here.
    #[test]
    fn every_tool_reports_when_its_snapshot_was_last_refreshed() {
        use crate::adapters::Snapshot;
        use crate::secret::Secret;
        let now = now_ms() / 1000;
        let old_secs = now - 60 * 86400;
        let old_ms = old_secs * 1000;
        let stamp = |secs: i64| crate::refresh::rfc3339_utc(secs);
        let snap = |tool: &'static str, part: &str, body: String| Snapshot {
            tool,
            blobs: vec![(part.into(), Secret::new(body.into_bytes()))],
        };

        let cases = [
            snap(
                "claude-code",
                "credentials",
                format!(r#"{{"claudeAiOauth":{{"expiresAt":{old_ms}}}}}"#),
            ),
            snap(
                "codex",
                "auth",
                format!(r#"{{"last_refresh":"{}"}}"#, stamp(old_secs)),
            ),
            snap("gemini", "oauth", format!(r#"{{"expiry_date":{old_ms}}}"#)),
            snap(
                "antigravity",
                "token",
                format!(r#"{{"token":{{"expiry":"{}"}}}}"#, stamp(old_secs)),
            ),
        ];
        for c in &cases {
            let read = snapshot_refreshed_at(c, c.tool)
                .unwrap_or_else(|| panic!("{} reports its refresh time", c.tool));
            assert!(
                (read - old_secs).abs() <= 1,
                "{}: read {read}, expected {old_secs}",
                c.tool
            );
            assert!(snapshot_is_stale(c, c.tool), "{} is 60 days old", c.tool);
        }

        // A snapshot refreshed today is not stale for any of them - the note
        // exists because an access token lapsing hourly is not news.
        let fresh_ms = now * 1000;
        let fresh = [
            snap(
                "claude-code",
                "credentials",
                format!(r#"{{"claudeAiOauth":{{"expiresAt":{fresh_ms}}}}}"#),
            ),
            snap(
                "codex",
                "auth",
                format!(r#"{{"last_refresh":"{}"}}"#, stamp(now)),
            ),
            snap(
                "gemini",
                "oauth",
                format!(r#"{{"expiry_date":{fresh_ms}}}"#),
            ),
            snap(
                "antigravity",
                "token",
                format!(r#"{{"token":{{"expiry":"{}"}}}}"#, stamp(now)),
            ),
        ];
        for c in &fresh {
            assert!(!snapshot_is_stale(c, c.tool), "{} is current", c.tool);
        }
    }

    /// A saved copy is not the account, and `quota` said it was.
    ///
    /// Found on a real machine: `codex-main` printed "7d 100% left" and the row
    /// under it, `codex`, printed "token rejected" - the SAME login, one live
    /// and one a 42-day-old copy. The copy is the only thing that lapsed.
    #[test]
    fn a_stale_copy_of_a_live_login_does_not_report_that_login_as_rejected() {
        use crate::codex_usage::Fetch;
        let twin = codex_no_number(
            &Fetch::Unauthorized,
            "codex",
            true,
            CodexSource::Snapshot {
                twin: Some("codex-main"),
            },
        );
        assert!(
            twin.contains("codex-main"),
            "it names the account that answered: {twin}"
        );
        assert!(
            !twin.starts_with("token rejected"),
            "and does not lead with the account being rejected: {twin}"
        );
        // `swapdex run` on a name with no slot builds an EMPTY one and asks for
        // a fresh sign-in, so it must not be offered as the way to renew a copy.
        assert!(
            !twin.contains("swapdex run"),
            "a copy is not renewed by running it: {twin}"
        );
    }

    /// A copy with no live twin still must not be told to run a slot it has not
    /// got. The Claude half of this same command has always said "snapshot"; the
    /// Codex half sent every stale copy to `swapdex run`.
    #[test]
    fn a_stale_copy_with_no_live_twin_is_told_how_a_copy_is_actually_refreshed() {
        use crate::codex_usage::Fetch;
        let lone = codex_no_number(
            &Fetch::Unauthorized,
            "old",
            true,
            CodexSource::Snapshot { twin: None },
        );
        assert!(lone.contains("expired"), "{lone}");
        assert!(
            lone.contains("swapdex add old --tool codex --update"),
            "a copy is refreshed by capturing it again: {lone}"
        );
        assert!(
            !lone.contains("swapdex run"),
            "and not by running a slot that does not exist: {lone}"
        );
    }

    /// The wiring the bug lived in: the deadline was read from the slot
    /// DIRECTORY, so a snapshot - which has none - could never be seen to have
    /// expired at all, and the source that goes stale by design was the one
    /// source that could not say so.
    #[test]
    fn a_saved_copy_can_be_seen_to_have_expired() {
        use crate::proxy::codex::{auth_token_expired, Auth};
        let now = 1_788_743_000i64;
        let jwt = |exp: i64| {
            use base64::Engine;
            let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
            format!(
                "{}.{}.sig",
                b64(b"{\"alg\":\"none\"}"),
                b64(format!("{{\"exp\":{exp}}}").as_bytes())
            )
        };
        let auth = |exp: i64| Auth {
            token: crate::secret::Secret::new(jwt(exp).into_bytes()),
            account_id: "acct".into(),
        };
        assert!(auth_token_expired(&auth(now - 1), now), "a lapsed copy");
        assert!(!auth_token_expired(&auth(now + 3600), now), "a live one");
        // Unknown is never "expired": swapdex must not condemn a login on a
        // deadline it could not read.
        assert!(!auth_token_expired(
            &Auth {
                token: crate::secret::Secret::new(b"not-a-jwt".to_vec()),
                account_id: "acct".into(),
            },
            now
        ));
    }

    /// The same wiring at the call site: a saved copy has no directory, and the
    /// row must still learn both that it lapsed and whose account it copies.
    #[test]
    fn a_row_with_no_slot_directory_still_gets_its_deadline_and_its_twin() {
        use crate::proxy::codex::Auth;
        let now = 1_788_743_000i64;
        let lapsed = |acct: &str| {
            use base64::Engine;
            let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
            Auth {
                token: crate::secret::Secret::new(
                    format!(
                        "{}.{}.sig",
                        b64(b"{\"alg\":\"none\"}"),
                        b64(format!("{{\"exp\":{}}}", now - 1).as_bytes())
                    )
                    .into_bytes(),
                ),
                account_id: acct.into(),
            }
        };
        let healthy = std::collections::BTreeMap::from([("acct-a", "codex-main")]);

        let (expired, src) = codex_row_source(None, &lapsed("acct-a"), "codex", &healthy, now);
        assert!(
            expired,
            "a saved copy has no directory but does have a deadline"
        );
        assert!(
            matches!(
                src,
                CodexSource::Snapshot {
                    twin: Some("codex-main")
                }
            ),
            "and it is a copy of the login that answered"
        );

        // A copy of an account nothing else here holds has no twin to name.
        let (_, lone) = codex_row_source(None, &lapsed("acct-b"), "old", &healthy, now);
        assert!(matches!(lone, CodexSource::Snapshot { twin: None }));

        // A row is never its own twin - that would tell the reader this account
        // is a copy of itself.
        let self_named = std::collections::BTreeMap::from([("acct-a", "codex")]);
        let (_, own) = codex_row_source(None, &lapsed("acct-a"), "codex", &self_named, now);
        assert!(matches!(own, CodexSource::Snapshot { twin: None }));

        // A slot is still a slot: it is the copy Codex itself renews.
        let (_, slot) = codex_row_source(
            Some(std::path::Path::new("/nonexistent")),
            &lapsed("acct-a"),
            "work",
            &healthy,
            now,
        );
        assert!(matches!(slot, CodexSource::Slot));
    }

    #[test]
    fn a_rejected_token_replaces_the_number_it_can_no_longer_refresh() {
        let now = 1_788_743_000i64;
        let read = crate::quota_cache::Entry {
            seven_d: Some(5.0),
            at: now - 6300,
            ..Default::default()
        };
        // Before: a number the reader cannot act on, and an age that will grow.
        assert_eq!(cached_brief(&read, now), "7d 95% \u{b7} 1h old");

        let rejected = crate::quota_cache::Entry {
            token_rejected_at: Some(now - 60),
            ..read.clone()
        };
        assert_eq!(cached_brief(&rejected, now), "token rejected");

        // A reading taken AFTER the rejection wins - the token started working.
        let recovered = crate::quota_cache::Entry {
            at: now - 30,
            token_rejected_at: Some(now - 60),
            ..read.clone()
        };
        assert_eq!(cached_brief(&recovered, now), "7d 95%");
    }
}

#[cfg(test)]
mod throttled_note_tests {
    use super::*;

    /// A throttled endpoint is not a verdict on the account - in either direction.
    ///
    /// `quota.rs` already guards this on the way in: a 429 is classified as the
    /// ENDPOINT being busy, with a test named for it. The line printed on the
    /// way out then said "the account is fine", which is the same mistake
    /// mirrored - avoiding a false alarm by making a false reassurance. A real
    /// account that was spent and refusing every turn showed exactly this line.
    #[test]
    fn a_throttled_read_claims_nothing_about_the_account() {
        let n = throttled_note();
        assert!(
            !n.contains("account is fine"),
            "a declined read is not evidence the account is healthy: {n}"
        );
        assert!(
            n.contains("no reading"),
            "say what actually happened - there is no reading: {n}"
        );
        assert!(
            n.contains("try again"),
            "the remedy still belongs here: {n}"
        );
    }
}

#[cfg(test)]
mod install_verdict_tests {
    use super::*;

    /// Installing a service that cannot start is not a successful install.
    ///
    /// `service install` wrote the unit and announced "it starts at login, comes
    /// back if it stops" without ever checking that it had. On a Mac whose
    /// launchd context cannot open the Keychain, the proxy refuses to run - by
    /// design, because it would forward the user's own login and never say so -
    /// so the unit failed every start while swapdex reported it as installed.
    /// The only proxy on that machine was one somebody had started by hand,
    /// which is why it also never picked up an upgrade.
    #[test]
    fn an_install_that_never_came_up_is_reported_as_a_failure() {
        let (ok, msg) = install_verdict(true, false, None, LOG, "claude-code");
        assert!(ok, "it came up: {msg}");
        assert!(msg.contains("running"), "say it is running: {msg}");

        let (ok, msg) = install_verdict(false, false, None, LOG, "claude-code");
        assert!(
            !ok,
            "a service that did not start is not installed successfully"
        );
        assert!(
            msg.contains("did not start"),
            "say plainly that it did not start: {msg}"
        );
        assert!(msg.contains(LOG), "say where its reason is: {msg}");
        assert!(
            !msg.to_lowercase().contains("keychain"),
            "nothing says it was the Keychain: {msg}"
        );
        assert!(
            msg.contains("swapdex proxy --ensure"),
            "give the way that does work: {msg}"
        );
    }

    const LOG: &str = "~/Library/Application Support/swapdex/logs";

    /// What the proxy recorded is the reason given.
    ///
    /// On a Mac whose only Claude login had ended, the proxy refused with "no
    /// account has a readable login" while `service install` blamed the
    /// Keychain and sent the user to start it from a terminal, which fails the
    /// same way (#194).
    #[test]
    fn the_proxys_own_refusal_is_the_reason_given() {
        let no_login = crate::proxy::creds::startup_refusal(
            &[Err(crate::proxy::creds::TokenUnavailable::NoLogin)],
            true,
        )
        .unwrap();
        let (ok, msg) = install_verdict(false, false, Some(&no_login), LOG, "claude-code");
        assert!(!ok, "it is not serving: {msg}");
        assert!(msg.contains("swapdex run"), "the remedy it recorded: {msg}");
        assert!(
            !msg.to_lowercase().contains("keychain"),
            "the Keychain is not the reason here: {msg}"
        );

        let locked = crate::proxy::creds::startup_refusal(
            &[Err(crate::proxy::creds::TokenUnavailable::KeychainLocked)],
            true,
        )
        .unwrap();
        let (_, msg) = install_verdict(false, false, Some(&locked), LOG, "claude-code");
        assert!(msg.contains("Keychain"), "when it is, say so: {msg}");
    }

    /// When launchd says macOS refused the binary, that is the reason.
    ///
    /// After an upgrade on a Mac, both `service install` runs said the proxy
    /// did not start and blamed the Keychain. launchd had recorded
    /// OS_REASON_CODESIGNING: macOS refused the first start of the new binary,
    /// and the proxy came up on launchd's next try (#189).
    #[test]
    fn a_codesigning_refusal_is_not_blamed_on_the_keychain() {
        let (ok, msg) = install_verdict(false, true, None, LOG, "codex");
        assert!(!ok, "it is not up: {msg}");
        assert!(
            !msg.to_lowercase().contains("keychain"),
            "the Keychain is not the reason here: {msg}"
        );
        assert!(
            msg.contains("OS_REASON_CODESIGNING"),
            "name what launchd recorded: {msg}"
        );
        assert!(
            msg.contains("swapdex service status"),
            "say how to see when it is up: {msg}"
        );
        // Up is up, whatever launchd recorded before.
        let (ok, _) = install_verdict(true, true, None, LOG, "codex");
        assert!(ok);
    }

    /// The wait has to outlast launchd's throttle on macOS: the refused first
    /// start is retried only once 10 s have passed, and a 4 s wait called a
    /// proxy that came up at 10 s a failure (#189).
    #[test]
    fn the_macos_wait_outlasts_the_launchd_throttle() {
        assert!(install_wait(true) > LAUNCHD_THROTTLE);
    }

    const MS: std::time::Duration = std::time::Duration::from_millis(1);

    /// A clock that moves only when the loop pauses, so that what it does at
    /// which time does not depend on how busy the machine is.
    fn clock() -> impl FnMut(std::time::Duration) -> std::time::Duration {
        let mut now = std::time::Duration::ZERO;
        move |pause| {
            now += pause;
            now
        }
    }

    /// A refused first start, then the retry: the note comes once, launchd is
    /// asked once while waiting, and the proxy counts as up.
    #[test]
    fn a_refused_first_start_is_waited_out() {
        let mut polls = 0;
        let mut asked = 0;
        let mut notes = 0;
        let (came_up, refused) = wait_for_install(
            MS * 2000,
            MS,
            MS * 5,
            clock(),
            || {
                polls += 1;
                polls > 40
            },
            || {
                asked += 1;
                true
            },
            || notes += 1,
        );
        assert!(came_up);
        assert!(!refused, "up is not refused");
        assert_eq!(notes, 1, "say it once");
        assert_eq!(asked, 1, "ask launchd once while waiting, not every poll");
    }

    #[test]
    fn a_proxy_that_never_comes_up_reports_the_refusal() {
        let mut notes = 0;
        let (came_up, refused) = wait_for_install(
            MS * 30,
            MS,
            MS * 5,
            clock(),
            || false,
            || true,
            || notes += 1,
        );
        assert!(!came_up);
        assert!(refused);
        assert_eq!(notes, 1);

        let mut notes = 0;
        let (came_up, refused) = wait_for_install(
            MS * 30,
            MS,
            MS * 5,
            clock(),
            || false,
            || false,
            || notes += 1,
        );
        assert!(!came_up);
        assert!(!refused, "nothing refused it");
        assert_eq!(notes, 0, "no note without a refusal");
    }

    /// A proxy that is up at once costs no launchctl call.
    #[test]
    fn an_immediate_start_asks_launchd_nothing() {
        let mut asked = 0;
        let (came_up, _) = wait_for_install(
            MS * 30,
            MS,
            MS * 5,
            clock(),
            || true,
            || {
                asked += 1;
                false
            },
            || {},
        );
        assert!(came_up);
        assert_eq!(asked, 0);
    }
}

#[cfg(test)]
mod serving_reach_tests {
    use super::*;

    /// A tool with accounts but no proxy must say switching cannot reach a
    /// running session.
    ///
    /// swapdex reported the Codex login, listed three Codex accounts, and never
    /// mentioned that nothing was carrying Codex traffic - no proxy, no pinned
    /// address. A session opened believing swapdex was "on" for it was talking
    /// straight to the vendor, and switching accounts changed nothing it could
    /// see. Not a fault, but a fact the tool alone knows and did not say.
    #[test]
    fn a_tool_with_no_proxy_says_what_switching_can_and_cannot_do() {
        let served = serving_reach(true, 3).expect("a tool with accounts has something to say");
        assert!(
            served.contains("running session"),
            "say a running session can be moved: {served}"
        );

        let unserved = serving_reach(false, 3).unwrap();
        assert!(
            unserved.to_lowercase().contains("next session"),
            "say when a switch takes effect: {unserved}"
        );
        assert!(
            !unserved.to_lowercase().contains("problem"),
            "not having a proxy is a choice, not a fault: {unserved}"
        );

        // Nothing to say about a tool with no accounts at all.
        assert_eq!(serving_reach(false, 0), None);
    }
}

#[cfg(test)]
mod codex_snapshot_rows_tests {
    use super::*;

    /// A Codex account with no slot still has usage to show.
    ///
    /// The dashboard built its Codex rows by walking the slot registry, so an
    /// account that lives only as a saved snapshot was never asked about and its
    /// windows sat empty. `swapdex quota` reads exactly that case through
    /// `snapshot_codex_auth` and prints real numbers - so the two commands gave
    /// different answers about the same account, and the one people look at was
    /// the one that said nothing.
    #[test]
    fn codex_accounts_without_a_slot_are_still_asked_about() {
        let slots = ["youdie".to_string()];
        let store = ["work".to_string(), "youdie".to_string(), "kilo".to_string()];
        let mut missing = codex_names_without_a_slot(&store, &slots);
        missing.sort();
        assert_eq!(
            missing,
            vec!["kilo".to_string(), "work".to_string()],
            "every stored Codex account that has no slot"
        );
        // Nothing to add when the registry already covers them.
        assert!(codex_names_without_a_slot(&slots, &slots).is_empty());
    }

    /// A name is unique only WITHIN a tool, and a second row under it shadows
    /// the first.
    ///
    /// `kilo` holds both a Claude and a Codex login. Adding the snapshot-only
    /// Codex rows without checking put a second `kilo` in the list, and the
    /// lookup by name found the Codex windows where the Claude ones belonged -
    /// its 5h went blank and its 7d showed the Codex account's number. Shipped
    /// and caught on the dashboard within minutes.
    #[test]
    fn a_name_already_shown_is_not_given_a_second_row() {
        let already = ["kilo".to_string(), "rnd".to_string()];
        let stored = ["kilo".to_string(), "work".to_string()];
        let add: Vec<String> = codex_names_without_a_slot(&stored, &[])
            .into_iter()
            .filter(|n| !already.contains(n))
            .collect();
        assert_eq!(
            add,
            vec!["work".to_string()],
            "only the account that has no row yet"
        );
    }
}

#[cfg(test)]
mod cached_quota_tools_tests {
    use super::*;

    /// The first frame must read every tool's cache, not just Claude's.
    ///
    /// The dashboard fills its first frame from `cached_quota`, which called
    /// `quota_cache::load` - hardcoded to claude-code. So a remembered Codex
    /// reading was written and never read back: those rows stayed empty until a
    /// live network read returned, which is the whole delay. Dropping the
    /// "checking..." note made the wait quieter, not shorter.
    #[test]
    fn the_first_frame_reads_a_cache_per_tool() {
        let tools = cached_quota_tools();
        assert!(
            tools.contains(&CLAUDE_TOOL),
            "claude was always read: {tools:?}"
        );
        assert!(
            tools.contains(&CODEX_TOOL),
            "a remembered reading has to be read back too: {tools:?}"
        );
    }
}

#[cfg(test)]
mod slot_capture_tests {

    fn write_credentials(dir: &std::path::Path, who: &str) {
        std::fs::create_dir_all(dir).unwrap();
        let value = serde_json::json!({
            "claudeAiOauth": {
                "accessToken": format!("AT-{who}"),
                "refreshToken": "RT",
                "expiresAt": 9999999999999i64
            }
        });
        std::fs::write(dir.join(".credentials.json"), value.to_string()).unwrap();
    }

    /// Capturing from a slot must read THAT slot, never the default home.
    ///
    /// This is the check that could not be written before: a SWAPDEX_ROOT
    /// fixture ignores the environment variables the real resolver honours, so
    /// pointing a capture at a slot through the environment was unverifiable -
    /// and an unverified capture files whoever happens to be live under someone
    /// else's name. Pointing the Paths directly is testable.
    #[test]
    fn a_slot_capture_reads_the_slot_not_the_default_home() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let paths = crate::paths::Paths::rooted(root);
        write_credentials(paths.claude_dir(), "DEFAULT");
        std::fs::write(
            paths.claude_config_json(),
            serde_json::json!({
                "oauthAccount": {
                    "accountUuid": "UUID-DEFAULT",
                    "emailAddress": "default@example.com"
                }
            })
            .to_string(),
        )
        .unwrap();
        let slot = root.join("slotdir");
        write_credentials(&slot, "SLOT");
        std::fs::write(
            slot.join(".claude.json"),
            serde_json::json!({
                "oauthAccount": {
                    "accountUuid": "UUID-SLOT",
                    "emailAddress": "slot@example.com"
                }
            })
            .to_string(),
        )
        .unwrap();

        let at = paths.with_tool_dir("claude-code", &slot);
        let snap = crate::adapters::by_name("claude-code")
            .unwrap()
            .capture(&at)
            .expect("the slot has a login");
        let creds = String::from_utf8_lossy(snap.part("credentials").unwrap().expose()).to_string();
        assert!(creds.contains("AT-SLOT"), "must read the slot: {creds}");
        assert!(
            !creds.contains("AT-DEFAULT"),
            "must NOT read the default home: {creds}"
        );
        let oauth: serde_json::Value = serde_json::from_slice(
            snap.part("oauth_account")
                .expect("capture always includes identity metadata")
                .expose(),
        )
        .unwrap();
        assert_eq!(oauth["accountUuid"], "UUID-SLOT");
        assert_eq!(oauth["emailAddress"], "slot@example.com");
    }

    #[test]
    fn missing_slot_metadata_is_absent_instead_of_borrowed_from_default() {
        let td = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(td.path());
        write_credentials(paths.claude_dir(), "DEFAULT");
        std::fs::write(
            paths.claude_config_json(),
            r#"{"oauthAccount":{"accountUuid":"UUID-DEFAULT","emailAddress":"default@example.com"}}"#,
        )
        .unwrap();
        let slot = td.path().join("slotdir");
        write_credentials(&slot, "SLOT");

        let at = paths.with_tool_dir("claude-code", &slot);
        let snap = crate::adapters::by_name("claude-code")
            .unwrap()
            .capture(&at)
            .unwrap();
        let oauth: serde_json::Value =
            serde_json::from_slice(snap.part("oauth_account").unwrap().expose()).unwrap();

        assert!(
            oauth.is_null(),
            "default metadata leaked into slot: {oauth}"
        );
    }

    #[test]
    fn corrupt_slot_metadata_is_reported_instead_of_borrowing_default() {
        let td = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(td.path());
        write_credentials(paths.claude_dir(), "DEFAULT");
        std::fs::write(
            paths.claude_config_json(),
            r#"{"oauthAccount":{"accountUuid":"UUID-DEFAULT","emailAddress":"default@example.com"}}"#,
        )
        .unwrap();
        let slot = td.path().join("slotdir");
        write_credentials(&slot, "SLOT");
        std::fs::write(slot.join(".claude.json"), b"not json {").unwrap();

        let at = paths.with_tool_dir("claude-code", &slot);
        let error = match crate::adapters::by_name("claude-code")
            .unwrap()
            .capture(&at)
        {
            Ok(_) => panic!("corrupt slot identity must stop capture"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("corrupt"), "{error:#}");
    }
}

#[cfg(test)]
mod from_slot_flag_tests {
    /// Refreshing a stale saved copy must not require signing in again.
    ///
    /// The account's slot already holds a good login - that is why it serves
    /// turns fine. Only the SAVED COPY is old, and the one path that could
    /// refresh it ran inside the interactive sign-in key, so the only way to
    /// clear the marker was to log in again for no reason. Capturing from the
    /// slot is the whole fix, and it needs to be reachable on its own.
    #[test]
    fn capture_source_is_the_slot_when_asked() {
        assert_eq!(
            super::capture_source(true),
            super::CaptureSource::Slot,
            "--from-slot reads the account own directory"
        );
        assert_eq!(
            super::capture_source(false),
            super::CaptureSource::LiveHome,
            "the default stays the live login, as every other capture"
        );
    }
}

#[cfg(test)]
mod unusable_token_tests {
    use super::*;

    /// An empty token is not a corrupt one, and must not invite an overwrite.
    ///
    /// `token_usable` rejects both, so a credential that came back EMPTY -
    /// which on macOS means the Keychain would not open for this shell - was
    /// reported as a corrupt snapshot, with `add --update` offered as the fix.
    /// That would overwrite a perfectly good saved copy with whatever this
    /// shell could see, which is nothing. The other accounts in the same
    /// listing said plainly that the keychain could not be read; only this
    /// branch guessed, and guessed destructively.
    #[test]
    fn an_empty_token_says_it_was_not_read_not_that_it_is_corrupt() {
        let empty = unusable_token_reason("", None);
        assert!(
            !empty.contains("corrupt") && !empty.contains("--update"),
            "nothing was read - do not call it corrupt or offer to overwrite: {empty}"
        );
        // When the caller knows WHY it could not be read, that reason wins.
        let why = unusable_token_reason(
            "",
            Some("signed in, but this shell cannot read the keychain"),
        );
        assert!(why.contains("keychain"), "the known reason is used: {why}");
        // A token that really is malformed keeps the original advice.
        let bad = unusable_token_reason("abc\ndef", None);
        assert!(
            bad.contains("corrupt"),
            "a malformed token is still corrupt: {bad}"
        );
    }
}

#[cfg(test)]
mod tool_binary_tests {
    use super::*;

    /// The same fact was written twice: `exec_tool` had the right table and
    /// `tool_binary` had a wrong one where everything that was not codex
    /// became "claude". Fourteen call sites use `tool_binary`, including the
    /// one that resolves the real executable, so for gemini and antigravity
    /// swapdex looked for - and named - Claude.
    #[test]
    fn tool_binary_names_the_binary_each_tool_actually_has() {
        assert_eq!(tool_binary("claude-code"), "claude");
        assert_eq!(tool_binary("codex"), "codex");
        assert_eq!(tool_binary("gemini"), "gemini");
        assert_eq!(tool_binary("antigravity"), "agy");
    }

    /// And nothing collapses onto another tool's name.
    #[test]
    fn no_two_tools_report_the_same_binary() {
        let tools = ["claude-code", "codex", "gemini", "antigravity"];
        for i in 0..tools.len() {
            for j in (i + 1)..tools.len() {
                assert_ne!(
                    tool_binary(tools[i]),
                    tool_binary(tools[j]),
                    "{} and {} both resolve to the same binary",
                    tools[i],
                    tools[j]
                );
            }
        }
    }
}

#[cfg(test)]
mod shared_source_tests {
    use super::*;

    /// Where a new slot borrows from has to be the tool's own dir. Gemini and
    /// antigravity both resolved to Claude's, so even an empty shared list
    /// would have pointed at the wrong tree the moment one was added.
    #[test]
    fn a_slot_borrows_from_its_own_tools_dir() {
        let d = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(d.path());
        assert_eq!(shared_source(&paths, "claude-code"), paths.claude_dir());
        assert_eq!(shared_source(&paths, "codex"), paths.codex_dir());
        assert_ne!(
            shared_source(&paths, "gemini"),
            paths.claude_dir(),
            "gemini borrowed from Claude's dir"
        );
        assert_ne!(
            shared_source(&paths, "antigravity"),
            paths.claude_dir(),
            "antigravity borrowed from Claude's dir"
        );
    }
}

#[cfg(test)]
mod sync_mcp_tests {
    use super::sync_mcp;
    use crate::paths::Paths;
    use serde_json::{json, Value};
    use std::path::{Path, PathBuf};

    fn read(path: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn write(path: &Path, value: Value) {
        std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    }

    fn slot(paths: &Paths, name: &str, cfg: Value) -> PathBuf {
        let dir = paths.home().join(format!("slot-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        crate::slots::Slots::open_for_update(paths, "claude-code")
            .unwrap()
            .adopt(name, &dir)
            .unwrap();
        write(&dir.join(".claude.json"), cfg);
        dir
    }

    // 2026-10-19: sync-mcp replaced each slot's whole `mcpServers`, so servers an
    // account had added for itself (codex, real-estate, building-register) vanished.
    #[test]
    fn keeps_servers_only_the_slot_has_and_refreshes_shared_ones() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        write(
            &root.path().join(".claude.json"),
            json!({"mcpServers": {"ctx7": {"command": "new"}}}),
        );
        let work = slot(
            &paths,
            "work",
            json!({"oauthAccount": {"emailAddress": "work@x.com"},
                   "mcpServers": {"ctx7": {"command": "old"}, "codex": {"command": "codex"}}}),
        );
        sync_mcp(&paths).unwrap();
        let cfg = read(&work.join(".claude.json"));
        assert_eq!(cfg["mcpServers"]["ctx7"]["command"], "new");
        assert_eq!(cfg["mcpServers"]["codex"]["command"], "codex");
        assert_eq!(cfg["oauthAccount"]["emailAddress"], "work@x.com");
    }

    // Run from a session launched inside a slot (CLAUDE_CONFIG_DIR set), the source
    // was that slot's own config, so its private servers spread to every account.
    #[test]
    fn reads_the_bare_claude_json_even_from_inside_a_slot() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        write(
            &root.path().join(".claude.json"),
            json!({"mcpServers": {"ctx7": {"command": "c"}}}),
        );
        let work = slot(
            &paths,
            "work",
            json!({"mcpServers": {"work-only": {"command": "w"}}}),
        );
        let home = slot(&paths, "home", json!({"mcpServers": {}}));
        sync_mcp(&paths.with_tool_dir("claude-code", &work)).unwrap();
        let home_cfg = read(&home.join(".claude.json"));
        assert!(home_cfg["mcpServers"]["ctx7"].is_object());
        assert!(home_cfg["mcpServers"].get("work-only").is_none());
        let work_cfg = read(&work.join(".claude.json"));
        assert!(work_cfg["mcpServers"]["ctx7"].is_object());
        assert!(work_cfg["mcpServers"]["work-only"].is_object());
    }
}
