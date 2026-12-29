//! The permanent-slot registry: a name -> slot mapping persisted to
//! `<store_dir>/slots.json`. Each slot is a directory under
//! `<store_dir>/slots/<id>/` handed to the tool as its own home - Claude's
//! `CLAUDE_CONFIG_DIR`, Codex's `CODEX_HOME`. Native login initializes the
//! credential; coordinated renewal may replace it, while switching never copies
//! a credential between slots. The id is opaque and
//! name-independent so a rename never changes the directory (and therefore never
//! changes the Keychain service, which is derived from the dir string).
//!
//! A registry is opened FOR one tool and sees only that tool's slots. The same
//! account name on two tools is two accounts, and each tool has its own default
//! pointer, so switching Codex never moves where Claude launches.

use crate::paths::Paths;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const SERVING_OFF: &str = "off";

/// The identity of the pointer file that produced a serving choice.
///
/// Pointer values alone are insufficient: an explicit `serve A` after an
/// automatic rotation to B can write the same path that was already there.
/// Atomic pointer writes replace the file, so its metadata is the generation
/// that lets a running proxy recognize that new human decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PointerGeneration {
    source: PathBuf,
    modified: Option<std::time::SystemTime>,
    created: Option<std::time::SystemTime>,
    len: Option<u64>,
    #[cfg(unix)]
    device: Option<u64>,
    #[cfg(unix)]
    inode: Option<u64>,
}

impl PointerGeneration {
    /// When this choice was made, in milliseconds since 1970.
    pub(crate) fn at_ms(&self) -> Option<i64> {
        let since = self.modified?.duration_since(std::time::UNIX_EPOCH).ok()?;
        i64::try_from(since.as_millis()).ok()
    }

    /// How long ago this choice was made.
    pub(crate) fn age(&self) -> Option<std::time::Duration> {
        self.modified?.elapsed().ok()
    }

    pub(crate) fn at(source: PathBuf) -> Self {
        let metadata = std::fs::metadata(&source).ok();
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            source,
            modified: metadata.as_ref().and_then(|m| m.modified().ok()),
            created: metadata.as_ref().and_then(|m| m.created().ok()),
            len: metadata.as_ref().map(std::fs::Metadata::len),
            #[cfg(unix)]
            device: metadata.as_ref().map(|m| m.dev()),
            #[cfg(unix)]
            inode: metadata.as_ref().map(|m| m.ino()),
        }
    }
}

fn serving_file_for(paths: &Paths, tool: &str) -> PathBuf {
    let short = match tool {
        "claude-code" => "claude",
        other => other,
    };
    paths.store_dir().join(format!("serving-{short}"))
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum StoredChoice {
    Absent,
    Off,
    Slot(PathBuf),
}

fn read_choice(
    path: &std::path::Path,
    tool: &str,
    kind: &str,
    allow_off: bool,
) -> Result<StoredChoice> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StoredChoice::Absent);
        }
        Err(error) => return Err(error).with_context(|| format!("inspect {tool} {kind} state")),
    }
    let value =
        std::fs::read_to_string(path).with_context(|| format!("read {tool} {kind} state"))?;
    let value = value.trim();
    if allow_off && value == SERVING_OFF {
        return Ok(StoredChoice::Off);
    }
    if value.is_empty() || !std::path::Path::new(value).is_absolute() {
        bail!("invalid {tool} {kind} state");
    }
    Ok(StoredChoice::Slot(PathBuf::from(value)))
}

fn read_serving_is_off(path: &std::path::Path, tool: &str) -> Result<bool> {
    Ok(matches!(
        read_choice(path, tool, "serving", true)?,
        StoredChoice::Off
    ))
}

/// Read explicit passthrough without opening the slot registry.
///
/// Only a genuinely absent marker means the legacy managed/default fallback.
/// An unreadable or malformed marker is an error so request handling cannot
/// silently turn uncertain state into managed credential use.
pub fn serving_is_off_checked(paths: &Paths, tool: &str) -> Result<bool> {
    read_serving_is_off(&serving_file_for(paths, tool), tool)
}

/// Whether a launcher has a verified managed route or an intentional reason to
/// use the native client's own login.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProxyStartupRoute {
    Managed,
    ExplicitPassthrough,
    Unmanaged,
}

/// Resolve launch routing without mutating either account pointer.
///
/// Explicit `off` is authoritative even if the registry is unavailable. In all
/// other cases, every pointer that exists must name a registered slot. Only a
/// clean state with no tool slots and no pointers is unmanaged; unreadable,
/// malformed, dangling, or missing selections remain errors so uncertainty can
/// never authorize the native home's credential.
pub(crate) fn proxy_startup_route(paths: &Paths, tool: &str) -> Result<ProxyStartupRoute> {
    let serving_path = serving_file_for(paths, tool);
    let serving = read_choice(&serving_path, tool, "serving", true)?;
    if serving == StoredChoice::Off {
        return Ok(ProxyStartupRoute::ExplicitPassthrough);
    }

    let slots = Slots::open_for(paths, tool)?;
    let active = read_choice(&slots.pointer_file(), tool, "active", false)?;
    let registered = slots.list();
    for (kind, choice) in [("serving", &serving), ("active", &active)] {
        if let StoredChoice::Slot(dir) = choice {
            if !registered
                .iter()
                .any(|slot| slot.config_dir.as_path() == dir.as_path())
            {
                bail!("{tool} {kind} state names no registered account");
            }
        }
    }

    if registered.is_empty() {
        return Ok(ProxyStartupRoute::Unmanaged);
    }
    if matches!(serving, StoredChoice::Slot(_)) || matches!(active, StoredChoice::Slot(_)) {
        return Ok(ProxyStartupRoute::Managed);
    }
    bail!("no {tool} account is selected")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlotRecord {
    pub name: String,
    pub id: String,
    pub config_dir: PathBuf,
    #[serde(default)]
    pub adopted: bool,
    /// Which tool this slot is a home for. Absent in registries written before
    /// tools were distinguished, and those are Claude's - the only kind that
    /// existed - so the default keeps an upgraded install working untouched.
    #[serde(default = "default_tool")]
    pub tool: String,
}

fn default_tool() -> String {
    "claude-code".to_string()
}

pub struct Slots {
    file: PathBuf,
    slots_dir: PathBuf,
    /// Every slot on disk, of every tool: writes must preserve the tools this
    /// registry is not scoped to rather than dropping them.
    all: Vec<SlotRecord>,
    /// Just this tool's, in registry order.
    records: Vec<SlotRecord>,
    tool: String,
    /// Held from the read to the write on a handle opened to change something.
    lock: Option<crate::store::LockGuard>,
}

/// The environment variable a tool reads to find the home it should use.
pub fn home_var(tool: &str) -> Option<&'static str> {
    match tool {
        "claude-code" => Some("CLAUDE_CONFIG_DIR"),
        "codex" => Some("CODEX_HOME"),
        _ => None,
    }
}

/// Names that read as a tool's own home rather than as an account.
///
/// A slot called `claude` looks like it points at `~/.claude`. It does not - it
/// points wherever that slot was made, which for a migrated profile is a fresh
/// directory inside swapdex's own store. That misreading cost a real user their
/// bearings: they went looking for conversations in the account named `claude`
/// and the ones they wanted were in `~/.claude`, a different account entirely.
pub fn name_reads_as_a_tool_home(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    matches!(
        n.as_str(),
        "claude" | "claude-code" | "codex" | "gemini" | "antigravity" | ".claude" | ".codex"
    )
}

/// Slots that turn out to hold the SAME account, grouped.
///
/// Two directories can hold one login, and nothing on screen said so: the fleet
/// read as four accounts when three were distinct, and a rate limit hit on one
/// applies to its twin. Worth stating plainly - keeping two directories for one
/// account is a fair thing to do, but only if you know that is what you have.
///
/// A slot whose identity cannot be read is never grouped. Two unknowns are not
/// evidence of one account.
pub fn slots_sharing_an_account(named: &[(String, Option<String>)]) -> Vec<Vec<String>> {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for (name, uuid) in named {
        let Some(u) = uuid else { continue };
        match groups.iter_mut().find(|(k, _)| k == u) {
            Some((_, names)) => names.push(name.clone()),
            None => groups.push((u.clone(), vec![name.clone()])),
        }
    }
    groups
        .into_iter()
        .map(|(_, names)| names)
        .filter(|names| names.len() > 1)
        .collect()
}

/// A name that will not be mistaken for a tool's home, built from one that is.
///
/// Leading `-` is dropped: the suggestion is printed as a command to type back,
/// and a name starting with `-` is read there as an option, not as the account.
pub fn suggest_non_colliding(name: &str, taken: &[String]) -> String {
    let stem = name.trim().trim_start_matches('-').to_ascii_lowercase();
    let base = if stem.is_empty() {
        "account".to_string()
    } else {
        format!("{stem}-account")
    };
    if !taken.iter().any(|t| t == &base) {
        return base;
    }
    (2..)
        .map(|i| format!("{base}{i}"))
        .find(|c| !taken.iter().any(|t| t == c))
        .unwrap_or(base)
}

/// 16 hex chars of sha256(name + a monotonic-ish nanosecond stamp) - opaque and
/// stable once created. Not derived from the name alone, so a rename is free.
fn new_id(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(nanos.to_le_bytes());
    h.finalize()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Refuse a name that reads as a tool's own home, naming one that does not.
fn reject_tool_home_name(name: &str) -> Result<()> {
    if name_reads_as_a_tool_home(name) {
        bail!(
            "'{name}' reads as the tool's own home directory, not as an account - \
             a slot by that name points wherever it was made, which is somewhere else \
             entirely. Pick something that names the ACCOUNT (its owner, its purpose): \
             e.g. '{}'",
            suggest_non_colliding(name, &[])
        );
    }
    Ok(())
}

/// The same name rule `add`, `use`, `rm`, `rename` and `login` enforce.
///
/// Those five call it; `create` and `adopt` did not, and they are the two that
/// REGISTER an account. So `run '../evil'` and `adopt '../evil' <dir>` both
/// made a permanent slot under a name the rule exists to forbid, and a name
/// carrying a carriage return listed as something other than itself. Checked
/// here rather than at the callers, because here is where the account starts
/// existing.
fn reject_invalid_name(name: &str) -> Result<()> {
    if !crate::store::valid_profile_name(name) {
        bail!(
            "invalid account name '{}' (1-64 bytes, not all spaces; no '/', '\\', \
             leading '.', or control chars)",
            name.chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
        );
    }
    Ok(())
}

/// The extra rule the two creators owe: an account name may not begin with `-`.
///
/// `swapdex use -` toggles to the previous account, so a new one must never take
/// that exact name. The rest of the range is refused because every message this
/// tool prints about an account - some thirty of them - puts the name where clap
/// expects a positional, and a leading `-` is read there as an option: the
/// remedy exits 2 before it reaches the account it names.
///
/// `valid_profile_name` keeps allowing the whole range so a legacy account
/// carrying such a name stays renamable and removable (as `-- <name>`).
///
/// Public because `migrate` has to ask the question BEFORE it creates: a legacy
/// profile carrying such a name is renamed, the way a tool-home name already is.
pub fn name_is_reserved(name: &str) -> bool {
    name.trim().starts_with('-')
}

fn reject_reserved_name(name: &str) -> Result<()> {
    if name_is_reserved(name) {
        bail!(
            "'{name}' cannot start with '-': every command that names an account \
             reads it there as an option, and `swapdex use -` toggles to the \
             previous account. Try '{}'",
            suggest_non_colliding(name, &[])
        );
    }
    Ok(())
}

/// Every slot name in the registry under `store`, of any tool, or None when it
/// cannot be read.
pub(crate) fn names_in(store: &std::path::Path) -> Option<Vec<String>> {
    match std::fs::read(store.join("slots.json")) {
        Ok(bytes) => serde_json::from_slice::<Vec<SlotRecord>>(&bytes)
            .ok()
            .map(|all| all.into_iter().map(|r| r.name).collect()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
        Err(_) => None,
    }
}

impl Slots {
    /// Claude's registry - the established caller, kept so every existing call
    /// site keeps meaning what it meant.
    pub fn open(paths: &Paths) -> Result<Slots> {
        Self::open_for(paths, "claude-code")
    }

    /// The registry as `tool` sees it.
    pub fn open_for(paths: &Paths, tool: &str) -> Result<Slots> {
        let store = paths.store_dir();
        let file = store.join("slots.json");
        let all: Vec<SlotRecord> = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("slots.json is corrupt")?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::symlink_metadata(&file) {
                    Err(inspect) if inspect.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    _ => return Err(error).context("read slots.json"),
                }
            }
            Err(error) => return Err(error).context("read slots.json"),
        };
        let records = all.iter().filter(|r| r.tool == tool).cloned().collect();
        Ok(Slots {
            file,
            slots_dir: store.join("slots"),
            all,
            records,
            tool: tool.to_string(),
            lock: None,
        })
    }

    /// Open the registry for a change, holding its lock from the read to the write.
    ///
    /// Reading first and locking later is the bug this exists to prevent: one
    /// file holds every account of every tool and is rewritten whole, so two
    /// writers that both read it first each put their own view back and one
    /// account is lost - with both saying they registered it. Read-only callers
    /// use [`open_for`](Self::open_for) and never wait for this.
    pub fn open_for_update(paths: &Paths, tool: &str) -> Result<Slots> {
        let dir = paths.store_dir();
        std::fs::create_dir_all(&dir).context("create store dir")?;
        // Registrations are short, so waiting beats failing; the bound is there
        // so a stuck holder cannot hang the caller forever.
        let mut taken = crate::store::registry_lock(&dir);
        for _ in 0..25 {
            if taken.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(40));
            taken = crate::store::registry_lock(&dir);
        }
        let lock = match taken {
            Ok(g) => g,
            Err(crate::store::LockError::Busy) => {
                bail!("another swapdex is registering an account - retry in a moment")
            }
            Err(crate::store::LockError::Unwritable(e)) => {
                bail!("the account registry cannot be locked ({e}) - check the store directory")
            }
        };
        let mut slots = Self::open_for(paths, tool)?;
        slots.lock = Some(lock);
        Ok(slots)
    }

    pub fn get(&self, name: &str) -> Option<SlotRecord> {
        self.records.iter().find(|r| r.name == name).cloned()
    }

    pub fn list(&self) -> Vec<SlotRecord> {
        self.records.clone()
    }

    pub fn create(&mut self, name: &str) -> Result<SlotRecord> {
        self.create_initialized(name, |_| Ok(()))
    }

    /// Create a slot only after its directory has been initialized successfully.
    pub(crate) fn create_initialized<F>(&mut self, name: &str, initialize: F) -> Result<SlotRecord>
    where
        F: FnOnce(&std::path::Path) -> Result<()>,
    {
        let name = name.trim();
        if name.is_empty() {
            bail!("a slot name is required");
        }
        if self.records.iter().any(|r| r.name == name) {
            bail!("a slot named '{name}' already exists");
        }
        // Tool-home first: `.claude` breaks BOTH rules, and "that reads as the
        // tool's own home, try <tool>-account" is the more useful of the two
        // answers. The general rule catches everything else.
        reject_tool_home_name(name)?;
        reject_invalid_name(name)?;
        reject_reserved_name(name)?;
        if let Some(store) = self.file.parent() {
            crate::store::claim_ledger_name(store, name);
        }
        let id = new_id(name);
        let config_dir = self.slots_dir.join(&id);
        std::fs::create_dir_all(&config_dir).context("create slot dir")?;
        initialize(&config_dir)?;
        let rec = SlotRecord {
            name: name.to_string(),
            id,
            config_dir,
            adopted: false,
            tool: self.tool.clone(),
        };
        self.records.push(rec.clone());
        if let Err(error) = self.persist() {
            self.records.pop();
            return Err(error);
        }
        Ok(rec)
    }

    /// Rename a slot. Only the NAME changes: the id and directory stay, which is
    /// what keeps the macOS Keychain item (derived from the directory string)
    /// valid - renaming must never cost an account its login.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<bool> {
        let new = new.trim();
        if new.is_empty() {
            bail!("a slot name is required");
        }
        if self.records.iter().any(|r| r.name == new) {
            bail!("an account named '{new}' already exists");
        }
        // Renaming INTO the confusing name is the same mistake as creating it.
        reject_tool_home_name(new)?;
        let Some(r) = self.records.iter_mut().find(|r| r.name == old) else {
            return Ok(false);
        };
        r.name = new.to_string();
        self.persist()?;
        Ok(true)
    }

    /// Unregister a slot: drop the name -> directory mapping. The DIRECTORY is
    /// left alone, always. It holds that account's login, and for an adopted dir
    /// it is somewhere the user chose - deleting either would turn "stop managing
    /// this" into "lose this account". Re-registering restores it.
    /// Returns false when there was no such slot.
    pub fn remove(&mut self, name: &str) -> Result<bool> {
        let Some(i) = self.records.iter().position(|r| r.name == name) else {
            return Ok(false);
        };
        let gone = self.records.remove(i);
        // A dangling default pointer would send a plain `claude` at a directory
        // swapdex no longer knows about; clear it when it named this slot.
        if self.default_dir().as_deref() == Some(gone.config_dir.as_path()) {
            let _ = std::fs::remove_file(self.pointer_file());
        }
        // Same for the serving pointer, and read from the file rather than
        // through serving_dir(): the record is already out of the list, so the
        // accessor answers None here by design. Leaving the file would have a
        // later `adopt` of the same directory silently resume paying.
        let served = std::fs::read_to_string(self.serving_file()).unwrap_or_default();
        if served.trim() == gone.config_dir.to_string_lossy() {
            let _ = std::fs::remove_file(self.serving_file());
        }
        self.persist()?;
        Ok(true)
    }

    fn persist(&mut self) -> Result<()> {
        // Every writer must have come through `open_for_update`, or it is
        // writing a view of the registry that may already be stale.
        if self.lock.is_none() {
            bail!("internal error: the account registry was changed without its lock");
        }
        if let Some(parent) = self.file.parent() {
            std::fs::create_dir_all(parent).context("create store dir")?;
        }
        // One file holds every tool's slots. Writing only the scoped view would
        // delete the other tools' accounts, so the others are carried through
        // untouched and this tool's are replaced wholesale.
        let mut out: Vec<SlotRecord> = self
            .all
            .iter()
            .filter(|r| r.tool != self.tool)
            .cloned()
            .collect();
        out.extend(self.records.iter().cloned());
        let bytes = serde_json::to_vec_pretty(&out)?;
        // One file holds every account on the machine. A plain write truncates
        // the destination first, so a crash, a full disk, or a kill in that
        // window leaves an empty registry and every account is gone. Write a
        // temp file and rename it over: there is no window.
        crate::atomic::write_secret(&self.file, &bytes).context("write slots.json")?;
        self.all = out;
        Ok(())
    }

    /// Register an EXISTING config dir as a slot without creating or moving it
    /// (adoption of a `~/.claude-*` the user already uses). `config_dir` must be
    /// an existing absolute path.
    pub fn adopt(&mut self, name: &str, config_dir: &std::path::Path) -> Result<SlotRecord> {
        let name = name.trim();
        if name.is_empty() {
            bail!("a slot name is required");
        }
        if self.records.iter().any(|r| r.name == name) {
            bail!("a slot named '{name}' already exists");
        }
        // Tool-home first: `.claude` breaks BOTH rules, and "that reads as the
        // tool's own home, try <tool>-account" is the more useful of the two
        // answers. The general rule catches everything else.
        reject_tool_home_name(name)?;
        reject_invalid_name(name)?;
        reject_reserved_name(name)?;
        if !config_dir.is_absolute() {
            bail!("config dir must be an absolute path");
        }
        if !config_dir.is_dir() {
            bail!("config dir does not exist: {}", config_dir.display());
        }
        // One directory is one account. The pointers hold PATHS and `payer`
        // resolves one back with `.find`, so a second record on the same
        // directory is never reached: the account a switch names stops being
        // the account the screens credit. Onboarding filters these out before
        // it calls this; a hand-typed `adopt` did not.
        if let Some(other) = self.records.iter().find(|r| r.config_dir == config_dir) {
            bail!(
                "'{}' already holds that directory: {}",
                other.name,
                config_dir.display()
            );
        }
        // Before this directory is registered, drop a serving pointer that names
        // nothing. Registering is what would turn such a pointer from inert back
        // into a live instruction to pay, and nobody asked for that.
        self.prune_serving();
        if let Some(store) = self.file.parent() {
            crate::store::claim_ledger_name(store, name);
        }
        let rec = SlotRecord {
            name: name.to_string(),
            id: new_id(name),
            config_dir: config_dir.to_path_buf(),
            adopted: true,
            tool: self.tool.clone(),
        };
        self.records.push(rec.clone());
        self.persist()?;
        Ok(rec)
    }

    /// The pointer file this tool's shim reads to find the default account's
    /// slot: `<store_dir>/active-claude`, `<store_dir>/active-codex`. Claude's
    /// keeps the name it has always had, so upgrading never loses a default.
    fn pointer_file(&self) -> PathBuf {
        // `self.file` is `<store_dir>/slots.json`; its parent is the store dir.
        let store = self
            .file
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let short = match self.tool.as_str() {
            "claude-code" => "claude",
            other => other,
        };
        store.join(format!("active-{short}"))
    }

    /// The pointer naming the account that SERVES turns, when that is not simply
    /// the account you launched in: `<store_dir>/serving-claude`.
    fn serving_file(&self) -> PathBuf {
        let mut p = self.pointer_file();
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().replace("active-", "serving-"))
            .unwrap_or_else(|| "serving-claude".into());
        p.set_file_name(name);
        p
    }

    /// Hand turns to `name` WITHOUT moving where new sessions start.
    ///
    /// These are two different questions - where a conversation lives, and who
    /// pays for its turns - and answering both with one pointer is what made a
    /// user's conversations appear to vanish when they only meant to change who
    /// was paying.
    pub fn set_serving(&self, name: &str) -> Result<()> {
        let rec = self
            .get(name)
            .with_context(|| format!("no account named '{name}'"))?;
        self.write_serving(rec.config_dir.to_string_lossy().as_bytes())
    }

    fn write_serving(&self, value: &[u8]) -> Result<()> {
        let p = self.serving_file();
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).context("create store dir")?;
        }
        crate::atomic::write_secret(&p, value)
            .with_context(|| format!("write {} serving pointer", self.tool))
    }

    /// Persist explicit passthrough. This is deliberately different from no
    /// serving pointer: absence is the legacy state that falls back to the
    /// default account, while `off` promises that no managed account pays.
    pub fn set_serving_off(&self) -> Result<()> {
        self.write_serving(SERVING_OFF.as_bytes())
    }

    /// Whether turns are explicitly set to pass through the client's login.
    ///
    /// Compatibility accessor for display callers that cannot return an error.
    /// Uncertain state is treated as off so they never claim a managed payer.
    /// Request handling uses [`serving_is_off_checked`] and reports the error.
    pub fn serving_is_off(&self) -> bool {
        read_serving_is_off(&self.serving_file(), &self.tool).unwrap_or(true)
    }

    /// Delete a serving pointer that names no registered account.
    ///
    /// `serving_dir` already refuses to answer with one, so this is not about
    /// the answer - it is about the trap. A path outlives the account that owned
    /// it, and registering that same directory again would make a dead pointer
    /// live, silently paying for turns nobody assigned to it.
    pub fn prune_serving(&self) {
        let Ok(s) = std::fs::read_to_string(self.serving_file()) else {
            return;
        };
        if s.trim() == SERVING_OFF {
            return;
        }
        let dir = PathBuf::from(s.trim());
        if dir.as_os_str().is_empty() {
            return;
        }
        if !self.list().iter().any(|r| r.config_dir == dir) {
            let _ = std::fs::remove_file(self.serving_file());
        }
    }

    /// Remove an explicit serving choice and re-enable the legacy default
    /// fallback. `set_serving_off` is the durable passthrough state.
    pub fn clear_serving(&self) -> Result<()> {
        match std::fs::remove_file(self.serving_file()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).context("clear serving pointer"),
        }
    }

    /// The slot dir of the account serving turns, if one was named AND that
    /// account is still registered.
    ///
    /// The pointer holds a path, and a path outlives the account that owned it.
    /// Removing the serving account left the file behind, so turns stayed
    /// nominally directed at a home no account owns - and the one this was found
    /// on had no login in it. An answer here is a claim about who pays, so it is
    /// only given for an account that still exists.
    /// The file recording which account was ASKED to serve. Its timestamp is
    /// how a caller tells whether the proxy has had its say since.
    pub fn serving_pointer_file(&self) -> PathBuf {
        self.serving_file()
    }

    pub fn serving_dir(&self) -> Option<PathBuf> {
        let s = std::fs::read_to_string(self.serving_file()).ok()?;
        if s.trim() == SERVING_OFF {
            return None;
        }
        let dir = PathBuf::from(s.trim());
        if dir.as_os_str().is_empty() {
            return None;
        }
        self.list()
            .into_iter()
            .any(|r| r.config_dir == dir)
            .then_some(dir)
    }

    /// The effective serving pointer and the generation of the file that chose
    /// it. The source file matters too: `use A` and `serve A` can contain the
    /// same directory while expressing two distinct human decisions.
    pub(crate) fn serving_choice(&self) -> (Option<PathBuf>, Option<PointerGeneration>) {
        if let Some(dir) = self.serving_dir() {
            let generation = PointerGeneration::at(self.serving_file());
            return (Some(dir), Some(generation));
        }
        let dir = self.default_dir();
        let generation = dir
            .as_ref()
            .map(|_| PointerGeneration::at(self.pointer_file()));
        (dir, generation)
    }

    /// The account that pays the next turn through the proxy: the one directing
    /// turns, or the default it falls back to when none does. This is the same
    /// resolution the proxy performs, kept in one place so what a screen claims
    /// and what the proxy does cannot drift apart.
    pub fn payer(&self) -> Option<String> {
        if self.serving_is_off() {
            return None;
        }
        let dir = self.serving_dir().or_else(|| self.default_dir())?;
        self.list()
            .into_iter()
            .find(|r| r.config_dir == dir)
            .map(|r| r.name)
    }

    /// The file that says whom the user chose to pay: that of `serve`, or that of `use`
    /// while there is none.
    pub(crate) fn choice_file(&self) -> PathBuf {
        match self.serving_dir() {
            Some(_) => self.serving_file(),
            None => self.pointer_file(),
        }
    }

    /// Point the default account at `name`'s slot. A plain `claude` (via the
    /// shim) then launches in this slot. No credential is moved.
    pub fn set_default(&self, name: &str) -> Result<()> {
        let rec = self
            .get(name)
            .with_context(|| format!("no slot named '{name}'"))?;
        let p = self.pointer_file();
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).context("create store dir")?;
        }
        crate::atomic::write_secret(&p, rec.config_dir.to_string_lossy().as_bytes())
            .with_context(|| format!("write {} pointer", self.tool))?;
        // Starting somewhere new settles who pays for it too, so the two answers
        // cannot drift into a combination nobody asked for.
        self.clear_serving()?;
        Ok(())
    }

    /// The default account's slot dir, if a default has been set.
    pub fn default_dir(&self) -> Option<PathBuf> {
        let s = std::fs::read_to_string(self.pointer_file()).ok()?;
        let s = s.trim();
        (!s.is_empty()).then(|| PathBuf::from(s))
    }
}

/// The account-agnostic things symlinked from the bare home dir into a
/// freshly-created slot, so switching accounts changes who PAYS and nothing
/// else. The token and the file holding account identity stay per-slot and are
/// never linked. (For Claude, MCP config lives inside `.claude.json`, which is
/// per-account; sharing it needs the resolution noted in the design's open
/// questions, so it is intentionally left per-slot.)
///
/// `projects/` - the conversations - is shared, and that is the point of the
/// whole tool. A transcript carries no account or organisation identifier
/// anywhere in it, so it belongs to the person, not to whichever account
/// happened to pay for those turns. Kept per-slot, `swapdex use B` made every
/// conversation started on A vanish from `claude --resume`: not lost, but
/// invisible, which for a resume list is the same thing.
///
/// `agents/`, `commands/` and `skills/` hold the user's own subagents, slash
/// commands and skills - definitions, like settings. Left out, a session in a
/// slot could call none of the agents in `~/.claude/agents`, and `/swap` was
/// missing from every slot. `plugins/` stays per-slot: its manifests record
/// where each plugin was installed.
pub const SHARED_CONFIG_FILES: &[&str] = &[
    "settings.json",
    "CLAUDE.md",
    "projects",
    "agents",
    "commands",
    "skills",
];

/// Codex keeps its settings in `config.toml` and its project instructions in
/// `AGENTS.md`; its credential lives apart in `auth.json`, which is what makes
/// the same split work. `sessions/` is shared for the same reason Claude's
/// `projects/` is - a conversation is not the property of the account that
/// funded it. Note swapdex also READS rate limits out of there, and sharing
/// means a reading found in one slot describes whichever account wrote it;
/// `codex_usage` asks the account directly and no longer depends on that.
/// `sessions` holds the transcripts; the two files after it hold the list the
/// resume picker actually reads. Sharing only the directory gave a new slot
/// every conversation on disk and none of them on screen.
///
/// `hooks.json` and `rules/` (which commands may run without asking) are the
/// user's settings too, and Codex reads both from CODEX_HOME alone.
pub const SHARED_CONFIG_FILES_CODEX: &[&str] = &[
    "config.toml",
    "AGENTS.md",
    "hooks.json",
    "rules",
    "sessions",
    "thread_history_1.sqlite",
    "session_index.jsonl",
];

/// Do this tool's accounts all read one conversation history?
///
/// True when every slot's history directory is a link rather than a directory
/// of its own. Used to decide whether a switch still needs the old warning
/// about conversations going out of view - a warning that is right for an
/// un-repaired install and wrong, and misleading, for a repaired one.
pub fn history_is_shared(paths: &crate::paths::Paths, tool: &str) -> bool {
    let dir_name = if tool == "codex" {
        "sessions"
    } else {
        "projects"
    };
    let Ok(slots) = Slots::open_for(paths, tool) else {
        return true; // nothing registered: nothing to warn about
    };
    slots.list().into_iter().all(|r| {
        let own = r.config_dir.join(dir_name);
        // A real directory of its own is the un-shared case. A link, or nothing
        // at all, is not.
        !std::fs::symlink_metadata(&own).is_ok_and(|m| m.file_type().is_dir())
    })
}

/// Copy the conversations a slot holds alone into the shared store.
///
/// Slots made before sharing have their own `projects/`, and those
/// conversations exist nowhere else. Before a slot can point at the shared
/// store they have to be carried over, or switching accounts would hide them -
/// which is the very thing sharing is meant to end.
///
/// COPIES, never moves: a half-finished merge must leave every original
/// readable. And an entry already in the shared store is never overwritten -
/// that one is what every account can see, and a slot's copy of the same
/// conversation is at best equally good and at worst older.
///
/// `dry_run` counts what WOULD be carried and writes nothing. A preview that
/// changes the thing it is previewing is worse than no preview: the answer it
/// gives is only true the first time, and the second run reports zero because
/// the first one already did the work.
///
/// Returns how many were carried.
pub fn carry_history_into_shared(
    slot_dir: &std::path::Path,
    shared_dir: &std::path::Path,
    dry_run: bool,
) -> std::io::Result<usize> {
    if !slot_dir.is_dir() {
        return Ok(0);
    }
    let mut carried = 0;
    let mut stack = vec![slot_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let Ok(rel) = path.strip_prefix(slot_dir) else {
                continue;
            };
            let dest = shared_dir.join(rel);
            if dest.exists() {
                continue;
            }
            if !dry_run {
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(&path, &dest)?;
            }
            carried += 1;
        }
    }
    Ok(carried)
}

/// Find a slot by name across EVERY tool, and say which tool it belongs to.
///
/// Callers that act on "an account" by name - rename, remove - must not assume
/// Claude. Looking only there meant a Codex slot was never found: its snapshot
/// was renamed and the slot kept its old name, so one account answered to two.
pub fn find_any_tool(paths: &crate::paths::Paths, name: &str) -> Option<(String, SlotRecord)> {
    for tool in ["claude-code", "codex", "gemini", "antigravity"] {
        if let Ok(s) = Slots::open_for(paths, tool) {
            if let Some(r) = s.get(name) {
                return Some((tool.to_string(), r));
            }
        }
    }
    None
}

/// The files `tool` shares across its accounts.
pub fn shared_files(tool: &str) -> &'static [&'static str] {
    match tool {
        "codex" => SHARED_CONFIG_FILES_CODEX,
        // Nothing is known to be shared for these two, and Claude's list is
        // not an answer: falling through to it symlinked settings.json,
        // CLAUDE.md and Claude's whole `projects` store into a slot of theirs.
        // An empty list claims nothing, which is what is actually known.
        "gemini" | "antigravity" => &[],
        _ => SHARED_CONFIG_FILES,
    }
}

/// Symlink the shared config files from `source` into `slot` (best-effort; skips
/// files absent in source or already present in the slot). Returns the names
/// linked.
pub fn link_shared_config(
    slot: &std::path::Path,
    source: &std::path::Path,
    tool: &str,
) -> Vec<String> {
    let mut linked = Vec::new();
    for name in shared_files(tool) {
        let src = source.join(name);
        let dst = slot.join(name);
        if src.exists() && !dst.exists() {
            #[cfg(unix)]
            if std::os::unix::fs::symlink(&src, &dst).is_ok() {
                linked.push((*name).to_string());
            }
        }
    }
    linked
}

/// Shared names a slot keeps as its own files or directories. A link already
/// opts into sharing; checking its target belongs to a different check.
pub fn unshared_config(
    slot: &std::path::Path,
    source: &std::path::Path,
    tool: &str,
) -> Vec<String> {
    shared_files(tool)
        .iter()
        .filter(|name| {
            source.join(name).exists()
                && std::fs::symlink_metadata(slot.join(name))
                    .is_ok_and(|m| !m.file_type().is_symlink())
                && !same_file(&slot.join(name), &source.join(name))
        })
        .map(|name| (*name).to_string())
        .collect()
}

/// Whether two paths reach the same file, however either is spelled. A slot dir
/// can be the shared dir under another name (`~/.claude` linked to an adopted
/// `~/.claude-work`), and comparing paths cannot see that.
pub fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return (a.dev(), a.ino()) == (b.dev(), b.ino());
        }
    }
    false
}

/// What a slot's own copy of settings.json sets that the shared file does not,
/// as dotted key paths: what linking the slot back takes from its sessions. A
/// value the copy merely lacks is not listed - the link brings it back.
pub fn settings_only_in(own: &serde_json::Value, shared: &serde_json::Value) -> Vec<String> {
    fn leaves(v: &serde_json::Value, path: &str, out: &mut Vec<(String, String)>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    leaves(v, &p, out);
                }
            }
            serde_json::Value::Array(a) => {
                for v in a {
                    out.push((path.to_string(), v.to_string()));
                }
            }
            _ => out.push((path.to_string(), v.to_string())),
        }
    }
    let (mut mine, mut theirs) = (Vec::new(), Vec::new());
    leaves(own, "", &mut mine);
    leaves(shared, "", &mut theirs);
    let theirs: std::collections::HashSet<_> = theirs.into_iter().collect();
    let mut keys: Vec<String> = mine
        .into_iter()
        .filter(|leaf| !theirs.contains(leaf))
        .map(|(path, _)| path)
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

#[cfg(test)]
mod settings_only_in_tests {
    use super::*;

    #[test]
    fn only_what_the_copy_adds_is_listed() {
        let shared = serde_json::json!({
            "model": "opus[1m]",
            "permissions": {"allow": ["Read", "Bash(git status)"]},
            "env": {"A": "1"}
        });
        assert!(settings_only_in(&shared, &shared).is_empty());

        // Lacking what the shared file has costs nothing: the link brings it.
        let behind = serde_json::json!({"model": "opus[1m]", "permissions": {"allow": ["Read"]}});
        assert!(settings_only_in(&behind, &shared).is_empty());

        let own = serde_json::json!({
            "model": "opus",
            "permissions": {"allow": ["Read", "Edit", "Write"]},
            "modelSettings": {"claude-opus-5-5": {"effortLevel": "high"}},
            "env": {"A": "1"}
        });
        assert_eq!(
            settings_only_in(&own, &shared),
            [
                "model",
                "modelSettings.claude-opus-5-5.effortLevel",
                "permissions.allow"
            ]
        );
    }
}

#[cfg(test)]
mod shared_history_tests {
    use super::*;

    /// A conversation is not the property of the account that paid for it. The
    /// transcripts carry no account or organisation identifier at all - checked
    /// on a real machine, seven keys, zero hits - and the whole point of running
    /// the proxy is that the account is a payment method, not a filing cabinet.
    ///
    /// Left per-slot, `swapdex use B` made every conversation started on A
    /// vanish from `claude --resume`. They were not lost, but they were
    /// invisible, which for a resume list is the same thing.
    /// A slot created under a name an older version left in the ledger does not
    /// take over the gone account's switches.
    #[test]
    fn a_new_slot_does_not_take_over_a_gone_accounts_ledger_entries() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let store = paths.store_dir();
        std::fs::create_dir_all(&store).unwrap();
        let timeline = store.join("timeline.jsonl");
        std::fs::write(
            &timeline,
            "{\"ts\":1,\"tool\":\"claude-code\",\"account\":\"ghost\"}\n",
        )
        .unwrap();
        Slots::open_for_update(&paths, "claude-code")
            .unwrap()
            .create("ghost")
            .unwrap();
        let after = std::fs::read_to_string(&timeline).unwrap();
        assert!(after.contains("(removed: ghost)"), "{after}");
    }

    #[test]
    fn a_conversation_is_reachable_from_every_account() {
        assert!(
            shared_files("claude-code").contains(&"projects"),
            "Claude's transcripts must be shared across slots"
        );
        assert!(
            shared_files("codex").contains(&"sessions"),
            "Codex's transcripts must be shared across slots"
        );
    }

    /// What must NOT be shared: the credential, and the file naming who the
    /// account is. Sharing either is how one account starts answering as
    /// another.
    #[test]
    fn identity_and_credentials_stay_with_their_account() {
        for tool in ["claude-code", "codex"] {
            for private in [".credentials.json", ".claude.json", "auth.json"] {
                assert!(
                    !shared_files(tool).contains(&private),
                    "{tool} must not share {private}"
                );
            }
        }
    }
}

#[cfg(test)]
mod sharing_tests {
    use super::*;

    fn n(v: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.map(str::to_string)))
            .collect()
    }

    /// The real shape of one real store, found only by reading uuids by hand:
    /// ~/.claude and ~/.claude-company are one login in two directories.
    #[test]
    fn two_directories_holding_one_login_are_reported_together() {
        let got = slots_sharing_an_account(&n(&[
            ("bureau", Some("8dd1a9aa")),
            ("rnd", Some("202743db")),
            ("bureau-slot", Some("8dd1a9aa")),
        ]));
        assert_eq!(
            got,
            vec![vec!["bureau".to_string(), "bureau-slot".to_string()]]
        );
    }

    /// Two identities nobody can read are not evidence of one account.
    #[test]
    fn unreadable_identities_are_never_grouped() {
        assert!(slots_sharing_an_account(&n(&[("a", None), ("b", None)])).is_empty());
    }

    #[test]
    fn distinct_accounts_say_nothing() {
        assert!(slots_sharing_an_account(&n(&[("a", Some("u1")), ("b", Some("u2"))])).is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    /// A serving pointer outlives the account it named: remove that account and
    /// the file still holds its directory. Answering with it means turns are
    /// nominally directed at a home nobody owns - on the machine this was found,
    /// at one with no login in it at all. Whoever is paying must be an account
    /// that still exists, or nobody.
    #[test]
    fn a_serving_pointer_to_a_removed_account_names_nobody() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        {
            let mut s = Slots::open_for_update(&paths, "codex").unwrap();
            s.create("company").unwrap();
            s.set_serving("company").unwrap();
        }
        assert!(
            Slots::open_for(&paths, "codex")
                .unwrap()
                .serving_dir()
                .is_some(),
            "the pointer answers while the account is there"
        );
        {
            let mut s = Slots::open_for_update(&paths, "codex").unwrap();
            s.remove("company").unwrap();
        }
        assert_eq!(
            Slots::open_for(&paths, "codex").unwrap().serving_dir(),
            None,
            "and stops the moment the account it named is gone"
        );
    }

    /// The removal also takes the file with it, so re-adopting the same
    /// directory later does not silently resume paying for turns.
    #[test]
    fn removing_the_serving_account_takes_the_pointer_too() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let dir = {
            let mut s = Slots::open_for_update(&paths, "codex").unwrap();
            let rec = s.create("company").unwrap();
            s.set_serving("company").unwrap();
            s.remove("company").unwrap();
            rec.config_dir
        };
        let mut s = Slots::open_for_update(&paths, "codex").unwrap();
        s.adopt("company", &dir).unwrap();
        assert_eq!(
            Slots::open_for(&paths, "codex").unwrap().serving_dir(),
            None,
            "adopting the same directory back does not make it serve again"
        );
    }

    /// What the shim writes on Codex's status screen has to be the account the
    /// proxy will actually bill, which is the one directing turns OR - far more
    /// often, because nobody has run `serve` - the default it falls back to.
    /// Naming only the explicit case leaves the common case anonymous, which is
    /// the complaint that started this.
    #[test]
    fn the_payer_is_the_server_or_the_default_behind_it() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        {
            let mut s = Slots::open_for_update(&paths, "codex").unwrap();
            s.create("main").unwrap();
            s.create("company").unwrap();
            s.set_default("main").unwrap();
        }
        let open = || Slots::open_for(&paths, "codex").unwrap();
        assert_eq!(
            open().payer().as_deref(),
            Some("main"),
            "with nobody serving, the default pays"
        );
        open().set_serving("company").unwrap();
        assert_eq!(
            open().payer().as_deref(),
            Some("company"),
            "and the account directing turns takes over"
        );
        Slots::open_for_update(&paths, "codex")
            .unwrap()
            .remove("company")
            .unwrap();
        assert_eq!(
            open().payer().as_deref(),
            Some("main"),
            "and it hands back when that account is gone"
        );
    }

    #[test]
    fn explicit_off_survives_pruning_and_unrelated_removal() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        {
            let mut slots = Slots::open_for_update(&paths, "codex").unwrap();
            slots.create("main").unwrap();
            slots.create("other").unwrap();
            slots.set_default("main").unwrap();
            slots.set_serving_off().unwrap();
            slots.remove("other").unwrap();
        }
        let slots = Slots::open_for(&paths, "codex").unwrap();
        slots.prune_serving();
        assert!(
            slots.serving_is_off(),
            "maintenance re-enabled managed auth"
        );
        assert_eq!(slots.payer(), None, "off fell through to the default");
    }

    #[test]
    fn an_unreadable_serving_marker_never_claims_the_default_as_payer() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        {
            let mut slots = Slots::open_for_update(&paths, "codex").unwrap();
            slots.create("main").unwrap();
            slots.set_default("main").unwrap();
        }
        let slots = Slots::open_for(&paths, "codex").unwrap();
        std::fs::write(slots.serving_file(), [0xff]).unwrap();
        assert!(
            slots.serving_is_off(),
            "the compatibility bool must fail closed when state is unreadable"
        );
        assert_eq!(
            slots.payer(),
            None,
            "an unreadable state was presented as managed payment"
        );
    }

    #[test]
    fn checked_serving_state_distinguishes_absent_off_on_and_invalid() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        assert!(
            !serving_is_off_checked(&paths, "codex").unwrap(),
            "only marker absence is the legacy fallback"
        );

        let mut slots = Slots::open_for_update(&paths, "codex").unwrap();
        slots.create("main").unwrap();
        slots.set_serving_off().unwrap();
        assert!(serving_is_off_checked(&paths, "codex").unwrap());
        slots.set_serving("main").unwrap();
        assert!(!serving_is_off_checked(&paths, "codex").unwrap());

        std::fs::write(slots.serving_file(), b"relative-marker").unwrap();
        assert!(serving_is_off_checked(&paths, "codex").is_err());
        std::fs::write(slots.serving_file(), [0xff]).unwrap();
        assert!(serving_is_off_checked(&paths, "codex").is_err());
    }

    #[test]
    fn repeating_a_pointer_value_has_a_new_generation() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut slots = Slots::open_for_update(&paths, "codex").unwrap();
        slots.create("main").unwrap();
        slots.set_default("main").unwrap();
        let (before_dir, before_generation) = slots.serving_choice();

        slots.set_serving("main").unwrap();
        let (after_dir, after_generation) = slots.serving_choice();
        assert_eq!(before_dir, after_dir, "the account path really repeated");
        assert_ne!(
            before_generation, after_generation,
            "the explicit serving rewrite must still be observable"
        );
    }

    /// A pointer written before the account was removed - or before removal
    /// learned to take it along - sits on disk naming a directory nobody holds.
    /// serving_dir() refuses to answer with it, so it is inert; adopt that same
    /// directory back and it is a live pointer again, silently paying.
    #[test]
    fn adopting_a_directory_a_dead_pointer_names_does_not_resume_paying() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let orphan = root.path().join("codex-company");
        std::fs::create_dir_all(&orphan).unwrap();
        let s = Slots::open_for(&paths, "codex").unwrap();
        std::fs::create_dir_all(paths.store_dir()).unwrap();
        std::fs::write(s.serving_file(), orphan.to_string_lossy().as_bytes()).unwrap();
        drop(s);

        let mut s = Slots::open_for_update(&paths, "codex").unwrap();
        s.adopt("company", &orphan).unwrap();
        assert_eq!(
            Slots::open_for(&paths, "codex").unwrap().serving_dir(),
            None,
            "the directory is registered again, but nobody asked it to pay"
        );
    }

    #[test]
    fn create_persists_and_reloads() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let rec = {
            let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
            s.create("work").unwrap()
        };
        // config_dir is absolute and under the store's slots dir; the dir exists.
        assert!(rec.config_dir.is_absolute());
        assert!(rec.config_dir.starts_with(paths.store_dir().join("slots")));
        assert!(rec.config_dir.is_dir(), "slot dir was created");
        assert!(!rec.adopted);
        // A fresh open sees it (persisted to slots.json).
        let s2 = Slots::open(&paths).unwrap();
        assert_eq!(s2.get("work").unwrap().id, rec.id);
        assert_eq!(s2.list().len(), 1);
    }

    // Codex isolates an account the same way Claude does - its own home dir via
    // CODEX_HOME - so the slot model has to hold both without either tool seeing
    // the other's accounts or moving the other's pointer.
    #[test]
    fn slots_are_scoped_to_their_tool() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        {
            let mut c = Slots::open_for_update(&paths, "claude-code").unwrap();
            c.create("work").unwrap();
        }
        {
            // The SAME name on another tool is a different account, not a clash.
            let mut x = Slots::open_for_update(&paths, "codex").unwrap();
            x.create("work").unwrap();
        }
        let c = Slots::open_for(&paths, "claude-code").unwrap();
        let x = Slots::open_for(&paths, "codex").unwrap();
        assert_eq!(c.list().len(), 1, "claude sees only its own");
        assert_eq!(x.list().len(), 1, "codex sees only its own");
        assert_ne!(
            c.get("work").unwrap().config_dir,
            x.get("work").unwrap().config_dir,
            "two tools never share a directory"
        );
        // Pointers are independent: switching Codex must not move Claude.
        c.set_default("work").unwrap();
        assert_eq!(c.default_dir(), Some(c.get("work").unwrap().config_dir));
        assert_eq!(x.default_dir(), None, "codex has no default yet");
        x.set_default("work").unwrap();
        assert_eq!(c.default_dir(), Some(c.get("work").unwrap().config_dir));
        assert_eq!(x.default_dir(), Some(x.get("work").unwrap().config_dir));
    }

    // Slots registered before tools were distinguished are Claude's - that is the
    // only kind that existed - and must keep working across the upgrade.
    #[test]
    fn a_slot_recorded_without_a_tool_is_claudes() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        std::fs::create_dir_all(paths.store_dir()).unwrap();
        std::fs::write(
            paths.store_dir().join("slots.json"),
            br#"[{"name":"old","id":"abc","config_dir":"/tmp/old-slot","adopted":true}]"#,
        )
        .unwrap();
        let c = Slots::open_for(&paths, "claude-code").unwrap();
        assert_eq!(c.list().len(), 1, "the pre-upgrade slot still lists");
        assert_eq!(c.get("old").unwrap().tool, "claude-code");
        let x = Slots::open_for(&paths, "codex").unwrap();
        assert!(x.list().is_empty(), "it was never a codex slot");
        // And Claude's pointer file keeps its established name, so an upgrade
        // does not silently unset the user's default account.
        c.set_default("old").unwrap();
        assert!(paths.store_dir().join("active-claude").exists());
    }

    // A slot called `claude` reads as ~/.claude and is not: it points wherever it
    // was made. A real user lost their bearings on exactly that, so the name is
    // refused at the point it would be created rather than explained afterwards.
    // Two different questions were answered by one pointer: WHERE a new session
    // starts (which decides the conversations `-r` can offer) and WHO pays for a
    // turn. A user who only wanted the second got the first as well, and their
    // conversations appeared to vanish.
    #[test]
    fn where_you_start_and_who_serves_are_separate_answers() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
        let home = s.create("home").unwrap();
        let payer = s.create("payer").unwrap();

        s.set_default("home").unwrap();
        assert_eq!(s.default_dir(), Some(home.config_dir.clone()));
        // Nothing has been said about who serves, so the account you launch in
        // pays for its own turns - the behaviour anyone would assume.
        assert_eq!(s.serving_dir(), None);

        // Hand the turns to another account WITHOUT moving where sessions start.
        s.set_serving("payer").unwrap();
        assert_eq!(s.serving_dir(), Some(payer.config_dir.clone()));
        assert_eq!(
            s.default_dir(),
            Some(home.config_dir.clone()),
            "the conversation store is untouched - this is the whole point"
        );

        // Moving where you start also settles who pays, so the two cannot drift
        // into a state nobody asked for.
        s.set_default("payer").unwrap();
        assert_eq!(s.serving_dir(), None, "a fresh start pays for itself");
    }

    #[test]
    fn a_name_that_reads_as_a_tools_home_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
        for bad in ["claude", "Claude", "codex", "claude-code", ".claude"] {
            let e = s.create(bad).expect_err("refused");
            let msg = e.to_string();
            assert!(msg.contains("reads as the tool's own home"), "{msg}");
            assert!(msg.contains("-account"), "it names a usable one: {msg}");
        }
        // Adoption is the same decision, so it refuses the same names.
        let dir = root.path().join("some-home");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(s.adopt("codex", &dir).is_err());
        // Anything that names the ACCOUNT is fine, including a name that merely
        // contains a tool's name.
        assert!(s.create("claude-personal").is_ok());
        assert!(s.create("work").is_ok());
        // And renaming INTO one is refused too - it is the same mistake, later.
        assert!(s.rename("work", "codex").is_err());
        // Renaming a slot that already HAS such a name out of it must work, or
        // an existing install could never be fixed.
        s.records.push(SlotRecord {
            name: "claude".into(),
            id: "legacy".into(),
            config_dir: root.path().join("legacy"),
            adopted: true,
            tool: "claude-code".into(),
        });
        assert!(
            s.rename("claude", "youdie006").unwrap(),
            "the way out works"
        );
    }

    #[test]
    fn a_suggested_name_steps_around_what_is_taken() {
        assert_eq!(suggest_non_colliding("claude", &[]), "claude-account");
        assert_eq!(
            suggest_non_colliding("claude", &["claude-account".into()]),
            "claude-account2"
        );
        assert_eq!(
            suggest_non_colliding("Codex", &["codex-account".into(), "codex-account2".into()]),
            "codex-account3"
        );
    }

    /// A suggestion is printed as `swapdex run <name>` and typed back by hand,
    /// so it has to be a name a command line can carry: a leading `-` is read
    /// as an option, and the remedy fails where it is pasted.
    #[test]
    fn a_suggested_name_can_be_typed_back() {
        assert_eq!(suggest_non_colliding("-", &[]), "account");
        assert_eq!(suggest_non_colliding("-x", &[]), "x-account");
        assert_eq!(suggest_non_colliding("-", &["account".into()]), "account2");
    }

    #[test]
    fn duplicate_and_empty_names_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
        s.create("work").unwrap();
        assert!(s.create("work").is_err(), "duplicate name rejected");
        assert!(s.create("   ").is_err(), "empty name rejected");
    }

    #[test]
    fn failed_initialization_never_registers_the_slot() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut slots = Slots::open_for_update(&paths, "claude-code").unwrap();

        let error = slots
            .create_initialized("work", |_| anyhow::bail!("marker write failed"))
            .expect_err("initialization must fail");

        assert!(error.to_string().contains("marker write failed"));
        assert!(slots.get("work").is_none());
        assert!(Slots::open(&paths).unwrap().get("work").is_none());
    }

    #[test]
    fn id_is_stable_and_name_independent() {
        // Two slots created back-to-back get different ids (id is not the name).
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
        let a = s.create("alpha").unwrap();
        let b = s.create("beta").unwrap();
        assert_ne!(a.id, b.id);
        assert_ne!(a.id, "alpha", "id is opaque, not the display name");
    }

    #[test]
    fn set_default_points_at_the_slot_dir() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
        let rec = s.create("work").unwrap();
        assert_eq!(s.default_dir(), None, "no default until set");
        s.set_default("work").unwrap();
        assert_eq!(s.default_dir(), Some(rec.config_dir.clone()));
        // Re-open sees the same pointer (persisted on disk).
        assert_eq!(
            Slots::open(&paths).unwrap().default_dir(),
            Some(rec.config_dir)
        );
        assert!(s.set_default("missing").is_err(), "unknown name rejected");
    }

    #[test]
    fn rename_keeps_the_directory_so_the_login_survives() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
        let before = s.create("company2").unwrap();
        assert!(s.rename("company2", "rnd").unwrap());
        let after = s.get("rnd").expect("renamed");
        assert_eq!(
            after.config_dir, before.config_dir,
            "the directory is untouched - the Keychain item is keyed on it"
        );
        assert_eq!(after.id, before.id, "and so is the id");
        assert!(s.get("company2").is_none());
        // Colliding and missing names are refused rather than silently applied.
        s.create("other").unwrap();
        assert!(s.rename("rnd", "other").is_err(), "duplicate refused");
        assert!(
            !s.rename("   ", "x").unwrap_or(false),
            "a blank name is not a rename"
        );
        assert!(!s.rename("ghost", "x").unwrap(), "no such slot");
    }

    #[test]
    fn remove_unregisters_but_never_deletes_the_directory() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
        let rec = s.create("work").unwrap();
        s.set_default("work").unwrap();
        assert!(s.remove("work").unwrap());
        assert!(s.get("work").is_none(), "the mapping is gone");
        assert!(
            rec.config_dir.is_dir(),
            "the directory - and the login in it - is left alone"
        );
        assert_eq!(
            s.default_dir(),
            None,
            "a pointer at the removed slot is cleared, not left dangling"
        );
        // Gone means gone, and a second removal is not an error.
        assert!(!s.remove("work").unwrap());
        // It survives a reopen.
        assert!(Slots::open(&paths).unwrap().get("work").is_none());
    }

    #[test]
    fn adopt_registers_an_existing_dir_without_moving_it() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let existing = root.path().join("dot-claude-company");
        std::fs::create_dir_all(&existing).unwrap();
        let mut s = Slots::open_for_update(&paths, "claude-code").unwrap();
        let rec = s.adopt("company", &existing).unwrap();
        assert_eq!(rec.config_dir, existing, "config dir is the existing path");
        assert!(rec.adopted);
        assert!(existing.is_dir(), "the existing dir is left in place");
        // A non-existent dir is refused.
        assert!(s.adopt("nope", &root.path().join("absent")).is_err());
    }
}

#[cfg(test)]
mod adopt_history_tests {
    use super::*;

    fn write(p: &std::path::Path, body: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    /// Turning an isolated history into a shared one must not lose a
    /// conversation. Anything the slot has and the shared store does not is
    /// carried over; anything already there is left alone, because the shared
    /// copy is the one every account can see.
    #[test]
    fn conversations_only_the_slot_had_are_carried_over() {
        let t = tempfile::tempdir().unwrap();
        let shared = t.path().join("bare/projects");
        let slot = t.path().join("slot/projects");
        write(&shared.join("projA/one.jsonl"), "shared-one");
        write(&slot.join("projA/two.jsonl"), "slot-two");
        write(&slot.join("projB/three.jsonl"), "slot-three");
        // Same path in both: the shared one wins and is not overwritten.
        write(&slot.join("projA/one.jsonl"), "slot-version");

        let moved = carry_history_into_shared(&slot, &shared, false).unwrap();
        assert_eq!(moved, 2, "two files were only in the slot");
        assert_eq!(
            std::fs::read_to_string(shared.join("projA/one.jsonl")).unwrap(),
            "shared-one",
            "an existing shared conversation is never overwritten"
        );
        assert_eq!(
            std::fs::read_to_string(shared.join("projA/two.jsonl")).unwrap(),
            "slot-two"
        );
        assert_eq!(
            std::fs::read_to_string(shared.join("projB/three.jsonl")).unwrap(),
            "slot-three"
        );
    }

    /// The slot's own copies stay where they are. Nothing is deleted by this
    /// step - the caller decides what to do with the directory afterwards, and
    /// a half-finished merge must leave the originals readable.
    #[test]
    fn the_slots_own_copies_are_left_in_place() {
        let t = tempfile::tempdir().unwrap();
        let shared = t.path().join("bare/projects");
        let slot = t.path().join("slot/projects");
        write(&slot.join("p/a.jsonl"), "x");
        carry_history_into_shared(&slot, &shared, false).unwrap();
        assert!(
            slot.join("p/a.jsonl").exists(),
            "originals survive the copy"
        );
    }

    /// A preview that changes what it previews is worse than none: its answer
    /// is only true the first time, and the second run reports zero because the
    /// first already did the work. Caught on a real machine, where `--dry-run`
    /// said "4 conversations" and then the real run said "0".
    #[test]
    fn a_dry_run_counts_and_writes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let shared = t.path().join("bare/projects");
        let slot = t.path().join("slot/projects");
        write(&slot.join("p/a.jsonl"), "x");
        write(&slot.join("p/b.jsonl"), "y");

        assert_eq!(carry_history_into_shared(&slot, &shared, true).unwrap(), 2);
        assert!(!shared.exists(), "a dry run creates nothing");
        // And it is repeatable: the same answer every time it is asked.
        assert_eq!(carry_history_into_shared(&slot, &shared, true).unwrap(), 2);
    }

    #[test]
    fn a_slot_with_no_history_carries_nothing() {
        let t = tempfile::tempdir().unwrap();
        let shared = t.path().join("bare/projects");
        assert_eq!(
            carry_history_into_shared(&t.path().join("slot/projects"), &shared, false).unwrap(),
            0
        );
    }
}

#[cfg(test)]
mod rename_any_tool_tests {
    use super::*;
    use crate::paths::Paths;

    /// Renaming looked the account up in the CLAUDE registry only, so a Codex
    /// slot was never found: the snapshot was renamed and the slot kept its old
    /// name. Seen on a real machine, where `ls` said `codex` and the registry
    /// still said `A`.
    #[test]
    fn a_slot_of_any_tool_can_be_found_by_name() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(t.path());
        let mut codex = Slots::open_for_update(&paths, "codex").unwrap();
        codex.create("A").unwrap();

        assert!(
            find_any_tool(&paths, "A").is_some(),
            "a codex slot must be findable without naming its tool"
        );
        assert!(find_any_tool(&paths, "nope").is_none());

        drop(codex);
        let mut claude = Slots::open_for_update(&paths, "claude-code").unwrap();
        claude.create("bureau").unwrap();
        assert_eq!(
            find_any_tool(&paths, "bureau").map(|(t, _)| t),
            Some("claude-code".to_string()),
            "and a claude slot still resolves to its own tool"
        );
        assert_eq!(
            find_any_tool(&paths, "A").map(|(t, _)| t),
            Some("codex".to_string())
        );
    }
}

#[cfg(test)]
mod registry_durability_tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// Two writers must not both hold a view of the registry one is replacing.
    ///
    /// `slots.json` holds every account of every tool and is rewritten whole,
    /// so two swapdex processes registering at the same time each write their
    /// own view back and one account is lost - while BOTH report it registered.
    /// Its directory and its login stay on disk, unknown to swapdex.
    #[test]
    fn a_registry_change_holds_the_registry_lock() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::rooted(d.path());
        let first = Slots::open_for_update(&p, "claude-code").unwrap();
        assert!(
            Slots::open_for_update(&p, "claude-code").is_err(),
            "a second writer must wait, not read a view the first is about to replace"
        );
        drop(first);
        Slots::open_for_update(&p, "claude-code")
            .expect("and it goes through once the first is done");
    }

    /// The account registry must be replaced, never truncated in place.
    ///
    /// One file holds every tool's slots. `fs::write` truncates the destination
    /// and then writes into it, so a crash, a full disk, or a kill in that
    /// window leaves an empty or half-written registry - and every account on
    /// the machine is gone. Writing a temp file and renaming it over the
    /// destination has no such window; the inode changes because the file was
    /// replaced rather than overwritten.
    #[test]
    fn saving_the_registry_replaces_the_file_instead_of_truncating_it() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let file = {
            let mut s = Slots::open_for_update(&paths, "codex").unwrap();
            s.create("company").unwrap();
            s.file.clone()
        };
        let before = std::fs::metadata(&file).unwrap().ino();

        {
            let mut s = Slots::open_for_update(&paths, "codex").unwrap();
            s.create("second").unwrap();
        }
        let after = std::fs::metadata(&file).unwrap().ino();

        assert_ne!(
            before, after,
            "slots.json was overwritten in place - a crash mid-write loses every account"
        );
    }
}

#[cfg(test)]
mod shared_files_per_tool_tests {
    use super::*;

    /// Codex reads hooks and command rules from CODEX_HOME, which in a slot is
    /// the slot. Left out, a hook installed in `~/.codex/hooks.json` never ran
    /// for a session on another account, and a command allowed once was asked
    /// about again on every account.
    #[test]
    fn a_codex_slot_gets_the_users_hooks_and_rules() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let slot = root.path().join("slot");
        std::fs::create_dir_all(source.join("rules")).unwrap();
        std::fs::create_dir_all(&slot).unwrap();
        std::fs::write(source.join("hooks.json"), b"{\"hooks\":{}}").unwrap();
        std::fs::write(source.join("rules/default.rules"), b"# mine\n").unwrap();
        assert_eq!(
            link_shared_config(&slot, &source, "codex"),
            ["hooks.json", "rules"]
        );
        assert!(same_file(
            &slot.join("hooks.json"),
            &source.join("hooks.json")
        ));
        assert!(slot.join("rules/default.rules").exists());

        // Rules a slot already has are its own and stay.
        let own = root.path().join("own");
        std::fs::create_dir_all(own.join("rules")).unwrap();
        std::fs::write(own.join("rules/mine.rules"), b"# slot\n").unwrap();
        assert_eq!(link_shared_config(&own, &source, "codex"), ["hooks.json"]);
        assert!(own.join("rules/mine.rules").exists());
        assert_eq!(unshared_config(&own, &source, "codex"), ["rules"]);
    }

    #[test]
    fn unshared_config_reports_regular_files_and_directories() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let slot = root.path().join("slot");
        for dir in [&source, &slot] {
            std::fs::create_dir_all(dir.join("agents")).unwrap();
            std::fs::write(dir.join("settings.json"), b"{}").unwrap();
        }
        assert_eq!(
            unshared_config(&slot, &source, "claude-code"),
            vec!["settings.json", "agents"]
        );
    }

    #[test]
    fn unshared_config_ignores_symlinks_even_when_the_target_is_missing() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let slot = root.path().join("slot");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&slot).unwrap();
        std::fs::write(source.join("settings.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(root.path().join("missing"), slot.join("settings.json"))
            .unwrap();
        assert!(unshared_config(&slot, &source, "claude-code").is_empty());
    }

    #[test]
    fn unshared_config_ignores_names_absent_from_the_source_or_slot() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let slot = root.path().join("slot");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&slot).unwrap();
        std::fs::write(slot.join("settings.json"), b"{}").unwrap();
        std::fs::create_dir_all(source.join("agents")).unwrap();
        assert!(unshared_config(&slot, &source, "claude-code").is_empty());
    }

    /// Claude's list is Claude's. gemini and antigravity fell through to it, so
    /// creating a slot for either symlinked `settings.json`, `CLAUDE.md` and
    /// `projects` - Claude's entire conversation store - into it. Neither tool
    /// reads any of them, and claiming a file is shared when it is not is the
    /// part that matters: nothing here knows what those two share, and saying
    /// nothing is the honest answer.
    #[test]
    fn no_tool_inherits_another_tools_shared_set() {
        for tool in ["gemini", "antigravity"] {
            let got = shared_files(tool);
            for claude_only in SHARED_CONFIG_FILES {
                assert!(
                    !got.contains(claude_only),
                    "{tool} claims Claude's {claude_only} is shared"
                );
            }
            for codex_only in SHARED_CONFIG_FILES_CODEX {
                assert!(
                    !got.contains(codex_only),
                    "{tool} claims Codex's {codex_only} is shared"
                );
            }
        }
        // The two that are defined keep theirs.
        for name in ["hooks.json", "rules"] {
            assert!(shared_files("codex").contains(&name), "codex: {name}");
            assert!(!shared_files("claude-code").contains(&name));
        }
        assert!(shared_files("claude-code").contains(&"projects"));
        assert!(shared_files("codex").contains(&"sessions"));
    }
}
