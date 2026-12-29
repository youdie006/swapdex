//! One `AuthTool` per supported CLI. An adapter knows where a tool keeps its
//! login on disk and how to capture/apply/inspect it. Secrets live only inside
//! `Snapshot` (as `Secret`); `Account` is the redacted, serializable identity.

use crate::paths::Paths;
use crate::secret::Secret;
use anyhow::Result;
use serde::Serialize;

pub(crate) mod antigravity;
pub(crate) mod claude;
mod gemini;
pub(crate) use antigravity::token_fingerprint as antigravity_fingerprint;
pub(crate) use gemini::jwt_claim as gemini_jwt_claim;
pub(crate) mod codex;

/// A tool's live account identity, safe to print/serialize - no tokens.
#[derive(Serialize, Clone)]
pub struct Account {
    pub tool: &'static str,
    pub account_id: String,
    pub display: String,
    pub email: Option<String>,
    pub tier: Option<String>,
    pub expires_at: Option<i64>,
}

/// A captured login: named opaque parts, each a `Secret`. Claude has
/// ("credentials", ..) + ("oauth_account", ..); Codex has ("auth", ..).
pub struct Snapshot {
    pub tool: &'static str,
    pub blobs: Vec<(String, Secret)>,
}

impl Snapshot {
    pub fn part(&self, name: &str) -> Option<&Secret> {
        self.blobs.iter().find(|(n, _)| n == name).map(|(_, s)| s)
    }
}

pub trait AuthTool: Send + Sync {
    fn name(&self) -> &'static str;
    fn present(&self, paths: &Paths) -> bool;
    /// Is the login THIS environment manages still here?
    ///
    /// `present` answers "is anyone signed in", which is right for a listing and
    /// wrong for checking that a sign-out took: on macOS it can read another
    /// profile's Keychain item, which a sign-out deliberately never deletes.
    /// Defaults to `present` for the tools whose credential is a plain file.
    fn managed_present(&self, paths: &Paths) -> bool {
        self.present(paths)
    }
    fn capture(&self, paths: &Paths) -> Result<Snapshot>;
    fn apply(&self, paths: &Paths, snap: &Snapshot) -> Result<()>;
    fn identity(&self, paths: &Paths) -> Result<Option<Account>>;
}

pub fn all() -> Vec<Box<dyn AuthTool>> {
    // Claude Code first: it is the most common tool, and this order drives
    // every user-facing iteration (setup, ls, status, doctor).
    vec![
        Box::new(claude::Claude),
        Box::new(codex::Codex),
        Box::new(gemini::Gemini),
        Box::new(antigravity::Antigravity),
    ]
}

/// Every tool swapdex can hold an account for.
///
/// This pair was written out by hand in a dozen places while four adapters
/// existed, so an account living only as a Gemini or Antigravity slot was
/// invisible to `ls`, unreachable by `rm`, and silently left out of `export`.
/// One list, one place, so adding an adapter cannot leave half the commands
/// behind again.
pub fn names() -> Vec<&'static str> {
    all().iter().map(|a| a.name()).collect()
}

pub fn by_name(name: &str) -> Option<Box<dyn AuthTool>> {
    all().into_iter().find(|a| a.name() == name)
}
