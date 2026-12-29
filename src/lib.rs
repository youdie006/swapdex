pub mod adapters;
pub mod atomic;
pub mod banner;
pub(crate) mod claude_authority;
pub(crate) mod claude_refresh_lock;
pub mod codex_limits;
pub mod codex_sessions;
pub mod codex_tls;
pub mod codex_usage;
pub mod commands;
pub(crate) mod display;
pub mod live_login;
pub mod long_token;
pub mod mcp;
pub mod native_sessions;
pub mod paths;
pub mod portable;
pub mod proc;
pub mod proxy;
pub mod quota;
pub(crate) mod quota_backoff;
pub mod quota_cache;
pub mod refresh;
pub mod refresh_health;
pub mod secret;
mod self_exe;
pub mod service;
pub mod session_link;
pub mod settings;
pub mod shim;
pub mod slots;
pub mod store;
pub mod tui;
pub mod usage;
pub mod util;
pub mod whereis;

/// What the tests in `tests/` use as well.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_files;
