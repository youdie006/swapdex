//! A Claude account's one-year token, from `claude setup-token`.
//!
//! A Claude sign-in ends about 27 days after it is made, and renewing does not
//! move that end (see `refresh::LOGIN_END_NOTICE_MS`). `claude setup-token`
//! issues a token that lasts a year instead, for model requests only. swapdex
//! keeps one beside the account and, as the sign-in's end arrives, puts it where
//! the login was, in the shape Claude Code itself builds for
//! CLAUDE_CODE_OAUTH_TOKEN: no refresh token and no expiry. Nothing then tries
//! to renew it, the proxy serves with it, and a session in the account keeps
//! going. claude.ai connectors and Remote Control need the full sign-in, so
//! they stop until the next /login replaces the token.

use crate::paths::Paths;
use crate::refresh::LoginEnd;
use crate::secret::Secret;
use anyhow::Context as _;
use std::path::Path;
use zeroize::Zeroize as _;

pub const FILE: &str = ".swapdex-long-token.json";
const VERSION: u8 = 1;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// `claude setup-token` asks for a year (31536000 s in the 2.1.325 binary).
/// The token does not say when it was made, so the year is counted from when
/// swapdex was given it, and said as "about".
pub const LIFETIME_MS: i64 = 365 * DAY_MS;

/// How long before the sign-in's end the token takes over. Longer than the
/// proxy's half-hourly sweep, so some sweep always lands before the first
/// renewal that the server would refuse.
pub const TAKE_OVER_LEAD_MS: i64 = 45 * 60 * 1000;
const _: () = assert!(TAKE_OVER_LEAD_MS as u128 > crate::proxy::KEEP_ALIVE_EVERY.as_millis());

/// How close the token's own end is before `ls` names it.
pub const END_NOTICE_MS: i64 = 30 * DAY_MS;

/// How long a reading of an account on its token stands before a new one is
/// taken. Served turns renew it as they go, so an account in use is never
/// asked; an idle one costs a one-token request every quarter hour at most.
pub const READ_AGAIN_AFTER_SECS: i64 = 15 * 60;

/// What comes before the minutes left until an account is asked again. The
/// proxy's log leaves the rest out when it looks for a change.
pub const NEXT_TRY: &str = "; next try in ";

/// The usage of an account on its 1-year token.
///
/// The usage endpoint refuses the token (403, "OAuth token does not meet scope
/// requirement user:profile"), so the readings come from rate-limit headers:
/// those of the turns the proxy served with it, or, when the newest is older
/// than [`READ_AGAIN_AFTER_SECS`], those of a one-token request made now. Until
/// that request existed, an account that was not serving showed no usage at
/// all. A failed request falls back to the last reading, whatever its age; the
/// caller shows how old it is.
pub fn usage(paths: &Paths, name: &str, dir: &Path) -> Result<crate::quota_cache::Entry, String> {
    let read = |e: &crate::quota_cache::Entry| e.five_h.is_some() || e.seven_d.is_some();
    let last = crate::quota_cache::load(paths)
        .get(name)
        .filter(|e| read(e))
        .cloned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    if let Some(e) = &last {
        if (0..READ_AGAIN_AFTER_SECS).contains(&(now - e.at)) {
            return Ok(e.clone());
        }
    }
    let failed = |why: &str| {
        format!("on its 1-year token, and a one-token request to read its usage got {why}")
    };
    // One swapdex asks at a time: the proxy and a dashboard can find the same
    // account due in the same second, and the waits below are written by
    // whoever holds this, so two writers cannot drop each other's.
    let Some(_lock) = probe_lock(paths) else {
        return last.ok_or_else(|| {
            "on its 1-year token; another swapdex is reading its usage now".to_string()
        });
    };
    // Look again under the lock: whoever held it may have just read this one.
    let last = crate::quota_cache::load(paths)
        .get(name)
        .filter(|e| read(e))
        .cloned();
    if let Some(e) = &last {
        if (0..READ_AGAIN_AFTER_SECS).contains(&(now - e.at)) {
            return Ok(e.clone());
        }
    }
    let mut holds = load_holds(paths);
    if let Some(hold) = holds.get(name).filter(|h| h.retry_at > now) {
        let mins = (hold.retry_at - now + 59) / 60;
        return last.ok_or_else(|| format!("{}{NEXT_TRY}{mins} min", failed(&hold.why)));
    }
    let Some(long) = load(dir) else {
        return last.ok_or_else(|| "on its 1-year token, which could not be read".to_string());
    };
    let (why, wait) = match crate::quota::probe_headers(long.token()) {
        Ok((code, headers)) => match crate::proxy::ratelimit::from_headers(&headers) {
            Some(q) if q.used_of("5h").is_some() || q.used_of("7d").is_some() => {
                crate::quota_cache::note_served_usage(
                    paths,
                    name,
                    (q.used_of("5h"), q.reset_of("5h")),
                    (q.used_of("7d"), q.reset_of("7d")),
                );
                // A throttled answer can still carry the usage. Keep the
                // reading, and the wait it asks for if that outlasts the
                // reading's own quarter hour. For a spent window that is the time
                // until its reset, and a reset by hand comes sooner.
                let throttled = q.closed() == crate::proxy::ratelimit::Closed::Nothing;
                let wait = retry_after(&headers).filter(|_| throttled);
                match wait.filter(|w| *w > READ_AGAIN_AFTER_SECS) {
                    Some(wait) => {
                        holds.insert(
                            name.to_string(),
                            Hold {
                                retry_at: now + wait,
                                why: format!("HTTP {code} asking to wait {} min", wait / 60),
                            },
                        );
                        save_holds(paths, &holds);
                    }
                    None => {
                        if holds.remove(name).is_some() {
                            save_holds(paths, &holds);
                        }
                    }
                }
                match crate::quota_cache::load(paths)
                    .get(name)
                    .filter(|e| read(e))
                {
                    Some(e) => return Ok(e.clone()),
                    None => (format!("HTTP {code}, but its reading was not kept"), None),
                }
            }
            _ => (
                format!("HTTP {code} with no usage in it"),
                retry_after(&headers),
            ),
        },
        Err(why) => (why, None),
    };
    // A failure is not a reading, so it gets a wait of its own: the dashboard
    // reads every 45 s and the proxy every 60 s, and both would ask again.
    let retry_at = now + wait.unwrap_or(0).max(READ_AGAIN_AFTER_SECS);
    holds.insert(
        name.to_string(),
        Hold {
            retry_at,
            why: why.clone(),
        },
    );
    save_holds(paths, &holds);
    last.ok_or_else(|| failed(&why))
}

/// When an account on its token may be sent the one-token request again
/// after one failed, and what that one got.
#[derive(serde::Serialize, serde::Deserialize)]
struct Hold {
    retry_at: i64,
    why: String,
}

fn probe_lock_file(paths: &Paths) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::create_dir_all(paths.store_dir()).ok()?;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(paths.store_dir().join(".long-token-probes.lock"))
        .ok()
}

/// The probe lock, if no other swapdex holds it.
fn probe_lock(paths: &Paths) -> Option<std::fs::File> {
    let file = probe_lock_file(paths)?;
    fs2::FileExt::try_lock_exclusive(&file).ok()?;
    Some(file)
}

/// Change the waits under the probe lock, after any probe in flight has
/// recorded its own.
fn update_holds(
    paths: &Paths,
    change: impl FnOnce(&mut std::collections::HashMap<String, Hold>) -> bool,
) {
    let Some(file) = probe_lock_file(paths) else {
        return;
    };
    if fs2::FileExt::lock_exclusive(&file).is_err() {
        return;
    }
    let mut holds = load_holds(paths);
    if change(&mut holds) {
        save_holds(paths, &holds);
    }
}

/// Move an account's wait to its new name.
pub fn rename_account(paths: &Paths, old: &str, new: &str) {
    update_holds(paths, |holds| match holds.remove(old) {
        Some(hold) => {
            holds.insert(new.to_string(), hold);
            true
        }
        None => false,
    });
}

/// Drop an account's wait, so the next account under its name is asked.
pub fn forget_account(paths: &Paths, name: &str) {
    update_holds(paths, |holds| holds.remove(name).is_some());
}

fn holds_path(paths: &Paths) -> std::path::PathBuf {
    paths.store_dir().join("long-token-probes.json")
}

fn load_holds(paths: &Paths) -> std::collections::HashMap<String, Hold> {
    std::fs::read(holds_path(paths))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_holds(paths: &Paths, holds: &std::collections::HashMap<String, Hold>) {
    if let Ok(bytes) = serde_json::to_vec(holds) {
        let _ = std::fs::create_dir_all(paths.store_dir());
        let _ = crate::atomic::write_secret(&holds_path(paths), &bytes);
    }
}

/// A `Retry-After` given in seconds. The HTTP-date form is not read: getting
/// it wrong would hold an account far too long or not at all.
fn retry_after(headers: &[(String, String)]) -> Option<i64> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, value)| value.trim().parse::<i64>().ok())
        .filter(|secs| (0..=24 * 3600).contains(secs))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Stored {
    version: u8,
    token: String,
    saved_at_ms: i64,
}

pub struct LongToken {
    token: Secret,
    pub saved_at_ms: i64,
}

impl LongToken {
    pub fn ends_at_ms(&self) -> i64 {
        self.saved_at_ms.saturating_add(LIFETIME_MS)
    }

    fn token(&self) -> &str {
        std::str::from_utf8(self.token.expose()).unwrap_or_default()
    }
}

/// Whether `token` looks like what `claude setup-token` prints.
pub fn well_formed(token: &str) -> bool {
    token.starts_with("sk-ant-oat")
        && (40..=512).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn save(dir: &Path, token: &str, now_ms: i64) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec(&Stored {
        version: VERSION,
        token: token.to_string(),
        saved_at_ms: now_ms,
    })?;
    let written = crate::atomic::write_secret(&dir.join(FILE), &bytes);
    bytes.zeroize();
    written
}

pub fn load(dir: &Path) -> Option<LongToken> {
    let mut bytes = crate::atomic::read_regular(&dir.join(FILE)).ok()?;
    let stored = serde_json::from_slice::<Stored>(&bytes).ok();
    bytes.zeroize();
    let stored = stored?;
    (stored.version == VERSION && well_formed(&stored.token)).then(|| LongToken {
        token: Secret::new(stored.token.into_bytes()),
        saved_at_ms: stored.saved_at_ms,
    })
}

/// The saved token while its year lasts. Past it the token is refused, and
/// putting it in place of a login would only trade one refusal for another.
pub fn current(dir: &Path, now_ms: i64) -> Option<LongToken> {
    load(dir).filter(|long| long.ends_at_ms() > now_ms)
}

/// Forget the saved token. A store it already stands in keeps it until a
/// /login replaces it; taking it out would sign the account out.
pub fn remove(dir: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(dir.join(FILE)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// `old` with its login replaced by `token`, as Claude Code builds one for
/// CLAUDE_CODE_OAUTH_TOKEN. The rest of the store - MCP servers' logins - and
/// the plan fields Claude Code shows are kept.
pub fn credential_with(old: &[u8], token: &str) -> Option<Vec<u8>> {
    let mut store: serde_json::Value = serde_json::from_slice(old).ok()?;
    let fields = store.as_object_mut()?;
    let before = fields.get("claudeAiOauth").cloned().unwrap_or_default();
    fields.insert(
        "claudeAiOauth".into(),
        serde_json::json!({
            "accessToken": token,
            "refreshToken": null,
            "expiresAt": null,
            "scopes": ["user:inference"],
            "subscriptionType": before["subscriptionType"],
            "rateLimitTier": before["rateLimitTier"],
        }),
    );
    serde_json::to_vec(&store).ok()
}

/// Whether the store already holds this token in place of a login.
pub fn installed(blob: &[u8], long: &LongToken) -> bool {
    serde_json::from_slice::<serde_json::Value>(blob)
        .is_ok_and(|v| v["claudeAiOauth"]["accessToken"].as_str() == Some(long.token()))
}

/// Whether the account runs on its saved token now, in place of a login.
pub fn running_on(paths: &Paths, dir: &Path) -> bool {
    load(dir).is_some_and(|long| {
        crate::claude_authority::credential(paths, dir).is_ok_and(|c| installed(c.bytes(), &long))
    })
}

/// Whether a request's `authorization` value carries the account's saved
/// token. The proxy asks this of every response, so it reads no credential
/// store - on macOS that is a Keychain call.
pub fn sent_with(dir: &Path, authorization: Option<&str>) -> bool {
    authorization
        .and_then(|a| a.strip_prefix("Bearer "))
        .is_some_and(|sent| load(dir).is_some_and(|long| long.token() == sent))
}

/// Whether the saved token should stand in this store: its sign-in has
/// reached, or is about to reach, its fixed end, or it already holds a token
/// that nothing renews - an older one, which a new token replaces. Claude Code
/// marks a sign-in it was refused for as `loginEnded: "time_limit"`. A store
/// with no login at all was signed out on purpose and is left alone.
pub fn due(blob: &[u8], now_ms: i64) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(blob) else {
        return false;
    };
    let oauth = &v["claudeAiOauth"];
    let unrenewable = oauth["accessToken"].as_str().is_some_and(|t| !t.is_empty())
        && oauth["refreshToken"].is_null()
        && oauth["expiresAt"].is_null();
    unrenewable
        || oauth["loginEnded"].as_str() == Some("time_limit")
        || oauth["refreshTokenExpiresAt"]
            .as_i64()
            .is_some_and(|end| end - now_ms <= TAKE_OVER_LEAD_MS)
}

#[derive(Debug, PartialEq, Eq)]
pub enum TakeOver {
    NotSaved,
    NotDue,
    Already,
    Done,
}

/// Put the saved token in place of this account's login if its sign-in's end
/// has come. Done under Claude Code's own refresh lock: Claude Code rereads the
/// store under it before renewing, so a renewal racing this one either lands
/// first, and is read below, or finds the token and has nothing to renew.
pub fn take_over(paths: &Paths, dir: &Path, now_ms: i64) -> anyhow::Result<TakeOver> {
    let Some(long) = current(dir, now_ms) else {
        return Ok(TakeOver::NotSaved);
    };
    let read = |authority: &crate::claude_authority::Authority| {
        authority
            .read(paths)
            .map_err(|_| anyhow::anyhow!("its Claude login could not be read"))
    };
    let authority = crate::claude_authority::resolve(paths, dir)?;
    let before = read(&authority)?;
    if installed(before.bytes(), &long) {
        return Ok(TakeOver::Already);
    }
    if !due(before.bytes(), now_ms) {
        return Ok(TakeOver::NotDue);
    }
    let lock = crate::refresh::claude_lock(&authority.storage_dir)
        .map_err(|e| anyhow::anyhow!("{e:?}"))
        .context("Claude's refresh lock")?;
    let current = read(&authority)?;
    if installed(current.bytes(), &long) {
        return Ok(TakeOver::Already);
    }
    if !due(current.bytes(), now_ms) {
        return Ok(TakeOver::NotDue);
    }
    let mut replaced = credential_with(current.bytes(), long.token())
        .context("its Claude login is not a credential swapdex can read")?;
    lock.ensure_owned()
        .map_err(|e| anyhow::anyhow!("{e:?}"))
        .context("Claude's refresh lock")?;
    let written = authority.write(paths, current.source(), &replaced);
    replaced.zeroize();
    written.map(|()| TakeOver::Done)
}

/// `take_over` for every Claude account, as (name, outcome) for the log.
pub fn take_over_all(paths: &Paths, now_ms: i64) -> Vec<(String, anyhow::Result<TakeOver>)> {
    let Ok(slots) = crate::slots::Slots::open_for(paths, "claude-code") else {
        return Vec::new();
    };
    slots
        .list()
        .into_iter()
        .filter(|r| current(&r.config_dir, now_ms).is_some())
        .map(|r| (r.name, take_over(paths, &r.config_dir, now_ms)))
        .collect()
}

fn date(at_ms: i64, tz_offset: i64) -> String {
    let (y, m, d) = crate::codex_tls::civil(at_ms / 1000 + tz_offset);
    format!("{y}-{m:02}-{d:02}")
}

/// The login-end note for an account whose token will take over. Sessions go
/// on either way, but the token cannot reach claude.ai connectors or Remote
/// Control, so it still offers the /login that keeps them - unless the account
/// only pays, where the proxy needs nothing but model requests from it.
pub fn covered_end_note(
    end: &LoginEnd,
    name: &str,
    pays_only: bool,
    now_ms: i64,
    tz_offset: i64,
) -> String {
    let clock = |at: i64| crate::proxy::pick::clock_at(at / 1000, now_ms / 1000, tz_offset);
    let run = format!("`swapdex run {}`", crate::util::shell_word(name));
    let when = match end {
        LoginEnd::Ends(at) => format!("by {}, when the login ends", clock(*at)),
        LoginEnd::Ended(at) => format!("within half an hour, as the login ended {}", clock(*at)),
    };
    if pays_only {
        return format!(
            "1-year token takes over {when}; paying needs nothing more, only a {run} \
             session would miss claude.ai connectors"
        );
    }
    match end {
        LoginEnd::Ends(_) => format!(
            "1-year token takes over {when}; /login in a {run} session before then keeps \
             claude.ai connectors"
        ),
        LoginEnd::Ended(_) => format!(
            "1-year token takes over {when}; /login in a {run} session brings back \
             claude.ai connectors"
        ),
    }
}

/// What a note about a saved token asks of the owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asks {
    /// Nothing: an account that only pays loses nothing to its token.
    Nothing,
    /// A /login for claude.ai connectors. The account serves meanwhile.
    Login,
    /// A new token, as the year is nearly or already up.
    NewToken,
}

/// What `ls` and `doctor` say about an account's saved token, and what it asks
/// for: a new token when its year is nearly up, a /login when running on it,
/// since claude.ai connectors are off until then - but nothing for an account
/// that only pays. `None` otherwise.
pub fn status_note(
    paths: &Paths,
    dir: &Path,
    name: &str,
    pays_only: bool,
    now_ms: i64,
) -> Option<(String, Asks)> {
    let long = load(dir)?;
    let tz = crate::proxy::tz_offset();
    let ends = date(long.ends_at_ms(), tz);
    let renew = format!(
        "`claude setup-token`, then `swapdex token {}`",
        crate::util::shell_word(name)
    );
    if long.ends_at_ms() <= now_ms {
        return Some((
            format!("1-year token ended about {ends} - {renew}"),
            Asks::NewToken,
        ));
    }
    if long.ends_at_ms() - now_ms <= END_NOTICE_MS {
        return Some((
            format!("1-year token ends about {ends} - {renew}"),
            Asks::NewToken,
        ));
    }
    let in_use =
        crate::claude_authority::credential(paths, dir).is_ok_and(|c| installed(c.bytes(), &long));
    let run = format!("`swapdex run {}`", crate::util::shell_word(name));
    in_use.then(|| {
        if pays_only {
            let note = format!(
                "running on its 1-year token until about {ends} - paying needs nothing \
                 more; a {run} session has no claude.ai connectors"
            );
            return (note, Asks::Nothing);
        }
        let note = format!(
            "running on its 1-year token until about {ends} - /login in a {run} session \
             brings back claude.ai connectors"
        );
        (note, Asks::Login)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;
    const TOKEN: &str = "sk-ant-oat01-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn login(refresh_end: Option<i64>) -> Vec<u8> {
        let mut oauth = serde_json::json!({
            "accessToken": "sk-ant-oat01-short-lived",
            "refreshToken": "sk-ant-ort01-refresh",
            "expiresAt": NOW + 8 * 3_600_000,
            "scopes": ["user:inference", "user:profile"],
            "subscriptionType": "max",
            "rateLimitTier": "default_claude_max_20x",
        });
        if let Some(end) = refresh_end {
            oauth["refreshTokenExpiresAt"] = end.into();
        }
        serde_json::to_vec(&serde_json::json!({
            "claudeAiOauth": oauth,
            "mcpOAuth": {"server": {"accessToken": "mcp-token"}},
        }))
        .unwrap()
    }

    #[test]
    fn only_a_setup_token_is_taken() {
        assert!(well_formed(TOKEN));
        assert!(!well_formed(
            "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(!well_formed("sk-ant-oat01-short"));
        assert!(!well_formed(&format!("{TOKEN} trailing")));
        assert!(!well_formed(&format!("{TOKEN}\"")));
    }

    #[test]
    fn the_token_stands_where_the_login_was_and_the_rest_is_kept() {
        let replaced = credential_with(&login(Some(NOW)), TOKEN).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&replaced).unwrap();
        let oauth = &v["claudeAiOauth"];
        assert_eq!(oauth["accessToken"], TOKEN);
        assert!(oauth["refreshToken"].is_null(), "nothing left to renew");
        assert!(
            oauth["expiresAt"].is_null(),
            "Claude Code reads null as never"
        );
        assert!(oauth.get("refreshTokenExpiresAt").is_none());
        assert_eq!(oauth["scopes"], serde_json::json!(["user:inference"]));
        assert_eq!(oauth["subscriptionType"], "max");
        assert_eq!(oauth["rateLimitTier"], "default_claude_max_20x");
        assert_eq!(v["mcpOAuth"]["server"]["accessToken"], "mcp-token");
    }

    #[test]
    fn the_token_takes_over_only_as_the_sign_in_ends() {
        assert!(
            !due(&login(None), NOW),
            "no stated end, nothing to wait for"
        );
        assert!(!due(&login(Some(NOW + 3 * 3_600_000)), NOW));
        assert!(!due(&login(Some(NOW + TAKE_OVER_LEAD_MS + 1)), NOW));
        assert!(due(&login(Some(NOW + TAKE_OVER_LEAD_MS)), NOW));
        assert!(due(&login(Some(NOW - 1)), NOW));
        let marked = serde_json::to_vec(&serde_json::json!({
            "claudeAiOauth": {"accessToken": "", "refreshToken": "", "loginEnded": "time_limit"}
        }))
        .unwrap();
        assert!(due(&marked, NOW), "Claude Code was already refused");
        let older = credential_with(&login(Some(NOW + 20 * DAY_MS)), "sk-ant-oat01-older").unwrap();
        assert!(due(&older, NOW), "a new token replaces an older one");
        assert!(!due(b"{}", NOW), "signed out on purpose");
        assert!(!due(b"not json", NOW));
    }

    #[test]
    fn a_saved_token_reads_back_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), TOKEN, NOW).unwrap();
        let long = load(dir.path()).unwrap();
        assert_eq!(long.token(), TOKEN);
        assert_eq!(long.ends_at_ms(), NOW + LIFETIME_MS);
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.path().join(FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
        assert!(remove(dir.path()).unwrap());
        assert!(load(dir.path()).is_none());
        assert!(!remove(dir.path()).unwrap());
    }

    #[test]
    fn a_token_past_its_year_does_not_take_over() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), TOKEN, NOW - LIFETIME_MS).unwrap();
        assert!(load(dir.path()).is_some());
        assert!(current(dir.path(), NOW).is_none());
        assert!(current(dir.path(), NOW - 1).is_some());
        let paths = Paths::rooted(dir.path());
        assert_eq!(
            take_over(&paths, dir.path(), NOW).unwrap(),
            TakeOver::NotSaved
        );
    }

    #[test]
    fn a_token_installed_is_recognised() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), TOKEN, NOW).unwrap();
        let long = load(dir.path()).unwrap();
        assert!(!installed(&login(Some(NOW)), &long));
        assert!(installed(
            &credential_with(&login(Some(NOW)), TOKEN).unwrap(),
            &long
        ));
    }

    #[test]
    fn the_note_offers_the_login_that_keeps_connectors() {
        let ends = covered_end_note(&LoginEnd::Ends(NOW + 3_600_000), "work", false, NOW, 0);
        assert!(
            ends.contains("/login in a `swapdex run work` session")
                && ends.contains("keeps claude.ai connectors")
                && ends.contains("1-year token takes over"),
            "{ends}"
        );
        let ended = covered_end_note(&LoginEnd::Ended(NOW - 1), "work", false, NOW, 0);
        assert!(
            ended.contains("takes over") && ended.contains("brings back claude.ai connectors"),
            "{ended}"
        );
    }

    #[test]
    fn the_note_for_an_account_that_only_pays_asks_for_nothing() {
        for end in [LoginEnd::Ends(NOW + 3_600_000), LoginEnd::Ended(NOW - 1)] {
            let note = covered_end_note(&end, "work", true, NOW, 0);
            assert!(
                note.contains("1-year token takes over")
                    && note.contains("only a `swapdex run work` session")
                    && !note.contains("/login"),
                "{note}"
            );
        }
    }
}
