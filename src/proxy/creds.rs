//! Reading a slot's own credential. The slot is the single source of truth: the
//! token is held in memory for one request and never written anywhere else.

use crate::secret::Secret;
use std::path::Path;

/// The access token stored in this slot, or `None` when the slot has no readable
/// login. Linux/WSL: the slot's `.credentials.json`. macOS: the slot's own
/// Keychain item, whose service name is derived from the config dir the way
/// Claude Code derives it.
pub fn slot_token(dir: &Path) -> Option<Secret> {
    slot_token_detail(dir).ok()
}

pub fn slot_token_for(paths: &crate::paths::Paths, dir: &Path) -> Option<Secret> {
    slot_token_detail_for(paths, dir).ok()
}

pub fn slot_token_detail_for(
    paths: &crate::paths::Paths,
    dir: &Path,
) -> Result<Secret, TokenUnavailable> {
    use crate::adapters::claude::KeychainReadError as K;
    match crate::claude_authority::credential(paths, dir) {
        Ok(credential) => access_token(credential.bytes()).ok_or(TokenUnavailable::NoLogin),
        Err(K::Locked) => Err(TokenUnavailable::KeychainLocked),
        Err(K::Missing | K::NotApplicable) => Err(TokenUnavailable::NoLogin),
    }
}

/// Why a slot's token could not be read, phrased as the thing the user should do.
/// A LOCKED Keychain is the case worth separating: the account is signed in and
/// the environment is what is wrong (a non-interactive ssh session cannot read a
/// secret from the login keychain), so telling the user to sign in again would
/// send them to fix something that is not broken.
pub fn slot_token_detail(dir: &Path) -> Result<Secret, TokenUnavailable> {
    use crate::adapters::claude::KeychainReadError as K;
    match crate::adapters::claude::slot_credential(dir) {
        Ok(credential) => access_token(credential.bytes()).ok_or(TokenUnavailable::NoLogin),
        Err(K::Locked) => Err(TokenUnavailable::KeychainLocked),
        Err(K::Missing | K::NotApplicable) => Err(TokenUnavailable::NoLogin),
    }
}

pub enum TokenUnavailable {
    /// The slot has never been signed into (or its login is unreadable).
    NoLogin,
    /// macOS: the login exists but the keychain will not release it here.
    KeychainLocked,
}

impl TokenUnavailable {
    /// The one next step, for the account named `name`.
    ///
    /// With the tool, because `run` defaults to Claude: this line is printed
    /// while the proxy falls back to the client's own login, so the reader is
    /// already paying for somebody else's turns and needs the right command.
    pub fn remedy(&self, name: &str, tool: &str) -> String {
        let flag = match tool {
            "claude-code" | "claude" => String::new(),
            other => format!(" --tool {other}"),
        };
        match self {
            Self::NoLogin => format!(
                "account '{name}' has no usable login - \
                 `swapdex run {}{flag}` once signs it in",
                crate::util::shell_word(name)
            ),
            Self::KeychainLocked => format!(
                "account '{name}' is signed in, but macOS will not release its login here: \
                 reading a Keychain secret needs an unlocked login keychain, which a remote \
                 or non-interactive shell does not have. Run the proxy from a terminal on \
                 the Mac itself (or unlock with `security unlock-keychain`)."
            ),
        }
    }

    /// The short reason, for a list that has one line per account. `remedy` is
    /// the full paragraph; this is what fits next to a name.
    pub fn short(&self) -> &'static str {
        match self {
            Self::NoLogin => "no saved token",
            // NOT "no saved token". The login is there; this shell cannot read
            // it. Saying otherwise sends someone to re-sign-in an account that
            // was signed in the whole time.
            Self::KeychainLocked => "signed in, but this shell cannot read the keychain",
        }
    }
}

#[cfg(test)]
mod unavailable_tests {
    use super::*;

    /// A locked keychain and an account with no login must never read the same.
    /// Over ssh every macOS account reports as tokenless, and three separate
    /// times this session that output was nearly taken for the truth about
    /// a real machine's accounts.
    #[test]
    fn a_locked_keychain_does_not_read_as_a_missing_login() {
        assert_eq!(TokenUnavailable::NoLogin.short(), "no saved token");
        let locked = TokenUnavailable::KeychainLocked.short();
        assert!(
            !locked.contains("no saved token"),
            "a locked keychain must not read as an absent login: {locked}"
        );
        assert!(
            locked.contains("signed in"),
            "it says the login is fine: {locked}"
        );
    }
}

/// Has this slot's access token already expired? Sending an expired token just
/// earns a 401, and nothing here can refresh it - Claude refreshes its OWN
/// token, not one the proxy injected - so an expired slot must be stepped over
/// rather than tried. `false` when the expiry cannot be read (macOS keeps the
/// credential in the Keychain): unknown is not the same as expired.
/// A minute of slack: a token about to lapse mid-flight is already useless.
const SLACK_MS: i64 = 60_000;

fn credential_expired(blob: &[u8], now_ms: i64) -> bool {
    serde_json::from_slice::<serde_json::Value>(blob)
        .ok()
        .and_then(|value| value["claudeAiOauth"]["expiresAt"].as_i64())
        .is_some_and(|expires_at| expires_at - now_ms <= SLACK_MS)
}

pub fn slot_token_expired(dir: &Path, now_ms: i64) -> bool {
    crate::adapters::claude::slot_credential(dir)
        .is_ok_and(|credential| credential_expired(credential.bytes(), now_ms))
}

/// What a slot holds to send, from one look at its credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenState {
    Good,
    Lapsed,
    /// Signed out, or a login that cannot be read from here.
    Missing,
}

pub fn slot_token_state_for(paths: &crate::paths::Paths, dir: &Path, now_ms: i64) -> TokenState {
    match crate::claude_authority::credential(paths, dir) {
        Ok(credential) if access_token(credential.bytes()).is_none() => TokenState::Missing,
        Ok(credential) if credential_expired(credential.bytes(), now_ms) => TokenState::Lapsed,
        Ok(_) => TokenState::Good,
        Err(_) => TokenState::Missing,
    }
}

pub fn slot_token_expired_for(paths: &crate::paths::Paths, dir: &Path, now_ms: i64) -> bool {
    crate::claude_authority::credential(paths, dir)
        .is_ok_and(|credential| credential_expired(credential.bytes(), now_ms))
}

/// This slot's own account UUID, from its `.claude.json` `oauthAccount` - the
/// identity Claude reports as "connected". Used to keep a forwarded request's
/// `metadata.user_id` consistent with the token serving it. An identifier, not a
/// secret, and never logged.
pub fn slot_account_uuid(dir: &Path) -> Option<String> {
    let bytes = std::fs::read(dir.join(".claude.json")).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v["oauthAccount"]["accountUuid"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// This slot's connected email, from its `.claude.json` - a label, not a secret.
pub fn slot_email(dir: &Path) -> Option<String> {
    let bytes = std::fs::read(dir.join(".claude.json")).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v["oauthAccount"]["emailAddress"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// This slot's email, whatever tool wrote it.
///
/// `slot_email` reads `.claude.json` only, so a Codex slot listed with an empty
/// name column - the same defect fixed for Claude in 0.82.0, still live on the
/// other side because Codex keeps its identity inside an id_token in
/// `auth.json` instead. A caller that just wants "whose login is this" should
/// not have to know which tool the slot belongs to.
pub fn any_slot_email(dir: &Path) -> Option<String> {
    if let Some(e) = slot_email(dir) {
        return Some(e);
    }
    if let Some(e) = std::fs::read(dir.join("auth.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| {
            crate::adapters::codex::decode_email_from_id_token(v["tokens"]["id_token"].as_str())
        })
    {
        return Some(e);
    }
    let active = std::fs::read(dir.join("google_accounts.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["active"].as_str().map(str::to_string));
    active.or_else(|| {
        let oauth = std::fs::read(dir.join("oauth_creds.json")).ok()?;
        let v: serde_json::Value = serde_json::from_slice(&oauth).ok()?;
        crate::adapters::gemini_jwt_claim(v["id_token"].as_str(), "email")
    })
}

/// Does the identity recorded for this slot disagree with the login it holds?
///
/// The name beside an account comes from `.claude.json`, the numbers come from
/// the credential, and nothing keeps them in step - so a config whose identity
/// was overwritten shows one person's name above another person's usage. Only a
/// contradiction is reported, never a guess: an identity that names an
/// organisation beside a personal subscription cannot both be true.
pub fn identity_contradicts_login(dir: &Path) -> Option<String> {
    let id = std::fs::read(dir.join(".claude.json")).ok()?;
    let id: serde_json::Value = serde_json::from_slice(&id).ok()?;
    let email = id["oauthAccount"]["emailAddress"]
        .as_str()
        .filter(|s| !s.is_empty())?;
    let org = id["oauthAccount"]["organizationName"]
        .as_str()
        .filter(|s| !s.is_empty())?;
    // A personal account still carries an organisation - Anthropic names one
    // after the address itself. Treating any organisation as proof of a team
    // account made every personal login look like a contradiction.
    if org.contains(email) {
        return None;
    }
    let blob = slot_token_blob(dir)?;
    let sub = credential_subscription_type(&blob)?;
    // Worth pointing at, NOT proof. This used to read "the name and the login
    // belong to different accounts", which the data cannot support: a person in
    // an organisation may hold a personal Max or Pro plan, and that is an
    // ordinary setup rather than a fault. The credential carries a plan name and
    // scopes - no account identifier at all - so nothing here can tell one
    // account from two. What it CAN do is say what it sees and name the one
    // check that settles it.
    if matches!(sub.as_str(), "max" | "pro") {
        return Some(format!(
            "recorded as {email} ({org}), and its credential is a '{sub}' plan. \
             That is normal if you hold a personal plan alongside the \
             organisation; if you did not expect it, the config was written by a \
             different login than the one in this slot - `swapdex status` while \
             running as this account settles it"
        ));
    }
    None
}

/// The credential blob for this slot, wherever it lives.
fn slot_token_blob(dir: &Path) -> Option<Vec<u8>> {
    crate::adapters::claude::slot_credential(dir)
        .ok()
        .map(|credential| credential.bytes().to_vec())
}

fn credential_subscription_type(blob: &[u8]) -> Option<String> {
    let credential: serde_json::Value = serde_json::from_slice(blob).ok()?;
    credential["claudeAiOauth"]["subscriptionType"]
        .as_str()
        .map(str::to_string)
}

/// Pull `claudeAiOauth.accessToken` out of a Claude credential blob.
fn access_token(bytes: &[u8]) -> Option<Secret> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let t = v["claudeAiOauth"]["accessToken"].as_str()?;
    (!t.is_empty()).then(|| Secret::new(t.as_bytes().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_token_reads_the_access_token_from_the_slot_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(slot_token(dir.path()).is_none(), "no login yet");
        std::fs::write(
            dir.path().join(".credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"AT-1","refreshToken":"RT-1","expiresAt":1}}"#,
        )
        .unwrap();
        let t = slot_token(dir.path()).expect("token");
        assert_eq!(t.expose(), b"AT-1");
    }

    #[test]
    fn slot_account_uuid_comes_from_the_slots_oauth_account() {
        let dir = tempfile::tempdir().unwrap();
        assert!(slot_account_uuid(dir.path()).is_none(), "no config yet");
        std::fs::write(
            dir.path().join(".claude.json"),
            br#"{"oauthAccount":{"accountUuid":"u-1","emailAddress":"a@x.com"}}"#,
        )
        .unwrap();
        assert_eq!(slot_account_uuid(dir.path()).as_deref(), Some("u-1"));
        // An empty or absent uuid must not become an identity.
        std::fs::write(
            dir.path().join(".claude.json"),
            br#"{"oauthAccount":{"accountUuid":""}}"#,
        )
        .unwrap();
        assert!(slot_account_uuid(dir.path()).is_none());
    }

    #[test]
    fn an_expired_slot_is_recognised_and_an_unknown_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let now = 1_800_000_000_000i64;
        // Unknown expiry (no file, or a Keychain-backed slot) is NOT "expired":
        // stepping over an account we simply cannot read would be a guess.
        assert!(!slot_token_expired(dir.path(), now));
        let write = |exp: i64| {
            std::fs::write(
                dir.path().join(".credentials.json"),
                format!(r#"{{"claudeAiOauth":{{"accessToken":"A","expiresAt":{exp}}}}}"#),
            )
            .unwrap()
        };
        write(now + 3_600_000);
        assert!(!slot_token_expired(dir.path(), now), "an hour left is fine");
        write(now - 1);
        assert!(slot_token_expired(dir.path(), now), "already lapsed");
        write(now + 30_000);
        assert!(
            slot_token_expired(dir.path(), now),
            "about to lapse mid-flight counts as expired"
        );
    }

    // The name comes from one file and the plan from another, and nothing keeps
    // them in step - so a config whose identity was overwritten shows one
    // person's name above another person's usage. Worth pointing at; not proof.
    #[test]
    fn an_identity_that_cannot_match_its_login_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let id = |email: &str, org: &str| {
            std::fs::write(
                dir.path().join(".claude.json"),
                format!(
                    r#"{{"oauthAccount":{{"emailAddress":"{email}","organizationName":"{org}"}}}}"#
                ),
            )
            .unwrap()
        };
        let cred = |sub: &str| {
            std::fs::write(
                dir.path().join(".credentials.json"),
                format!(r#"{{"claudeAiOauth":{{"accessToken":"A","subscriptionType":"{sub}"}}}}"#),
            )
            .unwrap()
        };
        // An organisation identity beside a personal plan: name both halves.
        id("a@company.com", "Acme RnD");
        cred("max");
        let msg = identity_contradicts_login(dir.path()).expect("worth reporting");
        assert!(msg.contains("a@company.com"), "{msg}");
        assert!(msg.contains("Acme RnD"), "{msg}");
        assert!(msg.contains("max"), "{msg}");
        // ...but it must NOT claim to know they are two accounts. A person in an
        // organisation may hold a personal Max or Pro plan, and the credential
        // carries no account identifier - only a plan name and scopes - so
        // nothing here can tell one account from two. Asserting it anyway sent
        // someone to re-sign-in a login that was fine.
        assert!(
            !msg.contains("different accounts"),
            "it states what it sees, it does not conclude: {msg}"
        );
        assert!(
            msg.contains("normal if"),
            "and it says plainly when this is an ordinary setup: {msg}"
        );

        // The same account consistently: nothing to report.
        cred("team");
        assert!(identity_contradicts_login(dir.path()).is_none());
        // A personal identity on a personal plan is not a contradiction either -
        // including the organisation Anthropic names after the address itself,
        // which every personal account has and which is not a team.
        cred("max");
        id("me@example.com", "");
        assert!(identity_contradicts_login(dir.path()).is_none());
        id("me@example.com", "me@example.com's Organization");
        assert!(
            identity_contradicts_login(dir.path()).is_none(),
            "an account named after its own address is not an organisation"
        );
        // And nothing is claimed when either half is missing.
        std::fs::remove_file(dir.path().join(".credentials.json")).unwrap();
        assert!(identity_contradicts_login(dir.path()).is_none());
    }

    #[test]
    fn slot_token_is_none_for_an_unparseable_credential() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".credentials.json"), b"not json").unwrap();
        assert!(slot_token(dir.path()).is_none());
    }
}

/// Why a proxy must not start, given what it could read from every account.
///
/// A proxy that can read nothing still binds the port, still answers, and
/// forwards the CLIENT's own login on every turn - so it looks like it is
/// working while doing nothing it exists to do. That state cost a full day:
/// started from an ssh session where the Keychain was locked, it served for
/// hours without one line saying so.
///
/// Refusing is the better failure. The shim asks for a port and gets none, so
/// the tool runs with no proxy at all - which is exactly the login the user
/// already has, and it works.
///
/// `supervised`: launchd or systemd started it, and it waits for a login rather
/// than asking anyone to start it again.
pub fn startup_refusal(reads: &[Result<(), TokenUnavailable>], supervised: bool) -> Option<String> {
    if reads.is_empty() || reads.iter().any(Result::is_ok) {
        return None;
    }
    let locked = reads
        .iter()
        .filter(|r| matches!(r, Err(TokenUnavailable::KeychainLocked)))
        .count();
    let all_locked = locked == reads.len();
    Some(match (all_locked, supervised) {
        (true, false) => {
            "every account is signed in, but this shell cannot open the Keychain to read one. \
         A proxy here would forward your own login on every turn and never say so, which is \
         worse than no proxy. Start it from a terminal on the Mac itself, or unlock with \
         `security unlock-keychain`."
                .to_string()
        }
        (true, true) => {
            "every account is signed in, but the Keychain will not open for this service \
         to read one. A proxy here would forward your own login on every turn and never say \
         so, which is worse than no proxy. It starts by itself once the Keychain lets it read \
         a login, for example after `security unlock-keychain`."
                .to_string()
        }
        (false, false) => {
            "no account has a readable login, so there is nothing to serve turns with. \
         Sign one in - `swapdex run <name>` - and start the proxy again."
                .to_string()
        }
        (false, true) => {
            "no account has a readable login, so there is nothing to serve turns with. \
         Sign one in with `swapdex run <name>`; the proxy starts by itself once it can read one."
                .to_string()
        }
    })
}

#[cfg(test)]
mod startup_refusal_tests {
    use super::*;

    #[test]
    fn one_readable_login_is_enough_to_start() {
        assert!(startup_refusal(&[Ok(()), Err(TokenUnavailable::NoLogin)], false).is_none());
        assert!(startup_refusal(&[Ok(())], true).is_none());
    }

    /// A locked Keychain is its own diagnosis - the accounts ARE signed in, and
    /// telling the user to sign in again sends them to fix something that works.
    #[test]
    fn a_locked_keychain_says_so_rather_than_blaming_the_login() {
        let why = startup_refusal(
            &[
                Err(TokenUnavailable::KeychainLocked),
                Err(TokenUnavailable::KeychainLocked),
            ],
            false,
        )
        .expect("refused");
        assert!(why.contains("Keychain"), "{why}");
        assert!(
            why.contains("unlock-keychain"),
            "the fix comes with it: {why}"
        );
        assert!(!why.contains("Sign one in"), "not the wrong remedy: {why}");
    }

    #[test]
    fn nothing_signed_in_asks_for_a_sign_in() {
        let why = startup_refusal(&[Err(TokenUnavailable::NoLogin)], false).expect("refused");
        assert!(why.contains("swapdex run"), "{why}");
    }

    /// A proxy under launchd or systemd starts by itself once it can read a
    /// login, so "start the proxy again" is the wrong thing to ask of anyone.
    #[test]
    fn a_supervised_refusal_says_it_starts_by_itself() {
        for reads in [
            vec![Err(TokenUnavailable::NoLogin)],
            vec![Err(TokenUnavailable::KeychainLocked)],
        ] {
            let why = startup_refusal(&reads, true).expect("refused");
            assert!(why.contains("by itself"), "{why}");
            assert!(!why.contains("start the proxy again"), "{why}");
            assert!(!why.contains("Start it from a terminal"), "{why}");
        }
        let why = startup_refusal(&[Err(TokenUnavailable::NoLogin)], true).unwrap();
        assert!(why.contains("swapdex run"), "the remedy stays: {why}");
    }

    /// No accounts at all is not this function's problem to report - starting
    /// with an empty registry is already handled, and refusing here would
    /// duplicate that with a worse message.
    #[test]
    fn an_empty_registry_is_left_to_the_caller() {
        assert!(startup_refusal(&[], false).is_none());
    }
}

#[cfg(test)]
mod any_tool_email_tests {
    use super::*;

    /// A slot's email must be readable whatever tool wrote it.
    ///
    /// `slot_email` read `.claude.json` only, so a Codex slot listed with an
    /// empty name column - the same defect fixed for Claude in 0.82.0, still
    /// live on the other side because Codex keeps its identity inside an
    /// id_token in `auth.json` instead.
    #[test]
    fn a_codex_slot_email_is_read_from_its_auth() {
        let d = tempfile::tempdir().unwrap();
        // Claude shape: unchanged.
        std::fs::write(
            d.path().join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"c@x.com"}}"#,
        )
        .unwrap();
        assert_eq!(any_slot_email(d.path()).as_deref(), Some("c@x.com"));

        // Codex shape, in a directory with no .claude.json at all.
        let e = tempfile::tempdir().unwrap();
        let tok = crate::adapters::codex::test_id_token("k@x.com");
        std::fs::write(
            e.path().join("auth.json"),
            serde_json::to_vec(&serde_json::json!({"tokens":{"id_token":tok}})).unwrap(),
        )
        .unwrap();
        assert_eq!(any_slot_email(e.path()).as_deref(), Some("k@x.com"));

        // Neither: nothing, rather than a guess.
        let f = tempfile::tempdir().unwrap();
        assert_eq!(any_slot_email(f.path()), None);
    }
}

#[cfg(test)]
mod stale_file_vs_keychain_tests {
    use super::*;

    #[test]
    fn bearer_expiry_and_plan_are_views_of_the_selected_keychain_blob() {
        let stale_file =
            br#"{"claudeAiOauth":{"accessToken":"OLD","expiresAt":1,"subscriptionType":"team"}}"#;
        let fresh_keychain = br#"{"claudeAiOauth":{"accessToken":"NEW","expiresAt":9999999999999,"subscriptionType":"max"}}"#;
        let selected = crate::adapters::claude::choose_slot_credential(
            Some(stale_file.to_vec()),
            Ok(fresh_keychain.to_vec()),
        )
        .expect("selected credential");

        assert_eq!(access_token(selected.bytes()).unwrap().expose(), b"NEW");
        assert!(!credential_expired(selected.bytes(), 1_800_000_000_000));
        assert_eq!(
            credential_subscription_type(selected.bytes()).as_deref(),
            Some("max")
        );
    }
}
