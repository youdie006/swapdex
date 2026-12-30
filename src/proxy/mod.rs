//! Proxy mode: a loopback HTTP server that forwards Claude Code's API traffic
//! upstream, choosing the account per request so a running conversation can
//! change accounts. Credentials are read from slots and never copied, and
//! neither prompt content nor any token value is ever logged.

pub mod codex;
pub mod creds;
pub mod identity;
pub mod pick;
pub mod ratelimit;
pub mod refusals;
mod relay;
mod server;
pub mod upstream;

use crate::paths::Paths;
use anyhow::{anyhow, Context, Result};
use pick::Standing;
use refusals::{Answer, Refusals};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

/// Take a lock, recovering the value if a previous holder panicked.
///
/// Every Mutex in this proxy guards a cache, a counter, or a note - never an
/// invariant that a half-finished update could leave unsafe. A thread that
/// panics while holding one poisons it forever, and `.unwrap()` on the other
/// side would turn a single dead background thread into a proxy that listens
/// happily and fails every request. Stale numbers are the better failure.
trait Held<T> {
    fn held(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> Held<T> for std::sync::Mutex<T> {
    fn held(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Everything the request threads share: the upstream client, where upstream is,
/// the per-account quota state, and the account-choice state. One struct so a
/// request handler keeps a small signature as the proxy grows.
/// One account's measured state. A struct rather than a tuple because it now
/// carries four unrelated facts, and `(a, b, c, d)` at a call site says none of
/// them.
#[derive(Clone, Copy, Debug, Default)]
struct Measurement {
    /// Percentages USED, either of which may be unmeasured.
    five_h: Option<f64>,
    seven_d: Option<f64>,
    /// Can it keep serving once those are full? True when extra usage is enabled
    /// and its spend cap is not reached. Without this a full window read as a
    /// wall, and the proxy stepped off an account answering turns perfectly well.
    credits: bool,
    /// When each window turns over, epoch seconds. Kept SEPARATELY: they answer
    /// different questions - the 5h says when this afternoon frees up, the 7d
    /// says which day the account is out until - and collapsing them to the
    /// soonest one threw the second away.
    five_h_reset: Option<i64>,
    seven_d_reset: Option<i64>,
    /// When this reading was taken, so the NEXT one can be paced per account:
    /// one near its limit is worth watching, one at 3% is not.
    taken: Option<std::time::Instant>,
}

impl Measurement {
    /// Whether this was read before something that happened `ago`.
    fn read_before(&self, ago: Option<std::time::Duration>) -> bool {
        self.taken
            .zip(ago)
            .is_some_and(|(taken, ago)| taken.elapsed() > ago)
    }

    /// Seconds until the SOONEST window resets, relative to `now`. What
    /// `consume-first` sorts on: quota about to reset costs nothing to spend.
    fn resets_in(&self, now: i64) -> Option<i64> {
        [self.five_h_reset, self.seven_d_reset]
            .into_iter()
            .flatten()
            .min()
            .map(|r| r - now)
    }

    /// Take out each window whose reset has passed: its number is about a
    /// window that no longer exists, which is why `quota_cache` drops it on load.
    fn expire_windows(&mut self, now: i64) {
        let age = self
            .taken
            .map_or(0, |taken| taken.elapsed().as_secs() as i64);
        let over = |reset, lasts| crate::quota_cache::window_is_over(reset, now - age, lasts, now);
        if over(self.five_h_reset, crate::quota_cache::FIVE_HOURS) {
            self.five_h = None;
            self.five_h_reset = None;
        }
        if over(self.seven_d_reset, crate::quota_cache::SEVEN_DAYS) {
            self.seven_d = None;
            self.seven_d_reset = None;
        }
    }
}

type Utilization = Measurement;

/// Measured utilization per account, with when the reading was taken.
type Measured = (Option<std::time::Instant>, HashMap<String, Utilization>);

struct Shared {
    agent: ureq::Agent,
    base: String,
    /// What the accounts' answers said against giving them another turn.
    refusals: Mutex<Refusals>,
    chooser: Mutex<pick::Chooser>,
    /// The proxy's own current account after a rotation, if any.
    rotated: Mutex<Option<String>>,
    relief: Mutex<Relief>,
    /// Paused accounts that had turns when they were paused: the one that the turns were on,
    /// and those that have taken some off it.
    last_resorts: Mutex<std::collections::HashSet<String>>,
    /// The one of them that served the last turn which came to that.
    last_resort_serves: Mutex<Option<String>>,
    /// A login is being renewed for `relief`, without a turn that waits for it.
    renewing_aside: std::sync::atomic::AtomicBool,
    /// Who served the last turn. What is asked beside the turns is about that account.
    served_last: Mutex<Option<String>>,
    /// Accounts the upstream refused outright (401): not a quota problem, so kept
    /// apart from quota state, but equally out of rotation for this run.
    /// Accounts a refusal put out of the rotation, and when. NOT permanent: the
    /// remedy the proxy prints is "sign it in again", and a set with no removal
    /// went on skipping the account after the user had done exactly that.
    unusable: Mutex<pick::Sidelined>,
    /// Accounts whose lapsed login could not be renewed when that was last tried.
    renewals: Mutex<pick::Renewals>,
    /// Measured utilization per account (5h, 7d percentages) from the zero-spend
    /// usage endpoint, with when it was read. Only used when a threshold is set.
    measured: Mutex<Measured>,
    /// The models a cheaper one is asked for at the moment, so that this is said once
    /// and not on every turn.
    cheaper_note: Mutex<std::collections::HashSet<String>>,
    /// When each account last REFUSED a turn, and when one last succeeded,
    /// unix seconds. The refusal record in `quota` lapses on purpose - a rate
    /// limit is a window, not a verdict - but the "(on credits)" label must not
    /// come back with it before anything has actually gone through.
    refused_at: Mutex<HashMap<String, i64>>,
    ok_at: Mutex<HashMap<String, i64>>,
    /// One refresh per slot per burst. Refresh tokens rotate, so N concurrent
    /// 401s each renewing the same slot spend the same token N times and all
    /// but one result is stale on arrival - the account logs itself out.
    /// When each account's credential was last replaced. A refusal belongs to
    /// the credential that earned it, so a token refresh retires it - without
    /// this, a re-authorized account stayed sidelined for a dead reason.
    replaced_at: Mutex<HashMap<String, i64>>,
    /// When each account was last renewed because the upstream refused it,
    /// and whether the refusal of that renewed login was already reported.
    renewed_on_rejection: Mutex<HashMap<String, (i64, bool)>>,
    /// Said once when a Codex response turns out to state its own windows.
    /// Whether Codex sends those headers is undocumented and was never checked
    /// here, so the first arrival is worth seeing - and its absence stays
    /// visible as the line never appearing.
    codex_headers_seen: std::sync::atomic::AtomicBool,
    /// The last usage line logged per Codex account, so a change is logged
    /// once and a repeat not at all.
    codex_usage_seen: Mutex<HashMap<String, String>>,
    /// The last redirection announced, so a `serve` pointer stuck on a benched
    /// account does not print the same sentence on every turn. By the model it is for,
    /// under "" if it is for all of them.
    benched_note: Mutex<HashMap<String, Option<pick::BenchNote>>>,
    /// Who takes the turns that go to an account but cannot be served there, by the
    /// account and the model. They stay with it.
    stand_ins: Mutex<HashMap<(String, String), String>>,
    /// When the last pre-emptive move happened. Threshold switching without a
    /// cooldown flip-flops: two accounts hovering either side of the line hand the
    /// session back and forth, and every hop costs the prompt cache.
    last_preempt: Mutex<Option<std::time::Instant>>,
    /// What the log last said about usage, so a round that changed nothing
    /// stays quiet.
    usage_log: Mutex<pick::UsageLog>,
}

impl Shared {
    fn new(tool: &str, readings: HashMap<String, Measurement>) -> Self {
        Shared {
            codex_headers_seen: std::sync::atomic::AtomicBool::new(false),
            codex_usage_seen: Mutex::new(HashMap::new()),
            refused_at: Mutex::new(HashMap::new()),
            ok_at: Mutex::new(HashMap::new()),
            replaced_at: Mutex::new(HashMap::new()),
            renewed_on_rejection: Mutex::new(HashMap::new()),
            agent: upstream::agent(),
            base: if tool == "codex" {
                codex::base_url()
            } else {
                upstream::base_url()
            },
            refusals: Mutex::new(Refusals::default()),
            chooser: Mutex::new(pick::Chooser::default()),
            rotated: Mutex::new(None),
            relief: Mutex::default(),
            last_resorts: Mutex::default(),
            last_resort_serves: Mutex::new(None),
            renewing_aside: std::sync::atomic::AtomicBool::new(false),
            served_last: Mutex::new(None),
            unusable: Mutex::new(pick::Sidelined::default()),
            renewals: Mutex::new(pick::Renewals::default()),
            cheaper_note: Mutex::new(std::collections::HashSet::new()),
            benched_note: Mutex::new(HashMap::new()),
            stand_ins: Mutex::new(HashMap::new()),
            // Start from what was last known rather than from nothing: see
            // `seed_from_cache`. Without this every restart re-asked the endpoint
            // about every account at once.
            measured: Mutex::new((None, readings)),
            last_preempt: Mutex::new(None),
            usage_log: Mutex::new(pick::UsageLog::default()),
        }
    }
}

pub struct Opts {
    pub port: u16,
    pub account: Option<String>,
    /// Which tool's traffic this proxy carries. The two differ in where upstream
    /// is and in how a turn's account is expressed - Claude puts it in the body,
    /// Codex in a header pair - but not in anything else the proxy does.
    pub tool: String,
    /// Continue on another account when the current one is spent, when the
    /// command line SAID so. `None` means "whatever the setting says right now",
    /// re-read per request - so `swapdex auto on` reaches a proxy that is already
    /// running, instead of waiting for a restart nobody performs.
    pub auto: Option<bool>,
    /// Step off an account once a window reaches this fraction (0.98 = 98%),
    /// BEFORE it refuses a turn. `None` waits for the refusal instead, which costs
    /// one failed turn per wall. Needs one usage read per account, so it is opt-in.
    pub threshold: Option<f64>,
    /// Was the threshold given on the command line? If not, the setting is read
    /// per request, for the same reason.
    pub threshold_pinned: bool,
    /// A proxy `--ensure` has asked to stop, which keeps the port until it has
    /// finished the responses it is streaming.
    pub after: Option<i32>,
}

/// Auto-continue for THIS request: the flag when one was given, else the setting
/// as it stands now.
fn auto_now(flag: Option<bool>, setting: bool) -> bool {
    flag.unwrap_or(setting)
}

/// The two settings a request needs, read at the moment it is served rather than
/// once at startup: `swapdex auto on` and `swapdex threshold 0.8` must reach the
/// proxy already running, the way the pointers deciding who serves already do.
fn live(paths: &Paths, opts: &Opts) -> (bool, Option<f64>) {
    let cfg = crate::settings::load(paths);
    let auto = auto_now(opts.auto, cfg.auto());
    let threshold = if opts.threshold_pinned {
        opts.threshold
    } else {
        cfg.threshold()
    };
    (auto, threshold.filter(|_| auto))
}

/// Is this an authentication exchange rather than a turn?
///
/// An OAuth flow is between the user and the vendor: the code, the token
/// exchange, the revoke. swapdex must not touch it. Rewriting the Authorization
/// header on one means a sign-in is answered as whichever account the proxy
/// already holds - so signing in reported success and produced the wrong account,
/// and that happens when `/login` is typed INSIDE a running session, where the
/// proxy address is already in the environment and no launcher guard can see it.
fn is_auth_exchange(path: &str) -> bool {
    // Compare on segments so a path merely CONTAINING the word cannot match: the
    // exemption skips token injection, so it must stay narrow.
    let p = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    p.split('/')
        .any(|seg| matches!(seg, "oauth" | "login" | "logout" | "authorize" | "auth"))
}

/// Headers that must not be forwarded: hop-by-hop, or ones the HTTP client sets
/// itself from the body and connection.
fn skip_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host" | "connection" | "content-length" | "transfer-encoding" | "accept-encoding"
    )
}

/// Should this turn re-read the accounts' quota windows?
///
/// Reading the quota and rotating on it are different jobs. The refresh used to
/// sit inside `if auto`, so with rotation off nothing ever re-read the windows:
/// the cache aged, its readings expired at their reset times, and the usage
/// vanished from every screen. Turning rotation off should cost the rotation,
/// not the numbers.
///
/// Codex is excluded whatever the setting says: it has no zero-spend usage
/// endpoint of this kind, and asking one API about another's account is not a
/// reading.
pub fn should_measure(_auto: bool, tool: &str) -> bool {
    tool != "codex"
}

/// How often a run of accept failures may speak.
pub const ACCEPT_REPORT_SECS: i64 = 30;

/// Counts connections that died before the proxy could read them.
///
/// `server.recv()` errors were swallowed with `continue`, so a client whose
/// connection dropped mid-request left no trace at all - the log showed only
/// successes while the user watched "API error" repeatedly, and nothing
/// anywhere told the two apart. A failure nobody can see is the hardest kind
/// to fix.
///
/// Rate-limited, because a broken client can fail hundreds of times a second
/// and a log that floods is as unreadable as one that says nothing.
#[derive(Default)]
pub struct AcceptFailures {
    last_reported: Option<i64>,
    suppressed: u64,
}

impl AcceptFailures {
    /// True when this failure should be printed rather than counted silently.
    pub fn should_report(&mut self, now_secs: i64) -> bool {
        match self.last_reported {
            Some(t) if now_secs - t < ACCEPT_REPORT_SECS => {
                self.suppressed += 1;
                false
            }
            _ => {
                self.last_reported = Some(now_secs);
                true
            }
        }
    }

    /// How many were swallowed since the last report, and reset.
    pub fn take_suppressed(&mut self) -> u64 {
        std::mem::take(&mut self.suppressed)
    }
}

/// Should a TRANSPORT failure be retried, and after how long?
///
/// A 529 was retried but a dropped connection was not: `forward` returned an
/// error and it went straight up, so an ECONNRESET mid-flight surfaced to the
/// user as "API error" even though the very next attempt usually succeeds.
/// These are the same event seen from different layers - the server shedding
/// load - and both deserve the same patience.
///
/// Shorter than the 529 budget: a reset is answered immediately by the network
/// rather than after a server-side wait, so the retries can come faster.
pub fn transport_retry(attempt: u32) -> Option<std::time::Duration> {
    const MAX: u32 = 4;
    if attempt >= MAX {
        return None;
    }
    Some(std::time::Duration::from_millis(250u64 << attempt))
}

/// How long to wait before retrying an overloaded server, if at all.
///
/// 529 is Anthropic being overloaded, not this account being spent. It was
/// passed straight through, so the turn died and the user saw a connection
/// drop, 54 of them in one day's log. Waiting briefly usually clears it, and
/// switching accounts cannot: every account talks to the same server, so
/// rotating would drop the prompt cache for nothing.
///
/// Bounded at three tries: a server that stays down has to surface as an error
/// rather than hold the turn open indefinitely.
pub fn overload_retry(status: u16, attempt: u32) -> Option<std::time::Duration> {
    // Sized against real logs rather than a textbook curve: a 529 spell on this
    // API runs for about a MINUTE - eighteen of them inside one minute - so the
    // old 1s+2s+4s budget gave up seven seconds in and handed the user an error
    // while the wave was still passing. Eight tries backing off to a 15s
    // ceiling covers roughly a minute, and still ends rather than looping.
    const MAX: u32 = 8;
    const CEILING_SECS: u64 = 15;
    if status != 529 || attempt >= MAX {
        return None;
    }
    Some(std::time::Duration::from_secs(
        (1u64 << attempt).min(CEILING_SECS),
    ))
}

/// Whether this response is the account REFUSING, or just a moment mid-round.
///
/// `note_outcome` runs inside the retry loop, so a momentary throttle used to
/// stamp the account as refusing before the retry had even run. A successful
/// retry overwrote the stamp, but a round that ended any other way left the
/// account sidelined for having been briefly slow. Only the verdict that ENDS
/// the round is about the account - "count refusal rounds, not responses".
pub fn records_refusal(status: u16, will_retry_same_account: bool) -> bool {
    if will_retry_same_account {
        return false;
    }
    ratelimit::account_cannot_serve(status)
}

/// Remember what this account's last answer actually was.
///
/// `quota` already records a refusal, but it lapses by design, and the
/// "(on credits)" label was coming back with it - promising a way through that
/// had been tried and refused minutes earlier. These two stamps outlive the
/// lapse, so the promise waits for a turn that actually goes through.
fn note_outcome(sh: &Shared, name: &str, status: u16) {
    let at = now_secs();
    if ratelimit::account_cannot_serve(status) {
        sh.refused_at.held().insert(name.to_string(), at);
    } else if (200..300).contains(&status) {
        sh.ok_at.held().insert(name.to_string(), at);
    }
}

/// Put on record what an answer says about its account. One that refuses a single
/// model does not make it an account that refuses turns.
fn note_answer(
    sh: &Shared,
    name: &str,
    model: Option<&str>,
    up: &upstream::Upstream,
    attempt: u32,
) {
    let answer = Answer {
        status: up.status,
        headers: &up.headers,
        insisted: attempt >= ratelimit::MAX_RETRIES,
    };
    sh.refusals
        .held()
        .answered(name, model, &answer, now_secs());
    let of_one_model = up.status == 429
        && model.is_some()
        && ratelimit::from_headers(&up.headers)
            .is_some_and(|q| q.closed() == ratelimit::Closed::Other);
    if !of_one_model {
        note_outcome(sh, name, up.status);
    }
}

/// Headers that must not be echoed back to the client.
///
/// `content-encoding` above all. ureq negotiates gzip and DECODES the body on
/// the way in, so what this proxy hands on is plain bytes - but the upstream's
/// `content-encoding: gzip` was being passed along with them. The client then
/// tried to gunzip text that was already text and the stream died partway
/// through, which Claude Code reports as "Connection lost mid-response" and the
/// proxy log recorded as "gzip decompression failed".
///
/// Kept separate from `skip_header`, which filters what goes UP: a client may
/// legitimately send an encoded request body, and dropping the label there
/// would corrupt it in the other direction.
fn skip_response_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "upgrade"
            | "content-length"
            | "transfer-encoding"
            // The length and the encoding both describe bytes that no longer
            // exist by the time they reach the client.
            | "content-encoding"
    )
}

/// The slot the next request should use. `--account` pins one absolutely;
/// otherwise the registry and the `active-claude` pointer are re-read PER
/// REQUEST, which is what lets `swapdex use <name>` (or Enter in the TUI) move a
/// conversation that is already running.
#[derive(Clone)]
struct ServingObservation {
    pointer: Option<std::path::PathBuf>,
    generation: Option<crate::slots::PointerGeneration>,
}

impl ServingObservation {
    /// Whether the human-visible serving choice is still the one this request
    /// began under. The file generation matters even when the path is the same:
    /// an explicit `serve A` after an automatic move is a newer decision.
    fn is_current(&self, paths: &Paths, tool: &str) -> bool {
        if !matches!(crate::slots::serving_is_off_checked(paths, tool), Ok(false)) {
            return false;
        }
        crate::slots::Slots::open_for(paths, tool)
            .map(|slots| slots.serving_choice())
            .is_ok_and(|(pointer, generation)| {
                pointer == self.pointer && generation == self.generation
            })
    }
}

/// The accounts that the proxy does not pick by itself: those that the user has paused, but
/// for the one that is the choice and that they have chosen by name since.
fn paused_accounts(
    cfg: &crate::settings::Settings,
    slots: &crate::slots::Slots,
) -> std::collections::HashSet<String> {
    let mut paused: std::collections::HashSet<String> = cfg.disabled.iter().cloned().collect();
    if let Some(choice) = slots.payer().filter(|name| paused.contains(name)) {
        if cfg.chosen_since_its_pause(slots.tool(), &choice) {
            paused.remove(&choice);
        }
    }
    paused
}

#[cfg(test)]
mod paused_tests {
    use super::*;

    #[test]
    fn a_choice_lets_in_the_account_and_the_tool_it_was_made_for() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut cfg = crate::settings::Settings::default();
        for name in ["a", "b"] {
            cfg.pause(name);
        }
        cfg.choose("claude-code", "a");
        for tool in ["claude-code", "codex"] {
            let mut slots = crate::slots::Slots::open_for_update(&paths, tool).unwrap();
            for name in ["a", "b"] {
                slots.create(name).unwrap();
            }
            slots.set_serving("a").unwrap();
            let mut paused: Vec<_> = paused_accounts(&cfg, &slots).into_iter().collect();
            paused.sort();
            let expected: &[_] = if tool == "codex" { &["a", "b"] } else { &["b"] };
            assert_eq!(paused, expected, "{tool}");
        }
    }
}

/// Commit automatic choice state only while it still belongs to this request's
/// observed serving generation. Holding `chooser` makes the check and writes a
/// single critical section with `choose_observed`: if a human rewrites the
/// pointer after this check, the next chooser observation necessarily clears
/// the now-stale rotation.
fn commit_automatic_choice(
    paths: &Paths,
    opts: &Opts,
    sh: &Shared,
    observed: Option<&ServingObservation>,
    rotation: Option<&str>,
    note_preempt: bool,
) -> bool {
    let _chooser = sh.chooser.held();
    if !observed.is_some_and(|observed| observed.is_current(paths, &opts.tool)) {
        return false;
    }
    if let Some(name) = rotation {
        *sh.rotated.held() = Some(name.to_string());
    }
    if note_preempt {
        *sh.last_preempt.held() = Some(std::time::Instant::now());
    }
    true
}

/// Put an account back in the rotation because the user named it.
///
/// Whatever is on record against it is older than that: it may have been reset
/// or signed in again since, and the proxy cannot always see that by itself.
/// The turn is the test. Refused again, it is held out again.
fn readmit(
    paths: &Paths,
    sh: &Shared,
    tool: &str,
    slot: &crate::slots::SlotRecord,
    chosen_ago: Option<std::time::Duration>,
) {
    let name = slot.name.as_str();
    crate::refresh::try_again(paths, &slot.config_dir, tool);
    sh.refusals.held().forget(name);
    sh.unusable.held().clear(name);
    // This can be from before the proxy was started, and newer than the choice.
    let now = std::time::Instant::now();
    let chosen = chosen_ago.and_then(|ago| now.checked_sub(ago));
    sh.renewals
        .held()
        .forget_before(name, chosen.unwrap_or(now));
    sh.refused_at.held().remove(name);
}

/// How long a failed renewal is left alone.
///
/// `SWAPDEX_RENEWAL_PAUSE_MS` shortens it for tests, honoured ONLY under
/// `SWAPDEX_ROOT` for the same reason the other test overrides are.
fn renewal_pause() -> std::time::Duration {
    std::env::var_os("SWAPDEX_ROOT")
        .and_then(|_| std::env::var("SWAPDEX_RENEWAL_PAUSE_MS").ok())
        .and_then(|ms| ms.parse().ok())
        .map_or(pick::RENEWAL_PAUSE, std::time::Duration::from_millis)
}

/// What a turn asks for: the model its client wrote, and the cheaper one that the
/// user lets the proxy ask for when no account can serve that.
#[derive(Clone, Default)]
struct Asking {
    model: Option<String>,
    cheaper: Option<String>,
    /// The model that the request names, also with Codex. There `model` is empty, as the
    /// limits do not depend on it.
    named: Option<String>,
    /// It is a turn of a conversation, and no question about usage, models or tokens.
    turn: bool,
}

/// The accounts a turn has been to, and what they could not do for it.
#[derive(Clone, Default)]
struct Tried {
    /// No login that works, or none the provider accepts: nothing can be had there.
    in_vain: Vec<String>,
    asked: Vec<String>,
    cheaper: Vec<String>,
    /// The account the turns are on. Sent elsewhere first, a turn may come back to it
    /// when nobody else can take it, also if the user has paused it meanwhile.
    home: Option<String>,
    /// Who has taken such turns before. It goes before those with more room, unless it
    /// is past the threshold.
    stand_in: Option<String>,
}

/// One turn: what it wants, where it has been, and what it may still try.
#[derive(Default)]
struct Turn {
    asking: Asking,
    tried: Tried,
    renewing: Renewing,
    last_resort: LastResort,
}

/// Who takes a turn, and whether it asks for the cheaper model there.
struct Step {
    slot: crate::slots::SlotRecord,
    cheaper: bool,
    /// For the sake of the threshold: somebody could serve the client's model.
    saving: bool,
    /// The account the turns are on, if this is another one.
    home: Option<String>,
    /// `slot` is paused, and this one is to have the turn first.
    relief: Option<crate::slots::SlotRecord>,
}

impl Step {
    fn home(&self) -> String {
        self.home.as_ref().unwrap_or(&self.slot.name).clone()
    }
}

/// The proxy had moved the turns to an account, and the user has paused that one since. The
/// turns stay with it, but each is offered to another account first. What that one does not
/// serve goes on with the paused account as if nobody else had been asked, so that a pause
/// never costs a turn. Nothing here says where the turns are, or what an account can serve
/// apart from this.
#[derive(Default)]
struct Relief {
    /// The paused account.
    from: String,
    /// Who has served each model. It keeps those turns, for its prompt cache.
    served: HashMap<Option<String>, String>,
    /// Who did not serve a turn of a model, or of any for `None`, and when.
    failed: HashMap<(String, Option<String>), Failed>,
    /// Who served one from extra usage, by the model as well, and when that window resets.
    paid: HashMap<(String, Option<String>), i64>,
    /// Who took the last turn off the paused account, if that has served none since.
    last: Option<String>,
}

struct Failed {
    at: std::time::Instant,
    times: u32,
}

impl Failed {
    /// Twice as long after each time, up to eight times: to go back and forth costs the
    /// prompt cache of both.
    fn wait(&self) -> std::time::Duration {
        relief_pause() * 2u32.pow(self.times.clamp(1, 4) - 1)
    }
}

impl Relief {
    fn has_failed(&self, name: &str, model: &Option<String>) -> bool {
        [None, model.clone()].into_iter().any(|model| {
            let failed = self.failed.get(&(name.to_string(), model));
            failed.is_some_and(|failed| failed.at.elapsed() < failed.wait())
        })
    }

    fn costs_money(&self, name: &str, model: &Option<String>) -> bool {
        [None, model.clone()].into_iter().any(|model| {
            let until = self.paid.get(&(name.to_string(), model));
            until.is_some_and(|until| now_secs() < *until)
        })
    }

    fn fail(&mut self, name: &str, model: Option<String>) {
        if self.has_failed(name, &model) {
            // Several turns at the same moment are one failure.
            return;
        }
        let now = std::time::Instant::now();
        let failed = self.failed.entry((name.to_string(), model));
        let failed = failed.or_insert(Failed { at: now, times: 0 });
        let long_ago = failed.at.elapsed() > failed.wait() * 4;
        failed.times = if long_ago { 1 } else { failed.times + 1 };
        failed.at = now;
    }
}

/// How long an account is not asked again that did not serve a turn of the paused one.
///
/// `SWAPDEX_RELIEF_PAUSE_MS` shortens it for tests, honoured ONLY under `SWAPDEX_ROOT` for
/// the same reason the other test overrides are.
fn relief_pause() -> std::time::Duration {
    std::env::var_os("SWAPDEX_ROOT")
        .and_then(|_| std::env::var("SWAPDEX_RELIEF_PAUSE_MS").ok())
        .and_then(|ms| ms.parse().ok())
        .map_or(
            std::time::Duration::from_secs(600),
            std::time::Duration::from_millis,
        )
}

/// Who takes this turn off the paused account `from`: somebody who has the model included,
/// is below the threshold, and has a login that works. The one that has served such a turn
/// before goes first, then the user's own choice.
fn relief_of(
    paths: &Paths,
    opts: &Opts,
    sh: &Arc<Shared>,
    asking: &Asking,
    from: &str,
    choice: Option<&std::path::Path>,
) -> Option<crate::slots::SlotRecord> {
    let tool = opts.tool.as_str();
    let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
    let cfg = crate::settings::load(paths);
    let paused = paused_accounts(&cfg, &slots);
    let mut slots = slots.list();
    let payer = |name: &str| {
        let slot = slots.iter().find(|r| r.name == name)?;
        rotation_identity(tool, &slot.config_dir)
    };
    let its_payer = payer(from);
    let codex = (tool == "codex").then(|| crate::quota_cache::load_for(paths, tool));
    let measured = readings_now(sh);
    pick::by_headroom(
        &mut slots,
        |r| cfg.rank(&r.name),
        |r| match &codex {
            Some(c) => c
                .get(&r.name)
                .and_then(|e| pick::headroom(e.five_h, e.seven_d)),
            None => measured
                .get(&r.name)
                .and_then(|m| pick::headroom(m.five_h, m.seven_d)),
        },
    );
    let threshold = live(paths, opts).1.filter(|_| codex.is_none());
    let full = |name: &str| {
        threshold.is_some_and(|t| {
            measured
                .get(name)
                .is_some_and(|m| pick::over_threshold_with(m.five_h, m.seven_d, t, m.credits))
        })
    };
    let now = std::time::Instant::now();
    slots.retain(|r| {
        r.name != from
            && !paused.contains(&r.name)
            && !full(&r.name)
            && !sh.unusable.held().contains(&r.name, now)
            && sh
                .refusals
                .held()
                .standing(&r.name, asking.model.as_deref(), now_secs())
                == Standing::Open
            && (its_payer.is_none() || rotation_identity(tool, &r.config_dir) != its_payer)
    });
    {
        let mut relief = sh.relief.held();
        if relief.from != from {
            *relief = Relief {
                from: from.to_string(),
                ..Relief::default()
            };
        }
        slots.retain(|r| {
            !relief.has_failed(&r.name, &asking.named)
                && !relief.costs_money(&r.name, &asking.named)
        });
        let last = sh.served_last.held().clone();
        let before = relief.served.get(&asking.named).or(last.as_ref());
        slots.sort_by_key(|r| {
            let chosen = Some(r.config_dir.as_path()) == choice;
            (Some(&r.name) != before, !chosen)
        });
    }
    let mut lapsed = Vec::new();
    for slot in slots {
        match token_state(paths, tool, &slot.config_dir) {
            creds::TokenState::Good => return Some(slot),
            creds::TokenState::Lapsed => lapsed.push(slot),
            creds::TokenState::Missing => {}
        }
    }
    renew_aside(paths, tool, sh, &lapsed);
    None
}

/// `from` has the turns and cannot take this one. Whoever took the last one off it, and has
/// been paused since, has them from now on. They would have moved there before that pause, if
/// `from` had been asked then and not the other one first.
///
/// Not one that serves from extra usage only: that would be paid for at every turn.
fn heir(
    paths: &Paths,
    tool: &str,
    sh: &Shared,
    asking: &Asking,
    from: &str,
) -> Option<crate::slots::SlotRecord> {
    let last = {
        let relief = sh.relief.held();
        relief.last.clone().filter(|_| relief.from == from)?
    };
    let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
    let paused = paused_accounts(&crate::settings::load(paths), &slots);
    let slot = slots.get(&last).filter(|_| paused.contains(&last))?;
    let model = asking.model.as_deref();
    if sh.refusals.held().standing(&last, model, now_secs()) == Standing::Extra {
        return None;
    }
    has_usable_login(paths, tool, &slot.config_dir).then_some(slot)
}

/// The same in the middle of a turn, that `from` has no login for.
fn move_to_heir(
    paths: &Paths,
    opts: &Opts,
    sh: &Shared,
    observed: Option<&ServingObservation>,
    from: &str,
    turn: &mut Turn,
) -> Option<Step> {
    if !live(paths, opts).0 || opts.account.is_some() {
        return None;
    }
    let slot = heir(paths, &opts.tool, sh, &turn.asking, from)?;
    let name = slot.name.clone();
    let tried = [
        &turn.tried.asked,
        &turn.tried.in_vain,
        &turn.last_resort.tried,
    ];
    if tried.iter().any(|tried| tried.contains(&name)) {
        return None;
    }
    if !commit_automatic_choice(paths, opts, sh, observed, Some(&name), false) {
        return None;
    }
    turn.tried.home = Some(name);
    Some(Step {
        slot,
        cheaper: false,
        saving: false,
        home: None,
        relief: None,
    })
}

/// Who served the last turn, if it was taken off `chosen`, which has them. What is asked
/// beside the turns goes there: Codex shows the usage that it reads as that of the payer.
fn served_instead_of(
    paths: &Paths,
    tool: &str,
    sh: &Shared,
    chosen: &str,
) -> Option<crate::slots::SlotRecord> {
    let last = sh.served_last.held().clone();
    let last = last.filter(|last| last != chosen)?;
    let relief = sh.relief.held().served.values().any(|name| *name == last);
    if !relief && !sh.last_resorts.held().contains(&last) {
        return None;
    }
    let slot = crate::slots::Slots::open_for(paths, tool)
        .ok()?
        .get(&last)?;
    (token_state(paths, tool, &slot.config_dir) == creds::TokenState::Good).then_some(slot)
}

/// Renew one of these logins without a turn that waits for it. One at a time: the login server
/// can spend a refresh token and still answer with an error.
fn renew_aside(paths: &Paths, tool: &str, sh: &Arc<Shared>, lapsed: &[crate::slots::SlotRecord]) {
    use std::sync::atomic::Ordering::SeqCst;
    let names: Vec<&str> = lapsed.iter().map(|r| r.name.as_str()).collect();
    let now = std::time::Instant::now();
    let due = sh.renewals.held().aside(&names, now, renewal_pause());
    let due = due
        .into_iter()
        .filter_map(|name| lapsed.iter().find(|r| r.name == name));
    let mut due = due.filter(|r| has_usable_login(paths, tool, &r.config_dir));
    let Some(slot) = due.next().cloned() else {
        return;
    };
    if sh.renewing_aside.swap(true, SeqCst) {
        return;
    }
    let (paths, tool, sh) = (paths.clone(), tool.to_string(), sh.clone());
    std::thread::spawn(move || {
        renew_login(&paths, &tool, &sh, &slot);
        sh.renewing_aside.store(false, SeqCst);
    });
}

/// Whether an account that has served before is only busy, and will not be for long.
fn is_worth_a_wait(codex: bool, up: &upstream::Upstream, attempt: u32) -> bool {
    let wait = match ratelimit::classify_429(&up.headers, attempt) {
        ratelimit::Throttle::RetryAfter(wait) if up.status == 429 => Some(wait),
        _ if codex => None,
        _ => overload_retry(up.status, attempt),
    };
    attempt < 3 && wait.is_some_and(|wait| wait <= std::time::Duration::from_secs(5))
}

/// A turn that another account has been given to take it off a paused one.
#[derive(Default)]
struct Offer {
    /// The paused account, until the other one has served the turn.
    paused: Option<crate::slots::SlotRecord>,
    /// It is a turn. What is asked beside them does not show who serves those.
    turn: bool,
    /// The other one called the request wrong. That is about the account if the paused one
    /// does not say the same.
    objected: Option<(String, u16)>,
}

impl Offer {
    /// Begin with this step. Returns the account to send the turn to.
    fn begin(&mut self, step: Step, asking: &Asking) -> crate::slots::SlotRecord {
        *self = Offer {
            turn: asking.turn,
            ..Offer::default()
        };
        match step.relief {
            Some(other) => {
                self.paused = Some(step.slot);
                other
            }
            None => step.slot,
        }
    }

    /// `slot` cannot serve it, and has not been given it. The turn goes on with the paused
    /// account, if that is the case here.
    fn take_back(&mut self, sh: &Shared, slot: &mut crate::slots::SlotRecord, why: &str) -> bool {
        let Some(paused) = self.paused.take() else {
            return false;
        };
        let other = std::mem::replace(slot, paused);
        println!(
            "  {}: {why} - this turn goes on with {}, which is paused",
            other.name, slot.name
        );
        std::io::stdout().flush().ok();
        if self.turn {
            sh.relief.held().fail(&other.name, None);
        }
        true
    }

    /// There was no answer. If it had not been sent, it goes on with the paused account. If
    /// it had, it may have been served, and is not sent again, but the next one is not lost.
    fn no_answer(
        &mut self,
        sh: &Shared,
        slot: &mut crate::slots::SlotRecord,
        method: &str,
        why: &str,
    ) -> bool {
        if upstream::can_retry_request(method, why) {
            return self.take_back(sh, slot, "no connection");
        }
        if self.paused.is_some() && self.turn {
            sh.relief.held().fail(&slot.name, None);
        }
        false
    }

    /// `slot` has answered. Returns whether the turn goes on with the paused account.
    fn answered(
        &mut self,
        sh: &Shared,
        opts: &Opts,
        asking: &Asking,
        slot: &mut crate::slots::SlotRecord,
        up: &upstream::Upstream,
        attempt: u32,
    ) -> bool {
        let model = asking.named.clone();
        if let Some((name, status)) = self.objected.take() {
            if status != up.status {
                sh.relief.held().fail(&name, model.clone());
            }
        }
        let served = (200..300).contains(&up.status);
        if served && asking.turn {
            *sh.served_last.held() = Some(slot.name.clone());
        }
        let Some(paused) = &self.paused else {
            let mut relief = sh.relief.held();
            if served && asking.turn && relief.from == slot.name {
                relief.last = None;
            }
            return false;
        };
        let codex = opts.tool == "codex";
        if served {
            if asking.turn {
                let mut relief = sh.relief.held();
                // The user can have chosen another one in the meantime.
                if relief.from == paused.name {
                    relief.last = Some(slot.name.clone());
                    // It goes on if the paused one is out as well.
                    let key = asking.model.clone().unwrap_or_default();
                    let these = (paused.name.clone(), key);
                    sh.stand_ins.held().insert(these, slot.name.clone());
                    let quota = ratelimit::from_headers(&up.headers).filter(|_| !codex);
                    if let Some(q) = quota.filter(|q| q.closed() != ratelimit::Closed::Nothing) {
                        let (model, until) = match q.closed() {
                            ratelimit::Closed::Account => (None, q.account_closed_until()),
                            _ => (model.clone(), q.model_closed_until()),
                        };
                        let until = until.unwrap_or(now_secs() + 7 * 24 * 3600);
                        relief.paid.insert((slot.name.clone(), model), until);
                        println!(
                            "  {} serves that from extra usage - it is offered no more of it",
                            slot.name
                        );
                    }
                    let before = relief.served.insert(model, slot.name.clone());
                    if before.as_ref() != Some(&slot.name) {
                        println!(
                            "  {} is paused - {} serves in its place",
                            paused.name, slot.name
                        );
                    }
                }
            }
            self.paused = None;
            return false;
        }
        let has_these = asking.turn && sh.relief.held().served.get(&model) == Some(&slot.name);
        if has_these && is_worth_a_wait(codex, up, attempt) {
            // It is waited for a little, like any account that has the turns.
            return false;
        }
        let back = paused.clone();
        self.paused = None;
        let other = std::mem::replace(slot, back);
        println!(
            "  {} -> {} - this turn goes on with {}, which is paused",
            other.name, up.status, slot.name
        );
        std::io::stdout().flush().ok();
        if !asking.turn {
            return true;
        }
        let mut relief = sh.relief.held();
        match up.status {
            401 | 403 => relief.fail(&other.name, None),
            429 if codex => relief.fail(&other.name, None),
            400..=499 if up.status != 429 => self.objected = Some((other.name, up.status)),
            _ => relief.fail(&other.name, model),
        }
        true
    }
}

/// Which accounts may take a turn.
#[derive(Clone, Copy, PartialEq)]
enum Look {
    /// Those whose login works as it is.
    WorkingLogins,
    /// Also those whose login has to be renewed first.
    Everybody,
    /// Everybody, whatever renewals have failed. Not to send a turn there, but to
    /// tell that nobody is left from nobody being renewed just now.
    Anybody,
}

/// How many more renewals may fail in this turn. The next account's usually works;
/// when a second one is refused as well, something else may be wrong, and a refusal
/// keeps an account out until it is signed in again.
struct Renewing {
    left: u32,
}

impl Default for Renewing {
    fn default() -> Self {
        Renewing { left: 2 }
    }
}

impl Renewing {
    /// One failed. Unless `go_on`, the login server is in trouble, and this turn
    /// renews nobody else.
    fn failed(&mut self, go_on: bool) {
        self.left = if go_on {
            self.left.saturating_sub(1)
        } else {
            0
        };
    }

    fn look(&self) -> Look {
        if self.left > 0 {
            Look::Everybody
        } else {
            Look::WorkingLogins
        }
    }
}

/// Renew this account's lapsed login and keep on record how that went. Returns
/// what went wrong, and whether another one may be renewed for the same turn.
fn renew_login(
    paths: &Paths,
    tool: &str,
    sh: &Shared,
    slot: &crate::slots::SlotRecord,
) -> Option<(crate::refresh::RefreshError, bool)> {
    use crate::refresh::{RefreshError, RefreshOutcome};
    let dir = &slot.config_dir;
    let outcome = if tool == "codex" {
        crate::refresh::refresh_codex_slot(paths, dir, now_ms())
    } else {
        crate::refresh::refresh_slot(paths, dir, now_ms())
    };
    let failed = match outcome {
        Ok(RefreshOutcome::Renewed) => {
            // A new credential: any refusal the OLD one earned is not about this
            // one, so record when it was replaced.
            sh.replaced_at.held().insert(slot.name.clone(), now_secs());
            sh.renewals.held().worked(&slot.name);
            println!("  {}: renewed its login", slot.name);
            None
        }
        Ok(RefreshOutcome::NativeManaged) => None,
        // Somebody else was faster.
        Err(RefreshError::AlreadyRefreshing)
            if token_state(paths, tool, dir) == creds::TokenState::Good =>
        {
            None
        }
        Err(why) => {
            // Another turn is renewing it, or its outcome could not be told: the
            // credential on disk decides, and there is nothing to say yet.
            if why != RefreshError::AlreadyRefreshing {
                println!("  {}", why.remedy(&slot.name, tool));
            }
            let trouble = why.server_in_trouble();
            let now = std::time::Instant::now();
            let go_on = sh.renewals.held().failed(&slot.name, trouble, now);
            Some((why, go_on))
        }
    };
    std::io::stdout().flush().ok();
    failed
}

/// What a failed renewal adds to the answer. Nothing while it is not known how
/// another turn's attempt ends.
fn said_of_renewal(why: &crate::refresh::RefreshError, name: &str, tool: &str) -> Option<String> {
    (*why != crate::refresh::RefreshError::AlreadyRefreshing).then(|| why.remedy(name, tool))
}

/// Try a renewal that failed before once more, without a turn waiting for it.
fn retry_renewal(paths: &Paths, tool: &str, sh: &Arc<Shared>, slot: &crate::slots::SlotRecord) {
    let now = std::time::Instant::now();
    if !sh
        .renewals
        .held()
        .take_due(&slot.name, now, renewal_pause())
    {
        return;
    }
    let (paths, tool, sh, slot) = (paths.clone(), tool.to_string(), sh.clone(), slot.clone());
    std::thread::spawn(move || {
        renew_login(&paths, &tool, &sh, &slot);
    });
}

/// What this account has to send. Asked on every turn, so a login that is good is
/// told by one look at it: whether a running session holds a newer one takes a scan
/// of the machine's processes, and matters only when this one will not do.
fn token_state(paths: &Paths, tool: &str, dir: &std::path::Path) -> creds::TokenState {
    use creds::TokenState::{Good, Lapsed, Missing};
    let state = if tool != "codex" {
        creds::slot_token_state_for(paths, dir, now_ms())
    } else if codex::slot_auth(dir).is_none() {
        Missing
    } else if codex::slot_token_expired(dir, now_secs()) {
        Lapsed
    } else {
        Good
    };
    if state != Good && crate::live_login::resolve(paths, dir, tool, now_ms()).is_some() {
        return Good;
    }
    state
}

/// Name the account that takes a turn whose own has no usable login: the one the
/// user chose while its renewal was tried, or with switching on the next one that
/// can serve. `None` leaves the failure to be answered.
///
/// Only accounts whose login works as it is take it after a renewal that failed for
/// a reason that is none of the account's own. A refresh token is good once, and a
/// login server in trouble can spend it and still answer with an error: one turn
/// must not put every account's at risk.
fn hand_on_unusable(
    paths: &Paths,
    opts: &Opts,
    sh: &Arc<Shared>,
    observed: &mut Option<ServingObservation>,
    name: &str,
    turn: &mut Turn,
) -> Result<Option<Step>> {
    let first_time = !turn.tried.in_vain.iter().any(|t| t == name);
    turn.tried.in_vain.push(name.to_string());
    if let Some(step) = move_to_heir(paths, opts, sh, observed.as_ref(), name, turn) {
        return Ok(Some(step));
    }
    let (asking, look) = (&turn.asking, turn.renewing.look());
    if live(paths, opts).0 && opts.account.is_none() {
        if let Some(next) = next_try(paths, opts, sh, asking, &turn.tried, None, look) {
            if commit_automatic_choice(paths, opts, sh, observed.as_ref(), None, false) {
                println!(
                    "{name} has no usable login right now - this turn goes to {}",
                    next.slot.name
                );
                if next.cheaper {
                    say_cheaper(sh, asking, next.saving, None);
                }
                std::io::stdout().flush().ok();
                return Ok(Some(next));
            }
        }
    }
    // No account has taken this turn, so it can still follow the newer choice.
    // Once per account: a pointer rewritten all the time must not keep a turn
    // going round.
    let chosen_again = observed
        .as_ref()
        .is_some_and(|observed| !observed.is_current(paths, &opts.tool));
    if !(chosen_again && first_time) {
        return Ok(None);
    }
    let (step, observation) = pick_slot(paths, opts, sh, asking)?;
    turn.tried.home = Some(step.home());
    *observed = observation;
    Ok(Some(step))
}

/// A turn that is about to fail, or to wait for a reset, with nobody left but an account that
/// had the turns when it was paused. It is sent there as it is: nothing is renewed for it, and
/// nothing is known to cost money. If that does not serve it, the turn is where it was, and
/// fails or waits as it would. It is that turn only: where the turns are stays as it is.
#[derive(Default)]
struct LastResort {
    tried: Vec<String>,
    out: Option<Refused>,
    /// It is back from there. Until when it would have waited, if at all.
    back: Option<Option<std::time::Instant>>,
    /// It is with the heir of the account before, who is to have the turns if this one shows
    /// that they are well there.
    is_heir: bool,
    /// The heir has refused it, like any account that has the turns. What was before that.
    before: Option<Refused>,
}

/// Where a turn was before it went to the last resort.
struct Refused {
    slot: crate::slots::SlotRecord,
    up: upstream::Upstream,
    attempt: u32,
    cheaper: bool,
    sent_auth: Option<String>,
    until: Option<std::time::Instant>,
}

impl LastResort {
    /// The heir of `from`, which has refused this turn, if that can be sent there as it is.
    fn heir(
        &mut self,
        paths: &Paths,
        opts: &Opts,
        sh: &Shared,
        turn: (&Asking, &Tried),
        from: &str,
    ) -> Option<crate::slots::SlotRecord> {
        let (asking, tried) = turn;
        let slot = heir(paths, &opts.tool, sh, asking, from).filter(|_| asking.turn)?;
        let known = |names: &[String]| names.contains(&slot.name);
        if known(&self.tried)
            || known(&tried.asked)
            || known(&tried.in_vain)
            || token_state(paths, &opts.tool, &slot.config_dir) != creds::TokenState::Good
        {
            return None;
        }
        self.tried.push(slot.name.clone());
        self.is_heir = true;
        Some(slot)
    }

    /// Whom this turn can still go to.
    fn find(
        &mut self,
        paths: &Paths,
        opts: &Opts,
        sh: &Arc<Shared>,
        asking: &Asking,
        tried: &Tried,
    ) -> Option<crate::slots::SlotRecord> {
        if !asking.turn {
            return None;
        }
        let kept = sh.last_resorts.held().clone();
        let slots = crate::slots::Slots::open_for(paths, &opts.tool).ok()?;
        let paused = paused_accounts(&crate::settings::load(paths), &slots);
        let model = asking.model.as_deref();
        let mut slots = slots.list();
        let serves = sh.last_resort_serves.held().clone();
        slots.sort_by_key(|r| Some(&r.name) != serves.as_ref());
        slots.retain(|r| {
            kept.contains(&r.name)
                && !self.tried.contains(&r.name)
                && paused.contains(&r.name)
                && !tried.asked.contains(&r.name)
                && !tried.in_vain.contains(&r.name)
                && !sh
                    .unusable
                    .held()
                    .contains(&r.name, std::time::Instant::now())
                && sh.refusals.held().standing(&r.name, model, now_secs()) <= Standing::Doubted
        });
        let state = |r: &crate::slots::SlotRecord| token_state(paths, &opts.tool, &r.config_dir);
        let Some(at) = slots
            .iter()
            .position(|r| state(r) == creds::TokenState::Good)
        else {
            // The next turn may have it.
            slots.retain(|r| state(r) == creds::TokenState::Lapsed);
            renew_aside(paths, &opts.tool, sh, &slots);
            return None;
        };
        let slot = slots.swap_remove(at);
        println!(
            "  nobody else is left - this turn goes to {}, which is paused",
            slot.name
        );
        std::io::stdout().flush().ok();
        self.tried.push(slot.name.clone());
        Some(slot)
    }

    /// It could not be sent there. That is no answer, and what `answered` makes of it.
    fn no_answer(&mut self, method: &str, why: &str) -> Option<upstream::Upstream> {
        let unsent = self.out.is_some() && upstream::can_retry_request(method, why);
        unsent.then(|| upstream::Upstream {
            status: 502,
            headers: Vec::new(),
            reader: Box::new(std::io::empty()),
        })
    }

    /// It is with one that is asked once and as it is, so that its login is not renewed after
    /// a rejection. That of the heir is, like that of any account that has the turns.
    fn is_as_it_is(&self) -> bool {
        self.out.is_some() && !self.is_heir
    }

    /// `slot` has answered. If it is the last resort and does not serve, where the turn was
    /// before.
    #[allow(clippy::too_many_arguments)]
    fn answered(
        &mut self,
        paths: &Paths,
        opts: &Opts,
        sh: &Shared,
        observed: Option<&ServingObservation>,
        slot: &str,
        up: &upstream::Upstream,
        attempt: u32,
    ) -> Option<Refused> {
        let refused = self.out.take()?;
        if std::mem::take(&mut self.is_heir) {
            let served = (200..300).contains(&up.status);
            let quota = ratelimit::from_headers(&up.headers);
            if served && quota.is_some_and(|q| q.closed() != ratelimit::Closed::Nothing) {
                // From extra usage. That is for one turn, and not for all of them.
                return None;
            }
            if served || up.status == 429 {
                if commit_automatic_choice(paths, opts, sh, observed, Some(slot), false) {
                    println!("  {} is out - {slot} has the turns now", refused.slot.name);
                    std::io::stdout().flush().ok();
                }
                self.before = (!served).then_some(refused);
                return None;
            }
        }
        let mut serves = sh.last_resort_serves.held();
        if (200..300).contains(&up.status) {
            *serves = Some(slot.to_string());
            return None;
        }
        let served_before = serves.as_deref() == Some(slot);
        if served_before && is_worth_a_wait(opts.tool == "codex", up, attempt) {
            self.out = Some(refused);
            return None;
        }
        *serves = None;
        println!("  {slot} -> {} - it is where it was before", up.status);
        std::io::stdout().flush().ok();
        self.back = Some(refused.until);
        Some(refused)
    }
}

/// Said once it is known that the turn does not go elsewhere after all.
fn say_staying(why: Option<pick::Corner>, name: &str) {
    if let Some(corner) = why {
        println!("{} - staying on {name}", corner.describe());
        std::io::stdout().flush().ok();
    }
}

/// Say that the cheaper model is asked for, once until the client's own is served
/// again. `why` is what the threshold has to say about it.
fn say_cheaper(sh: &Shared, asking: &Asking, saving: bool, why: Option<pick::Corner>) {
    let (Some(model), Some(cheaper)) = (&asking.model, &asking.cheaper) else {
        return;
    };
    if sh.cheaper_note.held().insert(model.clone()) {
        let why = match why {
            Some(corner) => corner.describe().to_string(),
            None if saving => format!("every account that has {model} left is past the threshold"),
            None => format!("no account can serve {model} now"),
        };
        println!("  {why} - asking for {cheaper} instead");
    }
}

/// Whether the account the user chose can take the turns back from `other`, the one
/// the proxy moved them to.
fn can_take_back(
    paths: &Paths,
    tool: &str,
    sh: &Shared,
    slot: &crate::slots::SlotRecord,
    other: &str,
    model: Option<&str>,
) -> bool {
    let refused = sh.refusals.held().standing(&slot.name, model, now_secs()) != Standing::Open
        || sh
            .unusable
            .held()
            .contains(&slot.name, std::time::Instant::now());
    !refused
        && match token_state(paths, tool, &slot.config_dir) {
            creds::TokenState::Good => true,
            creds::TokenState::Missing => false,
            creds::TokenState::Lapsed => {
                let renewals = sh.renewals.held().clone();
                let (now, pause) = (std::time::Instant::now(), renewal_pause());
                let name = slot.name.as_str();
                renewals.next(&[name, other], now, pause) == Some(name)
                    && !renewals.is_held(name, now, pause)
                    && has_usable_login(paths, tool, &slot.config_dir)
            }
        }
}

fn pick_slot(
    paths: &Paths,
    opts: &Opts,
    sh: &Arc<Shared>,
    asking: &Asking,
) -> Result<(Step, Option<ServingObservation>)> {
    let as_asked = |slot| Step {
        slot,
        cheaper: false,
        saving: false,
        home: None,
        relief: None,
    };
    let model = asking.model.as_deref();
    if let Some(name) = &opts.account {
        let slots = crate::slots::Slots::open_for(paths, &opts.tool)?;
        return slots
            .get(name)
            .map(|slot| (as_asked(slot), None))
            .ok_or_else(|| anyhow!("no account slot named '{name}' - `swapdex slots` lists them"));
    }
    // Quota reads can outlive several explicit choices. Reselect a bounded
    // number of times so normal churn converges while a continuously rewritten
    // pointer returns an actionable error instead of spinning a request forever.
    const MAX_RESELECTS: usize = 4;
    for _ in 0..MAX_RESELECTS {
        let slots = crate::slots::Slots::open_for(paths, &opts.tool)?;
        let list = slots.list();
        // Who serves is its own answer when one was given: `swapdex serve <name>`
        // hands turns to an account without moving where sessions start, so a
        // conversation keeps living where it began while another account pays.
        let mut chooser = sh.chooser.held();
        match crate::slots::serving_is_off_checked(paths, &opts.tool) {
            Ok(false) => {}
            Ok(true) => {
                return Err(anyhow!(
                    "serving changed to passthrough while choosing an account; retry this turn"
                ));
            }
            Err(error) => {
                return Err(error)
                    .context("serving state changed while choosing an account; retry this turn");
            }
        }
        // Read the generation while holding the same lock that records it.
        // Otherwise an older request can read A, a newer request record C, then
        // the older one acquire the lock and clobber the chooser back to A.
        let (pointer, generation) = slots.serving_choice();
        let observation = ServingObservation {
            pointer: pointer.clone(),
            generation: generation.clone(),
        };
        let mut rotated = sh.rotated.held();
        let newly_named = chooser.is_new_choice(pointer.as_deref(), &generation);
        let first = !chooser.has_seen_a_choice();
        let mut chosen = chooser
            .choose_observed(pointer.as_deref(), generation, &mut rotated, &list)
            .ok_or_else(|| anyhow!("no account slots yet - `swapdex run <name>` creates one"))?;
        drop(rotated);
        // With no choice on file nobody was named, and what is on record stands.
        if newly_named && !(first && pointer.is_none()) {
            // Before the chooser is let go: a turn right behind this one no
            // longer sees a new choice, and must not find the old hold.
            // The choice is newer than all of it if an earlier one has been seen. If not,
            // its time has to tell.
            let ago = observation.generation.as_ref().filter(|_| first);
            let ago = ago.and_then(crate::slots::PointerGeneration::age);
            readmit(paths, sh, &opts.tool, &chosen, ago);
        }
        drop(chooser);
        // With --auto, an account already known to be out of quota should not serve
        // the next turn: the previous response said a window was spent, so start
        // elsewhere instead of walking into the wall. The turn that OBSERVED this was
        // still served by that account (rotating mid-turn would drop the prompt cache
        // for nothing), which is why the check belongs here and not there.
        let (auto, live_threshold) = live(paths, opts);
        // Read the windows whether or not rotation is on. This used to live inside
        // `if auto`, so with rotation off nothing re-read them: the cache aged, its
        // readings expired at their reset times, and the usage vanished from every
        // screen. Turning rotation off should cost the rotation, not the numbers.
        if should_measure(auto, &opts.tool) {
            refresh_measured(paths, &list, sh);
        }
        if auto && observation.pointer.as_ref() != Some(&chosen.config_dir) {
            if let Some(heir) = heir(paths, &opts.tool, sh, asking, &chosen.name) {
                let now = std::time::Instant::now();
                let refuses = sh.refusals.held().standing(&chosen.name, model, now_secs());
                let out = refuses != Standing::Open
                    || sh.unusable.held().contains(&chosen.name, now)
                    || !has_usable_login(paths, &opts.tool, &chosen.config_dir);
                if out {
                    if commit_automatic_choice(
                        paths,
                        opts,
                        sh,
                        Some(&observation),
                        Some(&heir.name),
                        false,
                    ) {
                        println!("{} is out - {} has the turns now", chosen.name, heir.name);
                        std::io::stdout().flush().ok();
                    }
                    continue;
                }
            }
        }
        // One look at its credential, for everything below.
        let mut token = creds::TokenState::Good;
        let mut moved = observation.pointer.as_ref() != Some(&chosen.config_dir);
        let paused = paused_accounts(&crate::settings::load(paths), &slots);
        {
            let mut last_resorts = sh.last_resorts.held();
            let mut relief = sh.relief.held();
            if newly_named {
                // What was before the choice is over.
                *relief = Relief::default();
                last_resorts.clear();
                let mut stand_ins = sh.stand_ins.held();
                stand_ins.retain(|(of, _), _| !paused.contains(of));
            }
            last_resorts.extend(relief.served.values().chain([&relief.from]).cloned());
            drop(relief);
            let stand_ins = sh.stand_ins.held();
            let of_paused = stand_ins.iter().filter(|((of, _), _)| paused.contains(of));
            last_resorts.extend(of_paused.map(|(_, name)| name.clone()));
            drop(stand_ins);
            last_resorts.retain(|name| paused.contains(name));
        }
        if auto {
            token = token_state(paths, &opts.tool, &chosen.config_dir);
            // Not one the provider has just refused although it looks good.
            let now = std::time::Instant::now();
            if token == creds::TokenState::Good && !sh.unusable.held().contains(&chosen.name, now) {
                sh.renewals.held().forget(&chosen.name);
            }
            // The proxy moved here by itself, and has had the turns for as long as
            // this account's token lived. They go back now if the account the user
            // chose can take them; if not, this one is renewed and keeps them.
            if moved && token != creds::TokenState::Good {
                let readings = readings_now(sh);
                let over = |name: &str| {
                    live_threshold.is_some_and(|t| {
                        readings.get(name).is_some_and(|m| {
                            pick::over_threshold_with(m.five_h, m.seven_d, t, m.credits)
                        })
                    })
                };
                let own = list
                    .iter()
                    .find(|r| observation.pointer.as_ref() == Some(&r.config_dir))
                    .filter(|r| !paused.contains(&r.name) && !over(&r.name))
                    .filter(|r| can_take_back(paths, &opts.tool, sh, r, &chosen.name, model));
                if let Some(own) = own {
                    let rotation = Some(own.name.as_str());
                    if !commit_automatic_choice(
                        paths,
                        opts,
                        sh,
                        Some(&observation),
                        rotation,
                        false,
                    ) {
                        continue;
                    }
                    println!(
                        "{} can take turns again - they go back to it from {}",
                        own.name, chosen.name
                    );
                    std::io::stdout().flush().ok();
                    chosen = own.clone();
                    token = token_state(paths, &opts.tool, &chosen.config_dir);
                    moved = false;
                }
            }
        }
        // The threshold leaves nobody to go to, and says why.
        let mut nowhere = None;
        let mut staying = None;
        if auto {
            // Stepping off BEFORE the wall needs a reading, and the only zero-spend
            // reading that exists is Anthropic's usage endpoint. Codex has none, so
            // its accounts are moved when one actually refuses a turn - never by
            // asking one API about another's account.
            if let Some(t) = live_threshold.filter(|_| opts.tool != "codex") {
                refresh_measured(paths, &list, sh);
                // A reading from before the user named this account is no reason to
                // leave it: it may have been reset by hand since. The next one is.
                // One with room says the same either way.
                let named = observation
                    .generation
                    .as_ref()
                    .filter(|_| observation.pointer.as_ref() == Some(&chosen.config_dir))
                    .and_then(crate::slots::PointerGeneration::age);
                let readings = readings_now(sh);
                let full = readings.get(&chosen.name).is_some_and(|m| {
                    pick::over_threshold_with(m.five_h, m.seven_d, t, m.credits)
                        && !m.read_before(named)
                });
                // A move made moments ago stands: without this, two accounts either
                // side of the line trade the session back and forth.
                let cooling = sh
                    .last_preempt
                    .held()
                    .is_some_and(|t| t.elapsed() < PREEMPT_COOLDOWN);
                let better = (full && !cooling)
                    .then(|| usable_under_threshold(paths, sh, &chosen.name, model, t, true))
                    .flatten();
                // WHY nothing else could take it, not merely that nothing
                // could. The filter rejects an account for several unrelated
                // reasons and only one of them is the threshold.
                let corner = (full && !cooling && better.is_none()).then(|| {
                    let over: Vec<Option<bool>> = list
                        .iter()
                        .filter(|r| r.name != chosen.name)
                        .map(|r| {
                            readings.get(&r.name).map(|m| {
                                pick::over_threshold_with(m.five_h, m.seven_d, t, m.credits)
                            })
                        })
                        .collect();
                    pick::why_no_move(&over)
                });
                // One that is only not worth the move, or was left a moment ago, still
                // has what the client asked for: no reason to ask for less.
                if better.is_none()
                    && full
                    && asking.cheaper.is_some()
                    && usable_under_threshold(paths, sh, &chosen.name, model, t, false).is_none()
                {
                    nowhere = Some(corner.unwrap_or(pick::Corner::NoEligibleAlternative));
                }
                if !commit_automatic_choice(
                    paths,
                    opts,
                    sh,
                    Some(&observation),
                    better.as_ref().map(|slot| slot.name.as_str()),
                    better.is_some(),
                ) {
                    continue;
                }
                if let Some(better) = better {
                    println!(
                        "{} is near its limit - starting this turn on {}",
                        chosen.name, better.name
                    );
                    std::io::stdout().flush().ok();
                    return Ok((as_asked(better), Some(observation)));
                }
                // Said where it is known, if the turn may still go elsewhere.
                staying = corner;
            }
            // An access token lasts hours, so an account left alone since yesterday
            // has a lapsed one as a matter of course, and the send path renews it.
            // Counting it as spent meant that never happened: the account stayed
            // out until somebody signed in again.
            let no_login = match token {
                creds::TokenState::Good => false,
                creds::TokenState::Missing => true,
                creds::TokenState::Lapsed => {
                    !has_usable_login(paths, &opts.tool, &chosen.config_dir)
                }
            };
            // Renewing it failed before. Somebody whose login works takes the turn,
            // and it is tried again on the side.
            let now = std::time::Instant::now();
            let lapsed = token == creds::TokenState::Lapsed;
            let unrenewed = lapsed && sh.renewals.held().on_record(&chosen.name, now);
            // An account the proxy had moved to and the user has paused since is not
            // renewed to go on with, unless there is no other.
            let paused = lapsed && moved && paused.contains(&chosen.name);
            let standing = {
                let refusals = sh.refusals.held();
                let of = |model| refusals.standing(&chosen.name, model, now_secs());
                (of(model), of(None))
            };
            let unserving = sh
                .unusable
                .held()
                .contains(&chosen.name, std::time::Instant::now())
                || no_login
                || paused;
            let out = unserving || standing.0 != Standing::Open;
            // Held for one model, it is not benched for the others.
            let for_one = model.filter(|_| !unserving && standing.1 < standing.0);
            let key = model.unwrap_or_default().to_string();
            if !(out || unrenewed || nowhere.is_some()) {
                // Served without redirection: the episode is over, so its return is
                // worth announcing again.
                let mut said = sh.benched_note.held();
                said.remove("");
                said.remove(&key);
                drop(said);
                // The same goes for who stood in, but for a model that it still refuses,
                // and not while it is past the threshold.
                let full = live_threshold.is_some_and(|t| {
                    readings_now(sh).get(&chosen.name).is_some_and(|m| {
                        pick::over_threshold_with(m.five_h, m.seven_d, t, m.credits)
                    })
                });
                let refusals = sh.refusals.held();
                let refuses = |model: &str| {
                    refusals.standing(&chosen.name, Some(model), now_secs()) != Standing::Open
                };
                sh.stand_ins
                    .held()
                    .retain(|(name, model), _| *name != chosen.name || full || refuses(model));
            }
            if out || unrenewed || nowhere.is_some() {
                let one = std::slice::from_ref(&chosen.name).to_vec();
                let these = (chosen.name.clone(), key);
                let stand_in = sh.stand_ins.held().get(&these).cloned();
                let better = if unrenewed && !out {
                    let only = Asking {
                        cheaper: None,
                        ..asking.clone()
                    };
                    let others = Tried {
                        asked: one,
                        stand_in,
                        ..Tried::default()
                    };
                    let working = Look::WorkingLogins;
                    let better = next_try(paths, opts, sh, &only, &others, None, working);
                    if better.is_some() {
                        retry_renewal(paths, &opts.tool, sh, &chosen);
                        better
                    } else {
                        // Nobody can take it with the login they have, so this turn
                        // has one renewed: this account's, or somebody else's.
                        let (all, this) = (Tried::default(), Some(chosen.name.as_str()));
                        next_try(paths, opts, sh, &only, &all, this, Look::Everybody)
                    }
                } else {
                    let tried = Tried {
                        in_vain: if unserving { one } else { Vec::new() },
                        stand_in,
                        ..Tried::default()
                    };
                    let this = (!paused).then_some(chosen.name.as_str());
                    next_try(paths, opts, sh, asking, &tried, this, Look::Everybody)
                };
                if better.as_ref().is_some_and(|b| b.slot.name != chosen.name) {
                    staying = None;
                }
                say_staying(staying.take(), &chosen.name);
                if let Some(better) = better.filter(|b| b.cheaper || b.slot.name != chosen.name) {
                    if !commit_automatic_choice(paths, opts, sh, Some(&observation), None, false) {
                        continue;
                    }
                    sh.stand_ins.held().insert(these, better.slot.name.clone());
                    // Say it - once. This used to be the quietest path in the proxy:
                    // the account the rotation had settled on was benched, every turn
                    // fell back here, and the log showed only the fallback serving
                    // turn after turn with no reason given. Saying it on EVERY turn
                    // was the opposite mistake: a `serve` pointer stuck on a benched
                    // account repeated one sentence until nobody read any of them.
                    let to = &better.slot.name;
                    if better.cheaper {
                        say_cheaper(sh, asking, better.saving, nowhere);
                    } else if let Some(for_this_model) = pick::announce_bench(
                        sh.benched_note
                            .held()
                            .entry(for_one.unwrap_or_default().to_string())
                            .or_default(),
                        &chosen.name,
                        model.unwrap_or_default(),
                        to,
                    ) {
                        let from = &chosen.name;
                        let turns = match model.filter(|_| for_this_model) {
                            Some(model) => format!("turns for {model} go"),
                            None => "turns go".to_string(),
                        };
                        match for_one {
                            Some(model) if standing.0 == Standing::Extra => println!(
                                "{from} serves {model} from extra usage only - turns for it go to {to}"
                            ),
                            Some(model) => println!(
                                "{from} refuses {model} - turns for it go to {to} until it comes back"
                            ),
                            None if nowhere.is_some() && !(out || unrenewed) => {
                                println!("{from} is near its limit - {turns} to {to}")
                            }
                            None => println!(
                                "{from} is benched - {turns} to {to} until it comes back"
                            ),
                        }
                    }
                    std::io::stdout().flush().ok();
                    let home = Some(chosen.name);
                    return Ok((Step { home, ..better }, Some(observation)));
                }
                // Nobody else is left, and one without a login cannot serve for
                // certain. The account the user chose may, whatever is on record
                // against it: it can have been signed in again since.
                let own = list
                    .iter()
                    .find(|r| observation.pointer.as_ref() == Some(&r.config_dir))
                    .filter(|r| no_login && has_usable_login(paths, &opts.tool, &r.config_dir));
                if let Some(own) = own {
                    return Ok((as_asked(own.clone()), Some(observation)));
                }
            }
        }
        say_staying(staying, &chosen.name);
        let on_paused = auto && moved && paused.contains(&chosen.name);
        if !on_paused {
            // With the next pause everybody is asked again.
            *sh.relief.held() = Relief::default();
        }
        let relief = if !asking.turn {
            served_instead_of(paths, &opts.tool, sh, &chosen.name).filter(|_| auto)
        } else if on_paused {
            let choice = observation.pointer.as_deref();
            relief_of(paths, opts, sh, asking, &chosen.name, choice)
        } else {
            None
        };
        let step = Step {
            relief,
            ..as_asked(chosen)
        };
        return Ok((step, Some(observation)));
    }
    Err(anyhow!(
        "serving choice kept changing while choosing an account; retry this turn"
    ))
}

/// How long a utilization reading is trusted before being taken again. Long
/// enough that the proxy is not a stream of requests, short enough that a fast
/// burn is noticed before it hits the wall.
/// How often the measurement PASS runs. Each account then decides for itself
/// whether it is due (`pick::measure_after`), so this is only the shortest wait
/// any account could want - it is not how often any single one is read.
const MEASURE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// How often the Codex proxy re-reads its accounts for the status bar.
///
/// Five minutes rather than Claude's one: the number a Codex bar shows is the
/// seven-day window, and this read does not feed a rotation threshold the way
/// Claude's does. It stays inside `bar_age`'s ten-minute floor, so a reading is
/// never old enough to be called old - which is the entire job.
const CODEX_MEASURE_EVERY: std::time::Duration = std::time::Duration::from_secs(300);

/// How often this tool's accounts are re-read to keep its status bar current,
/// or None for a tool the proxy does not carry.
///
/// Separate from `should_measure`, which answers a different question: whether a
/// REQUEST should stop to measure. Codex answers no there - it has no threshold
/// to steer by - and that no was read as "never measure Codex", which left its
/// status bar with nothing refreshing it at all.
fn measure_interval(tool: &str) -> Option<std::time::Duration> {
    match tool {
        "claude-code" => Some(MEASURE_EVERY),
        "codex" => Some(CODEX_MEASURE_EVERY),
        _ => None,
    }
}

/// How often idle accounts are renewed so their refresh tokens never go stale.
///
/// An OAuth refresh token rotates when used; leave an account alone long enough
/// and only a browser sign-in brings it back. Three accounts on this machine died
/// that way and stayed dead a week. Half an hour is far more often than needed to
/// stay ahead of a six-hour window, and cheap: most sweeps renew nothing.
pub(crate) const KEEP_ALIVE_EVERY: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Renew idle accounts on a timer, for as long as the proxy runs.
///
/// Its own thread rather than the request path: keeping accounts alive must not
/// depend on somebody sending a turn, and that is exactly the account it needs to
/// reach - the one nobody is using.
fn spawn_keep_alive(paths: &Paths, tool: &str) {
    let paths = paths.clone();
    let tool = tool.to_string();
    std::thread::spawn(move || {
        // A sign-in that ended while no proxy ran is replaced now, not half an
        // hour into serving with an account that cannot be renewed.
        if tool == "claude-code" {
            for (name, outcome) in crate::long_token::take_over_all(&paths, now_ms()) {
                match outcome {
                    Ok(crate::long_token::TakeOver::Done) => println!("{}", took_over(&name)),
                    Err(e) => {
                        println!("keep-alive: '{name}' 1-year token could not take over: {e}")
                    }
                    Ok(_) => {}
                }
            }
            std::io::stdout().flush().ok();
        }
        loop {
            std::thread::sleep(KEEP_ALIVE_EVERY);
            keep_alive_log(&paths, &tool);
        }
    });
}

fn took_over(name: &str) -> String {
    format!("keep-alive: '{name}' reached the end of its sign-in - serving on its 1-year token now")
}

fn keep_alive_log(paths: &Paths, tool: &str) {
    let report = keep_alive_once(paths, tool);
    for name in &report.long_token {
        println!("{}", took_over(name));
    }
    for name in &report.renewed {
        println!("keep-alive: renewed {name}");
    }
    for name in &report.native_managed {
        println!("keep-alive: '{name}' uses a live {tool} login; renewal is managed by the native session");
    }
    for name in &report.deferred {
        println!(
            "keep-alive: {}",
            crate::refresh::RefreshError::InUse.remedy(name, tool)
        );
    }
    for (name, why) in &report.failed {
        // The server's code is what tells one cause of a refusal from
        // another, so the log keeps it next to the time it happened.
        let reason = crate::slots::Slots::open_for(paths, tool)
            .ok()
            .and_then(|slots| slots.get(name))
            .and_then(|slot| crate::refresh::refusal_reason(paths, tool, &slot.config_dir));
        println!(
            "keep-alive: {}{}",
            why.remedy(name, tool),
            crate::commands::said(reason)
        );
    }
    if !report.left_alone.is_empty() {
        let left = crate::refresh::Outage::left_alone(&report.left_alone);
        println!("keep-alive: {left}");
    }
    if !report.renewed.is_empty()
        || !report.long_token.is_empty()
        || !report.native_managed.is_empty()
        || !report.deferred.is_empty()
        || !report.failed.is_empty()
    {
        std::io::stdout().flush().ok();
    }
}

/// One sweep, for one tool. Split out of the timer so it can be run directly.
///
/// Codex was skipped here on the grounds that it "exposes no expiry swapdex can
/// read". That was true when written and is not now - `wants_keep_alive_codex`
/// reads the deadline out of the slot's own `auth.json`, and `refresh
/// --keep-alive` has swept Codex by that route since. So the machinery existed,
/// the manual command used it, and the automatic sweep went on returning early
/// on a stale comment - for the one tool whose slots die on a schedule, ten days
/// after their last run.
pub(crate) fn keep_alive_once(paths: &Paths, tool: &str) -> crate::refresh::KeepAliveReport {
    let slots: Vec<(String, std::path::PathBuf)> = match crate::slots::Slots::open_for(paths, tool)
    {
        Ok(s) => s
            .list()
            .into_iter()
            .map(|r| (r.name, r.config_dir))
            .collect(),
        Err(_) => return crate::refresh::KeepAliveReport::default(),
    };
    match tool {
        "codex" => crate::refresh::keep_alive_sweep_codex_report(paths, &slots, now_ms()),
        _ => crate::refresh::keep_alive_sweep_report(paths, &slots, now_ms()),
    }
}

/// What the proxy that ran before this one knew of a login server in trouble. The refusal
/// of a token spent in an outage is taken for the account's own fault otherwise, and the
/// next account is put at risk for it.
fn recall_trouble(paths: &Paths, tool: &str, sh: &Shared) {
    let Ok(slots) = crate::slots::Slots::open_for(paths, tool) else {
        return;
    };
    let slots = slots.list();
    let troubles = crate::refresh::troubles_on_record(paths, tool, &slots, |r| &r.config_dir);
    for (slot, at) in troubles {
        let ago = u64::try_from(now_ms().saturating_sub(at)).unwrap_or(0);
        let ago = std::time::Duration::from_millis(ago);
        if let Some(at) = std::time::Instant::now().checked_sub(ago) {
            sh.renewals.held().recall(&slots[slot].name, at);
        }
    }
}

/// How long a pre-emptive move stands before another can happen. Long enough that
/// two accounts near the line cannot trade the session between them, short enough
/// that a genuine second wall is still stepped over.
const PREEMPT_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(300);

/// Read each account's utilization from the zero-spend usage endpoint, at most
/// once per `MEASURE_EVERY`. This is the same read `swapdex quota` performs, with
/// each account's own token; it spends no message quota.
/// Claim the right to measure now. True for the one caller that should go.
///
/// The later-read arm claimed the slot before starting, so concurrent turns did
/// not each begin their own read. The cold-start arm did not - it returned "go
/// ahead" and wrote nothing, so every thread arriving before the first read
/// finished saw an empty slot and ran a full measurement of its own. With
/// eighteen sessions open that is eighteen bursts at the usage endpoint at once.
/// It throttles all of them, nothing lands, the cache is never written, and the
/// numbers age out of every screen.
fn claim_measure(
    measured: &Mutex<(Option<std::time::Instant>, HashMap<String, Measurement>)>,
    now: std::time::Instant,
) -> bool {
    let mut m = measured.held();
    match m.0 {
        Some(t) if now.duration_since(t) < MEASURE_EVERY => false,
        _ => {
            m.0 = Some(now);
            true
        }
    }
}

/// A wall-clock stamp for a log line, local time, `hh:mm:ss`.
///
/// Thirty-one 429s sat in a proxy log with no times on them. Whether that was
/// one burst inside a second or a steady refusal across an hour decides the
/// diagnosis entirely - a burst points at request volume, a steady stream at the
/// account - and the log could answer neither. The account turned out to be
/// fine, so the timing was the whole question, and it had been thrown away.
fn stamp_at(local_secs: i64) -> String {
    let d = local_secs.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", d / 3600, (d % 3600) / 60, d % 60)
}

/// The stamp for right now, in the machine's own time zone.
fn stamp() -> String {
    stamp_at(now_secs() + tz_offset())
}

/// Ask the Codex usage endpoint about each account and write down the answer.
///
/// The Claude path keeps its readings in memory as well, because a rotation
/// threshold reads them on the request path. Codex has no such threshold, so
/// the cache the status bar reads is the only place this needs to reach.
fn measure_codex(paths: &Paths, slots: &[crate::slots::SlotRecord]) {
    for r in slots {
        if let Some(auth) = codex::slot_auth(&r.config_dir) {
            let f = crate::codex_usage::fetch(&auth);
            crate::codex_usage::note_reading(paths, &r.name, &f, now_secs());
        }
    }
}

fn refresh_measured(paths: &Paths, slots: &[crate::slots::SlotRecord], sh: &Arc<Shared>) {
    // Claim the slot BEFORE the work starts, so concurrent turns do not each
    // begin their own read of the same accounts - the cold start included, which
    // used to be the one case that claimed nothing.
    let had_reading = sh.measured.held().0.is_some();
    if !claim_measure(&sh.measured, std::time::Instant::now()) {
        return;
    }
    let first = !had_reading;
    // The FIRST read is worth waiting for: with nothing measured there is nothing
    // to steer by, and the turn would start on whichever account the pointer
    // happens to name - which is exactly the near-limit one the threshold exists
    // to step off. Every LATER read happens off the request path: refreshing means
    // waiting out the usage endpoint's throttling, which is seconds, and by then
    // there is a previous reading good enough to choose with.
    if first {
        measure_now(paths, slots, sh);
        return;
    }
    let slots: Vec<crate::slots::SlotRecord> = slots.to_vec();
    let sh = Arc::clone(sh);
    let paths = paths.clone();
    std::thread::spawn(move || measure_now(&paths, &slots, &sh));
}

/// What was known about each account before this proxy started. The cache is about
/// Claude's, by name: a Codex account of the same name is another one.
fn known_readings(paths: &Paths, tool: &str) -> HashMap<String, Measurement> {
    if tool == "codex" {
        return HashMap::new();
    }
    seed_from_cache(&crate::quota_cache::load(paths), now_secs())
}

/// Carry the last known readings across a restart.
///
/// The proxy used to start with nothing and ask the usage endpoint about every
/// account at once, however recently each had been read - and several accounts
/// arriving together is precisely the burst that endpoint throttles. Three
/// service restarts in an afternoon put every account on a real machine into
/// "usage endpoint throttled" simultaneously.
///
/// The cache already records WHEN each reading was taken, so its age survives
/// the restart: an account read moments ago is not due, one read an hour ago is.
/// `quota_cache::load` has already dropped any window that has since turned
/// over, so nothing stale is carried forward as if it were current.
fn seed_from_cache(cache: &crate::quota_cache::Cache, now: i64) -> HashMap<String, Measurement> {
    cache
        .iter()
        // A reset seen on an answer counts without a number.
        .filter(|(_, e)| e.read_at().or(e.five_h_reset).or(e.seven_d_reset).is_some())
        .map(|(name, e)| {
            // A stamp from the future (a clock that jumped, a file copied from
            // another machine) must not become an Instant ahead of now - that
            // account would never come due again.
            let age = (now - e.at).max(0) as u64;
            let taken = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(age))
                .unwrap_or_else(std::time::Instant::now);
            (
                name.clone(),
                Measurement {
                    five_h: e.five_h,
                    seven_d: e.seven_d,
                    credits: e.on_credits,
                    five_h_reset: e.five_h_reset,
                    seven_d_reset: e.seven_d_reset,
                    taken: Some(taken),
                },
            )
        })
        .collect()
}

/// The read itself. Records when it finished, not when it began, so a slow read
/// is not immediately due again.
/// Did a reading actually land this round?
///
/// The readings as they hold now: without the windows that have reset since. The
/// first turn after hours of silence chooses before anything has been read again.
fn readings_now(sh: &Shared) -> HashMap<String, Measurement> {
    let mut readings = sh.measured.held().1.clone();
    for m in readings.values_mut() {
        m.expire_windows(now_secs());
    }
    readings
}

/// The write-back restamps an account's stored value with the current time, and
/// its own comment says only what was READ may be restamped. The account was
/// being marked as read BEFORE the fetch, so a refused or offline round wrote
/// the previous number back looking brand new. An old number shown as current
/// is worse than an old number shown as old.
fn reading_landed(fetched: &crate::quota::Fetch) -> bool {
    matches!(fetched, crate::quota::Fetch::Ok(_))
}

/// Put an account back in the rotation when a reading shows room in the window
/// that refused, and stop showing it as refusing.
///
/// Only a window the endpoint keeps count of can say so. For a seat whose usage
/// is counted elsewhere it answers 0% and no reset whatever has been spent.
fn end_refuted_refusal(sh: &Shared, name: &str, asked_at: i64, m: &Measurement) {
    let five_h = m.five_h.filter(|_| m.five_h_reset.is_some());
    let seven_d = m.seven_d.filter(|_| m.seven_d_reset.is_some());
    if !sh.refusals.held().refute(name, asked_at, five_h, seven_d) {
        return;
    }
    sh.refused_at
        .held()
        .retain(|n, at| n != name || *at >= asked_at);
    println!("{name} has room again since it refused - no longer held out");
}

fn measure_now(paths: &Paths, slots: &[crate::slots::SlotRecord], sh: &Shared) {
    // Carry forward what is still fresh enough. Reading every account on one
    // clock asks the fresh ones for an answer that has not changed, and it is
    // what got the usage endpoint to rate-limit us.
    let mut out: HashMap<String, Measurement> = {
        let m = sh.measured.held();
        m.1.clone()
    };
    let now = std::time::Instant::now();
    let mut unread: Vec<(String, String)> = Vec::new();
    let mut idle: Vec<(String, Option<i64>)> = Vec::new();
    // Which accounts this round actually asked about, so the write-back does
    // not restamp a carried-over value as if it had just been read.
    let mut just_read: std::collections::HashSet<String> = std::collections::HashSet::new();
    for r in slots {
        if let Some(prev) = out.get(&r.name) {
            // A reading whose window has turned over describes a window that no
            // longer exists: the cache drops it on load and the screen goes
            // blank. Waiting out the headroom interval - fifteen minutes for an
            // account with plenty left - is what makes the numbers disappear
            // for a stretch after every reset.
            let outlived = pick::reading_outlived_its_window(
                prev.five_h_reset,
                prev.seven_d_reset,
                now_secs(),
            );
            let due = outlived
                || prev.taken.is_none_or(|t| {
                    now.duration_since(t)
                        >= pick::measure_after(pick::headroom(prev.five_h, prev.seven_d))
                });
            if !due {
                continue;
            }
        }
        // The endpoint refuses a 1-year token. Its served responses write its
        // readings to the cache as they arrive; an idle account is read with a
        // one-token request.
        if crate::long_token::running_on(paths, &r.config_dir) {
            match crate::long_token::usage(paths, &r.name, &r.config_dir) {
                Ok(e) => {
                    let age = std::time::Duration::from_secs((now_secs() - e.at).max(0) as u64);
                    let m = Measurement {
                        five_h: e.five_h,
                        seven_d: e.seven_d,
                        credits: e.on_credits,
                        five_h_reset: e.five_h_reset,
                        seven_d_reset: e.seven_d_reset,
                        taken: Some(now.checked_sub(age).unwrap_or(now)),
                    };
                    // One of the endpoint's from before the token can say 0% of a team
                    // seat, with the reset that its refusal has added since.
                    if e.from_responses {
                        end_refuted_refusal(sh, &r.name, e.at, &m);
                    }
                    out.insert(r.name.clone(), m);
                }
                Err(why) => unread.push((r.name.clone(), why)),
            }
            continue;
        }
        // Both of these used to `continue` without a word, which is where the
        // account that serves fine can still vanish from this line: serving
        // RENEWS a lapsed token on the way past, and measuring does not - so an
        // account answering 200s all day can be unmeasurable, and nothing said so.
        // Ask for the REASON, not just the token. `slot_token` is the lossy
        // wrapper, and "not readable" covers two different situations - a
        // keychain that will not release the secret to this process, and a slot
        // with nothing signed in - whose remedies are opposites.
        // Lapsed means past its expiry, with the same minute of slack the
        // serving path allows. The endpoint rejects such a token, and asking
        // with it anyway earned a 401 and then a 429 every round.
        let soon = now_ms().saturating_add(60_000);
        let reading = crate::live_login::resolve(paths, &r.config_dir, "claude-code", now_ms())
            .map(|login| Ok((login.access_token, login.expires_at_ms <= soon)))
            .unwrap_or_else(|| {
                creds::slot_token_detail_for(paths, &r.config_dir).map(|token| {
                    let lapsed = crate::claude_authority::credential(paths, &r.config_dir)
                        .is_ok_and(|c| crate::quota::credentials_expired(c.bytes(), soon));
                    (token, lapsed)
                })
            });
        let (tok, lapsed) = match reading {
            Ok(t) => t,
            Err(why) => {
                unread.push((r.name.clone(), why.short().to_string()));
                continue;
            }
        };
        let token = String::from_utf8_lossy(tok.expose()).to_string();
        if lapsed || !crate::quota::token_usable(&token) {
            let until = crate::refresh::claude_idle_until(paths, &r.config_dir, now_ms());
            idle.push((r.name.clone(), until.filter(|_| lapsed)));
            unread.push((
                r.name.clone(),
                "token lapsed - serving renews it, measuring does not".to_string(),
            ));
            continue;
        }
        crate::quota::pace_between_accounts();
        let asked_at = now_secs();
        let fetched = crate::quota::fetch_with_retry(paths, &token);
        // Count the account as read only when a reading actually LANDED. This
        // was inserted before the fetch, so a failed round wrote the previous
        // value back stamped with the current time - the one thing the
        // write-back comment says must not happen. An old number shown as
        // current is worse than an old number shown as old.
        if reading_landed(&fetched) {
            just_read.insert(r.name.clone());
        }
        if let Some(why) = fetched.why_no_number().map(str::to_string) {
            // Say WHY. A dropped read used to make the account vanish from the
            // usage line, and an account with no measurement cannot be held to
            // the threshold - so the one that silently disappears is the one
            // that stops stepping off before it hits a wall.
            unread.push((r.name.clone(), why));
        }
        if let crate::quota::Fetch::Ok(q) = fetched {
            let m = Measurement {
                five_h: q.five_hour.map(|w| w.used_pct),
                seven_d: q.seven_day.map(|w| w.used_pct),
                credits: q.can_serve_past_windows(),
                // The soonest of the two windows: that is the one whose
                // quota is about to become free.
                five_h_reset: q.five_hour.and_then(|w| w.resets_at),
                seven_d_reset: q.seven_day.and_then(|w| w.resets_at),
                taken: Some(std::time::Instant::now()),
            };
            end_refuted_refusal(sh, &r.name, asked_at, &m);
            out.insert(r.name.clone(), m);
        }
    }
    // A reading this round could not renew is carried forward only while its
    // window lasts. Kept past the reset, an idle account's spent 5h held it over
    // the threshold - and an idle account is the one with quota left.
    let now_s = now_secs();
    for m in out.values_mut() {
        m.expire_windows(now_s);
    }
    // What the accounts' own answers said, which can contradict what their
    // windows say. An account measured at 0% whose overage is spent refuses
    // every turn, and printing only the percentage offers a reserve that is not
    // there - the threshold hands it the session and it comes straight back.
    // Carry WHICH window closed, not just that one did. The response names it
    // ("overage-status"), and an account refusing with 90% of its windows left
    // is a contradiction until the reader is told the block is not about quota.
    let refused: Vec<(String, String)> = {
        let now_s = now_secs();
        let by_headers: Vec<(String, String)> = {
            let refusals = sh.refusals.held();
            slots
                .iter()
                .filter_map(|r| Some((r.name.clone(), refusals.shown(&r.name, now_s)?)))
                .collect()
        };
        // The headers are not the only witness, and on this API they are the
        // rarer one: a 429 arrives with no `anthropic-ratelimit-unified-*` at
        // all, so an account that had just refused three turns still printed
        // "(on credits)" - offering a way through that had already failed.
        let now_i = std::time::Instant::now();
        // Three witnesses, because each misses what the others catch. The
        // headers name the window but only arrive on some refusals; the
        // sideline set holds 401/403; and the stamps catch the 429, which is
        // the commonest of the three and the only one neither other sees.
        let sidelined: Vec<String> = {
            let held = sh.unusable.held();
            let bad = sh.refused_at.held();
            let good = sh.ok_at.held();
            let fresh = sh.replaced_at.held();
            slots
                .iter()
                .filter(|r| {
                    held.contains(&r.name, now_i)
                        // A refusal belongs to the credential that earned it: a
                        // token refreshed since then retires it, so a
                        // re-authorized account is not held out for a dead
                        // reason until the lapse timer happens to expire.
                        || (pick::refusal_survives(
                            bad.get(&r.name).copied(),
                            good.get(&r.name).copied(),
                            fresh.get(&r.name).copied(),
                        ) && pick::currently_refusing(
                            bad.get(&r.name).copied(),
                            good.get(&r.name).copied(),
                            now_s,
                            ratelimit::SPENT_FOR_SECS,
                        ))
                })
                .map(|r| r.name.clone())
                .collect()
        };
        let names: Vec<String> = slots.iter().map(|r| r.name.clone()).collect();
        pick::refusing(&names, &by_headers, &sidelined)
    };
    // Say what came back. A threshold that never fires because nothing could be
    // measured is indistinguishable from one that is working, and this read is
    // the only thing standing between the two.
    if out.is_empty() {
        let why = if unread.is_empty() {
            String::new()
        } else {
            format!(
                ": {}",
                pick::usage_line(
                    &[],
                    &unread,
                    &refused.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>()
                )
            )
        };
        if sh
            .usage_log
            .held()
            .lines(&[], &unread, &refused, now)
            .is_some()
        {
            println!("  (no account's usage could be read{why} - the threshold cannot apply)");
        }
    } else {
        // Each window on its own, both of them. The 5h and the 7d answer
        // different questions - when this afternoon frees up, versus which day
        // the account is out until - and one number that was the larger of the
        // two answered neither.
        let now_s = now_secs();
        let tz = tz_offset();
        let win = |pct: Option<f64>, at: Option<i64>, label: &str| -> Option<String> {
            let used = pct?;
            let when = at.map(|t| pick::reset_clock(t, now_s, tz));
            Some(pick::window_left(label, used, when))
        };
        let measured: Vec<pick::Shown> = out
            .iter()
            .map(|(n, m)| {
                let honest = pick::still_offering_credits(
                    m.credits,
                    m.five_h,
                    m.seven_d,
                    sh.refused_at.held().get(n).copied(),
                    sh.ok_at.held().get(n).copied(),
                );
                let via = pick::credits_note(honest, refused.iter().any(|(r, _)| r == n));
                let parts: Vec<String> = [
                    win(m.five_h, m.five_h_reset, "5h"),
                    win(m.seven_d, m.seven_d_reset, "7d"),
                ]
                .into_iter()
                .flatten()
                .collect();
                // Say how old the number is once it stops being current. An
                // account read before its window filled showed "5h 100% left"
                // while it was in fact spent, and the line looked exactly like
                // one measured a second ago.
                let age = m
                    .taken
                    .and_then(|t| pick::reading_age_note(t.elapsed().as_secs()));
                let (value, age) = if parts.is_empty() {
                    ("?".to_string(), None)
                } else {
                    (format!("{}{via}", parts.join(" · ")), age)
                };
                pick::Shown {
                    name: n.clone(),
                    value,
                    age,
                }
            })
            .collect();
        // An account that answered and one that could not be READ must not look
        // the same. Naming the unread ones keeps a partial round from reading as
        // a complete one - which is how the account actually serving dropped out
        // of this line unnoticed.
        // An account that has a number keeps it: a failed re-read does not
        // erase what was already known, and printing both made one account
        // appear twice on a line that then contradicted itself.
        let block = sh.usage_log.held().lines(&measured, &unread, &refused, now);
        if let Some(block) = block {
            println!("  usage:");
            for line in block {
                println!("    {line}");
            }
        }
    }
    std::io::stdout().flush().ok();
    crate::quota_cache::note_idle(paths, &idle);
    // Write the readings back where the dashboard and the next restart can find
    // them. Only what was actually READ this round is written; a carried-over
    // value keeps its original age rather than being restamped as fresh.
    let fresh: Vec<(String, crate::quota_cache::Entry)> = out
        .iter()
        .filter(|(n, _)| just_read.contains(*n))
        .map(|(n, m)| {
            (
                n.clone(),
                crate::quota_cache::Entry {
                    from_responses: false,
                    five_h: m.five_h,
                    five_h_reset: m.five_h_reset,
                    seven_d: m.seven_d,
                    seven_d_reset: m.seven_d_reset,
                    at: now_secs(),
                    on_credits: m.credits,
                    refused: None,
                    // A reading arrived, so the token works.
                    token_rejected_at: None,
                    idle_until: None,
                },
            )
        })
        .collect();
    if !fresh.is_empty() {
        crate::quota_cache::update(paths, &fresh);
    }
    let mut m = sh.measured.held();
    *m = (Some(std::time::Instant::now()), out);
}

/// An account that is signed in, allowed, and measured below the threshold. With
/// `worth_it` it also has to be roomier by enough to pay for the prompt cache a move
/// throws away.
fn usable_under_threshold(
    paths: &Paths,
    sh: &Shared,
    current: &str,
    model: Option<&str>,
    threshold: f64,
    worth_it: bool,
) -> Option<crate::slots::SlotRecord> {
    let slots = crate::slots::Slots::open(paths).ok()?;
    let cfg = crate::settings::load(paths);
    let paused = paused_accounts(&cfg, &slots);
    let mut slots = slots.list();
    let measured = readings_now(sh);
    let refusals = sh.refusals.held();
    let unusable = sh.unusable.held();
    let now = std::time::Instant::now();
    let now_s = now_secs();
    // Ordered by the chosen strategy, so the session lands somewhere it can stay -
    // picking the first eligible account tends to land on one nearly full too.
    let room = |r: &crate::slots::SlotRecord| {
        measured
            .get(&r.name)
            .and_then(|m| pick::headroom(m.five_h, m.seven_d))
    };
    pick::order_by(
        &mut slots,
        cfg.strategy(),
        |r| cfg.rank(&r.name),
        room,
        |r| measured.get(&r.name).and_then(|m| m.resets_in(now_s)),
    );
    // Where we are now, so a move has to buy something. A cooldown alone stops a
    // fast flip-flop but not a slow one: two accounts either side of the line
    // trade the session every time the timer lapses, and each hop throws away a
    // warm prompt cache.
    let here = measured
        .get(current)
        .and_then(|m| pick::headroom(m.five_h, m.seven_d));
    let passes = |r: &crate::slots::SlotRecord| {
        r.name != current
            && !paused.contains(&r.name)
            && !unusable.contains(&r.name, now)
            && refusals.standing(&r.name, model, now_s) == Standing::Open
            && !measured
                .get(&r.name)
                .is_some_and(|m| {
                    pick::over_threshold_with(m.five_h, m.seven_d, threshold, m.credits)
                })
            // Under consume-first the point IS to move to a smaller window, so
            // the margin would forbid the very move the strategy asks for.
            && if worth_it {
                cfg.strategy() == pick::Strategy::ConsumeFirst
                    || pick::worth_moving_to(here, room(r), pick::HYSTERESIS_MARGIN)
            } else {
                room(r).is_some()
            }
    };
    slots.retain(passes);
    drop((refusals, unusable));
    let signed_in = |r: &crate::slots::SlotRecord| {
        if worth_it {
            creds::slot_token_for(paths, &r.config_dir).is_some()
        } else {
            has_usable_login(paths, "claude-code", &r.config_dir)
        }
    };
    let renewals = sh.renewals.held().clone();
    if renewals.is_empty(now) {
        return slots.into_iter().find(signed_in);
    }
    slots.retain(signed_in);
    let usable: Vec<(&str, bool)> = slots
        .iter()
        .map(|r| {
            let token = token_state(paths, "claude-code", &r.config_dir);
            (r.name.as_str(), token == creds::TokenState::Lapsed)
        })
        .collect();
    let chosen = renewals
        .choose(&usable, false, now, renewal_pause())?
        .to_string();
    slots.into_iter().find(|r| r.name == chosen)
}

/// How long a stopping proxy waits for the responses already streaming: under
/// systemd's default 90-second stop timeout, and the launchd job's ExitTimeOut.
pub(crate) const DRAIN_SECS: u64 = 60;

/// How long a stop can take at most: a login may be renewed at the end of that.
pub(crate) const LONGEST_STOP_SECS: u64 = DRAIN_SECS + crate::refresh::EXCHANGE_SECS;

/// Whether a proxy that is asked to stop has something to finish. Accounts are also renewed
/// without a turn waiting for it, and a Codex message can arrive while that is finished.
fn is_busy() -> bool {
    server::in_flight() > 0 || crate::refresh::exchanging()
}

/// Run `f` on SIGINT/SIGTERM, then exit once the responses already streaming
/// are finished. Every release restarts the proxy, and exiting at once cut each
/// running session's response mid-stream ("Connection lost mid-response").
/// Claude requests that arrive meanwhile are refused with a retryable 503 (see
/// `server::STOPPING`); Codex ones are still served. A second Ctrl-C exits at once, and
/// a second SIGTERM does not: two launches after an update each send one. `done` runs when
/// they are finished. Best-effort: a hard kill still leaves the marker, which the shim's pid
/// check then ignores.
fn ctrl_c_cleanup<F, D>(f: F, done: D) -> Result<()>
where
    F: Fn() + Send + Sync + 'static,
    D: Fn() + Send + Sync + 'static,
{
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::OnceLock;
    type Hook = Box<dyn Fn() + Send + Sync>;
    static HOOKS: OnceLock<(Hook, Hook)> = OnceLock::new();
    static SIGNAL: AtomicI32 = AtomicI32::new(0);
    if HOOKS.set((Box::new(f), Box::new(done))).is_err() {
        return Ok(());
    }
    extern "C" fn on_signal(sig: libc::c_int) {
        if server::STOPPING.swap(true, Ordering::SeqCst) && sig == libc::SIGINT {
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
        }
        SIGNAL.store(sig, Ordering::SeqCst);
    }
    std::thread::Builder::new()
        .name("swapdex-stop".into())
        .spawn(|| loop {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let sig = SIGNAL.load(Ordering::SeqCst);
            if sig == 0 {
                continue;
            }
            let hooks = HOOKS.get();
            if let Some((f, _)) = hooks {
                f();
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(DRAIN_SECS);
            while is_busy() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            crate::refresh::finish_exchanges();
            if let Some((_, done)) = hooks {
                done();
            }
            // Re-raise with the default handler so the exit status is honest.
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
        })?;
    let handler = on_signal as extern "C" fn(libc::c_int) as *const () as libc::sighandler_t;
    unsafe {
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
    Ok(())
}

/// How often a supervised proxy with nothing to serve with looks again, and
/// how many looks it takes before it exits for the supervisor to start a fresh
/// one: five minutes, against the 10 s launchd waited between starts that each
/// failed and logged the same line (#194).
const REFUSAL_RECHECK: std::time::Duration = std::time::Duration::from_secs(10);
const REFUSAL_LOOKS: u32 = 30;

/// Look for something to serve with until it is there or `rounds` more looks
/// have failed, passing each reason to `note`. Whether serving can start.
fn wait_for_a_login(
    mut why_not: impl FnMut() -> Result<Option<String>>,
    mut note: impl FnMut(&str),
    mut pause: impl FnMut(),
    rounds: u32,
) -> Result<bool> {
    for round in 0..=rounds {
        match why_not()? {
            None => return Ok(true),
            Some(why) => note(&why),
        }
        if round < rounds {
            pause();
        }
    }
    Ok(false)
}

/// Where a supervised proxy that is not serving says why: beside its marker,
/// for `service install` to report and for the next start to compare against.
pub fn refusal_path(paths: &Paths, tool: &str) -> std::path::PathBuf {
    let mut path = crate::shim::proxy_marker_for(paths, tool).into_os_string();
    path.push(".refused");
    path.into()
}

/// The reason a supervised proxy recorded for not serving, if it did.
pub fn recorded_refusal(paths: &Paths, tool: &str) -> Option<String> {
    std::fs::read_to_string(refusal_path(paths, tool))
        .ok()
        .filter(|why| !why.trim().is_empty())
}

pub fn clear_refusal(paths: &Paths, tool: &str) {
    let _ = std::fs::remove_file(refusal_path(paths, tool));
}

/// Record `why`, and say whether it is new: the same reason from the last
/// start, or the last look, is not logged again.
fn note_refusal(path: &std::path::Path, why: &str) -> bool {
    if std::fs::read_to_string(path).is_ok_and(|recorded| recorded == why) {
        return false;
    }
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = crate::atomic::write_secret(path, why.as_bytes());
    true
}

/// Whether a proxy that starts can read this slot's login, and what is in the way.
pub(crate) fn login_read(
    paths: &Paths,
    tool: &str,
    dir: &std::path::Path,
) -> Result<(), creds::TokenUnavailable> {
    if tool == "codex" {
        let login = codex::slot_auth(dir).map(|_| ());
        login.ok_or(creds::TokenUnavailable::NoLogin)
    } else {
        creds::slot_token_detail_for(paths, dir).map(|_| ())
    }
}

pub fn serve(paths: &Paths, opts: &Opts) -> Result<()> {
    // `main` restores Unix's default SIGPIPE behavior so ordinary commands end
    // quietly when piped to a short reader. A proxy serves many connections in
    // one process, so a disconnected socket must surface as an I/O error instead
    // of terminating every session.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    crate::atomic::ensure_not_root()?;
    // Explicit passthrough is usable without any managed account at all. Read
    // it independently of slots.json so a missing/corrupt registry cannot turn
    // "off" into either a startup refusal or managed credential resolution.
    let serving_off = crate::slots::serving_is_off_checked(paths, &opts.tool)
        .context("cannot safely read serving state")?;
    // The supervisor's socket, when launchd or systemd started this proxy. It
    // stays open across restarts, so none of them refuses a connection.
    // Loopback only, like the port bound below: this holds a live credential,
    // so it must never be reachable off the machine.
    let inherited = server::inherited_listener();
    if let Some(listener) = &inherited {
        let addr = listener.local_addr()?;
        if !addr.ip().is_loopback() {
            return Err(anyhow!(
                "refusing the socket on {addr} the supervisor passed: this proxy holds \
                 a live credential and listens on loopback only"
            ));
        }
    }
    // Refuse before serving anything if there is nothing to serve WITH. A proxy
    // that can read no credential still answers, forwarding the client's own
    // login on every turn, and says nothing - it looks like it works while doing
    // nothing it exists to do. That state, started from an ssh session with a
    // locked Keychain, served for a full day before anyone noticed. Failing here
    // means the shim gets no port and the tool runs with no proxy, which is the
    // login the user already has, and it works.
    if !serving_off {
        let supervised = inherited.is_some();
        let why_not = || -> Result<Option<String>> {
            // Turned off while this waited: passthrough needs no managed
            // login, and `serve --off` does not restart the proxy.
            if crate::slots::serving_is_off_checked(paths, &opts.tool)
                .context("cannot safely read serving state")?
            {
                return Ok(None);
            }
            // Asking the question per tool. It used to be asked with Claude's
            // reader only, which meant it could not be asked about Codex at all -
            // so the refusal this note describes had no Codex half, and a Codex
            // proxy with nothing readable did exactly what it warns about.
            let mut reads = Vec::new();
            if let Ok(slots) = crate::slots::Slots::open_for(paths, &opts.tool) {
                for record in slots.list() {
                    // A managed launch can immediately follow readiness. A pending
                    // association must stop startup, not authorize the copied store.
                    // Empty/unreadable slots retain the account-aware diagnosis below.
                    if opts.tool == "claude-code"
                        && crate::adapters::claude::slot_credential(&record.config_dir).is_ok()
                    {
                        crate::claude_authority::reconcile_live(paths, &record.config_dir)
                            .with_context(|| {
                                format!("cannot reconcile Claude login for '{}'; retry after the current login operation finishes", record.name)
                            })?;
                    }
                    reads.push(login_read(paths, &opts.tool, &record.config_dir));
                }
            }
            Ok(creds::startup_refusal(&reads, supervised))
        };
        if supervised {
            // Exiting here only had the supervisor start it again every few
            // seconds, each start logging the same line (#194). Wait for a
            // login instead, saying why once, and leave the reason where
            // `service install` can report it.
            let record = refusal_path(paths, &opts.tool);
            let servable = wait_for_a_login(
                why_not,
                |why| {
                    if note_refusal(&record, why) {
                        eprintln!("swapdex: {why}");
                    }
                },
                || std::thread::sleep(REFUSAL_RECHECK),
                REFUSAL_LOOKS,
            )?;
            if !servable {
                // Already said; a fresh start looks again.
                std::process::exit(1);
            }
        } else if let Some(why) = why_not()? {
            return Err(anyhow!("{why}"));
        }
    }
    let mut waited = false;
    let held = inherited.is_some();
    let server = match inherited {
        Some(listener) => server::Server::adopt(listener)?,
        None => match server::Server::http(("127.0.0.1", opts.port)) {
            Ok(s) => s,
            Err(e) => {
                waited = true;
                take_the_port(paths, opts)
                    .ok_or_else(|| anyhow!("cannot bind 127.0.0.1:{}: {e}", opts.port))?
            }
        },
    };
    // Serving: whatever a refusal recorded is no longer so.
    clear_refusal(paths, &opts.tool);
    let port = server.server_addr().port();
    let usage = (opts.tool == "codex")
        .then(|| start_usage_listener(paths, port))
        .flatten();
    let usage_port = usage.as_ref().map(|u| u.server_addr().port());
    // Announce the proxy so the installed `claude` shim points at it by itself -
    // "<pid> <port>", pid so a stale marker (killed proxy) is detectable.
    let marker = crate::shim::proxy_marker_for(paths, &opts.tool);
    let _ = std::fs::create_dir_all(paths.store_dir());
    let pid = std::process::id() as i32;
    // Another live proxy already serves plain `claude` from another port. One
    // pinned to an account is a side route (a seat, a script) and leaves it
    // there; any other takes over, as it always has.
    let other = running_proxy_for(paths, &opts.tool)
        .filter(|&(other, held, _)| other != pid && held != port);
    // So does one that has waited for the port while another one was started: that is the
    // later of the two.
    let overtaken = waited && !marker_names(&marker, pid, port);
    let side_route = (opts.account.is_some() || overtaken) && other.is_some();
    // The marker carries the pid, the port, AND which build is serving. Updating
    // swapdex leaves the running proxy on the old code - which is how a fix can be
    // installed, verified, and still not be what answers the next request.
    let text = marker_text(port, usage_port, None, opts.account.is_some());
    let announced = !side_route && std::fs::write(&marker, &text).is_ok();
    // And by its port, for when the marker has gone to another one that ends.
    let own = own_marker(paths, &opts.tool, port);
    write_own_marker(&own, &text);
    // Ctrl-C is the normal way to stop a foreground proxy, so clean up there
    // too - otherwise the shim would keep pointing at a dead port until the
    // pid check catches it. The hook also drains the responses in flight, so a
    // proxy that announced nothing installs it as well.
    let m = marker.clone();
    // This tool's marker only: removing the shared one on exit also erased
    // the other proxy's, so the surviving proxy stopped being reported as
    // serving anything.
    let serving = serving_file_for(paths, &opts.tool);
    // Withdraw the pinned address too. Left behind, it names a port nobody
    // answers, and a session STARTED in that window is bricked for its whole
    // life - the address is read once, at startup. Going direct is the login
    // the user already has, and it works. Only a pin naming this proxy's own
    // port is touched; another port belongs to something else.
    let unpin = (opts.tool != "codex").then(|| (paths.clone(), opts.port));
    // It keeps the port until it has finished its answers, and says so by the port. By the
    // marker as well, if a launch stops it for an update: that one may be gone before the next
    // proxy waits for the port, and the open sessions are here. Not if it serves a single
    // account: its clients would be paid for by another one then. Nor if the supervisor has
    // the port, which nobody has to wait for.
    let finishing = (opts.account.is_none() && !held).then(|| finishing_text(&text));
    let records = [own.clone(), m.clone()];
    let left = finishing.clone();
    let _ = ctrl_c_cleanup(
        move || {
            let withdraw = |marker: &std::path::Path, text: Option<&String>| {
                let _ = match text {
                    Some(text) => std::fs::write(marker, text),
                    None => std::fs::remove_file(marker),
                };
            };
            // With nothing to finish it is gone at once, and the next one is quicker to have
            // the port if there is nothing to write.
            let finishing = finishing.as_ref().filter(|_| is_busy());
            if marker_names(&own, pid, port) {
                withdraw(&own, finishing);
            }
            // Only while the marker still names this proxy: a proxy that took it
            // over since then owns it now.
            if marker_names(&m, pid, port) {
                withdraw(&m, finishing.filter(|_| is_marked_for_update(&m)));
                let _ = std::fs::remove_file(&serving);
            }
            if let Some((p, port)) = &unpin {
                crate::shim::withdraw_pin(p, *port);
            }
        },
        move || {
            for record in &records {
                if left.is_some() && std::fs::read_to_string(record).ok() == left {
                    let _ = std::fs::remove_file(record);
                }
            }
        },
    );
    let is_codex = opts.tool == "codex";
    server::REFUSE_WHILE_STOPPING.store(!is_codex, std::sync::atomic::Ordering::SeqCst);
    let bin = if is_codex { "codex" } else { "claude" };
    // The port ends this line: it is how the tests read it back, and anything
    // appended after it turns the port into an unparseable token.
    println!("swapdex {bin} proxy listening on http://127.0.0.1:{port}");
    if let Some((_, held, _)) = other.as_ref().filter(|_| side_route) {
        println!("  a plain `{bin}` stays on the proxy at port {held}");
    }
    if announced && crate::shim::shim_path_for(paths, &opts.tool).exists() {
        println!("  a plain `{bin}` now goes through it (the shim picks it up)");
    } else if is_codex {
        // Keep Codex's built-in OpenAI provider so its native session picker and
        // resume metadata remain stable; only direct that provider at the proxy.
        println!("  point Codex at it:  codex -c openai_base_url=http://127.0.0.1:{port}/v1");
    } else {
        println!("  point Claude at it:  export ANTHROPIC_BASE_URL=http://127.0.0.1:{port}");
    }
    // Say what this proxy will actually do. It is usually started in the
    // background by the shim, so its settings are otherwise invisible - and a
    // threshold that silently failed to load looks exactly like one that is
    // working.
    // Read the same way a request reads them, and said to be what they are NOW -
    // they are consulted again on every turn, so this line is a snapshot, not a
    // promise for the life of the process.
    let (auto_now_, thr_now) = live(paths, opts);
    match (auto_now_, thr_now.filter(|_| !is_codex)) {
        (true, Some(t)) => println!(
            "  auto: hands the session on at {} used, or when an account refuses",
            crate::settings::threshold_label(t)
        ),
        (true, None) => println!("  auto: hands the session on when an account refuses"),
        (false, _) => println!("  auto is off - `swapdex auto on` lets it move by itself"),
    }
    std::io::stdout().flush().ok();

    spawn_keep_alive(paths, &opts.tool);

    let server = Arc::new(server);
    let readings = known_readings(paths, &opts.tool);
    let sh = Arc::new(Shared::new(&opts.tool, readings));
    recall_trouble(paths, &opts.tool, &sh);

    // Keep the readings current on a timer, not only when a request happens to
    // arrive. Measurement used to ride along with traffic, so a quiet stretch
    // froze every number on screen at whatever it was when the last turn ran -
    // the status bar showed a reading fifteen minutes old and looked broken.
    if let Some(every) = measure_interval(&opts.tool) {
        let paths_m = paths.clone();
        let sh_m = Arc::clone(&sh);
        let tool_m = opts.tool.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(every);
            let Ok(sl) = crate::slots::Slots::open_for(&paths_m, &tool_m) else {
                continue;
            };
            if tool_m == "codex" {
                measure_codex(&paths_m, &sl.list());
            } else {
                refresh_measured(&paths_m, &sl.list(), &sh_m);
            }
        });
    }

    if let Some(usage) = usage {
        let (paths, sh) = (paths.clone(), sh.clone());
        let opts = Opts {
            port,
            account: opts.account.clone(),
            tool: opts.tool.clone(),
            auto: opts.auto,
            threshold: opts.threshold,
            threshold_pinned: opts.threshold_pinned,
            after: None,
        };
        std::thread::spawn(move || {
            while let Ok(rq) = usage.recv() {
                let (paths, sh) = (paths.clone(), sh.clone());
                let opts = Opts {
                    port: opts.port,
                    account: opts.account.clone(),
                    tool: opts.tool.clone(),
                    auto: opts.auto,
                    threshold: opts.threshold,
                    threshold_pinned: opts.threshold_pinned,
                    after: None,
                };
                std::thread::spawn(move || {
                    if let Err(e) = handle(rq, &paths, &opts, &sh) {
                        eprintln!("swapdex proxy: {e:#}");
                    }
                });
            }
        });
    }

    let mut accept_failures = AcceptFailures::default();
    loop {
        let rq = match server.recv() {
            Ok(r) => r,
            // A connection that died before it could be read used to vanish
            // here. The log then showed only successes while the user watched
            // "API error" repeatedly, with nothing anywhere to tell the two
            // apart. Rate-limited so a broken client cannot flood it.
            Err(e) => {
                if accept_failures.should_report(now_secs()) {
                    let also = accept_failures.take_suppressed();
                    if also > 0 {
                        println!("  a client connection dropped before it could be read ({e}) - and {also} more since the last note");
                    } else {
                        println!("  a client connection dropped before it could be read ({e})");
                    }
                    std::io::stdout().flush().ok();
                }
                continue;
            }
        };
        let paths = paths.clone();
        let sh = sh.clone();
        let opts = Opts {
            port,
            account: opts.account.clone(),
            tool: opts.tool.clone(),
            auto: opts.auto,
            threshold: opts.threshold,
            threshold_pinned: opts.threshold_pinned,
            after: None,
        };
        std::thread::spawn(move || {
            // A failure here is the user's problem to see: answering with a bare
            // 500 tells them only that something broke, and the client shows
            // "500 (no body)" while the reason - a login that could not be read,
            // usually - sits in a log they cannot reach.
            if let Err(e) = handle(rq, &paths, &opts, &sh) {
                eprintln!("swapdex proxy: {e:#}");
            }
        });
    }
}

/// What to add when a turn fails while others are left alone on purpose. It does not
/// say when one of them is tried: that depends on how the login server does.
fn left_alone(paths: &Paths, opts: &Opts, sh: &Shared, asking: &Asking, tried: &Tried) -> String {
    let switching = live(paths, opts).0 && opts.account.is_none();
    if !switching || !somebody_is_left(paths, opts, sh, asking, tried) {
        return String::new();
    }
    let tool = if opts.tool == "codex" {
        " --tool codex"
    } else {
        ""
    };
    format!(
        ". Accounts not tried this time were left alone on purpose; a later message may try \
         one, and `swapdex serve <name>{tool}` tries one at once"
    )
}

/// Whether somebody else could take the turn, now or once logins are renewed again.
fn somebody_is_left(
    paths: &Paths,
    opts: &Opts,
    sh: &Shared,
    asking: &Asking,
    tried: &Tried,
) -> bool {
    next_try(paths, opts, sh, asking, tried, None, Look::Anybody).is_some()
}

/// How long to hold a turn that was refused for want of quota, if at all. Off unless
/// `hold_seconds` is set: a caller that would rather see the error than wait must be
/// able to. A burst throttle that outlasted its retries is not a wall.
fn hold(
    paths: &Paths,
    up: &upstream::Upstream,
    resets: &[Option<i64>],
) -> Option<std::time::Duration> {
    if up.status != 429 || !ratelimit::is_wall(&up.headers) {
        return None;
    }
    let cap = crate::settings::load(paths).hold_seconds.unwrap_or(0);
    pick::hold_for(resets, now_secs(), cap)
}

/// When each account that may take this turn can serve it again. The resets on file are
/// taken where the refusal stated none.
fn resets_ahead(
    paths: &Paths,
    opts: &Opts,
    sh: &Shared,
    turn: &Turn,
    current: &str,
) -> Vec<Option<i64>> {
    let Ok(slots) = crate::slots::Slots::open_for(paths, &opts.tool) else {
        return Vec::new();
    };
    let paused = paused_accounts(&crate::settings::load(paths), &slots);
    let now = std::time::Instant::now();
    let mut slots = slots.list();
    slots.retain(|r| {
        !turn.tried.in_vain.contains(&r.name)
            && !sh.unusable.held().contains(&r.name, now)
            && (!paused.contains(&r.name)
                || sh.last_resorts.held().contains(&r.name)
                || r.name == current
                || turn.tried.home.as_ref() == Some(&r.name))
            && has_usable_login(paths, &opts.tool, &r.config_dir)
    });
    let payers: Vec<Option<String>> = slots
        .iter()
        .map(|r| rotation_identity(&opts.tool, &r.config_dir))
        .collect();
    let refusals = sh.refusals.held();
    let mut resets = Vec::new();
    let models = [turn.asking.model.as_deref(), turn.asking.cheaper.as_deref()];
    for model in &models[..1 + usize::from(models[1].is_some())] {
        let refused: Vec<bool> = slots
            .iter()
            .map(|r| refusals.standing(&r.name, *model, now_secs()) == Standing::Refused)
            .collect();
        for (i, r) in slots.iter().enumerate() {
            // Another slot of an account that refused waits for the same thing.
            let twin = !refused[i]
                && payers[i].is_some()
                && (0..slots.len()).any(|j| refused[j] && payers[j] == payers[i]);
            if !twin {
                let known = crate::quota_cache::reset_for(paths, &opts.tool, &r.name);
                resets.push(refusals.opens(&r.name, *model, known, now_secs()));
            }
        }
    }
    resets
}

/// Non-secret payer identity used to keep one refused account from being
/// retried through a twin slot. Codex needs subject plus workspace when both are
/// present: a workspace can contain several independent users. Opaque legacy
/// credentials retain the workspace fallback. Claude keeps its account UUID.
fn rotation_identity(tool: &str, dir: &std::path::Path) -> Option<String> {
    if tool == "codex" {
        return crate::refresh::credential_identity(
            &std::fs::read(dir.join("auth.json")).ok()?,
            tool,
        );
    }
    creds::slot_account_uuid(dir)
}

/// The best way left to serve a turn: an account that can take it, and what to ask
/// for there. `None` when nothing is left, which the caller reports rather than
/// looping.
///
/// `current` is the account the turn is on. Where it can still serve it goes before
/// the others: that is where the prompt cache is, and pausing an account only keeps
/// it from being picked anew.
fn next_try(
    paths: &Paths,
    opts: &Opts,
    sh: &Shared,
    asking: &Asking,
    tried: &Tried,
    current: Option<&str>,
    look: Look,
) -> Option<Step> {
    let tool = opts.tool.as_str();
    let slots = crate::slots::Slots::open_for(paths, tool).ok()?;
    let cfg = crate::settings::load(paths);
    let paused = paused_accounts(&cfg, &slots);
    let mut slots = slots.list();
    // Codex's readings are in its own cache, kept current by `measure_codex`
    // and by the quota a response states. `measured` is only ever filled for
    // Claude: on a Codex proxy it held Claude's cache, by account name, and
    // ordered a refused Codex turn by the Claude account of that name.
    let codex = (tool == "codex").then(|| crate::quota_cache::load_for(paths, tool));
    let measured = readings_now(sh);
    // Explicit order first (a ranked account is one the user said to prefer),
    // then most room left - handing the session to whichever account happened to
    // be listed next tends to land on one that is nearly spent too.
    pick::by_headroom(
        &mut slots,
        |r| cfg.rank(&r.name),
        |r| match &codex {
            Some(c) => c
                .get(&r.name)
                .and_then(|e| pick::headroom(e.five_h, e.seven_d)),
            None => measured
                .get(&r.name)
                .and_then(|m| pick::headroom(m.five_h, m.seven_d)),
        },
    );
    let threshold = live(paths, opts).1.filter(|_| codex.is_none());
    let full = |name: &str| {
        threshold.is_some_and(|t| {
            measured
                .get(name)
                .is_some_and(|m| pick::over_threshold_with(m.five_h, m.seven_d, t, m.credits))
        })
    };
    if let Some(name) = tried.stand_in.as_ref().filter(|name| !full(name)) {
        slots.sort_by_key(|r| (cfg.rank(&r.name), r.name != *name));
    }
    if let Some(name) = current {
        // Stable, so the others keep their order.
        slots.sort_by_key(|r| r.name != name);
    }
    let now = std::time::Instant::now();
    // Reduce each slot to the facts the choice turns on, then let pick decide.
    // The rule that one ACCOUNT can sit in two slots lives there, where it is
    // tested: a rate limit belongs to the account, so handing the next turn to a
    // twin directory is a rotation that looks like one and buys nothing.
    let mut entrants: Vec<pick::Entrant> = {
        let refusals = sh.refusals.held();
        let unusable = sh.unusable.held();
        let now_s = now_secs();
        let standing = |name: &String, model: Option<&str>, tried: &[String]| {
            if tried.contains(name) {
                Standing::Refused
            } else {
                refusals.standing(name, model, now_s)
            }
        };
        let paused = |r: &crate::slots::SlotRecord| {
            paused.contains(&r.name) && current != Some(r.name.as_str())
        };
        slots
            .iter()
            .map(|r| pick::Entrant {
                name: r.name.clone(),
                // The provider-qualified payer identity for the selected tool.
                uuid: rotation_identity(tool, &r.config_dir),
                // "Disabled" means do not pick this one FOR me; switching to it
                // by hand still works.
                out: tried.in_vain.contains(&r.name)
                    || unusable.contains(&r.name, now)
                    || (paused(r) && tried.home.as_ref() != Some(&r.name)),
                last: paused(r),
                asked: standing(&r.name, asking.model.as_deref(), &tried.asked),
                cheaper: match asking.cheaper.as_deref() {
                    Some(model) => standing(&r.name, Some(model), &tried.cheaper),
                    None => Standing::Refused,
                },
                full: full(&r.name),
            })
            .collect()
    };
    let renewals = if look == Look::Anybody {
        pick::Renewals::default()
    } else {
        sh.renewals.held().clone()
    };
    // Whether its login will do, and whether it has to be renewed for that. Asked at
    // most once for each, and only of those that come into question.
    //
    // Never one that was never signed into: it just earns a 401. What a login LOOKS
    // like differs per tool, and asking the Claude question about a Codex slot
    // answered "no login" for every one of them - so a refused Codex turn had
    // nowhere to go.
    let mut logins: HashMap<String, (bool, bool)> = HashMap::new();
    let mut login = |r: &crate::slots::SlotRecord| {
        *logins.entry(r.name.clone()).or_insert_with(|| {
            // With no failure on record it makes no difference who has to be renewed.
            if look != Look::WorkingLogins && renewals.is_empty(now) {
                return (has_usable_login(paths, tool, &r.config_dir), false);
            }
            match token_state(paths, tool, &r.config_dir) {
                creds::TokenState::Good => (true, false),
                creds::TokenState::Missing => (false, false),
                creds::TokenState::Lapsed => (
                    look != Look::WorkingLogins && has_usable_login(paths, tool, &r.config_dir),
                    true,
                ),
            }
        })
    };
    // Extra usage is there to go on with once a window is gone. While somebody still has
    // the model included and the threshold keeps the rest of that, the fallback model
    // comes before what costs money.
    let included = entrants
        .iter_mut()
        .zip(&slots)
        .any(|(e, r)| !e.out && e.asked <= Standing::Doubted && login(r).0);
    if included && threshold.is_some() {
        for e in &mut entrants {
            e.full |= e.asked == Standing::Extra;
        }
    }
    let ways = pick::ways(asking.cheaper.is_some());
    let in_turn = [false, true]
        .into_iter()
        .flat_map(|last| ways.iter().map(move |way| (last, way)));
    for (last, way) in in_turn {
        let candidates: Vec<pick::Candidate> = slots
            .iter()
            .zip(&entrants)
            .map(|(r, e)| {
                let ruled_out = !way.is_open_to(e) || (e.last && !last);
                pick::Candidate {
                    name: e.name.clone(),
                    uuid: e.uuid.clone(),
                    ruled_out,
                    usable: !ruled_out && login(r).0,
                }
            })
            .collect();
        let mut usable: Vec<(&str, bool)> = Vec::new();
        for c in pick::all_usable(&candidates) {
            let r = slots.iter().find(|r| r.name == c.name)?;
            usable.push((c.name.as_str(), login(r).1));
        }
        if let Some(name) = renewals.choose(&usable, true, now, renewal_pause()) {
            let slot = slots.iter().find(|r| r.name == name)?.clone();
            return Some(Step {
                slot,
                cheaper: way.cheaper,
                saving: way.cheaper && included,
                home: None,
                relief: None,
            });
        }
    }
    None
}

/// Can the proxy carry this tool's traffic?
///
/// It relays two upstreams: Anthropic's, and ChatGPT's for Codex. There is no
/// Gemini or Antigravity relay - and `--tool` was accepted for them anyway,
/// silently falling through to the Anthropic branch. `swapdex proxy --tool
/// gemini` announced itself as "swapdex claude proxy", told the reader to point
/// CLAUDE at it, and `service install --tool gemini` put exactly that under the
/// supervisor on Gemini's port, restarted forever by KeepAlive.
pub fn carries(tool: &str) -> bool {
    matches!(tool, "claude-code" | "codex")
}

/// One sentence for a tool the proxy cannot carry, naming what it CAN do.
pub fn cannot_carry(tool: &str) -> String {
    format!(
        "swapdex: the proxy carries claude and codex traffic; there is no {tool} relay, \
         so it cannot serve {tool} turns. Switch {tool} accounts with `swapdex use <name> \
         --tool {}` instead.",
        if tool == "claude-code" {
            "claude"
        } else {
            tool
        }
    )
}

/// Is there a login in this slot at all - asked WITHOUT touching it?
///
/// Separate from `has_usable_login` on purpose: that one renews a lapsed Claude
/// token as a side effect, which is right when a turn is about to be served and
/// wrong for anything merely asking a question. A label or a guard that renewed
/// tokens would rotate a refresh token behind the user's back, which is the
/// logout this project exists to prevent. A lapsed token still counts as a
/// login here, because it is renewable.
pub fn has_login(paths: &Paths, tool: &str, dir: &std::path::Path) -> bool {
    if crate::live_login::resolve(paths, dir, tool, now_ms()).is_some() {
        return true;
    }
    match tool {
        "codex" => codex::slot_auth(dir).is_some(),
        // What a login looks like differs per tool, and the adapter is what
        // knows. Gemini and antigravity used to be asked the CLAUDE question -
        // is there a `.credentials.json` or a Keychain item - which a slot of
        // theirs has never had, so a signed-in account read as signed-out.
        "gemini" | "antigravity" => paths
            .try_with_tool_dir(tool, dir)
            .and_then(|at| crate::adapters::by_name(tool).map(|a| a.present(&at)))
            .unwrap_or(false),
        _ => login_present(creds::slot_token_detail_for(paths, dir)),
    }
}

/// Does this reading mean the account is signed in?
///
/// A locked Keychain is not a missing login. On macOS the Claude credential
/// lives in the Keychain, and a shell that cannot open it - a remote one, a
/// non-interactive one - fails to read a token that is perfectly well there.
/// Reading that as "never signed in" refuses a working account and sends the
/// user to fix something that is not broken.
pub fn login_present(read: Result<crate::secret::Secret, creds::TokenUnavailable>) -> bool {
    !matches!(read, Err(creds::TokenUnavailable::NoLogin))
}

/// Can this slot serve a turn for `tool` right now?
pub(crate) fn has_usable_login(paths: &Paths, tool: &str, dir: &std::path::Path) -> bool {
    if crate::live_login::resolve(paths, dir, tool, now_ms()).is_some() {
        return true;
    }
    match tool {
        // Codex renews its token when CODEX RUNS, so a slot nobody has opened
        // does not renew at all - and the token says when it lapses, in the
        // `exp` claim of its own JWT. Asking only "is a login there" sent turns
        // to a slot whose token had expired days earlier and reported the 401
        // that came back as a rejected account.
        //
        // A lapsed token with a refresh token nobody refused still counts: the
        // slots idle long enough to lapse are the ones with quota left, and the
        // serving path renews the one chosen. Renewing here renewed every such
        // slot each time a turn looked for another account - chosen or not.
        "codex" => {
            codex::slot_auth(dir).is_some()
                && (!codex::slot_token_expired(dir, now_secs())
                    || (codex_refresh_token_present(dir)
                        && crate::refresh_health::codex_rejection(dir).is_none()))
        }
        // Same per-tool question as has_login.
        "gemini" | "antigravity" => has_login(paths, tool, dir),
        // A lapsed Claude token whose refresh token is live is usable: the
        // accounts idle long enough to lapse are the ones with quota left, and
        // the send path renews the one chosen. Renewing here renewed every idle
        // account each time a turn looked for another one - chosen or not.
        _ => {
            creds::slot_token_for(paths, dir).is_some()
                && (!creds::slot_token_expired_for(paths, dir, now_ms())
                    || (!crate::refresh::claude_refresh_token_not_known_live(paths, dir, now_ms())
                        && crate::refresh::claude_refresh_rejected_at(paths, dir).is_none()))
        }
    }
}

/// Whether a Codex slot holds a refresh token at all - what a lapsed slot
/// needs to be renewed when it is chosen.
fn codex_refresh_token_present(dir: &std::path::Path) -> bool {
    std::fs::read(dir.join("auth.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .is_some_and(|v| {
            v["tokens"]["refresh_token"]
                .as_str()
                .is_some_and(|t| !t.is_empty())
        })
}

/// Log what a Codex usage read answered for `name`, when it differs from the
/// last answer logged. The window shows exactly this body, so when its number
/// looks stale the journal can now say whether the backend answered it.
/// The body is read up to a bound, then handed on whole and unchanged.
fn note_codex_usage(sh: &Shared, name: &str, up: &mut upstream::Upstream) {
    let mut head = Vec::new();
    let mut rest = std::mem::replace(&mut up.reader, Box::new(std::io::empty()));
    let _ = std::io::Read::read_to_end(&mut std::io::Read::take(&mut rest, 64 * 1024), &mut head);
    let text = String::from_utf8_lossy(&head).into_owned();
    up.reader = Box::new(std::io::Read::chain(std::io::Cursor::new(head), rest));
    let Some(account) = crate::codex_usage::parse(&text) else {
        return;
    };
    let (now, tz) = (now_secs(), tz_offset());
    let line = [&account.limits.short, &account.limits.long]
        .into_iter()
        .flatten()
        .map(|w| {
            let label = match w.window_minutes {
                300 => "5h".to_string(),
                10080 => "7d".to_string(),
                m => format!("{m}m"),
            };
            pick::window_left(
                &label,
                w.used_pct,
                w.resets_at.map(|at| pick::reset_clock(at, now, tz)),
            )
        })
        .collect::<Vec<_>>()
        .join(" · ");
    if line.is_empty() {
        return;
    }
    let was = {
        let mut seen = sh.codex_usage_seen.held();
        if seen.get(name) == Some(&line) {
            return;
        }
        seen.insert(name.to_string(), line.clone())
    };
    match was {
        Some(was) => println!("  {name}: usage {line} (was {was})"),
        None => println!("  {name}: usage {line}"),
    }
    std::io::stdout().flush().ok();
}

/// Unix seconds, for the rate-limit resets the API reports in that unit.
fn now_secs() -> i64 {
    now_ms() / 1000
}

/// Unix milliseconds, for expiry comparisons.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The non-secret account and refresh generation that served a Codex request.
///
/// `identity` is optional because older and synthetic credentials may not carry
/// an ID token. The workspace remains mandatory; when both are available the
/// subject distinguishes two users of the same workspace.
struct CodexRecoveryBinding {
    account_id: String,
    identity: Option<crate::live_login::LoginIdentity>,
    refresh_fingerprint: Option<String>,
}

/// The selected Claude identity and exact credential source generation that
/// supplied one outgoing request.
struct ClaudeRecoveryBinding {
    account_uuid: Option<String>,
    identity: Option<crate::live_login::LoginIdentity>,
    credential_fingerprint: Option<String>,
}

impl ClaudeRecoveryBinding {
    fn same_account(
        &self,
        account_uuid: Option<&str>,
        identity: Option<&crate::live_login::LoginIdentity>,
    ) -> bool {
        self.account_uuid
            .as_ref()
            .is_none_or(|expected| account_uuid == Some(expected.as_str()))
            && self
                .identity
                .as_ref()
                .is_none_or(|expected| identity == Some(expected))
    }
}

impl CodexRecoveryBinding {
    fn same_account(
        &self,
        account_id: Option<&str>,
        identity: Option<&crate::live_login::LoginIdentity>,
    ) -> bool {
        account_id == Some(self.account_id.as_str())
            && self
                .identity
                .as_ref()
                .is_none_or(|expected| identity == Some(expected))
    }
}

/// Read the bearer, workspace, optional subject, and refresh generation from
/// one Codex auth blob so a concurrent replacement cannot mix snapshots.
fn codex_recovery_credential(dir: &std::path::Path) -> Option<(codex::Auth, CodexRecoveryBinding)> {
    let bytes = std::fs::read(dir.join("auth.json")).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let token = value["tokens"]["access_token"]
        .as_str()
        .filter(|value| !value.is_empty())?;
    let account_id = value["tokens"]["account_id"]
        .as_str()
        .filter(|value| !value.is_empty())?
        .to_string();
    let auth = codex::Auth {
        token: crate::secret::Secret::new(token.as_bytes().to_vec()),
        account_id: account_id.clone(),
    };
    let binding = CodexRecoveryBinding {
        account_id,
        identity: crate::live_login::identity_from_credential(&bytes, "codex"),
        refresh_fingerprint: crate::refresh_health::codex_credential_fingerprint_from_blob(&bytes),
    };
    Some((auth, binding))
}

/// Read Claude's identity around the exact credential-source read. On macOS
/// this keeps the Keychain generation selected by Claude's own precedence;
/// elsewhere it keeps the regular file generation. A changing identity is not
/// safe to send as either account.
fn claude_recovery_credential(
    paths: &Paths,
    dir: &std::path::Path,
) -> std::result::Result<(crate::secret::Secret, ClaudeRecoveryBinding), creds::TokenUnavailable> {
    use crate::adapters::claude::KeychainReadError as K;

    let identity_path = dir.join(".claude.json");
    let identity_before = std::fs::read(&identity_path).ok();
    let credential = match crate::claude_authority::credential(paths, dir) {
        Ok(credential) => credential,
        Err(K::Locked) => return Err(creds::TokenUnavailable::KeychainLocked),
        Err(K::Missing | K::NotApplicable) => return Err(creds::TokenUnavailable::NoLogin),
    };
    // Who is signed in, not the file: Claude Code rewrites the rest of it (project
    // state, counters) all the time, and comparing bytes refused those turns.
    let signed_in = |bytes: Option<&[u8]>| {
        let value: serde_json::Value = serde_json::from_slice(bytes?).ok()?;
        let account = &value["oauthAccount"];
        Some((
            account["accountUuid"].as_str().map(str::to_string),
            account["organizationUuid"].as_str().map(str::to_string),
        ))
    };
    if signed_in(std::fs::read(&identity_path).ok().as_deref())
        != signed_in(identity_before.as_deref())
    {
        return Err(creds::TokenUnavailable::NoLogin);
    }
    let value: serde_json::Value =
        serde_json::from_slice(credential.bytes()).map_err(|_| creds::TokenUnavailable::NoLogin)?;
    let token = value["claudeAiOauth"]["accessToken"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(creds::TokenUnavailable::NoLogin)?;
    let account_uuid = identity_before.as_deref().and_then(|bytes| {
        serde_json::from_slice::<serde_json::Value>(bytes)
            .ok()
            .and_then(|value| {
                value["oauthAccount"]["accountUuid"]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
            })
    });
    let binding = ClaudeRecoveryBinding {
        account_uuid,
        identity: identity_before
            .as_deref()
            .and_then(|bytes| crate::live_login::identity_from_credential(bytes, "claude-code")),
        credential_fingerprint: Some(crate::refresh::claude_credential_fingerprint_from_blob(
            credential.bytes(),
        )),
    };
    Ok((
        crate::secret::Secret::new(token.as_bytes().to_vec()),
        binding,
    ))
}

/// The bearer that can actually serve from this slot after a recovery attempt.
/// Prefer a verified native owner and otherwise mirror the request path's
/// provider-specific expiry checks. A Codex replacement must still name the
/// account whose rejected request initiated recovery.
fn usable_bearer(
    paths: &Paths,
    tool: &str,
    dir: &std::path::Path,
    codex_binding: Option<&CodexRecoveryBinding>,
    claude_binding: Option<&ClaudeRecoveryBinding>,
) -> Option<crate::secret::Secret> {
    let now = now_ms();
    if let Some(login) = crate::live_login::resolve(paths, dir, tool, now) {
        if let Some(expected) = codex_binding {
            if !expected.same_account(login.provider_account_id.as_deref(), Some(&login.identity)) {
                return None;
            }
        }
        if let Some(expected) = claude_binding {
            if !expected.same_account(login.provider_account_id.as_deref(), Some(&login.identity)) {
                return None;
            }
        }
        return Some(login.access_token);
    }
    match tool {
        "codex" => {
            let (auth, current) = codex_recovery_credential(dir)?;
            if codex::auth_token_expired(&auth, now / 1000)
                || !codex_binding?
                    .same_account(Some(current.account_id.as_str()), current.identity.as_ref())
            {
                return None;
            }
            Some(auth.token)
        }
        "claude-code" => {
            if creds::slot_token_expired_for(paths, dir, now) {
                return None;
            }
            let (token, current) = claude_recovery_credential(paths, dir).ok()?;
            if !claude_binding?
                .same_account(current.account_uuid.as_deref(), current.identity.as_ref())
            {
                return None;
            }
            Some(token)
        }
        _ => None,
    }
}

/// Whether this turn is on the account the user chose, not one it was moved to.
fn is_the_choice(observed: Option<&ServingObservation>, slot: &crate::slots::SlotRecord) -> bool {
    // A run pinned to an account observes no choice.
    observed.is_none_or(|observed| observed.pointer.as_ref() == Some(&slot.config_dir))
}

/// How long a login renewed because the upstream refused it is not renewed
/// again for the same reason.
const RENEWAL_BACKOFF_SECS: i64 = 10 * 60;

fn renewal_backing_off(renewed_at: i64, now: i64) -> bool {
    now - renewed_at < RENEWAL_BACKOFF_SECS
}

/// Try one same-account recovery after inference rejects a bearer.
///
/// A changed usable native bearer can be retried directly. An unchanged Claude
/// bearer may renew only when its exact source generation was also the selected
/// renewal authority. The refresh operation still verifies the native lock
/// protocol, identity, and generation; unrelated native copies never opt in.
///
/// `chosen` is whether the user named this account, or the proxy moved to it.
#[allow(clippy::too_many_arguments)]
fn recover_rejected_bearer(
    paths: &Paths,
    sh: &Shared,
    tool: &str,
    slot: &crate::slots::SlotRecord,
    chosen: bool,
    renewing: &mut Renewing,
    rejected: &[u8],
    codex_binding: Option<&CodexRecoveryBinding>,
    claude_binding: Option<&ClaudeRecoveryBinding>,
) -> Option<crate::secret::Secret> {
    if let Some(native) = crate::live_login::resolve(paths, &slot.config_dir, tool, now_ms()) {
        if let Some(expected) = codex_binding {
            if !expected.same_account(
                native.provider_account_id.as_deref(),
                Some(&native.identity),
            ) {
                return None;
            }
        }
        if let Some(expected) = claude_binding {
            if !expected.same_account(
                native.provider_account_id.as_deref(),
                Some(&native.identity),
            ) {
                return None;
            }
        }
        if native.access_token.expose() != rejected {
            return Some(native.access_token);
        }
        if tool != "claude-code"
            || !native.claude_renewal_authority
            || claude_binding?.credential_fingerprint.is_none()
        {
            return None;
        }
    }

    // Another participating process may already have replaced the rejected
    // access token. Reuse that result when the stable account identity still
    // matches; spending its refresh token again would retire the replacement
    // before it served a single request. A later filesystem swap remains
    // covered by the guarded refresh operation below.
    if tool == "codex" {
        let expected = codex_binding?;
        let (current_auth, current) = codex_recovery_credential(&slot.config_dir)?;
        if !expected.same_account(Some(current.account_id.as_str()), current.identity.as_ref())
            || codex::auth_token_expired(&current_auth, now_secs())
        {
            return None;
        }
        if current_auth.token.expose() != rejected {
            return Some(current_auth.token);
        }
    } else if let Some(current) =
        usable_bearer(paths, tool, &slot.config_dir, codex_binding, claude_binding)
            .filter(|current| current.expose() != rejected)
    {
        return Some(current);
    }
    // A login renewed moments ago and refused again is not refused for its
    // login: an outage refuses every login alike, and renewing on each later
    // turn only spends refresh tokens until the login server refuses one too.
    if let Some((at, said)) = sh.renewed_on_rejection.held().get_mut(&slot.name) {
        if renewal_backing_off(*at, now_secs()) {
            if !std::mem::replace(said, true) {
                println!(
                    "  {}: refused again right after a renewal - the provider is refusing it, \
                     not its login; not renewing again for now",
                    slot.name
                );
                std::io::stdout().flush().ok();
            }
            return None;
        }
    }
    // Refused for its login, or in an outage that refuses every login: then the
    // login server may be in trouble as well, and this turn may have met it already.
    // The account the user chose is tried all the same.
    let now = std::time::Instant::now();
    let name = slot.name.as_str();
    let next = sh
        .renewals
        .held()
        .next(&[name], now, renewal_pause())
        .is_some();
    if !(chosen || next) || renewing.left == 0 {
        return None;
    }
    let refreshed = match tool {
        "codex" => {
            let expected = codex_binding?;
            let fingerprint = expected.refresh_fingerprint.as_deref()?;
            crate::refresh::refresh_codex_slot_if_current(
                paths,
                &slot.config_dir,
                now_ms(),
                fingerprint,
                expected.identity.as_ref(),
            )
        }
        "claude-code" => {
            let expected = claude_binding?;
            let fingerprint = expected.credential_fingerprint.as_deref()?;
            crate::refresh::refresh_slot_if_current(
                paths,
                &slot.config_dir,
                now_ms(),
                fingerprint,
                expected.account_uuid.as_deref(),
                expected.identity.as_ref(),
            )
        }
        _ => return None,
    };
    match &refreshed {
        Ok(crate::refresh::RefreshOutcome::Renewed) => {
            sh.renewals.held().worked(name);
            sh.renewed_on_rejection
                .held()
                .insert(slot.name.clone(), (now_secs(), false));
            println!(
                "  {}: renewed its login after upstream rejected it",
                slot.name
            )
        }
        Ok(crate::refresh::RefreshOutcome::NativeManaged) => {}
        Err(why) => println!("  {}", why.remedy(&slot.name, tool)),
    }
    std::io::stdout().flush().ok();

    let replacement = usable_bearer(paths, tool, &slot.config_dir, codex_binding, claude_binding)
        .filter(|replacement| replacement.expose() != rejected);
    if let (Err(why), None) = (&refreshed, &replacement) {
        let now = std::time::Instant::now();
        let go_on = sh
            .renewals
            .held()
            .failed(name, why.server_in_trouble(), now);
        renewing.failed(go_on);
    }
    replacement
}

/// A turn no retry can serve: the account's login is missing or refused. Both
/// clients retry a 5xx for minutes before saying anything (Codex over 90 s,
/// Claude Code ten times over 150 s, measured), and show a 403 at once.
#[derive(Debug)]
struct NotRetryable(String);

impl std::fmt::Display for NotRetryable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NotRetryable {}

fn not_retryable(message: String) -> anyhow::Error {
    anyhow::Error::new(NotRetryable(message))
}

fn handle(mut rq: server::Request, paths: &Paths, opts: &Opts, sh: &Arc<Shared>) -> Result<()> {
    if is_codex_responses_websocket(&rq, opts) {
        rq.respond(tiny_http::Response::empty(tiny_http::StatusCode(426)))?;
        return Ok(());
    }
    // The request stays owned here so a failure can still be ANSWERED. Dropping it
    // gives the client a bare "500 (no body)" and the reason - a login that could
    // not be read, usually - stays in a log the user cannot reach.
    let up = match forward_turn(&mut rq, paths, opts, sh) {
        Ok(up) => up,
        Err(e) => {
            let msg = format!("{e:#}");
            let status = if e.downcast_ref::<NotRetryable>().is_some() {
                403
            } else {
                502
            };
            let body = serde_json::json!({
                "type": "error",
                "error": { "type": "swapdex_proxy_error", "message": msg.clone() }
            })
            .to_string();
            let resp = tiny_http::Response::from_string(body)
                .with_status_code(tiny_http::StatusCode(status))
                .with_header(
                    tiny_http::Header::from_bytes(&b"content-type"[..], &b"application/json"[..])
                        .expect("static header"),
                );
            let _ = rq.respond(resp);
            return Err(anyhow!(msg));
        }
    };
    relay::respond(rq, up)?;
    Ok(())
}

/// Codex probes Responses over WebSocket before using the HTTP transport. This
/// proxy is HTTP-only, so reject that probe locally and let Codex fall back
/// without selecting an account or contacting upstream.
fn is_codex_responses_websocket(rq: &server::Request, opts: &Opts) -> bool {
    if opts.tool != "codex" || !rq.method().as_str().eq_ignore_ascii_case("GET") {
        return false;
    }
    let path = rq.url().split('?').next().unwrap_or(rq.url());
    matches!(path, "/v1/responses" | "/responses")
        && rq.headers().iter().any(|header| {
            header.field.equiv("upgrade") && header.value.as_str().eq_ignore_ascii_case("websocket")
        })
}

/// Choose the account, serve the turn (retrying and rotating as needed), and hand
/// back the upstream response for the caller to relay.
fn forward_turn(
    rq: &mut server::Request,
    paths: &Paths,
    opts: &Opts,
    sh: &Arc<Shared>,
) -> Result<upstream::Upstream> {
    // The client's request, read once and reusable: serving the same turn on
    // another account means sending these bytes again with a different token.
    // Client authentication belongs only to explicit passthrough and client-bound
    // authentication routes. Managed failures must not spend another login.
    let client_auth = rq
        .headers()
        .iter()
        .find(|h| h.field.equiv("authorization"))
        .map(|h| h.value.as_str().to_string());
    let mut client_headers: Vec<(String, String)> = rq
        .headers()
        .iter()
        .filter(|h| !skip_header(h.field.as_str().as_str()))
        .filter(|h| !h.field.equiv("authorization"))
        .map(|h| {
            (
                h.field.as_str().as_str().to_string(),
                h.value.as_str().to_string(),
            )
        })
        .collect();
    let is_codex = opts.tool == "codex";
    let arrived_tls = rq.is_tls();
    let url = if is_codex {
        codex::upstream_url(&sh.base, rq.url())
    } else {
        format!("{}{}", sh.base, rq.url())
    };
    let method = rq.method().as_str().to_string();
    let path = rq.url().to_string();
    let client_body = rq.take_body();

    // Authentication is the user's own business with the vendor. Pass it straight
    // through with the credential the client sent - no account chosen, no token
    // injected, no identity rewritten - and say so, since a silent exemption in
    // the log would be indistinguishable from a turn nobody served.
    if is_auth_exchange(&path) {
        println!(
            "  [{}] {method} {path} -> signing in, passed through untouched",
            stamp()
        );
        std::io::stdout().flush().ok();
        let mut headers = client_headers.clone();
        if let Some(auth) = client_auth.clone() {
            headers.push(("authorization".into(), auth));
        }
        return upstream::forward(&sh.agent, &method, &url, &headers, &client_body);
    }

    // Codex's own backend calls reach this proxy only on the TLS listener, which
    // the shim names as its `chatgpt_base_url`. Of those, only the usage read
    // belongs to the account that pays: that is what repaints Codex's status
    // line. Everything else is the session's business with ChatGPT - workspace
    // discovery above all, which Codex refuses to start without when it answers
    // with another account's workspaces ("selected workspace missing from
    // routing discovery", measured) - so it goes out with the client's own
    // credential, untouched.
    if is_codex && arrived_tls && !codex::is_usage_read(&path) {
        let mut headers = client_headers.clone();
        if let Some(auth) = client_auth.clone() {
            headers.push(("authorization".into(), auth));
        }
        return upstream::forward(&sh.agent, &method, &url, &headers, &client_body);
    }

    // Explicit passthrough outranks every managed choice, including an
    // `--account` pin. Read it for every request so `serve --off` takes effect
    // in an already-running proxy and survives its restart. This branch is a
    // single untouched attempt: it neither rotates nor refreshes managed auth
    // after an upstream failure.
    let serving_off = crate::slots::serving_is_off_checked(paths, &opts.tool)
        .context("cannot safely read serving state; refusing to choose managed credentials")?;
    if serving_off {
        let confirmed_off = {
            // Serialize the second pointer read and reset with ordinary request
            // choice. If the user re-enables managed serving after the first
            // read, this older request cannot clear a newer rotation.
            let mut chooser = sh.chooser.held();
            let mut rotated = sh.rotated.held();
            match crate::slots::serving_is_off_checked(paths, &opts.tool) {
                Ok(true) => {
                    // Off ends the previous automatic-choice episode. Without
                    // clearing both halves, re-enabling the same account can lose
                    // to a rotation that happened before passthrough.
                    chooser.reset();
                    *rotated = None;
                    note_client_serving(paths, &opts.tool);
                    true
                }
                Ok(false) => false,
                Err(error) => {
                    return Err(error).context(
                        "cannot safely read serving state; refusing to choose managed credentials",
                    );
                }
            }
        };
        if confirmed_off {
            println!("  [{}] {method} {path} -> passthrough", stamp());
            std::io::stdout().flush().ok();
            let mut headers = client_headers.clone();
            if let Some(auth) = client_auth {
                headers.push(("authorization".into(), auth));
            }
            return upstream::forward(&sh.agent, &method, &url, &headers, &client_body);
        }
    }

    // The selected OAuth account owns managed traffic. A client API key can
    // otherwise override or invalidate that bearer and wrongly sideline it.
    // Client-bound authentication paths above retain their original headers.
    client_headers.retain(|(name, _)| !name.eq_ignore_ascii_case("x-api-key"));

    let known_uuids: Vec<String> = crate::slots::Slots::open(paths)
        .map(|s| {
            s.list()
                .iter()
                .filter_map(|r| creds::slot_account_uuid(&r.config_dir))
                .collect()
        })
        .unwrap_or_default();

    // An account can be out of one model and serve the others, so what a refusal means
    // depends on what was asked for.
    let mut turn = Turn::default();
    turn.asking.named = identity::model_of(&client_body);
    if !is_codex {
        turn.asking.model = turn.asking.named.clone();
    }
    let bare_path = path.split('?').next().unwrap_or_default();
    let turns: &[&str] = if is_codex {
        &["/responses", "/responses/compact"]
    } else {
        &["/v1/messages"]
    };
    turn.asking.turn = method == "POST" && turns.iter().any(|turns| bare_path.ends_with(turns));
    if live(paths, opts).0 && opts.account.is_none() && turn.asking.model.is_some() {
        turn.asking.cheaper = crate::settings::load(paths)
            .fallback_model
            .filter(|m| !m.is_empty() && Some(m) != turn.asking.model.as_ref());
    }
    let (step, mut serving_observation) = pick_slot(paths, opts, sh, &turn.asking)?;
    // Choosing a slot does not establish that it can serve the request. Write
    // the serving mark only when its credential is committed to an upstream call.
    turn.tried.home = Some(step.home());
    let mut cheaper = step.cheaper;
    let mut offer = Offer::default();
    let mut slot = offer.begin(step, &turn.asking);
    // The last refusal of what the client asked for, for want of quota. It is the answer
    // when what is tried after it comes to nothing: the cheaper model refused as well, or
    // a login that turns out not to work. The client asks again after a 429, and gives
    // up on the 403 that a failed login is.
    let mut refusal: Option<(upstream::Upstream, String)> = None;
    // Retries of the CURRENT account after a throttle, counted so a wall is never
    // mistaken for a pause and retried forever.
    let mut attempt = 0u32;
    // Remembered across the loop so the exit can shape a refusal it could not
    // rotate around: the last account tried, and whether anything else could have
    // taken the turn.
    let mut refused_by: Option<String> = None;
    // A provider rejection earns one same-account recovery per account on this
    // request. If the replacement is rejected too, normal explicit failover or
    // the original failure policy resumes without another OAuth exchange.
    let mut unauthorized_recovery: Vec<String> = Vec::new();
    // Recovery returns the exact replacement snapshot it validated. Carry it
    // across the loop boundary so a later directory replacement cannot change
    // which account performs the one retry.
    let mut recovered_codex: Option<(crate::secret::Secret, CodexRecoveryBinding)> = None;
    let mut recovered_claude: Option<(crate::secret::Secret, ClaudeRecoveryBinding)> = None;
    // The authorization the last upstream attempt carried, to tell a refusal of
    // the client's own login from one of a login substituted for it.
    let mut sent_auth: Option<String> = None;
    let up = 'accounts: loop {
        // Its login has lapsed in this moment. It is not renewed while a turn waits that
        // the paused account can serve.
        if offer.paused.is_some()
            && token_state(paths, &opts.tool, &slot.config_dir) != creds::TokenState::Good
        {
            offer.take_back(sh, &mut slot, "its login has lapsed");
        }
        // Hold token and expiry from the same verified native snapshot. A newer
        // login in the CLI's actual store must not be condemned by a stale slot
        // copy, and its refresh token remains exclusively with that CLI.
        let mut native_login =
            crate::live_login::resolve(paths, &slot.config_dir, &opts.tool, now_ms());
        let mut renewal_problem = None;
        // Renew an expired managed token through the shared refresh operation.
        // Native ownership remains protected, including when its source cannot
        // provide a usable token. Every path rereads after the operation, and an
        // unavailable selected login surfaces an error before forwarding.
        if !is_codex
            && native_login.is_none()
            && creds::slot_token_expired_for(paths, &slot.config_dir, now_ms())
        {
            if let Some((why, go_on)) = renew_login(paths, &opts.tool, sh, &slot) {
                turn.renewing.failed(go_on);
                renewal_problem = said_of_renewal(&why, &slot.name, &opts.tool);
            }
            native_login =
                crate::live_login::resolve(paths, &slot.config_dir, &opts.tool, now_ms());
            std::io::stdout().flush().ok();
        }
        if !is_codex
            && native_login.is_none()
            && creds::slot_token_expired_for(paths, &slot.config_dir, now_ms())
        {
            if let Some(next) = hand_on_unusable(
                paths,
                opts,
                sh,
                &mut serving_observation,
                &slot.name,
                &mut turn,
            )? {
                attempt = ratelimit::attempts_against_next_account();
                (slot, cheaper) = (next.slot, next.cheaper);
                continue 'accounts;
            }
            if let Some((up, name)) = refusal.take() {
                println!("{}: no other account can serve this turn", slot.name);
                std::io::stdout().flush().ok();
                refused_by = Some(name);
                break 'accounts up;
            }
            return Err(not_retryable(format!(
                "selected account '{}' has no usable Claude access token: {}{}",
                slot.name,
                renewal_problem.unwrap_or_else(|| {
                    "renewal did not produce a usable login; check `swapdex refresh`".into()
                }),
                left_alone(paths, opts, sh, &turn.asking, &turn.tried)
            )));
        }
        // Codex expresses the serving account as a header PAIR - the OAuth
        // bearer and the account id it belongs to - and sends no account
        // identity in the body at all, so there is nothing to align there.
        if is_codex {
            // The Claude blocks above renew a lapsed token and step aside when
            // they cannot, and both read Claude's credential - so for a Codex
            // slot they are inert. `has_usable_login` names the consequence:
            // asking only "is a login there" sends turns to a slot whose token
            // expired days earlier and reports the 401 as a rejected account.
            // That lesson reached the ROTATION candidates and not the account
            // actually serving, which is the one that keeps sending the turn.
            if native_login.is_none() && codex::slot_token_expired(&slot.config_dir, now_secs()) {
                if let Some((why, go_on)) = renew_login(paths, &opts.tool, sh, &slot) {
                    turn.renewing.failed(go_on);
                    renewal_problem = said_of_renewal(&why, &slot.name, &opts.tool);
                }
                native_login =
                    crate::live_login::resolve(paths, &slot.config_dir, &opts.tool, now_ms());
                std::io::stdout().flush().ok();
            }
            // Still past its deadline means renewing did not help. Sending it
            // anyway buys a 401 and names this account as having paid for it.
            let usable = match recovered_codex.take() {
                Some((token, binding)) => Some((
                    codex::Auth {
                        token,
                        account_id: binding.account_id.clone(),
                    },
                    binding,
                )),
                None => match native_login.take() {
                    Some(login) => login.provider_account_id.map(|account_id| {
                        let binding = CodexRecoveryBinding {
                            account_id: account_id.clone(),
                            identity: Some(login.identity),
                            // A native bearer did not come from the selected slot's
                            // refresh generation. If its owner vanishes after a 401,
                            // no stored refresh token is proven to have served it.
                            refresh_fingerprint: None,
                        };
                        (
                            codex::Auth {
                                token: login.access_token,
                                account_id,
                            },
                            binding,
                        )
                    }),
                    None => codex_recovery_credential(&slot.config_dir)
                        .filter(|(auth, _)| !codex::auth_token_expired(auth, now_secs())),
                },
            };
            let Some((auth, recovery_binding)) = usable else {
                if offer.take_back(sh, &mut slot, "no usable login") {
                    continue 'accounts;
                }
                if let Some(next) = hand_on_unusable(
                    paths,
                    opts,
                    sh,
                    &mut serving_observation,
                    &slot.name,
                    &mut turn,
                )? {
                    attempt = ratelimit::attempts_against_next_account();
                    (slot, cheaper) = (next.slot, next.cheaper);
                    continue 'accounts;
                }
                if let Some((up, name)) = refusal.take() {
                    println!("{}: no other account can serve this turn", slot.name);
                    std::io::stdout().flush().ok();
                    refused_by = Some(name);
                    break 'accounts up;
                }
                return Err(not_retryable(format!(
                    "selected account '{}' has no usable Codex login: {}{}",
                    slot.name,
                    renewal_problem.unwrap_or_else(|| {
                        "check `swapdex refresh` or sign in to this account".into()
                    }),
                    left_alone(paths, opts, sh, &turn.asking, &turn.tried)
                )));
            };
            let mut headers = client_headers.clone();
            codex::apply_auth(&mut headers, &auth);
            sent_auth = authorization_of(&headers);
            note_serving_for(paths, &opts.tool, &slot.name, opts.account.is_some());
            // Retries of THIS account for a throttle, counted so a wall is not
            // mistaken for a pause and retried forever.
            // A dropped connection is the same event as a 529 seen one layer
            // down - the server shedding load - and the next attempt usually
            // succeeds. Returning the error straight up is what reached the
            // user as "API error"/ECONNRESET.
            let mut up = {
                let mut t = 0u32;
                loop {
                    match upstream::forward(&sh.agent, &method, &url, &headers, &client_body) {
                        Ok(u) => break u,
                        Err(e) if offer.no_answer(sh, &mut slot, &method, &format!("{e:#}")) => {
                            continue 'accounts;
                        }
                        Err(e) if turn.last_resort.out.is_some() => {
                            let why = format!("{e:#}");
                            break turn.last_resort.no_answer(&method, &why).ok_or(e)?;
                        }
                        Err(e) if upstream::can_retry_request(&method, &format!("{e:#}")) => {
                            match transport_retry(t) {
                                Some(wait) => {
                                    println!(
                                        "[{}] {} {path} -> connection lost, retrying in {}ms",
                                        stamp(),
                                        slot.name,
                                        wait.as_millis()
                                    );
                                    std::io::stdout().flush().ok();
                                    t += 1;
                                    std::thread::sleep(wait);
                                }
                                None => return Err(e),
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            };
            // How the usage endpoint answers says nothing about who serves.
            let about_usage = codex::is_usage_read(&path) && !matches!(up.status, 200 | 401);
            if !about_usage && offer.answered(sh, opts, &turn.asking, &mut slot, &up, attempt) {
                attempt = 0;
                continue 'accounts;
            }
            let as_it_is = turn.last_resort.is_as_it_is();
            if up.status == 401 && !as_it_is && !unauthorized_recovery.contains(&slot.name) {
                unauthorized_recovery.push(slot.name.clone());
                if let Some(replacement) = recover_rejected_bearer(
                    paths,
                    sh,
                    &opts.tool,
                    &slot,
                    is_the_choice(serving_observation.as_ref(), &slot),
                    &mut turn.renewing,
                    auth.token.expose(),
                    Some(&recovery_binding),
                    None,
                ) {
                    recovered_codex = Some((replacement, recovery_binding));
                    sh.replaced_at.held().insert(slot.name.clone(), now_secs());
                    println!("  {}: retrying once with its replacement login", slot.name);
                    std::io::stdout().flush().ok();
                    drop(up);
                    continue 'accounts;
                }
            }
            let observed = serving_observation.as_ref();
            let last = &mut turn.last_resort;
            if let Some(before) = last.answered(paths, opts, sh, observed, &slot.name, &up, attempt)
            {
                (slot, up, attempt) = (before.slot, before.up, before.attempt);
                sent_auth = before.sent_auth;
                note_serving_for(paths, &opts.tool, &slot.name, false);
            }
            // Decide the retry BEFORE recording anything: a 429 that is about
            // to be retried on this same account is not the account refusing,
            // and stamping it as one sidelined accounts for being briefly slow.
            let will_retry = up.status == 429
                && matches!(
                    ratelimit::classify_429(&up.headers, attempt),
                    ratelimit::Throttle::RetryAfter(_)
                );
            // The status line asking what is left is not a turn. That endpoint
            // throttles on its own account, so its refusal says nothing about
            // whether this one can serve. A 401 left over from the renewal above
            // does: it is the login that is dead, whoever asks.
            let usage_read = codex::is_usage_read(&path) && up.status != 401;
            if !usage_read
                && (records_refusal(up.status, will_retry) || (200..300).contains(&up.status))
            {
                note_outcome(sh, &slot.name, up.status);
            }
            match upstream::explain_failure(&mut up) {
                // Same reasoning as the Claude path: the API says why, and
                // three digits alone leave the user with nothing to act on.
                Some(why) => println!(
                    "  {} {} -> {} [{}] - {why}",
                    method, path, up.status, slot.name
                ),
                None => println!("  {} {} -> {} [{}]", method, path, up.status, slot.name),
            }
            std::io::stdout().flush().ok();
            // Codex states its own windows on the response, when it states them
            // at all. The reading costs nothing - the response is already here -
            // and it belongs to the account that SERVED this turn, so unlike a
            // transcript there is nothing to attribute.
            //
            // Whether Codex sends these headers is undocumented and had never
            // been checked here, so the first arrival says so once. Their
            // absence stays visible as that line never appearing.
            if crate::codex_usage::remember(paths, &slot.name, &up.headers, now_secs())
                && !sh
                    .codex_headers_seen
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                println!(
                    "  {}: this response stated its own quota windows",
                    slot.name
                );
                std::io::stdout().flush().ok();
            }
            if usage_read && up.status == 200 {
                note_codex_usage(sh, &slot.name, &mut up);
            }
            // A 429 wears two meanings, exactly as it does on the Claude side. A
            // THROTTLE ("slow down", x-should-retry) is fixed by waiting and
            // retrying THIS account; treating it as exhaustion gave the account
            // away over a pause of one second.
            if up.status == 429 {
                if let ratelimit::Throttle::RetryAfter(wait) =
                    ratelimit::classify_429(&up.headers, attempt)
                {
                    attempt += 1;
                    println!("  {} throttled - retrying in {:?}", slot.name, wait);
                    std::io::stdout().flush().ok();
                    std::thread::sleep(wait);
                    continue;
                }
            }
            if usage_read {
                break up;
            }
            // A refusal means this account cannot serve the turn. With --auto,
            // hand the SAME turn to another account rather than returning the
            // failure - that is the whole point of continuing a session.
            //
            // `--account` pins the run to one account: every turn is that
            // account's and a refusal is its own answer to give. Claude's path
            // checked the pin before rotating and this one did not, so a pinned
            // run quietly billed a different account the moment it was refused.
            if ratelimit::account_cannot_serve(up.status)
                && live(paths, opts).0
                && opts.account.is_none()
            {
                if up.status == 401 || up.status == 403 {
                    turn.tried.in_vain.push(slot.name.clone());
                    sh.unusable
                        .held()
                        .mark(&slot.name, std::time::Instant::now());
                } else {
                    // Moving the turn along needs only a refusal; holding the
                    // account out of the rotation for a quarter of an hour needs
                    // the response to say WHY, or to keep saying no.
                    turn.tried.asked.push(slot.name.clone());
                    note_answer(sh, &slot.name, None, &up, attempt);
                }
                if let Some(before) = turn.last_resort.before.take() {
                    turn.tried.home = Some(slot.name.clone());
                    if before.up.status == 429 {
                        refusal = Some((before.up, before.slot.name));
                    }
                }
                let of = (&turn.asking, &turn.tried);
                let heir = turn.last_resort.heir(paths, opts, sh, of, &slot.name);
                let next = match &heir {
                    Some(_) => None,
                    None => {
                        let look = turn.renewing.look();
                        next_try(paths, opts, sh, &turn.asking, &turn.tried, None, look)
                            .map(|step| step.slot)
                    }
                };
                // This response belongs to the choice observed when the request
                // began. A newer explicit `serve` wins even if no later request
                // has noticed it yet; the old turn keeps its own refusal instead
                // of installing a rotation over the human's choice.
                if !commit_automatic_choice(
                    paths,
                    opts,
                    sh,
                    serving_observation.as_ref(),
                    next.as_ref().map(|slot| slot.name.as_str()),
                    false,
                ) {
                    println!(
                        "  serving choice changed while {} was in flight - keeping the newer choice",
                        slot.name
                    );
                    std::io::stdout().flush().ok();
                    break up;
                }
                if next.is_none() {
                    let (asking, tried) = (&turn.asking, &turn.tried);
                    let last = &mut turn.last_resort;
                    if let Some(kept) = heir.or_else(|| last.find(paths, opts, sh, asking, tried)) {
                        let slot = std::mem::replace(&mut slot, kept);
                        turn.last_resort.out = Some(Refused {
                            slot,
                            up,
                            attempt,
                            cheaper,
                            sent_auth: sent_auth.take(),
                            until: None,
                        });
                        attempt = 0;
                        continue;
                    }
                }
                if let Some(next) = next {
                    println!("  {} is out - continuing on {}", slot.name, next.name);
                    std::io::stdout().flush().ok();
                    note_serving_for(paths, &opts.tool, &next.name, opts.account.is_some());
                    // Retries are evidence about the account they were made against.
                    // Carrying the count across a rotation benched the next account
                    // on the first bare throttle, with nothing of its own to show.
                    attempt = crate::proxy::ratelimit::attempts_against_next_account();
                    if up.status == 429 {
                        refusal = Some((up, slot.name.clone()));
                    }
                    slot = next;
                    continue;
                }
                if up.status != 429 {
                    if let Some((up, name)) = refusal.take() {
                        refused_by = Some(name);
                        break up;
                    }
                }
            }
            break up;
        }
        let credential = match recovered_claude.take() {
            Some(recovered) => Ok(recovered),
            None => match native_login.take() {
                Some(login) => {
                    let account_uuid = login.provider_account_id;
                    let credential_fingerprint = login
                        .claude_renewal_authority
                        .then_some(login.claude_credential_fingerprint)
                        .flatten();
                    Ok((
                        login.access_token,
                        ClaudeRecoveryBinding {
                            account_uuid,
                            identity: Some(login.identity),
                            // Only a proven renewal authority may spend the exact
                            // generation that supplied this rejected bearer.
                            credential_fingerprint,
                        },
                    ))
                }
                None => claude_recovery_credential(paths, &slot.config_dir),
            },
        };
        let (token, recovery_binding) = match credential {
            Ok(credential) => credential,
            Err(why) => {
                if offer.take_back(sh, &mut slot, "no usable login") {
                    continue 'accounts;
                }
                if let Some(next) = hand_on_unusable(
                    paths,
                    opts,
                    sh,
                    &mut serving_observation,
                    &slot.name,
                    &mut turn,
                )? {
                    attempt = ratelimit::attempts_against_next_account();
                    (slot, cheaper) = (next.slot, next.cheaper);
                    continue 'accounts;
                }
                if let Some((up, name)) = refusal.take() {
                    println!("{}: no other account can serve this turn", slot.name);
                    std::io::stdout().flush().ok();
                    refused_by = Some(name);
                    break 'accounts up;
                }
                return Err(not_retryable(why.remedy(&slot.name, &opts.tool)));
            }
        };
        let serving_uuid = recovery_binding.account_uuid.clone();
        let mut headers = client_headers.clone();
        headers.push((
            "authorization".into(),
            format!("Bearer {}", String::from_utf8_lossy(token.expose())),
        ));
        sent_auth = authorization_of(&headers);
        // Keep the account identity in the body consistent with the token serving
        // this turn: the client names the account the conversation started with.
        let mut body = client_body.clone();
        let mut sent_model = turn.asking.model.clone();
        if let Some(m) = turn.asking.cheaper.as_deref().filter(|_| cheaper) {
            if let Some(swapped) = identity::swap_model(&body, m) {
                body = swapped;
                sent_model = Some(m.to_string());
            }
        }
        if let Some(serving) = serving_uuid {
            if let Some(aligned) = identity::align_account(&body, &known_uuids, &serving) {
                body = aligned;
            }
        }

        note_serving_for(paths, &opts.tool, &slot.name, opts.account.is_some());

        // Whether anything above actually CHANGED the client's request. Both
        // rewrites are guesses about what the server will accept, so if it
        // then calls the request malformed, they are the first suspect.
        let rewritten = body != client_body;
        let mut unrewritten_tries = 0u32;

        // A 429 wears two meanings. A THROTTLE ("slow down", x-should-retry) is
        // fixed by waiting and retrying this same account.
        let mut up = loop {
            let up = match upstream::forward(&sh.agent, &method, &url, &headers, &body) {
                Ok(up) => up,
                Err(e) if offer.no_answer(sh, &mut slot, &method, &format!("{e:#}")) => {
                    continue 'accounts;
                }
                Err(e) => match turn.last_resort.no_answer(&method, &format!("{e:#}")) {
                    Some(up) => up,
                    None => return Err(e),
                },
            };
            // A request that swapdex rewrote is tried once more as the client wrote it.
            let as_written = ratelimit::retry_unrewritten(up.status, rewritten, unrewritten_tries);
            if !as_written && offer.answered(sh, opts, &turn.asking, &mut slot, &up, attempt) {
                attempt = 0;
                continue 'accounts;
            }
            let as_it_is = turn.last_resort.is_as_it_is();
            if up.status == 401 && !as_it_is && !unauthorized_recovery.contains(&slot.name) {
                unauthorized_recovery.push(slot.name.clone());
                if let Some(replacement) = recover_rejected_bearer(
                    paths,
                    sh,
                    &opts.tool,
                    &slot,
                    is_the_choice(serving_observation.as_ref(), &slot),
                    &mut turn.renewing,
                    token.expose(),
                    None,
                    Some(&recovery_binding),
                ) {
                    recovered_claude = Some((replacement, recovery_binding));
                    sh.replaced_at.held().insert(slot.name.clone(), now_secs());
                    println!("  {}: retrying once with its replacement login", slot.name);
                    std::io::stdout().flush().ok();
                    drop(up);
                    continue 'accounts;
                }
            }
            let observed = serving_observation.as_ref();
            let last = &mut turn.last_resort;
            let before = (!as_written)
                .then(|| last.answered(paths, opts, sh, observed, &slot.name, &up, attempt))
                .flatten();
            if let Some(before) = before {
                (slot, attempt, cheaper) = (before.slot, before.attempt, before.cheaper);
                sent_auth = before.sent_auth;
                sent_model = match cheaper {
                    true => turn.asking.cheaper.clone(),
                    false => turn.asking.model.clone(),
                };
                note_serving_for(paths, &opts.tool, &slot.name, false);
                break before.up;
            }
            // The server says the REQUEST is wrong, and swapdex is the only
            // thing that touched it. What the client wrote is known-good by
            // construction - it is what would have been sent with no proxy at
            // all - so spend one try on it rather than hand back a failure the
            // user cannot act on.
            if ratelimit::retry_unrewritten(up.status, rewritten, unrewritten_tries) {
                unrewritten_tries += 1;
                println!(
                    "[{}] {} {path} -> {} on a request swapdex rewrote - retrying as you wrote it",
                    stamp(),
                    slot.name,
                    up.status
                );
                std::io::stdout().flush().ok();
                drop(up);
                body = client_body.clone();
                if cheaper {
                    // Not a question of the account: this turn does without it.
                    turn.asking.cheaper = None;
                    cheaper = false;
                    sent_model = turn.asking.model.clone();
                }
                continue;
            }
            // 529 is the SERVER overloaded, not this account. Passing it
            // through killed the turn and read as a connection drop; waiting
            // briefly usually clears it, and rotating cannot - every account
            // talks to the same server.
            if let Some(wait) = overload_retry(up.status, attempt) {
                println!(
                    "[{}] {} {path} -> 529 overloaded, retrying in {}s",
                    stamp(),
                    slot.name,
                    wait.as_secs()
                );
                std::io::stdout().flush().ok();
                drop(up);
                attempt += 1;
                std::thread::sleep(wait);
                continue;
            }
            if up.status != 429 {
                break up;
            }
            match ratelimit::classify_429(&up.headers, attempt) {
                ratelimit::Throttle::RetryAfter(wait) => {
                    // Say WHICH kind of 429. One carrying no unified rate-limit
                    // headers is a burst throttle and says nothing about the
                    // account; one naming a spent window is the account's own
                    // wall. Thirty-one of these sat in a log saying only
                    // "throttled", and the account turned out to be fine.
                    let named = ratelimit::from_headers(&up.headers)
                        .map(|q| q.rejected_windows().join(", "))
                        .filter(|w| !w.is_empty());
                    let why = match named {
                        Some(w) => format!("spent: {w}"),
                        None => "no window named - a burst limit, not this account".to_string(),
                    };
                    println!(
                        "[{}] {} {path} -> 429 throttled ({why}), retrying in {}s",
                        stamp(),
                        slot.name,
                        wait.as_secs()
                    );
                    std::io::stdout().flush().ok();
                    drop(up); // release this response before sleeping
                    attempt += 1;
                    std::thread::sleep(wait);
                }
                ratelimit::Throttle::Exhausted => {
                    // With switching on, another account may take the turn. Whether
                    // to wait is decided once none is left.
                    if live(paths, opts).0 && opts.account.is_none() {
                        break up;
                    }
                    // The retry comes back to this account, so only its own reset can
                    // end the wall. Waiting on the earliest of every account's held a
                    // turn 18 minutes for another account's reset, then returned the
                    // same 429. For the week of one model, that is the reset it named:
                    // the account's own windows are open.
                    let known = crate::quota_cache::reset_for(paths, &opts.tool, &slot.name);
                    let reset = match ratelimit::from_headers(&up.headers) {
                        Some(q) if q.closed() == ratelimit::Closed::Other => q.model_closed_until(),
                        Some(q) if q.closed() == ratelimit::Closed::Account => {
                            let account = q.account_closed_until().or(known);
                            match q.names_a_model() {
                                true => account.zip(q.model_closed_until()).map(|(a, m)| a.max(m)),
                                false => account,
                            }
                        }
                        _ => known,
                    };
                    match hold(paths, &up, &[reset]) {
                        Some(wait) => {
                            println!(
                                "[{}] {} {path} -> spent, and this turn cannot move to another \
                                 account; holding {}s for its window to reset",
                                stamp(),
                                slot.name,
                                wait.as_secs()
                            );
                            std::io::stdout().flush().ok();
                            drop(up);
                            std::thread::sleep(wait);
                            attempt = 0;
                            continue;
                        }
                        None => break up,
                    }
                }
            }
        };

        // Record what this response says about the account, and log it. A
        // rejected window on a SUCCESSFUL response is noted but not acted on:
        // the account is still serving, and rotating away would drop the
        // prompt cache (which is organization-scoped) for nothing.
        note_answer(sh, &slot.name, sent_model.as_deref(), &up, attempt);
        // A refusal reaches the user as an error with no explanation unless the
        // reason is read off it here - the API sends one, it was simply never
        // looked at. The body is handed on to the client untouched.
        if let Some(why) = upstream::explain_failure(&mut up) {
            println!(
                "[{}] {} {path} -> {} - {why}",
                stamp(),
                slot.name,
                up.status
            );
            std::io::stdout().flush().ok();
        }
        let quota = ratelimit::from_headers(&up.headers);
        // Codex states its own windows on the response, when it states them at
        // all. That reading costs nothing - the response is already here - and
        // it belongs to the account that SERVED this turn, so unlike a
        // transcript there is nothing to attribute. It only arrives while the
        // user is working, which is why the endpoint reading still exists for
        // accounts sitting idle.
        match &quota {
            Some(q) if q.rejected => println!(
                "[{}] {} {path} -> {} ({} spent)",
                stamp(),
                slot.name,
                up.status,
                q.rejected_windows().join(", ")
            ),
            _ => println!("{} {path} -> {}", slot.name, up.status),
        }
        std::io::stdout().flush().ok();
        if let Some(q) = quota {
            // The response says when each window turns over. The endpoint is the
            // only other source and it reports nothing for a seat whose usage is
            // accounted elsewhere, so without this the bar has no reset on it.
            crate::quota_cache::note_resets(
                paths,
                &opts.tool,
                &slot.name,
                q.reset_of("5h"),
                q.reset_of("7d"),
            );
            // The endpoint refuses a 1-year token, so the response is its reading.
            if opts.tool == "claude-code"
                && crate::long_token::sent_with(&slot.config_dir, sent_auth.as_deref())
            {
                crate::quota_cache::note_served_usage(
                    paths,
                    &slot.name,
                    (q.used_of("5h"), q.reset_of("5h")),
                    (q.used_of("7d"), q.reset_of("7d")),
                );
            }
        }
        if up.status == 403 {
            println!(
                "{}: not entitled to serve this - a lapsed subscription, most likely. \
                 Holding it out so it cannot answer for the whole fleet.",
                slot.name
            );
            sh.unusable
                .held()
                .mark(&slot.name, std::time::Instant::now());
        }
        if up.status == 401 {
            println!(
                "{}: login no longer accepted - run `swapdex run {}` once to sign it in again",
                slot.name,
                crate::util::shell_word(&slot.name)
            );
            sh.unusable
                .held()
                .mark(&slot.name, std::time::Instant::now());
        }
        if !ratelimit::account_cannot_serve(up.status) {
            if (200..300).contains(&up.status) && !cheaper {
                if let Some(model) = &turn.asking.model {
                    sh.cheaper_note.held().remove(model);
                }
            }
            break up;
        }

        // The wall (or a dead login). Serve THIS turn on another account rather
        // than handing the client a failure - that is what "continue the session
        // elsewhere" has to mean. Without --auto, or with nothing left to try,
        // the client gets the real response.
        if !live(paths, opts).0 || opts.account.is_some() {
            refused_by = Some(slot.name.clone());
            break up;
        }
        if up.status != 429 {
            turn.tried.in_vain.push(slot.name.clone());
        } else if cheaper {
            turn.tried.cheaper.push(slot.name.clone());
        } else {
            turn.tried.asked.push(slot.name.clone());
        }
        let this = Some(slot.name.as_str());
        if let Some(before) = turn.last_resort.before.take() {
            turn.tried.home = Some(slot.name.clone());
            if before.up.status == 429 && !before.cheaper {
                refusal = Some((before.up, before.slot.name));
            }
        }
        let of = (&turn.asking, &turn.tried);
        let heir = turn.last_resort.heir(paths, opts, sh, of, &slot.name);
        let next = match &heir {
            Some(_) => None,
            None => {
                let look = turn.renewing.look();
                next_try(paths, opts, sh, &turn.asking, &turn.tried, this, look)
            }
        };
        // The request may have been waiting upstream while the user chose a new
        // payer. Do not let this older refusal overwrite that newer decision.
        // One that is back from the last resort has been through this, and wakes up to the
        // newer choice if it waits.
        let back = turn.last_resort.back.take();
        let decided = back.is_some() && next.is_none();
        if !commit_automatic_choice(
            paths,
            opts,
            sh,
            serving_observation.as_ref(),
            next.as_ref()
                .map(|step| step.slot.name.as_str())
                .filter(|name| *name != slot.name),
            false,
        ) && !decided
        {
            println!(
                "serving choice changed while {} was in flight - keeping the newer choice",
                slot.name
            );
            std::io::stdout().flush().ok();
            refused_by = Some(slot.name.clone());
            break up;
        }
        // Every account spent is a wall whose LENGTH is known: the windows state their
        // own reset times. Failing here ended an unattended run at the first wall;
        // holding until the earliest reset lets it finish on its own. Not with an
        // account left that only is not to be had this moment.
        let until = match back {
            Some(until) => until,
            None if next.is_none()
                && !somebody_is_left(paths, opts, sh, &turn.asking, &turn.tried) =>
            {
                let resets = resets_ahead(paths, opts, sh, &turn, &slot.name);
                hold(paths, &up, &resets).map(|wait| std::time::Instant::now() + wait)
            }
            None => None,
        };
        if next.is_none() {
            let (asking, tried) = (&turn.asking, &turn.tried);
            let last = &mut turn.last_resort;
            if let Some(kept) = heir.or_else(|| last.find(paths, opts, sh, asking, tried)) {
                let slot = std::mem::replace(&mut slot, kept);
                turn.last_resort.out = Some(Refused {
                    slot,
                    up,
                    attempt,
                    cheaper,
                    sent_auth: sent_auth.take(),
                    until,
                });
                (attempt, cheaper) = (0, false);
                continue 'accounts;
            }
        }
        if next.is_none() {
            if let Some(until) = until {
                let wait = until.saturating_duration_since(std::time::Instant::now());
                println!(
                    "[{}] {} {path} -> every account is spent; holding {}s for the earliest \
                     window to reset",
                    stamp(),
                    slot.name,
                    wait.as_secs()
                );
                std::io::stdout().flush().ok();
                drop(up);
                refusal = None;
                std::thread::sleep(wait);
                // As if it came in now: another account may be the one that is back, and
                // the user may have chosen another in the meantime.
                turn.tried.asked.clear();
                turn.tried.cheaper.clear();
                turn.last_resort = LastResort::default();
                attempt = 0;
                cheaper = false;
                // With switching turned off meanwhile, it ends where it was.
                if let Ok((step, observation)) = pick_slot(paths, opts, sh, &turn.asking) {
                    serving_observation = observation;
                    turn.tried.home = Some(step.home());
                    cheaper = step.cheaper;
                    slot = offer.begin(step, &turn.asking);
                }
                continue 'accounts;
            }
        }
        // No candidate remains, either because it refused this turn or because
        // another eligibility rule excluded it. Keep that distinction above.
        match next {
            Some(next) => {
                if next.slot.name != slot.name {
                    println!(
                        "{} cannot serve this turn - retrying on {}",
                        slot.name, next.slot.name
                    );
                }
                if next.cheaper {
                    say_cheaper(sh, &turn.asking, next.saving, None);
                }
                std::io::stdout().flush().ok();
                if up.status == 429 && !cheaper {
                    refusal = Some((up, slot.name.clone()));
                } else {
                    drop(up); // discard the failed response; the retry replaces it
                }
                // Retries are evidence about the account they were made against.
                // Carrying the count across a rotation benched the next account
                // on the first bare throttle, with nothing of its own to show.
                attempt = crate::proxy::ratelimit::attempts_against_next_account();
                (slot, cheaper) = (next.slot, next.cheaper);
            }
            None if refusal.is_some() && (cheaper || up.status != 429) => {
                println!("{}: no other account can serve this turn", slot.name);
                std::io::stdout().flush().ok();
                let (up, name) = refusal.take().unwrap_or((up, slot.name.clone()));
                refused_by = Some(name);
                break up;
            }
            None => {
                // Nothing left to try. Say WHY in a way the client will render:
                // a bare 401 relayed from upstream reads as "log in to Claude",
                // when the fix is to re-run one account so its token refreshes.
                let names: Vec<String> = crate::slots::Slots::open(paths)
                    .map(|s| s.list().into_iter().map(|r| r.name).collect())
                    .unwrap_or_default();
                let held_out = sh.unusable.held().active(std::time::Instant::now());
                if held_out > 0 && held_out >= names.len().max(1) {
                    let first = names
                        .first()
                        .map(|n| crate::util::shell_word(n).into_owned())
                        .unwrap_or_else(|| "<name>".into());
                    return Err(not_retryable(format!(
                        "the managed accounts' credentials were rejected. Check `swapdex refresh {first}` \
                         and the selected account's login before retrying."
                    )));
                }
                println!("{}: no other account can serve this turn", slot.name);
                std::io::stdout().flush().ok();
                refused_by = Some(slot.name.clone());
                break up;
            }
        }
    };

    // Both clients answer a 401 by renewing their own login (Codex by its
    // source; Claude Code measured: only a 401 sends it to the token endpoint),
    // and that login did not make this request - the paying account's did.
    // Handing over the payer's 401 spent the window's refresh token for
    // nothing, and where that token had rotated elsewhere the client told the
    // user to sign the wrong account in again. Passthrough requests returned
    // above; a request that went out with the client's own login gets its 401,
    // which is that login's to renew. A 403 is shown with this message and
    // ends the turn; a 5xx would keep the client retrying a refusal.
    if up.status == 401 && sent_auth != client_auth {
        let message = format!(
            "'{}' was refused by the provider (HTTP 401) - this window's own login was not \
             used, so signing it in again will not help; `swapdex doctor` says whether '{}' \
             needs a new sign-in{}",
            slot.name,
            slot.name,
            left_alone(paths, opts, sh, &turn.asking, &turn.tried)
        );
        let body = serde_json::json!({
            "type": "error",
            "error": { "type": "swapdex_proxy_error", "message": message }
        })
        .to_string();
        return Ok(upstream::Upstream {
            status: 403,
            headers: vec![("content-type".into(), "application/json".into())],
            reader: Box::new(std::io::Cursor::new(body.into_bytes())),
        });
    }
    // A 429 we could not rotate around still goes back as a 429 - it is true. But
    // Claude Code reads a `Retry-After` over 20s as "cool down for thirty
    // minutes", and half an hour is absurd when the user can press Enter and be
    // on another account in seconds. Cap it only when there IS another account:
    // with nowhere to go, the real wait is the useful one.
    let mut up = up;
    if up.status == 429 {
        if let Some(name) = refused_by {
            let others = Tried {
                asked: vec![name],
                ..Tried::default()
            };
            turn.asking.cheaper = None;
            let somewhere = somebody_is_left(paths, opts, sh, &turn.asking, &others);
            if somewhere {
                println!(
                    "  another account could take this - telling the client to retry in {}s \
                     rather than let it cool down for 30 minutes",
                    ratelimit::CLIENT_SLEEPS_UP_TO_SECS
                );
                std::io::stdout().flush().ok();
            }
            up.headers = ratelimit::cap_retry_after(&up.headers, somewhere);
        }
    }
    Ok(up)
}

fn authorization_of(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.clone())
}

/// Identifies the build a proxy is running. The version alone is too coarse - a
/// day's worth of fixes can land under one version - so the binary's own mtime
/// stands in for "this exact build".
pub fn build_id() -> String {
    let stamp = std::env::current_exe()
        .and_then(std::fs::metadata)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}-{stamp}", env!("CARGO_PKG_VERSION"))
}

/// Where a running proxy records the account actually serving turns. The default
/// pointer says which account was CHOSEN; after a rotation the proxy may be
/// serving a different one, and a marker that shows the choice rather than the
/// reality reads as "active" next to an account that cannot serve at all.
///
/// One file per tool. A single shared one meant the Codex proxy's choice
/// overwrote the Claude proxy's, so the Claude dashboard read a Codex account as
/// the one serving its turns - and no Claude row matched it.
pub(crate) fn serving_file_for(paths: &Paths, tool: &str) -> std::path::PathBuf {
    match tool {
        "codex" => paths.store_dir().join("proxy-serving-codex"),
        // "One file per tool" was true of two of the four: gemini and
        // antigravity fell through to Claude's, which is the same overwrite
        // this function exists to prevent.
        "gemini" => paths.store_dir().join("proxy-serving-gemini"),
        "antigravity" => paths.store_dir().join("proxy-serving-antigravity"),
        // Claude's keeps the name it has always had, so a proxy already running
        // is not orphaned by an upgrade.
        _ => paths.store_dir().join("proxy-serving"),
    }
}

/// The account a running proxy is serving turns from, if one is running.
pub fn serving_account(paths: &Paths) -> Option<String> {
    serving_account_for(paths, "claude-code")
}

/// The same, for one tool's proxy.
/// Where the proxy records the account it LAST served. Its timestamp is how a
/// caller tells whether the proxy has acted since the user asked for one.
pub fn serving_record_file(paths: &Paths, tool: &str) -> std::path::PathBuf {
    serving_file_for(paths, tool)
}

pub fn serving_account_for(paths: &Paths, tool: &str) -> Option<String> {
    if crate::slots::serving_is_off_checked(paths, tool).unwrap_or(true) {
        return None;
    }
    running_proxy_for(paths, tool)?;
    std::fs::read_to_string(serving_file_for(paths, tool))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// The client's own credential paid for this turn, not any account swapdex
/// holds. Erase the mark rather than leave the last name standing: "nobody"
/// is the true answer and every screen already renders it as no payer.
fn note_client_serving(paths: &Paths, tool: &str) {
    let _ = std::fs::remove_file(serving_file_for(paths, tool));
}

/// Has the proxy served a turn SINCE the account was chosen?
///
/// Both records are files, and their timestamps answer it: the ask is written
/// when the user picks, the proxy's record when it forwards. If the proxy's is
/// the newer of the two, it has had its say about the choice.
///
/// False when either is missing - no ask cannot be thwarted, and a proxy that
/// has never served has not contradicted anything.
pub(crate) fn served_since_the_choice(paths: &Paths, tool: &str) -> bool {
    let changed = |file: std::path::PathBuf| std::fs::metadata(file).ok()?.modified().ok();
    let chosen = crate::slots::Slots::open_for(paths, tool)
        .ok()
        .and_then(|slots| changed(slots.choice_file()));
    match (chosen, changed(serving_file_for(paths, tool))) {
        (Some(chosen), Some(served)) => served > chosen,
        _ => false,
    }
}

/// Record who is serving, but only on a change - this runs per request.
fn note_serving_for(paths: &Paths, tool: &str, name: &str, pinned: bool) {
    // It is that of the proxy that plain launches go to, or of the one before it for as
    // long as it still has the port. One that is pinned to an account keeps it only if it
    // is named itself.
    let me = std::process::id() as i32;
    let named = running_proxy_for(paths, tool).map(|(named, _, _)| named);
    let plain = !pinned && (named.is_none() || waiting_for(paths, tool) == Some(me));
    if named != Some(me) && !plain {
        return;
    }
    let f = serving_file_for(paths, tool);
    // The user can have chosen another account since. Written anew, the record says that
    // this one pays all the same.
    let chosen =
        crate::slots::Slots::open_for(paths, tool).is_ok_and(|slots| slots.choice_file().exists());
    if std::fs::read_to_string(&f).is_ok_and(|c| c.trim() == name)
        && (!chosen || served_since_the_choice(paths, tool))
    {
        return;
    }
    // Read from the request path by `ls`, the status bar and the shim. A plain
    // write truncates first, so a reader landing in that window sees an empty
    // file or half a name and reports the wrong payer. The next request rewrites
    // it if this one fails, so a discarded error is self-correcting.
    let _ = crate::atomic::write_secret(&f, name.as_bytes());
}

/// The port a running `swapdex proxy` announced, or `None` when none is up. The
/// marker holds "<pid> <port>"; a stale marker (hard-killed proxy) is ignored by
/// checking the pid, the same rule the shim applies.
pub fn running_port(paths: &Paths) -> Option<u16> {
    running_proxy(paths).map(|(_, port, _)| port)
}

/// The running proxy as (pid, port, build). `None` when none is up.
pub fn running_proxy(paths: &Paths) -> Option<(i32, u16, String)> {
    running_proxy_for(paths, "claude-code")
}

/// The same, for one tool's proxy.
/// Seconds east of UTC where this machine is, so a reset time reads as the
/// clock on the wall rather than as UTC. Zero if the platform will not say.
pub fn tz_offset() -> i64 {
    let t = now_secs() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return 0;
    }
    tm.tm_gmtoff as i64
}

/// The port is taken. If the holder is ANOTHER swapdex proxy for this same tool,
/// take it over.
///
/// A shim-started proxy that outlives its shell is reparented to launchd and
/// keeps the port. The supervised agent then cannot bind, exits 1, and KeepAlive
/// restarts it into that same failure for as long as the machine is on - 166
/// times on a real machine before anyone looked. Only a swapdex proxy serving
/// THIS tool is displaced: anything else on the port is somebody else's and is
/// left alone, so the error still surfaces.
fn take_the_port(paths: &Paths, opts: &Opts) -> Option<server::Server> {
    let (tool, port) = (opts.tool.as_str(), opts.port);
    // The service's supervisor holds this port. Stopping its proxy would not
    // free it: the supervisor keeps the socket and starts the next one there.
    if opts.after.is_none() && crate::service::held_port(paths.home(), tool) == Some(port) {
        println!("  the swapdex service holds {port}; restart it with `swapdex service install`");
        return None;
    }
    let holder = match running_proxy_for(paths, tool) {
        Some((pid, held, _)) if held == port && is_a_proxy(pid) => {
            println!("  another swapdex {tool} proxy (pid {pid}) holds {port} - taking it over");
            std::io::stdout().flush().ok();
            let ahead = waiting_for(paths, tool);
            unsafe { libc::kill(pid, libc::SIGTERM) };
            // One that was still waiting never had the port.
            ahead.unwrap_or(pid)
        }
        // Asked to stop already, and its marker is down.
        _ => opts.after?,
    };
    // The port is this proxy's from here on, and the holder still answers on it
    // until then. A launch in between has to be given the port; finding no
    // marker, it would start a proxy of its own that cannot bind either.
    let marker = crate::shim::proxy_marker_for(paths, tool);
    let me = std::process::id() as i32;
    // The usage listener comes back at the address it had, and a Codex window that is
    // opened now reads that once. Not if it was at another one: this is taken then.
    let usage = std::env::var(USAGE_WAS)
        .ok()
        .and_then(|was| was.parse().ok());
    let usage = usage.filter(|was: &u16| Some(*was) == port.checked_add(USAGE_PORT_OFFSET));
    let text = marker_text(port, usage, Some(holder), opts.account.is_some());
    let _ = std::fs::write(&marker, &text);
    let own = own_marker(paths, tool, port);
    write_own_marker(&own, &text);
    // It finishes the responses it is streaming before it lets go of the port.
    // Waiting longer would just be the supervisor's restart loop moved inside the
    // process.
    let longest = std::time::Duration::from_secs(LONGEST_STOP_SECS + 5);
    let deadline = std::time::Instant::now() + longest;
    while std::time::Instant::now() < deadline {
        // Connections are refused from the end of the holder until the next look.
        std::thread::sleep(std::time::Duration::from_millis(5));
        let gone = !is_running(holder);
        if let Ok(s) = server::Server::http(("127.0.0.1", port)) {
            return Some(s);
        }
        if gone {
            // Something else took it.
            break;
        }
    }
    for marker in [marker, own] {
        if marker_names(&marker, me, port) {
            let _ = std::fs::remove_file(marker);
        }
    }
    None
}

/// Where Codex's usage listener sits relative to the proxy's own port. Fixed,
/// not ephemeral: a Codex session reads its `chatgpt_base_url` once, at launch,
/// so a restarted proxy must come back at the same address or every open window
/// loses its usage reads.
pub const USAGE_PORT_OFFSET: u16 = 10_000;

/// The TLS listener Codex's `chatgpt_base_url` points at. Any failure here only
/// costs the status line its paying account's numbers, so it is reported and
/// the proxy carries on without it.
fn start_usage_listener(paths: &Paths, port: u16) -> Option<server::Server> {
    let config = match crate::codex_tls::server_config(paths) {
        Ok(c) => c,
        Err(e) => {
            println!("  usage listener off: {e:#}");
            return None;
        }
    };
    let preferred = port.checked_add(USAGE_PORT_OFFSET).unwrap_or(0);
    match server::Server::tls(("127.0.0.1", preferred), config.clone())
        .or_else(|_| server::Server::tls(("127.0.0.1", 0), config))
    {
        Ok(s) => Some(s),
        Err(e) => {
            println!("  usage listener off: cannot bind 127.0.0.1: {e}");
            None
        }
    }
}

/// The usage listener's port for a live proxy, from its marker's fourth field.
pub fn usage_port_for(paths: &Paths, tool: &str) -> Option<u16> {
    running_proxy_for(paths, tool)?;
    let raw = std::fs::read_to_string(crate::shim::proxy_marker_for(paths, tool)).ok()?;
    raw.split_whitespace().nth(3)?.parse().ok()
}

fn marker_names(marker: &std::path::Path, pid: i32, port: u16) -> bool {
    std::fs::read_to_string(marker).is_ok_and(|raw| {
        let mut it = raw.split_whitespace();
        it.next() == Some(pid.to_string().as_str()) && it.next() == Some(port.to_string().as_str())
    })
}

pub fn running_proxy_for(paths: &Paths, tool: &str) -> Option<(i32, u16, String)> {
    let raw = std::fs::read_to_string(crate::shim::proxy_marker_for(paths, tool)).ok()?;
    let mut it = raw.split_whitespace();
    let pid: i32 = it.next()?.parse().ok()?;
    let port: u16 = it.next()?.parse().ok()?;
    // A marker written by an older build carries no build id; treat that as
    // "unknown", which is not the current one and so gets replaced.
    let build = it.next().unwrap_or("").to_string();
    is_running(pid).then_some((pid, port, build))
}

/// The process this tool's proxy is waiting for: a proxy that has not got the
/// port yet names the one that has it in its marker's fifth field. The fourth,
/// the usage listener's port, is a `-` until there is one.
pub(crate) fn waiting_for(paths: &Paths, tool: &str) -> Option<i32> {
    let raw = std::fs::read_to_string(crate::shim::proxy_marker_for(paths, tool)).ok()?;
    if raw.starts_with('-') {
        // Nobody waits. It is what a proxy that is finishing has left.
        return None;
    }
    let holder = raw.split_whitespace().nth(4)?.parse().ok()?;
    is_running(holder).then_some(holder)
}

/// The proxy that has this port until it has finished its answers, if nobody waits for that.
pub(crate) fn finishing_on(paths: &Paths, tool: &str, port: u16) -> Option<i32> {
    let text = std::fs::read_to_string(own_marker(paths, tool, port)).ok()?;
    let text = text.strip_prefix("- ")?;
    let pid = text.split_whitespace().nth(3)?.parse().ok()?;
    is_running(pid).then_some(pid)
}

/// The last field of the marker of a proxy that serves one account only.
const PINNED: &str = "pinned";

/// Tells a proxy that waits for its port where the one before it had its usage listener.
pub(crate) const USAGE_WAS: &str = "SWAPDEX_USAGE_WAS";

/// What a proxy says of itself: its pid, port and build, the port of its usage listener,
/// whom it waits for, and whether it is pinned to an account. Only as many fields as there
/// are: earlier readers stop after three and must keep working.
fn marker_text(port: u16, usage: Option<u16>, waits_for: Option<i32>, pinned: bool) -> String {
    let or_none = |field: Option<String>| field.unwrap_or("-".to_string());
    let mut fields = vec![
        std::process::id().to_string(),
        port.to_string(),
        build_id(),
        or_none(usage.map(|port| port.to_string())),
        or_none(waits_for.map(|pid| pid.to_string())),
        or_none(pinned.then(|| PINNED.to_string())),
    ];
    while fields.last().is_some_and(|field| field == "-") {
        fields.pop();
    }
    fields.join(" ") + "\n"
}

pub(crate) fn marker_is_pinned(paths: &Paths, tool: &str) -> bool {
    std::fs::read_to_string(crate::shim::proxy_marker_for(paths, tool))
        .is_ok_and(|raw| raw.split_whitespace().nth(5) == Some(PINNED))
}

/// Whether this process is a swapdex proxy, or one that was given its pid after a hard
/// kill. Asked before it is signalled or a launch is sent to its port.
pub(crate) fn is_a_proxy(pid: i32) -> bool {
    let ours = |path: &str| {
        let name = path.rsplit('/').next();
        name.is_some_and(|name| name.starts_with("swapdex"))
    };
    let program = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    let program = program.is_some_and(|program| ours(&program.to_string_lossy()));
    crate::proc::command_line(pid).is_none_or(|line| {
        let mut words = line.split_whitespace();
        (program || words.any(ours)) && words.any(|word| word == "proxy")
    })
}

/// The seventh field of the marker of a proxy that a launch stops for an update.
const UPDATE: &str = "update";

/// Say that the proxy which the marker names is stopped for an update, before it is asked to.
/// The next one is to have its port, whatever becomes of the launch.
pub(crate) fn mark_for_update(paths: &Paths, tool: &str, pid: i32, port: u16) {
    let marker = crate::shim::proxy_marker_for(paths, tool);
    if !marker_names(&marker, pid, port) {
        return;
    }
    let text = std::fs::read_to_string(&marker).unwrap_or_default();
    let mut fields: Vec<&str> = text.split_whitespace().collect();
    fields.resize(6, "-");
    fields.push(UPDATE);
    let _ = std::fs::write(&marker, fields.join(" ") + "\n");
}

fn is_marked_for_update(marker: &std::path::Path) -> bool {
    let text = std::fs::read_to_string(marker).unwrap_or_default();
    text.split_whitespace().nth(6) == Some(UPDATE)
}

/// What is left of the marker `text` of a proxy that has been asked to stop: nobody serves,
/// and the port is this one's until it has finished.
fn finishing_text(text: &str) -> String {
    let mut fields: Vec<&str> = text.split_whitespace().collect();
    let pid = std::mem::replace(&mut fields[0], "-");
    fields.resize(4, "-");
    fields.push(pid);
    fields.join(" ") + "\n"
}

/// Where a proxy says that it has a port, or waits for it, whoever the marker names.
fn own_marker(paths: &Paths, tool: &str, port: u16) -> std::path::PathBuf {
    let name = format!("{tool}-{port}");
    paths.store_dir().join("proxies").join(name)
}

fn write_own_marker(own: &std::path::Path, text: &str) {
    if let Some(dir) = own.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(own, text);
}

/// The proxy that has this port or waits for it, if it serves any account.
pub(crate) fn plain_proxy_on(paths: &Paths, tool: &str, port: u16) -> Option<i32> {
    let text = std::fs::read_to_string(own_marker(paths, tool, port)).ok()?;
    let pid = text.split_whitespace().next()?.parse().ok()?;
    let plain = text.split_whitespace().nth(5) != Some(PINNED);
    (plain && is_running(pid) && is_a_proxy(pid)).then_some(pid)
}

/// Who has a port while the marker names nobody.
pub(crate) enum Has {
    /// A proxy like any other. The marker names it now.
    Serves,
    /// One that is finishing its answers. Nobody waits for the port, or the proxy that did
    /// has died.
    Finishes {
        port: u16,
        pid: i32,
        usage: Option<u16>,
        /// It was to be replaced, and has open sessions. If not, somebody has ended it.
        for_an_update: bool,
    },
    /// One that serves a single account.
    Pinned,
}

pub(crate) fn who_has(paths: &Paths, tool: &str, port: u16) -> Option<Has> {
    let marker = crate::shim::proxy_marker_for(paths, tool);
    let own = std::fs::read_to_string(own_marker(paths, tool, port)).unwrap_or_default();
    let runs = |pid: &i32| is_running(*pid) && is_a_proxy(*pid);
    let pid = |text: &str, field: usize| -> Option<i32> {
        let pid = text.split_whitespace().nth(field)?.parse().ok()?;
        Some(pid).filter(runs)
    };
    // The port has to answer: the record may be an old one, and the pid that of a proxy on
    // another port. One that waits is answered for by the one before it.
    let answers = || {
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        std::net::TcpStream::connect_timeout(&at, std::time::Duration::from_millis(500)).is_ok()
    };
    if pid(&own, 0).is_some() && answers() {
        if own.split_whitespace().nth(5) == Some(PINNED) {
            return Some(Has::Pinned);
        }
        return std::fs::write(marker, own).is_ok().then_some(Has::Serves);
    }
    let marker = std::fs::read_to_string(marker).unwrap_or_default();
    // Only one that a launch stops for an update is named by the marker while it finishes.
    let finishing = |text: &str, named: bool| {
        let port_in = |field| text.split_whitespace().nth(field)?.parse().ok();
        Some(Has::Finishes {
            port: port_in(1)?,
            pid: pid(text, 4)?,
            usage: port_in(3),
            for_an_update: named || !text.starts_with('-'),
        })
    };
    finishing(&marker, true).or_else(|| finishing(&own, false))
}

/// Held by a launch that starts or replaces a proxy, which takes five seconds at most. The
/// next one waits no longer for it: if it hangs, two at a time are better than none.
pub(crate) struct LaunchTurn(Option<std::fs::File>);

pub(crate) fn one_launch_at_a_time(paths: &Paths, tool: &str) -> LaunchTurn {
    use fs2::FileExt;
    let _ = std::fs::create_dir_all(paths.store_dir());
    let path = paths.store_dir().join(format!(".launch-{tool}.lock"));
    let Ok(file) = std::fs::File::create(path) else {
        return LaunchTurn(None);
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => return LaunchTurn(Some(file)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            // There are file systems without locks, and nobody has the turn on those.
            Err(_) => break,
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    LaunchTurn(None)
}

impl Drop for LaunchTurn {
    fn drop(&mut self) {
        // By name: a process that is being started has the file open as well for a moment.
        if let Some(file) = &self.0 {
            let _ = fs2::FileExt::unlock(file);
        }
    }
}

/// Signal 0 tests for existence without touching the process.
pub(crate) fn is_running(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

#[cfg(test)]
mod refusal_wait_tests {
    use super::*;

    /// Look up to `rounds` more times, pausing between looks, and report
    /// every reason seen; serving starts at the first look that finds a login.
    fn run(answers: &[Option<&str>], rounds: u32) -> (bool, usize, Vec<String>) {
        let mut answers = answers.iter();
        let mut pauses = 0;
        let mut noted = Vec::new();
        let servable = wait_for_a_login(
            || Ok(answers.next().copied().flatten().map(str::to_string)),
            |why| noted.push(why.to_string()),
            || pauses += 1,
            rounds,
        )
        .unwrap();
        (servable, pauses, noted)
    }

    #[test]
    fn a_readable_login_starts_at_once() {
        assert_eq!(run(&[None], 30), (true, 0, vec![]));
    }

    #[test]
    fn a_login_that_appears_starts_it() {
        let (servable, pauses, noted) = run(&[Some("a"), Some("a"), None], 30);
        assert!(servable);
        assert_eq!(pauses, 2);
        assert_eq!(noted, ["a", "a"]);
    }

    #[test]
    fn it_gives_up_after_its_rounds() {
        let answers = [Some("a"); 10];
        let (servable, pauses, noted) = run(&answers, 3);
        assert!(!servable, "it exits for a fresh start");
        assert_eq!(pauses, 3);
        assert_eq!(noted.len(), 4);
    }

    /// The record says whether a reason is new, so a restart repeats nothing.
    #[test]
    fn a_reason_is_new_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.refused");
        assert!(note_refusal(&path, "no login"), "first time");
        assert!(!note_refusal(&path, "no login"), "same again");
        assert!(note_refusal(&path, "Keychain locked"), "a different one");
        std::fs::remove_file(&path).unwrap();
        assert!(
            note_refusal(&path, "Keychain locked"),
            "cleared by an install"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "Keychain locked");
    }
}

#[cfg(test)]
mod login_present_tests {
    use super::*;
    use crate::proxy::creds::TokenUnavailable;

    /// The distinction the row builders kept losing. It only shows itself on
    /// macOS - elsewhere there is no Keychain to be locked - so it is pinned
    /// here, where the value can be constructed on any platform, rather than
    /// left to a test that silently proves nothing off a Mac.
    #[test]
    fn a_locked_keychain_is_a_signed_in_account() {
        assert!(
            login_present(Err(TokenUnavailable::KeychainLocked)),
            "a Keychain that will not open is not an account nobody signed into"
        );
        assert!(
            !login_present(Err(TokenUnavailable::NoLogin)),
            "nothing to read is a missing login"
        );
        assert!(login_present(Ok(crate::secret::Secret::new(b"t".to_vec()))));
    }
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    fn entry(at: i64, five_h: f64) -> crate::quota_cache::Entry {
        crate::quota_cache::Entry {
            from_responses: false,
            five_h: Some(five_h),
            five_h_reset: Some(at + 3600),
            seven_d: Some(10.0),
            seven_d_reset: Some(at + 86400),
            at,
            on_credits: false,
            refused: None,
            token_rejected_at: None,
            idle_until: None,
        }
    }

    /// A restart used to throw every reading away, so each one asked the usage
    /// endpoint again the moment the proxy came up - even for an account read
    /// seconds earlier. Several accounts arriving at once is exactly the burst
    /// that endpoint throttles, and three restarts in an afternoon put every
    /// account on this machine into "usage endpoint throttled" at once.
    #[test]
    fn a_codex_proxy_knows_nothing_from_claudes_cache() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let store = root.path().join(".local/share/swapdex");
        std::fs::create_dir_all(&store).unwrap();
        let now = now_secs();
        std::fs::write(
            store.join("quota-cache.json"),
            format!(
                r#"{{"work": {{"seven_d": 99.0, "seven_d_reset": {}, "at": {now}}}}}"#,
                now + 86_400
            ),
        )
        .unwrap();
        assert_eq!(
            known_readings(&paths, "claude-code")["work"].seven_d,
            Some(99.0)
        );
        assert!(known_readings(&paths, "codex").is_empty());
    }

    /// A note about an account is no reading, and as one it would have been taken now.
    #[test]
    fn a_restart_does_not_take_a_note_for_a_reading() {
        let entry = crate::quota_cache::Entry {
            idle_until: Some(9_999_999_999),
            ..Default::default()
        };
        let cache = [("a".to_string(), entry)].into();
        assert!(seed_from_cache(&cache, 1_800_000_000).is_empty());
    }

    #[test]
    fn a_reading_taken_moments_ago_is_not_due_again_after_a_restart() {
        let now = 1_800_000_000;
        let mut cache = crate::quota_cache::Cache::new();
        cache.insert("bureau".into(), entry(now - 5, 87.0));
        let seeded = seed_from_cache(&cache, now);
        let m = seeded.get("bureau").expect("carried over");
        assert_eq!(m.five_h, Some(87.0));
        assert_eq!(m.seven_d, Some(10.0));
        // 87% used leaves 13% - measure_after says 60s for that - and only 5
        // seconds have passed, so it is not due.
        let taken = m.taken.expect("a restored reading knows its age");
        let due = taken.elapsed() >= pick::measure_after(pick::headroom(m.five_h, m.seven_d));
        assert!(
            !due,
            "an account read 5s ago must not be asked again at once"
        );
    }

    /// Old enough to be worth asking again: the cache must not freeze a reading
    /// in place either.
    #[test]
    fn a_stale_reading_is_still_due() {
        let now = 1_800_000_000;
        let mut cache = crate::quota_cache::Cache::new();
        cache.insert("rnd".into(), entry(now - 3600, 87.0));
        let seeded = seed_from_cache(&cache, now);
        let m = seeded.get("rnd").unwrap();
        let taken = m.taken.expect("age");
        assert!(
            taken.elapsed() >= pick::measure_after(pick::headroom(m.five_h, m.seven_d)),
            "an hour-old reading is due"
        );
    }

    /// A reading from the future, or a clock that jumped, must not become an
    /// Instant in the future - that would make the account never due again.
    #[test]
    fn a_reading_stamped_ahead_of_now_is_treated_as_just_taken() {
        let now = 1_800_000_000;
        let mut cache = crate::quota_cache::Cache::new();
        cache.insert("x".into(), entry(now + 999, 50.0));
        let m = seed_from_cache(&cache, now);
        let taken = m.get("x").unwrap().taken.expect("age");
        assert!(
            taken.elapsed() < std::time::Duration::from_secs(2),
            "clamped to now"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::is_auth_exchange;

    // The exemption skips token injection, so it must match an authentication
    // path and nothing else - ordinary traffic that slipped through it would be
    // served by whatever credential the client happened to send.
    #[test]
    fn only_authentication_paths_are_exempt() {
        for p in [
            "/v1/oauth/token",
            "/oauth/authorize",
            "/v1/oauth/revoke?x=1",
            "/v1/OAuth/token",
            "/login",
            "/api/auth/callback",
        ] {
            assert!(is_auth_exchange(p), "should be exempt: {p}");
        }
        for p in [
            "/v1/messages",
            "/v1/messages?beta=true",
            "/api/hello",
            "/v1/responses",
            // A segment merely CONTAINING the word is not an auth path: matching
            // on substrings would exempt real traffic.
            "/v1/authors",
            "/v1/oauthorization-notes",
        ] {
            assert!(!is_auth_exchange(p), "must NOT be exempt: {p}");
        }
    }
}

#[cfg(test)]
mod live_settings_tests {
    use super::*;

    /// `swapdex auto on` has to reach the proxy that is already running. The
    /// settings were read ONCE at startup, so changing one did nothing until
    /// somebody restarted the proxy - and nothing tells a user to, or does it for
    /// them. The pointers deciding who serves are read per request already; a
    /// setting is no different.
    ///
    /// An explicit `--auto` / `--no-auto` on the command line still wins: that is
    /// a decision about THIS run, not a default to be overridden from elsewhere.
    #[test]
    fn a_flag_wins_and_otherwise_the_setting_is_read_now() {
        assert!(auto_now(Some(true), false), "--auto stands");
        assert!(!auto_now(Some(false), true), "--no-auto stands");
        assert!(auto_now(None, true), "no flag: follow the setting");
        assert!(!auto_now(None, false));
    }
}

#[cfg(test)]
mod response_header_tests {
    use super::*;

    /// The one that broke real sessions. ureq decodes gzip on the way in, so
    /// the body handed to the client is plain; echoing the label tells it to
    /// gunzip text that is already text, and the stream dies partway through.
    #[test]
    fn the_encoding_label_does_not_outlive_the_encoding() {
        assert!(skip_response_header("content-encoding"));
        assert!(skip_response_header("Content-Encoding"));
        // The length describes bytes that no longer exist either.
        assert!(skip_response_header("content-length"));
    }

    /// Everything the client needs is still passed through - dropping too much
    /// would trade one broken stream for another.
    #[test]
    fn the_headers_the_client_needs_are_kept() {
        for keep in [
            "content-type",
            "anthropic-ratelimit-unified-5h-status",
            "x-codex-primary-used-percent",
            "retry-after",
            "request-id",
            "cache-control",
        ] {
            assert!(!skip_response_header(keep), "{keep} must reach the client");
        }
    }

    /// A request may legitimately carry an encoded body, and this proxy passes
    /// that body through untouched - so the upward filter must NOT drop the
    /// label the way the downward one does.
    #[test]
    fn a_request_body_keeps_its_own_encoding() {
        assert!(!skip_header("content-encoding"));
    }
}

#[cfg(test)]
mod refusal_recording_tests {
    use super::*;

    /// A 429 that is about to be RETRIED on the same account is not that
    /// account refusing to serve.
    ///
    /// `note_outcome` is called inside the retry loop, so a momentary throttle
    /// stamped the account as refusing before the retry had even run. When a
    /// retry then succeeded the stamp was overwritten, but when the round ended
    /// any other way the account stayed sidelined for being briefly slow -
    /// exactly the "count refusal rounds, not responses" mistake.
    ///
    /// Only the verdict that ends the round is about the account.
    #[test]
    fn a_renewal_backoff_ends() {
        assert!(renewal_backing_off(1_000, 1_000));
        assert!(renewal_backing_off(1_000, 1_000 + RENEWAL_BACKOFF_SECS - 1));
        assert!(!renewal_backing_off(1_000, 1_000 + RENEWAL_BACKOFF_SECS));
    }

    #[test]
    fn a_throttle_that_will_be_retried_is_not_a_refusal() {
        // Mid-round: the proxy is going to try this same account again.
        assert!(!records_refusal(429, true));
        // Final: retries are spent, or the response was never retryable.
        assert!(records_refusal(429, false));
        // Entitlement refusals are never retried on the same account, so they
        // are always the end of the round.
        assert!(records_refusal(403, false));
        assert!(records_refusal(401, false));
        // A success is a success whenever it lands.
        assert!(!records_refusal(200, false));
    }
}

#[cfg(test)]
mod overloaded_tests {
    use super::*;

    /// 529 is the SERVER being overloaded, not this account being spent.
    ///
    /// It was passed straight through, so the turn died and the user saw a
    /// connection drop, 54 of them in one day's log. Waiting briefly usually
    /// clears it, and switching accounts cannot: every account talks to the
    /// same overloaded server, so rotating would only drop the prompt cache.
    #[test]
    fn an_overloaded_server_is_retried_on_the_same_account() {
        assert_eq!(
            overload_retry(529, 0),
            Some(std::time::Duration::from_secs(1))
        );
        assert_eq!(
            overload_retry(529, 1),
            Some(std::time::Duration::from_secs(2))
        );
        assert_eq!(
            overload_retry(529, 2),
            Some(std::time::Duration::from_secs(4))
        );
        // The budget has to outlast a REAL overload, not a textbook one. This
        // machine's logs show a 529 spell running for a minute at a time -
        // eighteen in one minute - so a 7-second budget surfaced the error to
        // the user while the wave was still passing.
        assert_eq!(
            overload_retry(529, 3),
            Some(std::time::Duration::from_secs(8))
        );
        assert_eq!(
            overload_retry(529, 4),
            Some(std::time::Duration::from_secs(15))
        );
        assert_eq!(
            overload_retry(529, 5),
            Some(std::time::Duration::from_secs(15))
        );
        // Still bounded: a server that stays down must surface, not loop forever.
        assert_eq!(overload_retry(529, 8), None);
        // Everything else is somebody else's decision.
        assert_eq!(overload_retry(200, 0), None);
        assert_eq!(overload_retry(429, 0), None);
        assert_eq!(overload_retry(500, 0), None);
    }

    /// And it is never mistaken for the account refusing: sidelining an account
    /// over the server's own load would take a healthy login out of rotation.
    #[test]
    fn an_overloaded_server_does_not_sideline_the_account() {
        assert!(!ratelimit::account_cannot_serve(529));
    }
}

#[cfg(test)]
mod refuted_refusal_tests {
    use super::*;

    /// 2026-12-24: an account that had refused on its week was reset by hand on
    /// claude.ai. The proxy read "7d 100% left" every few minutes and still sent
    /// every turn elsewhere, because only the reset named in the refusal, days
    /// away, could end it.
    #[test]
    fn a_reading_asked_for_after_the_refusal_ends_it() {
        let over = |asked_at: i64, seven_d: Option<f64>, seven_d_reset: Option<i64>| {
            let sh = Shared::new("claude-code", HashMap::new());
            let headers = [("7d-status", "rejected"), ("7d-reset", "1000000")]
                .map(|(n, v)| (format!("anthropic-ratelimit-unified-{n}"), v.to_string()));
            let answer = Answer {
                status: 429,
                headers: &headers,
                insisted: false,
            };
            sh.refusals.held().answered("a", None, &answer, 500);
            let m = Measurement {
                five_h: Some(0.0),
                seven_d,
                seven_d_reset,
                ..Default::default()
            };
            end_refuted_refusal(&sh, "a", asked_at, &m);
            let standing = sh.refusals.held().standing("a", None, 600);
            standing == Standing::Open
        };
        let monday = Some(1_000_000);
        assert!(over(501, Some(0.0), monday));
        // Asked before the refusal, or in the same second: the older of the two.
        assert!(!over(500, Some(0.0), monday));
        assert!(!over(499, Some(0.0), monday));
        assert!(!over(501, Some(100.0), monday), "still full");
        assert!(!over(501, None, monday), "no number for the week");
        // What the endpoint says about a team seat it does not count: always 0%
        // and no reset, also while the account refuses every turn.
        assert!(!over(501, Some(0.0), None));
    }

    /// The cache adds the reset of the refusal to that 0%. Once the seat runs on its
    /// 1-year token, its reading is taken from the cache, and looked like room.
    #[test]
    fn a_team_seat_is_not_let_in_by_the_reset_of_its_own_refusal() {
        for (from_responses, standing) in [(false, Standing::Refused), (true, Standing::Open)] {
            let root = tempfile::tempdir().unwrap();
            let paths = Paths::rooted(root.path());
            let mut slots = crate::slots::Slots::open_for_update(&paths, "claude-code").unwrap();
            let slot = slots.create("a").unwrap();
            let now = now_secs();
            let token = "sk-ant-oat01-LONGLIVEDTESTTOKENxxxxxxxxxxxxxxxxxxxxxxxxxx";
            for (file, value) in [
                (
                    ".credentials.json",
                    serde_json::json!({"claudeAiOauth": {"accessToken": token,
                        "refreshToken": null, "expiresAt": null,
                        "scopes": ["user:inference"]}}),
                ),
                (
                    ".swapdex-long-token.json",
                    serde_json::json!({"version": 1, "token": token,
                        "saved_at_ms": now * 1000}),
                ),
            ] {
                let path = slot.config_dir.join(file);
                crate::atomic::write_secret(&path, value.to_string().as_bytes()).unwrap();
            }
            assert!(crate::long_token::running_on(&paths, &slot.config_dir));
            let reading = crate::quota_cache::Entry {
                seven_d: Some(0.0),
                seven_d_reset: Some(now + 90_000),
                at: now - 5,
                from_responses,
                ..Default::default()
            };
            crate::quota_cache::update(&paths, &[("a".into(), reading)]);
            let sh = Shared::new("claude-code", HashMap::new());
            let reset = (now + 90_000).to_string();
            let headers = [("7d-status", "rejected"), ("7d-reset", reset.as_str())]
                .map(|(n, v)| (format!("anthropic-ratelimit-unified-{n}"), v.to_string()));
            let answer = Answer {
                status: 429,
                headers: &headers,
                insisted: false,
            };
            sh.refusals.held().answered("a", None, &answer, now - 60);
            measure_now(&paths, &slots.list(), &sh);
            let now_stands = sh.refusals.held().standing("a", None, now);
            assert_eq!(now_stands, standing, "{from_responses}");
        }
    }
}

#[cfg(test)]
mod stand_in_tests {
    use super::*;

    /// The chosen account is signed out for good. Its turns went to whoever had the most
    /// room at the moment, back and forth every few messages, each time without the
    /// prompt cache.
    #[test]
    fn turns_stay_with_the_account_that_has_taken_them_over() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(root.path());
        let mut slots = crate::slots::Slots::open_for_update(&paths, "claude-code").unwrap();
        let now = now_ms();
        for name in ["a", "b", "c"] {
            slots.create(name).unwrap();
        }
        let sign_in = |name: &str, access: i64, ends: i64| {
            let slot = slots.get(name).unwrap();
            let who = serde_json::json!({"oauthAccount": {"accountUuid": name}});
            let login = serde_json::json!({"claudeAiOauth": {"accessToken": "AT",
                "refreshToken": "RT", "expiresAt": now + access,
                "refreshTokenExpiresAt": now + ends}});
            for (file, value) in [(".claude.json", who), (".credentials.json", login)] {
                std::fs::write(slot.config_dir.join(file), value.to_string()).unwrap();
            }
        };
        const DAY: i64 = 86_400_000;
        sign_in("a", -DAY, -1);
        sign_in("b", DAY, DAY);
        sign_in("c", DAY, DAY);
        slots.set_serving("a").unwrap();
        let sh = Arc::new(Shared::new("claude-code", HashMap::new()));
        let opts = |threshold: Option<f64>| Opts {
            port: 0,
            account: None,
            tool: "claude-code".into(),
            auto: Some(true),
            threshold,
            threshold_pinned: true,
            after: None,
        };
        let asked = |threshold: Option<f64>, model: Option<&str>, used: [f64; 2]| {
            let read = |name: &str, used| {
                let m = Measurement {
                    seven_d: Some(used),
                    seven_d_reset: Some(now_secs() + 90_000),
                    taken: Some(std::time::Instant::now()),
                    ..Default::default()
                };
                (name.to_string(), m)
            };
            let readings = [read("b", used[0]), read("c", used[1])].into();
            *sh.measured.held() = (Some(std::time::Instant::now()), readings);
            let asking = Asking {
                model: model.map(str::to_string),
                ..Asking::default()
            };
            let (step, _) = pick_slot(&paths, &opts(threshold), &sh, &asking).unwrap();
            step.slot.name
        };
        let takes = |used: [f64; 2]| asked(None, None, used);
        assert_eq!(takes([20.0, 30.0]), "b");
        assert_eq!(takes([40.0, 30.0]), "b", "c has a little more room now");
        // The user's own order goes before that.
        crate::settings::update(&paths, |cfg| cfg.priority = vec!["c".into()]).unwrap();
        assert_eq!(takes([40.0, 30.0]), "c");
        crate::settings::update(&paths, |cfg| cfg.priority.clear()).unwrap();
        assert_eq!(takes([20.0, 30.0]), "c", "with whom they are now");
        // Signed in again, the chosen one has its turns back at once.
        sign_in("a", DAY, DAY);
        assert_eq!(takes([40.0, 30.0]), "a");
        // The next time it is whoever has the most room then.
        sign_in("a", -DAY, -1);
        assert_eq!(takes([40.0, 30.0]), "c");
        // Past the threshold it is no better placed than anybody else.
        assert_eq!(asked(Some(0.9), None, [40.0, 95.0]), "b");
        // Each model has its own: `b` refuses one, `c` another, and the turns for a
        // third do not follow whichever of the two was asked for last.
        let refuse = |name: &str, model: &str| {
            let headers = [("7d_oi-status", "rejected"), ("7d-status", "allowed")]
                .map(|(n, v)| (format!("anthropic-ratelimit-unified-{n}"), v.to_string()));
            let answer = Answer {
                status: 429,
                headers: &headers,
                insisted: false,
            };
            let mut refusals = sh.refusals.held();
            refusals.answered(name, Some(model), &answer, now_secs());
        };
        refuse("b", "fable");
        refuse("c", "opus");
        for (model, takes_it) in [
            ("haiku", "b"),
            ("fable", "c"),
            ("haiku", "b"),
            ("opus", "b"),
            ("fable", "c"),
            ("haiku", "b"),
        ] {
            assert_eq!(asked(None, Some(model), [20.0, 30.0]), takes_it, "{model}");
        }
        // The chosen account is back and serves another model only. After that it is
        // a new start for them all, but for one that it refuses.
        for refuses in [false, true] {
            sign_in("a", -DAY, -1);
            assert_eq!(asked(None, Some("sonnet"), [30.0, 20.0]), "c");
            sign_in("a", DAY, DAY);
            if refuses {
                refuse("a", "sonnet");
            }
            assert_eq!(asked(None, Some("haiku"), [30.0, 20.0]), "a");
            sign_in("a", -DAY, -1);
            let then = if refuses { "c" } else { "b" };
            assert_eq!(asked(None, Some("sonnet"), [10.0, 20.0]), then, "{refuses}");
            sh.stand_ins.held().clear();
        }
    }
}

#[cfg(test)]
mod measure_without_auto_tests {
    use super::*;

    /// Reading the quota and rotating on it are different jobs.
    ///
    /// The refresh sat inside `if auto`, so with rotation off nothing ever
    /// re-read the windows: the cache aged, its readings expired at their reset
    /// times, and the usage simply vanished from every screen. Turning
    /// rotation off should cost the rotation, not the numbers.
    #[test]
    fn the_quota_is_refreshed_even_with_rotation_off() {
        // Rotation on: measured, as before.
        assert!(should_measure(true, "claude-code"));
        // Rotation off: still measured - the display needs it.
        assert!(should_measure(false, "claude-code"));
        // Codex has no zero-spend usage endpoint of this kind, so it is never
        // measured this way whatever the rotation setting says.
        assert!(!should_measure(true, "codex"));
        assert!(!should_measure(false, "codex"));
    }

    /// The timer that keeps a status bar's number from freezing.
    ///
    /// Its own note says measurement riding along with traffic meant "a quiet
    /// stretch froze every number on screen ... the status bar showed a reading
    /// fifteen minutes old and looked broken". The timer that fixed it was wired
    /// for Claude only, so on Codex nothing refreshed the number at all - the
    /// same failure on the other tool, reported from a real machine.
    #[test]
    fn every_tool_the_proxy_carries_has_a_timer_behind_its_status_bar() {
        assert_eq!(measure_interval("claude-code"), Some(MEASURE_EVERY));
        assert_eq!(measure_interval("codex"), Some(CODEX_MEASURE_EVERY));

        // Codex is asked less often on purpose: the number its bar shows is the
        // seven-day window, and this endpoint is not the one Claude's rotation
        // turns on. Less often is a choice; never is what looked broken.
        assert!(CODEX_MEASURE_EVERY > MEASURE_EVERY);
        // `bar_age` calls a reading old after twice its own interval, with a
        // ten-minute floor. Staying inside that floor is the whole point.
        assert!(CODEX_MEASURE_EVERY.as_secs() * 2 <= 600);

        // The proxy relays these two and nothing else, so nothing else has a bar
        // to keep current.
        assert_eq!(measure_interval("gemini"), None);
        assert_eq!(measure_interval("antigravity"), None);
        for t in ["claude-code", "codex"] {
            assert!(carries(t), "{t} is carried, so it needs the timer");
        }
    }
}

#[cfg(test)]
mod transport_retry_tests {
    use super::*;

    /// A dropped connection deserves the same patience as a 529.
    ///
    /// `forward` returned its error straight up, so an ECONNRESET mid-flight
    /// reached the user as "API error" - while the identical condition
    /// expressed as a 529 status was retried politely. The next attempt
    /// usually succeeds.
    #[test]
    fn a_dropped_connection_is_retried_briefly() {
        assert_eq!(
            transport_retry(0),
            Some(std::time::Duration::from_millis(250))
        );
        assert_eq!(
            transport_retry(1),
            Some(std::time::Duration::from_millis(500))
        );
        assert_eq!(
            transport_retry(3),
            Some(std::time::Duration::from_millis(2000))
        );
        // Bounded: a network that stays down has to surface.
        assert_eq!(transport_retry(4), None);
    }
}

#[cfg(test)]
mod accept_failure_tests {
    use super::*;

    /// A connection that dies before the proxy can read it must be RECORDED.
    ///
    /// `server.recv()` errors were swallowed with `continue`, so a client whose
    /// connection dropped mid-request left no trace at all - the proxy's log
    /// showed only successes while the user watched "API error" repeatedly, and
    /// there was nothing anywhere to tell the two apart. A failure nobody can
    /// see is the hardest kind to fix.
    ///
    /// Rate-limited: a broken client can fail hundreds of times a second, and a
    /// log that floods is as unreadable as one that says nothing.
    #[test]
    fn a_dropped_client_connection_is_reported_but_not_flooded() {
        let mut g = AcceptFailures::default();
        // First one speaks.
        assert!(g.should_report(1_000));
        // The flood behind it does not.
        assert!(!g.should_report(1_000));
        assert!(!g.should_report(1_005));
        // Once the window passes, it speaks again - with the count it swallowed.
        assert!(g.should_report(1_000 + ACCEPT_REPORT_SECS));
        assert_eq!(g.take_suppressed(), 2);
        // And the counter resets after being reported.
        assert_eq!(g.take_suppressed(), 0);
    }
}

#[cfg(test)]
mod poison_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// One dead thread must not disable the proxy for every request after it.
    ///
    /// A thread that panics while holding a Mutex poisons it, and `.lock()`
    /// returns Err from then on. With `.unwrap()` on the other side, every
    /// later request panics too - so the proxy keeps listening, systemctl
    /// keeps saying active, and every request fails. That failure is invisible
    /// from the outside, which is what makes it dangerous.
    #[test]
    fn a_thread_that_dies_holding_a_lock_does_not_disable_it_for_everyone_else() {
        let m = Arc::new(Mutex::new(vec!["rnd".to_string()]));
        let other = Arc::clone(&m);

        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let _ = std::thread::spawn(move || {
            let _g = other.lock().unwrap();
            panic!("a background thread died while holding the lock");
        })
        .join();
        std::panic::set_hook(prev);

        assert!(m.lock().is_err(), "the lock really is poisoned");
        assert_eq!(m.held().len(), 1, "the proxy must still be able to read it");
    }
}

#[cfg(test)]
mod pointer_tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// The serving pointer is read while it is being written.
    ///
    /// This file records who pays and is rewritten from the request path; `ls`,
    /// the status bar and the shim all read it, constantly. A plain write
    /// truncates first, so a reader landing in that window sees an empty file
    /// or half a name and reports the wrong payer. Replacing the file by rename
    /// leaves no such window - and the inode changes because the file was
    /// replaced rather than overwritten in place.
    #[test]
    fn the_serving_pointer_is_replaced_rather_than_truncated() {
        let root = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::rooted(root.path());
        let f = serving_file_for(&paths, "claude-code");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();

        note_serving_for(&paths, "claude-code", "alpha", false);
        let before = std::fs::metadata(&f).unwrap().ino();
        note_serving_for(&paths, "claude-code", "beta", false);
        let after = std::fs::metadata(&f).unwrap().ino();

        assert_ne!(
            before, after,
            "the pointer was overwritten in place - a reader can see half a name"
        );
    }
}

#[cfg(test)]
mod write_back_tests {
    use super::*;

    /// A round that read nothing must not restamp the old number as current.
    #[test]
    fn only_a_landed_reading_counts_as_read() {
        assert!(!reading_landed(&crate::quota::Fetch::Unauthorized));
        assert!(!reading_landed(&crate::quota::Fetch::Unexpected(
            429,
            "rate limited".into()
        )));
        assert!(!reading_landed(&crate::quota::Fetch::Offline(
            "could not resolve host".into()
        )));
        let q = crate::quota::parse(
            r#"{"five_hour":{"utilization":0.04,"resets_at":"2026-08-26T12:00:00Z"}}"#,
        );
        if let Some(q) = q {
            assert!(reading_landed(&crate::quota::Fetch::Ok(q)));
        }
    }
}

#[cfg(test)]
mod first_measure_tests {
    use super::*;

    /// The first measurement must be claimed like every later one.
    ///
    /// The `Some(_)` arm writes the timestamp before starting, so concurrent
    /// turns do not each begin their own read. The `None` arm - the cold start -
    /// wrote nothing, so every thread that arrived before the first read
    /// finished saw `None` and ran a full measurement of its own. With eighteen
    /// sessions open that is eighteen bursts at the usage endpoint at once; it
    /// throttles all of them, nothing lands, the cache stops being written, and
    /// the numbers age out of every screen. Measured live: ten rounds in twelve
    /// minutes with nothing landing, then recovery.
    #[test]
    fn a_cold_start_is_claimed_so_only_one_caller_measures() {
        let m: Mutex<(Option<std::time::Instant>, HashMap<String, Measurement>)> =
            Mutex::new((None, HashMap::new()));
        let now = std::time::Instant::now();

        // First caller through a cold start goes ahead AND claims.
        assert!(claim_measure(&m, now), "the first caller measures");
        // A second caller arriving while that read is still running stands down.
        assert!(
            !claim_measure(&m, now),
            "a concurrent cold start stands down"
        );
        assert!(
            m.held().0.is_some(),
            "the claim is recorded, not left for the next thread to miss"
        );
    }
}

#[cfg(test)]
mod log_stamp_tests {
    use super::*;

    /// A proxy line has to say WHEN, or it cannot answer the question it exists
    /// for.
    ///
    /// Thirty-one 429s sat in a log with no times on them. Whether that was one
    /// burst in a second or a steady refusal over an hour decides the diagnosis
    /// entirely - a burst points at request volume, a steady stream at the
    /// account - and the log could answer neither. The account turned out to be
    /// fine (a manual probe returned 200 with every window `allowed`), so the
    /// timing was the whole question and it had been thrown away.
    #[test]
    fn a_log_line_carries_a_time() {
        let a = stamp_at(0);
        assert_eq!(a.len(), 8, "hh:mm:ss, so lines stay narrow: {a}");
        assert_eq!(stamp_at(0), "00:00:00");
        assert_eq!(stamp_at(3661), "01:01:01");
        assert_eq!(stamp_at(86399), "23:59:59");
        // Wraps at midnight rather than running past 24.
        assert_eq!(stamp_at(86400), "00:00:00");
    }
}

#[cfg(test)]
mod has_login_per_tool_tests {
    use super::*;

    /// The comment on `usable` above records this exact failure for Codex:
    /// "asking the Claude question about a Codex slot answered no login for
    /// every one of them - so a refused Codex turn had nowhere to go." Codex
    /// got an arm; gemini and antigravity kept falling into the Claude branch,
    /// which looks for `.credentials.json` and a Keychain item that a Gemini
    /// slot has never had. A signed-in Gemini account therefore read as
    /// signed-out everywhere this is asked.
    #[test]
    fn a_signed_in_gemini_slot_is_seen_as_signed_in() {
        let root = tempfile::tempdir().unwrap();
        let base = crate::paths::Paths::rooted(root.path());
        let slot = root.path().join("gemini-slot");
        std::fs::create_dir_all(&slot).unwrap();
        assert!(!has_login(&base, "gemini", &slot), "nothing there yet");

        std::fs::write(
            slot.join("oauth_creds.json"),
            br#"{"refresh_token":"RT-G"}"#,
        )
        .unwrap();
        assert!(
            has_login(&base, "gemini", &slot),
            "a gemini slot with its own oauth_creds.json is signed in"
        );
    }

    #[test]
    fn a_signed_in_antigravity_slot_is_seen_as_signed_in() {
        let root = tempfile::tempdir().unwrap();
        let base = crate::paths::Paths::rooted(root.path());
        let slot = root.path().join("agy-slot");
        std::fs::create_dir_all(slot.join("antigravity-cli")).unwrap();
        assert!(!has_login(&base, "antigravity", &slot), "nothing there yet");

        std::fs::write(
            slot.join("antigravity-cli").join("antigravity-oauth-token"),
            b"token-bytes",
        )
        .unwrap();
        assert!(
            has_login(&base, "antigravity", &slot),
            "an antigravity slot with its own token is signed in"
        );
    }
}

#[cfg(test)]
mod keep_alive_wiring_tests {
    use super::*;

    fn jwt(exp: i64) -> String {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        format!(
            "{}.{}.sig",
            b64(br#"{"alg":"none"}"#),
            b64(format!(r#"{{"exp":{exp}}}"#).as_bytes())
        )
    }

    /// The automatic sweep must cover Codex, the tool whose slots die on a
    /// schedule.
    ///
    /// It returned early for Codex on the grounds that Codex "exposes no expiry
    /// swapdex can read". `wants_keep_alive_codex` reads exactly that expiry out
    /// of the slot's own `auth.json`, and `refresh --keep-alive` has swept Codex
    /// by that route for releases - so the machinery was there, the manual
    /// command used it, and the timer went on skipping the one tool that needed
    /// it. A Codex slot is only reached by the Codex sweep: it keeps its
    /// credential in `auth.json`, which the Claude sweep does not read.
    #[test]
    fn the_sweep_reaches_a_codex_slot() {
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join(".local/share/swapdex");
        let slot = store.join("slots/cx");
        std::fs::create_dir_all(&slot).unwrap();
        let soon = now_ms() / 1000 + 60; // inside the keep-alive window
        std::fs::write(
            slot.join("auth.json"),
            format!(
                r#"{{"auth_mode":"chatgpt","last_refresh":"2026-09-01T00:00:00Z",
                   "tokens":{{"id_token":"i","access_token":"{}","refresh_token":"R",
                   "account_id":"acct"}}}}"#,
                jwt(soon)
            ),
        )
        .unwrap();
        std::fs::write(
            store.join("slots.json"),
            serde_json::to_vec(&serde_json::json!([{
                "name": "cx", "id": "cx", "config_dir": slot,
                "adopted": false, "tool": "codex"}]))
            .unwrap(),
        )
        .unwrap();

        // A port nothing answers on: the sweep must still have REACHED the slot,
        // which it reports as a failure naming it. The Claude sweep would find
        // no `.credentials.json` here and report nothing at all.
        std::env::set_var("SWAPDEX_ROOT", root.path());
        std::env::set_var("SWAPDEX_CODEX_OAUTH_URL", "http://127.0.0.1:1/v1/token");
        let paths = Paths::rooted(root.path());
        let report = keep_alive_once(&paths, "codex");
        std::env::remove_var("SWAPDEX_CODEX_OAUTH_URL");
        std::env::remove_var("SWAPDEX_ROOT");

        assert!(
            report.renewed.iter().any(|n| n == "cx")
                || report.failed.iter().any(|(n, _)| n == "cx"),
            "the sweep never reached the codex slot: {report:?}"
        );
    }
}
