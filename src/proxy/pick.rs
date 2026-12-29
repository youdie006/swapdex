//! Which account serves the next request. Two inputs can disagree: the user's
//! pointer (`swapdex use`, or Enter in the TUI) and the proxy's own rotation
//! after an account turned out to be spent. The rule: a pointer that CHANGED
//! since the last request is a fresh human decision and wins; otherwise a
//! rotation stands, so quota pressure does not fight the user and the user is
//! never overridden by a stale automatic choice.

use crate::slots::{PointerGeneration, SlotRecord};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct Chooser {
    last_pointer: Option<(Option<PathBuf>, Option<PointerGeneration>)>,
}

impl Chooser {
    /// The account for this request. `pointer` is the `active-claude` value,
    /// `rotated` the proxy's own current choice (Task 6).
    pub fn choose(
        &mut self,
        pointer: Option<&Path>,
        rotated: Option<&str>,
        slots: &[SlotRecord],
    ) -> Option<SlotRecord> {
        let mut rotated = rotated.map(str::to_string);
        self.choose_observed(pointer, None, &mut rotated, slots)
    }

    /// Request-path choice with the pointer generation and mutable rotation
    /// state that an explicit rewrite is allowed to retire.
    pub(crate) fn choose_observed(
        &mut self,
        pointer: Option<&Path>,
        generation: Option<PointerGeneration>,
        rotated: &mut Option<String>,
        slots: &[SlotRecord],
    ) -> Option<SlotRecord> {
        let now = pointer.map(Path::to_path_buf);
        // A pointer this chooser has never seen counts as new. It used to
        // require a PREVIOUS sighting, so on the first request after a restart
        // an explicit `serve` lost to a rotation left over from before - and
        // went on losing, because the pointer never "changed" again. On a real
        // machine `serving` named one account for half an hour while every turn
        // went to another.
        let observed = (now, generation);
        let changed = self.last_pointer.as_ref() != Some(&observed);
        self.last_pointer = Some(observed);
        let by_pointer = pointer.and_then(|p| slots.iter().find(|r| r.config_dir == p));
        if changed {
            // The pointer generation is an explicit `use`/`serve`, even when
            // its text repeats. It starts a new human choice episode, so an
            // automatic answer remembered from the previous one is stale.
            *rotated = None;
            if let Some(r) = by_pointer {
                return Some(r.clone());
            }
        }
        if let Some(name) = rotated.as_deref() {
            if let Some(r) = slots.iter().find(|r| r.name == name) {
                return Some(r.clone());
            }
        }
        by_pointer.or_else(|| slots.first()).cloned()
    }

    /// Whether this choice was made since the last turn: `serve` or `use` was
    /// run, which is newer than anything on record against the account it names.
    /// Any choice is new to a proxy that has just started.
    pub(crate) fn is_new_choice(
        &self,
        pointer: Option<&Path>,
        generation: &Option<PointerGeneration>,
    ) -> bool {
        self.last_pointer
            .as_ref()
            .is_none_or(|(p, g)| p.as_deref() != pointer || g != generation)
    }

    /// Whether a turn has been served since this proxy started, or since passthrough.
    pub(crate) fn has_seen_a_choice(&self) -> bool {
        self.last_pointer.is_some()
    }

    /// Forget the previous human-choice episode after passthrough is observed.
    pub(crate) fn reset(&mut self) {
        self.last_pointer = None;
    }
}

/// The one-line usage summary: what each account reads, and for the ones that
/// read nothing, why.
///
/// `measured` is (name, rendered value) for accounts with a number - including
/// values carried over from an earlier round. `unread` is (name, reason) for
/// this round's failures. An account in BOTH keeps its number: a failed re-read
/// does not erase what was already known, and printing both made one account
/// appear twice on a line that then contradicted itself.
/// The same information as `usage_line`, one account per line.
///
/// With both windows and both reset times, a single joined line ran past 150
/// characters and stopped being readable - which defeats the point of printing
/// it. `swapdex quota` already lays accounts out this way; the log follows.
pub fn usage_block(
    measured: &[(String, String)],
    unread: &[(String, String)],
    refused: &[(String, String)],
) -> Vec<String> {
    let width = measured
        .iter()
        .map(|(n, _)| n.chars().count())
        .chain(unread.iter().map(|(n, _)| n.chars().count()))
        .max()
        .unwrap_or(0);
    let mut out: Vec<String> = measured
        .iter()
        .map(|(n, v)| {
            // NAME the window that closed. "refusing turns" beside "90% left"
            // is a contradiction the reader has to resolve alone; "refusing
            // turns (overage)" says the block is not about quota at all, which
            // is the difference between looking at the wrong page of a console
            // and the right one.
            let mark = refused
                .iter()
                .find(|(r, _)| r == n)
                .map(|(_, why)| {
                    if why.is_empty() {
                        "  - refusing turns".to_string()
                    } else {
                        format!("  - refusing turns ({why})")
                    }
                })
                .unwrap_or_default();
            // A failed read still has to be said when an old number survives
            // it. Dropping it turned a run of failing reads into the previous
            // numbers with a growing age and no explanation - watched live as
            // ten rounds printing "(read 20m ago)", "(read 22m ago)", "(read
            // 23m ago)" while nothing landed. The number is worth keeping; the
            // silence about why it is not moving is not.
            let stalled = unread
                .iter()
                .find(|(u, _)| u == n)
                .map(|(_, why)| format!("  - not refreshed: {why}"))
                .unwrap_or_default();
            format!("{n:width$}  {v}{mark}{stalled}")
        })
        .collect();
    out.sort();
    let mut rest: Vec<String> = unread
        .iter()
        .filter(|(n, _)| !measured.iter().any(|(m, _)| m == n))
        .map(|(n, why)| format!("{n:width$}  ({why})"))
        .collect();
    rest.sort();
    out.extend(rest);
    // A bare "usage:" header with no rows under it is what a reader sees both
    // when no reading has landed yet and when the whole thing has broken. Those
    // are not the same news, and the log that showed only the header is what
    // made a real outage take an hour to name.
    if out.is_empty() {
        return vec!["nothing read yet".to_string()];
    }
    out
}

/// One account's reading as the log shows it: its windows, and how old the
/// reading is once it stops being current.
pub struct Shown {
    pub name: String,
    pub value: String,
    pub age: Option<String>,
}

/// How long the usage block may stay unsaid while nothing in it changes.
const SAY_USAGE_AGAIN: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// The usage block as last logged.
#[derive(Default)]
pub struct UsageLog {
    said: Option<(std::time::Instant, Vec<String>)>,
}

impl UsageLog {
    /// The block to log for this round, or `None` when it would say what the
    /// last one did. Ages and waits move every round, so they are not a change;
    /// an hour without one says the block again, ages included.
    pub fn lines(
        &mut self,
        measured: &[Shown],
        unread: &[(String, String)],
        refused: &[(String, String)],
        now: std::time::Instant,
    ) -> Option<Vec<String>> {
        let block = |aged: bool, unread: &[(String, String)]| {
            let shown: Vec<(String, String)> = measured
                .iter()
                .map(|m| match m.age.as_ref().filter(|_| aged) {
                    Some(age) => (m.name.clone(), format!("{} ({age})", m.value)),
                    None => (m.name.clone(), m.value.clone()),
                })
                .collect();
            usage_block(&shown, unread, refused)
        };
        let still: Vec<(String, String)> = unread
            .iter()
            .map(|(n, why)| {
                let why = why
                    .split_once(crate::long_token::NEXT_TRY)
                    .map_or(why.as_str(), |(why, _)| why);
                (n.clone(), why.to_string())
            })
            .collect();
        let says = block(false, &still);
        if self
            .said
            .as_ref()
            .is_some_and(|(at, last)| *last == says && now.duration_since(*at) < SAY_USAGE_AGAIN)
        {
            return None;
        }
        self.said = Some((now, says));
        Some(block(true, unread))
    }
}

pub fn usage_line(
    measured: &[(String, String)],
    unread: &[(String, String)],
    refused: &[String],
) -> String {
    // (kept name-only: this form is the "nothing readable" fallback, where no
    // account has a reading for a window name to hang off)
    // A percentage is what an account's WINDOWS say; whether it will actually
    // take a turn is what its last answer said. Those can disagree - an account
    // reading 0% whose overage is spent refuses every turn - and printing only
    // the percentage promises a reserve that is not there.
    let mut parts: Vec<String> = measured
        .iter()
        .map(|(n, v)| {
            if refused.iter().any(|r| r == n) {
                format!("{n} {v} but refusing turns")
            } else {
                format!("{n} {v}")
            }
        })
        .collect();
    parts.sort();
    let mut rest: Vec<String> = unread
        .iter()
        .filter(|(n, _)| !measured.iter().any(|(m, _)| m == n))
        .map(|(n, why)| format!("{n} ({why})"))
        .collect();
    rest.sort();
    parts.extend(rest);
    parts.join(", ")
}

/// Why there is nowhere left to send this turn.
///
/// A selection filter can also decline a move because an account is paused or
/// offers too little extra headroom, without being past the threshold.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Corner {
    /// Every account measured at or past the configured threshold.
    PastThreshold,
    /// No automatic alternative qualified; this does not establish a refusal.
    NoEligibleAlternative,
}

impl Corner {
    pub fn describe(self) -> &'static str {
        match self {
            Self::PastThreshold => "every account is past the threshold",
            Self::NoEligibleAlternative => "no eligible alternative account",
        }
    }
}

/// Why no other account could take this turn.
///
/// The rotation filter rejects an account for six different reasons - disabled,
/// sidelined by a refusal, out of quota, past the threshold, no readable token,
/// or not far enough below to be worth the move - and every one of them used to
/// be reported as "past the threshold", then as "refusing turns". Measurements
/// alone cannot establish a refusal: a paused or marginally roomier account
/// may be perfectly healthy.
///
/// `over` is one entry per OTHER account: whether it is above the threshold.
/// Missing measurements remain `None`; they cannot establish that all accounts
/// are above the line.
pub fn why_no_move(over: &[Option<bool>]) -> Corner {
    if !over.is_empty() && over.iter().all(|b| *b == Some(true)) {
        Corner::PastThreshold
    } else {
        Corner::NoEligibleAlternative
    }
}

/// Is this redirection worth saying out loud again?
///
/// The account a `serve` pointer names can be benched, and then every turn is
/// redirected to the same place - so the same sentence printed on every turn
/// for as long as the bench lasted. A line repeated that often stops being read,
/// and it buries the ones that matter.
///
/// It is said once per episode: when a model's turns go somewhere new, or after a turn
/// that was not redirected at all (the situation ended and has now come back). `memo`
/// carries that state between turns.
///
/// `Some(true)`: say it of this model only, because those of another go elsewhere.
pub fn announce_bench(
    memo: &mut Option<BenchNote>,
    from: &str,
    model: &str,
    to: &str,
) -> Option<bool> {
    let note = memo.get_or_insert_with(BenchNote::default);
    if note.from != from {
        *note = BenchNote {
            from: from.to_string(),
            ..BenchNote::default()
        };
    }
    let known = note.to.values().any(|said| said == to);
    note.to.insert(model.to_string(), to.to_string());
    (!known).then(|| note.to.values().any(|other| other != to))
}

/// The redirections of one account that have been announced: where, by the model.
#[derive(Default)]
pub struct BenchNote {
    from: String,
    to: std::collections::BTreeMap<String, String>,
}

/// Should this account be labelled as able to serve past its windows?
///
/// The usage endpoint answers from `extra_usage.is_enabled` and
/// `spend_limit_reached`, and it carries no BALANCE - so an organisation whose
/// pre-purchased credits have run to zero still reports enabled and under its
/// cap. The account then read `(on credits)` on the same line that said it was
/// refusing turns: one half promising a way through, the other half reporting
/// that there is none.
///
/// An observed refusal wins. The endpoint describes a setting; the refusal is
/// what actually happened to a request.
/// Where to continue a conversation that has run out of room here.
///
/// The account with the MOST left, and never the one you are already on - a
/// handoff to yourself is not a handoff. Unmeasured accounts are skipped: one
/// nobody has read might be full or might be spent, and picking it would trade
/// a known wall for an unknown one.
///
/// `usage` is (name, worst-window percent USED). `None` when there is nowhere
/// better to go, which the caller reports rather than pretending it moved.
pub fn handoff_target(usage: &[(String, f64)], current: &str) -> Option<String> {
    usage
        .iter()
        .filter(|(n, _)| n != current)
        .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(n, _)| n.clone())
}

/// Is this account refusing turns right now?
///
/// Decided from the stamps rather than from the response headers, because the
/// commonest refusal on this API - a 429 - carries no
/// `anthropic-ratelimit-unified-*` headers and sidelines nothing, so both of the
/// other witnesses miss it entirely.
///
/// It lapses like the window it came from: one 429 must not mark an account as
/// refusing for the life of the proxy. And a turn that went through since
/// settles it, however recent the refusal - the account is plainly serving.
/// How long to hold a turn when every account is spent, if at all.
///
/// The turn died with a 429 and an unattended run ended there - even though the
/// windows carry their own reset times, so the proxy knew exactly how long the
/// wall lasted. Holding until the EARLIEST reset lets an overnight run finish
/// on its own instead of stopping at the first wall.
///
/// `max_secs` is the ceiling and doubles as the switch: 0 means never hold. A
/// wait longer than the ceiling is refused rather than shortened, because
/// waking early would just meet the same wall.
pub fn hold_for(resets: &[Option<i64>], now: i64, max_secs: i64) -> Option<std::time::Duration> {
    if max_secs <= 0 {
        return None;
    }
    let soonest = resets.iter().flatten().copied().min()?;
    let wait = soonest - now;
    (wait > 0 && wait <= max_secs).then(|| std::time::Duration::from_secs(wait as u64))
}

/// Does a recorded refusal still say anything about this account?
///
/// A refusal belongs to the CREDENTIAL that earned it. `currently_refusing`
/// retires one two ways - enough time passing, or a later success - and neither
/// covers the thing that actually resolves a 401 or 403: the token being
/// refreshed. The old refusal outlived the credential it was about, so a
/// freshly re-authorized account went on being skipped for a reason that no
/// longer existed, until the lapse timer happened to run out.
///
/// `replaced` is when this account's credential was last written.
pub fn refusal_survives(
    last_refusal: Option<i64>,
    last_ok: Option<i64>,
    replaced: Option<i64>,
) -> bool {
    let Some(bad) = last_refusal else {
        return false;
    };
    if last_ok.is_some_and(|good| good > bad) {
        return false;
    }
    // A credential written AFTER the refusal is a different credential; the
    // refusal is not about it. Written before, and the refusal is about this
    // one and stands.
    replaced.is_none_or(|at| at <= bad)
}

pub fn currently_refusing(
    last_refusal: Option<i64>,
    last_ok: Option<i64>,
    now: i64,
    lapse_after: i64,
) -> bool {
    let Some(bad) = last_refusal else {
        return false;
    };
    if now - bad > lapse_after {
        return false;
    }
    last_ok.is_none_or(|good| good < bad)
}

/// Which accounts are known to be refusing, and why.
///
/// Two things know it, and they know different amounts. A response's
/// `anthropic-ratelimit-unified-*-status: rejected` names the WINDOW that
/// closed, which is what separates "out of quota" from "blocked for some other
/// reason". The sideline set only knows that a turn was refused.
///
/// Reading only the first missed almost every refusal in practice: a 429 from
/// this API carries no `anthropic-ratelimit-unified-*` headers at all, so an
/// account that had just refused three turns in a row still printed
/// "(on credits)" - offering a way through that had already been tried and
/// failed.
///
/// `by_headers` wins where both know: a named window beats a bare refusal.
pub fn refusing(
    names: &[String],
    by_headers: &[(String, String)],
    sidelined: &[String],
) -> Vec<(String, String)> {
    names
        .iter()
        .filter_map(|n| {
            by_headers
                .iter()
                .find(|(h, _)| h == n)
                .map(|(_, why)| (n.clone(), why.clone()))
                .or_else(|| sidelined.contains(n).then(|| (n.clone(), String::new())))
        })
        .collect()
}

/// Is "(on credits)" still an honest thing to say about this account?
///
/// The credits reading comes from the usage ENDPOINT - extra usage enabled and
/// under its cap - while the refusals come from turns that were actually tried.
/// When they disagree the turns win, and they go on winning until one succeeds.
///
/// A refusal record lapses on purpose: a rate limit is a window, not a verdict.
/// But letting the LABEL come back with it produced a flicker on a real
/// machine: the same account read "refusing turns", then "(on credits)", then
/// "refusing turns" again within a few minutes, and in the middle of that it
/// promised a way through that had already been tried and refused.
///
/// Times are unix seconds. `None` for either means it has never happened.
pub fn still_offering_credits(
    on_credits: bool,
    five_h: Option<f64>,
    seven_d: Option<f64>,
    last_refusal: Option<i64>,
    last_ok: Option<i64>,
) -> bool {
    if !on_credits {
        return false;
    }
    // Credits only matter once a window is actually spent. An account with 88%
    // of both windows left is serving on its plan, and saying "(on credits)"
    // beside that reads as an account in trouble - or as a bill being run up -
    // when neither is happening. What the endpoint reports is that extra usage
    // is ENABLED, which is a setting, not a state.
    if !credits_are_load_bearing(five_h, seven_d) {
        return false;
    }
    match (last_refusal, last_ok) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(bad), Some(good)) => good >= bad,
    }
}

/// A window this full is spent for the purpose of the credits label - the last
/// percent is not worth arguing about, and a reading taken a moment ago will
/// have moved.
const SPENT: f64 = 99.0;

/// Are credits carrying this account, or merely switched on?
///
/// They are load-bearing only once a window is spent. Until then the account is
/// serving on its plan and credits have not been touched.
pub fn credits_are_load_bearing(five_h: Option<f64>, seven_d: Option<f64>) -> bool {
    [five_h, seven_d]
        .into_iter()
        .flatten()
        .any(|used| used >= SPENT)
}

pub fn credits_note(on_credits: bool, refused: bool) -> &'static str {
    if on_credits && !refused {
        " (on credits)"
    } else {
        ""
    }
}

/// One window as it should READ: how much is left, said in words.
///
/// swapdex speaks one language about quota - what is LEFT. The dashboard gauge
/// says `62% left` and `swapdex quota` says `39% left`, but this line printed
/// the percentage USED with no word, so `5h 0%` meant a full window while
/// looking exactly like an empty one. One tool cannot hold two conventions and
/// expect either to be trusted.
///
/// `used_pct` is what the endpoint reports; the conversion happens here, at the
/// edge, so every decision inside still reasons about usage.
/// How long ago a reading was taken, when that is long enough to matter.
///
/// A reading is a measurement with a time on it. An account showed "5h 100%
/// left" while it was in fact spent - the number had been read before the
/// window filled, and nothing on the line said so. The headers refusing the
/// turn were right the whole time; the percentage beside them was what looked
/// wrong. Dropping the time is what turns a stale number into a false one.
///
/// `None` under five minutes: a fresh reading needs no apology, and a note on
/// every line would be noise that teaches the reader to skip it.
pub fn reading_age_note(age_secs: u64) -> Option<String> {
    if age_secs < 300 {
        return None;
    }
    let m = age_secs / 60;
    Some(if m < 60 {
        format!("read {m}m ago")
    } else {
        format!("read {}h{}m ago", m / 60, m % 60)
    })
}

pub fn window_left(label: &str, used_pct: f64, resets: Option<String>) -> String {
    let left = (100.0 - used_pct).clamp(0.0, 100.0);
    match resets {
        Some(r) => format!("{label} {left:.0}% left, resets {r}"),
        None => format!("{label} {left:.0}% left"),
    }
}

/// A reset time as a CLOCK, for output that is written once and read later.
///
/// The dashboard counts down because it redraws; a log line does not. A
/// countdown printed into a file is right for one second and overstates the
/// wait by however long ago it was written, so what goes here is the time
/// itself. Same-day stays bare (`3pm`); anything further carries its day, which
/// is the one convention every tool surveyed arrived at independently.
///
/// `at` and `now` are unix seconds; `tz_offset` is the local offset in seconds.
pub fn reset_clock(at: i64, now: i64, tz_offset: i64) -> String {
    if at <= now {
        return "now".into();
    }
    clock_at(at, now, tz_offset)
}

/// Any instant as `reset_clock` writes one, past or future: bare on the same
/// day, with its weekday otherwise.
pub fn clock_at(at: i64, now: i64, tz_offset: i64) -> String {
    // Up to the minute, not down: the endpoint gives the same reset as 06:59:59
    // on one read and 07:00:00 on the next, and a time shown should be one by
    // which the window has reset.
    let at = (at + 59).div_euclid(60) * 60;
    let l = at + tz_offset;
    let (h24, mins) = ((l % 86400) / 3600, (l % 3600) / 60);
    let ampm = if h24 < 12 { "am" } else { "pm" };
    let h12 = match h24 % 12 {
        0 => 12,
        h => h,
    };
    // Minutes are ALWAYS shown, even on the hour. Dropping them reads the way a
    // person speaks - "3pm" - but these sit in a column, and a three-character
    // time beside a six-character one leaves a hole the eye reads as a broken
    // layout. Speaking naturally is not worth a column that looks wrong.
    let time = format!("{h12}:{mins:02}{ampm}");
    if (at - now).abs() < 86400 && l.div_euclid(86400) == (now + tz_offset).div_euclid(86400) {
        return time;
    }
    const DAY: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    format!("{} {time}", DAY[((l / 86400) % 7) as usize])
}

/// The account identities already ruled out this turn.
///
/// Everything else here keys off a slot NAME, but a rate limit belongs to the
/// ACCOUNT - and one account can sit in two slots. One real store has exactly that:
/// `~/.claude` and `~/.claude-company` are both `8dd1a9aa-...`. Handing the next
/// turn from one to the other looks like a rotation and buys nothing, because
/// the wall it just hit is the same wall.
///
/// `named` is (slot name, that slot's account uuid). A slot whose uuid cannot be
/// read contributes nothing: unknown is not the same as spent, and excluding on
/// a blank would rule out every account at once.
pub fn burned_uuids(named: &[(String, Option<String>)], ruled_out: &[String]) -> Vec<String> {
    let mut out: Vec<String> = named
        .iter()
        .filter(|(name, _)| ruled_out.iter().any(|r| r == name))
        .filter_map(|(_, uuid)| uuid.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// One candidate, reduced to the facts the choice actually turns on.
#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    pub name: String,
    /// The account this slot holds, when it can be read.
    pub uuid: Option<String>,
    /// Ruled out by name already: tried this turn, known spent, benched, or
    /// disabled by the user.
    pub ruled_out: bool,
    /// Has a login that could serve.
    pub usable: bool,
}

/// The next slot that can serve, with the identity rule applied.
///
/// Pure so the identity rule is actually exercised. The version of this that
/// lived inline was covered only by a test of its helper, and removing the rule
/// from the caller broke nothing - the same way a fix shipped three times in one
/// day changed nothing anyone could see.
pub fn next_usable(candidates: &[Candidate]) -> Option<&Candidate> {
    all_usable(candidates).next()
}

/// Every slot that can serve, in the order given.
pub fn all_usable(candidates: &[Candidate]) -> impl Iterator<Item = &Candidate> {
    let ruled_out: Vec<String> = candidates
        .iter()
        .filter(|c| c.ruled_out)
        .map(|c| c.name.clone())
        .collect();
    let named: Vec<(String, Option<String>)> = candidates
        .iter()
        .map(|c| (c.name.clone(), c.uuid.clone()))
        .collect();
    let burned = burned_uuids(&named, &ruled_out);
    candidates.iter().filter(move |c| {
        !c.ruled_out
            && c.usable
            && !c
                .uuid
                .as_deref()
                .is_some_and(|u| burned.iter().any(|b| b == u))
    })
}

/// What is on record against an account taking a turn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standing {
    #[default]
    Open,
    /// It refused another model without a reason.
    Doubted,
    /// It serves past a closed window, from extra usage, which costs money.
    Extra,
    /// It refused this model without a reason, and without being asked twice.
    Unexplained,
    Refused,
}

/// One account, as one turn finds it.
#[derive(Clone, Debug, Default)]
pub struct Entrant {
    pub name: String,
    pub uuid: Option<String>,
    /// It takes nothing now, whatever is asked: paused, or no login that works.
    pub out: bool,
    /// What stands against it for the model the client asked for, and for the
    /// cheaper one the user allows instead.
    pub asked: Standing,
    pub cheaper: Standing,
    /// Past the threshold.
    pub full: bool,
    /// Only when nobody else can take the turn.
    pub last: bool,
}

/// One way to get a turn served.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Way {
    pub cheaper: bool,
    at_worst: Standing,
    below_the_threshold: bool,
}

impl Way {
    pub fn is_open_to(&self, e: &Entrant) -> bool {
        let standing = if self.cheaper { e.cheaper } else { e.asked };
        !e.out && standing <= self.at_worst && !(self.below_the_threshold && e.full)
    }
}

/// The ways, best first: the model that was asked for wherever it can be had, the
/// cheaper one if the user allows it, and only then failure. Past the threshold an
/// account keeps what it has left if there is a cheaper model to go on with.
pub fn ways(may_ask_cheaper: bool) -> Vec<Way> {
    use Standing::{Doubted, Extra, Open, Unexplained};
    let way = |cheaper, at_worst, below_the_threshold| Way {
        cheaper,
        at_worst,
        below_the_threshold,
    };
    let included_first = [Open, Doubted, Extra];
    let mut ways: Vec<Way> = included_first
        .map(|worst| way(false, worst, may_ask_cheaper))
        .into();
    if may_ask_cheaper {
        ways.extend([Open, Doubted].map(|worst| way(true, worst, false)));
        ways.extend(included_first.map(|worst| way(false, worst, false)));
        ways.push(way(true, Unexplained, false));
    }
    ways.push(way(false, Unexplained, false));
    ways
}

/// Is this account too full to start a turn on? A window at or past `threshold`
/// (a fraction, so 0.98 is 98%) is treated as gone: the next turn would very
/// likely be the one that hits the wall, and stepping across BEFORE that keeps a
/// conversation from ever seeing a refusal.
///
/// `None` for either window means "not measured", never "empty" - an unmeasured
/// account must not be skipped on a guess.
pub fn over_threshold(five_h: Option<f64>, seven_d: Option<f64>, threshold: f64) -> bool {
    let limit = (threshold * 100.0).clamp(0.0, 100.0);
    [five_h, seven_d].into_iter().flatten().any(|p| p >= limit)
}

/// The same, told whether the account can keep serving past its windows.
///
/// Credits do NOT keep a full account in front. They cost money, and the whole
/// point of stepping off at a threshold is to reach for an account that still
/// has free room. Blocking the step meant swapdex burned credits on a capped
/// account while another sat idle with quota to spare - so the flag no longer
/// suppresses the threshold.
///
/// Where credits DO matter is the fallback: when nothing else is below the
/// threshold, the proxy stays put, and an account with credits can still serve
/// that turn. That path needs no flag - it is what "no better account, stay
/// here" already does.
pub fn over_threshold_with(
    five_h: Option<f64>,
    seven_d: Option<f64>,
    threshold: f64,
    _credits_available: bool,
) -> bool {
    over_threshold(five_h, seven_d, threshold)
}

/// How much room an account has left: the worst of its measured windows, so an
/// account with a spent 7d is not called roomy because its 5h happens to be
/// fresh. `None` when nothing about it has been measured.
pub fn headroom(five_h: Option<f64>, seven_d: Option<f64>) -> Option<f64> {
    let worst = [five_h, seven_d]
        .into_iter()
        .flatten()
        .fold(f64::NAN, f64::max);
    worst.is_finite().then(|| (100.0 - worst).clamp(0.0, 100.0))
}

/// Order candidates by room left, most first. An explicit rank still wins - the
/// user saying "prefer this one" outranks a percentage - and unmeasured accounts
/// come after measured ones rather than being assumed empty or assumed free.
pub fn by_headroom<'a, T>(
    items: &mut [T],
    rank: impl Fn(&T) -> usize,
    room: impl Fn(&T) -> Option<f64>,
) where
    T: 'a,
{
    items.sort_by(|a, b| {
        rank(a).cmp(&rank(b)).then_with(|| {
            match (room(a), room(b)) {
                (Some(x), Some(y)) => y.total_cmp(&x), // more room first
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            }
        })
    });
}
#[cfg(test)]
mod usage_block_tests {
    use super::*;

    fn p(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    /// One account per line, names aligned, and the same rules the single line
    /// had: a number survives a failed re-read, and nothing is named twice.
    #[test]
    fn each_account_gets_its_own_line() {
        let out = usage_block(
            &p(&[
                ("bureau", "5h 61% resets 1:47pm · 7d 27% resets Tue 9am"),
                ("rnd", "5h 0% · 7d 6% resets Sun 5pm"),
            ]),
            &p(&[("personal", "no saved token"), ("bureau", "throttled")]),
            &[],
        );
        assert_eq!(out.len(), 3, "one line each, bureau not repeated: {out:?}");
        assert!(out[0].starts_with("bureau"), "{out:?}");
        assert!(
            out.iter().any(|l| l.contains("(no saved token)")),
            "{out:?}"
        );
        // Names line up, so the values form a column. Measured from where the
        // VALUE starts, not from the first double space - that one lands right
        // after each name and differs by name length even when the layout is
        // perfect, which is what the first version of this check got wrong.
        let starts: Vec<usize> = out
            .iter()
            .map(|l| {
                let name_end = l.find(' ').expect("name then padding");
                name_end + (l[name_end..].len() - l[name_end..].trim_start().len())
            })
            .collect();
        assert!(
            starts.windows(2).all(|w| w[0] == w[1]),
            "values form a column: {starts:?} in {out:?}"
        );
    }

    /// "refusing turns" beside "90% left" is a contradiction the reader has to
    /// resolve alone. The response names the window that closed, so the line
    /// says which one: an account blocked on overage is not an account out of
    /// quota, and the two send you to different places to fix it.
    #[test]
    fn a_refusing_account_names_the_window_that_closed() {
        let out = usage_block(
            &p(&[("rnd", "5h 96% left · 7d 90% left")]),
            &[],
            &p(&[("rnd", "overage")]),
        );
        assert!(out[0].contains("refusing turns"), "{out:?}");
        assert!(
            out[0].contains("overage"),
            "it says WHICH window, not just that one closed: {out:?}"
        );
    }

    /// Nothing named (an older response, or a refusal with no window headers):
    /// the bare statement rather than an empty parenthesis.
    #[test]
    fn a_refusal_with_no_window_named_still_reads_cleanly() {
        let out = usage_block(&p(&[("rnd", "5h 0% left")]), &[], &p(&[("rnd", "")]));
        assert!(out[0].contains("refusing turns"), "{out:?}");
        assert!(!out[0].contains("()"), "no empty parenthesis: {out:?}");
    }
}

#[cfg(test)]
mod announce_bench_tests {
    use super::*;

    /// A `serve` pointer naming a benched account redirects every turn, and the
    /// same sentence printed on every one of them. Said once instead.
    #[test]
    fn the_same_redirection_is_announced_once() {
        let mut memo = None;
        assert!(
            announce_bench(&mut memo, "rnd", "m", "bureau").is_some(),
            "first time, say it"
        );
        assert!(
            announce_bench(&mut memo, "rnd", "m", "bureau").is_none(),
            "same again, stay quiet"
        );
        assert!(announce_bench(&mut memo, "rnd", "m", "bureau").is_none());
    }

    /// A different destination is a different fact.
    #[test]
    fn a_new_destination_is_announced() {
        let mut memo = None;
        announce_bench(&mut memo, "rnd", "m", "bureau");
        assert!(announce_bench(&mut memo, "rnd", "m", "personal").is_some());
        assert!(announce_bench(&mut memo, "personal", "m", "bureau").is_some());
    }

    /// Once a turn goes through without redirection the episode is over, so its
    /// return is news again - otherwise a bench that came and went would be
    /// announced only the very first time it ever happened.
    #[test]
    fn the_episode_ending_makes_the_next_one_news() {
        let mut memo = None;
        announce_bench(&mut memo, "rnd", "m", "bureau");
        memo = None;
        assert!(announce_bench(&mut memo, "rnd", "m", "bureau").is_some());
    }
}

#[cfg(test)]
mod credits_note_tests {
    use super::*;

    /// The usage endpoint has no balance field, so an organisation out of
    /// pre-purchased credits still reports extra usage enabled and under its
    /// cap. A real account then printed "(on credits)" on the same line as
    /// "refusing turns (overage)" - one half promising what the other half had
    /// just disproved.
    #[test]
    fn an_account_observed_refusing_is_not_labelled_as_having_credits() {
        assert_eq!(credits_note(true, false), " (on credits)");
        assert_eq!(
            credits_note(true, true),
            "",
            "a refusal that happened outranks a setting that says it should not have"
        );
        assert_eq!(credits_note(false, false), "");
        assert_eq!(credits_note(false, true), "");
    }
}

#[cfg(test)]
mod window_left_tests {
    use super::*;

    /// The line printed the percentage USED with no word while every other
    /// surface said what was LEFT, so "5h 0%" meant a full window and read as
    /// an empty one. Its reader took it exactly that way.
    #[test]
    fn a_window_reports_what_is_left_not_what_is_used() {
        assert_eq!(window_left("5h", 0.0, None), "5h 100% left");
        assert_eq!(window_left("7d", 30.0, None), "7d 70% left");
        assert_eq!(window_left("5h", 100.0, None), "5h 0% left");
    }

    #[test]
    fn the_reset_rides_along_when_there_is_one() {
        let s = window_left("5h", 61.0, Some("1:47pm".into()));
        assert_eq!(s, "5h 39% left, resets 1:47pm");
    }

    /// A reading outside 0..100 (a rounding artefact from the endpoint) must not
    /// print a negative allowance.
    #[test]
    fn a_reading_past_the_ends_is_clamped() {
        assert_eq!(window_left("5h", 105.0, None), "5h 0% left");
        assert_eq!(window_left("5h", -3.0, None), "5h 100% left");
    }
}

#[cfg(test)]
mod reset_clock_tests {
    use super::*;

    /// A log line is read after it is written, so it carries the time rather
    /// than a countdown that decays into a lie the moment it is printed.
    #[test]
    fn a_same_day_reset_is_just_the_time() {
        // 1970-01-01 00:00 UTC + 15h = 3pm, still the same day.
        assert_eq!(reset_clock(15 * 3600, 9 * 3600, 0), "3:00pm");
        assert_eq!(reset_clock(15 * 3600 + 30 * 60, 9 * 3600, 0), "3:30pm");
        assert_eq!(reset_clock(9 * 3600, 8 * 3600, 0), "9:00am");
        // On the hour and not: the same width, so a column of them lines up.
        assert_eq!(
            reset_clock(15 * 3600, 9 * 3600, 0).len(),
            reset_clock(15 * 3600 + 30 * 60, 9 * 3600, 0).len(),
            "an on-the-hour time is no shorter than any other"
        );
    }

    /// Past due says so rather than printing a time that already went by.
    #[test]
    fn a_reset_already_past_reads_as_now() {
        assert_eq!(reset_clock(100, 100, 0), "now");
        assert_eq!(reset_clock(50, 100, 0), "now");
    }

    /// Beyond today it carries the day - the one convention every surveyed tool
    /// reinvented, because "3pm" three days out is a trap.
    #[test]
    fn a_reset_on_another_day_carries_the_day() {
        let out = reset_clock(3 * 86400 + 15 * 3600, 9 * 3600, 0);
        assert!(out.contains("3:00pm"), "{out}");
        assert!(out.len() > "3:00pm".len(), "it names the day too: {out}");
    }

    /// The usage endpoint gives one reset as 06:59:59 on one read and 07:00:00
    /// on the next, so `quota` showed an account's 7d and Fable windows, which
    /// reset together, as "Mon 3:59pm" and "Mon 4:00pm", and the proxy's log
    /// changed between the two every few minutes.
    #[test]
    fn a_reset_a_second_short_of_the_minute_reads_as_that_minute() {
        assert_eq!(reset_clock(15 * 3600 - 1, 9 * 3600, 0), "3:00pm");
        // Never a minute before the reset: by the time shown, it has happened.
        assert_eq!(reset_clock(15 * 3600 + 1, 9 * 3600, 0), "3:01pm");
        // Including across midnight, where the day changes with it.
        assert_eq!(
            reset_clock(4 * 86400 - 1, 9 * 3600, 0),
            reset_clock(4 * 86400, 9 * 3600, 0)
        );
    }
}

#[cfg(test)]
mod usage_line_tests {
    use super::*;

    fn p(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    /// The finding that prompted this: rnd measured 0% and was printed as a
    /// fresh reserve, two lines below its own answers saying its overage was
    /// spent. The threshold handed it the session, it refused twice, and the
    /// session came straight back - while the line still said 0%.
    #[test]
    fn an_account_that_is_refusing_turns_does_not_read_as_a_reserve() {
        let line = usage_line(&p(&[("rnd", "0% (on credits)")]), &[], &["rnd".to_string()]);
        assert!(line.contains("refusing"), "{line}");
        assert!(
            line.contains("0%"),
            "the measurement is still shown: {line}"
        );
    }

    /// The line that gave this away: bureau had a number carried over AND a
    /// throttled re-read this round, so it was printed twice - a single line
    /// claiming an account was both 89% and unreadable.
    #[test]
    fn an_account_with_a_number_is_never_also_listed_as_unread() {
        let line = usage_line(
            &p(&[("bureau", "89% (on credits)")]),
            &p(&[
                ("bureau", "usage endpoint throttled"),
                ("rnd", "usage endpoint throttled"),
            ]),
            &[],
        );
        assert_eq!(
            line,
            "bureau 89% (on credits), rnd (usage endpoint throttled)"
        );
        assert_eq!(line.matches("bureau").count(), 1, "named once: {line}");
    }

    /// A failed re-read must not erase a number that was already known - that is
    /// what makes the threshold keep working across a throttled round.
    #[test]
    fn a_failed_reread_keeps_the_number_it_already_had() {
        let line = usage_line(
            &p(&[("a", "50%")]),
            &p(&[("a", "usage endpoint throttled")]),
            &[],
        );
        assert_eq!(line, "a 50%");
    }

    #[test]
    fn accounts_with_no_number_are_named_with_their_reason() {
        let line = usage_line(
            &p(&[]),
            &p(&[("b", "no saved token"), ("a", "throttled")]),
            &[],
        );
        assert_eq!(line, "a (throttled), b (no saved token)");
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    fn named() -> Vec<(String, Option<String>)> {
        vec![
            ("bureau".into(), Some("8dd1a9aa".into())),
            ("bureau-slot".into(), Some("8dd1a9aa".into())),
            ("rnd".into(), Some("202743db".into())),
        ]
    }

    /// The real shape of one real store: two slots, one account. Once one has hit the
    /// wall, the other is behind the same wall.
    #[test]
    fn one_account_in_two_slots_is_burned_once_either_is() {
        let burned = burned_uuids(&named(), &["bureau".to_string()]);
        assert_eq!(burned, vec!["8dd1a9aa"], "its twin is ruled out too");
        assert!(
            !burned.contains(&"202743db".to_string()),
            "a genuinely different account is untouched"
        );
    }

    /// A uuid that cannot be read must not rule anything out - excluding on a
    /// blank would burn every account whose identity is merely unknown.
    #[test]
    fn an_unreadable_identity_rules_nothing_out() {
        let named = vec![("a".to_string(), None), ("b".to_string(), None)];
        assert!(burned_uuids(&named, &["a".to_string()]).is_empty());
    }

    fn c(name: &str, uuid: Option<&str>, ruled_out: bool) -> Candidate {
        Candidate {
            name: name.into(),
            uuid: uuid.map(str::to_string),
            ruled_out,
            usable: true,
        }
    }

    /// The whole point, end to end: bureau just hit the wall, and bureau-slot is
    /// the SAME login in another directory. The turn must go to rnd.
    #[test]
    fn a_spent_account_does_not_hand_the_turn_to_its_own_twin() {
        let list = [
            c("bureau", Some("8dd1a9aa"), true),
            c("bureau-slot", Some("8dd1a9aa"), false),
            c("rnd", Some("202743db"), false),
        ];
        assert_eq!(
            next_usable(&list).map(|c| c.name.as_str()),
            Some("rnd"),
            "the twin is behind the same wall"
        );
    }

    /// With no twin in the list, nothing changes about the ordinary case.
    #[test]
    fn an_ordinary_failover_still_moves_to_the_next_account() {
        let list = [c("a", Some("u-a"), true), c("b", Some("u-b"), false)];
        assert_eq!(next_usable(&list).map(|c| c.name.as_str()), Some("b"));
    }

    /// Identity unknown must not exclude: on a store where no uuid can be read,
    fn slot(name: &str, dir: &str) -> SlotRecord {
        SlotRecord {
            name: name.into(),
            id: name.into(),
            config_dir: PathBuf::from(dir),
            adopted: false,
            tool: "claude-code".into(),
        }
    }

    /// The contract the old `rotate_target` held, kept through the function
    /// that actually runs: the first account that is neither the current one
    /// nor spent, and nothing at all when every one of them is spent. That
    /// helper had four tests and no caller - green, and proving nothing about
    /// what the proxy does.
    #[test]
    fn rotation_takes_the_first_account_that_is_neither_current_nor_spent() {
        let c = |name: &str, ruled_out: bool| Candidate {
            name: name.into(),
            uuid: Some(format!("u-{name}")),
            ruled_out,
            usable: true,
        };
        // rnd is the current one and bureau is spent; claude is what is left.
        let list = [c("rnd", true), c("bureau", true), c("claude", false)];
        assert_eq!(
            next_usable(&list).map(|x| x.name.as_str()),
            Some("claude"),
            "the first account that is neither current nor spent"
        );
        // Every account spent: nothing to rotate to, rather than a wrong answer.
        let all = [c("rnd", true), c("bureau", true), c("claude", true)];
        assert!(
            next_usable(&all).is_none(),
            "every account spent -> nothing to rotate to"
        );
    }

    #[test]
    fn headroom_is_the_worst_window_not_the_best() {
        // A spent weekly window means little room, however fresh the 5h is.
        assert_eq!(headroom(Some(2.0), Some(97.0)), Some(3.0));
        assert_eq!(headroom(Some(40.0), None), Some(60.0));
        assert_eq!(headroom(None, None), None, "unmeasured is not empty");
    }

    #[test]
    fn candidates_sort_by_room_with_explicit_rank_winning() {
        // (rank, headroom)
        let mut v = vec![
            ("plenty", usize::MAX, Some(90.0)),
            ("scarce", usize::MAX, Some(5.0)),
            ("unknown", usize::MAX, None),
            ("pinned", 0, Some(1.0)),
        ];
        by_headroom(&mut v, |t| t.1, |t| t.2);
        assert_eq!(
            v.iter().map(|t| t.0).collect::<Vec<_>>(),
            vec!["pinned", "plenty", "scarce", "unknown"],
            "a pinned account first, then most room, unmeasured last"
        );
    }

    #[test]
    fn over_threshold_only_fires_on_a_measured_window() {
        // 98%: at or past it counts as gone.
        assert!(over_threshold(Some(98.0), None, 0.98));
        assert!(over_threshold(Some(99.5), None, 0.98));
        assert!(
            over_threshold(None, Some(100.0), 0.98),
            "either window can trip it"
        );
        assert!(!over_threshold(Some(97.9), Some(50.0), 0.98));
        // Unmeasured is not empty: an account with no reading is left alone.
        assert!(!over_threshold(None, None, 0.98));
        // A threshold of 1.0 means "only when actually full".
        assert!(!over_threshold(Some(99.0), None, 1.0));
        assert!(over_threshold(Some(100.0), None, 1.0));
    }

    #[test]
    fn a_rotation_naming_an_unknown_account_is_ignored() {
        let slots = vec![slot("rnd", "/s/rnd")];
        let mut c = Chooser::default();
        let mut rotated = None;
        c.choose_observed(Some(&PathBuf::from("/s/rnd")), None, &mut rotated, &slots);
        rotated = Some("deleted".to_string());
        assert_eq!(
            c.choose_observed(Some(&PathBuf::from("/s/rnd")), None, &mut rotated, &slots)
                .unwrap()
                .name,
            "rnd",
            "a rotation target removed meanwhile must not strand the request"
        );
    }
}

/// Accounts held out of the rotation after a refusal, and for how long.
///
/// A 401 used to sideline an account for the life of the proxy: two inserts, no
/// removal anywhere. The remedy the proxy itself prints is "sign it in again" -
/// and after doing exactly that the account was still skipped, silently, until
/// the user found and killed a background process they were never told about.
///
/// So the exclusion expires. A dead login costs one failed request per window to
/// re-confirm, which is the price of not stranding an account that has been
/// fixed. An explicit `clear` re-admits one immediately, for when the user says
/// which account they want.
#[derive(Default)]
pub struct Sidelined {
    marks: std::collections::HashMap<String, std::time::Instant>,
}

/// How long a refusal keeps an account out. Long enough that a genuinely dead
/// login is not retried on every turn, short enough that a sign-in taken in the
/// meantime is noticed without anyone restarting anything.
pub const SIDELINE_FOR: std::time::Duration = std::time::Duration::from_secs(600);

impl Sidelined {
    pub fn mark(&mut self, name: &str, now: std::time::Instant) {
        self.marks.insert(name.to_string(), now);
    }

    pub fn contains(&self, name: &str, now: std::time::Instant) -> bool {
        self.marks
            .get(name)
            .is_some_and(|at| now.duration_since(*at) < SIDELINE_FOR)
    }

    /// Put one back in the rotation now - the user named it.
    pub fn clear(&mut self, name: &str) {
        self.marks.remove(name);
    }

    /// How many are currently held out, for "everything is sidelined" checks.
    pub fn active(&self, now: std::time::Instant) -> usize {
        self.marks
            .values()
            .filter(|at| now.duration_since(**at) < SIDELINE_FOR)
            .count()
    }
}

/// Renewals of lapsed logins that failed, and what they say about trying more.
///
/// A refresh token is good once, and a login server in trouble can spend it and
/// still answer with an error. Every idle account has lapsed by the morning, so
/// going from one failed renewal to the next account's is how one outage signs
/// all of them out. Hence:
///
/// - A turn that met the server in trouble renews nobody else.
/// - After that the account to try is one whose token has been at risk already,
///   the one tried longest ago.
/// - When a single account keeps failing, one more is tried: that tells the
///   server's trouble from the account's own.
/// - A renewal that works ends it, and so does time.
#[derive(Clone, Default)]
pub struct Renewals {
    failed: std::collections::HashMap<String, FailedRenewal>,
}

#[derive(Clone, Copy)]
struct FailedRenewal {
    /// The first failure in a row, and the last.
    since: std::time::Instant,
    at: std::time::Instant,
    /// The reason was none of the account's own: no network, or a login server in
    /// trouble. Its token may have been spent all the same.
    trouble: bool,
    /// Refused after such trouble, for a token that had been spent in it.
    after_trouble: bool,
    /// There was no try for more than an hour between two such failures.
    resumed: bool,
}

impl FailedRenewal {
    fn within(&self, time: std::time::Duration, now: std::time::Instant) -> bool {
        now.saturating_duration_since(self.at) < time
    }

    fn counts(&self, now: std::time::Instant) -> bool {
        self.within(
            if self.resumed {
                REMEMBERED
            } else {
                FORGOTTEN_AFTER
            },
            now,
        )
    }
}

/// How long a failed renewal is left alone, and how long a single account has to
/// go on failing before another one is tried.
pub const RENEWAL_PAUSE: std::time::Duration = std::time::Duration::from_secs(120);

/// After that long without a try a failure says nothing any more.
const FORGOTTEN_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);

/// One that has come back after such a time says something for longer. With messages more
/// than an hour apart nobody else would ever be tried.
const REMEMBERED: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

impl Renewals {
    fn record(&self, name: &str, now: std::time::Instant) -> Option<&FailedRenewal> {
        self.failed.get(name).filter(|failed| failed.counts(now))
    }

    /// One from before this proxy was started.
    pub fn recall(&mut self, name: &str, at: std::time::Instant) {
        let failed = FailedRenewal {
            since: at,
            at,
            trouble: true,
            after_trouble: false,
            resumed: false,
        };
        self.failed.insert(name.to_string(), failed);
    }

    /// Whether the turn that tried it may have another account renewed.
    pub fn failed(&mut self, name: &str, trouble: bool, now: std::time::Instant) -> bool {
        let before = self.failed.get(name).copied();
        let since = self.record(name, now).map_or(now, |failed| failed.since);
        let resumed = trouble
            && before.is_some_and(|failed| {
                failed.trouble
                    && failed.within(REMEMBERED, now)
                    && (failed.resumed || !failed.within(FORGOTTEN_AFTER, now))
            });
        // Refused after the server had been in trouble, however long ago: it had
        // spent the token then, and may still be spending them. Requests that overlap
        // share one refusal, and all of them are told the same.
        let after_trouble = !trouble
            && before.is_some_and(|failed| {
                failed.trouble || (failed.after_trouble && failed.within(RENEWAL_PAUSE, now))
            });
        let failed = FailedRenewal {
            since,
            at: now,
            trouble,
            after_trouble,
            resumed,
        };
        self.failed.insert(name.to_string(), failed);
        !trouble && !after_trouble
    }

    pub fn worked(&mut self, name: &str) {
        self.failed
            .retain(|other, failed| other != name && !failed.trouble);
    }

    /// Its login is good.
    pub fn forget(&mut self, name: &str) {
        self.failed.remove(name);
    }

    /// The user wants it tried. That is an answer to what had failed by then.
    pub fn forget_before(&mut self, name: &str, chosen: std::time::Instant) {
        self.failed
            .retain(|other, failed| other != name || failed.at > chosen);
    }

    pub fn is_empty(&self, now: std::time::Instant) -> bool {
        !self.failed.values().any(|failed| failed.counts(now))
    }

    /// Who may be renewed although no turn needs it, best first, of `lapsed`. Nobody within
    /// an hour of trouble with the login server. After that the one whose token has been at
    /// risk already goes first, so that a long outage does not take one login after another.
    pub fn aside<'a>(
        &self,
        lapsed: &[&'a str],
        now: std::time::Instant,
        pause: std::time::Duration,
    ) -> Vec<&'a str> {
        let trouble = |failed: &FailedRenewal| failed.trouble || failed.after_trouble;
        let mut failed = self.failed.values();
        if failed.any(|failed| trouble(failed) && failed.within(FORGOTTEN_AFTER, now)) {
            return Vec::new();
        }
        let before = |name: &str| self.failed.get(name);
        let mut due = lapsed.to_vec();
        due.retain(|name| !before(name).is_some_and(|failed| failed.within(pause, now)));
        due.sort_by_key(|name| {
            !before(name).is_some_and(|failed| trouble(failed) && failed.within(REMEMBERED, now))
        });
        due
    }

    pub fn on_record(&self, name: &str, now: std::time::Instant) -> bool {
        self.record(name, now).is_some()
    }

    /// The same where it comes to picking an account for somebody else's turns. A
    /// failure of its own counts only for the pause there: it may have been signed
    /// in again, and finding out puts no login at risk.
    fn held(
        &self,
        name: &str,
        now: std::time::Instant,
        pause: std::time::Duration,
    ) -> Option<&FailedRenewal> {
        self.record(name, now)
            .filter(|failed| failed.trouble || failed.within(pause, now))
    }

    pub fn is_held(&self, name: &str, now: std::time::Instant, pause: std::time::Duration) -> bool {
        self.held(name, now, pause).is_some()
    }

    /// Whether it is time to try this one again. The caller does: it is not due for
    /// anybody else after that.
    pub fn take_due(
        &mut self,
        name: &str,
        now: std::time::Instant,
        pause: std::time::Duration,
    ) -> bool {
        let due = |failed: &&mut FailedRenewal| !failed.within(pause, now);
        let Some(failed) = self.failed.get_mut(name).filter(due) else {
            return false;
        };
        failed.at = now;
        true
    }

    /// The one to renew for a turn that nobody can take with the login it has,
    /// `lapsed` in the order they would be picked. `None`: better nobody.
    pub fn next<'a>(
        &self,
        lapsed: &[&'a str],
        now: std::time::Instant,
        pause: std::time::Duration,
    ) -> Option<&'a str> {
        let (mut fresh, mut at_risk, mut own) = (None, None, None);
        // No longer held for its failure, but its token has been at risk already.
        let mut risked = None;
        for name in lapsed.iter().copied() {
            let Some(failed) = self.held(name, now, pause) else {
                fresh = fresh.or(Some(name));
                let before = self.failed.get(name);
                if before.is_some_and(|f| f.trouble && f.within(REMEMBERED, now)) {
                    risked = risked.or(Some(name));
                }
                continue;
            };
            let kind = if failed.trouble {
                &mut at_risk
            } else {
                &mut own
            };
            if kind.is_none_or(|(at, _)| failed.at < at) {
                *kind = Some((failed.at, name));
            }
        }
        // One that cannot be asked now, because it is paused or gone, counts only
        // while its failure is news.
        let mut troubles = self.failed.iter().filter(|(name, failed)| {
            let asked = lapsed.contains(&name.as_str());
            failed.trouble && failed.counts(now) && (asked || failed.within(pause, now))
        });
        let one_more = match (troubles.next(), troubles.next()) {
            (None, _) => true,
            (Some((_, one)), None) => {
                fresh = risked.or(fresh);
                one.at.saturating_duration_since(one.since) >= pause
                    || (one.resumed && !one.within(FORGOTTEN_AFTER, now))
            }
            _ => false,
        };
        let last = |tried: Option<(_, &'a str)>| tried.map(|(_, name)| name);
        fresh.filter(|_| one_more).or(last(at_risk)).or(last(own))
    }

    /// Who takes a turn, of the accounts that can: `usable` in the order to pick
    /// from, each with whether its login has lapsed. While the server is in trouble
    /// a login that works goes first. A turn that has somewhere to stay does not
    /// `need` one that has failed just now.
    pub fn choose<'a>(
        &self,
        usable: &[(&'a str, bool)],
        need: bool,
        now: std::time::Instant,
        pause: std::time::Duration,
    ) -> Option<&'a str> {
        let trouble_within = |time| {
            self.failed
                .values()
                .any(|failed| failed.trouble && failed.within(time, now))
        };
        let mut on_record = self.failed.values().filter(|failed| failed.counts(now));
        let in_trouble = on_record.any(|failed| failed.trouble);
        let as_ever = usable
            .iter()
            .find(|(name, lapsed)| !lapsed || !(in_trouble || self.is_held(name, now, pause)));
        if let Some((name, _)) = as_ever {
            return Some(name);
        }
        let own = |name: &&str| self.held(name, now, pause).is_some_and(|f| !f.trouble);
        let lapsed = usable.iter().map(|(name, _)| *name);
        if need {
            self.next(&lapsed.collect::<Vec<_>>(), now, pause)
        } else if trouble_within(pause) {
            None
        } else {
            let lapsed: Vec<&str> = lapsed.filter(|name| !own(name)).collect();
            self.next(&lapsed, now, pause)
        }
    }
}

#[cfg(test)]
mod renewals_tests {
    /// For hours nobody is renewed but the one that was tried first.
    #[test]
    fn a_long_outage_puts_one_login_at_risk() {
        let (start, minute) = (
            std::time::Instant::now(),
            std::time::Duration::from_secs(60),
        );
        let mut renewals = super::Renewals::default();
        let aside = |renewals: &super::Renewals, names: &[&'static str], at: u32| {
            renewals.aside(names, start + minute * at, super::RENEWAL_PAUSE)
        };
        assert_eq!(aside(&renewals, &["b", "c"], 0), ["b", "c"]);
        renewals.failed("b", true, start);
        assert!(aside(&renewals, &["b", "c"], 59).is_empty());
        // `a` has come free in the meantime, and would be asked first.
        assert_eq!(aside(&renewals, &["a", "b", "c"], 61)[0], "b");
        renewals.failed("b", true, start + minute * 61);
        assert!(aside(&renewals, &["a", "b", "c"], 120).is_empty());
        assert_eq!(aside(&renewals, &["a", "b", "c"], 122)[0], "b");
        // Refused then, as the server had spent its token: the next one is not tried at once.
        renewals.failed("b", false, start + minute * 122);
        assert!(aside(&renewals, &["a", "c"], 150).is_empty());
        // One that is refused on its own account keeps nobody else from it.
        let mut renewals = super::Renewals::default();
        renewals.failed("b", false, start);
        assert_eq!(aside(&renewals, &["b", "c"], 1), ["c"]);
        assert_eq!(aside(&renewals, &["b", "c"], 3), ["b", "c"]);
    }

    use super::*;
    use std::time::{Duration, Instant};

    const SECOND: Duration = Duration::from_secs(1);
    const ALL: [&str; 5] = ["a", "b", "c", "d", "e"];

    fn next(r: &Renewals, names: &[&'static str], now: Instant) -> Option<&'static str> {
        r.next(names, now, RENEWAL_PAUSE)
    }

    #[test]
    fn a_turn_that_met_the_server_in_trouble_renews_nobody_else() {
        let t0 = Instant::now();
        let mut r = Renewals::default();
        assert!(!r.failed("a", true, t0));
        // Its token had been spent by that attempt, so the server refuses it now.
        assert!(!r.failed("a", false, t0 + 40 * SECOND));
        // A login that is over for reasons of its own says nothing about the next.
        assert!(r.failed("b", false, t0 + 40 * SECOND));
    }

    #[test]
    fn after_that_the_account_that_failed_is_tried_again() {
        let t0 = Instant::now();
        let mut r = Renewals::default();
        assert_eq!(next(&r, &ALL, t0), Some("a"), "nothing has failed");
        r.failed("b", true, t0);
        for later in [1, 3599] {
            assert_eq!(next(&r, &ALL, t0 + later * SECOND), Some("b"));
        }
    }

    /// The account may have been signed in again, or the page that came instead of
    /// an answer was a one-off. Held against it for good, the chosen account never
    /// got its turns back.
    #[test]
    fn a_failure_is_not_held_against_an_account_for_good() {
        let t0 = Instant::now();
        let mut r = Renewals::default();
        r.failed("a", false, t0);
        let both = [("a", true), ("b", true)];
        for (later, first) in [(0, "b"), (119, "b"), (120, "a")] {
            let now = t0 + later * SECOND;
            assert_eq!(next(&r, &["a", "b"], now), Some(first), "{later}");
            for need in [true, false] {
                let chosen = r.choose(&both, need, now, RENEWAL_PAUSE);
                assert_eq!(chosen, Some(first), "{later}");
            }
        }
        // Trouble lasts longer, and is over some time as well.
        r.failed("a", true, t0);
        assert!(r.on_record("a", t0 + 3599 * SECOND));
        assert!(!r.on_record("a", t0 + 3600 * SECOND));
        assert!(r.is_empty(t0 + 3600 * SECOND));
        assert_eq!(next(&r, &["b", "a"], t0 + 3600 * SECOND), Some("b"));
    }

    /// Paused, removed or refused meanwhile: then it does not hold the others back
    /// for longer than the pause.
    #[test]
    fn an_account_that_cannot_be_asked_again_does_not_block_the_rest() {
        let t0 = Instant::now();
        let mut r = Renewals::default();
        for name in ["d", "e"] {
            r.failed(name, true, t0);
        }
        assert_eq!(next(&r, &["a", "c"], t0 + 119 * SECOND), None);
        assert_eq!(next(&r, &["a", "c"], t0 + 120 * SECOND), Some("a"));
        // Nor does it count as the second one that fails.
        r.failed("a", true, t0 + 130 * SECOND);
        r.failed("a", true, t0 + 250 * SECOND);
        assert_eq!(next(&r, &["a", "c"], t0 + 251 * SECOND), Some("c"));
        assert_eq!(next(&r, &["a", "c", "d"], t0 + 251 * SECOND), Some("d"));
    }

    /// Whoever is asked fails, for as long as it lasts and however often a turn
    /// comes by.
    #[test]
    fn a_long_outage_puts_two_accounts_at_risk() {
        for every in [1, 30, 119, 120, 180, 3000] {
            let mut now = Instant::now();
            let mut r = Renewals::default();
            let mut tried = Vec::new();
            for _ in 0..300 {
                let name = next(&r, &ALL, now).unwrap();
                tried.push(name);
                r.failed(name, true, now);
                now += every * SECOND;
            }
            // The other one: after the account has failed for two minutes on end.
            let second = tried.iter().position(|name| *name != "a").unwrap() as u32;
            assert!(every * (second - 1) >= 120 && every * second.saturating_sub(2) < 120);
            let second = second as usize;
            if every < 3000 {
                assert_eq!(tried[second..second + 4], ["b", "a", "b", "a"], "{every}");
            }
            assert!(tried.iter().all(|name| ["a", "b"].contains(name)));
        }
    }

    /// Messages more than an hour apart, and the server fails for one account only. Every
    /// message started anew with that one, and no other was ever tried.
    #[test]
    fn a_second_account_is_tried_however_far_apart_the_messages_are() {
        for every in [3700, 4000, 20_000] {
            for order in [["a", "b", "c"], ["c", "a", "b"]] {
                let mut r = Renewals::default();
                let mut now = Instant::now();
                let mut tried = Vec::new();
                for message in 0..8 {
                    // The most room can be with another one each time.
                    let names = if message % 2 == 0 {
                        ["a", "b", "c"]
                    } else {
                        order
                    };
                    let names = if message < 2 { ["a", "b", "c"] } else { names };
                    let name = next(&r, &names, now).unwrap();
                    tried.push(name);
                    r.failed(name, true, now);
                    now += every * SECOND;
                }
                assert_eq!(tried[..2], ["a", "a"]);
                assert_ne!(tried[2], "a", "{every}: {tried:?}");
                let second = tried[2];
                let at_risk = |name: &&str| ["a", second].contains(name);
                assert!(tried.iter().all(at_risk), "{every}: {tried:?}");
            }
        }
        // The morning after: the failure of the evening does not make the next one fair
        // game at once.
        let t0 = Instant::now();
        let mut r = Renewals::default();
        r.failed("a", true, t0);
        let morning = t0 + 50_000 * SECOND;
        r.failed("a", true, morning);
        for (later, name) in [(1, "a"), (120, "a"), (3599, "a"), (3600, "b")] {
            assert_eq!(next(&r, &ALL, morning + later * SECOND), Some(name));
        }
        // Not tried for a day, it is forgotten.
        assert!(r.on_record("a", morning + 86_399 * SECOND));
        assert!(!r.on_record("a", morning + 86_400 * SECOND));
    }

    #[test]
    fn a_renewal_that_works_ends_it() {
        let t0 = Instant::now();
        let mut r = Renewals::default();
        r.failed("a", true, t0);
        r.failed("b", false, t0);
        r.worked("c");
        assert!(!r.on_record("a", t0), "it was the server, and that works");
        assert!(r.on_record("b", t0), "that was its own");
    }

    #[test]
    fn a_login_that_is_held_goes_last_and_holds_nobody_back() {
        let t0 = Instant::now();
        let mut r = Renewals::default();
        r.failed("a", false, t0);
        assert_eq!(next(&r, &ALL, t0), Some("b"));
        assert_eq!(next(&r, &["a"], t0), Some("a"));
    }

    #[test]
    fn a_retry_is_due_once_per_pause() {
        let t0 = Instant::now();
        let mut r = Renewals::default();
        assert!(!r.take_due("a", t0, RENEWAL_PAUSE), "nothing failed");
        r.failed("a", true, t0);
        assert!(!r.take_due("a", t0 + 119 * SECOND, RENEWAL_PAUSE));
        assert!(r.take_due("a", t0 + 120 * SECOND, RENEWAL_PAUSE));
        assert!(!r.take_due("a", t0 + 121 * SECOND, RENEWAL_PAUSE));
    }

    /// An outage that spends each token it is sent and answers with an error, and
    /// refuses the same token the next time. However far apart the messages are, and
    /// however many requests a message is: those that overlap share an exchange, and
    /// each asks what follows from it.
    #[test]
    fn an_outage_that_spends_tokens_takes_one_login_per_two_messages() {
        for at_once in [1, 2, 3] {
            for every in [1, 40, 300, 3000, 4000, 7200, 86_400] {
                let mut now = Instant::now();
                let mut r = Renewals::default();
                let mut spent: Vec<&str> = Vec::new();
                let mut dead: Vec<&str> = Vec::new();
                for _message in 0..6 {
                    let mut going_on = at_once;
                    while going_on > 0 {
                        let alive: Vec<&str> =
                            ALL.into_iter().filter(|n| !dead.contains(n)).collect();
                        let Some(name) = next(&r, &alive, now) else {
                            break;
                        };
                        let trouble = !spent.contains(&name);
                        if trouble {
                            spent.push(name);
                        } else {
                            dead.push(name);
                        }
                        going_on = (0..going_on)
                            .filter(|_| r.failed(name, trouble, now))
                            .count();
                    }
                    now += every * SECOND;
                }
                assert_eq!(spent, ["a", "b", "c"], "{every} s, {at_once} at once");
            }
        }
    }

    /// Requests that share a refusal are told the same. Refused again much later, or
    /// without any trouble before, it is the account's own, and they go on.
    #[test]
    fn a_refusal_follows_trouble_only_once() {
        let t0 = Instant::now();
        let mut r = Renewals::default();
        assert!(!r.failed("a", true, t0));
        for later in [300, 300, 330] {
            assert!(!r.failed("a", false, t0 + later * SECOND), "{later}");
        }
        for name in ["a", "a", "b", "b"] {
            assert!(r.failed(name, false, t0 + 900 * SECOND), "{name}");
        }
    }

    #[test]
    fn a_login_that_works_goes_first_while_the_server_is_in_trouble() {
        let t0 = Instant::now();
        let mut r = Renewals::default();
        let choose = |r: &Renewals, usable: &[(&'static str, bool)], need: bool, now: Instant| {
            r.choose(usable, need, now, RENEWAL_PAUSE)
        };
        let all = [("a", true), ("b", true), ("good", false)];
        let lapsed = &all[..2];
        assert_eq!(choose(&r, &all, true, t0), Some("a"), "in the order given");
        // Held by a session of its own: it does not come up again, and that says
        // nothing about the others.
        r.failed("a", false, t0);
        for need in [true, false] {
            assert_eq!(choose(&r, &all, need, t0), Some("b"));
        }
        r.failed("b", true, t0);
        assert_eq!(choose(&r, &all, true, t0), Some("good"));
        let fresh = [("c", true), ("good", false)];
        assert_eq!(choose(&r, &fresh, true, t0), Some("good"), "leave c alone");
        assert_eq!(
            choose(&r, lapsed, true, t0),
            Some("b"),
            "nobody else is left"
        );
        // A turn that can stay where it is does not wait for another failure.
        assert_eq!(choose(&r, lapsed, false, t0), None);
        assert_eq!(choose(&r, lapsed, false, t0 + RENEWAL_PAUSE), Some("b"));
        // By then it is worth asking a again as well.
        assert_eq!(choose(&r, &all[..1], false, t0 + RENEWAL_PAUSE), Some("a"));
    }
}

#[cfg(test)]
mod sidelined_tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn a_refusal_holds_an_account_out_then_lets_it_back() {
        let mut s = Sidelined::default();
        let t0 = Instant::now();
        s.mark("rnd", t0);
        assert!(s.contains("rnd", t0), "held out right after the refusal");
        assert!(
            s.contains("rnd", t0 + SIDELINE_FOR - std::time::Duration::from_secs(1)),
            "still held out inside the window"
        );
        assert!(
            !s.contains("rnd", t0 + SIDELINE_FOR),
            "and offered again once it lapses - a login fixed meanwhile must be usable"
        );
        assert_eq!(s.active(t0 + SIDELINE_FOR), 0);
    }

    #[test]
    fn naming_an_account_puts_it_back_at_once() {
        let mut s = Sidelined::default();
        let t0 = Instant::now();
        s.mark("rnd", t0);
        s.clear("rnd");
        assert!(!s.contains("rnd", t0));
    }
}

#[cfg(test)]
mod extra_usage_tests {
    use super::*;

    /// Stepping off a full window is right only when the wall is real. With
    /// extra usage available Anthropic keeps serving past the cap and bills
    /// credits, so the account is not out - and rotating away from it moves a
    /// conversation for no reason, onto an account the user did not choose.
    /// Credits are a last resort, not a reason to stay. A capped account with
    /// credits still steps aside for one with free room - otherwise swapdex
    /// spends money while another account sits idle with quota to spare. When
    /// there is nowhere better, the proxy stays put anyway, and the credits carry
    /// that turn.
    #[test]
    fn credits_do_not_keep_a_capped_account_in_front() {
        for credits in [false, true] {
            assert!(
                over_threshold_with(Some(100.0), Some(55.0), 0.98, credits),
                "capped is capped (credits: {credits})"
            );
        }
    }

    /// Credits do not make a fresh account any less fresh, and they are not a
    /// reason to reconsider an account that was never near its limit.
    #[test]
    fn credits_change_nothing_below_the_threshold() {
        for credits in [false, true] {
            assert!(!over_threshold_with(Some(10.0), Some(20.0), 0.98, credits));
        }
    }
}

/// Which account to reach for when the current one is full.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    /// Most room left first. Spreads the load and keeps the largest buffer for a
    /// burst - the rule swapdex has always used.
    #[default]
    Roomiest,
    /// Soonest-resetting window first. Quota that is about to reset costs
    /// nothing to spend, and spending it leaves the long windows untouched;
    /// picking the roomiest account instead lets the nearly-reset one lapse
    /// unused. teamclaude prefers this, and claude-swap calls it `consume-first`.
    ConsumeFirst,
}

impl Strategy {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "roomiest" | "best" => Some(Self::Roomiest),
            "consume-first" | "consume_first" | "soonest" => Some(Self::ConsumeFirst),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Roomiest => "roomiest",
            Self::ConsumeFirst => "consume-first",
        }
    }
}

/// Order candidates by the chosen strategy. An explicit rank still wins in both:
/// the user saying "prefer this one" outranks any measurement.
///
/// `resets_in` is seconds until the account's soonest window turns over. An
/// account with nothing measured sorts after measured ones under either
/// strategy - unmeasured is not "empty" and not "free".
pub fn order_by<T>(
    items: &mut [T],
    strategy: Strategy,
    rank: impl Fn(&T) -> usize,
    room: impl Fn(&T) -> Option<f64>,
    resets_in: impl Fn(&T) -> Option<i64>,
) {
    match strategy {
        Strategy::Roomiest => by_headroom(items, rank, room),
        Strategy::ConsumeFirst => items.sort_by(|a, b| {
            rank(a).cmp(&rank(b)).then_with(|| {
                // Anything with no room left is not a candidate at all, whatever
                // its reset says: spending "soonest" makes no sense when there is
                // nothing left to spend.
                let usable = |t: &T| room(t).is_none_or(|r| r > 0.0);
                match (usable(a), usable(b)) {
                    (true, false) => return std::cmp::Ordering::Less,
                    (false, true) => return std::cmp::Ordering::Greater,
                    _ => {}
                }
                match (resets_in(a), resets_in(b)) {
                    (Some(x), Some(y)) => x.cmp(&y), // soonest first
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
            })
        }),
    }
}

/// How much MORE room a candidate needs before the session is moved onto it.
///
/// A cooldown alone stops a fast flip-flop but not a slow one: two accounts
/// either side of the line trade the session every time the timer lapses, and
/// each hop throws away a warm prompt cache. A margin says "only move for a
/// real improvement".
pub const HYSTERESIS_MARGIN: f64 = 10.0;

/// Is the candidate enough better than where we are to be worth the move?
///
/// Unmeasured on either side means the question cannot be answered, and the
/// answer is no - moving on a guess is how a session ends up somewhere nobody
/// chose.
pub fn worth_moving_to(
    current_room: Option<f64>,
    candidate_room: Option<f64>,
    margin: f64,
) -> bool {
    match (current_room, candidate_room) {
        (Some(now), Some(next)) => next - now >= margin,
        _ => false,
    }
}

#[cfg(test)]
mod strategy_tests {
    use super::*;

    /// (name, rank, room, seconds until its soonest window resets)
    type Acct = (&'static str, usize, Option<f64>, Option<i64>);

    fn order(strategy: Strategy, mut v: Vec<Acct>) -> Vec<&'static str> {
        order_by(&mut v, strategy, |a| a.1, |a| a.2, |a| a.3);
        v.into_iter().map(|a| a.0).collect()
    }

    #[test]
    fn roomiest_takes_the_account_with_the_most_left() {
        let v = vec![
            ("tight", 0, Some(5.0), Some(60)),
            ("roomy", 0, Some(80.0), Some(9_000)),
        ];
        assert_eq!(order(Strategy::Roomiest, v), ["roomy", "tight"]);
    }

    /// The point of consume-first: `soon` has less left, but its window turns
    /// over in a minute, so spending it costs nothing and leaves `roomy` intact.
    /// Roomiest would let that minute's worth lapse unused.
    #[test]
    fn consume_first_takes_the_window_about_to_reset() {
        let v = vec![
            ("roomy", 0, Some(80.0), Some(9_000)),
            ("soon", 0, Some(30.0), Some(60)),
        ];
        assert_eq!(order(Strategy::ConsumeFirst, v), ["soon", "roomy"]);
    }

    /// "Soonest" is meaningless for an account with nothing left to spend.
    #[test]
    fn consume_first_still_skips_an_account_with_nothing_in_it() {
        let v = vec![
            ("empty", 0, Some(0.0), Some(30)),
            ("has-some", 0, Some(20.0), Some(9_000)),
        ];
        assert_eq!(order(Strategy::ConsumeFirst, v), ["has-some", "empty"]);
    }

    #[test]
    fn an_explicit_rank_outranks_both_strategies() {
        for s in [Strategy::Roomiest, Strategy::ConsumeFirst] {
            let v = vec![
                ("second", 1, Some(99.0), Some(10)),
                ("preferred", 0, Some(1.0), Some(99_999)),
            ];
            assert_eq!(order(s, v)[0], "preferred", "{s:?}");
        }
    }

    #[test]
    fn unmeasured_accounts_sort_after_measured_ones() {
        for s in [Strategy::Roomiest, Strategy::ConsumeFirst] {
            let v = vec![
                ("unknown", 0, None, None),
                ("known", 0, Some(50.0), Some(500)),
            ];
            assert_eq!(order(s, v)[0], "known", "{s:?}");
        }
    }

    #[test]
    fn the_names_round_trip() {
        for s in [Strategy::Roomiest, Strategy::ConsumeFirst] {
            assert_eq!(Strategy::parse(s.as_str()), Some(s));
        }
        assert_eq!(Strategy::parse("best"), Some(Strategy::Roomiest));
        assert_eq!(Strategy::parse("nonsense"), None);
    }
}

#[cfg(test)]
mod hysteresis_tests {
    use super::*;

    /// Two accounts either side of the line traded the session every time the
    /// cooldown lapsed, and every hop cost a warm prompt cache. A move now has
    /// to buy something.
    #[test]
    fn a_marginal_improvement_is_not_worth_the_move() {
        assert!(!worth_moving_to(Some(8.0), Some(12.0), HYSTERESIS_MARGIN));
        assert!(worth_moving_to(Some(8.0), Some(40.0), HYSTERESIS_MARGIN));
    }

    #[test]
    fn moving_to_something_worse_is_never_worth_it() {
        assert!(!worth_moving_to(Some(50.0), Some(20.0), HYSTERESIS_MARGIN));
    }

    /// Unmeasured cannot be compared, and moving on a guess is how a session
    /// lands somewhere nobody chose.
    #[test]
    fn an_unmeasured_side_is_not_a_reason_to_move() {
        assert!(!worth_moving_to(None, Some(90.0), HYSTERESIS_MARGIN));
        assert!(!worth_moving_to(Some(1.0), None, HYSTERESIS_MARGIN));
    }
}

/// How long to wait before measuring an account's usage again.
///
/// A fixed interval reads every account at the same rate, which is wrong at both
/// ends: an account near its limit is the one whose number matters and it goes
/// stale between reads, while an account at 3% is asked over and over for an
/// answer that will not change. Reading them all on one clock is also what got
/// the usage endpoint to rate-limit us during a survey.
///
/// So the interval follows how close the account is to mattering.
/// Has this reading outlived the window it describes?
///
/// A reading is only about the window it was taken in. Once that window's reset
/// passes the number is not stale, it is about a window that no longer exists -
/// `quota_cache` drops it on load, and the screen has nothing until the next
/// read lands. With plenty of headroom the next read is fifteen minutes away,
/// which is the blank a status bar shows after a long uptime. A restart appears
/// to cure it only because a restart has no previous reading to skip.
pub fn reading_outlived_its_window(
    five_h_reset: Option<i64>,
    seven_d_reset: Option<i64>,
    now_secs: i64,
) -> bool {
    five_h_reset.is_some_and(|r| now_secs >= r) || seven_d_reset.is_some_and(|r| now_secs >= r)
}

pub fn measure_after(headroom: Option<f64>) -> std::time::Duration {
    let secs = match headroom {
        // Never measured: find out soon, because a threshold cannot apply to an
        // account nobody has read.
        None => 60,
        // Nearly out - this is the number a rotation will turn on.
        Some(h) if h <= 10.0 => 60,
        Some(h) if h <= 25.0 => 120,
        Some(h) if h <= 50.0 => 300,
        // Plenty left, so asked least often - but not forgotten. Fifteen minutes
        // assumed an idle account's number cannot change, which holds only when
        // this machine is the only one spending it. The same account signed in
        // on a second machine moves while it sits idle here, and the row showed
        // a quarter-hour-old number as current. The pacing was a defence against
        // throttling, and that throttling came from a BURST - every thread
        // measuring at once on a cold start, fixed in 0.118.0 - not from this
        // steady rate, which is a handful of reads per five minutes.
        _ => 300,
    };
    std::time::Duration::from_secs(secs)
}

#[cfg(test)]
mod pacing_tests {
    use super::*;

    #[test]
    fn a_nearly_spent_account_is_watched_closely() {
        assert!(measure_after(Some(5.0)) <= std::time::Duration::from_secs(60));
    }

    /// An account with room is asked less often - but not so seldom that a spend
    /// somewhere else goes unnoticed for a quarter of an hour.
    ///
    /// The interval was fifteen minutes, on the reasoning that an idle account's
    /// number cannot change. That holds only when this machine is the only one
    /// spending it: the same account signed in on a second machine, or used in a
    /// browser, moves while it sits idle here, and the dashboard showed a number
    /// a quarter of an hour old with nothing to say so.
    ///
    /// The pacing existed to avoid throttling, but the throttling came from a
    /// BURST - the cold-start claim that let every thread measure at once, fixed
    /// in 0.118.0 - not from the steady rate, which is a handful of reads per
    /// five minutes.
    #[test]
    fn a_fresh_one_is_left_alone_longer_but_not_forgotten() {
        let d = measure_after(Some(95.0));
        assert!(
            d >= std::time::Duration::from_secs(240),
            "still far less often than a nearly spent one"
        );
        assert!(
            d <= std::time::Duration::from_secs(300),
            "a spend from another machine must not sit unseen for a quarter hour"
        );
    }

    /// Monotone: more room can never mean a shorter wait. Without this the
    /// pacing could invert at a boundary and hammer exactly the account that
    /// needs it least.
    #[test]
    fn more_room_never_means_a_shorter_wait() {
        let mut last = std::time::Duration::ZERO;
        for h in [0.0, 10.0, 25.0, 50.0, 75.0, 100.0] {
            let d = measure_after(Some(h));
            assert!(d >= last, "wait shrank at {h}%: {last:?} -> {d:?}");
            last = d;
        }
    }

    /// An unmeasured account is not "plenty left" - the threshold cannot apply
    /// to a number nobody has, so it is read soon rather than last.
    #[test]
    fn an_unmeasured_account_is_read_soon() {
        assert_eq!(measure_after(None), measure_after(Some(0.0)));
    }
}

#[cfg(test)]
mod why_no_move_tests {
    use super::*;

    #[test]
    fn accounts_that_all_sit_above_the_line_are_past_the_threshold() {
        assert_eq!(
            why_no_move(&[Some(true), Some(true)]),
            Corner::PastThreshold
        );
    }

    /// Room below the threshold does not say why the account was excluded.
    #[test]
    fn one_account_with_room_means_something_else_is_blocking() {
        assert_eq!(
            why_no_move(&[Some(true), Some(false)]),
            Corner::NoEligibleAlternative
        );
        assert_eq!(why_no_move(&[Some(false)]), Corner::NoEligibleAlternative);
    }

    #[test]
    fn a_missing_measurement_prevents_an_all_accounts_claim() {
        assert_eq!(
            why_no_move(&[Some(true), None, Some(true)]),
            Corner::NoEligibleAlternative
        );
    }

    /// Nothing measured is not evidence that everything is spent.
    #[test]
    fn no_measurements_at_all_does_not_claim_the_threshold() {
        assert_eq!(why_no_move(&[]), Corner::NoEligibleAlternative);
    }
}

#[cfg(test)]
mod refusing_tests {
    use super::*;

    fn n(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// Two things know an account is refusing and they know different things.
    /// The response headers name the window that closed; the sideline set only
    /// knows a turn was refused. Reading only the headers missed every refusal
    /// that arrived without them - which is most of them, since a 429 carries
    /// no `anthropic-ratelimit-unified-*` at all.
    #[test]
    fn a_refusal_counts_whether_or_not_it_named_a_window() {
        let got = refusing(
            &n(&["bureau", "rnd", "personal"]),
            &[("bureau".into(), "overage".into())],
            &n(&["rnd"]),
        );
        assert_eq!(
            got,
            vec![
                ("bureau".to_string(), "overage".to_string()),
                // Seen refusing, with nothing to say about which window.
                ("rnd".to_string(), String::new()),
            ]
        );
    }

    /// An account both sources know about keeps the WINDOW, which is the more
    /// useful of the two answers - and appears once.
    #[test]
    fn an_account_known_to_both_is_named_once_with_the_better_reason() {
        let got = refusing(
            &n(&["rnd"]),
            &[("rnd".into(), "overage".into())],
            &n(&["rnd"]),
        );
        assert_eq!(got, vec![("rnd".to_string(), "overage".to_string())]);
    }

    #[test]
    fn an_account_nobody_has_seen_refuse_is_not_listed() {
        assert!(refusing(&n(&["quiet"]), &[], &[]).is_empty());
    }
}

#[cfg(test)]
mod credit_honesty_tests {
    use super::*;

    #[test]
    fn an_account_that_has_never_refused_keeps_its_credits_label() {
        assert!(still_offering_credits(true, Some(100.0), None, None, None));
        assert!(still_offering_credits(
            true,
            Some(100.0),
            None,
            None,
            Some(100)
        ));
    }

    /// The flicker this exists to stop: the refusal record lapses, and the
    /// label comes back before anything has actually succeeded.
    #[test]
    fn a_lapsed_refusal_does_not_restore_the_promise_on_its_own() {
        assert!(!still_offering_credits(
            true,
            Some(100.0),
            None,
            Some(100),
            None
        ));
        assert!(!still_offering_credits(
            true,
            Some(100.0),
            None,
            Some(100),
            Some(50)
        ));
    }

    /// A success after the refusal settles it - the account is serving again.
    #[test]
    fn a_turn_that_succeeded_since_settles_it() {
        assert!(still_offering_credits(
            true,
            Some(100.0),
            None,
            Some(100),
            Some(101)
        ));
        assert!(still_offering_credits(
            true,
            Some(100.0),
            None,
            Some(100),
            Some(100)
        ));
    }

    /// No credits means no label, whatever the history.
    #[test]
    fn nothing_is_promised_for_an_account_with_no_credits() {
        assert!(!still_offering_credits(
            false,
            Some(100.0),
            None,
            None,
            Some(999)
        ));
    }
}

#[cfg(test)]
mod credits_relevance_tests {
    use super::*;

    /// The line that prompted this: an account with 88% of both windows left,
    /// serving normally, labelled "(on credits)". Nothing is being spent on
    /// credits there - extra usage is merely switched on, which is a setting.
    #[test]
    fn an_account_with_room_is_not_running_on_credits() {
        assert!(!credits_are_load_bearing(Some(12.0), Some(14.0)));
        assert!(!still_offering_credits(
            true,
            Some(12.0),
            Some(14.0),
            None,
            None
        ));
    }

    /// Once a window is spent, credits are what is carrying the account, and
    /// saying so is the difference between "this one is finished" and "this one
    /// still works".
    #[test]
    fn a_spent_window_makes_credits_the_thing_carrying_it() {
        assert!(credits_are_load_bearing(Some(100.0), Some(14.0)));
        assert!(credits_are_load_bearing(Some(12.0), Some(99.5)));
        assert!(still_offering_credits(
            true,
            Some(100.0),
            Some(14.0),
            None,
            None
        ));
    }

    /// Nothing measured is not a spent window.
    #[test]
    fn an_unmeasured_account_claims_nothing() {
        assert!(!credits_are_load_bearing(None, None));
    }
}

#[cfg(test)]
mod currently_refusing_tests {
    use super::*;

    /// A 429 is the commonest refusal on this API and it sidelines nothing, so
    /// the sideline set alone missed it. What is left is the stamp: when this
    /// account last refused, and whether anything has gone through since.
    #[test]
    fn a_recent_refusal_with_nothing_since_counts() {
        // refused at 1000, nothing since, 60s later.
        assert!(currently_refusing(Some(1000), None, 1060, 900));
    }

    /// It lapses, like the window it came from - otherwise one 429 would mark
    /// an account as refusing for the life of the proxy.
    #[test]
    fn an_old_refusal_stops_counting() {
        assert!(!currently_refusing(Some(1000), None, 1000 + 901, 900));
    }

    /// A turn that went through since settles it, however recent the refusal.
    #[test]
    fn a_success_since_clears_it() {
        assert!(!currently_refusing(Some(1000), Some(1001), 1060, 900));
        // ...but a success BEFORE the refusal does not.
        assert!(currently_refusing(Some(1000), Some(999), 1060, 900));
    }

    #[test]
    fn an_account_that_never_refused_is_not_refusing() {
        assert!(!currently_refusing(None, Some(500), 1060, 900));
        assert!(!currently_refusing(None, None, 1060, 900));
    }
}

#[cfg(test)]
mod handoff_tests {
    use super::*;

    fn u(v: &[(&str, f64)]) -> Vec<(String, f64)> {
        v.iter().map(|(n, p)| (n.to_string(), *p)).collect()
    }

    #[test]
    fn the_account_with_the_most_left_takes_it() {
        let got = handoff_target(&u(&[("a", 97.0), ("b", 12.0), ("c", 60.0)]), "a");
        assert_eq!(got.as_deref(), Some("b"));
    }

    /// Handing a conversation to the account it is already stuck on would look
    /// like it worked and change nothing.
    #[test]
    fn the_account_you_are_on_is_never_the_answer() {
        assert_eq!(handoff_target(&u(&[("a", 5.0)]), "a"), None);
        assert_eq!(
            handoff_target(&u(&[("a", 5.0), ("b", 90.0)]), "a").as_deref(),
            Some("b"),
            "even a nearly-spent other account beats staying put"
        );
    }

    /// Nowhere to go is an answer the caller has to report, not paper over.
    #[test]
    fn nowhere_to_go_says_so() {
        assert_eq!(handoff_target(&[], "a"), None);
    }
}

#[cfg(test)]
mod first_sight_tests {
    use super::*;

    fn slot(name: &str, dir: &str) -> SlotRecord {
        SlotRecord {
            name: name.into(),
            id: name.into(),
            config_dir: std::path::PathBuf::from(dir),
            adopted: false,
            tool: "claude-code".into(),
        }
    }

    fn rewritten_generation(root: &std::path::Path) -> (PointerGeneration, PointerGeneration) {
        let pointer = root.join("serving-claude");
        crate::atomic::write_secret(&pointer, b"/s/rnd").unwrap();
        let before = PointerGeneration::at(pointer.clone());
        crate::atomic::write_secret(&pointer, b"/s/rnd").unwrap();
        let after = PointerGeneration::at(pointer);
        (before, after)
    }

    /// A restart must not freeze whatever the proxy last rotated to.
    ///
    /// `changed` was only true once the proxy had ALREADY seen a pointer, so on
    /// the first request after a restart the explicit `serve` choice lost to a
    /// stale rotation - and went on losing, because the pointer never "changed"
    /// again. On a real machine `serving` named one account for half an hour
    /// while every turn went to another.
    #[test]
    fn an_explicit_choice_wins_on_the_very_first_request() {
        let slots = vec![slot("rnd", "/s/rnd"), slot("kilo", "/s/kilo")];
        let mut c = Chooser::default();
        let mut rotated = Some("rnd".to_string());
        let got = c.choose_observed(
            Some(std::path::Path::new("/s/kilo")),
            None,
            &mut rotated,
            &slots,
        );
        assert_eq!(
            got.map(|r| r.name),
            Some("kilo".to_string()),
            "the pointer names kilo; a rotation from before the restart must not win"
        );
    }

    /// And a rotation still works when nobody has asked for anything: that is
    /// the case it exists for.
    #[test]
    fn a_rotation_still_wins_when_the_pointer_agrees_with_it() {
        let slots = vec![slot("rnd", "/s/rnd"), slot("kilo", "/s/kilo")];
        let mut c = Chooser::default();
        let mut rotated = Some("rnd".to_string());
        // Pointer and rotation name the same account - nothing to arbitrate.
        assert_eq!(
            c.choose_observed(
                Some(std::path::Path::new("/s/rnd")),
                None,
                &mut rotated,
                &slots
            )
            .map(|r| r.name),
            Some("rnd".to_string())
        );
        // Pointer unchanged since, rotation moved on: the rotation is the only
        // thing that knows, so it wins.
        rotated = Some("kilo".to_string());
        assert_eq!(
            c.choose_observed(
                Some(std::path::Path::new("/s/rnd")),
                None,
                &mut rotated,
                &slots
            )
            .map(|r| r.name),
            Some("kilo".to_string())
        );
    }

    #[test]
    fn rewriting_the_same_pointer_resets_the_previous_rotation() {
        let root = tempfile::tempdir().unwrap();
        let (before, after) = rewritten_generation(root.path());
        assert_ne!(before, after, "the atomic rewrite has a new generation");
        let slots = vec![slot("rnd", "/s/rnd"), slot("kilo", "/s/kilo")];
        let mut chooser = Chooser::default();
        let mut rotated = None;
        chooser.choose_observed(
            Some(std::path::Path::new("/s/rnd")),
            Some(before),
            &mut rotated,
            &slots,
        );

        rotated = Some("kilo".to_string());
        let chosen = chooser.choose_observed(
            Some(std::path::Path::new("/s/rnd")),
            Some(after),
            &mut rotated,
            &slots,
        );
        assert_eq!(chosen.unwrap().name, "rnd");
        assert_eq!(rotated, None, "the stale automatic choice survived");
    }

    #[test]
    fn observing_off_resets_the_previous_rotation_episode() {
        let root = tempfile::tempdir().unwrap();
        let (generation, _) = rewritten_generation(root.path());
        let slots = vec![slot("rnd", "/s/rnd"), slot("kilo", "/s/kilo")];
        let mut chooser = Chooser::default();
        let mut rotated = None;
        chooser.choose_observed(
            Some(std::path::Path::new("/s/rnd")),
            Some(generation.clone()),
            &mut rotated,
            &slots,
        );
        rotated = Some("kilo".to_string());

        chooser.reset();
        let chosen = chooser.choose_observed(
            Some(std::path::Path::new("/s/rnd")),
            Some(generation),
            &mut rotated,
            &slots,
        );
        assert_eq!(chosen.unwrap().name, "rnd");
        assert_eq!(rotated, None, "the pre-off rotation survived");
    }
}

#[cfg(test)]
mod fresh_credential_tests {
    use super::*;

    /// A refusal is about the credential that earned it, not about the account
    /// forever.
    ///
    /// `currently_refusing` cleared a refusal two ways: enough time passing, or
    /// a LATER success. Neither covers the case that actually resolves a 401 or
    /// 403 - the token being refreshed. The old refusal outlived the credential
    /// it was about, so a freshly re-authorized account went on being skipped
    /// until the lapse timer ran out, for a reason that no longer existed.
    #[test]
    fn a_refreshed_credential_retires_the_refusal_it_earned() {
        // Refused at 100, credential replaced at 150: the refusal is stale.
        assert!(!refusal_survives(Some(100), None, Some(150)));
        // Replaced BEFORE the refusal: that refusal is about the new
        // credential, so it stands.
        assert!(refusal_survives(Some(100), None, Some(50)));
        // No replacement recorded at all: unchanged behaviour.
        assert!(refusal_survives(Some(100), None, None));
        // A later success already retires it, whatever the credential did.
        assert!(!refusal_survives(Some(100), Some(120), None));
        // Nothing was ever refused.
        assert!(!refusal_survives(None, None, Some(150)));
    }
}

#[cfg(test)]
mod hold_until_reset_tests {
    use super::*;

    /// When every account is spent, waiting beats failing.
    ///
    /// The turn died with a 429 and an unattended run ended there - even though
    /// the windows carry their own reset times, so the proxy knew exactly how
    /// long the wall lasted. Holding the request until the earliest reset lets
    /// an overnight run finish on its own.
    ///
    /// Bounded, and off by default: a caller that would rather see the error
    /// than wait an hour must be able to.
    #[test]
    fn a_spent_fleet_waits_for_the_earliest_reset() {
        // Two accounts, resets at 500 and 900; now is 100. Wait for 500.
        assert_eq!(
            hold_for(&[Some(500), Some(900)], 100, 3600),
            Some(std::time::Duration::from_secs(400))
        );
        // An account whose reset is unknown cannot be waited for, but a known
        // one still can.
        assert_eq!(
            hold_for(&[None, Some(900)], 100, 3600),
            Some(std::time::Duration::from_secs(800))
        );
        // Nothing known: there is no wall to wait out, so do not wait.
        assert_eq!(hold_for(&[None, None], 100, 3600), None);
        // Already past: no wait needed.
        assert_eq!(hold_for(&[Some(50)], 100, 3600), None);
        // Longer than the cap: refuse rather than hold a request for hours.
        assert_eq!(hold_for(&[Some(100_000)], 100, 3600), None);
        // Exactly at the cap is still allowed.
        assert_eq!(
            hold_for(&[Some(3700)], 100, 3600),
            Some(std::time::Duration::from_secs(3600))
        );
        // Disabled: never wait, whatever the resets say.
        assert_eq!(hold_for(&[Some(500)], 100, 0), None);
    }
}

#[cfg(test)]
mod empty_usage_tests {
    use super::*;

    /// A usage block with nothing in it must still say something.
    ///
    /// The proxy printed the "usage:" header and then no rows at all, which is
    /// what a reader sees both when no reading has landed yet and when the
    /// whole feature has broken. Those two need to look different: the log with
    /// the bare header is what made a real outage take an hour to name.
    #[test]
    fn a_block_with_no_readings_says_so_instead_of_printing_a_bare_header() {
        assert_eq!(
            usage_block(&[], &[], &[]),
            vec!["nothing read yet".to_string()]
        );
    }
}

#[cfg(test)]
mod window_expiry_tests {
    use super::*;

    /// A reading whose window has turned over must be re-read at once.
    ///
    /// A reading only describes the window it was taken in. Once that window's
    /// reset passes, the number is not merely stale - it is about a window that
    /// no longer exists, and the cache drops it on load. The screen then has
    /// nothing to show, and an account with plenty of headroom is not due for
    /// another read for fifteen minutes. That is the blank the status bar shows
    /// after a long uptime, and why restarting the proxy appears to fix it: a
    /// restart has no previous reading, so everything is due immediately.
    #[test]
    fn a_reading_past_its_window_reset_is_due_now() {
        let now = 1_800_000_000i64;
        // The five-hour window turned over a minute ago.
        assert!(reading_outlived_its_window(
            Some(now - 60),
            Some(now + 86_400),
            now
        ));
        // The seven-day window turned over.
        assert!(reading_outlived_its_window(
            Some(now + 3_600),
            Some(now - 1),
            now
        ));
        // Both windows are still open - nothing to hurry for.
        assert!(!reading_outlived_its_window(
            Some(now + 3_600),
            Some(now + 86_400),
            now
        ));
        // A reading that carries no reset times cannot have outlived one.
        assert!(!reading_outlived_its_window(None, None, now));
    }
}

#[cfg(test)]
mod reading_age_tests {
    use super::*;

    /// A reading that is hours old must not read like one taken just now.
    ///
    /// An account showed "5h 100% left" while it was in fact spent: the number
    /// was read before the window filled and nothing on the line said so. The
    /// headers refusing the turn were right the whole time, and the percentage
    /// beside them was the thing that looked wrong. A reading is a measurement
    /// with a time on it, and dropping the time is what turned a stale number
    /// into a false one.
    #[test]
    fn an_old_reading_carries_its_age_and_a_fresh_one_does_not() {
        assert_eq!(reading_age_note(0), None);
        assert_eq!(reading_age_note(60), None);
        assert_eq!(reading_age_note(299), None);
        assert_eq!(reading_age_note(300), Some("read 5m ago".to_string()));
        assert_eq!(reading_age_note(3_600), Some("read 1h0m ago".to_string()));
        assert_eq!(reading_age_note(9_000), Some("read 2h30m ago".to_string()));
    }
}

#[cfg(test)]
mod carried_failure_tests {
    use super::*;

    /// A failed read must be said even when an old number survives it.
    ///
    /// `unread` entries were dropped whenever the same account still had a
    /// carried-over reading, so a run of failing reads showed the previous
    /// numbers with a growing age and nothing else. Watched live: ten rounds in
    /// twelve minutes, every one printing "(read 20m ago)", "(read 22m ago)",
    /// "(read 23m ago)" - the reads were failing the whole time and the line
    /// never said so. Then the windows reset, the cache dropped the expired
    /// entries, and the usage went blank with no explanation anywhere.
    #[test]
    fn a_carried_reading_still_reports_why_this_round_failed() {
        let measured = vec![("rnd".to_string(), "5h 100% left (read 23m ago)".to_string())];
        let unread = vec![("rnd".to_string(), "usage endpoint throttled".to_string())];
        let out = usage_block(&measured, &unread, &[]);
        assert_eq!(out.len(), 1, "one row per account, not two: {out:?}");
        assert!(
            out[0].contains("usage endpoint throttled"),
            "the reason this round failed was dropped: {out:?}"
        );
        assert!(
            out[0].contains("5h 100% left"),
            "the carried reading is still worth showing: {out:?}"
        );
    }
}

#[cfg(test)]
mod usage_log_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn shown(value: &str, age: Option<&str>) -> Vec<Shown> {
        vec![Shown {
            name: "work".into(),
            value: value.into(),
            age: age.map(str::to_string),
        }]
    }

    fn unread(why: &str) -> Vec<(String, String)> {
        vec![("work".into(), why.into())]
    }

    /// One Mac's proxy log was 37 MB. In five days it had logged the block
    /// 6,894 times, and only 71 of them said anything new: the rest differed
    /// in "(read 14m ago)" alone.
    #[test]
    fn a_reading_that_only_grew_older_is_not_logged_again() {
        let mut log = UsageLog::default();
        let t = Instant::now();
        let first = log.lines(&shown("7d 90% left", None), &[], &[], t);
        assert_eq!(first, Some(vec!["work  7d 90% left".to_string()]));
        for (minutes, age) in [(6, "read 6m ago"), (7, "read 7m ago")] {
            let again = log.lines(
                &shown("7d 90% left", Some(age)),
                &[],
                &[],
                t + Duration::from_secs(minutes * 60),
            );
            assert_eq!(again, None, "{age}");
        }
    }

    #[test]
    fn anything_else_that_changes_is_logged_with_its_age() {
        let mut log = UsageLog::default();
        let t = Instant::now();
        log.lines(&shown("7d 90% left", None), &[], &[], t);
        let moved = log.lines(&shown("7d 89% left", Some("read 6m ago")), &[], &[], t);
        assert_eq!(
            moved,
            Some(vec!["work  7d 89% left (read 6m ago)".to_string()])
        );
        let refusing = [("work".to_string(), "overage".to_string())];
        assert!(log
            .lines(&shown("7d 89% left", None), &[], &refusing, t)
            .is_some());
        assert!(log
            .lines(&shown("7d 89% left", None), &unread("throttled"), &[], t)
            .is_some());
        assert!(log.lines(&[], &unread("throttled"), &[], t).is_some());
    }

    /// The wait before an account on its 1-year token is asked again counts
    /// down every round, like an age.
    #[test]
    fn a_wait_counting_down_is_not_a_change() {
        let mut log = UsageLog::default();
        let t = Instant::now();
        let why = |min: u32| format!("got HTTP 529{}{min} min", crate::long_token::NEXT_TRY);
        assert!(log.lines(&[], &unread(&why(14)), &[], t).is_some());
        assert_eq!(log.lines(&[], &unread(&why(13)), &[], t), None);
        let other = format!("got HTTP 401{}13 min", crate::long_token::NEXT_TRY);
        assert!(log.lines(&[], &unread(&other), &[], t).is_some());
    }

    /// A quiet log still shows that readings are being taken, and how old
    /// they are.
    #[test]
    fn an_unchanged_block_is_logged_once_an_hour() {
        let mut log = UsageLog::default();
        let t = Instant::now();
        let at = |minutes: u64| t + Duration::from_secs(minutes * 60);
        assert!(log
            .lines(&shown("7d 90% left", None), &[], &[], t)
            .is_some());
        let old = shown("7d 90% left", Some("read 59m ago"));
        assert_eq!(log.lines(&old, &[], &[], at(59)), None);
        assert_eq!(
            log.lines(&old, &[], &[], at(60)),
            Some(vec!["work  7d 90% left (read 59m ago)".to_string()])
        );
        assert_eq!(
            log.lines(&old, &[], &[], at(61)),
            None,
            "from the last time"
        );
    }
}
