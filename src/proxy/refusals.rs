//! What the accounts' own answers say against giving them a turn.
//!
//! An answer is about what was asked of the account:
//! - One of the account's own windows (`5h`, `7d`) refused: the account serves
//!   nothing until that is over.
//! - Something else is named: the week of one model (`7d_oi`), or credits a model
//!   needs. The account goes on serving the others, so this is about the model that
//!   was asked. An answer about another model says nothing about it.
//! - Nothing is named: that model is left alone for a quarter of an hour. If it went on
//!   refusing it may be the account's trouble as well, so for other models everybody
//!   else goes first.
//!
//! Which models share a window is not written down anywhere: each one is found out by
//! being asked.

use super::pick::Standing;
use super::ratelimit::{from_headers, Closed, Quota, SPENT_FOR_SECS};
use std::collections::HashMap;

/// A closed window is asked about again after that long, whatever its reset says. It
/// can be a week away, and a limit lifted by hand or by a new plan shows in no reading
/// for a model, nor for an account whose token has lapsed.
const ASK_AGAIN_SECS: i64 = 5 * 3600;

#[derive(Clone, Debug)]
struct Hold {
    standing: Standing,
    until: i64,
    /// The end the answer stated, if it did.
    reset: Option<i64>,
    /// What to show for it.
    why: String,
}

fn held_until(reset: Option<i64>, now: i64) -> i64 {
    reset
        .unwrap_or(now + SPENT_FOR_SECS)
        .min(now + ASK_AGAIN_SECS)
}

impl Hold {
    fn of_the_model(standing: Standing, q: &Quota, now: i64) -> Hold {
        let reset = q.model_closed_until();
        Hold {
            standing,
            until: held_until(reset, now),
            reset,
            why: q.closed_windows().join(", "),
        }
    }
}

/// One answer, as far as it says something about its account.
pub struct Answer<'a> {
    pub status: u16,
    pub headers: &'a [(String, String)],
    /// It refused, and went on refusing when asked again.
    pub insisted: bool,
}

#[derive(Default)]
pub struct Refusals {
    /// Against an account, with the windows its last answer stated and when.
    accounts: HashMap<String, (Hold, Quota, i64)>,
    /// Against one model on an account. A request that names no model is under "".
    models: HashMap<(String, String), Hold>,
}

impl Refusals {
    pub fn answered(&mut self, name: &str, model: Option<&str>, answer: &Answer, now: i64) {
        let refused = answer.status == 429;
        let stated = from_headers(answer.headers);
        let closed = stated.as_ref().map_or(Closed::Nothing, Quota::closed);
        let standing = if refused {
            Standing::Refused
        } else {
            Standing::Extra
        };
        let asked = (name.to_string(), model.unwrap_or_default().to_string());
        if let Some(q) = stated.as_ref().filter(|_| closed == Closed::Account) {
            self.hold_account(name, standing, q.account_closed_until(), q, now);
            if q.names_a_model() {
                let hold = Hold::of_the_model(standing, q, now);
                self.models.insert(asked, hold);
            } else if q.states_a_model() {
                self.models.remove(&asked);
            }
            return;
        }
        // Its own windows are open: whatever closed one before is over.
        if stated.as_ref().is_some_and(Quota::states_the_account) {
            self.accounts.remove(name);
        }
        match (closed, stated) {
            (Closed::Other, Some(q)) => {
                let hold = Hold::of_the_model(standing, &q, now);
                self.models.insert(asked, hold);
            }
            // Without a reason. What is known already is worth more.
            (_, stated) if refused && (answer.insisted || model.is_some()) => {
                let standing = if answer.insisted {
                    Standing::Refused
                } else {
                    Standing::Unexplained
                };
                let known = self.models.get(&asked).filter(|hold| now < hold.until);
                if known.map(|hold| hold.standing).unwrap_or_default() < standing {
                    let hold = Hold {
                        standing,
                        until: held_until(None, now),
                        reset: None,
                        why: String::new(),
                    };
                    self.models.insert(asked, hold);
                }
                if answer.insisted && self.of_the_account(name, now) == Standing::Open {
                    let q = stated.unwrap_or_default();
                    self.hold_account(name, Standing::Doubted, None, &q, now);
                }
            }
            (_, Some(_)) if (200..300).contains(&answer.status) => {
                self.models.remove(&asked);
            }
            _ => {}
        }
    }

    /// It does not have this model, and another account does.
    pub fn lacks(&mut self, name: &str, model: &str, now: i64) {
        let hold = Hold {
            standing: Standing::Unexplained,
            until: held_until(None, now),
            reset: None,
            why: String::new(),
        };
        self.models
            .insert((name.to_string(), model.to_string()), hold);
    }

    fn hold_account(
        &mut self,
        name: &str,
        standing: Standing,
        reset: Option<i64>,
        q: &Quota,
        now: i64,
    ) {
        let hold = Hold {
            standing,
            until: held_until(reset, now),
            reset,
            why: q.closed_windows().join(", "),
        };
        self.accounts
            .insert(name.to_string(), (hold, q.clone(), now));
    }

    fn of_the_account(&self, name: &str, now: i64) -> Standing {
        self.accounts
            .get(name)
            .filter(|(hold, ..)| now < hold.until)
            .map(|(hold, ..)| hold.standing)
            .unwrap_or_default()
    }

    pub fn standing(&self, name: &str, model: Option<&str>, now: i64) -> Standing {
        let asked = (name.to_string(), model.unwrap_or_default().to_string());
        let model = self.models.get(&asked).filter(|hold| now < hold.until);
        self.of_the_account(name, now)
            .max(model.map(|hold| hold.standing).unwrap_or_default())
    }

    /// When this account serves this model again, as far as anybody said. `known` is
    /// the account's next reset from elsewhere, for a refusal that stated none.
    pub fn opens(
        &self,
        name: &str,
        model: Option<&str>,
        known: Option<i64>,
        now: i64,
    ) -> Option<i64> {
        let refused = |hold: &&Hold| hold.standing == Standing::Refused && now < hold.until;
        let asked = (name.to_string(), model.unwrap_or_default().to_string());
        let account = self.accounts.get(name).map(|(hold, ..)| hold);
        let account = account.filter(refused).map(|hold| hold.reset.or(known));
        let model = self.models.get(&asked).filter(refused);
        match (account, model.map(|hold| hold.reset)) {
            (Some(account), Some(model)) => account.zip(model).map(|(a, m)| a.max(m)),
            (Some(reset), None) | (None, Some(reset)) => reset,
            (None, None) => known,
        }
    }

    /// The user named it, and may know better than anything on record.
    pub fn forget(&mut self, name: &str) {
        self.accounts.remove(name);
        self.models.retain(|(account, _), _| account != name);
    }

    /// Whether a reading asked for at `asked_at` ends the hold on the account.
    pub fn refute(
        &mut self,
        name: &str,
        asked_at: i64,
        five_h: Option<f64>,
        seven_d: Option<f64>,
    ) -> bool {
        let over = self
            .accounts
            .get(name)
            .is_some_and(|(_, q, at)| *at < asked_at && q.refuted_by(five_h, seven_d));
        if over {
            self.accounts.remove(name);
        }
        over
    }

    /// What the log says of an account that refuses turns: the windows, or the models
    /// it refuses. `None` for one that takes whatever it is asked.
    pub fn shown(&self, name: &str, now: i64) -> Option<String> {
        let refuses = |hold: &Hold| hold.standing >= Standing::Unexplained && now < hold.until;
        if let Some((hold, ..)) = self.accounts.get(name) {
            if refuses(hold) {
                return Some(hold.why.clone());
            }
        }
        let mut models: Vec<String> = self
            .models
            .iter()
            .filter(|((account, _), hold)| account == name && refuses(hold))
            .map(|((_, model), _)| match model.as_str() {
                "" => String::new(),
                model => format!("{model} only"),
            })
            .collect();
        models.sort();
        (!models.is_empty()).then(|| models.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FABLE: Option<&str> = Some("claude-fable-5-1");
    const OPUS: Option<&str> = Some("claude-opus-5-5");
    const T: i64 = 1_794_000_000;
    const WEEK: i64 = 1_794_150_000;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| {
                let name = match *name {
                    "x-should-retry" => name.to_string(),
                    _ => format!("anthropic-ratelimit-unified-{name}"),
                };
                (name, value.to_string())
            })
            .collect()
    }

    fn hears(r: &mut Refusals, model: Option<&str>, status: u16, said: &[(&str, &str)], now: i64) {
        let answer = Answer {
            status,
            headers: &headers(said),
            insisted: false,
        };
        r.answered("a", model, &answer, now);
    }

    fn insists(r: &mut Refusals, model: Option<&str>, said: &[(&str, &str)], now: i64) {
        let answer = Answer {
            status: 429,
            headers: &headers(said),
            insisted: true,
        };
        r.answered("a", model, &answer, now);
    }

    /// Captured from the real API (router-for-me/CLIProxyAPI#7197), with the usual 200
    /// for another model on the same token seconds later.
    const FABLE_IS_OUT: &[(&str, &str)] = &[
        ("x-should-retry", "true"),
        ("status", "rejected"),
        ("representative-claim", "seven_day_overage_included"),
        ("7d-status", "allowed"),
        ("7d-utilization", "0.62"),
        ("7d-reset", "1794150000"),
        ("7d_oi-status", "rejected"),
        ("7d_oi-utilization", "1.0"),
        ("7d_oi-reset", "1794150000"),
        ("overage-status", "rejected"),
        ("overage-disabled-reason", "out_of_credits"),
        ("reset", "1794150000"),
    ];
    const OPUS_IS_FINE: &[(&str, &str)] = &[
        ("status", "allowed"),
        ("7d-status", "allowed"),
        ("7d-utilization", "0.62"),
        ("7d-reset", "1794150000"),
    ];

    #[test]
    fn the_week_of_one_model_is_over_for_that_model_only() {
        let mut r = Refusals::default();
        hears(&mut r, FABLE, 429, FABLE_IS_OUT, T);
        for (model, standing) in [
            (FABLE, Standing::Refused),
            (OPUS, Standing::Open),
            (None, Standing::Open),
        ] {
            assert_eq!(r.standing("a", model, T), standing, "{model:?}");
            assert_eq!(r.standing("b", model, T), Standing::Open, "another account");
        }
        // Served and refused turns for the other model leave it as it is.
        hears(&mut r, OPUS, 200, OPUS_IS_FINE, T + 1);
        assert_eq!(r.standing("a", FABLE, T + 1), Standing::Refused);
        // An answer for the model itself does not.
        let allowed = [OPUS_IS_FINE, &[("7d_oi-status", "allowed")]].concat();
        hears(&mut r, FABLE, 200, &allowed, T + 2);
        assert_eq!(r.standing("a", FABLE, T + 2), Standing::Open);
    }

    /// "Usage credits are required for this model": the account's windows are open or
    /// not mentioned, and the reset is the turn of the month.
    #[test]
    fn credits_that_one_model_needs_hold_only_that_model() {
        for said in [
            &[
                ("status", "rejected"),
                ("credits-status", "rejected"),
                ("credits-reset", "1796083200"),
            ][..],
            &[
                ("status", "rejected"),
                ("credits-remaining", "0"),
                ("reset", "1796083200"),
            ],
            &[
                ("status", "rejected"),
                ("representative-claim", "seven_day_opus"),
                ("reset", "1796083200"),
            ],
            &[
                ("status", "rejected"),
                ("5h-status", "allowed"),
                ("7d-status", "allowed"),
                ("reset", "1796083200"),
            ],
        ] {
            let mut r = Refusals::default();
            hears(&mut r, FABLE, 429, said, T);
            assert_eq!(r.standing("a", FABLE, T), Standing::Refused, "{said:?}");
            assert_eq!(r.standing("a", OPUS, T), Standing::Open, "{said:?}");
            assert_eq!(
                r.standing("a", FABLE, T + ASK_AGAIN_SECS),
                Standing::Open,
                "not until the turn of the month: {said:?}"
            );
        }
    }

    #[test]
    fn a_window_of_the_account_is_over_for_every_model() {
        for window in ["5h", "7d", "30d"] {
            let (status, reset) = (format!("{window}-status"), format!("{window}-reset"));
            let said = [
                ("status", "rejected"),
                (status.as_str(), "rejected"),
                (reset.as_str(), "1794150000"),
                ("7d_oi-status", "rejected"),
            ];
            let mut r = Refusals::default();
            hears(&mut r, FABLE, 429, &said, T);
            for model in [FABLE, OPUS, None] {
                assert_eq!(
                    r.standing("a", model, T + ASK_AGAIN_SECS - 1),
                    Standing::Refused
                );
                assert_eq!(r.standing("a", model, T + ASK_AGAIN_SECS), Standing::Open);
            }
        }
        // A refusal that says no more than that says it of the account.
        for said in [
            &[("status", "rejected")][..],
            &[
                ("status", "rejected"),
                ("representative-claim", "five_hour"),
            ],
        ] {
            let mut r = Refusals::default();
            hears(&mut r, FABLE, 429, said, T);
            assert_eq!(r.standing("a", OPUS, T), Standing::Refused, "{said:?}");
            assert_eq!(r.standing("a", OPUS, T + SPENT_FOR_SECS), Standing::Open);
        }
        // Which a second one without a word does not weaken.
        let mut r = Refusals::default();
        let week = [("7d-status", "rejected"), ("7d-reset", "1794150000")];
        hears(&mut r, FABLE, 429, &week, T);
        insists(&mut r, FABLE, &[], T);
        assert_eq!(
            r.standing("a", OPUS, T + ASK_AGAIN_SECS - 1),
            Standing::Refused
        );
    }

    /// An answer states the reset of every window, and the soonest is mostly that of
    /// one that is open, or of the model's own.
    #[test]
    fn a_hold_lasts_as_long_as_the_window_that_closed() {
        let soon = (T + 60).to_string();
        let week = [
            ("status", "rejected"),
            ("5h-status", "allowed"),
            ("5h-reset", soon.as_str()),
            ("7d-status", "rejected"),
            ("7d-reset", "1794150000"),
            ("7d_oi-status", "rejected"),
            ("7d_oi-reset", soon.as_str()),
        ];
        let mut both = week;
        both[1].1 = "rejected";
        for said in [week, both] {
            let mut r = Refusals::default();
            hears(&mut r, FABLE, 429, &said, T);
            let again = T + ASK_AGAIN_SECS;
            assert_eq!(r.standing("a", OPUS, again - 1), Standing::Refused);
            assert_eq!(r.standing("a", OPUS, again), Standing::Open);
            // The model's own window is over in a minute, the account's is not.
            assert_eq!(r.standing("a", FABLE, T + 60), Standing::Refused);
        }
        // The five hours alone are over in a minute, whatever the week says.
        let mut five = week;
        (five[1].1, five[3].1) = ("rejected", "allowed");
        let mut r = Refusals::default();
        hears(&mut r, FABLE, 429, &five, T);
        assert_eq!(r.standing("a", OPUS, T + 59), Standing::Refused);
        assert_eq!(r.standing("a", OPUS, T + 60), Standing::Open);
    }

    /// The window of a model can be a week long, and be opened early by hand.
    #[test]
    fn a_model_is_asked_again_at_its_reset_or_after_five_hours() {
        for (now, until) in [(WEEK - 60, WEEK), (T, T + ASK_AGAIN_SECS)] {
            let mut r = Refusals::default();
            hears(&mut r, FABLE, 429, FABLE_IS_OUT, now);
            assert_eq!(r.standing("a", FABLE, until - 1), Standing::Refused);
            assert_eq!(r.standing("a", FABLE, until), Standing::Open);
        }
    }

    /// Asked four times and refused without a reason. For another model everybody else
    /// goes first, but the turn does not fail for not asking.
    #[test]
    fn a_refusal_without_a_reason_is_the_models_and_a_doubt_for_the_rest() {
        for said in [
            &[("x-should-retry", "true")][..],
            &[("status", "allowed"), ("overage-status", "rejected")],
        ] {
            let mut r = Refusals::default();
            insists(&mut r, FABLE, said, T);
            assert_eq!(r.standing("a", FABLE, T), Standing::Refused, "{said:?}");
            assert_eq!(r.standing("a", OPUS, T), Standing::Doubted, "{said:?}");
            for model in [FABLE, OPUS] {
                assert_eq!(r.standing("a", model, T + SPENT_FOR_SECS), Standing::Open);
            }
            // Asked once, it may be a moment's trouble.
            let mut r = Refusals::default();
            hears(&mut r, FABLE, 429, said, T);
            assert_eq!(r.standing("a", FABLE, T), Standing::Unexplained);
            assert_eq!(r.standing("a", OPUS, T), Standing::Open, "{said:?}");
            // Which does not weaken what is known.
            hears(&mut r, FABLE, 429, FABLE_IS_OUT, T);
            hears(&mut r, FABLE, 429, said, T);
            assert_eq!(r.standing("a", FABLE, T), Standing::Refused);
        }
        // Without a model to pin it on, as for Codex, it is the account's.
        let mut r = Refusals::default();
        insists(&mut r, None, &[], T);
        assert_eq!(r.standing("a", None, T), Standing::Refused);
    }

    /// The account runs out of its week, and says that the model has its own again.
    #[test]
    fn a_window_that_is_stated_open_is_open() {
        let mut r = Refusals::default();
        hears(&mut r, FABLE, 429, FABLE_IS_OUT, T);
        let week = [("7d-status", "rejected"), ("7d-reset", "1794000060")];
        let silent = [&week[..], &[("overage-status", "allowed")]].concat();
        hears(&mut r, FABLE, 429, &silent, T);
        assert_eq!(r.standing("a", FABLE, T + 60), Standing::Refused);
        let open = [&week[..], &[("7d_oi-status", "allowed")]].concat();
        hears(&mut r, FABLE, 429, &open, T);
        assert_eq!(r.standing("a", FABLE, T + 59), Standing::Refused);
        assert_eq!(r.standing("a", FABLE, T + 60), Standing::Open);
    }

    /// Of requests that overlap, one can be told why while another is still trying.
    #[test]
    fn a_refusal_without_a_reason_does_not_weaken_what_is_known() {
        let mut r = Refusals::default();
        hears(&mut r, FABLE, 429, FABLE_IS_OUT, T);
        insists(&mut r, FABLE, &[], T + 1);
        assert_eq!(r.opens("a", FABLE, None, T + 1), Some(WEEK));
        let later = T + 1 + SPENT_FOR_SECS;
        assert_eq!(r.standing("a", FABLE, later), Standing::Refused);
        // Nor that the account serves from extra usage only.
        let mut r = Refusals::default();
        let on_extra = [("7d-status", "rejected"), ("7d-reset", "1794150000")];
        hears(&mut r, OPUS, 200, &on_extra, T);
        insists(&mut r, FABLE, &[], T + 1);
        assert_eq!(r.standing("a", OPUS, later), Standing::Extra);
        assert_eq!(r.standing("a", FABLE, T + 1), Standing::Refused);
    }

    /// The last answer's windows came with the week's reset. A burst limit has none of
    /// its own, and held the account out until then: for days.
    #[test]
    fn a_refusal_without_a_reason_does_not_inherit_a_reset() {
        for said in [&[][..], &[("7d-status", "allowed")]] {
            let mut r = Refusals::default();
            hears(&mut r, OPUS, 200, OPUS_IS_FINE, T);
            insists(&mut r, OPUS, said, T);
            let over = T + SPENT_FOR_SECS;
            assert_eq!(r.standing("a", OPUS, over - 1), Standing::Refused);
            assert_eq!(r.standing("a", OPUS, over), Standing::Open, "{said:?}");
        }
    }

    /// Served past a closed window: that is extra usage, which costs money.
    #[test]
    fn an_account_on_extra_usage_goes_behind_the_others() {
        let mut r = Refusals::default();
        let on_extra = [
            ("status", "allowed"),
            ("7d-status", "rejected"),
            ("7d-reset", "1794150000"),
        ];
        hears(&mut r, OPUS, 200, &on_extra, T);
        assert_eq!(r.standing("a", OPUS, T), Standing::Extra);
        assert_eq!(r.standing("a", FABLE, T), Standing::Extra);
        // For the week of one model, only that model.
        let mut r = Refusals::default();
        let on_extra = [
            ("status", "allowed"),
            ("7d-status", "allowed"),
            ("7d_oi-status", "rejected"),
        ];
        hears(&mut r, FABLE, 200, &on_extra, T);
        assert_eq!(r.standing("a", FABLE, T), Standing::Extra);
        assert_eq!(r.standing("a", OPUS, T), Standing::Open);
        hears(&mut r, OPUS, 200, OPUS_IS_FINE, T);
        assert_eq!(r.standing("a", FABLE, T), Standing::Extra);
    }

    /// Nothing about the limits is in a page of another service, or in an answer to a
    /// request that is not metered.
    #[test]
    fn an_answer_without_limits_changes_nothing() {
        let mut r = Refusals::default();
        hears(&mut r, FABLE, 429, FABLE_IS_OUT, T);
        for (model, status) in [(FABLE, 200), (None, 200), (FABLE, 529), (FABLE, 401)] {
            hears(&mut r, model, status, &[], T + 1);
            assert_eq!(r.standing("a", FABLE, T + 1), Standing::Refused);
        }
        let week = [("7d-status", "rejected"), ("7d-reset", "1794150000")];
        hears(&mut r, OPUS, 429, &week, T);
        hears(&mut r, None, 200, &[], T + 1);
        assert_eq!(r.standing("a", OPUS, T + 1), Standing::Refused);
        // One that states the windows, and them open, does.
        hears(&mut r, OPUS, 200, OPUS_IS_FINE, T + 2);
        assert_eq!(r.standing("a", OPUS, T + 2), Standing::Open);
        assert_eq!(r.standing("a", FABLE, T + 2), Standing::Refused);
    }

    /// What a turn with nowhere to go waits for: what was stated, and neither the
    /// quarter of an hour nor the five hours that are ours.
    #[test]
    fn an_account_opens_at_the_resets_that_were_stated() {
        let mut r = Refusals::default();
        let known = Some(T + 77);
        let opens = |r: &Refusals, model| r.opens("a", model, known, T);
        assert_eq!(opens(&r, FABLE), known, "nothing on record");
        hears(&mut r, FABLE, 429, FABLE_IS_OUT, T);
        assert_eq!(opens(&r, FABLE), Some(WEEK));
        assert_eq!(opens(&r, OPUS), known);
        // Both in one answer: the week's end does not bring the model back.
        let mut both = Refusals::default();
        let said = [
            ("7d-status", "rejected"),
            ("7d-reset", "1794000060"),
            ("7d_oi-status", "rejected"),
            ("7d_oi-reset", "1794150000"),
        ];
        hears(&mut both, FABLE, 429, &said, T);
        assert_eq!(opens(&both, FABLE), Some(WEEK));
        assert_eq!(opens(&both, OPUS), Some(T + 60));
        let five = [("5h-status", "rejected"), ("5h-reset", "1794000060")];
        hears(&mut r, OPUS, 429, &five, T);
        assert_eq!(opens(&r, OPUS), Some(T + 60));
        assert_eq!(opens(&r, FABLE), Some(WEEK), "both have to be over");
        // The account's next reset can end a refusal that stated none, unless it was
        // for one model: then it has nothing to do with it.
        let mut r = Refusals::default();
        hears(&mut r, OPUS, 429, &[("5h-status", "rejected")], T);
        assert_eq!(opens(&r, OPUS), known);
        let mut r = Refusals::default();
        hears(&mut r, FABLE, 429, &[("7d_oi-status", "rejected")], T);
        assert_eq!(opens(&r, FABLE), None);
    }

    #[test]
    fn naming_an_account_clears_everything_against_it() {
        let mut r = Refusals::default();
        hears(&mut r, FABLE, 429, FABLE_IS_OUT, T);
        insists(&mut r, OPUS, &[], T);
        let answer = Answer {
            status: 429,
            headers: &headers(FABLE_IS_OUT),
            insisted: false,
        };
        r.answered("ab", FABLE, &answer, T);
        r.forget("a");
        for model in [FABLE, OPUS, None] {
            assert_eq!(r.standing("a", model, T), Standing::Open);
        }
        assert_eq!(r.standing("ab", FABLE, T), Standing::Refused);
    }

    #[test]
    fn a_later_reading_with_room_ends_the_accounts_hold_and_not_the_models() {
        let week = [("7d-status", "rejected"), ("7d-reset", "1794150000")];
        let mut r = Refusals::default();
        hears(&mut r, FABLE, 429, FABLE_IS_OUT, T);
        hears(&mut r, OPUS, 429, &week, T);
        assert!(!r.refute("a", T, Some(0.0), Some(0.0)), "not a later one");
        assert!(!r.refute("a", T + 1, Some(0.0), Some(95.0)));
        assert!(r.refute("a", T + 1, Some(0.0), Some(1.0)));
        assert_eq!(r.standing("a", OPUS, T + 1), Standing::Open);
        assert_eq!(r.standing("a", FABLE, T + 1), Standing::Refused);
        assert!(!r.refute("a", T + 1, Some(0.0), Some(1.0)), "said once");
    }

    #[test]
    fn the_log_names_the_windows_or_the_models() {
        let mut r = Refusals::default();
        assert_eq!(r.shown("a", T), None);
        hears(&mut r, FABLE, 429, FABLE_IS_OUT, T);
        assert_eq!(r.shown("a", T).as_deref(), Some("claude-fable-5-1 only"));
        hears(
            &mut r,
            OPUS,
            429,
            &[("7d-status", "rejected"), ("7d-reset", "1794150000")],
            T,
        );
        assert_eq!(r.shown("a", T).as_deref(), Some("7d"));
        assert_eq!(r.shown("a", WEEK), None);
        let mut r = Refusals::default();
        insists(&mut r, None, &[], T);
        assert_eq!(r.shown("a", T).as_deref(), Some(""));
    }
}
