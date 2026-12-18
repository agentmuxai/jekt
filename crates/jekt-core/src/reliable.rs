//! Reliable delivery (2.1, section 4): the decisions of the sender's outbox and of the receiver's dedup record, as pure
//! functions of the state they are given and the clock. Storage, transports and the receipts' signing stay with the caller.

use serde_json::Value;

use crate::canonical::{self, CanonError};
use crate::error::Refusal;
use crate::keys;
use crate::receipt::{Receipt, State};

/// Most attempts of one message (section 4.2, item 4).
pub const MAX_ATTEMPTS: u32 = 24;
/// Most answers a receiver gives one message, copies included (section 4.4, rule 2).
pub const MAX_ANSWERS: u32 = 24;
/// Delay after the first, second, ... sixth attempt; the sixth stays for every later one (section 4.2).
pub const DELAYS_SECS: [i64; 6] = [5, 15, 60, 300, 900, 1800];
/// Most a delay is lengthened by chance, in thousandths.
pub const MAX_JITTER_PER_MILLE: i64 = 200;
/// A message with fewer seconds left than this is not sent again (section 4.2, item 3).
pub const MIN_LEFT_SECS: i64 = 5;

/// The delay after `attempts_made` attempts (at least 1), lengthened by `jitter_per_mille` thousandths (0 to 200).
pub fn delay_secs(attempts_made: u32, jitter_per_mille: i64) -> i64 {
    let index = (attempts_made.max(1) as usize - 1).min(DELAYS_SECS.len() - 1);
    let base = DELAYS_SECS[index];
    base + base * jitter_per_mille.clamp(0, MAX_JITTER_PER_MILLE) / 1000
}

/// An outbox entry, as far as the schedule is concerned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderEntry {
    /// Attempts made so far (1 once the first was sent).
    pub attempts: u32,
    /// Most attempts for this peer: 24 for one that advertises `resend`, 1 for any other (section 6.2).
    pub max_attempts: u32,
    /// When the last attempt was made.
    pub last_at: i64,
    /// How long the hop the last attempt took keeps a message (0 for a direct path).
    pub hop_life_secs: i64,
    /// The message's `expires`.
    pub expires: i64,
    /// The receiver answered `accepted`.
    pub accepted: bool,
    /// A terminal receipt was verified.
    pub terminal: bool,
}

/// When the next attempt may be made, if there is to be one.
pub fn next_attempt_at(entry: &SenderEntry, jitter_per_mille: i64) -> Option<i64> {
    if entry.terminal || entry.accepted || entry.attempts >= entry.max_attempts.min(MAX_ATTEMPTS) {
        return None;
    }
    let wait = delay_secs(entry.attempts, jitter_per_mille).max(entry.hop_life_secs);
    let at = entry.last_at.saturating_add(wait);
    (entry.expires > at.saturating_add(MIN_LEFT_SECS)).then_some(at)
}

/// What the sending agent is shown while a message is not final (section 4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    /// The first attempt was made and nothing more is due.
    Sent,
    /// Attempt `attempts` was made; the next is due at `next_at`.
    Resending { attempts: u32, next_at: i64 },
    /// The receiver took responsibility.
    Accepted,
    /// The receiver took responsibility and `expires` came without a terminal receipt: the sender ends it.
    Expired,
    /// Nothing more will be sent and nothing was learned: the outcome is unknown.
    GaveUp,
    /// A terminal receipt ended it.
    Done,
}

impl Phase {
    /// The word the sending agent reads.
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Sent => "sent",
            Phase::Resending { .. } => "resending",
            Phase::Accepted => "accepted",
            Phase::Expired => "expired",
            Phase::GaveUp => "gave up",
            Phase::Done => "done",
        }
    }
}

/// The phase of an entry at `now`.
pub fn phase(entry: &SenderEntry, now: i64, jitter_per_mille: i64) -> Phase {
    if entry.terminal {
        return Phase::Done;
    }
    if entry.accepted {
        return if now >= entry.expires {
            Phase::Expired
        } else {
            Phase::Accepted
        };
    }
    if let Some(next_at) = next_attempt_at(entry, jitter_per_mille) {
        return if now >= entry.expires {
            Phase::GaveUp
        } else if entry.attempts <= 1 {
            Phase::Sent
        } else {
            Phase::Resending {
                attempts: entry.attempts,
                next_at,
            }
        };
    }
    // No attempt is due: the last one gets one more delay to be answered, but never past `expires`.
    // A peer that is sent once stays `sent` until `expires` (section 6.2).
    let last_chance = if entry.max_attempts <= 1 {
        entry.expires
    } else {
        entry
            .last_at
            .saturating_add(delay_secs(entry.attempts, 0))
            .min(entry.expires)
    };
    if now >= last_chance {
        Phase::GaveUp
    } else {
        Phase::Sent
    }
}

/// What a verified receipt does to an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// The receiver took responsibility: stop resending, wait for the end.
    Accepted,
    /// The entry ends.
    End(Ended),
    /// The receiver is full (`busy`): keep the entry and go on with the schedule.
    Retry,
}

/// How a message ended by a receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ended {
    Delivered,
    /// `replayed` for a later attempt, from a peer that does not take copies (section 6.2).
    DeliveredProbably,
    Refused(String),
    Expired,
}

/// What `receipt`, which names attempt number `attempt` (1-based), does to the entry. `peer_resend` is whether the peer
/// advertises `resend`: such a peer says `replayed` only for a different message, which is a plain refusal.
pub fn receipt_effect(receipt: &Receipt, attempt: usize, peer_resend: bool) -> Effect {
    match receipt.state {
        State::Accepted => Effect::Accepted,
        State::Delivered => Effect::End(Ended::Delivered),
        State::Expired => Effect::End(Ended::Expired),
        State::Refused => {
            let code = receipt.reason.clone().unwrap_or_default();
            if code == Refusal::Busy.code() {
                Effect::Retry
            } else if code == Refusal::Replayed.code() && attempt > 1 && !peer_resend {
                Effect::End(Ended::DeliveredProbably)
            } else {
                Effect::End(Ended::Refused(code))
            }
        }
    }
}

/// The digest two copies of one message share: the canonical envelope without `created` and `attempt` (section 3), the
/// only fields an attempt may change. A copy whose digest differs is a different message under the same `id`.
pub fn message_digest(envelope: &Value) -> Result<String, CanonError> {
    let mut members = envelope.as_object().cloned().unwrap_or_default();
    members.remove("created");
    members.remove("attempt");
    let bytes = canonical::canonicalize(&Value::Object(members))?;
    Ok(keys::sha256_b64url(&bytes))
}

/// The receiver's record of a message it took (section 4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DedupRecord {
    pub digest: String,
    /// The hash of the first attempt.
    pub first_env: String,
    pub state: State,
    /// The code, with `refused`.
    pub reason: Option<String>,
    pub expires: Option<i64>,
    /// The record is kept until this time (section 4.4, rule 1).
    pub kept_until: i64,
    /// Answers given so far.
    pub answers: u32,
    /// The `env` of every attempt answered, so each attempt is answered once.
    pub answered: Vec<String>,
}

impl DedupRecord {
    /// A record made when the first copy was taken, in `state`, at `now`, with the signature window `window_secs`.
    pub fn new(
        state: State,
        digest: &str,
        env: &str,
        expires: Option<i64>,
        now: i64,
        window_secs: i64,
    ) -> DedupRecord {
        DedupRecord {
            digest: digest.to_string(),
            first_env: env.to_string(),
            state,
            reason: None,
            expires,
            kept_until: expires.unwrap_or(now).saturating_add(window_secs),
            answers: 1,
            answered: vec![env.to_string()],
        }
    }

    /// The record that a copy was answered, for attempt `env`.
    pub fn note_answer(&mut self, env: &str) {
        self.answers += 1;
        self.answered.push(env.to_string());
    }
}

/// A copy of a message arriving.
#[derive(Clone, Copy, Debug)]
pub struct Arrival<'a> {
    pub digest: &'a str,
    /// The hash of this attempt's signed bytes: the receipt names it.
    pub env: &'a str,
    pub now: i64,
    /// The dedup store has no room for a new record.
    pub store_full: bool,
}

/// What a receiver does with a copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// No record: this is the first copy; take it and write a record.
    First,
    /// Refuse the copy (`expired`, `replayed` or `busy`): a `refused` receipt for this attempt, nothing delivered and nothing
    /// noted in the record.
    Refuse(Refusal),
    /// Answer with a new receipt for this attempt carrying the recorded state; deliver nothing. The caller notes the answer
    /// ([`DedupRecord::note_answer`]).
    Receipt {
        state: State,
        reason: Option<Refusal>,
    },
    /// Answer nothing.
    Silent,
}

/// Section 4.4, rules 2 to 4, for a message whose envelope already passed the checks of part 1, section 5.3.
pub fn decide_copy(record: Option<&DedupRecord>, a: &Arrival) -> Answer {
    let refuse = Answer::Refuse;
    let Some(record) = record.filter(|r| a.now <= r.kept_until) else {
        return if a.store_full {
            refuse(Refusal::Busy)
        } else {
            Answer::First
        };
    };
    if record.expires.is_some_and(|e| e <= a.now) {
        return refuse(Refusal::Expired);
    }
    if record.digest != a.digest {
        return refuse(Refusal::Replayed);
    }
    if record.answers >= MAX_ANSWERS || record.answered.iter().any(|e| e == a.env) {
        return Answer::Silent;
    }
    match record.state {
        State::Accepted => Answer::Receipt {
            state: State::Accepted,
            reason: None,
        },
        State::Delivered => Answer::Receipt {
            state: State::Delivered,
            reason: None,
        },
        State::Expired => Answer::Receipt {
            state: State::Expired,
            reason: None,
        },
        State::Refused => Answer::Receipt {
            state: State::Refused,
            reason: record.reason.as_deref().and_then(Refusal::from_code),
        },
    }
}

/// What a receiver that restarts owes a message it recorded as `accepted` (section 4.4, rule 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owed {
    Deliver,
    Expire,
}

/// `None` for a record that owes nothing.
pub fn owed(record: &DedupRecord, now: i64) -> Option<Owed> {
    if record.state != State::Accepted {
        return None;
    }
    Some(if record.expires.is_some_and(|e| e <= now) {
        Owed::Expire
    } else {
        Owed::Deliver
    })
}

/// A receiver that lost its records refuses what was created before it started, for one window (section 4.4, rule 1).
pub fn refuse_unrecorded(created: i64, started_at: i64, now: i64, window_secs: i64) -> bool {
    created < started_at && now < started_at.saturating_add(window_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry() -> SenderEntry {
        SenderEntry {
            attempts: 1,
            max_attempts: MAX_ATTEMPTS,
            last_at: 1000,
            hop_life_secs: 0,
            expires: 1000 + 86_400,
            accepted: false,
            terminal: false,
        }
    }

    fn record(state: State) -> DedupRecord {
        DedupRecord::new(state, "d1", "e1", Some(5000), 1000, 2100)
    }

    fn arrival<'a>(digest: &'a str, env: &'a str, now: i64) -> Arrival<'a> {
        Arrival {
            digest,
            env,
            now,
            store_full: false,
        }
    }

    #[test]
    fn the_delays_are_the_schedule_and_the_last_one_stays() {
        let got: Vec<_> = (1..=8).map(|n| delay_secs(n, 0)).collect();
        assert_eq!(got, [5, 15, 60, 300, 900, 1800, 1800, 1800]);
        assert_eq!(delay_secs(1, 200), 6);
        assert_eq!(
            delay_secs(6, 1000),
            1800 + 360,
            "chance is capped at 20 per cent"
        );
        assert_eq!(delay_secs(1, -5), 5);
    }

    #[test]
    fn the_next_attempt_waits_for_the_delay_and_the_hop_life() {
        let mut e = entry();
        assert_eq!(next_attempt_at(&e, 0), Some(1005));
        e.hop_life_secs = 1800;
        assert_eq!(next_attempt_at(&e, 0), Some(2800));
        e.hop_life_secs = 0;
        e.accepted = true;
        assert_eq!(next_attempt_at(&e, 0), None);
        e.accepted = false;
        e.attempts = 24;
        assert_eq!(next_attempt_at(&e, 0), None);
        e.attempts = 1;
        e.max_attempts = 1;
        assert_eq!(
            next_attempt_at(&e, 0),
            None,
            "a peer that does not take copies is sent once"
        );
        e.max_attempts = 24;
        e.expires = 1010;
        assert_eq!(next_attempt_at(&e, 0), None, "no resend with seconds left");
    }

    #[test]
    fn a_message_ends_as_gave_up_and_never_in_silence() {
        let mut e = entry();
        e.max_attempts = 1;
        assert_eq!(phase(&e, 1005, 0), Phase::Sent);
        assert_eq!(phase(&e, e.expires, 0), Phase::GaveUp);
        let mut e = entry();
        e.attempts = 3;
        assert_eq!(
            phase(&e, 1002, 0),
            Phase::Resending {
                attempts: 3,
                next_at: 1060
            }
        );
        e.attempts = 24;
        assert_eq!(phase(&e, 1000 + 1799, 0), Phase::Sent);
        assert_eq!(phase(&e, 1000 + 1800, 0), Phase::GaveUp);
        e.accepted = true;
        assert_eq!(phase(&e, 5000, 0), Phase::Accepted);
        assert_eq!(phase(&e, e.expires, 0), Phase::Expired);
        e.terminal = true;
        assert_eq!(phase(&e, 5000, 0), Phase::Done);
    }

    fn receipt(state: State, reason: Option<Refusal>) -> Receipt {
        Receipt::new(
            "msg-0000001",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            state,
            reason,
            1,
            "x",
        )
    }

    #[test]
    fn a_receipt_ends_the_entry_or_not() {
        let r = |s, c| receipt_effect(&receipt(s, c), 1, false);
        assert_eq!(r(State::Accepted, None), Effect::Accepted);
        assert_eq!(r(State::Delivered, None), Effect::End(Ended::Delivered));
        assert_eq!(r(State::Expired, None), Effect::End(Ended::Expired));
        assert_eq!(
            r(State::Refused, Some(Refusal::NotPermitted)),
            Effect::End(Ended::Refused("not_permitted".into()))
        );
        assert_eq!(r(State::Refused, Some(Refusal::Busy)), Effect::Retry);
        let replayed = receipt(State::Refused, Some(Refusal::Replayed));
        assert_eq!(
            receipt_effect(&replayed, 1, false),
            Effect::End(Ended::Refused("replayed".into()))
        );
        assert_eq!(
            receipt_effect(&replayed, 2, false),
            Effect::End(Ended::DeliveredProbably)
        );
        assert_eq!(
            receipt_effect(&replayed, 2, true),
            Effect::End(Ended::Refused("replayed".into())),
            "a peer that takes copies says replayed for a different message"
        );
    }

    #[test]
    fn the_digest_ignores_only_created_and_attempt() {
        let a = json!({"id": "m", "created": 1, "body": {"text": "x"}});
        let b = json!({"id": "m", "created": 99, "attempt": 3, "body": {"text": "x"}});
        let c = json!({"id": "m", "created": 1, "body": {"text": "y"}});
        assert_eq!(message_digest(&a).unwrap(), message_digest(&b).unwrap());
        assert_ne!(message_digest(&a).unwrap(), message_digest(&c).unwrap());
    }

    #[test]
    fn a_copy_gets_the_recorded_state_for_its_own_attempt() {
        for state in [State::Accepted, State::Delivered, State::Expired] {
            let r = record(state);
            assert_eq!(
                decide_copy(Some(&r), &arrival("d1", "e2", 1100)),
                Answer::Receipt {
                    state,
                    reason: None
                }
            );
        }
        assert_eq!(decide_copy(None, &arrival("d1", "e1", 1100)), Answer::First);
    }

    #[test]
    fn each_attempt_is_answered_once_and_a_message_at_most_24_times() {
        let mut r = record(State::Delivered);
        assert_eq!(
            decide_copy(Some(&r), &arrival("d1", "e1", 1100)),
            Answer::Silent
        );
        for n in 2..=MAX_ANSWERS {
            let env = format!("e{n}");
            assert!(matches!(
                decide_copy(Some(&r), &arrival("d1", &env, 1100)),
                Answer::Receipt { .. }
            ));
            r.note_answer(&env);
        }
        assert_eq!(r.answers, MAX_ANSWERS);
        assert_eq!(
            decide_copy(Some(&r), &arrival("d1", "e99", 1100)),
            Answer::Silent
        );
    }

    #[test]
    fn a_different_message_under_a_used_id_is_replayed_and_nothing_is_noted() {
        let r = record(State::Delivered);
        assert_eq!(
            decide_copy(Some(&r), &arrival("other", "e2", 1100)),
            Answer::Refuse(Refusal::Replayed)
        );
        assert_eq!(r.answers, 1);
    }

    #[test]
    fn after_expires_nothing_is_delivered_whatever_the_record_says() {
        let r = record(State::Delivered);
        assert_eq!(
            decide_copy(Some(&r), &arrival("d1", "e2", 5000)),
            Answer::Refuse(Refusal::Expired)
        );
        // The record outlives `expires` by one window and then is gone: the next copy is a first copy.
        assert_eq!(r.kept_until, 5000 + 2100);
        assert_eq!(
            decide_copy(Some(&r), &arrival("d1", "e2", 7101)),
            Answer::First
        );
    }

    #[test]
    fn a_full_store_says_busy_to_a_new_id_and_never_forgets_a_record() {
        let full = Arrival {
            store_full: true,
            ..arrival("d1", "e1", 1100)
        };
        assert_eq!(decide_copy(None, &full), Answer::Refuse(Refusal::Busy));
        let r = record(State::Accepted);
        let copy = Arrival {
            store_full: true,
            ..arrival("d1", "e2", 1100)
        };
        assert!(matches!(
            decide_copy(Some(&r), &copy),
            Answer::Receipt {
                state: State::Accepted,
                ..
            }
        ));
    }

    #[test]
    fn a_taken_message_is_owed_across_a_restart() {
        let r = record(State::Accepted);
        assert_eq!(owed(&r, 1500), Some(Owed::Deliver));
        assert_eq!(owed(&r, 5000), Some(Owed::Expire));
        assert_eq!(owed(&record(State::Delivered), 1500), None);
    }

    #[test]
    fn a_receiver_without_records_refuses_what_is_older_than_itself_for_one_window() {
        assert!(refuse_unrecorded(900, 1000, 1500, 2100));
        assert!(!refuse_unrecorded(1000, 1000, 1500, 2100));
        assert!(!refuse_unrecorded(900, 1000, 3100, 2100));
    }
}
