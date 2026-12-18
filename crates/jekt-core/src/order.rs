//! Per-conversation ordering (2.1, section 5): the tracker a receiver that advertises `seq` keeps for each conversation, as a
//! pure function of what arrived and the clock. It sees only **first copies**: a copy of a message already taken is answered
//! by [`crate::reliable`] and never reaches it.

use std::collections::BTreeMap;

use crate::envelope::Envelope;

/// A conversation forgotten after this many seconds of nothing (section 5.3).
pub const FORGET_AFTER_SECS: i64 = 3600;
/// The order wait a receiver uses unless it is set otherwise, and the most it may be set to (section 5.3, rule 2).
pub const DEFAULT_WAIT_SECS: i64 = 10;
pub const MAX_WAIT_SECS: i64 = 60;

/// The stream a `seq` belongs to (section 5.1): one sending agent on one instance, one receiving agent, and a thread.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Conversation {
    pub from_agent: String,
    pub from_instance: String,
    pub to_agent: String,
    /// `None`: the conversation of messages that name no thread.
    pub thread: Option<String>,
}

impl Conversation {
    /// The conversation an envelope belongs to.
    pub fn of(envelope: &Envelope) -> Conversation {
        Conversation {
            from_agent: envelope.from.agent.clone(),
            from_instance: envelope.from.instance.clone(),
            to_agent: envelope.to.agent.clone(),
            thread: envelope.thread.clone(),
        }
    }
}

/// How a message stands in its conversation: the value of the marker's `ORDER` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    InOrder,
    /// The number was passed already and the message is not a copy.
    Late,
    /// Delivered after the order wait with `k` numbers still missing.
    AfterGap(u64),
}

impl Order {
    /// The exact text of `ORDER=`.
    pub fn marker(self) -> String {
        match self {
            Order::InOrder => "in-order".to_string(),
            Order::Late => "late".to_string(),
            Order::AfterGap(k) => format!("after-gap:{k}"),
        }
    }
}

/// A message to hand to the agent now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub seq: u64,
    pub order: Order,
}

/// What an arrival did.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Outcome {
    /// To deliver now, in this order.
    pub deliver: Vec<Delivery>,
    /// The arriving message waits for a missing number: it is `accepted`, not yet delivered.
    pub held: bool,
}

/// One conversation's state.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Tracker {
    /// The next number expected; `None` before the first, and after the conversation was forgotten.
    next: Option<u64>,
    last_active: i64,
    /// Waiting messages: number to the time its wait ends.
    held: BTreeMap<u64, i64>,
}

impl Tracker {
    pub fn new() -> Tracker {
        Tracker::default()
    }

    /// The next number expected, if any.
    pub fn expected(&self) -> Option<u64> {
        self.next
    }

    /// The numbers waiting, lowest first.
    pub fn waiting(&self) -> Vec<u64> {
        self.held.keys().copied().collect()
    }

    /// A first copy of the message numbered `seq` arrived at `now`; `wait_secs` is the receiver's order wait (clamped to
    /// 1 to [`MAX_WAIT_SECS`]).
    pub fn arrive(&mut self, seq: u64, now: i64, wait_secs: i64) -> Outcome {
        self.forget_if_idle(now);
        self.last_active = now;
        let mut out = Outcome::default();
        match self.next {
            None => self.deliver_in_order(seq, &mut out),
            Some(next) if seq == next => self.deliver_in_order(seq, &mut out),
            Some(next) if seq > next => {
                let wait = wait_secs.clamp(1, MAX_WAIT_SECS);
                self.held.insert(seq, now.saturating_add(wait));
                out.held = true;
            }
            Some(_) => out.deliver.push(Delivery {
                seq,
                order: Order::Late,
            }),
        }
        out
    }

    /// Time passed: when some waiting message has waited long enough, release from the lowest waiting number up, each with
    /// the count of numbers still missing before it, until none that is due is left (a lower number never stays behind a
    /// higher one that is released).
    pub fn tick(&mut self, now: i64) -> Vec<Delivery> {
        let mut out = Outcome::default();
        while self.held.values().any(|until| *until <= now) {
            let Some((&seq, _)) = self.held.iter().next() else {
                break;
            };
            self.held.remove(&seq);
            let missing = seq.saturating_sub(self.next.unwrap_or(seq));
            out.deliver.push(Delivery {
                seq,
                order: if missing == 0 {
                    Order::InOrder
                } else {
                    Order::AfterGap(missing)
                },
            });
            self.next = Some(seq + 1);
            self.release_consecutive(&mut out);
        }
        if !out.deliver.is_empty() {
            self.last_active = now;
        }
        out.deliver
    }

    /// A waiting message ended before delivery (its `expires` came, or it was cancelled): it no longer holds a place.
    pub fn drop_waiting(&mut self, seq: u64) {
        self.held.remove(&seq);
    }

    fn forget_if_idle(&mut self, now: i64) {
        if self.next.is_some()
            && self.held.is_empty()
            && now.saturating_sub(self.last_active) > FORGET_AFTER_SECS
        {
            self.next = None;
        }
    }

    fn deliver_in_order(&mut self, seq: u64, out: &mut Outcome) {
        out.deliver.push(Delivery {
            seq,
            order: Order::InOrder,
        });
        self.next = Some(seq + 1);
        self.release_consecutive(out);
    }

    fn release_consecutive(&mut self, out: &mut Outcome) {
        while let Some(next) = self.next {
            if self.held.remove(&next).is_none() {
                break;
            }
            out.deliver.push(Delivery {
                seq: next,
                order: Order::InOrder,
            });
            self.next = Some(next + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seqs(deliveries: &[Delivery]) -> Vec<(u64, String)> {
        deliveries
            .iter()
            .map(|d| (d.seq, d.order.marker()))
            .collect()
    }

    fn one(seq: u64, order: &str) -> Vec<(u64, String)> {
        vec![(seq, order.to_string())]
    }

    #[test]
    fn numbers_in_order_are_delivered_at_once() {
        let mut t = Tracker::new();
        for n in 1..=3 {
            assert_eq!(seqs(&t.arrive(n, 100, 10).deliver), one(n, "in-order"));
        }
        assert_eq!(t.expected(), Some(4));
    }

    #[test]
    fn a_number_that_comes_early_waits_for_the_one_before_it() {
        let mut t = Tracker::new();
        t.arrive(1, 100, 10);
        let early = t.arrive(3, 101, 10);
        assert!(early.held && early.deliver.is_empty());
        let out = t.arrive(2, 102, 10);
        assert_eq!(
            seqs(&out.deliver),
            vec![(2, "in-order".into()), (3, "in-order".into())]
        );
        assert!(t.waiting().is_empty());
    }

    #[test]
    fn a_gap_that_does_not_close_is_delivered_with_its_size() {
        let mut t = Tracker::new();
        t.arrive(1, 100, 10);
        t.arrive(4, 101, 10);
        assert!(t.tick(110).is_empty(), "the wait is not over");
        assert_eq!(seqs(&t.tick(111)), one(4, "after-gap:2"));
        assert_eq!(t.expected(), Some(5));
        // The missing one arrives afterwards: late, and the expected number stays.
        assert_eq!(seqs(&t.arrive(2, 120, 10).deliver), one(2, "late"));
        assert_eq!(t.expected(), Some(5));
    }

    #[test]
    fn the_wait_is_bounded_by_the_receiver_setting() {
        let mut t = Tracker::new();
        t.arrive(1, 100, 10);
        t.arrive(3, 100, 1000);
        assert!(t.tick(159).is_empty());
        assert_eq!(seqs(&t.tick(160)), one(3, "after-gap:1"));
    }

    #[test]
    fn a_gap_release_carries_the_numbers_that_follow() {
        let mut t = Tracker::new();
        t.arrive(1, 100, 10);
        t.arrive(3, 101, 10);
        t.arrive(4, 102, 10);
        let out = t.tick(111);
        assert_eq!(
            seqs(&out),
            vec![(3, "after-gap:1".into()), (4, "in-order".into())]
        );
    }

    #[test]
    fn the_first_number_seen_is_taken_as_the_first() {
        let mut t = Tracker::new();
        assert_eq!(seqs(&t.arrive(57, 100, 10).deliver), one(57, "in-order"));
        assert_eq!(t.expected(), Some(58));
    }

    #[test]
    fn an_idle_conversation_is_forgotten_after_an_hour() {
        let mut t = Tracker::new();
        t.arrive(1, 100, 10);
        assert!(
            t.arrive(5, 100 + FORGET_AFTER_SECS, 10).held,
            "an hour exactly is not idle"
        );
        let mut t = Tracker::new();
        t.arrive(1, 100, 10);
        let out = t.arrive(57, 101 + FORGET_AFTER_SECS, 10);
        assert_eq!(seqs(&out.deliver), one(57, "in-order"));
    }

    #[test]
    fn a_waiting_message_that_ended_leaves_the_queue() {
        let mut t = Tracker::new();
        t.arrive(1, 100, 10);
        t.arrive(3, 101, 10);
        t.drop_waiting(3);
        assert!(t.tick(200).is_empty());
        assert_eq!(seqs(&t.arrive(2, 201, 10).deliver), one(2, "in-order"));
    }

    #[test]
    fn the_marker_text_is_exact() {
        assert_eq!(Order::InOrder.marker(), "in-order");
        assert_eq!(Order::Late.marker(), "late");
        assert_eq!(Order::AfterGap(12).marker(), "after-gap:12");
    }
}
