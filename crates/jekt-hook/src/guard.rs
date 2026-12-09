//! A time budget for the whole hook.
//!
//! A harness treats a hook that runs out of time as a failure that lets the prompt through, with nothing the hook
//! produced. So the hook watches its own clock: the work runs on a thread of its own, and if it has not answered when
//! the budget is spent, or it panics, the hook answers for itself with the fail-closed text and exits. The budget
//! covers everything, reading the input, scanning and running `jekt verify`.

use std::sync::mpsc;
use std::time::Duration;

/// The budget unless `JEKT_HOOK_BUDGET_MS` says otherwise: under the ten seconds the example settings give a hook.
pub const DEFAULT_BUDGET_MS: u64 = 9_000;

/// `JEKT_HOOK_BUDGET_MS` (default 9000, between 500 and 28000).
pub fn budget_from_env() -> Duration {
    let ms = std::env::var("JEKT_HOOK_BUDGET_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_BUDGET_MS)
        .clamp(500, 28_000);
    Duration::from_millis(ms)
}

/// Runs `work` on a thread of its own and returns what it returns. If it has not finished within `budget`, or it
/// panics, returns `Some(trouble(why))` instead; the thread is left behind, and the process ending ends it.
pub fn within<F>(budget: Duration, work: F, trouble: &dyn Fn(&str) -> String) -> Option<String>
where
    F: FnOnce() -> Option<String> + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    match rx.recv_timeout(budget) {
        Ok(output) => output,
        Err(mpsc::RecvTimeoutError::Timeout) => Some(trouble("it ran out of time")),
        Err(mpsc::RecvTimeoutError::Disconnected) => Some(trouble("an internal error")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn trouble(why: &str) -> String {
        format!("trouble: {why}")
    }

    #[test]
    fn work_that_finishes_in_time_is_returned_as_it_is() {
        assert_eq!(
            within(
                Duration::from_secs(5),
                || Some("done".to_string()),
                &trouble
            ),
            Some("done".to_string())
        );
        assert_eq!(within(Duration::from_secs(5), || None, &trouble), None);
    }

    #[test]
    fn work_that_runs_out_of_time_is_answered_for_at_once() {
        let started = Instant::now();
        let out = within(
            Duration::from_millis(200),
            || {
                std::thread::sleep(Duration::from_secs(30));
                Some("late".to_string())
            },
            &trouble,
        );
        assert_eq!(out, Some("trouble: it ran out of time".to_string()));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn work_that_panics_is_answered_for() {
        let out = within(Duration::from_secs(5), || panic!("boom"), &trouble);
        assert_eq!(out, Some("trouble: an internal error".to_string()));
    }

    #[test]
    fn the_budget_is_read_from_the_environment_within_its_bounds() {
        // Only the default is checked here: changing the environment would race with other tests.
        assert_eq!(budget_from_env(), Duration::from_millis(DEFAULT_BUDGET_MS));
    }
}
