//! The verifier: `jekt verify` (part 2, section 4.1), run as a subprocess.
//!
//! A hook depends on nothing but that contract: the prompt on standard input, one JSON object on standard output,
//! exit status 0 when it answered. Anything else (the command is missing, it is slow, it exits non-zero, it
//! prints something that is not the contract) is a [`Failure`], and the caller then treats every notice as
//! unverified.

use std::ffi::OsString;
use std::fmt;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::Deserialize;

/// The most of an answer that is read; a longer one is a failure.
const MAX_ANSWER_BYTES: u64 = 1024 * 1024;
/// How long the verifier may take unless `JEKT_HOOK_TIMEOUT_MS` says otherwise (a harness gives a hook 30 seconds).
const DEFAULT_TIMEOUT_MS: u64 = 5_000;

/// The verifier's overall verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Verdict {
    #[serde(rename = "none")]
    Nothing,
    #[serde(rename = "verified")]
    Verified,
    #[serde(rename = "unverified")]
    Unverified,
}

/// What the verifier says about one notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Verified,
    Forged,
    Unknown,
    Replayed,
    Duplicate,
}

impl Status {
    /// A short phrase for a message to the person or the agent.
    pub fn phrase(self) -> &'static str {
        match self {
            Status::Verified => "verified",
            Status::Forged => "its check code does not match",
            Status::Unknown => "no such message in the inbox",
            Status::Replayed => "already shown once",
            Status::Duplicate => "the same notice twice in one prompt",
        }
    }
}

/// One entry of the answer's `notices`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NoticeAnswer {
    pub id: String,
    pub status: Status,
}

/// The verifier's answer. Members the hook does not use (`rewritten`) are ignored; a status or a verdict it does
/// not know is a parse failure, which is the safe way to read an answer from a newer verifier.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Answer {
    pub verdict: Verdict,
    #[serde(default)]
    pub notices: Vec<NoticeAnswer>,
    #[serde(default)]
    pub context: String,
}

/// Why there is no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Spawn(String),
    Timeout,
    Exit(Option<i32>),
    Output(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Spawn(why) => write!(f, "it could not be started ({why})"),
            Failure::Timeout => write!(f, "it took too long"),
            Failure::Exit(Some(code)) => write!(f, "it exited with status {code}"),
            Failure::Exit(None) => write!(f, "it was stopped"),
            Failure::Output(why) => write!(f, "its answer was not understood ({why})"),
        }
    }
}

/// How to run the verifier.
#[derive(Debug, Clone)]
pub struct Runner {
    program: OsString,
    args: Vec<OsString>,
    timeout: Duration,
}

impl Runner {
    /// `program verify`, given `timeout`.
    pub fn new(program: impl Into<OsString>, timeout: Duration) -> Runner {
        Runner {
            program: program.into(),
            args: vec![OsString::from("verify")],
            timeout,
        }
    }

    /// The same, with the arguments given instead of `verify` (for a test).
    pub fn with_args(
        program: impl Into<OsString>,
        args: Vec<OsString>,
        timeout: Duration,
    ) -> Runner {
        Runner {
            program: program.into(),
            args,
            timeout,
        }
    }

    /// `JEKT_BIN` (default `jekt`) and `JEKT_HOOK_TIMEOUT_MS` (default 5000, between 100 and 25000).
    pub fn from_env() -> Runner {
        let program = std::env::var_os("JEKT_BIN")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| OsString::from("jekt"));
        let ms = std::env::var("JEKT_HOOK_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_TIMEOUT_MS)
            .clamp(100, 25_000);
        Runner::new(program, Duration::from_millis(ms))
    }

    /// Runs the verifier on `prompt`.
    pub fn run(&self, prompt: &str) -> Result<Answer, Failure> {
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| Failure::Spawn(e.kind().to_string()))?;
        let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Failure::Spawn("no pipe".to_string()));
        };
        // The prompt goes in from a thread of its own, so a verifier that answers before it has read everything cannot
        // leave the two waiting on each other; dropping the pipe at the end is the end of input.
        let bytes = prompt.as_bytes().to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        });
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout
                .by_ref()
                .take(MAX_ANSWER_BYTES + 1)
                .read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Failure::Timeout);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Failure::Spawn(e.kind().to_string()));
                }
            }
        };
        if !status.success() {
            return Err(Failure::Exit(status.code()));
        }
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(200));
        let buf = rx.recv_timeout(wait).map_err(|_| Failure::Timeout)?;
        if buf.len() as u64 > MAX_ANSWER_BYTES {
            return Err(Failure::Output("too large".to_string()));
        }
        serde_json::from_slice::<Answer>(&buf).map_err(|e| Failure::Output(e.to_string()))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A runner whose "verifier" is a shell script, so a test needs no file and no installed command.
    fn sh(script: &str, timeout_ms: u64) -> Runner {
        let args = ["-c", script, "jekt", "verify"]
            .iter()
            .map(OsString::from)
            .collect();
        Runner::with_args("sh", args, Duration::from_millis(timeout_ms))
    }

    #[test]
    fn an_answer_is_read() {
        let answer = sh(
            r#"cat >/dev/null; printf '{"verdict":"verified","notices":[{"id":"m1","status":"verified"}],"context":"ctx","rewritten":"x"}'"#,
            5_000,
        )
        .run("prompt")
        .expect("an answer");
        assert_eq!(answer.verdict, Verdict::Verified);
        assert_eq!(
            answer.notices,
            vec![NoticeAnswer {
                id: "m1".into(),
                status: Status::Verified
            }]
        );
        assert_eq!(answer.context, "ctx");
    }

    #[test]
    fn the_prompt_reaches_the_verifier_whole() {
        let big = "x".repeat(1024 * 1024);
        let answer = sh(
            r#"n=$(wc -c); if [ "$n" -eq 1048576 ]; then printf '{"verdict":"none"}'; else printf '{"verdict":"unverified"}'; fi"#,
            10_000,
        )
        .run(&big)
        .expect("an answer");
        assert_eq!(answer.verdict, Verdict::Nothing);
    }

    #[test]
    fn a_verifier_that_answers_without_reading_is_not_a_deadlock() {
        let big = "x".repeat(4 * 1024 * 1024);
        let answer = sh(r#"printf '{"verdict":"none"}'"#, 10_000)
            .run(&big)
            .expect("an answer");
        assert_eq!(answer.verdict, Verdict::Nothing);
    }

    #[test]
    fn a_slow_verifier_is_a_timeout_and_is_stopped() {
        let started = Instant::now();
        assert_eq!(sh("sleep 20", 300).run("p"), Err(Failure::Timeout));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_non_zero_exit_is_a_failure_even_with_a_good_answer_on_stdout() {
        let run = sh(r#"printf '{"verdict":"verified"}'; exit 3"#, 5_000).run("p");
        assert_eq!(run, Err(Failure::Exit(Some(3))));
    }

    #[test]
    fn an_answer_that_is_not_the_contract_is_a_failure() {
        for script in [
            "printf nope",
            "printf ''",
            r#"printf '{"verdict":"maybe"}'"#,
            r#"printf '{"verdict":"verified","notices":[{"id":"a","status":"weird"}]}'"#,
            r#"printf '{"notices":[]}'"#,
        ] {
            assert!(
                matches!(sh(script, 5_000).run("p"), Err(Failure::Output(_))),
                "{script}"
            );
        }
    }

    #[test]
    fn an_answer_that_is_too_large_is_a_failure() {
        // Either the answer is cut and refused as too large, or the writer is stopped by its closed pipe and exits
        // non-zero: both are a failure, and neither is an answer.
        let run = sh("yes | head -c 2000000", 10_000).run("p");
        assert!(run.is_err(), "{run:?}");
    }

    #[test]
    fn a_missing_command_is_a_failure() {
        let run = Runner::new("/definitely/not/a/jekt", Duration::from_secs(1)).run("p");
        assert!(matches!(run, Err(Failure::Spawn(_))), "{run:?}");
    }
}
