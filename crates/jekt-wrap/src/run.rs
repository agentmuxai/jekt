//! The terminal around the input filter: a pseudo-terminal for the harness, the person's terminal in raw mode, and
//! one loop that passes the person's input through the filter to the harness.

use std::error::Error;
use std::io::{Read, Write};
use std::process::ExitCode;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use crossterm::terminal;
use crossterm::tty::IsTty;
use jekt_hook::filter::{Filter, Out};
use jekt_hook::verifier::Runner;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};

/// How long the loop waits for input before it looks at the child and the terminal's size.
const TICK: Duration = Duration::from_millis(40);

/// The person's terminal in raw mode, put back when this is dropped. Not a terminal (a test, a pipe): nothing to do.
struct RawMode(bool);

impl RawMode {
    fn enter() -> Self {
        RawMode(std::io::stdin().is_tty() && terminal::enable_raw_mode().is_ok())
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        if self.0 {
            let _ = terminal::disable_raw_mode();
        }
    }
}

fn size() -> PtySize {
    let (cols, rows) = terminal::size().unwrap_or((80, 24));
    PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }
}

/// Runs `program` and returns its exit status.
pub fn run(program: &str, args: &[String]) -> ExitCode {
    match try_run(program, args) {
        Ok(code) => ExitCode::from(code),
        Err(why) => {
            eprintln!("jekt-wrap: {why}");
            ExitCode::from(70)
        }
    }
}

/// What the filter produced: bytes for the harness, and lines for the person.
fn pass_on(outs: Vec<Out>, to_harness: &mut dyn Write) -> std::io::Result<()> {
    for out in outs {
        match out {
            Out::Forward(bytes) => {
                to_harness.write_all(&bytes)?;
                to_harness.flush()?;
            }
            Out::Tell(text) => {
                // The terminal is in raw mode: a line break is both characters. Best effort, beside the harness's
                // own screen.
                let mut err = std::io::stderr();
                let _ = write!(err, "\r\n[jekt] {text}\r\n");
                let _ = err.flush();
            }
        }
    }
    Ok(())
}

fn try_run(program: &str, args: &[String]) -> Result<u8, Box<dyn Error>> {
    let pair = native_pty_system().openpty(size())?;
    let mut command = CommandBuilder::new(program);
    command.args(args);
    let mut child = pair.slave.spawn_command(command)?;
    // Only the child holds the slave end, so that reading the master ends when the child does.
    drop(pair.slave);
    let master = pair.master;
    let mut reader = master.try_clone_reader()?;
    let mut writer = master.take_writer()?;
    let _raw = RawMode::enter();

    // What the harness prints goes straight to the person's terminal.
    let output = std::thread::spawn(move || {
        let mut stdout = std::io::stdout();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdout.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let _ = stdout.flush();
                }
            }
        }
    });

    // What the person types is read on a thread of its own, so that the loop below can look at the child too.
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 4096];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let runner = Runner::from_env();
    let verify = |prompt: &str| runner.run(prompt);
    let mut filter = Filter::new();
    let mut input_open = true;
    let mut last_size = terminal::size().unwrap_or((80, 24));
    let mut ticks: u32 = 0;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if input_open {
            let outs = match rx.recv_timeout(TICK) {
                Ok(chunk) => filter.feed(&chunk, &verify),
                Err(RecvTimeoutError::Timeout) => filter.idle(),
                Err(RecvTimeoutError::Disconnected) => {
                    input_open = false;
                    Vec::new()
                }
            };
            if pass_on(outs, &mut writer).is_err() {
                input_open = false;
            }
        } else {
            std::thread::sleep(TICK);
        }
        ticks = ticks.wrapping_add(1);
        if ticks & 7 == 0 {
            if let Ok(now) = terminal::size() {
                if now != last_size {
                    last_size = now;
                    let _ = master.resize(size());
                }
            }
        }
    };
    drop(writer);
    let _ = output.join();
    Ok(u8::try_from(status.exit_code().min(255)).unwrap_or(255))
}
