//! Write all bindizr output without panicking on a closed pipe.
//! Early readers such as `head` must not crash a command or the daemon.

use std::io;
use std::io::{ErrorKind, Write};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set once a reader is gone, so the rest of a long listing costs no failed
/// syscalls. Ending the process stays the entry point's call.
static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);
static STDERR_CLOSED: AtomicBool = AtomicBool::new(false);

/// The first failure that was not a closed pipe, such as a full disk. Output
/// is lost, so the entry point reports it instead of exiting as success.
static WRITE_FAILURE: OnceLock<io::Error> = OnceLock::new();

/// Write to stdout, ignoring a closed pipe. Both writers are `pub` only
/// because `outln!`/`errln!` expand to them in other crates.
pub fn write_stdout(text: &str) {
    write(&STDOUT_CLOSED, &mut io::stdout(), text);
}

/// Write to stderr on the same terms; `2>&1` puts both on one pipe.
pub fn write_stderr(text: &str) {
    write(&STDERR_CLOSED, &mut io::stderr(), text);
}

/// Write unless this stream's reader already left.
fn write(closed: &AtomicBool, sink: &mut impl Write, text: &str) {
    if closed.load(Ordering::Relaxed) {
        return;
    }

    let Err(error) = sink.write_all(text.as_bytes()) else {
        return;
    };

    // Either way this stream is done; only a closed pipe is success.
    closed.store(true, Ordering::Relaxed);

    if error.kind() != ErrorKind::BrokenPipe {
        let _ = WRITE_FAILURE.set(error);
    }
}

/// Return the failure that lost output, for the entry point to report; a closed
/// pipe is not one.
pub fn write_failure() -> Option<&'static io::Error> {
    WRITE_FAILURE.get()
}

/// `print!` for stdout.
#[macro_export]
macro_rules! out {
    ($($arg:tt)*) => {
        $crate::stream::write_stdout(&std::format!($($arg)*))
    };
}

/// `println!` for stdout.
#[macro_export]
macro_rules! outln {
    () => {
        $crate::stream::write_stdout("\n")
    };
    ($($arg:tt)*) => {
        $crate::stream::write_stdout(&std::format!("{}\n", std::format_args!($($arg)*)))
    };
}

/// `eprintln!` for stderr.
#[macro_export]
macro_rules! errln {
    ($($arg:tt)*) => {
        $crate::stream::write_stderr(&std::format!("{}\n", std::format_args!($($arg)*)))
    };
}

#[cfg(test)]
mod tests;
