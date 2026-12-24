//! Gives the terminal back when the line editor cannot.

use std::io::{self, IsTerminal, Write as _};
use std::mem::MaybeUninit;
use std::time::Duration;

/// How long to wait for a line editor that is still taking the terminal.
const EDITOR_START_STEPS: u32 = 50;
const EDITOR_START_STEP: Duration = Duration::from_millis(1);

/// Restores the terminal when it is dropped before the line editor returned.
///
/// rustyline switches the terminal to raw mode for the length of each
/// `readline()` and restores it on the way out. When `--timeout` expires, that
/// call is still blocked and the process exits underneath it, which would leave
/// the user's shell without echo or line editing.
pub(crate) struct TerminalGuard {
    /// `None` when stdin is not a terminal, or once the editor has returned.
    original: Option<libc::termios>,
}

impl TerminalGuard {
    /// Remember the modes of the terminal on stdin. Call it before `readline()`.
    pub(crate) fn new() -> Self {
        Self {
            original: stdin_modes(),
        }
    }

    /// The editor returned and restored the terminal itself.
    pub(crate) fn disarm(mut self) {
        self.original = None;
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let Some(original) = self.original else {
            return;
        };
        // The editor runs on another thread, and a short limit can expire just
        // before it switches the terminal. Restoring too early would undo
        // nothing. An editor that never switches (`TERM=dumb`) costs the full
        // wait.
        for _ in 0..EDITOR_START_STEPS {
            if stdin_modes().is_some_and(|now| now.c_lflag != original.c_lflag) {
                // Turning on bracketed paste is the editor's next write.
                std::thread::sleep(EDITOR_START_STEP);
                restore(&original);
                return;
            }
            std::thread::sleep(EDITOR_START_STEP);
        }
    }
}

fn stdin_modes() -> Option<libc::termios> {
    let mut modes = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `modes` is a valid out-pointer. tcgetattr fails without touching
    // it when stdin is not a terminal, and it is read only after success.
    unsafe {
        (libc::tcgetattr(libc::STDIN_FILENO, modes.as_mut_ptr()) == 0).then(|| modes.assume_init())
    }
}

fn restore(original: &libc::termios) {
    // SAFETY: `original` came from tcgetattr on the same terminal. A failure
    // leaves the terminal as it is, and the process is about to exit anyway.
    unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, original) };
    let mut stdout = io::stdout();
    if stdout.is_terminal() {
        // Turn off the bracketed paste the editor turned on, and leave its
        // prompt line so the next message starts on its own.
        let _ = stdout.write_all(b"\x1b[?2004l\n");
        let _ = stdout.flush();
    }
}
