//! `--timeout` must end a REPL that is waiting for a line (#961).
//!
//! The wait happens in a blocking read that nothing can cancel, so every test
//! here holds stdin open and gives the child its own kill deadline: a CLI that
//! ignores the limit fails the test instead of hanging it.

use std::fs::File;
use std::io::{Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Long enough for a loaded CI machine, short enough to notice a hang.
const KILL_AFTER: Duration = Duration::from_secs(20);

fn repl(dir: &tempfile::TempDir, timeout: &str) -> Command {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin("sysknife"));
    command
        .args(["--timeout", timeout])
        .env_clear()
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env("SYSKNIFE_SOCKET", dir.path().join("does-not-exist.sock"));
    command
}

/// The exit status, or a panic once the child has outlived `KILL_AFTER`.
fn wait_or_kill(child: &mut Child) -> ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if started.elapsed() > KILL_AFTER {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("sysknife was still waiting for input after {KILL_AFTER:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn stderr_of(child: &mut Child) -> String {
    let mut text = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

#[test]
fn timeout_ends_a_repl_whose_pipe_stays_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = repl(&dir, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _held_open = child.stdin.take().unwrap();

    let status = wait_or_kill(&mut child);

    let stderr = stderr_of(&mut child);
    assert_eq!(status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("operation timed out after 1s"),
        "the documented message is missing: {stderr}"
    );
}

/// A line that arrives after the deadline used to print the `planning` notice
/// before the timeout was reported.
#[test]
fn a_line_after_the_deadline_is_not_planned() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = repl(&dir, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::thread::sleep(Duration::from_secs(3));
    // The process is expected to be gone, so the write may fail.
    let _ = stdin.write_all(b"check disk usage\n");

    let status = wait_or_kill(&mut child);

    let mut output = stderr_of(&mut child);
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut output)
        .unwrap();
    assert_eq!(status.code(), Some(2), "{output}");
    assert!(!output.contains("planning"), "{output}");
}

/// A pseudo-terminal: the side a terminal emulator holds, and the side the CLI
/// gets as its standard input and output.
fn terminal() -> (File, File) {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: both descriptors are valid out-pointers, and the optional name,
    // termios and window size arguments may be null.
    let result = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    for descriptor in [master, slave] {
        // SAFETY: openpty just returned this descriptor. Without the flag the
        // child would hold the master too.
        unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    // SAFETY: openpty succeeded, and nothing else owns these descriptors.
    unsafe {
        (
            File::from(OwnedFd::from_raw_fd(master)),
            File::from(OwnedFd::from_raw_fd(slave)),
        )
    }
}

/// The input, output, control and local flags of a terminal.
fn modes(terminal: &File) -> [libc::tcflag_t; 4] {
    let mut modes = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `modes` is a valid out-pointer, read only after tcgetattr
    // reports that it filled it in.
    let modes = unsafe {
        assert_eq!(libc::tcgetattr(terminal.as_raw_fd(), modes.as_mut_ptr()), 0);
        modes.assume_init()
    };
    [modes.c_iflag, modes.c_oflag, modes.c_cflag, modes.c_lflag]
}

/// Run a REPL on a terminal until the timeout ends it. Returns everything it
/// printed, and whether the line editor was seen changing the terminal modes.
fn time_out_on_a_terminal(timeout: &str) -> (String, bool) {
    let dir = tempfile::tempdir().unwrap();
    let (mut master, slave) = terminal();
    let before = modes(&slave);
    let mut child = repl(&dir, timeout)
        .env("TERM", "xterm")
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap())
        .spawn()
        .unwrap();

    let started = Instant::now();
    let mut edited = false;
    while child.try_wait().unwrap().is_none() && started.elapsed() < KILL_AFTER {
        edited |= modes(&slave) != before;
        std::thread::sleep(Duration::from_millis(5));
    }
    let status = wait_or_kill(&mut child);
    assert_eq!(status.code(), Some(2));
    assert_eq!(modes(&slave), before, "the terminal was left in raw mode");

    // Closing the last slave lets the read below end, on Linux with EIO.
    drop(slave);
    let mut output = Vec::new();
    let _ = master.read_to_end(&mut output);
    let output = String::from_utf8_lossy(&output).into_owned();
    // The editor turns bracketed paste on, and a shell that does not know the
    // mode would show its markers around every paste.
    let on = output.rfind("\u{1b}[?2004h").expect("bracketed paste on");
    let off = output.rfind("\u{1b}[?2004l").expect("bracketed paste off");
    assert!(on < off, "{output:?}");
    (output, edited)
}

#[test]
fn timeout_gives_the_terminal_back() {
    let (output, edited) = time_out_on_a_terminal("1");

    assert!(
        edited,
        "the line editor never took the terminal: {output:?}"
    );
    // The message starts on a line of its own, not behind the prompt.
    assert!(
        output.contains("\nsysknife: operation timed out after 1s"),
        "{output:?}"
    );
}

/// With no time at all, the limit expires while the line editor is still
/// taking the terminal.
#[test]
fn a_timeout_that_races_the_line_editor_gives_the_terminal_back() {
    for _ in 0..20 {
        time_out_on_a_terminal("0");
    }
}
