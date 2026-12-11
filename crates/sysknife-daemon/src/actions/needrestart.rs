//! needrestart: what is still running stale code after an upgrade (#681).
//!
//! ## NeedrestartList
//!
//! The apt actions run with `NEEDRESTART_MODE=a`, so on Ubuntu the needrestart
//! apt hook restarts affected services by itself. This is the read-only
//! counterpart: it asks needrestart which services, containers and user
//! sessions are running outdated binaries, and what the kernel status is,
//! without restarting anything.
//!
//! The argv is fixed: `sudo /usr/sbin/needrestart -b -r l`. No parameter
//! reaches it, so there is nothing to interpolate.
//!
//! - `-b` is batch mode. needrestart's `README.batch.md` says that in batch
//!   mode it "will never show any UI dialogs nor restart anything", and the
//!   source agrees: every restart branch is skipped once `$opt_b` is set.
//! - `-r l` is list-only restart mode. It is redundant with `-b` today and is
//!   kept so that the argv says "list only" on its own. Both flags are in the
//!   usage text of needrestart 3.5 (Ubuntu 22.04) and 3.6 (Ubuntu 24.04).
//! - It runs as root through a literal sudoers grant. As an unprivileged user
//!   needrestart only inspects that user's own processes and skips the
//!   service, container and kernel checks, which would answer a different
//!   question.
//!
//! ### Batch format (needrestart 3.5 and 3.6)
//!
//! One `KEY: value` line per fact, keys prefixed `NEEDRESTART-`:
//!
//! - `VER` is always printed first in batch mode.
//! - `KCUR`, `KEXP` (only when an expected version is known) and `KSTA` for the
//!   kernel. `KSTA` is 0 unknown, 1 no pending upgrade, 2 ABI-compatible
//!   upgrade pending, 3 version upgrade pending.
//! - `UCSTA` (0 unknown, 1 current, 2 obsolete) plus `UCCUR` / `UCEXP` for
//!   processor microcode. needrestart skips this check inside a VM.
//! - `SVC` per service, `CONT` per container and `SESS` per user session
//!   (`<user> @ <session>`).
//!
//! needrestart prints no line at all for "nothing to restart", so an empty
//! report is only trusted when the `VER` line shows the output really is
//! batch output.

use super::{command_mechanism, ActionSpec};
use std::fmt::Write as _;
use std::path::Path;
use sysknife_types::RiskLevel;

/// Where the needrestart package installs the binary on Ubuntu 22.04 and 24.04.
pub const NEEDRESTART_PATH: &str = "/usr/sbin/needrestart";

/// Return one representative `ActionSpec` for this module.
pub fn specs() -> Vec<ActionSpec> {
    vec![needrestart_list()]
}

/// List services, containers and user sessions that need a restart, plus the
/// kernel status, without restarting anything.
///
/// Risk: Low. Batch, list-only mode; no system changes.
pub fn needrestart_list() -> ActionSpec {
    ActionSpec {
        action_name: "NeedrestartList",
        mechanism: command_mechanism("sudo", [NEEDRESTART_PATH, "-b", "-r", "l"]),
        risk_level: RiskLevel::Low,
        reboot_required: false,
        rollback_available: false,
    }
}

/// The error the operator reads when the binary is absent. It must never turn
/// into an empty list: "nothing needs a restart" and "could not check" are
/// different answers.
pub fn not_installed_message(binary: &Path) -> String {
    format!(
        "needrestart is not installed ({} not found). Install the needrestart \
         package to see which services need a restart.",
        binary.display()
    )
}

/// The lowest needrestart, per Ubuntu release, with every published fix to
/// the process scanner that runs as root. NeedrestartList refuses to run an
/// older one, or one on a release not listed here.
///
/// Source: CVE-2026-124757 (USN-9151-1, 2026-11-18), fixed in 3.5-5ubuntu2.6
/// on 22.04 and 3.6-7ubuntu4.6 on 24.04 per ubuntu.com/security/CVE-2026-124757
/// and the packages' changelogs. It follows USN-7117-1 (CVE-2024-48990,
/// CVE-2024-48991, CVE-2024-48992, CVE-2024-11003), fixed in 3.5-5ubuntu2.2 and
/// 3.6-7ubuntu4.3. 26.04 (needrestart 3.11) is left out until its batch output
/// has been checked.
pub const MINIMUM_PATCHED_VERSIONS: &[(&str, &str)] =
    &[("22.04", "3.5-5ubuntu2.6"), ("24.04", "3.6-7ubuntu4.6")];

/// The minimum for `release` (`"24.04"`), if there is one.
pub fn minimum_patched_version(release: &str) -> Option<&'static str> {
    MINIMUM_PATCHED_VERSIONS
        .iter()
        .find(|(known, _)| *known == release)
        .map(|(_, minimum)| *minimum)
}

/// The `VERSION_ID` of an Ubuntu `/etc/os-release` file, exactly as written
/// (`"24.04"`), or `None` for anything that is not `ID=ubuntu`. Nothing is
/// normalised: `24.4` or `24.04.1` is passed on as is and then has no minimum.
pub fn ubuntu_release(os_release: &str) -> Option<String> {
    let release = sysknife_core::distro::parse_os_release(os_release).ok()?;
    (release.id == "ubuntu")
        .then_some(release.version_id)
        .flatten()
}

/// The `-f` format the daemon passes to `dpkg-query -W` for the needrestart
/// package: the install state, then the version.
pub const DPKG_QUERY_FORMAT: &str = "${db:Status-Status} ${Version}";

/// Read the version from `dpkg-query` output in [`DPKG_QUERY_FORMAT`]. The
/// package must be fully installed, and the version must look like a Debian
/// version before it is passed to `dpkg --compare-versions`.
pub fn installed_version(dpkg_query_stdout: &str) -> Result<String, String> {
    let text = dpkg_query_stdout.trim();
    match text.split_once(' ') {
        Some(("installed", version)) if is_debian_version(version) => Ok(version.to_string()),
        _ => Err(format!("dpkg-query reported {text:?}")),
    }
}

fn is_debian_version(version: &str) -> bool {
    version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".+~:-".contains(c))
}

/// Refusal for a needrestart older than the release's minimum.
pub fn unpatched_message(release: &str, installed: &str, minimum: &str) -> String {
    format!(
        "needrestart {installed} is older than {minimum}, the first version on Ubuntu \
         {release} with every known fix to its root process scanner. NeedrestartList \
         did not run it; upgrade the needrestart package first."
    )
}

/// Refusal when the installed version cannot be confirmed.
pub fn unreadable_version_message(minimum: &str, detail: &str) -> String {
    format!(
        "cannot read the installed needrestart version ({detail}). NeedrestartList runs \
         needrestart as root only after confirming it is at least {minimum}, so it did \
         not run it."
    )
}

/// Refusal for a spec the preflight cannot check: anything but sudo running
/// needrestart by absolute path.
pub fn unchecked_command_message(command: &str) -> String {
    format!(
        "NeedrestartList checks only `sudo /path/to/needrestart ...` before running it \
         as root, not {command:?}, so it did not run it."
    )
}

/// Refusal on a release with no known minimum.
pub fn unknown_release_message(release: Option<&str>) -> String {
    let known = MINIMUM_PATCHED_VERSIONS
        .iter()
        .map(|(release, minimum)| format!("Ubuntu {release} (needrestart {minimum} or later)"))
        .collect::<Vec<_>>()
        .join(" and ");
    let host = release.map_or_else(
        || "this host is not a recognised Ubuntu release".to_string(),
        |release| format!("Ubuntu {release} has no known minimum patched needrestart version"),
    );
    format!(
        "{host}. NeedrestartList runs needrestart as root only on {known}, so it did not run it."
    )
}

/// Most output NeedrestartList will read from each of stdout and stderr. A few
/// thousand services fit; the cap stays far below the IPC message limit.
pub const OUTPUT_LIMIT: usize = 256 * 1024;
const _: () = assert!(OUTPUT_LIMIT * 4 <= sysknife_types::MAX_MESSAGE_BYTES);

/// Kernel status from the `KCUR` / `KEXP` / `KSTA` lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelStatus {
    pub running: Option<String>,
    pub expected: Option<String>,
    pub status: String,
}

/// Processor microcode status from the `UCSTA` / `UCCUR` / `UCEXP` lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicrocodeStatus {
    pub status: String,
    pub current: Option<String>,
    pub available: Option<String>,
}

/// Parsed `needrestart -b` output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NeedrestartReport {
    pub version: String,
    pub kernel: Option<KernelStatus>,
    pub microcode: Option<MicrocodeStatus>,
    pub services: Vec<String>,
    pub containers: Vec<String>,
    pub sessions: Vec<String>,
    /// Lines this parser does not know, kept so a newer needrestart's output
    /// is shown rather than silently dropped.
    pub uninterpreted: Vec<String>,
}

/// The batch keys this parser reads. Any other `NEEDRESTART-` key is kept as
/// an uninterpreted line.
const KNOWN_KEYS: &[&str] = &[
    "VER", "KCUR", "KEXP", "KSTA", "UCSTA", "UCCUR", "UCEXP", "SVC", "CONT", "SESS",
];

/// Parse `needrestart -b` stdout.
///
/// Unknown lines are kept in `uninterpreted` and never stop the known ones from
/// being read. These are errors rather than a report, because a report could
/// say "nothing needs a restart" when that is not known:
///
/// - no `NEEDRESTART-VER` line (not batch output);
/// - a known key with a blank value or no `:` (a malformed record);
/// - a single-valued key printed twice with different values.
///
/// A list entry printed twice is listed once.
pub fn parse_needrestart_batch(stdout: &str) -> Result<NeedrestartReport, String> {
    let mut version = None;
    let mut report = NeedrestartReport::default();
    let mut kcur = None;
    let mut kexp = None;
    let mut ksta = None;
    let mut ucsta = None;
    let mut uccur = None;
    let mut ucexp = None;

    for line in stdout.lines().map(|line| line.trim_end_matches('\r')) {
        if line.trim().is_empty() {
            continue;
        }
        // Split on the delimiter first and trim after, so `NEEDRESTART-SVC:`
        // with nothing after it is seen as a blank record, not an unknown line.
        let Some(rest) = line.strip_prefix("NEEDRESTART-") else {
            report.uninterpreted.push(line.to_string());
            continue;
        };
        let Some((key, value)) = rest.split_once(':') else {
            // A known key without its colon is a damaged record, and skipping
            // it could turn a service list into "nothing needs a restart".
            if KNOWN_KEYS.contains(&rest.trim()) {
                return Err(malformed(line, "the record has no ':'"));
            }
            report.uninterpreted.push(line.to_string());
            continue;
        };
        let value = value.trim();
        let slot = match key {
            "VER" => &mut version,
            "KCUR" => &mut kcur,
            "KEXP" => &mut kexp,
            "KSTA" => &mut ksta,
            "UCSTA" => &mut ucsta,
            "UCCUR" => &mut uccur,
            "UCEXP" => &mut ucexp,
            "SVC" | "CONT" | "SESS" => {
                if value.is_empty() {
                    return Err(malformed(line, "the record has no value"));
                }
                let list = match key {
                    "SVC" => &mut report.services,
                    "CONT" => &mut report.containers,
                    _ => &mut report.sessions,
                };
                if !list.iter().any(|item| item == value) {
                    list.push(value.to_string());
                }
                continue;
            }
            _ => {
                report.uninterpreted.push(line.to_string());
                continue;
            }
        };
        if value.is_empty() {
            return Err(malformed(line, "the record has no value"));
        }
        if let Some(previous) = slot.as_deref().filter(|previous| *previous != value) {
            return Err(malformed(
                line,
                &format!("NEEDRESTART-{key} was already {previous:?}"),
            ));
        }
        *slot = Some(value.to_string());
    }

    report.version = version.ok_or_else(|| {
        "needrestart did not print batch output (no NEEDRESTART-VER line), so the \
         list of services to restart is unknown"
            .to_string()
    })?;
    if kcur.is_some() || kexp.is_some() || ksta.is_some() {
        report.kernel = Some(KernelStatus {
            running: kcur,
            expected: kexp,
            status: ksta.unwrap_or_default(),
        });
    }
    if let Some(status) = ucsta {
        report.microcode = Some(MicrocodeStatus {
            status,
            current: uccur,
            available: ucexp,
        });
    }
    Ok(report)
}

fn malformed(line: &str, why: &str) -> String {
    format!(
        "needrestart printed a malformed batch record ({why}): {line:?}. The list \
         of services to restart is unknown"
    )
}

impl NeedrestartReport {
    /// The operator-facing summary.
    pub fn render(&self) -> String {
        let mut out = format!(
            "needrestart {} (list only; nothing was restarted)\n",
            self.version
        );
        out.push_str(&render_kernel(self.kernel.as_ref()));
        out.push('\n');
        if let Some(microcode) = &self.microcode {
            out.push_str(&render_microcode(microcode));
            out.push('\n');
        }
        if self.services.is_empty() && self.containers.is_empty() && self.sessions.is_empty() {
            out.push_str(
                "Nothing needs a restart: no services, containers or user sessions \
                 are running outdated binaries.\n",
            );
        } else {
            push_list(&mut out, "Services that need a restart", &self.services);
            push_list(&mut out, "Containers that need a restart", &self.containers);
            push_list(
                &mut out,
                "User sessions running outdated binaries",
                &self.sessions,
            );
        }
        if !self.uninterpreted.is_empty() {
            push_list(
                &mut out,
                "needrestart lines SysKnife does not interpret",
                &self.uninterpreted,
            );
        }
        out.truncate(out.trim_end().len());
        out
    }
}

fn render_kernel(kernel: Option<&KernelStatus>) -> String {
    let Some(kernel) = kernel else {
        return "Kernel: not reported by needrestart (it skips the kernel check when it detects a container)"
            .to_string();
    };
    let running = kernel.running.as_deref().unwrap_or("unknown");
    let expected = kernel.expected.as_deref();
    match (kernel.status.as_str(), expected) {
        ("1", _) => format!("Kernel: running {running}, up to date"),
        ("2", _) => format!(
            "Kernel: running {running}; an ABI-compatible kernel upgrade is pending, reboot to load it"
        ),
        ("3", Some(expected)) => format!(
            "Kernel: running {running}; {expected} is installed, reboot to load it"
        ),
        ("3", None) => format!(
            "Kernel: running {running}; a newer kernel version is installed, reboot to load it"
        ),
        ("0", _) => format!(
            "Kernel: running {running}; needrestart could not tell whether a newer kernel is installed"
        ),
        (other, _) => format!("Kernel: running {running}; unrecognized status {other:?}"),
    }
}

fn render_microcode(microcode: &MicrocodeStatus) -> String {
    match microcode.status.as_str() {
        "1" => "Processor microcode: current".to_string(),
        "2" => format!(
            "Processor microcode: {} is loaded, {} is available, reboot to load it",
            microcode.current.as_deref().unwrap_or("unknown"),
            microcode.available.as_deref().unwrap_or("a newer revision"),
        ),
        "0" => "Processor microcode: unknown".to_string(),
        other => format!("Processor microcode: unrecognized status {other:?}"),
    }
}

fn push_list(out: &mut String, title: &str, items: &[String]) {
    if items.is_empty() {
        let _ = writeln!(out, "{title}: none");
        return;
    }
    let _ = writeln!(out, "{title} ({}):", items.len());
    for item in items {
        let _ = writeln!(out, "  {item}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::ActionMechanism;

    // ── Captured output ─────────────────────────────────────────────────
    //
    // Each fixture is stdout of `needrestart -b -r l` run as root, with the
    // kernel version strings and the user name replaced; everything else is
    // as printed.

    /// Ubuntu 24.04.4 host, needrestart 3.6-7ubuntu4.6, with a newer kernel
    /// installed than the one running. Run on a VM, so no microcode lines.
    const NOBLE_HOST: &str = "\
NEEDRESTART-VER: 3.6
NEEDRESTART-KCUR: 6.8.0-110-generic
NEEDRESTART-KEXP: 6.8.0-111-generic
NEEDRESTART-KSTA: 3
NEEDRESTART-SVC: dbus.service
NEEDRESTART-SVC: docker.service
NEEDRESTART-SVC: getty@tty1.service
NEEDRESTART-SVC: serial-getty@ttyAMA0.service
NEEDRESTART-SVC: systemd-logind.service
NEEDRESTART-SVC: unattended-upgrades.service
NEEDRESTART-SESS: admin @ user manager service
";

    /// Fresh `ubuntu:22.04` container, needrestart 3.5-5ubuntu2.6, nothing to
    /// restart. The container has no kernel package, hence `KSTA: 0`.
    const JAMMY_NOTHING_TO_RESTART: &str = "\
NEEDRESTART-VER: 3.5
NEEDRESTART-KCUR: 6.8.0-110-generic
NEEDRESTART-KSTA: 0
NEEDRESTART-UCSTA: 0
";

    /// The same 22.04 container after starting cron and a process on a pty,
    /// then reinstalling libc6. The container has no systemd, so the service
    /// is the SysV name without a `.service` suffix.
    const JAMMY_AFTER_LIBC_REINSTALL: &str = "\
NEEDRESTART-VER: 3.5
NEEDRESTART-KCUR: 6.8.0-110-generic
NEEDRESTART-KSTA: 0
NEEDRESTART-UCSTA: 0
NEEDRESTART-SVC: cron
NEEDRESTART-SESS: root @ /dev/pts/0
";

    // ── Constructed output ──────────────────────────────────────────────
    //
    // NOT captured. Built from the `print` statements in needrestart 3.5 and
    // 3.6 and the example in README.batch.md, for the lines no capture
    // produced: containers, an ABI upgrade and obsolete microcode.
    const CONSTRUCTED_CONTAINERS_AND_MICROCODE: &str = "\
NEEDRESTART-VER: 3.6
NEEDRESTART-KCUR: 6.8.0-45-generic
NEEDRESTART-KEXP: 6.8.0-45-generic
NEEDRESTART-KSTA: 2
NEEDRESTART-UCSTA: 2
NEEDRESTART-UCCUR: 0x000000f4
NEEDRESTART-UCEXP: 0x000000f8
NEEDRESTART-CONT: LXC web1
";

    #[test]
    fn parses_services_sessions_and_kernel_from_the_24_04_capture() {
        let report = parse_needrestart_batch(NOBLE_HOST).unwrap();
        assert_eq!(report.version, "3.6");
        assert_eq!(
            report.services,
            [
                "dbus.service",
                "docker.service",
                "getty@tty1.service",
                "serial-getty@ttyAMA0.service",
                "systemd-logind.service",
                "unattended-upgrades.service",
            ]
        );
        assert_eq!(report.sessions, ["admin @ user manager service"]);
        assert!(report.containers.is_empty());
        assert_eq!(
            report.kernel,
            Some(KernelStatus {
                running: Some("6.8.0-110-generic".into()),
                expected: Some("6.8.0-111-generic".into()),
                status: "3".into(),
            })
        );
        assert_eq!(report.microcode, None);
        assert!(report.uninterpreted.is_empty());

        let text = report.render();
        assert!(text.contains("Services that need a restart (6):\n  dbus.service"));
        assert!(text.contains("  unattended-upgrades.service"));
        assert!(text.contains(
            "User sessions running outdated binaries (1):\n  admin @ user manager service"
        ));
        assert!(text.contains("Containers that need a restart: none"));
        assert!(text.contains(
            "Kernel: running 6.8.0-110-generic; 6.8.0-111-generic is installed, reboot to load it"
        ));
        assert!(text.contains("nothing was restarted"));
    }

    #[test]
    fn a_22_04_run_with_nothing_to_restart_is_an_empty_report_not_an_error() {
        let report = parse_needrestart_batch(JAMMY_NOTHING_TO_RESTART).unwrap();
        assert_eq!(report.version, "3.5");
        assert!(report.services.is_empty());
        assert!(report.containers.is_empty());
        assert!(report.sessions.is_empty());
        assert_eq!(report.kernel.as_ref().unwrap().status, "0");

        let text = report.render();
        assert!(text.contains("Nothing needs a restart"), "{text}");
        assert!(text.contains(
            "Kernel: running 6.8.0-110-generic; needrestart could not tell whether a newer kernel is installed"
        ));
        assert!(text.contains("Processor microcode: unknown"));
    }

    #[test]
    fn parses_a_sysv_service_and_a_pty_session_from_the_22_04_capture() {
        let report = parse_needrestart_batch(JAMMY_AFTER_LIBC_REINSTALL).unwrap();
        assert_eq!(report.services, ["cron"]);
        assert_eq!(report.sessions, ["root @ /dev/pts/0"]);
        assert!(!report.render().contains("Nothing needs a restart"));
    }

    #[test]
    fn parses_containers_abi_upgrade_and_microcode_from_the_documented_format() {
        let report = parse_needrestart_batch(CONSTRUCTED_CONTAINERS_AND_MICROCODE).unwrap();
        assert_eq!(report.containers, ["LXC web1"]);
        let text = report.render();
        assert!(text.contains("Containers that need a restart (1):\n  LXC web1"));
        assert!(text.contains("Services that need a restart: none"));
        assert!(text.contains("an ABI-compatible kernel upgrade is pending"));
        assert!(text.contains(
            "Processor microcode: 0x000000f4 is loaded, 0x000000f8 is available, reboot to load it"
        ));
    }

    #[test]
    fn unknown_lines_are_kept_without_losing_known_ones() {
        let output =
            format!("{NOBLE_HOST}NEEDRESTART-FUTURE: something new\nnot a batch line at all\n");
        let report = parse_needrestart_batch(&output).unwrap();
        assert_eq!(report.services.len(), 6);
        assert_eq!(report.sessions.len(), 1);
        assert_eq!(report.kernel.as_ref().unwrap().status, "3");
        assert_eq!(
            report.uninterpreted,
            [
                "NEEDRESTART-FUTURE: something new",
                "not a batch line at all"
            ]
        );
        assert!(report
            .render()
            .contains("needrestart lines SysKnife does not interpret (2):"));
    }

    #[test]
    fn output_without_the_version_line_is_an_error_not_an_empty_report() {
        for output in ["", "\n", "sudo: something went wrong\n"] {
            let err = parse_needrestart_batch(output).unwrap_err();
            assert!(err.contains("no NEEDRESTART-VER line"), "{err}");
        }
    }

    #[test]
    fn a_missing_kernel_check_is_reported_not_guessed() {
        let report = parse_needrestart_batch("NEEDRESTART-VER: 3.6\n").unwrap();
        assert_eq!(report.kernel, None);
        assert!(report
            .render()
            .contains("Kernel: not reported by needrestart"));
    }

    #[test]
    fn not_installed_message_names_the_package_and_the_path() {
        let message = not_installed_message(Path::new(NEEDRESTART_PATH));
        assert!(message.starts_with("needrestart is not installed"));
        assert!(message.contains("/usr/sbin/needrestart"));
    }

    #[test]
    fn a_list_record_with_a_blank_value_is_malformed_not_dropped() {
        for blank in [
            "NEEDRESTART-SVC:",
            "NEEDRESTART-SVC: ",
            "NEEDRESTART-SESS:   ",
        ] {
            let output = format!("NEEDRESTART-VER: 3.6\n{blank}\n");
            let err = parse_needrestart_batch(&output).unwrap_err();
            assert!(err.contains("malformed batch record"), "{blank:?}: {err}");
        }
        let err = parse_needrestart_batch("NEEDRESTART-VER: 3.6\nNEEDRESTART-KSTA:\n").unwrap_err();
        assert!(err.contains("no value"), "{err}");
    }

    #[test]
    fn a_known_key_without_a_colon_is_malformed_not_a_clean_result() {
        for damaged in ["NEEDRESTART-SVC", "NEEDRESTART-KSTA", "NEEDRESTART-SESS "] {
            let output = format!("NEEDRESTART-VER: 3.6\n{damaged}\n");
            let err = parse_needrestart_batch(&output).unwrap_err();
            assert!(err.contains("has no ':'"), "{damaged:?}: {err}");
        }
        // An unknown key without a colon is still kept, not an error.
        let report = parse_needrestart_batch("NEEDRESTART-VER: 3.6\nNEEDRESTART-NEW\n").unwrap();
        assert_eq!(report.uninterpreted, ["NEEDRESTART-NEW"]);
    }

    #[test]
    fn crlf_line_endings_parse_like_lf() {
        let crlf = NOBLE_HOST.replace('\n', "\r\n");
        assert_eq!(
            parse_needrestart_batch(&crlf).unwrap(),
            parse_needrestart_batch(NOBLE_HOST).unwrap()
        );
    }

    #[test]
    fn duplicate_list_entries_are_listed_once() {
        let output = format!(
            "{NOBLE_HOST}NEEDRESTART-SVC: dbus.service\nNEEDRESTART-SESS: admin @ user manager service\nNEEDRESTART-VER: 3.6\n"
        );
        let report = parse_needrestart_batch(&output).unwrap();
        assert_eq!(report.services.len(), 6);
        assert_eq!(report.sessions.len(), 1);
    }

    #[test]
    fn a_single_valued_key_printed_twice_with_different_values_is_malformed() {
        let output = format!("{NOBLE_HOST}NEEDRESTART-KSTA: 1\n");
        let err = parse_needrestart_batch(&output).unwrap_err();
        assert!(err.contains("NEEDRESTART-KSTA was already \"3\""), "{err}");
    }

    #[test]
    fn an_out_of_range_status_is_shown_as_unrecognized_and_keeps_the_lists() {
        let output = "NEEDRESTART-VER: 3.6\nNEEDRESTART-KCUR: 6.8.0-45-generic\nNEEDRESTART-KSTA: 9\nNEEDRESTART-UCSTA: 7\nNEEDRESTART-SVC: dbus.service\n";
        let text = parse_needrestart_batch(output).unwrap().render();
        assert!(
            text.contains("Kernel: running 6.8.0-45-generic; unrecognized status \"9\""),
            "{text}"
        );
        assert!(
            text.contains("Processor microcode: unrecognized status \"7\""),
            "{text}"
        );
        assert!(
            text.contains("Services that need a restart (1):\n  dbus.service"),
            "{text}"
        );
    }

    // ── Version guard helpers ───────────────────────────────────────────

    #[test]
    fn minimums_cover_exactly_22_04_and_24_04() {
        assert_eq!(minimum_patched_version("22.04"), Some("3.5-5ubuntu2.6"));
        assert_eq!(minimum_patched_version("24.04"), Some("3.6-7ubuntu4.6"));
        assert_eq!(minimum_patched_version("26.04"), None);
        assert_eq!(minimum_patched_version("20.04"), None);
    }

    #[test]
    fn ubuntu_release_reads_version_id_and_ignores_other_distros() {
        let noble = "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n";
        assert_eq!(ubuntu_release(noble).as_deref(), Some("24.04"));
        assert_eq!(
            ubuntu_release("ID=ubuntu\nVERSION_ID=\"22.04\"\n").as_deref(),
            Some("22.04")
        );
        assert_eq!(ubuntu_release("ID=debian\nVERSION_ID=\"12\"\n"), None);
        assert_eq!(ubuntu_release(""), None);
    }

    #[test]
    fn odd_version_id_spellings_are_not_normalised_and_have_no_minimum() {
        for odd in ["24.4", "24.04.1", " 24.04", "24.04 LTS"] {
            let text = format!("ID=ubuntu\nVERSION_ID=\"{odd}\"\n");
            let release = ubuntu_release(&text);
            assert_ne!(release.as_deref(), Some("24.04"), "{odd:?}");
            assert_eq!(
                release.as_deref().and_then(minimum_patched_version),
                None,
                "{odd:?}"
            );
        }
    }

    #[test]
    fn installed_version_requires_an_installed_package_and_a_debian_version() {
        assert_eq!(
            installed_version("installed 3.6-7ubuntu4.6"),
            Ok("3.6-7ubuntu4.6".to_string())
        );
        for bad in [
            "",
            "config-files 3.6-7ubuntu4.6",
            "installed ",
            "installed 3.6 7",
            "installed --help",
            "installed 3.6;rm",
        ] {
            assert!(installed_version(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn refusal_messages_name_the_versions_and_the_release() {
        let below = unpatched_message("24.04", "3.6-7ubuntu4.5", "3.6-7ubuntu4.6");
        assert!(below.contains("3.6-7ubuntu4.5") && below.contains("3.6-7ubuntu4.6"));
        assert!(below.contains("24.04") && below.contains("did not run it"));
        let unknown = unknown_release_message(Some("26.04"));
        assert!(unknown.contains("26.04") && unknown.contains("3.5-5ubuntu2.6"));
        assert!(unknown_release_message(None).contains("not a recognised Ubuntu release"));
    }

    // ── Spec ────────────────────────────────────────────────────────────

    #[test]
    fn needrestart_list_is_a_fixed_batch_list_only_argv() {
        let spec = needrestart_list();
        assert_eq!(spec.action_name, "NeedrestartList");
        assert_eq!(spec.risk_level, RiskLevel::Low);
        assert!(!spec.reboot_required);
        assert!(!spec.rollback_available);
        assert_eq!(
            spec.mechanism,
            ActionMechanism::Command {
                program: "sudo",
                args: ["/usr/sbin/needrestart", "-b", "-r", "l"]
                    .map(String::from)
                    .to_vec(),
            }
        );
    }
}
