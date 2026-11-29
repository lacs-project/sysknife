use super::{command_mechanism, ActionSpec};
use sysknife_types::RiskLevel;

pub fn specs() -> Vec<ActionSpec> {
    vec![
        list_services(),
        list_failed_units(),
        start_service("NetworkManager.service"),
        stop_service("NetworkManager.service"),
        restart_service("NetworkManager.service"),
        set_service_enabled("sshd.service", true),
        mask_service("cups.service"),
        unmask_service("cups.service"),
        get_service_logs("NetworkManager.service"),
        get_service_status("nginx.service"),
        reload_service("nginx.service"),
        list_timers(),
        reload_daemon(),
        create_scheduled_job("example", "/usr/bin/true", "*-*-* 02:00:00"),
        get_service_resource_limits("nginx.service"),
        set_service_resource_limits(
            "nginx.service",
            &["MemoryMax=500M".to_string(), "CPUQuota=50%".to_string()],
        ),
    ]
}

/// Read a service's cgroup resource limits (`systemctl show --property=…`).
///
/// Read-only. `CPUQuota` is reported by systemd as `CPUQuotaPerSecUSec`, so
/// that is the property name queried here.
pub fn get_service_resource_limits(unit: &str) -> ActionSpec {
    ActionSpec {
        action_name: "GetServiceResourceLimits",
        mechanism: command_mechanism(
            "systemctl",
            [
                "show",
                unit,
                "--property=MemoryMax,MemoryHigh,CPUQuotaPerSecUSec,TasksMax",
            ],
        ),
        risk_level: RiskLevel::Low,
        reboot_required: false,
        rollback_available: false,
    }
}

/// Set a service's cgroup resource limits (`sudo systemctl set-property …`).
///
/// Risk: Medium. `set-property` both applies the limit live and writes a
/// persistent drop-in under `/etc/systemd/system.control/<unit>.d/`; the change
/// is undone with `systemctl revert <unit>`. Using systemd's own verb (rather
/// than a hand-written drop-in helper) means systemd validates and manages the
/// unit files. `assignments` are pre-validated `PROPERTY=VALUE` pairs
/// (`MemoryMax=`, `CPUQuota=`, `TasksMax=`); the executor guarantees at least
/// one is present.
pub fn set_service_resource_limits(unit: &str, assignments: &[String]) -> ActionSpec {
    let mut args = vec![
        "systemctl".to_string(),
        "set-property".to_string(),
        unit.to_string(),
    ];
    args.extend(assignments.iter().cloned());
    ActionSpec {
        action_name: "SetServiceResourceLimits",
        mechanism: command_mechanism("sudo", args),
        risk_level: RiskLevel::Medium,
        reboot_required: false,
        rollback_available: false,
    }
}

/// Installed path of the privileged scheduled-job helper script.
/// See `packaging/sysknife-scheduled-job-edit` and the matching NOPASSWD grant
/// in `packaging/sysknife-sudoers`.
const SCHEDULED_JOB_HELPER: &str = "/usr/lib/sysknife/scheduled-job-edit";
const SCHEDULED_JOB_UNIT_DIR: &str = "/etc/systemd/system";
const SCHEDULED_JOB_UNIT_PREFIX: &str = "sysknife-";

/// Return the exact unit paths owned by a validated scheduled-job name.
///
/// The daemon owns this preview/display string; the privileged helper performs
/// the actual exclusive filesystem create using the same fixed namespace.
pub fn scheduled_job_unit_paths(name: &str) -> Option<(String, String)> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }

    let stem = format!("{SCHEDULED_JOB_UNIT_PREFIX}{name}");
    Some((
        format!("{SCHEDULED_JOB_UNIT_DIR}/{stem}.service"),
        format!("{SCHEDULED_JOB_UNIT_DIR}/{stem}.timer"),
    ))
}

/// Installed path of the bounded multi-step helper.
///
/// The eight unit verbs run through `action-steps unit <verb> <unit>` rather
/// than through a `sudo systemctl <verb> *` grant. sudoers matches arguments as
/// one concatenated string, so the unit name sat in a wildcard that also
/// accepted `debug-shell.service`, which the daemon's own `ROOT_SHELL_UNITS`
/// denylist refuses and a grant cannot. The helper applies that denylist again,
/// for the verbs that bring a unit up, on whatever path reaches it.
const ACTION_STEPS: &str = "/usr/lib/sysknife/action-steps";

/// Create a recurring scheduled job as a systemd `.service` + `.timer` pair.
///
/// Risk: High. Persistent root-scheduled execution. Delegates to the root-owned
/// helper, which re-validates the job name, rejects control characters in the
/// command (blocking unit-file injection), validates the `OnCalendar`
/// expression with `systemd-analyze calendar`, creates only namespaced
/// `sysknife-<name>` units without overwriting existing paths, `daemon-reload`s,
/// and enables+starts the timer. The command is written to
/// `ExecStart`, which systemd argv-splits with no shell.
pub fn create_scheduled_job(name: &str, command: &str, schedule: &str) -> ActionSpec {
    ActionSpec {
        action_name: "CreateScheduledJob",
        mechanism: command_mechanism(
            "sudo",
            [
                SCHEDULED_JOB_HELPER,
                "--name",
                name,
                "--command",
                command,
                "--schedule",
                schedule,
            ],
        ),
        risk_level: RiskLevel::High,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn list_services() -> ActionSpec {
    ActionSpec {
        action_name: "ListServices",
        mechanism: command_mechanism(
            "systemctl",
            [
                "list-units",
                "--type=service",
                "--all",
                "--no-legend",
                "--no-pager",
            ],
        ),
        risk_level: RiskLevel::Low,
        reboot_required: false,
        rollback_available: false,
    }
}

/// List failed systemd units of every type in one call (#683).
///
/// Risk: Low. Read-only status query; no system changes.
///
/// The fragment runs `systemctl --failed` over all unit types and streams the
/// lines back as-is. `--failed` exits 0 with no output on a healthy host, so
/// "empty" is a result, not an error — but only once systemctl itself has
/// succeeded: capturing the output and propagating a non-zero exit BEFORE the
/// empty test keeps a dead systemd/bus from being reported as "No failed
/// units." (A plain `[ -z "$(systemctl …)" ] && echo …` would print that line
/// in exactly the situation where nothing is known about the host.)
pub fn list_failed_units() -> ActionSpec {
    // One line: the doc generator flattens multi-word args into one row and a
    // literal newline would split the markdown table. `||` after the capture
    // propagates systemctl's failure BEFORE the empty test, so a dead systemd
    // is never reported as "No failed units." (#683).
    let script = "out=$(systemctl --failed --no-legend --no-pager --plain) || exit 1; if [ -z \"$out\" ]; then echo 'No failed units.'; else printf '%s\\n' \"$out\"; fi";
    ActionSpec {
        action_name: "ListFailedUnits",
        mechanism: command_mechanism("bash", ["-c", script]),
        risk_level: RiskLevel::Low,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn start_service(unit: &str) -> ActionSpec {
    ActionSpec {
        action_name: "StartService",
        mechanism: command_mechanism("sudo", [ACTION_STEPS, "unit", "start", unit]),
        risk_level: RiskLevel::Medium,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn stop_service(unit: &str) -> ActionSpec {
    ActionSpec {
        action_name: "StopService",
        mechanism: command_mechanism("sudo", [ACTION_STEPS, "unit", "stop", unit]),
        risk_level: RiskLevel::Medium,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn restart_service(unit: &str) -> ActionSpec {
    ActionSpec {
        action_name: "RestartService",
        mechanism: command_mechanism("sudo", [ACTION_STEPS, "unit", "restart", unit]),
        risk_level: RiskLevel::Medium,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn set_service_enabled(unit: &str, enabled: bool) -> ActionSpec {
    let verb = if enabled { "enable" } else { "disable" };

    ActionSpec {
        action_name: "SetServiceEnabled",
        mechanism: command_mechanism("sudo", [ACTION_STEPS, "unit", verb, unit]),
        risk_level: RiskLevel::Medium,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn mask_service(unit: &str) -> ActionSpec {
    ActionSpec {
        action_name: "MaskService",
        mechanism: command_mechanism("sudo", [ACTION_STEPS, "unit", "mask", unit]),
        risk_level: RiskLevel::High,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn unmask_service(unit: &str) -> ActionSpec {
    ActionSpec {
        action_name: "UnmaskService",
        mechanism: command_mechanism("sudo", [ACTION_STEPS, "unit", "unmask", unit]),
        risk_level: RiskLevel::Medium,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn get_service_status(unit: &str) -> ActionSpec {
    // Detailed unit status: active state, sub-state, loaded/enabled state,
    // recent log lines, and PID. More informative than `list-units` for
    // diagnosing a specific unit.
    ActionSpec {
        action_name: "GetServiceStatus",
        mechanism: command_mechanism("systemctl", ["status", unit, "--no-pager"]),
        risk_level: RiskLevel::Low,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn reload_service(unit: &str) -> ActionSpec {
    // Trigger the unit's configured reload procedure (ExecReload=) without
    // stopping it. Only valid for units that define ExecReload= — attempting
    // this on a unit without it will fail with "Job type reload is not
    // applicable for unit X". Prefer over RestartService when live reload
    // is sufficient and the unit supports it.
    ActionSpec {
        action_name: "ReloadService",
        mechanism: command_mechanism("sudo", [ACTION_STEPS, "unit", "reload", unit]),
        risk_level: RiskLevel::Medium,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn list_timers() -> ActionSpec {
    // Show all systemd timer units with their last/next trigger times.
    // Includes both active and inactive timers — useful for auditing
    // scheduled tasks.
    ActionSpec {
        action_name: "ListTimers",
        mechanism: command_mechanism(
            "systemctl",
            ["list-timers", "--all", "--no-legend", "--no-pager"],
        ),
        risk_level: RiskLevel::Low,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn reload_daemon() -> ActionSpec {
    // Reload systemd manager configuration after any unit file change on disk —
    // including new files, edits to existing files, and drop-in overrides in
    // .d/ directories. Without daemon-reload, systemctl start/enable continue
    // using the previously-loaded definition even if the file has changed.
    ActionSpec {
        action_name: "ReloadDaemon",
        mechanism: command_mechanism("sudo", ["systemctl", "daemon-reload"]),
        risk_level: RiskLevel::Medium,
        reboot_required: false,
        rollback_available: false,
    }
}

pub fn get_service_logs(unit: &str) -> ActionSpec {
    ActionSpec {
        action_name: "GetServiceLogs",
        mechanism: command_mechanism("journalctl", ["-u", unit, "-n", "200", "--no-pager"]),
        risk_level: RiskLevel::Low,
        reboot_required: false,
        rollback_available: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::ActionMechanism;

    fn args_of(spec: &ActionSpec) -> (&'static str, Vec<String>) {
        match &spec.mechanism {
            ActionMechanism::Command { program, args } => (program, args.clone()),
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn get_resource_limits_is_read_only_show() {
        let spec = get_service_resource_limits("nginx.service");
        let (program, args) = args_of(&spec);
        assert_eq!(program, "systemctl");
        assert_eq!(args[0], "show");
        assert_eq!(args[1], "nginx.service");
        assert!(args[2].contains("MemoryMax") && args[2].contains("CPUQuotaPerSecUSec"));
        assert_eq!(spec.risk_level, RiskLevel::Low);
    }

    #[test]
    fn set_resource_limits_builds_set_property() {
        let spec = set_service_resource_limits(
            "nginx.service",
            &["MemoryMax=500M".to_string(), "CPUQuota=50%".to_string()],
        );
        let (program, args) = args_of(&spec);
        assert_eq!(program, "sudo");
        assert_eq!(
            args,
            vec![
                "systemctl",
                "set-property",
                "nginx.service",
                "MemoryMax=500M",
                "CPUQuota=50%"
            ]
        );
        assert_eq!(spec.risk_level, RiskLevel::Medium);
    }

    // ── ListFailedUnits (#683) ───────────────────────────────────────────

    /// Runs the fragment with a stub `systemctl` first on PATH, the way
    /// `run_pending_reboot_script` (actions/reboot.rs) drives CheckPendingReboot.
    /// Returns (exit code, stdout). The tempdir must outlive the command, so
    /// it is returned; callers drop it.
    fn run_failed_units_script(stub_body: &str) -> (i32, String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let stub_path = dir.path().join("systemctl");
        std::fs::write(&stub_path, stub_body).unwrap();
        std::fs::set_permissions(
            &stub_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        let spec = list_failed_units();
        let (program, args) = args_of(&spec);
        assert_eq!(program, "bash");
        assert_eq!(args.first().map(String::as_str), Some("-c"));
        let script = args[1].clone();

        // Minimal PATH: the tempdir stub, then coreutils for printf/echo.
        let out = std::process::Command::new("bash")
            .args(["-c", &script])
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .output()
            .expect("bash");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            dir,
        )
    }

    const STUB_OK: &str = "#!/bin/sh\nexit 0\n";

    #[test]
    fn list_failed_units_prints_every_unit_type() {
        // A failed .service, .mount and .timer — all three must come back.
        let stub = "#!/bin/sh\ncat <<'EOF'\nnginx.service                loaded failed failed A web server\nmnt-data.mount               loaded failed failed /mnt/data\nbackup.timer                 loaded failed failed Nightly backup\nEOF\nexit 0\n";
        let (code, stdout, _dir) = run_failed_units_script(stub);
        assert_eq!(code, 0, "stdout={stdout:?}");
        assert!(stdout.contains("nginx.service"), "stdout={stdout:?}");
        assert!(stdout.contains("mnt-data.mount"), "stdout={stdout:?}");
        assert!(stdout.contains("backup.timer"), "stdout={stdout:?}");
    }

    #[test]
    fn list_failed_units_empty_output_is_not_an_error() {
        let (code, stdout, _dir) = run_failed_units_script(STUB_OK);
        assert_eq!(code, 0, "stdout={stdout:?}");
        assert_eq!(stdout.trim(), "No failed units.", "stdout={stdout:?}");
    }

    #[test]
    fn list_failed_units_systemctl_failure_is_not_reported_as_empty() {
        // systemctl itself dies (no systemd/bus): the action must fail, NOT
        // print `No failed units.` — the trap the fragment exists to avoid.
        let stub = "#!/bin/sh\nexit 1\n";
        let (code, stdout, _dir) = run_failed_units_script(stub);
        assert_ne!(
            code, 0,
            "systemctl failure must propagate; stdout={stdout:?}"
        );
        assert!(
            !stdout.contains("No failed units."),
            "a dead systemctl must not read as a healthy host: stdout={stdout:?}"
        );
    }

    #[test]
    fn list_failed_units_runs_over_every_type_not_just_services() {
        let (_, args) = args_of(&list_failed_units());
        let script = args.join(" ");
        assert!(script.contains("--failed"), "missing --failed: {script}");
        assert!(
            !script.contains("--type"),
            "must not filter to one unit type: {script}"
        );
    }

    #[test]
    fn list_failed_units_is_low_risk_cross_distro() {
        let spec = list_failed_units();
        assert_eq!(spec.risk_level, RiskLevel::Low);
        assert!(!spec.reboot_required);
        assert!(!spec.rollback_available);
        // Not in any family fence (crates/sysknife-core/src/action_family.rs):
        // the same name must stay absent from UBUNTU_ONLY/DEBIAN_ONLY lists.
        for fence in [
            sysknife_core::action_family::UBUNTU_ONLY_ACTIONS,
            sysknife_core::action_family::DEBIAN_ONLY_ACTIONS,
            sysknife_core::action_family::FEDORA_ONLY_ACTIONS,
        ] {
            assert!(
                !fence.contains(&"ListFailedUnits"),
                "must be cross-distro, not fenced"
            );
        }
    }
}
