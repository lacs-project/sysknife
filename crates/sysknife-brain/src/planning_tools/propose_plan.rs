//! The `propose_plan` planning tool definition and output parser.
//!
//! This tool is the only mechanism by which the planner loop terminates
//! successfully. When the LLM calls it, the planner parses the structured
//! input into a validated `Plan` and returns it.

use crate::action_name::ActionName;
use crate::planner::{Plan, PlanRiskLevel, PlanStep, PlanningError};
use crate::provider::ToolDefinition;
use std::collections::HashSet;
use sysknife_core::action_family::{
    action_requires_supported_host, DEBIAN_ONLY_ACTIONS, FEDORA_ONLY_ACTIONS,
    NON_CANONICAL_ON_DEBIAN, NON_CANONICAL_ON_DEBIAN_HOST, NON_CANONICAL_ON_FEDORA,
    UBUNTU_ONLY_ACTIONS,
};
use sysknife_types::{DISTRO_FAMILY_DEBIAN, DISTRO_FAMILY_FEDORA, DISTRO_FAMILY_OTHER};

// ---------------------------------------------------------------------------
// Tool definition
// ---------------------------------------------------------------------------

/// The typed SysKnife action catalogue. The planner offers a filtered subset
/// through the schema; the parser also rejects credential actions that lack a
/// secure entry channel, even if the provider ignores that schema.
///
/// Must be kept in sync with the action catalogue in `sysknife-daemon`. The
/// cross-module consistency test in `sysknife-daemon/tests/action_consistency.rs`
/// verifies this at test time.
/// Each entry is `(action_name, one-line description)`.
///
/// The description is surfaced in the `action_name` field of the `propose_plan`
/// tool schema so the model can reason about which action to pick from its
/// *purpose* rather than just its name.
pub const KNOWN_ACTIONS: &[(&str, &str)] = &[
    // Deployment and boot — no params
    ("GetSystemState",
     "full rpm-ostree deployment snapshot: layered packages, pinned/staged deployments, booted/pending OSTree refs — Fedora/atomic only; on Ubuntu use GetHostState"),
    ("GetHostState",
     "what this host is: OS release, kernel, architecture, virtualization, machine identity (hostnamectl) — Ubuntu/Debian counterpart to GetSystemState, which reports deployments an apt host does not have"),
    ("CollectDiagnostics",
     "recent system journal log (last 500 lines) for error diagnosis and troubleshooting"),
    ("GetDeploymentHistory",
     "rpm-ostree deployment history: past and current OSTree commits with timestamps"),
    ("ListDeployments",
     "list all currently staged, pending, and booted deployments"),
    ("UpdateSystem",
     "download and stage the latest OSTree update (does not reboot)"),
    ("CleanupDeployments",
     "remove old staged deployments to free disk space"),
    ("RebootSystem",
     "reboot the machine into the current or staged deployment"),
    ("RollbackDeployment",
     "roll back to the previous booted deployment"),
    ("GetKernelArguments",
     "list current kernel command-line arguments (kargs)"),
    // Deployment — parameterized
    ("PinDeployment",
     "pin a deployment so it is not GC'd — param: index (u32, deployment index from ListDeployments)"),
    ("UnpinDeployment",
     "unpin a previously pinned deployment — param: index (u32)"),
    ("RebaseSystem",
     "switch to a different OSTree ref/remote — param: target_ref (string, e.g. fedora/40/x86_64/silverblue)"),
    ("SetKernelArguments",
     "add/remove kernel command-line args from a fixed list — params: add (string[]), remove (string[]) — either may be []; add accepts only the flags quiet, splash, rhgb, nomodeset, nowatchdog, threadirqs, nosmt, slab_nomerge; any value for console, video, loglevel, hugepages, hugepagesz, default_hugepagesz, nvme_core.default_ps_max_latency_us, usbcore.autosuspend, nvidia_drm.modeset, nvidia_drm.fbdev, i915.enable_psr, amdgpu.dc, acpi_backlight, mem_sleep_default, pcie_aspm, transparent_hugepage, zswap.enabled, systemd.show_status, plymouth.enable; rd.driver.blacklist with GPU drivers only (nouveau, nvidia, nvidia_drm, nvidia_modeset, radeon, amdgpu, i915, comma-separated); and only the hardening values lockdown=integrity|confidentiality, module.sig_enforce=1, intel_iommu=on, amd_iommu=force_isolation, init_on_alloc=1, init_on_free=1, page_alloc.shuffle=1, randomize_kstack_offset=on, mitigations=auto|auto,nosmt, pti=on, vsyscall=none, debugfs=off; remove accepts the non-hardening keys above and known downgrades such as mitigations=off; anything else is refused"),
    // Flatpak — NOTE: all user-scoped ops require username (NOT 'user')
    ("InstallFlatpak",
     "install a Flatpak app — params: username* (Linux user), app_id* (e.g. org.mozilla.firefox), remote* (e.g. flathub)"),
    ("RemoveFlatpak",
     "uninstall a Flatpak app — params: username*, app_id*"),
    ("UpdateFlatpak",
     "update Flatpak apps — params: username* (required); app_id (optional — omit to update all)"),
    ("SearchFlatpakApps",
     "search Flatpak remotes for apps — param: term* (query string) — no username needed"),
    ("ListFlatpakRemotes",
     "list configured Flatpak remotes — param: username*"),
    ("ListInstalledFlatpaks",
     "list installed Flatpak apps for a user — param: username*"),
    ("AddFlatpakRemote",
     "add a Flatpak remote — params: username*, remote* (name), url*"),
    ("RemoveFlatpakRemote",
     "remove a Flatpak remote — params: username*, remote* (name)"),
    ("GetFlatpakAppInfo",
     "show metadata for an installed Flatpak — params: username*, app_id*"),
    // Toolbox — all require username
    ("ListToolboxes",
     "list toolbox containers for a user — param: username*"),
    ("CreateToolbox",
     "create a toolbox container — params: username*, name*; optional: image, release"),
    ("RemoveToolbox",
     "remove a toolbox container — params: username*, name*"),
    // Layering
    ("GetLayeredPackages",
     "list RPM packages layered on top of the base OS image — no params"),
    ("ResetLayeredPackageOverride",
     "reset all rpm-ostree override changes — no params"),
    ("GetPendingUpdates",
     "check for a staged update and show its diff — no params"),
    ("InstallPackages",
     "layer multiple RPM packages — param: packages* (string[])"),
    ("RemovePackages",
     "remove layered RPM packages — param: packages* (string[])"),
    ("AddLayeredPackage",
     "layer a single RPM package (requires reboot) — param: package* (string)"),
    ("RemoveLayeredPackage",
     "remove a single layered RPM package (requires reboot) — param: package* (string)"),
    ("ReplaceLayeredPackage",
     "replace one layered package with another — params: old* (string), new* (string)"),
    ("RemoveBasePackage",
     "exclude a base OS package from the deployment — param: package* (string)"),
    // Services — all parameterized ops require unit (systemd unit name, e.g. sshd.service)
    ("ListServices",
     "list all systemd units and their active/enabled state — no params"),
    ("ListFailedUnits",
     "list failed systemd units of every type (services, timers, mounts, sockets, …) in one call — no params; read-only"),
    ("ListTimers",
     "list all systemd timer units with next trigger time — no params"),
    ("ReloadDaemon",
     "run systemctl daemon-reload to pick up changed unit files — no params"),
    ("CreateScheduledJob",
     "schedule a recurring command as a systemd timer — params: name* (unit-safe id), command* (executable line), schedule* (systemd OnCalendar, e.g. \"*-*-* 02:00:00\" or \"daily\")"),
    ("StartService",
     "start a systemd service — param: unit* (e.g. sshd.service)"),
    ("StopService",
     "stop a systemd service — param: unit*"),
    ("RestartService",
     "restart a systemd service — param: unit*"),
    ("ReloadService",
     "reload a service config without restart (SIGHUP) — param: unit*"),
    ("SetServiceEnabled",
     "enable or disable a service at boot — params: unit*, enabled* (bool)"),
    ("MaskService",
     "mask a unit so it cannot start by any means — param: unit*"),
    ("UnmaskService",
     "unmask a previously masked unit — param: unit*"),
    ("GetServiceLogs",
     "fetch recent journald log lines for a service — param: unit*"),
    ("GetServiceStatus",
     "show detailed status of a service — param: unit*"),
    ("GetServiceResourceLimits",
     "show a service's cgroup limits (MemoryMax/CPUQuota/TasksMax) via systemctl show — param: unit*; read-only"),
    ("SetServiceResourceLimits",
     "cap a service's resources via systemctl set-property (applies live + persists) — params: unit*, plus at least one of memory_max (e.g. '500M' or 'infinity'), memory_high, cpu_quota (e.g. '50%'), tasks_max (integer or 'infinity'); Medium risk; refuses .slice and .scope targets and the sysknife-daemon, auditd, journald, rsyslog, polkit, dbus, logind and ssh units; undo with systemctl revert"),
    // Network
    ("GetFirewallState",
     "show current firewalld zones, open services, and port rules — no params"),
    ("GetNetworkStatus",
     "show LIVE network state: interfaces, IP addresses, and connection state — no params; \
this is runtime status, NOT the saved configuration; on Ubuntu the saved config is NetplanGetConfig"),
    ("GetListeningPorts",
     "show listening TCP/UDP sockets and the process bound to each (ss -tulpn) — no params; read-only; use for \"what is listening on port X?\""),
    ("GetNftablesRuleset",
     "read the current nftables ruleset — no params; read-only; rules do not by themselves prove that traffic is blocked"),
    ("GetFirewallBackendState",
     "inspect nftables, ufw and firewalld observations — no params; read-only; use for general firewall status; unavailable or inactive frontends do not prove the host is unfiltered"),
    ("ConfigureWifi",
     "connect to a Wi-Fi network — params: ssid* (a planned step joins open networks only; a password is refused)"),
    ("SetDnsServers",
     "set DNS servers for an interface — params: interface* (e.g. wlp1s0), servers* (string[])"),
    ("ConfigureFirewall",
     "add/remove a service in a firewalld zone — params: zone*, service*, enabled* (bool)"),
    // Filesystem / processes / memory
    ("GetDiskUsage",
     "show disk space usage for all mounted filesystems (df -h) — no params"),
    ("GetDirSize",
     "size a directory tree (native walk, no du) — params: path* (absolute), max_depth (report subdirectories down to this depth, default 1), top_n (list at most N largest, default 20), exclude (glob patterns, e.g. 'target' or '*.log'); returns each subdirectory's byte size and entry count ordered largest-first plus the tree total; never follows symlinks, stays inside the resolved path; read-only"),
    ("ListProcesses",
     "list running processes with CPU and memory usage — no params"),
    ("SignalProcess",
     "send a signal to a process to stop it — params: pid* (integer > 1); signal (TERM|KILL|HUP|INT, default TERM)"),
    ("GetMemoryInfo",
     "show RAM and swap usage (free -h) — no params"),
    // Observability / journald
    ("GetJournalLog",
     "read filtered systemd journal entries as JSON (journalctl) — all params optional: unit (e.g. 'ssh.service'), priority (0-7 or name like 'err', or a range '0..3'), boot (bool, current boot only), kernel (bool, kernel messages only), since/until (e.g. '2026-07-22 10:00:00', 'yesterday', '-1h'), grep (regex on MESSAGE), lines (default 100, max 10000); read-only"),
    ("VacuumJournal",
     "reclaim journal disk space — supply exactly one of size_mb (cap total journal size) or retain_days (delete entries older than N days)"),
    // Storage / LVM
    ("GetLvmReport",
     "list logical volumes with VG, size, attributes, and usage as JSON (lvs) — no params; read-only"),
    ("ExtendLogicalVolume",
     "grow a logical volume AND its filesystem in one step (lvextend -r) — params: vg*, lv*, size* (e.g. '+10G' to add, or '50G' absolute); High risk"),
    ("CreateLogicalVolume",
     "create a new logical volume in a volume group (lvcreate) — params: vg*, name*, size* (e.g. '20G'); Medium risk"),
    ("CreateLvSnapshot",
     "snapshot a logical volume before risky changes (lvcreate -s) — params: vg*, origin* (LV to snapshot), snapshot* (new name), size* (copy-on-write reserve, e.g. '5G'); Medium risk"),
    // Kernel / sysctl
    ("GetSysctl",
     "read a kernel parameter (sysctl) — param: key (optional, dotted e.g. 'net.ipv4.ip_forward'; omit to dump all); read-only"),
    ("SetSysctl",
     "set AND persist a kernel parameter (runtime + /etc/sysctl.d drop-in) — params: key* (dotted, e.g. 'vm.swappiness'), value* (number or space-separated list); High risk"),
    // Filesystem mounts / swap
    ("GetMounts",
     "list mounted filesystems as JSON (findmnt) — no params; read-only"),
    ("AddMount",
     "mount a device and persist it to /etc/fstab with nofail — params: device* (/dev/.., UUID=.., LABEL=.., //host/share, or host:/export), mountpoint* (absolute; not a system dir), fstype* (ext4/xfs/btrfs/vfat/nfs/cifs/…), options (csv, optional); High risk"),
    ("RemoveMount",
     "unmount and drop the /etc/fstab entry for a mountpoint — param: mountpoint*; High risk"),
    ("AddSwap",
     "create a swap file, enable it, and persist to /etc/fstab — params: file* (absolute path), size_mb* (integer MB); High risk"),
    ("RemoveSwap",
     "disable and remove a swap file after swapoff succeeds, then drop its /etc/fstab entry; if swapoff fails while it remains active or active state cannot be read, refuse and preserve both — param: file* (must already be a swap file per /proc/swaps or /etc/fstab, and not a symlink); High risk"),
    // apt pinning (preferences.d) — Ubuntu/Debian only
    ("GetAptPins",
     "show apt pin priorities (apt-cache policy) — param: package (optional); read-only"),
    ("SetAptPin",
     "pin a package to a version/release via /etc/apt/preferences.d — params: name*, package* (glob), pin* (e.g. 'version 1.24.*' or 'release a=noble-security'), priority* (int -1..1000); Medium risk"),
    ("RemoveAptPin",
     "remove a SysKnife-managed apt pin — param: name*; Medium risk"),
    // Scoped sudoers.d
    ("GetSudoGrants",
     "list SysKnife-managed sudoers.d drop-ins — no params; read-only"),
    ("GrantSudoAccess",
     "grant a scoped sudo rule (validated with visudo before install) — params: name* (^[a-z0-9][a-z0-9_-]*$), user*, commands* ('ALL' or comma-separated ABSOLUTE paths), runas (default root, or 'ALL'), nopasswd (bool); High risk — this configures privilege escalation; nopasswd=true is REFUSED when commands is 'ALL' or names a shell, an interpreter, or any program that runs another program (bash, sh, python3, perl, awk, sed, vim, less, env, find, tar, git, systemctl, docker, ...), because such a grant is equivalent to 'ALL'"),
    ("RevokeSudoAccess",
     "remove a SysKnife-managed sudoers.d drop-in — param: name*; High risk"),
    // Log management
    ("GetLogrotateStatus",
     "dry-run logrotate to show what would rotate (logrotate -d) — param: config (optional path); read-only"),
    ("ConfigureLogRotation",
     "write a logrotate drop-in (validated with logrotate -d) — params: name*, path* (log file/glob under /var/log), frequency* (daily|weekly|monthly), rotate* (count 0-1000), compress (bool); Medium risk"),
    ("RemoveLogRotation",
     "remove a SysKnife-managed logrotate drop-in — param: name*; Medium risk"),
    ("ConfigureRemoteSyslog",
     "forward all logs to a remote collector via rsyslog (validated with rsyslogd -N1) — params: host*, port* (1-65535), protocol* (tcp|udp); High risk — logs leave the host"),
    ("RemoveRemoteSyslog",
     "stop remote syslog forwarding (remove the rsyslog drop-in) — no params; High risk"),
    // PAM password policy
    ("GetPasswordAging",
     "show a user's password-aging fields (chage -l) — param: user*; read-only"),
    ("SetPasswordAging",
     "set a user's password aging (chage) — params: user*, plus at least one of max_days/min_days/warn_days (0-99999); High risk"),
    ("SetPasswordPolicy",
     "set password-quality rules via pwquality — params: at least one of minlen (1-128), dcredit/ucredit/lcredit/ocredit (-64..64); High risk — needs libpam-pwquality enabled in the PAM stack to take effect"),
    ("SetAccountLockout",
     "configure account lockout via faillock — params: at least one of deny (1-1000), unlock_time/fail_interval (seconds, 0-604800); High risk — needs pam_faillock enabled in the PAM stack to take effect"),
    // Identity / time / locale
    ("GetDateTime",
     "current date, time, timezone, and NTP status (timedatectl) — no params"),
    ("SetHostname",
     "change the system hostname — param: hostname* (string)"),
    ("SetTimezone",
     "change the system timezone — param: timezone* (e.g. America/Chicago)"),
    ("SetLocale",
     "change the system locale — param: locale* (e.g. en_US.UTF-8)"),
    ("SetNtp",
     "enable or disable NTP sync — param: enabled* (bool)"),
    // Package repositories
    ("ListPackageRepositories",
     "list configured DNF/rpm-ostree repos and their enabled state — no params"),
    ("AddPackageRepository",
     "add a DNF repo — params: repo_id*, repo_url*"),
    ("RemovePackageRepository",
     "remove a DNF repo — param: repo_id*"),
    ("EnablePackageRepository",
     "enable a disabled DNF repo — param: repo_id*"),
    ("DisablePackageRepository",
     "disable a DNF repo without removing it — param: repo_id*"),
    // Containers (rootless Podman, per-user) — all require username
    ("ListContainers",
     "list Podman containers for a user — param: username*"),
    ("CreateContainer",
     "create a Podman container — params: username*, name*, image* (e.g. ubuntu:22.04)"),
    ("StartContainer",
     "start a Podman container — params: username*, name*"),
    ("StopContainer",
     "stop a Podman container — params: username*, name*"),
    ("RemoveContainer",
     "remove a stopped Podman container — params: username*, name*"),
    ("GetContainerInfo",
     "inspect a Podman container — params: username*, name*"),
    // Users and groups
    ("ListUsers",
     "list all local user accounts — no params"),
    ("ListGroups",
     "list all local groups — no params"),
    ("CreateUser",
     "create a local user account — param: username*; optional: shell, home"),
    ("DeleteUser",
     "delete a local user account — param: username*"),
    ("AddUserToGroup",
     "add a user to a group — params: username*, group*"),
    ("RemoveUserFromGroup",
     "remove a user from a group — params: username*, group*"),
    ("CreateGroup",
     "create a local group — param: group*; optional: system (bool → system GID range)"),
    ("DeleteGroup",
     "delete a local group — param: group*; irreversible"),
    ("LockUserAccount",
     "disable password login for a user without deleting it — param: username*"),
    ("UnlockUserAccount",
     "re-enable password login for a locked user — param: username*"),
    // SSH — all require username
    ("GetAuthorizedKeys",
     "list SSH authorized_keys for a user — param: username*"),
    ("AddAuthorizedKey",
     "append an SSH public key to a user's authorized_keys — params: username*, public_key* (full key string)"),
    ("RemoveAuthorizedKey",
     "remove an SSH public key from a user's authorized_keys — params: username*, public_key* (full key string)"),
    ("SetSshdOption",
     "harden sshd by setting an allowlisted option via a validated drop-in — params: option* (one of PermitRootLogin, PasswordAuthentication, PubkeyAuthentication, X11Forwarding, PermitEmptyPasswords), value* (per-option: yes/no, or prohibit-password/forced-commands-only for PermitRootLogin)"),
    // Job history — all params optional
    ("ListJobHistory",
     "show SysKnife's own job log — optional params: limit (int), status_filter, action_filter, since_hours (int)"),
    // ── Ubuntu / apt — package management ────────────────────────────────────
    ("AptUpdate",
     "refresh apt package index (apt-get update) — no params"),
    ("AptUpgrade",
     "upgrade all installed packages via dist-upgrade — no params; High risk"),
    ("AptInstall",
     "install a package — param: package* (string, e.g. nginx)"),
    ("AptRemove",
     "remove a package, keep config files — param: package*"),
    ("AptPurge",
     "remove a package AND its config files — param: package*"),
    ("AptAutoremove",
     "remove automatically-installed packages no longer needed — no params"),
    ("AptHold",
     "pin a package at its current version (apt-mark hold) — param: package*"),
    ("AptUnhold",
     "unpin a package to allow upgrades (apt-mark unhold) — param: package*"),
    ("AptSearch",
     "search apt repos for packages — param: term*; read-only"),
    ("AptListInstalled",
     "list all installed packages (dpkg -l) — no params; read-only"),
    ("AptShow",
     "show package details (version, deps, description) — param: package*; read-only"),
    ("AptListUpgradable",
     "list packages with available upgrades — no params; read-only. Use for 'are there pending updates?' or 'what updates are available?'"),
    ("AptHistoryList",
     "show recent apt transaction history — no params; read-only"),
    ("UnattendedUpgradesStatus",
     "report apt automatic-upgrade settings, apt-daily timer schedules, and the newest unattended-upgrades log entry — no params; read-only; Ubuntu only"),
    ("ConfigureUnattendedUpgrades",
     "enable or disable automatic security updates (unattended-upgrades) — param: enabled* (bool); High risk"),
    // ── Ubuntu / ppa — Launchpad PPAs ─────────────────────────────────────────
    ("AddPpa",
     "add a Launchpad PPA — param: name* in <user>/<ppa> format (e.g. 'deadsnakes/ppa'); Ubuntu only; requires software-properties-common"),
    ("RemovePpa",
     "remove a Launchpad PPA — param: name* in <user>/<ppa> format; Ubuntu only"),
    // ── Ubuntu / snap ─────────────────────────────────────────────────────────
    ("SnapInstall",
     "install a snap (auto-holds to prevent auto-refresh) — params: name*; optional: channel (default stable), auto_update (bool, default false)"),
    ("SnapRemove",
     "remove a snap — param: name*"),
    ("SnapRefresh",
     "update a snap or all snaps — param: name (optional, omit for all)"),
    ("SnapHold",
     "pin a snap at its current version (snap refresh --hold) — param: name*"),
    ("SnapUnhold",
     "allow a held snap to auto-refresh again — param: name*"),
    ("SnapList",
     "list installed snaps — no params; read-only"),
    ("SnapInfo",
     "show snap details (version, channel, description) — param: name*; read-only"),
    ("SnapRevert",
     "revert a snap to its previous revision — param: name*"),
    ("SnapClassicInstall",
     "install a snap with classic confinement (full system access) — param: name*"),
    // ── Ubuntu / ufw — firewall ───────────────────────────────────────────────
    ("UfwEnable",
     "enable the ufw firewall — no params; High risk"),
    ("UfwDisable",
     "disable the ufw firewall — no params; High risk"),
    ("UfwAllow",
     "allow inbound traffic on a port or service — param: port_or_service* (e.g. 22, 22/tcp, OpenSSH); High risk"),
    ("UfwDeny",
     "deny inbound traffic on a port or service — param: port_or_service*; High risk"),
    ("UfwReset",
     "reset ufw to defaults, removing all rules — no params; High risk; irreversible"),
    ("UfwStatus",
     "show current ufw status and rules — optional param: numbered (boolean, default false); true runs ufw status numbered and exposes rule_number values for UfwDeleteRule, false keeps verbose status; read-only"),
    // ── Ubuntu / distrobox — container environment ────────────────────────────
    ("DistroboxList",
     "list distrobox containers — no params; read-only"),
    ("DistroboxCreate",
     "create a distrobox container — params: name*, image* (e.g. ubuntu:24.04, fedora:41)"),
    ("DistroboxRemove",
     "remove a distrobox container — param: name*"),
    // ── Ubuntu / netplan — server network config ──────────────────────────────
    ("NetplanGetConfig",
     "read the SAVED network configuration: the netplan YAML in /etc/netplan/ — no params; \
read-only; on Ubuntu this is what \"the network config\" means, as opposed to GetNetworkStatus which \
reports live interface state"),
    ("NetplanApply",
     "apply netplan network configuration immediately — no params; High risk; can disconnect SSH"),
    // ── Ubuntu / grub — kernel arguments ─────────────────────────────────────
    ("GrubGetKargs",
     "read current GRUB_CMDLINE_LINUX from /etc/default/grub — no params; read-only"),
    ("GrubSetKargs",
     "modify GRUB kernel arguments and run update-grub — params: append (list), delete (list), bare tokens only (no '='); append accepts only quiet, splash, rhgb, nomodeset, nowatchdog, threadirqs, nosmt, slab_nomerge; delete accepts the first six, the bare ordinary keys SetKernelArguments lists (console, loglevel, …) and known downgrades such as single or nokaslr; anything else is refused; High risk; requires reboot"),
    // ── Ubuntu / reboot ───────────────────────────────────────────────────────
    ("CheckPendingReboot",
     "check whether a reboot is pending (/var/run/reboot-required) — no params; Ubuntu only; read-only"),
    // ── Ubuntu / needrestart ──────────────────────────────────────────────────
    ("NeedrestartList",
     "list services, containers and user sessions running outdated binaries, plus the kernel status, from needrestart in list-only batch mode; restarts nothing — no params; Ubuntu only; read-only; fails with \"needrestart is not installed\" when the package is absent, and refuses a needrestart older than the patched version for the Ubuntu release"),
    // ── Cross-distro / resolvectl (systemd-resolved) ──────────────────────────
    ("ResolvectlStatus",
     "show DNS resolution status for all network interfaces (resolvectl status) — no params; cross-distro (any systemd-resolved host); read-only"),
    ("ResolvectlSetDns",
     "set DNS servers for a network interface — params: interface* (e.g. eth0), servers* (string[]); cross-distro; High risk"),
    // ── Ubuntu / AppArmor ─────────────────────────────────────────────────────
    ("AppArmorStatus",
     "show status of all loaded AppArmor profiles (aa-status) — no params; read-only"),
    ("AppArmorEnforce",
     "put an AppArmor profile into enforce mode (aa-enforce) — param: profile_path* (e.g. /etc/apparmor.d/usr.bin.firefox); High risk"),
    ("AppArmorComplain",
     "put an AppArmor profile into complain/learning mode (aa-complain) — param: profile_path*; High risk (disables MAC enforcement for the profile)"),
    // ── Ubuntu / cloud-init ───────────────────────────────────────────────────
    ("CloudInitStatus",
     "show cloud-init provisioning status (cloud-init status --long) — no params; read-only"),
    // ── Ubuntu / Flatpak (Ubuntu-specific routing) ────────────────────────────
    ("UbuntuInstallFlatpak",
     "install a Flatpak app — params: username*, app_id*, remote* (e.g. flathub); Medium risk"),
    ("UbuntuRemoveFlatpak",
     "remove a Flatpak app — params: username*, app_id*; Medium risk"),
    ("UbuntuUpdateFlatpak",
     "update Flatpak app(s) — param: username*; optional: app_id (omit for all); Medium risk"),
    ("UbuntuListFlatpaks",
     "list installed Flatpak apps — param: username*; read-only"),
    // ── Ubuntu / fail2ban ─────────────────────────────────────────────────────
    ("Fail2banStatus",
     "show fail2ban jail status — optional param: jail (omit for all jails); read-only"),
    ("Fail2banBanIp",
     "ban an IP address in a fail2ban jail — params: jail* (string), ip* (IPv4 or IPv6); High risk"),
    ("Fail2banUnbanIp",
     "unban an IP address from a fail2ban jail — params: jail*, ip*; Medium risk"),
    ("ConfigureFail2banJail",
     "write a fail2ban jail override (/etc/fail2ban/jail.d/) — params: name*, plus at least one of enabled (bool), maxretry (1-100), bantime/findtime (seconds 0-2592000); High risk; needs fail2ban installed"),
    // ── auditd file-watch rules (cross-distro) ───────────────────────────────
    ("GetAuditRules",
     "list loaded audit rules (auditctl -l) — no params; read-only; needs auditd installed"),
    ("AddAuditRule",
     "add a persistent audit file-watch rule — params: path* (absolute file/dir), perms* (subset of r/w/x/a), key* (label); Medium risk; needs auditd installed"),
    ("RemoveAuditRule",
     "remove a SysKnife-managed audit rule by key — param: key*; High risk"),
    // ── certbot / ACME (cross-distro) ────────────────────────────────────────
    ("GetCertificates",
     "list certbot-managed certificates — no params; read-only; needs certbot installed"),
    ("ObtainCertificate",
     "obtain a TLS certificate non-interactively (certbot certonly) — params: domains* (array) or domain* (string), email*, challenge (standalone|nginx|apache, default standalone); High risk; needs certbot + network"),
    ("RenewCertificates",
     "renew due certbot certificates (certbot renew) — no params; Medium risk; needs certbot + network"),
    // ── Ubuntu / Tier 3 — netplan extensions ─────────────────────────────────
    ("NetplanSet",
     "set a single netplan key to a value — params: key* (e.g. 'ethernets.eth0.dhcp4'), value*; High risk; run NetplanApply to activate"),
    ("NetplanGenerate",
     "regenerate netplan backend config without applying — no params; Medium risk; dry-run before NetplanApply"),
    // ── Ubuntu / Tier 3 — ufw extensions ─────────────────────────────────────
    ("UfwDeleteRule",
     "delete a ufw rule by number — param: rule_number* (positive integer from query_ufw_rules or UfwStatus with numbered=true); never guess a rule number, and refresh after rule changes; High risk"),
    ("UfwLimit",
     "add rate-limiting rule on a port/service (>6 connections/30s blocked) — param: target* (e.g. '22' or 'ssh'); High risk; use for SSH brute-force mitigation"),
    // ── Ubuntu / Tier 3 — release upgrade ────────────────────────────────────
    ("UbuntuReleaseUpgrade",
     "upgrade to the next Ubuntu release (do-release-upgrade) — no params; Ubuntu only; High risk; takes 20–45 min; requires reboot; only for explicit distribution upgrade requests"),
    // ── Ubuntu / Tier 3 — Ubuntu Pro ─────────────────────────────────────────
    ("ProStatus",
     "show Ubuntu Pro subscription status — no params; Ubuntu only; read-only"),
    ("ProSecurityStatus",
     "report installed packages by origin and pending security updates from the Ubuntu Pro API — no params; Ubuntu only; read-only; both calls are bounded and a failure is never reported as zero counts"),
    ("ProAttach",
     "attach machine to an Ubuntu Pro subscription — param: token* (credential, never log); Ubuntu only; High risk"),
    ("ProDetach",
     "detach from Ubuntu Pro subscription — no params; Ubuntu only; High risk"),
    ("EnableProService",
     "enable one Ubuntu Pro service (pro enable <service>) — param: service* (one of esm-apps, esm-infra, livepatch, usg, fips, fips-updates, cis, ros, ros-updates, cc-eal, realtime-kernel, landscape, anbox-cloud); Ubuntu only; High risk; needs an attached subscription"),
    ("DisableProService",
     "disable one Ubuntu Pro service (pro disable <service>) — param: service* (same allowlist as EnableProService); Ubuntu only; High risk"),
    // ── Ubuntu / Tier 3 — Livepatch ──────────────────────────────────────────
    ("LivepatchStatus",
     "show Canonical Livepatch kernel-patch status — no params; Ubuntu only; read-only; requires canonical-livepatch installed and Ubuntu Pro"),
    // ── Ubuntu / Tier 3 — Multipass ──────────────────────────────────────────
    ("MultipassList",
     "list Multipass VMs and their state — no params; read-only"),
];

/// These daemon actions always need a credential value, but the planner has no
/// out-of-band credential channel or reference resolver. Keep them in
/// `KNOWN_ACTIONS` for the typed daemon catalogue, but never offer or accept
/// them in a model-authored plan.
const CREDENTIAL_ACTIONS_WITHOUT_ENTRY: &[&str] = &["ProAttach"];

/// Optional credential parameters on actions the planner still offers. The
/// action stays available without the parameter (`ConfigureWifi` joins an open
/// network when no password is given), and a step that carries it is refused.
const CREDENTIAL_PARAMS_WITHOUT_ENTRY: &[(&str, &str)] = &[("ConfigureWifi", "password")];

fn requires_unavailable_credential_entry(action: &str) -> bool {
    CREDENTIAL_ACTIONS_WITHOUT_ENTRY.contains(&action)
}

/// The first credential parameter `params` carries that the planner cannot accept.
fn forbidden_credential_param(action: &str, params: &serde_json::Value) -> Option<&'static str> {
    CREDENTIAL_PARAMS_WITHOUT_ENTRY
        .iter()
        .find(|(a, p)| *a == action && params.get(*p).is_some())
        .map(|(_, p)| *p)
}

/// Should `action` be offered on the detected distribution?
///
/// Two different reasons to withhold one, and they must stay distinct — merging
/// them turned a planning fix into an execution-fence regression:
///
/// * the family fence in [`sysknife_core::action_family`], which says the action
///   *cannot* run there; and
/// * the `NON_CANONICAL_ON_*` lists, which say it can, but the family has its own
///   canonical tool and the planner should reach for that instead.
///
/// A detected `other` family (Arch, openSUSE, anything unrecognised) is filtered
/// against hard fences and portable-tool preferences, matching the CLI routing
/// guard: it refuses every distro-policy action on such a host, so offering them
/// invites a plan that is certain to be rejected after a paid call.
///
/// No hint at all still offers every action that does not require credential
/// entry — without a detected family there is no basis for a distro exclusion.
pub(super) fn available_on(action: &str, hint: Option<&sysknife_types::DistroHint>) -> bool {
    if requires_unavailable_credential_entry(action) {
        return false;
    }
    let family = hint.map(|hint| hint.family);
    if let Some(hint) = hint {
        // Ubuntu Core is immutable and is not an eligible Debian host. Do not
        // offer apt (or other host-policy actions) merely from its family tag.
        if hint.id == "ubuntu-core" {
            return !action_requires_supported_host(action);
        }
        if hint.id != "ubuntu" && UBUNTU_ONLY_ACTIONS.contains(&action) {
            return false;
        }
        if hint.family == DISTRO_FAMILY_DEBIAN
            && hint.id != "ubuntu"
            && NON_CANONICAL_ON_DEBIAN_HOST.contains(&action)
        {
            return false;
        }
    }
    match family {
        Some(DISTRO_FAMILY_DEBIAN) => {
            !FEDORA_ONLY_ACTIONS.contains(&action) && !NON_CANONICAL_ON_DEBIAN.contains(&action)
        }
        Some(DISTRO_FAMILY_FEDORA) => {
            !DEBIAN_ONLY_ACTIONS.contains(&action)
                && !UBUNTU_ONLY_ACTIONS.contains(&action)
                && !NON_CANONICAL_ON_FEDORA.contains(&action)
        }
        Some(DISTRO_FAMILY_OTHER) => !action_requires_supported_host(action),
        _ => true,
    }
}

struct ParameterExample {
    actions: &'static [(&'static str, &'static str)],
    action_separator: &'static str,
    template: &'static str,
    params: &'static str,
    /// Some parameter values are only correct on one distro family — the admin
    /// group example is `wheel` on Fedora, `sudo` on Debian/Ubuntu. An example
    /// with a family here is offered only when the rendered family matches;
    /// `None` renders everywhere. On hosts with no family (or `other`) a
    /// family-gated example is withheld rather than guessed.
    only_family: Option<&'static str>,
}

struct ParameterLine {
    examples: &'static [ParameterExample],
    separator: &'static str,
}

struct ParameterSection {
    prefix: &'static str,
    prefix_without_toolboxes: Option<&'static str>,
    line_separator: &'static str,
    lines: &'static [ParameterLine],
}

const PARAMETER_SECTIONS: &[ParameterSection] = &[
    ParameterSection {
        prefix: "\n• Flatpak (username is REQUIRED, use key 'username' not 'user'):\n  ",
        prefix_without_toolboxes: None,
        line_separator: "\n  ",
        lines: &[
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("InstallFlatpak", "InstallFlatpak")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice","app_id":"org.mozilla.firefox","remote":"flathub"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("RemoveFlatpak", "RemoveFlatpak"),
                        ("GetFlatpakAppInfo", "GetFlatpakAppInfo"),
                    ],
                    action_separator: " / ",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice","app_id":"org.mozilla.firefox"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("UpdateFlatpak", "UpdateFlatpak")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice"} or {"username":"alice","app_id":"org.mozilla.firefox"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("ListInstalledFlatpaks", "ListInstalledFlatpaks"),
                        ("ListFlatpakRemotes", "ListFlatpakRemotes"),
                    ],
                    action_separator: " / ",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("SearchFlatpakApps", "SearchFlatpakApps")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"term":"firefox"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("AddFlatpakRemote", "AddFlatpakRemote")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice","remote":"flathub","url":"https://..."}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("RemoveFlatpakRemote", "RemoveFlatpakRemote")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice","remote":"flathub"}"#,
                }],
                separator: "",
            },
        ],
    },
    ParameterSection {
        prefix: "\n• Containers/Toolbox (all require username):\n  ",
        prefix_without_toolboxes: Some("\n• Containers (all require username):\n  "),
        line_separator: "\n  ",
        lines: &[
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("ListContainers", "ListContainers"),
                        ("ListToolboxes", "ListToolboxes"),
                    ],
                    action_separator: " / ",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("CreateContainer", "CreateContainer")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice","name":"mybox","image":"ubuntu:22.04"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("StartContainer", "Start"),
                        ("StopContainer", "Stop"),
                        ("RemoveContainer", "Remove"),
                        ("GetContainerInfo", "GetContainerInfo"),
                    ],
                    action_separator: "/",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice","name":"mybox"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("CreateToolbox", "CreateToolbox")],
                    action_separator: "",
                    template: "{actions}: {params} (image/release optional)",
                    only_family: None,
                    params: r#"{"username":"alice","name":"mybox"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("RemoveToolbox", "RemoveToolbox")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice","name":"mybox"}"#,
                }],
                separator: "",
            },
        ],
    },
    ParameterSection {
        prefix: "\n• Services: ",
        prefix_without_toolboxes: None,
        line_separator: "\n  ",
        lines: &[
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("StartService", "Start"),
                        ("StopService", "Stop"),
                        ("RestartService", "Restart"),
                        ("ReloadService", "Reload"),
                        ("MaskService", "Mask"),
                        ("UnmaskService", "Unmask"),
                        ("GetServiceLogs", "GetLogs"),
                        ("GetServiceStatus", "GetStatus"),
                    ],
                    action_separator: "/",
                    template: "{params} for {actions}",
                    only_family: None,
                    params: r#"{"unit":"sshd.service"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("SetServiceEnabled", "SetServiceEnabled")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"unit":"sshd.service","enabled":true}"#,
                }],
                separator: "",
            },
        ],
    },
    ParameterSection {
        prefix: "\n• SSH: ",
        prefix_without_toolboxes: None,
        line_separator: "\n  ",
        lines: &[
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("GetAuthorizedKeys", "GetAuthorizedKeys")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"username":"alice"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("AddAuthorizedKey", "Add"),
                        ("RemoveAuthorizedKey", "Remove"),
                    ],
                    action_separator: "/",
                    template: "{actions}AuthorizedKey: {params}",
                    only_family: None,
                    params: r#"{"username":"alice","public_key":"ssh-ed25519 AAAA... comment"}"#,
                }],
                separator: "",
            },
        ],
    },
    ParameterSection {
        prefix: "\n• Users: ",
        prefix_without_toolboxes: None,
        line_separator: "\n  ",
        lines: &[
            ParameterLine {
                examples: &[
                    ParameterExample {
                        actions: &[("CreateUser", "CreateUser")],
                        action_separator: "",
                        template: "{actions}: {params} (shell/home optional)",
                        only_family: None,
                        params: r#"{"username":"alice"}"#,
                    },
                    ParameterExample {
                        actions: &[("DeleteUser", "DeleteUser")],
                        action_separator: "",
                        template: "{actions}: {params}",
                        only_family: None,
                        params: r#"{"username":"alice"}"#,
                    },
                ],
                separator: "; ",
            },
            ParameterLine {
                examples: &[
                    ParameterExample {
                        actions: &[
                            ("AddUserToGroup", "AddUserToGroup"),
                            ("RemoveUserFromGroup", "RemoveUserFromGroup"),
                        ],
                        action_separator: "/",
                        template: "{actions}: {params}",
                        params: r#"{"username":"alice","group":"wheel"}"#,
                        only_family: Some(DISTRO_FAMILY_FEDORA),
                    },
                    ParameterExample {
                        actions: &[
                            ("AddUserToGroup", "AddUserToGroup"),
                            ("RemoveUserFromGroup", "RemoveUserFromGroup"),
                        ],
                        action_separator: "/",
                        template: "{actions}: {params}",
                        params: r#"{"username":"alice","group":"sudo"}"#,
                        only_family: Some(DISTRO_FAMILY_DEBIAN),
                    },
                ],
                separator: "",
            },
        ],
    },
    ParameterSection {
        prefix: "\n• Identity: ",
        prefix_without_toolboxes: None,
        line_separator: "\n  ",
        lines: &[
            ParameterLine {
                examples: &[
                    ParameterExample {
                        actions: &[("SetHostname", "SetHostname")],
                        action_separator: "",
                        template: "{actions}: {params}",
                        only_family: None,
                        params: r#"{"hostname":"myhost"}"#,
                    },
                    ParameterExample {
                        actions: &[("SetTimezone", "SetTimezone")],
                        action_separator: "",
                        template: "{actions}: {params}",
                        only_family: None,
                        params: r#"{"timezone":"America/Chicago"}"#,
                    },
                ],
                separator: "; ",
            },
            ParameterLine {
                examples: &[
                    ParameterExample {
                        actions: &[("SetLocale", "SetLocale")],
                        action_separator: "",
                        template: "{actions}: {params}",
                        only_family: None,
                        params: r#"{"locale":"en_US.UTF-8"}"#,
                    },
                    ParameterExample {
                        actions: &[("SetNtp", "SetNtp")],
                        action_separator: "",
                        template: "{actions}: {params}",
                        only_family: None,
                        params: r#"{"enabled":true}"#,
                    },
                ],
                separator: "; ",
            },
        ],
    },
    ParameterSection {
        prefix: "\n• Layering: ",
        prefix_without_toolboxes: None,
        line_separator: "\n  ",
        lines: &[
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("AddLayeredPackage", "AddLayeredPackage"),
                        ("RemoveLayeredPackage", "RemoveLayeredPackage"),
                        ("RemoveBasePackage", "RemoveBasePackage"),
                    ],
                    action_separator: "/",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"package":"vim"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("InstallPackages", "InstallPackages"),
                        ("RemovePackages", "RemovePackages"),
                    ],
                    action_separator: "/",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"packages":["vim","git"]}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("ReplaceLayeredPackage", "ReplaceLayeredPackage")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"old":"vim","new":"vim-enhanced"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("PinDeployment", "PinDeployment"),
                        ("UnpinDeployment", "UnpinDeployment"),
                    ],
                    action_separator: "/",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"index":0}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("RebaseSystem", "RebaseSystem")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"target_ref":"fedora/40/x86_64/silverblue"}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("SetKernelArguments", "SetKernelArguments")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"add":["quiet"],"remove":["rhgb"]}"#,
                }],
                separator: "",
            },
        ],
    },
    ParameterSection {
        prefix: "\n• Repos: ",
        prefix_without_toolboxes: None,
        line_separator: "\n  ",
        lines: &[
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("AddPackageRepository", "AddPackageRepository")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"repo_id":"epel","repo_url":"https://..."}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[
                        ("RemovePackageRepository", "Remove"),
                        ("EnablePackageRepository", "Enable"),
                        ("DisablePackageRepository", "Disable"),
                    ],
                    action_separator: "/",
                    template: "{actions}PackageRepository: {params}",
                    only_family: None,
                    params: r#"{"repo_id":"epel"}"#,
                }],
                separator: "",
            },
        ],
    },
    ParameterSection {
        prefix: "\n• Network: ",
        prefix_without_toolboxes: None,
        line_separator: "\n  ",
        lines: &[
            ParameterLine {
                examples: &[ParameterExample {
                    actions: &[("ConfigureFirewall", "ConfigureFirewall")],
                    action_separator: "",
                    template: "{actions}: {params}",
                    only_family: None,
                    params: r#"{"zone":"public","service":"ssh","enabled":true}"#,
                }],
                separator: "",
            },
            ParameterLine {
                examples: &[
                    ParameterExample {
                        actions: &[(
                            "ConfigureWifi",
                            "ConfigureWifi (open networks only, never a password)",
                        )],
                        action_separator: "",
                        template: "{actions}: {params}",
                        only_family: None,
                        params: r#"{"ssid":"CafeGuest"}"#,
                    },
                    ParameterExample {
                        actions: &[("SetDnsServers", "SetDnsServers")],
                        action_separator: "",
                        template: "{actions}: {params}",
                        only_family: None,
                        params: r#"{"interface":"wlp1s0","servers":["1.1.1.1"]}"#,
                    },
                ],
                separator: "; ",
            },
        ],
    },
];

fn parameter_description(offered_actions: &HashSet<&str>, family: Option<&'static str>) -> String {
    let mut description = String::from(
        "Action parameters as a JSON string. Use \"{}\" only for no-param actions (see action description). For all others include EXACT key names — the daemon rejects unknown keys.",
    );
    for section in PARAMETER_SECTIONS {
        let mut has_lines = false;
        for line in section.lines {
            let examples = line
                .examples
                .iter()
                .filter_map(|example| {
                    if let Some(only) = example.only_family {
                        if Some(only) != family {
                            return None;
                        }
                    }
                    let actions = example
                        .actions
                        .iter()
                        .filter(|(action, _)| offered_actions.contains(action))
                        .map(|(_, label)| *label)
                        .collect::<Vec<_>>();
                    if actions.is_empty() {
                        return None;
                    }
                    Some(
                        example
                            .template
                            .replace("{actions}", &actions.join(example.action_separator))
                            .replace("{params}", example.params),
                    )
                })
                .collect::<Vec<_>>();
            if examples.is_empty() {
                continue;
            }
            if has_lines {
                description.push_str(section.line_separator);
            } else {
                let prefix = if offered_actions.contains("ListToolboxes") {
                    section.prefix
                } else {
                    section.prefix_without_toolboxes.unwrap_or(section.prefix)
                };
                description.push_str(prefix);
                has_lines = true;
            }
            description.push_str(&examples.join(line.separator));
        }
    }
    description.push_str("\nIMPORTANT: Extract parameter values verbatim from intent. Never omit required fields. Never guess key names — use exact names from the action description.");
    description
}

/// Build the `propose_plan` tool definition from both family and distribution
/// identity, including the planner preferences appropriate to that host.
///
/// The filter is not a nicety. `prompt.rs` renders per-distro prose and a test
/// asserts the Debian prompt names no Fedora action, but this schema used to
/// hand every host every action in the catalogue regardless — so the model could pick a
/// `firewall-cmd` or `toolbox` action on Ubuntu having never seen it in the
/// prompt, and did, in two live VM stories. Prose cannot fix that; only not
/// offering the action can.
pub fn propose_plan_tool_def(hint: Option<&sysknife_types::DistroHint>) -> ToolDefinition {
    // One filtered pass feeds both the enum and the catalogue, so the model can
    // never be told about an action the enum would reject.
    let offered: Vec<&(&str, &str)> = KNOWN_ACTIONS
        .iter()
        .filter(|(name, _)| available_on(name, hint))
        .collect();

    let action_enum: Vec<serde_json::Value> = offered
        .iter()
        .map(|(name, _)| serde_json::Value::String((*name).into()))
        .collect();

    // Build a compact catalogue so the model can match intent to action by
    // purpose.  Format: "Name — description" on its own line. Built in one pass
    // rather than collecting a `Vec<String>` just to join and discard it.
    let mut action_catalogue = String::new();
    for (i, (name, desc)) in offered.iter().enumerate() {
        if i > 0 {
            action_catalogue.push('\n');
        }
        action_catalogue.push_str(name);
        action_catalogue.push_str(" — ");
        action_catalogue.push_str(desc);
    }

    let action_name_description = format!(
        "SysKnife action name from the approved list. \
         Choose by PURPOSE, not by name similarity. \
         Catalogue (name — what it does):\n{action_catalogue}"
    );
    let offered_action_names: HashSet<&str> = offered.iter().map(|(name, _)| *name).collect();
    let params_description = parameter_description(&offered_action_names, hint.map(|h| h.family));

    ToolDefinition {
        name: "propose_plan".into(),
        description: "Emit the final typed SysKnife action plan. Call this exactly once after \
                       you have gathered enough information to make a confident plan. \
                       Each step must use an action_name from the approved list."
            .into(),
        input_schema: serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "summary": {
                    "type": "string",
                    "description": "One-sentence plain-language summary of the full plan."
                },
                "explanation": {
                    "type": "string",
                    "description": "2–4 sentence explanation for the user: what will happen, why, and what to watch for."
                },
                "steps": {
                    "type": "array",
                    "description": "Ordered list of SysKnife actions. Steps execute in order; a failure stops the plan.",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "action_name": {
                                "type": "string",
                                "enum": action_enum,
                                "description": action_name_description
                            },
                            "summary": {
                                "type": "string",
                                "description": "One sentence describing what this step does and why."
                            },
                            "risk_level": {
                                "type": "string",
                                "enum": ["low", "medium", "high"],
                                "description": "Risk classification for this step."
                            },
                            "params": {
                                "type": "string",
                                "description": params_description
                            }
                        },
                        "required": ["action_name", "summary", "risk_level", "params"]
                    }
                }
            },
            "required": ["summary", "explanation", "steps"]
        }),
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// Parse and validate the `propose_plan` tool call input into a [`Plan`].
///
/// Validates:
/// - `summary` and `explanation` are present and non-empty
/// - `steps` is a non-empty array
/// - each step has a valid `action_name` (from [`KNOWN_ACTIONS`])
/// - each step has a valid `risk_level` ("low", "medium", "high")
/// - each step's `params` normalises to an object
/// - derives `approval_required` from risk level
pub fn parse_proposed_plan(intent: &str, input: &serde_json::Value) -> Result<Plan, PlanningError> {
    let summary = input
        .get("summary")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PlanningError::InvalidPlanOutput("missing or empty 'summary'".into()))?;

    let explanation = input
        .get("explanation")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PlanningError::InvalidPlanOutput("missing or empty 'explanation'".into()))?;

    let steps_value = input
        .get("steps")
        .and_then(|v| v.as_array())
        .ok_or_else(|| PlanningError::InvalidPlanOutput("'steps' must be an array".into()))?;

    if steps_value.is_empty() {
        return Err(PlanningError::InvalidPlanOutput(
            "'steps' must not be empty".into(),
        ));
    }

    let mut steps = Vec::with_capacity(steps_value.len());

    for (i, step_val) in steps_value.iter().enumerate() {
        let action_name_str = step_val
            .get("action_name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PlanningError::InvalidPlanOutput(format!("step {i}: missing 'action_name'"))
            })?;

        // A model can still send an action outside the schema enum. Do not let
        // that bypass the credential-channel fence at parse time.
        if requires_unavailable_credential_entry(action_name_str) {
            return Err(PlanningError::InvalidPlanOutput(format!(
                "step {i}: action '{action_name_str}' requires credential entry unavailable to the planner"
            )));
        }

        let action_name = ActionName::parse(action_name_str).map_err(|_| {
            PlanningError::InvalidPlanOutput(format!(
                "step {i}: unknown action_name '{action_name_str}'"
            ))
        })?;

        let step_summary = step_val
            .get("summary")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PlanningError::InvalidPlanOutput(format!("step {i}: missing 'summary'"))
            })?;

        let risk_str = step_val
            .get("risk_level")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                PlanningError::InvalidPlanOutput(format!("step {i}: missing 'risk_level'"))
            })?;

        let risk_level = match risk_str {
            "low" => PlanRiskLevel::Low,
            "medium" => PlanRiskLevel::Medium,
            "high" => PlanRiskLevel::High,
            other => {
                return Err(PlanningError::InvalidPlanOutput(format!(
                    "step {i}: invalid risk_level '{other}'"
                )));
            }
        };

        // `params` may arrive as a JSON-encoded string (OpenAI Responses API
        // strict-mode providers) or as a plain object (Ollama and others).
        // Both are normalised to a JSON object here. Empty strings are treated
        // as `{}`. Non-empty strings that are not valid JSON are rejected so
        // that malformed params (e.g. the LLM passing a bare word like `"vim"`)
        // are caught at parse time rather than silently becoming `{}`.
        let params = match step_val.get("params") {
            Some(serde_json::Value::String(s)) if s.is_empty() => {
                serde_json::Value::Object(serde_json::Map::new())
            }
            Some(serde_json::Value::String(s)) => serde_json::from_str(s).map_err(|_| {
                PlanningError::InvalidPlanOutput(format!(
                    "step {i}: 'params' is not valid JSON: {s:?}"
                ))
            })?,
            Some(v) => v.clone(),
            None => serde_json::Value::Object(serde_json::Map::new()),
        };
        if !params.is_object() {
            return Err(PlanningError::InvalidPlanOutput(format!(
                "step {i}: 'params' must be an object"
            )));
        }

        // Checked on the normalised object, so a strict-mode provider's
        // string-encoded params cannot carry a credential past the fence.
        if let Some(param) = forbidden_credential_param(action_name_str, &params) {
            return Err(PlanningError::InvalidPlanOutput(format!(
                "step {i}: '{action_name_str}' param '{param}' is a credential, and the planner has no entry channel for one"
            )));
        }

        steps.push(PlanStep::new(
            action_name,
            super::normalise_operator_text(step_summary),
            risk_level,
            params,
        )?);
    }

    // The same normalisation every other model-authored string gets: summary,
    // explanation and step summaries are what the operator reads before
    // approving a step, on the terminal and in the CLI's `--json` output alike
    // (#474).
    Ok(Plan::new(
        intent.to_string(),
        super::normalise_operator_text(summary),
        super::normalise_operator_text(explanation),
        steps,
    )?)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ubuntu_only_descriptions_match_execution_fence() {
        assert!(!KNOWN_ACTIONS.is_empty());
        assert!(!UBUNTU_ONLY_ACTIONS.is_empty());
        for (name, description) in KNOWN_ACTIONS {
            assert_eq!(
                description.to_ascii_lowercase().contains("ubuntu only"),
                UBUNTU_ONLY_ACTIONS.contains(name),
                "{name}: Ubuntu-only description must match the execution fence"
            );
        }
        for name in UBUNTU_ONLY_ACTIONS {
            assert!(
                KNOWN_ACTIONS.iter().any(|(action, _)| action == name),
                "Ubuntu-only action {name} must have a catalogue description"
            );
        }
    }

    fn tool_def_for_family(family: Option<&'static str>) -> ToolDefinition {
        let hint = family.map(|family| sysknife_types::DistroHint {
            id: if family == DISTRO_FAMILY_DEBIAN {
                "ubuntu"
            } else {
                family
            }
            .into(),
            family,
            version: None,
        });
        propose_plan_tool_def(hint.as_ref())
    }

    #[test]
    fn debian_host_does_not_inherit_ubuntu_tools_or_preferences() {
        let core = sysknife_types::DistroHint {
            id: "ubuntu-core".into(),
            family: DISTRO_FAMILY_DEBIAN,
            version: Some("24".into()),
        };
        let core_def = propose_plan_tool_def(Some(&core));
        let core_actions = offered_actions(&core_def);
        for (action, _) in KNOWN_ACTIONS {
            assert_eq!(
                core_actions.contains(&action.to_string()),
                !action_requires_supported_host(action)
                    && !requires_unavailable_credential_entry(action),
                "Ubuntu Core: {action}"
            );
        }
        let hint = sysknife_types::DistroHint {
            id: "debian".into(),
            family: DISTRO_FAMILY_DEBIAN,
            // Deliberately misleading display text: it must not grant Ubuntu identity.
            version: Some("Ubuntu 24.04".into()),
        };
        let def = propose_plan_tool_def(Some(&hint));
        let offered = offered_actions(&def);
        for action in UBUNTU_ONLY_ACTIONS
            .iter()
            .chain(NON_CANONICAL_ON_DEBIAN_HOST)
        {
            assert!(
                !offered.contains(&action.to_string()),
                "Debian must not offer {action}"
            );
        }
        for action in DEBIAN_ONLY_ACTIONS {
            assert!(
                offered.contains(&action.to_string()),
                "Debian-family capability lost: {action}"
            );
        }
        let ubuntu = sysknife_types::DistroHint {
            id: "ubuntu".into(),
            ..hint
        };
        let ubuntu_def = propose_plan_tool_def(Some(&ubuntu));
        let offered = offered_actions(&ubuntu_def);
        for action in UBUNTU_ONLY_ACTIONS
            .iter()
            .chain(NON_CANONICAL_ON_DEBIAN_HOST)
        {
            if requires_unavailable_credential_entry(action) {
                continue;
            }
            assert!(
                offered.contains(&action.to_string()),
                "Ubuntu capability lost: {action}"
            );
        }
    }

    fn valid_input(risk: &str) -> serde_json::Value {
        serde_json::json!({
            "summary": "do the thing",
            "explanation": "this does the thing for the reason",
            "steps": [{
                "action_name": "GetSystemState",
                "summary": "read state",
                "risk_level": risk,
                "params": {}
            }]
        })
    }

    #[test]
    fn valid_low_risk_plan_parses() {
        let plan = parse_proposed_plan("intent", &valid_input("low")).unwrap();
        assert_eq!(plan.steps().len(), 1);
        assert!(!plan.steps()[0].approval_required());
    }

    #[test]
    fn params_must_normalise_to_an_object() {
        for params in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!(42),
            serde_json::json!(true),
            serde_json::json!("null"),
            serde_json::json!("[]"),
            serde_json::json!("42"),
            serde_json::json!("true"),
            serde_json::json!("\"word\""),
        ] {
            let mut input = valid_input("low");
            input["steps"][0]["params"] = params.clone();
            let err = parse_proposed_plan("intent", &input).unwrap_err();
            assert!(
                err.to_string().contains("'params' must be an object"),
                "{params}: {err}"
            );
        }
    }

    #[test]
    fn medium_risk_requires_approval() {
        let input = serde_json::json!({
            "summary": "start a service",
            "explanation": "starts the requested service",
            "steps": [{
                "action_name": "StartService",
                "summary": "start",
                "risk_level": "medium",
                "params": {"unit":"example.service"}
            }]
        });
        let plan = parse_proposed_plan("service", &input).unwrap();
        assert!(plan.steps()[0].approval_required());
    }

    #[test]
    fn high_risk_requires_approval() {
        let input = serde_json::json!({
            "summary": "rebase",
            "explanation": "rebases system",
            "steps": [{
                "action_name": "RebaseSystem",
                "summary": "rebase to f42",
                "risk_level": "high",
                "params": {}
            }]
        });
        let plan = parse_proposed_plan("rebase", &input).unwrap();
        assert!(plan.steps()[0].approval_required());
    }

    #[test]
    fn unknown_action_name_is_rejected() {
        let input = serde_json::json!({
            "summary": "bad",
            "explanation": "bad plan",
            "steps": [{
                "action_name": "RunShellCommand",
                "summary": "run stuff",
                "risk_level": "low",
                "params": {}
            }]
        });
        let err = parse_proposed_plan("intent", &input).unwrap_err();
        assert!(matches!(err, PlanningError::InvalidPlanOutput(_)));
    }

    #[test]
    fn empty_steps_rejected() {
        let input = serde_json::json!({
            "summary": "nothing",
            "explanation": "no steps",
            "steps": []
        });
        assert!(matches!(
            parse_proposed_plan("intent", &input).unwrap_err(),
            PlanningError::InvalidPlanOutput(_)
        ));
    }

    #[test]
    fn missing_summary_rejected() {
        let input = serde_json::json!({
            "explanation": "test",
            "steps": [{ "action_name": "GetSystemState", "summary": "s", "risk_level": "low", "params": {} }]
        });
        assert!(matches!(
            parse_proposed_plan("intent", &input).unwrap_err(),
            PlanningError::InvalidPlanOutput(_)
        ));
    }

    #[test]
    fn params_passthrough() {
        let input = serde_json::json!({
            "summary": "install vim",
            "explanation": "layers vim",
            "steps": [{
                "action_name": "InstallPackages",
                "summary": "layer vim",
                "risk_level": "high",
                "params": { "packages": ["vim"] }
            }]
        });
        let plan = parse_proposed_plan("vim", &input).unwrap();
        assert_eq!(plan.steps()[0].params()["packages"][0], "vim");
    }

    #[test]
    fn params_string_invalid_json_is_rejected() {
        // A bare word like "vim" is not valid JSON and must not silently become {}.
        let input = serde_json::json!({
            "summary": "install vim",
            "explanation": "layers vim",
            "steps": [{
                "action_name": "AddLayeredPackage",
                "summary": "layer vim",
                "risk_level": "high",
                "params": "vim"
            }]
        });
        assert!(matches!(
            parse_proposed_plan("vim", &input).unwrap_err(),
            PlanningError::InvalidPlanOutput(_)
        ));
    }

    #[test]
    fn params_string_empty_normalises_to_object() {
        let input = serde_json::json!({
            "summary": "read state",
            "explanation": "reads state",
            "steps": [{
                "action_name": "GetSystemState",
                "summary": "read",
                "risk_level": "low",
                "params": ""
            }]
        });
        let plan = parse_proposed_plan("read", &input).unwrap();
        assert_eq!(plan.steps()[0].params(), &serde_json::json!({}));
    }

    #[test]
    fn all_planner_available_actions_are_accepted() {
        for &(action, _) in KNOWN_ACTIONS {
            if requires_unavailable_credential_entry(action) {
                continue;
            }
            let input = serde_json::json!({
                "summary": "test",
                "explanation": "test",
                "steps": [{ "action_name": action, "summary": "s", "risk_level": "low", "params": {} }]
            });
            parse_proposed_plan("test", &input)
                .unwrap_or_else(|e| panic!("action '{action}' rejected: {e}"));
        }
    }

    #[test]
    fn credential_actions_are_neither_offered_nor_accepted() {
        let ubuntu = sysknife_types::DistroHint {
            id: "ubuntu".into(),
            family: DISTRO_FAMILY_DEBIAN,
            version: None,
        };
        for def in [
            propose_plan_tool_def(None),
            propose_plan_tool_def(Some(&ubuntu)),
            tool_def_for_family(Some(DISTRO_FAMILY_DEBIAN)),
            tool_def_for_family(Some(DISTRO_FAMILY_FEDORA)),
        ] {
            let offered = offered_actions(&def);
            let catalogue = def.input_schema["properties"]["steps"]["items"]["properties"]
                ["action_name"]["description"]
                .as_str()
                .unwrap();
            for action in CREDENTIAL_ACTIONS_WITHOUT_ENTRY {
                assert!(
                    !offered.iter().any(|name| name.as_str() == *action),
                    "{action} offered"
                );
                assert!(
                    !catalogue
                        .lines()
                        .any(|line| line.starts_with(&format!("{action} — "))),
                    "{action} described in the catalogue"
                );
            }
        }

        for (action, params) in [
            ("ProAttach", serde_json::json!({"token":"test-only-value"})),
            (
                "ConfigureWifi",
                serde_json::json!({"ssid":"test-network","password":"test-only-value"}),
            ),
            // Strict-mode providers send params as a JSON string. The fence has
            // to see the normalised object, not the raw string.
            (
                "ConfigureWifi",
                serde_json::json!(r#"{"ssid":"test-network","password":"test-only-value"}"#),
            ),
        ] {
            let input = serde_json::json!({
                "summary": "test",
                "explanation": "test",
                "steps": [{"action_name":action,"summary":"s","risk_level":"high","params":params}]
            });
            assert!(
                matches!(
                    parse_proposed_plan("test", &input),
                    Err(PlanningError::InvalidPlanOutput(_))
                ),
                "{action} bypassed the planner credential fence"
            );
        }

        let offered = offered_actions(&propose_plan_tool_def(Some(&ubuntu)));
        for action in [
            "ProStatus",
            "ProDetach",
            "EnableProService",
            "DisableProService",
        ] {
            assert!(
                offered.iter().any(|name| name == action),
                "{action} withheld"
            );
        }
    }

    #[test]
    fn open_wifi_is_offered_and_accepted_without_a_password() {
        let ubuntu = sysknife_types::DistroHint {
            id: "ubuntu".into(),
            family: DISTRO_FAMILY_DEBIAN,
            version: None,
        };
        for def in [
            propose_plan_tool_def(None),
            propose_plan_tool_def(Some(&ubuntu)),
        ] {
            assert!(
                offered_actions(&def)
                    .iter()
                    .any(|name| name == "ConfigureWifi"),
                "ConfigureWifi must stay available for open networks"
            );
        }
        for params in [
            serde_json::json!({"ssid":"open-network"}),
            serde_json::json!(r#"{"ssid":"open-network"}"#),
        ] {
            let input = serde_json::json!({
                "summary": "join the open network",
                "explanation": "connects to an open Wi-Fi network",
                "steps": [{"action_name":"ConfigureWifi","summary":"connect","risk_level":"medium","params":params}]
            });
            let plan = parse_proposed_plan("join open-network", &input).unwrap();
            assert_eq!(plan.steps()[0].action_name(), "ConfigureWifi");
        }
    }

    #[test]
    fn every_catalogued_credential_param_requires_a_separate_entry_channel() {
        // Scan parameter names in the descriptions, so a future credential
        // action fails this test until its planner entry path is decided.
        let credential_names = ["password", "passphrase", "token", "secret", "api_key"];
        for &(action, description) in KNOWN_ACTIONS {
            let Some((_, params)) = description.split_once("param") else {
                continue;
            };
            // Parentheses describe allowed values, such as sshd's
            // PasswordAuthentication option. Those are not parameter names.
            let mut depth: usize = 0;
            let names: String = params
                .split(';')
                .next()
                .unwrap_or("")
                .chars()
                .filter(|&c| match c {
                    '(' => {
                        depth += 1;
                        false
                    }
                    ')' => {
                        depth = depth.saturating_sub(1);
                        false
                    }
                    _ => depth == 0,
                })
                .collect();
            for word in names
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|word| credential_names.contains(word))
            {
                assert!(
                    requires_unavailable_credential_entry(action)
                        || CREDENTIAL_PARAMS_WITHOUT_ENTRY.contains(&(action, word)),
                    "{action} names credential parameter '{word}' but the planner would accept it"
                );
            }
        }
    }

    // -- Explanation validation -----------------------------------------------

    #[test]
    fn missing_explanation_rejected() {
        let input = serde_json::json!({
            "summary": "test",
            "steps": [{ "action_name": "GetSystemState", "summary": "s", "risk_level": "low", "params": {} }]
        });
        assert!(matches!(
            parse_proposed_plan("intent", &input).unwrap_err(),
            PlanningError::InvalidPlanOutput(_)
        ));
    }

    #[test]
    fn empty_explanation_rejected() {
        let input = serde_json::json!({
            "summary": "test",
            "explanation": "",
            "steps": [{ "action_name": "GetSystemState", "summary": "s", "risk_level": "low", "params": {} }]
        });
        assert!(matches!(
            parse_proposed_plan("intent", &input).unwrap_err(),
            PlanningError::InvalidPlanOutput(_)
        ));
    }

    // -- Steps array validation -----------------------------------------------

    #[test]
    fn steps_not_an_array_is_rejected() {
        let input = serde_json::json!({
            "summary": "bad",
            "explanation": "bad plan",
            "steps": "GetSystemState"
        });
        assert!(matches!(
            parse_proposed_plan("intent", &input).unwrap_err(),
            PlanningError::InvalidPlanOutput(_)
        ));
    }

    // -- Step field validation -------------------------------------------------

    #[test]
    fn step_missing_risk_level_rejected() {
        let input = serde_json::json!({
            "summary": "test",
            "explanation": "test",
            "steps": [{
                "action_name": "RebaseSystem",
                "summary": "rebase",
                "params": {}
            }]
        });
        assert!(matches!(
            parse_proposed_plan("intent", &input).unwrap_err(),
            PlanningError::InvalidPlanOutput(_)
        ));
    }

    #[test]
    fn invalid_risk_level_strings_rejected() {
        for bad in &["critical", "none", "HIGH", "LOW", "0", "unknown"] {
            let input = serde_json::json!({
                "summary": "test",
                "explanation": "test",
                "steps": [{ "action_name": "GetSystemState", "summary": "s",
                            "risk_level": bad, "params": {} }]
            });
            assert!(
                matches!(
                    parse_proposed_plan("intent", &input).unwrap_err(),
                    PlanningError::InvalidPlanOutput(_)
                ),
                "risk_level '{bad}' should be rejected"
            );
        }
    }

    #[test]
    fn list_job_history_is_accepted() {
        let input = serde_json::json!({
            "summary": "show history",
            "explanation": "shows recent SysKnife actions",
            "steps": [{ "action_name": "ListJobHistory", "summary": "show recent activity", "risk_level": "low", "params": {} }]
        });
        parse_proposed_plan("show history", &input).unwrap();
    }

    // ── distro-scoped catalogue ──────────────────────────────────────────────
    //
    // `prompt.rs` isolates the per-distro *prose* (a passing test asserts the
    // Debian prompt names no Fedora action), but the tool schema sitting beside
    // it offered every catalogued action to every host. Two Ubuntu VM story failures
    // came from exactly that gap: the model answered "show the current firewall
    // rules" with `GetFirewallState` (`firewall-cmd`, absent on Ubuntu) and
    // "what development containers do I have" with `ListToolboxes` (`toolbox`,
    // likewise). Neither name appears anywhere in the Debian prompt — the model
    // read them out of the enum.

    /// Action names offered in the `action_name` enum of a built tool def.
    fn offered_actions(def: &ToolDefinition) -> Vec<String> {
        def.input_schema["properties"]["steps"]["items"]["properties"]["action_name"]["enum"]
            .as_array()
            .expect("action_name must carry an enum of allowed names")
            .iter()
            .map(|v| v.as_str().expect("enum entries are strings").to_string())
            .collect()
    }

    fn params_description(def: &ToolDefinition) -> &str {
        def.input_schema["properties"]["steps"]["items"]["properties"]["params"]["description"]
            .as_str()
            .expect("params carries a description")
    }

    #[test]
    fn debian_tool_def_omits_fedora_only_actions() {
        let def = tool_def_for_family(Some(DISTRO_FAMILY_DEBIAN));
        let offered = offered_actions(&def);
        let catalogue = def.input_schema["properties"]["steps"]["items"]["properties"]
            ["action_name"]["description"]
            .as_str()
            .expect("action_name carries a catalogue description")
            .to_string();

        for name in FEDORA_ONLY_ACTIONS {
            assert!(
                !offered.contains(&name.to_string()),
                "Debian tool def offered Fedora-only action {name}"
            );
            // The catalogue prose is the other half of the leak: an action the
            // enum rejects must not be advertised in the description either.
            assert!(
                !catalogue.contains(&format!("{name} — ")),
                "Debian catalogue described Fedora-only action {name}"
            );
        }
        // The Ubuntu twins of the two actions that actually leaked in the VM
        // must still be on offer, or this filter has broken the distro it is
        // meant to serve.
        for kept in ["UfwStatus", "DistroboxList", "AptInstall"] {
            assert!(
                offered.contains(&kept.to_string()),
                "Debian tool def dropped Ubuntu action {kept}"
            );
        }
    }

    #[test]
    fn fedora_tool_def_omits_debian_only_actions() {
        let def = tool_def_for_family(Some(DISTRO_FAMILY_FEDORA));
        let offered = offered_actions(&def);
        for name in DEBIAN_ONLY_ACTIONS
            .iter()
            .chain(UBUNTU_ONLY_ACTIONS)
            .chain(NON_CANONICAL_ON_FEDORA)
        {
            assert!(
                !offered.contains(&name.to_string()),
                "Fedora tool def offered Debian-only action {name}"
            );
        }
        for kept in ["GetFirewallState", "ListToolboxes", "AddLayeredPackage"] {
            assert!(
                offered.contains(&kept.to_string()),
                "Fedora tool def dropped Fedora action {kept}"
            );
        }
    }

    #[test]
    fn debian_params_description_omits_fedora_and_noncanonical_examples() {
        let def = tool_def_for_family(Some(DISTRO_FAMILY_DEBIAN));
        let description = params_description(&def);
        for name in FEDORA_ONLY_ACTIONS.iter().chain(NON_CANONICAL_ON_DEBIAN) {
            assert!(
                !description.contains(*name),
                "Debian params description mentioned unavailable action {name}"
            );
        }
        for name in ["ConfigureWifi", "SetDnsServers", "SetServiceEnabled"] {
            assert!(
                description.contains(name),
                "Debian params description omitted available action {name}"
            );
        }
        assert!(description.contains(
            r#"ConfigureWifi (open networks only, never a password): {"ssid":"CafeGuest"}; SetDnsServers: {"interface":"wlp1s0","servers":["1.1.1.1"]}"#
        ));
        assert!(description.contains(
            r#"AddUserToGroup/RemoveUserFromGroup: {"username":"alice","group":"sudo"}"#
        ));
        assert!(
            !description.contains(r#""group":"wheel""#),
            "Debian params description kept the wheel example"
        );
        assert!(description.contains("• Containers (all require username):"));
        assert!(!description.contains("Toolbox"));
        // A section whose actions are all withheld must vanish with its
        // parameters, not leave a bare `: {...}` line behind.
        for orphan in ["• Layering", "• Repos", "target_ref", "repo_url"] {
            assert!(
                !description.contains(orphan),
                "Debian params description kept {orphan} without its actions"
            );
        }
    }

    #[test]
    fn fedora_params_description_omits_debian_and_noncanonical_examples() {
        let def = tool_def_for_family(Some(DISTRO_FAMILY_FEDORA));
        let description = params_description(&def);
        for name in DEBIAN_ONLY_ACTIONS
            .iter()
            .chain(UBUNTU_ONLY_ACTIONS)
            .chain(NON_CANONICAL_ON_FEDORA)
        {
            assert!(
                !description.contains(*name),
                "Fedora params description mentioned unavailable action {name}"
            );
        }
        for name in ["RebaseSystem", "SetKernelArguments", "ListToolboxes"] {
            assert!(
                description.contains(name),
                "Fedora params description omitted available action {name}"
            );
        }
        assert!(description.contains("• Containers/Toolbox (all require username):"));
        assert!(description.contains(r#"ListContainers / ListToolboxes: {"username":"alice"}"#));
        assert!(description.contains(
            r#"AddUserToGroup/RemoveUserFromGroup: {"username":"alice","group":"wheel"}"#
        ));
        assert!(
            !description.contains(r#""group":"sudo""#),
            "Fedora params description carries the Debian admin group"
        );
        assert!(
            description.contains(r#"RebaseSystem: {"target_ref":"fedora/40/x86_64/silverblue"}"#)
        );
        assert!(description.contains(
            "• Identity: SetHostname: {\"hostname\":\"myhost\"}; SetTimezone: {\"timezone\":\"America/Chicago\"}\n  SetLocale: {\"locale\":\"en_US.UTF-8\"}; SetNtp: {\"enabled\":true}"
        ));
    }

    #[test]
    fn debian_tool_def_withholds_non_canonical_actions_without_fencing_them() {
        // The planner must not reach for firewalld or toolbox on Ubuntu, but the
        // daemon must still be able to run them there — an Ubuntu host that
        // installed firewalld has not lost firewall management, and `UfwStatus`
        // reporting "inactive" on such a host would be a confident wrong answer.
        let offered = offered_actions(&tool_def_for_family(Some(DISTRO_FAMILY_DEBIAN)));
        for name in NON_CANONICAL_ON_DEBIAN {
            assert!(
                !offered.contains(&name.to_string()),
                "Debian tool def offered non-canonical action {name}"
            );
            assert!(
                !FEDORA_ONLY_ACTIONS.contains(name),
                "{name} is a planner preference, not an impossibility; it must stay \
                 out of the fence that the daemon and the routing guard read"
            );
        }
        // Still offered where they are canonical.
        let fedora = offered_actions(&tool_def_for_family(Some(DISTRO_FAMILY_FEDORA)));
        for name in NON_CANONICAL_ON_DEBIAN {
            assert!(
                fedora.contains(&name.to_string()),
                "Fedora tool def dropped {name}, which is canonical there"
            );
        }
    }

    #[test]
    fn an_unrecognised_family_is_offered_no_family_specific_action() {
        // The CLI routing guard refuses every family-specific action on a host
        // that is neither Debian nor Fedora, so offering them here would spend a
        // paid call on a plan certain to be rejected.
        let def = tool_def_for_family(Some(DISTRO_FAMILY_OTHER));
        let offered = offered_actions(&def);
        // Literal portable cases keep this regression visible even if a list
        // is narrowed again. Check the description as well as the enum.
        let catalogue = def.input_schema["properties"]["steps"]["items"]["properties"]
            ["action_name"]["description"]
            .as_str()
            .unwrap();
        for name in [
            "SnapInstall",
            "UfwEnable",
            "AppArmorEnforce",
            "ConfigureFirewall",
            "CreateToolbox",
        ] {
            assert!(!offered.contains(&name.to_string()), "offered {name}");
            assert!(
                !catalogue
                    .lines()
                    .any(|line| line.starts_with(&format!("{name} — "))),
                "catalogue describes unavailable {name}"
            );
        }
        for name in FEDORA_ONLY_ACTIONS
            .iter()
            .chain(DEBIAN_ONLY_ACTIONS)
            .chain(UBUNTU_ONLY_ACTIONS)
            .chain(NON_CANONICAL_ON_DEBIAN)
            .chain(NON_CANONICAL_ON_DEBIAN_HOST)
            .chain(NON_CANONICAL_ON_FEDORA)
        {
            assert!(
                !offered.contains(&name.to_string()),
                "an unrecognised-family host was offered family-specific action {name}"
            );
        }
        assert!(
            offered.contains(&"ListServices".to_string()),
            "cross-distro actions must still be offered"
        );
    }

    #[test]
    fn unknown_family_tool_def_offers_every_action_without_credential_entry() {
        // No hint means no distro exclusion; the credential fence still applies.
        let offered = offered_actions(&propose_plan_tool_def(None));
        assert_eq!(
            offered.len(),
            KNOWN_ACTIONS
                .iter()
                .filter(|(name, _)| !requires_unavailable_credential_entry(name))
                .count()
        );
    }

    #[test]
    fn every_offered_action_is_described_in_the_catalogue() {
        // The enum and the catalogue are derived from one filtered iterator; if
        // they are ever built from two separate passes, this catches the drift
        // where the model is told about an action it is not allowed to name.
        for family in [Some(DISTRO_FAMILY_DEBIAN), Some(DISTRO_FAMILY_FEDORA), None] {
            let def = tool_def_for_family(family);
            let catalogue = def.input_schema["properties"]["steps"]["items"]["properties"]
                ["action_name"]["description"]
                .as_str()
                .expect("action_name carries a catalogue description")
                .to_string();
            let offered = offered_actions(&def);
            assert!(!offered.is_empty(), "no actions offered for {family:?}");

            // Entries are `Name — description`, one per line. A description may
            // itself contain both " — " and an embedded newline
            // (`CreateScheduledJob` does), so an entry is identified by its
            // *leading* name, not by counting separators.
            let described: Vec<&str> = catalogue
                .lines()
                .filter_map(|l| l.split_once(" — ").map(|(name, _)| name))
                .filter(|name| KNOWN_ACTIONS.iter().any(|(known, _)| known == name))
                .collect();

            for name in &offered {
                assert!(
                    described.contains(&name.as_str()),
                    "{name} is in the enum but missing from the catalogue for {family:?}"
                );
            }
            assert_eq!(
                described.len(),
                offered.len(),
                "catalogue describes {} actions but the enum allows {} for {family:?}",
                described.len(),
                offered.len()
            );
        }
    }

    // ── Model-authored text is normalised before it reaches the operator ─────
    //
    // The plan summary the operator approves, the explanation beside it and
    // each step summary travel to the terminal *and* the `--json` output. The
    // terminal renderer applies its own scrub (#180), but `serde_json` only
    // escapes control bytes — bidi overrides and zero-width characters pass
    // through to scripts and MCP consumers. The parse side therefore scrubs,
    // the way `parse_refusal` does (#474).

    #[test]
    fn plan_and_step_text_is_normalised_at_parse() {
        let input = serde_json::json!({
            "summary": "List services \u{1b}[8m and reboot \u{1b}[0m the host",
            "explanation": "shows the list\u{202e} first",
            "steps": [{
                "action_name": "ListServices",
                "summary": "read\u{200d}state\u{202e}drowssap",
                "risk_level": "low",
                "params": {}
            }]
        });
        let plan = parse_proposed_plan("list services", &input).unwrap();
        for (field, text) in [
            ("summary", plan.summary()),
            ("explanation", plan.explanation()),
            ("step summary", plan.steps()[0].summary()),
        ] {
            assert!(
                !text.contains('\u{1b}'),
                "{field}: ANSI escape survived: {text:?}"
            );
            assert!(
                !text.contains('\u{202e}'),
                "{field}: bidi override survived: {text:?}"
            );
            assert!(
                !text.contains('\u{200d}'),
                "{field}: zero-width joiner survived: {text:?}"
            );
        }
        // Nothing stays hidden: the words behind the conceal sequence are part
        // of the text the operator reads. A summary cannot render as one
        // request while carrying another.
        assert_eq!(plan.summary(), "List services  and reboot  the host");
        assert_eq!(plan.explanation(), "shows the list first");
        assert_eq!(plan.steps()[0].summary(), "readstatedrowssap");
    }

    #[test]
    fn ordinary_plan_text_survives_parse_unchanged() {
        let input = serde_json::json!({
            "summary": "Layer vim into the system image.",
            "explanation": "rpm-ostree layers vim; a reboot applies it.",
            "steps": [{
                "action_name": "AddLayeredPackage",
                "summary": "Layer vim via rpm-ostree install.",
                "risk_level": "high",
                "params": { "packages": ["vim"] }
            }]
        });
        let plan = parse_proposed_plan("install vim", &input).unwrap();
        assert_eq!(plan.summary(), "Layer vim into the system image.");
        assert_eq!(
            plan.explanation(),
            "rpm-ostree layers vim; a reboot applies it."
        );
        assert_eq!(
            plan.steps()[0].summary(),
            "Layer vim via rpm-ostree install."
        );
    }
}
