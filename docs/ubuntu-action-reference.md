# Ubuntu action reference

Canonical CLI invocations for the **core** Ubuntu action families in SysKnife
(apt, snap, ufw, netplan, distrobox), verified against Ubuntu 24.04 LTS
(Noble Numbat) authoritative sources on 2026-04-25.

> This page covers the source-verified core families only, with manpage
> citations, a known-divergence list, and a live-validation checklist. For the
> **complete** catalogue of every action (all families, generated from the
> code) see the [Action Reference](action-reference.md); the narrative rationale
> is in [Typed Actions](typed-actions.md).

Sources consulted:

- Ubuntu 24.04 manpage: `apt-get(8)` — <https://manpages.ubuntu.com/manpages/noble/en/man8/apt-get.8.html>
- Ubuntu 24.04 manpage: `ufw(8)` — <https://manpages.ubuntu.com/manpages/noble/en/man8/ufw.8.html>
- Ubuntu 24.04 manpage: `netplan(8)` — <https://manpages.ubuntu.com/manpages/noble/en/man8/netplan.8.html>
- Ubuntu 24.04 manpage: `distrobox(1)` — <https://manpages.ubuntu.com/manpages/noble/man1/distrobox.1.html>
- Snapcraft official docs — <https://snapcraft.io/docs/>
- Snapcraft manage-updates guide — <https://snapcraft.io/docs/how-to-guides/manage-snaps/manage-updates/>
- distrobox-rm official docs — <https://distrobox.it/usage/distrobox-rm/>
- dpkg status flag reference — <https://manpages.ubuntu.com/manpages/focal/man1/dpkg-query.1.html>

---

## apt (apt-get, apt-mark, apt-cache, dpkg)

> **No `apt-get` or `apt-mark` sudoers grant exists.** The eight actions that run
> them go through the `apt` verb of `/usr/lib/sysknife/action-steps`, which runs
> `/usr/bin/apt-get` or `/usr/bin/apt-mark` itself with
> `DEBIAN_FRONTEND=noninteractive` and `NEEDRESTART_MODE=a` set, and builds the
> argv from an allowlist: no option, no subcommand the daemon does not send, and
> the package after a literal `--`. A grant with a trailing `*` admits apt's own
> options (`-o APT::Update::Pre-Invoke::=<cmd>` runs `<cmd>` as root), and sudoers
> cannot forbid them. See `crates/sysknife-daemon/src/actions/apt.rs`,
> `packaging/sysknife-action-steps` and the `sudoers_grants_match_argv` test that
> pins the grant.
>
> A package name that ends in `-`, `+` or `^` is refused where apt would read the
> last character as "remove", "install" or "install every package of a task"
> (`install pkg-` removes, `remove pkg+` installs, `install ubuntu-desktop^`
> installs a task). `g++` and `libstdc++6` stay installable; a package whose name
> ends in `+` is removed through its arch-qualified name, `g++:amd64`.
>
> `.` and `+` are legal in a package name and are also regular expression
> characters. For an operand that is not an exact package name, apt falls back to a
> regular expression and acts on every package it matches (`remove 'linux-image.+'`).
> The helper passes `-o APT::Cmd::Pattern-Only=1` in every `apt-get` and `apt-mark`
> argv it builds, which turns that fallback off and keeps exact names such as
> `python3.12` and `g++` working. The option is undocumented in apt.conf(5); it
> behaves the same on apt 2.0.10, 2.4.14, 2.6.1, 2.8.3, 3.0.3 and 3.2.0, and
> `tests/release/action-steps.test.sh` runs it against the real `apt-get` so a
> release that drops it fails the test.
>
> The helper also checks the operand without relying on that option. For `install` it
> runs `apt-cache show --no-all-versions -- <name>`, and for `remove`, `purge`, `hold`
> and `unhold` it runs `dpkg-query -W -f='${Package}\n' -- <name>`, and it refuses
> unless every package name printed equals the operand's name. Two consequences: a
> package name that is only virtual (`awk`, `mail-transport-agent`) cannot be installed
> through `AptInstall`, and the other four refuse a package dpkg has no record of.

## AptUpdate — Refresh package index

- **Canonical**: `sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get update`
- **SysKnife argv**: `["sudo", "/usr/lib/sysknife/action-steps", "apt", "update"]`, which runs `/usr/bin/apt-get update`
- **Status**: ✅ matches
- **Notes**: `DEBIAN_FRONTEND=noninteractive` suppresses all debconf prompts.
  `NEEDRESTART_MODE=a` auto-restarts services post-install without prompting.
  The helper sets both in the environment it hands `apt-get`, because `sudo`
  strips most environment variables by default and a `sudo env …` wrapper would
  need an `apt-get` grant that takes apt's own options.

### AptUpgrade — Full system upgrade

- **Canonical**: `sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get dist-upgrade -y`
- **SysKnife argv**: `["sudo", "/usr/lib/sysknife/action-steps", "apt", "dist-upgrade"]`, which runs `/usr/bin/apt-get dist-upgrade -y`
- **Status**: ✅ matches
- **Notes**: `dist-upgrade` resolves dependency changes by removing packages where
  necessary. `upgrade` (without `dist-`) is safer but may not complete all upgrades.
  The choice of `dist-upgrade` is intentional and documented in the code.
  Exit code 0 = success; 100 = error.
- **Recommendation**: Consider adding `--no-install-recommends` to reduce blast
  radius; not strictly required but commonly advised for headless/server use.

### AptInstall — Install package

- **Canonical**: `sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y <pkg>`
- **SysKnife argv**: `["sudo", "/usr/lib/sysknife/action-steps", "apt", "install", "<pkg>"]`, which runs `/usr/bin/apt-get -o APT::Cmd::Pattern-Only=1 install -y -- <pkg>`
- **Status**: ✅ matches
- **Notes**: Exit code 0 = success; 100 = error (package not found, broken deps, etc.).
  `-y` / `--assume-yes` required for non-interactive use; the helper adds it.
  A package name that ends in `-` is refused: `apt-get install pkg-` removes `pkg`.

### AptRemove — Remove package (keep config files)

- **Canonical**: `sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get remove -y <pkg>`
- **SysKnife argv**: `["sudo", "/usr/lib/sysknife/action-steps", "apt", "remove", "<pkg>"]`, which runs `/usr/bin/apt-get -o APT::Cmd::Pattern-Only=1 remove -y -- <pkg>`
- **Status**: ✅ matches
- **Notes**: Config files in `/etc` are preserved. Use `purge` to also remove them.
  A package name that ends in `-` or `+` is refused: `apt-get remove pkg+`
  installs `pkg`. Name a package that really ends in `+` with its architecture,
  `g++:amd64`.

### AptPurge — Remove package and its config files

- **Canonical**: `sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get purge -y <pkg>`
- **SysKnife argv**: `["sudo", "/usr/lib/sysknife/action-steps", "apt", "purge", "<pkg>"]`, which runs `/usr/bin/apt-get -o APT::Cmd::Pattern-Only=1 purge -y -- <pkg>`; names are validated as for `remove`
- **Status**: ✅ matches

### AptAutoremove — Remove orphaned dependency packages

- **Canonical**: `sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get autoremove -y`
- **SysKnife argv**: `["sudo", "/usr/lib/sysknife/action-steps", "apt", "autoremove"]`, which runs `/usr/bin/apt-get autoremove -y`
- **Status**: ✅ matches

### AptHold — Pin package at current version

- **Canonical**: `sudo apt-mark hold <pkg>`
- **SysKnife argv**: `["sudo", "/usr/lib/sysknife/action-steps", "apt", "hold", "<pkg>"]`, which runs `/usr/bin/apt-mark -o APT::Cmd::Pattern-Only=1 hold -- <pkg>`
- **Status**: ✅ matches
- **Notes**: `apt-mark hold` does not require `DEBIAN_FRONTEND`; it only writes
  to the dpkg hold file (`/var/lib/dpkg/info/<pkg>.list`) without invoking
  debconf or needrestart.

### AptUnhold — Remove version pin

- **Canonical**: `sudo apt-mark unhold <pkg>`
- **SysKnife argv**: `["sudo", "/usr/lib/sysknife/action-steps", "apt", "unhold", "<pkg>"]`, which runs `/usr/bin/apt-mark -o APT::Cmd::Pattern-Only=1 unhold -- <pkg>`
- **Status**: ✅ matches

### AptSearch — Search repositories

- **Canonical**: `apt-cache search <term>`
- **SysKnife argv**: `["apt-cache", "search", "<term>"]` (no sudo)
- **Status**: ✅ matches
- **Notes**: `apt-cache` is read-only and does not require sudo. Output format is
  `<pkg-name> - <short description>`, one line per match.

### AptListInstalled — List installed packages

- **Canonical (SysKnife uses)**: `dpkg -l`
- **Alternative (better for parsing)**: `dpkg-query -W -f='${Package}\t${Version}\t${Status}\n'`
- **SysKnife argv**: `["dpkg", "-l"]`
- **Status**: ⚠ functional but suboptimal for machine parsing
- **Notes**: `dpkg -l` output format:
  - Header line: `Desired=Unknown/Install/Remove/Purge/Hold`
  - Data lines: `<desired><status><error-flag>  <pkg>  <version>  <arch>  <description>`
  - Two-letter prefix meaning: `ii` = installed+ok, `rc` = removed+config-files-present,
    `hi` = on-hold+installed, `un` = not installed.
  - The output is human-oriented with variable-width columns padded to align.
    `dpkg-query -W` is cleaner for programmatic parsing but is not a bug — `dpkg -l`
    is well-understood and widely used.
- **No sudo required.**

### AptShow — Show package metadata

- **Canonical**: `apt-cache show <pkg>`
- **SysKnife argv**: `["apt-cache", "show", "<pkg>"]` (no sudo)
- **Status**: ✅ matches
- **Notes**: Output is RFC 822 style (key: value). No sudo required.

### AptListUpgradable — List packages with available upgrades

- **Canonical**: `apt list --upgradable`
- **SysKnife argv**: `["bash", "-c", "apt list --upgradable 2>/dev/null"]` (no sudo)
- **Status**: ✅ matches
- **Notes**: Read-only. `2>/dev/null` suppresses apt's "WARNING: apt does not
  have a stable CLI interface" notice on stderr. No sudo required.

### AptHistoryList — Show recent apt transaction history

- **Canonical**: `grep -A 4 '^Start-Date' /var/log/apt/history.log | tail -n 80`
- **SysKnife argv**: `["bash", "-c", "grep -A 4 '^Start-Date' /var/log/apt/history.log | tail -n 80"]` (no sudo)
- **Status**: ✅ matches
- **Notes**: Read-only file inspection of `/var/log/apt/history.log`. Returns
  the 80 most recent log lines, covering the last several `Start-Date`
  transaction blocks, for auditing what was installed/removed/upgraded.

### UnattendedUpgradesStatus — Report automatic-upgrade schedule and latest log entry

- **Canonical**: inspect `/etc/apt/apt.conf.d/20auto-upgrades`, query
  `apt-daily.timer` and `apt-daily-upgrade.timer`, and read the newest entry
  from `/var/log/unattended-upgrades`.
- **SysKnife argv**: `bash -c <fixed read-only status script>` (no sudo).
- **Status**: ✅ implemented as a Low-risk Observer action.
- **Notes**: Missing configuration, timer, or log inputs are reported as
  unknown with the missing path or unit. The action does not run a dry-run or
  take the apt lock.

### NeedrestartList — List what needs a restart, without restarting it

- **Canonical**: `sudo needrestart -b -r l` (batch mode, list-only restart
  mode). Both flags are in the usage text of needrestart 3.5 (22.04) and 3.6
  (24.04), and batch mode never restarts anything.
- **SysKnife argv**: `sudo /usr/sbin/needrestart -b -r l`, authorised by a
  literal sudoers grant with no wildcard. Root is needed: as the `sysknife`
  user needrestart only inspects that user's own processes.
- **Status**: ✅ implemented as a Low-risk Observer action.
- **Notes**: Reports the services (`NEEDRESTART-SVC`), containers
  (`NEEDRESTART-CONT`) and user sessions (`NEEDRESTART-SESS`) running outdated
  binaries, the kernel status (`NEEDRESTART-KCUR`, `-KEXP`, `-KSTA`) and, on
  bare metal, the microcode status. Lines it does not know are shown, not
  dropped. A host without the needrestart package gets "needrestart is not
  installed", never an empty list. Before running anything as root the daemon
  reads the installed version with `dpkg-query` and refuses one older than the
  release's patched version (22.04: 3.5-5ubuntu2.6, 24.04: 3.6-7ubuntu4.6, for
  CVE-2026-124757 and the earlier USN-7117-1 fixes), an unreadable version, or
  a release with no known minimum (26.04 included, until its needrestart 3.11
  output is checked). Output over 256 KiB is refused rather than truncated. A
  malformed batch record fails the action. The apt actions run with
  `NEEDRESTART_MODE=a`, so on 24.04 the apt hook restarts these services by
  itself; this action is the way to see the list first.

### ConfigureUnattendedUpgrades — Enable or disable automatic security updates

- **Canonical**: no single canonical CLI — SysKnife ships a helper script
- **SysKnife argv**: `["sudo", "/usr/lib/sysknife/unattended-upgrades-edit", "--enable"]`
  or `--disable` — param: `enabled` (bool)
- **Status**: ✅ implemented via bundled helper
- **Notes**: the helper (`packaging/sysknife-unattended-upgrades-edit`) takes
  no free-form input — it writes one of two fixed file contents to
  `/etc/apt/apt.conf.d/20auto-upgrades` (no injection surface), and when
  enabling, first ensures `unattended-upgrades` is installed. Risk: High —
  toggles whether the host auto-applies security updates unattended.

---

## snap

### SnapInstall — Install snap (with auto-hold)

- **Canonical (with hold)**: `sudo sh -c "snap install --channel=<ch> <name> && snap refresh --hold <name>"`
- **Canonical (auto-update allowed)**: `sudo snap install --channel=<ch> <name>`
- **SysKnife argv (auto_update=false, the default)**: `["sudo", "/usr/lib/sysknife/action-steps", "snap-install-hold", "<name>", "<ch>"]`.
  The helper runs `snap install --channel=<ch> <name>` and then
  `snap refresh --hold <name>`, and does not hold a failed install. `<ch>`
  defaults to `stable`.
- **SysKnife argv (auto_update=true)**: `["sudo", "snap", "install", "--channel=<ch>", "<name>"]`;
  with no `channel` param, `--channel` is omitted.
- **Status**: ✅ matches (the hold path runs the canonical pair through the helper)
- **Notes**: `--channel` format is `<track>/<risk>` (e.g., `latest/stable`, `beta`).
  Default channel when none specified by SysKnife: `stable` (passed as `--channel=stable`).
  The hold-after-install pattern is correct: `snap refresh --hold <name>` pins the snap
  indefinitely. Exit code 0 = success.
- **Classic confinement**: `--classic` is required for snaps with classic
  confinement (e.g., VS Code: `snap install --classic code`). `SnapInstall`
  itself does not expose a `classic` flag — that case is handled by a
  separate action, `SnapClassicInstall` (see below), rather than a flag on
  this one.

### SnapRemove — Remove snap

- **Canonical**: `sudo snap remove <name>`
- **Canonical (purge user data too)**: `sudo snap remove --purge <name>`
- **SysKnife argv**: `["sudo", "snap", "remove", "<name>"]`
- **Status**: ✅ matches (basic remove)
- **Notes**: Without `--purge`, user data in `~/snap/<name>/` is archived as a
  snapshot, not deleted. SysKnife does not expose `--purge`; this is a deliberate
  conservative choice (data is recoverable). Not a bug.

### SnapRefresh — Update snap(s)

- **Canonical (one snap)**: `sudo snap refresh <name>`
- **Canonical (all snaps)**: `sudo snap refresh`
- **SysKnife argv**: `["sudo", "snap", "refresh", "<name>"]` or `["sudo", "snap", "refresh"]`
- **Status**: ✅ matches

### SnapHold — Prevent auto-refresh

- **Canonical**: `sudo snap refresh --hold <name>`
- **SysKnife argv**: `["sudo", "snap", "refresh", "--hold", "<name>"]`
- **Status**: ✅ matches
- **Notes**: `--hold` without a `=<duration>` argument defaults to `forever`.
  Confirmed in Snapcraft docs: "If no duration is specified, the time duration
  defaults to forever." This is correct for the SysKnife intent.

### SnapUnhold — Re-enable auto-refresh

- **Canonical**: `sudo snap refresh --unhold <name>`
- **SysKnife argv**: `["sudo", "snap", "refresh", "--unhold", "<name>"]`
- **Status**: ✅ matches
- **Notes**: Both `--hold` and `--unhold` are flags on `snap refresh`, not separate
  subcommands. SysKnife correctly uses this form.

### SnapList — List installed snaps

- **Canonical**: `snap list`
- **SysKnife argv**: `["snap", "list"]` (no sudo)
- **Status**: ✅ matches
- **Output columns**: `Name  Version  Rev  Tracking  Publisher  Notes`
  - `Notes` field can contain: `classic`, `disabled`, `-`, or hold info.
  - No `--json` flag exists in snapd as of 24.04. Parsing is tab/space aligned.

### SnapInfo — Show snap details

- **Canonical**: `snap info <name>`
- **SysKnife argv**: `["snap", "info", "<name>"]` (no sudo)
- **Status**: ✅ matches
- **Output**: Multi-section human-readable; includes name, summary, publisher,
  available channels, installed revision, and tracking channel.

### SnapRevert — Revert to the previous revision

- **Canonical**: `sudo snap revert [--revision=<rev>] <name>`
- **SysKnife argv**: `["sudo", "snap", "revert", "<name>"]` — param: `name`
- **Status**: ✅ matches (basic revert, no explicit `--revision`)
- **Notes**: Rolls the snap back one revision; the reverted-from revision is
  preserved on disk and the revert itself can be undone with `SnapRefresh`.
  Risk: Medium.

### SnapClassicInstall — Install with classic confinement

- **Canonical**: `sudo snap install --classic <name>`
- **SysKnife argv**: `["sudo", "snap", "install", "--classic", "<name>"]` —
  param: `name`
- **Status**: ✅ matches
- **Notes**: Separate action from `SnapInstall` rather than a flag on it (see
  the classic-confinement note above). Classic-confined snaps get full
  system access with no sandbox, so this carries more risk than a sandboxed
  install — Risk: Medium.

---

## ufw

### UfwEnable — Enable firewall

- **Canonical**: `sudo ufw --force enable`
- **SysKnife argv**: `["sudo", "ufw", "--force", "enable"]`
- **Status**: ✅ matches
- **Notes**: `--force` suppresses the interactive "Proceed with operation (y|n)?"
  prompt. Required for daemon/non-interactive invocation. The man page confirms:
  "SSH administrators should use `--force enable` when enabling remotely."
  Exit code 0 = success.

### UfwDisable — Disable firewall

- **Canonical**: `sudo ufw disable`
- **SysKnife argv**: `["sudo", "ufw", "disable"]`
- **Status**: ✅ matches
- **Notes**: `disable` does not prompt; `--force` is not needed here (only `enable`
  and `reset` have interactive prompts in the default ufw implementation).

### UfwAllow — Allow traffic

- **Canonical**: `sudo ufw allow <port_or_service>`
- **Extended canonical**: `sudo ufw allow <port>/<proto>` or `sudo ufw allow from <ip> to any port <port>`
- **SysKnife argv**: `["sudo", "ufw", "allow", "<port_or_service>"]`
- **Status**: ✅ matches (simple form)
- **Notes**: The simple form (`ufw allow 22`, `ufw allow 22/tcp`, `ufw allow OpenSSH`)
  covers the most common cases. SysKnife does not currently expose direction (in/out)
  or source IP filtering — not a bug for the current scope.

### UfwDeny — Deny traffic

- **Canonical**: `sudo ufw deny <port_or_service>`
- **SysKnife argv**: `["sudo", "ufw", "deny", "<port_or_service>"]`
- **Status**: ✅ matches

### UfwReset — Reset to defaults

- **Canonical**: `sudo ufw --force reset`
- **SysKnife argv**: `["sudo", "ufw", "--force", "reset"]`
- **Status**: ✅ matches
- **Notes**: `--force` suppresses the "Proceed with operation?" prompt.
  `reset` disables ufw AND removes all rules. Backup copies of old rules are
  written to `/etc/ufw/*.rules.YYYYMMDD_HHMMSS` — SysKnife does not document
  this side effect but it is not a functional issue.

### UfwStatus — Show firewall status

- **Canonical**: `sudo ufw status verbose`
- **SysKnife argv**: `["sudo", "ufw", "status", "verbose"]`; with the optional
  bool param `numbered: true`, `["sudo", "ufw", "status", "numbered"]`
- **Status**: ✅ matches
- **Notes**: `verbose` adds default policies (incoming/outgoing/routed) to the
  output. Without `verbose`, `ufw status` shows only active rules and
  the Enabled/Disabled state. `numbered: true` adds rule numbers, which is
  how the planner finds the `rule_number` argument for `UfwDeleteRule`.
- **Output format**: Plain text, columns: `To  Action  From` with directional
  qualifiers (`ALLOW`, `ALLOW IN`, `ALLOW OUT`). No JSON output available.
- **sudo required**: Yes — ufw reads privileged iptables state.

### UfwDeleteRule — Delete a rule by number

- **Canonical**: `sudo ufw --force delete <rule_number>`
- **SysKnife argv**: `["sudo", "ufw", "--force", "delete", "<rule_number>"]` —
  param: `rule_number` (positive integer from `ufw status numbered`)
- **Status**: ✅ matches
- **Notes**: `--force` suppresses the confirmation prompt, same as
  `UfwEnable` / `UfwReset`. Risk: High — a mistaken deletion can expose
  services or drop needed traffic. Rejects `rule_number == 0` (ufw rule
  numbers are 1-based).

### UfwLimit — Rate-limit connections

- **Canonical**: `sudo ufw limit <port_or_service>`
- **SysKnife argv**: `["sudo", "ufw", "limit", "<target>"]` — param: `target`
  (port number, `port/proto`, or app profile name, e.g. `ssh`)
- **Status**: ✅ matches
- **Notes**: Blocks IPs making more than 6 connections within 30 seconds —
  the standard ufw brute-force mitigation, commonly applied to SSH (port 22).
  Risk: High — can inadvertently rate-limit legitimate traffic under
  high-connection workloads.

---

## netplan

### NetplanGetConfig — Read current configuration

- **SysKnife argv**: `["find", "/etc/netplan", "-maxdepth", "1", "-name", "*.yaml", "-print", "-exec", "cat", "{}", "+"]`
- **Canonical alternative**: `sudo netplan get` (merges all YAML from `/etc/netplan/`,
  `/lib/netplan/`, and `/run/netplan/` into a single output)
- **Status**: ⚠ functional divergence — not wrong, but differs from canonical
- **Notes**: SysKnife shells out to `find` directly (no `bash -c`), printing each
  matched file's path followed by its contents. `netplan get` returns a single
  merged representation instead. The `find` approach:
  1. Does not merge configs across `/lib/netplan/` and `/run/netplan/` overlay paths.
  2. May include YAML comments; `netplan get` output is stripped and canonical.
  3. Surfaces three distinct states instead of collapsing them: a missing/
     permission-denied `/etc/netplan` makes `find` exit non-zero with a stderr
     diagnostic, while a directory with no `*.yaml` files exits 0 with empty
     stdout. (An earlier version shelled out to `bash -c "cat /etc/netplan/*.yaml
     2>/dev/null || echo 'no netplan files found'"`, which collapsed all three
     states into one fake-success exit 0 — fixed by moving to `find` directly.)
  - For read-only inspection, this is harmless and does not require sudo for
    files readable by the daemon user. `netplan get` requires sudo on most
    Ubuntu installs because `/etc/netplan/` is root-owned mode 600.
  - **Not a blocking bug.** Document as a known divergence.

### NetplanApply — Apply configuration

- **Canonical**: `sudo netplan apply`
- **SysKnife argv**: `["sudo", "netplan", "apply"]`
- **Status**: ✅ matches
- **Notes**: `netplan apply` immediately reconfigures network interfaces.
  Can terminate SSH sessions if IP changes. `netplan try` (with a rollback timeout)
  is safer for interactive use but requires a TTY and is intentionally not
  implemented as a daemon action (documented in the source).
  Exit code 0 = success; non-zero on YAML parse or backend errors.

### NetplanSet — Set a single netplan key

- **Canonical**: `sudo netplan set <key>=<value>`
- **SysKnife argv**: `["sudo", "netplan", "set", "<key>=<value>"]` — params: `key`
  (e.g. `ethernets.eth0.dhcp4`), `value`
- **Status**: ✅ matches
- **Notes**: `key=value` is passed as a single argument with no shell involved;
  `validated_safe_arg` (executor boundary) rejects spaces in `value`, so quoting
  a multi-word value would only inject literal quote bytes. Risk: High —
  modifies the active netplan configuration in-memory. Run `NetplanApply`
  afterward to activate the change.

### NetplanGenerate — Regenerate backend config without applying

- **Canonical**: `sudo netplan generate`
- **SysKnife argv**: `["sudo", "netplan", "generate"]`
- **Status**: ✅ matches
- **Notes**: Risk: Medium. Regenerates `systemd-networkd` / `NetworkManager`
  backend config files from the current netplan YAML but does not reload
  interfaces — safe to use as a dry-run check before `NetplanApply`.

### Not implemented — netplan get

- **netplan get**: Returns merged netplan config as YAML across `/etc/netplan/`,
  `/lib/netplan/`, and `/run/netplan/`. More canonical than the `find`-based
  `NetplanGetConfig`, which only reads `/etc/netplan/`. See the `NetplanGetConfig`
  divergence above — this is a coverage gap, not a bug in existing code.

---

## distrobox

### DistroboxList — List containers

- **Canonical**: `distrobox list`
- **SysKnife argv**: `["distrobox", "list"]`
- **Status**: ✅ matches
- **Notes**: No sudo required (user-namespace containers).
  `--no-color` flag is available for cleaner parsing but not used — not a bug.
  Output includes: container name, status (Up/Exited), image. No JSON output.

### DistroboxCreate — Create container

- **Canonical**: `distrobox create --yes --name <name> --image <image>`
- **SysKnife argv**: `["distrobox", "create", "--yes", "--name", "<name>", "--image", "<image>"]`
- **Status**: ✅ matches (was missing `--yes` until 2026-04-26 — fixed in PR that lands `distrobox_create_includes_yes_flag` test)
- **Why `--yes` matters**: Without `--yes` / `-Y`, distrobox-create prompts the user to confirm
  pulling the image if it is not already cached locally. In a daemon context with no
  TTY, this prompt hangs indefinitely. The canonical non-interactive form requires
  `--yes` (documented as "non-interactive, pull images without asking").
  - **Fix**: Add `"--yes"` to the argv: `["distrobox", "create", "--name", "<name>", "--image", "<image>", "--yes"]`

### DistroboxRemove — Remove container

- **Canonical**: `distrobox rm --force <name>`
- **SysKnife argv**: `["distrobox", "rm", "--force", "<name>"]`
- **Status**: ✅ matches
- **Notes**: `--force` / `-f` sets both `force=1` and `non_interactive=1` in
  distrobox internals — no confirmation prompt. The flag name `--force` (not
  `-f`) is correct and matches the official docs.
  No sudo required unless the container was created with `--root`.

---

## Bug list

| # | Family | Action | Description | Status |
|---|--------|--------|-------------|--------|
| B1 | distrobox | DistroboxCreate | Missing `--yes` flag caused interactive prompt hang in daemon context | ✅ fixed 2026-04-26 — `--yes` added + regression test |

---

## Divergences (not bugs, but worth knowing)

| # | Family | Action | Description |
|---|--------|--------|-------------|
| D1 | netplan | NetplanGetConfig | Uses `find /etc/netplan -maxdepth 1 -name '*.yaml' -print -exec cat {} +` instead of `netplan get`. Only reads `/etc/netplan/`; does not merge `/lib/netplan/` or `/run/netplan/` overlays. |
| D2 | apt | AptListInstalled | Uses `dpkg -l` (human-oriented, wide output). `dpkg-query -W -f='${Package}\t${Version}\n'` is cleaner for machine parsing. |
| D3 | snap | SnapRemove | No `--purge` flag exposed. User data snapshots are retained (safe default). |

---

## Live validation checklist

Run these commands inside an Ubuntu 24.04 VM to verify each action family's
preconditions and post-state. All commands that need root are shown with `sudo`.

### apt — checklist

```bash
# Precondition: verify apt-get is available and lock is free
which apt-get && apt-get --version
sudo fuser /var/lib/dpkg/lock 2>/dev/null && echo "LOCKED" || echo "free"

# AptUpdate
sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get update
echo "exit=$?"

# AptInstall (use a small safe package)
sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y curl
dpkg -l curl | grep '^ii'    # should print one ii line

# AptHold / AptUnhold
sudo apt-mark hold curl
apt-mark showhold | grep curl
sudo apt-mark unhold curl
apt-mark showhold | grep curl && echo "BUG: still held" || echo "unhold ok"

# AptRemove / AptPurge (install something small first)
sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y hello
sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get remove -y hello
dpkg -l hello | grep '^rc'   # rc = config files remain
sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get purge -y hello
dpkg -l hello | grep '^un'   # un = not installed, no config files

# AptAutoremove
sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get autoremove -y
echo "exit=$?"

# AptSearch
apt-cache search curl | head -5

# AptShow
apt-cache show curl | grep '^Package:'

# AptListInstalled
dpkg -l | head -10
dpkg -l | grep '^ii' | wc -l   # count installed packages
```

### snap — checklist

```bash
# Precondition: snapd running
snap version
systemctl is-active snapd

# SnapList
snap list   # columns: Name  Version  Rev  Tracking  Publisher  Notes

# SnapInstall (use hello-world, tiny and always available)
sudo snap install hello-world
snap list | grep hello-world   # should appear with Notes: -

# SnapHold
sudo snap refresh --hold hello-world
snap list hello-world | awk '{print $NF}'   # Notes column should show "held"

# SnapUnhold
sudo snap refresh --unhold hello-world
snap list hello-world

# SnapRefresh
sudo snap refresh hello-world
echo "exit=$?"

# SnapInfo
snap info hello-world | grep '^name:'

# SnapRemove
sudo snap remove hello-world
snap list | grep hello-world && echo "BUG: still listed" || echo "removed ok"
```

### ufw — checklist

```bash
# Precondition: ufw installed
which ufw && ufw --version

# UfwStatus (initial state)
sudo ufw status verbose
echo "exit=$?"

# UfwEnable
sudo ufw --force enable
sudo ufw status | grep 'Status: active'

# UfwAllow
sudo ufw allow 8080/tcp
sudo ufw status verbose | grep 8080

# UfwDeny
sudo ufw deny 8081/tcp
sudo ufw status verbose | grep 8081

# UfwDisable
sudo ufw disable
sudo ufw status | grep 'Status: inactive'

# UfwReset (destructive — do last)
sudo ufw --force reset
sudo ufw status | grep 'Status: inactive'
# Verify backup files were created
ls /etc/ufw/*.rules.* 2>/dev/null || echo "no backup files (expected on fresh VM)"
```

### netplan — checklist

```bash
# Precondition: netplan installed and config present
which netplan && netplan --version
ls /etc/netplan/

# NetplanGetConfig (SysKnife approach)
find /etc/netplan -maxdepth 1 -name '*.yaml' -print -exec cat {} +

# Canonical alternative
sudo netplan get

# NetplanGenerate (dry run — regenerates backend config, does not apply)
sudo netplan generate
echo "exit=$?"

# NetplanSet (in-memory change — run NetplanApply after to activate)
sudo netplan set ethernets.eth0.dhcp4=true

# NetplanApply (safe: only apply if no config change)
# WARNING: can disconnect SSH — run only on a console or via OOB access if changing IP
sudo netplan apply
echo "exit=$?"
# Verify network is still up
ip addr show
```

### distrobox — checklist

```bash
# Precondition: distrobox and podman/docker installed
which distrobox && distrobox --version
which podman || which docker

# DistroboxList
distrobox list

# DistroboxCreate (always pass --yes — without it the daemon hangs without a TTY).
# The canonical form is:
distrobox create --name test-sysknife --image ubuntu:24.04 --yes
echo "exit=$?"

# Verify created
distrobox list | grep test-sysknife

# DistroboxRemove
distrobox rm --force test-sysknife
echo "exit=$?"

# Verify removed
distrobox list | grep test-sysknife && echo "BUG: still listed" || echo "removed ok"
```
