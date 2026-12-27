# ADR 0005: Confirm-or-revert for actions that can lock the operator out

## Status

Proposed. Nothing in this ADR is implemented. Issue
[#676](https://github.com/lacs-project/sysknife/issues/676).

## Context

`NetplanApply`, `UfwEnable` or `SetSshdOption` run over SSH can cut off the
access that the operator needs to undo them.
[#617](https://github.com/lacs-project/sysknife/issues/617) lists a guard
against this as work a single host needs before any fleet feature.

What the code does today:

- `handle_execute` in `crates/sysknife-daemon/src/dispatcher.rs` runs a job on
  one connection, from `JobStarted` to `JobCompleted`. No request lets a client
  confirm a finished job.
- `rollback_spec_for` in `crates/sysknife-daemon/src/executor.rs` takes an
  action name, no parameters, captures no prior state and covers rpm-ostree
  only. A test pins `rollback_available` to it. See
  [Automatic Rollback](../automatic-rollback.md).
- The three actions above report `rollback_available: false`.
- `actions/netplan.rs` keeps `netplan try` out of the daemon because it
  needs an interactive terminal. It also would not cover `NetplanSet`, which
  writes YAML before any `try` could back it up.
- `packaging/sysknife-sshd-option-edit` reverts its drop-in when `sshd -t`
  rejects it or `sshd -T` reports another value. It cannot tell whether anyone
  can still log in. It deletes its backup on success, and it treats a failed
  reload as a warning.
- The client never opens SSH. The operator makes the `ssh -L` tunnel
  ([VM + Daemon Setup](../vm-daemon-setup.md), section 2a), and the daemon
  identifies the peer with `SO_PEERCRED`.
- At start, `reconcile_interrupted_running` marks every `Running` row `Failed`.
  If the Postgres backend cannot be opened, the daemon exits.
- The exclusion slots that block concurrent jobs live in memory, and
  `exclusive_resource` names none for ufw, netplan or sshd.

The issue adds that a ufw change keeps established connections and an sshd
reload keeps existing sessions. The tunnel that carried the change can
therefore survive a change that blocks every new login.

## Decision

A guarded action arms a revert before it changes anything. The revert runs at a
deadline unless the operator confirms over a new connection. This is a separate
mechanism from automatic rollback and does not set `rollback_available`.

### Scope

| Action | Guarded when | Revert |
|---|---|---|
| `SetSshdOption` | `PasswordAuthentication`, `PubkeyAuthentication`, `PermitRootLogin`, `PermitEmptyPasswords` | Restore or remove the drop-in, validate, reload |
| `RemoveAuthorizedKey` | always | Add the same line back, as that user |
| `NetplanApply` | a baseline exists (see below) | Restore `/etc/netplan/`, apply |
| `UfwEnable`, `UfwDeny`, `UfwDeleteRule` | always | Restore the saved ufw rules and enabled state |
| `StopService`, `RestartService` | the unit is the SSH server | Start the unit if it was active before |

Out of scope:

- `UfwDisable` and `UfwReset` disable the firewall, so they fail open.
  `UfwAllow` only adds access. `NetplanGenerate` does not reload interfaces.
- `MaskService` and `DisableService` on the SSH server do harm at the next boot.
  A new connection made now still succeeds, so a confirm proves nothing.
- Account actions (`LockUserAccount`, `RemoveUserFromGroup`, `DeleteUser`),
  `ConfigureFirewall` and every other route to a lockout are not covered. This
  ADR does not claim that guarded actions are the only dangerous ones.

`NetplanSet` changes files and leaves the running network alone. The first
`NetplanSet` after a confirmed apply saves `/etc/netplan/` as the baseline, and
`NetplanApply` reverts to it. An apply with no baseline, for example after a
hand edit, runs unguarded and its preview must say so. A baseline taken at apply
time would already hold the change being tested.

### Where the revert lives

A new root-owned helper under `/usr/lib/sysknife/` does the work. The daemon
passes it a transaction ID and a kind from a fixed list. The helper reads prior
state from fixed paths, so no caller supplies a revert command or file path.

In order:

1. The helper writes the prior state to a root-owned record on the host's disk.
2. It arms a systemd timer that runs the revert without the daemon.
3. Only then does the daemon run the action. If step 1 or 2 fails, the daemon
   refuses the action.

A boot unit reverts every record still pending, because a transient timer does
not survive a reboot. The deadline is daemon configuration, shown in the preview
with what the revert will restore, so the approval covers both. The proposed
default is 120 seconds, counted from the end of the action. No client flag turns
the guard off.

The issue asks for a table in both store backends. Both get one, holding the
transaction ID, deadline and outcome for history and audit. The host record
decides what happens. A broken network can make Postgres unreachable, and the
daemon then does not start.

### The confirm channel

A new request, `Confirm { transaction_id }`, and a command,
`sysknife confirm <transaction-id>`. The daemon accepts it only:

- from the account that spent the approval receipt,
- before the deadline,
- and, when the peer or one of its ancestors is an SSH server process, only if
  the nearest such process started after the change was applied.

The third rule refuses the old tunnel, and also a second channel multiplexed
over it (`ControlMaster`), both of which run under the old SSH session. A peer
with no SSH ancestor is treated as local.

The operator opens the new connection, either a fresh tunnel or
`ssh <host> sysknife confirm <transaction-id>`. The client prints the command and
the deadline and does not run SSH itself. MCP exposes no confirm tool. An agent
that also has a shell on the same account can still confirm, the same limit
`SECURITY.md` states for approval.

Over vsock the change and the confirm do not use the network being changed. A
guarded action there runs unguarded, with a warning in the preview.

### Confirm against revert

The helper owns the state of the record. Confirm and revert each claim it by
renaming the pending file, which is atomic within one filesystem, so exactly one
wins. A late confirm is refused and reports that the revert ran or is running.
The deadline uses a monotonic clock.

While a record is pending, the daemon refuses other guarded actions and
`NetplanSet`. It reads this from the host record, so a restart does not forget.

### Transaction status and audit chain

The transaction stays `Running` until it is resolved. `JobCompleted` carries the
deadline so the client does not report success. Confirm moves it to `Succeeded`,
a revert to `RolledBack`, and a failed revert to `Failed`. `allowed_transition`
already permits all three, so no new `JobState` is needed. At start the daemon
must resolve guard records before `reconcile_interrupted_running` runs, and it
must also pick up reverts that the timer ran while it was up.

Two new event kinds go on the event chain: `revert_armed` and
`change_confirmed`, the second carrying the confirming account. The revert
itself is recorded by the existing `status_rolled_back`.

The row encodings do not change, so this ADR proposes no bump of
`CHAIN_VERSION_CURRENT` or `EVENT_VERSION_CURRENT`. `verify_event_rows` parses
the kind before it reads the row version, so an older binary reports a new kind
as `Broken` whether or not the version is bumped. The release that adds the
kinds must say this.

## Alternatives

- **`netplan try`.** Needs a terminal, covers only netplan, and takes its backup
  after `NetplanSet` has written.
- **A timer inside the daemon.** It dies with the daemon while the change stays
  on disk.
- **The pending record only in the audit store.** A revert would depend on a
  database that the change may have cut off.
- **Extend `rollback_spec_for`.** It has no parameters or prior state, and its
  flag means "reverted when the action fails", not "unless confirmed".
- **Accept a confirm on any connection.** The surviving tunnel would confirm.
- **The client opens SSH and confirms by itself.** SysKnife would start handling
  SSH configuration and credentials, which it leaves to the operator today.
  It can be added later without changing the daemon rules.
- **Warnings only.** The current state for `UfwEnable` and `NetplanApply`.
- **No new event kinds.** Older verifiers keep working, but the chain would not
  say who confirmed.

## Failure cases

| Case | Result |
|---|---|
| Nobody confirms, or an older client ignores the deadline | Revert |
| Daemon crashes or is stopped | Timer reverts; the row is resolved at next start |
| Host reboots before confirm | Boot unit reverts |
| The action fails | Revert at once, then disarm |
| The action cannot be confirmed stopped | Timer stays armed and may revert while the action still runs |
| Reload of the SSH server fails in a guarded change | Must revert: the old configuration is still live, so a confirm would prove nothing |
| Revert fails | Record kept, retried at boot, transaction `Failed`, operator told to inspect |
| Someone edits the same files while pending | Revert overwrites them; the helper keeps a copy |
| `NetplanSet` without an apply, then a reboot | New YAML takes effect unguarded |
| Confirm from `tmux` or another process that outlived its SSH session | Looks local and passes the freshness rule |
| Restarted SSH server has a broken configuration | Starting it again fails too |

A confirm proves that one account could open one new connection. It does not
show that other users, keys, login methods or source addresses still work.

## Consequences

- One more privileged helper, sudoers entry, boot unit and protocol request.
- Guarded actions need a second step, including in unattended mode, where an
  unconfirmed change is undone.
- A multi-step plan stops at a guarded step until it is confirmed.

## Unverified

None of the following was run or checked on a host:

- That ufw keeps established connections and an SSH server reload keeps
  sessions, on 22.04, 24.04 and 26.04.
- Which files must be restored for ufw, and that restoring them returns the
  earlier live rules.
- That restoring `/etc/netplan/` and applying returns the earlier network state,
  including addresses and routes that netplan does not remove.
- Which process connects a forwarded Unix socket, and whether its start time
  separates a new SSH connection from an old one on each release.
- The SSH server unit names, including socket activation.
- Boot ordering of the revert unit against networking and the SSH server.
- Whether 120 seconds is enough to open a new connection after a netplan apply.
- How current clients treat a `JobCompleted` whose status is `running`.

## Open questions for the maintainer

- Whether `UfwLimit` joins the scope; it can restrict access to the SSH port.
- Whether an unguarded `NetplanApply` with no baseline should be refused instead.

## Follow-up issues, once accepted

1. The guard primitive with a test-only action: helper, timer, boot unit, both
   stores, `Confirm`, event kinds.
2. `SetSshdOption` as the first real action, with a live-VM test that cuts off
   new logins and watches the revert.
3. One issue each for authorized keys, ufw, netplan and the SSH server units.
