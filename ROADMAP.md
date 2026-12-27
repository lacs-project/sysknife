# Roadmap

This is what SysKnife intends to do from October 2026 to September 2027, and
what it will not do. It lists open work only. Shipped work is in
[CHANGELOG.md](CHANGELOG.md) and the
[GitHub releases](https://github.com/lacs-project/sysknife/releases).

Quarters are calendar quarters. They set an order of work and promise no
delivery date; each linked issue holds the current state of its line. Ubuntu
comes first: it is the primary platform, from release 20.04 onward
([distro support](docs/distro-support.md)).

## 2026 Q4: October to December

- Require two-factor authentication for organization members
  ([#717](https://github.com/lacs-project/sysknife/issues/717)).
- Work through the open
  [bugs](https://github.com/lacs-project/sysknife/labels/bug).

## 2027 Q1: January to March

- List installed kernels and free space on `/boot`
  ([#682](https://github.com/lacs-project/sysknife/issues/682)), the open piece
  of the Ubuntu patch and reboot work
  ([#663](https://github.com/lacs-project/sysknife/issues/663)).
- Record the fail2ban stories on a live Ubuntu VM
  ([#219](https://github.com/lacs-project/sysknife/issues/219)).
- Send LLM provider requests over a post-quantum key exchange
  ([#908](https://github.com/lacs-project/sysknife/issues/908)).
- Stop sending audit records to a remote host in clear text
  ([#728](https://github.com/lacs-project/sysknife/issues/728)).
- Write down roles, decisions, access and continuity in `GOVERNANCE.md`
  ([#718](https://github.com/lacs-project/sysknife/issues/718)).
- Close the OpenSSF Best Practices Silver gaps
  ([#731](https://github.com/lacs-project/sysknife/issues/731)) and show the
  badge once it is granted
  ([#725](https://github.com/lacs-project/sysknife/issues/725)).

## 2027 Q2: April to June

- Decide how confirm-or-revert works for actions that can lock the operator out
  of a host ([#676](https://github.com/lacs-project/sysknife/issues/676)).
- Fleet, phase 1: `fleet doctor`, `fleet plan` and `fleet run` from one
  controller over SSH
  ([#617](https://github.com/lacs-project/sysknife/issues/617)).
- Cache the prompt prefix that the planner resends on every turn, and record its
  size from real runs
  ([#896](https://github.com/lacs-project/sysknife/issues/896)).
- Publish the crates through crates.io trusted publishing
  ([#730](https://github.com/lacs-project/sysknife/issues/730)).

## 2027 Q3: July to September

- Fleet, phase 2: sign the host's identity into each audit row, verify exports
  from many hosts, and add CEF and NDJSON output for SIEM ingest
  ([#617](https://github.com/lacs-project/sysknife/issues/617)).
- Design how the audit chain adds a post-quantum signature
  ([#909](https://github.com/lacs-project/sysknife/issues/909)).
- Make release binaries reproducible
  ([#726](https://github.com/lacs-project/sysknife/issues/726)).
- Reach 90 % statement coverage and measure branch coverage
  ([#727](https://github.com/lacs-project/sysknife/issues/727)).

## Not yet scheduled

- Fedora Atomic: decide where the privileged helpers live on a read-only `/usr`
  ([#301](https://github.com/lacs-project/sysknife/issues/301)), then record a
  validation run
  ([#217](https://github.com/lacs-project/sysknife/issues/217)).
- `dnf` actions for Fedora Workstation and `pacman` actions for Arch.
- Automatic rollback for apt changes. None exists today
  ([automatic rollback](docs/automatic-rollback.md)).
- Plan approval from a phone (Telegram) and a web dashboard for fleets. Both
  wait for the approval design in phase 3 of
  [#617](https://github.com/lacs-project/sysknife/issues/617).
- A demo recording on real hardware.

## What SysKnife will not do

By design:

- Accept shell strings or raw command bytes. The daemon takes typed actions
  only, on one host or across many.
- Let the planner or the shell run a privileged action. Only the daemon executes
  ([trust-boundary rules](CONTRIBUTING.md#trust-boundary-rules)).
- Loosen the daemon boundary to score better in a directory sandbox
  ([why](docs/mcp-registry.md#what-a-directory-sandbox-can-and-cannot-tell-you)).
- Choose fleet targets from tags or queries at run time
  ([#617](https://github.com/lacs-project/sysknife/issues/617)).
- Run on NixOS, macOS, Windows or WSL.

In the period this roadmap covers:

- Add a central fleet server. The first fleet phases run from the operator's own
  machine.
- Develop the desktop GUI. It is paused, not dropped: it stays in the tree and
  must keep building.
- Put Fedora ahead of Ubuntu. Fedora is deprioritized, not dropped: the
  rpm-ostree, Flatpak and toolbox actions stay, and their tests must keep
  passing.
