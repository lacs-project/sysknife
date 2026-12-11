Added

- **`NeedrestartList` shows which services need a restart, without restarting
  them.** ({pr}) A read-only, low-risk Ubuntu action that runs
  `needrestart -b -r l` and lists the services, containers and user sessions
  running outdated binaries, plus the kernel status. A host without the
  needrestart package gets "needrestart is not installed" rather than an empty
  list, and a needrestart older than the release's patched version (22.04:
  3.5-5ubuntu2.6, 24.04: 3.6-7ubuntu4.6) is refused before anything runs as
  root. It needs a new literal sudoers grant,
  `/usr/sbin/needrestart -b -r l`. Closes
  [#681](https://github.com/lacs-project/sysknife/issues/681). Thanks to
  [@jseiden12](https://github.com/jseiden12).
