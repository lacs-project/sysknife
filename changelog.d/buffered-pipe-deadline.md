Fixed

- **An action's timeout now also covers reading its output.** ({pr}) A
  command action run without live progress (read-only queries, rollbacks, and
  `UnattendedUpgradesStatus` and `ProSecurityStatus`) waited for its output
  pipes after the deadline had stopped applying. A background process left by
  the command could hold a pipe open and keep the call running past
  `SYSKNIFE_ACTION_TIMEOUT_SECS`, and then keep running itself. Such a call now
  ends at the deadline: the whole process group is signalled to stop, and the
  call returns the usual "exceeded the Ns action timeout and was stopped"
  error, or the "could not be confirmed stopped" error when the group still
  has members afterwards. Closes
  [#928](https://github.com/lacs-project/sysknife/issues/928). Thanks to
  [@jseiden12](https://github.com/jseiden12).
