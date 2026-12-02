Fixed

- **A refused `Execute` no longer leaves its transaction `Running`.** ({pr}) When
  the daemon refused an `Execute` after consuming the approval (a drifted
  autoremove set, a failed re-simulate, a changed or missing deployment, or a
  missing preview), the transaction stayed `Running` until the daemon restarted.
  It now ends `Failed`, the audit chain records `status_failed`, and the
  exclusion locks are released (closes
  [#644](https://github.com/lacs-project/sysknife/issues/644)).
