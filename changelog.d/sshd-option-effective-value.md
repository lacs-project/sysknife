Fixed

- **`SetSshdOption` fails when an earlier sshd drop-in keeps the old value.** ({pr})
  The helper now reads the effective value back with `sshd -T` after writing its
  drop-in, rolls the file back and exits non-zero, naming the drop-in that wins,
  instead of reporting success while sshd still uses the old setting (closes
  [#559](https://github.com/lacs-project/sysknife/issues/559)). Thanks to
  [@Beehtrix](https://github.com/Beehtrix).
