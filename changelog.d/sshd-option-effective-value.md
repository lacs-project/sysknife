Fixed

- **The sshd option helper checks the effective value.** ({pr}) It runs
  `sshd -T` after writing the drop-in and rolls the change back with a non-zero
  exit, naming the file that won, when an earlier drop-in overrides the option
  (closes [#559](https://github.com/lacs-project/sysknife/issues/559)).
