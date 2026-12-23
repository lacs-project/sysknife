Fixed

- **`sysknife history --status` rejects an unknown status with exit code 2 and lists the valid ones.** ({pr}) A typo such as `--status Succeeded` used to reach the daemon and come back as a raw JSON error with exit code 4, which read like a broken daemon. `history --help` now lists the values as well (closes [#960](https://github.com/lacs-project/sysknife/issues/960)). Thanks to [@SurendarPandiyan](https://github.com/SurendarPandiyan).
