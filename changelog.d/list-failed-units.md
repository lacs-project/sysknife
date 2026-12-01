Added

- **`ListFailedUnits` lists every systemd unit in a failed state.** ({pr}) A
  read-only, low-risk action that runs `systemctl --failed` across all unit
  types in one call and reports an error instead of an empty list when
  `systemctl` itself fails. Closes
  [#683](https://github.com/lacs-project/sysknife/issues/683). Thanks to
  [@Georgefifth](https://github.com/Georgefifth).
