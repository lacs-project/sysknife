Added

- **MCP `sysknife_plan` and `sysknife_execute` results now name their host.**
  ({pr}) With several daemons wired up, each result carries
  `host: {name, machine_id_hash}` from one extra query so an agent can tell
  whose transaction ids it is holding; when the daemon cannot answer the field
  is `null` with a warning, never an invented name. Closes
  [#621](https://github.com/lacs-project/sysknife/issues/621). Thanks to
  [@Georgefifth](https://github.com/Georgefifth).
