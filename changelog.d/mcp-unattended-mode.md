Added

- **`sysknife mcp-server` honours `--dangerously-skip-approval`.** ({pr}) With
  `SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT=1`, `--yes` and `--max-risk`, the MCP server
  approves steps up to that risk ceiling without a person at a terminal. It
  reads the daemon's record of each transaction, never the caller's claim, and
  refuses the whole call before anything runs if one step is above the ceiling
  or was not planned by this server. Before this the flag printed "the approval
  gate is OFF" and the MCP server still demanded a receipt for every step. The
  mode needs both keys and `--yes`, and it refuses `--dry-run` and
  `--step-by-step`; without the keys the server behaves as before
  (closes [#898](https://github.com/lacs-project/sysknife/issues/898)).
