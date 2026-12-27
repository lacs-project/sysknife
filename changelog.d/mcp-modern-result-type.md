Fixed

- **Modern MCP clients can discover SysKnife resource listings again.** ({pr}) `resources/list` and `resources/templates/list` now include `resultType: "complete"` on protocol revision `2026-07-28`, so clients that require the explicit field accept the discovery result instead of disconnecting the `sysknife` MCP server.
