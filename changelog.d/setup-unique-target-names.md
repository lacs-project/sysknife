Fixed

- **The setup wizard writes one `.mcp.json` server per VM even when several VMs share a name.** ({pr}) With three targets named `vm1`, or `vm1`, `vm1-2`, `vm1`, the renaming gave two targets `vm1-2`, so one `sysknife-vm1-2` entry replaced the other and a VM was missing from `.mcp.json` and `.cursor/mcp.json`. Names you type are now kept, and each later duplicate gets the first free `<name>-N` (closes [#921](https://github.com/lacs-project/sysknife/issues/921)). Thanks to [@mrigankad](https://github.com/mrigankad).
