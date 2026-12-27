Fixed

- **`sysknife --json history` prints JSON.** ({pr}) It used to print the text table, although `docs/cli.md` said the command emits JSON. The output is one array with the full transaction id, risk level and `created_at` of each entry, and `--status`, `--action`, `--since` and `--limit` filter it as before. Without `--json` the table is unchanged (closes [#959](https://github.com/lacs-project/sysknife/issues/959)). Thanks to [@nexxucc](https://github.com/nexxucc).
