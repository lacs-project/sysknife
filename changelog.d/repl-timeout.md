Fixed

- **`--timeout` ends a REPL that is waiting for input.** ({pr}) The limit had no effect at the `sysknife>` prompt, so a script that piped intents and kept the pipe open could hang despite it. The process now exits 2 with `operation timed out after Ns` when the limit expires, leaves an interactive terminal usable, and no longer prints the `planning` notice for a line that arrives too late (closes [#961](https://github.com/lacs-project/sysknife/issues/961)). Thanks to [@nexxucc](https://github.com/nexxucc).
