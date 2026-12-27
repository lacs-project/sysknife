Fixed

- **A flag placed after a free-form intent is refused with exit code 2 instead of being read as part of the intent.** ({pr}) `sysknife --yes "check disk usage" --dry-run` sent `check disk usage --dry-run` to the planner and executed the plan; `--max-risk` and `--json` were lost the same way. The error names the flag and says to put it before the intent. A flag name inside a quoted intent is still text (closes [#958](https://github.com/lacs-project/sysknife/issues/958)). Thanks to [@and910805](https://github.com/and910805).
