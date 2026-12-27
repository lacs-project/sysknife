Added

- **`GetDirSize`, a per-directory sizing read (`sysknife get-dir-size`, MCP
  `sysknife_get_dir_size`).** A fleet-GC warden previously had to fall back to
  raw `du -sh` over ssh ([#984](https://github.com/lacs-project/sysknife/issues/984)).
  The action is a native, read-only walk of one directory tree — no shell, no
  `du` — that reports each subdirectory's byte size and entry count ordered
  largest-first, bounded by `top_n`, plus the tree total. It never follows
  symlinks and never leaves the resolved path, stops at one million visited
  entries with `truncated: true`, and takes `path`, `max_depth` (default 1),
  `top_n` (default 20) and repeatable `exclude` globs. Same Observer-role,
  audit-chain and preview treatment as every other Low-risk read.
