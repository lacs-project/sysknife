//! Filesystem sizing actions.
//!
//! `GetDiskUsage` is a fixed `df` invocation. `GetDirSize` is the per-directory
//! counterpart: a native, read-only walk of one directory tree that reports
//! each subdirectory's byte size and entry count, ordered largest-first and
//! bounded by `top_n`, plus the tree total. The walk is the mechanism — there
//! is no shell and no external binary — so its guarantees are structural:
//!
//! - **Never leaves the resolved root.** The root is canonicalized once; every
//!   later path descends from it.
//! - **Never follows a symlink.** Every entry is sized with `symlink_metadata`
//!   (lstat semantics): a symlink counts as one entry of the link's own size,
//!   and its target is never read, so a link pointing at `/` or `/proc` cannot
//!   drag the walk out of the tree.
//! - **Bounded.** The walk stops after [`MAX_VISITED_ENTRIES`] entries and
//!   flags the report `truncated`, so a walk pointed at a huge tree cannot run
//!   away; unreadable entries are recorded (also capped) instead of failing
//!   the whole read.
//!
//! Excludes are glob patterns matched against the entry's file name and its
//! path relative to the root; a matching directory is pruned whole, like
//! `du --exclude`.

use super::{dir_size_mechanism, ActionSpec};
use sysknife_types::RiskLevel;

/// Hard cap on entries the walk will visit. A resource bound in the mechanism,
/// not a parameter: a sizing read must not become an unbounded crawl.
const MAX_VISITED_ENTRIES: u64 = 1_000_000;

/// Cap on recorded per-entry errors, so a tree full of unreadable paths cannot
/// balloon the response.
const MAX_REPORTED_ERRORS: usize = 50;

/// Deepest reporting depth accepted in params.
pub const MAX_DEPTH_LIMIT: u32 = 64;

/// Largest `top_n` accepted in params.
pub const TOP_N_LIMIT: u32 = 1_000;

/// Longest `path` accepted for `GetDirSize`, matching PATH_MAX.
pub const DIR_SIZE_PATH_MAX: usize = 4096;

pub fn specs() -> Vec<ActionSpec> {
    vec![disk_usage_spec(), dir_size_spec("/tmp", 1, 20, vec![])]
}

pub fn disk_usage_spec() -> ActionSpec {
    ActionSpec {
        action_name: "GetDiskUsage",
        mechanism: super::command_mechanism(
            "df",
            [
                "-h",
                "--output=source,fstype,size,used,avail,pcent,target",
                "--exclude-type=composefs",
                "--exclude-type=tmpfs",
                "--exclude-type=devtmpfs",
                "--exclude-type=efivarfs",
            ],
        ),
        risk_level: RiskLevel::Low,
        reboot_required: false,
        rollback_available: false,
    }
}

/// Size a directory tree natively (no `du`, no shell).
///
/// Read-only: the mechanism is the walk itself, and the walk never follows
/// symlinks or leaves the canonicalized root.
pub fn dir_size_spec(path: &str, max_depth: u32, top_n: u32, exclude: Vec<String>) -> ActionSpec {
    ActionSpec {
        action_name: "GetDirSize",
        mechanism: dir_size_mechanism(path, max_depth, top_n, exclude),
        risk_level: RiskLevel::Low,
        reboot_required: false,
        rollback_available: false,
    }
}

// ---------------------------------------------------------------------------
// The walk
// ---------------------------------------------------------------------------

/// One reported subdirectory: subtree byte size and entry count.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DirSizeEntry {
    pub path: String,
    pub bytes: u64,
    pub entries: u64,
}

/// Full report for one [`dir_size_report`] call, serialized as the action's
/// JSON stdout.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DirSizeReport {
    /// Canonicalized root the walk actually measured.
    pub path: String,
    pub max_depth: u32,
    pub top_n: u32,
    pub total_bytes: u64,
    pub total_entries: u64,
    /// Subdirectories at depth <= `max_depth`, ordered by `bytes` descending
    /// (path ascending on ties), bounded to `top_n`.
    pub subdirectories: Vec<DirSizeEntry>,
    /// True when [`MAX_VISITED_ENTRIES`] stopped the walk early, so every
    /// number in this report is a lower bound.
    pub truncated: bool,
    /// Unreadable entries, capped at [`MAX_REPORTED_ERRORS`].
    pub errors: Vec<String>,
}

/// Run the sizing walk and return the report as compact JSON.
pub fn dir_size_stdout(
    path: &str,
    max_depth: u32,
    top_n: u32,
    exclude: &[String],
) -> Result<String, std::io::Error> {
    let report = dir_size_report(path, max_depth, top_n, exclude)?;
    serde_json::to_string(&report)
        .map_err(|e| std::io::Error::other(format!("could not encode the report: {e}")))
}

/// Walk `root` and report per-subdirectory sizes.
///
/// Reporting depth: the root's immediate children are depth 1. Traversal
/// always covers the full subtree of every reported directory — sizing the
/// deepest reported level requires nothing less — so `max_depth` bounds only
/// what is listed, exactly like `du --max-depth`.
pub fn dir_size_report(
    path: &str,
    max_depth: u32,
    top_n: u32,
    exclude: &[String],
) -> Result<DirSizeReport, std::io::Error> {
    // One canonicalization is the whole containment story: after this the walk
    // only ever descends into entries found *under* the resolved root, and it
    // never follows a symlink to get there.
    let resolved = std::fs::canonicalize(path)?;
    let mut walk = Walk {
        exclude,
        visited: 0,
        truncated: false,
        errors: Vec::new(),
    };
    let (total_bytes, total_entries, mut subdirectories) =
        walk.walk_dir(&resolved, 0, max_depth, "");
    subdirectories.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    subdirectories.truncate(top_n as usize);
    Ok(DirSizeReport {
        path: resolved.to_string_lossy().into_owned(),
        max_depth,
        top_n,
        total_bytes,
        total_entries,
        subdirectories,
        truncated: walk.truncated,
        errors: walk.errors,
    })
}

struct Walk<'a> {
    exclude: &'a [String],
    visited: u64,
    truncated: bool,
    errors: Vec<String>,
}

impl Walk<'_> {
    /// Walk `dir` (already known to be a real directory, and a canonical
    /// descendant of the resolved root). Returns the subtree's
    /// `(bytes, entries)` and every reported subdirectory at depth <=
    /// `max_depth`. `rel` is the path of `dir` relative to the root (`""` for
    /// the root itself).
    fn walk_dir(
        &mut self,
        dir: &std::path::Path,
        depth: u32,
        max_depth: u32,
        rel: &str,
    ) -> (u64, u64, Vec<DirSizeEntry>) {
        let mut bytes = 0u64;
        let mut entries = 0u64;
        let mut reported = Vec::new();
        let read = match std::fs::read_dir(dir) {
            Ok(read) => read,
            Err(err) => {
                self.record_error(&display_rel(rel, dir), err);
                return (bytes, entries, reported);
            }
        };
        for entry in read {
            if self.visited >= MAX_VISITED_ENTRIES {
                self.truncated = true;
                break;
            }
            self.visited += 1;
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    self.record_error(&display_rel(rel, dir), err);
                    continue;
                }
            };
            // lstat semantics: the entry itself is measured, never its target.
            let meta = match entry.path().symlink_metadata() {
                Ok(meta) => meta,
                Err(err) => {
                    self.record_error(&join_rel(rel, &entry), err);
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = join_rel(rel, &entry);
            if self.excluded(&name, &child_rel) {
                continue;
            }
            if meta.file_type().is_dir() {
                // Depth of a child directory: the root itself is depth 0, its
                // immediate subdirectories are depth 1.
                let child_depth = depth + 1;
                let (child_bytes, child_entries, child_reported) =
                    self.walk_dir(&entry.path(), child_depth, max_depth, &child_rel);
                bytes += child_bytes;
                entries += 1 + child_entries;
                if child_depth <= max_depth {
                    reported.push(DirSizeEntry {
                        path: child_rel,
                        bytes: child_bytes + meta.len(),
                        entries: child_entries + 1,
                    });
                }
                reported.extend(child_reported);
            } else {
                // Files, symlinks and every other non-directory: the link's
                // own size, target never touched.
                bytes += meta.len();
                entries += 1;
            }
        }
        // The directory inode itself, matching `du`'s accounting.
        if let Ok(meta) = dir.symlink_metadata() {
            bytes += meta.len();
        }
        (bytes, entries, reported)
    }

    /// A pattern matches when it matches the entry's file name or its
    /// path relative to the root. A matching directory is pruned whole.
    fn excluded(&self, name: &str, rel: &str) -> bool {
        self.exclude
            .iter()
            .any(|pattern| glob_match(pattern, name) || glob_match(pattern, rel))
    }

    fn record_error(&mut self, path: &str, err: std::io::Error) {
        if self.errors.len() < MAX_REPORTED_ERRORS {
            self.errors.push(format!("{path}: {err}"));
        }
    }
}

/// Display path for an error on the directory `rel` itself (read_dir on it,
/// or a failing entry stream): the root reports as its resolved path.
fn display_rel(rel: &str, dir: &std::path::Path) -> String {
    if rel.is_empty() {
        dir.to_string_lossy().into_owned()
    } else {
        rel.to_string()
    }
}

/// Join a relative directory with an entry's file name.
fn join_rel(rel: &str, entry: &std::fs::DirEntry) -> String {
    let name = entry.file_name().to_string_lossy().into_owned();
    if rel.is_empty() {
        name
    } else {
        format!("{rel}/{name}")
    }
}

/// Minimal glob matcher for exclude patterns: `*` matches any run of
/// characters within one path segment, `?` matches exactly one character,
/// `**` matches any run including `/`, everything else is literal. No new
/// dependency: the matcher is small and fully unit-tested below.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    glob_inner(pattern.as_bytes(), text.as_bytes())
}

fn glob_inner(pattern: &[u8], text: &[u8]) -> bool {
    match (pattern.first(), text.first()) {
        (None, None) => true,
        (Some(b'*'), _) => {
            // `**` crosses `/`; a lone `*` does not.
            if pattern.get(1) == Some(&b'*') {
                let rest = &pattern[2..];
                // `**/` also matches zero directories, so `**/test` matches
                // `test` itself.
                let rest_alt = rest.strip_prefix(b"/").unwrap_or(rest);
                glob_inner(rest, text)
                    || glob_inner(rest_alt, text)
                    || (!text.is_empty() && glob_inner(pattern, &text[1..]))
            } else {
                let rest = &pattern[1..];
                glob_inner(rest, text)
                    || (!text.is_empty() && text[0] != b'/' && glob_inner(pattern, &text[1..]))
            }
        }
        (Some(b'?'), Some(&b'/')) => false,
        (Some(b'?'), Some(_)) => glob_inner(&pattern[1..], &text[1..]),
        (Some(&p), Some(&t)) if p == t => glob_inner(&pattern[1..], &text[1..]),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Build a tree under `root` from a list of `(relative path, size)`
    /// pairs for files, creating parent directories.
    fn make_tree(root: &Path, files: &[(&str, u64)]) {
        for (rel, size) in files {
            let path = root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, vec![0u8; *size as usize]).unwrap();
        }
    }

    #[test]
    fn sizes_nested_directories_with_entry_counts() {
        let dir = tempfile::tempdir().unwrap();
        // Directory inodes add their own (typically 4096) bytes, so these
        // assertions use structure, entry counts and byte deltas only.
        make_tree(
            dir.path(),
            &[
                ("a/big", 3000),
                ("a/small", 100),
                ("b/tiny", 10),
                ("top", 1),
            ],
        );
        let report = dir_size_report(dir.path().to_str().unwrap(), 1, 20, &[]).unwrap();

        assert_eq!(report.subdirectories.len(), 2);
        // Largest first.
        assert_eq!(report.subdirectories[0].path, "a");
        assert!(report.subdirectories[0].bytes > report.subdirectories[1].bytes);
        // Entry counts include the directory itself (du's inode accounting):
        // "a" holds its 2 files + itself; "b" its 1 file + itself.
        assert_eq!(report.subdirectories[0].entries, 3);
        assert_eq!(report.subdirectories[1].entries, 2);
        // Totals cover the whole tree: 4 files + a + b (the root itself is the
        // container, not one of its entries).
        assert_eq!(report.total_entries, 4 + 2);
        assert!(!report.truncated);
        assert!(report.errors.is_empty());
    }

    #[test]
    fn max_depth_bounds_listing_not_measurement() {
        let dir = tempfile::tempdir().unwrap();
        make_tree(
            dir.path(),
            &[("shallow/file", 100), ("deep/nested/file", 200)],
        );
        let report = dir_size_report(dir.path().to_str().unwrap(), 1, 20, &[]).unwrap();
        // Only depth-1 directories listed.
        let listed: Vec<&str> = report
            .subdirectories
            .iter()
            .map(|e| e.path.as_str())
            .collect();
        assert!(listed.contains(&"deep"));
        assert!(listed.contains(&"shallow"));
        assert!(!listed.iter().any(|p| p.contains('/')));
        // …but `deep`'s size still covers its nested subtree.
        let deep = report
            .subdirectories
            .iter()
            .find(|e| e.path == "deep")
            .unwrap();
        let shallow = report
            .subdirectories
            .iter()
            .find(|e| e.path == "shallow")
            .unwrap();
        assert!(deep.bytes > shallow.bytes);
        // Depth 2 lists the nested directory too.
        let report2 = dir_size_report(dir.path().to_str().unwrap(), 2, 20, &[]).unwrap();
        assert!(report2
            .subdirectories
            .iter()
            .any(|e| e.path == "deep/nested"));
    }

    #[test]
    fn top_n_bounds_the_listing_ordered_desc() {
        let dir = tempfile::tempdir().unwrap();
        make_tree(
            dir.path(),
            &[
                ("d1/f", 100),
                ("d2/f", 200),
                ("d3/f", 300),
                ("d4/f", 400),
                ("d5/f", 500),
            ],
        );
        let report = dir_size_report(dir.path().to_str().unwrap(), 1, 3, &[]).unwrap();
        assert_eq!(report.subdirectories.len(), 3);
        assert_eq!(report.subdirectories[0].path, "d5");
        assert_eq!(report.subdirectories[1].path, "d4");
        assert_eq!(report.subdirectories[2].path, "d3");
        // Total still covers the whole tree.
        assert!(report.total_bytes >= 1500);
    }

    #[test]
    fn excludes_prune_directories_and_files() {
        let dir = tempfile::tempdir().unwrap();
        make_tree(
            dir.path(),
            &[
                ("keep/file", 100),
                ("skip/target", 5000),
                ("node_modules/pkg/index", 9000),
            ],
        );
        let report = dir_size_report(
            dir.path().to_str().unwrap(),
            1,
            20,
            &["skip".to_string(), "node_modules".to_string()],
        )
        .unwrap();
        // `skip` and `node_modules` are pruned whole: not listed, not counted.
        assert_eq!(report.subdirectories.len(), 1);
        assert_eq!(report.subdirectories[0].path, "keep");
        assert!(report.total_bytes < 5000);

        // A glob on the file name excludes matching files everywhere.
        let dir2 = tempfile::tempdir().unwrap();
        make_tree(
            dir2.path(),
            &[("x/keep.log", 100), ("y/drop.log", 7000), ("y/keep", 1)],
        );
        let report2 =
            dir_size_report(dir2.path().to_str().unwrap(), 1, 20, &["*.log".to_string()]).unwrap();
        let y = report2
            .subdirectories
            .iter()
            .find(|e| e.path == "y")
            .unwrap();
        assert!(y.bytes < 7000, "drop.log must be excluded from y's size");
    }

    #[test]
    fn symlinks_are_counted_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        make_tree(dir.path(), &[("real/file", 100)]);
        make_tree(outside.path(), &[("huge", 1_000_000)]);
        // Two escape attempts: a symlink to an outside file and one to an
        // outside directory.
        std::os::unix::fs::symlink(outside.path().join("huge"), dir.path().join("link-file"))
            .unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link-dir")).unwrap();

        let report = dir_size_report(dir.path().to_str().unwrap(), 1, 20, &[]).unwrap();
        // Totals must not include the outside 1,000,000 bytes or its entries.
        assert!(report.total_bytes < 10_000, "symlink target was followed");
        assert_eq!(report.total_entries, 4); // real(+file), 2 links
        assert_eq!(report.subdirectories.len(), 1); // only `real`

        // A symlinked root is canonicalized once, then measured like any root.
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("alias")).unwrap();
        let via_alias =
            dir_size_report(dir.path().join("alias").to_str().unwrap(), 0, 20, &[]).unwrap();
        // The resolved root is the container, not one of its entries.
        assert_eq!(via_alias.total_entries, 1);
        assert!(via_alias.total_bytes < 10_000);
    }

    #[test]
    fn missing_root_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        assert!(dir_size_report(missing.to_str().unwrap(), 1, 20, &[]).is_err());
    }

    #[test]
    fn report_serializes_with_expected_fields() {
        let dir = tempfile::tempdir().unwrap();
        make_tree(dir.path(), &[("a/file", 10)]);
        let out = dir_size_stdout(dir.path().to_str().unwrap(), 1, 20, &[]).unwrap();
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        for field in [
            "path",
            "max_depth",
            "top_n",
            "total_bytes",
            "total_entries",
            "subdirectories",
            "truncated",
            "errors",
        ] {
            assert!(value.get(field).is_some(), "missing field {field}");
        }
        let subs = value["subdirectories"].as_array().unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0]["path"], "a");
        assert!(subs[0]["bytes"].as_u64().unwrap() >= 10);
        assert_eq!(subs[0]["entries"], 2); // the file + the directory itself
    }

    #[test]
    fn glob_matcher_covers_star_question_and_doublestar() {
        assert!(glob_match("*.log", "drop.log"));
        assert!(!glob_match("*.log", "drop.txt"));
        assert!(glob_match("node_modules", "node_modules"));
        assert!(glob_match("build/*", "build/debug"));
        assert!(!glob_match("build/*", "build/a/b"));
        assert!(glob_match("build/**", "build/a/b"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(!glob_match("a?c", "a/c"));
        assert!(glob_match("**/test", "a/b/test"));
        assert!(glob_match("**/test", "test"));
    }
}
