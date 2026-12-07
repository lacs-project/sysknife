Fixed

- **The changelog check asks for a fragment when a pull request changes only the protobuf schema or `build.rs`.** ([#902](https://github.com/lacs-project/sysknife/pull/902)) `scripts/check_changelog_fragment.sh` counted a path as production only under `crates/*/src/`, `apps/*/src/`, `packages/` or `packaging/`, so a pull request that touched only `crates/*/proto/` or `crates/*/build.rs` passed without a release note. Both paths now count. Closes [#901](https://github.com/lacs-project/sysknife/issues/901). Thanks to [@jseiden12](https://github.com/jseiden12).
