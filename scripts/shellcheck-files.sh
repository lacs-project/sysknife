#!/usr/bin/env bash
set -euo pipefail

default_roots=(tests/e2e tests/release scripts assets/demo .githooks .clusterfuzzlite)

if [[ "${1:-}" == "--print-roots" ]]; then
    printf '%s\0' "${default_roots[@]}"
    exit 0
fi

if (($# > 0)); then
    roots=("$@")
else
    roots=("${default_roots[@]}")
fi

for root in "${roots[@]}"; do
    [[ -d "$root" ]] || {
        printf 'shellcheck-files: missing search root: %s\n' "$root" >&2
        exit 1
    }
done

is_shell_shebang() {
    [[ "$1" == '#!'* ]] || return 1
    local line=${1:2} interp
    local -a words
    read -r -a words <<<"$line"
    ((${#words[@]} > 0)) || return 1
    interp=${words[0]##*/}
    if [[ "$interp" == env ]]; then
        local index=1
        while [[ $index -lt ${#words[@]} && ${words[index]} == -* ]]; do
            index=$((index + 1))
        done
        [[ $index -lt ${#words[@]} ]] || return 1
        interp=${words[index]##*/}
    fi
    [[ "$interp" == sh || "$interp" == bash || "$interp" == dash ]]
}

all_files="$(mktemp)"
trap 'rm -f "$all_files"' EXIT
find "${roots[@]}" -type f -print0 >"$all_files"

files=()
while IFS= read -r -d '' file; do
    first=''
    IFS= read -r first <"$file" || true
    if is_shell_shebang "$first"; then
        files+=("$file")
    fi
done <"$all_files"

((${#files[@]} > 0)) || {
    printf 'shellcheck-files: no shell files found\n' >&2
    exit 1
}

printf '%s\0' "${files[@]}"
