#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

helper="scripts/crates-index-poll.sh"
workflow=".github/workflows/release.yml"
expected_url="https://crates.io/api/v1/crates/sysknife-daemon/0.15.0"

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
assert_eq() { [[ "$1" == "$2" ]] || fail "$3 (expected $2, got $1)"; }
assert_contains() { grep -Fq -- "$2" <<<"$1" || fail "$3: $1"; }
assert_lines() {
    local file="$1" expected_line="$2" expected_count="$3" label="$4" line seen=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" == "$expected_line" ]] || fail "${label}: unexpected '${line}'"
        seen=$((seen + 1))
    done < "$file"
    assert_eq "$seen" "$expected_count" "${label} count"
}

[[ -f "$helper" ]] || fail "missing ${helper}"
source scripts/crates-index-poll.sh

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
count_file="${tmp}/count"; url_file="${tmp}/url"; sleep_file="${tmp}/sleep"
curl_stub="${tmp}/curl-stub"; sleep_stub="${tmp}/sleep-stub"

cat > "$curl_stub" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
count=$(( $(cat "$CRATES_IO_TEST_COUNT_FILE") + 1 ))
printf '%s\n' "$count" > "$CRATES_IO_TEST_COUNT_FILE"
printf '%s\n' "${@: -1}" >> "$CRATES_IO_TEST_URL_FILE"
case "$CRATES_IO_TEST_MODE" in
    eventual) if ((count <= 3)); then printf '404'; else printf '200'; fi ;;
    404) printf '404' ;;
    503) printf '503' ;;
    fail) exit 7 ;;
    *) exit 99 ;;
esac
EOF
chmod +x "$curl_stub"
cat > "$sleep_stub" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$CRATES_IO_TEST_SLEEP_FILE"
EOF
chmod +x "$sleep_stub"

run_poll() {
    local mode="$1" timeout="${2-}" interval="${3-}"
    printf '0\n' > "$count_file"; : > "$url_file"; : > "$sleep_file"
    poll_status=0
    poll_output="$(
        unset CRATES_IO_POLL_TIMEOUT CRATES_IO_POLL_INTERVAL
        if [[ -n "$timeout" ]]; then export CRATES_IO_POLL_TIMEOUT="$timeout"; fi
        if [[ -n "$interval" ]]; then export CRATES_IO_POLL_INTERVAL="$interval"; fi
        CRATES_IO_CURL="$curl_stub" CRATES_IO_SLEEP="$sleep_stub" CRATES_IO_TEST_MODE="$mode" \
            CRATES_IO_TEST_COUNT_FILE="$count_file" CRATES_IO_TEST_URL_FILE="$url_file" \
            CRATES_IO_TEST_SLEEP_FILE="$sleep_file" wait_for_crate_version sysknife-daemon 0.15.0 2>&1
    )" || poll_status=$?
}

run_poll eventual 3 1
assert_eq "$poll_status" 0 "eventual success status"
assert_eq "$(cat "$count_file")" 4 "eventual success count"
assert_lines "$url_file" "$expected_url" 4 "eventual success URL"
assert_lines "$sleep_file" 1 3 "eventual success sleep"

run_poll 404 2 1
assert_eq "$poll_status" 1 "perpetual 404 status"
assert_eq "$(cat "$count_file")" 3 "perpetual 404 count"
assert_lines "$url_file" "$expected_url" 3 "perpetual 404 URL"
assert_lines "$sleep_file" 1 2 "perpetual 404 sleep"
assert_contains "$poll_output" 'sysknife-daemon 0.15.0' "perpetual 404 crate"
assert_contains "$poll_output" 'timed out after 2 seconds' "perpetual 404 timeout"

run_poll 404
assert_eq "$poll_status" 1 "default timeout status"
assert_eq "$(cat "$count_file")" 21 "default timeout count"
assert_lines "$url_file" "$expected_url" 21 "default timeout URL"
assert_lines "$sleep_file" 15 20 "default timeout sleep"
assert_contains "$poll_output" 'sysknife-daemon 0.15.0' "default timeout crate"
assert_contains "$poll_output" 'timed out after 300 seconds' "default timeout message"

run_poll 503 2 1
assert_eq "$poll_status" 2 "HTTP 503 status"
assert_eq "$(cat "$count_file")" 1 "HTTP 503 count"
assert_lines "$url_file" "$expected_url" 1 "HTTP 503 URL"
assert_lines "$sleep_file" 1 0 "HTTP 503 sleep"
assert_contains "$poll_output" 'ERROR: crates.io returned HTTP 503 while checking sysknife-daemon 0.15.0' "HTTP 503 diagnostic"

run_poll fail 2 1
assert_eq "$poll_status" 2 "network failure status"
assert_eq "$(cat "$count_file")" 1 "network failure count"
assert_lines "$url_file" "$expected_url" 1 "network failure URL"
assert_lines "$sleep_file" 1 0 "network failure sleep"
assert_contains "$poll_output" 'ERROR: could not reach crates.io while checking sysknife-daemon 0.15.0' "network failure diagnostic"

# A herestring and not a pipe: `grep -q` exits at the first match, `sed` then takes
# SIGPIPE writing the rest of the file, and `pipefail` reports the pipeline as failed.
publish_job="$(sed -nE '/^  publish-crates:/,/^(  )?[^[:space:]#]/{/^(  )?[^[:space:]#]/d;s/^[[:space:]]*//;s/[[:space:]]*$//;/^$/d;/^#/d;p;}' "$workflow")"
grep -Fxq 'source scripts/crates-index-poll.sh' <<<"$publish_job" || fail "publish-crates job does not load the polling helper"
grep -Fxq 'if crate_version_status "$crate" "$VERSION"; then' <<<"$publish_job" || fail "publish-crates job does not check crate_version_status"
publish_block=$'\n'"${publish_job}"$'\n'
status_guard="
status=\$?
if ((status != 1)); then
exit \"\$status\"
"
publish_wait="
cargo publish -p \"\$crate\" --locked
wait_for_crate_version \"\$crate\" \"\$VERSION\"
"
[[ "$publish_block" == *"$status_guard"* ]] || fail "publish-crates job does not guard crate_version_status errors"
[[ "$publish_block" == *"$publish_wait"* ]] || fail "publish-crates job does not wait immediately after cargo publish"
if grep -Fq 'sleep 30' "$workflow"; then fail "release workflow still contains fixed sleep 30"; fi
printf 'crates index polling contract passed.\n'
