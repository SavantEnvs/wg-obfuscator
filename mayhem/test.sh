#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

B="$SRC/mayhem/build/test"
F="$SRC/mayhem/tests/fixtures"
for f in selftest wg-obfuscator config_afl argv_afl; do
  [ -x "$B/$f" ] || { echo "missing $B/$f — run mayhem/build.sh first" >&2; emit_ctrf "wg-obfuscator-selftest" 0 1; exit 1; }
done
passed=0; failed=0
pass() { echo "PASS $1"; passed=$((passed+1)); }
fail() { echo "FAIL $1"; failed=$((failed+1)); }

# 1) known-answer selftest of obfuscation.c / masking_stun.c: every expected test must report PASS.
out="$("$B/selftest" 2>&1)"; echo "$out"
for t in xor_matches_reference xor_known_answer xor_involution encode_decode_roundtrip \
         encode_adds_padding encode_obfuscates_type decode_version0 stun_wrap_header \
         stun_unwrap_roundtrip stun_unwrap_rejects_overlong stun_unwrap_rejects_non_stun \
         stun_binding_response stun_xor_mapped_address stun_fingerprint \
         stun_handshake_binding_request masking_lookup; do
  if grep -qx "PASS $t" <<<"$out"; then pass "selftest:$t"; else fail "selftest:$t"; fi
done

# 2) config file parsing (config.c read_config_file + parse_opt): golden output.
expect_out() { # <name> <expected-file> <cmd...>
  local name="$1" exp="$2"; shift 2
  local got; got="$("$@" 2>/dev/null)"
  if [ "$got" = "$(cat "$exp")" ]; then pass "$name"; else fail "$name"; diff <(echo "$got") "$exp" | head -20; fi
}
expect_out config_basic "$F/basic.expected" "$B/config_afl" "$F/basic.conf"
expect_out argv_basic "$F/args.expected" "$B/argv_afl" "$F/args.txt"

# 3) error handling: unknown keys/options are rejected with a message and exit status 1.
expect_fail() { # <name> <message> <cmd...>
  local name="$1" msg="$2"; shift 2
  local got rc; got="$("$@" 2>&1)"; rc=$?
  if [ $rc -eq 1 ] && grep -qF -- "$msg" <<<"$got"; then pass "$name"; else fail "$name"; echo "rc=$rc: $got" | head -5; fi
}
expect_fail config_unknown_key "Unknown configuration key: no-such-key" "$B/config_afl" "$F/badkey.conf"
expect_fail argv_unknown_option "unknown --bogus" "$B/argv_afl" "$F/args_bogus.txt"
expect_fail daemon_unknown_option "unknown --bogus" "$B/wg-obfuscator" --bogus
expect_fail daemon_missing_key "'key' is not set" "$B/wg-obfuscator" -p 1234 -t 127.0.0.1:1
expect_fail daemon_bad_port "Invalid listen port" "$B/wg-obfuscator" -p 70000

# 4) the real daemon's --help and version banner.
got="$("$B/wg-obfuscator" --help 2>&1)"
if grep -q "^Usage: .*wg-obfuscator \[options\]" <<<"$got" && grep -q -- "--masking=<type>" <<<"$got"; then pass daemon_help; else fail daemon_help; fi

emit_ctrf "wg-obfuscator-selftest" "$passed" "$failed"
