#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# wg-obfuscator is a plain Makefile project with no dependencies beyond libc + pthread. Its Makefile
# hard-codes CC=gcc, overwrites CFLAGS and strips with -s, so the objects are compiled here directly
# from the same source list (OBJS in the Makefile), out of tree under mayhem/build/ (gitignored).
# wg-obfuscator.c is compiled with -Dmain=wg_main for the harnesses: it defines the globals the
# other units use (verbose, section_name, register_child_instance) and the daemon's main loop.
UPSTREAM_SRCS="wg-obfuscator.c config.c masking.c masking_stun.c obfuscation.c logging.c"
B="$SRC/mayhem/build"
H="$SRC/mayhem/harnesses"
mkdir -p "$B/fuzz" "$B/afl" "$B/test"

# UBSan's shift-base check is relaxed (ASan and the rest of UBSan stay on and halting): the
# WG_TYPE() macro (obfuscation.h) builds a u32 as `data[3] << 24` in int, which is signed-shift UB
# for every packet whose 4th byte is >= 0x80 — i.e. nearly every obfuscated packet on the wire.
# Left on, it halts every run on the first such datagram and nothing else gets explored.
FUZZ_FLAGS="$SANITIZER_FLAGS"
[ -z "$SANITIZER_FLAGS" ] || FUZZ_FLAGS="$SANITIZER_FLAGS -fno-sanitize=shift-base"

compile_all() { # <outdir> <cc> <flags...>
  local out="$1" cc="$2"; shift 2
  for s in $UPSTREAM_SRCS; do
    local extra=""
    [ "$s" = wg-obfuscator.c ] && [ "$out" != "$B/test" ] && extra="-Dmain=wg_main"
    "$cc" "$@" $extra -pthread -I"$SRC" -c "$SRC/$s" -o "$out/${s%.c}.o"
  done
}
OBJS() { for s in $UPSTREAM_SRCS; do printf '%s ' "$1/${s%.c}.o"; done; }

# 1) libFuzzer target: project + harness with ASan/UBSan (halting), SanCov, DWARF 3.
compile_all "$B/fuzz" "$CC" $FUZZ_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link
$CC $FUZZ_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$B/fuzz/lsan_off.o"
$CC $FUZZ_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -pthread -I"$SRC" -c "$H/fuzz_packet.c" -o "$B/fuzz/fuzz_packet.o"
$CC $FUZZ_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -pthread "$B/fuzz/fuzz_packet.o" $(OBJS "$B/fuzz") "$B/fuzz/lsan_off.o" \
    -o "$SRC/fuzz_packet"
$CC $FUZZ_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"
$CC $FUZZ_FLAGS $DEBUG_FLAGS -pthread "$B/fuzz/standalone_main.o" "$B/fuzz/fuzz_packet.o" $(OBJS "$B/fuzz") "$B/fuzz/lsan_off.o" \
    -o "$SRC/fuzz_packet-standalone"

# 2) AFL file-input targets (config file, command line): config/CLI errors exit() by design, so
#    these are AFL drivers that run parse_config() once per process. Same sanitizers, DWARF 3.
AFL_CC="${AFL_CC:-afl-clang-fast}"
compile_all "$B/afl" "$AFL_CC" $FUZZ_FLAGS $DEBUG_FLAGS
"$AFL_CC" $FUZZ_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$B/afl/lsan_off.o"
for d in config_afl argv_afl; do
  "$AFL_CC" $FUZZ_FLAGS $DEBUG_FLAGS -pthread -I"$SRC" "$H/$d.c" $(OBJS "$B/afl") "$B/afl/lsan_off.o" -o "$SRC/$d"
done

# 3) Test build with the project's NORMAL flags (Makefile: -O2 -Wall -pthread): the real daemon,
#    the known-answer selftest, and plain copies of the config/argv drivers for test.sh.
compile_all "$B/test" "$CC" -O2 -Wall $COVERAGE_FLAGS
$CC -O2 -pthread $COVERAGE_FLAGS $(OBJS "$B/test") -o "$B/test/wg-obfuscator"
$CC -O2 -pthread $COVERAGE_FLAGS -I"$SRC" -Dmain=wg_main -c "$SRC/wg-obfuscator.c" -o "$B/test/wg-obfuscator-lib.o"
TLIB="$B/test/wg-obfuscator-lib.o $B/test/config.o $B/test/masking.o $B/test/masking_stun.o $B/test/obfuscation.o $B/test/logging.o"
$CC -O2 -pthread $COVERAGE_FLAGS -I"$SRC" "$SRC/mayhem/tests/selftest.c" $TLIB -o "$B/test/selftest"
for d in config_afl argv_afl; do
  $CC -O2 -pthread $COVERAGE_FLAGS -I"$SRC" "$H/$d.c" $TLIB -o "$B/test/$d"
done
echo "build.sh: done"
