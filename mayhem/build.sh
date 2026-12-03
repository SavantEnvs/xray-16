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

# xray-16 is one big CMake tree; the harnesses only need the engine-core static libraries, so build
# just those CMake targets (the rest — LuaJIT, renderers, xrGame — needs a GPU / retail game data).
# xrMaterialSystem/xrCDB(+xrOPCODE)/xrSound hold the material, collision-cache and sound-environment
# loaders; xrAPI provides the GEnv globals they reference.
# -DXRAY_CXX_LIB=libstdc++: with clang the project defaults to libc++, which the libFuzzer runtime
# (built against libstdc++) cannot link with. MEMORY_ALLOCATOR=standard keeps ASan's malloc in charge.
LIBS=(xrCore xrMiscMath xrNetServer xrMaterialSystem xrCDB xrOPCODE xrAPI xrSound)

cmake_build() { # <dir> <c/cxx flags>
  cmake -G Ninja -S "$SRC" -B "$1" -Wno-dev \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DMEMORY_ALLOCATOR=standard \
    -DXRAY_CXX_LIB=libstdc++ \
    -DCMAKE_C_COMPILER_LAUNCHER="$SRC/mayhem/no-lto-launcher.sh" \
    -DCMAKE_CXX_COMPILER_LAUNCHER="$SRC/mayhem/no-lto-launcher.sh" \
    -DCMAKE_C_FLAGS="$2" -DCMAKE_CXX_FLAGS="$2" >/dev/null
  cmake --build "$1" -j"$MAYHEM_JOBS" --target "${LIBS[@]}"
}

# 1) The engine core, instrumented: sanitizers + SanCov (fuzzer-no-link) + DWARF 3. Build dirs are
#    build-*/ (gitignored upstream by `[Bb]uild*/`).
#    UBSan relaxation (only when sanitizing): -fno-sanitize=shift-base. The engine's byte readers
#    assemble integers from int-returning getters that yield -1 at end of input (LzHuf.cpp
#    `fs._getb() << 24`), so every input shorter than its 4-byte header is a left shift of a negative
#    value: UB in C++17, well-defined since C++20, and identical on every compiler. Everything else in
#    ASan+UBSan stays on and halting.
UBSAN_RELAX=""
case "$SANITIZER_FLAGS" in *undefined*|*shift*) UBSAN_RELAX="-fno-sanitize=shift-base" ;; esac
cmake_build "$SRC/build-fuzz" "$SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS -fsanitize=fuzzer-no-link"

B="$SRC/build-fuzz"
INC=(-I"$SRC/src" -I"$SRC/src/xrCore" -I"$SRC/Externals" -I"$SRC/Externals/tracy/public" -I/usr/include/SDL2)
DEFS=(-std=c++17 -DXRAY_STATIC_BUILD -DNDEBUG)
engine_libs() { # <build dir>: the static engine libraries the harnesses / self-test link
  echo -Wl,--start-group "$1/src/xrNetServer/xrNetServer.a" "$1/src/xrMaterialSystem/xrMaterialSystem.a" \
    "$1/src/xrCDB/xrCDB.a" "$1/src/xrSound/xrSound.a" "$1/Externals/OPCODE/xrOPCODE.a" "$1/src/Layers/xrAPI/xrAPI.a" "$1/src/xrCore/xrCore.a" \
    "$1/src/utils/xrMiscMath/libxrMiscMath.a" -Wl,--end-group
}
# shellcheck disable=SC2207
LINK_LIBS=($(engine_libs "$B")
           -lSDL2 -llzo2 -ljpeg -lcrypto -lpthread -ldl)

# 2) Harnesses: libFuzzer binary + standalone reproducer, both with the LSan-off hook.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
for t in ini xml chunks lzhuf net_compressor motion gamemtl cdb ppmd postprocess archive soundenv; do
  src="$SRC/mayhem/harnesses/fuzz_$t.cpp"
  $CXX $SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS -O1 "${DEFS[@]}" "${INC[@]}" -c "$src" -o "$B/fuzz_$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz_$t.o" "$B/lsan_off.o" \
    "${LINK_LIBS[@]}" -o "$SRC/fuzz_$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/fuzz_$t.o" "$B/standalone_main.o" "$B/lsan_off.o" \
    "${LINK_LIBS[@]}" -o "$SRC/fuzz_$t-standalone"
done

# 3) The functional oracle (no upstream test suite exists): a known-answer self-test of the same
#    parsers, built against an UNinstrumented engine core with the project's normal flags.
cmake_build "$SRC/build-test" "$COVERAGE_FLAGS"
T="$SRC/build-test"
$CXX -O1 $COVERAGE_FLAGS "${DEFS[@]}" "${INC[@]}" "$SRC/mayhem/selftest/selftest.cpp" \
  $(engine_libs "$T") \
  -lSDL2 -llzo2 -ljpeg -lcrypto -lpthread -ldl -o "$T/xray_selftest"
