#!/usr/bin/env bash
# mayhem/build.sh — build the CitraVR fuzz harnesses (sanitized) and the upstream catch2 test suite
# (normal flags). Runs in the commit image as `mayhem` in /mayhem; re-runnable and offline (every
# dependency is a git submodule under externals/, checked out with the source).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export CC CXX
cd "$SRC"

# Headless library build: no frontends, no GPU renderers, no network services.
COMMON_OPTS=(
  -DENABLE_QT=OFF -DENABLE_SDL2=OFF -DENABLE_VULKAN=OFF -DENABLE_OPENGL=OFF
  -DENABLE_SOFTWARE_RENDERER=ON -DENABLE_WEB_SERVICE=OFF -DENABLE_SCRIPTING=OFF
  -DENABLE_CUBEB=OFF -DENABLE_OPENAL=OFF -DENABLE_LIBUSB=OFF -DENABLE_ROOM=OFF
  -DENABLE_ROOM_STANDALONE=OFF -DENABLE_LTO=OFF -DCITRA_USE_PRECOMPILED_HEADERS=OFF
  -DCITRA_WARNINGS_AS_ERRORS=OFF -DENABLE_GDBSTUB=OFF
  -DCMAKE_BUILD_TYPE=Release
)

# 1) Sanitized fuzz build: the project and its bundled externals carry ASan+UBSan, SanCov
#    (fuzzer-no-link) and DWARF-3; -O1 instead of Release's "-O3 -DNDEBUG" keeps asserts on.
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake -S . -B mayhem/build-fuzz "${COMMON_OPTS[@]}" -DENABLE_TESTS=OFF \
  -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS" \
  -DCMAKE_C_FLAGS_RELEASE="-O1" -DCMAKE_CXX_FLAGS_RELEASE="-O1" \
  -DCMAKE_PROJECT_citra_INCLUDE="$SRC/mayhem/fuzz_inject.cmake" \
  -DMAYHEM_FUZZ_ENGINE="$LIB_FUZZING_ENGINE" \
  -DMAYHEM_STANDALONE_MAIN="$STANDALONE_FUZZ_MAIN" \
  -DMAYHEM_LSAN_OFF="$SRC/mayhem/lsan_off.cc" \
  -DMAYHEM_FUZZ_OUT="$SRC/mayhem/bin"
# Libraries at full parallelism, then the 14 ASan-linked binaries a few at a time: each link pulls
# in the whole sanitized core, and linking all of them at once exceeds a 12 GB container cap.
: "${MAYHEM_LINK_JOBS:=4}"
cmake --build mayhem/build-fuzz -j"$MAYHEM_JOBS" --target citra_common citra_core video_core audio_core
cmake --build mayhem/build-fuzz -j"$MAYHEM_LINK_JOBS" --target mayhem_fuzzers

# 2) Upstream catch2 suite with the project's normal flags (mayhem/test.sh runs it).
cmake -S . -B mayhem/build-tests "${COMMON_OPTS[@]}" -DENABLE_TESTS=ON \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build mayhem/build-tests -j"$MAYHEM_JOBS" --target tests
