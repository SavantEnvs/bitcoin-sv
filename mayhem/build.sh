#!/usr/bin/env bash
# mayhem/build.sh — builds the bitcoin-sv fuzz harnesses (sanitized) and, separately with normal
# flags, bitcoin-tx for mayhem/test.sh. Idempotent and offline: every dependency is an apt package
# baked into the image; CMake build dirs live under mayhem/build/ (gitignored by upstream's `build`).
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

# clang 19 rejects the thread-safety attribute in src/sync.h (`ACQUIRE(ms...)`); this force-included
# header blanks those static-analysis-only macros, as upstream's threadsafety.h does for gcc.
TS_OFF="-include $SRC/mayhem/threadsafety_off.h"
CMAKE_COMMON=(-G Ninja -DBUILD_BITCOIN_WALLET=OFF -DBUILD_BITCOIN_ZMQ=OFF -DENABLE_TCMALLOC=OFF
  -DBUILD_BITCOIN_BENCH=OFF -DBUILD_BITCOIN_CLI=OFF -DBUILD_BITCOIN_MINER=OFF -DCMAKE_BUILD_TYPE=Release)

# 1) Sanitized + coverage-instrumented project libraries. USE_HARDENING=OFF drops upstream's
#    -fwrapv (which would hide signed-overflow UB from UBSan) and -fstack-protector-all.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS $TS_OFF"
B="$SRC/mayhem/build/fuzz"
cmake -S "$SRC" -B "$B" "${CMAKE_COMMON[@]}" -DUSE_HARDENING=OFF \
  -DCMAKE_C_FLAGS_RELEASE=-O1 -DCMAKE_CXX_FLAGS_RELEASE=-O1 \
  -DCMAKE_C_FLAGS="$FUZZ_CFLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_CFLAGS"
cmake --build "$B" -j"$MAYHEM_JOBS" --target server rpcclient bitcoinconsensus common util univalue crypto secp256k1 leveldb

# 2) Harnesses: each linked twice (libFuzzer + standalone reproducer).
INC=(-I"$B/src" -I"$SRC/src" -I"$SRC/src/univalue/include" -I"$SRC/src/leveldb/include"
     -I"$SRC/src/secp256k1/include" -I"$SRC/mayhem/harnesses")
DEFS=(-DHAVE_CONFIG_H -DBOOST_SP_USE_STD_ATOMIC -DBOOST_AC_USE_STD_ATOMIC)
LIBS=(-Wl,--start-group "$B/src/libserver.a" "$B/src/librpcclient.a" "$B/src/libbitcoinconsensus.a" "$B/src/libcommon.a"
      "$B/src/libutil.a" "$B/src/univalue/libunivalue.a" "$B/src/crypto/libcrypto.a"
      "$B/src/secp256k1/src/libsecp256k1.a" "$B/src/leveldb/libleveldb.a"
      "$B/src/leveldb/crc32c/libcrc32c.a" -Wl,--end-group
      -lboost_chrono -lboost_filesystem -lboost_program_options -lboost_thread -lboost_atomic
      -levent -levent_pthreads -lssl -lcrypto -lpthread -ldl -lm)
OBJ="$B/harness-obj"; mkdir -p "$OBJ"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OBJ/lsan_off.o"
build_one() {
  local h="$1" n; n="$(basename "$h" .cpp)"
  $CXX -std=c++20 -O1 $FUZZ_CFLAGS "${DEFS[@]}" "${INC[@]}" -c "$h" -o "$OBJ/$n.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/$n.o" "$OBJ/lsan_off.o" "${LIBS[@]}" -o "$SRC/$n"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/$n.o" "$OBJ/standalone_main.o" "$OBJ/lsan_off.o" "${LIBS[@]}" -o "$SRC/$n-standalone"
}
export -f build_one
export FUZZ_CFLAGS OBJ SRC SANITIZER_FLAGS DEBUG_FLAGS LIB_FUZZING_ENGINE
for h in "$SRC"/mayhem/harnesses/fuzz_*.cpp; do
  build_one "$h" &
  while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
done
fail=0; for j in $(jobs -p); do wait "$j" || fail=1; done
[ "$fail" -eq 0 ]

# 3) bitcoin-tx with the project's normal flags (hardening on, no sanitizers) for mayhem/test.sh.
T="$SRC/mayhem/build/test"
cmake -S "$SRC" -B "$T" "${CMAKE_COMMON[@]}" \
  -DCMAKE_C_FLAGS="$TS_OFF $COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$TS_OFF $COVERAGE_FLAGS"
cmake --build "$T" -j"$MAYHEM_JOBS" --target bitcoin-tx
