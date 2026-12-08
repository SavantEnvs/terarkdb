#!/usr/bin/env bash
#
# mayhem/build.sh — build terarkdb's fuzz harnesses, their standalone reproducers, upstream's tests
# and the oracle, all from this checkout (/mayhem, incl. the third-party/ submodules).
#
# Targets (harnesses in mayhem/harnesses/):
#   sst-reader      SstFileReader over BlockBasedTable and TerarkZipTable readers (an SST file).
#   db-open         DB::OpenForReadOnly over a fuzzed MANIFEST + WAL (VersionSet::Recover, log replay).
#   write-batch     WriteBatch wire-format decoder + Iterate (every WAL record).
#   terark-blob-store  terark-zip's AbstractBlobStore::load_from_user_memory (TerarkZipTable values).
#   terark-index    terark-zip's TerarkIndex::LoadMemory + iteration/seek (TerarkZipTable index).
#   terark-huffman-table  terark-zip's Huffman decoders built from untrusted table bytes.
#   terark-huffman  terark-zip's Huffman entropy coder round trips.
#   resp-machine    the console server's RESP request parser (utilities/console/resp_machine.cc).
#
# 1. Fuzz build: upstream's CMake (CMakeLists.txt, which add_subdirectory()s third-party/terark-zip and
#    builds the codecs from third-party/ with ExternalProject, all local sources) out of tree in
#    mayhem/build/fuzz-cmake with $SANITIZER_FLAGS + SanCov + $DEBUG_FLAGS on libterarkdb.a and
#    libterark-zip-d.a; the codecs keep upstream's own -fPIC flags (uninstrumented).
# 2. Test build: the same CMake, Debug + WITH_TESTS=ON as upstream CI (.github/workflows/build.yml),
#    normal flags, in mayhem/build/test-cmake; only the tests test.sh runs are built.
# Both trees are under mayhem/build/ (gitignored by upstream's `build/` rule). The CMake build also
# regenerates include/rocksdb/terark_namespace.h and util/build_version.cc in the source tree, as
# upstream's build always does (both gitignored).
#
# Three small CMake fragments are injected with upstream's own hooks, without editing upstream files:
#   mayhem/boost-targets.cmake.txt     the boost libraries the Dockerfile prebuilt from terark-zip's
#                                      vendored boost (upstream bootstraps them in the source tree);
#   mayhem/terarkdb-compat.cmake.txt   clang 19 / libstdc++ compatibility (-include cstdint, one
#                                      -fdelayed-template-parsing);
#   mayhem/terark-zip-flags.cmake.txt  terark-zip scope only: -include limits and the relaxed UBSan checks.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${TERARK_BOOST_PREFIX:=/opt/toolchains/deps/terark-zip-boost-bd8fd1e2cfd1744da7867d8a20d04ac0de7cd13c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS TERARK_BOOST_PREFIX

cd "$SRC"
TZ_SRC="$SRC/third-party/terark-zip"
[ -f "$TZ_SRC/src/terark/entropy/huffman_encoding.cpp" ] || { echo "missing submodule $TZ_SRC (git submodule update --init --recursive)" >&2; exit 1; }
[ -f "$TERARK_BOOST_PREFIX/lib/libboost_fiber.a" ] || { echo "missing prebuilt boost in $TERARK_BOOST_PREFIX" >&2; exit 1; }
B="$SRC/mayhem/build"
mkdir -p "$B/fuzz" "$B/test"

# terark-zip's bit writers/readers load and store uint64_t through byte pointers on purpose
# (entropy_base.hpp EntropyBitsReverseWriter::write, x86 unaligned access); UBSan's alignment check
# fires on every input there. Its bundled xxhash (3rdparty/zstd/zstd/common/xxhash.c:708, the blob
# store header checksum) computes `NULL + 0` and `memcpy(dst, NULL, 0)` (xxhash.c:105) on every load,
# which trip pointer-overflow and nonnull-attribute. Every TerarkIndex iterator is constructed through
# a delegating constructor that calls the non-static member AllocIteratorStorage_ before the object
# exists (idx/terark_zip_index.cpp:849, the path TerarkZipTableReader takes for every index), which
# trips vptr on every loaded index. These four checks alone are relaxed, for terark-zip code only
# (mayhem/terark-zip-flags.cmake.txt); ASan and the rest of UBSan stay on and halting.
# RocksDB's util/crc32c.cc likewise loads unaligned words on purpose (alignment only, that one file;
# mayhem/terarkdb-compat.cmake.txt).
TERARK_ZIP_RELAX="" TERARKDB_CRC32C_RELAX=""
case " $SANITIZER_FLAGS " in *undefined*)
  TERARK_ZIP_RELAX="-fno-sanitize=alignment,pointer-overflow,nonnull-attribute,vptr"
  TERARKDB_CRC32C_RELAX="-fno-sanitize=alignment" ;;
esac
export TERARK_ZIP_RELAX TERARKDB_CRC32C_RELAX

CMAKE_COMMON=(-DWITH_JEMALLOC=OFF -DWITH_GFLAGS=OFF -DWITH_TOOLS=OFF -DPORTABLE=ON -DWITH_ASAN=OFF
  -DCMAKE_PROJECT_INCLUDE_BEFORE="$SRC/mayhem/boost-targets.cmake.txt"
  -DCMAKE_PROJECT_terarkdb_INCLUDE="$SRC/mayhem/terarkdb-compat.cmake.txt"
  -DCMAKE_PROJECT_terark-zip_INCLUDE="$SRC/mayhem/terark-zip-flags.cmake.txt")

# ---- 1. fuzz build -------------------------------------------------------------------------------
# Debug keeps upstream's asserts (no -DNDEBUG); -O1 replaces CMake's -O0 default for fuzzing speed.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
FB="$B/fuzz-cmake"
cmake -S "$SRC" -B "$FB" -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=OFF \
  -DCMAKE_C_FLAGS="$FUZZ_CFLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_CFLAGS" \
  -DCMAKE_C_FLAGS_DEBUG="-O1" -DCMAKE_CXX_FLAGS_DEBUG="-O1" "${CMAKE_COMMON[@]}"
make -C "$FB" -j"$MAYHEM_JOBS" terarkdb

# The harnesses compile with the library's own defines and include paths (flags.make of the build).
DEFS="$(sed -n 's/^CXX_DEFINES = //p' "$FB/CMakeFiles/terarkdb.dir/flags.make")"
INCS="$(sed -n 's/^CXX_INCLUDES = //p' "$FB/CMakeFiles/terarkdb.dir/flags.make")"
FUZZ_CXXFLAGS="-std=c++14 -O1 $FUZZ_CFLAGS -include cstdint -include limits $DEFS $INCS"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"

compile() {  # compile <out.o> <extra flags> <src>
  # shellcheck disable=SC2086
  $CXX $FUZZ_CXXFLAGS $2 -c "$3" -o "$1"
}
for h in huffman_fuzz blob_store_fuzz terark_index_fuzz huffman_table_fuzz; do
  compile "$B/fuzz/$h.o" "$TERARK_ZIP_RELAX" "$SRC/mayhem/harnesses/$h.cpp"
done
for h in resp_fuzz write_batch_fuzz sst_reader_fuzz db_open_fuzz; do
  compile "$B/fuzz/$h.o" "" "$SRC/mayhem/harnesses/$h.cpp"
done
for s in resp_machine util; do compile "$B/fuzz/console_$s.o" "" "$SRC/utilities/console/$s.cc"; done

link() {  # link <name> <objs...>
  local name="$1"; shift
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$@" "$B/fuzz/lsan_off.o" -lpthread -o "$SRC/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$@" "$B/fuzz/standalone_main.o" "$B/fuzz/lsan_off.o" -lpthread \
      -o "$SRC/$name-standalone"
}
# --whole-archive: blob store / index formats and table factories register themselves with static
# initializers, which a plain archive link would drop (the loaders then know no format).
TZ_LIBS=(-Wl,--whole-archive "$FB/third-party/terark-zip/libterark-zip-d.a" -Wl,--no-whole-archive
         "$TERARK_BOOST_PREFIX/lib/libboost_fiber.a" "$TERARK_BOOST_PREFIX/lib/libboost_context.a"
         "$TERARK_BOOST_PREFIX/lib/libboost_filesystem.a" -laio -latomic)
DB_LIBS=(-Wl,--whole-archive "$FB/libterarkdb.a" -Wl,--no-whole-archive "${TZ_LIBS[@]}"
         "$FB/lib/libsnappy.a" "$FB/lib/liblz4.a" "$FB/lib/libzstd.a" "$FB/lib/libz.a" "$FB/lib/libbz2.a"
         -lgomp -ldl -lrt)
link terark-huffman "$B/fuzz/huffman_fuzz.o" "${TZ_LIBS[@]}"
link terark-blob-store "$B/fuzz/blob_store_fuzz.o" "${TZ_LIBS[@]}"
link terark-index "$B/fuzz/terark_index_fuzz.o" "${TZ_LIBS[@]}"
link terark-huffman-table "$B/fuzz/huffman_table_fuzz.o" "${TZ_LIBS[@]}"
link resp-machine "$B/fuzz/resp_fuzz.o" "$B/fuzz/console_resp_machine.o" "$B/fuzz/console_util.o"
link write-batch "$B/fuzz/write_batch_fuzz.o" "${DB_LIBS[@]}"
link sst-reader "$B/fuzz/sst_reader_fuzz.o" "${DB_LIBS[@]}"
link db-open "$B/fuzz/db_open_fuzz.o" "${DB_LIBS[@]}"

# ---- 2. test build: normal flags, Debug + WITH_TESTS like upstream CI ---------------------------
TB="$B/test-cmake"
export TERARK_ZIP_RELAX="" TERARKDB_CRC32C_RELAX=""
# terark-zip's 16-byte atomics (cspptrie.cpp) need libatomic, which upstream does not link.
cmake -S "$SRC" -B "$TB" -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=ON \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_STANDARD_LIBRARIES=-latomic \
  "${CMAKE_COMMON[@]}"
# shellcheck disable=SC2046
make -C "$TB" -j"$MAYHEM_JOBS" $(sed -e 's/#.*//' -e '/^\s*$/d' "$SRC/mayhem/tests.list")

# The oracle and terark-zip's tests/entropy/test_entropy (not part of terark-zip's CMake tests).
ENTROPY=("$TZ_SRC"/src/terark/entropy/entropy_base.cpp "$TZ_SRC"/src/terark/entropy/huffman_encoding.cpp)
CONSOLE=("$SRC"/utilities/console/resp_machine.cc "$SRC"/utilities/console/util.cc)
TEST_CXXFLAGS="-std=c++14 -O2 -include cstdint -include limits $COVERAGE_FLAGS $DEFS $INCS"
# shellcheck disable=SC2086
$CXX $TEST_CXXFLAGS "$SRC/mayhem/oracle.cpp" "${ENTROPY[@]}" "${CONSOLE[@]}" -o "$B/test/terarkdb-oracle"
# shellcheck disable=SC2086
$CXX $TEST_CXXFLAGS "$TZ_SRC/tests/entropy/test_entropy.cpp" "${ENTROPY[@]}" -o "$B/test/test-entropy"
echo "built: fuzz targets in $SRC, tests in $TB, oracle in $B/test"
