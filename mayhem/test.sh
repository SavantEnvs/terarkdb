#!/usr/bin/env bash
#
# mayhem/test.sh — run the functional checks mayhem/build.sh built (normal flags):
#   1. upstream's gtest suites listed in mayhem/tests.list (RocksDB/TerarkDB table readers and
#      builders, filter blocks, SstFileReader, WriteBatch, VersionEdit/VersionBuilder, WAL log,
#      dbformat, options, DB open/read/write, coding, crc32c; terark-zip's valvec_test), built by
#      upstream's CMake with WITH_TESTS=ON in mayhem/build/test-cmake; every gtest case counts;
#   2. terark-zip's own tests/entropy/test_entropy (Huffman known-answer regression tests);
#   3. mayhem/oracle.cpp: Huffman o0/o1 (x1/x2/x4/x8) round trips and RESP parses of fixed inputs,
#      each output line diffed against mayhem/oracle.expected (encoded size, checksum, decoded
#      record, parsed argv) — a neutered program prints nothing and fails every line.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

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
for f in "$B/test-entropy" "$B/terarkdb-oracle" "$SRC/mayhem/oracle.expected"; do
  [ -e "$f" ] || { echo "missing $f — run mayhem/build.sh first" >&2; emit_ctrf terarkdb-oracle 0 1; exit 1; }
done

passed=0 failed=0
TB="$SRC/mayhem/build/test-cmake"
export TEST_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/terarkdb-test.XXXXXX")"
while read -r t; do
  bin="$(find "$TB" -maxdepth 3 -type f -name "${t#terarkdb_}" -perm -u+x | head -n 1)"
  if [ -z "$bin" ]; then failed=$((failed+1)); echo "FAIL $t: binary missing"; continue; fi
  out="$("$bin" 2>&1)"; rc=$?
  p="$(printf '%s\n' "$out" | sed -n 's/^\[  PASSED  \] \([0-9]*\) tests\{0,1\}\..*/\1/p' | tail -n 1)"
  f="$(printf '%s\n' "$out" | sed -n 's/^\[  FAILED  \] \([0-9]*\) tests\{0,1\},.*/\1/p' | tail -n 1)"
  p="${p:-0}"; f="${f:-0}"
  # A suite that ran no case, or exited non-zero without a FAILED count, counts as one failure.
  if [ "$p" -eq 0 ] && [ "$f" -eq 0 ]; then f=1; fi
  if [ "$rc" -ne 0 ] && [ "$f" -eq 0 ]; then f=1; fi
  passed=$((passed+p)); failed=$((failed+f))
  echo "$t: $p passed, $f failed (exit $rc)"
  [ "$f" -eq 0 ] || printf '%s\n' "$out" | grep -E '^\[  FAILED  \]|Failure' | head -n 20
done < <(sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$SRC/mayhem/tests.list")
rm -rf "$TEST_TMPDIR"

if "$B/test-entropy"; then passed=$((passed+1)); echo "PASS test_entropy"
else failed=$((failed+1)); echo "FAIL test_entropy"; fi

actual="$("$B/terarkdb-oracle" 2>&1)"; rc=$?
[ "$rc" -eq 0 ] || echo "oracle exited $rc"
i=0
while IFS= read -r want; do
  i=$((i+1))
  got="$(printf '%s\n' "$actual" | sed -n "${i}p")"
  if [ "$rc" -eq 0 ] && [ "$got" = "$want" ]; then passed=$((passed+1)); echo "PASS $want"
  else failed=$((failed+1)); echo "FAIL want [$want] got [$got]"; fi
done < "$SRC/mayhem/oracle.expected"

emit_ctrf terarkdb-gtest-oracle "$passed" "$failed"
