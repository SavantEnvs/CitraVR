#!/usr/bin/env bash
# mayhem/test.sh — run upstream's catch2 suite (src/tests, built by mayhem/build.sh with normal
# flags) and report CTRF counts parsed from catch2's JUnit report.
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

RUNNER="$SRC/mayhem/build-tests/bin/Release/tests"
if [ ! -x "$RUNNER" ]; then
  echo "test runner $RUNNER missing — mayhem/build.sh did not build it" >&2
  emit_ctrf catch2 0 1 0
  exit 1
fi

out="$(mktemp)"
"$RUNNER" --reporter junit --out "$out"
rc=$?
# catch2 JUnit: <testsuite ... tests="N" failures="F" errors="E" skipped="S" ...>
attr() { grep -o "<testsuite [^>]*" "$out" | head -1 | grep -o " $1=\"[0-9]*\"" | grep -o '[0-9]*'; }
total="$(attr tests)"; fails="$(attr failures)"; errs="$(attr errors)"; skips="$(attr skipped)"
rm -f "$out"
if [ -z "$total" ] || [ "$total" -eq 0 ]; then
  echo "no catch2 results parsed (rc=$rc)" >&2
  emit_ctrf catch2 0 1 0
  exit 1
fi
failed=$(( ${fails:-0} + ${errs:-0} ))
skipped=${skips:-0}
passed=$(( total - failed - skipped ))
[ "$rc" -eq 0 ] || [ "$failed" -gt 0 ] || failed=1
emit_ctrf catch2 "$passed" "$failed" "$skipped"
