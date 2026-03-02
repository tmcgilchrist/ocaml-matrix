#!/bin/bash
# Generate a pass/fail summary from gotestsum JSON output.
# Usage: complement-report.sh <results.jsonl>
#
# Writes a markdown summary to stdout (and to $GITHUB_STEP_SUMMARY if set).
set -e

RESULTS_FILE="${1:?Usage: complement-report.sh <results.jsonl>}"

if [ ! -f "$RESULTS_FILE" ]; then
    echo "ERROR: Results file not found: $RESULTS_FILE"
    exit 1
fi

# Count test results (only leaf tests with Action pass/fail/skip, excluding package-level lines)
PASS=$(grep -c '"Action":"pass"' "$RESULTS_FILE" | grep -v '"Test":""' || echo 0)
FAIL=$(grep -c '"Action":"fail"' "$RESULTS_FILE" | grep -v '"Test":""' || echo 0)
SKIP=$(grep -c '"Action":"skip"' "$RESULTS_FILE" | grep -v '"Test":""' || echo 0)

# More accurate: only count lines that have a "Test" field (subtests/tests, not packages)
PASS=$(grep '"Action":"pass"' "$RESULTS_FILE" | grep '"Test":' | grep -cv '"Test":""' || echo 0)
FAIL=$(grep '"Action":"fail"' "$RESULTS_FILE" | grep '"Test":' | grep -cv '"Test":""' || echo 0)
SKIP=$(grep '"Action":"skip"' "$RESULTS_FILE" | grep '"Test":' | grep -cv '"Test":""' || echo 0)

TOTAL=$((PASS + FAIL + SKIP))

# Collect failed test names
FAILED_TESTS=$(grep '"Action":"fail"' "$RESULTS_FILE" | grep '"Test":' | grep -v '"Test":""' \
    | sed -n 's/.*"Test":"\([^"]*\)".*/\1/p' | sort -u)

# Collect passed test names
PASSED_TESTS=$(grep '"Action":"pass"' "$RESULTS_FILE" | grep '"Test":' | grep -v '"Test":""' \
    | sed -n 's/.*"Test":"\([^"]*\)".*/\1/p' | sort -u)

# Remove from failed list any tests that also passed (gotestsum reports parent
# test as fail when a subtest fails, but the parent may not be a real failure)
if [ -n "$FAILED_TESTS" ] && [ -n "$PASSED_TESTS" ]; then
    FAILED_TESTS=$(comm -23 <(echo "$FAILED_TESTS") <(echo "$PASSED_TESTS"))
fi

FAIL_COUNT=$(echo "$FAILED_TESTS" | grep -c . || echo 0)

# Build markdown report
REPORT=$(cat <<EOF
## Complement Test Results

| Result | Count |
|--------|-------|
| Passed | $PASS |
| Failed | $FAIL |
| Skipped | $SKIP |
| **Total** | **$TOTAL** |
EOF
)

if [ -n "$FAILED_TESTS" ]; then
    REPORT="$REPORT

<details>
<summary>Failed tests ($FAIL_COUNT)</summary>

\`\`\`
$FAILED_TESTS
\`\`\`

</details>"
fi

# Print to terminal
echo ""
echo "=============================="
echo " Complement Test Results"
echo "=============================="
printf " Passed:  %d\n" "$PASS"
printf " Failed:  %d\n" "$FAIL"
printf " Skipped: %d\n" "$SKIP"
printf " Total:   %d\n" "$TOTAL"
echo "=============================="

if [ -n "$FAILED_TESTS" ]; then
    echo ""
    echo "Failed tests:"
    echo "$FAILED_TESTS" | head -20
    REMAINING=$((FAIL_COUNT - 20))
    if [ "$REMAINING" -gt 0 ]; then
        echo "  ... and $REMAINING more"
    fi
fi

echo ""

# Write to GitHub Actions job summary if running in CI
if [ -n "$GITHUB_STEP_SUMMARY" ]; then
    echo "$REPORT" >> "$GITHUB_STEP_SUMMARY"
    echo "Summary written to GitHub Actions job summary."
fi

# Also write the markdown report next to the results file
REPORT_DIR=$(dirname "$RESULTS_FILE")
echo "$REPORT" > "$REPORT_DIR/summary.md"

# Exit with failure if any tests failed (useful for CI)
if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
