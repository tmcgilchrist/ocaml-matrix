#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

# Results directory
RESULTS_DIR="${RESULTS_DIR:-/tmp/complement-results}"
mkdir -p "$RESULTS_DIR"

# Build the Docker image
docker build -t ocaml-matrix-complement -f "$ROOT_DIR/complement.Dockerfile" "$ROOT_DIR"

# Clone or update Complement
COMPLEMENT_DIR="${COMPLEMENT_DIR:-/tmp/complement}"
if [ ! -d "$COMPLEMENT_DIR" ]; then
    git clone https://github.com/matrix-org/complement.git "$COMPLEMENT_DIR"
fi

# Install gotestsum if not present
export PATH="$(go env GOPATH)/bin:$PATH"
if ! command -v gotestsum &>/dev/null; then
    go install gotest.tools/gotestsum@latest
fi

# Run tests with JSON output for reporting
cd "$COMPLEMENT_DIR"
COMPLEMENT_BASE_IMAGE=ocaml-matrix-complement \
COMPLEMENT_DEBUG=1 \
COMPLEMENT_ALWAYS_PRINT_SERVER_LOGS=1 \
    gotestsum --format "${GOTESTSUM_FORMAT:-pkgname}" --no-color=false \
    --jsonfile "$RESULTS_DIR/results.jsonl" \
    --junitfile "$RESULTS_DIR/results.xml" \
    -- -count=1 -timeout 120s ${COMPLEMENT_TESTS:--run 'TestVersionStructure' ./tests/csapi/...} || true

# Generate summary report
"$SCRIPT_DIR/complement-report.sh" "$RESULTS_DIR/results.jsonl"
