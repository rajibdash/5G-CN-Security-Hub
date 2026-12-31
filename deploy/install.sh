#!/bin/sh
# Author: Rajib Dash
# Description: Verify, install, and smoke-test the Security Hub delivery package.
#
# Usage: sh deploy/install.sh [--with-clearance-demo] [environment-directory]
# The base install works offline. --with-clearance-demo downloads two packages.
set -eu

fail() { echo "ERROR: $1" >&2; exit 1; }

demo=no
target=
for argument in "$@"; do
    case "$argument" in
        --with-clearance-demo) demo=yes ;;
        -*) fail "unknown option: $argument" ;;
        *) [ -z "$target" ] || fail "only one environment directory is allowed"
           target=$argument ;;
    esac
done
case "$target" in
    ''|/*) ;;
    *) target=$(pwd)/$target ;;
esac

cd "$(dirname "$0")/.."
target=${target:-$(pwd)/.venv}
python=${PYTHON:-python3}

[ -f SHA256SUMS ] || fail "run this from an extracted delivery package"
"$python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' ||
    fail "Python 3.10 or later is required (set PYTHON to choose another one)"

echo "1/4 Verifying checksums"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SHA256SUMS >/dev/null || fail "checksum verification failed"
else
    shasum -a 256 -c SHA256SUMS >/dev/null || fail "checksum verification failed"
fi

echo "2/4 Creating the environment in $target"
"$python" -m venv "$target"

echo "3/4 Installing the package"
set -- packages/*.whl
[ -f "$1" ] && [ $# -eq 1 ] || fail "expected exactly one wheel in packages/"
"$target/bin/python" -m pip install --quiet --disable-pip-version-check \
    --no-index --no-deps --force-reinstall "$1"
if [ "$demo" = yes ]; then
    # Prebuilt wheels only, so that no compiler is needed.
    "$target/bin/python" -m pip install --quiet --disable-pip-version-check \
        --only-binary :all: "$1[clearance]"
fi

echo "4/4 Running smoke tests"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$target/bin/security-hub-train-baseline" \
    examples/data/normal_telemetry.jsonl "$work/baseline.json" >/dev/null
"$target/bin/security-hub-score-telemetry" \
    "$work/baseline.json" examples/data/mixed_telemetry.jsonl >/dev/null
"$target/bin/python" examples/demos/run_hub_demo.py >/dev/null
"$target/bin/security-hub-run-ota" examples/data/ota_packet_scenario.json \
    --demo-context --no-pacing --output-dir "$work/ota" >"$work/result.json"
"$target/bin/python" - "$work/result.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    result = json.load(stream)
if result["state"] != "COMPLETED" or result["advisory_assessment"]["executable"]:
    sys.exit("ERROR: the smoke test returned an unexpected result")
PY
if [ "$demo" = yes ]; then
    "$target/bin/python" examples/demos/run_clearance_demo.py >/dev/null
    "$target/bin/python" examples/demos/run_hub_service_demo.py >/dev/null
fi

echo "Installed. Activate with: . \"$target/bin/activate\""
