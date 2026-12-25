#!/usr/bin/env bash
# Use a separate scanner environment so pip-audit does not audit its own extras.
set -euo pipefail

target=$1
commit=$2
shift 2
work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/oc-box-python-audit.XXXXXXXX")
trap 'rm -r -- "$work"' EXIT

python3 -I -m venv "$work/scanner"
scanner="$work/scanner/bin/python"
PIP_CONFIG_FILE=/dev/null "$scanner" -I -m pip --isolated install \
    --index-url https://pypi.org/simple --require-hashes --only-binary=:all: \
    --no-deps -r tools/release-audit-requirements.txt
"$scanner" -I -m pip --isolated check

# Resolve the venv's installed metadata without importing packages or .pth
# hooks from the environment being audited.
site=$("$target/bin/python" -I -S -c 'import sys, sysconfig
from pathlib import Path
root = str(Path(sys.argv[1]).absolute())
print(sysconfig.get_path("purelib", "venv", vars={"base": root, "platbase": root}))' "$target")
status=0
"$scanner" -I -m pip_audit --path "$site" --strict \
    --progress-spinner off --timeout 20 --format json --output "$work/audit.json" \
    || status=$?
python3 tools/check_security_scan.py python "$work/audit.json" \
    --scanner-exit "$status" --commit "$commit" "$@"
