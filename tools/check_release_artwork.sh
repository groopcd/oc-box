#!/usr/bin/env bash
# Run from the selected release source, using policy from the workflow commit.
set -euo pipefail

target=$1
[[ "$target" = /* && ! -e "$target" && ! -L "$target" ]]
test -f tests/test_release_card.py
test -f tools/release_card.py
# The reviewed Pillow acceptance below assumes rendering never uses ImageMath.
if grep -q ImageMath tools/release_card.py tests/test_release_card.py; then
    printf '%s\n' 'Release artwork uses ImageMath; review the advisory acceptance.' >&2
    exit 1
fi
policy=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
candidate=$(git rev-parse --verify HEAD)

python3 -m venv "$target"
"$target/bin/python" -m pip --isolated install \
    --require-hashes --only-binary=:all: --no-deps \
    -r "$policy/tools/release-artwork-requirements.lock"
(
    cd -- "$policy"
    bash tools/audit_release_python.sh "$target" "$candidate" --gate \
        --accept-profile release-artwork
)

# Import only after auditing the exact environment. A missing renderer must
# fail the artwork job instead of silently skipping the rendering tests.
"$target/bin/python" -B -c 'from PIL import Image, ImageChops, ImageDraw, ImageFont'
"$target/bin/python" -B -m unittest discover -s tests -p test_release_card.py -v
