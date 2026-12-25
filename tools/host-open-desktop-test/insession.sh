#!/bin/bash
# Run a command with exactly the environment the desktop shell gives applications.
pid=$(pgrep -u "$(id -un)" -o plasmashell) || { echo "no desktop session" >&2; exit 1; }
mapfile -d '' environment < "/proc/$pid/environ"
exec env -i "${environment[@]}" "$@"
