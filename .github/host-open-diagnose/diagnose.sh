#!/usr/bin/env bash
# Time everyday oc-box commands inside WSL 2 for several versions of the source.
# The workspaces come from host-open-test/setup.sh.
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export PATH=$HOME/.local/bin:$PATH
here=$HOME/src/oc-box/.github/host-open-diagnose
linux_path=$(tr : '\n' <<<"$PATH" | grep -v '^/mnt/' | paste -sd:)
echo "PATH entries: $(tr : '\n' <<<"$PATH" | wc -l), on Windows drives: $(tr : '\n' <<<"$PATH" | grep -c '^/mnt/')"

versions=()
while read -r label ref; do
  [ -n "$label" ] || continue
  git -C "$HOME/src/oc-box" worktree add -q --detach "/tmp/src-$label" "$ref"
  python3 -m venv "$HOME/venv-$label"
  "$HOME/venv-$label/bin/pip" install -q "/tmp/src-$label"
  versions+=("$label")
done <"$here/versions.txt"

timed() {
  local start end
  start=$(date +%s.%N)
  "$@" >/dev/null 2>&1
  local status=$?
  end=$(date +%s.%N)
  awk -v a="$start" -v b="$end" -v s="$status" 'BEGIN { printf "%.2fs%s", b - a, s ? " (exit " s ")" : "" }'
}

web_until_link() {
  rm -f "$HOME/web.log"
  cd "$HOME/demo" || return
  local start
  start=$(date +%s.%N)
  # Keep nothing of this helper on the caller's output, or it waits for sleep.
  (sleep 600 | script -qfc "$1 web --project $HOME/demo --no-open --no-vault" "$HOME/web.log") >/dev/null 2>&1 &
  SECONDS=0
  while ((SECONDS < 300)); do
    grep -qE 'manager\.|^oc-box: Workspace container' "$HOME/web.log" 2>/dev/null && break
    sleep 1
  done
  awk -v a="$start" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1fs", b - a }'
  grep -q 'manager\.' "$HOME/web.log" || printf ' (no link)'
  pkill -f '[o]c-box web'
  sleep 8
  podman stop --all >/dev/null 2>&1
}

for mode in default windows-free; do
  if [ $mode = default ]; then use=$PATH; else use=$linux_path; fi
  echo "=================== PATH: $mode"
  printf '  podman ps: %s\n' "$(PATH=$use timed podman ps)"
  for label in "${versions[@]}"; do
    box=$HOME/venv-$label/bin/oc-box
    printf '  [%s] --version %s | list %s | %s\n' "$label" \
      "$(PATH=$use timed "$box" --version)" \
      "$(PATH=$use timed "$box" list)" \
      "status $(PATH=$use timed "$box" status --project "$HOME/demo")"
    printf '  [%s] standalone web until link: %s\n' "$label" "$(PATH=$use web_until_link "$box")"
  done
done

echo "=================== the PATH safety check alone"
for label in "${versions[@]}"; do
  "$HOME/venv-$label/bin/python3" - "$label" <<'PY'
import sys
import time

try:
    from oc_box import host_environment
except ImportError:
    print(f"  [{sys.argv[1]}] not present in this version")
else:
    start = time.monotonic()
    dropped = host_environment.sanitize()
    print(f"  [{sys.argv[1]}] {time.monotonic() - start:.2f}s, folders dropped: {len(dropped)}")
    if hasattr(host_environment, "with_windows_bridge"):
        import shutil

        start = time.monotonic()
        path = host_environment.with_windows_bridge({"PATH": ""})["PATH"]
        names = ("cmd.exe", "powershell.exe", "explorer.exe")
        found = [name for name in names if path and shutil.which(name, path=path)]
        print(f"  [{sys.argv[1]}] browser child check {time.monotonic() - start:.2f}s")
        print(f"  [{sys.argv[1]}] folders given back: {path or 'none'}")
        print(f"  [{sys.argv[1]}] found there: {', '.join(found) or 'none'}")
PY
done
exit 0
