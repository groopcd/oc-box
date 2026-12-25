#!/usr/bin/env bash
# Measure the host-open mount check inside WSL 2 with a running workspace, with
# the default PATH and with the Windows drive entries removed.
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export PATH=$HOME/.local/bin:$PATH
here=$HOME/src/oc-box/.github/host-open-diagnose
linux_path=$(tr : '\n' <<<"$PATH" | grep -v '^/mnt/' | paste -sd:)
echo "PATH entries: $(tr : '\n' <<<"$PATH" | wc -l), on Windows drives: $(tr : '\n' <<<"$PATH" | grep -c '^/mnt/')"
git -C "$HOME/src/oc-box" worktree add -q --detach /tmp/previous v2.1.429.dev0

measure() {
  echo "=================== PATH: $1"
  export PATH=$2
  bash -c 'TIMEFORMAT="podman ps took %Rs"; for _ in 1 2 3; do time podman ps >/dev/null; done' 2>&1
  cd "$HOME/demo"
  rm -f "$HOME/web.log"
  (sleep 600 | script -qfc "oc-box web --project $HOME/demo --no-open --no-vault" "$HOME/web.log" >/dev/null 2>&1) &
  SECONDS=0
  while ((SECONDS < 300)); do
    grep -qE 'manager\.|^oc-box: ' "$HOME/web.log" 2>/dev/null && break
    sleep 2
  done
  echo "standalone web after ${SECONDS}s, link printed: $(grep -c 'manager\.' "$HOME/web.log")"
  sed -E 's/#[A-Za-z0-9_-]{20,}/#<removed>/g; s/\x1b\[[0-9;?]*[a-zA-Z]//g' "$HOME/web.log" |
    tr -d '\r' | grep '^oc-box' | tail -6 | cut -c1-200
  if ! grep -q 'manager\.' "$HOME/web.log"; then
    oc-box logs --project "$HOME/demo" --tail 2>&1 | tail -8 | cut -c1-200
    name=$(podman ps -a --filter "volume=$HOME/demo" --format '{{.Names}}' | head -1)
    [ -n "$name" ] || name=$(podman ps -a --sort created --format '{{.Names}}' | tail -1)
    for name in $(podman ps -a --format '{{.Names}}'); do
      podman inspect "$name" --format '{{range .Mounts}}{{.Destination}} {{end}}' | grep -q '/demo ' && podman start "$name" >/dev/null
    done
    echo "started the demo container directly for the measurement"
  fi
  for source in "$HOME/src/oc-box" /tmp/previous; do
    echo "--- $(git -C "$source" describe --tags --always)"
    PYTHONPATH=$source/src timeout 600 "$HOME/oc/bin/python3" -B "$here/diagnose.py" "$HOME/demo" 2>&1
  done
  pkill -f '[o]c-box web'
  sleep 10
  podman stop --all >/dev/null 2>&1
}

measure "default, as WSL provides it" "$PATH"
measure "Windows drive entries removed" "$linux_path"
exit 0
