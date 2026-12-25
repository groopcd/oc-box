#!/usr/bin/env bash
# Start a real workspace owner, then diagnose the released and previous mount checks.
export PATH=$HOME/.local/bin:$PATH
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
here=$HOME/src/oc-box/.github/host-open-diagnose
cd "$HOME/demo"
(sleep 900 | script -qfc "oc-box web --project $HOME/demo --no-open --no-vault" "$HOME/web.log" >/dev/null 2>&1) &
for _ in $(seq 1 120); do
  grep -q 'manager\.' "$HOME/web.log" 2>/dev/null && break
  sleep 2
done
echo "studio link printed: $(grep -c 'manager\.' "$HOME/web.log")"
echo "--- startup log (link fragments removed)"
sed -E 's/#[A-Za-z0-9_-]{20,}/#<removed>/g; s/\x1b\[[0-9;?]*[a-zA-Z]//g' "$HOME/web.log" | tr -d '\r' | grep -v '^Script ' | tail -12 | cut -c1-200
git -C "$HOME/src/oc-box" worktree add -q --detach /tmp/previous v2.1.429.dev0
for source in "$HOME/src/oc-box" /tmp/previous; do
  echo "=================== $(git -C "$source" describe --tags --always)"
  PYTHONPATH=$source/src timeout 600 "$HOME/oc/bin/python3" -B "$here/diagnose.py" "$HOME/demo" 2>&1
done
echo "=================== podman timing"
TIMEFORMAT='podman ps took %Rs'
for _ in 1 2 3; do time podman ps >/dev/null; done 2>&1
podman --log-level=debug ps 2>&1 | grep -oE 'time="[^"]+" level=[a-z]+ msg="[^"]{0,90}' |
  sed -E 's/^time="[0-9-]+T([0-9:.]+)[^"]*" level=[a-z]+ msg=/\1 /'
echo "=================== host"
podman --version
echo "XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR WSLg=$WAYLAND_DISPLAY"
cut -c1-220 /proc/self/mountinfo
pkill -f '[o]c-box web'
exit 0
