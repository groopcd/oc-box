#!/usr/bin/env bash
# Start the native TUI for one test project. usage: tui.sh PROJECT
export PATH=$HOME/.local/bin:$PATH
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
env | grep -E '^(WT_SESSION|KONSOLE_VERSION|DISPLAY|WAYLAND_DISPLAY|XDG_RUNTIME_DIR)=' |
  sed -E 's/^(WT_SESSION)=.*/\1=set/' >"$HOME/tui-env.txt"
cd "$1"
oc-box start --project "$1" --no-vault
echo "oc-box exited with $?"
sleep 900
