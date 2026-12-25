#!/usr/bin/env bash
# Serve Studio for one test project and keep its link in a log. usage: web.sh PROJECT LOG
export PATH=$HOME/.local/bin:$PATH
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
cd "$1"
exec script -qfc "oc-box web --project '$1' --no-open" "$2"
