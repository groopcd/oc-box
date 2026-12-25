#!/bin/bash
export XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus PATH=$HOME/.local/bin:$PATH
pkill -f "[o]c-box start" ; sleep 8
oc-box stop --project "$HOME/demo" 2>&1 | tail -1
oc-box create --project "$HOME/demo-args" --no-start --capture-preparation --podman-arg=--env=OCBOX_HOSTOPEN_TEST=1 > create-args.log 2>&1
rc=$?
if [ $rc != 0 ]; then
  echo "first create of demo-args failed ($rc):"; oc-box logs --project "$HOME/demo-args" --tail --details | grep -E "failure|rror" | tail -8 | cut -c1-200
  timeout 420 oc-box start --project "$HOME/demo-args" --no-vault --capture-preparation </dev/null > start-args.log 2>&1 &
  for i in $(seq 1 100); do sleep 4; oc-box logs --project "$HOME/demo-args" --tail | grep -q "Checking the installed SDK — success" && break; done
  pkill -f "[o]c-box start"; sleep 8; oc-box stop --project "$HOME/demo-args" 2>&1 | tail -1
fi
oc-box preferences --project "$HOME/demo" --host-file-open on | tail -2
oc-box preferences --project "$HOME/demo-args" --host-file-open on | tail -2
ls demo demo-args | tr '\n' ' '; echo
oc-box logs --project "$HOME/demo-args" --tail | tail -3 | cut -c1-200
