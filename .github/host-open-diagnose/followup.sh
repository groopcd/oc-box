#!/usr/bin/env bash
# Real WSL 2 follow-ups: which program a link from oc-box reaches, and what the
# container check's time limit does. usage: followup.sh install|browser NAME|limit
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export PATH=$HOME/.local/bin:$PATH
here=$HOME/src/oc-box/.github/host-open-diagnose
powershell=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
labels=(before-security-fix devel published)

install_versions() {
  while read -r label ref; do
    [ -n "$label" ] || continue
    python3 -m venv "$HOME/venv-$label"
    case $ref in
      pypi:*) "$HOME/venv-$label/bin/pip" install -q "oc-box==${ref#pypi:}" ;;
      *)
        git -C "$HOME/src/oc-box" worktree add -q --detach "/tmp/src-$label" "$ref"
        "$HOME/venv-$label/bin/pip" install -q "/tmp/src-$label"
        ;;
    esac
    echo "  installed $label: $("$HOME/venv-$label/bin/oc-box" --version 2>&1 | head -1)"
  done <"$here/versions.txt"
}

windows() { "$powershell" -NoProfile -NonInteractive -Command "$1" 2>/dev/null | tr -d '\r'; }

# The link goes through oc-box's own launcher; only process names are printed.
probe() {
  local label=$1 token=ocboxprobe$RANDOM$RANDOM linux win
  timeout 90 "$HOME/venv-$label/bin/python3" - "$token" <<'PY'
import contextlib
import sys

from oc_box import oc_box as box, web_studio_attach

try:
    from oc_box import host_environment

    context = host_environment.sanitized([])
except ImportError:
    context = contextlib.nullcontext()
with context:
    web_studio_attach.open_browser_link("http://127.0.0.1:9/" + sys.argv[1], box)
PY
  sleep 15
  linux=$(pgrep -af "$token" | grep -vE 'pgrep|powershell' | awk '{print $2}' | xargs -rn1 basename | sort -u | paste -sd,)
  win=$(windows "Get-CimInstance Win32_Process | Where-Object { \$_.CommandLine -like '*$token*' -and \$_.Name -ne 'powershell.exe' } | ForEach-Object Name | Sort-Object -Unique" | paste -sd,)
  echo "  [$label] reached Windows: ${win:-nothing} | Linux: ${linux:-nothing}"
  pkill -f "$token" 2>/dev/null
  windows "Stop-Process -Name msedge -Force -ErrorAction SilentlyContinue" >/dev/null
  sleep 3
}

browser_checks() {
  echo "=================== browser: $1"
  echo "  BROWSER=${BROWSER:-unset} WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-unset} WSL_INTEROP=${WSL_INTEROP:+set}"
  echo "  wslview: $(command -v wslview || echo none) | default: $(xdg-settings get default-web-browser 2>/dev/null)"
  python3 -c 'import webbrowser
try:
    print("  plain python picks:", webbrowser.get().name)
except webbrowser.Error:
    print("  plain python picks: nothing")' 2>/dev/null
  # A plain call with the user's whole environment, to compare with oc-box's.
  local token=ocboxplain$RANDOM
  timeout 60 python3 -c "import webbrowser; webbrowser.open('http://127.0.0.1:9/$token')" >/dev/null 2>&1
  sleep 15
  echo "  [plain python] reached Windows: $(windows "Get-CimInstance Win32_Process | Where-Object { \$_.CommandLine -like '*$token*' -and \$_.Name -ne 'powershell.exe' } | ForEach-Object Name | Sort-Object -Unique" | paste -sd, | grep . || echo nothing) | Linux: $(pgrep -af "$token" | grep -vE 'pgrep|powershell' | awk '{print $2}' | xargs -rn1 basename | sort -u | paste -sd, | grep . || echo nothing)"
  pkill -f "$token" 2>/dev/null
  windows "Stop-Process -Name msedge -Force -ErrorAction SilentlyContinue" >/dev/null
  for label in "${labels[@]}"; do probe "$label"; done
}

# One standalone web start: did it print its link, and if not, what did it say?
web_once() {
  local label=$1 path=$2 start outcome
  rm -f "$HOME/web.log"
  cd "$HOME/demo" || return
  start=$(date +%s.%N)
  (sleep 600 | PATH=$path script -qfc "$HOME/venv-$label/bin/oc-box web --project $HOME/demo --no-open --no-vault" "$HOME/web.log") >/dev/null 2>&1 &
  SECONDS=0
  while ((SECONDS < 240)); do
    grep -qE 'manager\.|^oc-box: ' "$HOME/web.log" 2>/dev/null && grep -qE 'manager\.|^oc-box: (Workspace container|Live|Studio|Error|error)' "$HOME/web.log" && break
    pgrep -f '[o]c-box web' >/dev/null || { [ $SECONDS -gt 10 ] && break; }
    sleep 1
  done
  if grep -q 'manager\.' "$HOME/web.log"; then outcome="link"; else
    outcome=$(sed -E 's/#[A-Za-z0-9_-]{20,}/#<removed>/g; s/\x1b\[[0-9;?]*[a-zA-Z]//g' "$HOME/web.log" | tr -d '\r' | grep '^oc-box:' | tail -1 | cut -c1-110)
    outcome=${outcome:-no link, no message}
  fi
  awk -v a="$start" -v b="$(date +%s.%N)" -v l="$label" -v o="$outcome" 'BEGIN { printf "  [%s] %.1fs %s\n", l, b - a, o }'
  pkill -f '[o]c-box web'
  sleep 8
  podman stop --all >/dev/null 2>&1
}

limit_checks() {
  local base=$PATH
  mkdir -p "$HOME/slow-bin" "$HOME/timed-bin"
  printf '#!/bin/sh\ncase "$1 $2" in "container inspect") sleep 2.5 ;; esac\nexec /usr/bin/podman "$@"\n' >"$HOME/slow-bin/podman"
  cat >"$HOME/timed-bin/podman" <<'SH'
#!/bin/sh
case "$1 $2" in
  "container inspect")
    id=$$
    echo "start $id $(date +%s.%N)" >>"$HOME/inspect.log"
    /usr/bin/podman "$@"
    status=$?
    echo "end $id $(date +%s.%N)" >>"$HOME/inspect.log"
    exit $status
    ;;
esac
exec /usr/bin/podman "$@"
SH
  chmod +x "$HOME/slow-bin/podman" "$HOME/timed-bin/podman"
  echo "=================== limit: every 'container inspect' takes an extra 2.5s"
  for label in devel published; do web_once "$label" "$HOME/slow-bin:$base"; done
  echo "=================== limit: old code with the Windows PATH, under load"
  for i in $(seq $(($(nproc) * 3))); do (while :; do :; done) & done
  (while :; do dd if=/dev/zero of="$HOME/load.bin" bs=1M count=512 conv=fsync 2>/dev/null; done) &
  for label in before-security-fix devel; do
    : >"$HOME/inspect.log"
    for i in 1 2 3 4 5 6; do web_once "$label" "$HOME/timed-bin:$base"; done
    awk -v l="$label" '$1=="start"{s[$2]=$3; n++} $1=="end"{d=$3-s[$2]; t[++m]=d; if(d>max)max=d; if(d>2)over++; delete s[$2]} END {killed=0; for(k in s) killed++; printf "  [%s] inspect calls %d, slowest finished %.2fs, finished over 2s: %d, never finished: %d\n", l, n, max, over, killed}' "$HOME/inspect.log"
  done
  kill $(jobs -p) 2>/dev/null
  pkill -f 'dd if=/dev/zero' 2>/dev/null
  rm -f "$HOME/load.bin"
}

fixed_limit_checks() {
  local base=$PATH seconds
  mkdir -p "$HOME/slow-bin"
  for seconds in 2.5 20; do
    printf '#!/bin/sh\ncase "$1 $2" in "container inspect") sleep %s ;; esac\nexec /usr/bin/podman "$@"\n' "$seconds" >"$HOME/slow-bin/podman"
    chmod +x "$HOME/slow-bin/podman"
    echo "=================== limit: every 'container inspect' takes an extra ${seconds}s"
    for label in devel fixed; do web_once "$label" "$HOME/slow-bin:$base"; done
  done
}

# Whether Windows' browser connects back to Studio: without a browser, oc-box web
# closes by itself and says so.
round_trip() {
  local mode=$1 flag=$2 alive said
  windows "Stop-Process -Name msedge -Force -ErrorAction SilentlyContinue" >/dev/null
  rm -f "$HOME/web.log"
  cd "$HOME/demo" || return
  (sleep 900 | script -qfc "$HOME/venv-fixed/bin/oc-box web --project $HOME/demo --no-vault $flag" "$HOME/web.log") >/dev/null 2>&1 &
  SECONDS=0
  while ((SECONDS < 240)); do
    grep -q 'manager\.' "$HOME/web.log" 2>/dev/null && break
    sleep 1
  done
  echo "  [$mode] link printed after ${SECONDS}s"
  sleep 390
  alive=$(pgrep -f '[o]c-box web' >/dev/null && echo yes || echo no)
  said=$(grep -c 'no browser finished connecting' "$HOME/web.log")
  echo "  [$mode] still serving 390s later: $alive | said no browser connected: $said"
  echo "  [$mode] Edge running: $(windows '@(Get-Process msedge -ErrorAction SilentlyContinue).Count') processes"
  pkill -f '[o]c-box web'
  sleep 8
  podman stop --all >/dev/null 2>&1
}

round_trips() {
  echo "=================== round trip: oc-box web opens a browser and it connects"
  round_trip browser-opened ""
  round_trip control-no-open --no-open
}

case $1 in
  fixed-limit) fixed_limit_checks ;;
  round-trip) round_trips ;;
  install) install_versions ;;
  browser) browser_checks "$2" ;;
  limit) limit_checks ;;
esac
exit 0
