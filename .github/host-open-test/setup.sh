#!/usr/bin/env bash
# Runs inside the disposable test system as the unprivileged user.
# usage: setup.sh SOURCE_DIR
set -euo pipefail
source_dir=$1
here=$(cd "$(dirname "$0")" && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
cd "$HOME"

python3 -m venv "$HOME/oc"
"$HOME/oc/bin/pip" install -q "$source_dir"
npm install --prefix "$HOME/opencode" --ignore-scripts --no-audit --no-fund @opencode/cli@2.6.7 >/dev/null
mkdir -p "$HOME/.local/bin"
ln -sf "$HOME/opencode/node_modules/@opencode/cli-linux-x64/bin/opencode" "$HOME/.local/bin/opencode"
ln -sf "$HOME/oc/bin/oc-box" "$HOME/.local/bin/oc-box"
export PATH=$HOME/.local/bin:$PATH
echo "opencode $(opencode --version)"

# A real desktop already has defaults; a bare WSL distribution does not.
if command -v mousepad >/dev/null; then
  xdg-mime default org.xfce.mousepad.desktop text/plain text/markdown
  xdg-mime default org.xfce.ristretto.desktop image/png
  xdg-mime default netsurf-gtk.desktop text/html
fi

for name in demo demo-args; do
  project=$HOME/$name
  mkdir -p "$project"
  printf '# Proof\n\nTEXT OPENED ON HOST from %s\n' "$name" > "$project/proof.md"
  printf '<!doctype html><title>PAGE OPENED ON HOST</title><article><h1>PAGE OPENED ON HOST</h1><p>from %s</p></article>\n' "$name" > "$project/article.html"
  python3 "$here/make_png.py" "$project/sample.png"
  cp "$here/opencode.json" "$project/opencode.json"
done

"$HOME/oc/bin/python3" "$here/trace.py"

oc-box create --project "$HOME/demo" --no-start
oc-box create --project "$HOME/demo-args" --no-start --podman-arg=--env=OCBOX_HOSTOPEN_TEST=1
oc-box preferences --project "$HOME/demo" --host-file-open on
oc-box preferences --project "$HOME/demo-args" --host-file-open on
echo SETUP_OK
