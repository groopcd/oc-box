#!/usr/bin/env bash
# This workflow branch only runs unmodified fixtures on a disposable VM.
set -euo pipefail
root=$(mktemp -d /tmp/ocb.XXXXXXXX)
candidate=$GITHUB_WORKSPACE/candidate
python=$RUNNER_TEMP/fixture-python/bin/python
v2=$RUNNER_TEMP/native-v2/node_modules/@opencode/cli-linux-x64/bin/opencode
v1=$RUNNER_TEMP/native-v1/node_modules/opencode-linux-x64/bin/opencode
log=$RUNNER_TEMP/fixture-private.log
test "$EUID" != 0
test -S "$XDG_RUNTIME_DIR/bus"
test "$(podman --remote=false info --format '{{.Host.Security.Rootless}}')" = true
test "$(git -C "$candidate" rev-parse HEAD)" = "$CANDIDATE_COMMIT"
test -z "$(git -C "$candidate" status --porcelain)"
test "$("$v2" --version)" = 'opencode v2.2.6'
common=(--distro debian --work-dir "$root" --opencode-v2 "$v2")
case "$HOST_CHECK" in
  history|snapshot|stop-cancel)
    extra=()
    if [[ "$HOST_CHECK" != history ]]; then extra+=(--history-recovery-case "$HOST_CHECK"); fi
    command=("$python" -I -B "$GITHUB_WORKSPACE/tools/test_session_sync_podman.py"
      --source "$candidate" --expect-commit "$CANDIDATE_COMMIT" "${common[@]}" "${extra[@]}")
    ;;
  vault)
    command=("$python" -B "$candidate/tools/test_global_vault_podman.py" "${common[@]}")
    ;;
  lifecycle)
    test "$("$v1" --version)" = '1.19.5'
    command=("$python" -B "$candidate/tools/test_v2_podman.py" "${common[@]}" --opencode-v1 "$v1")
    ;;
  *) exit 2 ;;
esac
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
export PYTHONPATH="$candidate/src"
cd "$candidate"
result=0
"${command[@]}" > "$log" 2>&1 || result=$?
"$python" -B - "$root" "$log" "$HOST_CHECK" "$CANDIDATE_COMMIT" "$result" <<'PY'
import json
from pathlib import Path
import re
import sys

root, log, check, commit, rc = sys.argv[1:]
assert re.fullmatch(r"[0-9a-f]{40}", commit)
assert check in ("history", "snapshot", "stop-cancel", "vault", "lifecycle")
summary = {"candidate": commit, "fixture": check, "native_v2": "2.2.6", "exit": int(rc)}
report_name = "history-result.json" if check in ("history", "snapshot", "stop-cancel") else "result.json"
reports = list(Path(root).glob(f"*/{report_name}"))
if len(reports) == 1:
    report = json.loads(reports[0].read_bytes())
    checks = report.get("checks")
    if isinstance(checks, (list, dict)):
        summary["reported_check_count"] = len(checks)
    for key in ("status", "outcome", "reason", "failure", "category"):
        value = report.get(key)
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9-]{1,80}", value):
            summary[key] = value
categories = re.findall(r"category=([A-Za-z0-9-]{1,80})\b", Path(log).read_text(errors="replace"))
summary["fixed_categories"] = sorted(set(categories))
print(json.dumps(summary, sort_keys=True))
PY
exit "$result"
