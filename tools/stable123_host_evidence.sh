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
    runner="$RUNNER_TEMP/source-pinned-history-runner.py"
    cp "$candidate/tools/test_session_sync_podman.py" "$runner"
    command=("$python" -I -B "$GITHUB_WORKSPACE/tools/stable123_history_diagnostic.py" "$runner"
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
    for key in ("status", "outcome", "stage", "reason", "failure", "category", "primary_category"):
        value = report.get(key)
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9-]{1,80}", value):
            summary[key] = value
    frame = re.compile(r"[A-Za-z0-9_.-]{1,80}\.py:(?:<[a-z]{1,12}>|[A-Za-z_][A-Za-z0-9_]{0,63}):[0-9]{1,6}")
    trace = report.get("failure_trace")
    if isinstance(trace, list):
        summary["failure_locations"] = [
            name for error in trace[:4] if isinstance(error, dict)
            for name in error.get("frames", [])[:6]
            if isinstance(name, str) and frame.fullmatch(name)
        ]
    exits = report.get("launcher_exit_codes")
    if isinstance(exits, list) and all(type(value) is int for value in exits[:12]):
        summary["launcher_exits"] = exits[:12]
text = Path(log).read_text(errors="replace")
categories = re.findall(r"(?<![A-Za-z0-9_])category=([A-Za-z0-9-]{1,80})\b", text)
summary["fixed_categories"] = sorted(set(categories))
archive = re.findall(r"^host-archive-refusal category=([a-z-]+) mutated=(true|false) cleanup_failed=(true|false)$", text, re.MULTILINE)
if archive:
    summary["direct_archive_refusals"] = archive[-4:]
identity_checks = re.findall(r"^host-archive-identity-check step=([a-z-]+) line=(\d{1,5})$", text, re.MULTILINE)
if identity_checks:
    summary["direct_archive_identity_checks"] = identity_checks[-4:]
warnings = re.findall(r"^host-recovery-warning ([01]{6})$", text, re.MULTILINE)
if warnings:
    summary["recovery_warning"] = dict(zip(("concise", "persisted", "interrupted", "background_incomplete", "legacy_nonzero", "ordinary_success"), (code == "1" for code in warnings[-1])))
oracles = re.findall(r"^host-recovery-oracle ([01]{6})$", text, re.MULTILINE)
if oracles:
    summary["recovery_oracle"] = [dict(zip(("timeout", "eligible", "cancelled_pairs", "not_interrupted", "minimum_elapsed", "owner_closed"), (code == "1" for code in row))) for row in oracles[-2:]]
vault_failure = re.search(r"^global-vault fixture: FAILED phase=first-global-owning-launch stage=([a-z0-9-]+) class=([A-Za-z0-9]+) program=([A-Za-z0-9-]+) exit_code=(-?\d+|None) stderr_category=([a-z0-9-]+)", text, re.MULTILINE)
if vault_failure:
    summary["vault_first_launch"] = dict(zip(("stage", "class", "program", "exit", "stderr_category"), vault_failure.groups()))
if check == "vault":
    failure_reports = list(Path(root).glob("*/first-launch-failure.json"))
    if len(failure_reports) == 1:
        failure = json.loads(failure_reports[0].read_bytes()).get("error", {})
        if isinstance(failure, dict):
            summary["vault_first_launch"] = {
                key: value for key in ("stage", "error_class", "program", "exit_code", "stderr_category")
                if type(value := failure.get(key)) is int
                or isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", value)
            }
phases = re.findall(r"(?:session-history|global-vault) fixture: ([A-Za-z0-9-]{1,80})$", text, re.MULTILINE)
if phases:
    summary["last_public_phase"] = phases[-1]
if int(rc) != 0 and not summary.get("failure_locations"):
    frames = re.findall(r'  File "[^"\n]*/([A-Za-z0-9_.-]{1,80}\.py)", line ([0-9]{1,6}), in ([A-Za-z_<>][A-Za-z0-9_<>]{0,63})', text)
    summary["failure_locations"] = [f"{name}:{function}:{line}" for name, line, function in frames[-8:]]
print(json.dumps(summary, sort_keys=True))
PY
exit "$result"
