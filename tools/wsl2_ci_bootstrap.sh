#!/usr/bin/env bash
# Bootstrap and probe helper executed inside the dedicated WSL2 Ubuntu 24.04 distro
# on GitHub Actions windows-2025 runners.
#
# Subcommands:
#   provision-root         Install systemd, rootless Podman stack, and unprivileged user
#   enable-linger          Verify systemd PID 1, enable user linger, and check cgroups
#   probe-podman <report>  Verify rootless Podman + container run as unprivileged user
set -euo pipefail

WSL_USER="${OC_BOX_WSL_USER:-tester}"

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

cmd_provision_root() {
  [[ "$(id -u)" -eq 0 ]] || die "provision-root must run as root"
  export DEBIAN_FRONTEND=noninteractive

  # Refresh package index and install systemd + oc-box Ubuntu 24.04 prerequisites.
  apt-get update
  apt-get install -y --no-install-recommends \
    age \
    aardvark-dns \
    ca-certificates \
    catatonit \
    conmon \
    crun \
    curl \
    dbus \
    dbus-user-session \
    fuse-overlayfs \
    git \
    iproute2 \
    iptables \
    netavark \
    nodejs \
    npm \
    passt \
    podman \
    poppler-utils \
    procps \
    python3 \
    python3-pip \
    python3-venv \
    slirp4netns \
    systemd \
    systemd-sysv \
    uidmap \
    util-linux

  # Ensure unprivileged user exists with dedicated subordinate UID/GID ranges.
  if ! id "$WSL_USER" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$WSL_USER"
  fi

  if ! grep -q "^${WSL_USER}:" /etc/subuid 2>/dev/null; then
    usermod --add-subuids 200000-265535 --add-subgids 200000-265535 "$WSL_USER"
  fi

  # Verify newuidmap/newgidmap are usable by unprivileged users.
  ls -l /usr/bin/newuidmap /usr/bin/newgidmap
  test -u /usr/bin/newuidmap || chmod u+s /usr/bin/newuidmap
  test -u /usr/bin/newgidmap || chmod u+s /usr/bin/newgidmap

  # Delegate cgroup v2 controllers (cpu, cpuset, io, memory, pids) to user@.service.
  install -d -m 0755 /etc/systemd/system/user@.service.d
  cat > /etc/systemd/system/user@.service.d/delegate.conf <<'EOF'
[Service]
Delegate=cpu cpuset io memory pids
EOF

  # Configure WSL2 to boot with systemd as PID 1 and our unprivileged default user.
  cat > /etc/wsl.conf <<EOF
[boot]
systemd=true

[user]
default=${WSL_USER}
EOF

  printf 'PROVISION_ROOT_OK user=%s uid=%s\n' "$WSL_USER" "$(id -u "$WSL_USER")"
}

cmd_enable_linger() {
  [[ "$(id -u)" -eq 0 ]] || die "enable-linger must run as root"
  test -d /run/systemd/system || die "systemd is not PID 1 after WSL restart"

  # Wait briefly for systemd boot units (degraded is fine in minimal rootfs).
  systemctl is-system-running --wait >/dev/null 2>&1 || true
  local sys_state
  sys_state=$(systemctl is-system-running || true)

  local uid
  uid=$(id -u "$WSL_USER")

  loginctl enable-linger "$WSL_USER"
  systemctl start "user@${uid}.service"

  local i
  for i in $(seq 1 30); do
    if [[ -d "/run/user/${uid}" && -S "/run/user/${uid}/bus" ]]; then
      break
    fi
    sleep 0.5
  done

  test -d "/run/user/${uid}" || die "/run/user/${uid} did not appear"
  test -S "/run/user/${uid}/bus" || die "/run/user/${uid}/bus did not appear"

  local cg_path="/sys/fs/cgroup/user.slice/user-${uid}.slice/user@${uid}.service/cgroup.controllers"
  local controllers="unavailable"
  if [[ -r "$cg_path" ]]; then
    controllers=$(cat "$cg_path")
  fi

  printf 'ENABLE_LINGER_OK systemd=%s uid=%s controllers="%s"\n' \
    "$sys_state" "$uid" "$controllers"
}

cmd_probe_podman() {
  local report_path="${1:-}"
  [[ -n "$report_path" ]] || die "probe-podman requires a report output path"
  [[ "$(id -u)" -ne 0 ]] || die "probe-podman must run as an unprivileged user"

  local uid
  uid=$(id -u)
  export XDG_RUNTIME_DIR="/run/user/${uid}"
  export DBUS_SESSION_BUS_ADDRESS="unix:path=${XDG_RUNTIME_DIR}/bus"

  test -d /run/systemd/system || die "systemd is not PID 1"
  test -d "$XDG_RUNTIME_DIR" || die "XDG_RUNTIME_DIR missing: $XDG_RUNTIME_DIR"

  # Verify subordinate IDs and rootless namespace mapping.
  grep -q "^$(id -un):" /etc/subuid || die "missing /etc/subuid entry"
  grep -q "^$(id -un):" /etc/subgid || die "missing /etc/subgid entry"
  podman unshare id >/dev/null

  # Pull and run a minimal Alpine container as an unprivileged rootless user.
  local container_out
  container_out=$(podman run --rm docker.io/library/alpine:latest /bin/sh -c 'id -u && uname -r')
  printf 'Alpine smoke output:\n%s\n' "$container_out"

  # Verify zero containers remain after --rm.
  local remaining
  remaining=$(podman ps -a --format '{{.ID}}')
  [[ -z "$remaining" ]] || die "leftover containers after smoke: $remaining"

  # Emit a sanitized, fixed-schema JSON report for workflow summary and artifact upload.
  REPORT_PATH="$report_path" python3 -B - <<'PY'
import json
import os
import platform
import subprocess
from pathlib import Path

uid = os.getuid()
cg_file = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/cgroup.controllers")
cg_controllers = cg_file.read_text(encoding="utf-8").strip().split() if cg_file.is_file() else []

info_raw = subprocess.check_output(["podman", "info", "--format", "json"], text=True)
info = json.loads(info_raw)
host = info.get("host", {})
store = info.get("store", {})
sec = host.get("security", {})

os_release = {}
for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
    if "=" in line and not line.startswith("#"):
        k, v = line.split("=", 1)
        os_release[k] = v.strip().strip('"')

report = {
    "phase": "phase-1-wsl2-bootstrap",
    "kernel_release": platform.release(),
    "machine": platform.machine(),
    "distro_id": os_release.get("ID", "unknown"),
    "distro_version": os_release.get("VERSION_ID", "unknown"),
    "systemd_pid1": Path("/run/systemd/system").is_dir(),
    "uid_nonzero": uid != 0,
    "podman_version": info.get("version", {}).get("Version", "unknown"),
    "podman_rootless": bool(sec.get("rootless")),
    "cgroup_version": host.get("cgroupVersion", "unknown"),
    "cgroup_manager": host.get("cgroupManager", "unknown"),
    "podman_cgroup_controllers": host.get("cgroupControllers", []),
    "user_slice_cgroup_controllers": cg_controllers,
    "graph_driver": store.get("graphDriverName", "unknown"),
    "network_backend": host.get("networkBackend", "unknown"),
    "alpine_smoke_passed": True,
    "leftover_containers": 0,
}

out = Path(os.environ["REPORT_PATH"])
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2, sort_keys=True))

assert report["systemd_pid1"], "systemd must be PID 1"
assert report["podman_rootless"], "podman must be rootless"
for required in ("pids", "cpu", "memory"):
    assert required in report["podman_cgroup_controllers"] or required in report["user_slice_cgroup_controllers"], (
        f"missing delegated cgroup controller: {required}"
    )
PY
}

cmd_stage_source() {
  local bundle_path="${1:-}"
  local expected_sha="${2:-}"
  local repo_dest="${3:-}"
  local opencode_dir="${4:-}"
  [[ -n "$bundle_path" && -n "$expected_sha" && -n "$repo_dest" && -n "$opencode_dir" ]] \
    || die "stage-source requires <bundle> <sha> <repo_dest> <opencode_dir>"
  [[ "$(id -u)" -ne 0 ]] || die "stage-source must run as an unprivileged user"
  [[ -f "$bundle_path" ]] || die "bundle missing: $bundle_path"

  rm -rf "$repo_dest" "$opencode_dir"
  mkdir -p "$(dirname "$repo_dest")" "$opencode_dir"

  git clone "$bundle_path" "$repo_dest"
  git -C "$repo_dest" checkout --detach "$expected_sha"
  local actual_sha
  actual_sha=$(git -C "$repo_dest" rev-parse HEAD)
  [[ "$actual_sha" == "$expected_sha" ]] || die "staged SHA mismatch: $actual_sha != $expected_sha"
  [[ -z "$(git -C "$repo_dest" status --porcelain)" ]] || die "staged repo is dirty"

  # Install unmodified OpenCode V1 (1.19.5) and V2 (2.2.6) without npm lifecycle scripts (matches ci.yml).
  npm install --prefix "$opencode_dir/v1" --ignore-scripts --no-audit --no-fund opencode-ai@1.19.5
  mkdir -p "$opencode_dir/v1/node_modules/.bin"
  ln -sf ../opencode-linux-x64/bin/opencode "$opencode_dir/v1/node_modules/.bin/opencode"
  test -x "$opencode_dir/v1/node_modules/.bin/opencode"

  npm install --prefix "$opencode_dir/v2" --ignore-scripts --no-audit --no-fund @opencode/cli@2.2.6
  mkdir -p "$opencode_dir/v2/node_modules/.bin"
  ln -sf ../@opencode/cli-linux-x64/bin/opencode "$opencode_dir/v2/node_modules/.bin/opencode"
  test -x "$opencode_dir/v2/node_modules/.bin/opencode"

  local v1_ver v2_ver
  v1_ver=$("$opencode_dir/v1/node_modules/.bin/opencode" --version)
  v2_ver=$("$opencode_dir/v2/node_modules/.bin/opencode" --version)
  printf 'STAGE_SOURCE_OK sha=%s opencode_v1=%s opencode_v2=%s\n' "$actual_sha" "$v1_ver" "$v2_ver"
}

subcommand="${1:-}"
shift || true
case "$subcommand" in
  provision-root) cmd_provision_root "$@" ;;
  enable-linger)  cmd_enable_linger "$@" ;;
  probe-podman)   cmd_probe_podman "$@" ;;
  stage-source)   cmd_stage_source "$@" ;;
  *) die "unknown subcommand: ${subcommand:-<none>}" ;;
esac
