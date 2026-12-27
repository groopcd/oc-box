#!/bin/sh
# GPL-3.0-or-later. Public bootstrap: no sudo, tokens, global Git config, or hooks.
set -eu

# A project folder is writable from inside its container. Before looking up any
# program, drop PATH entries that are relative or lead into one. Only shell
# builtins, and readlink by its full path, may be used here.

# Remember a project folder, unless it is a system folder or holds home.
add_project() {
    case $1 in
        ''|/|/bin|/sbin|/etc|/opt|/var|/usr|/usr/bin|/usr/sbin|/usr/local|/usr/local/bin)
            return ;;
    esac
    case $home/ in "$1"/*) return ;; esac
    projects="$projects$1$newline"
}

# Whether reading a path passes through a project, following one link at a time.
into_project() {
    case $1 in
        /*) rest=${1#/} ;;
        *) return 0 ;;
    esac
    at=
    links=0
    while [ -n "$rest" ]; do
        part=${rest%%/*}
        case $rest in
            */*) rest=${rest#*/} ;;
            *) rest= ;;
        esac
        case $part in
            ''|.) continue ;;
            ..) at=${at%/*}; continue ;;
        esac
        at=$at/$part
        case $projects in *"$newline$at$newline"*) return 0 ;; esac
        if [ -e "$at/.oc-box-id" ]; then
            case $home/ in "$at"/*) ;; *) return 0 ;; esac
        fi
        if [ -L "$at" ] && [ -n "$readlink" ]; then
            links=$((links + 1))
            [ "$links" -le 40 ] || return 0
            link=$("$readlink" "$at") || return 0
            case $link in
                /*) rest=${link#/}${rest:+/$rest}; at= ;;
                *) rest=$link${rest:+/$rest}; at=${at%/*} ;;
            esac
        fi
    done
    return 1
}

safe_path() {
    newline='
'
    readlink=
    for candidate in /usr/bin/readlink /bin/readlink /run/current-system/sw/bin/readlink; do
        if [ -x "$candidate" ]; then
            readlink=$candidate
            break
        fi
    done
    home=$(CDPATH= cd -P -- "$HOME" 2>/dev/null && pwd -P) || home=$HOME
    projects=$newline
    current=$(pwd -P 2>/dev/null) || current=
    folder=$current
    while [ -n "$folder" ]; do
        if [ -e "$folder/.git" ] || [ -e "$folder/.oc-box-id" ]; then
            add_project "$folder"
        fi
        folder=${folder%/*}
    done
    # Registered projects, as oc-box writes them.
    unread=false
    # The registry is found through this setting, so judge it before reading it.
    if [ -n "${XDG_STATE_HOME+yes}" ] && into_project "$XDG_STATE_HOME"; then
        unset XDG_STATE_HOME
    fi
    state=${OC_BOX_STATE_HOME:-"${XDG_STATE_HOME-"$HOME/.local/state"}/oc-box"}
    case $state in
        '~') state=$HOME ;;
        '~/'*) state=$HOME/${state#??} ;;
        '~'*) unread=true ;;
    esac
    if [ -e "$state/workspaces" ] && [ ! -r "$state/workspaces" ]; then
        unread=true
    fi
    for record in "$state"/workspaces/*/workspace.json; do
        [ -e "$record" ] || continue
        found=false
        if [ -f "$record" ] && [ -r "$record" ]; then
            while IFS= read -r line || [ -n "$line" ]; do
                case $line in
                    '  "project": "'*)
                        line=${line#'  "project": "'}
                        line=${line%,}
                        case $line in
                            *\\*) ;; # JSON escapes, which are not decoded here
                            *) add_project "${line%\"}"; found=true ;;
                        esac
                        break ;;
                esac
            done < "$record"
        fi
        [ "$found" = true ] || unread=true
    done
    # Settings are judged against marked and registered folders only, so that a
    # broad current folder such as /tmp is not taken for a project.
    known=$projects
    add_project "$current"
    # With a project unknown, no folder of the user's can be trusted.
    if [ "$unread" = true ]; then
        PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin
        if [ -t 2 ]; then
            printf '%s\n' 'oc-box: cannot read every workspace registration; searching only system folders.' >&2
        fi
    fi
    kept=
    ignored=
    saved_ifs=$IFS
    set -f
    IFS=:
    for entry in $PATH; do
        unsafe=false
        if into_project "$entry"; then
            unsafe=true
        else
            for tool in id env rm mktemp python3 git; do
                if [ -L "$entry/$tool" ] && into_project "$entry/$tool"; then
                    unsafe=true
                fi
            done
        fi
        if [ "$unsafe" = true ]; then
            ignored="$ignored ${entry:-.}"
        else
            kept="$kept${kept:+:}$entry"
        fi
    done
    IFS=$saved_ifs
    set +f
    PATH=${kept:-/usr/bin:/bin}
    export PATH
    # An unknown or unmarked project could hold these; none of them is used.
    unset TMPDIR TEMP TMP
    # A folder setting that is not absolute or is inside a project: use the default.
    projects=$known
    for name in XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR; do
        eval "present=\${$name+yes} value=\${$name-}"
        if [ -n "$present" ] && into_project "$value"; then
            unset "$name"
        fi
    done
    if [ -n "$ignored" ] && [ -t 2 ]; then
        printf 'oc-box: ignoring PATH folders that are relative or lead into a project:%s\n' "$ignored" >&2
    fi
}

main() {
    case ${HOME-} in
        /*) ;;
        *) printf '%s\n' 'HOME must be an absolute path.' >&2; exit 1 ;;
    esac
    safe_path
    # Version managers' shims pick a program from files in the working folder,
    # which can be a project's. Nothing is run from there.
    cd /
    channel=
    selected_channel=
    with_vault=true
    selected_vault=
    with_tui=true
    selected_tui=
    explicit_tui=false
    with_studio=true
    selected_studio=
    explicit_studio=false
    for argument in "$@"; do
        case "$argument" in
            --stable|--devel)
                if [ -n "$selected_channel" ] && [ "$selected_channel" != "$argument" ]; then
                    printf '%s\n' '--stable and --devel are mutually exclusive.' >&2
                    exit 2
                fi
                selected_channel=$argument
                channel=${argument#--}
                ;;
            --with-vault|--no-vault)
                if [ -n "$selected_vault" ] && [ "$selected_vault" != "$argument" ]; then
                    printf '%s\n' '--with-vault and --no-vault are mutually exclusive.' >&2
                    exit 2
                fi
                selected_vault=$argument
                if [ "$argument" = --with-vault ]; then with_vault=true; else with_vault=false; fi
                ;;
            --with-tui|--no-tui)
                if [ -n "$selected_tui" ] && [ "$selected_tui" != "$argument" ]; then
                    printf '%s\n' '--with-tui and --no-tui are mutually exclusive.' >&2
                    exit 2
                fi
                selected_tui=$argument
                if [ "$argument" = --with-tui ]; then
                    with_tui=true
                    explicit_tui=true
                else
                    with_tui=false
                    explicit_tui=false
                fi
                ;;
            --with-studio|--no-studio)
                if [ -n "$selected_studio" ] && [ "$selected_studio" != "$argument" ]; then
                    printf '%s\n' '--with-studio and --no-studio are mutually exclusive.' >&2
                    exit 2
                fi
                selected_studio=$argument
                explicit_studio=true
                if [ "$argument" = --with-studio ]; then with_studio=true; else with_studio=false; fi
                ;;
            *)
                printf '%s\n' 'Usage: sh install.sh [--stable|--devel] [--with-vault|--no-vault] [--with-tui|--no-tui] [--with-studio|--no-studio]' >&2
                exit 2
                ;;
        esac
    done
    if [ "$(id -u)" = 0 ]; then
        printf '%s\n' 'Run the oc-box installer as your regular host user, without sudo.' >&2
        exit 1
    fi
    config_home=${XDG_CONFIG_HOME-$HOME/.config}
    for tool in python3 git mktemp; do
        command -v "$tool" >/dev/null 2>&1 || { printf 'Required command is missing: %s\n' "$tool" >&2; exit 1; }
    done
    base=/tmp
    if [ -d "$home/.cache" ] && [ -w "$home/.cache" ] && ! into_project "$home/.cache"; then
        base=$home/.cache
    fi
    work=$(mktemp -d "$base/oc-box-install.XXXXXXXX")
    trap 'cd / && rm -rf -- "$work"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    cd "$work"
    env -i PATH="$PATH" HOME="$HOME" PYTHONNOUSERSITE=1 \
        python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else "Python 3.10+ is required")'
    # There is no trusted downloaded helper yet. Keep discovery stdlib-only,
    # anonymous, bounded and consistent with the installer's channel grammar.
    selection=$(env -i PATH="$PATH" HOME="$work" TMPDIR="$work" PYTHONNOUSERSITE=1 \
        python3 -I - "$channel" "$config_home/oc-box/config.json" <<'PY'
from http.client import HTTPException, IncompleteRead, RemoteDisconnected
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib import error, request
import zlib

ENDPOINT = "https://api.github.com/repos/groopcd/oc-box/releases"
UPSTREAM = "https://github.com/groopcd/oc-box.git"
NUMBER = r"(0|[1-9][0-9]*)"
FINAL = re.compile(r"v" + NUMBER + r"\." + NUMBER + r"\." + NUMBER)
DEVEL = re.compile(FINAL.pattern + r"\.dev0")
LIMIT = 4 * 1024 * 1024
PAGE_SIZE = 30
MAX_PAGES = 10
TRANSIENT = (
    IncompleteRead,
    RemoteDisconnected,
    TimeoutError,
    ConnectionResetError,
    BrokenPipeError,
)


class Refusal(Exception):
    pass


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Refusal("Release discovery refused an unexpected redirect.")


def selected_channel(requested, filename):
    target = Path(filename)
    if target.is_symlink():
        raise Refusal("The oc-box config must not be a symlink; nothing was installed.")
    try:
        if target.exists():
            with target.open("rb") as stream:
                body = stream.read(1024 * 1024 + 1)
            if len(body) > 1024 * 1024:
                raise ValueError()
            settings = json.loads(body)
        else:
            settings = {}
        if not isinstance(settings, dict):
            raise ValueError()
        saved = settings.get("update_channel", "stable")
        if not isinstance(saved, str) or saved not in ("stable", "devel"):
            raise ValueError()
    except (OSError, ValueError):
        raise Refusal("Cannot validate oc-box channel preferences; nothing was installed.") from None
    return requested or saved


def read_bounded_body(response):
    headers = getattr(response, "headers", None)
    encoding = ""
    if headers is not None:
        if hasattr(headers, "get_all"):
            values = headers.get_all("Content-Encoding") or []
            if len(values) > 1:
                raise Refusal("Public release discovery failed; nothing was installed.")
            encoding = (values[0] if values else "").strip().lower()
        elif hasattr(headers, "get"):
            encoding = (headers.get("Content-Encoding") or "").strip().lower()
    if encoding in ("", "identity"):
        body = response.read(LIMIT + 1)
        if len(body) > LIMIT:
            raise Refusal("Release discovery exceeded its response limit.")
        return body
    if encoding != "gzip":
        raise Refusal("Public release discovery failed; nothing was installed.")
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    chunks = []
    wire_bytes = 0
    out_bytes = 0
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        wire_bytes += len(chunk)
        if wire_bytes > LIMIT:
            raise Refusal("Release discovery exceeded its response limit.")
        buf = chunk
        while buf:
            remaining = (LIMIT + 1) - out_bytes
            piece = decompressor.decompress(buf, remaining)
            out_bytes += len(piece)
            if out_bytes > LIMIT:
                raise Refusal("Release discovery exceeded its response limit.")
            if piece:
                chunks.append(piece)
            buf = decompressor.unconsumed_tail
            if buf and out_bytes >= LIMIT:
                raise Refusal("Release discovery exceeded its response limit.")
    tail = decompressor.flush()
    out_bytes += len(tail)
    if out_bytes > LIMIT:
        raise Refusal("Release discovery exceeded its response limit.")
    if tail:
        chunks.append(tail)
    if not decompressor.eof or decompressor.unused_data:
        raise Refusal("Public release discovery failed; nothing was installed.")
    return b"".join(chunks)


def is_transient(exc):
    if isinstance(exc, error.HTTPError):
        return False
    if isinstance(exc, TRANSIENT):
        return True
    if isinstance(exc, error.URLError) and isinstance(exc.reason, TRANSIENT):
        return True
    return False


def fetch(url):
    headers = {
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "User-Agent": "oc-box-install",
    }
    for attempt in range(2):
        try:
            opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
            with opener.open(
                request.Request(url, headers=headers),
                timeout=15,
            ) as response:
                body = read_bounded_body(response)
            return json.loads(body)
        except Refusal:
            raise
        except (OSError, ValueError, HTTPException, zlib.error) as exc:
            if attempt == 0 and is_transient(exc):
                time.sleep(0.3)
                continue
            raise


def discover_devel_from_tags():
    try:
        with tempfile.TemporaryDirectory(prefix="oc-box-tags-") as isolated:
            isolated_path = Path(isolated)
            work = isolated_path / "work"
            work.mkdir(mode=0o700)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(isolated_path),
                "XDG_CONFIG_HOME": str(isolated_path / "config"),
                "GIT_CEILING_DIRECTORIES": str(isolated_path),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_ASKPASS": "/bin/false",
                "LANG": "C.UTF-8",
            }
            result = subprocess.run(
                [
                    "git",
                    "-c",
                    "credential.helper=",
                    "-c",
                    "core.hooksPath=" + os.devnull,
                    "-c",
                    "http.followRedirects=false",
                    "-c",
                    "protocol.allow=never",
                    "-c",
                    "protocol.https.allow=always",
                    "ls-remote",
                    "--tags",
                    "--refs",
                    UPSTREAM,
                ],
                cwd=str(work),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    candidates = []
    prefix = "refs/tags/"
    for line in result.stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2 or not parts[1].startswith(prefix):
            continue
        tag = parts[1][len(prefix) :]
        match = DEVEL.fullmatch(tag)
        if match:
            candidates.append((tuple(map(int, match.groups())), tag))
    candidates.sort(key=lambda item: item[0], reverse=True)
    for _, tag in candidates[:5]:
        try:
            record = fetch(ENDPOINT + "/tags/" + tag)
        except (Refusal, OSError, ValueError, HTTPException, zlib.error):
            continue
        if (
            isinstance(record, dict)
            and record.get("draft") is False
            and record.get("prerelease") is True
            and record.get("tag_name") == tag
        ):
            return tag[1:]
    return None


def discover(channel):
    if channel == "stable":
        record = fetch(ENDPOINT + "/latest")
        if (
            not isinstance(record, dict)
            or record.get("draft") is not False
            or record.get("prerelease") is not False
            or not isinstance(record.get("tag_name"), str)
            or not FINAL.fullmatch(record["tag_name"])
        ):
            raise Refusal("GitHub did not return a published stable oc-box release.")
        return record["tag_name"][1:]
    selected = None
    exhausted = False
    for page in range(1, MAX_PAGES + 1):
        records = fetch(ENDPOINT + f"?per_page={PAGE_SIZE}&page={page}")
        if not isinstance(records, list) or len(records) > PAGE_SIZE:
            raise Refusal("Unexpected GitHub release response.")
        for record in records:
            if not isinstance(record, dict):
                raise Refusal("Unexpected GitHub release response.")
            tag = record.get("tag_name")
            match = DEVEL.fullmatch(tag) if isinstance(tag, str) else None
            if (
                record.get("draft") is False
                and record.get("prerelease") is True
                and match
            ):
                ordering = tuple(map(int, match.groups()))
                if selected is None or ordering > selected[0]:
                    selected = (ordering, tag[1:])
        if selected is not None:
            return selected[1]
        if len(records) < PAGE_SIZE:
            exhausted = True
            break
    if not exhausted:
        fallback = discover_devel_from_tags()
        if fallback is not None:
            return fallback
    raise Refusal("No published development oc-box release was found.")


try:
    channel = selected_channel(sys.argv[1], sys.argv[2])
    print(channel + " " + discover(channel))
except Refusal as exc:
    sys.exit(str(exc))
except (OSError, ValueError, HTTPException, zlib.error):
    sys.exit("Public release discovery failed; nothing was installed.")
PY
    )
    channel=${selection%% *}
    version=${selection#* }
    case "$channel" in
        stable) branch=master ;;
        devel) branch=devel ;;
    esac
    tag=v$version
    upstream=https://github.com/groopcd/oc-box.git
    public_git() {
        env -i PATH="$PATH" HOME="$work" XDG_CONFIG_HOME="$work/config" \
            GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
            GIT_ASKPASS=/bin/false LANG=C.UTF-8 \
            git -c credential.helper= -c core.hooksPath=/dev/null \
            -c http.followRedirects=false \
            -c protocol.allow=never -c protocol.https.allow=always "$@"
    }
    printf 'Downloading published oc-box %s (%s)...\n' "$tag" "$branch"
    public_git clone --quiet --single-branch --no-tags --branch "$branch" \
        "$upstream" "$work/source"
    public_git -C "$work/source" fetch --quiet --no-tags "$upstream" \
        "refs/tags/$tag:refs/tags/$tag"
    commit=$(public_git -C "$work/source" rev-parse --verify "refs/tags/$tag^{commit}")
    case "$commit" in
        ''|*[!0123456789abcdef]*)
            printf '%s\n' 'Downloaded release commit ID is invalid; nothing was installed.' >&2
            exit 1
            ;;
    esac
    if [ "${#commit}" -ne 40 ]; then
        printf '%s\n' 'Downloaded release commit ID is invalid; nothing was installed.' >&2
        exit 1
    fi
    if ! public_git -C "$work/source" merge-base --is-ancestor \
        "$commit" "refs/remotes/origin/$branch"; then
        printf 'Published release %s is not on the required %s branch; nothing was installed.\n' "$tag" "$branch" >&2
        exit 1
    fi
    public_git -C "$work/source" checkout --quiet --detach "$commit"
    # Features belong to the verified release, not its update channel.
    # Inspect parser literals without importing or executing installer code.
    installer_caps=$(
        env -i PATH="$PATH" HOME="$work" PYTHONNOUSERSITE=1 \
            python3 -I - "$work/source" "$with_tui" "$explicit_tui" "$with_vault" "$with_studio" "$explicit_studio" <<'PY'
import ast
from pathlib import Path
import sys

source = Path(sys.argv[1])
with_tui, explicit_tui, with_vault, with_studio, explicit_studio = sys.argv[2:7]
implementation = source / "src/oc_box/install.py"
if not implementation.exists():
    implementation = source / "install.py"
try:
    if implementation.is_symlink() or not implementation.is_file():
        raise OSError()
    raw = implementation.read_bytes()
    if len(raw) > 1024 * 1024:
        raise OSError()
    tree = ast.parse(raw.decode("utf-8"))
except (OSError, SyntaxError, UnicodeError):
    sys.exit("Cannot inspect the selected release installer; nothing was installed.")
options = {
    node.value
    for node in ast.walk(tree)
    if isinstance(node, ast.Constant) and isinstance(node.value, str)
}
if explicit_tui == "true" and "--with-tui" not in options:
    sys.exit(
        "The selected release installer does not support --with-tui; "
        "nothing was installed."
    )
if explicit_studio == "true" and with_studio == "true" and "--with-studio" not in options:
    sys.exit(
        "The selected release installer does not support --with-studio; "
        "nothing was installed."
    )
if explicit_studio == "true" and with_studio == "false" and "--no-studio" not in options:
    sys.exit(
        "The selected release installer does not support --no-studio; "
        "nothing was installed."
    )
proof = "commit" if "--verified-release-commit" in options else "legacy"
if with_vault == "true":
    vault_flag = "--with-vault"
elif "--no-vault" in options:
    vault_flag = "--no-vault"
else:
    vault_flag = "none"
if with_tui == "true" and "--with-tui" in options:
    tui_flag = "--with-tui"
elif with_tui == "false" and "--no-tui" in options:
    tui_flag = "--no-tui"
else:
    tui_flag = "none"
if with_studio == "true" and "--with-studio" in options:
    studio_flag = "--with-studio"
elif with_studio == "false" and "--no-studio" in options:
    studio_flag = "--no-studio"
else:
    studio_flag = "none"
print(proof, vault_flag, tui_flag, studio_flag)
PY
    )
    old_ifs=$IFS
    IFS=' '
    set -- $installer_caps
    IFS=$old_ifs
    if [ "$#" -ne 4 ]; then
        printf '%s\n' 'Cannot inspect the selected release installer; nothing was installed.' >&2
        exit 1
    fi
    installer_proof=$1
    vault_flag=$2
    tui_flag=$3
    studio_flag=$4
    set -- "--$channel" --release-version "$version"
    if [ "$installer_proof" = commit ]; then
        set -- "$@" --verified-release-commit "$commit"
    fi
    if [ "$vault_flag" != none ]; then set -- "$@" "$vault_flag"; fi
    if [ "$tui_flag" != none ]; then set -- "$@" "$tui_flag"; fi
    if [ "$studio_flag" != none ]; then set -- "$@" "$studio_flag"; fi
    set -- python3 -B "$work/source/install.py" "$@"
    if [ "$installer_proof" = commit ]; then
        # Fresh-install validation needs the actual state selectors. Older
        # installers retain their original environment and cannot enroll.
        xdg_state=${XDG_STATE_HOME-"$HOME/.local/state"}
        set -- "XDG_DATA_HOME=${XDG_DATA_HOME-"$HOME/.local/share"}" \
            "XDG_STATE_HOME=$xdg_state" "XDG_CACHE_HOME=${XDG_CACHE_HOME-"$HOME/.cache"}" \
            "OC_BOX_STATE_HOME=${OC_BOX_STATE_HOME-"$xdg_state/oc-box"}" "$@"
    fi
    env -i PATH="$PATH" HOME="$HOME" LANG=C.UTF-8 PYTHONNOUSERSITE=1 \
        XDG_CONFIG_HOME="$config_home" \
        GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        "$@"
}

# Keep actions in main so a truncated pipeline does not execute a partial script.
main "$@"
