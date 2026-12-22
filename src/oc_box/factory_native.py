"""Read-only Factory review workers on an existing private OpenCode owner."""

import base64
import json
import re
import select
import subprocess
import unicodedata
from contextlib import ExitStack
from urllib.parse import urlencode, urlsplit

if __package__:
    from . import factory_client, factory_test_input, workspace_service
else:
    import factory_client
    import factory_test_input
    import workspace_service


_SESSION = re.compile(r"ses_[0-9a-f]{32}")
_MESSAGE = re.compile(r"msg_[0-9a-f]{32}")
_REVISION = re.compile(r"[A-Za-z0-9][A-Za-z0-9/_.-]{0,127}")
_OBJECT = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
_FILE_PATH = re.compile(
    r"(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.py"
)
_CONTAINER = re.compile(r"[a-f0-9]{64}")
_FILE_PATH_LIMIT = 200
_DIFF_LIMIT = 128 * 1024
_PROMPT_LIMIT = _DIFF_LIMIT + 4096
_RESULT_LIMIT = 64 * 1024
_FINDINGS_LIMIT = 16 * 1024
_HTTP_LIMIT = 2 * 1024 * 1024
_CATALOG_LIMIT = 512
_MODEL_LABEL_LIMIT = 128
_VARIANT_LIMIT = 24
_TIMEOUT = 12
_AGENT = "plan"
_TITLE = "Factory review"
_DENY = [{"action": "*", "resource": "*", "effect": "deny"}]
_MARKER = "oc_box_factory_review"

_ERRORS = {
    "owner": "Factory could not verify the active private workspace owner.",
    "capture": "Factory could not capture a bounded committed Git diff in this workspace.",
    "capture-file": "Factory could not capture a bounded committed Python file in this workspace.",
    "capture-tree": "Factory could not capture a bounded committed Git tree in this workspace.",
    "models": "Factory could not verify the selected native chat models in this workspace.",
    "session": "Factory could not verify a dedicated native review session with deny-all permissions.",
    "submit": "Factory could not verify admission of the native review prompt.",
    "result": "Factory could not verify the native result for this review prompt.",
    "native-failure": "The native review did not finish successfully.",
    "interrupt": "Factory could not verify that the native review stopped without queued input.",
}


class NativeError(ValueError):
    def __init__(self, category, *, uncertain=False):
        self.category = category
        self.uncertain = uncertain
        super().__init__(_ERRORS[category])


# Only fixed helper source travels in argv. Git selectors, workspace path,
# and native control credentials enter through private stdin. No raw diagnostics
# cross the helper boundary; successful capture is verified OIDs and exact bytes.
_GIT_WORKER = (
    f"FILE_PATH = {_FILE_PATH.pattern!r}\n"
    f"FILE_PATH_LIMIT = {_FILE_PATH_LIMIT}\n"
    f"FILE_PROOF_LIMIT = {factory_test_input._FILE_PROOF_LIMIT}\n"
    f"TREE_LISTING_LIMIT = {factory_test_input._LISTING_LIMIT}\n"
    f"TREE_OBJECTS_LIMIT = {factory_test_input._OBJECTS_LIMIT}\n"
    f"TREE_FILE_COUNT = {factory_test_input._FILE_COUNT}\n"
    r"""import json, os, re, selectors, subprocess, sys, time

def git(project, args, limit, data=None):
    cmd = ["/usr/bin/git", "--no-pager", "-C", project,
           "-c", "safe.directory=" + project, "-c", "core.attributesFile=/dev/null",
           "-c", "core.warnAmbiguousRefs=true", "-c", "core.quotePath=true", *args]
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL if data is None else subprocess.PIPE,
                          stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env={
          "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1",
          "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
          "GIT_NO_REPLACE_OBJECTS": "1",
          "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0",
          # Older Git ignores GIT_NO_LAZY_FETCH. Block all transports before
          # a missing promisor object can trigger a fetch or write new objects.
          "GIT_ALLOW_PROTOCOL": "",
    }) as process:
        deadline = time.monotonic() + 8
        out = bytearray()
        sent = 0
        try:
            with selectors.DefaultSelector() as pipes:
                pipes.register(process.stdout, selectors.EVENT_READ)
                pipes.register(process.stderr, selectors.EVENT_READ)
                if data is not None:
                    os.set_blocking(process.stdin.fileno(), False)
                    pipes.register(process.stdin, selectors.EVENT_WRITE)
                while pipes.get_map():
                    ready = pipes.select(max(0, deadline - time.monotonic()))
                    if not ready:
                        raise ValueError
                    for key, _ in ready:
                        if key.fileobj is process.stdin:
                            sent += os.write(key.fd, data[sent:sent + 65536])
                            if sent == len(data):
                                pipes.unregister(key.fd)
                                process.stdin.close()
                            continue
                        chunk = os.read(key.fd, min(65536, limit + 1 - len(out)))
                        if not chunk:
                            pipes.unregister(key.fd)
                        elif key.fileobj is process.stderr:
                            raise ValueError
                        else:
                            out.extend(chunk)
                            if len(out) > limit:
                                raise ValueError
            if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                raise ValueError
            return bytes(out)
        finally:
            if process.poll() is None:
                process.kill()

def scoped(project):
    if not os.path.isabs(project) or os.path.realpath(project) != project:
        return False
    paths = git(project, ["rev-parse", "--path-format=absolute", "--show-toplevel",
                          "--git-dir", "--git-common-dir", "--git-path", "objects"], 16384)
    root, gitdir, common, objects = paths.decode("utf-8").splitlines()
    if root != project or any(os.path.commonpath((project, os.path.realpath(item))) != project
                              for item in (gitdir, common, objects)):
        return False
    # Attributes must come from the committed head. Local or system attribute
    # overrides and external object alternates are outside the captured pair.
    return not any(os.path.lexists(path) for path in (
        os.path.join(common, "info", "attributes"),
        os.path.join(common, "info", "grafts"),
        os.path.join(objects, "info", "alternates"),
    ))

def commit(project, rev):
    oid = git(project, ["rev-parse", "--verify", "--end-of-options", rev + "^{commit}"], 80)
    if not re.fullmatch(rb"(?:[a-f0-9]{40}|[a-f0-9]{64})\n", oid):
        raise ValueError
    return oid[:-1].decode("ascii")

def capture_file(project, base, path):
    if (type(base) is not str or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", base)
        or type(path) is not str or len(path) > FILE_PATH_LIMIT or not re.fullmatch(FILE_PATH, path)
        or not scoped(project) or commit(project, base) != base):
        return
    parts = path.split("/")
    # Resolve each ancestor literally. The host checks the raw object's ID
    # and follows each name itself before using the proposed source.
    expressions = [base]
    expressions.extend(base + ":" + "/".join(parts[:i]) for i in range(len(parts) + 1))
    data = git(project, ["cat-file", "--batch"], FILE_PROOF_LIMIT,
               ("\n".join(expressions) + "\n").encode("ascii"))
    sys.stdout.buffer.write(data)

def capture_tree(project, base):
    if (type(base) is not str or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", base)
        or not scoped(project) or commit(project, base) != base):
        return
    listing = git(project, ["ls-tree", "-r", "-t", "-z", "--full-tree",
                            "--abbrev=" + str(len(base)), base], TREE_LISTING_LIMIT)
    records = listing.split(b"\0")
    if records.pop():
        return
    objects = [base.encode("ascii")]
    for record in records:
        metadata, separator, _ = record.partition(b"\t")
        mode, _, oid = metadata.partition(b" blob ")
        if separator and mode in (b"100644", b"100755") and len(oid) == len(base):
            if not re.fullmatch(rb"[a-f0-9]+", oid) or len(objects) > TREE_FILE_COUNT:
                return
            objects.append(oid)
        elif not separator or not re.fullmatch(rb"040000 tree [a-f0-9]{%d}" % len(base), metadata):
            return
    # No archive-time attributes, smudge filters, pathspecs, index or checkout.
    # The host verifies the raw commit, tree identities and every returned blob.
    data = git(project, ["cat-file", "--batch"], TREE_OBJECTS_LIMIT,
               b"\n".join(objects) + b"\n")
    sys.stdout.buffer.write(objects[0] + b"\0" + len(listing).to_bytes(4, "big"))
    sys.stdout.buffer.write(listing)
    sys.stdout.buffer.write(data)

def main():
    project, base, target, request = json.loads(sys.stdin.buffer.read(8193))
    if request == "file":
        capture_file(project, base, target)
        return
    if request == "tree":
        capture_tree(project, base)
        return
    if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9/_.-]{0,127}", rev)
           for rev in (base, target)) or request != 131072 or not scoped(project):
        return
    commits = [commit(project, rev) for rev in (base, target)]
    diff = git(project, [
        "--attr-source=" + commits[1], "diff", "--patch", "--binary", "--full-index",
        "--no-ext-diff", "--no-textconv", "--no-color", "--no-color-moved", "--no-renames",
        "--no-relative", "--ignore-submodules=none", "--submodule=short",
        "--src-prefix=a/", "--dst-prefix=b/", "--diff-algorithm=myers",
        "--no-indent-heuristic", "--unified=3", "--inter-hunk-context=0", "-O/dev/null", *commits, "--",
    ], request)
    if b"\x00" not in diff:
        diff.decode("utf-8")
        sys.stdout.buffer.write(("\x00".join(commits) + "\x00").encode("ascii") + diff)

try:
    main()
except (OSError, ValueError, subprocess.SubprocessError):
    pass
"""
)

# api_post_stdin handles standard POST envelopes. Use the same private worker
# command for byte-bounded reads and the interrupt route's bare status object.
_HTTP_WORKER = r"""import base64, http.client, json, os, sys

def main():
    os.environ.clear()
    port, password, method, target = json.loads(sys.stdin.buffer.read(8193))
    if (type(port) is not int or not 1 <= port <= 65535 or not target.startswith("/api/")
        or method not in ("GET", "POST") or any(not 32 < ord(c) < 127 for c in target)):
        return
    auth = base64.b64encode(("opencode:" + password).encode("ascii")).decode("ascii")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=7)
    try:
        conn.request(method, target, headers={"Authorization": "Basic " + auth,
            "Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close"})
        response = conn.getresponse()
        if response.status == 404:
            sys.stdout.buffer.write(b"404\n")
            return
        if response.status != 200 or response.getheader("Content-Encoding") not in (None, "identity"):
            return
        limit = 2 * 1024 * 1024
        if response.length is not None and response.length > limit:
            return
        body = response.read(limit + 1)
        if len(body) > limit:
            return
        if target.startswith("/api/model?"):
            # Do not forward provider headers or request settings in the model catalog.
            catalog = json.loads(body)
            models = [{key: item[key] for key in ("providerID", "id", "enabled", "variants")}
                      for item in catalog["data"]]
            for item, original in zip(models, catalog["data"]):
                item["variants"] = [entry["id"] for entry in item["variants"]]
                name = original.get("name")
                if isinstance(name, str) and len(name) <= 256:
                    item["label"] = name
            body = json.dumps({"data": models, "location": catalog["location"]}).encode("utf-8")
        sys.stdout.buffer.write(b"200\n" + body)
    finally:
        conn.close()

try:
    main()
except (OSError, ValueError, http.client.HTTPException, KeyError, TypeError, RecursionError):
    pass
"""


def _fits(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _control_secrets(connection):
    password = connection["password"]
    authorization = base64.b64encode(f"opencode:{password}".encode()).decode("ascii")
    return password, authorization


def _model(value):
    if not _fits(factory_client.MODEL, value):
        raise NativeError("models")
    provider, name = value.split("/", 1)
    model, _, variant = name.partition("#")
    return {"providerID": provider, "id": model, "variant": variant or "default"}


def session_metadata(workspace_id, session_id, model):
    """The versioned, exact marker for a reserved Factory session."""
    return {
        _MARKER: {
            "version": 1,
            "workspace": workspace_id,
            "session": session_id,
            "model": model,
        }
    }


def _prompt_marker(session_id, message_id):
    return {_MARKER: {"version": 1, "session": session_id, "message": message_id}}


class NativeReview:
    def __init__(self, box, path, data):
        self._box = box
        self._path = path
        self._data = data
        self._stack = ExitStack()
        self._attached = None
        self._connection = None
        self._opened = {}
        self._creating = set()
        self._attempted = set()
        self._submitted = {}
        self._interrupted = set()

    def __enter__(self):
        try:
            self._attached = self._stack.enter_context(
                workspace_service._attach_control(
                    self._box, self._path, self._data, create_runtime=False
                )
            )
            self._connection = dict(self._attached.connection)
            endpoint = workspace_service.validate_endpoint(self._connection)
            self._port = urlsplit(endpoint["url"]).port
            self._project = self._box.container_project(self._data)
            self._identity = self._observe()
            # Pin the inspected container separately from the attachment's
            # guarded engine binding.
            self._pinned_data = {**self._data, "container": self._identity[0]}
            info = self._http("/api/info", "owner")
            if (
                info is None
                or info.get("version") != self._connection.get("version")
                or type(info.get("pid")) is not int
                or info["pid"] <= 0
            ):
                raise NativeError("owner")
            self._location_query = urlencode({"location[directory]": self._project})
            location = self._http("/api/location?" + self._location_query, "owner")
            project = location.get("project") if location is not None else None
            if (
                location is None
                or location.get("directory") != self._project
                or type(project) is not dict
                or not isinstance(project.get("id"), str)
                or not project["id"]
            ):
                raise NativeError("owner")
            self._project_id = project["id"]
        except BaseException as exc:
            self.__exit__(None, None, None)
            if isinstance(exc, Exception):
                raise NativeError("owner") from None
            raise
        return self

    def __exit__(self, *exc):
        try:
            return self._stack.__exit__(*exc)
        finally:
            self._attached = self._connection = None

    def _quiet(self):
        poll = select.poll()
        poll.register(self._attached.stream, select.POLLIN | select.POLLRDHUP)
        return not poll.poll(0)

    def _observe(self):
        if self._attached is None or not self._quiet():
            raise NativeError("owner")
        original = self._attached.connection.get("_runtime_container")
        engine = workspace_service._borrowed_device_engine(self._data, original)
        inspected = workspace_service.validate_workspace(
            self._box, self._path, self._data, engine_env=engine
        )
        cid = inspected.get("Id")
        state = inspected["State"]
        started = state.get("StartedAt")
        pid = state.get("Pid")
        if (
            not _fits(_CONTAINER, cid)
            or original not in (None, cid)
            or not isinstance(started, str)
            or not started
            or type(pid) is not int
            or pid <= 0
            or not self._quiet()
        ):
            raise NativeError("owner")
        return cid, started, pid

    def _check(self):
        try:
            if self._observe() == self._identity:
                return
        except Exception:
            pass
        raise NativeError("owner")

    def _worker(self, script, value, category, *, mutation=False, output_limit=None):
        self._check()
        attempted = False
        try:
            command = workspace_service.history_worker_command(
                self._box, self._pinned_data, self._connection, script
            )
            request = json.dumps(value, ensure_ascii=False).encode("utf-8")
            if len(request) > 8192:
                raise NativeError(category)
            attempted = True
            options = {
                "env": command.environment,
                **getattr(command, "engine_spawn_options", {}),
            }
            if output_limit is None:
                reply = subprocess.run(
                    list(command),
                    input=request,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=_TIMEOUT,
                    check=False,
                    **options,
                )
                status, output = reply.returncode, reply.stdout
            else:
                if __package__:
                    from . import history_recovery
                else:
                    import history_recovery

                with subprocess.Popen(
                    list(command),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    **options,
                ) as child:
                    try:
                        output, _ = history_recovery._bounded_exchange(
                            child, request, _TIMEOUT, (output_limit, 0)
                        )
                        status = child.returncode
                    finally:
                        if child.poll() is None:
                            child.kill()
            self._check()
            if status == 0 and output:
                return output
        except Exception:
            pass
        raise NativeError(category, uncertain=mutation and attempted)

    def _http(self, target, category, *, interrupt=False):
        raw = self._worker(
            _HTTP_WORKER,
            (
                self._port,
                self._connection["password"],
                "POST" if interrupt else "GET",
                target,
            ),
            category,
            mutation=interrupt,
        )
        if raw == b"404\n" and not interrupt:
            return None
        try:
            if len(raw) > _HTTP_LIMIT + 4 or not raw.startswith(b"200\n"):
                raise ValueError
            value = json.loads(raw[4:].decode("utf-8"))
            if type(value) is dict:
                return value
        except (ValueError, RecursionError):
            pass
        raise NativeError(category, uncertain=interrupt)

    def _post(self, target, value, category, *, full=False):
        self._check()
        reply = None
        try:
            reply = workspace_service.api_post_stdin(
                self._box,
                self._pinned_data,
                self._connection,
                target,
                value,
                timeout=_TIMEOUT,
                return_data=full,
            )
            self._check()
        except Exception:
            raise NativeError(category, uncertain=True) from None
        if (
            type(reply) is dict
            and reply.get("ok") is True
            and reply.get("status") == 200
            and type(reply.get("data")) is dict
        ):
            return reply["data"]
        raise NativeError(
            category,
            uncertain=type(reply) is not dict or reply.get("dispatched") is not False,
        )

    def capture(self, base, head):
        if not all(_fits(_REVISION, rev) for rev in (base, head)):
            raise NativeError("capture")
        raw = self._worker(
            _GIT_WORKER, (self._project, base, head, _DIFF_LIMIT), "capture"
        )
        try:
            first, second, diff = raw.split(b"\0", 2)
            base, head = first.decode("ascii"), second.decode("ascii")
            if (
                all(_fits(_OBJECT, oid) for oid in (base, head))
                and len(base) == len(head)
                and len(diff) <= _DIFF_LIMIT
                and b"\0" not in diff
            ):
                return base, head, diff.decode("utf-8")
        except (ValueError, UnicodeError):
            pass
        raise NativeError("capture")

    def capture_file(self, base, path) -> str:
        """Return exact UTF-8 bytes as text from one pinned regular Python blob."""
        if (
            not _fits(_OBJECT, base)
            or type(path) is not str
            or len(path) > _FILE_PATH_LIMIT
            or not _FILE_PATH.fullmatch(path)
        ):
            raise NativeError("capture-file")
        try:
            bundle = self._worker(
                _GIT_WORKER,
                (self._project, base, path, "file"),
                "capture-file",
                output_limit=factory_test_input._FILE_PROOF_LIMIT,
            )
            return factory_test_input.read_source(base, path, bundle).decode("utf-8")
        except (UnicodeError, factory_test_input.TestInputError):
            raise NativeError("capture-file") from None

    def capture_test_tree(self, base) -> bytes:
        """Capture a bounded object bundle for exactly the pinned commit."""
        if not _fits(_OBJECT, base):
            raise NativeError("capture-tree")
        bundle = self._worker(
            _GIT_WORKER,
            (self._project, base, None, "tree"),
            "capture-tree",
            output_limit=factory_test_input._BUNDLE_LIMIT,
        )
        try:
            factory_test_input._read_bundle(base, bundle)
        except factory_test_input.TestInputError:
            raise NativeError("capture-tree") from None
        return bundle

    def _model_catalog(self):
        reply = self._http(
            "/api/model?" + self._location_query + "&types=chat", "models"
        )
        if reply is None or reply.get("location") != {"directory": self._project}:
            raise NativeError("models")
        catalog = reply.get("data")
        if type(catalog) is not list:
            raise NativeError("models")
        return catalog

    def models(self):
        """List enabled built-in/native chat choices, without provider settings."""
        hidden = _control_secrets(self._connection)
        catalog = {}
        for item in self._model_catalog():
            if type(item) is not dict or item.get("enabled") is not True:
                continue
            provider, ident = item.get("providerID"), item.get("id")
            variants = item.get("variants")
            if (
                type(provider) is not str
                or "/" in provider
                or type(ident) is not str
                or "#" in ident
                or type(variants) is not list
            ):
                continue
            model = f"{provider}/{ident}"
            if not _fits(factory_client.MODEL, model) or any(
                secret in model for secret in hidden
            ):
                continue
            if model in catalog or len(catalog) >= _CATALOG_LIMIT:
                raise NativeError("models")
            label = item.get("label")
            if (
                type(label) is not str
                or not label.strip()
                or not all(char.isprintable() for char in label)
                or any(secret in label for secret in hidden)
            ):
                label = model
            label = (
                label.strip()
                .encode("utf-8")[:_MODEL_LABEL_LIMIT]
                .decode("utf-8", "ignore")
            )
            catalog[model] = {
                "model": model,
                "label": label,
                "variants": sorted(
                    {
                        variant
                        for variant in variants
                        if type(variant) is str
                        and "#" not in variant
                        and not any(secret in variant for secret in hidden)
                        and _fits(factory_client.MODEL, model + "#" + variant)
                    }
                )[:_VARIANT_LIMIT],
            }
        return [catalog[model] for model in sorted(catalog)]

    def check_models(self, models):
        refs = [_model(value) for value in models]
        catalog = self._model_catalog()
        for ref in refs:
            matches = [
                item
                for item in catalog
                if type(item) is dict
                and item.get("providerID") == ref["providerID"]
                and item.get("id") == ref["id"]
            ]
            if (
                len(matches) != 1
                or matches[0].get("enabled") is not True
                or type(matches[0].get("variants")) is not list
                or (
                    ref["variant"] != "default"
                    and ref["variant"] not in matches[0]["variants"]
                )
            ):
                raise NativeError("models")

    def _session(self, session_id, *, missing=False):
        if not _fits(_SESSION, session_id):
            raise NativeError("session")
        reply = self._http("/api/session/" + session_id, "session")
        if reply is None and missing:
            return None
        info = reply.get("data") if reply is not None else None
        ref = info.get("model") if type(info) is dict else None
        if (
            type(ref) is not dict
            or set(ref) != {"providerID", "id", "variant"}
            or not all(type(value) is str for value in ref.values())
            or _model(ref["providerID"] + "/" + ref["id"] + "#" + ref["variant"]) != ref
            or info.get("id") != session_id
            or info.get("projectID") != self._project_id
            or info.get("location") != {"directory": self._project}
            or info.get("agent") != _AGENT
            or info.get("permissions") != _DENY
            or info.get("metadata")
            != session_metadata(self._data["id"], session_id, ref)
            or info.get("title") != _TITLE
            or any(key in info for key in ("parentID", "fork", "revert"))
        ):
            raise NativeError("session")
        return info

    def ensure_session(self, session_id, model_string):
        ref = _model(model_string)
        if not _fits(_SESSION, session_id) or session_id in self._creating:
            raise NativeError("session")
        if self._session(session_id, missing=True) is not None:
            raise NativeError("session")
        self._creating.add(session_id)
        reply = self._post(
            "/api/session",
            {
                "id": session_id,
                "title": _TITLE,
                "agent": _AGENT,
                "model": ref,
                "location": {"directory": self._project},
                "permissions": [dict(_DENY[0])],
                "metadata": session_metadata(self._data["id"], session_id, ref),
            },
            "session",
            full=True,
        )
        try:
            info = self._session(session_id)
            if reply.get("id") != session_id or info["model"] != ref:
                raise NativeError("session")
        except NativeError:
            raise NativeError("session", uncertain=True) from None
        self._opened[session_id] = ref

    def _messages(self, session_id):
        route = f"/api/session/{session_id}/message?"
        query = "limit=8&order=asc"
        messages = []
        # Native returns a next cursor even on a full transcript shorter than
        # the requested limit. Verify exhaustion, allowing a record added
        # between the first read and the forward read to join the same turn.
        for _ in range(4):
            reply = self._http(route + query, "result")
            page = reply.get("data") if reply else None
            cursor = reply.get("cursor") if reply else None
            if (
                type(page) is not list
                or type(cursor) is not dict
                or set(cursor) != {"previous", "next"}
                or any(
                    type(item) is not dict or type(item.get("id")) is not str
                    for item in page
                )
            ):
                break
            messages.extend(page)
            if len(messages) > 3 or len({item["id"] for item in messages}) != len(
                messages
            ):
                break
            next_page = cursor["next"]
            if next_page is None:
                return messages
            if not page or type(next_page) is not str or not 0 < len(next_page) <= 1024:
                break
            query = urlencode({"cursor": next_page})
        raise NativeError("result")

    def _inbox_empty(self, session_id):
        reply = self._http(f"/api/session/{session_id}/inbox", "result")
        return reply is not None and reply.get("data") == []

    def submit(self, session_id, message_id, text):
        info = self._session(session_id)
        try:
            valid_text = (
                type(text) is str and 0 < len(text.encode("utf-8")) <= _PROMPT_LIMIT
            )
        except UnicodeError:
            valid_text = False
        if (
            not _fits(_MESSAGE, message_id)
            or not valid_text
            or session_id in self._attempted
            or self._opened.get(session_id) != info["model"]
            or self._messages(session_id)
            or not self._inbox_empty(session_id)
        ):
            raise NativeError("submit")
        self._attempted.add(session_id)
        accepted = self._post(
            f"/api/session/{session_id}/prompt",
            {
                "id": message_id,
                "text": text,
                "delivery": "queue",
                "metadata": _prompt_marker(session_id, message_id),
            },
            "submit",
        )
        if any(
            accepted.get(key) != value
            for key, value in {
                "id": message_id,
                "sessionID": session_id,
                "type": "user",
                "delivery": "queue",
            }.items()
        ):
            raise NativeError("submit", uncertain=True)
        self._submitted[session_id] = message_id

    def _turn(self, session_id, message_id):
        messages = self._messages(session_id)
        if not messages:
            return []
        user = messages[0]
        if (
            user.get("id") != message_id
            or user.get("type") != "user"
            or type(user.get("text")) is not str
            or user.get("metadata") != _prompt_marker(session_id, message_id)
            or any(user.get(key) for key in ("files", "agents", "skills"))
            or [item.get("type") for item in messages[1:]]
            not in ([], ["assistant"], ["idle"], ["assistant", "idle"])
        ):
            raise NativeError("result")
        return messages

    def result(self, session_id, message_id, model_string):
        if not _fits(_MESSAGE, message_id):
            raise NativeError("result")
        expected = _model(model_string)
        if (
            self._session(session_id)["model"] != expected
            or self._opened.get(session_id, expected) != expected
        ):
            raise NativeError("result")
        turn = self._turn(session_id, message_id)
        if not turn or turn[-1]["type"] != "idle" or not self._inbox_empty(session_id):
            return None
        info = self._session(session_id)
        if info["model"] != expected:
            raise NativeError("result")
        idle = turn[-1]
        if idle.get("outcome") != "succeeded" or idle.get("error"):
            raise NativeError("native-failure")
        if info.get("outcome") != "succeeded" or len(turn) != 3:
            raise NativeError("result")
        assistant = turn[1]
        time = assistant.get("time")
        content = assistant.get("content")
        if (
            assistant.get("agent") != _AGENT
            or assistant.get("model") != expected
            or assistant.get("finish") != "stop"
            or assistant.get("error")
            or type(time) is not dict
            or type(time.get("completed")) not in (int, float)
            or type(content) is not list
            or not content
            or any(
                type(part) is not dict
                or part.get("type") not in ("text", "reasoning")
                or type(part.get("text")) is not str
                for part in content
            )
        ):
            raise NativeError("native-failure")
        text = "\n".join(part["text"] for part in content if part["type"] == "text")
        try:
            if text.strip() and len(text.encode("utf-8")) <= _RESULT_LIMIT:
                return text
        except UnicodeError:
            pass
        raise NativeError("result")

    def findings(self, session_id, message_id, model_string):
        text = self.result(session_id, message_id, model_string)
        if text is None:
            raise NativeError("result")
        hidden = _control_secrets(self._connection)
        if any(secret in text for secret in hidden):
            raise NativeError("result")
        # Render before filtering: decoding JSON can bring control characters back.
        text = factory_client._readable_review(text)
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        text = "".join(
            char
            for char in text
            if char in "\t\n"
            or unicodedata.category(char) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        )
        if not text.strip() or any(secret in text for secret in hidden):
            raise NativeError("result")
        encoded = text.encode("utf-8")
        return encoded[:_FINDINGS_LIMIT].decode("utf-8", "ignore"), len(
            encoded
        ) > _FINDINGS_LIMIT

    def interrupt(self, session_id):
        message_id = self._submitted.get(session_id)
        if message_id is None or session_id in self._interrupted:
            raise NativeError("interrupt", uncertain=True)
        self._interrupted.add(session_id)
        try:
            self._session(session_id)
            turn = self._turn(session_id, message_id)
            if (
                not turn
                or turn[-1]["type"] == "idle"
                or not self._inbox_empty(session_id)
            ):
                raise NativeError("interrupt")
            reply = self._http(
                f"/api/session/{session_id}/interrupt?resume=false",
                "interrupt",
                interrupt=True,
            )
            info = self._session(session_id)
            turn = self._turn(session_id, message_id)
            if (
                reply == {"interrupted": True}
                and info.get("outcome") == "interrupted"
                and turn
                and turn[-1]["type"] == "idle"
                and turn[-1].get("outcome") == "interrupted"
                and self._inbox_empty(session_id)
            ):
                return
        except NativeError:
            pass
        raise NativeError("interrupt", uncertain=True)
