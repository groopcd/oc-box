"""Shipped repair supplement, evaluated in the private bridge's namespace."""


def interrupted_repair_probe(settings):
    """Inspect one attached owner and optionally check or discard one leaf child."""
    required = {"endpoint", "directory", "target", "expect"}
    optional = {"version", "action"}
    if not isinstance(settings, dict) or not (
        required <= set(settings) <= (required | optional)
    ):
        raise FixedError(HISTORY)
    endpoint = settings["endpoint"]
    directory = settings["directory"]
    target, expect = settings["target"], settings["expect"]
    expected_version = settings.get("version")
    action = settings.get("action")
    v2_pattern = r"2\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    if (
        not isinstance(directory, str)
        or directory != os.getcwd()
        or not isinstance(endpoint, dict)
        or set(endpoint) != {"url", "password"}
        or expect not in (None, "tail", "settled")
        or (target is None and expect is not None)
        or (
            expected_version is not None
            and (
                type(expected_version) is not str
                or re.fullmatch(v2_pattern, expected_version) is None
            )
        )
        or action not in (None, "discard")
        or (action == "discard" and (target is None or expect != "tail"))
    ):
        raise FixedError(HISTORY)
    read = endpoint_request(endpoint, no_redirect=True)
    deadline = time.monotonic() + 16
    reads = 0
    observed_version = expected_version

    def request(method, route):
        nonlocal reads
        reads += 1
        if reads > 40 or method != "GET":
            raise FixedError(HISTORY)
        return read(
            method,
            route,
            deadline=deadline,
            max_body=(
                32 * 1024 * 1024
                if (route.endswith("/export") or "/message?" in route)
                else 2 * 1024 * 1024
            ),
        )

    def status_request(method, route, *, allowed):
        nonlocal reads
        reads += 1
        if reads > 40 or method not in ("GET", "DELETE"):
            raise FixedError(HISTORY)
        port = named_native_port(endpoint["url"])
        auth = (
            "Basic "
            + base64.b64encode(("opencode:" + endpoint["password"]).encode()).decode()
        )
        connection = HTTPConnection(
            "127.0.0.1", port, timeout=_deadline_timeout(deadline)
        )
        try:
            connection.connect()
            stream = connection.sock
            stream.settimeout(_deadline_timeout(deadline))
            connection.request(
                method,
                route,
                headers={"Authorization": auth, "Content-Type": "application/json"},
            )
            stream.settimeout(_deadline_timeout(deadline))
            with connection.getresponse() as response:
                if response.status not in allowed or any(
                    key in response.headers
                    for key in ("Location", "Set-Cookie", "Set-Cookie2")
                ):
                    raise FixedError(CHANGED)
                size = 0
                while not response.isclosed():
                    stream.settimeout(_deadline_timeout(deadline))
                    chunk = response.read1(2 * 1024 * 1024 + 1 - size)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > 2 * 1024 * 1024:
                        raise FixedError(READINESS)
                _deadline_timeout(deadline)
                return response.status
        finally:
            connection.close()

    def identity():
        nonlocal observed_version
        info = request("GET", "/api/info")
        url = f"http://127.0.0.1:{named_native_port(endpoint['url'])}"
        version = info.get("version") if isinstance(info, dict) else None
        if (
            not isinstance(info, dict)
            or type(version) is not str
            or re.fullmatch(v2_pattern, version) is None
            or (observed_version is not None and version != observed_version)
            or type(info.get("pid")) is not int
            or info["pid"] <= 1
            or info.get("urls") != [url]
        ):
            raise FixedError(READINESS)
        observed_version = version
        return info["pid"]

    def active():
        value = request("GET", "/api/session/active")
        if not isinstance(value, dict) or not isinstance(value.get("data"), dict):
            raise FixedError(ACTIVITY)
        items = value["data"]
        if len(items) > 1024 or any(
            re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", key) is None
            or not isinstance(item, dict)
            or item.get("type") != "running"
            for key, item in items.items()
        ):
            raise FixedError(ACTIVITY)
        return set(items)

    pid = identity()
    observed = active()
    if target is not None:
        if (
            not isinstance(target, dict)
            or not {"session", "parent", "agent", "message"} <= set(target)
            or not set(target) <= {"session", "parent", "root", "agent", "message"}
            or any(
                not isinstance(target[key], str)
                or re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", target[key]) is None
                for key in ("session", "parent", "root")
                if key in target
            )
            or target["session"] == target["parent"]
            or target.get("root") in (target["session"], target["parent"])
            or not isinstance(target["agent"], str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", target["agent"]) is None
            or not isinstance(target["message"], str)
            or re.fullmatch(r"msg[A-Za-z0-9_-]{1,125}", target["message"]) is None
        ):
            raise FixedError(HISTORY)
        chain = (
            ("session", "parent", "root") if "root" in target else ("session", "parent")
        )
        subjects = tuple(target[key] for key in chain)
        if observed.intersection(subjects):
            return {"pid": pid, "active": sorted(observed), "check": "active"}
        expected_parents = {
            "session": target["parent"],
            "parent": target.get("root"),
            "root": None,
        }
        for key in chain:
            response = request("GET", "/api/session/" + target[key])
            if not isinstance(response, dict):
                raise FixedError(INVENTORY_ENTRY)
            info = web_session_info(response.get("data"))
            if (
                info["id"] != target[key]
                or info["location"]["directory"] != directory
                or info["time"].get("archived") is not None
                or info.get("revert") is not None
                or info.get("parentID") != expected_parents[key]
                or (key == "session" and info.get("agent") != target["agent"])
            ):
                raise FixedError(INVENTORY_INCONSISTENT)
        if action == "discard":
            children = request(
                "GET",
                "/api/session?parentID="
                + quote(target["session"], safe="")
                + "&limit=1",
            )
            if (
                not isinstance(children, dict)
                or children.get("data") != []
                or not isinstance(children.get("cursor"), dict)
                or children["cursor"].get("next") is not None
            ):
                raise FixedError(INVENTORY_INCONSISTENT)
        if expect is not None:
            tail = None
            message_route = f"/api/session/{target['session']}/message?"

            def transcript(method, route):
                nonlocal tail
                value = request(method, route)
                if route.startswith(message_route) and isinstance(value, dict):
                    page = value.get("data")
                    if isinstance(page, list) and page and isinstance(page[-1], dict):
                        tail = page[-1].get("id")
                return value

            try:
                exported = checked_export(transcript, target["session"])
            except UnsettledExport as error:
                if (
                    expect != "tail"
                    or error.reason != "assistant-tail"
                    or tail != target["message"]
                ):
                    raise
            else:
                if (
                    expect != "settled"
                    or not isinstance(exported.get("info"), dict)
                    or exported["info"].get("id") != target["session"]
                    or exported["info"].get("location", {}).get("directory")
                    != directory
                    or not any(
                        message["id"] == target["message"]
                        and message.get("type") == "assistant"
                        and message.get("time", {}).get("completed") is not None
                        for message in exported["messages"]
                    )
                ):
                    raise FixedError(CHANGED)
        observed |= active()
        if observed.intersection(subjects):
            return {"pid": pid, "active": sorted(observed), "check": "active"}
        if identity() != pid:
            raise FixedError(READINESS)
        if action == "discard":
            if reads + 3 > 40:
                raise FixedError(HISTORY)
            child_route = "/api/session/" + quote(target["session"], safe="")
            status_request("DELETE", child_route, allowed=(200, 204))
            status_request("GET", child_route, allowed=(404,))
            if identity() != pid:
                raise FixedError(READINESS)
            return {"pid": pid, "active": sorted(observed), "check": "discarded"}
    return {"pid": pid, "active": sorted(observed), "check": "verified"}


def _interrupted_repair_main():
    print(json.dumps(interrupted_repair_probe(json.load(sys.stdin))), flush=True)
