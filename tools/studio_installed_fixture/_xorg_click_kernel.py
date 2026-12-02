"""Private Linux AMD64 backend for the offline candidate Xorg loader."""

from contextlib import ExitStack
import ctypes as C
import errno
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from struct import Struct

from . import stock_window, xorg_click_trace as trace
from .x11_delivery import _require


_CATEGORY = "xorg-trace-kernel-unverified"
_OBJECT_SHA256 = "26decab37cab910c6fe61dd180e8087e0fc56555d03bb4a368b040bcbc6d561c"
_LIBRARY = Path("/usr/lib/x86_64-linux-gnu/libbpf.so.1")
_PMU = Path("/sys/devices/uprobe/type")
_PERF_ATTR = Struct("=IIQQQQQIIQQ")  # PERF_ATTR_SIZE_VER1, through config2.
_MAP_INFO = Struct("=IIIIII16s")
_MAPS = {
    # ARRAY has type 2; kernel map names and flags are read back after load.
    b"click_plan": (trace._CONFIG.size, 1 << 7),  # BPF_F_RDONLY_PROG
    b"click_result": (trace.SNAPSHOT_SIZE, 1 << 3),  # BPF_F_RDONLY
    b"click_recipient": (16, 1 << 4),  # BPF_F_WRONLY (userspace cannot read)
}
_ENABLE = 0x2400
_DISABLE = 0x2401
_SET_BPF = 0x40042408


def _bpf_api():
    path = _LIBRARY.resolve(strict=True)
    _require(
        path.parent == _LIBRARY.parent
        and re.fullmatch(r"libbpf\.so\.1\.\d+\.\d+", path.name),
        _CATEGORY,
    )
    with ExitStack() as stack:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        stamp = stock_window._file_stamp(info)
        _require(
            stat.S_ISREG(info.st_mode)
            and all(
                member.st_uid == 0 and not member.st_mode & 0o022
                for member in (info, *(parent.lstat() for parent in path.parents))
            )
            and stock_window._file_stamp(path.lstat()) == stamp,
            _CATEGORY,
        )
        lib = C.CDLL(f"/proc/self/fd/{fd}", use_errno=True)
        _require(
            stock_window._file_stamp(path.lstat())
            == stock_window._file_stamp(os.fstat(fd))
            == stamp,
            _CATEGORY,
        )
    p, num, text = C.c_void_p, C.c_int, C.c_char_p
    signatures = {
        "libbpf_get_error": (C.c_long, p),
        "libbpf_set_print": (p, p),
        "bpf_object__open_mem": (p, p, C.c_size_t, p),
        "bpf_object__close": (None, p),
        "bpf_object__load": (num, p),
        "bpf_object__next_map": (p, p, p),
        "bpf_object__next_program": (p, p, p),
        "bpf_map__name": (text, p),
        "bpf_map__fd": (num, p),
        "bpf_program__name": (text, p),
        "bpf_program__type": (num, p),
        "bpf_program__fd": (num, p),
        "bpf_obj_get_info_by_fd": (num, num, p, p),
        "bpf_map_update_elem": (num, num, p, p, C.c_uint64),
        "bpf_map_lookup_elem": (num, num, p, p),
        "bpf_map_freeze": (num, num),
    }
    for symbol, (result, *args) in signatures.items():
        function = getattr(lib, symbol)
        function.restype, function.argtypes = result, args
    # Dedicated worker only; suppress library diagnostics containing runtime data.
    lib.libbpf_set_print(None)
    return lib


def _map_fds(lib, obj):
    maps = {}
    previous = None
    for _ in _MAPS:
        previous = lib.bpf_object__next_map(obj, previous)
        _require(previous, _CATEGORY)
        name, fd = lib.bpf_map__name(previous), lib.bpf_map__fd(previous)
        _require(name in _MAPS and name not in maps and fd >= 0, _CATEGORY)
        size, flags = _MAPS[name]
        info = C.create_string_buffer(256)
        length = C.c_uint32(len(info))
        _require(
            lib.bpf_obj_get_info_by_fd(fd, info, C.byref(length)) == 0
            and length.value >= _MAP_INFO.size,
            _CATEGORY,
        )
        kind, identifier, key, value, count, actual_flags, actual_name = (
            _MAP_INFO.unpack_from(info)
        )
        _require(
            identifier > 0
            and (kind, key, value, count, actual_flags) == (2, 4, size, 1, flags)
            and actual_name.rstrip(b"\0") == name,
            _CATEGORY,
        )
        maps[name] = fd
    _require(not lib.bpf_object__next_map(obj, previous), _CATEGORY)
    return maps


def _read_map(lib, fd, size):
    output = C.create_string_buffer(size)
    key = C.c_uint32(0)
    _require(lib.bpf_map_lookup_elem(fd, C.byref(key), output) == 0, _CATEGORY)
    return output.raw


def _install_plan(lib, fd, config):
    key = C.c_uint32(0)
    plan = C.create_string_buffer(config, len(config))
    _require(
        _read_map(lib, fd, len(config)) == bytes(len(config))
        and lib.bpf_map_update_elem(fd, C.byref(key), plan, 0) == 0
        and lib.bpf_map_freeze(fd) == 0
        and _read_map(lib, fd, len(config)) == config,
        _CATEGORY,
    )


def _perf_attr(kind, pathname_address):
    return _PERF_ATTR.pack(
        kind,
        _PERF_ATTR.size,
        0,
        1,
        0,
        0,
        1,
        0,
        0,
        pathname_address,
        trace.PROBE_OFFSET,
    )  # disabled; no inherited tasks, samples, excludes, counters or ring.


def _open_perf(task):
    _require(_PMU.resolve(strict=True) == _PMU, _CATEGORY)
    fd = os.open(_PMU, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        raw = os.read(fd, 16)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o022
            and re.fullmatch(rb"[1-9][0-9]{0,8}\n", raw),
            _CATEGORY,
        )
    finally:
        os.close(fd)
    path = C.create_string_buffer(f"/proc/self/fd/{task.exe}".encode("ascii"))
    attr = C.create_string_buffer(_perf_attr(int(raw), C.addressof(path)))
    syscall = C.CDLL(None, use_errno=True).syscall
    syscall.argtypes, syscall.restype = [C.c_long], C.c_long
    task.current()
    # AMD64 perf_event_open: exact task, any CPU, no event group, FD_CLOEXEC.
    perf = syscall(298, attr, C.c_int(task.pid), C.c_int(-1), C.c_int(-1), C.c_ulong(8))
    _require(perf >= 0, _CATEGORY)
    return perf


def _capture(task, config, object_bytes, wait_for_stop):
    """Run only after the private worker's qualified-supervisor admission."""
    _require(
        type(object_bytes) is bytes
        and 0 < len(object_bytes) <= 128 * 1024
        and sha256(object_bytes).hexdigest() == _OBJECT_SHA256,
        _CATEGORY,
    )
    lib = _bpf_api()
    memory = C.create_string_buffer(object_bytes, len(object_bytes))
    with ExitStack() as files:
        obj = lib.bpf_object__open_mem(memory, len(object_bytes), None)
        _require(obj and lib.libbpf_get_error(obj) == 0, _CATEGORY)
        files.callback(lib.bpf_object__close, obj)
        program = lib.bpf_object__next_program(obj, None)
        _require(
            program
            and lib.bpf_program__name(program) == b"stock_click"
            and lib.bpf_program__type(program) == 2  # BPF_PROG_TYPE_KPROBE
            and not lib.bpf_object__next_program(obj, program)
            and lib.bpf_object__load(obj) == 0,
            _CATEGORY,
        )
        maps = _map_fds(lib, obj)
        plan, result = maps[b"click_plan"], maps[b"click_result"]
        _install_plan(lib, plan, config)
        _require(
            _read_map(lib, result, trace.SNAPSHOT_SIZE) == bytes(trace.SNAPSHOT_SIZE),
            _CATEGORY,
        )
        prog_fd = lib.bpf_program__fd(program)
        object_fds = (*maps.values(), prog_fd)
        _require(
            prog_fd >= 0
            and len(set(object_fds)) == len(object_fds)
            and not any(os.get_inheritable(fd) for fd in object_fds),
            _CATEGORY,
        )
        perf = _open_perf(task)
        try:
            _require(not os.get_inheritable(perf), _CATEGORY)
            _require(fcntl.ioctl(perf, _SET_BPF, prog_fd) == 0, _CATEGORY)
            task.current()
            _require(fcntl.ioctl(perf, _ENABLE, 0) == 0, _CATEGORY)
            try:
                task.current()
                wait_for_stop()
            finally:
                _require(fcntl.ioctl(perf, _DISABLE, 0) == 0, _CATEGORY)
        finally:
            os.close(perf)
        task.current()
        snapshot = _read_map(lib, result, trace.SNAPSHOT_SIZE)
    for fd in (*object_fds, perf):
        try:
            fcntl.fcntl(fd, fcntl.F_GETFD)
        except OSError as error:
            _require(error.errno == errno.EBADF, _CATEGORY)
        else:
            _require(False, _CATEGORY)
    return snapshot
