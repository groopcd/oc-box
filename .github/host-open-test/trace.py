"""Test instrumentation only: record the outcome and duration of host-open steps.

Appends small wrappers to the installed oc-box modules of a disposable test
system. Run with the interpreter that has oc-box installed.
"""

from pathlib import Path

import oc_box

SHIM = """

def _hostopen_trace(function):
    import functools
    import time

    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        start = time.monotonic()
        outcome = "?"
        try:
            result = function(*args, **kwargs)
            outcome = "returned None" if result is None else "returned a value"
            return result
        except BaseException as error:
            outcome = f"{type(error).__name__} {getattr(error, 'reason', None)}"
            raise
        finally:
            with open("/tmp/hostopen-trace.log", "a") as log:
                log.write(
                    f"{function.__name__}: {outcome}; refusals="
                    f"{kwargs.get('refusals')} strict={kwargs.get('strict')};"
                    f" {time.monotonic() - start:.2f}s\\n"
                )

    return wrapper

"""

for module, names in (
    ("file_preview", ("client_binding", "host_export_mounts")),
    ("file_preview_host", ("open_artifact",)),
):
    path = Path(oc_box.__file__).with_name(f"{module}.py")
    with path.open("a") as handle:
        handle.write(SHIM)
        handle.write("".join(f"{name} = _hostopen_trace({name})\n" for name in names))
    print("traced", module, *names)
