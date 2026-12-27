#!/usr/bin/env python3
"""Open script text through oc-box on a real desktop: which handler gets it?

Every script file type is mapped to a handler that reports RAN, plain text to one
that reports editor. usage: shebang_probe.py LABEL [XDG_CURRENT_DESKTOP]
"""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

SCRIPT_TYPES = (
    "text/x-shellscript application/x-shellscript text/x-script.python "
    "text/x-python text/x-python3 text/x-perl application/x-perl text/javascript "
    "application/javascript application/x-javascript text/x-ruby "
    "application/x-ruby text/x-awk application/x-awk"
).split()
SAMPLES = {
    "sh": "#!/bin/sh\necho hi\n",
    "bash": '#!/bin/bash\nset -euo pipefail\nfor i in 1 2; do echo "$i"; done\n',
    "env-bash": '#!/usr/bin/env bash\nif [ -n "$HOME" ]; then echo; fi\n',
    "after-comment": "# note\n#!/bin/sh\necho hi\n",
    "python": "#!/usr/bin/env python3\nprint(1)\n",
    "python-main": "#!/usr/bin/env python3\nimport os\n\n\ndef main():\n    print(os.name)\n",
    "perl": '#!/usr/bin/perl\nuse strict;\nprint "hi\\n";\n',
    "node": "#!/usr/bin/env node\nconst fs = require('fs');\nconsole.log(fs);\n",
    "ruby": "#!/usr/bin/env ruby\nputs 'hi'\n",
    "awk": "#!/usr/bin/awk -f\nBEGIN { print 1 }\n",
}

label = sys.argv[1]
desktop = sys.argv[2] if len(sys.argv) > 2 else ""
base = Path(tempfile.mkdtemp(prefix="shebang-probe-")).resolve()
log = base / "handlers.log"
log.touch()
home = base / "home"
apps = home / ".local/share/applications"
config = home / ".config"
for folder in (apps, config, base / "bin", base / "runtime"):
    folder.mkdir(parents=True, mode=0o700)
for kind, word in (("editor", "editor"), ("runner", "RAN")):
    program = base / "bin" / kind
    program.write_text(
        "#!/bin/sh\n"
        f'''printf '%s\\n' "{word} $(head -c 60 "$1" | tr '\\n\\\\' '|/')" >>"{log}"\n'''
    )
    program.chmod(0o755)
    (apps / f"probe-{kind}.desktop").write_text(
        f"[Desktop Entry]\nType=Application\nName=Probe {kind}\n"
        f"Exec={program} %f\nNoDisplay=true\n"
    )
(config / "mimeapps.list").write_text(
    "[Default Applications]\ntext/plain=probe-editor.desktop\n"
    + "".join(f"{name}=probe-runner.desktop\n" for name in SCRIPT_TYPES)
)
os.environ.update(
    HOME=str(home),
    XDG_CONFIG_HOME=str(config),
    XDG_DATA_HOME=str(home / ".local/share"),
    XDG_RUNTIME_DIR=str(base / "runtime"),
)
os.environ.pop("DESKTOP_SESSION", None)
if desktop:
    os.environ["XDG_CURRENT_DESKTOP"] = desktop
else:
    os.environ.pop("XDG_CURRENT_DESKTOP", None)

if desktop == "KDE":
    # KDE finds applications through its own index.
    subprocess.run(["kbuildsycoca5", "--noincremental"], check=False, timeout=120)

from oc_box import file_preview_host as host  # noqa: E402


def handled(before):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        lines = log.read_text().splitlines()[before:]
        if lines:
            time.sleep(1)
            return log.read_text().splitlines()[before:]
        time.sleep(0.2)
    return []


# Control: the same script handed straight to the desktop, without oc-box.
raw = base / "raw.txt"
raw.write_text(SAMPLES["sh"])
before = len(log.read_text().splitlines())
control = subprocess.run(
    ["/usr/bin/xdg-open", str(raw)],
    check=False,
    timeout=60,
    stdout=subprocess.DEVNULL,
    stderr=(base / "control.err").open("w"),
)
got = handled(before)
if not got:
    errors = (base / "control.err").read_text().strip().splitlines()[-2:]
    print(f"  [{label}] control exit {control.returncode}: {' / '.join(errors)[:200]}")
print(f"  [{label}] control, raw script without oc-box: {got[0].split()[0] if got else 'nothing'}")

ran = 0
for name, text in SAMPLES.items():
    before = len(log.read_text().splitlines())
    try:
        host.open_artifact("txt", text.encode())
        refusal = None
    except host.PreviewError as error:
        refusal = str(host.safe_open_failure(error))
    got = handled(before)
    words = sorted({line.split()[0] for line in got})
    ran += "RAN" in words
    result = ",".join(words) or (f"refused: {refusal}" if refusal else "nothing")
    if words == ["editor"] and not got[0].startswith("editor |"):
        result += " (WITHOUT the empty line)"
    print(f"  [{label}] {name}: {result}")
print(f"  [{label}] handed to the run handler: {ran}")
