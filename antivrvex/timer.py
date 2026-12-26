"""systemd kullanıcı birimleri: düzenli otomatik tarama.

Birimler yazılır ama etkinleştirilmez; etkinleştirme komutunu kullanıcı kendisi çalıştırır.
"""

from __future__ import annotations

import shlex
import shutil
import sys
from pathlib import Path

SERVICE_NAME = "antivrvex-scan.service"
TIMER_NAME = "antivrvex-scan.timer"

SERVICE_TEMPLATE = """[Unit]
Description=Anti Vrvex düzenli tarama

[Service]
Type=oneshot
ExecStart={exec_cmd} scan {target} --report %h/.local/state/antivrvex/last-scan.json
Nice=10
IOSchedulingClass=idle
"""

TIMER_TEMPLATE = """[Unit]
Description=Anti Vrvex zamanlayıcı

[Timer]
OnCalendar={calendar}
Persistent=true
RandomizedDelaySec=600

[Install]
WantedBy=timers.target
"""


def _default_exec() -> str:
    found = shutil.which("antivrvex")
    if found:
        return found
    return f"{shlex.quote(sys.executable)} -m antivrvex"


def build_units(target: str = "%h", calendar: str = "daily", exec_cmd: str | None = None) -> dict[str, str]:
    command = exec_cmd or _default_exec()
    return {
        SERVICE_NAME: SERVICE_TEMPLATE.format(exec_cmd=command, target=target),
        TIMER_NAME: TIMER_TEMPLATE.format(calendar=calendar),
    }


def write_units(units: dict[str, str], dest_dir) -> list[Path]:
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, text in units.items():
        path = dest / name
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return written
