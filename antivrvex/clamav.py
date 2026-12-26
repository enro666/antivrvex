"""İsteğe bağlı ClamAV (clamscan) entegrasyonu. Kuruluysa ek bir imza motoru olarak çalışır."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

_FOUND = re.compile(r"^(?P<path>.+): (?P<name>.+) FOUND$")


class ClamAVError(Exception):
    pass


def find_clamscan(configured: str = "") -> str | None:
    if configured:
        if shutil.which(configured) or Path(configured).is_file():
            return configured
        return None
    return shutil.which("clamscan")


def scan_with_clamav(paths, binary: str, batch: int = 200, timeout: int = 900) -> dict[str, str]:
    """Yolları clamscan ile tarar. Dönüş: {yol: imza adı}."""
    paths = list(paths)
    found: dict[str, str] = {}
    for start in range(0, len(paths), batch):
        chunk = paths[start:start + batch]
        try:
            proc = subprocess.run(
                [binary, "--no-summary", "--infected", "--", *chunk],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ClamAVError(str(exc)) from exc
        # Dönüş kodu 2 ve hiç çıktı yoksa clamscan gerçekten çalışamamıştır.
        if proc.returncode == 2 and not proc.stdout.strip():
            raise ClamAVError(proc.stderr.strip() or "clamscan hata döndürdü")
        for line in proc.stdout.splitlines():
            match = _FOUND.match(line.rstrip("\r"))
            if match:
                found[match.group("path")] = match.group("name")
    return found
