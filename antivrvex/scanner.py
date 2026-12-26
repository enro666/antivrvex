"""Dosya ağacını gezme, hariç tutma ve parça parça paralel tarama."""

from __future__ import annotations

import fnmatch
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Iterable, Iterator

from .clamav import ClamAVError, scan_with_clamav
from .engine import Engine
from .models import ERROR, SKIPPED, FileReport, Finding

CHUNK = 200


def is_excluded(path: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(path, pattern) for pattern in patterns)


def collect_files(roots, excludes=()) -> tuple[list[Path], list[FileReport]]:
    files: list[Path] = []
    errors: list[FileReport] = []
    for root in roots:
        root_path = Path(root)
        if root_path.is_symlink() or root_path.is_file():
            if not is_excluded(str(root_path), excludes):
                files.append(root_path)
            continue
        if not root_path.is_dir():
            errors.append(FileReport(str(root_path), ERROR, detail="yol bulunamadı"))
            continue

        def on_error(exc: OSError, base: str = str(root_path)) -> None:
            errors.append(FileReport(str(exc.filename or base), ERROR, detail=str(exc)))

        # os.walk sembolik bağlantılı klasörlere girmez.
        for dirpath, dirnames, filenames in os.walk(root_path, onerror=on_error):
            dirnames[:] = [d for d in dirnames if not is_excluded(os.path.join(dirpath, d), excludes)]
            for name in filenames:
                full = os.path.join(dirpath, name)
                if not is_excluded(full, excludes):
                    files.append(Path(full))
    return files, errors


def apply_clamav(reports: list[FileReport], binary: str,
                 warn: Callable[[str], None] | None = None) -> None:
    candidates = [r for r in reports if r.status not in (ERROR, SKIPPED)]
    if not candidates:
        return
    try:
        found = scan_with_clamav([r.path for r in candidates], binary)
    except ClamAVError as exc:
        if warn:
            warn(f"ClamAV çalıştırılamadı: {exc}")
        return
    for report in candidates:
        signature = found.get(report.path)
        if signature:
            report.findings.append(Finding("clamav", "critical", signature, "ClamAV imza eşleşmesi"))
            report.refresh_status()


def scan_paths(
    roots,
    engine: Engine,
    excludes=(),
    jobs: int = 4,
    clamav_bin: str | None = None,
    warn: Callable[[str], None] | None = None,
) -> Iterator[FileReport]:
    files, errors = collect_files(roots, excludes)
    yield from errors
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        for start in range(0, len(files), CHUNK):
            batch = files[start:start + CHUNK]
            reports = list(pool.map(engine.scan_file, batch))
            if clamav_bin:
                apply_clamav(reports, clamav_bin, warn)
            yield from reports
