"""Klasörleri periyodik olarak izleyip yeni veya değişen dosyaları tarama (yoklama tabanlı).

Yoklama, çekirdek bildirimlerine (inotify/fanotify) ihtiyaç duymadığı için
root gerektirmez. Büyük klasörlerde aralığı biraz yüksek tutmak iyi olur.
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Callable

from .engine import Engine
from .models import FileReport
from .scanner import apply_clamav, collect_files


def take_snapshot(roots, excludes=()) -> dict[str, tuple[int, int]]:
    files, _ = collect_files(roots, excludes)
    snapshot: dict[str, tuple[int, int]] = {}
    for path in files:
        try:
            st = os.lstat(path)
        except OSError:
            continue
        snapshot[str(path)] = (st.st_mtime_ns, st.st_size)
    return snapshot


def poll_once(previous, roots, engine: Engine, excludes=(), clamav_bin=None, warn=None):
    """Bir yoklama turu yapar. Dönüş: (yeni anlık görüntü, taranan dosyaların raporları)."""
    current = take_snapshot(roots, excludes)
    changed = [path for path, signature in current.items() if previous.get(path) != signature]
    reports = [engine.scan_file(Path(path)) for path in changed]
    if clamav_bin and reports:
        apply_clamav(reports, clamav_bin, warn)
    return current, reports


def watch(
    roots,
    engine: Engine,
    excludes=(),
    interval: float = 2.0,
    scan_existing: bool = False,
    clamav_bin=None,
    warn=None,
    on_report: Callable[[FileReport], None] | None = None,
    max_rounds: int | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    emit = on_report or (lambda report: None)
    previous = take_snapshot(roots, excludes)
    if scan_existing:
        files, _ = collect_files(roots, excludes)
        for path in files:
            emit(engine.scan_file(path))

    rounds = 0
    while True:
        sleep(interval)
        previous, reports = poll_once(previous, roots, engine, excludes, clamav_bin, warn)
        for report in reports:
            emit(report)
        rounds += 1
        if max_rounds is not None and rounds >= max_rounds:
            return rounds
