"""Karantina: enfekte dosyaları saklama, listeleme, geri yükleme ve silme.

Karantinaya alınan dosyanın izinleri sıfırlanır (çalıştırılamaz ve okunamaz)
ve orijinal yol ile izinler ayrı bir JSON dosyasında tutulur.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import time
import uuid
from dataclasses import dataclass
from pathlib import Path


class QuarantineError(Exception):
    pass


@dataclass(frozen=True)
class QuarantineItem:
    id: str
    original_path: str
    reason: str
    sha256: str
    mode: int
    quarantined_at: float
    stored: Path
    meta_file: Path


def quarantine_file(src, qdir, reason: str, sha256: str = "") -> QuarantineItem:
    src = Path(src)
    qdir = Path(qdir)
    qdir.mkdir(mode=0o700, parents=True, exist_ok=True)

    original = str(src.absolute())
    mode = stat.S_IMODE(os.lstat(src).st_mode)
    item_id = uuid.uuid4().hex
    stored = qdir / f"{item_id}.bin"
    meta_file = qdir / f"{item_id}.json"
    quarantined_at = time.time()

    shutil.move(str(src), stored)
    os.chmod(stored, 0)
    meta = {
        "id": item_id,
        "original_path": original,
        "reason": reason,
        "sha256": sha256,
        "mode": mode,
        "quarantined_at": quarantined_at,
    }
    meta_file.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return QuarantineItem(item_id, original, reason, sha256, mode, quarantined_at, stored, meta_file)


def list_items(qdir) -> list[QuarantineItem]:
    qdir = Path(qdir)
    if not qdir.is_dir():
        return []
    items: list[QuarantineItem] = []
    for meta_file in qdir.glob("*.json"):
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            stored = qdir / f"{meta['id']}.bin"
        except (OSError, json.JSONDecodeError, KeyError):
            continue
        if not stored.exists():
            continue
        items.append(
            QuarantineItem(
                id=meta["id"],
                original_path=meta.get("original_path", ""),
                reason=meta.get("reason", ""),
                sha256=meta.get("sha256", ""),
                mode=int(meta.get("mode", 0o600)),
                quarantined_at=float(meta.get("quarantined_at", 0.0)),
                stored=stored,
                meta_file=meta_file,
            )
        )
    return sorted(items, key=lambda item: item.quarantined_at)


def find_item(qdir, prefix: str) -> QuarantineItem:
    if not prefix:
        raise QuarantineError("karantina kimliği gerekli")
    matches = [item for item in list_items(qdir) if item.id.startswith(prefix.lower())]
    if not matches:
        raise QuarantineError(f"'{prefix}' ile eşleşen karantina öğesi yok")
    if len(matches) > 1:
        raise QuarantineError(f"'{prefix}' birden fazla öğeyle eşleşiyor; daha uzun kimlik yazın")
    return matches[0]


def restore_item(qdir, prefix: str, to=None, force: bool = False) -> Path:
    item = find_item(qdir, prefix)
    target = Path(to).expanduser() if to else Path(item.original_path)
    if target.exists() and not force:
        raise QuarantineError(f"hedef zaten var: {target} (üzerine yazmak için --force kullanın)")
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(item.stored, 0o600)
    shutil.move(str(item.stored), str(target))
    os.chmod(target, item.mode & 0o777)
    item.meta_file.unlink(missing_ok=True)
    return target


def delete_item(qdir, prefix: str) -> QuarantineItem:
    item = find_item(qdir, prefix)
    item.stored.unlink(missing_ok=True)
    item.meta_file.unlink(missing_ok=True)
    return item
