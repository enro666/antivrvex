"""İmza veritabanı ve kuralları manifest üzerinden güncelleme.

Her dosyanın SHA-256 değeri manifestte yazılıdır. Tüm dosyalar indirilip
doğrulandıktan sonra yazılır; biri bile tutmazsa mevcut dosyalara dokunulmaz.

Not: Manifestin kendisi imzalı değildir. Bu yüzden yalnızca https adreslerini
kabul ediyoruz. Ayrı bir imza anahtarı eklemek bir sonraki adımdır.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

MAX_DOWNLOAD = 100 * 1024 * 1024
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class UpdateError(Exception):
    pass


def check_url(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and parts.hostname in LOCAL_HOSTS:
        return
    raise UpdateError(f"güvensiz adres reddedildi (https gerekli): {url}")


def fetch(url: str, timeout: float = 30.0) -> bytes:
    check_url(url)
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            data = response.read(MAX_DOWNLOAD + 1)
    except OSError as exc:
        raise UpdateError(f"indirilemedi: {url} ({exc})") from exc
    if len(data) > MAX_DOWNLOAD:
        raise UpdateError(f"dosya çok büyük: {url}")
    return data


def _parse_manifest(raw: bytes) -> list[dict]:
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateError(f"manifest okunamadı: {exc}") from exc
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files, list):
        raise UpdateError("manifest 'files' listesi içermiyor")
    for entry in files:
        if not isinstance(entry, dict) or not {"name", "url", "sha256"} <= entry.keys():
            raise UpdateError("manifest girdisinde name, url ve sha256 alanları olmalı")
    return files


def _target_for(dest_root: Path, name: str) -> Path:
    if Path(name).name != name or name.startswith("."):
        raise UpdateError(f"geçersiz dosya adı: {name}")
    if name.endswith(".txt"):
        return dest_root / "signatures" / name
    if name.endswith(".json"):
        return dest_root / "rules" / name
    raise UpdateError(f"desteklenmeyen dosya türü: {name}")


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def update_from_manifest(manifest_url: str, dest_root) -> list[str]:
    dest_root = Path(dest_root)
    staged: list[tuple[Path, bytes]] = []
    for entry in _parse_manifest(fetch(manifest_url)):
        name = entry["name"]
        target = _target_for(dest_root, name)
        expected = str(entry["sha256"]).lower()
        url = urllib.parse.urljoin(manifest_url, entry["url"])
        data = fetch(url)
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected:
            raise UpdateError(f"{name}: SHA-256 eşleşmiyor (beklenen {expected}, gelen {digest})")
        staged.append((target, data))

    for target, data in staged:
        _atomic_write(target, data)
    return [target.name for target, _ in staged]
