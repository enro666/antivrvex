"""SHA-256 karma hesaplama ve imza (bilinen kötü karma) veritabanı."""

from __future__ import annotations

import hashlib
from pathlib import Path

CHUNK_SIZE = 1 << 20  # 1 MiB
HEX_DIGITS = frozenset("0123456789abcdef")
DEFAULT_NAME = "bilinen kötü yazılım"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_hash_db(directories) -> dict[str, str]:
    """Klasörlerdeki *.txt dosyalarını okur. Her satır: 'SHA-256 [isim]'.

    Dönüş: {sha256: isim}. Boş satırlar ve '#' ile başlayan satırlar atlanır.
    Geçersiz bir SHA-256 değeri hata olarak bildirilir.
    """
    db: dict[str, str] = {}
    for directory in directories:
        folder = Path(directory)
        if not folder.is_dir():
            continue
        for file in sorted(folder.glob("*.txt")):
            with open(file, encoding="utf-8") as handle:
                for line_no, raw in enumerate(handle, start=1):
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    value = parts[0].lower()
                    if len(value) != 64 or not set(value) <= HEX_DIGITS:
                        raise ValueError(f"{file}:{line_no}: geçersiz SHA-256 değeri")
                    name = parts[1].strip() if len(parts) > 1 else DEFAULT_NAME
                    db[value] = name
    return db
