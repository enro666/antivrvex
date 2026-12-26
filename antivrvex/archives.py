"""Zip ve tar arşivlerinin içini diske çıkarmadan, sınırlar içinde okuma."""

from __future__ import annotations

import io
import tarfile
import zipfile
from dataclasses import dataclass
from typing import Iterator

MAX_MEMBERS = 5000
MAX_MEMBER_SIZE = 50 * 1024 * 1024
MAX_TOTAL_SIZE = 500 * 1024 * 1024
BOMB_MIN_SIZE = 10 * 1024 * 1024
BOMB_RATIO = 100  # sıkıştırma oranı bu değerin üstündeyse zip bombası şüphesi


class ArchiveProblem(Exception):
    def __init__(self, message: str, severity: str = "medium") -> None:
        super().__init__(message)
        self.severity = severity


@dataclass(frozen=True)
class Member:
    name: str
    data: bytes


def iter_members(blob: bytes) -> Iterator[Member]:
    """Arşivin dosya üyelerini bellekte döndürür. Arşiv değilse hiçbir şey döndürmez."""
    buffer = io.BytesIO(blob)
    if zipfile.is_zipfile(buffer):
        buffer.seek(0)
        yield from _zip_members(buffer)
        return
    buffer.seek(0)
    if tarfile.is_tarfile(buffer):
        buffer.seek(0)
        yield from _tar_members(buffer)


def _zip_members(buffer: io.BytesIO) -> Iterator[Member]:
    with zipfile.ZipFile(buffer) as archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if len(infos) > MAX_MEMBERS:
            raise ArchiveProblem(f"arşivde {len(infos)} dosya var (sınır {MAX_MEMBERS})")
        total = 0
        for info in infos:
            if (
                info.file_size >= BOMB_MIN_SIZE
                and info.compress_size
                and info.file_size / info.compress_size > BOMB_RATIO
            ):
                raise ArchiveProblem(f"olası zip bombası: {info.filename}", "high")
            if info.file_size > MAX_MEMBER_SIZE:
                continue
            total += info.file_size
            if total > MAX_TOTAL_SIZE:
                raise ArchiveProblem("arşiv açıldığında toplam boyut sınırı aşılıyor")
            try:
                payload = archive.read(info)
            except RuntimeError as exc:  # şifreli üye
                raise ArchiveProblem(f"şifreli içerik taranamadı: {info.filename}") from exc
            yield Member(info.filename, payload)


def _tar_members(buffer: io.BytesIO) -> Iterator[Member]:
    total = 0
    count = 0
    with tarfile.open(fileobj=buffer, mode="r:*") as archive:
        for member in archive:
            if not member.isfile():  # dizin, sembolik bağlantı, aygıt dosyaları atlanır
                continue
            count += 1
            if count > MAX_MEMBERS:
                raise ArchiveProblem(f"arşivde çok fazla dosya var (sınır {MAX_MEMBERS})")
            if member.size > MAX_MEMBER_SIZE:
                continue
            total += member.size
            if total > MAX_TOTAL_SIZE:
                raise ArchiveProblem("arşiv açıldığında toplam boyut sınırı aşılıyor")
            handle = archive.extractfile(member)
            if handle is None:
                continue
            yield Member(member.name, handle.read())
