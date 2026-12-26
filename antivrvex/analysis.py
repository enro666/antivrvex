"""Dosya türü, uzantı, çift uzantı, makro ve entropi gibi sezgisel kontroller."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import PurePath

from .models import Finding

EXECUTABLE_TYPES = frozenset({"elf", "pe", "macho"})
ARCHIVE_TYPES = frozenset({"zip", "gzip", "bzip2", "xz", "tar"})
ARCHIVE_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")

DOCUMENT_EXTENSIONS = frozenset(
    {
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".pdf", ".txt", ".doc", ".docx",
        ".xls", ".xlsx", ".ppt", ".pptx", ".mp3", ".mp4", ".wav",
    }
)
MACRO_EXTENSIONS = frozenset({".docm", ".xlsm", ".pptm", ".dotm"})
SCRIPT_EXTENSIONS = frozenset({".sh", ".bash", ".zsh", ".ksh", ".ps1", ".bat", ".cmd", ".vbs"})

DOUBLE_EXTENSION = re.compile(
    r".+\.(pdf|jpe?g|png|gif|docx?|xlsx?|pptx?|txt|mp[34])"
    r"\.(exe|scr|bat|cmd|com|pif|vbs|js|jse|wsf|ps1|sh|msi|jar|run)$",
    re.IGNORECASE,
)

ENTROPY_SAMPLE = 1024 * 1024
ENTROPY_MIN_SIZE = 64 * 1024
ENTROPY_THRESHOLD = 7.2

_MACHO_MAGICS = frozenset({b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"})


def detect_type(head: bytes) -> str:
    """Dosyanın ilk baytlarına bakarak türünü tahmin eder."""
    if not head:
        return "empty"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] in _MACHO_MAGICS:
        return "macho"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"\x89PNG"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "ole"
    if head.startswith(b"#!"):
        return "script"
    if b"\x00" in head:
        return "binary"
    control = sum(1 for b in head if b < 32 and b not in (9, 10, 12, 13, 27))
    return "text" if control / len(head) < 0.02 else "binary"


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in Counter(data).values())


def check_heuristics(filename: str, data: bytes, file_type: str) -> list[Finding]:
    name = PurePath(filename).name
    lower = name.lower()
    ext = PurePath(lower).suffix
    findings: list[Finding] = []

    if DOUBLE_EXTENSION.match(lower):
        findings.append(
            Finding("heuristic", "high", "Çift uzantı",
                    f"'{name}' belge gibi görünüp çalıştırılabilir uzantıyla bitiyor")
        )

    if ext in DOCUMENT_EXTENSIONS and file_type in EXECUTABLE_TYPES:
        findings.append(
            Finding("heuristic", "high", "Uzantı-içerik uyuşmazlığı",
                    f"'{ext}' uzantılı dosya aslında çalıştırılabilir ({file_type})")
        )

    if ext in MACRO_EXTENSIONS or lower.endswith("vbaproject.bin"):
        findings.append(
            Finding("heuristic", "medium", "Makro içeren belge",
                    f"'{name}' makro içerebilir; açmadan önce kaynağını doğrulayın")
        )

    if file_type in EXECUTABLE_TYPES and len(data) >= ENTROPY_MIN_SIZE:
        entropy = shannon_entropy(data[:ENTROPY_SAMPLE])
        if entropy >= ENTROPY_THRESHOLD:
            findings.append(
                Finding("heuristic", "low", "Yüksek entropi",
                        f"entropi {entropy:.2f}; paketlenmiş veya şifrelenmiş olabilir "
                        "(kurulum dosyalarında normaldir, tek başına karar vermez)")
            )
    return findings


def refine_type(file_type: str, filename: str) -> str:
    """Düz metin olarak görünen kabuk betiklerini uzantılarına göre 'script' sayar."""
    if file_type == "text" and PurePath(filename).suffix.lower() in SCRIPT_EXTENSIONS:
        return "script"
    return file_type


def is_archive_candidate(filename: str, file_type: str) -> bool:
    return file_type in ARCHIVE_TYPES or filename.lower().endswith(ARCHIVE_SUFFIXES)
