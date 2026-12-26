"""Ortak veri modelleri ve karar mantığı."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Iterable

CLEAN = "clean"
SUSPICIOUS = "suspicious"
INFECTED = "infected"
ERROR = "error"
SKIPPED = "skipped"

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Kesin tespit kaynakları: bilinen karma ve ClamAV eşleşmesi.
CONFIRMED_SOURCES = frozenset({"hash", "clamav"})


@dataclass(frozen=True)
class Finding:
    source: str  # hash | rule | clamav | heuristic | archive | audit
    severity: str  # info | low | medium | high | critical
    name: str
    detail: str = ""


def decide(findings: Iterable[Finding]) -> str:
    """Bulgulardan dosya durumunu çıkarır.

    - Enfekte: bilinen karma veya ClamAV eşleşmesi (yüksek ve üzeri) ya da
      önemi 'critical' olan bir kural.
    - Şüpheli: orta veya üstü diğer bulgular.
    - Temiz: geri kalan her durum.

    Kurallar desen eşleşmesidir ve yanlış alarm verebilir; bu yüzden
    yüksek önemli kural eşleşmeleri tek başına 'enfekte' kararı vermez.
    """
    findings = list(findings)
    for finding in findings:
        rank = SEVERITY_RANK[finding.severity]
        if finding.source in CONFIRMED_SOURCES and rank >= SEVERITY_RANK["high"]:
            return INFECTED
        if finding.source == "rule" and rank >= SEVERITY_RANK["critical"]:
            return INFECTED
    if any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK["medium"] for f in findings):
        return SUSPICIOUS
    return CLEAN


@dataclass
class FileReport:
    path: str
    status: str
    detail: str = ""
    sha256: str = ""
    size: int = 0
    file_type: str = ""
    findings: list[Finding] = field(default_factory=list)
    action: str = ""

    def refresh_status(self) -> None:
        if self.status in (ERROR, SKIPPED):
            return
        self.status = decide(self.findings)

    def to_dict(self) -> dict:
        return asdict(self)
