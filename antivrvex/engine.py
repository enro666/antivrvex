"""Tek bir dosyayı tüm yerel kontrollerden geçiren tarama motoru."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path

from . import analysis
from .archives import ArchiveProblem, iter_members
from .hashes import sha256_bytes
from .models import ERROR, SKIPPED, FileReport, Finding, decide
from .rules import Rule

DEFAULT_MAX_SIZE = 100 * 1024 * 1024


@dataclass(frozen=True)
class ScanOptions:
    max_size: int = DEFAULT_MAX_SIZE
    archives: bool = True


class Engine:
    def __init__(self, hash_db: dict[str, str], rules: list[Rule], options: ScanOptions | None = None):
        self.hash_db = dict(hash_db)
        self.rules = list(rules)
        self.options = options or ScanOptions()

    def scan_file(self, path: Path | str) -> FileReport:
        path = Path(path)
        label = str(path)
        try:
            st = os.lstat(path)
        except OSError as exc:
            return FileReport(label, ERROR, detail=str(exc))
        if stat.S_ISLNK(st.st_mode):
            return FileReport(label, SKIPPED, detail="sembolik bağlantı", size=st.st_size)
        if not stat.S_ISREG(st.st_mode):
            return FileReport(label, SKIPPED, detail="normal dosya değil", size=st.st_size)
        if st.st_size > self.options.max_size:
            return FileReport(label, SKIPPED, detail="boyut sınırının üstünde", size=st.st_size)
        try:
            data = path.read_bytes()
        except OSError as exc:
            return FileReport(label, ERROR, detail=str(exc), size=st.st_size)
        try:
            return self.analyze(label, path.name, data)
        except Exception as exc:  # tek bir dosya hatası tüm taramayı durdurmasın
            return FileReport(label, ERROR, detail=f"beklenmeyen hata: {exc}", size=len(data))

    def analyze(self, label: str, filename: str, data: bytes) -> FileReport:
        digest, file_type, findings = self._inspect(filename, data)
        if self.options.archives and analysis.is_archive_candidate(filename, file_type):
            findings.extend(self._inspect_archive(data))
        return FileReport(
            label,
            decide(findings),
            sha256=digest,
            size=len(data),
            file_type=file_type,
            findings=findings,
        )

    def _inspect(self, filename: str, data: bytes) -> tuple[str, str, list[Finding]]:
        digest = sha256_bytes(data)
        file_type = analysis.refine_type(analysis.detect_type(data[:4096]), filename)
        findings: list[Finding] = []

        known = self.hash_db.get(digest)
        if known is not None:
            findings.append(Finding("hash", "critical", known, f"SHA-256: {digest}"))

        findings.extend(analysis.check_heuristics(filename, data, file_type))

        for rule in self.rules:
            hits = rule.evaluate(data, file_type)
            if hits is not None:
                detail = rule.description or "kural eşleşti"
                findings.append(
                    Finding("rule", rule.severity, rule.name, f"{detail} (desen: {', '.join(hits)})")
                )
        return digest, file_type, findings

    def _inspect_archive(self, data: bytes) -> list[Finding]:
        findings: list[Finding] = []
        try:
            for member in iter_members(data):
                _, _, member_findings = self._inspect(member.name, member.data)
                for finding in member_findings:
                    findings.append(
                        Finding(finding.source, finding.severity, finding.name,
                                f"arşiv içi '{member.name}': {finding.detail}")
                    )
        except ArchiveProblem as exc:
            findings.append(Finding("archive", exc.severity, "Arşiv tam taranamadı", str(exc)))
        except Exception as exc:
            findings.append(Finding("archive", "medium", "Arşiv okunamadı", str(exc)))
        return findings
