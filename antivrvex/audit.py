"""Salt okunur sistem denetimi.

Kontroller: LD_PRELOAD kalıcılığı, kabuk ve otomatik başlatma dosyalarında
şüpheli komutlar, cron ve systemd birimleri, geçici klasörlerdeki
çalıştırılabilir dosyalar, SUID/SGID bitli dosyalar ve geçici klasörden
ya da silinmiş bir dosyadan çalışan süreçler.

Dosya sistemi kökü (root) parametre olarak verilebilir; böylece bir kopya
üzerinde de çalışır ve test edilebilir.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from .analysis import detect_type
from .models import Finding
from .rules import Rule

TEXT_LIMIT = 1024 * 1024
TEMP_DIRS = ("tmp", "var/tmp", "dev/shm")
EXEC_TYPES = frozenset({"elf", "pe", "macho", "script"})
WALK_DEPTH = 3
WALK_MAX_FILES = 20000
TEMP_PROCESS_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")


def _files_in(directory: Path, pattern: str = "*") -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.glob(pattern) if p.is_file() and not p.is_symlink())


def _homes(root: Path) -> list[Path]:
    homes: list[Path] = []
    base = root / "home"
    if base.is_dir():
        homes.extend(sorted(p for p in base.iterdir() if p.is_dir()))
    if (root / "root").is_dir():
        homes.append(root / "root")
    return homes


def _persistence_targets(root: Path, homes: list[Path]) -> list[Path]:
    paths: list[Path] = [root / "etc/crontab", root / "etc/profile", root / "etc/bash.bashrc"]
    paths += _files_in(root / "etc/cron.d")
    paths += _files_in(root / "etc/profile.d")
    paths += _files_in(root / "var/spool/cron/crontabs")
    paths += _files_in(root / "etc/xdg/autostart", "*.desktop")
    paths += _files_in(root / "etc/systemd/system", "*.service")
    paths += _files_in(root / "etc/systemd/system", "*.timer")
    for home in homes:
        for name in (".bashrc", ".bash_profile", ".profile", ".zshrc"):
            candidate = home / name
            if candidate.is_file() and not candidate.is_symlink():
                paths.append(candidate)
        paths += _files_in(home / ".config/autostart", "*.desktop")
        paths += _files_in(home / ".config/systemd/user", "*.service")
        paths += _files_in(home / ".config/systemd/user", "*.timer")
    return [p for p in paths if p.is_file()]


def _check_text(path: Path, rules: list[Rule]) -> list[Finding]:
    try:
        with open(path, "rb") as handle:
            data = handle.read(TEXT_LIMIT)
    except OSError:
        return []
    file_type = detect_type(data[:4096])
    if file_type == "text":
        file_type = "script"  # yapılandırma ve kabuk dosyaları betik gibi değerlendirilir
    findings: list[Finding] = []
    for rule in rules:
        if rule.evaluate(data, file_type) is not None:
            findings.append(Finding("audit", rule.severity, rule.name, f"{path}: {rule.description}"))
    return findings


def _check_preload(root: Path) -> list[Finding]:
    path = root / "etc/ld.so.preload"
    if not path.is_file():
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            content = handle.read(TEXT_LIMIT)
    except OSError:
        return []
    entries = [line.strip() for line in content.splitlines()
               if line.strip() and not line.strip().startswith("#")]
    if not entries:
        return []
    return [Finding("audit", "high", "LD_PRELOAD kalıcılığı",
                    f"/etc/ld.so.preload şunları yüklüyor: {', '.join(entries)}")]


def _walk_limited(base: Path, depth: int = WALK_DEPTH, max_files: int = WALK_MAX_FILES):
    if not base.is_dir():
        return
    base_depth = len(base.parts)
    seen = 0
    for dirpath, dirnames, filenames in os.walk(base):
        if len(Path(dirpath).parts) - base_depth >= depth:
            dirnames[:] = []
        for name in filenames:
            seen += 1
            if seen > max_files:
                return
            yield Path(dirpath) / name


def _looks_executable(path: Path, st: os.stat_result) -> bool:
    if st.st_mode & 0o111:
        return True
    try:
        with open(path, "rb") as handle:
            head = handle.read(4)
    except OSError:
        return False
    return detect_type(head) in EXEC_TYPES


def _check_temp_and_suid(root: Path, homes: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    temp_bases = [root / d for d in TEMP_DIRS]
    for base in [*temp_bases, *homes]:
        is_temp = base in temp_bases
        for path in _walk_limited(base):
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                findings.append(Finding("audit", "high", "SUID/SGID bitli dosya",
                                        f"{path} (mod {oct(st.st_mode & 0o7777)})"))
            if is_temp and _looks_executable(path, st):
                findings.append(Finding("audit", "medium", "Geçici klasörde çalıştırılabilir dosya", str(path)))
    return findings


def _check_processes(proc_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    if not proc_root.is_dir():
        return findings
    for entry in os.scandir(proc_root):
        if not entry.name.isdigit():
            continue
        try:
            target = os.readlink(Path(entry.path) / "exe")
        except OSError:  # başka kullanıcıya ait süreçler okunamayabilir
            continue
        if target.endswith(" (deleted)"):
            findings.append(Finding("audit", "high", "Silinmiş dosyadan çalışan süreç",
                                    f"pid {entry.name}: {target}"))
        elif target.startswith(TEMP_PROCESS_PREFIXES):
            findings.append(Finding("audit", "medium", "Geçici klasörden çalışan süreç",
                                    f"pid {entry.name}: {target}"))
    return findings


def run_audit(root="/", rules=()) -> list[Finding]:
    root_path = Path(root)
    homes = _homes(root_path)
    rule_list = list(rules)
    findings: list[Finding] = []
    findings += _check_preload(root_path)
    for path in _persistence_targets(root_path, homes):
        findings += _check_text(path, rule_list)
    findings += _check_temp_and_suid(root_path, homes)
    findings += _check_processes(root_path / "proc")
    return findings
