"""Ayarlar ve dizin yolları."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
PACKAGED_DATA = PACKAGE_DIR / "data"

DEFAULT_EXCLUDES = ("/proc/*", "/sys/*", "/dev/*", "/run/*")


class ConfigError(Exception):
    pass


def config_home() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "antivrvex"


def data_home() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "antivrvex"


def user_quarantine_dir() -> Path:
    return data_home() / "quarantine"


@dataclass
class Settings:
    exclude: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    max_size_mb: int = 100
    jobs: int = 4
    archives: bool = True
    use_clamav: bool = True
    clamscan_path: str = ""
    update_manifest: str = ""
    extra_signature_dirs: list[str] = field(default_factory=list)
    extra_rule_files: list[str] = field(default_factory=list)

    @property
    def max_size(self) -> int:
        return self.max_size_mb * 1024 * 1024


def load_settings(path: Path | str | None = None) -> Settings:
    """Yapılandırmayı okur. Açıkça verilen bir dosya yoksa hata verir;
    varsayılan dosya yoksa varsayılan ayarlar kullanılır.
    """
    explicit = path is not None
    target = Path(path) if explicit else config_home() / "config.toml"
    if not target.exists():
        if explicit:
            raise ConfigError(f"yapılandırma dosyası bulunamadı: {target}")
        return Settings()
    try:
        with open(target, "rb") as handle:
            raw = tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{target}: geçersiz TOML: {exc}") from exc

    known = {f.name for f in fields(Settings)}
    settings = Settings()
    for key, value in raw.items():
        if key not in known:
            raise ConfigError(f"{target}: bilinmeyen ayar: {key}")
        setattr(settings, key, value)
    return settings
