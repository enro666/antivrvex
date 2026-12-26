"""Terminal çıktısı: renkler ve durum etiketleri."""

from __future__ import annotations

import os
import sys
from typing import TextIO

from .models import CLEAN, ERROR, INFECTED, SKIPPED, SUSPICIOUS


class Style:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self.paint("1", text)

    def dim(self, text: str) -> str:
        return self.paint("2", text)

    def red(self, text: str) -> str:
        return self.paint("1;31", text)

    def yellow(self, text: str) -> str:
        return self.paint("33", text)

    def green(self, text: str) -> str:
        return self.paint("32", text)

    def cyan(self, text: str) -> str:
        return self.paint("36", text)


def make_style(stream: TextIO = sys.stdout) -> Style:
    enabled = stream.isatty() and "NO_COLOR" not in os.environ
    return Style(enabled)


STATUS_TEXT = {
    CLEAN: "TEMİZ",
    SUSPICIOUS: "ŞÜPHELİ",
    INFECTED: "ENFEKTE",
    ERROR: "HATA",
    SKIPPED: "ATLANDI",
}


def status_label(style: Style, status: str) -> str:
    text = f"[{STATUS_TEXT[status]}]".ljust(12)
    if status in (INFECTED, ERROR):
        return style.red(text)
    if status == SUSPICIOUS:
        return style.yellow(text)
    if status == CLEAN:
        return style.green(text)
    return style.dim(text)


def severity_label(style: Style, severity: str) -> str:
    text = f"[{severity.upper()}]"
    if severity in ("critical", "high"):
        return style.red(text)
    if severity == "medium":
        return style.yellow(text)
    return style.dim(text)


def banner(style: Style, version: str) -> str:
    return style.bold(style.cyan(f"Anti Vrvex {version}"))
