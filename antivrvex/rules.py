"""Desen tabanlı kural motoru. Kurallar JSON dosyalarında tanımlanır.

Kural biçimi:
{
  "rules": [
    {
      "name": "Ad.Soyad",
      "severity": "high",            # info | low | medium | high | critical
      "description": "Açıklama",
      "filetypes": ["text", "elf"],  # boş ise tüm dosya türleri
      "strings": [
        {"id": "a", "type": "text|hex|regex", "value": "...", "nocase": false}
      ],
      "condition": "any"             # "any" | "all" | sayı
    }
  ]
}
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .models import SEVERITY_RANK

CONDITIONS = ("any", "all")
PATTERN_TYPES = ("text", "hex", "regex")


class RuleError(Exception):
    pass


@dataclass(frozen=True)
class Pattern:
    id: str
    regex: re.Pattern


@dataclass(frozen=True)
class Rule:
    name: str
    severity: str
    description: str
    patterns: tuple[Pattern, ...]
    condition: str | int
    filetypes: frozenset[str]

    def evaluate(self, data: bytes, file_type: str | None = None) -> list[str] | None:
        """Kural tutarsa eşleşen desen kimliklerini, tutmazsa None döndürür."""
        if self.filetypes and file_type not in self.filetypes:
            return None
        hits = [p.id for p in self.patterns if p.regex.search(data)]
        if self.condition == "any":
            matched = bool(hits)
        elif self.condition == "all":
            matched = len(hits) == len(self.patterns)
        else:
            matched = len(hits) >= int(self.condition)
        return hits if matched else None


def _compile_pattern(rule_name: str, spec: dict) -> Pattern:
    if not isinstance(spec, dict):
        raise RuleError(f"{rule_name}: desen bir nesne olmalı")
    try:
        pattern_id = str(spec["id"])
        kind = spec["type"]
        value = spec["value"]
    except KeyError as exc:
        raise RuleError(f"{rule_name}: desende eksik alan: {exc}") from exc
    if not isinstance(value, str) or not value:
        raise RuleError(f"{rule_name}: '{pattern_id}' deseni boş olamaz")

    flags = re.IGNORECASE if spec.get("nocase") else 0
    if kind == "text":
        regex = re.compile(re.escape(value.encode("utf-8")), flags)
    elif kind == "hex":
        try:
            raw = bytes.fromhex(value.replace(" ", ""))
        except ValueError as exc:
            raise RuleError(f"{rule_name}: geçersiz hex deseni: {value}") from exc
        if not raw:
            raise RuleError(f"{rule_name}: hex deseni boş olamaz")
        regex = re.compile(re.escape(raw), flags)
    elif kind == "regex":
        try:
            regex = re.compile(value.encode("utf-8"), flags)
        except re.error as exc:
            raise RuleError(f"{rule_name}: geçersiz düzenli ifade: {exc}") from exc
    else:
        raise RuleError(f"{rule_name}: bilinmeyen desen türü: {kind} (beklenen: {PATTERN_TYPES})")
    return Pattern(pattern_id, regex)


def _build_rule(spec: dict) -> Rule:
    if not isinstance(spec, dict):
        raise RuleError("kural bir nesne olmalı")
    name = spec.get("name")
    if not name:
        raise RuleError("adsız kural")
    severity = spec.get("severity", "medium")
    if severity not in SEVERITY_RANK:
        raise RuleError(f"{name}: geçersiz önem derecesi: {severity}")
    strings = spec.get("strings") or []
    if not strings:
        raise RuleError(f"{name}: en az bir desen gerekli")
    patterns = tuple(_compile_pattern(name, s) for s in strings)

    condition = spec.get("condition", "any")
    if isinstance(condition, int) and not isinstance(condition, bool):
        if not 1 <= condition <= len(patterns):
            raise RuleError(f"{name}: koşul 1 ile {len(patterns)} arasında olmalı")
    elif condition not in CONDITIONS:
        raise RuleError(f"{name}: geçersiz koşul: {condition}")

    return Rule(
        name=name,
        severity=severity,
        description=spec.get("description", ""),
        patterns=patterns,
        condition=condition,
        filetypes=frozenset(spec.get("filetypes", [])),
    )


def load_rules(files) -> list[Rule]:
    rules: list[Rule] = []
    for file in files:
        path = Path(file)
        try:
            with open(path, encoding="utf-8") as handle:
                document = json.load(handle)
        except FileNotFoundError as exc:
            raise RuleError(f"kural dosyası bulunamadı: {path}") from exc
        except json.JSONDecodeError as exc:
            raise RuleError(f"{path}: geçersiz JSON: {exc}") from exc

        specs = document.get("rules", []) if isinstance(document, dict) else None
        if not isinstance(specs, list):
            raise RuleError(f"{path}: 'rules' bir liste olmalı")
        for spec in specs:
            try:
                rules.append(_build_rule(spec))
            except RuleError as exc:
                raise RuleError(f"{path}: {exc}") from exc
    return rules
