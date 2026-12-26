import io
import json
import os
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from antivrvex.analysis import detect_type, shannon_entropy
from antivrvex.archives import iter_members
from antivrvex.clamav import find_clamscan
from antivrvex.config import PACKAGED_DATA
from antivrvex.engine import Engine, ScanOptions
from antivrvex.hashes import load_hash_db, sha256_bytes
from antivrvex.models import CLEAN, ERROR, INFECTED, SKIPPED, SUSPICIOUS
from antivrvex.rules import RuleError, load_rules
from antivrvex.scanner import scan_paths

# EICAR test dizisi, kaynak kodda gerçek bir dosya gibi görünmesin diye parçalanmıştır.
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" + "$H+H*"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
TEST_MARKER = "ANTIVRVEX-TEST-MARKER-7431"
BUILTIN_RULES = PACKAGED_DATA / "rules" / "builtin.json"

FAKE_CLAMSCAN = """#!/bin/sh
found=0
for a in "$@"; do
  case "$a" in
    --*) ;;
    *eicar*) echo "$a: Eicar-Test-Signature FOUND"; found=1 ;;
  esac
done
exit $found
"""


def builtin_engine(extra_rules=None, options=None) -> Engine:
    rule_files = [PACKAGED_DATA / "rules" / "builtin.json"]
    if extra_rules is not None:
        rule_files.append(Path(extra_rules))
    return Engine(
        load_hash_db([PACKAGED_DATA / "signatures"]),
        load_rules(rule_files),
        options or ScanOptions(),
    )


class TmpTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, data):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            data = data.encode("utf-8")
        path.write_bytes(data)
        return path


class HashTests(TmpTestCase):
    def test_eicar_hash(self):
        self.assertEqual(sha256_bytes(EICAR.encode("ascii")), EICAR_SHA256)

    def test_invalid_hash_line_is_rejected(self):
        self.write("bozuk.txt", "bu-bir-karma-degil\n")
        with self.assertRaises(ValueError):
            load_hash_db([self.tmp])

    def test_missing_directory_is_ignored(self):
        self.assertEqual(load_hash_db([self.tmp / "yok"]), {})


class DetectionTests(unittest.TestCase):
    def test_detect_type(self):
        cases = {
            b"\x7fELF\x02\x01": "elf",
            b"MZ\x90\x00": "pe",
            b"PK\x03\x04rest": "zip",
            b"%PDF-1.7": "pdf",
            b"#!/bin/sh\necho": "script",
            b"hello world": "text",
            b"\x00\x01\x02binary": "binary",
            b"": "empty",
        }
        for head, expected in cases.items():
            self.assertEqual(detect_type(head), expected, head)

    def test_entropy(self):
        self.assertEqual(shannon_entropy(b"aaaa"), 0.0)
        self.assertGreater(shannon_entropy(bytes(range(256))), 7.9)


class RuleTests(TmpTestCase):
    def make_rules(self, rules_doc):
        path = self.write("kurallar.json", json.dumps({"rules": rules_doc}))
        return load_rules([path])

    def test_text_rule(self):
        rules = self.make_rules([{
            "name": "Test.Marker", "severity": "high", "description": "test",
            "strings": [{"id": "m", "type": "text", "value": TEST_MARKER}],
            "condition": "any",
        }])
        self.assertIsNotNone(rules[0].evaluate(f"x {TEST_MARKER} y".encode()))
        self.assertIsNone(rules[0].evaluate(b"temiz"))

    def test_all_condition(self):
        rules = self.make_rules([{
            "name": "Iki", "severity": "medium",
            "strings": [{"id": "a", "type": "text", "value": "alpha"},
                        {"id": "b", "type": "text", "value": "beta"}],
            "condition": "all",
        }])
        self.assertIsNone(rules[0].evaluate(b"alpha"))
        self.assertEqual(rules[0].evaluate(b"alpha beta"), ["a", "b"])

    def test_count_condition(self):
        rules = self.make_rules([{
            "name": "Uc", "severity": "medium",
            "strings": [{"id": "a", "type": "text", "value": "alpha"},
                        {"id": "b", "type": "text", "value": "beta"},
                        {"id": "c", "type": "text", "value": "gamma"}],
            "condition": 2,
        }])
        self.assertIsNone(rules[0].evaluate(b"alpha"))
        self.assertIsNotNone(rules[0].evaluate(b"alpha gamma"))

    def test_hex_and_filetype_restriction(self):
        rules = self.make_rules([{
            "name": "Elf", "severity": "low",
            "strings": [{"id": "h", "type": "hex", "value": "7f 45 4c 46"}],
            "condition": "any", "filetypes": ["elf"],
        }])
        self.assertIsNotNone(rules[0].evaluate(b"\x7fELF....", "elf"))
        self.assertIsNone(rules[0].evaluate(b"\x7fELF....", "text"))

    def test_nocase(self):
        rules = self.make_rules([{
            "name": "Buyuk", "severity": "low",
            "strings": [{"id": "a", "type": "text", "value": "merhaba", "nocase": True}],
            "condition": "any",
        }])
        self.assertIsNotNone(rules[0].evaluate(b"MERHABA dunya"))

    def test_invalid_rules_are_rejected(self):
        with self.assertRaises(RuleError):
            self.make_rules([{"name": "X", "severity": "yuksek",
                              "strings": [{"id": "a", "type": "text", "value": "a"}]}])
        with self.assertRaises(RuleError):
            self.make_rules([{"name": "Y", "severity": "high",
                              "strings": [{"id": "a", "type": "regex", "value": "("}]}])
        with self.assertRaises(RuleError):
            self.make_rules([{"name": "Z", "severity": "high", "strings": []}])

    def test_builtin_pipe_rule_is_suspicious(self):
        script = b"#!/bin/sh\ncurl -fsSL https://example.com/install.sh | sh\n"
        report = builtin_engine().analyze("x", "kur.sh", script)
        self.assertEqual(report.status, SUSPICIOUS)
        self.assertIn("Script.Indirilen.Kabuga.Aktarma", [f.name for f in report.findings])

    def test_builtin_clean_script(self):
        report = builtin_engine().analyze("x", "merhaba.sh", b"#!/bin/sh\necho merhaba\n")
        self.assertEqual(report.status, CLEAN)


class EngineTests(TmpTestCase):
    def test_eicar_file_is_infected_by_hash(self):
        path = self.write("eicar.com", EICAR)
        report = builtin_engine().scan_file(path)
        self.assertEqual(report.status, INFECTED)
        self.assertEqual(report.sha256, EICAR_SHA256)
        self.assertEqual(report.findings[0].source, "hash")

    def test_clean_file(self):
        report = builtin_engine().scan_file(self.write("a.txt", "merhaba dünya"))
        self.assertEqual(report.status, CLEAN)

    def test_double_extension_is_suspicious(self):
        report = builtin_engine().analyze("x", "fatura.pdf.exe", b"plain text")
        self.assertEqual(report.status, SUSPICIOUS)
        self.assertIn("Çift uzantı", [f.name for f in report.findings])

    def test_executable_disguised_as_pdf(self):
        report = builtin_engine().analyze("x", "rapor.pdf", b"\x7fELF" + b"\x00" * 200)
        self.assertIn("Uzantı-içerik uyuşmazlığı", [f.name for f in report.findings])
        self.assertEqual(report.status, SUSPICIOUS)

    def test_high_entropy_executable_is_only_informational(self):
        report = builtin_engine().analyze("x", "paket.bin", b"\x7fELF" + os.urandom(128 * 1024))
        entropy = [f for f in report.findings if f.name == "Yüksek entropi"]
        self.assertEqual(len(entropy), 1)
        self.assertEqual(entropy[0].severity, "low")
        self.assertEqual(report.status, CLEAN)

    def test_macro_document(self):
        report = builtin_engine().analyze("x", "fatura.docm", b"PK\x03\x04" + b"x" * 50)
        self.assertIn("Makro içeren belge", [f.name for f in report.findings])
        self.assertEqual(report.status, SUSPICIOUS)

    def test_symlink_is_skipped(self):
        target = self.write("hedef.txt", EICAR)
        link = self.tmp / "baglanti.txt"
        os.symlink(target, link)
        self.assertEqual(builtin_engine().scan_file(link).status, SKIPPED)

    def test_max_size_is_enforced(self):
        path = self.write("buyuk.txt", EICAR)
        engine = builtin_engine(options=ScanOptions(max_size=10))
        self.assertEqual(engine.scan_file(path).status, SKIPPED)

    def test_missing_file_is_error(self):
        self.assertEqual(builtin_engine().scan_file(self.tmp / "yok.txt").status, ERROR)

    def test_custom_rule_file(self):
        rule_path = self.write("ozel.json", json.dumps({"rules": [{
            "name": "Ozel.Marker", "severity": "critical", "description": "özel işaret",
            "strings": [{"id": "m", "type": "text", "value": TEST_MARKER}],
        }]}))
        path = self.write("not.txt", f"icerik {TEST_MARKER}")
        report = builtin_engine(extra_rules=rule_path).scan_file(path)
        self.assertEqual(report.status, INFECTED)


class RegressionTests(TmpTestCase):
    """Yanlış alarmlara karşı korumalar: kural dosyasının kendi metni, belgeler, kabuk uzantıları."""

    def engine_with_rule(self, severity):
        rule_path = self.write("ozel.json", json.dumps({"rules": [{
            "name": "Ozel.Test", "severity": severity, "description": "test",
            "strings": [{"id": "m", "type": "text", "value": TEST_MARKER}],
        }]}))
        return builtin_engine(extra_rules=rule_path)

    def test_high_rule_is_suspicious_not_infected(self):
        path = self.write("not.txt", f"icerik {TEST_MARKER}")
        self.assertEqual(self.engine_with_rule("high").scan_file(path).status, SUSPICIOUS)

    def test_critical_rule_is_infected(self):
        path = self.write("not.txt", f"icerik {TEST_MARKER}")
        self.assertEqual(self.engine_with_rule("critical").scan_file(path).status, INFECTED)

    def test_builtin_rules_file_is_not_flagged(self):
        self.assertEqual(builtin_engine().scan_file(BUILTIN_RULES).status, CLEAN)

    def test_markdown_pipe_example_is_clean(self):
        report = builtin_engine().analyze(
            "x", "README.md", b"Kurulum:\n\n    curl -fsSL https://example.com/i.sh | sh\n")
        self.assertEqual(report.status, CLEAN)

    def test_shell_script_by_extension_is_suspicious(self):
        report = builtin_engine().analyze(
            "x", "kur.sh", b"curl -fsSL https://example.com/i.sh | sh\n")
        self.assertEqual(report.status, SUSPICIOUS)


class ArchiveTests(TmpTestCase):
    def test_zip_member_infected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("iyi.txt", "merhaba")
            archive.writestr("kotu.txt", EICAR)
        report = builtin_engine().analyze("a.zip", "a.zip", buf.getvalue())
        self.assertEqual(report.status, INFECTED)
        self.assertTrue(any("kotu.txt" in f.detail for f in report.findings))

    def test_tar_gz_member_infected(self):
        buf = io.BytesIO()
        data = EICAR.encode("ascii")
        with tarfile.open(fileobj=buf, mode="w:gz") as archive:
            info = tarfile.TarInfo("paket/eicar.com")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        report = builtin_engine().analyze("p.tar.gz", "p.tar.gz", buf.getvalue())
        self.assertEqual(report.status, INFECTED)

    def test_zip_bomb_is_suspicious(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("buyuk.bin", b"\x00" * (20 * 1024 * 1024))
        report = builtin_engine().analyze("bomba.zip", "bomba.zip", buf.getvalue())
        self.assertEqual(report.status, SUSPICIOUS)
        self.assertIn("Arşiv tam taranamadı", [f.name for f in report.findings])

    def test_non_archive_yields_nothing(self):
        self.assertEqual(list(iter_members(b"merhaba")), [])


class ScannerTests(TmpTestCase):
    def test_walk_with_excludes(self):
        self.write("klasor/temiz.txt", "merhaba")
        self.write("klasor/eicar.com", EICAR)
        self.write("klasor/atla/gizli.txt", EICAR)
        reports = list(scan_paths([str(self.tmp / "klasor")], builtin_engine(),
                                  excludes=["*/atla/*"], jobs=2))
        statuses = {Path(r.path).name: r.status for r in reports}
        self.assertEqual(statuses["eicar.com"], INFECTED)
        self.assertEqual(statuses["temiz.txt"], CLEAN)
        self.assertNotIn("gizli.txt", statuses)

    def test_missing_root_is_reported(self):
        reports = list(scan_paths([str(self.tmp / "yok")], builtin_engine()))
        self.assertEqual(reports[0].status, ERROR)

    def test_clamav_fake_binary(self):
        fake = self.write("fake-clamscan", FAKE_CLAMSCAN)
        os.chmod(fake, 0o755)
        self.write("sahte/eicar_ornek.txt", "merhaba")
        self.write("sahte/temiz.txt", "merhaba")
        reports = list(scan_paths([str(self.tmp / "sahte")], builtin_engine(),
                                  clamav_bin=str(fake)))
        statuses = {Path(r.path).name: r.status for r in reports}
        self.assertEqual(statuses["eicar_ornek.txt"], INFECTED)
        self.assertEqual(statuses["temiz.txt"], CLEAN)

    def test_missing_clamav_binary_warns_and_continues(self):
        self.write("s/temiz.txt", "merhaba")
        warnings = []
        reports = list(scan_paths([str(self.tmp / "s")], builtin_engine(),
                                  clamav_bin="/nonexistent/clamscan", warn=warnings.append))
        self.assertEqual(reports[0].status, CLEAN)
        self.assertTrue(warnings)

    def test_find_clamscan_missing(self):
        self.assertIsNone(find_clamscan("/nonexistent/clamscan"))


if __name__ == "__main__":
    unittest.main()
