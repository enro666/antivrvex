"""Anti Vrvex komut satırı arayüzü."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from . import APP_NAME, __version__
from .audit import run_audit
from .clamav import find_clamscan
from .config import PACKAGED_DATA, ConfigError, config_home, data_home, load_settings, user_quarantine_dir
from .engine import Engine, ScanOptions
from .hashes import load_hash_db, sha256_file
from .models import CLEAN, ERROR, INFECTED, SEVERITY_RANK, SKIPPED, SUSPICIOUS, FileReport
from .monitor import watch
from .quarantine import QuarantineError, delete_item, find_item, list_items, quarantine_file, restore_item
from .rules import RuleError, load_rules
from .scanner import scan_paths
from .timer import build_units, write_units
from .ui import banner, make_style, severity_label, status_label
from .update import UpdateError, update_from_manifest

EXIT_CLEAN = 0
EXIT_INFECTED = 1
EXIT_ERROR = 2
EXIT_SUSPICIOUS = 3

YES_ANSWERS = ("e", "evet", "y", "yes")


# ---------- yardımcılar ----------

def _hash_dirs(settings, extra) -> list[Path]:
    return [
        PACKAGED_DATA / "signatures",
        data_home() / "signatures",
        *(Path(p) for p in [*settings.extra_signature_dirs, *extra]),
    ]


def _rule_files(settings, extra) -> list[Path]:
    return [
        PACKAGED_DATA / "rules" / "builtin.json",
        *sorted((data_home() / "rules").glob("*.json")),
        *(Path(p) for p in [*settings.extra_rule_files, *extra]),
    ]


def build_engine(settings, extra_hashes=(), extra_rules=(), archives: bool = True) -> Engine:
    hash_db = load_hash_db(_hash_dirs(settings, extra_hashes))
    rules = load_rules(_rule_files(settings, extra_rules))
    options = ScanOptions(max_size=settings.max_size, archives=archives and settings.archives)
    return Engine(hash_db, rules, options)


def _clamav_binary(settings, disabled: bool) -> str | None:
    if disabled or not settings.use_clamav:
        return None
    return find_clamscan(settings.clamscan_path)


def _roots(paths) -> list[str]:
    return [str(Path(p).expanduser()) for p in paths]


def _exit_code(counts: Counter) -> int:
    if counts[INFECTED]:
        return EXIT_INFECTED
    if counts[ERROR]:
        return EXIT_ERROR
    if counts[SUSPICIOUS]:
        return EXIT_SUSPICIOUS
    return EXIT_CLEAN


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def _yes(prompt: str) -> bool:
    return _ask(prompt).lower() in YES_ANSWERS


def _quarantine(report: FileReport, qdir: Path) -> None:
    reason = ", ".join(dict.fromkeys(f.name for f in report.findings)) or "tespit"
    try:
        item = quarantine_file(Path(report.path), qdir, reason=reason, sha256=report.sha256)
        report.action = f"karantinaya alındı (kimlik {item.id[:8]})"
    except OSError as exc:
        report.action = f"karantina başarısız: {exc}"


def _print_report(report: FileReport, style, verbose: bool = False) -> None:
    if not verbose and report.status in (CLEAN, SKIPPED):
        return
    names = list(dict.fromkeys(f.name for f in report.findings))
    head = f"{status_label(style, report.status)} {report.path}"
    if names:
        head += style.dim("  → ") + ", ".join(names)
    elif report.detail:
        head += style.dim(f"  ({report.detail})")
    print(head)
    for finding in report.findings:
        print(f"      {severity_label(style, finding.severity)} {finding.source}: {finding.detail}")
    if report.action:
        print(f"      {style.cyan(report.action)}")


# ---------- komutlar ----------

def cmd_scan(args, settings, style) -> int:
    if args.max_size_mb:
        settings.max_size_mb = args.max_size_mb
    engine = build_engine(settings, args.hashes or [], args.rules or [], archives=not args.no_archives)
    excludes = [*settings.exclude, *(args.exclude or [])]
    clamav_bin = _clamav_binary(settings, args.no_clamav)
    roots = _roots(args.paths)
    jobs = args.jobs or settings.jobs
    qdir = user_quarantine_dir()
    warnings: list[str] = []
    counts: Counter = Counter()
    reports: list[FileReport] = []

    if not args.json:
        print(banner(style, __version__))
        print(style.dim("Hedef: " + ", ".join(roots)))
        if settings.use_clamav and not args.no_clamav:
            print(style.dim(f"ClamAV: {clamav_bin}" if clamav_bin
                            else "ClamAV: kurulu değil, yalnızca yerel kontroller çalışıyor"))
        print()

    started = time.monotonic()
    for report in scan_paths(roots, engine, excludes, jobs=jobs, clamav_bin=clamav_bin, warn=warnings.append):
        if args.quarantine and report.status == INFECTED:
            _quarantine(report, qdir)
        counts[report.status] += 1
        reports.append(report)
        if not args.json:
            _print_report(report, style, args.verbose)
    elapsed = time.monotonic() - started

    summary = {status: counts[status] for status in (CLEAN, SUSPICIOUS, INFECTED, ERROR, SKIPPED)}
    payload = {
        "version": __version__,
        "duration_seconds": round(elapsed, 2),
        "summary": summary,
        "warnings": warnings,
        "results": [r.to_dict() for r in reports],
    }
    if args.report:
        target = Path(args.report).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for message in warnings:
            print(style.yellow(f"uyarı: {message}"))
        print()
        print(style.bold(
            f"Tarama bitti ({elapsed:.1f} sn): {summary[CLEAN]} temiz, {summary[SUSPICIOUS]} şüpheli, "
            f"{summary[INFECTED]} enfekte, {summary[ERROR]} hata, {summary[SKIPPED]} atlanan"
        ))
    return _exit_code(counts)


def cmd_hash(args, settings, style) -> int:
    print(sha256_file(Path(args.file)))
    return EXIT_CLEAN


def cmd_quarantine(args, settings, style) -> int:
    qdir = user_quarantine_dir()
    if args.action == "list":
        items = list_items(qdir)
        if not items:
            print("Karantina boş.")
            return EXIT_CLEAN
        for item in items:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(item.quarantined_at))
            print(f"{item.id[:8]}  {when}  {item.reason[:28]:<28}  {item.original_path}")
        return EXIT_CLEAN

    if args.action == "restore":
        target = restore_item(qdir, args.id, to=args.to, force=args.force)
        print(f"Geri yüklendi: {target}")
        print(style.yellow("Uyarı: dosya zararlı olabilir; çalıştırmadan önce yeniden tarayın."))
        return EXIT_CLEAN

    item = find_item(qdir, args.id)
    if not args.yes:
        if not _yes(f"{item.original_path} kalıcı olarak silinecek. Onaylıyor musunuz? [e/H] "):
            print("İptal edildi.")
            return EXIT_CLEAN
    delete_item(qdir, args.id)
    print("Karantina öğesi silindi.")
    return EXIT_CLEAN


def cmd_watch(args, settings, style) -> int:
    engine = build_engine(settings, args.hashes or [], args.rules or [])
    excludes = [*settings.exclude, *(args.exclude or [])]
    clamav_bin = _clamav_binary(settings, args.no_clamav)
    roots = _roots(args.paths)
    qdir = user_quarantine_dir()

    def on_report(report: FileReport) -> None:
        if args.quarantine and report.status == INFECTED:
            _quarantine(report, qdir)
        if report.status != CLEAN:
            print(style.dim(f"[{time.strftime('%H:%M:%S')}]"), end=" ")
            _print_report(report, style)
            sys.stdout.flush()

    print(banner(style, __version__))
    print(style.dim(f"İzleniyor: {', '.join(roots)} (her {args.interval:g} sn). Çıkmak için Ctrl+C."))
    try:
        watch(
            roots,
            engine,
            excludes,
            interval=args.interval,
            scan_existing=args.scan_existing,
            clamav_bin=clamav_bin,
            warn=lambda message: print(style.yellow(f"uyarı: {message}")),
            on_report=on_report,
        )
    except KeyboardInterrupt:
        print("\nİzleme durduruldu.")
    return EXIT_CLEAN


def cmd_audit(args, settings, style) -> int:
    rules = load_rules(_rule_files(settings, []))
    findings = sorted(run_audit(args.root, rules), key=lambda f: -SEVERITY_RANK[f.severity])
    if args.json:
        print(json.dumps([asdict(f) for f in findings], ensure_ascii=False, indent=2))
    else:
        print(banner(style, __version__))
        print(style.dim(f"Denetim kökü: {args.root}"))
        if not findings:
            print(style.green("Şüpheli bir bulgu yok."))
        for finding in findings:
            print(f"{severity_label(style, finding.severity)} {finding.name}")
            print(f"      {finding.detail}")
    worst = max((SEVERITY_RANK[f.severity] for f in findings), default=0)
    if worst >= SEVERITY_RANK["high"]:
        return EXIT_INFECTED
    if worst >= SEVERITY_RANK["medium"]:
        return EXIT_SUSPICIOUS
    return EXIT_CLEAN


def cmd_update(args, settings, style) -> int:
    manifest = args.manifest or settings.update_manifest
    if not manifest:
        print("hata: manifest adresi yok. --manifest verin ya da yapılandırmaya update_manifest ekleyin.",
              file=sys.stderr)
        return EXIT_ERROR
    updated = update_from_manifest(manifest, data_home())
    if updated:
        print(style.green("Güncellendi: " + ", ".join(updated)))
    else:
        print("Güncellenecek dosya yok.")
    return EXIT_CLEAN


def cmd_info(args, settings, style) -> int:
    hash_db = load_hash_db(_hash_dirs(settings, []))
    rules = load_rules(_rule_files(settings, []))
    clam = _clamav_binary(settings, disabled=False)
    print(banner(style, __version__))
    print(f"İmza (karma) sayısı : {len(hash_db)}")
    print(f"Kural sayısı        : {len(rules)}")
    print(f"ClamAV              : {clam or 'kurulu değil'}")
    print(f"Veri klasörü        : {data_home()}")
    print(f"Yapılandırma        : {config_home() / 'config.toml'}")
    print(f"Karantina öğesi     : {len(list_items(user_quarantine_dir()))}")
    return EXIT_CLEAN


def cmd_check_rules(args, settings, style) -> int:
    rules = load_rules([Path(args.file)])
    print(style.green(f"{len(rules)} kural geçerli: {args.file}"))
    return EXIT_CLEAN


def cmd_timer(args, settings, style) -> int:
    units = build_units(target=args.target, calendar=args.calendar)
    dest = Path(args.dir).expanduser() if args.dir else Path.home() / ".config" / "systemd" / "user"
    if args.dry_run:
        for name, text in units.items():
            print(style.dim(f"# {dest / name}"))
            print(text)
        return EXIT_CLEAN
    for path in write_units(units, dest):
        print(f"yazıldı: {path}")
    print("Etkinleştirmek için:")
    print("  systemctl --user daemon-reload")
    print("  systemctl --user enable --now antivrvex-scan.timer")
    return EXIT_CLEAN


MENU = """
  1) Klasör tara
  2) Dosya tara
  3) Karantinayı listele
  4) Karantinadan geri yükle
  5) Sistem denetimi
  6) İmza veritabanını güncelle
  7) Veritabanı bilgisi
  0) Çıkış"""


def cmd_menu(args, settings, style) -> int:
    print(banner(style, __version__))
    while True:
        print(MENU)
        choice = _ask("\nSeçiminiz: ")
        if choice == "0" or choice == "":
            return EXIT_CLEAN
        try:
            if choice in ("1", "2"):
                kind = "Klasör yolu: " if choice == "1" else "Dosya yolu: "
                path = _ask(kind)
                if not path:
                    print("İptal edildi.")
                    continue
                argv = ["scan", path]
                if _yes("Enfekte dosyalar karantinaya alınsın mı? [e/H] "):
                    argv.append("--quarantine")
                main(argv)
            elif choice == "3":
                main(["quarantine", "list"])
            elif choice == "4":
                ident = _ask("Karantina kimliği (ilk birkaç karakter): ")
                if ident:
                    main(["quarantine", "restore", ident])
            elif choice == "5":
                main(["audit"])
            elif choice == "6":
                main(["update"])
            elif choice == "7":
                main(["info"])
            else:
                print("Geçersiz seçim.")
        except SystemExit:
            pass


# ---------- argüman ayrıştırma ----------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="antivrvex",
        description=f"{APP_NAME}: Linux için terminal tabanlı güvenlik tarayıcısı",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", type=Path, help="yapılandırma dosyası (varsayılan: ~/.config/antivrvex/config.toml)")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="dosya veya klasörleri tara")
    scan.add_argument("paths", nargs="+", help="taranacak yollar")
    scan.add_argument("--quarantine", action="store_true", help="enfekte dosyaları karantinaya al")
    scan.add_argument("--exclude", action="append", metavar="GLOB", help="hariç tutulacak yol deseni (tekrarlanabilir)")
    scan.add_argument("--hashes", action="append", metavar="DIR", help="ek imza klasörü")
    scan.add_argument("--rules", action="append", metavar="FILE", help="ek kural dosyası")
    scan.add_argument("--max-size-mb", type=int, help="taranacak en büyük dosya boyutu (MB)")
    scan.add_argument("--jobs", type=int, default=0, help="paralel iş parçacığı sayısı")
    scan.add_argument("--no-archives", action="store_true", help="arşiv içlerini tarama")
    scan.add_argument("--no-clamav", action="store_true", help="ClamAV kullanma")
    scan.add_argument("--json", action="store_true", help="sonuçları JSON olarak yazdır")
    scan.add_argument("--report", metavar="FILE", help="sonuçları JSON dosyasına yaz")
    scan.add_argument("-v", "--verbose", action="store_true", help="temiz ve atlanan dosyaları da göster")

    hash_cmd = sub.add_parser("hash", help="bir dosyanın SHA-256 değerini yazdır")
    hash_cmd.add_argument("file")

    quarantine = sub.add_parser("quarantine", help="karantina yönetimi")
    qsub = quarantine.add_subparsers(dest="action", required=True)
    qsub.add_parser("list", help="karantinadaki öğeleri listele")
    restore = qsub.add_parser("restore", help="karantinadan geri yükle")
    restore.add_argument("id", help="karantina kimliği (ilk birkaç karakter yeterli)")
    restore.add_argument("--to", help="farklı bir hedef yol")
    restore.add_argument("--force", action="store_true", help="hedef varsa üzerine yaz")
    delete = qsub.add_parser("delete", help="karantina öğesini kalıcı olarak sil")
    delete.add_argument("id")
    delete.add_argument("--yes", action="store_true", help="onay sormadan sil")

    watch_cmd = sub.add_parser("watch", help="klasörleri izle; yeni veya değişen dosyaları tara")
    watch_cmd.add_argument("paths", nargs="+")
    watch_cmd.add_argument("--interval", type=float, default=2.0, help="yoklama aralığı (saniye)")
    watch_cmd.add_argument("--quarantine", action="store_true")
    watch_cmd.add_argument("--scan-existing", action="store_true", help="başlangıçtaki dosyaları da tara")
    watch_cmd.add_argument("--exclude", action="append", metavar="GLOB")
    watch_cmd.add_argument("--hashes", action="append", metavar="DIR")
    watch_cmd.add_argument("--rules", action="append", metavar="FILE")
    watch_cmd.add_argument("--no-clamav", action="store_true")

    audit = sub.add_parser("audit", help="sistem denetimi (salt okunur)")
    audit.add_argument("--root", default="/", help="denetlenecek dosya sistemi kökü")
    audit.add_argument("--json", action="store_true")

    update = sub.add_parser("update", help="imza ve kuralları manifestten güncelle")
    update.add_argument("--manifest", help="manifest adresi (https)")

    sub.add_parser("info", help="veritabanı ve sistem bilgisi")

    check = sub.add_parser("check-rules", help="bir kural dosyasını doğrula")
    check.add_argument("file")

    timer = sub.add_parser("timer", help="düzenli tarama için systemd birimleri üret")
    timer.add_argument("--target", default="%h", help="taranacak yol (varsayılan: ana klasör)")
    timer.add_argument("--calendar", default="daily", help="systemd OnCalendar değeri")
    timer.add_argument("--dir", help="birimlerin yazılacağı klasör")
    timer.add_argument("--dry-run", action="store_true", help="dosyaları yazmadan göster")

    sub.add_parser("menu", help="etkileşimli menü")
    return parser


HANDLERS = {
    "scan": cmd_scan,
    "hash": cmd_hash,
    "quarantine": cmd_quarantine,
    "watch": cmd_watch,
    "audit": cmd_audit,
    "update": cmd_update,
    "info": cmd_info,
    "check-rules": cmd_check_rules,
    "timer": cmd_timer,
    "menu": cmd_menu,
}


def main(argv=None) -> int:
    # Çıktı bir boru hattında kesilirse (ör. `antivrvex info | head`) sessizce çık.
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    args = build_parser().parse_args(argv)
    style = make_style(sys.stdout)
    try:
        settings = load_settings(args.config)
    except ConfigError as exc:
        print(f"hata: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        return HANDLERS[args.command](args, settings, style)
    except (QuarantineError, RuleError, UpdateError, ConfigError, OSError, ValueError) as exc:
        print(f"hata: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print()
        return EXIT_ERROR
