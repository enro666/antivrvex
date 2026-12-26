# Anti Vrvex

Linux için terminal tabanlı, açık kaynak bir güvenlik tarayıcısı. Komut adı `antivrvex`.

Anti Vrvex dosyaları bilinen kötü karmalara göre tarar, sezgisel kontroller ve kural dosyalarıyla şüpheli içerikleri işaretler, arşivlerin içine bakar, isteğe bağlı olarak ClamAV'ı kullanır, enfekte dosyaları karantinaya alır ve sistemin kalıcılık noktalarını denetler.

## Gereksinimler

- Python 3.11 veya üstü
- Harici bağımlılık yok (yalnızca standart kütüphane)
- İsteğe bağlı: `clamscan` (ClamAV). Kuruluysa otomatik kullanılır.

## Kurulum

Kurmadan doğrudan çalıştırmak için (proje klasöründe):

```bash
python3 -m antivrvex --help
```

`antivrvex` komutunu her yerden çalıştırmak için `pipx` ile kurun. Arch'ta sistem Python'una doğrudan `pip install` yapmak PEP 668 nedeniyle engellenir:

```bash
sudo pacman -S python-pipx        # zaten kuruluysa atlayın
cd ~/antivrvex
pipx install --force .
pipx ensurepath                   # ilk kurulumda bir kez
```

Ardından terminali kapatıp yeniden açın ve `antivrvex --help` yazın. Proje dosyalarını güncellediğinizde aynı `pipx install --force .` komutunu tekrar çalıştırın.

## Kullanım

```bash
antivrvex scan ~/İndirilenler                 # klasörü tara
antivrvex scan dosya.zip -v                   # tek dosya, ayrıntılı çıktı
antivrvex scan ~/Downloads --quarantine       # enfekteleri karantinaya al
antivrvex scan ~/proje --exclude '*/node_modules/*' --json
antivrvex scan ~/veri --report /tmp/rapor.json

antivrvex watch ~/İndirilenler --quarantine   # klasörü sürekli izle
antivrvex audit                               # sistem denetimi (salt okunur)
antivrvex quarantine list
antivrvex quarantine restore 1a2b3c4d --to ~/geri
antivrvex quarantine delete 1a2b3c4d

antivrvex update --manifest https://ornek.org/antivrvex/manifest.json
antivrvex info
antivrvex check-rules kurallarim.json
antivrvex timer --dry-run                     # systemd ile düzenli tarama birimlerini göster
antivrvex menu                                # etkileşimli menü
```

### Çıkış kodları

| Kod | Anlamı |
|-----|--------|
| 0 | Temiz |
| 1 | Enfekte dosya veya yüksek önemli bulgu |
| 2 | Hata (yapılandırma, dosya, kural vb.) |
| 3 | Yalnızca şüpheli bulgular |

### Düzenli tarama

`antivrvex timer` iki systemd kullanıcı birimi üretir. Dosyaları yazmak için `antivrvex timer` çalıştırın, sonra şunları yapın:

```bash
systemctl --user daemon-reload
systemctl --user enable --now antivrvex-scan.timer
```

Birimler yalnızca etkinleştirildiğinde çalışır. Anti Vrvex kendi başına bir servis kurmaz.

## Yapılandırma

Dosya: `~/.config/antivrvex/config.toml` (ya da `--config` ile belirtilen dosya).

```toml
exclude = ["/proc/*", "/sys/*", "/dev/*", "/run/*", "*/node_modules/*"]
max_size_mb = 100          # bu boyuttan büyük dosyalar atlanır
jobs = 4                   # paralel iş parçacığı
archives = true            # zip ve tar içlerini tara
use_clamav = true
clamscan_path = ""         # boşsa PATH'te aranır
update_manifest = "https://ornek.org/antivrvex/manifest.json"
extra_signature_dirs = []  # ek *.txt imza klasörleri
extra_rule_files = []      # ek *.json kural dosyaları
```

Bilinmeyen bir anahtar hata verir. `exclude` yazarsanız varsayılan dışlamalar yerine yalnızca sizin listeniz kullanılır.

## Tespit yöntemleri

| Kaynak | Ne yapar | Karar |
|--------|----------|-------|
| Karma (`hash`) | Dosyanın SHA-256 değerini imza listesiyle karşılaştırır | Enfekte |
| Kurallar (`rule`) | `data/rules/builtin.json` ve kendi JSON kurallarınızdaki metin, hex veya düzenli ifadeleri arar | Yalnızca `critical` önemde ise enfekte, diğerleri şüpheli |
| ClamAV (`clamav`) | `clamscan` kuruluysa dosyaları onunla da tarar | Enfekte |
| Sezgisel (`heuristic`) | Çift uzantı, uzantı-içerik uyuşmazlığı, makro, yüksek entropi | Şüpheli |
| Arşiv (`archive`) | Zip ve tar içlerini diske çıkarmadan tarar; zip bombası ve şifreli içerik için uyarır | Şüpheli |
| Denetim (`audit`) | LD_PRELOAD, cron, systemd, otomatik başlatma, SUID, geçici klasörler, süreçler | Bulgu |

Karar kuralı: bilinen karma veya ClamAV eşleşmesi **enfekte** sonucu verir. Kural eşleşmeleri yalnızca önemi `critical` olduğunda enfekte sayılır, diğer kurallar ve sezgisel bulgular orta veya üstü önemdeyse **şüpheli** sonucu verir. Kurallar desen eşleşmesi olduğu için yanlış alarm verebilir; bu yüzden tek başlarına enfekte kararı vermezler. Yüksek entropi gibi bilgilendirici bulgular (`low`) karar vermez, `-v` ile görünür.

## Kural dosyası biçimi

```json
{
  "rules": [
    {
      "name": "Ornek.Desen",
      "severity": "high",
      "description": "Açıklama",
      "filetypes": ["text", "script"],
      "strings": [
        {"id": "a", "type": "regex", "value": "eval\\s*\\(", "nocase": true},
        {"id": "b", "type": "text", "value": "gizli"}
      ],
      "condition": "any"
    }
  ]
}
```

- `type`: `text`, `hex` (ör. `"7f 45 4c 46"`) veya `regex`
- `condition`: `any`, `all` ya da en az eşleşmesi gereken sayı
- `filetypes`: `text`, `script`, `elf`, `pe`, `macho`, `zip`, `pdf`, `binary` gibi türler. Boş bırakılırsa her dosyaya uygulanır.

Kuralları `antivrvex check-rules dosya.json` ile doğrulayabilirsiniz.

## İmza veritabanı

İmzalar `*.txt` dosyalarında, her satırda bir SHA-256 değeri ve isteğe bağlı bir ad olarak tutulur:

```
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f EICAR-Test-Dosyasi
```

Kullanıcı imzaları `~/.local/share/antivrvex/signatures/` klasörüne konur. `update` komutu da buraya yazar.

## Güncelleme

`update` komutu bir manifest okur:

```json
{
  "version": "2026.12.1",
  "files": [
    {"name": "hashes-2026.12.txt", "url": "hashes-2026.12.txt", "sha256": "..."},
    {"name": "ek-kurallar.json", "url": "https://ornek.org/ek-kurallar.json", "sha256": "..."}
  ]
}
```

- Yalnızca `https` adresleri kabul edilir. Yerel test için `localhost` istisnadır.
- Her dosya SHA-256 ile doğrulanır. Biri tutmazsa hiçbir dosyaya yazılmaz.
- `.txt` dosyaları imza, `.json` dosyaları kural olarak yerleştirilir.

## Karantina

Karantinaya alınan dosyanın izinleri sıfırlanır ve orijinal yolu ile izinleri bir JSON dosyasında saklanır. Dosyalar `~/.local/share/antivrvex/quarantine/` içinde durur.

`restore` komutu dosyayı tekrar yerine koyar, ama dosyanın zararlı olabileceği uyarısını her zaman gösterir. Geri yüklemeden önce yeniden tarayın.

## Proje yapısı

```
antivrvex/
  cli.py          komut satırı arayüzü ve menü
  engine.py       tek dosyayı tüm kontrollerden geçirir
  scanner.py      klasör gezme, dışlama, paralel tarama, ClamAV toplu tarama
  hashes.py       SHA-256 ve imza veritabanı
  rules.py        kural motoru
  analysis.py     dosya türü, çift uzantı, makro, entropi
  archives.py     zip ve tar içlerini güvenli okuma
  clamav.py       clamscan entegrasyonu
  quarantine.py   karantina
  monitor.py      klasör izleme (yoklama)
  audit.py        sistem denetimi
  update.py       manifest ile güncelleme
  timer.py        systemd birimleri
  config.py       ayarlar
  data/           yerleşik imzalar ve kurallar
tests/
  test_detection.py   tespit, kural, arşiv, ClamAV
  test_system.py      karantina, izleme, denetim, güncelleme, CLI
```

Testleri çalıştırmak için:

```bash
python3 -m unittest discover -s tests -v
```

## Sınırlar (dürüst liste)

- **Gerçek zamanlı koruma yok.** `watch` klasörleri yoklar. Çekirdek düzeyinde (fanotify) anlık engelleme ayrıca root yetkisi ve çekirdek desteği gerektirir; bu sürümde yok.
- **İmza veritabanı küçük.** Yerleşik listede yalnızca EICAR test dosyası var. Gerçek koruma için güncel bir imza kaynağı (ör. ClamAV veritabanı ya da kendi listeniz) gerekir.
- **Sezgisel kurallar yanılabilir.** Meşru kurulum betikleri, paketlenmiş yazılımlar ve makrolu belgeler şüpheli olarak işaretlenebilir. Bulguları inceleyin.
- **Manifest imzalı değil.** Güncellemeler HTTPS ve SHA-256 ile korunur, ama manifestin kendisi ayrı bir imza anahtarıyla doğrulanmaz.
- **Şifreli arşivler taranamaz.** Bunlar şüpheli olarak işaretlenir.
- **Bulut tabanlı itibar yok.** Bilinmeyen dosyalar için dış bir servise sorgu yapılmaz.
- **Bu bir antivirüs yerine geçmez.** Kritik sistemlerde profesyonel bir güvenlik çözümü ve düzenli yedek kullanın.

## Yol haritası

1. Kendi imza ve kural paketlerinizi yayınlayabileceğiniz bir manifest formatı ve imza anahtarı
2. fanotify tabanlı gerçek zamanlı koruma (root ve çekirdek desteğiyle)
3. Karantina kuyruğunda toplu işlemler ve HTML raporları
4. Paketlenmiş binary'ler için daha derin analiz
