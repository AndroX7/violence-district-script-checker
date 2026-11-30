# Roblox Checker (Violence District) — checker lokal Windows

Aplikasi console C# (.NET 10 LTS) untuk dijalankan **secara sadar oleh pemain di PC mereka sendiri**. Checker ini
membantu meninjau indikasi script executor, injection, manipulasi file, dan aktivitas yang terkait Roblox. Hasilnya
satu laporan `.txt` UTF-8 per sesi di Desktop: `Roblox_Check_Report_YYYYMMDD_HHMMSS.txt`.

> **Versi 0.2.0-rc.1: kandidat pengujian Windows, belum tervalidasi untuk penggunaan pada pemain.**
> Belum pernah dijalankan di Windows. Status per fitur ada di [docs/AUDIT.md](docs/AUDIT.md), prosedur uji ada di
> [docs/VALIDATION.md](docs/VALIDATION.md), dan kemampuan deteksi dengan indikator kosong dijelaskan di
> [docs/DETECTION_CAPABILITY.md](docs/DETECTION_CAPABILITY.md).

Checker ini **tidak membuktikan cheating**. Laporannya memisahkan observasi, interpretasi, dan keterbatasan. Aturan
lengkapnya ada di [docs/RULES.md](docs/RULES.md).

## Arsitektur

```
 Collector (penghasil observasi)              Pipeline (satu thread processor)            Output
 ─────────────────────────────────           ─────────────────────────────────          ─────────────
 ProcessTracker   (Toolhelp32, tiap 10 dtk) ┐
 FileMonitor      (FileSystemWatcher)        │   EventBus (antrean terbatas, drop dihitung)
 Sysmon live      (EventLogWatcher)          ├─► Dedup → RuleEngine → ReportWriter (1 writer) ─► .txt di Desktop
 Log historis     (EventLogReader, 1x)       │          └► Correlator (jendela terbatas)
 ResourceMonitor  (tiap 5 dtk)               ┘          └► HashWorker (1 worker, debounce) ─┐
                                                                                            │ enrichment (EventId sama)
                                                 ◄──────────────────────────────────────────┘
```

- `src/RobloxChecker.Core` (lintas platform, bisa diuji): model, config, bus, dedup, korelasi, aturan, laporan,
  hashing, pemantauan file, pemantauan resource, pemetaan Sysmon/4688, dan orkestrasi sesi.
- `src/RobloxChecker` (exe): implementasi Windows (`Native/`, `Windows/`), mode `--simulate` (`Simulation/`), dan CLI.
- `tests/RobloxChecker.Tests`: unit test dan integrasi dengan fixture sintetis.

**Tradeoff resource**
- Tidak ada busy loop. Semua loop memakai `PeriodicTimer` atau event (FileSystemWatcher, EventLogWatcher).
- Tidak ada task per event. Hanya ada satu processor, satu worker hash, satu loop proses, dan satu loop resource.
- Proses baru di mode Basic baru terlihat saat rekonsiliasi (≤ 10 dtk), karena WMI process trace butuh admin dan
  lebih berat. Dengan Sysmon (Enhanced), event-nya real-time.
- Sysmon difilter di kode, bukan dengan XPath per path, karena path Roblox berubah tiap versi. Sebagai pengganti
  ada batas laju per detik, dan kelebihannya dicatat sebagai `MONITORING_GAP`.
- Hashing memakai streaming buffer tetap (128 KiB, `ArrayPool`), cache LRU+TTL terbatas, dan debounce 2 dtk untuk
  file yang ditulis berulang.

## Kebutuhan

- Windows 10/11 64-bit.
- Runtime: .NET 10 (LTS). Pilih salah satu cara distribusi:
  - **Framework-dependent** (kecil, ~1 MB). PC tujuan butuh [.NET 10 Runtime](https://dotnet.microsoft.com/download/dotnet/10.0).
  - **Self-contained single file** (~75 MB). Tidak butuh runtime terpasang.
- Dependency NuGet hanya `System.Diagnostics.EventLog` (untuk membaca log Sysmon/Security).
- Build: .NET 10 SDK. Bisa dibangun di Windows, macOS, atau Linux.

## Build

```powershell
cd windows-checker
dotnet test tests/RobloxChecker.Tests

# framework-dependent
dotnet publish src/RobloxChecker -c Release -r win-x64 --self-contained false -o publish

# self-contained single file
dotnet publish src/RobloxChecker -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish-sc
```

`checker.config.json` dan `indicators.json` ikut tersalin di samping exe.

## Menjalankan

```powershell
RobloxChecker.exe                         # mode Basic sampai Ctrl+C
RobloxChecker.exe --duration 30m          # berhenti otomatis setelah 30 menit
RobloxChecker.exe --mode enhanced         # + Sysmon live, korelasi, startup/service/task terkait temuan
RobloxChecker.exe --mode advanced         # + metadata peta memori berkala (ETW belum tersedia)
RobloxChecker.exe --output D:\Laporan     # folder lain selain Desktop
RobloxChecker.exe --simulate --yes --duration 60s   # skenario sintetis berlabel SIMULASI (juga jalan di macOS/Linux)
```

Saat mulai, checker menampilkan cakupan pemeriksaan dan menunggu Enter (bisa dilewati dengan `--yes`). Tekan
**Ctrl+C** untuk berhenti dengan tertib: collector dihentikan, antrean dihabiskan dalam waktu terbatas, ringkasan
ditulis, laporan di-flush, lalu semua resource dilepas. Tekan Ctrl+C kedua kalinya untuk keluar paksa.

Exit code: `0` tidak ditemukan indikator pada cakupan, `10` indikasi perlu ditinjau, `11` pemeriksaan tidak lengkap,
`2` OS tidak didukung, `3` laporan tidak bisa dibuat, `64` argumen salah.

### Mode

| Mode | Aktif | Butuh |
|---|---|---|
| **Basic** (default) | Inventaris proses Roblox (PID+waktu mulai, parent, path), metadata/SHA-256/tanda tangan exe dan modul yang dapat diakses, pemantauan file folder instalasi Roblox, log historis Sysmon/4688 (jika ada dan bisa dibaca), kesehatan checker | Tidak butuh admin. Log historis butuh admin atau grup *Event Log Readers*. |
| **Enhanced** | + Sysmon live (event 1, 3, 5, 6, 7, 8, 10, 17, 18, 25 jika diaktifkan di konfigurasi Sysmon), korelasi lintas proses, metadata pipe/jaringan (tanpa isi), Run/RunOnce/service/driver/task yang terkait temuan | Sysmon **sudah terpasang oleh pengguna**, dan hak baca lognya (Administrator atau *Event Log Readers*). |
| **Advanced** | + Metadata peta memori proses Roblox (`VirtualQueryEx`), tiap 300 dtk, maksimal 2 dtk per proses, tanpa dump. ETW: **belum tersedia**. | `PROCESS_QUERY_INFORMATION` ke proses Roblox. Jika ditolak, dicatat `CHECK_UNAVAILABLE` dengan nama API dan kode Win32 (penyebabnya tidak ditebak). |

Checker **tidak pernah** memasang Sysmon, service, atau driver, tidak mengubah audit policy, tidak meminta elevasi
(manifest `asInvoker`), dan tidak meminta hak akses proses lebih dari yang dibutuhkan:

| Pemeriksaan | Hak akses |
|---|---|
| Path dan waktu mulai proses | `PROCESS_QUERY_LIMITED_INFORMATION` |
| Daftar modul | Toolhelp32 module snapshot |
| Peta memori | `PROCESS_QUERY_INFORMATION` |
| Daftar jendela, driver aktif, named pipe, jejak eksekusi | Tidak membuka handle ke proses lain (`EnumWindows`, Service Control Manager, `\\.\pipe\`, registry read-only) |
| Pemilik handle memori ke Roblox (fallback Windows 11 24H2+) | `PROCESS_DUP_HANDLE` ke proses pemilik handle. Handle kandidat diduplikasi dengan hak `PROCESS_QUERY_LIMITED_INFORMATION` saja, lalu langsung ditutup. |

Checker tidak memakai `ReadProcessMemory` dan tidak meminta hak tulis apa pun. Jika Windows menolak suatu
pemeriksaan, hasilnya dicatat sebagai `CHECK_UNAVAILABLE` dan pemeriksaan lain tetap jalan.

Jalankan sebagai Administrator **hanya** kalau Anda ingin checker bisa membaca log Sysmon/Security dan akunnya tidak
termasuk grup *Event Log Readers*. Hak admin tidak dipakai untuk membuka proses dengan akses lebih luas.

## Privasi

- Semua data tetap lokal. Tidak ada upload, telemetry, atau cek reputasi cloud. Verifikasi tanda tangan memakai
  WinVerifyTrust tanpa cek revocation online.
- Checker tidak mengambil password, token, cookie, clipboard, screenshot, chat, riwayat browser, atau dokumen.
- Command line proses (Sysmon `CommandLine` dan 4688 `CommandLine`) tidak dibaca. Path profil pengguna diganti
  dengan `%USERPROFILE%`.
- Isi pipe atau isi trafik jaringan tidak dibaca; yang dicatat hanya metadatanya.
- **Pengecualian:** file script (`.lua`, `.luau`, `.txt`) di folder yang cocok pola executor (subfolder `autoexec` +
  `workspace`, dan sejenisnya) disalin ke folder `<nama laporan>_scripts` di samping laporan. Isi folder lain tidak dibaca;
  untuk mencari pola executor di folder pengguna, yang dibaca hanya nama folder. Matikan dengan `"CaptureExecutorScripts": false`.
- **Pengecualian:** jejak eksekusi Windows (UserAssist, BAM, Compatibility Assistant) dibaca untuk menemukan executor yang
  sudah ditutup sebelum pemeriksaan. Yang masuk laporan **hanya** `.exe` di Downloads/AppData/Temp/Desktop yang unsigned,
  ter-pack, sudah dihapus, atau berada di folder berpola executor. Program lain tidak dicatat. Matikan dengan
  `"ExecutionHistory": false`.
- Untuk exe pelaku sinyal, URL asal download dari Mark-of-the-Web (`Zone.Identifier`) dicatat tanpa query string.
- Untuk overlay, yang dicatat hanya nama class jendela, style, dan posisi. Judul jendela dan isi layar tidak diambil.
- Checker tidak menghapus file, menutup aplikasi, mengubah registry, atau mematikan antivirus/anti-cheat.
- Laporan `.txt` lokal **dapat diedit pemilik PC** dan bukan bukti yang tahan manipulasi.

## Laporan

Header berisi cakupan, privasi, aturan severity, indikator, dan status baseline. Setelah itu, satu baris per event:

```
Timestamp | Received | Written | EventId | Severity | EventType | Source | Evidence | Interpretation
```

- `Timestamp` adalah waktu kejadian, `Received` waktu diterima checker, dan `Written` waktu ditulis. Event yang
  terlambat diberi `late_by=…`.
- Enrichment (hash/tanda tangan) ditulis belakangan sebagai `<TYPE>.ENRICHMENT` dengan **EventId yang sama**.
- Event identik digabung: baris pertama ditulis langsung, lalu `REPEAT_SUMMARY` (count, first, last).
- Newline, karakter kontrol, karakter format Unicode, dan `|` di dalam data di-escape, sehingga data tidak bisa
  memalsukan baris atau kolom.
- Flush dilakukan per batch sekitar 1 dtk. Baris HIGH langsung di-flush ke disk.
- Batas ukuran default 50 MiB, dengan 64 KiB dicadangkan untuk ringkasan. Jika batas tercapai, sesi berhenti dengan
  tertib dan alasannya dicatat. File lama tidak pernah ditimpa (nama bentrok mendapat akhiran `_2`, `_3`, …).
- Desktop dicari lewat Known Folder (`Environment.SpecialFolder.DesktopDirectory`), sehingga redirect OneDrive
  ikut didukung. Jika gagal, checker menampilkan error dan meminta folder lain.

Contoh laporan: [docs/SAMPLE_REPORT_SIMULASI.txt](docs/SAMPLE_REPORT_SIMULASI.txt). Isinya data sintetis.

## Validasi

- Paket rilis kandidat: `./build-release.sh` menghasilkan `dist/RobloxChecker-<versi>-win-x64.zip` (exe, config,
  docs, skrip validasi, dan `SHA256SUMS.txt`).
- Prosedur uji Windows: [docs/VALIDATION.md](docs/VALIDATION.md). Skripnya ada di `validation/`
  (smoke test, benchmark ≥ 30 menit, konfigurasi Sysmon untuk PC uji).
- Status saat ini: [docs/TESTING.md](docs/TESTING.md) dan [docs/WINDOWS_TEST_RESULTS.md](docs/WINDOWS_TEST_RESULTS.md).
  **Belum ada hasil uji Windows.**
