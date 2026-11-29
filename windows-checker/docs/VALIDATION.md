# Prosedur validasi Windows — 0.2.0-rc.1

Tujuan dokumen ini: membuktikan di **Windows 10/11 64-bit sungguhan** bahwa event nyata masuk ke laporan, kegagalan
dicatat dengan benar, dan resource checker sesuai target. Sebelum prosedur ini dijalankan dan hasilnya ditinjau,
status rilis tetap **kandidat, belum tervalidasi untuk pemain**.

Aturan keamanan pengujian:
- **Tanpa injection.** Jangan menjalankan executor atau tool injection apa pun.
- **Jangan mengubah instalasi Roblox.** Event file nyata diuji di folder uji milik tester (`--validation-watch-dir`).
- Satu-satunya interaksi tambahan ke proses Roblox adalah `Invoke-QueryHandle.ps1` (S07, opsional). Skrip ini membuka
  handle `PROCESS_QUERY_LIMITED_INFORMATION` (hak baca info dasar, sama seperti Task Manager) lalu langsung menutupnya.
- Gunakan **akun Roblox uji (alt)**, bukan akun utama.
- Sysmon dipasang **manual oleh tester** di PC uji, bukan oleh checker, dan dilepas lagi setelah uji.

## 0. Persiapan

1. Ekstrak `RobloxChecker-0.2.0-rc.1-win-x64.zip` ke misalnya `C:\RobloxCheckerRC\`.
2. Verifikasi hash: `Get-FileHash .\RobloxChecker.exe -Algorithm SHA256`, lalu bandingkan dengan `SHA256SUMS.txt`.
3. Jalankan `.\RobloxChecker.exe --version`. Outputnya harus menampilkan `0.2.0-rc.1` dan status kandidat.
4. Jika SmartScreen atau antivirus memblokir exe (exe belum ditandatangani), catat kejadiannya di hasil uji.
   Jangan mematikan antivirus.
5. PowerShell: `Set-ExecutionPolicy -Scope Process Bypass`, atau jalankan skrip dengan
   `powershell -ExecutionPolicy Bypass -File ...`.

## 1. Smoke test (`validation\Run-SmokeTests.ps1`)

Skrip ini semi-interaktif. Ia meminta tester membuka/menutup Roblox atau menekan Ctrl+C, lalu memeriksa isi laporan
secara otomatis. Hasilnya disimpan di `Desktop\RobloxChecker_Validation_<waktu>_<user|admin>\`:
`smoke_results.csv`, `smoke_results.md`, `transcript.txt`, dan salinan semua laporan.

Urutan yang disarankan (total ±45–60 menit):

| Putaran | Hak | Sysmon | Perintah |
|---|---|---|---|
| 1 | PowerShell biasa | belum dipasang | `.\validation\Run-SmokeTests.ps1` |
| 2 | PowerShell **Run as administrator** | belum dipasang | `.\validation\Run-SmokeTests.ps1` |
| 3 | Administrator | pasang dulu: `Sysmon64.exe -accepteula -i validation\sysmon-validation.xml` | `.\validation\Run-SmokeTests.ps1 -Only S01,S06,S07,S12` |
| 4 (opsional) | biasa | Desktop dialihkan ke OneDrive | `.\validation\Run-SmokeTests.ps1 -Only S01,S02,S08` |

| Id | Skenario | Yang diperiksa otomatis |
|---|---|---|
| S01 | Lingkungan | Versi, OS, admin, Sysmon, path Desktop |
| S02 | Basic, Roblox belum dibuka | Laporan di Desktop, header, tidak ada PROCESS_SEEN, kesimpulan "tidak lengkap", exit 11, status log historis (dengan API/HRESULT jika ditolak) |
| S03 | Roblox dibuka saat checker berjalan, lalu ditutup | PROCESS_SEEN nyata (bukan SIMULASI) dengan waktu mulai, PROCESS_EXITED, SHA-256 exe = `Get-FileHash`, tanda tangan `Valid`, lokasi instalasi ditemukan, modul berhasil **atau** penolakan tercatat dengan `api` + `win32_error`, daftar temuan REVIEW/HIGH (untuk ditinjau sebagai false positive) |
| S04 | Roblox sudah berjalan sebelum checker | Terdeteksi pada rekonsiliasi pertama |
| S05 | Event file nyata | FILE_CREATED/CHANGED/RENAMED/DELETED dari FileSystemWatcher Windows di folder uji, `.txt` diabaikan, enrichment SHA-256 sama dengan `Get-FileHash` dan EventId-nya sama |
| S06 | Enhanced tanpa Sysmon | `live:sysmon` unavailable dengan nama API + HRESULT, tidak ada event Sysmon palsu |
| S07 | Enhanced dengan Sysmon | Event nyata Sysmon/1, /5, /10 (CHECKER_SELF dan query-only dari PowerShell = INFO), /3 dan /7 jika konfigurasi mengaktifkannya; tidak ada SUSPECTED_INJECTION (jika muncul, dicatat untuk ditinjau sebagai false positive) |
| S08 | Desktop/OneDrive | Laporan ada di Known Folder Desktop; jika dialihkan ke OneDrive, laporan juga tertulis di sana |
| S09 | Kegagalan logging | Folder output tidak ada → exit 3; folder tanpa izin tulis (ACL deny di folder uji) → exit 3; batas laporan 1 MiB dengan event file nyata → berhenti `REPORT_LIMIT`, ukuran ≤ 1 MiB, ringkasan ada |
| S10 | Ctrl+C | Berhenti ≤ 30 dtk, `USER_STOP`, ringkasan lengkap, handle file dilepas, tidak ada proses tersisa |
| S11 | Tombol X | Apakah ringkasan sempat tertulis (risiko yang diketahui) |
| S12 | Pelepasan resource | Tidak ada service, scheduled task, Run key, atau proses baru; folder sementara simulasi tidak tersisa |
| S13 | Simulasi di Windows | Sanity check saja. **Tidak menggantikan uji integrasi.** |

Langkah manual yang ditandai `MANUAL_CHECK` di hasil:
- **Prompt lokasi alternatif:** jalankan `RobloxChecker.exe --output Z:\tidak_ada` dari console. Harus muncul error
  dan permintaan folder lain. Isi dengan folder yang valid, lalu pastikan laporan dibuat di sana.
- **S09-opsional, writer gagal di tengah sesi:** colok flashdisk (misalnya `E:`), jalankan
  `RobloxChecker.exe --yes --output E:\`, tunggu 30 dtk, lalu cabut flashdisk. Yang diharapkan: console menampilkan
  `ERROR: laporan gagal ditulis ... Logging TIDAK aktif`, sesi berhenti, dan ringkasan dicetak ke console.
  Catat apa yang benar-benar terjadi.

## 2. Benchmark ≥ 30 menit (`validation\Measure-Benchmark.ps1`)

Roblox harus berjalan (sedang di dalam game) sepanjang pengukuran.

```powershell
# Basic, tanpa admin
.\validation\Measure-Benchmark.ps1 -Minutes 30 -Mode basic
# Enhanced dengan Sysmon (PowerShell administrator)
.\validation\Measure-Benchmark.ps1 -Minutes 30 -Mode enhanced
```

Output di `Desktop\RobloxChecker_Benchmark_<waktu>_<mode>\`:
- `benchmark_summary.md` berisi tabel CPU% rata-rata/puncak, private, dan working set untuk **checker**, **Sysmon**,
  **svchost EventLog**, dan **skrip sampler itu sendiri**, dipisah startup vs steady. Juga berisi pertumbuhan
  laporan (byte/menit), antrean rata-rata/puncak dari RESOURCE_STATS, event terlewat, enrichment yang dilewati,
  dan ringkasan resource internal checker.
- `benchmark_samples.csv` dan `report_growth.csv` berisi data mentah.

Batas pemisahan biaya:
- Angka checker hanya mencakup proses `RobloxChecker`.
- Sysmon diukur dari proses `Sysmon64`. Biaya driver kernel Sysmon **tidak** terlihat di angka ini.
- svchost EventLog bisa berbagi proses dengan layanan lain. Daftarnya ada di ringkasan, dan angkanya harus dianggap
  batas atas.

## 3. Pelaporan hasil

1. Isi `docs/WINDOWS_TEST_RESULTS.md` (salin dari template) dengan **hasil aktual**.
2. Lampirkan folder `RobloxChecker_Validation_*` dan `RobloxChecker_Benchmark_*`.
3. Untuk setiap `CHECK_UNAVAILABLE`, salin `api` dan `win32_error` apa adanya. **Jangan** menyimpulkan penyebabnya
   (anti-cheat, hak akses, PPL, dan lain-lain) tanpa bukti tambahan.
4. Untuk setiap REVIEW/HIGH yang muncul tanpa cheat, catat proses pelakunya. Ini data false positive.
5. Skrip yang error karena sintaks atau perilaku PowerShell juga dicatat sebagai bug, karena skrip ini belum pernah
   dijalankan sebelumnya.

## 4. Pembersihan PC uji

- `Sysmon64.exe -u` (jika dipasang untuk uji).
- Hapus folder `RobloxChecker_Validation_*` / `RobloxChecker_Benchmark_*` setelah hasil dikirim.
- Folder uji di `%TEMP%\rc_*` dihapus otomatis oleh skrip. Periksa lagi kalau skrip terhenti di tengah.
