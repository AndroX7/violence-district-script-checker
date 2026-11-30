# RobloxChecker 0.5.0-rc.1

**Status: KANDIDAT PENGUJIAN WINDOWS — belum tervalidasi untuk penggunaan pada pemain.**

Belum ada pengujian di Windows. Jangan dibagikan ke pemain sebelum `docs/WINDOWS_TEST_RESULTS.md` terisi hasil aktual
dan sudah ditinjau. Exe ini belum ditandatangani (code signing), jadi SmartScreen/antivirus mungkin memberi peringatan.

## Isi paket
| File | Fungsi |
|---|---|
| `RobloxChecker.exe` | Self-contained single file, win-x64, .NET 10. Tidak butuh runtime terpasang. |
| `checker.config.json`, `indicators.json` | Konfigurasi resource; indikator (kosong) |
| `validation\` | `Run-SmokeTests.ps1`, `Measure-Benchmark.ps1`, `Invoke-QueryHandle.ps1`, `Common.ps1`, `sysmon-validation.xml` |
| `docs\` | AUDIT, VALIDATION, WINDOWS_TEST_RESULTS (template), DETECTION_CAPABILITY, RULES, TESTING, contoh laporan SIMULASI |
| `SHA256SUMS.txt` | Hash semua file di paket |

## Perubahan sejak 0.4.0-rc.1 (hardening umum lintas loader)
Deteksi berdasarkan hal yang wajib dilakukan executor, bukan nama loader:
- **UI**: `OVERLAY_OVER_ROBLOX`, yaitu jendela topmost + layered/transparan yang menutupi Roblox (ESP/menu external).
- **Provenance**: `EXECUTABLE_PROVENANCE` per pelaku: tanda tangan, tanda packer (VMProtect/Themida/UPX/…, section RWX,
  entropi tinggi), waktu file, dan URL asal download (Mark-of-the-Web).
- **Akses**: scan tabel handle tiap 2 dtk selama 2 menit setelah Roblox mulai / 60 dtk setelah proses baru muncul,
  untuk menangkap injector yang cepat menutup handle.
- **Presence**: `ROBLOX_DIR_FOREIGN_BINARY` (DLL proxy/loader di folder versi Roblox, termasuk yang dipasang sebelum sesi).
- **Sudah ditutup sebelum dicek**: `EXECUTOR_FOLDER_FOUND` (pola folder di folder pengguna) dan `HISTORICAL_EXECUTION`
  (UserAssist/BAM/Compatibility Assistant, difilter ketat).
- **Channel**: named pipe baru selama sesi, dicocokkan ke indikator `pipe_name`.
- **Kernel**: `SUSPICIOUS_DRIVER`, `DRIVER_CHANGE_DURING_SESSION`, `CODE_INTEGRITY_STATUS`, dan
  `validation/Import-DriverIndicators.ps1` (driver rentan dari loldrivers.io → indikator sha256).
- Korelasi `EXECUTOR_BEHAVIOR_SUSPECTED` sekarang berbasis kategori (Akses/IPC/Folder/UI + penguat provenance).
- Perbaikan: enrichment hash exe pelaku tidak lagi diberi `scope=roblox_install`, yang sebelumnya bisa membuat exe
  non-Roblox dengan tanda tangan rusak dinilai "file Roblox diubah" (HIGH).
- Belum diuji di Windows.

## Perubahan 0.4.0-rc.1 (sejak 0.3.0-rc.1)
- Deteksi executor **external** (baca/tulis memori Roblox dari luar, tanpa inject dan tanpa localhost) tanpa Sysmon:
  `PROCESS_HANDLE_TO_ROBLOX` dari tabel handle Windows. Handle dengan hak tulis dihitung sebagai sinyal D.
- Korelasi baru: D/E + C (proses unsigned yang memegang handle memori Roblox) = REVIEW. `UNSIGNED_USER_PROCESS` sekarang
  juga dicatat untuk pemilik handle tersebut, termasuk yang sudah berjalan sebelum checker dimulai.
- Windows 11 24H2+ tanpa admin: proses elevated tidak bisa diperiksa dan dicatat sebagai `CHECK_UNAVAILABLE process_handles_owner`.
- Belum diuji di Windows (termasuk executor external yang memicu perubahan ini).

## Perubahan 0.3.0-rc.1 (sejak 0.2.0-rc.1)
- Sinyal executor tanpa daftar nama, aktif di semua mode dan tanpa admin:
  `LOCAL_IPC_TO_ROBLOX` (koneksi TCP localhost Roblox ke proses lain), `EXECUTOR_FOLDER_PATTERN`
  (folder autoexec + workspace/Monaco), `UNSIGNED_USER_PROCESS` (konteks).
- Korelasi per pelaku `EXECUTOR_BEHAVIOR_SUSPECTED`: A+B = REVIEW, akses tulis Sysmon + A/B = HIGH.
- Salinan script dari folder executor yang terdeteksi ke `<laporan>_scripts\` (inventaris awal + pemantauan selama sesi,
  termasuk file sementara yang langsung dihapus). Matikan dengan `CaptureExecutorScripts=false`.
- Batas: script yang dikirim langsung ke memori Roblox tanpa file tidak terlihat. Parsing `GetExtendedTcpTable` belum diuji di Windows.

## Perubahan 0.2.0-rc.1 (sejak 0.1.0)
- Setiap pemeriksaan yang ditolak mencatat nama API dan kode Win32/HRESULT. Penyebabnya tidak lagi ditebak.
- `--validation-watch-dir <folder>` untuk menguji event file nyata di folder milik tester, tanpa menyentuh Roblox.
- `--version`. Status build tampil di console dan di header laporan.
- Saat jendela console ditutup, checker menunggu ≤ 4,5 dtk supaya ringkasan sempat ditulis (belum teruji di Windows).
- Ringkasan resource berisi rata-rata dan puncak CPU, private, working set, dan antrean.
- Perbaikan bug dari audit: lihat `docs/AUDIT.md` (11 item, termasuk pemantauan Downloads yang tidak disengaja
  dan jumlah event terlewat yang terlalu kecil).

## Keterbatasan yang diketahui
Lihat `docs/AUDIT.md` (matriks status) dan `docs/DETECTION_CAPABILITY.md`. Ringkasnya: ETW belum tersedia,
deteksi injection butuh Sysmon yang dipasang pemilik PC, dan skrip validasi PowerShell belum pernah dijalankan.
