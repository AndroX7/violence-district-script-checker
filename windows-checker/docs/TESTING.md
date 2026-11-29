# Status pengujian (0.2.0-rc.1)

Untuk prosedur Windows lihat [VALIDATION.md](VALIDATION.md); hasilnya dicatat di [WINDOWS_TEST_RESULTS.md](WINDOWS_TEST_RESULTS.md) (saat ini: belum dijalankan).

**Belum ada validasi di Windows.** Semua pengujian di bawah dijalankan di **macOS (Apple, 8 core), .NET SDK 10.0.404**.
Kode khusus Windows (Toolhelp32, `OpenProcess`, `VirtualQueryEx`, `WinVerifyTrust`, EventLog Sysmon/Security,
registry, scheduled task, dan Known Folder Desktop) **berhasil dikompilasi untuk `win-x64` tetapi belum pernah
dieksekusi**.

## Sudah dilakukan

### Build
- `dotnet build`: Core, aplikasi, dan test berhasil.
- `dotnet publish -r win-x64 --self-contained false`: berhasil (`RobloxChecker.exe` + DLL).
- `dotnet publish -r win-x64 --self-contained true -p:PublishSingleFile=true`: berhasil (~75 MB).

### Unit dan integrasi (`dotnet test`, 41 test, semua lulus di macOS)
Semua fixture sintetis. Tidak ada executor yang dijalankan, tidak ada injection, dan instalasi Roblox asli tidak
disentuh.

| Skenario dari spesifikasi | Test |
|---|---|
| Kegagalan penulisan laporan | `Writer_fails_cleanly_on_unwritable_directory`, `Writer_reports_failure_instead_of_claiming_success` |
| File lama tidak ditimpa | `Writer_never_overwrites_existing_report` |
| File dummy berubah/rename/hapus | `FileMonitor_reports_change_rename_delete_on_dummy_files`, `FileMonitor_rescan_finds_changes_missed_by_watcher` |
| Event duplikat dan burst | `Duplicate_burst_is_merged_with_count_and_first_last` (1500 event identik → 1 baris + REPEAT_SUMMARY) |
| PID dipakai ulang | `Tracker_detects_pid_reuse_as_exit_plus_new_process`, `Registry_resolves_reused_pid_by_event_time` |
| Event datang terlambat | `Late_event_within_window_still_correlates_by_event_time` |
| Sysmon tidak tersedia | `No_roblox_and_no_sysmon_reports_incomplete_not_clean` |
| Akses proses ditolak | `Tracker_reports_access_denied_once_and_continues`, `Tracker_snapshot_failure_is_check_unavailable_not_crash` |
| Antrean penuh dan monitoring gap | `Full_queue_is_reported_as_monitoring_gap_with_count` (1000 event ke antrean 256 → gap count=744) |
| Batas ukuran laporan | `Writer_size_limit_keeps_reserve_for_summary`, `Report_limit_stops_session_and_keeps_summary_within_limit` |
| Ctrl+C | `Ctrl_C_stops_session_cleanly_and_writes_summary` |
| Sanitasi baris | `Sanitizer_prevents_forged_lines_and_columns` |
| Aturan severity | test `Unsigned_…`, `Indicator_…`, `Injection_…`, `Checker_self_…`, `Mapper_…` |
| Regresi audit RC | `AuditFixTests` (6 test: folder launcher, api+kode error, jumlah gap, label self historis, scope folder validasi, setiap CHECK_UNAVAILABLE punya `api`) |

### Proses sungguhan (macOS, mode `--simulate`)
- **Sesi 40 dtk, mode Advanced.** Semua skenario muncul di laporan: SUSPECTED_INJECTION, CHECKER_SELF, dedup
  2000 event, event terlambat, PID reuse, file berubah/rename/hapus, enrichment dengan EventId sama, dan memory map.
- **Sesi 3 menit, mode Enhanced, beban ~50 event/dtk** (contohnya di `SAMPLE_REPORT_SIMULASI.txt`):
  - 10.629 event diterima dan diproses, 0 dibuang, 10.504 digabung sebagai duplikat. Laporan 295 baris (~100 KB).
  - CPU checker: startup rata-rata 0,48% (maks 1,05%), steady rata-rata 0,12% (maks 0,27%) dari total 8 core.
    Menurut `/usr/bin/time`: 2,52 dtk CPU dalam 180 dtk.
  - Memori: working set maksimum 75,7 MiB, RSS maksimum 76 MiB. **Private bytes tidak tersedia di macOS**, jadi
    target private memory belum terukur.
- **Ctrl+C sungguhan (SIGINT)** ke proses yang berjalan: berhenti dalam 0,04 dtk, ringkasan dan "AKHIR LAPORAN"
  tertulis, folder dummy simulasi terhapus. **SIGTERM** juga sudah diuji, hasilnya sama.

### Ulangan dengan build RC (macOS, simulasi 3 menit, Enhanced)
- 10.646 event diterima dan diproses, 0 terlewat, 10.519 digabung.
- CPU checker steady rata-rata 0,10% (puncak 0,21%) dari 8 core. Working set steady rata-rata 56,1 MiB (puncak 58,5 MiB),
  RSS maksimum 75 MiB (`/usr/bin/time`). Private bytes tetap tidak tersedia di macOS.

## Belum dilakukan
- **Skrip validasi PowerShell (`validation/*.ps1`) belum pernah dijalankan dan belum dicek sintaksnya.** PowerShell
  tidak tersedia di mesin build. Kesalahan skrip saat uji Windows harus dicatat sebagai bug.
- Menjalankan exe di Windows 10/11 sungguhan, termasuk dengan Roblox yang sedang berjalan.
- Hasil nyata `OpenProcess`, Toolhelp module snapshot, dan `VirtualQueryEx` terhadap Roblox dengan anti-cheat
  Hyperion. Dugaannya akan ditolak dan tercatat sebagai `CHECK_UNAVAILABLE`, tetapi belum diverifikasi.
- `WinVerifyTrust` dan nama penanda tangan pada file Roblox asli.
- Langganan Sysmon live dan pembacaan historis Sysmon/Security 4688, termasuk perilaku saat log tidak ada atau akses
  ditolak.
- Resolusi Desktop yang dialihkan ke OneDrive (memakai `Environment.SpecialFolder.DesktopDirectory`, yang secara
  dokumentasi memanggil Known Folder API).
- Pengukuran CPU dan private memory di Windows, termasuk mode Advanced, dan sesi panjang (lebih dari 1 jam).
- Penelusuran startup/service/task di Windows.
- Overflow buffer FileSystemWatcher yang sungguhan. Yang diuji baru jalur rescan-nya.

## Cara menguji di Windows (disarankan)
1. `dotnet test tests/RobloxChecker.Tests`
2. `RobloxChecker.exe --simulate --yes --duration 60s`, lalu periksa laporan SIMULASI di Desktop.
3. `RobloxChecker.exe --duration 10m` tanpa Roblox, lalu dengan Roblox berjalan. Bandingkan status `CHECK_UNAVAILABLE`
   dan statistik resource di ringkasan.
4. Untuk Enhanced: pasang Sysmon sendiri dengan konfigurasi pilihan Anda, jalankan checker sebagai Administrator,
   lalu `--mode enhanced`.
