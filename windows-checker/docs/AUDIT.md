# Audit implementasi terhadap spesifikasi — 0.2.0-rc.1

Status rilis: **kandidat pengujian Windows. Belum tervalidasi untuk penggunaan pada pemain.**

Audit ini dilakukan dengan membaca kode dan menjalankan test di macOS. **Tidak ada Windows yang tersedia** saat audit.

## Arti kategori

| Kategori | Arti |
|---|---|
| **implemented** | Kodenya ada. Logikanya diuji otomatis atau dijalankan dengan proses sungguhan di macOS, dan tidak bergantung pada API Windows. |
| **simulated-only** | Logika dan pipeline-nya diuji, tetapi hanya dengan input sintetis. Sumber datanya di Windows belum pernah menghasilkan data untuk bagian ini. |
| **untested-on-Windows** | Kodenya ada dan berhasil dikompilasi untuk `win-x64`, tetapi belum pernah dieksekusi di Windows. |
| **unavailable** | Belum diimplementasikan. Laporan menulisnya sebagai "belum tersedia" atau "unavailable". |

Satu fitur bisa berada di dua kategori, misalnya logika *implemented* tetapi sumber datanya *untested-on-Windows*.

## Matriks

### A. Platform dan arsitektur
| Persyaratan | Status | Catatan |
|---|---|---|
| Console C#, .NET LTS (10) | implemented | Build dan publish `win-x64` berhasil. |
| Dependency minimal | implemented | Hanya `System.Diagnostics.EventLog`. |
| Pemisahan collector / aturan / laporan | implemented | Collector → `EventBus` → `Processor` (`RuleEngine`, `Correlator`) → `ReportWriter`. |
| Read-only terhadap Roblox, hak minimum | untested-on-Windows | Kode hanya meminta `PROCESS_QUERY_LIMITED_INFORMATION`, Toolhelp module snapshot, dan `PROCESS_QUERY_INFORMATION` (Advanced). Manifest `asInvoker`. |
| Akses ditolak → catat lalu lanjut | implemented + untested-on-Windows | Diuji dengan fake inspector. Pencatatan API dan kode Win32 yang sebenarnya belum terlihat di Windows. |

### B. Mode
| Persyaratan | Status | Catatan |
|---|---|---|
| Basic: inventaris proses | untested-on-Windows | Logika rekonsiliasi dan PID reuse: implemented (unit test). |
| Basic: metadata/hash/tanda tangan | hash: implemented. Tanda tangan: untested-on-Windows | `WinVerifyTrust` belum pernah dijalankan. |
| Basic: pemantauan file | implemented (FileSystemWatcher macOS) + untested-on-Windows | |
| Basic: log historis Sysmon/4688 | simulated-only + untested-on-Windows | |
| Basic: kesehatan checker | implemented (macOS) | Private bytes tidak tersedia di macOS. |
| Enhanced: Sysmon live | simulated-only + untested-on-Windows | Mapper diuji dengan field sintetis. |
| Enhanced: korelasi | implemented | Unit test dan simulasi. |
| Enhanced: pipe/jaringan | simulated-only | |
| Enhanced: startup/service/task/driver terkait temuan | untested-on-Windows | Tidak ada test sama sekali, karena butuh registry/Task Scheduler. |
| Advanced: peta memori (metadata) | untested-on-Windows | `VirtualQueryEx`. Di simulasi hanya ringkasan palsu. |
| Advanced: ETW | **unavailable** | Belum diimplementasikan. Laporan menulis "belum tersedia". |
| Tidak memasang Sysmon/service/driver/audit policy | implemented | Tidak ada kode yang melakukannya. S12 memverifikasi tidak ada service, task, atau Run key baru. |

### C. Proses dan modul
| Persyaratan | Status | Catatan |
|---|---|---|
| Proses sudah berjalan / baru dibuka / berhenti / restart / banyak proses | implemented (logika) + untested-on-Windows | |
| Identitas PID + waktu mulai / ProcessGuid | implemented | Jika `GetProcessTimes` gagal, waktu mulai menjadi `unknown` dan PID reuse **tidak** bisa dideteksi. Ini dicatat di evidence `details_partial`. |
| Timestamp ISO 8601 + offset | implemented | |
| Parent process (dengan cek PID parent dipakai ulang) | implemented + untested-on-Windows | |
| Versi file, SHA-256, penerbit, status tanda tangan | hash/versi: implemented; tanda tangan: untested-on-Windows | |
| Modul relevan + identitas file | untested-on-Windows | Kemungkinan ditolak. Penyebab penolakan **tidak** ditebak; yang dicatat API dan kode Win32. |
| Deteksi tidak hanya dari nama/unsigned/lokasi/overlay | implemented | Unit test `Unsigned_or_unknown_location_alone_is_not_an_indication`. |
| Indikator dapat diperbarui, dengan sumber/tanggal/jenis/alasan; kosong tetap jalan | implemented | |

### D. Event, injection, korelasi
| Persyaratan | Status | Catatan |
|---|---|---|
| Sysmon 1/3/5/6/7/8/10/17/18/25 | simulated-only + untested-on-Windows | Nama field mengikuti skema Sysmon, termasuk `SourceProcessGUID` (huruf besar) di event 10. Belum diverifikasi terhadap Sysmon nyata. |
| Filter ke Roblox + proses terkait + rentang sesi | implemented | |
| Observasi / interpretasi / keterbatasan terpisah | implemented | |
| SUSPECTED_INJECTION dengan aturan terdokumentasi | implemented (simulasi) | Belum pernah terlihat pada data nyata. Rasio false positive tidak diketahui. |
| Korelasi berbasis identitas + waktu, jendela terbatas | implemented | |
| Tanpa persentase keyakinan | implemented | |
| Peta memori: metadata, tanpa dump, CHECK_UNAVAILABLE | untested-on-Windows | |
| Aktivitas checker diberi label | implemented (simulasi) | Sejak RC1 juga untuk event historis dari exe checker yang sama. |

### E. Integritas file
| Persyaratan | Status | Catatan |
|---|---|---|
| Lokasi instalasi dari bukti lokal, tanpa scan drive | untested-on-Windows | |
| Create/change/delete/rename | implemented (macOS) + untested-on-Windows | S05 memakai folder uji untuk event nyata di Windows. |
| Hash sebelum/sesudah | implemented | Snapshot sesi vs hash baru. |
| Snapshot ≠ baseline; INTEGRITY_MISMATCH hanya dengan baseline | implemented | |
| Update resmi sebagai penjelasan | implemented | Dideteksi dari folder `version-*` baru. Update yang memakai ulang folder lama tidak dikenali. |
| File terkunci / hilang / berubah saat hashing / overflow watcher | implemented (unit test, rescan) | Overflow sungguhan belum pernah dipicu. |
| Observasi dulu, enrichment menyusul dengan EventId sama | implemented | |

### F. Sumber tambahan
| Persyaratan | Status | Catatan |
|---|---|---|
| Log historis terbatas, HISTORICAL | simulated-only + untested-on-Windows | |
| Startup/service/task/driver: read-only, terkait temuan | untested-on-Windows | Target `.lnk` di folder Startup tidak di-resolve (**unavailable**). |
| Pipe/jaringan: metadata saja | simulated-only | |

### G. Resource
| Persyaratan | Status | Catatan |
|---|---|---|
| Event-driven, tanpa busy loop, interval 10/30 dtk | implemented | |
| Satu worker hashing, streaming buffer tetap, cache terbatas | implemented | Peta memori (Advanced) berjalan di thread loop proses, bukan di worker hash. Waktunya dibatasi 2 dtk per proses. |
| Antrean terbatas, payload terbatas, dedup | implemented | |
| Load shedding + MONITORING_GAP + stop tertib | implemented | Jalur memori keras belum pernah terpicu dalam pengujian. |
| Pengukuran tiap 5 dtk, agregat per fase | implemented | Sejak RC1 ada rata-rata antrean, private, dan working set. |
| Target CPU 1–2% / private 100 MiB | **belum terukur di Windows** | Angka macOS ada di `TESTING.md`. Private bytes tidak terukur di macOS. |

### H–J. Laporan, privasi, penghentian
| Persyaratan | Status | Catatan |
|---|---|---|
| Desktop via Known Folder, OneDrive | untested-on-Windows | |
| Tidak menimpa, satu writer, batas ukuran + cadangan ringkasan | implemented | |
| Flush ≤ ~1 dtk, HIGH langsung | implemented | |
| Sanitasi | implemented | |
| Writer gagal → error, tidak mengklaim aktif | implemented (unit test) | Kegagalan di tengah sesi pada disk nyata belum diuji. |
| Privasi (tanpa command line, redaksi profil, lokal) | implemented | |
| Ctrl+C / SIGTERM | implemented (macOS, sinyal sungguhan) | |
| Tutup jendela (CTRL_CLOSE) | **untested-on-Windows** | Sejak RC1 handler menunggu ≤ 4,5 dtk. Belum terbukti ringkasan sempat ditulis. |

## Bug yang ditemukan saat audit RC (sudah diperbaiki di 0.2.0-rc.1)

| # | Bug | Dampak | Perbaikan | Test regresi |
|---|---|---|---|---|
| 1 | Folder `RobloxPlayerLauncher.exe` / `RobloxCrashHandler.exe` ikut dipantau sebagai folder versi | Launcher yang dijalankan dari Downloads membuat **Downloads dipantau rekursif**, melanggar larangan scan profil | Hanya folder `RobloxPlayerBeta.exe`/`RobloxStudioBeta.exe` yang boleh dipantau (ProcessTracker dan InstallLocator) | `Launcher_directory_is_never_treated_as_version_dir` |
| 2 | Folder proses yang gagal dipantau (mis. WindowsApps) dicoba ulang tiap 10 dtk tanpa dicatat | Kegagalan tidak terlihat di laporan | Dicatat sekali sebagai `CHECK_UNAVAILABLE check=file_monitor_running_dir`, tanpa retry | — (butuh Windows) |
| 3 | `Drain` bisa berjalan bersamaan dengan processor yang belum berhenti saat shutdown | Race pada struktur yang tidak thread-safe | `Drain` hanya dipanggil jika processor sudah selesai; jika tidak, dicatat di keterbatasan | — |
| 4 | MONITORING_GAP yang digabung dedup tidak menjumlahkan event terlewat | Ringkasan **meremehkan** jumlah event terlewat | `RecordRepeat` menjumlahkan `count × pengulangan` | `Merged_gap_events_still_count_all_missed_events` |
| 5 | Selama memori di atas soft limit, evaluasi CPU/antrean tidak pernah jalan | Throttle CPU tidak aktif saat memori tinggi | Trim cache maksimal 1×/menit, evaluasi lain tetap berjalan | — |
| 6 | CHECK_UNAVAILABLE menulis "Windows/anti-cheat menolak akses" | Menebak penyebab tanpa bukti | Catat `api`, `win32_error`, `reason` apa adanya, plus catatan bahwa penyebab tidak dipastikan | `Check_unavailable_records_api_and_error_code_without_guessing_cause` |
| 7 | Kegagalan `QueryFullProcessImageNameW`/`GetProcessTimes` diam-diam diabaikan | Path/waktu mulai kosong tanpa penjelasan | Dicatat di `details_partial` dengan kode Win32 | — |
| 8 | Error parsing event Sysmon hanya dihitung, tidak dilaporkan | Event hilang tanpa MONITORING_GAP | Setiap kegagalan → MONITORING_GAP dengan nama API dan HRESULT | — |
| 9 | Event Sysmon historis dari sesi checker sebelumnya tidak diberi label CHECKER_SELF | Bisa tampil sebagai akses proses lain | Dicocokkan dengan path exe checker | `Historical_events_from_previous_checker_run_are_labeled_self` |
| 10 | Scope hash enrichment selalu `roblox_install` | Aturan BadDigest bisa terpicu untuk file di luar instalasi | Scope diambil dari observasi | Sebagian: scope observasi diuji di `Validation_dir_events_are_real_watcher_events_marked_info`; scope job hash belum diuji langsung |
| 11 | Menutup jendela console bisa mengakhiri proses sebelum ringkasan ditulis | Laporan tanpa ringkasan | Handler SIGHUP/SIGTERM menunggu ≤ 4,5 dtk | Belum teruji di Windows (S11) |

## Risiko terbuka (belum bisa dinilai tanpa Windows)
- Kode error yang benar-benar dikembalikan Windows untuk `OpenProcess`, Toolhelp module snapshot, dan `VirtualQueryEx` terhadap Roblox.
- Apakah `WinVerifyTrust` dengan `WTD_CACHE_ONLY_URL_RETRIEVAL` tetap menghasilkan `Valid` untuk exe Roblox tanpa akses jaringan.
- Volume event Sysmon nyata dari proses Roblox (event 3/7), dan apakah batas 500/dtk cukup.
- Apakah folder versi Roblox ditulis saat runtime. Jika ya, akan muncul REVIEW palsu untuk FILE_CHANGED.
- False positive SUSPECTED_INJECTION dari overlay (Discord, Steam, NVIDIA, RTSS, OBS) pada PC pemain.
- Skrip PowerShell validasi **belum pernah dijalankan dan belum dicek sintaksnya** (PowerShell tidak tersedia di mesin build).
