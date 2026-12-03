# Kemampuan deteksi ketika `indicators.json` kosong

`indicators.json` bawaan **sengaja kosong**. Tidak ada hash atau nama executor yang dikarang. Dalam kondisi ini,
semua deteksi berasal dari **aturan perilaku dan integritas**. Tabel di bawah menjelaskan aturan mana yang masih
berfungsi, apa syaratnya, dan apa yang tidak bisa dideteksi.

## Masih berfungsi tanpa indikator

| Aturan | Severity | Syarat agar bisa terpicu | Catatan |
|---|---|---|---|
| `SUSPECTED_INJECTION` (remote thread + akses tulis dari proses yang sama ke Roblox) | HIGH | **Enhanced + Sysmon** dengan event 8 dan 10 aktif untuk target Roblox, plus hak baca log | Overlay (Discord, Steam, NVIDIA, RTSS, OBS) juga bisa memenuhi pola ini. Rasio false positive di PC nyata **belum diukur**. |
| `REMOTE_THREAD_OBSERVED` | REVIEW | Enhanced + Sysmon event 8 | |
| `PROCESS_ACCESS_OBSERVED` dengan hak tulis/operasi memori/buat thread | REVIEW | Enhanced + Sysmon event 10 untuk target Roblox | Task manager dan antivirus juga sering meminta hak ini. |
| `PROCESS_TAMPERING_OBSERVED` | HIGH | Enhanced + Sysmon event 25 | |
| Driver dengan status tanda tangan bukan `Valid` dimuat selama sesi | REVIEW | Enhanced + Sysmon event 6 | |
| Exe/DLL di folder versi Roblox berubah/dibuat/dihapus/di-rename selama sesi tanpa update terdeteksi | REVIEW | Basic (FileSystemWatcher) | Hanya perubahan **selama sesi**. Modifikasi yang dilakukan sebelum checker berjalan tidak terlihat dari aturan ini. |
| Isi file berbeda dari snapshot awal sesi | REVIEW | Basic | |
| Perubahan `ClientSettings` (FFlag) | REVIEW | Basic | Bloxstrap/Fishstrap melakukannya secara sah. |
| Tanda tangan Authenticode exe/DLL Roblox `BadDigest` | HIGH | Basic, jika `WinVerifyTrust` berfungsi | Ini satu-satunya pemeriksaan yang bisa melihat modifikasi **sebelum** sesi tanpa baseline. Belum diuji di Windows. |
| `INTEGRITY_MISMATCH` | HIGH | Basic + file `--baseline` tepercaya untuk versi yang sama | Tanpa baseline, aturan ini tidak pernah terpicu. |
| Proses anak dari Roblox | INFO (dicatat) | Enhanced + Sysmon event 1 | Tidak dijadikan indikasi. |
| Modul non-sistem di proses Roblox (daftar + hash + tanda tangan) | INFO | Basic, **jika** enumerasi modul diizinkan Windows | Kemungkinan ditolak (CHECK_UNAVAILABLE). Status unsigned atau lokasi tidak pernah dijadikan indikasi. |
| `EXECUTOR_BEHAVIOR_SUSPECTED` A+B (localhost ke Roblox + folder autoexec/workspace) | REVIEW | Basic, tanpa admin | Tanpa daftar nama. Executor yang memakai named pipe atau mengganti struktur folder bisa lolos. |
| `PROCESS_HANDLE_TO_ROBLOX` (handle `VM_READ`/`VM_WRITE`/`VM_OPERATION`/`CREATE_THREAD` ke Roblox) | REVIEW / INFO | Basic, tanpa Sysmon. Windows 11 24H2+ tanpa admin memakai fallback `DuplicateHandle`, yang **tidak bisa** memeriksa proses elevated; jalankan checker sebagai Administrator kalau executor dijalankan "Run as administrator". | Menangkap executor external yang tidak inject dan tidak memakai localhost. Lolos kalau executor membaca memori lewat driver kernel (tanpa handle) atau menutup handle di antara scan (tiap 10 dtk). Antivirus dan overlay juga memegang handle seperti ini. Belum diuji di Windows. |
| `EXECUTOR_BEHAVIOR_SUSPECTED` D/E/U + C | REVIEW | Basic | Proses unsigned/ter-pack yang memegang handle memori ke Roblox atau menggambar overlay di atasnya. |
| Scan handle rapat (burst) | — | Basic | Tiap 2 dtk selama 2 menit setelah Roblox mulai dan 60 dtk setelah proses baru muncul. Injector yang membuka-menutup handle dalam < 2 dtk tetap bisa lolos tanpa Sysmon. |
| `OVERLAY_OVER_ROBLOX` | REVIEW / INFO | Basic, tanpa admin | Menangkap ESP/menu external. Lolos kalau cheat menggambar di dalam proses Roblox (hook DirectX) atau memakai overlay milik aplikasi bertanda tangan valid (hijack overlay Discord/NVIDIA). |
| `ROBLOX_DIR_FOREIGN_BINARY` | REVIEW | Basic, tanpa admin | DLL proxy/loader di folder Roblox, termasuk yang dipasang sebelum sesi. Mod grafis juga terkena. |
| `EXECUTOR_FOLDER_FOUND` | REVIEW | Basic, tanpa admin | Executor yang terpasang/diekstrak walau sudah ditutup. Lolos kalau struktur foldernya diubah atau berada di luar folder yang dipindai. |
| `HISTORICAL_EXECUTION` | REVIEW / INFO (historis) | UserAssist + Compatibility Assistant tanpa admin; BAM butuh admin | Executor yang dijalankan lalu ditutup/dihapus sebelum pemeriksaan. UserAssist hanya mencatat program yang dibuka lewat Explorer/Start. Jejak bisa dihapus pengguna. |
| `SUSPICIOUS_DRIVER` / `DRIVER_CHANGE_DURING_SESSION` | REVIEW (HIGH dengan indikator) | Basic, tanpa admin | Driver unsigned, dari folder pengguna/Temp, filenya hilang, atau cocok daftar driver rentan (`Import-DriverIndicators.ps1`). Driver yang dipetakan manual tanpa service tidak terlihat. |
| `CODE_INTEGRITY_STATUS` | REVIEW / INFO | Basic, tanpa admin | Test-signing, debug kernel, atau Code Integrity mati. |
| `EXECUTOR_BEHAVIOR_SUSPECTED` D + A/B/U | HIGH | Basic (D dari tabel handle) atau Enhanced + Sysmon event 10/8 | |
| Salinan isi script di folder executor (autoexec, scripts, workspace, tab tersimpan, file sementara) | REVIEW / INFO | Basic, setelah pola folder B cocok | Script yang dikirim langsung ke memori Roblox tanpa file tidak terlihat. |
| `ROBLOX_THREAD_UNBACKED_START` (thread Roblox yang mulai di memori tanpa file modul) | REVIEW | Basic, jika `OpenThread`/`NtQueryInformationThread` diizinkan; tipe region butuh `PROCESS_QUERY_INFORMATION` (kalau ditolak, dibandingkan ke daftar modul) | Menangkap manual map yang membuat thread, **termasuk setelah injector ditutup**. Lolos kalau cheat membajak thread milik Roblox. Hyperion bisa menolak akses atau memicu false positive; **belum diuji di Windows**. |
| `PIPE_NEAR_NEW_PROCESS` (P) | INFO, penguat korelasi | Basic, tanpa admin | Executor unsigned berbasis named pipe yang dibuka setelah checker mulai. Pengaitan berdasarkan waktu; tidak pernah cukup untuk HIGH. |
| `SYSTEM_PROXY_CONFIGURED` / `INTERCEPTION_ROOT_CERT` | REVIEW / INFO | Basic, tanpa admin | Alat penyadap lalu lintas lokal (Fiddler, Charles, mitmproxy). Aplikasi yang tidak memakai proxy/store sertifikat Windows tidak terpengaruh, jadi temuan ini menunjukkan kemampuan, bukan bukti lalu lintas Roblox diubah. |
| `NETWORK_TRAFFIC_TOOL` (WinDivert, NetLimiter) | REVIEW | Basic, tanpa admin | Lag switch berbasis software yang aktif saat checker mulai atau dimuat selama sesi. Lag switch di router/hardware tidak terlihat. |
| `CHECKER_STALLED` + heartbeat GUI | REVIEW / INFO | Basic | Thread checker yang dibekukan saat Roblox berjalan. Tidak bisa dibedakan dari PC sleep. |
| Peta memori (region exec privat / RWX) | INFO | Advanced, jika `VirtualQueryEx` diizinkan | Selalu INFO karena penjelasan sahnya banyak. |

## Tidak berfungsi tanpa indikator

| Kemampuan | Kenapa |
|---|---|
| Mengenali file atau proses executor tertentu (Delta, dll.) berdasarkan hash, nama, nama pipe, atau penanda tangan | Butuh entri indikator yang punya sumber, tanggal, dan alasan. File kosong berarti tidak ada kecocokan sama sekali. |
| Mengenali driver rentan yang dipakai loader kernel | Butuh indikator `sha256` (mis. dari `Import-DriverIndicators.ps1`). Tanpa itu, hanya ciri lokasi/tanda tangan/file hilang yang dinilai. |
| Menyimpulkan bahwa program yang pernah berjalan adalah executor (log historis) | Tanpa indikator, event historis hanya dicatat sebagai INFO, kecuali polanya memenuhi aturan perilaku di atas (dibatasi maksimal REVIEW). |
| Menelusuri startup/service/task untuk executor | Penelusuran hanya dipicu oleh temuan REVIEW/HIGH, jadi tanpa temuan perilaku tidak ada penelusuran. |

## Tidak berfungsi dengan atau tanpa indikator

- Executor yang **tidak** memakai thread jarak jauh dan tidak memegang handle proses ke Roblox (misalnya baca/tulis
  memori lewat driver kernel, atau komponen yang sudah berada di dalam proses dan menumpang thread milik Roblox).
  Komponen di dalam proses yang membuat thread sendiri terlihat lewat `ROBLOX_THREAD_UNBACKED_START`.
- Isi lalu lintas jaringan, lag switch di router/hardware, dan `RemoteEvent` palsu yang dikirim script dari dalam Roblox.
- Cheat berbasis hardware (kartu DMA), cheat yang berjalan di PC kedua, atau Roblox yang dijalankan di dalam VM.
- Driver cheat yang dipetakan manual ke kernel lalu loader-nya dihapus sebelum checker mulai.
- Executor mobile atau emulator, seperti Delta di Android. Checker ini hanya memeriksa PC Windows tempat ia dijalankan.
- Aktivitas di mesin lain, VM lain, atau sebelum rentang log historis.
- Apa pun yang ditolak Windows. Penolakan dicatat sebagai `CHECK_UNAVAILABLE` beserta nama API dan kode error,
  dan checker tidak mencoba melewatinya.

## Implikasi praktis

- **Mode Basic tanpa Sysmon dan tanpa indikator** praktis hanya bisa melihat:
  - perubahan file di folder Roblox selama sesi,
  - tanda tangan exe Roblox,
  - daftar modul, itu pun hanya jika tidak ditolak.

  Pada PC pemain biasa, hasil yang paling mungkin adalah **"Pemeriksaan tidak lengkap"**.
- Untuk kemampuan deteksi injection, butuh **Enhanced + Sysmon** yang dipasang dan dikonfigurasi oleh pemilik PC.
- Hasil "Tidak ditemukan indikator pada cakupan pemeriksaan" dengan indikator kosong punya cakupan yang **sempit**.
  Laporan menyebutkan fitur mana yang aktif.
