# Aturan deteksi, keterbatasan, dan parameter resource

Dokumen ini menjelaskan cara checker menilai setiap event. Prinsip dasarnya: **observasi**, **interpretasi**, dan
**keterbatasan** selalu dipisahkan.

- Observasi adalah sesuatu yang tercatat, misalnya `REMOTE_THREAD_OBSERVED`.
- Interpretasi adalah kesimpulan yang diturunkan dari observasi berdasarkan aturan di bawah, misalnya `SUSPECTED_INJECTION`.
- Keterbatasan dicatat sebagai `CHECK_UNAVAILABLE` atau `MONITORING_GAP`, dan juga muncul di ringkasan.

## Level severity

| Level | Arti |
|---|---|
| INFO | Konteks atau observasi netral. |
| REVIEW | Perlu ditinjau manusia. Ada penjelasan sah yang umum. |
| HIGH | Memenuhi aturan bukti kuat di bawah. **Bukan** berarti "cheater confirmed". |

Temuan yang berasal dari log historis (`HISTORICAL`) **maksimal REVIEW**. Aktivitas checker sendiri diberi label
`CHECKER_SELF`, selalu INFO, dan tidak ikut dikorelasikan.

Checker tidak memberi persentase keyakinan, karena belum ada dasar pengukuran untuk angka seperti itu.

## Hal yang tidak pernah menjadi bukti kalau berdiri sendiri

- Nama proses atau nama file. Kecocokan nama dengan indikator paling tinggi hanya REVIEW.
- File unsigned. Banyak DLL Windows ditandatangani lewat katalog, sehingga cek embedded akan menampilkan `NotSigned(embedded)`.
- Lokasi file yang terlihat asing.
- Keberadaan overlay atau alat diagnostik.
- Nama pipe, alamat IP, atau domain yang asing.
- Program yang pernah berjalan menurut log historis.

## Tabel aturan

| EventType | Severity | Syarat |
|---|---|---|
| `SUSPECTED_INJECTION` | HIGH | Dalam jendela korelasi W (default 120 dtk, dihitung dari **waktu kejadian**), pelaku A dan target Roblox T yang sama punya `REMOTE_THREAD_OBSERVED` A→T **dan** `PROCESS_ACCESS_OBSERVED` A→T dengan hak `PROCESS_CREATE_THREAD (0x2)`, `PROCESS_VM_OPERATION (0x8)`, atau `PROCESS_VM_WRITE (0x20)`. Image load ke T dari folder yang sama dengan A dicantumkan sebagai bukti pendukung. Hanya satu temuan per pasangan per jendela. |
| `EXECUTOR_BEHAVIOR_SUSPECTED` | HIGH / REVIEW | Korelasi per proses pelaku selama sesi (kunci PID + nama image). Sinyal **P** (named pipe baru yang dikaitkan berdasarkan waktu, lihat `PIPE_NEAR_NEW_PROCESS`) dihitung sebagai kategori IPC untuk REVIEW, tapi tidak pernah ikut membuat HIGH. Kategori perilaku independen: **Akses** (D = hak tulis/buat thread ke Roblox dari `PROCESS_ACCESS_OBSERVED`/`PROCESS_HANDLE_TO_ROBLOX`, `REMOTE_THREAD_OBSERVED`, atau `SUSPECTED_INJECTION`; E = handle `VM_READ` saja), **IPC** (A), **Folder** (B), **UI** (U = overlay dari proses yang tanda tangannya tidak `Valid`). Penguat: **C** = `UNSIGNED_USER_PROCESS` atau `EXECUTABLE_PROVENANCE` `suspicious=yes`. **HIGH**: D + minimal satu kategori perilaku lain. **REVIEW (keyakinan tinggi)**: dua kategori perilaku (mis. A + B, E + U, E + A), atau D/E/U + C, atau **H** (U yang disembunyikan dari screenshot/share screen; overlay sah tidak punya alasan bersembunyi dari rekaman). Selain H, satu sinyal saja tidak menghasilkan temuan ini, dan C sendirian tidak pernah dihitung. Ditulis ulang hanya kalau tingkatnya naik. |
| `LOCAL_IPC_TO_ROBLOX` (A) | REVIEW | Roblox punya koneksi TCP loopback (127.0.0.0/8, ::1) yang ujung lainnya dimiliki proses lain (bukan Roblox, PID 0/4, atau checker). Dari `GetExtendedTcpTable`, tanpa admin. Satu baris per (pelaku, Roblox, port). Isi lalu lintas tidak dibaca. |
| `EXECUTOR_FOLDER_PATTERN` (B) | REVIEW | Proses berjalan dari folder (atau induknya) yang berisi subfolder `autoexec` + `workspace`, atau salah satunya + folder editor `monaco*`. Yang dicek hanya nama subfolder. Proses di `%WINDIR%` dilewati. |
| `PROCESS_HANDLE_TO_ROBLOX` (D/E) | REVIEW / INFO | Proses lain memegang handle ke Roblox dengan `VM_READ`, `VM_WRITE`, `VM_OPERATION`, atau `CREATE_THREAD`. Dari tabel handle Windows (`NtQuerySystemInformation`), tanpa Sysmon dan tanpa admin. Proses Roblox, checker, PID 0/4, dan image di `%WINDIR%` (kecuali `Temp`) dilewati. **REVIEW** kalau ada hak tulis (dihitung sebagai D), atau hanya `VM_READ` dari proses yang tanda tangannya tidak `Valid` (E). **INFO** kalau hanya `VM_READ` dari proses bertanda tangan valid (antivirus, overlay, perekam). Satu baris per (pelaku, Roblox, hak akses). Memori tidak dibaca. Pemilik yang tidak bisa diperiksa dicatat `CHECK_UNAVAILABLE process_handles_owner`. |
| `OVERLAY_OVER_ROBLOX` (U) | REVIEW / INFO | Jendela proses lain yang terlihat, `WS_EX_TOPMOST`, dan `WS_EX_LAYERED` atau `WS_EX_TRANSPARENT`, menutupi ≥ 50% jendela Roblox terbesar. Dari `EnumWindows`, tanpa admin. Judul jendela dan isi layar tidak diambil, hanya nama class. **REVIEW** kalau tanda tangan pelaku tidak `Valid` (dihitung sebagai U), **INFO** kalau valid (Discord, NVIDIA, Steam, OBS, Medal, Xbox Game Bar). **Disembunyikan dari capture** (`GetWindowDisplayAffinity` ≠ 0, mis. `WDA_EXCLUDEFROMCAPTURE`): jendela tampil di layar pemain tapi tidak di screenshot/share screen. Dicatat walau bukan overlay klik-tembus, asalkan menumpuk ≥ 100×100 px di atas Roblox (`capture_hidden=yes`). Selalu **REVIEW**, juga kalau bertanda tangan valid. Kalau tidak bertanda tangan valid, dihitung sebagai U+H: korelator langsung membuat `EXECUTOR_BEHAVIOR_SUSPECTED` REVIEW (lihat di bawah). |
| `EXECUTABLE_PROVENANCE` | INFO | Sekali per pelaku sinyal A/B/D/E/U: tanda tangan, tanda packer (nama section packer umum, section RWX, entropi section entry point > 7,2), waktu file, dan Mark-of-the-Web (zona + URL asal download tanpa query string). `suspicious=yes` (unsigned atau ter-pack) dihitung sebagai C. |
| `UNSIGNED_USER_PROCESS` (C) | INFO | Tanda tangan tidak `Valid`, dan salah satu dari: (1) proses muncul setelah checker mulai, saat Roblox berjalan, dengan path di Downloads/AppData/Temp/Desktop; atau (2) proses memegang handle memori ke Roblox (`PROCESS_HANDLE_TO_ROBLOX`), kapan pun mulainya dan di mana pun lokasinya. |
| `EXECUTOR_SCRIPT_CAPTURED` | REVIEW / INFO | File `.lua`/`.luau`/`.txt` di folder yang cocok pola B. Isinya disalin ke `<laporan>_scripts\<sha256-16>_<nama>.txt`. REVIEW kalau file ada di `autoexec`, atau dibuat/diubah selama sesi saat Roblox berjalan. INFO untuk inventaris awal lainnya. Hash yang cocok indikator `sha256` menjadi HIGH. |
| `EXECUTOR_SCRIPT_DELETED` | REVIEW / INFO | Script di folder executor dihapus. REVIEW kalau Roblox sedang berjalan (pola tulis, jalankan, lalu hapus). |
| `ROBLOX_DIR_FOREIGN_BINARY` | REVIEW | `.dll`/`.exe`/`.asi` di level teratas folder versi Roblox yang tidak bertanda tangan valid oleh penanda tangan yang mengandung "Roblox Corporation" atau "Microsoft". Dicek sekali per folder versi, termasuk file yang sudah ada sebelum sesi. Menangkap DLL proxy (`version.dll`, `winmm.dll`, dll.). Mod grafis (ReShade) juga bisa terkena. |
| `EXECUTOR_FOLDER_FOUND` | REVIEW | Folder dengan pola B di `%LOCALAPPDATA%`, `%APPDATA%`, Downloads, Desktop (kedalaman 2), Documents dan root drive tetap (kedalaman 1), walau tidak ada proses yang berjalan dari situ. Hanya nama folder yang dibaca; folder yang cocok didaftarkan ke pengumpul script. `last_activity` = waktu tulis terbaru di autoexec/workspace/scripts. Terpasang ≠ dipakai. |
| `SUSPICIOUS_DRIVER` | REVIEW | Driver aktif saat checker mulai (Service Control Manager, tanpa admin) yang: filenya tidak ada di disk, dimuat dari Downloads/AppData/Temp/Desktop, di luar `%WINDIR%` dengan tanda tangan embedded tidak `Valid`, atau hash-nya cocok indikator `sha256` (HIGH). Driver di `%WINDIR%` tidak dinilai dari tanda tangan, karena driver bawaan memakai tanda tangan katalog yang tidak dicek di sini. |
| `DRIVER_CHANGE_DURING_SESSION` | REVIEW / INFO | Driver dimuat atau berhenti selama sesi (dicek tiap `ProcessReconcileSeconds`). REVIEW kalau driver baru memenuhi ciri `SUSPICIOUS_DRIVER`. |
| `CODE_INTEGRITY_STATUS` | REVIEW / INFO | Dari `SystemCodeIntegrityInformation`, tanpa admin. REVIEW kalau Code Integrity mati, test-signing aktif, atau debug kernel aktif. Status HVCI dicatat. |
| `SECURE_BOOT_STATUS` | INFO | `UEFISecureBootEnabled` di registry, tanpa admin: `on`, `off`, atau `unsupported` (BIOS legacy). Hanya konteks untuk dibaca bersama Code Integrity/driver; tidak pernah menjadi temuan. |
| `HOSTS_ROBLOX_ENTRY` | REVIEW | File hosts (`System32\drivers\etc\hosts`, dibaca sekali di awal sesi, tanpa admin) berisi entri untuk `roblox.com`, `rbxcdn.com`, `rbx.com`, `robloxlabs.com`, `roblox.cn`, atau `rbxinfra.com` (termasuk subdomain). `0.0.0.0`/`127.x` = diblokir, alamat lain = dialihkan. Dipakai untuk menahan update Roblox supaya executor tetap cocok. Yang dicatat hanya entri domain Roblox (maks 20 + jumlah total); entri lain di file tidak dicatat. File tidak ada = tidak ada event. Ikut `EnvironmentChecks`. |
| `ROBLOX_THREAD_UNBACKED_START` | REVIEW | Thread di proses Roblox yang alamat awalnya (`NtQueryInformationThread(ThreadQuerySetWin32StartAddress)`) berada di region `private`/`mapped` (`VirtualQueryEx`), atau di luar semua modul terdaftar kalau region tidak terbaca. Dicek tiap `ModuleRecheckSeconds`, dikelompokkan per `AllocationBase` (satu blok kode = satu temuan). Jejak DLL yang di-manual map, tetap terlihat walau injector sudah ditutup (`seen` menandai thread yang sudah ada saat pemeriksaan pertama). Isi memori tidak dibaca; pelaku injection tidak diketahui dari sini. Hyperion atau overlay yang membuat kode di memori juga bisa memicunya; **rasio false positive belum diukur di Windows**. Ditolak Windows → `CHECK_UNAVAILABLE thread_start`. Ikut `ThreadStartCheck`. |
| `PIPE_NEAR_NEW_PROCESS` (P) | INFO | Named pipe baru (bukan nama milik browser/Discord/.NET/PowerShell dll.) muncul ≤ `2 × ProcessReconcileSeconds + 10` dtk setelah proses unsigned baru dari folder pengguna (sinyal C pertama) saat Roblox berjalan. Pemilik pipe tidak diketahui (pipe tidak dibuka), jadi pengaitan hanya berdasarkan waktu: tepat satu kandidat → pelaku dicantumkan dan dihitung korelator sebagai sinyal **P** (kategori IPC); lebih dari satu → dicatat tanpa pelaku. Menutup celah executor yang memakai pipe, bukan localhost. |
| `SYSTEM_PROXY_CONFIGURED` | REVIEW / INFO | Proxy WinINet pengguna (`ProxyEnable`/`ProxyServer`/`AutoConfigURL`) atau WinHTTP mesin (`WinHttpGetDefaultProxyConfiguration`). **REVIEW** kalau menunjuk ke PC ini (`127.x`, `localhost`, `::1`): pola alat penyadap/pengubah lalu lintas (Fiddler, Charles, mitmproxy). Program yang `LISTEN` di port itu dicantumkan (`listener_image`, dari tabel TCP). **INFO** untuk proxy/PAC non-lokal, dan alamatnya **tidak dicatat**. Dicek tiap rekonsiliasi; perubahan di tengah sesi ikut tercatat. Ikut `NetworkChecks`. |
| `INTERCEPTION_ROOT_CERT` | REVIEW / INFO | Store `CurrentUser\Root` dan `LocalMachine\Root`. **REVIEW** kalau subject/issuer memuat penanda alat penyadap HTTPS (`DO_NOT_TRUST`, Fiddler, mitmproxy, Charles Proxy, PortSwigger, Burp Suite, HTTP Toolkit, Proxyman). **INFO** untuk root buatan sendiri (subject = issuer) yang hanya ada di store pengguna dan dibuat ≤ 30 hari (mkcert, IIS Express juga begini). Satu sertifikat = satu temuan walau muncul di dua store. Dicek di awal lalu tiap 6 rekonsiliasi. Ikut `NetworkChecks`. |
| `NETWORK_TRAFFIC_TOOL` | REVIEW | Driver pengatur/pengubah paket aktif: nama service berawalan `WinDivert` (dipakai clumsy dan banyak lag switch) atau `nldrv` (NetLimiter), atau ProductName/FileDescription file driver memuat WinDivert/NetLimiter/NetBalancer (tetap kena walau nama service diganti). `when` = sudah aktif saat checker mulai atau dimuat selama sesi. Driver ini bisa menahan/membuang paket per aplikasi; pembatas bandwidth sah juga memakainya. Ikut `NetworkChecks`. |
| `VPN_ADAPTER_PRESENT` | INFO | Adapter VPN/tunnel yang aktif (TAP-Windows, Wintun, WireGuard, OpenVPN, ZeroTier, Tailscale, Radmin VPN, Hamachi, dll., atau tipe PPP). Tunnel bawaan Windows (Teredo, ISATAP, 6to4, IP-HTTPS) dilewati. Konteks saja. |
| `CHECKER_STALLED` | REVIEW / INFO | Jeda antar-rekonsiliasi > `ProcessReconcileSeconds × StallFactor` (default 30 dtk): thread checker dibekukan (mis. "Suspend" di Process Hacker), PC sleep/hibernate, atau sistem sangat sibuk. **REVIEW** kalau Roblox berjalan saat jeda dimulai, **INFO** kalau tidak. Selalu membuat kesimpulan "tidak lengkap" (`pemeriksaan sempat berhenti Nx`). GUI menampilkan heartbeat engine scan yang berubah merah setelah batas ini. |
| `SESSION_COVERAGE` | INFO | Ditulis sekali di akhir sesi: durasi sesi, berapa detik Roblox benar-benar dipantau (`roblox_watched_seconds`/`pct`), waktu Roblox pertama/terakhir terlihat, `roblox_started_before_checker`, dan jumlah stall. Ditampilkan di tile **Checker uptime**. |
| `ROBLOX_LOG_EXECUTOR_TRACE` | REVIEW (historis bila sebelum sesi) | Log client Roblox (`%LOCALAPPDATA%\Roblox\logs`, 8 file terbaru dalam `HistoricalLookbackHours`, maks 8 MiB terakhir per file, lalu baris baru tiap rekonsiliasi) yang menyebut fungsi khusus executor sebagai kata utuh: `getgenv`, `hookfunction`, `hookmetamethod`, `getrawmetatable`, `newcclosure`, `identifyexecutor`, `loadstring(game:HttpGet(...))`, `Drawing.new`, `syn.request`, dll. Script game biasa tidak bisa memanggil fungsi ini; script anti-exploit yang mencetak namanya bisa memicu false positive. Yang dicatat hanya baris yang cocok (excerpt 240 karakter, URL pertama), maks 50 per sesi. |
| `HISTORICAL_EXECUTION` | REVIEW / INFO (historis) | Jejak eksekusi Windows: UserAssist dan Compatibility Assistant (tanpa admin), BAM (biasanya butuh admin), Prefetch (`C:\Windows\Prefetch`, butuh admin; file .pf ≤ 8 hari, didekompresi lalu hanya path exe, waktu jalan terakhir, dan jumlah jalan yang dipakai, termasuk exe yang sudah dihapus). Prefetch mati (`EnablePrefetcher=0`) atau folder kosong dicatat sebagai `CHECK_UNAVAILABLE execution_history:Prefetch`. **Hanya** `.exe` di Downloads/AppData/Temp/Desktop, dalam `HistoricalLookbackHours` bila waktunya tercatat. REVIEW: exe di folder berpola executor, atau exe yang masih ada, unsigned, dan ter-pack. INFO: exe yang baru dijalankan lalu dihapus, atau yang unsigned/ter-pack. Exe lain tidak dicatat sama sekali. Checker sendiri dan nama proses Roblox dikecualikan. |
| Named pipe baru (`PIPE_CREATED` dari `PipeSnapshot`) | REVIEW | Pipe yang muncul setelah checker mulai dan namanya cocok indikator `pipe_name`. Pipe lain hanya dicatat namanya di ringkasan (maks 30, saat Roblox berjalan). Pipe tidak pernah dibuka, karena membuka pipe executor bisa mengganggu koneksinya. |
| `REMOTE_THREAD_OBSERVED` | REVIEW | Sysmon 8 dengan target proses Roblox. |
| `PROCESS_ACCESS_OBSERVED` | REVIEW / INFO | Sysmon 10 dengan target Roblox. REVIEW jika hak aksesnya termasuk tulis/operasi memori/pembuatan thread; INFO jika hanya query/baca. Akses ke diri sendiri dibuang. |
| `PROCESS_TAMPERING_OBSERVED` | HIGH | Sysmon 25 pada proses Roblox. Penjelasan lain: false positive Sysmon, atau update di tengah jalan. |
| Hash cocok dengan indikator `sha256` | HIGH (historis: REVIEW) | SHA-256 sama persis. Ini membuktikan **file yang sama**, bukan membuktikan cheating pada sesi ini. |
| Nama/pipe/signer cocok dengan indikator | REVIEW | Kecocokan nama saja. |
| `INTEGRITY_MISMATCH` (enrichment `baseline_result=mismatch`) | HIGH | Hanya jika ada **baseline tepercaya** dengan versi Roblox yang sama. Tanpa baseline, status ini tidak pernah ditetapkan. |
| Tanda tangan `BadDigest` pada file di folder Roblox | HIGH | Isi file tidak cocok dengan tanda tangannya. Penjelasan lain: unduhan/update rusak, atau kerusakan disk. |
| Enrichment `changed_vs_snapshot=yes` | REVIEW | Isi file berbeda dari **snapshot awal sesi**. Snapshot bukan bukti bahwa file itu asli. |
| `FILE_CHANGED/CREATED/DELETED/RENAMED` pada `.exe`/`.dll` | REVIEW | Turun jadi INFO jika folder versi Roblox baru terdeteksi dalam ±10 menit (kemungkinan update resmi). |
| Perubahan di `ClientSettings` | REVIEW | Sering dilakukan Bloxstrap/Fishstrap (FFlag). |
| `DRIVER_LOAD_OBSERVED` | REVIEW / INFO | REVIEW jika status tanda tangannya bukan `Valid`. |
| `MEMORY_MAP_SUMMARY` | INFO | Hanya metadata. Region RWX atau eksekusi privat **tidak** otomatis berarti cheat, karena anti-cheat Roblox, JIT, dan overlay juga membuatnya. |
| `AUTORUN_RELATED` | INFO | Referensi Run/RunOnce/service/driver/task ke file dari temuan REVIEW/HIGH. |
| `MONITORING_GAP`, `CHECK_UNAVAILABLE` | INFO (kategori cakupan) | Membuat kesimpulan menjadi "Pemeriksaan tidak lengkap" jika tidak ada indikasi lain. |

## Kesimpulan akhir

1. Jika ada temuan REVIEW/HIGH (termasuk yang historis): **"Indikasi perlu ditinjau"**.
2. Jika tidak ada temuan, tetapi ada gap, pemeriksaan unavailable, tidak ada proses Roblox yang terlihat, batas laporan tercapai, atau writer gagal: **"Pemeriksaan tidak lengkap"**.
3. Selain itu: **"Tidak ditemukan indikator pada cakupan pemeriksaan"**. Ini bukan berarti PC pasti bersih.

## Indikator executor (`indicators.json`)

File bawaannya **kosong**. Checker tidak menyertakan hash atau nama executor karangan. Setiap entri wajib punya
`id`, `type` (`sha256` | `file_name` | `pipe_name` | `signer`), `value`, `source`, `date` (format `yyyy-MM-dd`), dan
`reason`. Entri yang tidak lengkap ditolak dan dicatat di header laporan.

```json
{
  "version": "2026-11-01",
  "indicators": [
    { "id": "contoh-1", "type": "sha256", "value": "<64 hex>", "source": "<URL/laporan yang dapat diverifikasi>",
      "date": "2026-11-01", "reason": "<kenapa file ini relevan>" }
  ]
}
```

### Driver rentan dari LOLDrivers

`validation/Import-DriverIndicators.ps1` mengubah daftar publik [loldrivers.io](https://www.loldrivers.io/) menjadi entri
`sha256` (sumber, tanggal, dan alasan terisi otomatis) dan menggabungkannya ke `indicators.json`. Driver aktif yang hash-nya
cocok menjadi HIGH. Daftar tidak disertakan di paket supaya tetap bisa diperbarui dan asal-usulnya jelas.

```powershell
.\validation\Import-DriverIndicators.ps1 -IndicatorsPath .\indicators.json            # unduh dari loldrivers.io
.\validation\Import-DriverIndicators.ps1 -IndicatorsPath .\indicators.json -SourceJson .\drivers.json   # offline
```

## Baseline tepercaya (`--baseline`)

Baseline adalah daftar SHA-256 per file untuk **satu versi** Roblox (nama folder `version-…`). Baseline harus berasal
dari sumber yang bisa diverifikasi, misalnya instalasi bersih di mesin lain yang Anda percaya. Checker tidak
mengunduh baseline secara otomatis. Contohnya ada di `docs/baseline.example.json`. Jika versinya berbeda, hasilnya
`baseline_result=not_applicable`, bukan mismatch.

## Keterbatasan yang diketahui

- **Script yang tidak pernah ditulis ke disk tidak bisa dicatat.** Executor biasanya mengirim teks script dari UI ke
  bagian yang sudah masuk ke Roblox lewat pipe atau localhost, lalu menjalankannya di VM Luau di dalam memori Roblox.
  Contohnya `loadstring(game:HttpGet(url))` yang diunduh lewat HTTPS milik Roblox sendiri. Teks seperti itu hanya bisa
  dilihat dengan membaca atau meng-hook memori Roblox, atau dengan menyadap IPC executor. Keduanya melawan Hyperion
  dan berada di luar prinsip read-only checker ini. Yang tetap terlihat: autoexec, script tersimpan, tab editor yang
  disimpan ke disk, file sementara, dan output `writefile` di `workspace`.
- Sinyal B bisa diakali dengan mengganti nama folder. Sinyal A tidak berlaku untuk executor yang memakai named pipe;
  sinyal P menutup sebagian celah ini, tapi hanya untuk executor unsigned yang dibuka **setelah** checker mulai saat Roblox
  berjalan, dan pengaitannya berdasarkan waktu saja. Injector yang hidup kurang dari satu interval rekonsiliasi
  (10 dtk) bisa lolos dari A/B/C, tapi thread yang ditinggalkannya di Roblox tetap bisa terlihat lewat
  `ROBLOX_THREAD_UNBACKED_START`.
- **Isi lalu lintas tidak dibaca.** Pemeriksaan jaringan hanya melihat konfigurasi (proxy, root certificate, driver
  pengatur paket, adapter VPN). Lag switch di router/hardware, atau `RemoteEvent:FireServer` palsu yang dikirim script
  dari dalam Roblox lewat koneksi Roblox sendiri, tidak terlihat dari PC. Pertahanan untuk itu ada di server game
  (validasi jarak, cooldown, rate limit).

- **Enumerasi modul dan query memori bisa ditolak Windows.** Penolakan dicatat sebagai `CHECK_UNAVAILABLE`
  dengan `api` dan `win32_error` apa adanya. Penyebabnya bisa hak akses, proteksi proses (misalnya anti-cheat
  atau PPL), proses yang sudah berhenti, atau hal lain. Checker tidak menebak dan tidak mencoba melewatinya. Jika
  ditolak, mode Basic berakhir dengan "Pemeriksaan tidak lengkap".
- **Tanpa Sysmon**, checker tidak bisa melihat remote thread, process access, image load, pipe, atau jaringan.
  Event yang tidak diaktifkan di konfigurasi Sysmon juga tidak terlihat.
- **Proses baru** di mode Basic terdeteksi lewat rekonsiliasi (≤ 10 dtk). Proses yang hidup kurang dari satu interval
  bisa terlewat. Waktu berhenti proses juga hanya akurat sampai satu interval.
- **ETW belum diimplementasikan**. Statusnya ditulis "belum tersedia" di laporan.
- **Tanda tangan katalog** (banyak DLL Windows) tidak diverifikasi. Hanya tanda tangan embedded yang dicek, tanpa
  cek revocation online.
- **Startup folder `.lnk`** tidak di-resolve. Hanya Run/RunOnce, service/driver, dan scheduled task.
- **FileSystemWatcher** bisa overflow. Jika terjadi, checker mencatat `MONITORING_GAP` lalu menjalankan rescan
  pembanding, tetapi perubahan yang terjadi lalu dikembalikan di antara keduanya tetap tidak terlihat. Pemindahan
  keluar atau masuk cakupan tercatat sebagai Deleted atau Created.
- Executor yang tidak memakai thread jarak jauh bisa saja tidak meninggalkan pola yang dikenali aturan di atas.
  Manual map yang membuat thread baru terlihat lewat `ROBLOX_THREAD_UNBACKED_START`; yang membajak thread milik
  Roblox sendiri (thread hijacking, hook tanpa thread baru) tidak.
- Laporan `.txt` dapat diedit pemilik PC. Laporan ini tidak tahan manipulasi.

## Parameter resource (`checker.config.json`)

| Parameter | Default | Batas | Fungsi |
|---|---|---|---|
| `ProcessReconcileSeconds` | 10 | 5–300 | Interval snapshot proses (Toolhelp32). |
| `ModuleRecheckSeconds` | 30 | 15–600 | Cek ulang modul, hanya untuk proses Roblox. |
| `MemoryScanIntervalSeconds` | 300 | 60–3600 | Advanced: interval peta memori. |
| `MemoryScanMaxDurationMs` / `MemoryScanMaxRegions` | 2000 / 200000 | | Batas waktu dan jumlah region per proses per scan. |
| `CorrelationWindowSeconds` | 120 | 10–600 | Jendela korelasi. |
| `LateEventToleranceSeconds` | 30 | 1–300 | Event yang terlambat lebih dari nilai ini diberi `late_by`. |
| `DedupWindowSeconds` / `DedupMaxEntries` | 60 / 2048 | | Penggabungan event identik. |
| `EventQueueCapacity` | 4096 | 256–65536 | Antrean event. Jika penuh, event dibuang dan dicatat sebagai `MONITORING_GAP`. Enrichment ditolak di atas 75%. |
| `HashQueueCapacity` / `HashDebounceMs` | 256 / 2000 | | Antrean worker hash tunggal dan debounce perubahan berulang. |
| `HashCacheMaxEntries` / `HashCacheTtlMinutes` | 1024 / 60 | | Cache LRU; divalidasi ulang dengan ukuran dan waktu tulis file. |
| `MaxFieldLength` | 512 | 64–8192 | Panjang maksimum tiap field evidence. |
| `ReportMaxMiB` | 50 | 1–1024 | Batas ukuran laporan (64 KiB dicadangkan untuk ringkasan). |
| `FlushIntervalMs` | 1000 | 100–5000 | Flush batch. HIGH di-flush ke disk langsung. |
| `ResourceSampleSeconds` / `ResourceLogSeconds` | 5 / 60 | | Pengukuran resource dan penulisan `RESOURCE_STATS`. |
| `ExecutorSignals` | true | | Sinyal A/B/C, handle memori ke Roblox, dan korelasi `EXECUTOR_BEHAVIOR_SUSPECTED`. Berlaku di semua mode. |
| `OverlayCheck` | true | | `OVERLAY_OVER_ROBLOX` (butuh `ExecutorSignals`). |
| `FastTickSeconds` / `HandleBurstSeconds` | 2 / 120 | 1–10 / 0–900 | Scan tabel handle tiap `FastTickSeconds` selama `HandleBurstSeconds` setelah proses Roblox baru terlihat, dan 60 dtk (maks `HandleBurstSeconds`) setelah proses baru muncul saat Roblox berjalan. `0` mematikan burst. |
| `EnvironmentChecks` | true | | Folder versi Roblox, folder executor di folder pengguna, driver, Code Integrity, named pipe. |
| `ExecutionHistory` | true | | `HISTORICAL_EXECUTION`. `false` berarti jejak eksekusi Windows tidak dibaca sama sekali. |
| `RobloxLogCheck` | true | | `ROBLOX_LOG_EXECUTOR_TRACE`. `false` berarti log client Roblox tidak dibaca. |
| `ThreadStartCheck` | true | | `ROBLOX_THREAD_UNBACKED_START`. Dicek tiap `ModuleRecheckSeconds` selama Roblox berjalan; ditunda saat checker di-throttle. |
| `NetworkChecks` | true | | `SYSTEM_PROXY_CONFIGURED`, `INTERCEPTION_ROOT_CERT`, `NETWORK_TRAFFIC_TOOL`, `VPN_ADAPTER_PRESENT`. `false` berarti proxy, sertifikat, dan adapter tidak dibaca. |
| `StallFactor` | 3 | 2–30 | Jeda antar-rekonsiliasi lebih dari `ProcessReconcileSeconds × StallFactor` dicatat sebagai `CHECKER_STALLED`. |
| `CaptureExecutorScripts` | true | | Salin isi file script dari folder executor yang terdeteksi. `false` berarti tidak ada isi file yang dibaca. |
| `ExecutorScriptExtensions` | `.lua .luau .txt` | | Ekstensi yang dianggap script. |
| `ExecutorScriptMaxKiB` / `ExecutorScriptMaxFiles` | 512 / 1000 | 4–16384 / 10–20000 | Batas salinan per file (hash tetap dihitung dari file utuh) dan jumlah file inventaris per folder. |
| `ExecutorScriptVaultMaxMiB` | 64 | 1–1024 | Total ukuran folder bukti. Setelah batas tercapai, script hanya dicatat hash-nya. |
| `ExecutorScriptScanDepth` / `ExecutorMaxRoots` | 5 / 8 | 1–10 / 1–64 | Kedalaman inventaris dan jumlah folder executor yang dipantau. Folder `monaco*` dan `node_modules` dilewati. |
| `CpuSoftLimitPercent` | 3.0 | 0.5–50 | Rata-rata 60 dtk di atas nilai ini: hashing dan Advanced ditunda. |
| `MemorySoftLimitMiB` / `MemoryHardLimitMiB` | 150 / 250 | | Soft: cache dikosongkan. Hard 3× berturut-turut: fitur opsional dimatikan. Hard 9×: sesi dihentikan dengan tertib. |
| `HistoricalLookbackHours` / `HistoricalMaxScanned` / `HistoricalMaxKept` | 24 / 20000 / 500 | | Batas pembacaan log historis. |
| `SysmonMaxEventsPerSecond` | 500 | 10–10000 | Batas laju Sysmon live; kelebihannya dicatat sebagai `MONITORING_GAP`. |

## Header laporan: peserta dan hash checker

- `Peserta:` nama/username yang diketik peserta sebelum scan (GUI: wajib sebelum START SCAN; CLI: `--participant`, atau
  ditanya di console). Sekaligus tanda persetujuan pemeriksaan. Satu baris, tanpa karakter kontrol, maks 64 karakter.
- `SHA-256 checker:` hash exe yang sedang berjalan. Panitia mencocokkannya dengan hash rilis resmi (`SHA256SUMS.txt` di zip
  rilis). Hash yang berbeda berarti exe bukan rilis resmi atau sudah dimodifikasi. Laporan `.txt` tetap bisa diedit
  pemilik PC, jadi cocokkan juga hash di layar hasil GUI (baris **Checker**, tooltip berisi hash lengkap) lewat screen share.

