# VDID Checker (GUI)

`VDIDChecker.exe` adalah tampilan GUI untuk checker yang sama dengan `RobloxChecker.exe`. Pemain menjalankannya sambil
share screen ke admin turnamen. Hasil akhirnya langsung tampil di layar: **verdict**, **nama executor**, dan **jejak
loader** (asal download → lokasi file → URL yang di-load script), tanpa perlu membuka file `.txt`.

Desain layar ada di [`asset/ui-0*.png`](../../asset).

## Satu exe, dua mode

| Cara jalan | Hasil |
|---|---|
| Double-click `VDIDChecker.exe` | GUI. Windows meminta izin Administrator (UAC). |
| `VDIDChecker.exe --mode enhanced --duration 5m --yes` (dengan argumen apa pun) | CLI yang **identik** dengan `RobloxChecker.exe`: opsi, output console, laporan, dan exit code sama. |

Karena exe bertipe GUI, saat dipakai dari `cmd` prompt bisa muncul lagi sebelum output selesai. Untuk menunggu dan
membaca exit code: `start /wait VDIDChecker.exe --yes --duration 5m` lalu `echo %errorlevel%`. Pakai `--yes` supaya
tidak menunggu Enter.

## Mode scan

Ketiga mode memakai sesi Core yang sama (mode Enhanced). Yang berbeda hanya durasinya.

| Mode | Durasi | Untuk | Catatan |
|---|---|---|---|
| **Quick Scan** | ±1 menit | Cek cepat sebelum match | Cakupan terbatas: injector yang baru jalan belakangan, dan scan handle rapat (sampai 2 menit setelah Roblox mulai), bisa terlewat. Hasilnya diberi label **QUICK SCAN · limited coverage**. |
| **Full Scan** (default) | ±3 menit | Sebelum setiap match | Direkomendasikan. |
| **Live Monitoring** | Sampai di-Stop | Selama match berlangsung | Sama dengan CLI tanpa `--duration`. Ring menampilkan waktu berjalan. Temuan HIGH yang muncul di tengah sesi langsung tampil sebagai banner merah. |

**Stop selalu lewat konfirmasi.** Pemain bebas berhenti kapan saja, tapi tombol Stop (dan menutup jendela saat scan
berjalan) membuka dialog konfirmasi ("Keep scanning" / "Stop & build result", Esc = batal). Setelah dikonfirmasi,
sesi dihentikan dengan tertib (ringkasan laporan tetap tertulis). Kalau Quick/Full dihentikan sebelum waktunya, hasil
diberi label **STOPPED EARLY** dan laporan mencatat `USER_STOP`.

## Alur GUI

1. **Start**: daftar apa yang diperiksa dan apa yang tidak pernah dilakukan, status Administrator dan Roblox,
   **pilihan mode scan**, centang persetujuan, lalu **START SCAN** (atau Enter).
2. **Scanning**: ring progres (Quick/Full) atau timer berjalan (Live), tahap scan, hitungan INFO/REVIEW/HIGH, banner
   temuan HIGH, dan **console live** yang isinya sama dengan laporan (filter All / Review+ / High, auto-scroll,
   Copy log, Stop).
3. **Result**:
   - **SUSPECT**: ada temuan HIGH. Menampilkan kartu executor (status running, PID, sinyal D/E/A/B/U/C, tingkat
     keyakinan), **loader trail**, dan daftar bukti yang bisa dibuka.
   - **NEEDS REVIEW**: hanya temuan REVIEW. Menampilkan item yang perlu dijelaskan pemain ke admin.
   - **CLEAN**: 8 kotak pemeriksaan PASS dan Report ID.
   - **INCOMPLETE**: sebagian pemeriksaan tidak bisa jalan dan tidak ada temuan.

Strip sesi di bawah title bar (nama PC, ID akun Roblox, jam live) membantu admin memastikan share screen itu live dan
memang PC yang dipakai bermain.

## Pemeriksaan tambahan (0.5.0-rc.1, 30 November 2026)

Ditambahkan di Core, jadi berlaku juga untuk CLI. Detail aturan ada di [`RULES.md`](RULES.md).

| Pemeriksaan | Tampil di GUI | Kenapa penting untuk turnamen |
|---|---|---|
| **Jendela yang disembunyikan dari capture** (`WDA_EXCLUDEFROMCAPTURE`) di atas Roblox | "Window hidden from screen share" di Needs explanation. Kalau tidak bertanda tangan, tampil sebagai kartu executor dengan chip **Overlay hidden from capture**. | ESP bisa terlihat oleh pemain tapi hitam/kosong di share screen ke admin. Crosshair/FPS overlay biasa tidak menyembunyikan diri. |
| **Prefetch** | Masuk ke "Run history" (`HISTORICAL_EXECUTION`, sumber `Prefetch`). | Executor yang dijalankan lalu dihapus sebelum scan tetap meninggalkan jejak path + waktu jalan terakhir. |
| **Log client Roblox** | "Executor functions in Roblox log". URL di baris log (mis. `loadstring(game:HttpGet("…"))`) ditambahkan ke **loader trail** executor. | Output/error script executor ikut tertulis di log Roblox, termasuk URL loader-nya. |
| **Secure Boot** | Tidak tampil sebagai temuan (INFO, ada di laporan). | Konteks untuk status test-signing/driver. |

## Nama peserta, hash checker, file hosts (1 Desember 2026)

| Fitur | Tampil di GUI | Kenapa penting untuk turnamen |
|---|---|---|
| **Nama/username peserta** | Kotak "YOUR NAME / ROBLOX USERNAME" di Start, **terisi otomatis** dari username hasil `RobloxAccountProbe` (log login lokal Roblox) kalau terdeteksi; peserta tetap bisa menimpanya. START SCAN aktif hanya kalau nama terisi **dan** kotak persetujuan dicentang. Nama tampil di header hasil (**Player**) dan di laporan (`Peserta:`). Tetap terisi untuk Scan again. | Tanda persetujuan peserta, dan laporan langsung terhubung ke pemain. |
| **Hash checker** | Baris **Checker** di header hasil (versi pendek, tooltip = hash lengkap). Hash lengkap juga ada di laporan. | Admin bisa memastikan pemain memakai exe resmi, bukan versi yang dimodifikasi. |
| **File hosts** | "Roblox domains redirected in hosts file" di Needs explanation (REVIEW). | Domain Roblox yang diblokir/dialihkan dipakai untuk menahan update Roblox supaya executor tetap jalan. |

## Thread, jaringan, pipe, heartbeat (3 Desember 2026)

Ditambahkan di Core, jadi berlaku juga untuk CLI. Detail aturan ada di [`RULES.md`](RULES.md).

| Fitur | Tampil di GUI | Kenapa penting untuk turnamen |
|---|---|---|
| **Thread Roblox dari memori tanpa file** | "Roblox thread running from injected memory" (REVIEW), ikut tile **Memory access**. | Executor internal yang di-manual map lalu injector-nya ditutup tidak lagi punya handle atau modul, tapi thread-nya tetap berjalan di Roblox. |
| **Named pipe dari program baru** | Chip sinyal **P** di kartu executor (penguat, tidak tampil sendiri sebagai temuan). | Executor yang memakai pipe, bukan localhost, sebelumnya lolos dari sinyal A. |
| **Proxy lokal, sertifikat penyadap HTTPS, driver lag switch** | "System proxy points to this PC", "HTTPS interception certificate", "Packet control driver (lag switch)" di tile baru **Network** (bersama entri hosts). | Alat untuk menyadap, menahan, atau membuang lalu lintas ke Roblox. Lag switch adalah cheat yang paling realistis di match kompetitif. |
| **Heartbeat engine scan** | Baris hijau di bawah ring: `● Checker alive · last check 3s ago · 41 checks`. Berubah merah `CHECKER NOT RESPONDING` kalau tidak ada putaran pemeriksaan > 30 dtk. | Jam di title bar tetap berjalan walau thread scan dibekukan; heartbeat ini diambil dari engine scan, jadi admin bisa melihat checker yang di-suspend dari share screen. |
| **Checker uptime** | Tile baru: `Never paused · Roblox watched 12:34`, atau REVIEW `Paused 1x during the scan`. | Admin tahu scan benar-benar mencakup match (pakai **Live monitoring** sepanjang match; scan singkat sebelum match tidak melihat executor yang dibuka sesudahnya). |

## Yang tidak berubah

- **Logika deteksi tidak diubah oleh GUI** (pemeriksaan tambahan di atas ditambahkan di Core, terpisah dari UI). Proyek GUI me-*link* file sumber CLI (`Program.cs`, `Windows/`, `Native/`,
  `Simulation/`) apa adanya, dan memanggil method private `Program` lewat refleksi (`CliBridge`). Severity, korelasi,
  dan kesimpulan tetap dari Core.
- **Data hasil berasal dari laporan `.txt`** yang ditulis checker (`ReportParser` → `ResultBuilder`). GUI hanya
  mengelompokkan dan memberi teks tampilan.
- Laporan `.txt` dan folder `_scripts` tetap dibuat di Desktop, seperti CLI.

## Perbedaan yang disengaja dibanding CLI

| Hal | GUI | Alasan |
|---|---|---|
| Elevasi | `requireAdministrator` | Keputusan turnamen: cakupan penuh (log Sysmon/Security, handle proses elevated). CLI tetap `asInvoker`. |
| Config | Selalu memakai `checker.config.json` dan `indicators.json` **bawaan exe**. File di samping exe diabaikan (dicatat sebagai `CONFIG_WARNING`). | Pemain mengendalikan PC-nya; file config tidak boleh bisa mematikan pemeriksaan (mis. `ExecutorSignals=false`). Salinan bawaan diekstrak ulang ke folder Temp unik per proses. |
| Batas resource | Soft/hard limit memori dan batas CPU ditambah sebesar overhead GUI yang terukur saat scan mulai (dicatat sebagai `CONFIG_WARNING`). | ResourceMonitor mengukur seluruh proses. Tanpa penyesuaian, memori Avalonia/Skia bisa membuat checker menunda pemeriksaan atau **menghentikan sesi** (hard limit). |
| Nama executor | Diambil dari nama folder/file (mis. `%LOCALAPPDATA%\Solara` → "Solara"). | Core sengaja tidak memakai nama executor sebagai bukti; di GUI ini hanya label tampilan. |
| ID akun Roblox | Dibaca dari log lokal Roblox, hanya ditampilkan di layar. | Tidak ditulis ke laporan dan tidak dikirim ke mana pun. Best effort; kalau format log berubah tampil "not detected". |
| Teks | Bahasa Inggris. Catatan interpretasi asli checker (bahasa Indonesia) tetap ditampilkan di detail bukti. | |

## Build

```bash
cd windows-checker
dotnet test tests/RobloxChecker.Gui.Tests       # termasuk scan simulasi end-to-end + render screenshot headless
./build-gui-release.sh                          # dist/VDIDChecker-<versi>-win-x64/VDIDChecker.exe (±47 MB), tanpa obfuscation
OBFUSCATE=1 ./build-gui-release.sh              # sama, dengan obfuscation Core (untuk rilis final)
```

**Obfuscation.** Untuk sementara **mati secara default** selama masa tes di Windows (stack trace tetap terbaca);
nyalakan dengan `OBFUSCATE=1`. Kalau aktif, `build-gui-release.sh` menyamarkan nama member **internal/private** di `RobloxChecker.Core`
(logika deteksi) dengan [Obfuscar](https://github.com/obfuscar/obfuscar) (tool manifest `.config/dotnet-tools.json`,
config `build/obfuscar.release.xml`), tepat sebelum Core dibungkus ke single-file exe (target `ObfuscateCore` di
`RobloxChecker.Gui.csproj`). API publik, dan namespace `Config` (model JSON) **tidak** diubah — kalau tidak, GUI, CLI,
dan loader config akan rusak. GUI dan CLI tidak diobfuscate karena Avalonia mengikat ratusan properti lewat nama dan
`CliBridge` memakai refleksi by-name ke `Program`. Test dijalankan terhadap build bersih **sebelum** obfuscation.
Obfuscation hanya mempersulit pembacaan, bukan mencegah dekompilasi; integritas dijaga lewat SHA-256 exe (lihat RULES.md).

Di macOS/Linux GUI berjalan dengan data simulasi (berlabel **SIMULATION**), sama seperti CLI `--simulate`. Screenshot
hasil test ada di `tests/RobloxChecker.Gui.Tests/bin/<config>/net10.0/screens/`.

## Belum diuji di Windows

Build dan test dijalankan di macOS (simulasi). Yang wajib dicek di Windows asli sebelum dipakai turnamen:
- **scan sungguhan dari exe yang diobfuscate** (tes di macOS hanya memvalidasi Core yang disamarkan lewat unit test, bukan runtime single-file di Windows),
- prompt UAC dan badge Administrator,
- scan sungguhan (mode Enhanced, dengan dan tanpa Sysmon),
- mode CLI lewat `AttachConsole`,
- skala DPI 125%/150%,
- ekstraksi library native single-file di folder Temp,
- tombol caption Windows (minimize/maximize/close) di atas title bar kustom,
- ID akun Roblox dari log lokal,
- alamat awal thread Roblox: apakah Hyperion mengizinkan `OpenThread`/`VirtualQueryEx`, dan berapa banyak thread Roblox normal yang mulai di memori private (false positive),
- proxy, root certificate, dan adapter VPN terbaca tanpa error; WinDivert terdeteksi saat clumsy berjalan,
- heartbeat berubah merah saat thread checker di-suspend (Process Hacker / Resource Monitor).
