# Checklist tes VDID Checker di Windows

Jalankan di PC Windows 10/11 64-bit dengan Roblox terpasang. Centang tiap poin. Kalau ada yang gagal, catat nomor
poin, screenshot, dan file laporan `Roblox_Check_Report_*.txt` dari Desktop.

## 0. Persiapan
- [ ] Ekstrak zip, cek hash: `certutil -hashfile VDIDChecker.exe SHA256` sama dengan isi `SHA256SUMS.txt`.
- [ ] Buka Roblox dan masuk ke Violence District (atau game apa saja).

## 1. Membuka aplikasi
- [ ] Double-click `VDIDChecker.exe` → muncul prompt **UAC** → Yes.
- [ ] (Kalau SmartScreen muncul: More info → Run anyway. Catat kalau antivirus memblokir.)
- [ ] Jendela terbuka. Badge **Administrator** hijau di title bar. **Tidak ada** badge SIMULATION.
- [ ] Tombol minimize/maximize/close Windows tampil di kanan atas dan berfungsi. Jendela bisa digeser dari title bar.
- [ ] Strip sesi: nama PC benar, jam berjalan tiap detik, "Roblox is running".
- [ ] Roblox account: tampil ID (atau "not detected"; catat yang mana).
- [ ] Tampilan rapi di skala DPI 100% dan 125%/150% (Settings → Display → Scale).

## 2. Layar Start
- [ ] Kartu "Roblox detected" menunjukkan PID.
- [ ] START SCAN tidak aktif sebelum checkbox persetujuan dicentang.
- [ ] Memilih Quick / Full / Live mengubah kartu yang terpilih dan teks di bawah judul.
- [ ] "Full privacy details →" membuka daftar cakupan.

## 3. Full Scan (±3 menit)
- [ ] Ring progres naik, tahap scan berganti, console berisi baris live, angka INFO/REVIEW/HIGH bertambah.
- [ ] Filter console All / Review+ / High dan Copy log bekerja.
- [ ] Setelah selesai: layar hasil muncul (di PC bersih seharusnya **CLEAN** atau **NEEDS REVIEW**).
- [ ] Open folder membuka Explorer dengan file laporan terpilih. Save report menyimpan salinan.
- [ ] File `Roblox_Check_Report_*.txt` ada di Desktop.

## 4. Konfirmasi Stop
- [ ] Mulai Full Scan, tekan **Stop scan** → dialog muncul. **Keep scanning** → scan tetap jalan.
- [ ] Tekan Esc saat dialog terbuka → dialog tertutup, scan tetap jalan.
- [ ] Stop → **Stop & build result** → hasil muncul dengan label **STOPPED EARLY**.
- [ ] Mulai scan lagi, klik tombol close (X) jendela → dialog "Close and stop the scan?" → Stop & close → jendela
      tertutup, laporan di Desktop punya bagian ringkasan di akhir.

## 5. Quick Scan dan Live Monitoring
- [ ] Quick Scan selesai sendiri ±1 menit, hasil berlabel **QUICK SCAN · limited coverage**.
- [ ] Live Monitoring: ring berputar dengan timer berjalan, tidak berhenti sendiri. Biarkan ≥5 menit sambil main.
- [ ] Stop monitoring → konfirmasi → hasil muncul, Mode `Live · Enhanced`.

## 6. Mode CLI dari exe yang sama
Buka Command Prompt **as Administrator** di folder exe:
- [ ] `VDIDChecker.exe --version` → tampil versi.
- [ ] `start /wait VDIDChecker.exe --yes --duration 30s` lalu `echo %errorlevel%` → 0, 10, atau 11.
- [ ] `VDIDChecker.exe --bogus` lalu `echo %errorlevel%` → 64.

## 7. Uji dengan executor (PC uji khusus, bukan PC pribadi)
- [ ] Jalankan executor yang dipakai pemain (mis. folder dengan `autoexec` + `workspace`) lalu Full Scan → hasil
      **SUSPECT** atau **NEEDS REVIEW**, nama executor tampil, loader trail berisi lokasi file (dan asal download/URL
      script kalau ada).
- [ ] Live Monitoring, lalu buka executor di tengah sesi → banner merah HIGH muncul (kalau terdeteksi HIGH).
- [ ] Program normal (Discord overlay, OBS, Bloxstrap) → tidak menghasilkan SUSPECT.

## 8. Pemeriksaan tambahan
- [ ] Laporan `.txt` berisi `SECURE_BOOT_STATUS` (secure_boot=on/off/unsupported sesuai `msinfo32` → Secure Boot State).
- [ ] Bagian FITUR di akhir laporan: `execution_history` menyebut Prefetch dan `roblox_logs: active`. Tidak ada
      `CHECK_UNAVAILABLE execution_history:Prefetch` saat jalan sebagai Administrator (kalau ada, catat alasannya).
- [ ] PC uji: jalankan exe tidak bertanda tangan dari Downloads, tutup, **hapus**, lalu Full Scan → muncul di Run history
      dengan sumber `Prefetch` (catatan "file sudah dihapus").
- [ ] PC uji: overlay yang memanggil `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` di atas Roblox → tidak
      terlihat di share screen, tapi hasil menampilkan "Window hidden from screen share" / chip **Overlay hidden from capture**.
- [ ] Overlay crosshair biasa (mis. CrosshairX) → paling jauh NEEDS REVIEW, **bukan** "hidden from screen share".
- [ ] PC uji: jalankan script executor yang memanggil `print(identifyexecutor())` atau `loadstring(game:HttpGet("…"))` →
      muncul "Executor functions in Roblox log"; URL tampil di loader trail kalau executor-nya terdeteksi.

## 9. Nama peserta, hash checker, file hosts
- [ ] START SCAN tidak aktif sampai nama diisi **dan** kotak persetujuan dicentang. Nama berisi spasi saja tidak diterima.
- [ ] Header hasil menampilkan **Player** = nama yang diketik, dan **Checker** = hash pendek. Arahkan mouse ke baris
      Checker → tooltip berisi hash lengkap yang sama dengan `SHA256SUMS.txt` di zip.
- [ ] Laporan `.txt` berisi baris `Peserta: …` dan `SHA-256 checker: …` (sama dengan `SHA256SUMS.txt`).
- [ ] File hosts tanpa entri Roblox → tidak ada temuan hosts.
- [ ] PC uji: tambahkan `0.0.0.0 setup.rbxcdn.com` ke `C:\Windows\System32\drivers\etc\hosts` (Notepad sebagai
      Administrator), lalu scan → muncul "Roblox domains redirected in hosts file". **Hapus lagi baris itu** setelah tes,
      karena Roblox tidak bisa update selama entri itu ada.
- [ ] CLI: `start /wait VDIDChecker.exe --yes --participant Budi --duration 30s` → laporan berisi `Peserta: Budi`.
      Tanpa `--yes` dan `--participant`, CLI menanyakan nama. Dengan `--yes` tanpa nama → `Peserta: tidak diisi`.

## 10. Thread, jaringan, pipe, heartbeat
- [ ] Bagian FITUR di akhir laporan: `thread_start: active`, `network_checks: active`, `pipe_attribution: active`, `stall_watch: active`.
- [ ] PC bersih, Roblox berjalan, Full Scan: catat jumlah `ROBLOX_THREAD_UNBACKED_START` (idealnya 0). Kalau muncul di PC
      bersih, kirim baris lengkapnya (`region_type`, `protect`, `thread_count`): itu false positive dari Hyperion yang
      perlu dikecualikan. Kalau ada `CHECK_UNAVAILABLE thread_start`, catat `api` dan `win32_error`.
- [ ] PC uji: executor internal (manual map), inject, lalu **tutup injector-nya**, baru Full Scan → muncul "Roblox thread
      running from injected memory".
- [ ] Ringkasan berisi baris `Alamat awal thread Roblox: scan berhasil N…` dan `Jaringan: proxy …`.
- [ ] PC uji: jalankan Fiddler Classic (Capture Traffic aktif) → muncul "System proxy points to this PC" dengan
      `listener_image` Fiddler.exe, dan "HTTPS interception certificate" kalau HTTPS decryption pernah dinyalakan.
      Matikan Fiddler setelah tes.
- [ ] PC uji: jalankan clumsy (WinDivert) saat Live monitoring → muncul "Packet control driver (lag switch)" dengan
      `when=dimuat selama sesi`.
- [ ] VPN aktif (mis. WireGuard/Radmin) → `VPN_ADAPTER_PRESENT` ada di laporan sebagai INFO, tidak menjadi temuan.
- [ ] Layar scanning: baris hijau `● Checker alive · last check …s ago` bertambah tiap detik.
- [ ] PC uji: di Resource Monitor (resmon) → CPU → klik kanan VDIDChecker.exe → **Suspend Process**, tunggu 40 dtk,
      **Resume**. Jam di title bar ikut berhenti (seluruh proses dibekukan). Hasil akhir berisi "Checker paused during
      scan", tile **Checker uptime** REVIEW, kesimpulan "tidak lengkap".
- [ ] Hasil Live monitoring: tile **Checker uptime** menampilkan `Roblox watched m:ss` yang masuk akal.

## Kirim balik
Daftar poin yang gagal + screenshot + file laporan `.txt` (dan folder `_scripts` kalau ada).
