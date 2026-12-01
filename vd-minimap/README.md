# VD Minimap (prototipe)

Minimap pemandu untuk pemain baru Violence District. Peta tampil di pojok kiri atas layar dan berisi:

- bentuk map, yaitu bangunan dan terrain;
- semua landmark (exit gate, generator, hook, pallet, window, locker), diambil otomatis dari map;
- panah posisi dan arah **pemain itu sendiri**.

Posisi pemain lain (survivor maupun killer) tidak pernah dibaca atau digambar.

Dibuat sebagai prototipe atas permintaan developer Violence District. Kalau hasil tesnya oke, nanti di-embed langsung
ke game. Semua kode berjalan di dalam game atau di Roblox Studio, tanpa program luar.

## Isi

| File | Taruh di Studio | Fungsi |
|---|---|---|
| `src/shared/MinimapConfig.luau` | ReplicatedStorage → ModuleScript `MinimapConfig` | Semua pengaturan |
| `src/shared/MinimapScan.luau` | ReplicatedStorage → ModuleScript `MinimapScan` | Mengambil batas map, landmark, warna part + terrain |
| `src/client/Minimap.client.luau` | StarterPlayer → StarterPlayerScripts → LocalScript `Minimap` | UI, render peta, panah pemain |
| `tools/BakeMinimap.luau` | Ditempel ke Command Bar, tidak disimpan di place | Mengambil data map sekali, lalu menyimpannya ke `ReplicatedStorage.MinimapData` |
| `default.project.json` | — | Untuk sinkronisasi lewat Rojo (opsional) |

## Cara kerja

1. **Retrieve (bake).** Di Studio, `BakeMinimap` menembakkan raycast dari atas ke seluruh area map.
   - Setiap titik mencatat warna permukaannya, baik part maupun terrain, ditambah bayangan sesuai ketinggian.
   - Semua landmark dicari berdasarkan nama objek.
   - Hasilnya disimpan sebagai ModuleScript `MinimapData`.
2. **Embed.** Saat game berjalan, LocalScript `Minimap` membaca `MinimapData` untuk map yang sedang dimainkan. Peta
   digambar di pojok kiri atas, lalu posisi pemain sendiri ditandai setiap frame.

Map yang belum di-bake tetap tampil. Datanya di-scan langsung saat map dimuat, dengan resolusi lebih rendah.

## Cara coba

1. Buka place file Violence District dari developer di Roblox Studio.
2. Buat ModuleScript `MinimapConfig` dan `MinimapScan` di ReplicatedStorage, lalu tempel isi file masing-masing.
3. Buat LocalScript `Minimap` di StarterPlayer → StarterPlayerScripts, lalu tempel isi `Minimap.client.luau`.
4. Sesuaikan `Config.FindMap` (letak model map saat dimainkan) dan `Config.BakeMaps` (map mana saja yang di-bake).
5. Dalam mode edit, bukan saat Play, buka View → Command Bar. Tempel seluruh isi `tools/BakeMinimap.luau`, lalu Enter.
   - Output menampilkan jumlah landmark per jenis dan daftar **nama objek terbanyak** di map.
   - Cocokkan `Config.LandmarkRules` dengan nama-nama itu, lalu bake ulang. Nama bawaan di config masih tebakan.
6. Tekan Play. Peta muncul di kiri atas. Tekan **M** atau ketuk header **MAP** untuk melipat/membuka.

Dengan Rojo: `rojo serve` di folder ini. Langkah bake tetap dilakukan di Studio. `MinimapData` tidak dikelola Rojo,
jadi tidak akan tertimpa.

## Pengaturan penting

- **`Corner`**: `"TopLeft"` (bawaan) atau `"TopRight"`.
- **`Size`, `ScreenFraction`, `MinSize`**: ukuran peta. Di layar HP ukurannya otomatis mengecil.
- **`Mode`**:
  - `"Auto"`: pakai data bake, atau scan langsung kalau map belum di-bake.
  - `"Image"`: pakai gambar top-down yang di-upload.
- **`BakeResolution`, `ScanResolution`**: ketajaman peta.
  - Hasil bake 160×160 sekitar 77 KB per map.
  - Scan langsung 96×96, dicicil beberapa frame supaya game tidak patah-patah.
- **`LandmarkRules`**: aturan landmark otomatis.
  - `Match`: potongan nama objek, tidak peka huruf besar/kecil. `Exclude`: pengecualian.
  - `Label`, `Color`, `Size`: tampilan titiknya.
  - Aturan pertama yang cocok yang dipakai.
  - Landmark tambahan bisa diberi tag `MinimapLandmark`, dengan atribut opsional `MinimapLabel` dan `MinimapColor`.
- **`Maps[nama].Bounds`**: batas area map secara manual. Wajib kalau map sebagian besar berupa terrain, karena batas
  otomatis hanya dihitung dari part.
- **`ShouldShow(player)`**: siapa yang melihat minimap, misalnya hanya survivor.

## Catatan

- **Gambar peta:** dirender lewat EditableImage. Kalau API itu tidak tersedia, otomatis pindah ke kotak-kotak Frame
  (resolusi maksimal 64×64). Hasilnya lebih kasar, tapi tetap jalan.
- **Terrain per map:** bake membaca terrain yang sedang ada di workspace. Kalau tiap map punya terrain sendiri yang
  dimuat saat ronde mulai, bake map itu satu per satu dengan terrain-nya terpasang.
- **StreamingEnabled:** di client, bagian map yang jauh belum dimuat. Scan langsung jadi tidak lengkap, tapi data hasil
  bake tidak terpengaruh. Karena itu bake disarankan untuk semua map.
- **Elevasi:** map dilihat dari atas, jadi map bertingkat menampilkan lantai teratas atau atap.
- **Checker turnamen:** minimap ini bagian dari UI game (ScreenGui di dalam Roblox), bukan overlay dari program luar.
  Jadi VDID Checker tidak akan menandainya.
