-- Pengaturan minimap. Simpan di ReplicatedStorage sebagai ModuleScript bernama "MinimapConfig".
-- Minimap hanya menampilkan posisi pemain itu sendiri (LocalPlayer), landmark map, dan terrain. Pemain lain tidak pernah digambar.

local Config = {}

-- Tampilan
Config.Corner = "TopLeft" -- "TopLeft" atau "TopRight"
Config.Size = 220 -- ukuran maksimum peta (px); di layar kecil otomatis mengecil
Config.ScreenFraction = 0.3 -- peta tidak lebih besar dari 30% sisi pendek layar
Config.MinSize = 120
Config.Margin = 12
Config.Title = "MAP"
Config.ToggleKey = Enum.KeyCode.M -- PC; di HP pakai tombol di header
Config.StartCollapsed = false

Config.BackgroundColor = Color3.fromRGB(15, 15, 18)
Config.BackgroundTransparency = 0.2
Config.BorderColor = Color3.fromRGB(200, 30, 30)
Config.PlayerColor = Color3.fromRGB(80, 220, 120)

-- Sumber gambar peta:
--   "Auto":  pakai data hasil tools/BakeMinimap.luau (ModuleScript ReplicatedStorage.MinimapData) kalau ada untuk map ini;
--            kalau belum di-bake, map + terrain di-scan langsung saat game berjalan.
--   "Image": pakai gambar top-down yang sudah di-upload (Config.Maps[nama].Image + Bounds).
Config.Mode = "Auto"
Config.ScanResolution = 96 -- scan saat game berjalan (96×96 raycast, dicicil beberapa frame)
Config.BakeResolution = 160 -- scan di Studio lewat BakeMinimap (lebih tajam, tidak membebani pemain)
Config.IgnoreTransparency = 0.95 -- part hampir tak terlihat (dinding pembatas, atap kaca) ditembus
Config.Padding = 0.04 -- ruang kosong di tepi peta

-- Per map (kunci = nama model map). Semua field opsional.
--   Image  = "rbxassetid://..."  (Mode "Image"; gambar top-down, utara/-Z di atas, +X di kanan)
--   Bounds = { Min = Vector2.new(minX, minZ), Max = Vector2.new(maxX, maxZ) }
--            wajib kalau map sebagian besar terrain (batas otomatis dihitung dari part saja)
Config.Maps = {
	-- ["Hospital"] = { Bounds = { Min = Vector2.new(-400, -400), Max = Vector2.new(400, 400) } },
}

-- Model map yang sedang dimainkan (nil = di lobby, minimap disembunyikan). Sesuaikan dengan struktur game.
function Config.FindMap(): Instance?
	return workspace:FindFirstChild("Map")
end

-- Map yang di-bake oleh tools/BakeMinimap.luau. Map di luar workspace (mis. ServerStorage) disalin sementara ke workspace
-- di posisi aslinya selama scan. Terrain yang terbaca adalah terrain yang sedang ada di workspace.
function Config.BakeMaps(): { Instance }
	local maps = {}
	local current = Config.FindMap()
	if current then
		table.insert(maps, current)
	end
	-- local folder = game:GetService("ServerStorage"):FindFirstChild("Maps")
	-- if folder then
	-- 	for _, m in folder:GetChildren() do
	-- 		table.insert(maps, m)
	-- 	end
	-- end
	return maps
end

-- Siapa yang melihat minimap. Contoh hanya survivor:
--   return player.Team ~= nil and player.Team.Name == "Survivors"
function Config.ShouldShow(player: Player): boolean
	return true
end

-- Landmark diambil otomatis: Model/Part yang namanya mengandung salah satu Match (tidak peka huruf besar/kecil),
-- kecuali yang mengandung Exclude. Aturan pertama yang cocok yang dipakai.
-- Nama di bawah masih tebakan; jalankan BakeMinimap sekali, lalu sesuaikan dengan daftar "nama objek terbanyak" di Output.
Config.LandmarkRules = {
	{ Name = "Exit", Match = { "exitgate", "exit gate", "exit" }, Label = "EXIT", Color = Color3.fromRGB(80, 200, 255), Size = 9 },
	{ Name = "Generator", Match = { "generator" }, Color = Color3.fromRGB(255, 210, 60), Size = 7 },
	{ Name = "Hook", Match = { "hook" }, Color = Color3.fromRGB(220, 60, 60), Size = 5 },
	{ Name = "Pallet", Match = { "pallet" }, Color = Color3.fromRGB(190, 130, 70), Size = 4 },
	{ Name = "Window", Match = { "vault", "window" }, Exclude = { "frame", "glass" }, Color = Color3.fromRGB(170, 170, 255), Size = 4 },
	{ Name = "Locker", Match = { "locker", "closet" }, Color = Color3.fromRGB(150, 150, 150), Size = 4 },
}
Config.MaxLandmarks = 400

-- Landmark tambahan secara manual: tag CollectionService ini pada Part/Model di dalam map.
-- Atribut opsional: MinimapLabel (string), MinimapColor (Color3).
Config.LandmarkTag = "MinimapLandmark"
Config.LandmarkColor = Color3.fromRGB(255, 255, 255)

Config.MapPollSeconds = 1

return Config
