-- Ambil semua landmark + warna permukaan (part & terrain) dari map, lalu simpan ke ModuleScript ReplicatedStorage.MinimapData.
--
-- Jalankan di Roblox Studio pada place file Violence District dari developer, dalam mode EDIT (bukan saat Play):
--   View > Command Bar → tempel seluruh isi file ini → Enter.
-- Butuh ModuleScript MinimapConfig dan MinimapScan di ReplicatedStorage. Hasil bisa di-undo (Ctrl+Z).
-- Ulangi setiap kali map atau LandmarkRules berubah.

local ReplicatedStorage = game:GetService("ReplicatedStorage")
local ChangeHistoryService = game:GetService("ChangeHistoryService")

-- Clone supaya perubahan config terbaru ikut terbaca (require di Command Bar di-cache).
local Config = require(ReplicatedStorage.MinimapConfig:Clone())
local Scan = require(ReplicatedStorage.MinimapScan:Clone())

local okRecording, recording = pcall(ChangeHistoryService.TryBeginRecording, ChangeHistoryService, "BakeMinimap")
local lines = { "-- Dibuat otomatis oleh tools/BakeMinimap.luau. Jangan diedit manual; jalankan ulang bake.", "return {" }

for _, source in Config.BakeMaps() do
	local name = source.Name
	local map, temp = source, nil
	if not source:IsDescendantOf(workspace) then
		temp = source:Clone()
		temp.Parent = workspace
		map = temp
	end

	local ok, err = pcall(function()
		local cfg = Config.Maps[name] or {}
		local parts = Scan.visibleParts(map, Config.IgnoreTransparency)
		local x0, y0, z0, x1, y1, z1
		if #parts > 0 then
			x0, y0, z0, x1, y1, z1 = Scan.worldBounds(parts)
		end
		local minX, minZ, maxX, maxZ
		if cfg.Bounds then
			minX, minZ, maxX, maxZ = Scan.square(cfg.Bounds.Min.X, cfg.Bounds.Min.Y, cfg.Bounds.Max.X, cfg.Bounds.Max.Y, 0)
		elseif x0 then
			minX, minZ, maxX, maxZ = Scan.square(x0, z0, x1, z1, Config.Padding)
		else
			error("map tidak punya part terlihat; isi Config.Maps[\"" .. name .. "\"].Bounds")
		end

		local res = Config.BakeResolution
		local pixels = Scan.colorGrid({ minX, minZ, maxX, maxZ }, y0 or -500, y1 or 1000, res, { map, workspace.Terrain },
			Config.IgnoreTransparency, nil)
		local landmarks = Scan.findLandmarks(map, Config.LandmarkRules, Config.LandmarkTag, Config.MaxLandmarks, Config.LandmarkColor)

		table.insert(lines, string.format("\t[%q] = {", name))
		table.insert(lines, string.format("\t\tResolution = %d,", res))
		table.insert(lines, string.format("\t\tBounds = { %.2f, %.2f, %.2f, %.2f },", minX, minZ, maxX, maxZ))
		table.insert(lines, string.format("\t\tPixels = %q,", Scan.encode(pixels)))
		table.insert(lines, "\t\tLandmarks = {")
		local perKind = {}
		for _, lm in landmarks do
			perKind[lm.Kind] = (perKind[lm.Kind] or 0) + 1
			table.insert(lines, string.format("\t\t\t{ Kind = %q, Label = %q, X = %.1f, Z = %.1f, Color = %d, Size = %d },",
				lm.Kind, lm.Label, lm.X, lm.Z, lm.Color, lm.Size))
		end
		table.insert(lines, "\t\t},")
		table.insert(lines, "\t},")

		print(string.format("[BakeMinimap] %s: %d×%d piksel, %d landmark, area X %.0f..%.0f Z %.0f..%.0f",
			name, res, res, #landmarks, minX, maxX, minZ, maxZ))
		for kind, count in perKind do
			print(string.format("    %-12s %d", kind, count))
		end
		print("  Nama objek terbanyak di map (bahan untuk Config.LandmarkRules):")
		for _, entry in Scan.commonNames(map, 30) do
			print(string.format("    %-32s %d", entry.Name, entry.Count))
		end
	end)
	if temp then
		temp:Destroy()
	end
	if not ok then
		warn("[BakeMinimap] " .. name .. " gagal: " .. tostring(err))
	end
end

table.insert(lines, "}")
local module = ReplicatedStorage:FindFirstChild("MinimapData")
if not module then
	module = Instance.new("ModuleScript")
	module.Name = "MinimapData"
	module.Parent = ReplicatedStorage
end
module.Source = table.concat(lines, "\n")
if okRecording and recording then
	ChangeHistoryService:FinishRecording(recording, Enum.FinishRecordingOperation.Commit)
end
print("[BakeMinimap] Selesai → ReplicatedStorage.MinimapData. Tekan Play untuk mencoba.")
