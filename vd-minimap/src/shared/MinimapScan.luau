-- Pengambilan data minimap dari map: batas map, landmark, dan warna permukaan (part + terrain) dari raycast top-down.
-- Dipakai oleh LocalScript Minimap (saat game berjalan) dan tools/BakeMinimap.luau (sekali di Studio).
-- ModuleScript di ReplicatedStorage bernama "MinimapScan".

local CollectionService = game:GetService("CollectionService")

local Scan = {}

function Scan.visibleParts(root: Instance, ignoreTransparency: number): { BasePart }
	local parts = {}
	for _, d in root:GetDescendants() do
		if d:IsA("BasePart") and d.Transparency < ignoreTransparency then
			table.insert(parts, d)
		end
	end
	return parts
end

-- Kotak pembatas sumbu dunia (rotasi part ikut dihitung).
function Scan.worldBounds(parts: { BasePart })
	local minX, minY, minZ = math.huge, math.huge, math.huge
	local maxX, maxY, maxZ = -math.huge, -math.huge, -math.huge
	for _, p in parts do
		local cf, s = p.CFrame, p.Size / 2
		local r, u, l = cf.RightVector, cf.UpVector, cf.LookVector
		local ex = math.abs(r.X) * s.X + math.abs(u.X) * s.Y + math.abs(l.X) * s.Z
		local ey = math.abs(r.Y) * s.X + math.abs(u.Y) * s.Y + math.abs(l.Y) * s.Z
		local ez = math.abs(r.Z) * s.X + math.abs(u.Z) * s.Y + math.abs(l.Z) * s.Z
		local c = cf.Position
		minX, maxX = math.min(minX, c.X - ex), math.max(maxX, c.X + ex)
		minY, maxY = math.min(minY, c.Y - ey), math.max(maxY, c.Y + ey)
		minZ, maxZ = math.min(minZ, c.Z - ez), math.max(maxZ, c.Z + ez)
	end
	return minX, minY, minZ, maxX, maxY, maxZ
end

-- Batas dibuat persegi (bingkai minimap persegi) dengan ruang kosong di tepi.
function Scan.square(minX: number, minZ: number, maxX: number, maxZ: number, padding: number)
	local half = math.max(maxX - minX, maxZ - minZ) * (1 + padding) / 2
	local cx, cz = (minX + maxX) / 2, (minZ + maxZ) / 2
	return cx - half, cz - half, cx + half, cz + half
end

function Scan.pack(c: Color3): number
	local r = math.clamp(math.floor(c.R * 255 + 0.5), 0, 255)
	local g = math.clamp(math.floor(c.G * 255 + 0.5), 0, 255)
	local b = math.clamp(math.floor(c.B * 255 + 0.5), 0, 255)
	return r * 65536 + g * 256 + b
end

function Scan.unpack(p: number): (number, number, number)
	return bit32.rshift(p, 16), bit32.band(bit32.rshift(p, 8), 255), bit32.band(p, 255)
end

-- Landmark ----------------------------------------------------------------------------------------------------------

local function position(inst: Instance): Vector3?
	if inst:IsA("BasePart") then
		return inst.Position
	elseif inst:IsA("Model") then
		return inst:GetPivot().Position
	end
	return nil
end

local function contains(lower: string, list: { string }?): boolean
	for _, m in list or {} do
		if string.find(lower, string.lower(m), 1, true) then
			return true
		end
	end
	return false
end

local function matchRule(name: string, rules)
	local lower = string.lower(name)
	for _, rule in rules do
		if contains(lower, rule.Match) and not contains(lower, rule.Exclude) then
			return rule
		end
	end
	return nil
end

-- Semua landmark di map: objek bertag (atribut MinimapLabel/MinimapColor) + Model/Part yang namanya cocok LandmarkRules.
-- Objek yang cocok tidak ditelusuri lebih dalam, supaya "Generator" > "GeneratorBase" tidak terhitung dua kali.
function Scan.findLandmarks(map: Instance, rules, tag: string, limit: number, tagColor: Color3)
	local out, seen = {}, {}
	local function add(inst: Instance, kind: string, label: string?, color: Color3, size: number)
		if #out >= limit or seen[inst] then
			return
		end
		local pos = position(inst)
		if pos then
			seen[inst] = true
			table.insert(out, { Kind = kind, Label = label or "", X = pos.X, Z = pos.Z, Color = Scan.pack(color), Size = size })
		end
	end

	for _, inst in CollectionService:GetTagged(tag) do
		if inst:IsDescendantOf(map) then
			local label, color = inst:GetAttribute("MinimapLabel"), inst:GetAttribute("MinimapColor")
			add(inst, "Tag", typeof(label) == "string" and label or nil, typeof(color) == "Color3" and color or tagColor, 7)
		end
	end

	local function walk(parent: Instance)
		for _, child in parent:GetChildren() do
			local rule = (child:IsA("Model") or child:IsA("BasePart")) and matchRule(child.Name, rules) or nil
			if rule then
				add(child, rule.Name, rule.Label, rule.Color, rule.Size or 6)
			else
				walk(child)
			end
		end
	end
	walk(map)
	return out
end

-- Nama Model/Part yang paling sering muncul di map; membantu menulis LandmarkRules.
function Scan.commonNames(map: Instance, top: number): { { Name: string, Count: number } }
	local counts = {}
	for _, d in map:GetDescendants() do
		if d:IsA("Model") then
			counts[d.Name] = (counts[d.Name] or 0) + 1
		end
	end
	local list = {}
	for name, count in counts do
		if count >= 2 then
			table.insert(list, { Name = name, Count = count })
		end
	end
	table.sort(list, function(a, b)
		return a.Count > b.Count
	end)
	return { table.unpack(list, 1, math.min(#list, top)) }
end

-- Warna permukaan -----------------------------------------------------------------------------------------------------

local function surface(origin: Vector3, bottomY: number, params: RaycastParams, ignoreTransparency: number): (Color3?, number?)
	local terrain = workspace.Terrain
	for _ = 1, 8 do -- tembus part transparan (atap kaca, dinding pembatas tak terlihat)
		local depth = origin.Y - bottomY
		if depth <= 0 then
			return nil, nil
		end
		local hit = workspace:Raycast(origin, Vector3.new(0, -depth, 0), params)
		if not hit then
			return nil, nil
		end
		if hit.Instance == terrain then
			if hit.Material == Enum.Material.Water then
				return terrain.WaterColor, hit.Position.Y
			end
			local ok, color = pcall(terrain.GetMaterialColor, terrain, hit.Material)
			return ok and color or Color3.fromRGB(110, 110, 110), hit.Position.Y
		end
		local part = hit.Instance
		if part:IsA("BasePart") and part.Transparency < ignoreTransparency then
			return part.Color, hit.Position.Y
		end
		origin = hit.Position - Vector3.new(0, 0.05, 0)
	end
	return nil, nil
end

-- Grid res×res warna permukaan, baris 0 = utara (minZ), kolom 0 = barat (minX). -1 = kosong (tidak kena apa pun).
-- Diberi bayangan sesuai ketinggian supaya bangunan dan bukit terbaca. yield() dipanggil berkala; kalau mengembalikan
-- false, scan dihentikan dan hasilnya nil.
function Scan.colorGrid(bounds, bottomY: number, topY: number, res: number, include: { Instance }, ignoreTransparency: number, yield)
	local params = RaycastParams.new()
	params.FilterType = Enum.RaycastFilterType.Include
	params.FilterDescendantsInstances = include
	params.IgnoreWater = false

	local minX, minZ, maxX, maxZ = bounds[1], bounds[2], bounds[3], bounds[4]
	local startY, endY = topY + 200, bottomY - 200
	local colors, heights = table.create(res * res), table.create(res * res)
	local hMin, hMax = math.huge, -math.huge
	for j = 0, res - 1 do
		local z = minZ + (j + 0.5) / res * (maxZ - minZ)
		for i = 0, res - 1 do
			local x = minX + (i + 0.5) / res * (maxX - minX)
			local color, h = surface(Vector3.new(x, startY, z), endY, params, ignoreTransparency)
			local idx = j * res + i + 1
			colors[idx], heights[idx] = color or false, h or false
			if h then
				hMin, hMax = math.min(hMin, h), math.max(hMax, h)
			end
		end
		if yield and j % 8 == 7 and yield() == false then
			return nil
		end
	end

	local range = math.max(hMax - hMin, 1)
	local pixels = table.create(res * res, -1)
	for idx = 1, res * res do
		local color, h = colors[idx], heights[idx]
		if color then
			local shade = 0.6 + 0.5 * ((h - hMin) / range)
			pixels[idx] = Scan.pack(Color3.new(math.min(color.R * shade, 1), math.min(color.G * shade, 1), math.min(color.B * shade, 1)))
		end
	end
	return pixels
end

-- Simpan ringkas: 3 hex per piksel (12-bit warna), "---" = kosong.
function Scan.encode(pixels: { number }): string
	local out = table.create(#pixels)
	for i, p in pixels do
		if p < 0 then
			out[i] = "---"
		else
			local r, g, b = Scan.unpack(p)
			out[i] = string.format("%x%x%x", bit32.rshift(r, 4), bit32.rshift(g, 4), bit32.rshift(b, 4))
		end
	end
	return table.concat(out)
end

function Scan.decode(s: string, count: number): { number }
	local pixels = table.create(count, -1)
	for i = 1, count do
		local n = tonumber(string.sub(s, i * 3 - 2, i * 3), 16)
		if n then
			local r, g, b = bit32.rshift(n, 8), bit32.band(bit32.rshift(n, 4), 15), bit32.band(n, 15)
			pixels[i] = r * 17 * 65536 + g * 17 * 256 + b * 17
		end
	end
	return pixels
end

return Scan
