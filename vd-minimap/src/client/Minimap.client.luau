-- Minimap pemandu pemain baru. LocalScript di StarterPlayer > StarterPlayerScripts.
-- Menampilkan peta (part + terrain + landmark) di pojok atas dan panah posisi & arah pemain ini sendiri.
-- Posisi pemain lain tidak pernah dibaca/digambar.

local Players = game:GetService("Players")
local RunService = game:GetService("RunService")
local UserInputService = game:GetService("UserInputService")
local CollectionService = game:GetService("CollectionService")
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local AssetService = game:GetService("AssetService")

local Config = require(ReplicatedStorage:WaitForChild("MinimapConfig"))
local Scan = require(ReplicatedStorage:WaitForChild("MinimapScan"))
local dataModule = ReplicatedStorage:WaitForChild("MinimapData", 5)
local Baked = dataModule and require(dataModule) or {}
local player = Players.LocalPlayer

local HEADER = 22
local right = Config.Corner == "TopRight"

-- UI --------------------------------------------------------------------------------------------------------------

local gui = Instance.new("ScreenGui")
gui.Name = "Minimap"
gui.ResetOnSpawn = false
gui.ScreenInsets = Enum.ScreenInsets.CoreUISafeInsets -- tidak menabrak top bar Roblox
gui.DisplayOrder = 5
gui.Parent = player:WaitForChild("PlayerGui")

local container = Instance.new("Frame")
container.Name = "Container"
container.AnchorPoint = Vector2.new(right and 1 or 0, 0)
container.Position = UDim2.new(right and 1 or 0, right and -Config.Margin or Config.Margin, 0, Config.Margin)
container.BackgroundColor3 = Config.BackgroundColor
container.BackgroundTransparency = Config.BackgroundTransparency
container.BorderSizePixel = 0
container.Visible = false
container.Parent = gui
Instance.new("UICorner", container).CornerRadius = UDim.new(0, 6)
local stroke = Instance.new("UIStroke", container)
stroke.Color = Config.BorderColor
stroke.Thickness = 1.5

local header = Instance.new("TextButton")
header.Name = "Header"
header.Size = UDim2.new(1, 0, 0, HEADER)
header.BackgroundTransparency = 1
header.Font = Enum.Font.GothamBold
header.TextSize = 13
header.TextColor3 = Color3.new(1, 1, 1)
header.Text = ""
header.AutoButtonColor = false
header.Parent = container

local body = Instance.new("Frame")
body.Name = "Body"
body.Position = UDim2.fromOffset(4, HEADER)
body.BackgroundTransparency = 1
body.ClipsDescendants = true
body.Parent = container

local mapLayer = Instance.new("Frame")
mapLayer.Name = "MapLayer"
mapLayer.Size = UDim2.fromScale(1, 1)
mapLayer.BackgroundTransparency = 1
mapLayer.Parent = body

local landmarkLayer = mapLayer:Clone()
landmarkLayer.Name = "Landmarks"
landmarkLayer.ZIndex = 2
landmarkLayer.Parent = body

local arrow = Instance.new("TextLabel")
arrow.Name = "You"
arrow.AnchorPoint = Vector2.new(0.5, 0.5)
arrow.Size = UDim2.fromOffset(18, 18)
arrow.BackgroundTransparency = 1
arrow.Font = Enum.Font.GothamBold
arrow.Text = "▲"
arrow.TextSize = 16
arrow.TextColor3 = Config.PlayerColor
arrow.TextStrokeTransparency = 0
arrow.ZIndex = 3
arrow.Visible = false
arrow.Parent = body

local collapsed = Config.StartCollapsed

local function layout()
	local camera = workspace.CurrentCamera
	local short = camera and math.min(camera.ViewportSize.X, camera.ViewportSize.Y) or Config.Size
	local size = math.floor(math.clamp(short * Config.ScreenFraction, Config.MinSize, Config.Size))
	body.Size = UDim2.fromOffset(size, size)
	body.Visible = not collapsed
	container.Size = UDim2.fromOffset(size + 8, collapsed and HEADER or HEADER + size + 4)
	header.Text = Config.Title .. (collapsed and "  ▼" or "  ▲")
end

local function toggle()
	collapsed = not collapsed
	layout()
end

header.Activated:Connect(toggle)
UserInputService.InputBegan:Connect(function(input, processed)
	if not processed and input.KeyCode == Config.ToggleKey then
		toggle()
	end
end)

local function watchViewport()
	local camera = workspace.CurrentCamera
	if camera then
		camera:GetPropertyChangedSignal("ViewportSize"):Connect(layout)
	end
	layout()
end
workspace:GetPropertyChangedSignal("CurrentCamera"):Connect(watchViewport)
watchViewport()

-- Peta ------------------------------------------------------------------------------------------------------------

local state = {
	map = nil :: Instance?,
	baked = false,
	minX = 0,
	minZ = 0,
	maxX = 1,
	maxZ = 1,
	landmarks = {},
	build = 0, -- naik setiap ganti map; scan lama yang masih berjalan berhenti sendiri
}

local function setBounds(minX: number, minZ: number, maxX: number, maxZ: number)
	state.minX, state.minZ, state.maxX, state.maxZ = minX, minZ, maxX, maxZ
end

local function toUV(x: number, z: number): (number, number)
	local u = (x - state.minX) / (state.maxX - state.minX)
	local v = (z - state.minZ) / (state.maxZ - state.minZ)
	return math.clamp(u, 0, 1), math.clamp(v, 0, 1)
end

-- Grid warna → gambar. EditableImage kalau tersedia; kalau tidak, deretan Frame (warna sama berurutan digabung).
local function renderPixels(res: number, pixels: { number })
	local ok = pcall(function()
		local editable = AssetService:CreateEditableImage({ Size = Vector2.new(res, res) })
		local buf = buffer.create(res * res * 4) -- nol = transparan
		for idx, p in pixels do
			if p >= 0 then
				local r, g, b = Scan.unpack(p)
				local o = (idx - 1) * 4
				buffer.writeu8(buf, o, r)
				buffer.writeu8(buf, o + 1, g)
				buffer.writeu8(buf, o + 2, b)
				buffer.writeu8(buf, o + 3, 255)
			end
		end
		editable:WritePixelsBuffer(Vector2.zero, Vector2.new(res, res), buf)
		local img = Instance.new("ImageLabel")
		img.Size = UDim2.fromScale(1, 1)
		img.BackgroundTransparency = 1
		img.ImageContent = Content.fromObject(editable)
		img.Parent = mapLayer
	end)
	if ok then
		return
	end

	local step = math.max(1, math.ceil(res / 64))
	local n = math.floor(res / step)
	local function at(i: number, j: number): number
		return pixels[(j * step) * res + i * step + 1]
	end
	local function quant(p: number): number
		return p < 0 and -1 or bit32.band(p, 0xF0F0F0)
	end
	for j = 0, n - 1 do
		local i = 0
		while i < n do
			local p = at(i, j)
			local k = i + 1
			while k < n and quant(at(k, j)) == quant(p) do
				k += 1
			end
			if p >= 0 then
				local cell = Instance.new("Frame")
				cell.BorderSizePixel = 0
				cell.BackgroundColor3 = Color3.fromRGB(Scan.unpack(p))
				cell.Position = UDim2.fromScale(i / n, j / n)
				cell.Size = UDim2.new((k - i) / n, 1, 1 / n, 1) -- +1px menutup celah antarbaris
				cell.Parent = mapLayer
			end
			i = k
		end
	end
end

local function renderImage(image: string)
	local img = Instance.new("ImageLabel")
	img.Size = UDim2.fromScale(1, 1)
	img.BackgroundTransparency = 1
	img.ScaleType = Enum.ScaleType.Stretch
	img.Image = image
	img.Parent = mapLayer
end

local function renderLandmarks()
	landmarkLayer:ClearAllChildren()
	for _, lm in state.landmarks do
		local u, v = toUV(lm.X, lm.Z)
		local size = lm.Size or 6
		local dot = Instance.new("Frame")
		dot.AnchorPoint = Vector2.new(0.5, 0.5)
		dot.Position = UDim2.fromScale(u, v)
		dot.Size = UDim2.fromOffset(size, size)
		dot.BackgroundColor3 = Color3.fromRGB(Scan.unpack(lm.Color))
		dot.BorderSizePixel = 0
		dot.Parent = landmarkLayer
		Instance.new("UICorner", dot).CornerRadius = UDim.new(1, 0)
		local outline = Instance.new("UIStroke", dot)
		outline.Color = Color3.new(0, 0, 0)
		outline.Transparency = 0.4

		if lm.Label ~= "" then
			local label = Instance.new("TextLabel")
			label.AnchorPoint = Vector2.new(0.5, 0)
			label.Position = UDim2.new(u, 0, v, size / 2 + 2)
			label.Size = UDim2.fromOffset(80, 12)
			label.BackgroundTransparency = 1
			label.Font = Enum.Font.GothamBold
			label.TextSize = 10
			label.TextColor3 = Color3.new(1, 1, 1)
			label.TextStrokeTransparency = 0.2
			label.Text = lm.Label
			label.Parent = landmarkLayer
		end
	end
end

local function liveLandmarks(map: Instance)
	return Scan.findLandmarks(map, Config.LandmarkRules, Config.LandmarkTag, Config.MaxLandmarks, Config.LandmarkColor)
end

local function setMap(map: Instance?)
	state.build += 1
	local build = state.build
	state.map = map
	state.baked = false
	state.landmarks = {}
	mapLayer:ClearAllChildren()
	landmarkLayer:ClearAllChildren()
	if not map then
		return
	end

	local cfg = Config.Maps[map.Name] or {}
	local baked = Baked[map.Name]
	if Config.Mode == "Image" and cfg.Image and cfg.Bounds then
		setBounds(cfg.Bounds.Min.X, cfg.Bounds.Min.Y, cfg.Bounds.Max.X, cfg.Bounds.Max.Y)
		renderImage(cfg.Image)
		state.landmarks = liveLandmarks(map)
	elseif baked then
		state.baked = true
		setBounds(table.unpack(baked.Bounds))
		renderPixels(baked.Resolution, Scan.decode(baked.Pixels, baked.Resolution * baked.Resolution))
		state.landmarks = baked.Landmarks
	else
		-- Belum di-bake: scan langsung. Hanya bagian map yang sudah dimuat di client yang ikut (lihat StreamingEnabled).
		local parts = Scan.visibleParts(map, Config.IgnoreTransparency)
		local x0, y0, z0, x1, y1, z1
		if #parts > 0 then
			x0, y0, z0, x1, y1, z1 = Scan.worldBounds(parts)
		end
		if cfg.Bounds then
			setBounds(Scan.square(cfg.Bounds.Min.X, cfg.Bounds.Min.Y, cfg.Bounds.Max.X, cfg.Bounds.Max.Y, 0))
		elseif x0 then
			setBounds(Scan.square(x0, z0, x1, z1, Config.Padding))
		else
			return
		end
		state.landmarks = liveLandmarks(map)
		local bounds = { state.minX, state.minZ, state.maxX, state.maxZ }
		task.spawn(function()
			local pixels = Scan.colorGrid(bounds, y0 or -500, y1 or 1000, Config.ScanResolution, { map, workspace.Terrain },
				Config.IgnoreTransparency, function()
					task.wait()
					return state.build == build
				end)
			if pixels and state.build == build then
				renderPixels(Config.ScanResolution, pixels)
			end
		end)
	end
	renderLandmarks()
end

local function refreshLandmarks()
	if state.map and not state.baked then
		state.landmarks = liveLandmarks(state.map)
		renderLandmarks()
	end
end
CollectionService:GetInstanceAddedSignal(Config.LandmarkTag):Connect(refreshLandmarks)
CollectionService:GetInstanceRemovedSignal(Config.LandmarkTag):Connect(refreshLandmarks)

-- Panah pemain ----------------------------------------------------------------------------------------------------

RunService.RenderStepped:Connect(function()
	if not state.map or collapsed or not container.Visible then
		return
	end
	local character = player.Character
	local root = character and character:FindFirstChild("HumanoidRootPart")
	if not root then
		arrow.Visible = false
		return
	end
	local pos = root.Position
	local u, v = toUV(pos.X, pos.Z)
	local look = root.CFrame.LookVector
	arrow.Position = UDim2.fromScale(u, v)
	arrow.Rotation = math.deg(math.atan2(look.X, -look.Z)) -- 0° = utara, searah jarum jam
	arrow.Visible = true
end)

-- Deteksi ganti map / lobby ---------------------------------------------------------------------------------------

while true do
	local ok, map = pcall(Config.FindMap)
	map = ok and map or nil
	if map ~= state.map then
		setMap(map)
	end
	container.Visible = map ~= nil and Config.ShouldShow(player)
	task.wait(Config.MapPollSeconds)
end
