<#
.SYNOPSIS
  Ubah daftar driver rentan/berbahaya dari LOLDrivers (https://www.loldrivers.io) menjadi indikator sha256 untuk checker.
.DESCRIPTION
  Setiap sampel dengan SHA256 menjadi satu entri berisi id, type=sha256, value, source (halaman driver di loldrivers.io),
  date (tanggal entri LOLDrivers), dan reason. Entri lama berawalan "loldrivers-" diganti; entri lain di indicators.json
  dipertahankan. Skrip ini hanya membaca daftar publik dan menulis indicators.json; tidak memuat atau memasang driver apa pun.
.PARAMETER IndicatorsPath
  Path indicators.json di samping RobloxChecker.exe.
.PARAMETER SourceJson
  Opsional: file drivers.json hasil unduhan manual (offline). Kalau kosong, diunduh dari loldrivers.io.
.EXAMPLE
  .\validation\Import-DriverIndicators.ps1 -IndicatorsPath .\indicators.json
#>
param(
    [Parameter(Mandatory = $true)][string]$IndicatorsPath,
    [string]$SourceJson,
    [string]$Url = 'https://www.loldrivers.io/api/drivers.json'
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

function Get-Prop($obj, [string]$name) {
    if ($null -eq $obj) { return $null }
    $p = $obj.PSObject.Properties[$name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

if ($SourceJson) {
    $raw = [IO.File]::ReadAllText((Resolve-Path $SourceJson))
    $origin = (Resolve-Path $SourceJson).Path
} else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Write-Output "Mengunduh $Url ..."
    $raw = (Invoke-WebRequest -Uri $Url -UseBasicParsing).Content
    $origin = $Url
}

try {
    $drivers = $raw | ConvertFrom-Json
} catch {
    throw "drivers.json gagal diparse ($($_.Exception.Message)). File besar bisa gagal di Windows PowerShell 5.1; coba jalankan dengan PowerShell 7 (pwsh)."
}

$today = (Get-Date).ToString('yyyy-MM-dd')
$entries = New-Object System.Collections.Generic.List[object]
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($d in @($drivers)) {
    $id = [string](Get-Prop $d 'Id')
    if (-not $id) { continue }
    $category = [string](Get-Prop $d 'Category')
    if (-not $category) { $category = 'driver' }
    $created = [string](Get-Prop $d 'Created')
    $date = $today
    $parsed = [datetime]::MinValue
    if ($created -and [datetime]::TryParse($created, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) {
        $date = $parsed.ToString('yyyy-MM-dd')
    }
    foreach ($s in @(Get-Prop $d 'KnownVulnerableSamples')) {
        $sha = [string](Get-Prop $s 'SHA256')
        if (-not $sha -or $sha.Length -ne 64 -or $sha -notmatch '^[0-9A-Fa-f]{64}$') { continue }
        if (-not $seen.Add($sha)) { continue }
        $file = [string](Get-Prop $s 'Filename')
        if (-not $file) { $file = '?' }
        $entries.Add([ordered]@{
            id     = "loldrivers-$id-$($sha.Substring(0, 8).ToLowerInvariant())"
            type   = 'sha256'
            value  = $sha.ToUpperInvariant()
            source = "https://www.loldrivers.io/drivers/$id"
            date   = $date
            reason = "LOLDrivers: $category ($file). Driver rentan/berbahaya yang bisa dipakai memuat cheat ke kernel."
        })
    }
}
if ($entries.Count -eq 0) { throw "Tidak ada SHA256 yang terbaca dari $origin; format LOLDrivers mungkin berubah. indicators.json tidak diubah." }

$kept = @()
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($IndicatorsPath)
if (Test-Path $target) {
    $existing = [IO.File]::ReadAllText($target) | ConvertFrom-Json
    $kept = @(@(Get-Prop $existing 'indicators') | Where-Object { $_ -and -not ([string](Get-Prop $_ 'id')).StartsWith('loldrivers-') })
    Copy-Item $target "$target.bak" -Force
}

$out = [ordered]@{
    version    = "loldrivers-$today"
    indicators = @($kept) + $entries.ToArray()
}
$json = $out | ConvertTo-Json -Depth 5
[IO.File]::WriteAllText($target, $json, (New-Object Text.UTF8Encoding($false)))
Write-Output ("{0} indikator sha256 dari LOLDrivers ditulis ke {1} ({2} entri lain dipertahankan; cadangan: {1}.bak)." -f $entries.Count, $target, $kept.Count)
