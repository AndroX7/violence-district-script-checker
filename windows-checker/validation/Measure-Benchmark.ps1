<#
.SYNOPSIS
  Benchmark RobloxChecker selama >= 30 menit saat Roblox berjalan. Biaya checker dipisahkan dari Sysmon dan
  layanan Event Log (diukur sebagai proses terpisah dari luar).

.DESCRIPTION
  - Checker dijalankan normal (laporan .txt tetap di Desktop) dengan --duration Minutes+1 menit.
  - Sampel tiap SampleSeconds: CPU (dinormalisasi ke total logical processor), private bytes, working set,
    handle, thread untuk: checker, Sysmon (jika ada), svchost layanan EventLog, dan skrip sampler ini sendiri.
  - Ukuran laporan dicatat tiap sampel (pertumbuhan laporan).
  - Statistik internal checker (antrean, event terlewat, enrichment dilewati) diambil dari baris RESOURCE_STATS
    dan ringkasan laporan.
  Output: benchmark_samples.csv + benchmark_summary.md di OutDir.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Measure-Benchmark.ps1 -Minutes 30 -Mode basic
  powershell -ExecutionPolicy Bypass -File .\Measure-Benchmark.ps1 -Minutes 30 -Mode enhanced   # admin + Sysmon
#>
param(
    [string]$CheckerExe = (Join-Path $PSScriptRoot '..\RobloxChecker.exe'),
    [ValidateRange(30, 1440)][int]$Minutes = 30,
    [ValidateSet('basic', 'enhanced', 'advanced')][string]$Mode = 'basic',
    [ValidateRange(1, 60)][int]$SampleSeconds = 5,
    [int]$WarmupMinutes = 2,
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
$CheckerExe = (Resolve-Path -LiteralPath $CheckerExe).Path
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
if (-not $OutDir) { $OutDir = Join-Path (Get-DesktopPath) "RobloxChecker_Benchmark_${stamp}_$Mode" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$cpus = [Environment]::ProcessorCount

if ((Get-RobloxProcesses).Count -eq 0) {
    Pause-ForTester 'Buka Roblox dan masuk ke game (mis. Violence District). Benchmark butuh Roblox berjalan sepanjang pengukuran.'
}
if ((Get-RobloxProcesses).Count -eq 0) { throw 'RobloxPlayerBeta tidak berjalan; benchmark dibatalkan.' }

$sysmon = Get-SysmonInfo
$eventLogPid = (Get-CimInstance Win32_Service -Filter "Name='EventLog'").ProcessId
$sharedSvc = @(Get-CimInstance Win32_Service -Filter "ProcessId=$eventLogPid" | ForEach-Object { $_.Name })

$start = Get-Date
$checker = Start-Checker -Exe $CheckerExe -Arguments @('--yes', '--mode', $Mode, '--duration', "$($Minutes + 1)m")
Start-Sleep -Seconds 3
$report = Get-NewestReport -Since $start
Write-Host "Checker pid $($checker.Id). Laporan: $(if ($report) { $report.FullName } else { '(belum terlihat)' })"
Write-Host "Mengukur selama $Minutes menit (+1 menit buffer). Jangan tutup Roblox. Hindari aktivitas berat lain di PC."

$prev = @{}
function Sample-Process([string]$Role, [int]$ProcId) {
    if ($ProcId -le 0) { return $null }
    $p = Get-Process -Id $ProcId -ErrorAction SilentlyContinue
    if ($null -eq $p) { return $null }
    $now = Get-Date
    $cpu = $p.TotalProcessorTime.TotalMilliseconds
    $pct = $null
    if ($prev.ContainsKey($Role)) {
        $dt = ($now - $prev[$Role].Time).TotalMilliseconds
        if ($dt -gt 0) { $pct = [Math]::Round(($cpu - $prev[$Role].Cpu) / $dt / $cpus * 100, 3) }
    }
    $prev[$Role] = @{ Time = $now; Cpu = $cpu }
    return [pscustomobject]@{
        Time = $now.ToString('o'); Role = $Role; Pid = $ProcId; CpuPct = $pct
        PrivateMiB = [Math]::Round($p.PrivateMemorySize64 / 1MB, 2); WorkingSetMiB = [Math]::Round($p.WorkingSet64 / 1MB, 2)
        Handles = $p.HandleCount; Threads = $p.Threads.Count
    }
}

$samples = New-Object System.Collections.Generic.List[object]
$growth = New-Object System.Collections.Generic.List[object]
$robloxMissing = 0; $total = 0
$deadline = $start.AddMinutes($Minutes + 3)
while (-not $checker.HasExited -and (Get-Date) -lt $deadline) {
    Start-Sleep -Seconds $SampleSeconds
    $total++
    if ((Get-RobloxProcesses).Count -eq 0) { $robloxMissing++ }
    $sysmonPid = 0
    if ($sysmon.Installed) { $sp = Get-Process -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1; if ($sp) { $sysmonPid = $sp.Id } }
    foreach ($s in @((Sample-Process 'checker' $checker.Id), (Sample-Process 'sysmon' $sysmonPid), (Sample-Process 'eventlog_svchost' $eventLogPid), (Sample-Process 'sampler_self' $PID))) {
        if ($null -ne $s) { $samples.Add($s) }
    }
    if (-not $report) { $report = Get-NewestReport -Since $start }
    if ($report) { $report.Refresh(); $growth.Add([pscustomobject]@{ Time = (Get-Date).ToString('o'); Bytes = $report.Length }) }
}
if (-not $checker.HasExited) { Write-Host 'Checker belum selesai setelah batas; menunggu 60 dtk...'; [void](Wait-ProcessExit $checker 60) }
$exitCode = if ($checker.HasExited) { $checker.ExitCode } else { 'masih berjalan' }

$samples | Export-Csv -LiteralPath (Join-Path $OutDir 'benchmark_samples.csv') -NoTypeInformation -Encoding UTF8
$growth | Export-Csv -LiteralPath (Join-Path $OutDir 'report_growth.csv') -NoTypeInformation -Encoding UTF8
if ($report) { Copy-Item -LiteralPath $report.FullName -Destination $OutDir -Force }

function Stats($rows, [string]$prop) {
    $vals = @($rows | Where-Object { $null -ne $_.$prop } | ForEach-Object { [double]$_.$prop })
    if ($vals.Count -eq 0) { return 'n/a' }
    $m = $vals | Measure-Object -Average -Maximum
    return ('rata-rata {0:N2} / puncak {1:N2} (n={2})' -f $m.Average, $m.Maximum, $vals.Count)
}

$warmEnd = $start.AddMinutes($WarmupMinutes)
$lines = @(
    "# Benchmark RobloxChecker — $Mode",
    '',
    "- Mulai: $($start.ToString('o'))  Durasi diminta: $Minutes menit  Interval sampel: $SampleSeconds dtk",
    "- Checker: $CheckerExe (exit code: $exitCode)",
    "- Logical processors: $cpus. CPU% = waktu CPU proses / waktu dinding / jumlah logical processor.",
    "- Sampel tanpa Roblox berjalan: $robloxMissing dari $total",
    "- Sysmon: terpasang=$($sysmon.Installed) ($($sysmon.Name)); EventLog svchost pid $eventLogPid berbagi dengan: $($sharedSvc -join ', ')",
    '',
    '| Proses | Fase | CPU % | Private MiB | Working set MiB |',
    '|---|---|---|---|---|'
)
foreach ($role in 'checker', 'sysmon', 'eventlog_svchost', 'sampler_self') {
    $all = @($samples | Where-Object { $_.Role -eq $role })
    if ($all.Count -eq 0) { $lines += "| $role | - | tidak ada data | | |"; continue }
    $warm = @($all | Where-Object { [datetime]$_.Time -lt $warmEnd })
    $steady = @($all | Where-Object { [datetime]$_.Time -ge $warmEnd })
    $phases = @(
        [pscustomobject]@{ Name = "startup (< $WarmupMinutes mnt)"; Rows = $warm },
        [pscustomobject]@{ Name = 'steady'; Rows = $steady }
    )
    foreach ($phase in $phases) {
        $lines += ('| {0} | {1} | {2} | {3} | {4} |' -f $role, $phase.Name, (Stats $phase.Rows 'CpuPct'), (Stats $phase.Rows 'PrivateMiB'), (Stats $phase.Rows 'WorkingSetMiB'))
    }
}

$lines += ''
$lines += '## Pertumbuhan laporan'
if ($growth.Count -ge 2) {
    $first = $growth[0]; $last = $growth[$growth.Count - 1]
    $mins = ([datetime]$last.Time - [datetime]$first.Time).TotalMinutes
    $lines += ('- Ukuran akhir: {0:N0} byte; pertumbuhan {1:N0} byte/menit' -f $last.Bytes, (($last.Bytes - $first.Bytes) / [Math]::Max($mins, 0.01)))
} else { $lines += '- Tidak ada data ukuran laporan.' }

$lines += ''
$lines += '## Statistik internal checker (dari laporan)'
if ($report) {
    $events = Read-ReportEvents $report.FullName
    $stats = @($events | Where-Object { $_.EventType -eq 'RESOURCE_STATS' })
    $q = @($stats | ForEach-Object { [double](Get-EvidenceValue $_.Evidence 'queue_depth') })
    if ($q.Count -gt 0) {
        $qm = $q | Measure-Object -Average -Maximum
        $lines += ('- Antrean (RESOURCE_STATS tiap 60 dtk): rata-rata {0:N1} / puncak {1}' -f $qm.Average, $qm.Maximum)
        $lastStats = $stats[$stats.Count - 1]
        $lines += "- Terakhir: $($lastStats.Evidence)"
    }
    $text = Read-SharedText $report.FullName
    foreach ($l in ($text -split "`r`n")) {
        if ($l -match '^\s+(Kejadian gap|FileSystemWatcher overflow|Event diterima|Hash/identitas|startup:|steady:|advanced:|Ukuran laporan)') { $lines += "- $($l.Trim())" }
        if ($l -match '^(KESIMPULAN|Alasan berhenti)') { $lines += "- $l" }
    }
} else { $lines += '- Laporan tidak ditemukan.' }

$lines += ''
$lines += '## Catatan'
$lines += '- Angka checker hanya proses RobloxChecker. Sysmon dan svchost EventLog diukur terpisah; biaya kernel Sysmon (driver) tidak terlihat di sini.'
$lines += '- svchost EventLog bisa berbagi proses dengan layanan lain (lihat daftar di atas); angkanya batas atas, bukan biaya pasti akibat checker.'
$lines += '- Target desain Basic: CPU checker rata-rata ~1-2% atau kurang, private ~100 MiB atau kurang. Bandingkan dengan baris checker/steady; jangan dianggap lulus tanpa melihat angka.'
Set-Content -LiteralPath (Join-Path $OutDir 'benchmark_summary.md') -Value $lines -Encoding UTF8
$lines | ForEach-Object { Write-Host $_ }
Write-Host "Output: $OutDir"
