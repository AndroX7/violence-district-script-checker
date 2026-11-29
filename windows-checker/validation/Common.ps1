# Fungsi bersama untuk skrip validasi. Kompatibel Windows PowerShell 5.1 dan PowerShell 7.
# Skrip validasi TIDAK melakukan injection, TIDAK mengubah instalasi Roblox, dan TIDAK memasang apa pun.

Set-StrictMode -Version 2

$script:Results = New-Object System.Collections.Generic.List[object]

function Get-DesktopPath {
    # Known Folder Desktop (ikut redirect OneDrive), sama seperti yang dipakai checker.
    return [Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-RobloxProcesses {
    return @(Get-Process -Name 'RobloxPlayerBeta' -ErrorAction SilentlyContinue)
}

function Get-SysmonInfo {
    $svc = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $svc) { return [pscustomobject]@{ Installed = $false; Name = $null; Status = $null } }
    return [pscustomobject]@{ Installed = $true; Name = $svc.Name; Status = [string]$svc.Status }
}

function Get-NewestReport {
    param([datetime]$Since, [string]$Dir = (Get-DesktopPath))
    if (-not (Test-Path -LiteralPath $Dir)) { return $null }
    return Get-ChildItem -LiteralPath $Dir -Filter 'Roblox_Check_Report_*.txt' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.CreationTime -ge $Since.AddSeconds(-2) } |
        Sort-Object CreationTime -Descending | Select-Object -First 1
}

function Read-SharedText {
    param([string]$Path)
    # Laporan bisa masih dibuka checker (FileShare.Read), jadi baca dengan FileShare.ReadWrite.
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
        try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
    } finally { $fs.Dispose() }
}

function Read-ReportEvents {
    param([string]$Path)
    $events = New-Object System.Collections.Generic.List[object]
    foreach ($line in ((Read-SharedText $Path) -split "`r`n")) {
        if ($line -notmatch '^\d{4}-\d{2}-\d{2}T') { continue }
        $p = $line -split ' \| ', 9
        if ($p.Count -lt 9) { continue }
        $events.Add([pscustomobject]@{
            Time = $p[0]; Received = $p[1]; Written = $p[2]; EventId = $p[3]; Severity = $p[4]
            EventType = $p[5]; Source = $p[6]; Evidence = $p[7]; Interpretation = $p[8]; Line = $line
        })
    }
    return ,$events
}

function Get-EvidenceValue {
    param([string]$Evidence, [string]$Key)
    foreach ($part in ($Evidence -split '; ')) {
        $i = $part.IndexOf('=')
        if ($i -gt 0 -and $part.Substring(0, $i) -eq $Key) { return $part.Substring($i + 1) }
    }
    return $null
}

function Add-Result {
    param([string]$Id, [string]$Name, [ValidateSet('PASS', 'FAIL', 'NOT_APPLICABLE', 'MANUAL_CHECK', 'NOT_RUN', 'INFO')][string]$Status, [string]$Detail = '')
    $script:Results.Add([pscustomobject]@{
        Time = (Get-Date).ToString('s'); Id = $Id; Name = $Name; Status = $Status; Detail = $Detail
        Admin = (Test-IsAdmin); Sysmon = (Get-SysmonInfo).Installed
    })
    $color = switch ($Status) { 'PASS' { 'Green' } 'FAIL' { 'Red' } 'MANUAL_CHECK' { 'Yellow' } default { 'Gray' } }
    Write-Host ("[{0}] {1} {2} {3}" -f $Status, $Id, $Name, $Detail) -ForegroundColor $color
}

function Assert-That {
    param([string]$Id, [string]$Name, [bool]$Condition, [string]$Detail = '', [switch]$ManualIfFalse)
    if ($Condition) { Add-Result $Id $Name 'PASS' $Detail }
    elseif ($ManualIfFalse) { Add-Result $Id $Name 'MANUAL_CHECK' $Detail }
    else { Add-Result $Id $Name 'FAIL' $Detail }
}

function Find-Events {
    param($Events, [string]$Type, [string]$SourcePattern = '.*', [string]$EvidencePattern = '.*')
    return @($Events | Where-Object { $_.EventType -eq $Type -and $_.Source -match $SourcePattern -and $_.Evidence -match $EvidencePattern })
}

function Save-Results {
    param([string]$Dir)
    $csv = Join-Path $Dir 'smoke_results.csv'
    $script:Results | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    $md = Join-Path $Dir 'smoke_results.md'
    $lines = @('| Waktu | Id | Tes | Status | Admin | Sysmon | Detail |', '|---|---|---|---|---|---|---|')
    foreach ($r in $script:Results) {
        $lines += ('| {0} | {1} | {2} | {3} | {4} | {5} | {6} |' -f $r.Time, $r.Id, $r.Name, $r.Status, $r.Admin, $r.Sysmon, ($r.Detail -replace '\|', '/'))
    }
    Set-Content -LiteralPath $md -Value $lines -Encoding UTF8
    Write-Host "Hasil disimpan: $csv dan $md"
}

function Start-Checker {
    # Menjalankan checker di jendela console sendiri, supaya Ctrl+C / tombol X bisa diuji manual.
    param([string]$Exe, [string[]]$Arguments, [switch]$NoNewWindow, [string]$StdinFile, [string]$StderrFile, [string]$StdoutFile)
    $params = @{ FilePath = $Exe; ArgumentList = $Arguments; PassThru = $true }
    if ($NoNewWindow) { $params.NoNewWindow = $true }
    if ($StdinFile) { $params.RedirectStandardInput = $StdinFile }
    if ($StderrFile) { $params.RedirectStandardError = $StderrFile }
    if ($StdoutFile) { $params.RedirectStandardOutput = $StdoutFile }
    return Start-Process @params
}

function Wait-ProcessExit {
    param([System.Diagnostics.Process]$Process, [int]$TimeoutSeconds)
    if (-not $Process.WaitForExit($TimeoutSeconds * 1000)) { return $false }
    $Process.WaitForExit()  # pastikan ExitCode terisi
    return $true
}

function Pause-ForTester {
    param([string]$Message)
    Write-Host ''
    Write-Host ">>> $Message" -ForegroundColor Cyan
    [void](Read-Host 'Tekan Enter jika sudah')
}

function Get-PersistenceSnapshot {
    # Untuk memastikan checker tidak menambah service/task/Run key. Read-only.
    $run = @()
    foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run') {
        $item = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if ($null -ne $item) { $run += ($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "$k\$($_.Name)" }) }
    }
    return [pscustomobject]@{
        Services = @(Get-Service | ForEach-Object { $_.Name } | Sort-Object)
        Tasks    = @(Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $_.TaskPath + $_.TaskName } | Sort-Object)
        Run      = @($run | Sort-Object)
    }
}
