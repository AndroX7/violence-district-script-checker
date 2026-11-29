<#
.SYNOPSIS
  Smoke test Windows untuk RobloxChecker (kandidat rilis). Semi-interaktif: beberapa langkah meminta tester
  membuka/menutup Roblox atau menekan Ctrl+C di jendela checker.

.DESCRIPTION
  Aman: tidak ada injection, tidak mengubah instalasi Roblox, tidak memasang Sysmon/service/driver.
  Satu-satunya interaksi ke proses Roblox di luar checker adalah Invoke-QueryHandle.ps1 (opsional, S07),
  yang membuka handle PROCESS_QUERY_LIMITED_INFORMATION lalu langsung menutupnya.

  Jalankan DUA KALI: sekali dari PowerShell biasa, sekali dari PowerShell "Run as administrator".
  Untuk skenario Sysmon: jalankan sebelum Sysmon dipasang dan sesudah Sysmon dipasang (oleh tester sendiri).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Run-SmokeTests.ps1
  powershell -ExecutionPolicy Bypass -File .\Run-SmokeTests.ps1 -Only S02,S10
#>
param(
    [string]$CheckerExe = (Join-Path $PSScriptRoot '..\RobloxChecker.exe'),
    [string[]]$Only = @(),
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')

$CheckerExe = (Resolve-Path -LiteralPath $CheckerExe).Path
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$adminTag = if (Test-IsAdmin) { 'admin' } else { 'user' }
if (-not $OutDir) { $OutDir = Join-Path (Get-DesktopPath) "RobloxChecker_Validation_${stamp}_$adminTag" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Start-Transcript -LiteralPath (Join-Path $OutDir 'transcript.txt') | Out-Null
$persistenceBefore = Get-PersistenceSnapshot

function Q([string]$s) { return '"' + $s + '"' }

function Invoke-Case {
    param([string]$Id, [string]$Title, [scriptblock]$Body)
    if ($Only.Count -gt 0 -and $Only -notcontains $Id) { return }
    Write-Host ''
    Write-Host "===== $Id $Title =====" -ForegroundColor White
    try { & $Body }
    catch { Add-Result $Id $Title 'FAIL' ("exception skrip: " + $_.Exception.Message) }
}

function Invoke-CheckerRun {
    param([string[]]$CheckerArgs, [int]$TimeoutSec, [string]$ReportDir = (Get-DesktopPath), [scriptblock]$DuringRun)
    $start = Get-Date
    $p = Start-Checker -Exe $CheckerExe -Arguments $CheckerArgs
    if ($DuringRun) { & $DuringRun $p }
    $exited = Wait-ProcessExit $p $TimeoutSec
    if (-not $exited) { try { $p.Kill() } catch { } }
    $report = Get-NewestReport -Since $start -Dir $ReportDir
    $events = $null; $text = ''
    if ($report) {
        Copy-Item -LiteralPath $report.FullName -Destination $OutDir -Force
        $events = Read-ReportEvents $report.FullName
        $text = Read-SharedText $report.FullName
    }
    $code = $null
    if ($exited) { $code = $p.ExitCode }
    return [pscustomobject]@{ Exited = $exited; ExitCode = $code; Report = $report; Events = $events; Text = $text; Seconds = ((Get-Date) - $start).TotalSeconds }
}

function Assert-ReportBasics {
    param([string]$Id, $Run)
    Assert-That $Id 'checker berhenti sendiri' $Run.Exited "exit=$($Run.ExitCode)"
    Assert-That $Id 'laporan dibuat di Desktop' ($null -ne $Run.Report) $(if ($Run.Report) { $Run.Report.FullName } else { 'tidak ditemukan' })
    if (-not $Run.Report) { return }
    Assert-That $Id 'header status build ada' ($Run.Text -match 'Status build: KANDIDAT')
    $adminText = if (Test-IsAdmin) { 'ya' } else { 'tidak' }
    Assert-That $Id 'header administrator sesuai' ($Run.Text -match "Administrator: $adminText")
    Assert-That $Id 'ringkasan lengkap (AKHIR LAPORAN)' ($Run.Text -match 'AKHIR LAPORAN')
    Assert-That $Id 'tidak ada baris SIMULASI di sesi nyata' (-not ($Run.Text -match 'SIMULASI:'))
    $bad = @($Run.Events | Where-Object { $_.EventType -eq 'CHECK_UNAVAILABLE' -and $_.Evidence -notmatch 'api=' })
    Assert-That $Id 'setiap CHECK_UNAVAILABLE mencatat api/kode' ($bad.Count -eq 0) "$($bad.Count) baris tanpa api"
    foreach ($u in @($Run.Events | Where-Object { $_.EventType -eq 'CHECK_UNAVAILABLE' })) {
        Add-Result $Id 'detail CHECK_UNAVAILABLE (catat untuk analisis)' 'INFO' $u.Evidence
    }
}

# ---------------------------------------------------------------- S01
Invoke-Case 'S01' 'Lingkungan dan versi' {
    $v = & $CheckerExe --version
    Add-Result 'S01' 'versi checker' 'INFO' ($v -join ' ')
    $os = Get-CimInstance Win32_OperatingSystem
    Add-Result 'S01' 'OS' 'INFO' "$($os.Caption) $($os.Version) build $($os.BuildNumber) $($os.OSArchitecture)"
    Add-Result 'S01' 'administrator' 'INFO' ([string](Test-IsAdmin))
    $sm = Get-SysmonInfo
    Add-Result 'S01' 'Sysmon' 'INFO' "terpasang=$($sm.Installed) service=$($sm.Name) status=$($sm.Status)"
    $desk = Get-DesktopPath
    Add-Result 'S01' 'Desktop (Known Folder)' 'INFO' $desk
    Add-Result 'S01' 'logical processors' 'INFO' ([string][Environment]::ProcessorCount)
    Assert-That 'S01' 'exe dapat dijalankan' ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"
}

# ---------------------------------------------------------------- S02
Invoke-Case 'S02' 'Basic, Roblox belum dibuka' {
    if ((Get-RobloxProcesses).Count -gt 0) { Pause-ForTester 'Tutup Roblox sepenuhnya dulu (cek Task Manager).' }
    $run = Invoke-CheckerRun -CheckerArgs @('--yes', '--duration', '75s') -TimeoutSec 150
    Assert-ReportBasics 'S02' $run
    if (-not $run.Report) { return }
    Assert-That 'S02' 'tidak ada PROCESS_SEEN Roblox' ((Find-Events $run.Events 'PROCESS_SEEN').Count -eq 0)
    Assert-That 'S02' 'kesimpulan: pemeriksaan tidak lengkap' ($run.Text -match 'KESIMPULAN: Pemeriksaan tidak lengkap') 'tanpa Roblox, hasil "bersih" tidak boleh muncul'
    Assert-That 'S02' 'exit code 11' ($run.ExitCode -eq 11) "exit=$($run.ExitCode)"
    Assert-That 'S02' 'RESOURCE_STATS tercatat' ((Find-Events $run.Events 'RESOURCE_STATS').Count -ge 1)
    $hist = @($run.Events | Where-Object { $_.EventType -eq 'FEATURE_STATUS' -and $_.Evidence -match 'feature=historical:' })
    foreach ($h in $hist) { Add-Result 'S02' 'status log historis' 'INFO' $h.Evidence }
    Assert-That 'S02' 'status log historis dilaporkan' ($hist.Count -ge 2)
}

# ---------------------------------------------------------------- S03
Invoke-Case 'S03' 'Basic, Roblox dibuka saat checker berjalan lalu ditutup' {
    if ((Get-RobloxProcesses).Count -gt 0) { Pause-ForTester 'Tutup Roblox sepenuhnya dulu.' }
    $run = Invoke-CheckerRun -CheckerArgs @('--yes', '--duration', '6m') -TimeoutSec 480 -DuringRun {
        param($p)
        Start-Sleep -Seconds 20
        Pause-ForTester 'Buka Roblox dan masuk ke game (mis. Violence District). Tunggu sampai game benar-benar berjalan.'
        Start-Sleep -Seconds 60
        Pause-ForTester 'Tutup Roblox sepenuhnya (keluar dari game dan tutup jendela).'
        Start-Sleep -Seconds 25
        Write-Host 'Menunggu checker selesai (durasi 6 menit)...'
    }
    Assert-ReportBasics 'S03' $run
    if (-not $run.Report) { return }
    $seen = Find-Events $run.Events 'PROCESS_SEEN' '^ProcessTracker$' 'RobloxPlayerBeta\.exe'
    Assert-That 'S03' 'PROCESS_SEEN nyata untuk RobloxPlayerBeta' ($seen.Count -ge 1) "$($seen.Count) baris"
    foreach ($s in $seen) { Add-Result 'S03' 'PROCESS_SEEN evidence' 'INFO' $s.Evidence }
    Assert-That 'S03' 'identitas proses memuat waktu mulai' (@($seen | Where-Object { $_.Evidence -notmatch 'start=unknown' }).Count -ge 1)
    $exit = Find-Events $run.Events 'PROCESS_EXITED' '^ProcessTracker$' 'RobloxPlayerBeta'
    Assert-That 'S03' 'PROCESS_EXITED tercatat' ($exit.Count -ge 1)
    $ident = Find-Events $run.Events 'PROCESS_FILE_IDENTITY.ENRICHMENT' 'HashWorker' 'sha256='
    Assert-That 'S03' 'enrichment hash exe Roblox' ($ident.Count -ge 1)
    foreach ($i in $ident) {
        $sig = Get-EvidenceValue $i.Evidence 'signature'; $signer = Get-EvidenceValue $i.Evidence 'signer'
        Assert-That 'S03' 'tanda tangan exe Roblox Valid' ($sig -eq 'Valid') "signature=$sig signer=$signer" -ManualIfFalse
        $path = Get-EvidenceValue $i.Evidence 'path'
        $expanded = $path.Replace('%USERPROFILE%', $env:USERPROFILE)
        if (Test-Path -LiteralPath $expanded) {
            $h = (Get-FileHash -LiteralPath $expanded -Algorithm SHA256).Hash
            Assert-That 'S03' 'sha256 sama dengan Get-FileHash' ($h -eq (Get-EvidenceValue $i.Evidence 'sha256')) $expanded
        }
    }
    Assert-That 'S03' 'folder instalasi Roblox ditemukan' ((Find-Events $run.Events 'ROBLOX_INSTALL_FOUND').Count -ge 1)
    Assert-That 'S03' 'FILE_SNAPSHOT instalasi Roblox' ((Find-Events $run.Events 'FILE_SNAPSHOT' '.*' 'scope=roblox_install').Count -ge 1)
    $mods = Find-Events $run.Events 'MODULE_SNAPSHOT'
    $modFail = Find-Events $run.Events 'CHECK_UNAVAILABLE' '.*' 'check=module_enumeration'
    Assert-That 'S03' 'enumerasi modul: berhasil ATAU penolakan tercatat dengan api+kode' (($mods.Count + $modFail.Count) -ge 1) "berhasil=$($mods.Count) ditolak=$($modFail.Count)"
    $high = @($run.Events | Where-Object { $_.Severity -ne 'INFO' })
    foreach ($h in $high) { Add-Result 'S03' 'temuan REVIEW/HIGH pada PC uji (tinjau: false positive?)' 'MANUAL_CHECK' "$($h.EventId) $($h.EventType) $($h.Evidence)" }
}

# ---------------------------------------------------------------- S04
Invoke-Case 'S04' 'Basic, Roblox sudah berjalan sebelum checker' {
    Pause-ForTester 'Buka Roblox dan masuk ke game. Biarkan tetap berjalan.'
    $run = Invoke-CheckerRun -CheckerArgs @('--yes', '--duration', '90s') -TimeoutSec 180
    Assert-ReportBasics 'S04' $run
    if (-not $run.Report) { return }
    $seen = Find-Events $run.Events 'PROCESS_SEEN' '^ProcessTracker$' 'RobloxPlayerBeta\.exe'
    Assert-That 'S04' 'Roblox yang sudah berjalan terdeteksi' ($seen.Count -ge 1)
    Assert-That 'S04' 'lokasi instalasi dari proses berjalan' ((Find-Events $run.Events 'ROBLOX_INSTALL_FOUND' '.*' 'proses berjalan').Count -ge 1) -ManualIfFalse
    Pause-ForTester 'Tutup Roblox sekarang (untuk skenario berikutnya).'
}

# ---------------------------------------------------------------- S05
Invoke-Case 'S05' 'Event file nyata (folder uji, bukan Roblox)' {
    $vdir = Join-Path $env:TEMP "rc_validation_$stamp"
    New-Item -ItemType Directory -Force -Path $vdir | Out-Null
    $hashFile = Join-Path $vdir 'tetap.dll'
    $run = Invoke-CheckerRun -CheckerArgs @('--yes', '--duration', '60s', '--validation-watch-dir', (Q $vdir)) -TimeoutSec 120 -DuringRun {
        param($p)
        Start-Sleep -Seconds 8
        Set-Content -LiteralPath $hashFile -Value 'VALIDASI hash' -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $vdir 'ubah.dll') -Value 'v1' -Encoding ASCII
        Start-Sleep -Seconds 4
        1..5 | ForEach-Object { Add-Content -LiteralPath (Join-Path $vdir 'ubah.dll') -Value "tulis $_"; Start-Sleep -Milliseconds 150 }
        Start-Sleep -Seconds 4
        Rename-Item -LiteralPath (Join-Path $vdir 'ubah.dll') -NewName 'ubah_renamed.dll'
        Start-Sleep -Seconds 2
        Remove-Item -LiteralPath (Join-Path $vdir 'ubah_renamed.dll')
        Set-Content -LiteralPath (Join-Path $vdir 'abaikan.txt') -Value 'bukan ekstensi dipantau'
    }
    Assert-ReportBasics 'S05' $run
    if (-not $run.Report) { return }
    foreach ($t in 'FILE_CREATED', 'FILE_CHANGED', 'FILE_RENAMED', 'FILE_DELETED') {
        Assert-That 'S05' "$t nyata (scope=validation_dir)" ((Find-Events $run.Events $t 'FileWatcher' 'scope=validation_dir').Count -ge 1)
    }
    Assert-That 'S05' 'perubahan berulang digabung (REPEAT_SUMMARY atau 1 baris)' ((Find-Events $run.Events 'FILE_CHANGED' 'FileWatcher' 'ubah\.dll').Count -le 2) -ManualIfFalse
    Assert-That 'S05' '.txt tidak dicatat' ((@($run.Events | Where-Object { $_.Evidence -match 'abaikan\.txt' })).Count -eq 0)
    $expected = (Get-FileHash -LiteralPath $hashFile -Algorithm SHA256).Hash
    $enr = @($run.Events | Where-Object { $_.EventType -eq 'FILE_IDENTITY.ENRICHMENT' -and $_.Evidence -match 'tetap\.dll' })
    $match = @($enr | Where-Object { (Get-EvidenceValue $_.Evidence 'sha256') -eq $expected })
    Assert-That 'S05' 'enrichment SHA-256 = Get-FileHash, EventId sama dengan event file' ($match.Count -ge 1) "expected=$expected"
    if ($match.Count -ge 1) {
        $ids = @($run.Events | Where-Object { $_.EventId -eq $match[0].EventId -and $_.EventType -match '^FILE_(CREATED|CHANGED)$' })
        Assert-That 'S05' 'EventId enrichment merujuk event observasi' ($ids.Count -ge 1)
    }
    $gaps = Find-Events $run.Events 'MONITORING_GAP'
    Add-Result 'S05' 'MONITORING_GAP' 'INFO' "$($gaps.Count) baris"
    Remove-Item -LiteralPath $vdir -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------- S06
Invoke-Case 'S06' 'Enhanced tanpa Sysmon' {
    if ((Get-SysmonInfo).Installed) { Add-Result 'S06' 'Sysmon tidak tersedia' 'NOT_APPLICABLE' 'Sysmon terpasang; jalankan S06 di PC/sebelum Sysmon dipasang'; return }
    $run = Invoke-CheckerRun -CheckerArgs @('--yes', '--mode', 'enhanced', '--duration', '45s') -TimeoutSec 120
    Assert-ReportBasics 'S06' $run
    if (-not $run.Report) { return }
    $live = @($run.Events | Where-Object { $_.EventType -eq 'FEATURE_STATUS' -and $_.Evidence -match 'feature=live:sysmon' })
    $liveDetail = ($live | ForEach-Object { $_.Evidence }) -join ' / '
    Assert-That 'S06' 'live:sysmon = unavailable dengan api+exception' (@($live | Where-Object { $_.Evidence -match 'unavailable' -and $_.Evidence -match 'HRESULT' }).Count -ge 1) $liveDetail
    Assert-That 'S06' 'tidak ada event Sysmon palsu' ((@($run.Events | Where-Object { $_.Source -match '^Sysmon/' })).Count -eq 0)
    Assert-That 'S06' 'kesimpulan bukan "tidak ditemukan indikator"' (-not ($run.Text -match 'KESIMPULAN: Tidak ditemukan indikator'))
}

# ---------------------------------------------------------------- S07
Invoke-Case 'S07' 'Enhanced dengan Sysmon: event nyata dari Windows' {
    $sm = Get-SysmonInfo
    if (-not $sm.Installed) { Add-Result 'S07' 'Sysmon tersedia' 'NOT_APPLICABLE' 'Sysmon tidak terpasang. Pasang sendiri (lihat docs/VALIDATION.md) lalu ulangi -Only S07'; return }
    if (-not (Test-IsAdmin)) { Add-Result 'S07' 'butuh hak baca log Sysmon' 'MANUAL_CHECK' 'Bukan admin; hasil diharapkan unavailable kecuali akun ada di grup Event Log Readers' }
    if ((Get-RobloxProcesses).Count -gt 0) { Pause-ForTester 'Tutup Roblox dulu.' }
    $run = Invoke-CheckerRun -CheckerArgs @('--yes', '--mode', 'enhanced', '--duration', '5m') -TimeoutSec 420 -DuringRun {
        param($p)
        Start-Sleep -Seconds 15
        Pause-ForTester 'Buka Roblox dan masuk ke game. Main sekitar 1 menit.'
        Start-Sleep -Seconds 40
        Write-Host 'Membuka handle query-only ke Roblox (PROCESS_QUERY_LIMITED_INFORMATION) untuk menghasilkan Sysmon event 10 nyata...'
        & (Join-Path $PSScriptRoot 'Invoke-QueryHandle.ps1') | ForEach-Object { Add-Result 'S07' 'Invoke-QueryHandle' 'INFO' $_ }
        Start-Sleep -Seconds 20
        Pause-ForTester 'Tutup Roblox sepenuhnya.'
    }
    Assert-ReportBasics 'S07' $run
    if (-not $run.Report) { return }
    $live = @($run.Events | Where-Object { $_.EventType -eq 'FEATURE_STATUS' -and $_.Evidence -match 'feature=live:sysmon' })
    Assert-That 'S07' 'live:sysmon active' (@($live | Where-Object { $_.Evidence -match 'status=active' }).Count -ge 1) (($live | ForEach-Object { $_.Evidence }) -join ' / ')
    Assert-That 'S07' 'Sysmon/1 Roblox (process create)' ((Find-Events $run.Events 'PROCESS_CREATE_OBSERVED' '^Sysmon/1$' 'RobloxPlayerBeta').Count -ge 1)
    Assert-That 'S07' 'Sysmon/5 Roblox (terminate)' ((Find-Events $run.Events 'PROCESS_TERMINATE_OBSERVED' '^Sysmon/5$').Count -ge 1)
    Assert-That 'S07' 'Sysmon/10 aktivitas checker diberi label CHECKER_SELF' ((Find-Events $run.Events 'PROCESS_ACCESS_OBSERVED' '^CHECKER_SELF:Sysmon/10$').Count -ge 1) -ManualIfFalse
    $qh = @(Find-Events $run.Events 'PROCESS_ACCESS_OBSERVED' '^Sysmon/10$' 'granted_access=0x1000')
    Assert-That 'S07' 'Sysmon/10 dari PowerShell query-only = INFO' (@($qh | Where-Object { $_.Severity -eq 'INFO' }).Count -ge 1) -ManualIfFalse
    Assert-That 'S07' 'Sysmon/3 jaringan Roblox (jika config mengaktifkan)' ((Find-Events $run.Events 'NETWORK_CONNECTION_OBSERVED' '^Sysmon/3$').Count -ge 1) -ManualIfFalse
    Assert-That 'S07' 'Sysmon/7 image load Roblox (jika config mengaktifkan)' ((Find-Events $run.Events 'IMAGE_LOAD_OBSERVED' '^Sysmon/7$').Count -ge 1) -ManualIfFalse
    $inj = Find-Events $run.Events 'SUSPECTED_INJECTION'
    if ($inj.Count -gt 0) { foreach ($i in $inj) { Add-Result 'S07' 'SUSPECTED_INJECTION tanpa injection (kemungkinan false positive, catat aktornya)' 'MANUAL_CHECK' $i.Evidence } }
    else { Add-Result 'S07' 'tidak ada SUSPECTED_INJECTION (tidak ada injection dilakukan)' 'PASS' }
    $rate = @($run.Events | Where-Object { $_.EventType -eq 'MONITORING_GAP' -and $_.Source -eq 'Sysmon' })
    Add-Result 'S07' 'gap Sysmon' 'INFO' "$($rate.Count) baris"
}

# ---------------------------------------------------------------- S08
Invoke-Case 'S08' 'Lokasi laporan Desktop / OneDrive' {
    $desk = Get-DesktopPath
    $reports = @(Get-ChildItem -LiteralPath $desk -Filter 'Roblox_Check_Report_*.txt' -File -ErrorAction SilentlyContinue)
    Assert-That 'S08' 'laporan ada di Desktop Known Folder' ($reports.Count -ge 1) $desk
    $shell = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -ErrorAction SilentlyContinue).Desktop
    Add-Result 'S08' 'User Shell Folders\Desktop' 'INFO' ([string]$shell)
    if ($desk -match 'OneDrive') { Add-Result 'S08' 'Desktop dialihkan ke OneDrive dan laporan tertulis di sana' 'PASS' $desk }
    else { Add-Result 'S08' 'Desktop OneDrive' 'NOT_APPLICABLE' 'Desktop tidak dialihkan. Aktifkan OneDrive "Back up folders > Desktop" lalu jalankan -Only S02,S08' }
}

# ---------------------------------------------------------------- S09
Invoke-Case 'S09' 'Kegagalan logging dan batas laporan' {
    $empty = Join-Path $OutDir 'stdin_kosong.txt'; Set-Content -LiteralPath $empty -Value ''
    $err = Join-Path $OutDir 's09a_stderr.txt'
    $missing = Join-Path $env:TEMP "rc_tidak_ada_$stamp"
    $p = Start-Checker -Exe $CheckerExe -Arguments @('--yes', '--output', (Q $missing)) -NoNewWindow -StdinFile $empty -StderrFile $err -StdoutFile (Join-Path $OutDir 's09a_stdout.txt')
    [void](Wait-ProcessExit $p 60)
    $stderr = Get-Content -LiteralPath $err -Raw
    Assert-That 'S09' 'folder output tidak ada: exit 3 + pesan error' ($p.ExitCode -eq 3 -and $stderr -match 'Laporan tidak dibuat') "exit=$($p.ExitCode)"

    $ro = Join-Path $env:TEMP "rc_readonly_$stamp"
    New-Item -ItemType Directory -Force -Path $ro | Out-Null
    & icacls $ro /deny "$($env:USERNAME):(W)" | Out-Null
    $err2 = Join-Path $OutDir 's09b_stderr.txt'
    $p = Start-Checker -Exe $CheckerExe -Arguments @('--yes', '--output', (Q $ro)) -NoNewWindow -StdinFile $empty -StderrFile $err2 -StdoutFile (Join-Path $OutDir 's09b_stdout.txt')
    [void](Wait-ProcessExit $p 60)
    Assert-That 'S09' 'folder tanpa izin tulis: exit 3 + pesan error' ($p.ExitCode -eq 3) "exit=$($p.ExitCode) $(Get-Content -LiteralPath $err2 -Raw)"
    & icacls $ro /remove:d "$($env:USERNAME)" | Out-Null
    Remove-Item -LiteralPath $ro -Recurse -Force -ErrorAction SilentlyContinue

    # Batas laporan 1 MiB, dipicu event file nyata di folder uji.
    $cfg = Join-Path $OutDir 'config_limit_1mib.json'
    Set-Content -LiteralPath $cfg -Value '{ "ReportMaxMiB": 1 }' -Encoding ASCII
    $vdir = Join-Path $env:TEMP "rc_limit_$stamp"
    New-Item -ItemType Directory -Force -Path $vdir | Out-Null
    $run = Invoke-CheckerRun -CheckerArgs @('--yes', '--duration', '5m', '--config', (Q $cfg), '--validation-watch-dir', (Q $vdir)) -TimeoutSec 400 -DuringRun {
        param($p)
        Start-Sleep -Seconds 8
        for ($i = 0; $i -lt 6000 -and -not $p.HasExited; $i++) {
            Set-Content -LiteralPath (Join-Path $vdir ("f{0:D5}_{1}.json" -f $i, ('x' * 60))) -Value $i
            if ($i % 200 -eq 0) { Start-Sleep -Milliseconds 100 }
        }
    }
    if ($run.Report) {
        Assert-That 'S09' 'batas laporan: berhenti REPORT_LIMIT' ($run.Text -match 'Alasan berhenti: REPORT_LIMIT') -ManualIfFalse
        Assert-That 'S09' 'ukuran laporan <= 1 MiB' ($run.Report.Length -le 1048576) "$($run.Report.Length) byte"
        Assert-That 'S09' 'ringkasan tetap tertulis' ($run.Text -match 'AKHIR LAPORAN')
        $gaps = Find-Events $run.Events 'MONITORING_GAP'
        Add-Result 'S09' 'MONITORING_GAP saat burst file' 'INFO' (($gaps | ForEach-Object { $_.Evidence }) -join ' / ')
    } else { Add-Result 'S09' 'laporan batas' 'FAIL' 'laporan tidak ditemukan' }
    Remove-Item -LiteralPath $vdir -Recurse -Force -ErrorAction SilentlyContinue
    Add-Result 'S09' 'prompt lokasi alternatif saat Desktop gagal (interaktif)' 'MANUAL_CHECK' 'Jalankan: RobloxChecker.exe --output Z:\tidak_ada  -> harus muncul error + permintaan folder lain; isi folder valid -> laporan dibuat di sana'
    Add-Result 'S09' 'writer gagal di tengah sesi (opsional, flashdisk)' 'MANUAL_CHECK' 'docs/VALIDATION.md bagian S09-opsional'
}

# ---------------------------------------------------------------- S10
Invoke-Case 'S10' 'Ctrl+C dan pelepasan resource' {
    $start = Get-Date
    $p = Start-Checker -Exe $CheckerExe -Arguments @('--yes')
    Start-Sleep -Seconds 20
    Pause-ForTester 'Klik jendela checker, tekan Ctrl+C SATU kali, lalu kembali ke sini.'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $exited = Wait-ProcessExit $p 30
    Assert-That 'S10' 'proses berhenti <= 30 dtk setelah Ctrl+C' $exited "$([int]$sw.Elapsed.TotalSeconds) dtk sejak Enter, exit=$(if ($exited) { $p.ExitCode })"
    $report = Get-NewestReport -Since $start
    if ($report) {
        Copy-Item -LiteralPath $report.FullName -Destination $OutDir -Force
        $text = Read-SharedText $report.FullName
        Assert-That 'S10' 'alasan berhenti USER_STOP' ($text -match 'Alasan berhenti: USER_STOP')
        Assert-That 'S10' 'ringkasan lengkap' ($text -match 'AKHIR LAPORAN')
        try { $fs = [IO.File]::Open($report.FullName, 'Open', 'ReadWrite', 'None'); $fs.Dispose(); $released = $true } catch { $released = $false }
        Assert-That 'S10' 'handle file laporan dilepas' $released
    } else { Add-Result 'S10' 'laporan Ctrl+C' 'FAIL' 'tidak ditemukan' }
    Start-Sleep -Seconds 2
    Assert-That 'S10' 'tidak ada proses RobloxChecker tersisa' (@(Get-Process -Name 'RobloxChecker' -ErrorAction SilentlyContinue).Count -eq 0)
}

# ---------------------------------------------------------------- S11
Invoke-Case 'S11' 'Menutup jendela (tombol X)' {
    $start = Get-Date
    $p = Start-Checker -Exe $CheckerExe -Arguments @('--yes')
    Start-Sleep -Seconds 20
    Pause-ForTester 'Tutup jendela checker dengan tombol X (bukan Ctrl+C).'
    [void](Wait-ProcessExit $p 15)
    $report = Get-NewestReport -Since $start
    $text = if ($report) { Read-SharedText $report.FullName } else { '' }
    if ($report) { Copy-Item -LiteralPath $report.FullName -Destination $OutDir -Force }
    Assert-That 'S11' 'ringkasan tertulis saat jendela ditutup' ($text -match 'AKHIR LAPORAN') 'risiko diketahui: Windows memberi ~5 dtk saat jendela ditutup'
}

# ---------------------------------------------------------------- S12
Invoke-Case 'S12' 'Tidak ada service/task/Run key/proses yang tertinggal' {
    $after = Get-PersistenceSnapshot
    $newSvc = @(Compare-Object $persistenceBefore.Services $after.Services | Where-Object { $_.SideIndicator -eq '=>' })
    $newTask = @(Compare-Object $persistenceBefore.Tasks $after.Tasks | Where-Object { $_.SideIndicator -eq '=>' })
    $newRun = @(Compare-Object $persistenceBefore.Run $after.Run | Where-Object { $_.SideIndicator -eq '=>' })
    Assert-That 'S12' 'tidak ada service baru' ($newSvc.Count -eq 0) (($newSvc | ForEach-Object { $_.InputObject }) -join ', ')
    Assert-That 'S12' 'tidak ada scheduled task baru' ($newTask.Count -eq 0) (($newTask | ForEach-Object { $_.InputObject }) -join ', ')
    Assert-That 'S12' 'tidak ada Run key baru' ($newRun.Count -eq 0) (($newRun | ForEach-Object { $_.InputObject }) -join ', ')
    Assert-That 'S12' 'tidak ada proses RobloxChecker' (@(Get-Process -Name 'RobloxChecker' -ErrorAction SilentlyContinue).Count -eq 0)
    Assert-That 'S12' 'folder simulasi sementara tidak tersisa' (@(Get-ChildItem -LiteralPath $env:TEMP -Filter 'RobloxChecker_SIMULASI_*' -Directory -ErrorAction SilentlyContinue).Count -eq 0)
}

# ---------------------------------------------------------------- S13
Invoke-Case 'S13' 'Simulasi di Windows (bukan pengganti uji integrasi)' {
    $run = Invoke-CheckerRun -CheckerArgs @('--simulate', '--yes', '--duration', '45s') -TimeoutSec 120
    if (-not $run.Report) { Add-Result 'S13' 'laporan simulasi' 'FAIL' 'tidak ditemukan'; return }
    Assert-That 'S13' 'nama file berlabel SIMULASI' ($run.Report.Name -match 'SIMULASI')
    Assert-That 'S13' 'SUSPECTED_INJECTION sintetis muncul' ($run.Text -match '\| HIGH \| SUSPECTED_INJECTION \| SIMULASI:')
}

Save-Results $OutDir
Stop-Transcript | Out-Null
Write-Host ''
Write-Host "Selesai. Kirim folder ini ke pengembang: $OutDir" -ForegroundColor Cyan
Write-Host 'Hasil PASS dari skrip hanya berlaku untuk PC uji ini. Status MANUAL_CHECK harus ditinjau manusia.'
