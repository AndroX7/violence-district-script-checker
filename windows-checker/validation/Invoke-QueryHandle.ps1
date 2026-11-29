<#
.SYNOPSIS
  Hasilkan Sysmon event 10 NYATA tanpa injection: buka handle ke RobloxPlayerBeta dengan hak
  PROCESS_QUERY_LIMITED_INFORMATION (0x1000, sama seperti Task Manager membaca info proses), lalu langsung tutup.
  Tidak membaca/menulis memori, tidak membuat thread, tidak memuat DLL.
#>
$sig = @'
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool CloseHandle(IntPtr hObject);
'@
$k32 = Add-Type -MemberDefinition $sig -Name 'QueryOnly' -Namespace 'RcValidation' -PassThru
$procs = @(Get-Process -Name 'RobloxPlayerBeta' -ErrorAction SilentlyContinue)
if ($procs.Count -eq 0) { Write-Output 'RobloxPlayerBeta tidak berjalan; tidak ada yang dibuka.'; return }
foreach ($p in $procs) {
    $h = $k32::OpenProcess(0x1000, $false, [uint32]$p.Id)
    if ($h -eq [IntPtr]::Zero) {
        $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        Write-Output ("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) pid {0} gagal: Win32 {1}" -f $p.Id, $err)
    } else {
        [void]$k32::CloseHandle($h)
        Write-Output ("pid {0}: handle query-only dibuka dan ditutup (powershell pid {1})" -f $p.Id, $PID)
    }
}
