<#
.SYNOPSIS
  Cek-Keamanan-Laptop.ps1 - Triage keamanan endpoint Windows (READ-ONLY).

.DESCRIPTION
  Mengumpulkan indikator kompromi (IoC) dan postur keamanan dari laptop Windows:
  antivirus, firewall, patch, akun, proses, koneksi jaringan, persistence,
  log keamanan, indikasi ransomware, dan risiko pencurian kredensial.

  Skrip ini TIDAK mengubah, menghapus, atau mengirim apa pun ke internet.
  Semua hasil disimpan lokal di folder Desktop: CekKeamanan-<NAMA_PC>-<waktu>
  lalu dikompres menjadi .zip.

.USAGE
  1. Klik kanan Start > "Terminal (Admin)" atau "Windows PowerShell (Admin)".
  2. Jalankan:
       powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Downloads\Cek-Keamanan-Laptop.ps1"
  3. Tunggu 2-5 menit. Hasil ada di Desktop.
#>

#Requires -Version 5.1
param(
    # Folder induk tempat folder hasil dibuat (bawaan: Desktop)
    [string]$OutRoot,
    # Jangan membuat arsip .zip (dipakai oleh PelindungLaptop.ps1 pindai)
    [switch]$TanpaZip
)
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

# ---------------------------------------------------------------- Persiapan
$ts      = Get-Date -Format 'yyyyMMdd-HHmmss'
$desktop = if ($OutRoot) { $OutRoot } else { [Environment]::GetFolderPath('Desktop') }
if (-not $desktop) { $desktop = $env:USERPROFILE }
$out     = Join-Path $desktop "CekKeamanan-$env:COMPUTERNAME-$ts"
New-Item -ItemType Directory -Path $out -Force | Out-Null

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
             [Security.Principal.WindowsBuiltInRole]::Administrator)

$Flags = New-Object System.Collections.Generic.List[object]
function Add-Flag([string]$Sev, [string]$Area, [string]$Detail) {
    $Flags.Add([pscustomobject]@{ Severity = $Sev; Area = $Area; Detail = $Detail })
}
function Save-Csv($Obj, [string]$Name) {
    if ($Obj) { $Obj | Export-Csv -Path (Join-Path $out "$Name.csv") -NoTypeInformation -Encoding UTF8 }
}
function Step([string]$Msg) { Write-Host "[*] $Msg" -ForegroundColor Cyan }

# Lokasi yang dapat ditulis pengguna (sering dipakai malware)
$UserWritable = '\\AppData\\|\\Temp\\|\\Downloads\\|\\Users\\Public\\|\\ProgramData\\|\\Desktop\\|\\Windows\\Temp\\|\\\$Recycle'
# Pola command line mencurigakan (LOLBins, PowerShell ter-obfuscate, downloader)
# Pola command line mencurigakan dimuat dari file data terpisah (pola-ioc.txt),
# satu regex per baris, agar daftar IoC mudah diperbarui tanpa mengubah kode.
$IocFile = Join-Path $PSScriptRoot 'pola-ioc.txt'
$IocList = @(Get-Content -LiteralPath $IocFile | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' } | ForEach-Object { $_.Trim() })
if ($IocList.Count -gt 0) {
    $SusCmd = '(?i)(' + ($IocList -join '|') + ')'
} else {
    $SusCmd = '(?!)'   # pola yang tidak pernah cocok
    Write-Host "PERINGATAN: pola-ioc.txt tidak ditemukan di $PSScriptRoot. Cek command line mencurigakan dilewati." -ForegroundColor Yellow
}

$SigCache = @{}
function Get-Sig([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return 'NotFound' }
    if (-not $SigCache.ContainsKey($Path)) {
        $s = Get-AuthenticodeSignature -LiteralPath $Path
        $SigCache[$Path] = if ($s) { "$($s.Status)|$($s.SignerCertificate.Subject -replace '^CN=([^,]+).*','$1')" } else { 'Unknown' }
    }
    $SigCache[$Path]
}

Write-Host ""
Write-Host "=== Cek Keamanan Laptop (read-only) ===" -ForegroundColor Green
Write-Host "Output : $out"
Write-Host "Admin  : $isAdmin"
if (-not $isAdmin) {
    Write-Host "PERINGATAN: tidak dijalankan sebagai Administrator. Log Security, BitLocker, dan beberapa cek akan dilewati." -ForegroundColor Yellow
    Add-Flag 'Info' 'Cakupan' 'Skrip tidak dijalankan sebagai Administrator; sebagian pemeriksaan dilewati.'
}

# ---------------------------------------------------------------- 1. Sistem & patch
Step 'Informasi sistem dan patch'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$sys = [pscustomobject]@{
    Komputer      = $env:COMPUTERNAME
    Pengguna      = "$env:USERDOMAIN\$env:USERNAME"
    OS            = $os.Caption
    Versi         = $os.Version
    Build         = $os.BuildNumber
    Arsitektur    = $os.OSArchitecture
    Produsen      = $cs.Manufacturer
    Model         = $cs.Model
    Domain        = $cs.Domain
    BootTerakhir  = $os.LastBootUpTime
    InstallDate   = $os.InstallDate
    WaktuScan     = Get-Date
    SebagaiAdmin  = $isAdmin
}
Save-Csv $sys '01_sistem'

$hotfix = Get-HotFix | Sort-Object InstalledOn -Descending
Save-Csv ($hotfix | Select-Object HotFixID, Description, InstalledOn, InstalledBy) '01_patch'
$lastPatch = ($hotfix | Where-Object InstalledOn | Select-Object -First 1).InstalledOn
if ($lastPatch) {
    $age = [int]((Get-Date) - $lastPatch).TotalDays
    if ($age -gt 60)     { Add-Flag 'High'   'Patch' "Update Windows terakhir $age hari lalu ($($lastPatch.ToString('yyyy-MM-dd')))." }
    elseif ($age -gt 35) { Add-Flag 'Medium' 'Patch' "Update Windows terakhir $age hari lalu ($($lastPatch.ToString('yyyy-MM-dd')))." }
}
if ($os.Caption -match 'Windows 10') { Add-Flag 'High' 'Patch' 'Windows 10 sudah melewati akhir dukungan (Oktober 2025) kecuali terdaftar ESU. Pastikan masih menerima update keamanan.' }

# ---------------------------------------------------------------- 2. Antivirus / Defender
Step 'Status antivirus dan deteksi ancaman'
$av = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct
Save-Csv ($av | Select-Object displayName, pathToSignedProductExe, productState, timestamp) '02_antivirus_terdaftar'

$mp = Get-MpComputerStatus
if ($mp) {
    Save-Csv ($mp | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled,
        IoavProtectionEnabled, OnAccessProtectionEnabled, IsTamperProtected, AntivirusSignatureAge,
        AntivirusSignatureLastUpdated, FullScanAge, QuickScanAge, AMProductVersion, AMRunningMode) '02_defender_status'
    if ($mp.AMRunningMode -eq 'Normal') {
        if (-not $mp.RealTimeProtectionEnabled) { Add-Flag 'High'   'Antivirus' 'Real-time protection Microsoft Defender NONAKTIF.' }
        if (-not $mp.BehaviorMonitorEnabled)    { Add-Flag 'High'   'Antivirus' 'Behavior monitoring Defender NONAKTIF.' }
        if (-not $mp.IsTamperProtected)         { Add-Flag 'Medium' 'Antivirus' 'Tamper Protection Defender tidak aktif (malware bisa mematikan AV).' }
        if ($mp.AntivirusSignatureAge -gt 3)    { Add-Flag 'Medium' 'Antivirus' "Signature Defender berumur $($mp.AntivirusSignatureAge) hari." }
        if ($mp.QuickScanAge -gt 14)            { Add-Flag 'Low'    'Antivirus' "Quick scan terakhir $($mp.QuickScanAge) hari lalu." }
    } else {
        Add-Flag 'Info' 'Antivirus' "Defender berjalan dalam mode '$($mp.AMRunningMode)' (kemungkinan ada AV pihak ketiga)."
    }
}
if (-not $av -and -not $mp) { Add-Flag 'High' 'Antivirus' 'Tidak ditemukan produk antivirus yang terdaftar.' }

$threats = Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-90) }
if ($threats) {
    $catalog = @{}; Get-MpThreat | ForEach-Object { $catalog[$_.ThreatID] = $_ }
    $tRows = $threats | ForEach-Object {
        [pscustomobject]@{
            Waktu       = $_.InitialDetectionTime
            Ancaman     = $catalog[$_.ThreatID].ThreatName
            Severity    = $catalog[$_.ThreatID].SeverityID
            Status      = $_.ThreatStatusID
            Tindakan    = $_.CleaningActionID
            Proses      = $_.ProcessName
            Resources   = ($_.Resources -join '; ')
        }
    }
    Save-Csv $tRows '02_defender_deteksi_90hari'
    Add-Flag 'High' 'Antivirus' "Defender mencatat $(@($threats).Count) deteksi ancaman dalam 90 hari terakhir. Periksa 02_defender_deteksi_90hari.csv."
}

$pref = Get-MpPreference
if ($pref) {
    $ex = @(
        $pref.ExclusionPath      | Where-Object { $_ -and $_ -notmatch 'N/A' } | ForEach-Object { [pscustomobject]@{ Tipe='Path';      Nilai=$_ } }
        $pref.ExclusionProcess   | Where-Object { $_ -and $_ -notmatch 'N/A' } | ForEach-Object { [pscustomobject]@{ Tipe='Process';   Nilai=$_ } }
        $pref.ExclusionExtension | Where-Object { $_ -and $_ -notmatch 'N/A' } | ForEach-Object { [pscustomobject]@{ Tipe='Extension'; Nilai=$_ } }
    )
    if ($ex) {
        Save-Csv $ex '02_defender_exclusion'
        Add-Flag 'Medium' 'Antivirus' "Ada $($ex.Count) pengecualian (exclusion) Defender. Penyerang sering menambah exclusion; verifikasi masing-masing."
    }
}

# ---------------------------------------------------------------- 3. Konfigurasi keamanan
Step 'Firewall, enkripsi, UAC, RDP, SMBv1, proteksi kredensial'
$fw = Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
Save-Csv $fw '03_firewall'
$fw | Where-Object { -not $_.Enabled } | ForEach-Object { Add-Flag 'High' 'Firewall' "Profil firewall '$($_.Name)' NONAKTIF." }

if ($isAdmin) {
    $bl = try { Get-BitLockerVolume -ErrorAction Stop | Select-Object MountPoint, VolumeType, ProtectionStatus, EncryptionPercentage, EncryptionMethod } catch { $null }
    Save-Csv $bl '03_bitlocker'
    $sysDrive = $bl | Where-Object { $_.MountPoint -eq $env:SystemDrive }
    if ($sysDrive -and "$($sysDrive.ProtectionStatus)" -ne 'On') { Add-Flag 'Medium' 'Enkripsi' "BitLocker drive $env:SystemDrive tidak aktif (data mudah dicuri bila laptop hilang)." }
}

$polSys = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
if ($polSys.EnableLUA -eq 0) { Add-Flag 'High' 'UAC' 'User Account Control (UAC) dimatikan.' }
if ($polSys.ConsentPromptBehaviorAdmin -eq 0) { Add-Flag 'Medium' 'UAC' 'UAC admin diatur elevate tanpa konfirmasi.' }

$ts_ = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
if ($ts_.fDenyTSConnections -eq 0) {
    $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
    Add-Flag 'Medium' 'RDP' "Remote Desktop AKTIF (NLA=$nla). Nonaktifkan bila tidak diperlukan."
}

$smb = Get-SmbServerConfiguration
if ($smb.EnableSMB1Protocol) { Add-Flag 'High' 'SMB' 'SMBv1 aktif (vektor penyebaran ransomware).' }

$wd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
if ($wd.UseLogonCredential -eq 1) { Add-Flag 'High' 'Kredensial' 'WDigest UseLogonCredential=1: password tersimpan plaintext di memori dan mudah dicuri.' }
$lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
if ($lsa.RunAsPPL -ne 1 -and $lsa.RunAsPPL -ne 2) { Add-Flag 'Low' 'Kredensial' 'LSA Protection (RunAsPPL) tidak aktif; LSASS lebih mudah di-dump.' }
$dg = Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard
if ($dg -and -not ($dg.SecurityServicesRunning -contains 1)) { Add-Flag 'Low' 'Kredensial' 'Credential Guard tidak berjalan.' }

$cfg = [pscustomobject]@{
    UAC_EnableLUA          = $polSys.EnableLUA
    UAC_ConsentAdmin       = $polSys.ConsentPromptBehaviorAdmin
    RDP_Deny               = $ts_.fDenyTSConnections
    SMB1                   = $smb.EnableSMB1Protocol
    WDigest                = $wd.UseLogonCredential
    LSA_RunAsPPL           = $lsa.RunAsPPL
    CredentialGuardRunning = ($dg.SecurityServicesRunning -contains 1)
    SecureBoot             = $(try { Confirm-SecureBootUEFI -ErrorAction Stop } catch { 'Tidak diketahui' })
}
Save-Csv $cfg '03_konfigurasi'
if ($cfg.SecureBoot -eq $false) { Add-Flag 'Medium' 'Boot' 'Secure Boot tidak aktif (risiko bootkit/rootkit).' }

# ---------------------------------------------------------------- 4. Akun pengguna
Step 'Akun lokal dan grup Administrators'
$users = Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordRequired, PasswordExpires, Description, SID
Save-Csv $users '04_akun_lokal'
$users | Where-Object { $_.Enabled -and -not $_.PasswordRequired } | ForEach-Object { Add-Flag 'High' 'Akun' "Akun aktif '$($_.Name)' tidak wajib password." }
$users | Where-Object { $_.Name -eq 'Guest' -and $_.Enabled } | ForEach-Object { Add-Flag 'High' 'Akun' 'Akun Guest aktif.' }
$users | Where-Object { $_.SID -like '*-500' -and $_.Enabled } | ForEach-Object { Add-Flag 'Medium' 'Akun' "Akun Administrator bawaan ('$($_.Name)') aktif." }

$admins = Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object Name, ObjectClass, PrincipalSource, SID
Save-Csv $admins '04_anggota_administrators'
Add-Flag 'Info' 'Akun' "Anggota grup Administrators: $(($admins.Name) -join ', '). Pastikan semuanya dikenal."

# ---------------------------------------------------------------- 5. Proses berjalan
Step 'Proses berjalan dan tanda tangan digital'
$procs = Get-CimInstance Win32_Process
$procIdx = @{}; $procs | ForEach-Object { $procIdx[[int]$_.ProcessId] = $_ }
$pRows = foreach ($p in $procs) {
    $sig = Get-Sig $p.ExecutablePath
    $parent = $procIdx[[int]$p.ParentProcessId]
    [pscustomobject]@{
        PID         = $p.ProcessId
        Nama        = $p.Name
        Path        = $p.ExecutablePath
        Signature   = $sig
        ParentPID   = $p.ParentProcessId
        ParentNama  = $parent.Name
        Dibuat      = $p.CreationDate
        CommandLine = $p.CommandLine
    }
}
Save-Csv $pRows '05_proses'

# Proses latar belakang Pelindung Laptop sendiri (powershell resmi + -File skrip di folder ini) tidak dinilai
$selfCmd = '(?i)^"?[^"]*\\(powershell|pwsh)\.exe"?\s+-NoProfile\s+(-WindowStyle\s+Hidden\s+)?-ExecutionPolicy\s+Bypass\s+-File\s+"' +
           [regex]::Escape((Join-Path $PSScriptRoot 'PelindungLaptop.ps1')) + '"\s+(pantau|analisis\s+-IdPeristiwa\s+[0-9a-f]{12})\s*$'
foreach ($r in $pRows) {
    if ($r.CommandLine -match $selfCmd -and $r.Path -match '(?i)\\(WindowsPowerShell\\v1\.0\\powershell|PowerShell\\\d+\\pwsh)\.exe$') { continue }
    $unsigned = $r.Signature -notlike 'Valid*'
    if ($r.Path -and $unsigned -and $r.Path -match $UserWritable) {
        Add-Flag 'High' 'Proses' "Proses tanpa tanda tangan valid berjalan dari lokasi rawan: $($r.Nama) (PID $($r.PID)) $($r.Path) [$($r.Signature)]"
    }
    if ($r.CommandLine -match $SusCmd) {
        Add-Flag 'High' 'Proses' "Command line mencurigakan: $($r.Nama) (PID $($r.PID)) induk=$($r.ParentNama) :: $($r.CommandLine.Substring(0,[Math]::Min(300,$r.CommandLine.Length)))"
    }
    if ($r.Nama -match '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$' -and
        $r.ParentNama -match '^(winword|excel|powerpnt|outlook|msaccess|acrord32|acrobat|chrome|msedge|firefox)\.exe$') {
        Add-Flag 'High' 'Proses' "Office/browser/PDF memunculkan shell: $($r.ParentNama) -> $($r.Nama) (PID $($r.PID)). Indikasi dokumen phishing/macro."
    }
    # Nama proses sistem yang berjalan dari lokasi salah (masquerading)
    if ($r.Nama -match '^(svchost|lsass|csrss|winlogon|services|smss|explorer|spoolsv|taskhostw|dllhost)\.exe$' -and $r.Path -and
        $r.Path -notmatch '(?i)^[A-Z]:\\Windows\\(System32|SysWOW64|explorer\.exe)') {
        Add-Flag 'High' 'Proses' "Proses meniru nama proses sistem dari lokasi tidak wajar: $($r.Nama) $($r.Path)"
    }
}
$lsassCount = @($procs | Where-Object Name -eq 'lsass.exe').Count
if ($lsassCount -gt 1) { Add-Flag 'High' 'Proses' "Ditemukan $lsassCount proses lsass.exe (normalnya 1)." }

# ---------------------------------------------------------------- 6. Jaringan
Step 'Koneksi jaringan, port, DNS, proxy, hosts'
$conns = Get-NetTCPConnection | Where-Object { $_.State -in 'Established','Listen','SynSent' }
$nRows = foreach ($c in $conns) {
    $p = $procIdx[[int]$c.OwningProcess]
    [pscustomobject]@{
        State       = $c.State
        LocalAddr   = $c.LocalAddress
        LocalPort   = $c.LocalPort
        RemoteAddr  = $c.RemoteAddress
        RemotePort  = $c.RemotePort
        PID         = $c.OwningProcess
        Proses      = $p.Name
        Path        = $p.ExecutablePath
        Signature   = (Get-Sig $p.ExecutablePath)
    }
}
Save-Csv $nRows '06_koneksi_tcp'
$udp = Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Proses';e={$procIdx[[int]$_.OwningProcess].Name}}
Save-Csv $udp '06_udp_endpoint'

$c2Ports = 4444,4445,5555,1337,31337,6666,6667,6697,8888,9001,9030,9050,9150,1080,3389,5900
foreach ($n in $nRows) {
    $isPublic = $n.RemoteAddr -and $n.RemoteAddr -notmatch '^(127\.|0\.0\.0\.0|::1?$|::$|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80)'
    if ($n.State -eq 'Established' -and $isPublic -and $n.Path -match $UserWritable -and $n.Signature -notlike 'Valid*') {
        Add-Flag 'High' 'Jaringan' "Proses tak bertanda tangan dari lokasi rawan terhubung ke internet: $($n.Proses) -> $($n.RemoteAddr):$($n.RemotePort)"
    }
    if ($n.State -eq 'Established' -and $isPublic -and $c2Ports -contains [int]$n.RemotePort) {
        Add-Flag 'Medium' 'Jaringan' "Koneksi keluar ke port yang sering dipakai C2/Tor/remote: $($n.Proses) -> $($n.RemoteAddr):$($n.RemotePort)"
    }
    if ($n.State -eq 'Listen' -and $n.LocalAddr -in '0.0.0.0','::' -and $n.Path -match $UserWritable) {
        Add-Flag 'High' 'Jaringan' "Program dari lokasi rawan membuka port untuk semua jaringan: $($n.Proses) port $($n.LocalPort)"
    }
}
$remoteTools = 'anydesk|teamviewer|rustdesk|screenconnect|connectwise|atera|splashtop|ultraviewer|ammyy|meshagent|netsupport|tightvnc|ultravnc|radmin|supremo|logmein|ngrok|cloudflared'
$pRows | Where-Object { $_.Nama -match $remoteTools } | Group-Object Nama | ForEach-Object {
    Add-Flag 'Medium' 'Remote Access' "Tool remote access berjalan: $($_.Name). Sering disalahgunakan pada scam/penipuan dukungan teknis; pastikan Anda yang memasangnya."
}

Save-Csv (Get-DnsClientCache | Select-Object Entry, RecordName, Data, TimeToLive) '06_dns_cache'

$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
$hosts = Get-Content $hostsPath | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' }
if ($hosts) {
    $hosts | Set-Content (Join-Path $out '06_hosts_aktif.txt') -Encoding UTF8
    $odd = $hosts | Where-Object { $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' }
    if ($odd) { Add-Flag 'Medium' 'Jaringan' "File hosts berisi $(@($odd).Count) entri non-standar (bisa dipakai pengalihan phishing). Lihat 06_hosts_aktif.txt." }
}
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ($inet.ProxyEnable -eq 1 -or $inet.AutoConfigURL) {
    Add-Flag 'Medium' 'Jaringan' "Proxy/PAC aktif: ProxyServer='$($inet.ProxyServer)' PAC='$($inet.AutoConfigURL)'. Verifikasi ini proxy resmi kantor."
}
Save-Csv (Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses | Select-Object InterfaceAlias, @{n='DNS';e={$_.ServerAddresses -join ', '}}) '06_dns_server'

# ---------------------------------------------------------------- 7. Persistence
Step 'Mekanisme persistence (startup, task, service, WMI, IFEO)'
$runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
           'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
           'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
           'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
$auto = @()
foreach ($k in $runKeys) {
    $item = Get-ItemProperty $k
    if ($item) {
        $item.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
            $auto += [pscustomobject]@{ Lokasi = $k; Nama = $_.Name; Perintah = "$($_.Value)" }
        }
    }
}
$startupDirs = [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')
foreach ($d in $startupDirs) {
    Get-ChildItem -LiteralPath $d -Force | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
        $auto += [pscustomobject]@{ Lokasi = $d; Nama = $_.Name; Perintah = $_.FullName }
    }
}
Save-Csv $auto '07_autostart'
foreach ($a in $auto) {
    if ($a.Perintah -match $SusCmd -or ($a.Perintah -match $UserWritable -and $a.Perintah -match '(?i)\.(exe|dll|ps1|vbs|js|jse|hta|bat|cmd|scr)\b' -and $a.Perintah -notmatch '(?i)\\(Microsoft\\Teams|Microsoft\\OneDrive|Zoom|Spotify|Discord|slack|WhatsApp|Telegram)')) {
        Add-Flag 'Medium' 'Persistence' "Autostart perlu diverifikasi: [$($a.Nama)] $($a.Perintah)"
    }
}

# Task milik Pelindung Laptop sendiri (menjalankan skrip di folder ini) tidak dinilai
$selfScript = [regex]::Escape((Join-Path $PSScriptRoot 'PelindungLaptop.ps1'))
$tasks = Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and -not ($_.TaskPath -eq '\PelindungLaptop\' -and (($_.Actions.Arguments) -join ' ') -match $selfScript) }
$tRows = foreach ($t in $tasks) {
    foreach ($act in $t.Actions) {
        [pscustomobject]@{
            Task     = "$($t.TaskPath)$($t.TaskName)"
            State    = $t.State
            Author   = $t.Author
            RunAs    = $t.Principal.UserId
            Execute  = $act.Execute
            Argumen  = $act.Arguments
        }
    }
}
Save-Csv $tRows '07_scheduled_task_nonmicrosoft'
foreach ($t in $tRows) {
    $cmd = "$($t.Execute) $($t.Argumen)"
    if ($cmd -match $SusCmd -or $t.Execute -match $UserWritable) {
        Add-Flag 'High' 'Persistence' "Scheduled task mencurigakan: $($t.Task) -> $cmd"
    } elseif ($t.Execute -match '(?i)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?"?$') {
        Add-Flag 'Medium' 'Persistence' "Scheduled task menjalankan interpreter skrip (verifikasi): $($t.Task) -> $cmd"
    }
}

$svcs = Get-CimInstance Win32_Service
$sRows = foreach ($s in $svcs) {
    $exe = if ($s.PathName -match '^\s*"([^"]+)"') { $Matches[1] } else { ($s.PathName -split '\s+')[0] }
    [pscustomobject]@{
        Nama = $s.Name; Display = $s.DisplayName; State = $s.State; StartMode = $s.StartMode
        RunAs = $s.StartName; PathName = $s.PathName; Signature = (Get-Sig $exe)
    }
}
Save-Csv $sRows '07_services'
foreach ($s in $sRows) {
    if ($s.PathName -match $UserWritable -or $s.PathName -match $SusCmd) {
        Add-Flag 'High' 'Persistence' "Service berjalan dari lokasi rawan/perintah mencurigakan: $($s.Nama) -> $($s.PathName)"
    } elseif ($s.StartMode -eq 'Auto' -and $s.Signature -notlike 'Valid*' -and $s.Signature -ne 'NotFound' -and $s.PathName -notmatch '(?i)\\Windows\\System32\\svchost\.exe') {
        Add-Flag 'Low' 'Persistence' "Service otomatis tanpa tanda tangan valid: $($s.Nama) -> $($s.PathName)"
    }
}

$wmiCons = @(
    Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer | Select-Object Name, CommandLineTemplate, @{n='Tipe';e={'CommandLine'}}
    Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer | Select-Object Name, @{n='CommandLineTemplate';e={$_.ScriptText}}, @{n='Tipe';e={'ActiveScript'}}
) | Where-Object { $_ }
$wmiCons = @($wmiCons)
if ($wmiCons) {
    Save-Csv $wmiCons '07_wmi_persistence'
    Add-Flag 'High' 'Persistence' "Ditemukan $($wmiCons.Count) WMI event consumer (teknik persistence fileless khas APT). Lihat 07_wmi_persistence.csv."
}

Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object {
    $dbg = (Get-ItemProperty $_.PSPath).Debugger
    if ($dbg) { Add-Flag 'High' 'Persistence' "IFEO Debugger hijack: $($_.PSChildName) -> $dbg" }
}
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ($wl.Shell -and $wl.Shell -notmatch '^\s*explorer\.exe\s*$') { Add-Flag 'High' 'Persistence' "Winlogon Shell dimodifikasi: $($wl.Shell)" }
if ($wl.Userinit -and $wl.Userinit -notmatch '(?i)^\s*C:\\Windows\\system32\\userinit\.exe,?\s*$') { Add-Flag 'High' 'Persistence' "Winlogon Userinit dimodifikasi: $($wl.Userinit)" }
$appinit = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows').AppInit_DLLs
if ($appinit) { Add-Flag 'High' 'Persistence' "AppInit_DLLs terisi: $appinit" }

# ---------------------------------------------------------------- 8. Log peristiwa
Step 'Log keamanan (login, akun baru, log dihapus, service baru, PowerShell)'
function Get-Ev($Log, $Ids, $Days, $Max = 2000) {
    Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Ids; StartTime = (Get-Date).AddDays(-$Days) } -MaxEvents $Max
}
function EvData($e, [string]$Field) {
    ([xml]$e.ToXml()).Event.EventData.Data | Where-Object Name -eq $Field | Select-Object -ExpandProperty '#text'
}

if ($isAdmin) {
    # Gagal login
    $fail = Get-Ev 'Security' 4625 7
    if ($fail) {
        $fRows = $fail | ForEach-Object { [pscustomobject]@{ Waktu=$_.TimeCreated; Akun=(EvData $_ 'TargetUserName'); IP=(EvData $_ 'IpAddress'); LogonType=(EvData $_ 'LogonType'); Status=(EvData $_ 'Status') } }
        Save-Csv $fRows '08_login_gagal_7hari'
        $byIp = $fRows | Group-Object IP | Sort-Object Count -Descending
        if (@($fail).Count -ge 20) { Add-Flag 'High' 'Login' "$(@($fail).Count) login gagal dalam 7 hari (indikasi brute force). Sumber terbanyak: $(($byIp | Select-Object -First 3 | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')" }
        elseif (@($fail).Count -ge 5) { Add-Flag 'Low' 'Login' "$(@($fail).Count) login gagal dalam 7 hari." }
    }
    # Login jaringan/RDP sukses
    $ok = Get-Ev 'Security' 4624 7 5000 | Where-Object { (EvData $_ 'LogonType') -in '3','10' }
    if ($ok) {
        $oRows = $ok | ForEach-Object { [pscustomobject]@{ Waktu=$_.TimeCreated; Akun=(EvData $_ 'TargetUserName'); Domain=(EvData $_ 'TargetDomainName'); IP=(EvData $_ 'IpAddress'); LogonType=(EvData $_ 'LogonType'); Workstation=(EvData $_ 'WorkstationName') } } |
                 Where-Object { $_.IP -and $_.IP -notin '-','127.0.0.1','::1' -and $_.Akun -notmatch '\$$|^ANONYMOUS' }
        Save-Csv $oRows '08_login_remote_sukses_7hari'
        $rdp = $oRows | Where-Object LogonType -eq '10'
        if ($rdp) { Add-Flag 'High' 'Login' "Ada $(@($rdp).Count) login RDP sukses dalam 7 hari dari: $((($rdp.IP | Sort-Object -Unique) -join ', ')). Pastikan itu Anda." }
    }
    # Akun dibuat / ditambahkan ke grup admin
    $acct = Get-Ev 'Security' 4720,4722,4724,4728,4732,4756 30
    if ($acct) {
        $aRows = $acct | ForEach-Object { [pscustomobject]@{ Waktu=$_.TimeCreated; EventID=$_.Id; Target=(EvData $_ 'TargetUserName'); Member=(EvData $_ 'MemberName'); Oleh=(EvData $_ 'SubjectUserName') } }
        Save-Csv $aRows '08_perubahan_akun_30hari'
        $new = $aRows | Where-Object { $_.EventID -in 4720,4732,4728,4756 }
        if ($new) { Add-Flag 'High' 'Akun' "Ada $(@($new).Count) peristiwa pembuatan akun / penambahan ke grup istimewa dalam 30 hari. Verifikasi 08_perubahan_akun_30hari.csv." }
    }
    # Log dihapus (anti-forensik)
    $clr = @(@(Get-Ev 'Security' 1102 90) + @(Get-Ev 'System' 104 90) | Where-Object { $_ })
    if ($clr) {
        Save-Csv ($clr | Select-Object TimeCreated, Id, LogName, Message) '08_log_dihapus'
        Add-Flag 'High' 'Anti-forensik' "Log peristiwa dihapus $(@($clr).Count) kali dalam 90 hari. Ini indikator kuat penyerang menghapus jejak, kecuali dilakukan admin resmi."
    }
}
# Service baru diinstal
$svcNew = Get-Ev 'System' 7045 30
if ($svcNew) {
    $snRows = $svcNew | ForEach-Object { [pscustomobject]@{ Waktu=$_.TimeCreated; Service=$_.Properties[0].Value; Path=$_.Properties[1].Value; StartType=$_.Properties[3].Value; Akun=$_.Properties[4].Value } }
    Save-Csv $snRows '08_service_baru_30hari'
    $snRows | Where-Object { $_.Path -match $UserWritable -or $_.Path -match $SusCmd -or $_.Path -match '(?i)\\\\127\.0\.0\.1\\ADMIN\$|%COMSPEC%|cmd(\.exe)?\s+/c' } | ForEach-Object {
        Add-Flag 'High' 'Persistence' "Service baru mencurigakan ($($_.Waktu)): $($_.Service) -> $($_.Path) (pola eksekusi remote / lateral movement)."
    }
}
# PowerShell script block
$psb = Get-Ev 'Microsoft-Windows-PowerShell/Operational' 4104 7 3000
if ($psb) {
    # Level 3 (Warning) = blok skrip yang sudah ditandai mencurigakan oleh Windows sendiri
    $susPs = $psb | Where-Object { $_.Level -eq 3 -or $_.Message -match $SusCmd }
    if ($susPs) {
        Save-Csv ($susPs | Select-Object TimeCreated, @{n='Cuplikan';e={$_.Message.Substring(0,[Math]::Min(800,$_.Message.Length))}}) '08_powershell_mencurigakan_7hari'
        Add-Flag 'High' 'PowerShell' "$(@($susPs).Count) blok skrip PowerShell mencurigakan (7 hari). Lihat 08_powershell_mencurigakan_7hari.csv."
    }
}
# Defender dimatikan / dikonfigurasi ulang
$defCfg = Get-Ev 'Microsoft-Windows-Windows Defender/Operational' 5001,5004,5007,5010,5012 30
if ($defCfg) {
    Save-Csv ($defCfg | Select-Object TimeCreated, Id, @{n='Pesan';e={$_.Message.Substring(0,[Math]::Min(600,$_.Message.Length))}}) '08_defender_perubahan_30hari'
    $off = $defCfg | Where-Object { $_.Id -in 5001,5010,5012 }
    if ($off) { Add-Flag 'High' 'Antivirus' "Proteksi Defender pernah dimatikan $(@($off).Count) kali dalam 30 hari." }
}

# ---------------------------------------------------------------- 9. File berisiko & ransomware
Step 'File eksekusi baru di lokasi rawan dan indikator ransomware'
$scanDirs = @("$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop", "$env:LOCALAPPDATA\Temp", "$env:APPDATA",
              "$env:PUBLIC", "$env:ProgramData", "$env:SystemRoot\Temp") | Where-Object { Test-Path $_ }
$exts = '*.exe','*.dll','*.scr','*.com','*.ps1','*.vbs','*.vbe','*.js','*.jse','*.hta','*.bat','*.cmd','*.lnk','*.iso','*.img','*.msi','*.msix'
$recent = foreach ($d in $scanDirs) {
    Get-ChildItem -Path $d -Include $exts -Recurse -File -Force -Depth 4 |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) -or $_.CreationTime -gt (Get-Date).AddDays(-14) }
}
$recent = $recent | Sort-Object LastWriteTime -Descending | Select-Object -First 400
$fRows = foreach ($f in $recent) {
    $isBin = $f.Extension -match '(?i)\.(exe|dll|scr|com|msi)$'
    [pscustomobject]@{
        Path      = $f.FullName
        Ukuran    = $f.Length
        Dibuat    = $f.CreationTime
        Diubah    = $f.LastWriteTime
        SHA256    = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
        Signature = if ($isBin) { Get-Sig $f.FullName } else { 'n/a' }
        DariInternet = [bool](Get-Item -LiteralPath $f.FullName -Stream Zone.Identifier)
    }
}
Save-Csv $fRows '09_file_eksekusi_baru_14hari'
$unsBin = $fRows | Where-Object { $_.Signature -ne 'n/a' -and $_.Signature -notlike 'Valid*' }
if ($unsBin) { Add-Flag 'Medium' 'File' "$(@($unsBin).Count) file biner baru tanpa tanda tangan valid di lokasi rawan (14 hari). Cek SHA256 di VirusTotal." }
$scripts = $fRows | Where-Object { $_.Path -match '(?i)\.(vbs|vbe|js|jse|hta|ps1)$' -and $_.Path -match '(?i)\\(Temp|AppData|ProgramData|Public)\\' }
if ($scripts) { Add-Flag 'Medium' 'File' "$(@($scripts).Count) file skrip baru di folder sistem/temp (sering dipakai loader malware)." }
$dblExt = $fRows | Where-Object { $_.Path -match '(?i)\.(pdf|docx?|xlsx?|jpg|png|txt|zip)\.(exe|scr|js|vbs|hta|lnk|com|bat|cmd)$' }
$dblExt | ForEach-Object { Add-Flag 'High' 'Phishing' "File ekstensi ganda (taktik phishing): $($_.Path)" }

# Ransomware: catatan tebusan & ekstensi terenkripsi di profil pengguna
$ransomNotes = Get-ChildItem -Path $env:USERPROFILE -Recurse -File -Force -Depth 3 -Include '*DECRYPT*','*RECOVER*FILES*','*RESTORE*FILES*','*README*.hta','_readme.txt','*RANSOM*' |
               Where-Object { $_.Extension -match '(?i)^\.(txt|html?|hta|url|rtf)$' } |
               Select-Object -First 50 FullName, LastWriteTime
if ($ransomNotes) {
    Save-Csv $ransomNotes '09_kandidat_catatan_tebusan'
    Add-Flag 'High' 'Ransomware' "Ditemukan $(@($ransomNotes).Count) file bernama mirip catatan tebusan ransomware. Verifikasi segera."
}
$encExt = '(?i)\.(locked|encrypted|crypt|crypted|lockbit|ryk|conti|akira|blackcat|phobos|djvu|wncry|wcry|cerber|locky|zepto|rhysida|8base|medusa)$'
$encFiles = Get-ChildItem -Path "$env:USERPROFILE\Documents","$env:USERPROFILE\Desktop","$env:USERPROFILE\Pictures" -Recurse -File -Force -Depth 3 |
            Where-Object { $_.Name -match $encExt } | Select-Object -First 50 FullName, LastWriteTime
if ($encFiles) {
    Save-Csv $encFiles '09_file_ekstensi_ransomware'
    Add-Flag 'High' 'Ransomware' "Ditemukan $(@($encFiles).Count) file dengan ekstensi khas ransomware di Documents/Desktop/Pictures."
}
if ($isAdmin) {
    $vss = @(Get-CimInstance Win32_ShadowCopy).Count
    Add-Flag 'Info' 'Ransomware' "Jumlah shadow copy (titik pemulihan) saat ini: $vss."
}

# ---------------------------------------------------------------- 10. Ekstensi browser
Step 'Ekstensi browser'
$extRows = @()
$browsers = @{
    'Chrome' = "$env:LOCALAPPDATA\Google\Chrome\User Data"
    'Edge'   = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
    'Brave'  = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"
}
foreach ($b in $browsers.Keys) {
    $root = $browsers[$b]
    if (-not (Test-Path $root)) { continue }
    Get-ChildItem $root -Directory | Where-Object { $_.Name -match '^(Default|Profile \d+)$' } | ForEach-Object {
        $prof = $_.Name
        Get-ChildItem (Join-Path $_.FullName 'Extensions') -Directory | ForEach-Object {
            $id = $_.Name
            $man = Get-ChildItem $_.FullName -Recurse -Filter manifest.json -Depth 1 | Select-Object -First 1
            if ($man) {
                $j = Get-Content $man.FullName -Raw | ConvertFrom-Json
                $extRows += [pscustomobject]@{
                    Browser = $b; Profil = $prof; ID = $id; Nama = $j.name; Versi = $j.version
                    Izin = (@($j.permissions) + @($j.host_permissions) | Where-Object { $_ -is [string] }) -join ' '
                }
            }
        }
    }
}
$ffRoot = "$env:APPDATA\Mozilla\Firefox\Profiles"
if (Test-Path $ffRoot) {
    Get-ChildItem $ffRoot -Directory | ForEach-Object {
        $ej = Join-Path $_.FullName 'extensions.json'
        if (Test-Path $ej) {
            (Get-Content $ej -Raw | ConvertFrom-Json).addons | Where-Object { $_.location -eq 'app-profile' } | ForEach-Object {
                $extRows += [pscustomobject]@{ Browser='Firefox'; Profil=''; ID=$_.id; Nama=$_.defaultLocale.name; Versi=$_.version; Izin=(@($_.userPermissions.permissions) + @($_.userPermissions.origins)) -join ' ' }
            }
        }
    }
}
Save-Csv $extRows '10_ekstensi_browser'
$riskyExt = $extRows | Where-Object { $_.Izin -match '<all_urls>|\*://\*/\*|http://\*/\*|https://\*/\*' -and $_.Izin -match 'cookies|webRequest|nativeMessaging|debugger|proxy|clipboardRead' }
if ($riskyExt) { Add-Flag 'Medium' 'Browser' "$(@($riskyExt).Count) ekstensi browser punya izin luas (baca semua situs + cookies/webRequest). Hapus yang tidak dikenal: $(($riskyExt.Nama | Sort-Object -Unique | Select-Object -First 10) -join '; ')" }

# ---------------------------------------------------------------- 11. Paparan kredensial
Step 'Paparan kredensial di disk (hanya nama file, isi tidak dibaca)'
$credPatterns = '*password*','*passwd*','*kata*sandi*','*credential*','*kredensial*','*.kdbx','id_rsa','id_ed25519','*.pem','*.pfx','*.p12','*.ppk','.env','*secret*','*token*.txt'
$credFiles = Get-ChildItem -Path "$env:USERPROFILE\Desktop","$env:USERPROFILE\Documents","$env:USERPROFILE\Downloads","$env:USERPROFILE\.ssh" -Recurse -File -Force -Depth 3 -Include $credPatterns |
             Select-Object -First 100 FullName, Length, LastWriteTime
if ($credFiles) {
    Save-Csv $credFiles '11_file_kredensial_terpapar'
    $plain = $credFiles | Where-Object { $_.FullName -notmatch '(?i)\.(kdbx|pfx|p12)$' }
    if ($plain) { Add-Flag 'Medium' 'Kredensial' "$(@($plain).Count) file yang namanya menandakan password/kunci tersimpan di Desktop/Documents/Downloads. Pindahkan ke password manager." }
}
$cmdkey = (cmdkey /list) -match 'Target:'
if ($cmdkey) { Add-Flag 'Info' 'Kredensial' "Windows Credential Manager menyimpan $(@($cmdkey).Count) kredensial. Hapus yang tidak dipakai." }

# ---------------------------------------------------------------- 12. Perangkat lunak terpasang
Step 'Perangkat lunak terpasang'
$uninst = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
          'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
          'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps = Get-ItemProperty $uninst | Where-Object DisplayName |
        Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation | Sort-Object DisplayName -Unique
Save-Csv $apps '12_aplikasi_terpasang'
$apps | Where-Object { $_.DisplayName -match $remoteTools } | ForEach-Object { Add-Flag 'Info' 'Remote Access' "Aplikasi remote access terpasang: $($_.DisplayName) $($_.DisplayVersion)" }
$recentApps = $apps | Where-Object { $_.InstallDate -match '^\d{8}$' -and [datetime]::ParseExact($_.InstallDate,'yyyyMMdd',$null) -gt (Get-Date).AddDays(-14) }
if ($recentApps) { Add-Flag 'Info' 'Aplikasi' "Aplikasi baru dipasang 14 hari terakhir: $(($recentApps.DisplayName) -join '; ')" }

# ---------------------------------------------------------------- Ringkasan
Step 'Menyusun ringkasan'
$order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$Flags = $Flags | Sort-Object { $order[$_.Severity] }, Area
Save-Csv $Flags '00_TEMUAN'

$cnt = $Flags | Group-Object Severity | ForEach-Object { "{0}: {1}" -f $_.Name, $_.Count }
$verdict = if ($Flags | Where-Object Severity -eq 'High') {
    'PERLU TINDAK LANJUT - ada temuan prioritas tinggi. Jangan panik; sebagian bisa false positive dan perlu diverifikasi.'
} elseif ($Flags | Where-Object Severity -eq 'Medium') {
    'WASPADA - tidak ada indikator kompromi berat, tetapi ada kelemahan konfigurasi.'
} else {
    'TIDAK DITEMUKAN INDIKATOR KOMPROMI pada cakupan pemeriksaan ini.'
}

$summary = @"
=====================================================================
 RINGKASAN CEK KEAMANAN LAPTOP
=====================================================================
Komputer   : $env:COMPUTERNAME  ($($os.Caption) build $($os.BuildNumber))
Pengguna   : $env:USERDOMAIN\$env:USERNAME
Waktu scan : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Admin      : $isAdmin

Status     : $verdict
Jumlah     : $($cnt -join ' | ')

---------------------------------------------------------------------
 DAFTAR TEMUAN
---------------------------------------------------------------------
$(($Flags | ForEach-Object { "[{0,-6}] {1,-14} {2}" -f $_.Severity, $_.Area, $_.Detail }) -join "`r`n")

---------------------------------------------------------------------
Catatan: pemeriksaan ini adalah triage berbasis indikator, bukan jaminan
bebas ancaman. Malware tingkat lanjut (rootkit, APT) dapat menyembunyikan
diri dari alat yang berjalan di sistem yang sama.
"@
$summaryPath = Join-Path $out '00_RINGKASAN.txt'
$summary | Set-Content -Path $summaryPath -Encoding UTF8

$zip = "$out.zip"
if (-not $TanpaZip) { Compress-Archive -Path "$out\*" -DestinationPath $zip -Force } else { $zip = '(tidak dibuat)' }

Write-Host ""
Write-Host $summary
Write-Host ""
Write-Host "Selesai. Hasil lengkap : $out" -ForegroundColor Green
Write-Host "Arsip untuk dianalisis : $zip" -ForegroundColor Green
