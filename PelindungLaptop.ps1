<#
.SYNOPSIS
  Pelindung Laptop - proteksi endpoint Windows berbasis agentic AI terhadap virus,
  malware, ransomware, phishing, dan scam.

.DESCRIPTION
  Perintah:
    pindai              Pindai mendalam: triage IoC + Microsoft Defender + heuristik file,
                        phishing, domain. Opsi: -Penuh (full scan Defender), -AI (analisis agen).
    pantau              Proteksi real-time (ransomware, proses, unduhan, DNS, jaringan).
                        Opsi: -Interaktif (minta persetujuan untuk tindakan non-otomatis),
                        -DurasiDetik N (berhenti otomatis, untuk uji).
    perkuat             Terapkan penguatan proteksi Windows/Defender (ASR, Controlled Folder
                        Access, Network Protection, SmartScreen, blokir makro internet, dll).
                        Gunakan -WhatIf untuk melihat rencana tanpa mengubah apa pun.
    pulihkan-pengaturan Kembalikan pengaturan dari cadangan sebelum 'perkuat'.
    analisis            Investigasi oleh agen AI: -IdPeristiwa, -File, -ProsesId, -Url,
                        atau tanpa opsi untuk peristiwa 60 menit terakhir.
    karantina           Daftar file di karantina.
    pulihkan-file       Pulihkan file dari karantina: -Id <id>.
    buka-blokir         Hapus blokir IP (-IP) / domain (-Domain); tanpa opsi = semua.
    pulihkan-jaringan   Cabut isolasi jaringan.
    pasang / copot      Pasang/copot proteksi real-time otomatis saat login (Scheduled Task).
    status              Status proteksi, peristiwa & tindakan terakhir.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\PelindungLaptop.ps1 perkuat -WhatIf
  powershell -ExecutionPolicy Bypass -File .\PelindungLaptop.ps1 pindai -AI
  powershell -ExecutionPolicy Bypass -File .\PelindungLaptop.ps1 pantau -Interaktif
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Position = 0)]
    [ValidateSet('pindai','pantau','perkuat','pulihkan-pengaturan','analisis','karantina','pulihkan-file','buka-blokir',
                 'pulihkan-jaringan','pasang','copot','status','bantuan')]
    [string]$Perintah = 'bantuan',
    [ValidateSet('pantau','seimbang','agresif')][string]$Mode,
    [switch]$Penuh,
    [switch]$AI,
    [switch]$TanpaTriage,
    [switch]$TanpaDefender,
    [switch]$Interaktif,
    [switch]$IzinkanTindakan,
    [int]$DurasiDetik = 0,
    [string]$IdPeristiwa,
    [string]$File,
    [int]$ProsesId,
    [string]$Url,
    [string]$Id,
    [string]$IP,
    [string]$Domain,
    [string]$Konfigurasi
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
foreach ($m in 'Inti', 'Analisis', 'Kebijakan', 'Karantina', 'Perkuat', 'Pemindai', 'AgenAI', 'Pantau') {
    . (Join-Path $PSScriptRoot "modul\$m.ps1")
}

$konf = if ($Konfigurasi) { Get-Konfigurasi -Jalur $Konfigurasi } else { Get-Konfigurasi }
if ($Mode) { $konf.mode = $Mode }
if ($AI) { $konf.ai.aktif = $true }

function Assert-Admin([string]$Untuk) {
    if (-not (Test-Admin)) { Write-Warning "$Untuk memerlukan hak Administrator. Buka Terminal (Admin) lalu jalankan ulang."; exit 1 }
}

switch ($Perintah) {
    'pindai' {
        if (-not (Test-Admin)) { Write-Warning 'Tidak berjalan sebagai Administrator: log Security, BitLocker, dan sebagian cek dilewati.' }
        $null = Invoke-PindaiMendalam -Konf $konf -Penuh:$Penuh -TanpaTriage:$TanpaTriage -TanpaDefender:$TanpaDefender -AI:$AI
    }
    'pantau' {
        if (-not (Test-Admin)) { Write-Warning 'Tanpa hak Administrator sebagian tindakan (blokir firewall, CFA, menghentikan proses milik akun lain) tidak bisa dijalankan.' }
        Start-Pantau -Konf $konf -Interaktif:$Interaktif -DurasiDetik $DurasiDetik
    }
    'perkuat' {
        $hasil = Invoke-Perkuat -Konf $konf -WhatIf:$WhatIfPreference
        $hasil | Format-Table -AutoSize -Wrap
        if (-not $WhatIfPreference) {
            Write-Host 'Catatan: Controlled Folder Access bisa memblokir aplikasi sah yang menyimpan ke Documents.' -ForegroundColor Yellow
            Write-Host "Izinkan aplikasi tersebut lewat Windows Security > Ransomware protection, atau 'aplikasi_diizinkan_cfa' di konfigurasi.json." -ForegroundColor Yellow
        }
    }
    'pulihkan-pengaturan' { Assert-Admin 'Pemulihan pengaturan'; Restore-Pengaturan -File $File -WhatIf:$WhatIfPreference | Format-Table -AutoSize }
    'analisis' {
        $konf.ai.aktif = $true
        $ps = $null; $konteks = $null
        if ($IdPeristiwa) {
            $ps = Read-LogJson -Nama 'peristiwa' -Menit 10080 -Maks 5000 | Where-Object Id -eq $IdPeristiwa | Select-Object -Last 1
            if (-not $ps) { Write-Warning "Peristiwa $IdPeristiwa tidak ditemukan di log."; exit 1 }
            $konteks = $ps; $tugas = 'Investigasi peristiwa keamanan berikut yang dideteksi sensor real-time.'
        } elseif ($File) {
            $konteks = Get-InfoFile -Path $File; $tugas = 'Pengguna meminta pemeriksaan file berikut. Tentukan apakah berbahaya (malware/phishing/scam).'
        } elseif ($ProsesId) {
            $konteks = [pscustomobject]@{ PID = $ProsesId }; $tugas = 'Pengguna meminta pemeriksaan proses berikut. Investigasi dengan detail_proses lalu simpulkan.'
        } elseif ($Url) {
            $konteks = [pscustomobject]@{ Url = $Url; AnalisisLokal = (Get-SkorUrl -Url $Url) }
            $tugas = 'Pengguna menerima tautan berikut (mis. via WhatsApp/email/SMS) dan bertanya apakah aman dibuka. Jangan membuka tautan; nilai dari struktur dan konteksnya.'
        } else {
            $konteks = @(Read-LogJson -Nama 'peristiwa' -Menit 60 -Maks 40)
            if (-not $konteks.Count) { Write-Host 'Tidak ada peristiwa dalam 60 menit terakhir.' -ForegroundColor Green; exit 0 }
            $tugas = 'Tinjau peristiwa keamanan 60 menit terakhir, korelasikan menjadi insiden, dan tentukan mana yang perlu ditindaklanjuti.'
        }
        try {
            $lap = Invoke-AgenInvestigasi -Konf $konf -Tugas $tugas -Konteks $konteks -Peristiwa $ps -Interaktif:$Interaktif -IzinkanTindakan:($IzinkanTindakan -or ($IdPeristiwa -and $konf.mode -ne 'pantau'))
            Show-LaporanAgen $lap
            if ($IdPeristiwa -and $lap.Vonis -in 'Berbahaya', 'Mencurigakan') {
                Show-Notifikasi -Judul "Agen AI: $($lap.Vonis)" -Pesan $lap.Ringkasan -Tingkat $(if ($lap.Vonis -eq 'Berbahaya') { 'Error' } else { 'Warning' })
            }
        } catch { Write-Warning $_.Exception.Message; exit 1 }
    }
    'karantina' {
        $d = Get-DaftarKarantina
        if (-not $d.Count) { Write-Host 'Karantina kosong.' -ForegroundColor Green } else { $d | Select-Object Id, Waktu, JalurAsli, SHA256, Alasan | Format-Table -AutoSize -Wrap }
    }
    'pulihkan-file' {
        if (-not $Id) { Write-Warning 'Sebutkan -Id (lihat perintah: karantina).'; exit 1 }
        Write-Host (Restore-DariKarantina -Id $Id -Tujuan $File)
    }
    'buka-blokir' {
        Assert-Admin 'Membuka blokir'
        if ($Domain -or -not $IP) { Remove-BlokirDomain -Domain $Domain }
        if ($IP -or -not $Domain) { Remove-BlokirIP -IP $IP }
        Write-Host 'Blokir dihapus.' -ForegroundColor Green
    }
    'pulihkan-jaringan' { Assert-Admin 'Mencabut isolasi'; Write-Host (Disable-IsolasiJaringan) }
    'pasang' {
        Assert-Admin 'Pemasangan'
        $exe = Join-Path $PSHOME 'powershell.exe'; if (-not (Test-Path $exe)) { $exe = (Get-Process -Id $PID).Path }
        $arg = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$(Join-Path $PSScriptRoot 'PelindungLaptop.ps1')`" pantau"
        $aksi = New-ScheduledTaskAction -Execute $exe -Argument $arg -WorkingDirectory $PSScriptRoot
        $pemicu = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
        $prinsip = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
        $setel = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName 'Pantau' -TaskPath '\PelindungLaptop\' -Action $aksi -Trigger $pemicu -Principal $prinsip -Settings $setel -Force | Out-Null
        Start-ScheduledTask -TaskName 'Pantau' -TaskPath '\PelindungLaptop\'
        Write-Host 'Proteksi real-time terpasang dan berjalan; akan aktif otomatis setiap login.' -ForegroundColor Green
        Write-Host "Disarankan juga menjalankan: .\PelindungLaptop.ps1 perkuat" -ForegroundColor Cyan
    }
    'copot' {
        Assert-Admin 'Pencopotan'
        Stop-ScheduledTask -TaskName 'Pantau' -TaskPath '\PelindungLaptop\' -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName 'Pantau' -TaskPath '\PelindungLaptop\' -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host 'Proteksi real-time otomatis dicopot. Pengaturan dari "perkuat" tetap berlaku (gunakan pulihkan-pengaturan untuk mengembalikan).' -ForegroundColor Yellow
    }
    'status' {
        $dir = Get-DirData
        Write-Host '=== Status Pelindung Laptop ===' -ForegroundColor Green
        Write-Host "Mode konfigurasi : $($konf.mode)"
        Write-Host "Agen AI          : $(if ($konf.ai.aktif) { "aktif ($($konf.ai.model))" } else { 'nonaktif (aktifkan di konfigurasi.json atau -AI)' })"
        $task = Get-ScheduledTask -TaskName 'Pantau' -TaskPath '\PelindungLaptop\' -ErrorAction SilentlyContinue
        Write-Host "Proteksi otomatis: $(if ($task) { $task.State } else { 'belum dipasang (jalankan: pasang)' })"
        $sp = Join-Path $dir 'status-pantau.json'
        if (Test-Path $sp) { $s = Get-Content $sp -Raw | ConvertFrom-Json; Write-Host "Pemantauan aktif : sejak $($s.Mulai), detak terakhir $($s.Terakhir), $($s.Peristiwa) peristiwa, $($s.Umpan) file umpan" }
        $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
        $pref = Get-MpPreference -ErrorAction SilentlyContinue
        if ($mp) {
            Write-Host "Defender         : mode $($mp.AMRunningMode), real-time=$($mp.RealTimeProtectionEnabled), tamper=$($mp.IsTamperProtected), signature $($mp.AntivirusSignatureAge) hari"
            Write-Host "Anti-ransomware  : Controlled Folder Access=$(@{0='Nonaktif';1='Aktif';2='Audit'}[[int]$pref.EnableControlledFolderAccess]), aturan ASR=$(@($pref.AttackSurfaceReductionRules_Ids).Count)"
            Write-Host "Anti-phishing    : Network Protection=$(@{0='Nonaktif';1='Aktif';2='Audit'}[[int]$pref.EnableNetworkProtection])"
        }
        Write-Host "Karantina        : $((Get-DaftarKarantina).Count) file"
        Write-Host ''; Write-Host 'Peristiwa 24 jam terakhir (skor >= 50):' -ForegroundColor Cyan
        Read-LogJson -Nama 'peristiwa' -Menit 1440 -Maks 15 | Where-Object Skor -ge 50 | Format-Table @{n='Waktu';e={([datetime]$_.Waktu).ToString('MM-dd HH:mm')}}, Skor, Jenis, Judul -AutoSize -Wrap
        Write-Host 'Tindakan terakhir:' -ForegroundColor Cyan
        Read-LogJson -Nama 'tindakan' -Menit 1440 -Maks 10 | Format-Table @{n='Waktu';e={([datetime]$_.Waktu).ToString('MM-dd HH:mm')}}, Aksi, Target, Status -AutoSize -Wrap
    }
    default { Get-Help $PSCommandPath -Detailed }
}
