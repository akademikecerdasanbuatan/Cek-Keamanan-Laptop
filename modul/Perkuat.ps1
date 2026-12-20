# modul/Perkuat.ps1 - penguatan (hardening) proteksi bawaan Windows terhadap
# malware, ransomware, dan phishing. Setiap perubahan dicadangkan lebih dulu
# sehingga bisa dikembalikan dengan perintah 'pulihkan-pengaturan'.

# Aturan Attack Surface Reduction (ASR) Microsoft Defender.
# GUID dari dokumentasi resmi Microsoft "Attack surface reduction rules reference".
$script:AturanASR = @(
    @{ Id = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'; Nama = 'Blokir konten eksekusi dari email & webmail';           Mode = 'Utama' }
    @{ Id = 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A'; Nama = 'Blokir aplikasi Office membuat proses anak';             Mode = 'Utama' }
    @{ Id = '3B576869-A4EC-4529-8536-B80A7769E899'; Nama = 'Blokir Office membuat konten eksekusi';                  Mode = 'Utama' }
    @{ Id = '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84'; Nama = 'Blokir Office menyuntik kode ke proses lain';            Mode = 'Utama' }
    @{ Id = 'D3E037E1-3EB8-44C8-A917-57927947596D'; Nama = 'Blokir JS/VBS menjalankan unduhan executable';          Mode = 'Utama' }
    @{ Id = '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC'; Nama = 'Blokir skrip ter-obfuscate';                            Mode = 'Utama' }
    @{ Id = '92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B'; Nama = 'Blokir panggilan Win32 API dari makro Office';           Mode = 'Utama' }
    @{ Id = '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2'; Nama = 'Blokir pencurian kredensial dari LSASS';                Mode = 'Utama' }
    @{ Id = 'C1DB55AB-C21A-4637-BB3F-A12568109D35'; Nama = 'Proteksi lanjutan terhadap ransomware';                 Mode = 'Utama' }
    @{ Id = 'E6DB77E5-3DF2-4CF1-B95A-636979351E5B'; Nama = 'Blokir persistence lewat WMI event subscription';       Mode = 'Utama' }
    @{ Id = 'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4'; Nama = 'Blokir proses tak bertanda tangan dari USB';            Mode = 'Utama' }
    @{ Id = '56A863A9-875E-4185-98A7-B882C64B5CE5'; Nama = 'Blokir driver rentan yang disalahgunakan';              Mode = 'Utama' }
    @{ Id = '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C'; Nama = 'Blokir Adobe Reader membuat proses anak';               Mode = 'Utama' }
    @{ Id = '26190899-1602-49E8-8B27-EB1D0A1CE869'; Nama = 'Blokir Outlook/Teams membuat proses anak';              Mode = 'Utama' }
    # Dua aturan berikut sering bentrok dengan aplikasi sah (SCCM, installer lama); dimulai dalam mode Audit
    @{ Id = '01443614-CD74-433A-B99E-2ECDC07BFC25'; Nama = 'Blokir executable yang belum dikenal luas (prevalensi)'; Mode = 'Audit' }
    @{ Id = 'D1E49AAC-8F56-4280-B9BA-993A6D77406C'; Nama = 'Blokir proses dari PSExec & WMI';                       Mode = 'Audit' }
)

function Get-DaftarPenguatan {
    <# Daftar item penguatan. Jenis: MpPref | Registry | ASR | Firewall | SMB1 | TitikPulih #>
    param($Konf)
    $l = New-Object System.Collections.Generic.List[object]
    $mp = {
        param($Nama, $Prop, $Nilai, $Ket)
        [pscustomobject]@{ Jenis = 'MpPref'; Nama = $Nama; Properti = $Prop; Nilai = $Nilai; Keterangan = $Ket }
    }
    $reg = {
        param($Nama, $Path, $Prop, $Nilai, $Tipe, $Ket)
        [pscustomobject]@{ Jenis = 'Registry'; Nama = $Nama; Path = $Path; Properti = $Prop; Nilai = $Nilai; Tipe = $Tipe; Keterangan = $Ket }
    }
    $l.Add((& $mp 'Real-time protection aktif'    'DisableRealtimeMonitoring' $false 'Pemindaian file saat dibuka/diunduh'))
    $l.Add((& $mp 'Behavior monitoring aktif'      'DisableBehaviorMonitoring' $false 'Deteksi perilaku malware/ransomware'))
    $l.Add((& $mp 'Pindai unduhan & lampiran'      'DisableIOAVProtection'     $false 'Memindai file dari browser/email'))
    $l.Add((& $mp 'Pindai skrip (AMSI)'            'DisableScriptScanning'     $false 'Memindai PowerShell/JS/VBS saat dijalankan'))
    $l.Add((& $mp 'Blokir aplikasi tak diinginkan' 'PUAProtection'             1      'Adware, bundler, crypto-miner'))
    $l.Add((& $mp 'Proteksi cloud lanjutan'        'MAPSReporting'             2      'Deteksi ancaman baru lewat cloud Microsoft'))
    $l.Add((& $mp 'Kirim sampel aman otomatis'     'SubmitSamplesConsent'      1      'Mempercepat analisis file mencurigakan'))
    $l.Add((& $mp 'Tingkat blokir cloud tinggi'    'CloudBlockLevel'           2      'Lebih agresif memblokir file tak dikenal'))
    $l.Add((& $mp 'Waktu tunggu cloud diperpanjang' 'CloudExtendedTimeout'     50     'File ditahan hingga 60 detik sambil dianalisis cloud'))
    $l.Add((& $mp 'Network Protection'             'EnableNetworkProtection'   1      'Memblokir koneksi ke domain phishing/malware (semua aplikasi)'))
    if ($Konf.perkuat.controlled_folder_access) {
        $l.Add((& $mp 'Controlled Folder Access (anti-ransomware)' 'EnableControlledFolderAccess' 1 'Hanya aplikasi tepercaya yang boleh mengubah Documents/Desktop/Pictures'))
    }
    $l.Add([pscustomobject]@{ Jenis = 'ASR'; Nama = 'Aturan Attack Surface Reduction'; Keterangan = "$($script:AturanASR.Count) aturan anti-phishing/makro/ransomware" })
    $l.Add([pscustomobject]@{ Jenis = 'Firewall'; Nama = 'Firewall semua profil aktif'; Keterangan = 'Domain, Private, Public' })
    $l.Add([pscustomobject]@{ Jenis = 'SMB1'; Nama = 'Matikan SMBv1'; Keterangan = 'Protokol usang yang dipakai WannaCry/NotPetya' })

    $l.Add((& $reg 'SmartScreen Windows' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1 'DWord' 'Peringatan untuk file/aplikasi tak dikenal'))
    $l.Add((& $reg 'SmartScreen Windows: blokir' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' 'Block' 'String' 'Pengguna tidak bisa mengabaikan peringatan'))
    $l.Add((& $reg 'SmartScreen Microsoft Edge' 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenEnabled' 1 'DWord' 'Blokir situs phishing di Edge'))
    $l.Add((& $reg 'SmartScreen Edge: aplikasi tak diinginkan' 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenPuaEnabled' 1 'DWord' 'Blokir unduhan PUA di Edge'))
    $l.Add((& $reg 'Typosquatting checker Edge' 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'TyposquattingCheckerEnabled' 1 'DWord' 'Peringatan saat salah ketik alamat situs populer'))
    $l.Add((& $reg 'Tampilkan ekstensi file' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt' 0 'DWord' 'Mencegah tipuan "dokumen.pdf.exe"'))
    $l.Add((& $reg 'Matikan AutoRun semua drive' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 'DWord' 'Mencegah malware USB berjalan otomatis'))
    $l.Add((& $reg 'WDigest tidak menyimpan password' 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0 'DWord' 'Password tidak tersimpan plaintext di memori'))
    foreach ($app in 'Word','Excel','PowerPoint') {
        $l.Add((& $reg "Blokir makro dari internet ($app)" "HKCU:\Software\Policies\Microsoft\Office\16.0\$app\Security" 'blockcontentexecutionfrominternet' 1 'DWord' 'Makro di dokumen unduhan/lampiran tidak bisa dijalankan'))
    }
    if ($Konf.perkuat.lsa_ppl) {
        $l.Add((& $reg 'LSA Protection (perlu restart)' 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL' 1 'DWord' 'Mempersulit dump kredensial LSASS'))
    }
    if ($Konf.perkuat.nonaktifkan_wsh) {
        $l.Add((& $reg 'Matikan Windows Script Host' 'HKCU:\Software\Microsoft\Windows Script Host\Settings' 'Enabled' 0 'DWord' 'File .js/.vbs lampiran phishing tidak bisa dijalankan'))
    }
    $l.Add([pscustomobject]@{ Jenis = 'TitikPulih'; Nama = 'Buat titik pemulihan sistem'; Keterangan = 'Cadangan untuk pemulihan bila terjadi insiden' })
    ,$l.ToArray()
}

function Get-NilaiSaatIni($Item, $Mp) {
    switch ($Item.Jenis) {
        'MpPref'   { if ($Mp) { $Mp.($Item.Properti) } }
        'Registry' { (Get-ItemProperty -LiteralPath $Item.Path -Name $Item.Properti -ErrorAction SilentlyContinue).($Item.Properti) }
        'ASR'      { if ($Mp) { [pscustomobject]@{ Ids = @($Mp.AttackSurfaceReductionRules_Ids); Aksi = @($Mp.AttackSurfaceReductionRules_Actions) } } }
        'Firewall' { @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled) }
        'SMB1'     { (Get-SmbServerConfiguration -ErrorAction SilentlyContinue).EnableSMB1Protocol }
        default    { $null }
    }
}

function Test-SudahSesuai($Item, $Saat) {
    switch ($Item.Jenis) {
        'MpPref'   { "$Saat" -eq "$($Item.Nilai)" -or ($Item.Nilai -is [bool] -and [bool]$Saat -eq $Item.Nilai -and $null -ne $Saat) }
        'Registry' { "$Saat" -eq "$($Item.Nilai)" }
        'Firewall' { -not ($Saat | Where-Object { -not $_.Enabled -or "$($_.Enabled)" -eq 'False' }) }
        'SMB1'     { $Saat -eq $false }
        default    { $false }
    }
}

function Invoke-Perkuat {
    <#
      Menerapkan penguatan. -WhatIf hanya menampilkan rencana. Cadangan nilai
      lama disimpan sebelum perubahan pertama.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param($Konf)
    if (-not (Test-Admin)) { Write-Warning 'Penguatan memerlukan hak Administrator. Jalankan ulang dari Terminal (Admin).'; return }
    $mp = Get-MpPreference -ErrorAction SilentlyContinue
    $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    $defenderUtama = $mpStatus -and $mpStatus.AMRunningMode -eq 'Normal'
    if (-not $defenderUtama) { Write-Warning 'Microsoft Defender bukan antivirus utama (ada AV pihak ketiga atau Defender mati). Pengaturan Defender dilewati; pastikan fitur setara aktif di AV Anda.' }

    $items = Get-DaftarPenguatan -Konf $Konf
    $cadangan = New-Object System.Collections.Generic.List[object]
    $laporan  = New-Object System.Collections.Generic.List[object]

    foreach ($it in $items) {
        if ($it.Jenis -in 'MpPref','ASR' -and -not $defenderUtama) { $laporan.Add([pscustomobject]@{ Item = $it.Nama; Status = 'Dilewati (Defender bukan AV utama)' }); continue }
        $saat = Get-NilaiSaatIni $it $mp
        if (Test-SudahSesuai $it $saat) { $laporan.Add([pscustomobject]@{ Item = $it.Nama; Status = 'Sudah sesuai' }); continue }
        if (-not $PSCmdlet.ShouldProcess($it.Nama, 'Terapkan')) { $laporan.Add([pscustomobject]@{ Item = $it.Nama; Status = 'Rencana' }); continue }
        $cadangan.Add([pscustomobject]@{ Jenis = $it.Jenis; Nama = $it.Nama; Path = $it.Path; Properti = $it.Properti; Tipe = $it.Tipe; NilaiLama = $saat; AdaSebelumnya = ($null -ne $saat) })
        try {
            switch ($it.Jenis) {
                'MpPref' {
                    $p = @{ $it.Properti = $it.Nilai; ErrorAction = 'Stop' }
                    Set-MpPreference @p
                    if ($it.Properti -eq 'EnableControlledFolderAccess' -and $Konf.perkuat.aplikasi_diizinkan_cfa) {
                        foreach ($a in $Konf.perkuat.aplikasi_diizinkan_cfa) { Add-MpPreference -ControlledFolderAccessAllowedApplications (Expand-Jalur $a) -ErrorAction SilentlyContinue }
                    }
                }
                'Registry' {
                    if (-not (Test-Path -LiteralPath $it.Path)) { New-Item -Path $it.Path -Force | Out-Null }
                    New-ItemProperty -LiteralPath $it.Path -Name $it.Properti -Value $it.Nilai -PropertyType $it.Tipe -Force -ErrorAction Stop | Out-Null
                }
                'ASR' {
                    $modeUtama = if ($Konf.perkuat.asr_mode -eq 'AuditMode') { 'AuditMode' } else { 'Enabled' }
                    foreach ($r in $script:AturanASR) {
                        $aksi = if ($r.Mode -eq 'Audit') { 'AuditMode' } else { $modeUtama }
                        Add-MpPreference -AttackSurfaceReductionRules_Ids $r.Id -AttackSurfaceReductionRules_Actions $aksi -ErrorAction Stop
                    }
                }
                'Firewall' { Set-NetFirewallProfile -All -Enabled True -ErrorAction Stop }
                'SMB1'     { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop }
                'TitikPulih' {
                    Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
                    Checkpoint-Computer -Description 'PelindungLaptop - sebelum/sesudah penguatan' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
                }
            }
            $laporan.Add([pscustomobject]@{ Item = $it.Nama; Status = 'Diterapkan' })
        } catch {
            $laporan.Add([pscustomobject]@{ Item = $it.Nama; Status = "Gagal: $($_.Exception.Message)" })
        }
    }
    if ($cadangan.Count) {
        $f = Join-Path (Join-Path (Get-DirData) 'cadangan') ("pengaturan-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $cadangan | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $f -Encoding UTF8
        Write-Host "Cadangan pengaturan lama: $f" -ForegroundColor DarkGray
        Write-LogJson -Nama 'tindakan' -Data ([pscustomobject]@{ Waktu = (Get-Date).ToString('o'); Aksi = 'Perkuat'; Target = 'Sistem'; Status = 'Selesai'; Detail = $f })
    }
    $laporan
}

function Restore-Pengaturan {
    <# Mengembalikan nilai dari file cadangan terbaru (atau -File tertentu). #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$File)
    if (-not $File) {
        $File = Get-ChildItem -LiteralPath (Join-Path (Get-DirData) 'cadangan') -Filter 'pengaturan-*.json' -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $File) { Write-Warning 'Tidak ada cadangan pengaturan.'; return }
    $hasil = foreach ($c in (Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json)) {
        if (-not $PSCmdlet.ShouldProcess($c.Nama, 'Kembalikan')) { continue }
        try {
            switch ($c.Jenis) {
                'MpPref' { $p = @{ $c.Properti = $c.NilaiLama; ErrorAction = 'Stop' }; Set-MpPreference @p }
                'Registry' {
                    if ($c.AdaSebelumnya) { Set-ItemProperty -LiteralPath $c.Path -Name $c.Properti -Value $c.NilaiLama -ErrorAction Stop }
                    else { Remove-ItemProperty -LiteralPath $c.Path -Name $c.Properti -ErrorAction SilentlyContinue }
                }
                'ASR' {
                    foreach ($r in $script:AturanASR) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $r.Id -ErrorAction SilentlyContinue }
                    $ids = @($c.NilaiLama.Ids); $ak = @($c.NilaiLama.Aksi)
                    for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i]) { Add-MpPreference -AttackSurfaceReductionRules_Ids $ids[$i] -AttackSurfaceReductionRules_Actions $ak[$i] -ErrorAction SilentlyContinue } }
                }
                'Firewall' { foreach ($p in $c.NilaiLama) { Set-NetFirewallProfile -Name $p.Name -Enabled $(if ("$($p.Enabled)" -in 'True','1') { 'True' } else { 'False' }) } }
                'SMB1'     { Set-SmbServerConfiguration -EnableSMB1Protocol ([bool]$c.NilaiLama) -Force }
                'TitikPulih' { }
            }
            [pscustomobject]@{ Item = $c.Nama; Status = 'Dikembalikan' }
        } catch { [pscustomobject]@{ Item = $c.Nama; Status = "Gagal: $($_.Exception.Message)" } }
    }
    $hasil
}
