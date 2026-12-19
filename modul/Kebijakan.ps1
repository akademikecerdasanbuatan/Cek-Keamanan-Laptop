# modul/Kebijakan.ps1 - mesin kebijakan respons dan eksekutor tindakan.
#
# Prinsip keselamatan:
#  - Keputusan (Get-KeputusanTindakan) adalah fungsi murni: peristiwa + mode -> daftar tindakan.
#  - Mode 'pantau' TIDAK PERNAH bertindak; hanya mencatat dan memberi notifikasi.
#  - Proses sistem yang sah (nama + lokasi Windows) tidak pernah dihentikan.
#  - Setiap tindakan dicatat di log 'tindakan' dan bisa dibatalkan
#    (karantina bisa dipulihkan, blokir bisa dibuka, isolasi bisa dicabut).
#  - Isolasi jaringan selalu memerlukan persetujuan manusia.

$script:AksiValid = @('Notifikasi','HentikanProses','Karantina','BlokirIP','BlokirDomain','AktifkanCFA','IsolasiJaringan','AnalisisAI')

function Get-AmbangOtomatis($Konf) {
    switch ($Konf.mode) {
        'agresif'  { [int]$Konf.ambang.otomatis_agresif }
        'seimbang' { [int]$Konf.ambang.otomatis_seimbang }
        default    { 999 }   # pantau: tidak pernah otomatis
    }
}

function Get-KeputusanTindakan {
    <#
      Fungsi murni. Masukan: objek peristiwa (New-Peristiwa) dan konfigurasi.
      Keluaran: array objek { Aksi; Target; Otomatis(bool); Alasan }.
      Otomatis=$false berarti tindakan hanya diusulkan (perlu persetujuan).
    #>
    param([Parameter(Mandatory)]$Peristiwa, [Parameter(Mandatory)]$Konf)
    $hasil = New-Object System.Collections.Generic.List[object]
    $skor = [int]$Peristiwa.Skor
    # Biner sistem/program terpasang (mis. powershell.exe, cmd.exe yang disalahgunakan) tidak dikarantina
    $bolehKarantina = $Peristiwa.Path -and $Peristiwa.Path -notmatch '(?i)^[A-Z]:\\(Windows|Program Files|Program Files \(x86\))\\'
    $ambang = Get-AmbangOtomatis $Konf
    $oto = ($skor -ge $ambang)

    if ($skor -ge [int]$Konf.ambang.peringatan) {
        $hasil.Add([pscustomobject]@{ Aksi = 'Notifikasi'; Target = $Peristiwa.Id; Otomatis = $true; Alasan = $Peristiwa.Judul })
    }
    if ($skor -lt [int]$Konf.ambang.peringatan) { return $hasil.ToArray() }

    switch ($Peristiwa.Jenis) {
        'Ransomware' {
            if ($Peristiwa.ProsesId -gt 0) { $hasil.Add([pscustomobject]@{ Aksi = 'HentikanProses'; Target = $Peristiwa.ProsesId; Otomatis = $oto; Alasan = 'Menghentikan proses yang diduga mengenkripsi/menghapus backup' }) }
            # Mengaktifkan Controlled Folder Access tidak merusak apa pun, jadi selalu otomatis kecuali mode pantau
            $hasil.Add([pscustomobject]@{ Aksi = 'AktifkanCFA'; Target = 'Defender'; Otomatis = ($Konf.mode -ne 'pantau'); Alasan = 'Mengunci folder dokumen dari penulisan oleh aplikasi tak dikenal' })
            if ($bolehKarantina -and $skor -ge 90) { $hasil.Add([pscustomobject]@{ Aksi = 'Karantina'; Target = $Peristiwa.Path; Otomatis = $oto; Alasan = 'Mengisolasi file program ransomware' }) }
            if ($skor -ge 95) { $hasil.Add([pscustomobject]@{ Aksi = 'IsolasiJaringan'; Target = 'SemuaProfil'; Otomatis = $false; Alasan = 'Mencegah penyebaran ke jaringan kantor dan eksfiltrasi data' }) }
        }
        { $_ -in 'Proses','Kredensial','Persistence' } {
            if ($Peristiwa.ProsesId -gt 0) { $hasil.Add([pscustomobject]@{ Aksi = 'HentikanProses'; Target = $Peristiwa.ProsesId; Otomatis = $oto; Alasan = 'Menghentikan proses berbahaya' }) }
            if ($bolehKarantina -and $Peristiwa.Path -match $script:PolaLokasiRawan) { $hasil.Add([pscustomobject]@{ Aksi = 'Karantina'; Target = $Peristiwa.Path; Otomatis = $oto; Alasan = 'File program berada di folder rawan' }) }
            if ($Peristiwa.Remote) { $hasil.Add([pscustomobject]@{ Aksi = 'BlokirIP'; Target = $Peristiwa.Remote; Otomatis = $oto; Alasan = 'Memutus kemungkinan server C2' }) }
        }
        'Scam' {
            # Tool remote access bisa sah; jangan dihentikan otomatis kecuali mode agresif dan skor sangat tinggi
            if ($Peristiwa.ProsesId -gt 0) { $hasil.Add([pscustomobject]@{ Aksi = 'HentikanProses'; Target = $Peristiwa.ProsesId; Otomatis = ($Konf.mode -eq 'agresif' -and $skor -ge 90); Alasan = 'Memutus sesi remote yang tidak Anda minta' }) }
        }
        { $_ -in 'Phishing','File' } {
            if ($bolehKarantina) { $hasil.Add([pscustomobject]@{ Aksi = 'Karantina'; Target = $Peristiwa.Path; Otomatis = $oto; Alasan = 'Memindahkan file phishing/berbahaya ke karantina' }) }
            if ($Peristiwa.Domain) {
                $otoDom = $oto -and [bool]$Konf.phishing.blokir_domain_otomatis
                $hasil.Add([pscustomobject]@{ Aksi = 'BlokirDomain'; Target = $Peristiwa.Domain; Otomatis = $otoDom; Alasan = 'Memblokir akses ke domain tiruan' })
            }
        }
        'Jaringan' {
            if ($Peristiwa.Remote) { $hasil.Add([pscustomobject]@{ Aksi = 'BlokirIP'; Target = $Peristiwa.Remote; Otomatis = $oto; Alasan = 'Memblokir koneksi mencurigakan' }) }
        }
    }
    if ($Konf.ai.aktif -and $skor -ge [int]$Konf.ai.analisis_otomatis_skor) {
        $hasil.Add([pscustomobject]@{ Aksi = 'AnalisisAI'; Target = $Peristiwa.Id; Otomatis = $true; Alasan = 'Investigasi lanjutan oleh agen AI' })
    }
    $hasil.ToArray()
}

# ------------------------------------------------------------------ Pengaman
function Test-ProsesDilindungi {
    param([int]$ProsesId, [string]$Nama, [string]$Path, $Konf)
    if ($ProsesId -le 4 -or $ProsesId -eq $PID) { return $true }
    if ($Nama -and $Konf.proses_dilindungi -contains $Nama) {
        # Hanya dilindungi bila berada di lokasi resmi Windows/Defender (bukan tiruan dari AppData)
        if (-not $Path) { return $true }
        if ($Path -match '(?i)^[A-Z]:\\(Windows\\(System32|SysWOW64|explorer\.exe|SystemApps)|ProgramData\\Microsoft\\Windows Defender\\Platform|Program Files\\Windows Defender)') { return $true }
    }
    $false
}

function Write-Tindakan($Aksi, $Target, $Status, $Detail, $IdPeristiwa) {
    Write-LogJson -Nama 'tindakan' -Data ([pscustomobject]@{
        Waktu = (Get-Date).ToString('o'); Aksi = $Aksi; Target = "$Target"; Status = $Status; Detail = $Detail; Peristiwa = $IdPeristiwa
    })
}

# ------------------------------------------------------------------ Eksekutor
function Stop-ProsesAman {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][int]$ProsesId, $Konf, [switch]$DenganAnak)
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$ProsesId" -ErrorAction SilentlyContinue
    if (-not $p) { return 'TidakDitemukan' }
    if (Test-ProsesDilindungi -ProsesId $ProsesId -Nama $p.Name -Path $p.ExecutablePath -Konf $Konf) { return 'Dilindungi' }
    if (-not $PSCmdlet.ShouldProcess("$($p.Name) (PID $ProsesId)", 'Hentikan proses')) { return 'Dilewati' }
    # Bekukan anak lebih dulu agar tidak muncul proses pengganti
    if ($DenganAnak) {
        Get-CimInstance Win32_Process -Filter "ParentProcessId=$ProsesId" -ErrorAction SilentlyContinue | ForEach-Object {
            if (-not (Test-ProsesDilindungi -ProsesId $_.ProcessId -Nama $_.Name -Path $_.ExecutablePath -Konf $Konf)) {
                Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
            }
        }
    }
    try { Stop-Process -Id $ProsesId -Force -ErrorAction Stop; 'Berhasil' } catch { "Gagal: $($_.Exception.Message)" }
}

function Add-BlokirIP {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$IP)
    $ipObj = $null
    if (-not [Net.IPAddress]::TryParse($IP, [ref]$ipObj)) { return 'IPTidakValid' }
    if ($IP -match '^(127\.|0\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|fe80)') { return 'IPLokalTidakDiblokir' }
    $nama = "PelindungLaptop-Blokir-$IP"
    if (Get-NetFirewallRule -DisplayName $nama -ErrorAction SilentlyContinue) { return 'SudahDiblokir' }
    if (-not $PSCmdlet.ShouldProcess($IP, 'Blokir IP di firewall')) { return 'Dilewati' }
    try {
        New-NetFirewallRule -DisplayName $nama -Group 'PelindungLaptop' -Direction Outbound -RemoteAddress $IP -Action Block -ErrorAction Stop | Out-Null
        New-NetFirewallRule -DisplayName "$nama-Masuk" -Group 'PelindungLaptop' -Direction Inbound -RemoteAddress $IP -Action Block -ErrorAction Stop | Out-Null
        'Berhasil'
    } catch { "Gagal: $($_.Exception.Message)" }
}

function Remove-BlokirIP([string]$IP) {
    $pola = if ($IP) { "PelindungLaptop-Blokir-$IP*" } else { 'PelindungLaptop-Blokir-*' }
    Get-NetFirewallRule -DisplayName $pola -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

$script:PenandaHosts = '# PelindungLaptop'
function Add-BlokirDomain {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Domain)
    if ($Domain -notmatch '^[a-z0-9.-]+\.[a-z0-9-]{2,}$') { return 'DomainTidakValid' }
    $f = "$env:SystemRoot\System32\drivers\etc\hosts"
    $isi = Get-Content -LiteralPath $f -ErrorAction SilentlyContinue
    if ($isi -match "^\s*0\.0\.0\.0\s+$([regex]::Escape($Domain))\s") { return 'SudahDiblokir' }
    if (-not $PSCmdlet.ShouldProcess($Domain, 'Blokir domain lewat file hosts')) { return 'Dilewati' }
    try {
        Add-Content -LiteralPath $f -Value "0.0.0.0 $Domain $script:PenandaHosts" -Encoding ASCII -ErrorAction Stop
        Clear-DnsClientCache -ErrorAction SilentlyContinue
        'Berhasil'
    } catch { "Gagal: $($_.Exception.Message)" }
}

function Remove-BlokirDomain([string]$Domain) {
    $f = "$env:SystemRoot\System32\drivers\etc\hosts"
    $isi = Get-Content -LiteralPath $f
    $baru = $isi | Where-Object { -not ($_ -match [regex]::Escape($script:PenandaHosts) -and (-not $Domain -or $_ -match "\s$([regex]::Escape($Domain))\s")) }
    Set-Content -LiteralPath $f -Value $baru -Encoding ASCII
    Clear-DnsClientCache -ErrorAction SilentlyContinue
}

function Enable-IsolasiJaringan {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    $cad = Join-Path (Join-Path (Get-DirData) 'cadangan') 'firewall-sebelum-isolasi.json'
    if (-not $PSCmdlet.ShouldProcess('Semua profil firewall', 'Isolasi jaringan (blokir semua lalu lintas keluar & masuk)')) { return 'Dilewati' }
    Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction |
        ConvertTo-Json | Set-Content -LiteralPath $cad -Encoding UTF8
    try {
        Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block -ErrorAction Stop
        # Aturan izin keluar yang ada tetap berlaku; nonaktifkan sementara agar isolasi efektif
        Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty Name | Set-Content -LiteralPath (Join-Path (Join-Path (Get-DirData) 'cadangan') 'aturan-keluar-dinonaktifkan.txt') -Encoding UTF8
        Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Disable-NetFirewallRule
        'Berhasil'
    } catch { "Gagal: $($_.Exception.Message)" }
}

function Disable-IsolasiJaringan {
    $dir = Join-Path (Get-DirData) 'cadangan'
    $cad = Join-Path $dir 'firewall-sebelum-isolasi.json'
    $aturan = Join-Path $dir 'aturan-keluar-dinonaktifkan.txt'
    if (Test-Path -LiteralPath $aturan) {
        Get-Content -LiteralPath $aturan | Where-Object { $_ } | ForEach-Object { Enable-NetFirewallRule -Name $_ -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $aturan
    }
    if (Test-Path -LiteralPath $cad) {
        foreach ($p in (Get-Content -LiteralPath $cad -Raw | ConvertFrom-Json)) {
            $in  = if ($p.DefaultInboundAction -is [int])  { @{2='Allow';4='Block'}[[int]$p.DefaultInboundAction] }  else { "$($p.DefaultInboundAction)" }
            $out = if ($p.DefaultOutboundAction -is [int]) { @{2='Allow';4='Block'}[[int]$p.DefaultOutboundAction] } else { "$($p.DefaultOutboundAction)" }
            if ($in -notin 'Allow','Block') { $in = 'Block' }
            if ($out -notin 'Allow','Block') { $out = 'Allow' }
            Set-NetFirewallProfile -Name $p.Name -DefaultInboundAction $in -DefaultOutboundAction $out
        }
        Remove-Item -LiteralPath $cad
    } else {
        Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Allow
    }
    'Berhasil'
}

function Invoke-Tindakan {
    <#
      Menjalankan satu tindakan hasil Get-KeputusanTindakan. Tindakan yang tidak
      otomatis hanya dijalankan bila -Setujui atau pengguna menjawab 'y' (mode -Interaktif).
    #>
    param([Parameter(Mandatory)]$Tindakan, [Parameter(Mandatory)]$Peristiwa, [Parameter(Mandatory)]$Konf,
          [switch]$Interaktif, [switch]$Setujui)
    $a = $Tindakan.Aksi
    if ($a -notin $script:AksiValid) { Write-Tindakan $a $Tindakan.Target 'AksiTidakDikenal' '' $Peristiwa.Id; return 'AksiTidakDikenal' }
    if ($Konf.mode -eq 'pantau' -and $a -notin 'Notifikasi','AnalisisAI') {
        Write-Tindakan $a $Tindakan.Target 'Diusulkan(ModePantau)' $Tindakan.Alasan $Peristiwa.Id; return 'Diusulkan'
    }
    $boleh = $Tindakan.Otomatis -or $Setujui
    if (-not $boleh -and $Interaktif) {
        $j = Read-Host "Usulan: $a -> $($Tindakan.Target) ($($Tindakan.Alasan)). Jalankan? [y/N]"
        $boleh = ($j -match '^(y|ya)$')
    }
    if ($a -eq 'IsolasiJaringan' -and -not $Setujui -and -not ($Interaktif -and $boleh)) { $boleh = $false }
    if (-not $boleh) { Write-Tindakan $a $Tindakan.Target 'Diusulkan' $Tindakan.Alasan $Peristiwa.Id; return 'Diusulkan' }

    $status = switch ($a) {
        'Notifikasi'      { Show-Notifikasi -Judul "$($Peristiwa.Jenis) (skor $($Peristiwa.Skor))" -Pesan $Peristiwa.Judul -Tingkat $(if ($Peristiwa.Skor -ge 80) { 'Error' } else { 'Warning' }); 'Berhasil' }
        'HentikanProses'  { Stop-ProsesAman -ProsesId ([int]$Tindakan.Target) -Konf $Konf -DenganAnak -Confirm:$false }
        'Karantina'       { $r = Move-KeKarantina -Path $Tindakan.Target -Alasan $Tindakan.Alasan -IdPeristiwa $Peristiwa.Id; if ($r.Status) { $r.Status } else { "$r" } }
        'BlokirIP'        { Add-BlokirIP -IP $Tindakan.Target -Confirm:$false }
        'BlokirDomain'    { Add-BlokirDomain -Domain $Tindakan.Target -Confirm:$false }
        'AktifkanCFA'     { try { Set-MpPreference -EnableControlledFolderAccess Enabled -ErrorAction Stop; 'Berhasil' } catch { "Gagal: $($_.Exception.Message)" } }
        'IsolasiJaringan' { Enable-IsolasiJaringan -Confirm:$false }
        'AnalisisAI'      { 'Dijadwalkan' }
    }
    Write-Tindakan $a $Tindakan.Target $status $Tindakan.Alasan $Peristiwa.Id
    $status
}
