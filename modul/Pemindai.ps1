# modul/Pemindai.ps1 - pemindaian mendalam: menggabungkan triage IoC, pemindaian
# Microsoft Defender, heuristik file (phishing, ekstensi ganda, LNK berbahaya,
# HTML smuggling), daftar hash blokir, dan analisis domain di DNS cache.

function Get-DaftarHashBlokir {
    $f = Join-Path $script:AkarAplikasi 'data/hash-blokir.txt'
    $h = @{}
    if (Test-Path -LiteralPath $f) {
        foreach ($b in Get-Content -LiteralPath $f -Encoding UTF8) {
            if ($b -match '^\s*([A-Fa-f0-9]{64})\b\s*(.*)$') { $h[$Matches[1].ToUpper()] = $Matches[2] }
        }
    }
    $h
}

function Get-MarkOfTheWeb([string]$Path) {
    <# Membaca Zone.Identifier: dari zona mana file berasal & URL unduhannya. #>
    if (-not $script:EsWindows) { return $null }
    $isi = Get-Content -LiteralPath $Path -Stream Zone.Identifier -ErrorAction SilentlyContinue
    if (-not $isi) { return $null }
    $o = [ordered]@{ ZoneId = $null; HostUrl = $null; ReferrerUrl = $null }
    foreach ($b in $isi) {
        if ($b -match '^ZoneId=(\d)') { $o.ZoneId = [int]$Matches[1] }
        elseif ($b -match '^HostUrl=(.+)$') { $o.HostUrl = $Matches[1].Trim() }
        elseif ($b -match '^ReferrerUrl=(.+)$') { $o.ReferrerUrl = $Matches[1].Trim() }
    }
    [pscustomobject]$o
}

function Get-TargetLnk([string]$Path) {
    if (-not $script:EsWindows) { return $null }
    try {
        $sh = New-Object -ComObject WScript.Shell
        $l = $sh.CreateShortcut($Path)
        [pscustomobject]@{ Target = $l.TargetPath; Argumen = $l.Arguments }
    } catch { $null }
}

function Get-InfoFile {
    <# Ringkasan forensik satu file, dipakai pemindai dan agen AI. #>
    param([Parameter(Mandatory)][string]$Path, [switch]$PindaiCepat)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return [pscustomobject]@{ Path = $Path; Ada = $false } }
    $f = Get-Item -LiteralPath $Path -Force
    $awal = if ($PindaiCepat) { [byte[]]@() } else { Read-AwalFile $f.FullName 65536 }
    $motw = Get-MarkOfTheWeb $f.FullName
    $ext = $f.Extension.TrimStart('.').ToLower()
    [pscustomobject]@{
        Path = $f.FullName; Ada = $true; Ukuran = $f.Length
        Dibuat = $f.CreationTime.ToString('s'); Diubah = $f.LastWriteTime.ToString('s')
        SHA256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        TandaTangan = if (-not $PindaiCepat -and $ext -in 'exe','dll','scr','msi','sys','ps1','cab','appx','msix') { Get-StatusTandaTangan $f.FullName } else { 'n/a' }
        Entropi = if ($PindaiCepat) { $null } else { Get-Entropi $awal }
        HeaderTidakCocok = if ($PindaiCepat) { $null } else { Test-TandaFileTidakCocok -Ekstensi $ext -Data $awal }
        ZonaAsal = if ($motw) { $motw.ZoneId } else { $null }
        UrlUnduhan = if ($motw) { $motw.HostUrl } else { $null }
        UrlPerujuk = if ($motw) { $motw.ReferrerUrl } else { $null }
        TargetLnk = if ($ext -eq 'lnk') { Get-TargetLnk $f.FullName } else { $null }
    }
}

function Get-PenilaianFile {
    <#
      Menilai satu file dan mengembalikan objek peristiwa (atau $null bila aman).
      Menggabungkan nama file, asal unduhan, isi HTML, target LNK, dan hash blokir.
    #>
    param([Parameter(Mandatory)][string]$Path, [hashtable]$HashBlokir = @{}, [hashtable]$Resmi = (Get-DaftarDomainResmi), [string]$PolaIoc = '(?!)', [switch]$PindaiCepat)
    $info = Get-InfoFile -Path $Path -PindaiCepat:$PindaiCepat
    if (-not $info.Ada) { return $null }
    $nama = Split-Path -Leaf $info.Path
    $ext = [IO.Path]::GetExtension($nama).TrimStart('.').ToLower()
    if ($PindaiCepat -and $info.ZonaAsal -ge 3 -and $ext -in 'exe','dll','scr','msi') {
        $info.TandaTangan = Get-StatusTandaTangan $info.Path
    }
    $dariInternet = $info.ZonaAsal -ge 3
    $n = Get-SkorNamaFile -Nama $nama -DariInternet $dariInternet -StatusTtd $info.TandaTangan
    $skor = $n.Skor; $al = New-Object System.Collections.Generic.List[string]; $al.AddRange([string[]]@($n.Alasan))
    $jenis = 'File'; $domain = $null; $mitre = New-Object System.Collections.Generic.List[string]

    if ($info.SHA256 -and $HashBlokir.ContainsKey($info.SHA256)) { $skor = 100; $al.Add("Hash ada di daftar blokir: $($HashBlokir[$info.SHA256])") }
    if ($info.UrlUnduhan) {
        $su = Get-SkorUrl -Url $info.UrlUnduhan -Resmi $Resmi
        if ($su.Skor -ge 40) { $skor += [int]($su.Skor / 2); $al.Add("Diunduh dari URL berisiko ($($su.Host)): $($su.Alasan -join '; ')"); $domain = $su.Host }
    }
    if ($ext -in 'html','htm','shtml','xhtml','svg','mht') {
        $isi = [Text.Encoding]::UTF8.GetString((Read-AwalFile $info.Path 524288))
        $h = Get-SkorHtmlLampiran -Isi $isi
        if ($h.Skor -gt 0) { $skor += $h.Skor; $al.AddRange([string[]]@($h.Alasan)); $jenis = 'Phishing'; $mitre.Add('T1566.001') }
        if ($h.Alasan -match 'smuggling') { $mitre.Add('T1027.006') }
        # Tujuan pengiriman formulir: domain tiruan merek/instansi memperkuat dugaan phishing
        $maksUrl = $null
        foreach ($mm in [regex]::Matches($isi, '(?i)(action\s*=\s*["'']?|fetch\s*\(\s*["''])(https?://[^"''\s>)]+)')) {
            $su = Get-SkorUrl -Url $mm.Groups[2].Value -Resmi $Resmi
            if (-not $maksUrl -or $su.Skor -gt $maksUrl.Skor) { $maksUrl = $su }
        }
        if ($maksUrl -and $maksUrl.Skor -ge 50) {
            $skor += [int]($maksUrl.Skor / 2); $domain = $maksUrl.Host
            $al.Add("Data dikirim ke domain mencurigakan $($maksUrl.Host): $($maksUrl.Alasan -join '; ')")
        }
    }
    if ($info.TargetLnk) {
        $cmd = "$($info.TargetLnk.Target) $($info.TargetLnk.Argumen)"
        if ($cmd -match '(?i)\\(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|curl)\.exe') { $skor += 45; $al.Add("Shortcut menjalankan interpreter: $cmd"); $mitre.Add('T1204.002') }
        if ($cmd -match $PolaIoc) { $skor += 30; $al.Add('Argumen shortcut cocok pola IoC') }
    }
    if ($n.Skor -ge 50) { $jenis = 'Phishing'; $mitre.Add('T1566') }
    if ($ext -eq 'apk') { $jenis = 'Scam' }
    if ($skor -le 0) { return $null }
    if ($PindaiCepat -and $info.TandaTangan -eq 'n/a' -and $ext -in 'exe','dll','scr','msi','sys','ps1','cab','appx','msix') {
        $info.TandaTangan = Get-StatusTandaTangan $info.Path
    }
    New-Peristiwa -Jenis $jenis -Skor $skor -Judul "File berisiko: $nama" -Alasan @($al) -Path $info.Path -Domain $domain -Mitre @($mitre | Select-Object -Unique) -Bukti @{
        SHA256 = $info.SHA256; TandaTangan = $info.TandaTangan; UrlUnduhan = $info.UrlUnduhan; ZonaAsal = $info.ZonaAsal
    }
}

function Get-DirRawan {
    @("$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop", "$env:USERPROFILE\Documents", "$env:LOCALAPPDATA\Temp", "$env:APPDATA",
      "$env:LOCALAPPDATA\Microsoft\Windows\INetCache\Content.Outlook", "$env:PUBLIC", "$env:ProgramData", "$env:SystemRoot\Temp") |
      Where-Object { $_ -and (Test-Path -LiteralPath $_) }
}

function Invoke-PindaiMendalam {
    param($Konf, [switch]$Penuh, [switch]$TanpaTriage, [switch]$TanpaDefender, [switch]$AI, [int]$HariFile = 30)
    $ts = Get-Date -Format 'yyyyMMdd-HHmmss'
    $out = Join-Path (Join-Path (Get-DirData) 'laporan') "pindai-$ts"
    New-Item -ItemType Directory -Path $out -Force | Out-Null
    $temuan = New-Object System.Collections.Generic.List[object]
    $ioc = Get-PolaIoc
    $resmi = Get-DaftarDomainResmi
    $hb = Get-DaftarHashBlokir

    # 1. Triage IoC & postur (skrip asli, read-only)
    if (-not $TanpaTriage) {
        Write-Host '[1/5] Triage indikator kompromi & postur keamanan...' -ForegroundColor Cyan
        $tri = Join-Path $script:AkarAplikasi 'Cek-Keamanan-Laptop.ps1'
        & $tri -OutRoot $out -TanpaZip | Out-Null
        $csv = Get-ChildItem -LiteralPath $out -Recurse -Filter '00_TEMUAN.csv' | Select-Object -First 1
        if ($csv) {
            $petaSkor = @{ High = 80; Medium = 55; Low = 30; Info = 0 }
            foreach ($r in (Import-Csv -LiteralPath $csv.FullName)) {
                if ($petaSkor[$r.Severity] -gt 0) {
                    $temuan.Add((New-Peristiwa -Jenis 'Konfigurasi' -Skor $petaSkor[$r.Severity] -Judul "[$($r.Area)] $($r.Detail)" -Alasan @("Triage: $($r.Severity)")))
                }
            }
        }
    }

    # 2. Microsoft Defender
    if (-not $TanpaDefender -and $script:EsWindows) {
        Write-Host '[2/5] Memperbarui signature & memindai dengan Microsoft Defender...' -ForegroundColor Cyan
        $mulai = Get-Date
        try { Update-MpSignature -ErrorAction Stop } catch { Write-Warning "Update signature gagal: $($_.Exception.Message)" }
        try {
            if ($Penuh) { Start-MpScan -ScanType FullScan -ErrorAction Stop }
            else {
                Start-MpScan -ScanType QuickScan -ErrorAction Stop
                foreach ($d in (Get-DirRawan)) { Start-MpScan -ScanType CustomScan -ScanPath $d -ErrorAction SilentlyContinue }
            }
        } catch { Write-Warning "Pemindaian Defender gagal: $($_.Exception.Message)" }
        $katalog = @{}; Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $katalog[$_.ThreatID] = $_ }
        Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $mulai.AddMinutes(-1) -or $_.InitialDetectionTime -ge (Get-Date).AddDays(-7) } | ForEach-Object {
            $t = $katalog[$_.ThreatID]
            $temuan.Add((New-Peristiwa -Jenis 'File' -Skor 90 -Judul "Defender mendeteksi: $($t.ThreatName)" -Alasan @("Status: $($_.ThreatStatusID); Tindakan: $($_.CleaningActionID)") -Path (($_.Resources | Select-Object -First 1) -replace '^file:_', '')))
        }
    }

    # 3. Heuristik file
    Write-Host '[3/5] Analisis heuristik file (phishing, ekstensi ganda, LNK, HTML, APK, hash blokir)...' -ForegroundColor Cyan
    $pola = '*.exe','*.dll','*.scr','*.com','*.pif','*.ps1','*.vbs','*.vbe','*.js','*.jse','*.wsf','*.hta','*.bat','*.cmd','*.lnk','*.iso','*.img','*.vhd','*.vhdx',
            '*.msi','*.one','*.chm','*.html','*.htm','*.shtml','*.svg','*.apk','*.url','*.xll','*.cpl'
    $batas = (Get-Date).AddDays(-$HariFile)
    $file = foreach ($d in (Get-DirRawan)) {
        Get-ChildItem -LiteralPath $d -Include $pola -Recurse -File -Force -Depth 4 -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $batas -or $_.CreationTime -ge $batas }
    }
    $file = @($file | Sort-Object LastWriteTime -Descending | Select-Object -First 2000)
    $i = 0
    foreach ($f in $file) {
        $i++; if ($i % 100 -eq 0) { Write-Host "      ... $i / $($file.Count)" -ForegroundColor DarkGray }
        $p = Get-PenilaianFile -Path $f.FullName -HashBlokir $hb -Resmi $resmi -PolaIoc $ioc -PindaiCepat
        if ($p -and $p.Skor -ge 30) { $temuan.Add($p) }
    }

    # 4. Domain di DNS cache & file hosts
    Write-Host '[4/5] Analisis domain (DNS cache & hosts) terhadap peniruan merek/instansi...' -ForegroundColor Cyan
    if ($script:EsWindows) {
        $dom = Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Entry -Unique
        foreach ($d in $dom) {
            $s = Get-SkorDomain -Domain $d -Resmi $resmi
            if ($s.Skor -ge 50) { $temuan.Add((New-Peristiwa -Jenis 'Phishing' -Skor $s.Skor -Judul "Laptop pernah mengakses domain mencurigakan: $d" -Alasan $s.Alasan -Domain $d -Mitre @('T1566.002'))) }
        }
        Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*\d' -and $_ -notmatch 'PelindungLaptop' } | ForEach-Object {
            $kol = ($_ -split '\s+') | Where-Object { $_ }
            if ($kol.Count -ge 2 -and $kol[0] -notmatch '^(127\.0\.0\.1|0\.0\.0\.0|::1)$') {
                $s = Get-SkorDomain -Domain $kol[1] -Resmi $resmi
                $skorH = if ($s.Merek) { 85 } else { 50 }
                $temuan.Add((New-Peristiwa -Jenis 'Phishing' -Skor $skorH -Judul "File hosts mengalihkan $($kol[1]) ke $($kol[0])" -Alasan @('Pengalihan DNS lokal (pharming)') -Domain $kol[1] -Mitre @('T1565.001')))
            }
        }
    }

    # 5. Ringkasan
    Write-Host '[5/5] Menyusun laporan...' -ForegroundColor Cyan
    $urut = @($temuan | Sort-Object Skor -Descending)
    $urut | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'temuan.json') -Encoding UTF8
    foreach ($t in $urut) { Write-LogJson -Nama 'peristiwa' -Data $t }
    $tinggi = @($urut | Where-Object Skor -ge 80).Count
    $sedang = @($urut | Where-Object { $_.Skor -ge 50 -and $_.Skor -lt 80 }).Count
    $vonis = if ($tinggi) { 'PERLU TINDAK LANJUT' } elseif ($sedang) { 'WASPADA' } else { 'TIDAK DITEMUKAN ANCAMAN pada cakupan pemindaian' }
    $teks = @(
        '=====================================================================',
        ' LAPORAN PINDAI MENDALAM - PELINDUNG LAPTOP',
        '=====================================================================',
        "Waktu     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
        "Status    : $vonis   (tinggi: $tinggi, sedang: $sedang, total: $($urut.Count))",
        '',
        ($urut | ForEach-Object { "[{0,3}] {1,-11} {2}`r`n      - {3}" -f $_.Skor, $_.Jenis, $_.Judul, (($_.Alasan | Select-Object -First 4) -join "`r`n      - ") })
    ) -join "`r`n"
    $teks | Set-Content -LiteralPath (Join-Path $out 'LAPORAN.txt') -Encoding UTF8
    Write-Host ''; Write-Host $teks
    Write-Host ''; Write-Host "Laporan lengkap: $out" -ForegroundColor Green

    if ($AI) {
        $penting = @($urut | Where-Object Skor -ge 50 | Select-Object -First 25)
        if ($penting.Count) {
            Write-Host 'Meminta agen AI menganalisis temuan...' -ForegroundColor Cyan
            $hasil = Invoke-AgenInvestigasi -Konf $Konf -Tugas 'Analisis hasil pindai mendalam berikut. Prioritaskan, korelasikan, investigasi temuan tertinggi dengan alat yang tersedia, lalu beri vonis dan langkah respons.' -Konteks $penting -Interaktif
            $hasil | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'analisis-ai.json') -Encoding UTF8
        }
    }
    [pscustomobject]@{ Folder = $out; Temuan = $urut; Status = $vonis }
}
