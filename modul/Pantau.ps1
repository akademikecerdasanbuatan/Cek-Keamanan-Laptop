# modul/Pantau.ps1 - mesin proteksi real-time.
#
# Sensor:
#  1. Penjaga ransomware : FileSystemWatcher pada folder dokumen + file umpan (canary),
#                          deteksi lonjakan perubahan, entropi tinggi & header rusak,
#                          rename berekstensi aneh, catatan tebusan; atribusi ke proses
#                          dengan lonjakan I/O tulis tertinggi.
#  2. Penjaga proses     : setiap proses baru dinilai (LOLBin, makro Office, ClickFix,
#                          hapus shadow copy, dump LSASS, remote tool penipuan).
#  3. Penjaga unduhan    : file baru di Downloads/Desktop/lampiran Outlook dinilai
#                          (phishing HTML, ekstensi ganda, LNK/ISO, APK, hash blokir).
#  4. Penjaga DNS        : domain baru di DNS cache dinilai terhadap peniruan merek/instansi.
#  5. Penjaga jaringan   : program tak bertanda tangan dari folder rawan yang terhubung ke internet.
# Semua peristiwa -> Get-KeputusanTindakan -> Invoke-Tindakan (sesuai mode).

$script:NamaUmpan = @('!!!_Arsip_Penting_JANGAN_DIUBAH.docx', '~~~_Daftar_Rekening_2024.xlsx')

function New-FileUmpan {
    <# Membuat file umpan (canary) di setiap folder dipantau. Mengembalikan hashtable path -> SHA256. #>
    param([string[]]$Folder, [bool]$Sembunyikan = $true)
    $h = @{}
    foreach ($d in $Folder) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        foreach ($n in $script:NamaUmpan) {
            $p = Join-Path $d $n
            if (-not (Test-Path -LiteralPath $p)) {
                $isi = "File umpan Pelindung Laptop. Jangan diubah, dipindah, atau dihapus.`r`n" +
                       "Bila file ini berubah, Pelindung Laptop menganggap ada ransomware yang mengenkripsi folder ini.`r`n" +
                       ([guid]::NewGuid().ToString() * 64)
                [IO.File]::WriteAllText($p, $isi, [Text.Encoding]::UTF8)
                if ($Sembunyikan -and $script:EsWindows) { (Get-Item -LiteralPath $p -Force).Attributes = 'Hidden' }
            }
            $h[(Get-Item -LiteralPath $p -Force).FullName] = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
        }
    }
    $h
}

function Get-SnapshotIO {
    $h = @{}
    Get-CimInstance Win32_Process -Property ProcessId, Name, ExecutablePath, WriteTransferCount -ErrorAction SilentlyContinue | ForEach-Object {
        $h[[int]$_.ProcessId] = [pscustomobject]@{ Nama = $_.Name; Path = $_.ExecutablePath; Tulis = [uint64]$_.WriteTransferCount }
    }
    $h
}

function Get-TersangkaPenulis {
    <# Proses dengan pertambahan byte tulis terbesar antara dua snapshot (bukan proses dilindungi). #>
    param([hashtable]$Sebelum, [hashtable]$Sesudah, $Konf, [int]$Ambil = 3)
    @($Sesudah.Keys | ForEach-Object {
        $s = $Sesudah[$_]; $b = $Sebelum[$_]
        $delta = if ($b) { [double]$s.Tulis - [double]$b.Tulis } else { [double]$s.Tulis }
        [pscustomobject]@{ PID = $_; Nama = $s.Nama; Path = $s.Path; Delta = $delta }
    } | Where-Object { $_.Delta -gt 1MB -and -not (Test-ProsesDilindungi -ProsesId $_.PID -Nama $_.Nama -Path $_.Path -Konf $Konf) } |
        Sort-Object Delta -Descending | Select-Object -First $Ambil)
}

function Measure-LonjakanFile {
    <#
      Fungsi murni untuk menilai sekumpulan peristiwa file dalam satu jendela waktu.
      $Kejadian: objek { Tipe; Path; Lama }. $Sampel: objek { Path; Entropi; HeaderTidakCocok }.
      Mengembalikan { Skor; Alasan[] }.
    #>
    param([object[]]$Kejadian, [object[]]$Sampel = @(), [int]$Ambang = 40, [double]$EntropiTinggi = 7.5)
    $al = New-Object System.Collections.Generic.List[string]
    $jml = @($Kejadian).Count
    if ($jml -eq 0) { return [pscustomobject]@{ Skor = 0; Alasan = @() } }
    $rename = @($Kejadian | Where-Object { $_.Tipe -eq 'Renamed' })
    $extTambahan = @($rename | Where-Object { $_.Lama -and $_.Path.StartsWith($_.Lama + '.') -or (Test-EkstensiRansomware $_.Path) })
    $catatan = @($Kejadian | Where-Object { $_.Tipe -eq 'Created' -and (Test-NamaCatatanTebusan (Split-Path -Leaf $_.Path)) })
    $rusak = @($Sampel | Where-Object { $_.HeaderTidakCocok -and $_.Entropi -ge $EntropiTinggi })
    $acak = @($Sampel | Where-Object { $_.Entropi -ge 7.9 })
    $skor = 0
    if ($rusak.Count -ge 3) { $skor = [Math]::Max($skor, 90); $al.Add("$($rusak.Count) file dokumen/gambar kini berisi data acak (header rusak, entropi tinggi)") }
    elseif ($rusak.Count -ge 1 -and $jml -ge $Ambang) { $skor = [Math]::Max($skor, 75); $al.Add("$($rusak.Count) file berubah menjadi data acak di tengah lonjakan perubahan") }
    if ($extTambahan.Count -ge 10) { $skor = [Math]::Max($skor, 85); $al.Add("$($extTambahan.Count) file diganti nama dengan ekstensi tambahan/ekstensi ransomware") }
    elseif ($extTambahan.Count -ge 3) { $skor = [Math]::Max($skor, 60); $al.Add("$($extTambahan.Count) file diganti nama dengan ekstensi tambahan") }
    if ($catatan.Count -ge 1) { $skor = if ($skor -gt 0) { [Math]::Max($skor, 70) + 15 } else { 70 }; $al.Add("Muncul file mirip catatan tebusan: $((($catatan | Select-Object -First 3).Path | Split-Path -Leaf) -join ', ')") }
    if ($skor -ge 60 -and $rusak.Count -ge 1 -and $extTambahan.Count -ge 3) { $skor += 10 }
    if ($skor -eq 0 -and $jml -ge ($Ambang * 3) -and $acak.Count -ge 2) { $skor = 55; $al.Add("Lonjakan $jml perubahan file dengan isi berentropi tinggi (bisa backup/kompresi sah)") }
    if ($al.Count) { $al.Add("Total $jml perubahan file di jendela pengamatan") }
    [pscustomobject]@{ Skor = [Math]::Min(100, $skor); Alasan = @($al) }
}

function Start-AnalisisLatar([string]$IdPeristiwa) {
    <# Menjalankan agen AI di proses terpisah agar pemantauan tidak tertahan. #>
    $exe = (Get-Process -Id $PID).Path
    $skrip = Join-Path $script:AkarAplikasi 'PelindungLaptop.ps1'
    Start-Process -FilePath $exe -WindowStyle Hidden -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$skrip`"", 'analisis', '-IdPeristiwa', $IdPeristiwa) | Out-Null
}

function Start-Pantau {
    param($Konf, [switch]$Interaktif, [int]$DurasiDetik = 0)
    if (-not $script:EsWindows) { throw 'Pemantauan real-time hanya berjalan di Windows.' }
    $admin = Test-Admin
    $antrian = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
    $sumberId = New-Object System.Collections.Generic.List[string]
    $watcher = New-Object System.Collections.Generic.List[object]
    $ioc = Get-PolaIoc; $resmi = Get-DaftarDomainResmi; $hb = Get-DaftarHashBlokir

    Write-Host ''
    Write-Host '=== Pelindung Laptop: proteksi real-time aktif ===' -ForegroundColor Green
    Write-Host "Mode   : $($Konf.mode)  (pantau = hanya peringatan, seimbang = tindakan otomatis pada ancaman pasti, agresif = lebih cepat bertindak)"
    Write-Host "Admin  : $admin"
    Write-Host "AI     : $(if ($Konf.ai.aktif) { "aktif ($($Konf.ai.model))" } else { 'nonaktif' })"
    Write-Host 'Tekan Ctrl+C untuk berhenti.' -ForegroundColor DarkGray

    $aksiFS = {
        $a = $EventArgs
        $lama = if ($a -is [IO.RenamedEventArgs]) { $a.OldFullPath } else { $null }
        $Event.MessageData.Enqueue([pscustomobject]@{ Sumber = $Event.SourceIdentifier.Split('|')[0]; Tipe = "$($a.ChangeType)"; Path = $a.FullPath; Lama = $lama; Waktu = [DateTime]::UtcNow })
    }
    $buatWatcher = {
        param($Folder, $Label, [string[]]$Peristiwa)
        $w = New-Object IO.FileSystemWatcher $Folder
        $w.IncludeSubdirectories = $true
        $w.InternalBufferSize = 65536
        $w.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite, Size'
        foreach ($ev in $Peristiwa) {
            $sid = "$Label|$ev|$([guid]::NewGuid().ToString('N').Substring(0,6))"
            Register-ObjectEvent -InputObject $w -EventName $ev -SourceIdentifier $sid -MessageData $antrian -Action $aksiFS | Out-Null
            $sumberId.Add($sid)
        }
        $w.EnableRaisingEvents = $true
        $watcher.Add($w)
    }

    $folderRw = @($Konf.ransomware.folder_dipantau | ForEach-Object { Expand-Jalur $_ } | Where-Object { Test-Path -LiteralPath $_ })
    $folderDl = @($Konf.phishing.folder_unduhan | ForEach-Object { Expand-Jalur $_ } | Where-Object { Test-Path -LiteralPath $_ })
    $umpan = @{}
    if ($Konf.ransomware.buat_umpan) { $umpan = New-FileUmpan -Folder $folderRw -Sembunyikan ([bool]$Konf.ransomware.sembunyikan_umpan) }
    foreach ($d in $folderRw) { & $buatWatcher $d 'RW' @('Changed', 'Created', 'Deleted', 'Renamed') }
    foreach ($d in $folderDl) { & $buatWatcher $d 'DL' @('Created', 'Renamed') }
    Write-Host "Ransomware: $($folderRw.Count) folder dipantau, $($umpan.Count) file umpan" -ForegroundColor DarkGray
    Write-Host "Unduhan   : $($folderDl.Count) folder dipantau" -ForegroundColor DarkGray

    try {
        $sid = 'PROC|' + [guid]::NewGuid().ToString('N').Substring(0, 6)
        Register-CimIndicationEvent -Query "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'" -SourceIdentifier $sid -MessageData $antrian -Action {
            $ti = $Event.SourceEventArgs.NewEvent.TargetInstance
            $Event.MessageData.Enqueue([pscustomobject]@{ Sumber = 'PROC'; PID = [int]$ti.ProcessId; Nama = $ti.Name; Path = $ti.ExecutablePath; CL = $ti.CommandLine; PPID = [int]$ti.ParentProcessId; Waktu = [DateTime]::UtcNow })
        } -ErrorAction Stop | Out-Null
        $sumberId.Add($sid)
        Write-Host 'Proses    : pemantauan proses baru aktif' -ForegroundColor DarkGray
    } catch { Write-Warning "Pemantauan proses tidak aktif: $($_.Exception.Message)" }

    $jendela = New-Object System.Collections.Generic.List[object]
    $tundaUnduh = @{}
    $dedup = @{}
    $domainDilihat = New-Object 'System.Collections.Generic.HashSet[string]'
    $koneksiDilihat = New-Object 'System.Collections.Generic.HashSet[string]'
    $ioLama = Get-SnapshotIO; $waktuIo = Get-Date
    $waktuDns = (Get-Date).AddSeconds(-999); $waktuNet = Get-Date; $waktuStatus = (Get-Date).AddMinutes(-5)
    $waktuEvalRw = Get-Date
    $mulai = Get-Date; $jumlahPeristiwa = 0
    $dirSendiri = (Get-DirData)

    $proses = {
        param($Ps)
        $kunci = "$($Ps.Jenis)|$($Ps.Judul)|$($Ps.ProsesId)"
        if ($dedup.ContainsKey($kunci) -and ((Get-Date) - $dedup[$kunci]).TotalSeconds -lt 120) { return }
        $dedup[$kunci] = Get-Date
        $script:jumlahPeristiwaPantau++
        Write-LogJson -Nama 'peristiwa' -Data $Ps
        Write-Host ("[{0}] skor {1,3} {2}: {3}" -f (Get-Date -Format 'HH:mm:ss'), $Ps.Skor, $Ps.Jenis, $Ps.Judul) -ForegroundColor $(if ($Ps.Skor -ge 80) { 'Red' } elseif ($Ps.Skor -ge 50) { 'Yellow' } else { 'DarkGray' })
        foreach ($a in $Ps.Alasan) { Write-Host "         - $a" -ForegroundColor DarkGray }
        foreach ($t in (Get-KeputusanTindakan -Peristiwa $Ps -Konf $Konf)) {
            if ($t.Aksi -eq 'AnalisisAI') { Start-AnalisisLatar $Ps.Id; continue }
            $st = Invoke-Tindakan -Tindakan $t -Peristiwa $Ps -Konf $Konf -Interaktif:$Interaktif
            if ($t.Aksi -ne 'Notifikasi') { Write-Host "         > $($t.Aksi) $($t.Target): $st" -ForegroundColor Cyan }
        }
    }
    $script:jumlahPeristiwaPantau = 0

    try {
        while ($true) {
            if ($DurasiDetik -gt 0 -and ((Get-Date) - $mulai).TotalSeconds -ge $DurasiDetik) { break }
            $item = $null
            while ($antrian.TryDequeue([ref]$item)) {
                switch ($item.Sumber) {
                    'RW' {
                        if ($item.Path.StartsWith($dirSendiri, [StringComparison]::OrdinalIgnoreCase)) { break }
                        $jendela.Add($item)
                        $umpanKena = $umpan.ContainsKey($item.Path) -or ($item.Lama -and $umpan.ContainsKey($item.Lama))
                        if ($umpanKena) {
                            $pu = if ($umpan.ContainsKey($item.Path)) { $item.Path } else { $item.Lama }
                            $utuh = (Test-Path -LiteralPath $pu) -and ((Get-FileHash -LiteralPath $pu -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash -eq $umpan[$pu])
                            if (-not $utuh) {
                                $ioBaru = Get-SnapshotIO
                                $ters = @(Get-TersangkaPenulis -Sebelum $ioLama -Sesudah $ioBaru -Konf $Konf -Ambil 1)
                                $t0 = $ters | Select-Object -First 1
                                $ps = New-Peristiwa -Jenis 'Ransomware' -Skor 95 -Judul "File umpan anti-ransomware diubah/dihapus: $(Split-Path -Leaf $pu)" `
                                      -Alasan @("Peristiwa: $($item.Tipe)", $(if ($t0) { "Tersangka: $($t0.Nama) (PID $($t0.PID)) menulis $([int]($t0.Delta/1MB)) MB" } else { 'Proses penulis belum teridentifikasi' })) `
                                      -ProsesId $(if ($t0) { $t0.PID } else { 0 }) -Path $(if ($t0) { $t0.Path } else { $null }) -Mitre @('T1486') -Bukti @{ Umpan = $pu; Tersangka = $ters }
                                & $proses $ps
                                if (-not (Test-Path -LiteralPath $pu)) { $umpan.Remove($pu) }
                            }
                        }
                    }
                    'DL' { $tundaUnduh[$item.Path] = Get-Date }
                    'PROC' {
                        if ($item.PID -eq $PID -or (Test-ProsesSendiri -CommandLine $item.CL -Path $item.Path)) { break }
                        $induk = (Get-Process -Id $item.PPID -ErrorAction SilentlyContinue).ProcessName
                        if ($induk) { $induk = "$induk.exe" }
                        $ttd = if ($item.Path) { Get-StatusTandaTangan $item.Path } else { 'Unknown' }
                        $s = Get-SkorProses -Nama $item.Nama -Path $item.Path -CommandLine $item.CL -NamaInduk $induk -StatusTtd $ttd -PolaIoc $ioc
                        if ($s.Skor -ge [int]$Konf.ambang.peringatan) {
                            $cl = "$($item.CL)"; if ($cl.Length -gt 400) { $cl = $cl.Substring(0, 400) + '...' }
                            & $proses (New-Peristiwa -Jenis $s.Jenis -Skor $s.Skor -Judul "Proses mencurigakan: $($item.Nama) (PID $($item.PID)) induk=$induk" -Alasan $s.Alasan `
                                       -ProsesId $item.PID -Path $item.Path -Mitre $s.Mitre -Bukti @{ CommandLine = $cl; TandaTangan = $ttd; PPID = $item.PPID })
                        }
                    }
                }
            }

            $kini = Get-Date
            # --- Evaluasi lonjakan perubahan file (ransomware) setiap 2 detik
            if (($kini - $waktuEvalRw).TotalSeconds -ge 2) {
                $waktuEvalRw = $kini
                $batas = [DateTime]::UtcNow.AddSeconds(-[int]$Konf.ransomware.jendela_detik)
                $jendela.RemoveAll([Predicate[object]] { param($x) $x.Waktu -lt $batas }) | Out-Null
                $ambang = [int]$Konf.ransomware.ambang_perubahan
                $perluCek = ($jendela.Count -ge $ambang) -or @($jendela | Where-Object { $_.Tipe -eq 'Created' -and (Test-NamaCatatanTebusan (Split-Path -Leaf $_.Path)) }).Count
                if ($perluCek) {
                    $sampel = @($jendela | Where-Object { $_.Tipe -in 'Changed', 'Renamed', 'Created' } | Select-Object -ExpandProperty Path -Unique |
                                Select-Object -Last 8 | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | ForEach-Object {
                                    $b = Read-AwalFile $_ 65536
                                    $asli = $_ -replace '\.[^.\\]{1,12}$', ''   # bila ekstensi ditambahkan, cek ekstensi aslinya
                                    $ext = [IO.Path]::GetExtension($_); $extAsli = [IO.Path]::GetExtension($asli)
                                    [pscustomobject]@{ Path = $_; Entropi = Get-Entropi $b; HeaderTidakCocok = ((Test-TandaFileTidakCocok $ext $b) -or ($extAsli -and (Test-TandaFileTidakCocok $extAsli $b))) }
                                })
                    $m = Measure-LonjakanFile -Kejadian $jendela.ToArray() -Sampel $sampel -Ambang $ambang -EntropiTinggi ([double]$Konf.ransomware.entropi_tinggi)
                    if ($m.Skor -ge 50) {
                        $ioBaru = Get-SnapshotIO
                        $ters = @(Get-TersangkaPenulis -Sebelum $ioLama -Sesudah $ioBaru -Konf $Konf)
                        $t0 = $ters | Select-Object -First 1
                        $al = @($m.Alasan) + $(if ($t0) { "Tersangka penulis terbesar: $($t0.Nama) (PID $($t0.PID)) $([int]($t0.Delta/1MB)) MB, $(Get-StatusTandaTangan $t0.Path)" } else { 'Proses penulis belum teridentifikasi' })
                        & $proses (New-Peristiwa -Jenis 'Ransomware' -Skor $m.Skor -Judul 'Pola enkripsi massal file (perilaku ransomware)' -Alasan $al `
                                   -ProsesId $(if ($t0) { $t0.PID } else { 0 }) -Path $(if ($t0) { $t0.Path } else { $null }) -Mitre @('T1486') -Bukti @{ Sampel = $sampel; Tersangka = $ters })
                        $jendela.Clear()
                    }
                }
            }
            # --- Snapshot I/O tiap 5 detik sebagai pembanding atribusi
            if (($kini - $waktuIo).TotalSeconds -ge 5) { $ioLama = Get-SnapshotIO; $waktuIo = $kini }

            # --- Unduhan: nilai setelah file stabil 3 detik
            foreach ($p in @($tundaUnduh.Keys)) {
                if (($kini - $tundaUnduh[$p]).TotalSeconds -lt 3) { continue }
                $tundaUnduh.Remove($p)
                if ($p -match '(?i)\.(crdownload|part|partial|tmp|download)$' -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
                if ($umpan.ContainsKey($p)) { continue }
                $nilai = Get-PenilaianFile -Path $p -HashBlokir $hb -Resmi $resmi -PolaIoc $ioc
                if ($nilai -and $nilai.Skor -ge [int]$Konf.ambang.peringatan) { & $proses $nilai }
            }

            # --- DNS cache
            if (($kini - $waktuDns).TotalSeconds -ge [int]$Konf.phishing.interval_dns_detik) {
                $waktuDns = $kini
                foreach ($d in (Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Entry -Unique)) {
                    if (-not $domainDilihat.Add($d)) { continue }
                    $s = Get-SkorDomain -Domain $d -Resmi $resmi
                    if ($s.Skor -ge [int]$Konf.ambang.peringatan) {
                        & $proses (New-Peristiwa -Jenis 'Phishing' -Skor $s.Skor -Judul "Akses ke domain mencurigakan: $d" -Alasan $s.Alasan -Domain $d -Mitre @('T1566.002'))
                    }
                }
            }

            # --- Koneksi jaringan dari program tak bertanda tangan di folder rawan
            if (($kini - $waktuNet).TotalSeconds -ge 20) {
                $waktuNet = $kini
                foreach ($c in (Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
                    if ($c.RemoteAddress -match '^(127\.|0\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1|fe80)') { continue }
                    $k = "$($c.OwningProcess)|$($c.RemoteAddress)"
                    if (-not $koneksiDilihat.Add($k)) { continue }
                    $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
                    $path = $p.Path
                    if (-not $path -or $path -notmatch $script:PolaLokasiRawan) { continue }
                    $ttd = Get-StatusTandaTangan $path
                    if ($ttd -like 'Valid*') { continue }
                    & $proses (New-Peristiwa -Jenis 'Jaringan' -Skor 65 -Judul "Program tak bertanda tangan dari folder rawan terhubung ke internet: $($p.ProcessName) -> $($c.RemoteAddress):$($c.RemotePort)" `
                               -Alasan @("Lokasi: $path", "Tanda tangan: $ttd") -ProsesId $c.OwningProcess -Path $path -Remote $c.RemoteAddress -Mitre @('T1071'))
                }
            }

            if (($kini - $waktuStatus).TotalSeconds -ge 60) {
                $waktuStatus = $kini
                [pscustomobject]@{ PID = $PID; Mulai = $mulai.ToString('o'); Terakhir = $kini.ToString('o'); Mode = $Konf.mode; Peristiwa = $script:jumlahPeristiwaPantau; Umpan = $umpan.Count; FolderRansomware = $folderRw; FolderUnduhan = $folderDl } |
                    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dirSendiri 'status-pantau.json') -Encoding UTF8
            }
            Start-Sleep -Milliseconds 500
        }
    } finally {
        foreach ($s in $sumberId) { Unregister-Event -SourceIdentifier $s -ErrorAction SilentlyContinue; Remove-Job -Name $s -Force -ErrorAction SilentlyContinue }
        foreach ($w in $watcher) { $w.EnableRaisingEvents = $false; $w.Dispose() }
        Write-Host 'Proteksi real-time dihentikan.' -ForegroundColor Yellow
    }
}
