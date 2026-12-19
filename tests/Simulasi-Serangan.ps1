<#
  Simulasi serangan TIDAK BERBAHAYA untuk menguji sensor real-time end-to-end di Windows.
  Semua aksi terjadi di folder uji sendiri dan dibersihkan di akhir:
    1. "Ransomware" (proses anak terpisah): membuat 60 file .docx di Documents\PelindungUji,
       menimpanya dengan data acak, me-rename menjadi .docx.akira, menulis HOW_TO_DECRYPT.txt,
       lalu menunggu 25 detik (agar terlihat apakah pemantau menghentikannya).
    2. File umpan (canary) diubah (hanya mode pantau; di mode seimbang CFA sudah aktif).
    3. "Pra-enkripsi": cmd yang command line-nya memuat 'vssadmin delete shadows'
       (hanya echo + ping; tidak menghapus apa pun).
    4. "Phishing": HTML tiruan halaman login bank di Downloads.
  Mode 'pantau' memverifikasi deteksi tanpa tindakan; mode 'seimbang' memverifikasi
  respons otomatis (proses dihentikan, file phishing dikarantina).
  Jalankan sebagai Administrator:  powershell -ExecutionPolicy Bypass -File tests\Simulasi-Serangan.ps1 [-Mode seimbang]
#>
param([ValidateSet('pantau','seimbang')][string]$Mode = 'pantau', [int]$TungguAwal = 25)
$ErrorActionPreference = 'Stop'
$akar = Split-Path -Parent $PSScriptRoot
$env:PELINDUNG_DATA = Join-Path ([IO.Path]::GetTempPath()) ("pelindung-sim-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $env:PELINDUNG_DATA -Force | Out-Null
$exe = (Get-Process -Id $PID).Path
$docs = [Environment]::GetFolderPath('MyDocuments')
$unduh = Join-Path $env:USERPROFILE 'Downloads'
foreach ($d in $docs, $unduh) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }
$uji = Join-Path $docs 'PelindungUji'
$logOut = Join-Path $env:PELINDUNG_DATA 'pantau-stdout.txt'
$logErr = Join-Path $env:PELINDUNG_DATA 'pantau-stderr.txt'

Write-Host "Memulai pemantau (mode $Mode)..." -ForegroundColor Cyan
$pantau = Start-Process -FilePath $exe -PassThru -NoNewWindow -RedirectStandardOutput $logOut -RedirectStandardError $logErr -ArgumentList @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$(Join-Path $akar 'PelindungLaptop.ps1')`"", 'pantau', '-Mode', $Mode, '-DurasiDetik', '180')
Start-Sleep -Seconds $TungguAwal

# 1. Ransomware tiruan di proses anak
New-Item -ItemType Directory -Path $uji -Force | Out-Null
$skripRw = Join-Path $env:PELINDUNG_DATA 'ransomware-tiruan.ps1'
@"
`$uji = '$uji'
1..60 | ForEach-Object { [IO.File]::WriteAllBytes((Join-Path `$uji "dokumen`$_.docx"), [byte[]](0x50, 0x4B, 3, 4) + (New-Object byte[] 4000)) }
Start-Sleep -Seconds 12
`$rnd = New-Object Random
1..60 | ForEach-Object {
    `$f = Join-Path `$uji "dokumen`$_.docx"; `$b = New-Object byte[] 200000; `$rnd.NextBytes(`$b)
    [IO.File]::WriteAllBytes(`$f, `$b); Rename-Item -LiteralPath `$f -NewName "dokumen`$_.docx.akira"
}
Set-Content -LiteralPath (Join-Path `$uji 'HOW_TO_DECRYPT.txt') -Value 'simulasi'
Start-Sleep -Seconds 25
"@ | Set-Content -LiteralPath $skripRw -Encoding UTF8
$rw = Start-Process -FilePath $exe -PassThru -WindowStyle Hidden -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$skripRw`"")
Start-Sleep -Seconds 24          # 12 dtk persiapan + enkripsi + waktu deteksi
$rwMasihHidup = -not $rw.HasExited
Write-Host "Ransomware tiruan masih berjalan setelah enkripsi: $rwMasihHidup"

# 2. File umpan (mode pantau saja)
if ($Mode -eq 'pantau') {
    $umpan = Get-ChildItem -LiteralPath $docs -Force -Filter '!!!_Arsip_Penting_JANGAN_DIUBAH.docx' | Select-Object -First 1
    if ($umpan) { Add-Content -LiteralPath $umpan.FullName -Value 'diubah oleh simulasi' }
    Start-Sleep -Seconds 4
}

# 3. Command line pra-enkripsi (tidak berbahaya)
$cmd = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -PassThru -WindowStyle Hidden -ArgumentList '/c echo vssadmin delete shadows /all /quiet & ping -n 40 127.0.0.1 >nul'
Start-Sleep -Seconds 10
$cmdMasihHidup = -not $cmd.HasExited

# 4. Phishing HTML di Downloads
$html = '<html><body><h2>Klik BCA - Verifikasi Akun</h2><form action="https://klikbca-verifikasi.xyz/p.php" method="post"><input name="u"><input type="password" name="pin"></form><script>var x=atob("aGk=");</script></body></html>'
$phish = Join-Path $unduh 'Verifikasi_Akun_BCA.html'
Set-Content -LiteralPath $phish -Value $html
Start-Sleep -Seconds 12
$phishMasihAda = Test-Path -LiteralPath $phish

Stop-Process -Id $pantau.Id -Force -ErrorAction SilentlyContinue
foreach ($p in $rw, $cmd) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 2
if ($Mode -eq 'seimbang') { try { Set-MpPreference -EnableControlledFolderAccess Disabled -ErrorAction SilentlyContinue } catch { } }

# Periksa log
$dirLog = Join-Path $env:PELINDUNG_DATA 'log'
$baca = { param($n) $f = Join-Path $dirLog "$n.jsonl"; @(if (Test-Path $f) { Get-Content $f | ForEach-Object { $_ | ConvertFrom-Json } }) }
$ev = & $baca 'peristiwa'; $tin = & $baca 'tindakan'
Write-Host '--- keluaran pemantau ---'; Get-Content $logOut, $logErr -ErrorAction SilentlyContinue | Select-Object -Last 80
Write-Host "--- $($ev.Count) peristiwa, $($tin.Count) tindakan ---"
$ev | Format-Table Skor, Jenis, Judul -AutoSize -Wrap | Out-String -Width 220 | Write-Host
$tin | Format-Table Aksi, Target, Status -AutoSize | Out-String -Width 220 | Write-Host

$cek = [ordered]@{
    'Enkripsi massal terdeteksi'   = [bool]($ev | Where-Object { $_.Jenis -eq 'Ransomware' -and $_.Judul -match 'enkripsi massal' -and $_.Skor -ge 85 })
    'Hapus shadow copy terdeteksi' = [bool]($ev | Where-Object { $_.Jenis -eq 'Ransomware' -and $_.Judul -match 'cmd\.exe' -and $_.Skor -ge 95 })
    'HTML phishing terdeteksi'     = [bool]($ev | Where-Object { $_.Jenis -eq 'Phishing' -and $_.Path -like '*Verifikasi_Akun_BCA.html' -and $_.Skor -ge 90 })
}
if ($Mode -eq 'pantau') {
    $cek['File umpan terdeteksi']           = [bool]($ev | Where-Object { $_.Jenis -eq 'Ransomware' -and $_.Judul -match 'umpan' })
    $cek['Mode pantau tidak bertindak']     = -not ($tin | Where-Object { $_.Aksi -ne 'Notifikasi' -and $_.Status -notlike 'Diusulkan*' })
    $cek['Proses tidak dihentikan (pantau)'] = $rwMasihHidup -and $cmdMasihHidup
} else {
    $cek['Ransomware tiruan dihentikan']    = -not $rwMasihHidup
    $cek['cmd pra-enkripsi dihentikan']     = -not $cmdMasihHidup
    $cek['HTML phishing dikarantina']       = -not $phishMasihAda
}

Remove-Item -LiteralPath $uji -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $phish -Force -ErrorAction SilentlyContinue
Get-ChildItem -LiteralPath $docs, $unduh, (Join-Path $env:USERPROFILE 'Desktop'), (Join-Path $env:USERPROFILE 'Pictures') -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -in '!!!_Arsip_Penting_JANGAN_DIUBAH.docx', '~~~_Daftar_Rekening_2024.xlsx' } | Remove-Item -Force -ErrorAction SilentlyContinue

$gagal = 0
foreach ($k in $cek.Keys) {
    if ($cek[$k]) { Write-Host "  [OK]    $k" -ForegroundColor Green } else { Write-Host "  [GAGAL] $k" -ForegroundColor Red; $gagal++ }
}
Remove-Item -LiteralPath $env:PELINDUNG_DATA -Recurse -Force -ErrorAction SilentlyContinue
exit $gagal
