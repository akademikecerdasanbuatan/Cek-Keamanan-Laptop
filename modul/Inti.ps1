# modul/Inti.ps1 - fungsi inti Pelindung Laptop: konfigurasi, log, jalur data,
# tanda tangan digital, penyamaran data (redaksi), dan notifikasi.
# Kompatibel Windows PowerShell 5.1 dan PowerShell 7.

Set-StrictMode -Off

$script:AkarAplikasi = Split-Path -Parent $PSScriptRoot
$script:EsWindows    = ($env:OS -eq 'Windows_NT')

# ------------------------------------------------------------------ Konfigurasi
function Get-KonfigurasiBawaan {
    [pscustomobject]@{
        mode = 'seimbang'          # pantau | seimbang | agresif
        ambang = [pscustomobject]@{
            otomatis_seimbang = 90    # skor minimal untuk tindakan otomatis di mode seimbang
            otomatis_agresif  = 70
            peringatan        = 50    # skor minimal untuk notifikasi
        }
        ransomware = [pscustomobject]@{
            folder_dipantau      = @('%USERPROFILE%\Documents', '%USERPROFILE%\Desktop', '%USERPROFILE%\Pictures', '%USERPROFILE%\Downloads')
            jendela_detik        = 10
            ambang_perubahan     = 40
            entropi_tinggi       = 7.5
            buat_umpan           = $true
            sembunyikan_umpan    = $true
        }
        phishing = [pscustomobject]@{
            folder_unduhan       = @('%USERPROFILE%\Downloads', '%USERPROFILE%\Desktop', '%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook')
            interval_dns_detik   = 15
            blokir_domain_otomatis = $false
        }
        ai = [pscustomobject]@{
            aktif           = $false
            model           = 'claude-opus-5-5'
            effort          = 'high'
            url_dasar       = 'https://api.anthropic.com'
            maks_langkah    = 12
            samarkan_data   = $true
            analisis_otomatis_skor = 70
        }
        perkuat = [pscustomobject]@{
            controlled_folder_access = $true
            asr_mode                 = 'Enabled'   # Enabled | AuditMode
            lsa_ppl                  = $false
            nonaktifkan_wsh          = $false
            aplikasi_diizinkan_cfa   = @()
        }
        proses_dilindungi = @('System','Idle','Registry','smss.exe','csrss.exe','wininit.exe','winlogon.exe','services.exe',
                              'lsass.exe','lsaiso.exe','svchost.exe','fontdrvhost.exe','dwm.exe','explorer.exe','MsMpEng.exe',
                              'NisSrv.exe','SecurityHealthService.exe','MpDefenderCoreService.exe','spoolsv.exe','sihost.exe',
                              'taskhostw.exe','RuntimeBroker.exe','conhost.exe','ctfmon.exe','audiodg.exe')
    }
}

function Merge-Objek($Dasar, $Timpa) {
    if ($null -eq $Timpa) { return $Dasar }
    foreach ($p in $Timpa.PSObject.Properties) {
        $ada = $Dasar.PSObject.Properties[$p.Name]
        if ($ada -and $ada.Value -is [pscustomobject] -and $p.Value -is [pscustomobject]) {
            Merge-Objek $ada.Value $p.Value | Out-Null
        } elseif ($ada) {
            $ada.Value = $p.Value
        } else {
            $Dasar | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value
        }
    }
    $Dasar
}

function Get-Konfigurasi {
    param([string]$Jalur = (Join-Path $script:AkarAplikasi 'konfigurasi.json'))
    $k = Get-KonfigurasiBawaan
    if (Test-Path -LiteralPath $Jalur) {
        try {
            $f = Get-Content -LiteralPath $Jalur -Raw -Encoding UTF8 | ConvertFrom-Json
            $k = Merge-Objek $k $f
        } catch {
            Write-Warning "konfigurasi.json tidak valid, memakai bawaan: $($_.Exception.Message)"
        }
    }
    if ($k.mode -notin 'pantau','seimbang','agresif') { $k.mode = 'seimbang' }
    $k
}

function Expand-Jalur([string]$Jalur) { [Environment]::ExpandEnvironmentVariables($Jalur) }

# ------------------------------------------------------------------ Direktori data
function Get-DirData {
    $akar = if ($env:PELINDUNG_DATA) { $env:PELINDUNG_DATA }
            elseif ($env:ProgramData) { Join-Path $env:ProgramData 'PelindungLaptop' }
            else { Join-Path ([IO.Path]::GetTempPath()) 'PelindungLaptop' }
    foreach ($sub in '', 'log', 'karantina', 'cadangan', 'laporan') {
        $d = Join-Path $akar $sub
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }
    $akar
}

# ------------------------------------------------------------------ Log JSONL
function Write-LogJson {
    param([Parameter(Mandatory)][string]$Nama, [Parameter(Mandatory)]$Data)
    $f = Join-Path (Join-Path (Get-DirData) 'log') "$Nama.jsonl"
    $baris = ($Data | ConvertTo-Json -Depth 6 -Compress)
    $mutex = New-Object System.Threading.Mutex($false, "Global\PelindungLaptopLog_$Nama")
    try {
        [void]$mutex.WaitOne(3000)
        [IO.File]::AppendAllText($f, $baris + [Environment]::NewLine, (New-Object Text.UTF8Encoding($false)))
    } finally { try { $mutex.ReleaseMutex() } catch {} ; $mutex.Dispose() }
}

function Read-LogJson {
    param([Parameter(Mandatory)][string]$Nama, [int]$Menit = 60, [int]$Maks = 200)
    $f = Join-Path (Join-Path (Get-DirData) 'log') "$Nama.jsonl"
    if (-not (Test-Path -LiteralPath $f)) { return @() }
    $batas = (Get-Date).ToUniversalTime().AddMinutes(-$Menit)
    @(Get-Content -LiteralPath $f -Tail 5000 -Encoding UTF8 | ForEach-Object {
        try { $_ | ConvertFrom-Json } catch { }
    } | Where-Object { $_ -and $_.Waktu -and ([datetime]$_.Waktu).ToUniversalTime() -ge $batas } | Select-Object -Last $Maks)
}

# ------------------------------------------------------------------ Peristiwa keamanan
function New-Peristiwa {
    param(
        [Parameter(Mandatory)][ValidateSet('Ransomware','Proses','Phishing','Scam','Jaringan','Persistence','File','Kredensial','Konfigurasi')][string]$Jenis,
        [Parameter(Mandatory)][int]$Skor,
        [Parameter(Mandatory)][string]$Judul,
        [string[]]$Alasan = @(),
        [int]$ProsesId = 0,
        [string]$Path,
        [string]$Remote,
        [string]$Domain,
        [string[]]$Mitre = @(),
        [hashtable]$Bukti = @{}
    )
    [pscustomobject]@{
        Id       = [guid]::NewGuid().ToString('N').Substring(0, 12)
        Waktu    = (Get-Date).ToString('o')
        Jenis    = $Jenis
        Skor     = [Math]::Max(0, [Math]::Min(100, $Skor))
        Judul    = $Judul
        Alasan   = @($Alasan)
        ProsesId = $ProsesId
        Path     = $Path
        Remote   = $Remote
        Domain   = $Domain
        Mitre    = @($Mitre)
        Bukti    = $Bukti
    }
}

# ------------------------------------------------------------------ Tanda tangan digital
$script:CacheSig = @{}
function Get-StatusTandaTangan([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return 'NotFound' }
    if (-not $script:EsWindows) { return 'Unknown' }
    if (-not $script:CacheSig.ContainsKey($Path)) {
        $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
        $script:CacheSig[$Path] = if ($s) {
            $subj = if ($s.SignerCertificate) { $s.SignerCertificate.Subject -replace '^CN=("?)([^,"]+).*', '$2' } else { '' }
            "$($s.Status)|$subj"
        } else { 'Unknown' }
    }
    $script:CacheSig[$Path]
}

# Lokasi yang dapat ditulis pengguna (sering dipakai malware)
$script:PolaLokasiRawan = '(?i)\\AppData\\|\\Temp\\|\\Downloads\\|\\Users\\Public\\|\\ProgramData\\|\\Desktop\\|\\Windows\\Temp\\|\\\$Recycle'

function Get-PolaIoc {
    $f = Join-Path $script:AkarAplikasi 'pola-ioc.txt'
    $l = @()
    if (Test-Path -LiteralPath $f) {
        $l = @(Get-Content -LiteralPath $f -Encoding UTF8 | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' } | ForEach-Object { $_.Trim() })
    }
    if ($l.Count -gt 0) { '(?i)(' + ($l -join '|') + ')' } else { '(?!)' }
}

# ------------------------------------------------------------------ Redaksi (penyamaran) data
function Protect-DataSensitif {
    <# Menyamarkan identitas pengguna/perangkat sebelum data dikirim ke layanan AI. #>
    param([AllowNull()][string]$Teks)
    if ([string]::IsNullOrEmpty($Teks)) { return $Teks }
    $t = [regex]::Replace($Teks, '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '<EMAIL>')
    $ganti = [ordered]@{}
    if ($env:USERPROFILE)   { $ganti[$env:USERPROFILE]   = '%USERPROFILE%' }
    if ($env:COMPUTERNAME)  { $ganti[$env:COMPUTERNAME]  = '<KOMPUTER>' }
    if ($env:USERDOMAIN -and $env:USERDOMAIN -ne $env:COMPUTERNAME) { $ganti[$env:USERDOMAIN] = '<DOMAIN>' }
    if ($env:USERNAME)      { $ganti[$env:USERNAME]      = '<PENGGUNA>' }
    foreach ($k in $ganti.Keys) {
        if ($k.Length -ge 3) { $t = [regex]::Replace($t, [regex]::Escape($k), $ganti[$k], 'IgnoreCase') }
    }
    # token/kunci yang sering muncul di command line
    $t = [regex]::Replace($t, '(?i)((?:password|passwd|pwd|token|apikey|api_key|secret|bearer)\s*[=: ]\s*)("[^"]*"|\S+)', '$1<DISAMARKAN>')
    $t = [regex]::Replace($t, '\bsk-ant-[A-Za-z0-9_-]+', '<KUNCI-API>')
    $t
}

# ------------------------------------------------------------------ Notifikasi desktop
function Show-Notifikasi {
    param([string]$Judul, [string]$Pesan, [ValidateSet('Info','Warning','Error')][string]$Tingkat = 'Warning')
    $warna = @{ Info = 'Cyan'; Warning = 'Yellow'; Error = 'Red' }[$Tingkat]
    Write-Host ("[{0}] {1}: {2}" -f (Get-Date -Format 'HH:mm:ss'), $Judul, $Pesan) -ForegroundColor $warna
    if (-not $script:EsWindows) { return }
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop
        $n = New-Object System.Windows.Forms.NotifyIcon
        $n.Icon = [System.Drawing.SystemIcons]::Shield
        $n.BalloonTipTitle = "Pelindung Laptop: $Judul"
        $n.BalloonTipText  = if ($Pesan.Length -gt 250) { $Pesan.Substring(0, 250) + '...' } else { $Pesan }
        $n.BalloonTipIcon  = [System.Windows.Forms.ToolTipIcon]::$Tingkat
        $n.Visible = $true
        $n.ShowBalloonTip(10000)
        Start-Sleep -Milliseconds 200
        # NotifyIcon dibuang setelah beberapa detik oleh timer agar tidak menumpuk di tray
        $tm = New-Object System.Timers.Timer 12000
        $tm.AutoReset = $false
        Register-ObjectEvent -InputObject $tm -EventName Elapsed -MessageData $n -Action { $Event.MessageData.Dispose() } | Out-Null
        $tm.Start()
    } catch { }
}

function Test-Admin {
    if (-not $script:EsWindows) { return $false }
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ProsesSendiri {
    <#
      $true hanya bila command line persis milik Pelindung Laptop sendiri:
      powershell/pwsh resmi + -File "<folder ini>\PelindungLaptop.ps1" + subperintah pantau/analisis.
      Dipakai agar task latar belakang aplikasi ini tidak dinilai sebagai ancaman.
    #>
    param([string]$CommandLine, [string]$Path)
    if (-not $CommandLine) { return $false }
    if ($Path -and $Path -notmatch '(?i)^[A-Z]:\\(Windows\\(System32|SysWOW64)\\WindowsPowerShell\\v1\.0\\powershell\.exe|Program Files\\PowerShell\\\d+\\pwsh\.exe)$') { return $false }
    $skrip = [regex]::Escape((Join-Path $script:AkarAplikasi 'PelindungLaptop.ps1'))
    $CommandLine -match ('(?i)^"?[^"]*\\(powershell|pwsh)\.exe"?\s+-NoProfile\s+(-WindowStyle\s+Hidden\s+)?-ExecutionPolicy\s+Bypass\s+-File\s+"' + $skrip + '"\s+(pantau|analisis\s+-IdPeristiwa\s+[0-9a-f]{12})\s*$')
}
