# modul/Analisis.ps1 - fungsi analisis murni (tanpa efek samping) untuk deteksi
# phishing, scam, ransomware, dan proses berbahaya. Semua fungsi di sini bisa
# diuji tanpa Windows (lihat tests/Uji.ps1).

# ================================================================== Domain & URL
$script:SufiksMajemuk = @('co.id','go.id','ac.id','or.id','web.id','my.id','sch.id','net.id','mil.id','biz.id','ponpes.id','desa.id',
                          'co.uk','org.uk','ac.uk','gov.uk','com.au','net.au','com.sg','gov.sg','com.my','gov.my','co.jp','com.br','com.cn')
$script:TldBerisiko   = @('xyz','top','click','icu','buzz','rest','monster','cfd','sbs','lol','zip','mov','tk','ml','ga','cf','gq',
                          'work','fit','cyou','quest','bond','shop','online','site','live','support','info','pw','cc','su','country','kim')
$script:Pemendek      = @('bit.ly','s.id','tinyurl.com','cutt.ly','t.co','rebrand.ly','is.gd','shorturl.at','rb.gy','ow.ly','linktr.ee','t.ly','v.gd','lnkd.in','goo.su')
$script:KataUmpan     = @('login','signin','verif','update','secure','akun','account','hadiah','bonus','klaim','claim','undian','blokir',
                          'konfirmasi','pajak','bansos','cpns','reward','gratis','promo','wallet','unlock','suspend','pemulihan','reset','otp','kurir','paket','resi','tilang','bpjs')

function Get-DaftarDomainResmi {
    <# Membaca data/domain-resmi.txt: baris "merek: domain1, domain2". Hasil: hashtable merek -> string[] #>
    param([string]$Jalur = (Join-Path (Split-Path -Parent $PSScriptRoot) 'data\domain-resmi.txt'))
    if (-not (Test-Path -LiteralPath $Jalur)) { $Jalur = $Jalur -replace '\\', '/' }
    $h = @{}
    if (-not (Test-Path -LiteralPath $Jalur)) { return $h }
    foreach ($b in Get-Content -LiteralPath $Jalur -Encoding UTF8) {
        if ($b -match '^\s*#' -or $b -notmatch ':') { continue }
        $merek, $dom = $b -split ':', 2
        $h[$merek.Trim().ToLower()] = @($dom -split ',' | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ })
    }
    $h
}

function Get-DomainTerdaftar([string]$Host_) {
    <# 'login.klikbca.com' -> 'klikbca.com'; 'a.b.kemenkeu.go.id' -> 'kemenkeu.go.id' #>
    $h = $Host_.Trim('.').ToLower()
    $bag = $h -split '\.'
    if ($bag.Count -le 2) { return $h }
    $dua = ($bag[-2..-1] -join '.')
    if ($script:SufiksMajemuk -contains $dua) { return ($bag[-3..-1] -join '.') }
    $dua
}

function Get-JarakLevenshtein([string]$A, [string]$B) {
    $n = $A.Length; $m = $B.Length
    if ($n -eq 0) { return $m }; if ($m -eq 0) { return $n }
    $prev = New-Object int[] ($m + 1); $cur = New-Object int[] ($m + 1)
    for ($j = 0; $j -le $m; $j++) { $prev[$j] = $j }
    for ($i = 1; $i -le $n; $i++) {
        $cur[0] = $i
        for ($j = 1; $j -le $m; $j++) {
            $c = if ($A[$i - 1] -eq $B[$j - 1]) { 0 } else { 1 }
            $cur[$j] = [Math]::Min([Math]::Min($prev[$j] + 1, $cur[$j - 1] + 1), $prev[$j - 1] + $c)
        }
        $tmp = $prev; $prev = $cur; $cur = $tmp
    }
    $prev[$m]
}

function Get-EntropiTeks([string]$S) {
    if (-not $S) { return 0 }
    $f = @{}; foreach ($ch in $S.ToCharArray()) { $f[$ch] = 1 + [int]$f[$ch] }
    $e = 0.0; foreach ($v in $f.Values) { $p = $v / $S.Length; $e -= $p * [Math]::Log($p, 2) }
    [Math]::Round($e, 3)
}

function ConvertTo-KerangkaHomoglif([string]$S) {
    # Normalisasi karakter yang sering ditukar penipu: 0->o, 1/l->i, rn->m, vv->w, 5->s
    $S.ToLower().Replace('rn', 'm').Replace('vv', 'w').Replace('0', 'o').Replace('1', 'i').Replace('l', 'i').Replace('5', 's').Replace('3', 'e').Replace('-', '')
}

function Get-SkorDomain {
    <#
      Menilai risiko phishing sebuah nama domain (0-100). Mengembalikan objek
      { Domain; Skor; Merek; Alasan[] }. Domain resmi (dan subdomainnya) bernilai 0.
    #>
    param([Parameter(Mandatory)][string]$Domain, [hashtable]$Resmi = (Get-DaftarDomainResmi))
    $d = $Domain.Trim().Trim('.').ToLower()
    $alasan = New-Object System.Collections.Generic.List[string]
    $skor = 0; $merekTerkait = $null

    $semuaResmi = @($Resmi.Values | ForEach-Object { $_ })
    foreach ($r in $semuaResmi) {
        if ($d -eq $r -or $d.EndsWith(".$r")) { return [pscustomobject]@{ Domain = $d; Skor = 0; Merek = ($Resmi.Keys | Where-Object { $Resmi[$_] -contains $r } | Select-Object -First 1); Alasan = @('Domain resmi terdaftar') } }
    }
    if ($d -match '^\d{1,3}(\.\d{1,3}){3}$') { return [pscustomobject]@{ Domain = $d; Skor = 30; Merek = $null; Alasan = @('Alamat IP langsung, bukan nama domain') } }

    $terdaftar = Get-DomainTerdaftar $d
    $label = ($terdaftar -split '\.')[0]
    $tld = ($d -split '\.')[-1]

    if ($d -match '(^|\.)xn--') { $skor += 35; $alasan.Add('Domain punycode (xn--), bisa menyamarkan huruf mirip (homoglif)') }

    # Peniruan instansi pemerintah: memakai "go-id"/"goid"/"gov" tetapi bukan .go.id
    if ($d -notmatch '\.go\.id$' -and $d -match '(go-id|goid|go\.id\.|gov-id|\bgov\b|kemen[a-z]+|pemkab|pemkot|pemprov)') {
        $skor += 40; $alasan.Add('Meniru domain pemerintah (.go.id) padahal bukan')
    }

    # Merek disebut di domain tetapi bukan domain resmi -> peniruan
    $kerangka = ConvertTo-KerangkaHomoglif $d
    foreach ($m in $Resmi.Keys) {
        # Token merek: nama merek + label domain resminya (mis. 'bca', 'klikbca')
        $token = @($m) + @($Resmi[$m] | ForEach-Object { ((Get-DomainTerdaftar $_) -split '\.')[0] }) | Select-Object -Unique
        $cocok = $false; $homoglif = $false
        foreach ($t in $token) {
            $t = $t.Replace('-', '')
            if ($t.Length -lt 3) { continue }
            if ($t.Length -le 3) {
                # merek pendek (bca, bri, bni) wajib berdiri sendiri agar 'abcabc.com' tidak ikut terdeteksi
                if ($d -match "(^|[.\-\d])$([regex]::Escape($t))([.\-\d]|$)") { $cocok = $true }
            } elseif ($d.Replace('-', '').Contains($t)) { $cocok = $true }
            elseif ($t.Length -ge 5 -and $kerangka.Contains((ConvertTo-KerangkaHomoglif $t))) { $cocok = $true; $homoglif = $true }
            if ($cocok) { break }
        }
        if ($homoglif) {
            # Ejaan dibuat mirip (kllkbca, tokopedla, rnandiri): niat menipu jelas
            $skor += 55; $merekTerkait = $m; $alasan.Add("Meniru ejaan merek '$m' dengan huruf mirip (homoglif)"); break
        }
        # Nama merek saja belum cukup untuk peringatan (mis. anak usaha sah 'bcasyariah.co.id');
        # skor naik tajam bila digabung TLD berisiko atau kata umpan (lihat di bawah).
        if ($cocok) { $skor += 40; $merekTerkait = $m; $alasan.Add("Memuat nama merek '$m' tetapi bukan domain resminya"); break }
    }
    # Salah ketik (typosquatting) terhadap label domain resmi
    if (-not $merekTerkait) {
        foreach ($m in $Resmi.Keys) {
            foreach ($r in $Resmi[$m]) {
                $lr = ((Get-DomainTerdaftar $r) -split '\.')[0]
                if ($lr.Length -lt 4) { continue }
                $jar = Get-JarakLevenshtein $label $lr
                $batas = if ($lr.Length -ge 8) { 2 } else { 1 }
                if (($jar -ge 1 -and $jar -le $batas) -or ((ConvertTo-KerangkaHomoglif $label) -eq (ConvertTo-KerangkaHomoglif $lr) -and $label -ne $lr)) {
                    $skor += 55; $merekTerkait = $m; $alasan.Add("Mirip domain resmi '$r' (salah ketik/homoglif, jarak $jar)"); break
                }
            }
            if ($merekTerkait) { break }
        }
    }

    if ($script:TldBerisiko -contains $tld) { $skor += 15; $alasan.Add("TLD .$tld sering dipakai situs phishing/scam") }
    $kena = @($script:KataUmpan | Where-Object { $d -match [regex]::Escape($_) })
    if ($kena.Count) { $skor += [Math]::Min(30, 10 * $kena.Count); $alasan.Add("Kata umpan: $($kena -join ', ')") }
    if (($label.ToCharArray() | Where-Object { $_ -eq '-' }).Count -ge 3) { $skor += 10; $alasan.Add('Banyak tanda hubung di nama domain') }
    if (($d -split '\.').Count -ge 5) { $skor += 10; $alasan.Add('Subdomain berlapis-lapis') }
    $labelResmi = @($semuaResmi | ForEach-Object { ((Get-DomainTerdaftar $_) -split '\.')[0] } | Where-Object { $_.Length -ge 5 })
    if ($labelResmi -contains $label) { $skor += 20; $alasan.Add("Nama '$label' persis domain resmi tetapi dengan akhiran lain ($terdaftar)") }
    if ($merekTerkait -and ($script:TldBerisiko -contains $tld -or $kena.Count)) { $skor += 15; $alasan.Add('Kombinasi nama merek dengan TLD berisiko/kata umpan (pola khas situs tiruan)') }
    if ($label.Length -ge 20 -and (Get-EntropiTeks $label) -gt 3.8) { $skor += 10; $alasan.Add('Nama domain tampak acak (DGA)') }
    if ($script:Pemendek -contains $terdaftar) { $skor += 10; $alasan.Add('Layanan pemendek URL (tujuan asli tersembunyi)') }

    [pscustomobject]@{ Domain = $d; Skor = [Math]::Min(100, $skor); Merek = $merekTerkait; Alasan = @($alasan) }
}

function Get-SkorUrl {
    param([Parameter(Mandatory)][string]$Url, [hashtable]$Resmi = (Get-DaftarDomainResmi))
    $alasan = New-Object System.Collections.Generic.List[string]
    $u = $null
    if (-not [uri]::TryCreate($Url.Trim(), [UriKind]::Absolute, [ref]$u) -or -not $u.Host) {
        return [pscustomobject]@{ Url = $Url; Host = $null; Skor = 20; Alasan = @('URL tidak valid/tidak lazim') }
    }
    $sd = Get-SkorDomain -Domain $u.Host -Resmi $Resmi
    $skor = $sd.Skor
    $alasan.AddRange([string[]]@($sd.Alasan | Where-Object { $_ -ne 'Domain resmi terdaftar' }))
    if ($sd.Skor -eq 0 -and $sd.Alasan -contains 'Domain resmi terdaftar') {
        return [pscustomobject]@{ Url = $Url; Host = $u.Host; Skor = 0; Alasan = @('Domain resmi terdaftar') }
    }
    if ($u.Scheme -eq 'http') { $skor += 10; $alasan.Add('Tidak memakai HTTPS') }
    if ($u.UserInfo) { $skor += 30; $alasan.Add("Memakai '@' di URL untuk menyamarkan tujuan") }
    if ($u.Port -notin 80, 443, -1) { $skor += 10; $alasan.Add("Port tidak lazim ($($u.Port))") }
    if ($u.AbsolutePath -match '(?i)\.(exe|scr|apk|msi|js|vbs|hta|iso|img|zip|rar|7z|lnk)$') { $skor += 25; $alasan.Add('Tautan langsung ke file berbahaya/arsip') }
    if ($u.AbsoluteUri -match '(?i)(wp-(admin|includes|content)/.+(login|verif))|(/\.well-known/.+\.(php|html))') { $skor += 15; $alasan.Add('Pola kit phishing pada situs yang diretas') }
    [pscustomobject]@{ Url = $Url; Host = $u.Host; Skor = [Math]::Min(100, $skor); Alasan = @($alasan) }
}

# ================================================================== Konten file
function Get-Entropi([byte[]]$Data) {
    if (-not $Data -or $Data.Length -eq 0) { return 0.0 }
    $hit = New-Object int[] 256
    foreach ($b in $Data) { $hit[$b]++ }
    $e = 0.0
    foreach ($c in $hit) { if ($c) { $p = $c / $Data.Length; $e -= $p * [Math]::Log($p, 2) } }
    [Math]::Round($e, 3)
}

function Read-AwalFile([string]$Path, [int]$Bytes = 65536) {
    $fs = $null
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        $n = [int][Math]::Min($Bytes, $fs.Length)
        $buf = New-Object byte[] $n
        [void]$fs.Read($buf, 0, $n)
        ,$buf
    } catch { ,([byte[]]@()) } finally { if ($fs) { $fs.Dispose() } }
}

$script:TandaFile = @{
    'pdf'  = @('25504446')
    'zip'  = @('504B0304','504B0506'); 'docx' = @('504B0304'); 'xlsx' = @('504B0304'); 'pptx' = @('504B0304')
    'odt'  = @('504B0304'); 'jar' = @('504B0304'); 'apk' = @('504B0304')
    'doc'  = @('D0CF11E0'); 'xls' = @('D0CF11E0'); 'ppt' = @('D0CF11E0'); 'msi' = @('D0CF11E0')
    'jpg'  = @('FFD8FF'); 'jpeg' = @('FFD8FF'); 'png' = @('89504E47'); 'gif' = @('47494638'); 'bmp' = @('424D')
    'rar'  = @('52617221'); '7z' = @('377ABCAF'); 'gz' = @('1F8B')
    'exe'  = @('4D5A'); 'dll' = @('4D5A'); 'scr' = @('4D5A')
    'mp3'  = @('494433','FFFB','FFF3','FFF2'); 'wav' = @('52494646'); 'avi' = @('52494646')
    'sqlite' = @('53514C69'); 'db' = @('53514C69')
}

function Test-TandaFileTidakCocok {
    <# $true bila ekstensi dikenal tetapi header file tidak sesuai (indikasi file terenkripsi ransomware). #>
    param([string]$Ekstensi, [byte[]]$Data)
    $e = $Ekstensi.TrimStart('.').ToLower()
    if (-not $script:TandaFile.ContainsKey($e) -or -not $Data -or $Data.Length -lt 4) { return $false }
    $hex = -join ($Data[0..7] | ForEach-Object { $_.ToString('X2') })
    if ($e -in 'mp4','mov') { return $false }
    foreach ($t in $script:TandaFile[$e]) { if ($hex.StartsWith($t)) { return $false } }
    $true
}

function Get-SkorHtmlLampiran {
    <# Menilai file HTML/SVG/HTM (lampiran email/unduhan) yang berpotensi halaman phishing lokal. #>
    param([string]$Isi)
    $skor = 0; $al = New-Object System.Collections.Generic.List[string]
    if (-not $Isi) { return [pscustomobject]@{ Skor = 0; Alasan = @() } }
    if ($Isi -match '(?i)<input[^>]+type\s*=\s*["'']?password') { $skor += 35; $al.Add('Formulir meminta password') }
    if ($Isi -match '(?i)<form[^>]+action\s*=\s*["'']?https?://') { $skor += 20; $al.Add('Formulir mengirim data ke server luar') }
    if ($Isi -match '(?i)(fetch|XMLHttpRequest|\$\.post|sendBeacon)\s*\(' -and $Isi -match '(?i)(pass|pwd|sandi|otp|pin)') { $skor += 20; $al.Add('Skrip mengirim kredensial lewat jaringan') }
    if ($Isi -match '(?i)(atob\s*\(|unescape\s*\(|eval\s*\(|String\.fromCharCode|document\.write\s*\(\s*unescape)') { $skor += 20; $al.Add('Kode JavaScript ter-obfuscate') }
    if ($Isi -match '(?i)(window\.location(\.href)?\s*=|location\.replace\s*\(|http-equiv\s*=\s*["'']?refresh)') { $skor += 15; $al.Add('Pengalihan otomatis ke situs lain') }
    if ($Isi -match '(?i)api\.telegram\.org/bot') { $skor += 40; $al.Add('Mengirim data ke bot Telegram (pola kit phishing Indonesia)') }
    if ($Isi -match '(?i)data:application/(octet-stream|x-msdownload|zip)') { $skor += 25; $al.Add('HTML smuggling: menyelundupkan file di dalam HTML') }
    if ($Isi -match '(?i)(microsoft|office ?365|outlook|onedrive|sharepoint|docusign|bank|bca|bri|mandiri|bni|dana|ovo|gopay|shopee|tokopedia|coretax|djp|pajak|bpjs)') { $skor += 10; $al.Add('Menyebut merek/instansi populer') }
    [pscustomobject]@{ Skor = [Math]::Min(100, $skor); Alasan = @($al) }
}

function Get-SkorNamaFile {
    <# Heuristik berbasis nama file dan asal unduhan (Mark-of-the-Web). #>
    param([string]$Nama, [bool]$DariInternet = $false, [string]$StatusTtd = 'n/a')
    $skor = 0; $al = New-Object System.Collections.Generic.List[string]
    $n = $Nama.ToLower()
    if ($n -match '\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip|rar|mp4)\s*\.(exe|scr|js|jse|vbs|vbe|hta|lnk|com|bat|cmd|pif|wsf|ps1)$') { $skor += 60; $al.Add('Ekstensi ganda (menyamar sebagai dokumen)') }
    if ($n -match '[\u202E\u200F]') { $skor += 60; $al.Add('Karakter RLO menyamarkan ekstensi') }
    if ($n -match '\s{5,}\.\w+$') { $skor += 30; $al.Add('Spasi berlebihan menyembunyikan ekstensi') }
    $ext = [IO.Path]::GetExtension($n).TrimStart('.')
    $risiko = @('js','jse','vbs','vbe','wsf','wsh','hta','lnk','iso','img','vhd','vhdx','one','chm','scr','pif','cpl','msc','xll','appref-ms','library-ms','search-ms','url','svg')
    if ($risiko -contains $ext) {
        $tambah = if ($DariInternet) { 45 } else { 15 }
        $skor += $tambah; $al.Add("Tipe file .$ext sering dipakai untuk menyebarkan malware/phishing")
    }
    if ($ext -eq 'apk') { $skor += 50; $al.Add('File APK (aplikasi Android) - modus penipuan "undangan/resi/tagihan.apk" yang mencuri data HP. Jangan dipasang.') }
    if ($ext -in 'exe','msi','dll','scr' -and $DariInternet -and $StatusTtd -notlike 'Valid*') { $skor += 30; $al.Add('Program dari internet tanpa tanda tangan digital valid') }
    if ($n -match '(undangan|resi|tagihan|surat.?tilang|bukti.?transfer|invoice|faktur|sp2d|spt|pengumuman|lamaran|cv[-_ ]|kurir|j&t|jne)' -and $ext -in 'apk','exe','scr','js','vbs','hta','lnk','iso','img','bat','cmd') {
        $skor += 20; $al.Add('Nama umpan rekayasa sosial yang umum di Indonesia')
    }
    [pscustomobject]@{ Skor = [Math]::Min(100, $skor); Alasan = @($al) }
}

# Catatan tebusan: nama yang menyebut dekripsi/pemulihan file. 'README.txt' biasa sengaja TIDAK cocok.
$script:PolaCatatanTebusan = '(?i)^(.*(decrypt|ransom|how[_ -]?to[_ -]?(back|get|unlock|recover|restore)|(recover|restore|unlock)[_ -]?(my[_ -]?)?(files|data|your)|your[_ -]?files|files[_ -]?(are[_ -]?)?encrypted).*\.(txt|html?|hta|url|rtf)|_readme\.txt|!+[_ -]?read[_ -]?me[_ -]?!*\.txt)$'
$script:PolaEkstensiRansomware = '(?i)\.(locked|encrypted|enc|crypt|crypted|crypto|lockbit|ryk|conti|akira|blackcat|phobos|djvu|wncry|wcry|cerber|locky|zepto|rhysida|8base|medusa|royal|play|hive|basta|clop|cl0p|stop|makop|dharma|mallox|bianlian|qilin|lockfile)$'

function Test-NamaCatatanTebusan([string]$Nama) { $Nama -match $script:PolaCatatanTebusan }
function Test-EkstensiRansomware([string]$Nama) { $Nama -match $script:PolaEkstensiRansomware }

# ================================================================== Proses
$script:PolaPraEnkripsi = '(?i)(vssadmin(\.exe)?\s+.*delete\s+shadows|vssadmin(\.exe)?\s+.*resize\s+shadowstorage|wmic(\.exe)?\s+.*shadowcopy\s+.*delete|wbadmin(\.exe)?\s+.*delete\s+(catalog|systemstatebackup|backup)|bcdedit(\.exe)?\s+.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|Get-WmiObject\s+Win32_Shadowcopy.*Delete|Win32_ShadowCopy.*\.Delete\(|cipher(\.exe)?\s+/w:|diskshadow.*delete\s+shadows)'
$script:PolaPencurianKredensial = '(?i)(sekurlsa|mimikatz|comsvcs(\.dll)?[, ]+#?24|comsvcs(\.dll)?[, ]+MiniDump|procdump.+lsass|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|ntdsutil.+ifm|lsass\.dmp|nanodump|Out-Minidump)'
$script:PolaMatikanPertahanan = '(?i)(Set-MpPreference\s+.*-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s+(\$true|1)|Add-MpPreference\s+.*-Exclusion(Path|Process|Extension)|sc(\.exe)?\s+(stop|delete|config)\s+(windefend|wdboot|wdfilter|sense|wdnissvc)|netsh\s+(adv)?firewall\s+.*(state\s+off|opmode\s+disable)|wevtutil(\.exe)?\s+cl\s|Clear-EventLog|auditpol.+/clear)'
$script:NamaRemoteTool = '(?i)^(anydesk|teamviewer|rustdesk|screenconnect|connectwise|atera|splashtop|ultraviewer|ammyy|aa_v3|meshagent|netsupport|client32|tightvnc|tvnserver|winvnc|radmin|supremo|logmein|quickassist|remoteutilities|rutserv|getscreen|zohoassist|hoptodesk)'
$script:NamaInduk_Dokumen = '(?i)^(winword|excel|powerpnt|outlook|msaccess|mspub|onenote|acrord32|acrobat|foxitpdfreader|wps|et|wpp|hwp)\.exe$'
$script:NamaInduk_Browser = '(?i)^(chrome|msedge|firefox|brave|opera|iexplore)\.exe$'
$script:NamaShell = '(?i)^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec|wmic|forfiles|hh|installutil|msbuild|regasm|regsvcs|cmstp)\.exe$'
$script:NamaSistem = '(?i)^(svchost|lsass|csrss|winlogon|services|smss|explorer|spoolsv|taskhostw|dllhost|wininit|conhost|rundll32|lsm|dwm)\.exe$'

function Get-SkorProses {
    <#
      Menilai risiko sebuah proses (0-100) dari nama, path, command line, induk,
      dan status tanda tangan. Mengembalikan { Skor; Jenis; Alasan[]; Mitre[] }.
    #>
    param(
        [string]$Nama, [string]$Path, [string]$CommandLine, [string]$NamaInduk,
        [string]$StatusTtd = 'Unknown', [string]$PolaIoc = '(?!)'
    )
    $skor = 0; $jenis = 'Proses'
    $al = New-Object System.Collections.Generic.List[string]
    $mitre = New-Object System.Collections.Generic.List[string]
    $cl = "$CommandLine"

    if ($cl -match $script:PolaPraEnkripsi) {
        $skor += 95; $jenis = 'Ransomware'; $al.Add('Menghapus shadow copy/backup atau mematikan pemulihan (tahap awal ransomware)'); $mitre.Add('T1490')
    }
    if ($cl -match $script:PolaPencurianKredensial) {
        $skor += 90; $jenis = 'Kredensial'; $al.Add('Pola pencurian kredensial (dump LSASS/SAM/mimikatz)'); $mitre.Add('T1003')
    }
    if ($cl -match $script:PolaMatikanPertahanan) {
        $skor += 70; $al.Add('Upaya mematikan antivirus/firewall atau menghapus log'); $mitre.Add('T1562')
    }
    if ($cl -match $PolaIoc) { $skor += 40; $al.Add('Command line cocok pola IoC (downloader/obfuscation/LOLBin)'); $mitre.Add('T1059') }
    if ($cl -match '(?i)\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}') { $skor += 20; $al.Add('PowerShell dengan perintah terenkode base64'); $mitre.Add('T1027') }
    if ($Nama -match $script:NamaShell -and $NamaInduk -match $script:NamaInduk_Dokumen) {
        $skor += 55; $al.Add("Dokumen ($NamaInduk) menjalankan $Nama - ciri dokumen phishing/makro"); $mitre.Add('T1566.001'); $mitre.Add('T1204.002')
    }
    if ($Nama -match '(?i)^(powershell|pwsh|cmd|wscript|cscript|mshta)\.exe$' -and $NamaInduk -match $script:NamaInduk_Browser) {
        $skor += 35; $al.Add("Browser ($NamaInduk) menjalankan $Nama - kemungkinan ClickFix/fake CAPTCHA atau unduhan berbahaya"); $mitre.Add('T1204.001')
    }
    if ($NamaInduk -match '(?i)^explorer\.exe$' -and $Nama -match '(?i)^(powershell|mshta|cmd)\.exe$' -and $cl -match '(?i)(http|iwr|irm|curl|-enc|frombase64|\|\s*iex)') {
        # Pola "ClickFix": korban diminta menempel perintah ke kotak Run (Win+R)
        $skor += 45; $al.Add('Perintah dari kotak Run/Explorer mengunduh kode - pola ClickFix/fake CAPTCHA'); $mitre.Add('T1204.004')
    }
    if ($Path -and $Path -match $script:PolaLokasiRawan -and $StatusTtd -notlike 'Valid*') {
        $skor += 35; $al.Add('Program tanpa tanda tangan valid berjalan dari folder rawan'); $mitre.Add('T1204')
    }
    if ($Nama -match $script:NamaSistem -and $Path -and $Path -notmatch '(?i)^[A-Z]:\\Windows\\(System32|SysWOW64|explorer\.exe|WinSxS)') {
        $skor += 60; $al.Add("Meniru nama proses sistem ($Nama) dari lokasi tidak wajar"); $mitre.Add('T1036.005')
    }
    if ($Nama -match $script:NamaRemoteTool) {
        $skor += 30; if ($jenis -eq 'Proses') { $jenis = 'Scam' }
        $al.Add("Tool remote access ($Nama) berjalan - modus penipuan 'dukungan teknis'/petugas bank palsu"); $mitre.Add('T1219')
    }
    if ($Nama -match '(?i)^(rundll32|regsvr32|mshta)\.exe$' -and $cl -match '(?i)(https?://|\\\\[^\\]+\\|javascript:|vbscript:)') {
        $skor += 30; $al.Add('LOLBin memuat kode dari jaringan/skrip'); $mitre.Add('T1218')
    }
    [pscustomobject]@{ Skor = [Math]::Min(100, $skor); Jenis = $jenis; Alasan = @($al); Mitre = @($mitre | Select-Object -Unique) }
}
