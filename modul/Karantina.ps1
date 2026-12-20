# modul/Karantina.ps1 - karantina file yang bisa dipulihkan.
# File dipindah ke <DirData>\karantina\<id>.karantina, isinya di-XOR agar tidak
# bisa dieksekusi/terdeteksi ulang secara tidak sengaja, dan metadata disimpan
# di <id>.json (jalur asli, SHA256, alasan, waktu).

$script:KunciXor = [byte]0x5A

function Convert-Xor([byte[]]$Data) {
    $o = New-Object byte[] $Data.Length
    for ($i = 0; $i -lt $Data.Length; $i++) { $o[$i] = $Data[$i] -bxor $script:KunciXor }
    ,$o
}

function Get-DirKarantina { Join-Path (Get-DirData) 'karantina' }

function Protect-DirKarantina {
    # Hanya Administrators dan SYSTEM yang boleh mengakses folder karantina
    if (-not $script:EsWindows -or -not (Test-Admin)) { return }
    $d = Get-DirKarantina
    try {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
            $id = New-Object System.Security.Principal.SecurityIdentifier $sid
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        }
        Set-Acl -LiteralPath $d -AclObject $acl
    } catch { }
}

function Move-KeKarantina {
    param([Parameter(Mandatory)][string]$Path, [string]$Alasan = '', [string]$IdPeristiwa = '')
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return [pscustomobject]@{ Status = 'TidakDitemukan' } }
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    if ($script:EsWindows -and $full -match '(?i)^[A-Z]:\\(Windows|Program Files|Program Files \(x86\))\\') {
        return [pscustomobject]@{ Status = 'LokasiSistemTidakDikarantina' }
    }
    $id = [guid]::NewGuid().ToString('N').Substring(0, 16)
    $dir = Get-DirKarantina
    try {
        $hash = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash
        $data = [IO.File]::ReadAllBytes($full)
        [IO.File]::WriteAllBytes((Join-Path $dir "$id.karantina"), (Convert-Xor $data))
        $meta = [pscustomobject]@{
            Id = $id; JalurAsli = $full; SHA256 = $hash; Ukuran = $data.Length
            Waktu = (Get-Date).ToString('o'); Alasan = $Alasan; Peristiwa = $IdPeristiwa
        }
        $meta | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir "$id.json") -Encoding UTF8
        Remove-Item -LiteralPath $full -Force -ErrorAction Stop
        Protect-DirKarantina
        $meta | Add-Member -NotePropertyName Status -NotePropertyValue 'Berhasil' -PassThru
    } catch {
        Remove-Item -LiteralPath (Join-Path $dir "$id.karantina"), (Join-Path $dir "$id.json") -ErrorAction SilentlyContinue
        [pscustomobject]@{ Status = "Gagal: $($_.Exception.Message)" }
    }
}

function Get-DaftarKarantina {
    $dir = Get-DirKarantina
    @(Get-ChildItem -LiteralPath $dir -Filter '*.json' -ErrorAction SilentlyContinue | ForEach-Object {
        Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    } | Sort-Object Waktu)
}

function Restore-DariKarantina {
    param([Parameter(Mandatory)][string]$Id, [string]$Tujuan)
    $dir = Get-DirKarantina
    $mf = Join-Path $dir "$Id.json"; $bf = Join-Path $dir "$Id.karantina"
    if (-not (Test-Path -LiteralPath $mf) -or -not (Test-Path -LiteralPath $bf)) { return 'TidakDitemukan' }
    $meta = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 | ConvertFrom-Json
    $ke = if ($Tujuan) { $Tujuan } else { $meta.JalurAsli }
    if (Test-Path -LiteralPath $ke) { return "SudahAdaFileDi: $ke" }
    $parent = Split-Path -Parent $ke
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [IO.File]::WriteAllBytes($ke, (Convert-Xor ([IO.File]::ReadAllBytes($bf))))
    if ((Get-FileHash -LiteralPath $ke -Algorithm SHA256).Hash -ne $meta.SHA256) { return 'HashTidakCocok' }
    Remove-Item -LiteralPath $mf, $bf -Force
    'Berhasil'
}
