# Cek Keamanan Laptop → Pelindung Laptop

Proteksi endpoint Windows berbasis **agentic AI** terhadap virus, malware, ransomware, phishing, dan scam. Proyek ini berawal dari alat triage read-only `Cek-Keamanan-Laptop.ps1` (masih tersedia dan tidak berubah fungsinya) dan kini berkembang menjadi aplikasi **Pelindung Laptop** (`PelindungLaptop.ps1`) dengan empat kemampuan:

| Kemampuan | Perintah | Ringkasnya |
|---|---|---|
| **Pindai mendalam** | `pindai` | Triage IoC + pemindaian Microsoft Defender + heuristik file (phishing HTML, ekstensi ganda, LNK/ISO berbahaya, APK penipuan, hash blokir) + analisis domain di DNS cache dan file hosts |
| **Proteksi real-time** | `pantau` / `pasang` | Sensor ransomware (file umpan, lonjakan enkripsi, catatan tebusan), proses baru, unduhan, DNS, dan jaringan; respons otomatis sesuai mode |
| **Penguatan** | `perkuat` | Mengaktifkan anti-ransomware & anti-phishing bawaan Windows: Controlled Folder Access, 16 aturan ASR, Network Protection, SmartScreen, blokir makro internet, dll. Bisa dikembalikan |
| **Agen AI** | `analisis`, `pindai -AI` | Claude menginvestigasi peristiwa secara otonom memakai alat forensik lokal yang read-only, mengorelasikan bukti, memetakan ke MITRE ATT&CK, lalu mengusulkan tindakan yang tetap melewati kebijakan lokal |

> **Status: versi awal.** Logika deteksi teruji otomatis (84 uji unit) dan sensor real-time diuji dengan simulasi serangan di Windows lewat GitHub Actions. Uji lapangan di berbagai laptop dan versi Windows masih diperlukan. Laporkan bug dan false positive melalui Issues.

## Mulai cepat

Buka **Terminal (Admin)** di folder repo ini, lalu:

```powershell
# 1. Lihat dulu apa yang akan diubah, lalu terapkan penguatan
powershell -ExecutionPolicy Bypass -File .\PelindungLaptop.ps1 perkuat -WhatIf
powershell -ExecutionPolicy Bypass -File .\PelindungLaptop.ps1 perkuat

# 2. Pindai mendalam (tambahkan -Penuh untuk full scan Defender, -AI untuk analisis agen)
powershell -ExecutionPolicy Bypass -File .\PelindungLaptop.ps1 pindai

# 3. Pasang proteksi real-time yang aktif otomatis setiap login
powershell -ExecutionPolicy Bypass -File .\PelindungLaptop.ps1 pasang

# Status kapan saja
powershell -ExecutionPolicy Bypass -File .\PelindungLaptop.ps1 status
```

**Kebutuhan:** Windows 10/11, Windows PowerShell 5.1 atau PowerShell 7, hak Administrator untuk `perkuat`, `pasang`, dan tindakan respons. Microsoft Defender disarankan sebagai antivirus utama; bila ada AV pihak ketiga, pengaturan Defender dilewati dan sensor Pelindung Laptop tetap berjalan.

## Mode proteksi

Atur di `konfigurasi.json` (`"mode"`) atau per perintah dengan `-Mode`.

| Mode | Perilaku |
|---|---|
| `pantau` | Hanya mendeteksi, mencatat, dan memberi notifikasi. Tidak pernah bertindak. Cocok untuk minggu pertama, untuk mengukur false positive. |
| `seimbang` (bawaan) | Bertindak otomatis hanya pada ancaman berskor ≥ 90 (mis. penghapusan shadow copy, enkripsi massal, file umpan diubah, halaman login bank palsu). Selebihnya diberi notifikasi dan diusulkan. |
| `agresif` | Bertindak otomatis mulai skor ≥ 70. |

Pengaman yang berlaku di semua mode:
- Proses sistem Windows yang sah (nama **dan** lokasi resmi) tidak pernah dihentikan. Tiruan seperti `svchost.exe` di AppData tetap bisa dihentikan.
- **Isolasi jaringan selalu perlu persetujuan manusia.**
- Tool remote access (AnyDesk, TeamViewer, dll.) yang dipakai penipu "petugas bank/teknisi" hanya dihentikan otomatis di mode agresif, karena bisa jadi sah.
- Semua tindakan dicatat dan bisa dibatalkan: `pulihkan-file`, `buka-blokir`, `pulihkan-jaringan`, `pulihkan-pengaturan`.

## Apa yang dideteksi

**Ransomware**
- File umpan (*canary*) tersembunyi di Documents/Desktop/Pictures/Downloads. Bila diubah atau dihapus, skor 95.
- Lonjakan perubahan file yang isinya menjadi acak: entropi tinggi dan header file tidak lagi cocok dengan ekstensinya (mis. `.docx` tidak diawali `PK`).
- Rename massal dengan ekstensi tambahan (`laporan.docx.akira`) atau ekstensi ransomware dikenal.
- Catatan tebusan (`HOW_TO_DECRYPT.txt`, `_readme.txt`, ...).
- Tahap pra-enkripsi: `vssadmin delete shadows`, `wbadmin delete`, `bcdedit recoveryenabled no`, `wmic shadowcopy delete`.
- Atribusi pelaku: proses dengan lonjakan byte tulis terbesar saat kejadian.

**Phishing & scam**
- Domain tiruan bank, e-wallet, marketplace, kurir, dan instansi pemerintah Indonesia: memuat nama merek tetapi bukan domain resmi, salah ketik (typosquatting), homoglif/punycode, meniru `.go.id`, TLD berisiko, kata umpan (`hadiah`, `blokir`, `verifikasi`, `tilang`, ...). Daftar domain resmi ada di `data/domain-resmi.txt`.
- Lampiran HTML phishing: formulir password, pengiriman ke bot Telegram, HTML smuggling, JavaScript ter-obfuscate, dan domain tujuan formulir.
- Asal unduhan file (Mark-of-the-Web): URL tempat file diunduh ikut dinilai.
- File APK "undangan pernikahan/resi/tagihan" yang marak di WhatsApp.
- Pola **ClickFix / fake CAPTCHA**: pengguna diminta menempel perintah ke kotak Run.
- Tool remote access yang berjalan (modus penipuan dukungan teknis).
- Pengalihan lewat file `hosts` (pharming).

**Malware umum**
- Dokumen Office/PDF yang menjalankan shell (makro berbahaya), LOLBin yang memuat kode dari internet, PowerShell terenkode/ter-obfuscate.
- Program tanpa tanda tangan dari folder rawan, terutama yang terhubung ke internet.
- Proses yang meniru nama proses sistem, dump kredensial LSASS/SAM, upaya mematikan Defender, firewall, atau log.
- Hash file yang ada di `data/hash-blokir.txt` (isi dari CSIRT instansi atau threat intel).

## Agen AI (opsional)

Agen AI **nonaktif secara bawaan**. Bila diaktifkan, agen menerima peristiwa atau temuan lalu menyelidikinya sendiri dengan alat lokal yang read-only: rantai proses induk, tanda tangan, info file dan asal unduhan, koneksi jaringan, persistence, riwayat Defender, dan analisis URL. Agen kemudian menyimpulkan vonis (`Berbahaya` / `Mencurigakan` / `PositifPalsu` / `Aman` / `TidakPasti`), memetakan ke MITRE ATT&CK, dan memberi langkah lanjut dalam bahasa awam.

```powershell
# Kredensial: login sekali lewat browser (CLI `ant`), atau set API key
ant auth login                      # atau: $env:ANTHROPIC_API_KEY = '...'

.\PelindungLaptop.ps1 analisis -Url 'https://contoh-tautan-dari-wa.xyz/hadiah'
.\PelindungLaptop.ps1 analisis -File "$env:USERPROFILE\Downloads\undangan.apk"
.\PelindungLaptop.ps1 analisis -ProsesId 1234
.\PelindungLaptop.ps1 analisis              # korelasi peristiwa 60 menit terakhir
.\PelindungLaptop.ps1 pindai -AI
```

Untuk analisis otomatis setiap peristiwa berskor ≥ 70 saat `pantau`, set `"ai": { "aktif": true }` di `konfigurasi.json`. Analisis berjalan di proses terpisah agar sensor real-time tidak tertahan.

**Batas kewenangan agen.** Agen hanya bisa *mengusulkan* tindakan. Eksekusi tetap melewati mesin kebijakan lokal (mode, ambang skor, proses dilindungi). Selain itu, tindakan otomatis ditolak bila targetnya tidak muncul dalam bukti yang dikumpulkan; ini pertahanan terhadap *prompt injection* dari command line atau isi HTML yang dibuat penyerang. Semua hasil alat dibungkus sebagai data tidak tepercaya.

**Privasi.** Sebelum dikirim ke Claude API, nama pengguna, nama komputer, domain, email, token, dan API key disamarkan (`samarkan_data: true`). Isi dokumen pengguna tidak pernah dikirim; yang dikirim hanya metadata (path, hash, command line, nama domain). Fitur ini tetap mengirim data ke layanan cloud, jadi **pastikan sesuai kebijakan pengelolaan data instansi Anda** sebelum mengaktifkannya. `url_dasar` bisa diarahkan ke gateway internal bila instansi memilikinya.

Model bawaan `claude-opus-5-5` dengan *adaptive thinking* dan `fallbacks: "default"` (bila model utama menolak permintaan karena klasifikasi keamanan, API otomatis meneruskannya ke model cadangan). Biaya per analisis tercatat (jumlah token) di log `analisis-ai`.

## Konfigurasi

`konfigurasi.json`: mode, ambang skor, folder yang dipantau, interval DNS, opsi penguatan (`controlled_folder_access`, `asr_mode`, `lsa_ppl`, `nonaktifkan_wsh`, `aplikasi_diizinkan_cfa`), dan opsi agen AI. Kunci yang tidak diisi memakai nilai bawaan.

Data aplikasi tersimpan di `%ProgramData%\PelindungLaptop\`:
- `log\peristiwa.jsonl`, `log\tindakan.jsonl`, `log\analisis-ai.jsonl`: jejak audit (format JSON Lines, mudah dikirim ke SIEM)
- `karantina\`: file yang dikarantina (isi di-XOR agar tidak bisa tereksekusi; hanya Administrators/SYSTEM)
- `cadangan\`: nilai pengaturan sebelum `perkuat`
- `laporan\`: hasil `pindai`

## Alat triage asli

`Cek-Keamanan-Laptop.ps1` tetap bisa dipakai sendiri (read-only, tanpa internet, hasil di Desktop):

```powershell
powershell -ExecutionPolicy Bypass -File ".\Cek-Keamanan-Laptop.ps1"
```

Opsi baru: `-OutRoot <folder>` dan `-TanpaZip`. Cakupannya: antivirus & patch, konfigurasi (firewall, BitLocker, UAC, RDP, SMBv1, Secure Boot, WDigest, LSA, Credential Guard), akun & login, proses, jaringan, persistence, log peristiwa, ransomware, file berisiko, ekstensi browser, dan paparan kredensial. Tingkat temuan: **High** (verifikasi segera), **Medium**, **Low**, **Info**.

## Pengujian

```powershell
.\tests\Uji.ps1                                   # 84 uji unit, tanpa dependensi, jalan juga di Linux/macOS (pwsh)
.\tests\Simulasi-Serangan.ps1 -Mode pantau        # simulasi ransomware/phishing TIDAK berbahaya (Admin)
.\tests\Simulasi-Serangan.ps1 -Mode seimbang      # sama, dan memverifikasi respons otomatis
```

Simulasi hanya menulis ke folder uji sendiri (`Documents\PelindungUji`, satu file HTML di Downloads), memakai command line tiruan `echo vssadmin ...` yang tidak menghapus apa pun, lalu membersihkan semuanya. Workflow `.github/workflows/uji.yml` menjalankan semua uji ini di Windows dengan PowerShell 5.1 dan 7.

## Keterbatasan (penting)

- **Bukan pengganti antivirus/EDR.** Pelindung Laptop berjalan di user-mode dan memanfaatkan Microsoft Defender sebagai mesin pemindai. Malware dengan hak admin atau rootkit bisa menghentikan atau mengelabui alat yang berjalan di sistem yang sama. Untuk perangkat dinas, padukan dengan EDR dan SIEM instansi.
- Atribusi proses pada serangan ransomware memakai statistik I/O (bukan driver kernel), sehingga bisa meleset bila beberapa program menulis besar secara bersamaan. Controlled Folder Access dari Defender tetap menjadi lapisan blokir utama.
- Proses yang berumur sangat pendek (< 1 detik) bisa terlewat oleh sensor proses.
- Controlled Folder Access dapat memblokir aplikasi sah yang menyimpan ke Documents. Izinkan lewat *Windows Security → Ransomware protection* atau `aplikasi_diizinkan_cfa`.
- Heuristik phishing tidak membuka tautan dan tidak memakai reputasi online; situs phishing dengan domain netral tanpa nama merek bisa lolos. Network Protection dan SmartScreen (diaktifkan oleh `perkuat`) melengkapi kekurangan ini.

## Bila ada temuan serius

Jika temuan High/skor ≥ 80 sudah terkonfirmasi: **putuskan laptop dari jaringan** (`pantau -Interaktif` lalu setujui isolasi, atau cabut Wi-Fi/LAN), **jangan matikan laptop** (bukti di memori akan hilang), lalu hubungi tim TI/CSIRT instansi untuk akuisisi forensik. Jangan membayar tebusan.

## Kontribusi

Pull request dan Issues sangat diterima, terutama: domain resmi baru di `data/domain-resmi.txt`, pola IoC baru di `pola-ioc.txt`, pengurangan false positive, dan hasil uji di berbagai versi serta bahasa Windows. Lihat juga [docs/ARSITEKTUR.md](docs/ARSITEKTUR.md).

## Lisensi

Dirilis di bawah [Lisensi MIT](LICENSE). © 2026 Akademi Kecerdasan Buatan Indonesia (AKBI).

Anda bebas memakai, menyalin, memodifikasi, dan mendistribusikan alat ini, termasuk untuk keperluan komersial, selama pemberitahuan hak cipta dan lisensi tetap disertakan. Alat ini disediakan "apa adanya" tanpa jaminan apa pun.
