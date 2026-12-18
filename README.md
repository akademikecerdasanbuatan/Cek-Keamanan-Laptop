# Cek Keamanan Laptop

Alat triage keamanan endpoint Windows berbasis PowerShell. Alat ini mengumpulkan indikator kompromi (IoC) dan memeriksa postur keamanan laptop. Hasilnya berupa ringkasan temuan yang diberi tingkat prioritas, supaya pengguna atau tim keamanan bisa cepat menilai apakah laptop perlu diperiksa lebih lanjut.

> **Status: versi awal, belum diuji luas.** Mohon laporkan bug, false positive, atau hasil uji di berbagai versi Windows melalui Issues.

## Prinsip

- **Read-only.** Skrip tidak mengubah, menghapus, atau memperbaiki apa pun.
- **Tanpa koneksi internet.** Tidak ada data yang dikirim ke mana pun. Semua hasil disimpan di Desktop.
- **Transparan.** Kode dan pola deteksi bisa dibaca dan diaudit siapa saja.

## Cakupan pemeriksaan

| Area | Yang diperiksa |
|---|---|
| Antivirus & patch | Status Microsoft Defender (real-time, behavior monitoring, tamper protection, umur signature), riwayat deteksi 90 hari, exclusion, AV pihak ketiga, update Windows terakhir |
| Konfigurasi | Firewall, BitLocker, UAC, RDP + NLA, SMBv1, Secure Boot, WDigest, LSA Protection, Credential Guard |
| Akun & akses | Akun lokal, anggota grup Administrators, login gagal (brute force), login RDP/jaringan yang berhasil, akun baru, penambahan ke grup istimewa, log yang dihapus |
| Proses | Proses tanpa tanda tangan digital dari folder rawan, command line mencurigakan, proses yang meniru nama proses sistem, Office/browser yang menjalankan shell |
| Jaringan | Koneksi TCP per proses, koneksi ke port yang sering dipakai C2/Tor, port terbuka, DNS cache, file hosts, proxy/PAC, tool remote access |
| Persistence | Run/RunOnce, folder Startup, scheduled task non-Microsoft, service, WMI event subscription, IFEO debugger, Winlogon, AppInit_DLLs |
| Log | Service baru (7045), blok skrip PowerShell yang ditandai Windows (4104 level Warning), perubahan konfigurasi Defender |
| Ransomware | Kandidat catatan tebusan, ekstensi file terenkripsi, jumlah shadow copy |
| Phishing & file | File eksekusi/skrip baru (14 hari) beserta SHA256, file berekstensi ganda, tanda Mark-of-the-Web |
| Kredensial | Ekstensi browser berizin luas, file yang namanya menandakan password atau kunci (isi file tidak dibaca), jumlah kredensial di Credential Manager |

## Cara pakai

1. Unduh atau clone repo ini. Pastikan `Cek-Keamanan-Laptop.ps1` dan `pola-ioc.txt` berada dalam satu folder.
2. Buka **Terminal (Admin)** atau **Windows PowerShell (Admin)**. Tanpa hak Administrator, log Security dan BitLocker akan dilewati.
3. Jalankan:

   ```powershell
   powershell -ExecutionPolicy Bypass -File ".\Cek-Keamanan-Laptop.ps1"
   ```

4. Tunggu 2–5 menit. Hasilnya tersimpan di Desktop:
   - `CekKeamanan-<NAMA_PC>-<waktu>\00_RINGKASAN.txt`: ringkasan dan daftar temuan
   - `00_TEMUAN.csv`: temuan dengan tingkat High / Medium / Low / Info
   - file CSV per area untuk analisis lanjutan
   - `CekKeamanan-<NAMA_PC>-<waktu>.zip`: arsip seluruh hasil

**Kebutuhan:** Windows 10/11, PowerShell 5.1 atau lebih baru.

## Membaca hasil

| Tingkat | Arti |
|---|---|
| **High** | Indikator kompromi atau kelemahan serius. Verifikasi segera. |
| **Medium** | Konfigurasi lemah atau aktivitas yang perlu dipastikan sah. |
| **Low** | Hardening yang disarankan. |
| **Info** | Konteks untuk analis. |

Temuan High belum tentu berarti laptop sudah diretas, karena sebagian bisa false positive (misalnya aplikasi sah tanpa tanda tangan digital). Jika temuan High sudah terkonfirmasi, putuskan laptop dari jaringan tetapi **jangan matikan dulu**, lalu hubungi tim keamanan atau CSIRT untuk akuisisi forensik.

## Catatan penting

- **Jangan matikan antivirus** atau menambahkan exclusion agar skrip bisa berjalan. Jika Defender memblokir skrip (`ScriptContainedMaliciousContent`), laporkan nama deteksinya dari *Windows Security → Protection history* melalui Issues.
- Pola deteksi command line ada di `pola-ioc.txt` (satu regex per baris), jadi bisa diperbarui tanpa mengubah kode.
- Hasil scan bisa memuat data sensitif, seperti command line yang berisi token dan riwayat DNS. Periksa dulu sebelum membagikannya.
- Alat ini adalah **triage**, bukan pengganti EDR atau forensik. Rootkit dan malware tingkat lanjut bisa menyembunyikan diri dari alat yang berjalan di sistem yang sama.

## Kontribusi

Pull request dan laporan Issues sangat diterima, terutama untuk:
- pola IoC baru di `pola-ioc.txt`
- pengurangan false positive
- hasil uji di berbagai versi dan bahasa Windows
- pemetaan temuan ke MITRE ATT&CK
