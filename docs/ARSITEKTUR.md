# Arsitektur Pelindung Laptop

```
                     ┌──────────────────────── PelindungLaptop.ps1 (CLI) ────────────────────────┐
                     │  pindai   pantau   perkuat   analisis   karantina   pasang   status ...   │
                     └──────┬────────┬─────────┬─────────┬─────────────────────────────────────────┘
                            │        │         │         │
   ┌────────────────────────▼─┐ ┌────▼───────────────┐ ┌▼──────────────┐ ┌▼───────────────────────────┐
   │ Pemindai.ps1             │ │ Pantau.ps1 (sensor)│ │ Perkuat.ps1   │ │ AgenAI.ps1                  │
   │ triage + Defender +      │ │ FileSystemWatcher  │ │ Defender/ASR/ │ │ loop tool-use Claude API    │
   │ heuristik file & domain  │ │ WMI proses baru    │ │ CFA/SmartScr. │ │ alat lokal read-only        │
   └────────────┬─────────────┘ │ DNS cache, TCP     │ │ + cadangan    │ │ usulan tindakan → kebijakan │
                │               └─────────┬──────────┘ └───────────────┘ └──────────────┬──────────────┘
                │                         │ peristiwa {Jenis, Skor 0-100, Alasan, MITRE}│
                ▼                         ▼                                              │
        ┌──────────────────────────────────────────────┐                                 │
        │ Analisis.ps1 (fungsi murni, teruji unit)     │◄────────────────────────────────┘
        │ skor domain/URL/HTML/nama file/proses,       │
        │ entropi, header file, pola ransomware        │
        └──────────────────────┬───────────────────────┘
                               ▼
        ┌──────────────────────────────────────────────┐      ┌────────────────────────────┐
        │ Kebijakan.ps1                                │─────►│ Karantina.ps1              │
        │ Get-KeputusanTindakan (murni): peristiwa+mode│      │ pindah + XOR + metadata,   │
        │ → [Notifikasi, HentikanProses, Karantina,    │      │ pulihkan dengan cek hash   │
        │    BlokirIP, BlokirDomain, AktifkanCFA,      │      └────────────────────────────┘
        │    IsolasiJaringan, AnalisisAI]              │
        │ Invoke-Tindakan: pengaman + log audit        │
        └──────────────────────────────────────────────┘
                               │
                    %ProgramData%\PelindungLaptop\log\*.jsonl  (siap dikirim ke SIEM)
```

## Alur satu peristiwa (contoh: dokumen phishing)

1. Pegawai membuka `Undangan_Rapat.docm` dari email; makro menjalankan `powershell -w hidden -enc ...`.
2. **Sensor proses** (WMI `__InstanceCreationEvent`) menerima proses baru dalam ±1 detik.
3. `Get-SkorProses`: induk `WINWORD.EXE` → shell (+55), pola IoC (+40), base64 (+20) → skor 100, MITRE T1566.001/T1204.002/T1059/T1027.
4. `Get-KeputusanTindakan` (mode seimbang, ambang 90): `Notifikasi`, `HentikanProses` (otomatis), `AnalisisAI` (bila aktif).
5. `Invoke-Tindakan` memastikan proses bukan proses sistem yang sah, menghentikan proses dan anaknya, lalu mencatat ke `tindakan.jsonl`.
6. **Agen AI** (proses terpisah) memanggil `detail_proses`, `info_file` (dokumen asal + URL unduhan), `koneksi_jaringan`, `cek_persistence`, lalu `laporan_akhir`: vonis, rangkaian serangan, dan langkah lanjut. Bila ada persistence yang tertinggal, agen mengusulkan `Karantina`; usulan itu kembali melewati kebijakan lokal.

## Keputusan desain

- **PowerShell, bukan layanan kernel.** Bisa langsung dipakai di laptop instansi tanpa instalasi atau kompilasi, mudah diaudit, dan meneruskan tradisi alat triage. Konsekuensinya: tidak ada pemblokiran pra-eksekusi. Karena itu `perkuat` mengaktifkan lapisan pencegahan Defender (ASR, CFA, Network Protection) dan Pelindung Laptop berperan sebagai lapisan deteksi dan respons di atasnya.
- **AI bukan di jalur kritis.** Keputusan real-time diambil secara deterministik oleh aturan lokal (cepat, bisa diaudit, tetap jalan tanpa internet). Agen AI dipakai untuk investigasi, korelasi, dan penjelasan, di mana penalaran memberi nilai tambah dan latensi beberapa detik masih dapat diterima.
- **Loop agen manual di Messages API**, bukan agen terkelola: alat investigasi harus berjalan *di laptop itu sendiri*, dan setiap tindakan harus melewati gerbang persetujuan lokal. PowerShell tidak memiliki SDK resmi, sehingga panggilan memakai HTTP langsung (`anthropic-version: 2026-10-21`).
- **Pertahanan prompt injection berlapis:** data dibungkus `<data_tidak_tepercaya>`, prompt sistem melarang mengikuti instruksi di dalam data, agen tidak punya alat tulis, dan tindakan otomatis hanya untuk target yang muncul dalam bukti.
- **Semua bisa dibatalkan**, dan mode `pantau` menjamin tidak ada perubahan sama sekali.

## Menambah sensor atau aturan

1. Tulis fungsi penilaian murni di `Analisis.ps1` yang mengembalikan `{ Skor; Alasan[]; Mitre[] }`.
2. Tambahkan uji di `tests/Uji.ps1`, baik kasus positif maupun kasus sah (false positive).
3. Panggil dari sensor di `Pantau.ps1` atau dari `Pemindai.ps1`, lalu bungkus dengan `New-Peristiwa`.
4. Bila jenis peristiwa baru butuh respons khusus, tambahkan cabang di `Get-KeputusanTindakan` beserta ujinya.
