# Sistem Autentikasi e-KTM ITERA (RSA-PSS & Randomized LSB)

Repositori Tugas Besar Mata Kuliah Kriptografi — Program Studi Teknik Informatika, Institut Teknologi Sumatera (ITERA).

Proyek ini mengimplementasikan sistem penerbitan dan verifikasi keaslian Kartu Tanda Mahasiswa Elektronik (e-KTM) menggunakan kombinasi **Digital Signature RSA-2048 (PSS + SHA-256)** untuk menjamin integritas dan autentikasi data, serta **Steganografi Randomized LSB (dengan header 32-bit)** untuk menyisipkan *payload* tanda tangan secara tersembunyi ke dalam citra e-KTM.

## Arsitektur & Fitur Utama

1. **Web Penerbit (`web-penerbit/`)**
   * Input langsung Private Key RSA-2048 berbasis parameter angka `(n, d)` (tanpa PEM/unggah file kunci/generate) serta *Kunci Steganografi* 32-byte (64 karakter *hex*).
   * Penandatanganan digital *plaintext* berformat `NIM|Nama` menggunakan RSA-PSS dan SHA-256.
   * Penyisipan *payload* (`NIM|Nama|Signature_Hex`) ke kanal RGB citra e-KTM menggunakan urutan posisi acak deterministik (*Randomized LSB*).
   * Evaluasi kualitas citra (MSE, PSNR, dan Histogram RGB) serta ekspor citra e-KTM terproteksi dalam format *lossless* `.png`.

2. **Web Verifikator (`web-verifikator/`)**
   * Input langsung Public Key RSA-2048 berbasis parameter angka `(e, n)` dan *Kunci Steganografi* 32-byte (64 karakter *hex*) tanpa unggah file kunci (nilai default sudah tersedia untuk pengujian).
   * Ekstraksi *payload* dari citra e-KTM terproteksi menggunakan *Kunci Steganografi*.
   * Verifikasi keaslian tanda tangan digital menggunakan `Eksponen Publik (e)` dan `Modulus (n)` dari SIAKAD.

## Struktur Proyek

```text
TUBES-kriptografi-ektm/
├── web-penerbit/
│   ├── app_penerbit.py
│   └── core_penerbit.py
├── web-verifikator/
│   ├── app_verifikator.py
│   └── core_verifikator.py
├── .gitignore
├── requirements.txt
└── README.md
```

## Cara Instalasi & Menjalankan Secara Lokal


1. **Clone repositori**
```bash
git clone https://github.com/FadzilahSaputri/TUBES-kriptografi-ektm.git
cd TUBES-kriptografi-ektm
```

2. **Buat dan aktifkan virtual environment**
```bash
python -m venv .venv
# macOS / Linux:
source .venv/bin/activate
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Windows (CMD):
.venv\Scripts\activate
```


3. **Instal seluruh dependensi**
```bash
pip install -r requirements.txt
```


4. **Jalankan Aplikasi**

   * Web Penerbit
   ```bash
   streamlit run web-penerbit/app_penerbit.py
   ```
   * Web Verifikator
   ```bash
   streamlit run web-verifikator/app_verifikator.py
   ```

## Catatan Keamanan & Pengujian
* Manajemen kunci: Simpan nilai `Eksponen Privat (d)` secara rahasia di sisi penerbit. Bagikan hanya nilai `Eksponen Publik (e)`, `Modulus (n)`, dan `Kunci Steganografi` (64 karakter hex) ke pihak verifikator.

* Pengiriman citra: Kirim berkas `ktm_stego_*.png` sebagai Dokumen (bukan Foto) agar kompresi gambar tidak merusak bit LSB.

## Anggota Kelompok
* Nashrullah Fathul Qoriib - 122140162
* Danar Prayogo - 123140015
* Grace Exauditha Nababan - 123140115
* Fadzilah Saputri - 123140149
* Sahiva Syamdo Vinoza - 123140194

