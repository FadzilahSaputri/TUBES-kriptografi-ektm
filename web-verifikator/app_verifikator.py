import os
import streamlit as st
from PIL import Image
from core_verifikator import (
    muat_public_key,
    parse_stego_key,
    verifikasi_rsa,
    ekstrak_lsb,
)

st.set_page_config(
    page_title="Web Verifikator e-KTM ITERA",
    layout="wide",
)

st.title("Web Verifikator e-KTM ITERA")
st.caption(
    "Sistem pemeriksaan keaslian e-KTM menggunakan Digital Signature RSA-2048 (PSS + SHA-256) "
    "dan ekstraksi steganografi Randomized LSB."
)

with st.sidebar:
    st.header("Konfigurasi Kunci")
    mode_kunci = st.radio(
        "Pilih sumber kunci:",
        ["Muat Otomatis dari Folder Proyek", "Unggah / Input Manual"],
    )

    pub_key = None
    stego_key_bytes = None

    if mode_kunci == "Muat Otomatis dari Folder Proyek":
        if os.path.exists("public_key.pem") and os.path.exists("stego_key.txt"):
            try:
                with open("public_key.pem", "rb") as f:
                    pub_key = muat_public_key(f.read())
                with open("stego_key.txt", "r", encoding="utf-8") as f:
                    stego_key_bytes = parse_stego_key(f.read())
                st.success("`public_key.pem` dan `stego_key.txt` berhasil dimuat otomatis.")
            except Exception as e:
                st.error(f"Gagal memuat file kunci lokal: {e}")
        else:
            st.warning(
                "File `public_key.pem` atau `stego_key.txt` tidak ditemukan di folder proyek. "
                "Gunakan mode **Unggah / Input Manual**."
            )
    else:
        file_pub = st.file_uploader("Unggah Public Key (.pem)", type=["pem"])
        input_stego = st.text_input(
            "Masukkan Stego Key (64 karakter hex)",
            type="password",
            placeholder="Tempel isi stego_key.txt di sini",
        )

        if file_pub is not None:
            try:
                pub_key = muat_public_key(file_pub.read())
                st.success("Public Key berhasil dimuat.")
            except Exception as e:
                st.error(f"Gagal memuat Public Key: {e}")

        if input_stego:
            try:
                stego_key_bytes = parse_stego_key(input_stego)
                st.success("Stego Key valid (32 byte).")
            except Exception as e:
                st.error(f"Stego Key tidak valid: {e}")

st.subheader("1. Unggah Berkas e-KTM untuk Diuji")

file_ktm_uji = st.file_uploader(
    "Unggah Citra e-KTM Terproteksi (Format wajib .png lossless)",
    type=["png"],
    help="Format JPEG/JPG akan merusak bit steganografi LSB dan menyebabkan verifikasi gagal.",
)

if file_ktm_uji is not None:
    col1, col2 = st.columns([1, 1.3])
    citra_uji = Image.open(file_ktm_uji)

    with col1:
        st.image(citra_uji, caption="Pratinjau e-KTM yang Diuji", width="stretch")

    with col2:
        st.markdown("**Metadata Citra:**")
        st.write(f"- **Nama Berkas:** `{file_ktm_uji.name}`")
        st.write(f"- **Format Berkas:** `{citra_uji.format}`")
        st.write(f"- **Dimensi:** `{citra_uji.size[0]} x {citra_uji.size[1]} piksel`")
        st.write(f"- **Kapasitas Slot LSB:** `{citra_uji.size[0] * citra_uji.size[1] * 3:,} bit`")

        klik_verifikasi = st.button(
            "Verifikasi Keaslian e-KTM",
            type="primary",
            width="stretch",
        )

    if klik_verifikasi:
        if pub_key is None or stego_key_bytes is None:
            st.warning("Silakan muat atau unggah Public Key dan Stego Key di sidebar terlebih dahulu.")
        else:
            st.divider()
            st.subheader("2. Hasil Pemeriksaan Autentikasi")

            payload_ekstrak = ekstrak_lsb(citra_uji, stego_key_bytes)
            bagian = payload_ekstrak.split("|", 2)

            struktur_valid = (
                len(bagian) == 3
                and bagian[0].strip().isdigit()
                and len(bagian[1].strip()) > 0
                and "\ufffd" not in bagian[1]
                and bagian[1].isprintable()
                and len(bagian[2].strip()) == 512
                and all(c in "0123456789abcdefABCDEF" for c in bagian[2].strip())
            )

            if struktur_valid:
                nim_uji, nama_uji, sig_uji = bagian
                plaintext_uji = f"{nim_uji}|{nama_uji}"
                is_valid = verifikasi_rsa(plaintext_uji, sig_uji, pub_key)
            else:
                nim_uji, nama_uji, sig_uji = "", "", ""
                is_valid = False

            if is_valid:
                st.success(
                    "STATUS: **VALID & ASLI** — e-KTM diterbitkan secara resmi oleh SIAKAD ITERA dan citra terbukti utuh."
                )
                col_res1, col_res2 = st.columns(2)
                with col_res1:
                    st.metric("NIM Mahasiswa", nim_uji)
                with col_res2:
                    st.metric("Nama Mahasiswa", nama_uji)

                with st.expander("Lihat Detail Digital Signature (Hex)"):
                    st.code(sig_uji, language="text")
            else:
                st.error(
                    "STATUS: **TIDAK VALID / PALSU** — Citra telah dimodifikasi, dikompresi, tidak memiliki tanda tangan digital, atau kunci tidak cocok."
                )
                if struktur_valid:
                    st.info(
                        f"Catatan: Ditemukan struktur teks (`NIM: {nim_uji}`, `Nama: {nama_uji}`), "
                        "namun verifikasi kriptografi RSA gagal (data/piksel berubah atau Public Key berbeda)."
                    )