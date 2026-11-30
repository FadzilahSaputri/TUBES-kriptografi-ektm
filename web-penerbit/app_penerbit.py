import streamlit as st
from PIL import Image
from core_penerbit import (
    buat_kunci_baru,
    muat_private_key,
    parse_stego_key,
    tanda_tangani_rsa,
    sisipkan_lsb,
)

st.set_page_config(
    page_title="Web Penerbit e-KTM ITERA",
    layout="wide",
)

st.title("Web Penerbit e-KTM ITERA")
st.caption(
    "Sistem penerbitan e-KTM terproteksi menggunakan Digital Signature RSA-2048 (PSS + SHA-256) "
    "dan modifikasi steganografi Randomized LSB."
)

with st.sidebar:
    st.header("Manajemen Kunci")
    mode_kunci = st.radio(
        "Pilih sumber kunci:",
        ["Generate Kunci Baru", "Gunakan Kunci yang Sudah Ada"],
    )

    priv_key = None
    stego_key_bytes = None

    if mode_kunci == "Generate Kunci Baru":
        if st.button("Buat Pasangan Kunci Baru", width="stretch"):
            priv, priv_pem, pub_pem, stego_bytes, stego_hex = buat_kunci_baru()
            st.session_state["priv_key"] = priv
            st.session_state["priv_pem"] = priv_pem
            st.session_state["pub_pem"] = pub_pem
            st.session_state["stego_bytes"] = stego_bytes
            st.session_state["stego_hex"] = stego_hex
            st.success("Kunci RSA-2048 dan Stego Key berhasil dibuat.")

        if "priv_key" in st.session_state:
            priv_key = st.session_state["priv_key"]
            stego_key_bytes = st.session_state["stego_bytes"]

            st.subheader("Unduh Kunci")
            st.download_button(
                "Unduh Private Key (.pem)",
                data=st.session_state["priv_pem"],
                file_name="private_key.pem",
                mime="application/x-pem-file",
                width="stretch",
            )
            st.download_button(
                "Unduh Public Key (.pem)",
                data=st.session_state["pub_pem"],
                file_name="public_key.pem",
                mime="application/x-pem-file",
                width="stretch",
            )
            st.download_button(
                "Unduh Stego Key (.txt)",
                data=st.session_state["stego_hex"],
                file_name="stego_key.txt",
                mime="text/plain",
                width="stretch",
            )
            st.caption("Stego Key (Hex 64 karakter):")
            st.code(st.session_state["stego_hex"], language="text")
            st.info(
                "Bagikan **public_key.pem** dan **stego_key.txt** ke Web Verifikator (Perpustakaan/Parkir). "
                "Simpan **private_key.pem** secara rahasia."
            )

    else:
        file_priv = st.file_uploader("Unggah Private Key (.pem)", type=["pem"])
        input_stego = st.text_input(
            "Masukkan Stego Key (64 karakter hex)",
            type="password",
            placeholder="Tempel isi stego_key.txt di sini",
        )

        if file_priv is not None:
            try:
                priv_key = muat_private_key(file_priv.read())
                st.success("Private Key berhasil dimuat.")
            except Exception as e:
                st.error(f"Gagal memuat Private Key: {e}")

        if input_stego:
            try:
                stego_key_bytes = parse_stego_key(input_stego)
                st.success("Stego Key valid (32 byte).")
            except Exception as e:
                st.error(f"Stego Key tidak valid: {e}")

st.subheader("1. Input Data & Citra e-KTM")

col_input1, col_input2 = st.columns(2)
with col_input1:
    nim = st.text_input("NIM Mahasiswa", placeholder="Contoh: 123140149")
with col_input2:
    nama = st.text_input("Nama Lengkap Mahasiswa", placeholder="Contoh: Fadzilah Saputri")

file_ktm = st.file_uploader(
    "Unggah Citra e-KTM Asli (.png / .jpg / .jpeg)",
    type=["png", "jpg", "jpeg"],
)

if st.button("Terbitkan e-KTM Terproteksi", type="primary"):
    if priv_key is None or stego_key_bytes is None:
        st.warning("Silakan buat atau unggah Private Key dan Stego Key di sidebar terlebih dahulu.")
    elif not nim.strip() or not nama.strip():
        st.warning("NIM dan Nama Lengkap wajib diisi.")
    elif file_ktm is None:
        st.warning("Silakan unggah berkas gambar e-KTM terlebih dahulu.")
    else:
        try:
            plaintext = f"{nim.strip()}|{nama.strip()}"
            signature_b64 = tanda_tangani_rsa(plaintext, priv_key)
            signed_payload = f"{plaintext}|{signature_b64}"

            citra_asli = Image.open(file_ktm).convert("RGB")
            citra_stego, png_bytes = sisipkan_lsb(citra_asli, signed_payload, stego_key_bytes)

            st.success("e-KTM berhasil ditandatangani dan disisipi payload steganografi!")

            st.subheader("2. Detail Hasil Penerbitan")
            st.write(f"**Plaintext:** `{plaintext}`")
            st.write(f"**Total Panjang Payload:** `{len(signed_payload)} karakter` (`{len(signed_payload.encode('utf-8')) * 8} bit`)")
            with st.expander("Lihat Digital Signature (Base64 URL-Safe)"):
                st.code(signature_b64, language="text")

            st.subheader("3. Perbandingan Citra")
            col_img1, col_img2 = st.columns(2)
            with col_img1:
                st.image(citra_asli, caption="KTM Asli", width="stretch")
            with col_img2:
                st.image(citra_stego, caption="e-KTM Terproteksi (Randomized LSB)", width="stretch")

            st.download_button(
                label="Unduh e-KTM Terproteksi (.png)",
                data=png_bytes,
                file_name=f"ktm_stego_{nim.strip()}.png",
                mime="image/png",
                type="primary",
            )
        except Exception as e:
            st.error(f"Terjadi kesalahan saat memproses e-KTM: {e}")