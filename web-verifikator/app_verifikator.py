import streamlit as st
from PIL import Image
from core_verifikator import (
    muat_public_key_dari_angka,
    parse_stego_key,
    rsa_verify,
    lsb_extract,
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

DEFAULT_E = "65537"
DEFAULT_N = (
    "2706638925300306514993292093746179395830930765324504305285751912332680906776389980334878971215330331"
    "7789807316637515564991419687020529474756869882594194408129201384486164751167484731982346928557890867"
    "2249503994442781093592727843464817135468408966460251217922224082880442720980840309260407686394825417"
    "4137533336096472602986933189192422829714280633052463219769477076238545402189833502819842413229493986"
    "0215687988119372988538960263063240878115168895198044017048480097963908450742574773712517239539409250"
    "5691850081239500516100082170031870664498268236761852069579733092880714568907658148057013703594446200"
    "02232462233523491"
)
DEFAULT_STEGO_KEY = "134f9aaff373796f49cb66b7ff930cf92a5d322bcedf79ce045efa1454581248"

with st.sidebar:
    st.header("Konfigurasi Kunci")

    pub_key = None
    stego_key_bytes = None

    input_e = st.text_input("Eksponen Publik (e)", value=DEFAULT_E)
    input_n = st.text_area("Modulus (n)", value=DEFAULT_N, height=100, placeholder="Tempel bilangan bulat Modulus (n)")
    input_stego = st.text_input(
        "Kunci Steganografi",
        value=DEFAULT_STEGO_KEY,
        placeholder="Tempel 64 karakter hex kunci steganografi",
    )

    if input_e.strip() and input_n.strip():
        try:
            pub_key = muat_public_key_dari_angka(
                int(input_e.strip()),
                int(input_n.strip()),
            )
        except Exception as e:
            st.error(f"Parameter RSA tidak valid: {e}")

    if input_stego:
        try:
            stego_key_bytes = parse_stego_key(input_stego)
        except Exception as e:
            st.error(f"Stego Key tidak valid: {e}")

st.subheader("Input Data")

file_ktm_uji = st.file_uploader(
    "Unggah Citra e-KTM Terproteksi",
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
            st.warning("Silakan masukkan Eksponen Publik (e), Modulus (n), dan Stego Key di sidebar terlebih dahulu.")
        else:
            st.divider()
            st.subheader("Hasil Pemeriksaan")

            payload_lsb = lsb_extract(citra_uji, stego_key_bytes)
            bagian = payload_lsb.split("|", 2)

            if len(bagian) == 3:
                nim_uji, nama_uji, sig_uji = bagian
                plaintext_uji = f"{nim_uji}|{nama_uji}"
                status_valid = rsa_verify(plaintext_uji, sig_uji, pub_key)
            else:
                nim_uji, nama_uji, sig_uji = "", "", ""
                status_valid = False

            if status_valid:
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
                if len(bagian) == 3 and nim_uji.isprintable() and nama_uji.isprintable():
                    st.info(
                        f"Catatan: Ditemukan struktur teks (`NIM: {nim_uji}`, `Nama: {nama_uji}`), "
                        "namun verifikasi kriptografi RSA gagal (data/piksel berubah atau Public Key berbeda)."
                    )
