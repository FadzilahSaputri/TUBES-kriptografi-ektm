import numpy as np
import streamlit as st
from PIL import Image
from core_penerbit import (
    muat_private_key_dari_angka,
    parse_stego_key,
    rsa_sign,
    lsb_embed,
    evaluate_mse_psnr,
)

try:
    import matplotlib.pyplot as plt

    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

st.set_page_config(
    page_title="Web Penerbit e-KTM ITERA",
    layout="wide",
)

st.title("Web Penerbit e-KTM ITERA")
st.caption(
    "Sistem penerbitan e-KTM terproteksi menggunakan Digital Signature RSA-2048 (PSS + SHA-256) "
    "dan modifikasi steganografi Randomized LSB."
)

DEFAULT_N = (
    "2706638925300306514993292093746179395830930765324504305285751912332680906776389980334878971215330331"
    "7789807316637515564991419687020529474756869882594194408129201384486164751167484731982346928557890867"
    "2249503994442781093592727843464817135468408966460251217922224082880442720980840309260407686394825417"
    "4137533336096472602986933189192422829714280633052463219769477076238545402189833502819842413229493986"
    "0215687988119372988538960263063240878115168895198044017048480097963908450742574773712517239539409250"
    "5691850081239500516100082170031870664498268236761852069579733092880714568907658148057013703594446200"
    "02232462233523491"
)
DEFAULT_D = (
    "6484625644384509932582690054466276421508363124913057410233033805558934534346931851660604264238141691"
    "6287999081768153965502353817805643155453406848276964691585006261884052648192053575723762195210602171"
    "5569157417755363739726599666472805629271590610933615285747867836084543293632705817454612095141424125"
    "5355063423716467871756822315663365453470915325566264081787120966825001337760690621134871889981589236"
    "6331908485840517343392726631203863424384939531008883238376266515687518370963611276967599565811651294"
    "1884972247077350550326556251697667846257269394979393321263751114106320819812590435201343154789716078"
    "7871833794870717"
)
DEFAULT_STEGO_KEY = "134f9aaff373796f49cb66b7ff930cf92a5d322bcedf79ce045efa1454581248"

with st.sidebar:
    st.header("Konfigurasi Kunci")

    priv_key = None
    stego_key_bytes = None

    input_n = st.text_area("Modulus (n)", value=DEFAULT_N, height=100, placeholder="Tempel bilangan bulat Modulus (n)")
    input_d = st.text_area("Eksponen Privat (d)", value=DEFAULT_D, height=100, placeholder="Tempel bilangan bulat Eksponen Privat (d)")
    input_stego = st.text_input(
        "Kunci Steganografi",
        value=DEFAULT_STEGO_KEY,
        placeholder="Tempel 64 karakter hex kunci steganografi",
    )

    if input_n.strip() and input_d.strip():
        try:
            priv_key = muat_private_key_dari_angka(
                int(input_n.strip()),
                int(input_d.strip()),
            )
        except Exception as e:
            st.error(f"Parameter Private Key tidak valid: {e}")

    if input_stego:
        try:
            stego_key_bytes = parse_stego_key(input_stego)
        except Exception as e:
            st.error(f"Kunci Steganografi tidak valid: {e}")

st.subheader("Input Data")

col_input1, col_input2 = st.columns(2)
with col_input1:
    nim = st.text_input("NIM Mahasiswa", placeholder="Contoh: 122140162")
with col_input2:
    nama = st.text_input("Nama Lengkap Mahasiswa", placeholder="Contoh: Nashrullah Fathul Qoriib")

file_ktm = st.file_uploader(
    "Unggah Citra e-KTM Asli",
    type=["png", "jpg", "jpeg"],
)

if file_ktm is not None:
    col1, col2 = st.columns([1, 1.3])
    citra_asli = Image.open(file_ktm).convert("RGB")

    with col1:
        st.image(citra_asli, caption="Pratinjau Citra e-KTM Asli", width="stretch")

    with col2:
        st.markdown("**Metadata Citra:**")
        st.write(f"- **Nama Berkas:** `{file_ktm.name}`")
        st.write(f"- **Format Berkas:** `{Image.open(file_ktm).format}`")
        st.write(f"- **Dimensi:** `{citra_asli.size[0]} x {citra_asli.size[1]} piksel`")
        st.write(f"- **Kapasitas Slot LSB:** `{citra_asli.size[0] * citra_asli.size[1] * 3:,} bit`")

        klik_terbit = st.button(
            "Terbitkan e-KTM Terproteksi",
            type="primary",
            width="stretch",
        )

    if klik_terbit:
        if priv_key is None or stego_key_bytes is None:
            st.warning("Silakan masukkan Eksponen Publik (e), Modulus (n), Eksponen Privat (d), dan Kunci Steganografi di sidebar terlebih dahulu.")
        elif not nim.strip() or not nama.strip():
            st.warning("NIM dan Nama Lengkap wajib diisi.")
        else:
            try:
                st.divider()
                plaintext = f"{nim.strip()}|{nama.strip()}"
                signature_hex = rsa_sign(plaintext, priv_key)
                signed_payload = f"{plaintext}|{signature_hex}"

                citra_stego, png_bytes = lsb_embed(
                    citra_asli, signed_payload, stego_key_bytes
                )

                st.subheader("Detail Hasil Penerbitan")
                col_res1, col_res2 = st.columns(2)
                with col_res1:
                    st.metric("NIM Mahasiswa", nim.strip())
                with col_res2:
                    st.metric("Nama Mahasiswa", nama.strip())

                total_bits_embedded = (4 + len(signed_payload.encode("utf-8"))) * 8
                w, h = citra_asli.size
                bpp = total_bits_embedded / (w * h)
                st.write(f"**Plaintext:** `{plaintext}`")
                st.write(
                    f"**Total Bit Disisipkan:** `{total_bits_embedded} bit` (`{bpp:.6f} bpp`)"
                )
                with st.expander("Lihat Detail Digital Signature (Hex)"):
                    st.code(signature_hex, language="text")

                st.subheader("Perbandingan Citra")
                col_img1, col_img2 = st.columns(2)
                with col_img1:
                    st.image(citra_asli, caption="Cover Image (KTM Asli)", width="stretch")
                with col_img2:
                    st.image(citra_stego, caption="Stego Image (e-KTM Terproteksi)", width="stretch")

                st.subheader("Evaluasi Kualitas Citra")
                mse_val, psnr_val, mse_kanal = evaluate_mse_psnr(citra_asli, citra_stego)

                m1, m2, m3 = st.columns(3)
                with m1:
                    st.metric("Resolusi Citra", f"{w} x {h} px")
                with m2:
                    st.metric("MSE Keseluruhan", f"{mse_val:.8f}")
                with m3:
                    psnr_label = "∞ dB" if psnr_val == float("inf") else f"{psnr_val:.4f} dB"
                    st.metric("PSNR", psnr_label)

                st.write(
                    f"**MSE per Kanal:** "
                    f"R = `{mse_kanal['Red']:.8f}`, "
                    f"G = `{mse_kanal['Green']:.8f}`, "
                    f"B = `{mse_kanal['Blue']:.8f}`"
                )

                if HAS_MATPLOTLIB:
                    with st.expander("Lihat Histogram RGB (Cover vs Stego)"):
                        cover_arr = np.array(citra_asli, dtype=np.uint8)
                        stego_arr = np.array(citra_stego, dtype=np.uint8)
                        kanal_info = [("Red", "red"), ("Green", "green"), ("Blue", "blue")]

                        fig_cover, axes_cover = plt.subplots(1, 3, figsize=(15, 4), sharey=True)
                        for idx, (nama_k, warna) in enumerate(kanal_info):
                            axes_cover[idx].hist(
                                cover_arr[:, :, idx].ravel(),
                                bins=256,
                                range=(0, 255),
                                color=warna,
                                alpha=0.85,
                            )
                            axes_cover[idx].set_yscale("log")
                            axes_cover[idx].set_title(f"Cover - Kanal {nama_k}")
                            axes_cover[idx].set_xlabel("Intensitas (0-255)")
                            axes_cover[idx].grid(True, which="both", linestyle="--", alpha=0.25)
                        axes_cover[0].set_ylabel("Frekuensi (Log)")
                        fig_cover.tight_layout()
                        st.pyplot(fig_cover)
                        plt.close(fig_cover)

                        fig_stego, axes_stego = plt.subplots(1, 3, figsize=(15, 4), sharey=True)
                        for idx, (nama_k, warna) in enumerate(kanal_info):
                            axes_stego[idx].hist(
                                stego_arr[:, :, idx].ravel(),
                                bins=256,
                                range=(0, 255),
                                color=warna,
                                alpha=0.85,
                            )
                            axes_stego[idx].set_yscale("log")
                            axes_stego[idx].set_title(f"Stego - Kanal {nama_k}")
                            axes_stego[idx].set_xlabel("Intensitas (0-255)")
                            axes_stego[idx].grid(True, which="both", linestyle="--", alpha=0.25)
                        axes_stego[0].set_ylabel("Frekuensi (Log)")
                        fig_stego.tight_layout()
                        st.pyplot(fig_stego)
                        plt.close(fig_stego)

                st.download_button(
                    label="Unduh e-KTM Terproteksi (.png)",
                    data=png_bytes,
                    file_name=f"ktm_stego_{nim.strip()}.png",
                    mime="image/png",
                    type="primary",
                    width="stretch",
                )
            except Exception as e:
                st.error(f"Terjadi kesalahan saat memproses e-KTM: {e}")
