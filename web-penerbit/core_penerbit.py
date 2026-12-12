import io
import hashlib
import numpy as np
from PIL import Image
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Atur algoritma hash SHA-256 dan padding PSS agar tanda tangan digital lebih aman
HASH_ALG = hashes.SHA256()
PSS_PADDING = padding.PSS(
    mgf=padding.MGF1(HASH_ALG),
    salt_length=padding.PSS.MAX_LENGTH,
)


def muat_private_key_dari_angka(n: int, d: int, e: int = 65537):
    """Merekonstruksi objek RSAPrivateKey dari Modulus (n) dan Eksponen Privat (d) dengan e=65537."""
    p, q = rsa.rsa_recover_prime_factors(n, e, d)
    dmp1 = rsa.rsa_crt_dmp1(d, p)
    dmq1 = rsa.rsa_crt_dmq1(d, q)
    iqmp = rsa.rsa_crt_iqmp(p, q)

    pub_numbers = rsa.RSAPublicNumbers(e, n)
    priv_numbers = rsa.RSAPrivateNumbers(
        p=p,
        q=q,
        d=d,
        dmp1=dmp1,
        dmq1=dmq1,
        iqmp=iqmp,
        public_numbers=pub_numbers,
    )
    return priv_numbers.private_key()


def parse_stego_key(hex_str: str) -> bytes:
    """Mengonversi stego_key format hex (64 karakter) kembali ke 32 bytes."""
    kunci_bytes = bytes.fromhex(hex_str.strip())
    if len(kunci_bytes) != 32:
        raise ValueError("Stego key harus berukuran tepat 32 byte (64 karakter hex).")
    return kunci_bytes


def rsa_sign(plaintext: str, priv_key) -> str:
    """Ubah teks jadi byte lalu buat tanda tangan digital RSA-PSS (SHA-256) dalam format hex."""
    pesan_bytes = plaintext.encode("utf-8")
    signature_bytes = priv_key.sign(pesan_bytes, PSS_PADDING, HASH_ALG)
    return signature_bytes.hex()


def _lsb_position(jumlah_slot: int, jumlah_bit: int, stego_key: bytes) -> np.ndarray:
    """Menghasilkan urutan indeks slot kanal RGB secara acak deterministik dari stego_key."""
    if jumlah_bit > jumlah_slot:
        raise ValueError("Ukuran citra terlalu kecil untuk menampung payload.")

    digest = hashlib.sha256(stego_key).digest()
    seed = int.from_bytes(digest[:8], byteorder="big")

    rng = np.random.default_rng(seed)
    urutan_acak = rng.permutation(jumlah_slot)
    return urutan_acak[:jumlah_bit]


def lsb_embed(citra: Image.Image, pesan: str, stego_key: bytes) -> tuple[Image.Image, bytes]:
    """Menyisipkan payload (header 4-byte panjang byte + data UTF-8) ke LSB citra dan ekspor PNG."""
    citra_rgb = citra.convert("RGB")
    arr = np.array(citra_rgb, dtype=np.uint8)
    shape = arr.shape
    flat = arr.reshape(-1)

    data_bytes = pesan.encode("utf-8")
    header_bytes = len(data_bytes).to_bytes(4, byteorder="big")
    gabungan_bytes = header_bytes + data_bytes
    bit_arr = np.unpackbits(np.frombuffer(gabungan_bytes, dtype=np.uint8))

    posisi_lsb = _lsb_position(len(flat), len(bit_arr), stego_key)
    flat[posisi_lsb] = (flat[posisi_lsb] & 0xFE) | bit_arr

    arr_stego = flat.reshape(shape)
    img_stego = Image.fromarray(arr_stego)

    buffer = io.BytesIO()
    img_stego.save(buffer, format="PNG")
    png_bytes = buffer.getvalue()

    return img_stego, png_bytes


def evaluate_mse_psnr(cover_img: Image.Image, stego_img: Image.Image) -> tuple[float, float, dict]:
    """Menghitung MSE keseluruhan, PSNR (dB), dan MSE per kanal RGB antara citra cover dan stego."""
    cover_arr = np.array(cover_img.convert("RGB"), dtype=np.float64)
    stego_arr = np.array(stego_img.convert("RGB"), dtype=np.float64)

    mse = float(np.mean((cover_arr - stego_arr) ** 2))
    psnr = float("inf") if mse == 0 else float(10.0 * np.log10((255.0 ** 2) / mse))

    kanal_nama = ("Red", "Green", "Blue")
    mse_per_kanal = {
        nama: float(np.mean((cover_arr[:, :, idx] - stego_arr[:, :, idx]) ** 2))
        for idx, nama in enumerate(kanal_nama)
    }

    return mse, psnr, mse_per_kanal
