import os
import io
import base64
import hashlib
import numpy as np
from PIL import Image
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HASH_ALG = hashes.SHA256()
PSS_PADDING = padding.PSS(
    mgf=padding.MGF1(HASH_ALG),
    salt_length=padding.PSS.MAX_LENGTH,
)

def buat_kunci_baru():
    """Membangkitkan pasangan kunci RSA-2048 (PEM) dan stego_key (32 byte)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    stego_key_bytes = os.urandom(32)
    stego_key_hex = stego_key_bytes.hex()

    return private_key, private_pem, public_pem, stego_key_bytes, stego_key_hex


def muat_private_key(pem_bytes: bytes):
    """Memuat objek private key RSA dari berkas .pem."""
    return serialization.load_pem_private_key(pem_bytes, password=None)


def parse_stego_key(hex_str: str) -> bytes:
    """Mengonversi stego_key format hex (64 karakter) kembali ke 32 bytes."""
    kunci_bytes = bytes.fromhex(hex_str.strip())
    if len(kunci_bytes) != 32:
        raise ValueError("Stego key harus berukuran tepat 32 byte (64 karakter hex).")
    return kunci_bytes

def tanda_tangani_rsa(plaintext: str, priv_key) -> str:
    """Membuat digital signature RSA-PSS (SHA-256) dalam format Base64 URL-Safe."""
    pesan_bytes = plaintext.encode("utf-8")
    signature_bytes = priv_key.sign(pesan_bytes, PSS_PADDING, HASH_ALG)
    signature_b64 = base64.urlsafe_b64encode(signature_bytes).decode("ascii")
    return signature_b64

def _urutan_posisi_lsb(jumlah_slot: int, jumlah_bit: int, stego_key: bytes) -> np.ndarray:
    """Menghasilkan urutan indeks slot kanal RGB secara acak deterministik dari stego_key."""
    if jumlah_bit > jumlah_slot:
        raise ValueError("Ukuran citra terlalu kecil untuk menampung payload.")

    digest = hashlib.sha256(stego_key).digest()
    potongan_digest = digest[:8]
    seed = int.from_bytes(potongan_digest, byteorder="big")
    rng = np.random.default_rng(seed)

    urutan_acak = rng.permutation(jumlah_slot)
    return urutan_acak[:jumlah_bit]


def sisipkan_lsb(citra: Image.Image, pesan: str, stego_key: bytes) -> tuple[Image.Image, bytes]:
    """Menyisipkan payload ke LSB citra pada posisi acak dan mengembalikan citra + bytes PNG."""
    citra_rgb = citra.convert("RGB")
    arr = np.array(citra_rgb, dtype=np.uint8)
    flat = arr.reshape(-1)

    data_bytes = pesan.encode("utf-8")
    panjang_bit = len(data_bytes) * 8

    header_bits = [(panjang_bit >> (31 - i)) & 1 for i in range(32)]
    data_bits = [
        (byte_val >> bit_idx) & 1
        for byte_val in data_bytes
        for bit_idx in range(7, -1, -1)
    ]

    semua_bits = header_bits + data_bits
    posisi_lsb = _urutan_posisi_lsb(len(flat), len(semua_bits), stego_key)

    for pos, bit in zip(posisi_lsb, semua_bits):
        flat[pos] = (flat[pos] & 0xFE) | bit

    arr_stego = flat.reshape(arr.shape)
    img_stego = Image.fromarray(arr_stego)

    buffer = io.BytesIO()
    img_stego.save(buffer, format="PNG")
    png_bytes = buffer.getvalue()

    return img_stego, png_bytes