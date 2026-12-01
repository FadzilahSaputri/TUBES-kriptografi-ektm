import base64
import hashlib
import numpy as np
from PIL import Image
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

HASH_ALG = hashes.SHA256()
PSS_PADDING = padding.PSS(
    mgf=padding.MGF1(HASH_ALG),
    salt_length=padding.PSS.MAX_LENGTH,
)


def muat_public_key(pem_bytes: bytes):
    """Memuat objek public key RSA dari berkas .pem."""
    return serialization.load_pem_public_key(pem_bytes)


def parse_stego_key(hex_str: str) -> bytes:
    """Mengonversi stego_key format hex (64 karakter) kembali ke 32 bytes."""
    kunci_bytes = bytes.fromhex(hex_str.strip())
    if len(kunci_bytes) != 32:
        raise ValueError("Stego key harus berukuran tepat 32 byte (64 karakter hex).")
    return kunci_bytes


def verifikasi_rsa(plaintext: str, signature_b64: str, pub_key) -> bool:
    """Memverifikasi digital signature RSA-PSS (SHA-256) format Base64 URL-Safe."""
    try:
        pesan_bytes = plaintext.encode("utf-8")
        signature_bytes = base64.urlsafe_b64decode(signature_b64.strip().encode("ascii"))
        pub_key.verify(signature_bytes, pesan_bytes, PSS_PADDING, HASH_ALG)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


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


def ekstrak_lsb(citra: Image.Image, stego_key: bytes) -> str:
    """Mengekstrak header 32-bit (panjang dalam bit) dan payload dari LSB citra."""
    citra_rgb = citra.convert("RGB")
    arr = np.array(citra_rgb, dtype=np.uint8)
    flat = arr.reshape(-1)
    total_slot = len(flat)

    if total_slot < 32:
        return ""

    posisi_header = _urutan_posisi_lsb(total_slot, 32, stego_key)
    header_bits = [int(flat[pos] & 1) for pos in posisi_header]

    panjang_bit = 0
    for bit in header_bits:
        panjang_bit = (panjang_bit << 1) | bit

    total_bit = 32 + panjang_bit
    if panjang_bit <= 0 or panjang_bit % 8 != 0 or total_bit > total_slot:
        return ""

    posisi_semua = _urutan_posisi_lsb(total_slot, total_bit, stego_key)
    posisi_payload = posisi_semua[32:]
    payload_bits = [int(flat[pos] & 1) for pos in posisi_payload]

    data_bytes = bytearray()
    for i in range(0, len(payload_bits), 8):
        byte_val = 0
        for bit in payload_bits[i : i + 8]:
            byte_val = (byte_val << 1) | bit
        data_bytes.append(byte_val)

    return data_bytes.decode("utf-8", errors="replace")