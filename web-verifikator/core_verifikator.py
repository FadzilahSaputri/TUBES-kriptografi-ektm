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


def verifikasi_rsa(plaintext: str, signature_hex: str, pub_key) -> bool:
    """Memverifikasi digital signature RSA-PSS (SHA-256) format Hex."""
    try:
        pesan_bytes = plaintext.encode("utf-8")
        signature_bytes = bytes.fromhex(signature_hex.strip())
        pub_key.verify(signature_bytes, pesan_bytes, PSS_PADDING, HASH_ALG)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


def _urutan_posisi_lsb(jumlah_slot: int, jumlah_bit: int, stego_key: bytes) -> np.ndarray:
    """Menghasilkan urutan indeks slot kanal RGB secara acak deterministik dari stego_key."""
    if jumlah_bit > jumlah_slot:
        raise ValueError("Ukuran citra terlalu kecil untuk menampung payload.")

    digest = hashlib.sha256(stego_key).digest()
    seed = int.from_bytes(digest[:8], byteorder="big")
    rng = np.random.default_rng(seed)

    return rng.permutation(jumlah_slot)[:jumlah_bit]


def ekstrak_lsb(citra: Image.Image, stego_key: bytes) -> str:
    """Mengekstrak header 32-bit (panjang byte) dan payload UTF-8 dari LSB citra."""
    citra_rgb = citra.convert("RGB")
    arr = np.array(citra_rgb, dtype=np.uint8)
    flat = arr.reshape(-1)
    total_slot = len(flat)

    if total_slot < 32:
        return ""

    # Baca 32 bit header pertama untuk mendapatkan panjang_byte
    posisi_header = _urutan_posisi_lsb(total_slot, 32, stego_key)
    header_bytes = np.packbits(flat[posisi_header] & 1)
    panjang_byte = int(header_bytes.view(">u4")[0])
    total_bit = 32 + (panjang_byte * 8)

    if panjang_byte <= 0 or total_bit > total_slot:
        return ""

    # Ekstrak payload sesuai urutan PRNG
    posisi_semua = _urutan_posisi_lsb(total_slot, total_bit, stego_key)
    posisi_payload = posisi_semua[32:]
    packed_bytes = np.packbits(flat[posisi_payload] & 1)

    return packed_bytes.tobytes().decode("utf-8", errors="replace")