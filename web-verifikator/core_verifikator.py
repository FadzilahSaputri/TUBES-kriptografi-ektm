import hashlib
import numpy as np
from PIL import Image
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Atur algoritma hash SHA-256 dan padding PSS agar tanda tangan digital lebih aman
HASH_ALG = hashes.SHA256()
PSS_PADDING = padding.PSS(
    mgf=padding.MGF1(HASH_ALG),
    salt_length=padding.PSS.MAX_LENGTH,
)


def muat_public_key_dari_angka(e: int, n: int):
    """Merekonstruksi objek RSAPublicKey dari Eksponen Publik (e) dan Modulus (n) tanpa PEM."""
    return rsa.RSAPublicNumbers(e, n).public_key()


def parse_stego_key(hex_str: str) -> bytes:
    """Mengonversi stego_key format hex (64 karakter) kembali ke 32 bytes."""
    kunci_bytes = bytes.fromhex(hex_str.strip())
    if len(kunci_bytes) != 32:
        raise ValueError("Stego key harus berukuran tepat 32 byte (64 karakter hex).")
    return kunci_bytes


def rsa_verify(plaintext: str, signature_hex: str, pub_key) -> bool:
    """Memverifikasi digital signature RSA-PSS (SHA-256) format Hex."""
    try:
        pesan_bytes = plaintext.encode("utf-8")
        signature_bytes = bytes.fromhex(signature_hex.strip())
        pub_key.verify(signature_bytes, pesan_bytes, PSS_PADDING, HASH_ALG)
        return True
    except (InvalidSignature, ValueError):
        return False


def _lsb_position(jumlah_slot: int, jumlah_bit: int, stego_key: bytes) -> np.ndarray:
    """Menghasilkan urutan indeks slot kanal RGB secara acak deterministik dari stego_key."""
    if jumlah_bit > jumlah_slot:
        raise ValueError("Ukuran citra terlalu kecil untuk menampung payload.")

    digest = hashlib.sha256(stego_key).digest()
    seed = int.from_bytes(digest[:8], byteorder="big")
    rng = np.random.default_rng(seed)

    urutan_acak = rng.permutation(jumlah_slot)
    return urutan_acak[:jumlah_bit]


def lsb_extract(citra: Image.Image, stego_key: bytes) -> str:
    """Mengekstrak header 32-bit (panjang byte) dan payload UTF-8 dari LSB citra."""
    citra_rgb = citra.convert("RGB")
    arr = np.array(citra_rgb, dtype=np.uint8)
    flat = arr.reshape(-1)
    total_slot = len(flat)

    if total_slot < 32:
        return ""

    # Baca 32 bit pertama untuk tahu berapa panjang pesan yang tersimpan
    posisi_header = _lsb_position(total_slot, 32, stego_key)
    header_bits = flat[posisi_header] & 1
    header_bytes = np.packbits(header_bits)

    panjang_byte = int(header_bytes.view(">u4")[0])
    panjang_bit = panjang_byte * 8
    total_bit = 32 + panjang_bit

    # Batalkan jika panjang pesan tidak wajar atau melebihi kapasitas gambar
    if panjang_bit <= 0 or total_bit > total_slot:
        return ""

    # Ambil posisi bit isi pesan (setelah 32 bit header) lalu ubah kembali jadi teks
    posisi_semua = _lsb_position(total_slot, total_bit, stego_key)
    posisi_payload = posisi_semua[32:]
    payload_bits = flat[posisi_payload] & 1
    packed_bytes = np.packbits(payload_bits)

    return packed_bytes.tobytes().decode("utf-8", errors="replace")
