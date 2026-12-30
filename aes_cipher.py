"""
aes_cipher.py — Pure AES-128 / AES-192 / AES-256 Cryptographic Engine
Coursework 2: Practical Implementation (Cryptology & Coding Theory - 2307 ST)

Implements symmetric AES encryption and decryption using PyCryptodome with:
  - Mode I:  AES-CBC (Cipher Block Chaining) with PKCS#7 padding and 128-bit random IV.
  - Mode II: AES-GCM (Galois/Counter Mode) with 96-bit random Nonce and 128-bit GHASH Tag.
  - Strict enforcement of 128-bit minimum user-supplied secret keys (128, 192, or 256 bits).
  - Strictly ZERO hard-coded cryptographic keys.
"""

from __future__ import annotations

import base64
import re
from typing import Any

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# Valid AES key lengths in bytes (octets): 16B = 128-bit, 24B = 192-bit, 32B = 256-bit
VALID_KEY_BYTE_LENGTHS = (16, 24, 32)
AES_BLOCK_BYTES = AES.block_size  # Fixed 16-byte (128-bit) Rijndael state block
GCM_NONCE_BYTES = 12              # NIST SP 800-38D recommended 96-bit (12-octet) nonce
GCM_TAG_BYTES = 16                # 128-bit (16-octet) GHASH authentication tag
MAX_PLAINTEXT_BYTES = 8192        # 8 KB (512 AES blocks) interactive specimen limit
MAX_WIRE_PAYLOAD_BYTES = MAX_PLAINTEXT_BYTES + 64
MAX_TELEMETRY_BLOCKS = 8          # First 8 blocks (128 octets) rendered as individual DOM chips


class CryptoValidationError(ValueError):
    """Raised when key length, encoding format, or ciphertext integrity fails."""

    def __init__(self, message: str, error_code: str = "VALIDATION_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code


# ---------------------------------------------------------------------------
# 1. Multi-Format Byte Parsing & Formatting (UTF-8, Hexadecimal, Base64, Binary)
# ---------------------------------------------------------------------------

def bytes_to_hex_list(data: bytes) -> list[str]:
    """Convert raw bytes into a list of uppercase 2-digit hexadecimal octets."""
    return [f"{byte:02X}" for byte in data]


def bytes_to_binary_str(data: bytes) -> str:
    """Convert raw bytes into space-separated 8-bit binary groups."""
    return " ".join(f"{byte:08b}" for byte in data)


def encode_all_views(data: bytes) -> dict[str, Any]:
    """
    Return the same raw byte buffer represented simultaneously in:
    UTF-8 (lossless check + safe preview), Hexadecimal, Base64, and 8-bit Binary.
    """
    try:
        utf8_text = data.decode("utf-8")
        is_valid_utf8 = True
    except UnicodeDecodeError:
        utf8_text = data.decode("utf-8", errors="replace")
        is_valid_utf8 = False

    return {
        "utf8": utf8_text,
        "is_valid_utf8": is_valid_utf8,
        "hex": " ".join(bytes_to_hex_list(data)),
        "hex_compact": data.hex().upper(),
        "base64": base64.b64encode(data).decode("ascii"),
        "binary": bytes_to_binary_str(data),
        "byte_length": len(data),
        "bit_length": len(data) * 8,
    }


def parse_encoded_input(raw_value: str, encoding: str, field_name: str = "Input") -> bytes:
    """
    Parse user input from UTF-8, HEX, B64 (Base64), or BIN (Binary) into raw bytes.
    """
    fmt = encoding.strip().upper()

    if fmt == "UTF-8":
        return raw_value.encode("utf-8")

    if fmt in ("HEX", "HEXADECIMAL"):
        cleaned = re.sub(r"\s+", "", raw_value)
        if len(cleaned) == 0:
            return b""
        if not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
            raise CryptoValidationError(
                f"{field_name} contains non-hexadecimal characters. Use digits 0-9 and letters A-F.",
                "INVALID_HEX",
            )
        if len(cleaned) % 2 != 0:
            raise CryptoValidationError(
                f"{field_name} hex string has an odd number of nibbles ({len(cleaned)}). Each byte requires 2 hex digits.",
                "ODD_HEX_LENGTH",
            )
        return bytes.fromhex(cleaned)

    if fmt in ("B64", "BASE64"):
        cleaned = raw_value.strip()
        if len(cleaned) == 0:
            return b""
        try:
            return base64.b64decode(cleaned, validate=True)
        except Exception as exc:
            raise CryptoValidationError(
                f"{field_name} is not valid Base64 encoding.",
                "INVALID_BASE64",
            ) from exc

    if fmt in ("BIN", "BINARY"):
        cleaned = re.sub(r"\s+", "", raw_value)
        if len(cleaned) == 0:
            return b""
        if not re.fullmatch(r"[01]+", cleaned):
            raise CryptoValidationError(
                f"{field_name} binary mode accepts only 0 and 1 bits.",
                "INVALID_BINARY",
            )
        if len(cleaned) % 8 != 0:
            raise CryptoValidationError(
                f"{field_name} binary length ({len(cleaned)} bits) must be a multiple of 8 bits (full bytes).",
                "UNALIGNED_BINARY",
            )
        return bytes(int(cleaned[i : i + 8], 2) for i in range(0, len(cleaned), 8))

    raise CryptoValidationError(f"Unsupported encoding '{encoding}'.", "UNSUPPORTED_ENCODING")


# ---------------------------------------------------------------------------
# 2. Secret Key Validation & CSPRNG Key Sampling (Zero Hard-Coded Keys)
# ---------------------------------------------------------------------------

def validate_secret_key(key_raw: str, key_encoding: str = "UTF-8") -> tuple[bytes, dict[str, int]]:
    """
    Validate user-supplied secret key and enforce the 128-bit minimum constraint.
    Strictly rejects empty keys, < 128-bit keys, or non-standard AES key sizes.
    """
    if not key_raw:
        raise CryptoValidationError(
            "Secret key is required (no hard-coded keys exist). Enter a 128, 192, or 256-bit key or click Sample Random Key.",
            "MISSING_KEY",
        )

    key_bytes = parse_encoded_input(key_raw, key_encoding, field_name="Secret Cipher Key")
    byte_len = len(key_bytes)
    bit_len = byte_len * 8

    if byte_len < 16:
        raise CryptoValidationError(
            f"Secret key is {bit_len} bits ({byte_len} bytes). Coursework & NIST FIPS-197 require a minimum 128-bit (16-byte) key.",
            "KEY_TOO_SHORT",
        )

    if byte_len not in VALID_KEY_BYTE_LENGTHS:
        raise CryptoValidationError(
            f"Secret key is {bit_len} bits ({byte_len} bytes). AES supports exact key lengths of 128 bits (16B), 192 bits (24B), or 256 bits (32B).",
            "INVALID_KEY_SIZE",
        )

    # Nk = number of 32-bit words in key (4, 6, or 8); Nr = number of rounds (10, 12, or 14)
    nk = byte_len // 4
    nr = nk + 6
    schedule = {"key_bytes": byte_len, "key_bits": bit_len, "nk": nk, "nr": nr}
    return key_bytes, schedule


def generate_sample_key(bits: int = 128) -> dict[str, Any]:
    """
    Generate a fresh cryptographically secure random key using PyCryptodome's
    OS-backed CSPRNG (`get_random_bytes`). Never reuses or stores keys.
    """
    if bits not in (128, 192, 256):
        raise CryptoValidationError("Key size must be 128, 192, or 256 bits.", "INVALID_KEY_SIZE")

    byte_len = bits // 8
    # PyCryptodome get_random_bytes() reads from OS CSPRNG (/dev/urandom / getrandom)
    random_key = get_random_bytes(byte_len)

    # Also generate a printable ASCII key alternative for UTF-8 testing convenience
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*"
    ascii_seed = get_random_bytes(byte_len)
    printable_utf8 = "".join(alphabet[b % len(alphabet)] for b in ascii_seed)

    nk = byte_len // 4
    return {
        "bits": bits,
        "octets": byte_len,
        "nk": nk,
        "nr": nk + 6,
        "hex_key": random_key.hex().upper(),
        "utf8_key": printable_utf8,
    }


# ---------------------------------------------------------------------------
# 3. NIST FIPS-197 Column-Major 4x4 State Matrix Construction
# ---------------------------------------------------------------------------

def build_state_matrices(
    data: bytes,
    pad_start_index: int | None = None,
    max_blocks: int = MAX_TELEMETRY_BLOCKS,
) -> list[list[list[dict[str, Any]]]]:
    """
    Arrange 16-byte blocks into 4x4 column-major State Matrices per NIST FIPS-197 §3.4:
        s[r, c] = block[r + 4*c]   for 0 <= r < 4, 0 <= c < 4
    Caps output to `max_blocks` so large multi-kilobyte specimens stay instant.
    """
    if len(data) == 0:
        data = bytes(16)

    matrices: list[list[list[dict[str, Any]]]] = []
    total_blocks = min((len(data) + 15) // 16, max_blocks)

    for blk_idx in range(total_blocks):
        offset = blk_idx * 16
        chunk = data[offset : offset + 16]
        # Zero-pad partial preview block only when inspecting unpadded stream
        block_16 = chunk + bytes(16 - len(chunk))
        grid: list[list[dict[str, Any]]] = []

        for r in range(4):
            row_cells: list[dict[str, Any]] = []
            for c in range(4):
                linear_idx = offset + r + (4 * c)
                in_bounds = (r + 4 * c) < len(chunk)
                byte_val = block_16[r + 4 * c]
                ascii_char = chr(byte_val) if 32 <= byte_val <= 126 else "·"
                is_padding = (
                    pad_start_index is not None
                    and in_bounds
                    and linear_idx >= pad_start_index
                )
                row_cells.append(
                    {
                        "r": r,
                        "c": c,
                        "offset": linear_idx,
                        "hex": f"{byte_val:02X}" if in_bounds else "--",
                        "ascii": ascii_char if in_bounds else " ",
                        "is_padding": is_padding,
                        "active": in_bounds,
                    }
                )
            grid.append(row_cells)
        matrices.append(grid)

    return matrices


def slice_16_octet_blocks(data: bytes, max_blocks: int = MAX_TELEMETRY_BLOCKS) -> list[list[str]]:
    """Split ciphertext bytes into up to `max_blocks` 16-octet hex rows (B0, B1, ...)."""
    limit_bytes = max_blocks * 16
    return [
        bytes_to_hex_list(data[i : i + 16])
        for i in range(0, min(len(data), limit_bytes), 16)
    ]


# ---------------------------------------------------------------------------
# 4. Core AES Encryption (CBC + PKCS#7 and GCM + GHASH)
# ---------------------------------------------------------------------------

def encrypt_specimen(
    plaintext_raw: str,
    plaintext_encoding: str,
    key_raw: str,
    key_encoding: str,
    mode: str = "CBC",
    use_iv: bool = True,
) -> dict[str, Any]:
    """
    Encrypt plaintext using PyCryptodome AES in either CBC or GCM mode.

    PyCryptodome functions used:
      1. `get_random_bytes(n)`: Generates a fresh unpredictable IV (16B) or Nonce (12B).
      2. `pad(data, 16, style='pkcs7')`: Appends N padding bytes of value N in CBC mode.
      3. `AES.new(key, mode, ...)`: Instantiates the Rijndael cipher schedule (10/12/14 rounds).
      4. `cipher.encrypt(...)`: Performs CBC block chaining encryption.
      5. `cipher.encrypt_and_digest(...)`: Performs GCM counter encryption + GHASH authentication tag.
    """
    key_bytes, schedule = validate_secret_key(key_raw, key_encoding)
    plaintext_bytes = parse_encoded_input(plaintext_raw, plaintext_encoding, field_name="Plaintext")
    if len(plaintext_bytes) > MAX_PLAINTEXT_BYTES:
        raise CryptoValidationError(
            f"Plaintext specimen is {len(plaintext_bytes):,} bytes. Maximum interactive specimen size is {MAX_PLAINTEXT_BYTES:,} bytes (8 KB / 512 AES blocks).",
            "PAYLOAD_TOO_LARGE",
        )
    cipher_mode = mode.strip().upper()
    preview_limit = MAX_TELEMETRY_BLOCKS * AES_BLOCK_BYTES

    if cipher_mode == "CBC":
        if use_iv:
            # 1a. Secure Default: Fresh 128-bit (16-byte) random Initialization Vector
            iv = get_random_bytes(AES_BLOCK_BYTES)
            padded_plaintext = pad(plaintext_bytes, AES_BLOCK_BYTES, style="pkcs7")
            padding_count = len(padded_plaintext) - len(plaintext_bytes)
            cipher = AES.new(key_bytes, AES.MODE_CBC, iv=iv)
            ciphertext = cipher.encrypt(padded_plaintext)
            wire_payload = iv + ciphertext
            wire_structure = "16B Random IV || Chained Ciphertext Blocks"
            iv_label = "(a) 16-Byte Initialization Vector (IV)"
            iv_badge = "128-BIT CSPRNG IV"
            iv_hex_list = bytes_to_hex_list(iv)
        else:
            # 1b. Deterministic No-IV Educational Mode (IV = 00..00, omitted from wire output).
            #     Exact 16-byte multiples encrypt without adding an extra 0x10 block so textbook
            #     and NIST FIPS-197 single-block test vectors reproduce byte-for-byte.
            iv = bytes(AES_BLOCK_BYTES)
            if len(plaintext_bytes) > 0 and len(plaintext_bytes) % AES_BLOCK_BYTES == 0:
                padded_plaintext = plaintext_bytes
                padding_count = 0
            else:
                padded_plaintext = pad(plaintext_bytes, AES_BLOCK_BYTES, style="pkcs7")
                padding_count = len(padded_plaintext) - len(plaintext_bytes)

            cipher = AES.new(key_bytes, AES.MODE_CBC, iv=iv)
            ciphertext = cipher.encrypt(padded_plaintext)
            wire_payload = ciphertext
            wire_structure = "Raw Ciphertext Blocks Only (No IV — Deterministic Demo)"
            iv_label = "(a) Initialization Vector Omitted (Zero-IV: 00…00)"
            iv_badge = "WARNING • DETERMINISTIC (NO IV)"
            iv_hex_list = bytes_to_hex_list(iv)

        pad_idx = len(plaintext_bytes) if padding_count > 0 else None

        return {
            "mode": "CBC",
            "use_iv": use_iv,
            "schedule": schedule,
            "plaintext_length": len(plaintext_bytes),
            "wire_payload": encode_all_views(wire_payload),
            "wire_structure": wire_structure,
            "telemetry": {
                "iv_or_nonce_label": iv_label,
                "iv_or_nonce_badge": iv_badge,
                "iv_or_nonce_hex": iv_hex_list,
                "plaintext_hex": bytes_to_hex_list(plaintext_bytes[:preview_limit]),
                "padded_plaintext_hex": bytes_to_hex_list(padded_plaintext[:preview_limit]),
                "total_padded_octets": len(padded_plaintext),
                "total_ciphertext_blocks": len(ciphertext) // AES_BLOCK_BYTES,
                "telemetry_truncated": len(padded_plaintext) > preview_limit,
                "padding_count": padding_count,
                "ciphertext_hex": bytes_to_hex_list(ciphertext[:preview_limit]),
                "ciphertext_blocks": slice_16_octet_blocks(ciphertext),
                "gcm_tag_hex": [],
                "plaintext_matrices": build_state_matrices(
                    padded_plaintext, pad_start_index=pad_idx
                ),
                "ciphertext_matrices": build_state_matrices(ciphertext),
            },
        }

    if cipher_mode == "GCM":
        # 1. Fresh 96-bit (12-octet) random Nonce per NIST SP 800-38D
        nonce = get_random_bytes(GCM_NONCE_BYTES)

        # 2. Create AES-GCM cipher instance (Counter encryption + GF(2^128) GHASH)
        cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce, mac_len=GCM_TAG_BYTES)

        # 3. Encrypt without padding and compute 128-bit authentication tag
        ciphertext, auth_tag = cipher.encrypt_and_digest(plaintext_bytes)

        # 4. Standard self-contained AEAD wire payload: [12B Nonce || Ciphertext || 16B Tag]
        wire_payload = nonce + ciphertext + auth_tag

        return {
            "mode": "GCM",
            "schedule": schedule,
            "plaintext_length": len(plaintext_bytes),
            "wire_payload": encode_all_views(wire_payload),
            "wire_structure": "12B Nonce || CTR Ciphertext || 16B GHASH Tag",
            "telemetry": {
                "iv_or_nonce_label": "(a) 12-Byte GCM Nonce (96-Bit)",
                "iv_or_nonce_badge": "96-BIT CSPRNG NONCE",
                "iv_or_nonce_hex": bytes_to_hex_list(nonce),
                "plaintext_hex": bytes_to_hex_list(plaintext_bytes[:preview_limit]),
                "padded_plaintext_hex": bytes_to_hex_list(plaintext_bytes[:preview_limit]),
                "total_padded_octets": len(plaintext_bytes),
                "total_ciphertext_blocks": (len(ciphertext) + 15) // AES_BLOCK_BYTES,
                "telemetry_truncated": len(plaintext_bytes) > preview_limit,
                "padding_count": 0,
                "ciphertext_hex": bytes_to_hex_list(ciphertext[:preview_limit]),
                "ciphertext_blocks": slice_16_octet_blocks(ciphertext),
                "gcm_tag_hex": bytes_to_hex_list(auth_tag),
                "plaintext_matrices": build_state_matrices(plaintext_bytes),
                "ciphertext_matrices": build_state_matrices(ciphertext),
            },
        }

    raise CryptoValidationError(f"Unsupported AES mode '{mode}'. Choose CBC or GCM.", "INVALID_MODE")


# ---------------------------------------------------------------------------
# 5. Core AES Decryption & Integrity Verification
# ---------------------------------------------------------------------------

def decrypt_specimen(
    payload_raw: str,
    payload_encoding: str,
    key_raw: str,
    key_encoding: str,
    mode: str = "CBC",
    use_iv: bool = True,
) -> dict[str, Any]:
    """
    Decrypt wire payload using PyCryptodome AES and verify padding (CBC) or GHASH tag (GCM).

    PyCryptodome functions used:
      1. `AES.new(key, AES.MODE_CBC, iv=iv)` + `cipher.decrypt(ct)` + `unpad(pt, 16, style='pkcs7')`
      2. `AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)` + `cipher.decrypt_and_verify(ct, tag)`
    """
    key_bytes, schedule = validate_secret_key(key_raw, key_encoding)
    if not payload_raw or not payload_raw.strip():
        raise CryptoValidationError("Ciphertext payload is empty.", "EMPTY_CIPHERTEXT")

    payload_bytes = parse_encoded_input(payload_raw, payload_encoding, field_name="Ciphertext Payload")
    if len(payload_bytes) > MAX_WIRE_PAYLOAD_BYTES:
        raise CryptoValidationError(
            f"Ciphertext wire payload ({len(payload_bytes):,} bytes) exceeds the {MAX_PLAINTEXT_BYTES:,}-byte (8 KB) interactive specimen limit.",
            "PAYLOAD_TOO_LARGE",
        )
    cipher_mode = mode.strip().upper()
    preview_limit = MAX_TELEMETRY_BLOCKS * AES_BLOCK_BYTES

    if cipher_mode == "CBC":
        if len(payload_bytes) % AES_BLOCK_BYTES != 0:
            raise CryptoValidationError(
                f"CBC wire payload ({len(payload_bytes)} bytes) is not aligned to the 16-byte AES block size.",
                "CBC_BLOCK_ALIGNMENT_ERROR",
            )

        if use_iv:
            # Must contain 16-byte IV + at least one 16-byte AES block
            if len(payload_bytes) < 32:
                raise CryptoValidationError(
                    f"CBC wire payload is {len(payload_bytes)} bytes. With Random IV enabled, minimum length is 32 bytes (16B IV + 16B Ciphertext). Switch to 'Omit IV' if decrypting a raw 16-byte test vector.",
                    "CBC_PAYLOAD_TOO_SHORT",
                )
            iv = payload_bytes[:AES_BLOCK_BYTES]
            ciphertext = payload_bytes[AES_BLOCK_BYTES:]
            cipher = AES.new(key_bytes, AES.MODE_CBC, iv=iv)
            decrypted_padded = cipher.decrypt(ciphertext)

            try:
                recovered_bytes = unpad(decrypted_padded, AES_BLOCK_BYTES, style="pkcs7")
            except ValueError as exc:
                raise CryptoValidationError(
                    "PKCS#7 padding verification failed: wrong secret key or corrupted ciphertext bytes.",
                    "PKCS7_PADDING_INVALID",
                ) from exc
            verification_badge = "VERIFIED • PKCS#7 PADDING VALID"
        else:
            if len(payload_bytes) < AES_BLOCK_BYTES:
                raise CryptoValidationError(
                    f"No-IV CBC payload is {len(payload_bytes)} bytes. Minimum valid length is 16 bytes (1 AES block).",
                    "CBC_PAYLOAD_TOO_SHORT",
                )
            iv = bytes(AES_BLOCK_BYTES)
            ciphertext = payload_bytes
            cipher = AES.new(key_bytes, AES.MODE_CBC, iv=iv)
            decrypted_padded = cipher.decrypt(ciphertext)

            # In No-IV deterministic mode: strip valid PKCS#7 padding (0x01..0x0F, or full 0x10 block for 0-byte pt),
            # while preserving unpadded exact 16-byte test vectors like "GITO & PRECIOUS!"
            last_byte = decrypted_padded[-1]
            if (
                1 <= last_byte <= 15
                and len(decrypted_padded) >= last_byte
                and decrypted_padded[-last_byte:] == bytes([last_byte]) * last_byte
            ):
                recovered_bytes = decrypted_padded[:-last_byte]
            elif len(decrypted_padded) == 16 and decrypted_padded == bytes([16]) * 16:
                recovered_bytes = b""
            else:
                recovered_bytes = decrypted_padded
            verification_badge = "DECRYPTED • DETERMINISTIC (NO IV)"

        padding_count = len(decrypted_padded) - len(recovered_bytes)
        pad_idx = len(recovered_bytes) if padding_count > 0 else None

        return {
            "mode": "CBC",
            "use_iv": use_iv,
            "verified": True,
            "verification_badge": verification_badge,
            "schedule": schedule,
            "recovered": encode_all_views(recovered_bytes),
            "telemetry": {
                "iv_or_nonce_hex": bytes_to_hex_list(iv),
                "padded_plaintext_hex": bytes_to_hex_list(decrypted_padded[:preview_limit]),
                "total_padded_octets": len(decrypted_padded),
                "total_ciphertext_blocks": len(ciphertext) // AES_BLOCK_BYTES,
                "telemetry_truncated": len(decrypted_padded) > preview_limit,
                "padding_count": padding_count,
                "ciphertext_blocks": slice_16_octet_blocks(ciphertext),
                "gcm_tag_hex": [],
                "plaintext_matrices": build_state_matrices(
                    decrypted_padded, pad_start_index=pad_idx
                ),
                "ciphertext_matrices": build_state_matrices(ciphertext),
            },
        }

    if cipher_mode == "GCM":
        # Must contain at least 12-byte Nonce + 16-byte GHASH Tag (28 octets even for 0-byte message)
        min_len = GCM_NONCE_BYTES + GCM_TAG_BYTES
        if len(payload_bytes) < min_len:
            raise CryptoValidationError(
                f"GCM wire payload is {len(payload_bytes)} bytes. Minimum valid length is {min_len} bytes (12B Nonce + 16B GHASH Tag).",
                "GCM_PAYLOAD_TOO_SHORT",
            )

        nonce = payload_bytes[:GCM_NONCE_BYTES]
        ciphertext = payload_bytes[GCM_NONCE_BYTES:-GCM_TAG_BYTES]
        auth_tag = payload_bytes[-GCM_TAG_BYTES:]

        cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce, mac_len=GCM_TAG_BYTES)

        try:
            recovered_bytes = cipher.decrypt_and_verify(ciphertext, auth_tag)
        except ValueError as exc:
            raise CryptoValidationError(
                "GHASH Authentication Failed: 128-bit tag mismatch! Wrong secret key or tampered ciphertext detected — plaintext release aborted.",
                "GHASH_TAG_MISMATCH",
            ) from exc

        return {
            "mode": "GCM",
            "verified": True,
            "verification_badge": "VERIFIED • GHASH TAG AUTHENTIC",
            "schedule": schedule,
            "recovered": encode_all_views(recovered_bytes),
            "telemetry": {
                "iv_or_nonce_hex": bytes_to_hex_list(nonce),
                "padded_plaintext_hex": bytes_to_hex_list(recovered_bytes[:preview_limit]),
                "total_padded_octets": len(recovered_bytes),
                "total_ciphertext_blocks": (len(ciphertext) + 15) // AES_BLOCK_BYTES,
                "telemetry_truncated": len(recovered_bytes) > preview_limit,
                "padding_count": 0,
                "ciphertext_blocks": slice_16_octet_blocks(ciphertext),
                "gcm_tag_hex": bytes_to_hex_list(auth_tag),
                "plaintext_matrices": build_state_matrices(recovered_bytes),
                "ciphertext_matrices": build_state_matrices(ciphertext),
            },
        }

    raise CryptoValidationError(f"Unsupported AES mode '{mode}'. Choose CBC or GCM.", "INVALID_MODE")
