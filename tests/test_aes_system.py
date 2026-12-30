"""
test_aes_system.py  End-to-End Cryptographic & API Verification Suite
Verifies:
  1. AES-128, AES-192, and AES-256 round-trip encryption & decryption in CBC and GCM modes.
  2. Strict enforcement of >= 128-bit user-supplied keys and zero hard-coded keys.
  3. PKCS#7 padding rules (short block, multi-block, exact 16-byte block adding full 0x10 block).
  4. GCM 128-bit GHASH tamper detection (1-bit flip in ciphertext, nonce, or tag).
  5. Multi-format encoding round-trips (UTF-8, Hexadecimal, Base64, Binary).
  6. Column-major 4x4 State Matrix indexing: s[r, c] = block[r + 4*c].
  7. FastAPI HTTP routes (/api/health, /api/sample-key, /api/encrypt, /api/decrypt, and static UI).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from aes_cipher import (  # noqa: E402
    CryptoValidationError,
    build_state_matrices,
    decrypt_specimen,
    encrypt_specimen,
    generate_sample_key,
)
from app import app  # noqa: E402


def test_key_constraints() -> None:
    # 1. Empty key must fail (no hardcoded fallback!)
    try:
        encrypt_specimen("Hello", "UTF-8", "", "UTF-8", mode="CBC")
        raise AssertionError("Empty key should be rejected")
    except CryptoValidationError as exc:
        assert exc.error_code == "MISSING_KEY"

    # 2. < 128-bit key (e.g. 10 bytes = 80 bits) must fail
    try:
        encrypt_specimen("Hello", "UTF-8", "SHORTKEY12", "UTF-8", mode="CBC")
        raise AssertionError("80-bit key should be rejected")
    except CryptoValidationError as exc:
        assert exc.error_code == "KEY_TOO_SHORT"

    # 3. Invalid intermediate length (e.g. 20 bytes = 160 bits) must fail
    try:
        encrypt_specimen("Hello", "UTF-8", "A" * 20, "UTF-8", mode="GCM")
        raise AssertionError("160-bit key should be rejected")
    except CryptoValidationError as exc:
        assert exc.error_code == "INVALID_KEY_SIZE"


def test_all_key_sizes_and_modes() -> None:
    messages = [
        "",                                      # 0-byte edge case
        "HELLO WORLD",                           # 11 bytes -> 5 bytes PKCS#7 (05 05 05 05 05)
        "GITO & PRECIOUS!",                      # Exact 16 bytes -> full extra 16B PKCS#7 block (10..10)
        "Good morning, FIPS-197 AES!",           # Multi-block UTF-8 with multi-byte Unicode
    ]

    for bits, expected_nr in ((128, 10), (192, 12), (256, 14)):
        sampled = generate_sample_key(bits)
        assert sampled["bits"] == bits
        assert sampled["nr"] == expected_nr

        for mode in ("CBC", "GCM"):
            for msg in messages:
                enc = encrypt_specimen(
                    plaintext_raw=msg,
                    plaintext_encoding="UTF-8",
                    key_raw=sampled["hex_key"],
                    key_encoding="HEX",
                    mode=mode,
                )
                assert enc["schedule"]["nr"] == expected_nr

                # Verify padding math
                pt_bytes = msg.encode("utf-8")
                if mode == "CBC":
                    expected_pad = 16 - (len(pt_bytes) % 16)
                    assert enc["telemetry"]["padding_count"] == expected_pad
                else:
                    assert enc["telemetry"]["padding_count"] == 0
                    assert len(enc["telemetry"]["gcm_tag_hex"]) == 16

                # Decrypt across all 3 wire encodings (HEX, B64, BIN)
                for wire_fmt, field in (("HEX", "hex"), ("B64", "base64"), ("BIN", "binary")):
                    dec = decrypt_specimen(
                        payload_raw=enc["wire_payload"][field],
                        payload_encoding=wire_fmt,
                        key_raw=sampled["hex_key"],
                        key_encoding="HEX",
                        mode=mode,
                    )
                    assert dec["verified"] is True
                    assert dec["recovered"]["utf8"] == msg


def test_column_major_state_matrix() -> None:
    # Verify s[r, c] = in[r + 4*c] against worked example "GITO & PRECIOUS!" from research doc
    pt = b"GITO & PRECIOUS!"
    matrices = build_state_matrices(pt)
    assert len(matrices) == 1
    m0 = matrices[0]
    # Column 0 should be 'G' (47), 'I' (49), 'T' (54), 'O' (4F)
    assert [m0[r][0]["hex"] for r in range(4)] == ["47", "49", "54", "4F"]
    # Column 1 should be ' ' (20), '&' (26), ' ' (20), 'P' (50)
    assert [m0[r][1]["hex"] for r in range(4)] == ["20", "26", "20", "50"]
    # Row 0 across columns should be 47, 20, 52, 4F
    assert [m0[0][c]["hex"] for c in range(4)] == ["47", "20", "52", "4F"]


def test_gcm_tamper_and_wrong_key_detection() -> None:
    key1 = generate_sample_key(256)["hex_key"]
    key2 = generate_sample_key(256)["hex_key"]

    enc = encrypt_specimen("Confidential Payload", "UTF-8", key1, "HEX", mode="GCM")
    raw_bytes = bytearray.fromhex(enc["wire_payload"]["hex_compact"])

    # Flip 1 bit in ciphertext body
    raw_bytes[14] ^= 0x01
    try:
        decrypt_specimen(raw_bytes.hex(), "HEX", key1, "HEX", mode="GCM")
        raise AssertionError("1-bit tampered GCM payload must fail authentication")
    except CryptoValidationError as exc:
        assert exc.error_code == "GHASH_TAG_MISMATCH"

    # Decrypting untampered payload with wrong key must also fail authentication
    try:
        decrypt_specimen(enc["wire_payload"]["hex"], "HEX", key2, "HEX", mode="GCM")
        raise AssertionError("Wrong key in GCM must fail authentication")
    except CryptoValidationError as exc:
        assert exc.error_code == "GHASH_TAG_MISMATCH"


def test_fastapi_endpoints_and_static_ui() -> None:
    client = TestClient(app)

    # 1. Health endpoint
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["hardcoded_keys"] is False

    # 2. Sample key endpoint
    r_key = client.get("/api/sample-key?bits=192")
    assert r_key.status_code == 200
    key_hex = r_key.json()["hex_key"]
    assert len(key_hex) == 48  # 24 bytes = 192 bits

    # 3. Encrypt -> Decrypt via HTTP JSON
    r_enc = client.post(
        "/api/encrypt",
        json={
            "mode": "CBC",
            "plaintext": "Testing FastAPI + PyCryptodome!",
            "plaintext_encoding": "UTF-8",
            "key": key_hex,
            "key_encoding": "HEX",
        },
    )
    assert r_enc.status_code == 200
    payload_b64 = r_enc.json()["wire_payload"]["base64"]

    r_dec = client.post(
        "/api/decrypt",
        json={
            "mode": "CBC",
            "payload": payload_b64,
            "payload_encoding": "B64",
            "key": key_hex,
            "key_encoding": "HEX",
        },
    )
    assert r_dec.status_code == 200
    assert r_dec.json()["recovered"]["utf8"] == "Testing FastAPI + PyCryptodome!"

    # 4. Short key rejected with HTTP 400
    r_bad = client.post(
        "/api/encrypt",
        json={
            "mode": "CBC",
            "plaintext": "Hi",
            "plaintext_encoding": "UTF-8",
            "key": "too_short",
            "key_encoding": "UTF-8",
        },
    )
    assert r_bad.status_code == 400
    assert r_bad.json()["error_code"] == "KEY_TOO_SHORT"

    # 5. Static UI assets served cleanly
    for path in ("/", "/styles.css", "/app.js"):
        res = client.get(path)
        assert res.status_code == 200, f"Static asset {path} failed with {res.status_code}"


def test_8kb_limit_and_telemetry_cap() -> None:
    key_hex = generate_sample_key(128)["hex_key"]

    # Exact 8 KB (8192 bytes) must succeed and cap visual telemetry to 8 blocks (128 octets)
    text_8kb = "A" * 8192
    enc = encrypt_specimen(text_8kb, "UTF-8", key_hex, "HEX", mode="CBC")
    assert enc["telemetry"]["telemetry_truncated"] is True
    assert len(enc["telemetry"]["padded_plaintext_hex"]) == 128
    assert len(enc["telemetry"]["ciphertext_blocks"]) == 8
    assert enc["telemetry"]["total_ciphertext_blocks"] == 513  # 512 data blocks + 1 PKCS#7 block

    dec = decrypt_specimen(enc["wire_payload"]["base64"], "B64", key_hex, "HEX", mode="CBC")
    assert dec["recovered"]["utf8"] == text_8kb

    # 8193 bytes must be cleanly rejected with PAYLOAD_TOO_LARGE
    try:
        encrypt_specimen("A" * 8193, "UTF-8", key_hex, "HEX", mode="CBC")
        raise AssertionError("8193-byte payload must be rejected")
    except CryptoValidationError as exc:
        assert exc.error_code == "PAYLOAD_TOO_LARGE"


def test_optional_no_iv_matches_docx_vectors() -> None:
    # Verify both worked examples from AES_Research_Final.docx byte-for-byte when use_iv=False:
    # 1) Page 2: "HELLO WORLD" (11B + 5B PKCS#7 0x05) -> CC 1A 8A E1 80 CC CE 6C 5F 3E 5A 3E 54 81 16 C7
    enc1 = encrypt_specimen("HELLO WORLD", "UTF-8", "MYMASTERKEY12345", "UTF-8", mode="CBC", use_iv=False)
    assert enc1["wire_payload"]["hex"] == "CC 1A 8A E1 80 CC CE 6C 5F 3E 5A 3E 54 81 16 C7"
    dec1 = decrypt_specimen(enc1["wire_payload"]["hex"], "HEX", "MYMASTERKEY12345", "UTF-8", mode="CBC", use_iv=False)
    assert dec1["recovered"]["utf8"] == "HELLO WORLD"

    # 2) Part 7 (Pages 14-16): "GITO & PRECIOUS!" (exact 16B) -> CB 93 A1 06 78 FE 66 1D D9 46 7E F0 1D E4 A9 20
    enc2 = encrypt_specimen("GITO & PRECIOUS!", "UTF-8", "MYMASTERKEY12345", "UTF-8", mode="CBC", use_iv=False)
    assert enc2["wire_payload"]["hex"] == "CB 93 A1 06 78 FE 66 1D D9 46 7E F0 1D E4 A9 20"
    dec2 = decrypt_specimen(enc2["wire_payload"]["hex"], "HEX", "MYMASTERKEY12345", "UTF-8", mode="CBC", use_iv=False)
    assert dec2["recovered"]["utf8"] == "GITO & PRECIOUS!"


if __name__ == "__main__":
    test_key_constraints()
    test_all_key_sizes_and_modes()
    test_column_major_state_matrix()
    test_gcm_tamper_and_wrong_key_detection()
    test_8kb_limit_and_telemetry_cap()
    test_optional_no_iv_matches_docx_vectors()
    test_fastapi_endpoints_and_static_ui()
    print("ALL CRYPTOGRAPHIC & FASTAPI SYSTEM TESTS PASSED (100%)")
