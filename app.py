"""
app.py - Zero-Config FastAPI Application for Localhost & Vercel Deployment
Coursework 2: Practical AES Implementation (Cryptology & Coding Theory - 2307 ST)

Exposes typed REST endpoints backed by PyCryptodome (`aes_cipher.py`) and serves
the responsive Vanilla HTML/CSS/JS Monograph & Workbench interface from `public/`.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aes_cipher import (
    CryptoValidationError,
    decrypt_specimen,
    encrypt_specimen,
    generate_sample_key,
)

BASE_DIR = Path(__file__).resolve().parent
PUBLIC_DIR = BASE_DIR / "public"

app = FastAPI(
    title="AES-128/192/256 Interactive Implementation & State Explorer API",
    description=(
        "Cryptology & Coding Theory (2307 ST) Practical Coursework API - "
        "AES-CBC (PKCS#7 + CSPRNG IV) and AES-GCM (AEAD + 128-bit GHASH Tag) via PyCryptodome."
    ),
    version="1.0.0",
)


# ---------------------------------------------------------------------------
# Request Schemas (Pydantic v2)
# ---------------------------------------------------------------------------

class EncryptRequest(BaseModel):
    mode: Literal["CBC", "GCM"] = Field(default="CBC", description="AES mode of operation")
    use_iv: bool = Field(default=True, description="Include fresh 16-byte CSPRNG IV in CBC mode (False = Zero-IV deterministic textbook mode)")
    plaintext: str = Field(default="", description="Input plaintext string in selected encoding")
    plaintext_encoding: Literal["UTF-8", "HEX", "B64", "BIN"] = Field(default="UTF-8")
    key: str = Field(..., description="User-supplied secret key (128, 192, or 256 bits — never hardcoded)")
    key_encoding: Literal["UTF-8", "HEX"] = Field(default="UTF-8")


class DecryptRequest(BaseModel):
    mode: Literal["CBC", "GCM"] = Field(default="CBC", description="AES mode of operation")
    use_iv: bool = Field(default=True, description="Expect prepended 16-byte IV in CBC mode (False = Zero-IV deterministic textbook mode)")
    payload: str = Field(..., description="Self-contained wire payload (IV||CT for CBC; Nonce||CT||Tag for GCM)")
    payload_encoding: Literal["HEX", "B64", "BIN", "UTF-8"] = Field(default="HEX")
    key: str = Field(..., description="User-supplied secret key matching encryption key")
    key_encoding: Literal["UTF-8", "HEX"] = Field(default="UTF-8")


# ---------------------------------------------------------------------------
# Exception Handling
# ---------------------------------------------------------------------------

@app.exception_handler(CryptoValidationError)
async def handle_crypto_validation_error(_, exc: CryptoValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={
            "ok": False,
            "error_code": exc.error_code,
            "detail": exc.message,
        },
    )


# ---------------------------------------------------------------------------
# Cryptographic API Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/health")
def api_health() -> dict[str, object]:
    """Health & engine metadata check."""
    return {
        "ok": True,
        "engine": "PyCryptodome (Crypto.Cipher.AES)",
        "modes": ["CBC", "GCM"],
        "valid_key_bits": [128, 192, 256],
        "hardcoded_keys": False,
    }


@app.get("/api/sample-key")
def api_sample_key(
    bits: int = Query(default=128, description="AES key bit-length: 128, 192, or 256")
) -> dict[str, object]:
    """Generate a fresh random key using PyCryptodome's CSPRNG (`get_random_bytes`)."""
    result = generate_sample_key(bits=bits)
    return {"ok": True, **result}


@app.post("/api/encrypt")
def api_encrypt(req: EncryptRequest) -> dict[str, object]:
    """Encrypt user plaintext using AES-CBC or AES-GCM via PyCryptodome."""
    t0 = time.perf_counter()
    result = encrypt_specimen(
        plaintext_raw=req.plaintext,
        plaintext_encoding=req.plaintext_encoding,
        key_raw=req.key,
        key_encoding=req.key_encoding,
        mode=req.mode,
        use_iv=req.use_iv,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    return {"ok": True, "execution_ms": elapsed_ms, **result}


@app.post("/api/decrypt")
def api_decrypt(req: DecryptRequest) -> dict[str, object]:
    """Decrypt wire payload and verify PKCS#7 padding (CBC) or GHASH tag (GCM)."""
    t0 = time.perf_counter()
    result = decrypt_specimen(
        payload_raw=req.payload,
        payload_encoding=req.payload_encoding,
        key_raw=req.key,
        key_encoding=req.key_encoding,
        mode=req.mode,
        use_iv=req.use_iv,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    return {"ok": True, "execution_ms": elapsed_ms, **result}


# ---------------------------------------------------------------------------
# Static Frontend Serving (Local Uvicorn + Vercel Edge CDN Promotion)
# Note: Do NOT declare an explicit @app.get("/") route—Vercel promotes `public/`
# to the Edge CDN and strips `public/` from the serverless bundle, while locally
# `StaticFiles(..., html=True)` automatically serves `public/index.html` at `/`.
# ---------------------------------------------------------------------------

if PUBLIC_DIR.exists():
    app.mount("/", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="public")
