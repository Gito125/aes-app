# Advanced Encryption Standard (AES) — Interactive Implementation & State Explorer

**Live Web Interface:** [https://aes-app-green.vercel.app/](https://aes-app-green.vercel.app/)  
**Source Repository:** [https://github.com/Gito125/aes-app](https://github.com/Gito125/aes-app)  
**Course:** Cryptology and Coding Theory (2307 ST) — Practical Implementation

---

## 1. Overview

An interactive cryptographic workbench and mathematical monograph implementing **AES-128**, **AES-192**, and **AES-256** encryption and decryption using **Python (`FastAPI` + `PyCryptodome`)** on the backend and **Vanilla HTML, CSS, and JavaScript** on the frontend.

### Key Capabilities
- **Dual AES Modes of Operation:**
  - **Mode I — Cipher Block Chaining (`AES-CBC` + `PKCS#7`):** Encrypts arbitrary-length inputs using 16-byte block chaining with fresh 128-bit OS-CSPRNG Initialization Vectors (`IV`), plus an optional **Omit IV (Textbook Demo)** toggle with an explicit security warning banner for verifying deterministic single-block NIST FIPS-197 / research test vectors.
  - **Mode II — Galois/Counter Mode (`AES-GCM` + `GHASH`):** Unpadded counter-mode stream encryption paired with a 128-bit authentication tag over $GF(2^{128})$ (`AEAD`) that detects any 1-bit modification prior to plaintext release.
- **Strict Secret Key Validation (Zero Hard-Coded Keys):**
  - Accepts user-supplied keys in **UTF-8** or **Hexadecimal**, enforces the **128-bit (16-byte) minimum** constraint (`128`, `192`, or `256` bits $\rightarrow$ `10`, `12`, or `14` Rijndael rounds), and provides an on-demand **Sample Random Key** generator powered by `Crypto.Random.get_random_bytes()`.
- **Lossless Multi-Format Views & File I/O:**
  - Live byte-accurate tab switching across **`UTF-8`**, **`Hexadecimal`**, **`Base64`**, and **`8-Bit Binary`**, plus `.txt` **Import File**, **Copy**, and **Download** (with an 8 KB interactive explorer cap for sub-5ms response times).
- **4×4 Column-Major State Matrix & Tamper Telemetry:**
  - Visualizes 16-byte blocks arranged column-by-column ($s_{r,c} = \text{in}[r + 4c]$), separates the random IV/Nonce, highlights `PKCS#7` padding bytes or the 16-byte `GHASH` tag, and includes a **Simulate 1-Bit Tamper (`⊕ 0x01`)** trigger to demonstrate integrity verification live.
- **Built-In Mathematical Monograph (`View 02`):**
  - Two-layer intuitive and mathematical reference featuring an interactive **16×16 NIST FIPS-197 S-Box** (`SubBytes` $GF(2^8)$ inversion + affine map), `ShiftRows`, `MixColumns` with a step-by-step **Live $GF(2^8) \pmod{\text{0x11B}}$ Multiplier**, `AddRoundKey`, Key Expansion (`RotWord`, `SubWord`, `Rcon`), and a `CBC` / `CTR` / `GCM` comparison.

---

## 2. Project Structure

```text
aes-app/
├── aes_cipher.py          # Core PyCryptodome AES-128/192/256 engine (CBC & GCM, zero hardcoded keys)
├── app.py                 # Zero-config FastAPI REST endpoints & static asset mount
├── requirements.txt       # Python dependencies: fastapi, uvicorn, pycryptodome
├── public/
│   ├── index.html         # Dual-view Live Workbench & Mathematical Monograph markup
│   ├── styles.css         # Responsive archival monograph design system (mobile/tablet/desktop)
│   └── app.js             # Vanilla JS encoding converters, API client, S-Box & GF(2^8) tools
└── tests/
    └── test_aes_system.py # Automated end-to-end cryptographic & FastAPI HTTP verification suite
```

---

## 3. PyCryptodome & Backend Function Reference

Every cryptographic operation executes on the Python backend in `aes_cipher.py` using standard **PyCryptodome** primitives:

| Function / Primitive | Module | Role in This Implementation |
| :--- | :--- | :--- |
| `get_random_bytes(n)` | `Crypto.Random` | Reads $n$ unpredictable bytes from the OS CSPRNG to generate fresh 16-byte CBC IVs, 12-byte GCM Nonces, and optional sampled keys. |
| `pad(data, 16, style="pkcs7")` | `Crypto.Util.Padding` | Appends $N \in [1..16]$ padding bytes (each equal to $N$) in CBC mode so plaintext aligns to the 16-byte AES block boundary. |
| `unpad(data, 16, style="pkcs7")` | `Crypto.Util.Padding` | Validates and strips trailing PKCS#7 padding bytes after CBC decryption; raises `ValueError` on key mismatch or corrupted padding. |
| `AES.new(key, AES.MODE_CBC, iv=iv)` | `Crypto.Cipher.AES` | Expands the 16/24/32-byte key into 11/13/15 round keys for CBC chaining; exposes `.encrypt()` and `.decrypt()`. |
| `AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)` | `Crypto.Cipher.AES` | Initializes authenticated AES-GCM encryption; `.encrypt_and_digest()` returns `(ciphertext, 16B_tag)` and `.decrypt_and_verify(ct, tag)` enforces GHASH integrity before releasing plaintext. |
| `validate_secret_key(key_raw, enc)` | `aes_cipher.py` | Parses UTF-8 or Hex user keys, strictly blocks empty or `< 128-bit` keys, enforces exact 128/192/256-bit sizes, and derives $N_k$ and $N_r = N_k + 6$. |
| `build_state_matrices(data, ...)` | `aes_cipher.py` | Formats 16-byte blocks into NIST FIPS-197 4×4 column-major State arrays ($s_{r,c} = \text{block}[r + 4c]$). |

### Wire Payload Packaging
- **Mode I (`CBC` with Random IV):** `[ 16-Byte Random IV || Chained Ciphertext Blocks ]`
- **Mode I (`CBC` with Omit IV Textbook Demo):** `[ Raw Ciphertext Blocks ]` (`IV = 00…00`, deterministic educational mode)
- **Mode II (`GCM` Authenticated):** `[ 12-Byte Nonce || Unpadded CTR Ciphertext || 16-Byte GHASH Auth Tag ]`

---

## 4. Important Standards Note: Bytes vs. Octets

Throughout this application and Python's `PyCryptodome` API (`get_random_bytes`, `len(key_bytes)`), data lengths are labeled in **Bytes** (`1 Byte = 8 Bits = 2 Hexadecimal Digits`).

When consulting official cryptographic specifications such as **NIST FIPS 197** (AES), **NIST SP 800-38A** (CBC/CTR), **NIST SP 800-38D** (GCM), or IETF RFCs, you will frequently see the term **"Octet"** instead of "Byte." Historically, 1960s–1970s computer architectures occasionally used 6-, 7-, or 9-bit bytes, so standards bodies adopted *octet* (*octo* = strictly 8 bits) to remove ambiguity. In all modern computing, **1 Byte and 1 Octet are 100% identical (8 bits)**—for example, a 128-bit AES block or 128-bit key is both **16 Bytes** and **16 Octets**.

---

## 5. Local Development & Verification

### Install & Start Local Server
```bash
git clone https://github.com/Gito125/aes-app.git
cd aes-app
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python3 -m uvicorn app:app --host 127.0.0.1 --port 8000 --reload
```
- **Web Workbench & Monograph:** `http://127.0.0.1:8000`
- **Interactive FastAPI OpenAPI Docs:** `http://127.0.0.1:8000/docs`

### Run Automated Cryptographic & API Test Suite
```bash
.venv/bin/python3 tests/test_aes_system.py
```

---

## 6. Cloud Deployment (Zero-Config FastAPI on Vercel)

This repository deploys directly to **Vercel** with zero custom build scripts:
- Static frontend assets inside `public/` (`index.html`, `styles.css`, `app.js`) are promoted automatically to Vercel's global Edge CDN.
- `app.py` and `aes_cipher.py` execute on Vercel's Python Serverless Runtime (`/api/health`, `/api/sample-key`, `/api/encrypt`, `/api/decrypt`, `/docs`) using `requirements.txt`.
