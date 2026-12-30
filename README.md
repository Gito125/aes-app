# AES Interactive Implementation & State Explorer

Practical AES-128 / AES-192 / AES-256 graphical web application built with **Python (`FastAPI` + `PyCryptodome`)** and **Vanilla HTML, CSS, and JavaScript** (zero frontend framework bloat, zero hard-coded keys, zero-config Vercel ready).

## Project Structure

```text
aes-app/
├── aes_cipher.py                 # Pure PyCryptodome AES-CBC & AES-GCM engine
├── app.py                        # FastAPI REST endpoints + static asset server
├── requirements.txt              # fastapi, uvicorn, pycryptodome
├── public/
│   ├── index.html                # Dual-view Workbench & Mathematical Monograph UI
│   ├── styles.css                # Archival monograph design system & responsive breakpoints
│   └── app.js                    # Vanilla JS format converters, API client & matrix renderer
└── tests/
    └── test_aes_system.py        # End-to-end cryptographic & FastAPI HTTP test suite
```

## Run Locally

```bash
cd aes-app
.venv/bin/python3 -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Then open **http://127.0.0.1:8000** in your browser (interactive FastAPI Swagger docs are also available at **http://127.0.0.1:8000/docs**).

## Run Automated Verification Tests

```bash
cd aes-app
.venv/bin/python3 tests/test_aes_system.py
```

## Important Standards Note: Bytes vs. Octets

Throughout this application and Python's `PyCryptodome` API (`get_random_bytes`, `len(key_bytes)`), data sizes are displayed in **Bytes** (`1 Byte = 8 Bits = 2 Hexadecimal Digits`). In official cryptographic standards (such as **NIST FIPS 197**, **NIST SP 800-38A/38D**, and IETF RFCs), the term **"Octet"** (*octo* = strictly 8 bits) is used because historical 1960s–1970s hardware occasionally used 6-, 7-, or 9-bit bytes. In all modern systems, **1 Byte = 1 Octet = 8 Bits** (so a 128-bit AES block or 128-bit key is both **16 Bytes** and **16 Octets**).

