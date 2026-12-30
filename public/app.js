/**
 * app.js — Vanilla JavaScript Controller for AES Interactive Implementation & State Explorer
 *
 * Responsibilities:
 *  1. Connects UI actions (Sample Key, Encrypt, Decrypt) to the Python FastAPI + PyCryptodome backend.
 *  2. Performs lossless live byte-view conversions across UTF-8, Hexadecimal, Base64, and 8-bit Binary.
 *  3. Renders NIST FIPS-197 column-major 4x4 State Matrices (s[r, c] = in[r + 4c]) and octet telemetry.
 *  4. Drives interactive Monograph tools (16x16 FIPS-197 S-Box inspector & GF(2^8) field multiplier).
 */

(function () {
  "use strict";

  // Official NIST FIPS-197 S-Box (used for Monograph Chapter II interactive lookup)
  const SBOX = new Uint8Array([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
  ]);

  const MAX_PLAINTEXT_BYTES = 8192; // 8 KB (512 AES blocks) specimen limit
  const MAX_WIRE_BYTES = MAX_PLAINTEXT_BYTES + 64;
  const MAX_TELEMETRY_BLOCKS = 8;   // Cap DOM chips to first 8 blocks (128 octets)
  const MAX_TELEMETRY_OCTETS = MAX_TELEMETRY_BLOCKS * 16;
  let previewDebounceTimer = null;

  // Application UI State (Zero hardcoded keys)
  const state = {
    view: "workbench",
    mode: "CBC",
    useIv: true,
    targetKeyBits: 128,
    keyEncoding: "UTF-8",

    ptTab: "UTF-8",
    encOutTab: "HEX",
    ctTab: "HEX",
    recTab: "UTF-8",

    matrixSource: "plaintext", // 'plaintext' | 'ciphertext'
    matrixBlock: 0,

    // Cached backend results for instant multi-format tab toggling
    wirePayloadViews: null,
    recoveredViews: null,
    telemetry: null,
    tamperedCiphertextIndex: null,
    selectedSboxByte: 0x53
  };

  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder("utf-8", { fatal: false });

  // -------------------------------------------------------------------------
  // 1. Byte Encoding & Decoding Utilities (UTF-8, Hex, Base64, Binary)
  // -------------------------------------------------------------------------

  function bytesToHex(bytes, sep = " ") {
    return Array.from(bytes, (b) => b.toString(16).toUpperCase().padStart(2, "0")).join(sep);
  }

  function hexToBytes(hexStr) {
    const clean = hexStr.replace(/\s+/g, "");
    if (clean.length === 0) return new Uint8Array(0);
    if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) return null;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function base64ToBytes(b64Str) {
    const clean = b64Str.trim();
    if (clean.length === 0) return new Uint8Array(0);
    try {
      const binary = atob(clean);
      const out = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
      return out;
    } catch {
      return null;
    }
  }

  function bytesToBinary(bytes) {
    return Array.from(bytes, (b) => b.toString(2).padStart(8, "0")).join(" ");
  }

  function binaryToBytes(binStr) {
    const clean = binStr.replace(/\s+/g, "");
    if (clean.length === 0) return new Uint8Array(0);
    if (!/^[01]+$/.test(clean) || clean.length % 8 !== 0) return null;
    const out = new Uint8Array(clean.length / 8);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 8, i * 8 + 8), 2);
    }
    return out;
  }

  function parseBytes(rawStr, fmt) {
    if (fmt === "UTF-8") return textEncoder.encode(rawStr);
    if (fmt === "HEX") return hexToBytes(rawStr);
    if (fmt === "B64") return base64ToBytes(rawStr);
    if (fmt === "BIN") return binaryToBytes(rawStr);
    return null;
  }

  function formatBytes(bytes, fmt) {
    if (!bytes) return "";
    if (bytes.length === 0) return "";
    if (fmt === "UTF-8") return textDecoder.decode(bytes);
    if (fmt === "HEX") return bytesToHex(bytes, " ");
    if (fmt === "B64") return bytesToBase64(bytes);
    if (fmt === "BIN") return bytesToBinary(bytes);
    return "";
  }

  function formatCachedViews(viewsObj, fmt) {
    if (!viewsObj) return "";
    if (fmt === "UTF-8") return viewsObj.utf8;
    if (fmt === "HEX") return viewsObj.hex;
    if (fmt === "B64") return viewsObj.base64;
    if (fmt === "BIN") return viewsObj.binary;
    return "";
  }

  // -------------------------------------------------------------------------
  // 2. Error Banner & Tab Helpers
  // -------------------------------------------------------------------------

  function showErrorBanner(msg) {
    const banner = document.getElementById("workbench-error-banner");
    const text = document.getElementById("workbench-error-text");
    text.textContent = msg;
    banner.hidden = false;
  }

  window.hideErrorBanner = function () {
    document.getElementById("workbench-error-banner").hidden = true;
  };

  function setActiveAttrTabs(attrName, selectedVal) {
    document.querySelectorAll(`[${attrName}]`).forEach((btn) => {
      const match = btn.getAttribute(attrName) === selectedVal;
      btn.classList.toggle("is-active", match);
    });
  }

  // -------------------------------------------------------------------------
  // 3. Top-Bar View Switcher (Workbench <-> Mathematical Monograph)
  // -------------------------------------------------------------------------

  window.switchAppView = function (viewName) {
    state.view = viewName;
    const wb = document.getElementById("view-workbench");
    const mono = document.getElementById("view-monograph");
    const btnWb = document.getElementById("nav-btn-workbench");
    const btnMono = document.getElementById("nav-btn-monograph");

    const isWb = viewName === "workbench";
    wb.hidden = !isWb;
    mono.hidden = isWb;
    btnWb.classList.toggle("is-active", isWb);
    btnMono.classList.toggle("is-active", !isWb);
  };

  // -------------------------------------------------------------------------
  // 4. Mode Selection & Secret Key Inspector
  // -------------------------------------------------------------------------

  function updateScheduleDisplay(bits) {
    const nk = bits / 32;
    const nr = nk + 6;
    document.getElementById("badge-nr").textContent = `Nr = ${nr} Rounds`;
    document.getElementById("badge-nk").textContent = `Nk = ${nk} (${bits}-bit)`;
    document.getElementById("header-rounds-formula").innerHTML = `N<sub>r</sub> = ${nr}`;
    [128, 192, 256].forEach((b) => {
      document.getElementById(`bit-btn-${b}`).classList.toggle("is-active", b === bits);
    });
  }

  window.setCipherMode = function (mode) {
    state.mode = mode;
    state.tamperedCiphertextIndex = null;
    hideErrorBanner();

    document.getElementById("mode-btn-cbc").classList.toggle("is-active", mode === "CBC");
    document.getElementById("mode-btn-gcm").classList.toggle("is-active", mode === "GCM");
    document.getElementById("mode-btn-cbc").setAttribute("aria-selected", String(mode === "CBC"));
    document.getElementById("mode-btn-gcm").setAttribute("aria-selected", String(mode === "GCM"));

    // Show Optional IV switch & warning only when Mode I (CBC) is active
    document.getElementById("cbc-iv-toggle-wrap").hidden = mode !== "CBC";
    document.getElementById("no-iv-warning-banner").hidden = !(mode === "CBC" && !state.useIv);

    // Reset previous mode output cleanly and update live plaintext preview
    state.wirePayloadViews = null;
    state.telemetry = null;
    state.matrixSource = "plaintext";
    updateMatrixSourceButtons();

    const outBox = document.getElementById("encrypted-output-box");
    outBox.textContent = "Run Encrypt Specimen to compute authenticated or block-chained ciphertext bytes.";
    outBox.classList.add("is-placeholder");
    document.getElementById("wire-structure-note").textContent =
      mode === "CBC"
        ? state.useIv
          ? "Wire Format: 16B Random IV || Chained Ciphertext Blocks"
          : "Wire Format: Raw Ciphertext Blocks Only (No IV — Deterministic Demo)"
        : "Wire Format: 12B Nonce || CTR Ciphertext || 16B GHASH Tag";
    document.getElementById("wire-total-octets").textContent = "0 BYTES";
    document.getElementById("encrypt-status-note").textContent = "READY";

    refreshLivePlaintextPreview();
  };

  window.setUseIv = function (enabled) {
    state.useIv = Boolean(enabled);
    state.tamperedCiphertextIndex = null;
    hideErrorBanner();

    const btnRandom = document.getElementById("iv-btn-random");
    const btnOmit = document.getElementById("iv-btn-omit");
    btnRandom.classList.toggle("is-active", state.useIv);
    btnOmit.classList.toggle("is-danger-active", !state.useIv);

    document.getElementById("no-iv-warning-banner").hidden = !(state.mode === "CBC" && !state.useIv);

    state.wirePayloadViews = null;
    const outBox = document.getElementById("encrypted-output-box");
    outBox.textContent = "Run Encrypt Specimen to compute authenticated or block-chained ciphertext bytes.";
    outBox.classList.add("is-placeholder");
    document.getElementById("wire-structure-note").textContent = state.useIv
      ? "Wire Format: 16B Random IV || Chained Ciphertext Blocks"
      : "Wire Format: Raw Ciphertext Blocks Only (No IV — Deterministic Demo)";
    document.getElementById("wire-total-octets").textContent = "0 BYTES";
    document.getElementById("encrypt-status-note").textContent = "READY";

    refreshLivePlaintextPreview();
  };

  window.setKeyBits = function (bits) {
    state.targetKeyBits = bits;
    updateScheduleDisplay(bits);
    onKeyInput();
  };

  window.setKeyEncoding = function (newEnc) {
    if (state.keyEncoding === newEnc) return;
    const input = document.getElementById("secret-key-input");
    const currentBytes = parseBytes(input.value, state.keyEncoding);

    state.keyEncoding = newEnc;
    document.getElementById("key-enc-utf8").classList.toggle("is-active", newEnc === "UTF-8");
    document.getElementById("key-enc-hex").classList.toggle("is-active", newEnc === "HEX");

    // Losslessly convert currently typed key when possible
    if (currentBytes && currentBytes.length > 0) {
      if (newEnc === "HEX") {
        input.value = bytesToHex(currentBytes, "");
      } else {
        try {
          const decoded = new TextDecoder("utf-8", { fatal: true }).decode(currentBytes);
          input.value = decoded;
        } catch {
          // Non-printable random bytes cannot be represented cleanly as printable UTF-8
          input.value = "";
        }
      }
    }
    onKeyInput();
  };

  window.onKeyInput = function () {
    const raw = document.getElementById("secret-key-input").value;
    const shell = document.getElementById("key-input-shell");
    const statusEl = document.getElementById("key-byte-status");
    const fillEl = document.getElementById("key-progress-fill");
    const parsed = parseBytes(raw, state.keyEncoding);

    shell.classList.remove("is-valid", "is-invalid");
    fillEl.classList.remove("is-valid", "is-invalid");

    if (raw.length === 0) {
      const targetBytes = state.targetKeyBits / 8;
      statusEl.textContent = `0 / ${targetBytes} BYTES (0 BITS)`;
      fillEl.style.width = "0%";
      return;
    }

    if (!parsed) {
      statusEl.textContent = "MALFORMED HEX KEY";
      shell.classList.add("is-invalid");
      fillEl.classList.add("is-invalid");
      fillEl.style.width = "100%";
      return;
    }

    const byteLen = parsed.length;
    const bitLen = byteLen * 8;

    // Auto-snap Key Schedule ruler if user enters an exact 16, 24, or 32-byte key
    if ([16, 24, 32].includes(byteLen) && bitLen !== state.targetKeyBits) {
      state.targetKeyBits = bitLen;
      updateScheduleDisplay(bitLen);
    }

    const targetBytes = state.targetKeyBits / 8;
    const pct = Math.min(100, Math.round((byteLen / targetBytes) * 100));
    fillEl.style.width = `${pct}%`;

    if ([16, 24, 32].includes(byteLen)) {
      statusEl.textContent = `${byteLen} / ${byteLen} BYTES • VALID ${bitLen}-BIT KEY`;
      shell.classList.add("is-valid");
      fillEl.classList.add("is-valid");
      fillEl.style.width = "100%";
      hideErrorBanner();
    } else if (byteLen < 16) {
      statusEl.textContent = `${byteLen} / ${targetBytes} BYTES (${bitLen} BITS — MIN 128 BITS)`;
      shell.classList.add("is-invalid");
      fillEl.classList.add("is-invalid");
    } else {
      statusEl.textContent = `${byteLen} BYTES (${bitLen} BITS — USE 16, 24, OR 32 B)`;
      shell.classList.add("is-invalid");
      fillEl.classList.add("is-invalid");
    }
  };

  window.clearSecretKey = function () {
    const input = document.getElementById("secret-key-input");
    input.value = "";
    hideErrorBanner();
    onKeyInput();
    input.focus();
  };

  window.clearWorkspaceInputs = function () {
    hideErrorBanner();
    state.wirePayloadViews = null;
    state.recoveredViews = null;
    state.tamperedCiphertextIndex = null;
    state.matrixSource = "plaintext";
    state.matrixBlock = 0;
    updateMatrixSourceButtons();

    // Reset Panel I
    state.ptTab = "UTF-8";
    setActiveAttrTabs("data-pt-tab", "UTF-8");
    document.getElementById("plaintext-input").value = "";
    document.getElementById("encrypt-status-note").textContent = "READY";

    const encBox = document.getElementById("encrypted-output-box");
    encBox.textContent =
      "Run Encrypt Specimen to compute authenticated or block-chained ciphertext bytes.";
    encBox.classList.add("is-placeholder");
    document.getElementById("wire-total-octets").textContent = "0 BYTES";

    // Reset Panel II
    document.getElementById("ciphertext-input").value = "";
    onCiphertextInput();
    const banner = document.getElementById("verification-banner");
    banner.className = "tech-badge mono";
    banner.textContent = "AWAITING CIPHERTEXT";

    const recBox = document.getElementById("recovered-output-box");
    recBox.textContent =
      "Decrypted plaintext will appear here upon cryptographic verification.";
    recBox.classList.add("is-placeholder");
    document.getElementById("recovered-total-octets").textContent = "0 BYTES";

    refreshLivePlaintextPreview();
  };

  window.sampleRandomKey = async function () {
    const btn = document.getElementById("sample-key-btn");
    const origText = btn.textContent;
    btn.textContent = "Sampling...";
    hideErrorBanner();

    try {
      const res = await fetch(`/api/sample-key?bits=${state.targetKeyBits}`);
      const data = await res.json();
      if (!res.ok || !data.ok) {
        throw new Error(data.detail || "Failed to sample key from Python CSPRNG.");
      }

      const input = document.getElementById("secret-key-input");
      input.value = state.keyEncoding === "HEX" ? data.hex_key : data.utf8_key;
      onKeyInput();
    } catch (err) {
      showErrorBanner(err.message || "Could not reach Python FastAPI backend.");
    } finally {
      btn.textContent = origText;
    }
  };

  // -------------------------------------------------------------------------
  // 5. Plaintext, Ciphertext & Multi-Format Tabs
  // -------------------------------------------------------------------------

  window.setPlaintextTab = function (newTab) {
    const textarea = document.getElementById("plaintext-input");
    const currentBytes = parseBytes(textarea.value, state.ptTab);
    if (currentBytes === null) {
      showErrorBanner(`Current plaintext is not valid ${state.ptTab}; fix format before converting tabs.`);
      return;
    }
    hideErrorBanner();
    state.ptTab = newTab;
    setActiveAttrTabs("data-pt-tab", newTab);
    textarea.value = formatBytes(currentBytes, newTab);
    refreshLivePlaintextPreview();
  };

  window.onPlaintextInput = function () {
    clearTimeout(previewDebounceTimer);
    const raw = document.getElementById("plaintext-input").value;
    if (raw.length > 512) {
      previewDebounceTimer = setTimeout(refreshLivePlaintextPreview, 60);
    } else {
      refreshLivePlaintextPreview();
    }
  };

  window.setEncOutTab = function (newTab) {
    state.encOutTab = newTab;
    setActiveAttrTabs("data-enc-out-tab", newTab);
    if (state.wirePayloadViews) {
      document.getElementById("encrypted-output-box").textContent =
        formatCachedViews(state.wirePayloadViews, newTab);
    }
  };

  window.setCiphertextTab = function (newTab) {
    const textarea = document.getElementById("ciphertext-input");
    const raw = textarea.value.trim();
    if (raw.length > 0) {
      const currentBytes = parseBytes(raw, state.ctTab);
      if (currentBytes === null) {
        showErrorBanner(`Ciphertext input is not valid ${state.ctTab}; clear or fix before switching view.`);
        return;
      }
      textarea.value = formatBytes(currentBytes, newTab);
    }
    hideErrorBanner();
    state.ctTab = newTab;
    setActiveAttrTabs("data-ct-tab", newTab);
    onCiphertextInput();
  };

  window.onCiphertextInput = function () {
    const raw = document.getElementById("ciphertext-input").value;
    const bytes = parseBytes(raw, state.ctTab);
    const label = bytes === null ? "INVALID FORMAT" : `${bytes.length} BYTES`;
    document.getElementById("ct-byte-count").textContent = label;
  };

  window.setRecoveredTab = function (newTab) {
    state.recTab = newTab;
    setActiveAttrTabs("data-rec-tab", newTab);
    if (state.recoveredViews) {
      document.getElementById("recovered-output-box").textContent =
        formatCachedViews(state.recoveredViews, newTab);
    }
  };

  // -------------------------------------------------------------------------
  // 6. Live Client-Side Pre-Encryption Telemetry & 4x4 State Matrix Renderer
  // -------------------------------------------------------------------------

  function buildLocalMatrices(bytes, padStartIdx) {
    const src = bytes.length === 0 ? new Uint8Array(16) : bytes;
    const totalBlocks = Math.min(Math.ceil(src.length / 16), MAX_TELEMETRY_BLOCKS);
    const matrices = [];

    for (let blk = 0; blk < totalBlocks; blk++) {
      const offset = blk * 16;
      const chunk = src.subarray(offset, Math.min(offset + 16, src.length));
      const grid = [];
      for (let r = 0; r < 4; r++) {
        const row = [];
        for (let c = 0; c < 4; c++) {
          const localIdx = r + 4 * c;
          const globalIdx = offset + localIdx;
          const inBounds = localIdx < chunk.length;
          const b = inBounds ? chunk[localIdx] : 0;
          row.push({
            hex: inBounds ? b.toString(16).toUpperCase().padStart(2, "0") : "--",
            ascii: inBounds ? (b >= 32 && b <= 126 ? String.fromCharCode(b) : "·") : " ",
            is_padding: padStartIdx !== null && inBounds && globalIdx >= padStartIdx
          });
        }
        grid.push(row);
      }
      matrices.push(grid);
    }
    return matrices;
  }

  function refreshLivePlaintextPreview() {
    const raw = document.getElementById("plaintext-input").value;
    const parsed = parseBytes(raw, state.ptTab);
    const countEl = document.getElementById("pt-byte-count");

    if (parsed === null) {
      countEl.textContent = `INVALID ${state.ptTab}`;
      return;
    }

    if (parsed.length > MAX_PLAINTEXT_BYTES) {
      countEl.textContent = `${parsed.length.toLocaleString()} / 8,192 BYTES (LIMIT EXCEEDED)`;
      showErrorBanner(
        `Plaintext is ${parsed.length.toLocaleString()} bytes. Maximum interactive specimen size is 8,192 bytes (8 KB / 512 AES blocks) to keep block telemetry instant.`
      );
      return;
    }

    countEl.textContent = `${parsed.length} BYTES`;

    // Only build preview bytes for the first 8 blocks (128 bytes) so DOM stays 60fps instant
    let paddedBytes = parsed;
    let padCount = 0;
    if (state.mode === "CBC") {
      if (!state.useIv && parsed.length > 0 && parsed.length % 16 === 0) {
        padCount = 0;
        paddedBytes = parsed;
      } else {
        padCount = 16 - (parsed.length % 16);
        paddedBytes = new Uint8Array(parsed.length + padCount);
        paddedBytes.set(parsed, 0);
        paddedBytes.fill(padCount, parsed.length);
      }
    }

    const previewSlice = paddedBytes.subarray(0, Math.min(paddedBytes.length, MAX_TELEMETRY_OCTETS));

    const previewTelemetry = {
      iv_or_nonce_label:
        state.mode === "CBC"
          ? state.useIv
            ? "(a) 16-Byte Initialization Vector (IV)"
            : "(a) Initialization Vector Omitted (Zero-IV: 00…00)"
          : "(a) 12-Byte GCM Nonce (96-Bit)",
      iv_or_nonce_badge:
        state.mode === "CBC"
          ? state.useIv
            ? "GENERATED ON ENCRYPT"
            : "WARNING • DETERMINISTIC (NO IV)"
          : "96-BIT GENERATED ON ENCRYPT",
      iv_or_nonce_hex:
        state.mode === "CBC" && !state.useIv
          ? Array(16).fill("00")
          : Array(state.mode === "CBC" ? 16 : 12).fill("--"),
      padded_plaintext_hex: Array.from(previewSlice, (b) =>
        b.toString(16).toUpperCase().padStart(2, "0")
      ),
      total_padded_octets: paddedBytes.length,
      telemetry_truncated: paddedBytes.length > MAX_TELEMETRY_OCTETS,
      padding_count: padCount,
      ciphertext_blocks: [],
      gcm_tag_hex: [],
      plaintext_matrices: buildLocalMatrices(
        paddedBytes,
        state.mode === "CBC" && padCount > 0 ? parsed.length : null
      ),
      ciphertext_matrices: []
    };

    state.telemetry = previewTelemetry;
    state.matrixSource = "plaintext";
    state.matrixBlock = 0;
    updateMatrixSourceButtons();
    renderSectionIII();
  }

  function updateMatrixSourceButtons() {
    document
      .getElementById("matrix-src-pt")
      .classList.toggle("is-active", state.matrixSource === "plaintext");
    document
      .getElementById("matrix-src-ct")
      .classList.toggle("is-active", state.matrixSource === "ciphertext");
  }

  window.setMatrixSource = function (source) {
    if (
      source === "ciphertext" &&
      (!state.telemetry ||
        !state.telemetry.ciphertext_matrices ||
        state.telemetry.ciphertext_matrices.length === 0)
    ) {
      showErrorBanner("Encrypt a specimen first to inspect Ciphertext 4×4 State Matrices.");
      return;
    }
    hideErrorBanner();
    state.matrixSource = source;
    state.matrixBlock = 0;
    updateMatrixSourceButtons();
    renderStateMatrixOnly();
  };

  window.selectMatrixBlock = function (blockIdx) {
    state.matrixBlock = blockIdx;
    renderStateMatrixOnly();
  };

  function renderStateMatrixOnly() {
    if (!state.telemetry) return;
    const matrices =
      state.matrixSource === "ciphertext" &&
      state.telemetry.ciphertext_matrices &&
      state.telemetry.ciphertext_matrices.length > 0
        ? state.telemetry.ciphertext_matrices
        : state.telemetry.plaintext_matrices;

    if (!matrices || matrices.length === 0) return;
    if (state.matrixBlock >= matrices.length) state.matrixBlock = 0;

    // Render Block Pills dynamically (Block 0 .. Block N-1)
    const pillsContainer = document.getElementById("matrix-block-pills");
    pillsContainer.innerHTML = "";
    matrices.forEach((_, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `block-pill-btn${idx === state.matrixBlock ? " is-active" : ""}`;
      btn.textContent = `Block ${idx}`;
      btn.onclick = () => window.selectMatrixBlock(idx);
      pillsContainer.appendChild(btn);
    });

    // Render 4x4 Column-Major Cells
    const gridEl = document.getElementById("state-matrix-grid");
    gridEl.innerHTML = "";
    const activeMatrix = matrices[state.matrixBlock];

    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        const cellData = activeMatrix[r][c];
        const cell = document.createElement("div");
        cell.className = `matrix-cell${cellData.is_padding ? " is-padding" : ""}`;

        const hexSpan = document.createElement("span");
        hexSpan.className = "matrix-cell-hex mono";
        hexSpan.textContent = cellData.hex;

        const asciiSpan = document.createElement("span");
        asciiSpan.className = "matrix-cell-ascii mono";
        asciiSpan.textContent = cellData.is_padding ? "PAD" : cellData.ascii;

        cell.appendChild(hexSpan);
        cell.appendChild(asciiSpan);
        gridEl.appendChild(cell);
      }
    }

    const prefix = state.matrixSource === "ciphertext" ? "CIPHERTEXT" : "PLAINTEXT";
    document.getElementById("matrix-source-label").textContent = `${prefix} BLOCK ${state.matrixBlock}`;
  }

  function renderSectionIII() {
    if (!state.telemetry) return;
    const t = state.telemetry;

    renderStateMatrixOnly();

    // (a) IV / Nonce
    document.getElementById("telemetry-iv-label").textContent =
      t.iv_or_nonce_label ||
      (state.mode === "CBC"
        ? "(a) 16-Byte Initialization Vector (IV)"
        : "(a) 12-Byte GCM Nonce (96-Bit)");
    const ivPill = document.getElementById("telemetry-iv-pill");
    ivPill.textContent =
      t.iv_or_nonce_badge || (state.mode === "CBC" ? "128-BIT CSPRNG IV" : "96-BIT CSPRNG NONCE");
    ivPill.className =
      state.mode === "CBC" && !state.useIv
        ? "tech-badge vermilion mono"
        : "tech-badge mono";

    const ivWrap = document.getElementById("telemetry-iv-octets");
    ivWrap.innerHTML = "";
    (t.iv_or_nonce_hex || []).forEach((hex, i) => {
      const chip = document.createElement("span");
      chip.className = "octet-chip";
      chip.style.animationDelay = `${Math.min(i * 12, 180)}ms`;
      chip.textContent = hex;
      ivWrap.appendChild(chip);
    });

    // (b) Padded Plaintext / Counter Stream Octets
    const pkcsPill = document.getElementById("pkcs7-legend-pill");
    const ptLabel = document.getElementById("telemetry-pt-label");
    if (state.mode === "CBC") {
      ptLabel.textContent = `(b) Padded Plaintext Bytes (+${t.padding_count} PKCS#7 Bytes)`;
      pkcsPill.hidden = false;
    } else {
      ptLabel.textContent = "(b) Unpadded Plaintext Stream (GCM Counter Mode — 0 Padding)";
      pkcsPill.hidden = true;
    }

    const ptWrap = document.getElementById("telemetry-padded-octets");
    ptWrap.innerHTML = "";
    const paddedList = t.padded_plaintext_hex || [];
    const totalPaddedOctets = t.total_padded_octets != null ? t.total_padded_octets : paddedList.length;
    const dataCutoff = totalPaddedOctets - (state.mode === "CBC" ? t.padding_count : 0);

    if (paddedList.length === 0) {
      const empty = document.createElement("span");
      empty.className = "micro-label";
      empty.textContent = "0 plaintext bytes.";
      ptWrap.appendChild(empty);
    } else {
      const visibleList = paddedList.slice(0, MAX_TELEMETRY_OCTETS);
      visibleList.forEach((hex, idx) => {
        const isPad = state.mode === "CBC" && idx >= dataCutoff;
        const chip = document.createElement("span");
        chip.className = `octet-chip${isPad ? " is-padding" : ""}`;
        chip.style.animationDelay = `${Math.min(idx * 6, 160)}ms`;
        chip.textContent = hex;
        ptWrap.appendChild(chip);
      });

      if (totalPaddedOctets > visibleList.length) {
        const moreBadge = document.createElement("span");
        moreBadge.className = "tech-badge mono";
        moreBadge.textContent = `+ ${(totalPaddedOctets - visibleList.length).toLocaleString()} MORE BYTES (SHOWING FIRST 8 BLOCKS / 128 BYTES)`;
        ptWrap.appendChild(moreBadge);
      }
    }

    // (c) Ciphertext Blocks
    const ctPill = document.getElementById("telemetry-ct-pill");
    ctPill.textContent = state.mode === "CBC" ? "CBC CHAINED" : "CTR + GHASH AEAD";

    const ctBlocksWrap = document.getElementById("telemetry-ct-blocks");
    ctBlocksWrap.innerHTML = "";
    const blocks = (t.ciphertext_blocks || []).slice(0, MAX_TELEMETRY_BLOCKS);
    const totalCtBlocks = t.total_ciphertext_blocks != null ? t.total_ciphertext_blocks : blocks.length;

    if (blocks.length === 0) {
      const msg = document.createElement("span");
      msg.className = "micro-label";
      msg.textContent = "Encrypt specimen to inspect 16-byte ciphertext blocks via PyCryptodome.";
      ctBlocksWrap.appendChild(msg);
    } else {
      let linearCtIndex = 0;
      blocks.forEach((blkOctets, blkIdx) => {
        const row = document.createElement("div");
        row.className = "ct-block-row";

        const tag = document.createElement("span");
        tag.className = "ct-block-tag mono";
        tag.textContent = `B${blkIdx}:`;
        row.appendChild(tag);

        blkOctets.forEach((hex) => {
          const isTampered = state.tamperedCiphertextIndex === linearCtIndex;
          const chip = document.createElement("span");
          chip.className = `octet-chip${isTampered ? " is-tampered" : ""}`;
          chip.title = isTampered ? "1-Bit Tampered Byte (⊕ 0x01)" : `Ciphertext Byte ${linearCtIndex}`;
          chip.textContent = hex;
          row.appendChild(chip);
          linearCtIndex++;
        });

        ctBlocksWrap.appendChild(row);
      });

      if (totalCtBlocks > blocks.length) {
        const moreBlocks = document.createElement("div");
        moreBlocks.className = "tech-badge mono";
        moreBlocks.style.alignSelf = "flex-start";
        moreBlocks.textContent = `+ ${(totalCtBlocks - blocks.length).toLocaleString()} MORE 16-BYTE BLOCKS ENCRYPTED (${totalCtBlocks.toLocaleString()} BLOCKS TOTAL)`;
        ctBlocksWrap.appendChild(moreBlocks);
      }
    }

    // (d) GCM 128-Bit GHASH Tag
    const gcmRow = document.getElementById("telemetry-gcm-tag-row");
    const gcmWrap = document.getElementById("telemetry-gcm-tag-octets");
    gcmRow.hidden = state.mode !== "GCM";
    gcmWrap.innerHTML = "";

    if (state.mode === "GCM") {
      if (t.gcm_tag_hex && t.gcm_tag_hex.length === 16) {
        t.gcm_tag_hex.forEach((hex, idx) => {
          const chip = document.createElement("span");
          chip.className = "octet-chip is-tag";
          chip.style.animationDelay = `${Math.min(idx * 12, 200)}ms`;
          chip.textContent = hex;
          gcmWrap.appendChild(chip);
        });
      } else {
        const note = document.createElement("span");
        note.className = "micro-label";
        note.textContent = "Encrypt specimen in Mode II to compute 128-bit GHASH authentication tag.";
        gcmWrap.appendChild(note);
      }
    }
  }

  // -------------------------------------------------------------------------
  // 7. Python FastAPI + PyCryptodome Execution: Encrypt, Pipe, Tamper, Decrypt
  // -------------------------------------------------------------------------

  window.runEncrypt = async function () {
    const btn = document.getElementById("encrypt-btn");
    const statusNote = document.getElementById("encrypt-status-note");
    const keyVal = document.getElementById("secret-key-input").value;
    const ptVal = document.getElementById("plaintext-input").value;

    hideErrorBanner();
    state.tamperedCiphertextIndex = null;
    btn.disabled = true;
    statusNote.textContent = "EXECUTING PYCRYPTODOME...";

    try {
      const res = await fetch("/api/encrypt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: state.mode,
          use_iv: state.useIv,
          plaintext: ptVal,
          plaintext_encoding: state.ptTab,
          key: keyVal,
          key_encoding: state.keyEncoding
        })
      });

      const data = await res.json();
      if (!res.ok || !data.ok) {
        statusNote.textContent = "VALIDATION BLOCKED";
        showErrorBanner(data.detail || "Encryption failed.");
        return;
      }

      state.wirePayloadViews = data.wire_payload;
      state.telemetry = data.telemetry;
      updateScheduleDisplay(data.schedule.key_bits);

      const outBox = document.getElementById("encrypted-output-box");
      outBox.textContent = formatCachedViews(state.wirePayloadViews, state.encOutTab);
      outBox.classList.remove("is-placeholder");

      document.getElementById("wire-structure-note").textContent = `Wire Format: ${data.wire_structure}`;
      document.getElementById("wire-total-octets").textContent = `${data.wire_payload.byte_length} BYTES`;
      statusNote.textContent = `ENCRYPTED (${data.mode} • ${data.execution_ms} MS)`;
      document.getElementById("engine-health-text").textContent =
        `PYCRYPTODOME • ${data.execution_ms} MS`;

      renderSectionIII();
    } catch (err) {
      statusNote.textContent = "NETWORK ERROR";
      showErrorBanner(err.message || "Unable to connect to Python FastAPI server.");
    } finally {
      btn.disabled = false;
    }
  };

  window.pipeToDecrypt = async function () {
    if (!state.wirePayloadViews) {
      await window.runEncrypt();
      if (!state.wirePayloadViews) return;
    }

    const ctInput = document.getElementById("ciphertext-input");
    ctInput.value = formatCachedViews(state.wirePayloadViews, state.ctTab);
    onCiphertextInput();

    // Trigger mechanical receive highlight pulse on Panel II
    ctInput.classList.remove("flash-receive");
    void ctInput.offsetWidth;
    ctInput.classList.add("flash-receive");

    const banner = document.getElementById("verification-banner");
    banner.className = "tech-badge cobalt mono";
    banner.textContent = "PAYLOAD PIPED • READY";
  };

  window.runDecrypt = async function () {
    const btn = document.getElementById("decrypt-btn");
    const banner = document.getElementById("verification-banner");
    const recBox = document.getElementById("recovered-output-box");
    const keyVal = document.getElementById("secret-key-input").value;
    const payloadVal = document.getElementById("ciphertext-input").value;

    hideErrorBanner();
    btn.disabled = true;
    banner.className = "tech-badge mono";
    banner.textContent = "VERIFYING...";

    try {
      const res = await fetch("/api/decrypt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: state.mode,
          use_iv: state.useIv,
          payload: payloadVal,
          payload_encoding: state.ctTab,
          key: keyVal,
          key_encoding: state.keyEncoding
        })
      });

      const data = await res.json();
      if (!res.ok || !data.ok) {
        state.recoveredViews = null;
        banner.className = "tech-badge vermilion mono";
        banner.textContent =
          data.error_code === "GHASH_TAG_MISMATCH"
            ? "GHASH MISMATCH • TAMPER DETECTED"
            : data.error_code === "PKCS7_PADDING_INVALID"
              ? "PADDING INVALID • KEY / DATA ERROR"
              : "DECRYPTION REJECTED";

        recBox.textContent = data.detail || "Decryption verification failed.";
        recBox.classList.remove("is-placeholder");
        document.getElementById("recovered-total-octets").textContent = "0 BYTES";
        return;
      }

      state.recoveredViews = data.recovered;
      banner.className = "tech-badge emerald mono";
      banner.textContent = data.verification_badge;

      recBox.textContent = formatCachedViews(state.recoveredViews, state.recTab);
      recBox.classList.remove("is-placeholder");
      document.getElementById("recovered-total-octets").textContent =
        `${data.recovered.byte_length} BYTES`;
      document.getElementById("engine-health-text").textContent =
        `PYCRYPTODOME • ${data.execution_ms} MS`;

      // Refresh Section III from unpacked decryption telemetry if none was active
      if (data.telemetry) {
        state.telemetry = {
          ...state.telemetry,
          ...data.telemetry,
          iv_or_nonce_label:
            state.mode === "CBC"
              ? state.useIv
                ? "(a) 16-Byte Initialization Vector (IV)"
                : "(a) Initialization Vector Omitted (Zero-IV: 00…00)"
              : "(a) 12-Byte GCM Nonce (96-Bit)",
          iv_or_nonce_badge:
            state.mode === "CBC"
              ? state.useIv
                ? "UNPACKED 128-BIT IV"
                : "WARNING • DETERMINISTIC (NO IV)"
              : "UNPACKED 96-BIT NONCE"
        };
        renderSectionIII();
      }
    } catch (err) {
      banner.className = "tech-badge vermilion mono";
      banner.textContent = "SERVER ERROR";
      showErrorBanner(err.message || "Unable to connect to Python FastAPI server.");
    } finally {
      btn.disabled = false;
    }
  };

  window.simulateOneBitTamper = async function () {
    // Ensure we have a valid encrypted payload first
    if (!state.wirePayloadViews) {
      await window.runEncrypt();
      if (!state.wirePayloadViews) return;
    }

    const ctInput = document.getElementById("ciphertext-input");
    if (!ctInput.value.trim()) {
      ctInput.value = formatCachedViews(state.wirePayloadViews, state.ctTab);
    }

    const wireBytes = parseBytes(ctInput.value, state.ctTab);
    if (!wireBytes || wireBytes.length === 0) {
      showErrorBanner("Cannot simulate tamper on empty or malformed payload.");
      return;
    }

    // Determine exact byte offset of ciphertext body inside wire payload:
    // CBC = [16B IV || Ciphertext]; GCM = [12B Nonce || Ciphertext || 16B Tag]
    const headerLen = state.mode === "CBC" ? (state.useIv ? 16 : 0) : 12;
    const tagLen = state.mode === "GCM" ? 16 : 0;
    const ctBodyLen = wireBytes.length - headerLen - tagLen;

    // Flip 1 bit (XOR 0x01) inside the visible ciphertext blocks (e.g. first or last visible octet)
    const visibleCtLimit = Math.min(ctBodyLen, MAX_TELEMETRY_OCTETS);
    const targetWireIndex =
      visibleCtLimit > 0 ? headerLen + visibleCtLimit - 1 : wireBytes.length - 1;
    wireBytes[targetWireIndex] ^= 0x01;

    if (ctBodyLen > 0 && state.telemetry && state.telemetry.ciphertext_blocks) {
      const ctOffset = targetWireIndex - headerLen;
      state.tamperedCiphertextIndex = ctOffset;
      const blkIdx = Math.floor(ctOffset / 16);
      const inBlkIdx = ctOffset % 16;
      if (state.telemetry.ciphertext_blocks[blkIdx]) {
        state.telemetry.ciphertext_blocks[blkIdx][inBlkIdx] = wireBytes[targetWireIndex]
          .toString(16)
          .toUpperCase()
          .padStart(2, "0");
      }
      renderSectionIII();
    }

    ctInput.value = formatBytes(wireBytes, state.ctTab);
    onCiphertextInput();

    ctInput.classList.remove("flash-tamper");
    void ctInput.offsetWidth;
    ctInput.classList.add("flash-tamper");

    // Immediately execute Python backend decryption to demonstrate authentic verification rejection
    await window.runDecrypt();
  };

  // -------------------------------------------------------------------------
  // 8. File Import, Clipboard Copy & File Download
  // -------------------------------------------------------------------------

  window.importFileTo = function (target, fileInput) {
    const file = fileInput.files && fileInput.files[0];
    if (!file) return;

    // Pre-check file size before reading huge multi-megabyte files into the DOM
    const maxAllowedFileBytes = target === "pt" ? MAX_PLAINTEXT_BYTES : MAX_WIRE_BYTES * 9;
    if (file.size > maxAllowedFileBytes) {
      showErrorBanner(
        `Selected file "${file.name}" (${file.size.toLocaleString()} bytes) exceeds the 8 KB (8,192-byte) interactive specimen limit.`
      );
      fileInput.value = "";
      return;
    }
    hideErrorBanner();

    const reader = new FileReader();
    reader.onload = function (ev) {
      const content = String(ev.target.result || "");
      if (target === "pt") {
        const utf8Bytes = textEncoder.encode(content);
        if (utf8Bytes.length > MAX_PLAINTEXT_BYTES) {
          showErrorBanner(
            `Imported text is ${utf8Bytes.length.toLocaleString()} UTF-8 bytes. Maximum interactive specimen size is 8,192 bytes (8 KB).`
          );
          return;
        }
        state.ptTab = "UTF-8";
        setActiveAttrTabs("data-pt-tab", "UTF-8");
        document.getElementById("plaintext-input").value = content;
        refreshLivePlaintextPreview();
      } else {
        const trimmed = content.trim();
        let detectedTab = "B64";
        if (/^[01\s]+$/.test(trimmed) && trimmed.replace(/\s+/g, "").length % 8 === 0) {
          detectedTab = "BIN";
        } else if (/^[0-9a-fA-F\s]+$/.test(trimmed) && trimmed.replace(/\s+/g, "").length % 2 === 0) {
          detectedTab = "HEX";
        }
        const parsedWire = parseBytes(trimmed, detectedTab);
        if (parsedWire && parsedWire.length > MAX_WIRE_BYTES) {
          showErrorBanner(
            `Imported ciphertext (${parsedWire.length.toLocaleString()} bytes) exceeds the 8 KB interactive specimen limit.`
          );
          return;
        }
        state.ctTab = detectedTab;
        setActiveAttrTabs("data-ct-tab", state.ctTab);
        document.getElementById("ciphertext-input").value = trimmed;
        onCiphertextInput();
      }
    };
    reader.readAsText(file);
    fileInput.value = "";
  };

  window.copyElementText = function (elId, btn) {
    const el = document.getElementById(elId);
    if (!el || el.classList.contains("is-placeholder")) return;
    const text = el.textContent || "";
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    const prev = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => {
      btn.textContent = prev;
    }, 1200);
  };

  window.downloadOutput = function (kind, btn) {
    const isEnc = kind === "encrypted";
    const views = isEnc ? state.wirePayloadViews : state.recoveredViews;
    if (!views) {
      showErrorBanner(
        isEnc
          ? "Encrypt a specimen first before downloading output."
          : "Decrypt and verify a ciphertext first before downloading."
      );
      return;
    }

    const fmt = isEnc ? state.encOutTab : state.recTab;
    const content = formatCachedViews(views, fmt);
    const ext = fmt === "HEX" ? "hex.txt" : fmt === "B64" ? "b64.txt" : fmt === "BIN" ? "bin.txt" : "txt";
    const filename = isEnc
      ? `aes_${state.mode.toLowerCase()}_ciphertext.${ext}`
      : `aes_${state.mode.toLowerCase()}_recovered.${ext}`;

    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);

    const prev = btn.textContent;
    btn.textContent = "Saved";
    setTimeout(() => {
      btn.textContent = prev;
    }, 1200);
  };

  // -------------------------------------------------------------------------
  // 9. View 02 Monograph Interactive Tools: 16x16 S-Box & GF(2^8) Multiplier
  // -------------------------------------------------------------------------

  function gfMul(a, b) {
    let p = 0;
    let x = a & 0xff;
    let y = b & 0xff;
    for (let i = 0; i < 8; i++) {
      if (y & 1) p ^= x;
      const hiBit = x & 0x80;
      x = (x << 1) & 0xff;
      if (hiBit) x ^= 0x1b; // modulo x^8 + x^4 + x^3 + x + 1 (0x11B)
      y >>= 1;
    }
    return p;
  }

  function gfInverse(a) {
    if (a === 0) return 0;
    // By Fermat's Little Theorem in GF(2^8): a^(254) = a^(-1)
    let result = 1;
    let base = a;
    let exp = 254;
    while (exp > 0) {
      if (exp & 1) result = gfMul(result, base);
      base = gfMul(base, base);
      exp >>= 1;
    }
    return result;
  }

  function renderInteractiveSbox() {
    const table = document.getElementById("interactive-sbox-table");
    if (!table) return;
    table.innerHTML = "";

    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    const corner = document.createElement("th");
    corner.textContent = "r\\c";
    headRow.appendChild(corner);
    for (let c = 0; c < 16; c++) {
      const th = document.createElement("th");
      th.textContent = c.toString(16).toUpperCase();
      headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    const selRow = (state.selectedSboxByte >> 4) & 0x0f;
    const selCol = state.selectedSboxByte & 0x0f;

    for (let r = 0; r < 16; r++) {
      const tr = document.createElement("tr");
      const rowTh = document.createElement("th");
      rowTh.textContent = r.toString(16).toUpperCase();
      tr.appendChild(rowTh);

      for (let c = 0; c < 16; c++) {
        const byteIn = (r << 4) | c;
        const byteOut = SBOX[byteIn];
        const td = document.createElement("td");
        td.className = "sbox-cell";
        if (byteIn === state.selectedSboxByte) {
          td.classList.add("is-selected");
        } else if (r === selRow || c === selCol) {
          td.classList.add("is-crosshair");
        }
        td.textContent = byteOut.toString(16).toUpperCase().padStart(2, "0");
        td.onclick = () => selectSboxCell(byteIn);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    updateSboxInspector(state.selectedSboxByte);
  }

  function selectSboxCell(byteIn) {
    state.selectedSboxByte = byteIn;
    renderInteractiveSbox();
  }

  function updateSboxInspector(x) {
    const inv = gfInverse(x);
    const out = SBOX[x];
    const r = (x >> 4).toString(16).toUpperCase();
    const c = (x & 0x0f).toString(16).toUpperCase();

    document.getElementById("sbox-in-hex").textContent = `0x${x.toString(16).toUpperCase().padStart(2, "0")}`;
    document.getElementById("sbox-in-bin").textContent =
      `Binary: ${x.toString(2).padStart(8, "0")} (Row ${r}, Col ${c})`;

    document.getElementById("sbox-inv-hex").textContent = `0x${inv.toString(16).toUpperCase().padStart(2, "0")}`;
    document.getElementById("sbox-inv-bin").textContent =
      `Binary: ${inv.toString(2).padStart(8, "0")}`;

    document.getElementById("sbox-out-hex").textContent = `0x${out.toString(16).toUpperCase().padStart(2, "0")}`;
    document.getElementById("sbox-out-bin").textContent =
      `Binary: ${out.toString(2).padStart(8, "0")} (Affine ⊕ 0x63)`;
  }

  function byteToPolyStr(byteVal) {
    if (byteVal === 0) return "0";
    const terms = [];
    for (let bit = 7; bit >= 0; bit--) {
      if ((byteVal >> bit) & 1) {
        if (bit === 0) terms.push("1");
        else if (bit === 1) terms.push("x");
        else terms.push(`x^${bit}`);
      }
    }
    return terms.join(" + ");
  }

  window.updateGfProduct = function () {
    const rawA = document.getElementById("gf-a").value.trim();
    const rawB = document.getElementById("gf-b").value.trim();
    const outEl = document.getElementById("gf-result");
    const stepsEl = document.getElementById("gf-derivation-steps");

    if (!/^[0-9a-fA-F]{1,2}$/.test(rawA) || !/^[0-9a-fA-F]{1,2}$/.test(rawB)) {
      outEl.textContent = "ENTER HEX (00–FF)";
      if (stepsEl) stepsEl.textContent = "Enter two valid hexadecimal bytes (00 to FF) to inspect the GF(2^8) derivation.";
      return;
    }

    const a = parseInt(rawA, 16);
    const b = parseInt(rawB, 16);
    const hexA = a.toString(16).toUpperCase().padStart(2, "0");
    const hexB = b.toString(16).toUpperCase().padStart(2, "0");
    const prod = gfMul(a, b);
    const hexProd = prod.toString(16).toUpperCase().padStart(2, "0");

    outEl.textContent = `0x${hexProd} (${prod.toString(2).padStart(8, "0")})`;

    if (!stepsEl) return;

    // Build transparent step-by-step polynomial & xtime (mod 0x11B) trace
    const lines = [];
    lines.push(
      `<div><span class="gf-step-muted">1. Polynomials:</span> 0x${hexA} = ${byteToPolyStr(a)} &nbsp;|&nbsp; 0x${hexB} = ${byteToPolyStr(b)}</div>`
    );

    let highestBit = -1;
    for (let k = 7; k >= 0; k--) {
      if ((a >> k) & 1) {
        highestBit = k;
        break;
      }
    }

    if (a === 0 || b === 0) {
      lines.push(`<div><span class="gf-step-highlight">Result:</span> Multiplying by 0x00 in GF(2^8) yields 0x00.</div>`);
      stepsEl.innerHTML = lines.join("");
      return;
    }

    let cur = b;
    const xtimeTerms = [];
    const selectedValues = [];
    const selectedLabels = [];

    for (let k = 0; k <= highestBit; k++) {
      const powerByte = (1 << k).toString(16).toUpperCase().padStart(2, "0");
      const curHex = cur.toString(16).toUpperCase().padStart(2, "0");
      if ((a >> k) & 1) {
        selectedValues.push(`0x${curHex}`);
        selectedLabels.push(`(0x${powerByte}•0x${hexB})`);
      }

      if (k < highestBit) {
        const overflow = (cur & 0x80) !== 0;
        const shifted = ((cur << 1) & 0xff);
        const nextVal = overflow ? (shifted ^ 0x1b) : shifted;
        const nextHex = nextVal.toString(16).toUpperCase().padStart(2, "0");
        const nextPow = (1 << (k + 1)).toString(16).toUpperCase().padStart(2, "0");
        xtimeTerms.push(
          `0x${nextPow}•0x${hexB} = ${overflow ? `(0x${curHex}≪1) ⊕ 0x1B` : `(0x${curHex}≪1)`} = 0x${nextHex}`
        );
        cur = nextVal;
      }
    }

    if (xtimeTerms.length > 0) {
      lines.push(
        `<div><span class="gf-step-muted">2. Iterative xtime (mod 0x11B):</span> ${xtimeTerms.join(" &nbsp;→&nbsp; ")}</div>`
      );
    }

    lines.push(
      `<div><span class="gf-step-muted">3. XOR Partial Products:</span> ${selectedLabels.join(" ⊕ ")} = ${selectedValues.join(" ⊕ ")} = <span class="gf-step-highlight">0x${hexProd}</span></div>`
    );
    stepsEl.innerHTML = lines.join("");
  };

  window.setGfPreset = function (aHex, bHex) {
    document.getElementById("gf-a").value = aHex;
    document.getElementById("gf-b").value = bHex;
    window.updateGfProduct();
  };

  // -------------------------------------------------------------------------
  // 10. Initialization & Backend Health Verification
  // -------------------------------------------------------------------------

  async function verifyBackendHealth() {
    try {
      const res = await fetch("/api/health");
      const data = await res.json();
      if (data && data.ok) {
        document.getElementById("engine-health-text").textContent =
          "PYTHON PYCRYPTODOME • ONLINE";
      }
    } catch {
      document.getElementById("engine-health-text").textContent =
        "BACKEND OFFLINE — START UVICORN";
    }
  }

  function init() {
    updateScheduleDisplay(128);
    onKeyInput();
    refreshLivePlaintextPreview();
    renderInteractiveSbox();
    window.updateGfProduct();
    verifyBackendHealth();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
