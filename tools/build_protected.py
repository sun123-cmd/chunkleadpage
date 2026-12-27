#!/usr/bin/env python3
"""
True zero-plaintext client-side AES-256-GCM packaging pipeline for static web previews.

Encrypts an unencrypted source directory (`_src/`) into a publishable static site:
  - `<out>/index.html`: Zero-plaintext lock screen using Web Crypto API
  - `<out>/protected/meta.json`: Public KDF/IV metadata only (no titles or filenames)
  - `<out>/protected/bundle.enc`: AES-256-GCM encrypted UTF-8 JSON bundle ({css, html, js, assetMap, ...})
  - `<out>/protected/blobs/<16-hex>.enc`: AES-256-GCM encrypted opaque blobs (12-byte IV || ciphertext+tag)
  - `<out>/.nojekyll`: Ensures static hosts serve all directories cleanly
  - `<out>/.gitignore`: Ensures `_src/` is strictly ignored and never committed

Usage:
  python3 tools/build_protected.py --src _src --out . --password <PASSWORD>
  CHUNKLEAD_SITE_PASSWORD=<PASSWORD> python3 tools/build_protected.py --src _src --out . --password-env CHUNKLEAD_SITE_PASSWORD
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html as html_lib
import json
import mimetypes
import os
import re
import secrets
import shutil
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError as exc:
    raise SystemExit(
        "ERROR: Python package 'cryptography' is required for AES-256-GCM encryption.\n"
        "Run with a Python interpreter that has `cryptography` installed "
        "(or create a temporary venv outside the repo and run `pip install cryptography`)."
    ) from exc


DEFAULT_ITERATIONS = 250_000
MIN_ITERATIONS = 100_000
SALT_BYTES = 16
IV_BYTES = 12
KEY_BYTES = 32

EXPLICIT_MIME_TYPES: Dict[str, str] = {
    ".mp4": "video/mp4",
    ".m4v": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".json": "application/json",
    ".pdf": "application/pdf",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".ttf": "font/ttf",
    ".txt": "text/plain; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
}

GITIGNORE_TEMPLATE = """# Never commit unencrypted source HTML, scripts, figures, or videos
_src/
/_src

# OS & editor artifacts
.DS_Store
._*
Thumbs.db
*.swp
*.swo

# Python caches & local virtual environments
__pycache__/
*.pyc
.venv/
venv/
"""


class SourceHTMLInspector(HTMLParser):
    """Lightweight HTML parser to extract <title>, external <link> tags, <body> attrs, and asset hooks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._in_head = False
        self.title_parts: List[str] = []
        self.head_links: List[Dict[str, str]] = []
        self.body_attrs: Dict[str, str] = {}
        self.has_body = False
        self.js_type = "classic"
        self.data_assets: Set[str] = set()
        self.direct_asset_refs: List[str] = []
        self.local_css_refs: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): ("" if v is None else v) for k, v in attrs}

        if tag_l == "head":
            self._in_head = True
        elif tag_l == "title" and self._in_head:
            self._in_title = True
        elif tag_l == "link" and self._in_head:
            href = attr_map.get("href", "").strip()
            rel = attr_map.get("rel", "").strip()
            if href.startswith(("http://", "https://")) or (
                "icon" in rel.lower() and href.startswith("data:")
            ):
                entry: Dict[str, str] = {"rel": rel, "href": href}
                if "crossorigin" in attr_map:
                    entry["crossorigin"] = attr_map["crossorigin"]
                self.head_links.append(entry)
            elif href and href.endswith(".css") and Path(href).name != "styles.css":
                self.local_css_refs.append(href)
        elif tag_l == "body":
            self.has_body = True
            self.body_attrs = {k: v for k, v in attr_map.items()}
        elif tag_l == "script":
            src = attr_map.get("src", "").strip()
            if src and Path(src.split("?")[0]).name == "app.js":
                if attr_map.get("type", "").strip().lower() == "module":
                    self.js_type = "module"

        # Audit asset references in HTML markup
        for attr_name in (
            "data-asset",
            "data-poster-asset",
            "data-keyframe-asset",
            "data-lightbox-asset",
            "data-lightbox-img",
            "data-lightbox-video",
        ):
            val = attr_map.get(attr_name, "").strip()
            if val:
                self.data_assets.add(normalize_rel_path(val))

        for direct_attr in ("src", "poster", "href"):
            val = attr_map.get(direct_attr, "").strip()
            norm = normalize_rel_path(val)
            if norm.startswith("assets/"):
                self.direct_asset_refs.append(f"<{tag_l} {direct_attr}=\"{val}\">")

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "head":
            self._in_head = False
        elif tag_l == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)


def normalize_rel_path(path_str: str) -> str:
    cleaned = path_str.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def guess_mime(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in EXPLICIT_MIME_TYPES:
        return EXPLICIT_MIME_TYPES[ext]
    guessed, _ = mimetypes.guess_type(str(path))
    return guessed or "application/octet-stream"


def extract_app_html(raw_html: str) -> Tuple[str, SourceHTMLInspector]:
    inspector = SourceHTMLInspector()
    inspector.feed(raw_html)
    inspector.close()

    body_match = re.search(r"<body\b[^>]*>(.*?)</body>", raw_html, flags=re.IGNORECASE | re.DOTALL)
    inner_html = body_match.group(1) if body_match else raw_html

    # Strip the standalone local app.js script tag (bundle.js is executed cleanly after decryption)
    inner_html = re.sub(
        r"""<script\b[^>]*\bsrc\s*=\s*["'](?:\.?/)?app\.js(?:\?[^"']*)?["'][^>]*>\s*</script>""",
        "",
        inner_html,
        flags=re.IGNORECASE | re.DOTALL,
    ).strip()

    return inner_html, inspector


def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=KEY_BYTES,
    )


def ensure_repo_hygiene(out_dir: Path) -> None:
    nojekyll = out_dir / ".nojekyll"
    if not nojekyll.exists():
        nojekyll.write_text("", encoding="utf-8")

    gitignore = out_dir / ".gitignore"
    if not gitignore.exists():
        gitignore.write_text(GITIGNORE_TEMPLATE, encoding="utf-8")
    else:
        content = gitignore.read_text(encoding="utf-8")
        lines = {line.strip() for line in content.splitlines()}
        if "_src/" not in lines and "_src" not in lines and "/_src" not in lines:
            addition = "\n# Never commit unencrypted source files\n_src/\n/_src\n"
            gitignore.write_text(content.rstrip() + "\n" + addition, encoding="utf-8")


def render_lock_screen_html(meta: Dict[str, object]) -> str:
    meta_json = json.dumps(meta, separators=(",", ":"))
    # Escape closing script sequences defensively
    meta_json_safe = meta_json.replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow, noarchive">
  <meta name="referrer" content="no-referrer">
  <title>Protected Project Preview</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%231F6B4B'/%3E%3Crect x='9' y='15' width='14' height='10' rx='2' fill='none' stroke='%23FFFFFF' stroke-width='2.2'/%3E%3Cpath d='M12 15v-3a4 4 0 0 1 8 0v3' fill='none' stroke='%23FFFFFF' stroke-width='2.2' stroke-linecap='round'/%3E%3C/svg%3E">
  <style id="lock-screen-styles">
    *, *::before, *::after {{
      box-sizing: border-box;
    }}
    html, body {{
      margin: 0;
      padding: 0;
      min-height: 100%;
    }}
    body {{
      font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: #0F172A;
      background-color: #F8FAFC;
      background-image:
        radial-gradient(at 20% 15%, rgba(31, 107, 75, 0.07) 0px, transparent 52%),
        radial-gradient(at 85% 85%, rgba(47, 86, 145, 0.06) 0px, transparent 52%);
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
    }}
    #lock-screen-root {{
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px 16px;
    }}
    .lock-card {{
      width: 100%;
      max-width: 440px;
      background: #FFFFFF;
      border: 1px solid #E2E8F0;
      border-radius: 16px;
      padding: 36px 32px 28px;
      box-shadow:
        0 1px 2px rgba(15, 23, 42, 0.04),
        0 12px 32px -8px rgba(15, 23, 42, 0.08);
      transition: opacity 0.22s ease, transform 0.22s ease;
    }}
    .lock-card.is-shaking {{
      animation: lock-shake 0.42s cubic-bezier(0.36, 0.07, 0.19, 0.97) both;
    }}
    @keyframes lock-shake {{
      10%, 90% {{ transform: translateX(-2px); }}
      20%, 80% {{ transform: translateX(4px); }}
      30%, 50%, 70% {{ transform: translateX(-6px); }}
      40%, 60% {{ transform: translateX(6px); }}
    }}
    .lock-header {{
      text-align: center;
      margin-bottom: 26px;
    }}
    .lock-badge {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 52px;
      height: 52px;
      border-radius: 14px;
      background: #EEF7F2;
      border: 1px solid #D1E7DC;
      color: #1F6B4B;
      margin-bottom: 16px;
    }}
    .lock-eyebrow {{
      display: block;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: #64748B;
      margin-bottom: 6px;
    }}
    .lock-title {{
      margin: 0 0 8px;
      font-size: 22px;
      font-weight: 700;
      letter-spacing: -0.02em;
      color: #0F172A;
    }}
    .lock-subtitle {{
      margin: 0;
      font-size: 14px;
      line-height: 1.55;
      color: #475569;
    }}
    .lock-form {{
      display: flex;
      flex-direction: column;
      gap: 14px;
    }}
    .field-label {{
      display: block;
      font-size: 13px;
      font-weight: 600;
      color: #334155;
      margin-bottom: 6px;
    }}
    .pw-wrap {{
      position: relative;
      display: flex;
      align-items: center;
    }}
    .pw-input {{
      width: 100%;
      height: 46px;
      padding: 0 46px 0 14px;
      font-family: inherit;
      font-size: 16px;
      color: #0F172A;
      background: #F8FAFC;
      border: 1px solid #CBD5E1;
      border-radius: 10px;
      outline: none;
      transition: border-color 0.15s ease, box-shadow 0.15s ease, background-color 0.15s ease;
    }}
    .pw-input:focus {{
      background: #FFFFFF;
      border-color: #1F6B4B;
      box-shadow: 0 0 0 3px rgba(31, 107, 75, 0.14);
    }}
    .pw-input.has-error {{
      border-color: #B5382E;
      box-shadow: 0 0 0 3px rgba(181, 56, 46, 0.12);
    }}
    .pw-toggle {{
      position: absolute;
      right: 6px;
      top: 50%;
      transform: translateY(-50%);
      width: 34px;
      height: 34px;
      border: none;
      border-radius: 8px;
      background: transparent;
      color: #64748B;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      transition: color 0.15s ease, background-color 0.15s ease;
    }}
    .pw-toggle:hover {{
      color: #0F172A;
      background: #E2E8F0;
    }}
    .pw-toggle:focus-visible {{
      outline: 2px solid #1F6B4B;
      outline-offset: 1px;
    }}
    .lock-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }}
    .remember-label {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 13px;
      color: #475569;
      cursor: pointer;
      user-select: none;
    }}
    .remember-label input[type="checkbox"] {{
      width: 16px;
      height: 16px;
      margin: 0;
      accent-color: #1F6B4B;
      cursor: pointer;
    }}
    .lock-error {{
      display: none;
      align-items: flex-start;
      gap: 8px;
      padding: 10px 12px;
      border-radius: 9px;
      background: #FEF2F2;
      border: 1px solid #FECACA;
      color: #991B1B;
      font-size: 13px;
      line-height: 1.4;
    }}
    .lock-error.is-visible {{
      display: flex;
    }}
    .unlock-btn {{
      width: 100%;
      height: 46px;
      border: none;
      border-radius: 10px;
      background: #1F6B4B;
      color: #FFFFFF;
      font-family: inherit;
      font-size: 15px;
      font-weight: 600;
      letter-spacing: -0.01em;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      transition: background-color 0.15s ease, transform 0.1s ease, opacity 0.15s ease;
    }}
    .unlock-btn:hover:not(:disabled) {{
      background: #18573C;
    }}
    .unlock-btn:active:not(:disabled) {{
      transform: translateY(1px);
    }}
    .unlock-btn:focus-visible {{
      outline: 2px solid #1F6B4B;
      outline-offset: 2px;
    }}
    .unlock-btn:disabled {{
      opacity: 0.72;
      cursor: wait;
    }}
    .spinner {{
      display: none;
      width: 16px;
      height: 16px;
      border: 2px solid rgba(255, 255, 255, 0.35);
      border-top-color: #FFFFFF;
      border-radius: 50%;
      animation: lock-spin 0.7s linear infinite;
    }}
    .unlock-btn.is-loading .spinner {{
      display: inline-block;
    }}
    @keyframes lock-spin {{
      to {{ transform: rotate(360deg); }}
    }}
    .lock-footer {{
      margin-top: 22px;
      padding-top: 16px;
      border-top: 1px solid #F1F5F9;
      text-align: center;
      font-size: 11.5px;
      color: #94A3B8;
      letter-spacing: 0.01em;
    }}
    @media (max-width: 480px) {{
      .lock-card {{
        padding: 28px 20px 22px;
        border-radius: 14px;
      }}
      .lock-title {{
        font-size: 20px;
      }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      .lock-card.is-shaking {{
        animation: none;
      }}
      .spinner {{
        animation-duration: 1.5s;
      }}
    }}
  </style>
</head>
<body>
  <div id="lock-screen-root">
    <main class="lock-card" id="lock-card" aria-labelledby="lock-heading">
      <header class="lock-header">
        <div class="lock-badge" aria-hidden="true">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
            <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
          </svg>
        </div>
        <span class="lock-eyebrow">Encrypted Preview</span>
        <h1 class="lock-title" id="lock-heading">Protected Project Preview</h1>
        <p class="lock-subtitle">Enter the access password to decrypt and view this preview locally in your browser.</p>
      </header>

      <form class="lock-form" id="unlock-form" autocomplete="off" novalidate>
        <div>
          <label class="field-label" for="password-input">Access Password</label>
          <div class="pw-wrap">
            <input
              class="pw-input"
              id="password-input"
              name="access-password"
              type="password"
              placeholder="Enter access password"
              autocomplete="current-password"
              spellcheck="false"
              autocapitalize="off"
              autocorrect="off"
              required
              autofocus
            >
            <button
              class="pw-toggle"
              id="toggle-password"
              type="button"
              aria-label="Show password"
              aria-pressed="false"
              title="Show or hide password"
            >
              <svg id="icon-eye" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path>
                <circle cx="12" cy="12" r="3"></circle>
              </svg>
              <svg id="icon-eye-off" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:none">
                <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path>
                <line x1="1" y1="1" x2="23" y2="23"></line>
              </svg>
            </button>
          </div>
        </div>

        <div class="lock-row">
          <label class="remember-label" for="remember-tab">
            <input type="checkbox" id="remember-tab">
            <span>Remember in this tab</span>
          </label>
        </div>

        <div class="lock-error" id="lock-error" role="alert" aria-live="assertive">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px" aria-hidden="true">
            <circle cx="12" cy="12" r="10"></circle>
            <line x1="12" y1="8" x2="12" y2="12"></line>
            <line x1="12" y1="16" x2="12.01" y2="16"></line>
          </svg>
          <span id="lock-error-text"></span>
        </div>

        <button class="unlock-btn" id="unlock-btn" type="submit">
          <span class="spinner" aria-hidden="true"></span>
          <span id="unlock-btn-label">Unlock</span>
        </button>
      </form>

      <footer class="lock-footer">
        AES-256-GCM &middot; PBKDF2-SHA256 &middot; Client-Side Decryption
      </footer>
    </main>
  </div>

  <script id="protected-meta" type="application/json">{meta_json_safe}</script>
  <script>
    (function () {{
      "use strict";

      const SESSION_STORAGE_KEY = "protected_preview_session_v1";
      const metaNode = document.getElementById("protected-meta");
      const meta = JSON.parse(metaNode ? metaNode.textContent : "{{}}");

      const lockCard = document.getElementById("lock-card");
      const form = document.getElementById("unlock-form");
      const pwInput = document.getElementById("password-input");
      const toggleBtn = document.getElementById("toggle-password");
      const iconEye = document.getElementById("icon-eye");
      const iconEyeOff = document.getElementById("icon-eye-off");
      const rememberCb = document.getElementById("remember-tab");
      const errorBox = document.getElementById("lock-error");
      const errorText = document.getElementById("lock-error-text");
      const unlockBtn = document.getElementById("unlock-btn");
      const unlockBtnLabel = document.getElementById("unlock-btn-label");

      let activeKey = null;
      let activeAssetMap = null;
      let registeredHooks = null;
      let cachedBundleCipher = null;
      const blobUrlCache = new Map();
      const inflightCache = new Map();

      function b64ToBytes(b64) {{
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) {{
          bytes[i] = bin.charCodeAt(i);
        }}
        return bytes;
      }}

      function normalizeAssetPath(relPath) {{
        if (typeof relPath !== "string") return "";
        return relPath.trim().replace(/^\\.\\//, "").replace(/^\\/+/, "");
      }}

      function setLoading(loading, label) {{
        unlockBtn.disabled = loading;
        unlockBtn.classList.toggle("is-loading", loading);
        unlockBtnLabel.textContent = label || (loading ? "Decrypting\u2026" : "Unlock");
      }}

      function clearError() {{
        errorBox.classList.remove("is-visible");
        errorText.textContent = "";
        pwInput.classList.remove("has-error");
      }}

      function showError(message, shake) {{
        errorText.textContent = message;
        errorBox.classList.add("is-visible");
        pwInput.classList.add("has-error");
        if (shake) {{
          lockCard.classList.remove("is-shaking");
          void lockCard.offsetWidth;
          lockCard.classList.add("is-shaking");
        }}
      }}

      function ensureWebCrypto() {{
        if (!window.crypto || !window.crypto.subtle) {{
          showError("Web Crypto API requires HTTPS or localhost.", false);
          unlockBtn.disabled = true;
          return false;
        }}
        return true;
      }}

      async function fetchEncryptedBundle() {{
        if (cachedBundleCipher) return cachedBundleCipher;
        const cacheTag = encodeURIComponent(
          (meta.salt_b64 || "").slice(0, 8) + "_" + (meta.iv_b64 || "").slice(0, 8)
        );
        const url = meta.bundle + (cacheTag ? "?v=" + cacheTag : "");
        const resp = await fetch(url, {{ credentials: "same-origin", cache: "no-cache" }});
        if (!resp.ok) {{
          throw new Error("BUNDLE_FETCH_FAILED_" + resp.status);
        }}
        cachedBundleCipher = await resp.arrayBuffer();
        return cachedBundleCipher;
      }}

      async function deriveAesKey(password, extractable) {{
        const enc = new TextEncoder();
        const baseKey = await window.crypto.subtle.importKey(
          "raw",
          enc.encode(password),
          {{ name: "PBKDF2" }},
          false,
          ["deriveKey"]
        );
        return window.crypto.subtle.deriveKey(
          {{
            name: "PBKDF2",
            salt: b64ToBytes(meta.salt_b64),
            iterations: Number(meta.iter),
            hash: "SHA-256"
          }},
          baseKey,
          {{ name: "AES-GCM", length: 256 }},
          Boolean(extractable),
          ["decrypt"]
        );
      }}

      async function decryptBundle(aesKey, prefetchedCipherBuf) {{
        const cipherBuf = prefetchedCipherBuf || await fetchEncryptedBundle();
        const iv = b64ToBytes(meta.iv_b64);
        const plainBuf = await window.crypto.subtle.decrypt(
          {{ name: "AES-GCM", iv: iv, tagLength: 128 }},
          aesKey,
          cipherBuf
        );
        const jsonText = new TextDecoder("utf-8").decode(plainBuf);
        return JSON.parse(jsonText);
      }}

      async function resolveAsset(relPath) {{
        const norm = normalizeAssetPath(relPath);
        if (!activeKey || !activeAssetMap) {{
          throw new Error("Protected preview is locked.");
        }}
        if (blobUrlCache.has(norm)) {{
          return blobUrlCache.get(norm);
        }}
        if (inflightCache.has(norm)) {{
          return inflightCache.get(norm);
        }}
        const entry = activeAssetMap[norm];
        if (!entry || !entry.blob) {{
          throw new Error("Asset not found in encrypted bundle: " + norm);
        }}
        const task = (async () => {{
          const resp = await fetch(entry.blob, {{ credentials: "same-origin" }});
          if (!resp.ok) {{
            throw new Error("Failed to fetch encrypted asset (" + resp.status + ")");
          }}
          const raw = await resp.arrayBuffer();
          if (raw.byteLength < 28) {{
            throw new Error("Corrupted encrypted asset blob.");
          }}
          const iv = new Uint8Array(raw, 0, 12);
          const ciphertext = new Uint8Array(raw, 12);
          const plainBuf = await window.crypto.subtle.decrypt(
            {{ name: "AES-GCM", iv: iv, tagLength: 128 }},
            activeKey,
            ciphertext
          );
          if (!activeKey) {{
            throw new Error("Preview locked during decryption.");
          }}
          const blob = new Blob([plainBuf], {{ type: entry.mime || "application/octet-stream" }});
          const blobUrl = URL.createObjectURL(blob);
          blobUrlCache.set(norm, blobUrl);
          return blobUrl;
        }})();
        inflightCache.set(norm, task);
        try {{
          return await task;
        }} finally {{
          inflightCache.delete(norm);
        }}
      }}

      function lockSite() {{
        activeKey = null;
        activeAssetMap = null;
        cachedBundleCipher = null;
        for (const url of blobUrlCache.values()) {{
          try {{ URL.revokeObjectURL(url); }} catch (_) {{}}
        }}
        blobUrlCache.clear();
        inflightCache.clear();
        try {{
          window.sessionStorage.removeItem(SESSION_STORAGE_KEY);
        }} catch (_) {{}}
        if (registeredHooks) {{
          try {{ delete window[registeredHooks.resolve]; }} catch (_) {{ window[registeredHooks.resolve] = undefined; }}
          try {{ delete window[registeredHooks.lock]; }} catch (_) {{ window[registeredHooks.lock] = undefined; }}
          registeredHooks = null;
        }}
        const appStyle = document.getElementById("decrypted-app-styles");
        if (appStyle) appStyle.remove();
        document.querySelectorAll('link[data-decrypted-head="1"]').forEach(function (el) {{ el.remove(); }});
        document.body.innerHTML = "";
        document.title = "Protected Project Preview";
        window.location.reload();
      }}

      function mountDecryptedBundle(aesKey, bundle) {{
        activeKey = aesKey;
        activeAssetMap = bundle.assetMap || {{}};
        const hooks = bundle.hooks || {{}};
        registeredHooks = hooks;
        if (hooks.resolve) window[hooks.resolve] = resolveAsset;
        if (hooks.lock) window[hooks.lock] = lockSite;

        if (Array.isArray(bundle.headLinks)) {{
          for (const linkDef of bundle.headLinks) {{
            if (!linkDef || !linkDef.href) continue;
            const link = document.createElement("link");
            link.setAttribute("data-decrypted-head", "1");
            if (linkDef.rel) link.rel = linkDef.rel;
            link.href = linkDef.href;
            if (Object.prototype.hasOwnProperty.call(linkDef, "crossorigin")) {{
              link.crossOrigin = linkDef.crossorigin;
            }}
            document.head.appendChild(link);
          }}
        }}

        const styleEl = document.createElement("style");
        styleEl.id = "decrypted-app-styles";
        styleEl.textContent = bundle.css || "";
        document.head.appendChild(styleEl);

        const lockStyles = document.getElementById("lock-screen-styles");
        if (lockStyles) lockStyles.remove();

        if (bundle.title) {{
          document.title = bundle.title;
        }}

        // Apply any decrypted <body> attributes cleanly
        while (document.body.attributes.length > 0) {{
          document.body.removeAttribute(document.body.attributes[0].name);
        }}
        if (bundle.bodyAttrs && typeof bundle.bodyAttrs === "object") {{
          for (const entry of Object.entries(bundle.bodyAttrs)) {{
            document.body.setAttribute(entry[0], entry[1]);
          }}
        }}

        // Clear lock-screen DOM & bootstrap nodes, then mount decrypted HTML
        document.body.innerHTML = "";
        const tpl = document.createElement("template");
        tpl.innerHTML = bundle.html || "";
        document.body.appendChild(tpl.content);

        // Capture DOMContentLoaded / load handlers registered during script eval
        const pendingReady = [];
        const origDocAdd = document.addEventListener.bind(document);
        const origWinAdd = window.addEventListener.bind(window);
        document.addEventListener = function (type, listener, options) {{
          if (type === "DOMContentLoaded" && typeof listener === "function") {{
            pendingReady.push(function () {{ listener.call(document, new Event("DOMContentLoaded")); }});
            return;
          }}
          return origDocAdd(type, listener, options);
        }};
        window.addEventListener = function (type, listener, options) {{
          if (type === "load" && typeof listener === "function") {{
            pendingReady.push(function () {{ listener.call(window, new Event("load")); }});
            return;
          }}
          return origWinAdd(type, listener, options);
        }};

        try {{
          if (bundle.js) {{
            const scriptEl = document.createElement("script");
            if (bundle.jsType === "module") {{
              scriptEl.type = "module";
            }}
            scriptEl.textContent = bundle.js;
            document.body.appendChild(scriptEl);
          }}
        }} finally {{
          document.addEventListener = origDocAdd;
          window.addEventListener = origWinAdd;
        }}

        window.scrollTo(0, 0);
        for (const fn of pendingReady) {{
          try {{ fn(); }} catch (err) {{ console.error(err); }}
        }}
      }}

      toggleBtn.addEventListener("click", function () {{
        const showing = pwInput.type === "text";
        pwInput.type = showing ? "password" : "text";
        toggleBtn.setAttribute("aria-pressed", String(!showing));
        toggleBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
        iconEye.style.display = showing ? "" : "none";
        iconEyeOff.style.display = showing ? "none" : "";
        pwInput.focus();
      }});

      pwInput.addEventListener("input", function () {{
        if (errorBox.classList.contains("is-visible")) {{
          clearError();
        }}
      }});

      form.addEventListener("submit", async function (evt) {{
        evt.preventDefault();
        if (!ensureWebCrypto()) return;
        clearError();

        const password = pwInput.value;
        if (!password) {{
          showError("Incorrect access password. Please try again.", true);
          pwInput.focus();
          return;
        }}

        const remember = Boolean(rememberCb.checked);
        setLoading(true, "Decrypting\u2026");

        try {{
          const results = await Promise.all([
            deriveAesKey(password, remember),
            fetchEncryptedBundle()
          ]);
          const aesKey = results[0];
          const cipherBuf = results[1];
          const bundle = await decryptBundle(aesKey, cipherBuf);
          if (remember) {{
            try {{
              const jwk = await window.crypto.subtle.exportKey("jwk", aesKey);
              window.sessionStorage.setItem(
                SESSION_STORAGE_KEY,
                JSON.stringify({{ salt_b64: meta.salt_b64, jwk: jwk }})
              );
            }} catch (_) {{}}
          }} else {{
            try {{ window.sessionStorage.removeItem(SESSION_STORAGE_KEY); }} catch (_) {{}}
          }}
          pwInput.value = "";
          mountDecryptedBundle(aesKey, bundle);
        }} catch (err) {{
          setLoading(false, "Unlock");
          if (err && typeof err.message === "string" && err.message.startsWith("BUNDLE_FETCH_FAILED_")) {{
            showError("Unable to fetch encrypted preview data. Please refresh and try again.", false);
          }} else {{
            showError("Incorrect access password. Please try again.", true);
            pwInput.focus();
            pwInput.select();
          }}
        }}
      }});

      async function tryRestoreSession() {{
        if (!ensureWebCrypto()) return;
        let savedRaw = null;
        try {{
          savedRaw = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
        }} catch (_) {{
          return;
        }}
        if (!savedRaw) return;

        let saved = null;
        try {{
          saved = JSON.parse(savedRaw);
        }} catch (_) {{
          try {{ window.sessionStorage.removeItem(SESSION_STORAGE_KEY); }} catch (__) {{}}
          return;
        }}
        if (!saved || saved.salt_b64 !== meta.salt_b64 || !saved.jwk) {{
          try {{ window.sessionStorage.removeItem(SESSION_STORAGE_KEY); }} catch (_) {{}}
          return;
        }}

        setLoading(true, "Restoring\u2026");
        try {{
          const aesKey = await window.crypto.subtle.importKey(
            "jwk",
            saved.jwk,
            {{ name: "AES-GCM", length: 256 }},
            false,
            ["decrypt"]
          );
          const bundle = await decryptBundle(aesKey);
          mountDecryptedBundle(aesKey, bundle);
        }} catch (_) {{
          try {{ window.sessionStorage.removeItem(SESSION_STORAGE_KEY); }} catch (__) {{}}
          setLoading(false, "Unlock");
        }}
      }}

      tryRestoreSession();
    }})();
  </script>
</body>
</html>
"""


def run_self_verification(
    out_dir: Path,
    src_dir: Path,
    password: str,
    expected_assets: Dict[str, Path],
    expected_title: str,
) -> Dict[str, object]:
    """Verify decryption round-trip for bundle + every blob and audit zero-plaintext leakage."""
    meta_path = out_dir / "protected" / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    salt = base64.b64decode(meta["salt_b64"])
    bundle_iv = base64.b64decode(meta["iv_b64"])
    iterations = int(meta["iter"])

    # 1. Verify wrong password fails cleanly
    wrong_key = derive_key(password + "_wrong", salt, iterations)
    bundle_ct = (out_dir / meta["bundle"]).read_bytes()
    try:
        AESGCM(wrong_key).decrypt(bundle_iv, bundle_ct, None)
        raise RuntimeError("SECURITY FAILURE: Wrong password decrypted bundle.enc!")
    except Exception as exc:
        if "SECURITY FAILURE" in str(exc):
            raise

    # 2. Verify right password decrypts bundle.enc
    key = derive_key(password, salt, iterations)
    bundle_plain = AESGCM(key).decrypt(bundle_iv, bundle_ct, None)
    bundle = json.loads(bundle_plain.decode("utf-8"))
    asset_map = bundle["assetMap"]

    if set(asset_map.keys()) != set(expected_assets.keys()):
        raise RuntimeError("Asset map mismatch during self-verification.")

    # 3. Verify EVERY encrypted blob decrypts byte-for-byte identically
    for rel_key, src_file in expected_assets.items():
        blob_path = out_dir / asset_map[rel_key]["blob"]
        raw = blob_path.read_bytes()
        iv, ct = raw[:IV_BYTES], raw[IV_BYTES:]
        plain = AESGCM(key).decrypt(iv, ct, None)
        if plain != src_file.read_bytes():
            raise RuntimeError(f"Round-trip byte mismatch for {rel_key}")

    # 4. Zero-plaintext audit on index.html and protected/meta.json
    index_text = (out_dir / "index.html").read_text(encoding="utf-8")
    meta_text = meta_path.read_text(encoding="utf-8")
    combined_public = (index_text + "\n" + meta_text).lower()

    leaks: List[str] = []
    allowed_meta_keys = {"v", "kdf", "iter", "salt_b64", "iv_b64", "bundle"}
    extra_meta_keys = set(meta.keys()) - allowed_meta_keys
    if extra_meta_keys:
        leaks.append(f"unexpected meta.json keys: {sorted(extra_meta_keys)}")

    # Check title & distinctive title tokens against baseline empty-meta lock screen
    baseline_tokens = set(re.findall(r"[a-z0-9]{4,}", render_lock_screen_html({}).lower()))
    if expected_title and expected_title.lower() != "protected project preview":
        if expected_title.lower() in combined_public:
            leaks.append("full decrypted title")
        for token in re.findall(r"[a-z0-9]{5,}", expected_title.lower()):
            if token not in baseline_tokens and token in combined_public:
                leaks.append(f"title token '{token}'")

    # Check no original asset filenames or stems leak into public files
    for rel_key in expected_assets:
        p = Path(rel_key)
        if p.name.lower() in combined_public:
            leaks.append(f"asset filename '{p.name}'")
        if len(p.stem) >= 6 and p.stem.lower() not in baseline_tokens and p.stem.lower() in combined_public:
            leaks.append(f"asset stem '{p.stem}'")

    for forbidden in (".mp4", ".png", ".jpg", ".jpeg", ".webp", "assets/figures", "assets/demos", "assets/posters"):
        if forbidden in combined_public:
            leaks.append(f"asset string '{forbidden}'")

    if password.lower() in combined_public:
        leaks.append("PASSWORD LITERAL")

    if leaks:
        raise RuntimeError("ZERO-PLAINTEXT AUDIT FAILED: " + ", ".join(leaks))

    # 5. Check blob directory has only 16-hex .enc files
    blobs_dir = out_dir / "protected" / "blobs"
    for p in blobs_dir.iterdir():
        if not re.fullmatch(r"[0-9a-f]{16}\.enc", p.name):
            raise RuntimeError(f"Non-opaque filename found in protected/blobs/: {p.name}")

    return {
        "verified_assets": len(expected_assets),
        "wrong_password_rejected": True,
        "zero_plaintext_audit": "PASS",
    }


def build_protected_site(
    src_dir: Path,
    out_dir: Path,
    password: str,
    iterations: int,
    resolve_hook: str,
    lock_hook: str,
    max_blob_mb: float,
    verify: bool,
) -> Dict[str, object]:
    if iterations < MIN_ITERATIONS:
        raise SystemExit(f"ERROR: --iterations must be >= {MIN_ITERATIONS} (got {iterations}).")
    if not password:
        raise SystemExit("ERROR: Access password must be non-empty.")

    app_html_path = src_dir / "app.html"
    styles_css_path = src_dir / "styles.css"
    app_js_path = src_dir / "app.js"
    assets_dir = src_dir / "assets"

    for required in (app_html_path, styles_css_path, app_js_path):
        if not required.is_file():
            raise SystemExit(f"ERROR: Required source file not found: {required}")

    raw_html = app_html_path.read_text(encoding="utf-8")
    css_text = styles_css_path.read_text(encoding="utf-8")
    js_text = app_js_path.read_text(encoding="utf-8")

    inner_html, inspector = extract_app_html(raw_html)
    title_text = html_lib.unescape("".join(inspector.title_parts)).strip()

    if inspector.direct_asset_refs:
        print(
            "WARNING: Direct unencrypted asset attributes found in app.html (should use data-asset / data-poster-asset):",
            file=sys.stderr,
        )
        for ref in inspector.direct_asset_refs[:10]:
            print(f"  - {ref}", file=sys.stderr)

    # Derive master AES-256-GCM key with fresh random salt
    salt = os.urandom(SALT_BYTES)
    key = derive_key(password, salt, iterations)
    aesgcm = AESGCM(key)

    protected_dir = out_dir / "protected"
    blobs_dir = protected_dir / "blobs"
    if blobs_dir.exists():
        shutil.rmtree(blobs_dir)
    blobs_dir.mkdir(parents=True, exist_ok=True)

    # Collect & encrypt all files under _src/assets/
    asset_files: List[Tuple[str, Path]] = []
    if assets_dir.is_dir():
        for path in sorted(assets_dir.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(assets_dir).parts
            if any(part.startswith(".") for part in rel_parts):
                continue
            rel_key = "assets/" + "/".join(rel_parts)
            asset_files.append((rel_key, path))

    used_ids: Set[str] = set()
    asset_map: Dict[str, Dict[str, object]] = {}
    expected_assets: Dict[str, Path] = {}
    max_blob_bytes = 0
    total_blob_bytes = 0
    oversized_blobs: List[Tuple[str, float]] = []

    for rel_key, src_file in asset_files:
        opaque_id = secrets.token_hex(8)
        while opaque_id in used_ids:
            opaque_id = secrets.token_hex(8)
        used_ids.add(opaque_id)

        plaintext = src_file.read_bytes()
        iv = os.urandom(IV_BYTES)
        ciphertext = aesgcm.encrypt(iv, plaintext, None)
        blob_bytes = iv + ciphertext

        blob_rel = f"protected/blobs/{opaque_id}.enc"
        (out_dir / blob_rel).write_bytes(blob_bytes)

        blob_size = len(blob_bytes)
        total_blob_bytes += blob_size
        if blob_size > max_blob_bytes:
            max_blob_bytes = blob_size
        if blob_size > max_blob_mb * 1024 * 1024:
            oversized_blobs.append((rel_key, blob_size / (1024 * 1024)))

        asset_map[rel_key] = {
            "blob": blob_rel,
            "mime": guess_mime(src_file),
            "size": len(plaintext),
        }
        expected_assets[rel_key] = src_file

    # Check if any data-asset in app.html is missing from _src/assets/
    missing_assets = sorted(a for a in inspector.data_assets if a not in asset_map)
    if missing_assets:
        raise SystemExit(
            "ERROR: app.html references data-asset paths missing from _src/assets/:\n  "
            + "\n  ".join(missing_assets)
        )

    if oversized_blobs:
        details = ", ".join(f"{k} ({mb:.2f} MB)" for k, mb in oversized_blobs)
        raise SystemExit(f"ERROR: Encrypted blob(s) exceed --max-blob-mb={max_blob_mb}: {details}")

    # Build and encrypt bundle.enc
    bundle_obj: Dict[str, object] = {
        "v": 1,
        "title": title_text,
        "headLinks": inspector.head_links,
        "bodyAttrs": inspector.body_attrs,
        "hooks": {
            "resolve": resolve_hook,
            "lock": lock_hook,
        },
        "css": css_text,
        "html": inner_html,
        "js": js_text,
        "jsType": inspector.js_type,
        "assetMap": asset_map,
    }
    bundle_plain = json.dumps(bundle_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    bundle_iv = os.urandom(IV_BYTES)
    bundle_ct = aesgcm.encrypt(bundle_iv, bundle_plain, None)
    bundle_path = protected_dir / "bundle.enc"
    bundle_path.write_bytes(bundle_ct)

    meta_obj: Dict[str, object] = {
        "v": 1,
        "kdf": "PBKDF2-SHA256",
        "iter": iterations,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "iv_b64": base64.b64encode(bundle_iv).decode("ascii"),
        "bundle": "protected/bundle.enc",
    }
    meta_path = protected_dir / "meta.json"
    meta_path.write_text(json.dumps(meta_obj, indent=2) + "\n", encoding="utf-8")

    index_path = out_dir / "index.html"
    index_html = render_lock_screen_html(meta_obj)
    index_path.write_text(index_html, encoding="utf-8")

    ensure_repo_hygiene(out_dir)

    total_publishable_bytes = (
        index_path.stat().st_size
        + meta_path.stat().st_size
        + bundle_path.stat().st_size
        + total_blob_bytes
    )

    stats: Dict[str, object] = {
        "kdf": "PBKDF2-SHA256",
        "iterations": iterations,
        "asset_count": len(asset_map),
        "bundle_plain_kb": round(len(bundle_plain) / 1024, 2),
        "bundle_enc_kb": round(len(bundle_ct) / 1024, 2),
        "index_html_kb": round(index_path.stat().st_size / 1024, 2),
        "max_blob_mb": round(max_blob_bytes / (1024 * 1024), 3),
        "total_blobs_mb": round(total_blob_bytes / (1024 * 1024), 3),
        "total_publishable_mb": round(total_publishable_bytes / (1024 * 1024), 3),
        "direct_asset_warnings": len(inspector.direct_asset_refs),
    }

    if verify:
        verify_info = run_self_verification(
            out_dir=out_dir,
            src_dir=src_dir,
            password=password,
            expected_assets=expected_assets,
            expected_title=title_text,
        )
        stats["verification"] = verify_info

    return stats


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a zero-plaintext AES-256-GCM password-protected static site."
    )
    parser.add_argument("--src", default="_src", help="Unencrypted source directory (default: _src)")
    parser.add_argument("--out", default=".", help="Output publish directory (default: .)")

    pw_group = parser.add_mutually_exclusive_group(required=True)
    pw_group.add_argument("--password", help="Access password (cleartext CLI arg; prefer --password-env in CI)")
    pw_group.add_argument(
        "--password-env",
        help="Environment variable name holding the access password (e.g., CHUNKLEAD_SITE_PASSWORD)",
    )

    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"PBKDF2-HMAC-SHA256 iterations (default: {DEFAULT_ITERATIONS})",
    )
    parser.add_argument(
        "--resolve-hook",
        default="CHUNKLEAD_RESOLVE_ASSET",
        help="Global JS asset-resolver hook name injected after unlock",
    )
    parser.add_argument(
        "--lock-hook",
        default="CHUNKLEAD_LOCK",
        help="Global JS lock hook name injected after unlock",
    )
    parser.add_argument(
        "--max-blob-mb",
        type=float,
        default=45.0,
        help="Fail if any encrypted blob exceeds this size in MB (default: 45.0)",
    )
    parser.add_argument(
        "--skip-verify",
        action="store_true",
        help="Skip post-build decryption and zero-plaintext self-verification",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.password is not None:
        password = args.password
    else:
        env_name = args.password_env
        password = os.environ.get(env_name, "")
        if not password:
            raise SystemExit(f"ERROR: Environment variable '{env_name}' is not set or empty.")

    src_dir = Path(args.src).resolve()
    out_dir = Path(args.out).resolve()
    if not src_dir.is_dir():
        raise SystemExit(f"ERROR: Source directory does not exist: {src_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)

    stats = build_protected_site(
        src_dir=src_dir,
        out_dir=out_dir,
        password=password,
        iterations=args.iterations,
        resolve_hook=args.resolve_hook,
        lock_hook=args.lock_hook,
        max_blob_mb=args.max_blob_mb,
        verify=not args.skip_verify,
    )
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
