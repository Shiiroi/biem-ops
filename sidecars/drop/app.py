#!/usr/bin/env python3
"""
biem-drop: Ultra-lightweight, hardened ephemeral file sharer (up to 1 GB streaming).
Features:
  - Optional browser-side E2EE (WebCrypto AES-256-GCM, key stays in URL #fragment)
  - Optional UPLOAD_PASSWORD gate (protects public portfolio domain from random uploaders)
  - Direct link, 8-char hash code, customizable QR code (colors + center logo + PNG download)
  - Optional download password + early-delete manage key (+ browser localStorage)
  - Strict 30s TTL auto-reaper, 4 GB total quota, 6 GB free disk floor, rate limits, CSP sandbox
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import os
import re
import secrets
import shutil
import sqlite3
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from aiohttp import web
import segno

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
FILES_DIR = DATA_DIR / "files"
DB_PATH = DATA_DIR / "drop.db"

HTTP_BIND = os.environ.get("HTTP_BIND", "127.0.0.1")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))

MAX_FILE_MB = int(os.environ.get("MAX_FILE_MB", "1024"))  # 1 GB
MAX_TOTAL_MB = int(os.environ.get("MAX_TOTAL_MB", "4096"))  # 4 GB total quota
MIN_FREE_DISK_GB = float(os.environ.get("MIN_FREE_DISK_GB", "6"))
MAX_TTL_MINUTES = int(os.environ.get("MAX_TTL_MINUTES", "1440"))  # 24h
DEFAULT_TTL_MINUTES = int(os.environ.get("DEFAULT_TTL_MINUTES", "60"))
UPLOAD_PASSWORD = os.environ.get("UPLOAD_PASSWORD", "").strip()

CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
CODE_RE = re.compile(r"^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$")

UPLOAD_HITS: dict[str, deque[float]] = defaultdict(deque)
AUTH_FAILS: dict[str, deque[float]] = defaultdict(deque)


def fmt_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{val:.1f} GB"


def sanitize_filename(name: str) -> str:
    base = os.path.basename(name or "file.bin")
    clean = re.sub(r"[^A-Za-z0-9._ -]+", "_", base).strip(" ._")
    return clean[:140] or "file.bin"


def gen_code() -> str:
    a = "".join(secrets.choice(CODE_ALPHABET) for _ in range(4))
    b = "".join(secrets.choice(CODE_ALPHABET) for _ in range(4))
    return f"{a}-{b}"


def gen_delete_key() -> str:
    a = "".join(secrets.choice(CODE_ALPHABET) for _ in range(4))
    b = "".join(secrets.choice(CODE_ALPHABET) for _ in range(4))
    return f"DEL-{a}-{b}"


def hash_secret(secret: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"{salt.hex()}:{dk.hex()}"


def verify_secret(secret: str, stored: str) -> bool:
    if not stored or ":" not in stored:
        return False
    salt_hex, dk_hex = stored.split(":", 1)
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
    except ValueError:
        return False
    actual = hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return hmac.compare_digest(actual, expected)


def client_ip(request: web.Request) -> str:
    xff = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return xff or request.remote or "unknown"


def check_rate_limit(bucket: dict[str, deque[float]], key: str, limit: int, window_sec: int) -> bool:
    now = time.time()
    q = bucket[key]
    while q and now - q[0] > window_sec:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


# ---------------------------------------------------------------------------
# Database & Safe Auto-Reaper
# ---------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drops (
                code TEXT PRIMARY KEY,
                filepath TEXT NOT NULL,
                filename TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                dl_pass_hash TEXT NOT NULL DEFAULT "",
                del_key_hash TEXT NOT NULL,
                max_downloads INTEGER NOT NULL DEFAULT 0,
                download_count INTEGER NOT NULL DEFAULT 0,
                is_e2ee INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )
            """
        )
        # Safe migration for existing DBs created before is_e2ee existed
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(drops)").fetchall()}
        if "is_e2ee" not in cols:
            conn.execute("ALTER TABLE drops ADD COLUMN is_e2ee INTEGER NOT NULL DEFAULT 0")


def safe_unlink(path: Path) -> None:
    try:
        resolved = path.resolve()
        base = FILES_DIR.resolve()
        if os.path.commonpath([str(base), str(resolved)]) != str(base):
            return
        if resolved.exists() and resolved.is_file():
            resolved.unlink()
    except Exception as exc:
        print(f"[warn] unlink failed for {path}: {exc}", flush=True)


def delete_drop(code: str) -> bool:
    with get_db() as conn:
        row = conn.execute("SELECT filepath FROM drops WHERE code = ?", (code,)).fetchone()
        if not row:
            return False
        safe_unlink(Path(row["filepath"]))
        conn.execute("DELETE FROM drops WHERE code = ?", (code,))
        return True


def reap_expired() -> tuple[int, int]:
    now = time.time()
    removed = 0
    freed = 0
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    kept_paths: set[str] = set()

    with get_db() as conn:
        rows = conn.execute("SELECT code, filepath, size_bytes, expires_at FROM drops").fetchall()
        for r in rows:
            p = Path(r["filepath"])
            if now >= r["expires_at"] or not p.exists():
                sz = p.stat().st_size if p.exists() else r["size_bytes"]
                safe_unlink(p)
                conn.execute("DELETE FROM drops WHERE code = ?", (r["code"],))
                removed += 1
                freed += sz
            else:
                kept_paths.add(str(p.resolve()))

    for entry in FILES_DIR.iterdir():
        if not entry.is_file():
            continue
        res = str(entry.resolve())
        if res in kept_paths:
            continue
        if now - entry.stat().st_mtime > 900:
            sz = entry.stat().st_size
            safe_unlink(entry)
            removed += 1
            freed += sz

    if removed:
        print(f"[reaper] deleted {removed} file(s), freed {fmt_bytes(freed)}", flush=True)
    return removed, freed


async def reaper_task(_app: web.Application) -> None:
    reap_expired()
    try:
        while True:
            await asyncio.sleep(30)
            reap_expired()
    except asyncio.CancelledError:
        pass


# ---------------------------------------------------------------------------
# API Handlers
# ---------------------------------------------------------------------------
async def api_health(_request: web.Request) -> web.Response:
    reap_expired()
    disk = shutil.disk_usage(FILES_DIR)
    with get_db() as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM drops").fetchone()[0]
        used = conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM drops").fetchone()[0]
    return web.json_response(
        {
            "ok": True,
            "active_drops": cnt,
            "used_mb": round(used / (1024 * 1024), 2),
            "max_total_mb": MAX_TOTAL_MB,
            "max_file_mb": MAX_FILE_MB,
            "upload_passcode_required": bool(UPLOAD_PASSWORD),
            "e2ee_supported": True,
            "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        }
    )


async def api_upload(request: web.Request) -> web.Response:
    ip = client_ip(request)
    if not check_rate_limit(UPLOAD_HITS, ip, limit=15, window_sec=3600):
        return web.json_response({"error": "Rate limit exceeded (15 uploads/hour)."}, status=429)

    reap_expired()
    disk = shutil.disk_usage(FILES_DIR)
    if disk.free / (1024 ** 3) < MIN_FREE_DISK_GB:
        return web.json_response({"error": "Server disk space is low; try again later."}, status=507)

    with get_db() as conn:
        current_used = conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM drops").fetchone()[0]
    max_total_bytes = MAX_TOTAL_MB * 1024 * 1024
    if current_used >= max_total_bytes:
        return web.json_response(
            {"error": f"Storage quota ({MAX_TOTAL_MB} MB) is full. Wait for old drops to expire."},
            status=507,
        )

    reader = await request.multipart()
    ttl_minutes = DEFAULT_TTL_MINUTES
    dl_password = ""
    del_password = ""
    upload_password = ""
    max_downloads = 0
    is_e2ee = 0
    display_filename = ""

    tmp_name = f".tmp_{secrets.token_urlsafe(16)}"
    tmp_path = FILES_DIR / tmp_name
    orig_filename = ""
    bytes_written = 0
    max_file_bytes = MAX_FILE_MB * 1024 * 1024

    try:
        while True:
            part = await reader.next()
            if part is None:
                break
            name = part.name or ""
            if name == "ttl_minutes":
                raw = (await part.text()).strip()
                if raw.isdigit():
                    ttl_minutes = max(5, min(int(raw), MAX_TTL_MINUTES))
            elif name == "upload_password":
                upload_password = (await part.text()).strip()[:128]
            elif name == "download_password":
                dl_password = (await part.text()).strip()[:128]
            elif name == "delete_password":
                del_password = (await part.text()).strip()[:128]
            elif name == "max_downloads":
                raw = (await part.text()).strip()
                if raw.isdigit():
                    max_downloads = max(0, min(int(raw), 1000))
            elif name == "is_e2ee":
                is_e2ee = 1 if (await part.text()).strip() in ("1", "true", "yes") else 0
            elif name == "orig_filename":
                display_filename = sanitize_filename((await part.text()).strip())
            elif name == "file":
                if UPLOAD_PASSWORD and not hmac.compare_digest(upload_password, UPLOAD_PASSWORD):
                    if not check_rate_limit(AUTH_FAILS, ip, limit=20, window_sec=900):
                        return web.json_response({"error": "Too many failed attempts."}, status=429)
                    return web.json_response({"error": "Invalid upload passcode."}, status=401)
                orig_filename = display_filename or sanitize_filename(part.filename or "file.bin")
                with open(tmp_path, "wb") as out:
                    while True:
                        chunk = await part.read_chunk(65536)
                        if not chunk:
                            break
                        bytes_written += len(chunk)
                        if bytes_written > max_file_bytes:
                            raise web.HTTPRequestEntityTooLarge(
                                max_size=max_file_bytes, actual_size=bytes_written
                            )
                        if current_used + bytes_written > max_total_bytes:
                            raise web.HTTPInsufficientStorage(text="Total storage quota exceeded.")
                        out.write(chunk)

        if UPLOAD_PASSWORD and not hmac.compare_digest(upload_password, UPLOAD_PASSWORD):
            safe_unlink(tmp_path)
            return web.json_response({"error": "Invalid upload passcode."}, status=401)

        if not orig_filename or bytes_written == 0 or not tmp_path.exists():
            safe_unlink(tmp_path)
            return web.json_response({"error": "No file uploaded or file is empty."}, status=400)

        code = gen_code()
        with get_db() as conn:
            while conn.execute("SELECT 1 FROM drops WHERE code = ?", (code,)).fetchone():
                code = gen_code()

        final_path = FILES_DIR / f"{code}_{secrets.token_hex(6)}"
        tmp_path.rename(final_path)

        effective_del_key = del_password or gen_delete_key()
        dl_hash = hash_secret(dl_password) if dl_password else ""
        del_hash = hash_secret(effective_del_key)

        now = time.time()
        expires_at = now + ttl_minutes * 60

        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO drops (
                    code, filepath, filename, size_bytes,
                    dl_pass_hash, del_key_hash, max_downloads,
                    download_count, is_e2ee, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    code,
                    str(final_path.resolve()),
                    orig_filename,
                    bytes_written,
                    dl_hash,
                    del_hash,
                    max_downloads,
                    is_e2ee,
                    now,
                    expires_at,
                ),
            )

        scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
        host = request.headers.get("X-Forwarded-Host", request.host)
        share_url = f"{scheme}://{host}/f/{code}"

        return web.json_response(
            {
                "code": code,
                "share_url": share_url,
                "qr_url": f"/api/qr/{code}",
                "filename": orig_filename,
                "size_bytes": bytes_written,
                "size_human": fmt_bytes(bytes_written),
                "has_password": bool(dl_password),
                "is_e2ee": bool(is_e2ee),
                "delete_key": effective_del_key,
                "max_downloads": max_downloads,
                "expires_at": int(expires_at),
                "ttl_minutes": ttl_minutes,
            }
        )
    except web.HTTPException:
        safe_unlink(tmp_path)
        raise
    except Exception as exc:
        safe_unlink(tmp_path)
        return web.json_response({"error": f"Upload failed: {exc}"}, status=500)


def _lookup_valid_drop(code: str) -> sqlite3.Row | None:
    code = code.strip().upper()
    if not CODE_RE.fullmatch(code):
        return None
    with get_db() as conn:
        row = conn.execute("SELECT * FROM drops WHERE code = ?", (code,)).fetchone()
    if not row:
        return None
    if time.time() >= row["expires_at"] or not Path(row["filepath"]).exists():
        delete_drop(code)
        return None
    if row["max_downloads"] > 0 and row["download_count"] >= row["max_downloads"]:
        delete_drop(code)
        return None
    return row


async def api_meta(request: web.Request) -> web.Response:
    code = request.match_info["code"].strip().upper()
    row = _lookup_valid_drop(code)
    if not row:
        return web.json_response({"error": "File not found or expired."}, status=410)
    return web.json_response(
        {
            "code": row["code"],
            "filename": row["filename"],
            "size_bytes": row["size_bytes"],
            "size_human": fmt_bytes(row["size_bytes"]),
            "has_password": bool(row["dl_pass_hash"]),
            "is_e2ee": bool(row["is_e2ee"]),
            "max_downloads": row["max_downloads"],
            "download_count": row["download_count"],
            "expires_at": int(row["expires_at"]),
        }
    )


async def api_qr(request: web.Request) -> web.Response:
    code = request.match_info["code"].strip().upper()
    row = _lookup_valid_drop(code)
    if not row:
        raise web.HTTPGone(text="Expired")
    scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
    host = request.headers.get("X-Forwarded-Host", request.host)
    # Note: for E2EE shares with #k=..., the client can pass ?fg=&bg=&ecl=h (and we keep E2EE key client-side or optionally encode full URL client-side; server QR defaults to /f/CODE with high error correction for center logos!)
    dark = request.query.get("fg", "#0f172a")
    light = request.query.get("bg", "#ffffff")
    if not re.fullmatch(r"#[0-9A-Fa-f]{6}", dark):
        dark = "#0f172a"
    if not re.fullmatch(r"#[0-9A-Fa-f]{6}", light):
        light = "#ffffff"
    ecl = request.query.get("ecl", "h").lower()
    if ecl not in ("l", "m", "q", "h"):
        ecl = "h"
    share_url = f"{scheme}://{host}/f/{code}"
    qr = segno.make(share_url, error=ecl)
    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=8, border=2, dark=dark, light=light)
    return web.Response(
        body=buf.getvalue(),
        content_type="image/svg+xml",
        headers={"Cache-Control": "no-store"},
    )


async def api_download(request: web.Request) -> web.StreamResponse:
    code = request.match_info["code"].strip().upper()
    row = _lookup_valid_drop(code)
    if not row:
        raise web.HTTPGone(text="This shared file has expired or been deleted.")

    if row["dl_pass_hash"]:
        ip = client_ip(request)
        pw = request.query.get("password", "")
        if not pw and request.method == "POST":
            data = await request.post()
            pw = str(data.get("password", ""))
        if not verify_secret(pw, row["dl_pass_hash"]):
            if not check_rate_limit(AUTH_FAILS, ip, limit=20, window_sec=900):
                raise web.HTTPTooManyRequests(text="Too many failed password attempts.")
            raise web.HTTPUnauthorized(text="Incorrect password.")

    filepath = Path(row["filepath"]).resolve()
    base = FILES_DIR.resolve()
    if os.path.commonpath([str(base), str(filepath)]) != str(base) or not filepath.exists():
        raise web.HTTPNotFound(text="File missing.")

    rng = request.headers.get("Range", "")
    if not rng or rng.startswith("bytes=0-"):
        with get_db() as conn:
            conn.execute(
                "UPDATE drops SET download_count = download_count + 1 WHERE code = ?", (code,)
            )

    safe_name = sanitize_filename(row["filename"])
    return web.FileResponse(
        path=filepath,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "sandbox",
        },
    )


async def api_delete(request: web.Request) -> web.Response:
    code = request.match_info["code"].strip().upper()
    ip = client_ip(request)
    row = _lookup_valid_drop(code)
    if not row:
        return web.json_response({"error": "File already expired or deleted."}, status=410)

    try:
        body: dict[str, Any] = await request.json()
    except Exception:
        body = {}
    del_key = str(body.get("delete_key", "")).strip()

    if not verify_secret(del_key, row["del_key_hash"]):
        if not check_rate_limit(AUTH_FAILS, ip, limit=20, window_sec=900):
            return web.json_response({"error": "Too many failed attempts."}, status=429)
        return web.json_response({"error": "Invalid delete key / manage password."}, status=403)

    delete_drop(code)
    return web.json_response({"deleted": True, "code": code})


# ---------------------------------------------------------------------------
# Clean Single-Page Dark UI (E2EE AES-256-GCM + Custom Logo QR + Upload Gate)
# ---------------------------------------------------------------------------
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>biem drop — E2EE Ephemeral File Share</title>
<style>
  :root { --bg:#0b0f17; --card:#131926; --border:#232d42; --text:#f1f5f9; --muted:#94a3b8; --accent:#3b82f6; --green:#22c55e; --red:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); min-height:100vh; display:flex; justify-content:center; padding:24px 14px; }
  .wrap { width:100%; max-width:560px; }
  .hdr { display:flex; justify-content:space-between; align-items:center; margin-bottom:18px; }
  .hdr h1 { font-size:22px; margin:0; letter-spacing:-0.3px; }
  .pill { font-size:12px; color:var(--muted); background:#182032; border:1px solid var(--border); padding:4px 10px; border-radius:999px; }
  .pill-green { color:#86efac; border-color:#166534; background:#0f2e1d; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:16px; }
  .tabs { display:flex; gap:8px; margin-bottom:16px; }
  .tab { flex:1; padding:10px; border-radius:10px; border:1px solid var(--border); background:#0f1522; color:var(--muted); font-weight:600; cursor:pointer; }
  .tab.active { background:var(--accent); color:#fff; border-color:var(--accent); }
  .dropzone { border:2px dashed #334155; border-radius:12px; padding:26px 16px; text-align:center; cursor:pointer; transition:0.15s; margin-bottom:14px; }
  .dropzone:hover, .dropzone.drag { border-color:var(--accent); background:#172136; }
  label { display:block; font-size:12px; color:var(--muted); margin:10px 0 4px; }
  input, select { width:100%; padding:10px 12px; border-radius:9px; border:1px solid var(--border); background:#0d1320; color:var(--text); font-size:14px; }
  input[type="color"] { padding:2px 4px; height:38px; cursor:pointer; }
  .row { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
  .chk { display:flex; align-items:center; gap:8px; margin-top:12px; font-size:13px; color:#cbd5e1; cursor:pointer; }
  .chk input { width:auto; margin:0; }
  .btn { width:100%; margin-top:14px; padding:12px; border:none; border-radius:10px; background:var(--accent); color:#fff; font-weight:700; font-size:15px; cursor:pointer; }
  .btn:disabled { opacity:0.5; cursor:not-allowed; }
  .btn-danger { background:var(--red); }
  .btn-ghost { background:#1e293b; color:var(--text); margin-top:8px; }
  .prog-wrap { display:none; margin-top:12px; background:#0d1320; border-radius:8px; overflow:hidden; height:10px; border:1px solid var(--border); }
  .prog-bar { height:100%; width:0%; background:var(--green); transition:width 0.1s; }
  .code-box { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:26px; font-weight:800; letter-spacing:2px; text-align:center; background:#0d1320; border:1px solid var(--border); padding:12px; border-radius:10px; margin:10px 0; color:#93c5fd; }
  .qr { display:flex; flex-direction:column; align-items:center; margin:12px 0; gap:8px; }
  .qr canvas { border-radius:12px; background:#fff; width:210px; height:210px; }
  .muted { color:var(--muted); font-size:13px; }
  .err { color:#fca5a5; background:#3b1219; border:1px solid #7f1d1d; padding:10px 12px; border-radius:9px; margin-top:10px; font-size:13px; display:none; }
  .ok { color:#86efac; background:#0f2e1d; border:1px solid #166534; padding:10px 12px; border-radius:9px; margin-top:10px; font-size:13px; display:none; }
  .item { display:flex; justify-content:space-between; align-items:center; gap:8px; padding:10px 0; border-bottom:1px solid var(--border); font-size:13px; }
  .item:last-child { border-bottom:none; }
  .small-btn { padding:6px 10px; font-size:12px; border-radius:7px; border:none; cursor:pointer; font-weight:600; }
  .hidden { display:none; }
  a { color:#60a5fa; text-decoration:none; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <h1><a href="/" style="color:inherit;">biem drop</a></h1>
    <span class="pill pill-green">E2EE • Max 1 GB</span>
  </div>

  <div id="homeView">
    <div class="card">
      <div class="tabs">
        <button class="tab active" id="tabUp" onclick="switchTab('up')">Upload &amp; Share</button>
        <button class="tab" id="tabGet" onclick="switchTab('get')">Have a Code?</button>
      </div>

      <div id="paneUp">
        <div class="dropzone" id="dz" onclick="document.getElementById('fileInput').click()">
          <div id="dzText"><strong>Click or drop a file here</strong><div class="muted" style="margin-top:4px;">Up to 1 GB • Auto-wipes on expiry</div></div>
          <input type="file" id="fileInput" class="hidden" />
        </div>
        <div id="upPassWrap" class="hidden">
          <label>Upload Passcode (required)</label>
          <input type="password" id="upPass" placeholder="Owner upload passcode" />
        </div>
        <div class="row">
          <div>
            <label>Auto-Delete After</label>
            <select id="ttl">
              <option value="15">15 minutes</option>
              <option value="30">30 minutes</option>
              <option value="60" selected>1 hour</option>
              <option value="360">6 hours</option>
              <option value="1440">24 hours</option>
            </select>
          </div>
          <div>
            <label>Max Downloads</label>
            <select id="maxDl">
              <option value="0" selected>Unlimited (until expiry)</option>
              <option value="1">1 download</option>
              <option value="3">3 downloads</option>
              <option value="5">5 downloads</option>
              <option value="10">10 downloads</option>
            </select>
          </div>
        </div>
        <div class="row">
          <div>
            <label>Download Password (optional)</label>
            <input type="password" id="dlPass" placeholder="Recipient needs this" autocomplete="new-password" />
          </div>
          <div>
            <label>Early-Delete Password (optional)</label>
            <input type="password" id="delPass" placeholder="Auto-generated if blank" autocomplete="new-password" />
          </div>
        </div>
        <label class="chk">
          <input type="checkbox" id="e2eeChk" checked />
          <span><strong>End-to-End Encrypt (AES-256-GCM)</strong> — server never sees key (files ≤ 150 MB)</span>
        </label>
        <button class="btn" id="upBtn" onclick="doUpload()">Upload &amp; Get Share Link</button>
        <div class="prog-wrap" id="progWrap"><div class="prog-bar" id="progBar"></div></div>
        <div class="muted" id="progText" style="margin-top:6px;"></div>
        <div class="err" id="upErr"></div>
      </div>

      <div id="paneGet" class="hidden">
        <label>Enter 8-Character Share Code</label>
        <input type="text" id="codeInput" placeholder="e.g. K7M9-P4X2" style="text-transform:uppercase; font-family:monospace; font-size:18px; text-align:center;" />
        <button class="btn" onclick="goCode()">Open Shared File</button>
      </div>
    </div>

    <div class="card hidden" id="resultCard">
      <div style="font-weight:700; margin-bottom:6px;">Ready to Share</div>
      <div class="muted" id="resMeta"></div>
      <div class="code-box" id="resCode"></div>
      <div class="qr">
        <canvas id="qrCanvas" width="320" height="320"></canvas>
        <div class="row" style="width:100%;">
          <div><label>QR Color</label><input type="color" id="qrFg" value="#0f172a" onchange="renderCustomQr()" /></div>
          <div><label>QR Background</label><input type="color" id="qrBg" value="#ffffff" onchange="renderCustomQr()" /></div>
        </div>
        <div style="width:100%;">
          <label>Center Logo Image (optional — auto-padded with High error correction)</label>
          <input type="file" id="qrLogo" accept="image/*" onchange="onLogoPick(this.files[0])" />
        </div>
        <button class="btn btn-ghost" style="margin-top:4px;" onclick="downloadQrPng()">Download Custom QR (PNG)</button>
      </div>
      <label>Direct Link</label>
      <input type="text" id="resLink" readonly onclick="this.select()" />
      <button class="btn btn-ghost" onclick="copyVal('resLink')">Copy Link</button>
      <div id="e2eeKeyBox" class="hidden">
        <label style="margin-top:10px;">E2EE Decryption Key (included in link; needed only if recipient uses 8-char code)</label>
        <input type="text" id="resE2eeKey" readonly onclick="this.select()" />
      </div>
      <label style="margin-top:14px;">Early-Delete Key (keep private — deletes file anytime from any device)</label>
      <input type="text" id="resDelKey" readonly onclick="this.select()" />
      <button class="btn btn-danger" id="resDelBtn" onclick="deleteCurrent()">Delete File Immediately</button>
      <div class="ok" id="resOk"></div>
    </div>

    <div class="card hidden" id="myDropsCard">
      <div style="font-weight:700; margin-bottom:6px;">Your Active Shares (this browser)</div>
      <div id="myDropsList"></div>
    </div>
  </div>

  <div id="dlView" class="hidden">
    <div class="card">
      <div style="font-weight:700; font-size:18px;" id="dlFilename">Loading...</div>
      <div class="muted" id="dlMeta" style="margin-top:6px;"></div>
      <div id="dlPassWrap" class="hidden" style="margin-top:12px;">
        <label>Download Password</label>
        <input type="password" id="dlPassInput" placeholder="Enter download password" />
      </div>
      <div id="dlKeyWrap" class="hidden" style="margin-top:12px;">
        <label>E2EE Decryption Key (not in URL)</label>
        <input type="text" id="dlKeyInput" placeholder="Paste E2EE key from sender" />
      </div>
      <button class="btn" id="dlBtn" onclick="triggerDownload()">Download File</button>
      <div class="muted" id="dlStatus" style="margin-top:8px;"></div>
      <div class="err" id="dlErr"></div>
      <details style="margin-top:18px;">
        <summary class="muted" style="cursor:pointer;">Uploader? Delete this file early</summary>
        <label>Delete Key / Manage Password</label>
        <input type="password" id="earlyDelInput" placeholder="DEL-XXXX-XXXX or your manage password" />
        <button class="btn btn-danger" onclick="earlyDeleteFromDl()">Delete File Now</button>
        <div class="ok" id="earlyDelOk"></div>
        <div class="err" id="earlyDelErr"></div>
      </details>
    </div>
  </div>
</div>

<script>
const LS_KEY = "biem_drop_shares_v1";
const MAX_E2EE_BYTES = 150 * 1024 * 1024;
let selectedFile = null;
let currentShare = null;
let qrLogoImg = null;

fetch("/api/health").then(r => r.json()).then(h => {
  if (h.upload_passcode_required) document.getElementById("upPassWrap").classList.remove("hidden");
}).catch(() => {});

function switchTab(t) {
  document.getElementById("tabUp").classList.toggle("active", t === "up");
  document.getElementById("tabGet").classList.toggle("active", t === "get");
  document.getElementById("paneUp").classList.toggle("hidden", t !== "up");
  document.getElementById("paneGet").classList.toggle("hidden", t !== "get");
}
function goCode() {
  const c = document.getElementById("codeInput").value.trim().toUpperCase();
  if (c) location.href = "/f/" + encodeURIComponent(c);
}

const dz = document.getElementById("dz");
const fi = document.getElementById("fileInput");
fi.addEventListener("change", () => pickFile(fi.files[0]));
dz.addEventListener("dragover", e => { e.preventDefault(); dz.classList.add("drag"); });
dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
dz.addEventListener("drop", e => { e.preventDefault(); dz.classList.remove("drag"); pickFile(e.dataTransfer.files[0]); });

function pickFile(f) {
  if (!f) return;
  selectedFile = f;
  const mb = (f.size / (1024 * 1024)).toFixed(2);
  const chk = document.getElementById("e2eeChk");
  if (f.size > MAX_E2EE_BYTES) { chk.checked = false; chk.disabled = true; }
  else { chk.disabled = false; }
  document.getElementById("dzText").innerHTML = `<strong>${esc(f.name)}</strong><div class="muted">${mb} MB selected${f.size > MAX_E2EE_BYTES ? " (streaming TLS mode >150 MB)" : ""}</div>`;
}

function esc(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function copyVal(id) { const el = document.getElementById(id); el.select(); navigator.clipboard?.writeText(el.value); }
function toB64Url(buf) {
  let bin = ""; new Uint8Array(buf).forEach(b => bin += String.fromCharCode(b));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64Url(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const bin = atob(str); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function onLogoPick(f) {
  if (!f) { qrLogoImg = null; renderCustomQr(); return; }
  const img = new Image();
  img.onload = () => { qrLogoImg = img; renderCustomQr(); };
  img.src = URL.createObjectURL(f);
}

async function renderCustomQr() {
  if (!currentShare) return;
  const fg = document.getElementById("qrFg").value;
  const bg = document.getElementById("qrBg").value;
  const svgUrl = `/api/qr/${encodeURIComponent(currentShare.code)}?ecl=h&fg=${encodeURIComponent(fg)}&bg=${encodeURIComponent(bg)}`;
  const canvas = document.getElementById("qrCanvas");
  const ctx = canvas.getContext("2d");
  const img = new Image();
  img.onload = () => {
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    if (qrLogoImg) {
      const box = Math.round(canvas.width * 0.24);
      const x = Math.round((canvas.width - box) / 2);
      const y = Math.round((canvas.height - box) / 2);
      const pad = 6;
      ctx.fillStyle = bg;
      ctx.beginPath();
      ctx.roundRect(x - pad, y - pad, box + pad * 2, box + pad * 2, 10);
      ctx.fill();
      ctx.drawImage(qrLogoImg, x, y, box, box);
    }
  };
  img.src = svgUrl;
}

function downloadQrPng() {
  const canvas = document.getElementById("qrCanvas");
  const a = document.createElement("a");
  a.download = `drop-${currentShare?.code || "qr"}.png`;
  a.href = canvas.toDataURL("image/png");
  a.click();
}

function saveLocalDrop(d) {
  const arr = JSON.parse(localStorage.getItem(LS_KEY) || "[]").filter(x => x.expires_at * 1000 > Date.now() && x.code !== d.code);
  arr.unshift({ code: d.code, filename: d.filename, size_human: d.size_human, delete_key: d.delete_key, share_url: d.full_share_url || d.share_url, expires_at: d.expires_at });
  localStorage.setItem(LS_KEY, JSON.stringify(arr.slice(0, 20)));
  renderMyDrops();
}
function removeLocalDrop(code) {
  const arr = JSON.parse(localStorage.getItem(LS_KEY) || "[]").filter(x => x.code !== code);
  localStorage.setItem(LS_KEY, JSON.stringify(arr));
  renderMyDrops();
}
function renderMyDrops() {
  const arr = JSON.parse(localStorage.getItem(LS_KEY) || "[]").filter(x => x.expires_at * 1000 > Date.now());
  localStorage.setItem(LS_KEY, JSON.stringify(arr));
  const card = document.getElementById("myDropsCard");
  const list = document.getElementById("myDropsList");
  if (!arr.length) { card.classList.add("hidden"); return; }
  card.classList.remove("hidden");
  list.innerHTML = arr.map(d => {
    const mins = Math.max(1, Math.round((d.expires_at * 1000 - Date.now()) / 60000));
    return `<div class="item">
      <div><a href="${esc(d.share_url)}"><strong>${esc(d.filename)}</strong></a><div class="muted">${esc(d.code)} • ${esc(d.size_human)} • ~${mins}m left</div></div>
      <button class="small-btn" style="background:#ef4444;color:#fff;" onclick="deleteByCode('${esc(d.code)}','${esc(d.delete_key)}')">Delete</button>
    </div>`;
  }).join("");
}

async function doUpload() {
  const errEl = document.getElementById("upErr");
  errEl.style.display = "none";
  if (!selectedFile) { errEl.textContent = "Please choose a file first."; errEl.style.display = "block"; return; }

  const btn = document.getElementById("upBtn");
  const pw = document.getElementById("progWrap");
  const pb = document.getElementById("progBar");
  const pt = document.getElementById("progText");
  btn.disabled = true; pw.style.display = "block"; pb.style.width = "0%";

  const useE2ee = document.getElementById("e2eeChk").checked && selectedFile.size <= MAX_E2EE_BYTES && window.crypto?.subtle;
  let uploadBlob = selectedFile;
  let e2eeKeyB64 = "";

  if (useE2ee) {
    try {
      pt.textContent = "Encrypting in browser (AES-256-GCM)...";
      const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
      const rawKey = await crypto.subtle.exportKey("raw", key);
      e2eeKeyB64 = toB64Url(rawKey);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const plain = await selectedFile.arrayBuffer();
      const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain);
      uploadBlob = new Blob([iv, new Uint8Array(cipher)], { type: "application/octet-stream" });
    } catch (e) {
      btn.disabled = false; errEl.textContent = "Browser encryption failed: " + e.message; errEl.style.display = "block"; return;
    }
  }

  const fd = new FormData();
  fd.append("upload_password", document.getElementById("upPass").value);
  fd.append("ttl_minutes", document.getElementById("ttl").value);
  fd.append("max_downloads", document.getElementById("maxDl").value);
  fd.append("download_password", document.getElementById("dlPass").value);
  fd.append("delete_password", document.getElementById("delPass").value);
  fd.append("is_e2ee", useE2ee ? "1" : "0");
  fd.append("orig_filename", selectedFile.name);
  fd.append("file", uploadBlob, useE2ee ? (selectedFile.name + ".enc") : selectedFile.name);

  pt.textContent = "Uploading...";
  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/upload");
  xhr.upload.onprogress = e => {
    if (e.lengthComputable) {
      const pct = Math.round((e.loaded / e.total) * 100);
      pb.style.width = pct + "%";
      pt.textContent = `Uploading... ${pct}% (${(e.loaded/1048576).toFixed(1)} / ${(e.total/1048576).toFixed(1)} MB)`;
    }
  };
  xhr.onload = () => {
    btn.disabled = false;
    try {
      const data = JSON.parse(xhr.responseText);
      if (xhr.status >= 400) { errEl.textContent = data.error || ("HTTP " + xhr.status); errEl.style.display = "block"; pt.textContent = ""; return; }
      data.full_share_url = e2eeKeyB64 ? `${data.share_url}#k=${e2eeKeyB64}` : data.share_url;
      currentShare = data;
      saveLocalDrop(data);
      document.getElementById("resultCard").classList.remove("hidden");
      document.getElementById("resMeta").textContent = `${data.filename} (${data.size_human}) • expires in ${data.ttl_minutes}m${data.is_e2ee ? " • E2EE" : ""}${data.has_password ? " • password protected" : ""}`;
      document.getElementById("resCode").textContent = data.code;
      document.getElementById("resLink").value = data.full_share_url;
      document.getElementById("resDelKey").value = data.delete_key;
      const kb = document.getElementById("e2eeKeyBox");
      if (e2eeKeyB64) { kb.classList.remove("hidden"); document.getElementById("resE2eeKey").value = e2eeKeyB64; }
      else { kb.classList.add("hidden"); }
      document.getElementById("resOk").style.display = "none";
      pt.textContent = "Upload complete!";
      renderCustomQr();
    } catch {
      errEl.textContent = "Upload failed (HTTP " + xhr.status + ")"; errEl.style.display = "block";
    }
  };
  xhr.onerror = () => { btn.disabled = false; errEl.textContent = "Network error during upload."; errEl.style.display = "block"; };
  xhr.send(fd);
}

async function deleteByCode(code, key) {
  const r = await fetch(`/api/delete/${encodeURIComponent(code)}`, {
    method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ delete_key: key })
  });
  if (r.ok || r.status === 410) { removeLocalDrop(code); return true; }
  return false;
}
async function deleteCurrent() {
  if (!currentShare) return;
  if (await deleteByCode(currentShare.code, currentShare.delete_key)) {
    const ok = document.getElementById("resOk");
    ok.textContent = "File deleted from server immediately."; ok.style.display = "block";
    currentShare = null;
  }
}

// Download Page Mode (/f/CODE#k=...)
const match = location.pathname.match(/^\/f\/([A-Za-z0-9-]+)$/);
if (match) {
  const code = match[1].toUpperCase();
  const hashKey = (location.hash.match(/k=([A-Za-z0-9_-]+)/) || [])[1] || "";
  let fileMeta = null;

  document.getElementById("homeView").classList.add("hidden");
  document.getElementById("dlView").classList.remove("hidden");
  const saved = JSON.parse(localStorage.getItem(LS_KEY) || "[]").find(x => x.code === code);
  if (saved) document.getElementById("earlyDelInput").value = saved.delete_key;

  fetch(`/api/meta/${encodeURIComponent(code)}`).then(async r => {
    const d = await r.json();
    if (!r.ok) {
      document.getElementById("dlFilename").textContent = "Expired or Not Found";
      document.getElementById("dlMeta").textContent = d.error || "This link has expired and the file was deleted.";
      document.getElementById("dlBtn").disabled = true;
      return;
    }
    fileMeta = d;
    const mins = Math.max(1, Math.round((d.expires_at * 1000 - Date.now()) / 60000));
    document.getElementById("dlFilename").textContent = d.filename;
    document.getElementById("dlMeta").textContent = `${d.size_human} • Code ${d.code}${d.is_e2ee ? " • 🔒 E2EE" : ""} • Auto-deletes in ~${mins} min` + (d.max_downloads ? ` • ${d.download_count}/${d.max_downloads} downloads` : "");
    if (d.has_password) document.getElementById("dlPassWrap").classList.remove("hidden");
    if (d.is_e2ee && !hashKey) document.getElementById("dlKeyWrap").classList.remove("hidden");
  });

  window.triggerDownload = async () => {
    const err = document.getElementById("dlErr"); const st = document.getElementById("dlStatus");
    err.style.display = "none"; st.textContent = "";
    const pw = document.getElementById("dlPassInput").value;
    const url = `/api/download/${encodeURIComponent(code)}` + (pw ? `?password=${encodeURIComponent(pw)}` : "");

    if (fileMeta?.is_e2ee) {
      const kStr = hashKey || document.getElementById("dlKeyInput").value.trim();
      if (!kStr) { err.textContent = "E2EE decryption key is required."; err.style.display = "block"; return; }
      try {
        st.textContent = "Downloading encrypted file...";
        const r = await fetch(url);
        if (r.status === 401) { err.textContent = "Incorrect password."; err.style.display = "block"; st.textContent = ""; return; }
        if (!r.ok) { err.textContent = "Download failed (HTTP " + r.status + ")."; err.style.display = "block"; st.textContent = ""; return; }
        const buf = new Uint8Array(await r.arrayBuffer());
        st.textContent = "Decrypting in browser (AES-256-GCM)...";
        const iv = buf.slice(0, 12);
        const cipher = buf.slice(12);
        const key = await crypto.subtle.importKey("raw", fromB64Url(kStr), { name: "AES-GCM" }, false, ["decrypt"]);
        const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher);
        const blob = new Blob([plain]);
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = fileMeta.filename;
        a.click();
        st.textContent = "Decrypted & downloaded!";
      } catch {
        err.textContent = "Decryption failed — check your E2EE key."; err.style.display = "block"; st.textContent = "";
      }
      return;
    }

    if (!document.getElementById("dlPassWrap").classList.contains("hidden")) {
      const test = await fetch(url, { method: "HEAD" });
      if (test.status === 401) { err.textContent = "Incorrect password."; err.style.display = "block"; return; }
      if (test.status === 410) { err.textContent = "File has expired or been deleted."; err.style.display = "block"; return; }
    }
    location.href = url;
  };

  window.earlyDeleteFromDl = async () => {
    const ok = document.getElementById("earlyDelOk"), err = document.getElementById("earlyDelErr");
    ok.style.display = "none"; err.style.display = "none";
    const key = document.getElementById("earlyDelInput").value.trim();
    const r = await fetch(`/api/delete/${encodeURIComponent(code)}`, {
      method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ delete_key: key })
    });
    const d = await r.json().catch(() => ({}));
    if (r.ok) {
      removeLocalDrop(code);
      ok.textContent = "Deleted immediately from server."; ok.style.display = "block";
      document.getElementById("dlBtn").disabled = true;
    } else {
      err.textContent = d.error || "Delete failed."; err.style.display = "block";
    }
  };
} else {
  renderMyDrops();
}
</script>
</body>
</html>
"""


async def handle_page(_request: web.Request) -> web.Response:
    return web.Response(text=HTML_PAGE, content_type="text/html")


async def on_startup(app: web.Application) -> None:
    app["reaper"] = asyncio.create_task(reaper_task(app))


async def on_cleanup(app: web.Application) -> None:
    app["reaper"].cancel()
    await asyncio.gather(app["reaper"], return_exceptions=True)


def create_app() -> web.Application:
    init_db()
    app = web.Application(client_max_size=0)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_get("/", handle_page)
    app.router.add_get("/f/{code}", handle_page)
    app.router.add_get("/api/health", api_health)
    app.router.add_post("/api/upload", api_upload)
    app.router.add_get("/api/meta/{code}", api_meta)
    app.router.add_get("/api/qr/{code}", api_qr)
    app.router.add_get("/api/download/{code}", api_download)
    app.router.add_post("/api/delete/{code}", api_delete)
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host=HTTP_BIND, port=HTTP_PORT)
