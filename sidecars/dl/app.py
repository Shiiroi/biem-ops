#!/usr/bin/env python3
"""
biem-dl — Lightweight, hardened ephemeral media downloader (yt-dlp + ffmpeg)
with shared YouTube cookie store UI, SSRF guard, and strict zero-waste cleanup.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import ipaddress
import os
import re
import secrets
import shutil
import socket
import sqlite3
import time
import urllib.parse
from pathlib import Path
from typing import Any

import segno
from aiohttp import web

HTTP_BIND = os.environ.get("HTTP_BIND", "127.0.0.1")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8085"))
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
DL_PASSWORD = os.environ.get("DL_PASSWORD", "").strip()

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
FILES_DIR = DATA_DIR / "files"
TMP_DIR = DATA_DIR / "tmp"
DB_PATH = DATA_DIR / "dl.db"
COOKIES_PATH = DATA_DIR / "cookies.txt"

MAX_FILE_MB = int(os.environ.get("MAX_FILE_MB", "500"))
MAX_TOTAL_MB = int(os.environ.get("MAX_TOTAL_MB", "1536"))
MIN_FREE_DISK_GB = float(os.environ.get("MIN_FREE_DISK_GB", "6"))
DEFAULT_TTL_MINUTES = int(os.environ.get("DEFAULT_TTL_MINUTES", "30"))
MAX_TTL_MINUTES = int(os.environ.get("MAX_TTL_MINUTES", "120"))
YTDLP_TIMEOUT_SECONDS = int(os.environ.get("YTDLP_TIMEOUT_SECONDS", "300"))
MAX_CONCURRENT = int(os.environ.get("MAX_CONCURRENT", "2"))

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
DL_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT)


def fmt_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{int(val)} {unit}" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{n} B"


def sanitize_filename(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return clean[:120] or "media.bin"


def check_passcode(supplied: str) -> bool:
    if not DL_PASSWORD:
        return True
    if not supplied:
        return False
    return hmac.compare_digest(supplied, DL_PASSWORD)


def extract_passcode(request: web.Request, body: dict[str, Any] | None = None) -> str:
    hdr = request.headers.get("X-Passcode", "")
    if hdr:
        return hdr.strip()
    if body and isinstance(body.get("password"), str):
        return body["password"].strip()
    return request.query.get("password", "").strip()


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    # Wipe any leftover temp directories from an unclean shutdown
    for entry in TMP_DIR.iterdir():
        with contextlib.suppress(OSError):
            if entry.is_dir():
                shutil.rmtree(entry, ignore_errors=True)
            else:
                entry.unlink(missing_ok=True)

    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS downloads (
                token TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                filepath TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                source_url TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                delete_after_download INTEGER NOT NULL DEFAULT 0,
                download_count INTEGER NOT NULL DEFAULT 0
            )
            """
        )


def _unlink_safe(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def cleanup_storage(*, force_all: bool = False) -> tuple[int, int]:
    """Delete expired, orphaned, or over-quota files so biem never wastes storage."""
    now = time.time()
    removed = 0
    freed = 0
    active_paths: set[str] = set()

    with get_db() as conn:
        rows = conn.execute(
            "SELECT token, filepath, size_bytes, created_at, expires_at FROM downloads ORDER BY created_at ASC"
        ).fetchall()

        kept: list[sqlite3.Row] = []
        for row in rows:
            p = Path(row["filepath"])
            if force_all or row["expires_at"] <= now or not p.exists():
                sz = p.stat().st_size if p.exists() else int(row["size_bytes"])
                _unlink_safe(p)
                conn.execute("DELETE FROM downloads WHERE token = ?", (row["token"],))
                removed += 1
                freed += sz
            else:
                kept.append(row)

        # Enforce total storage quota (LRU eviction)
        max_bytes = MAX_TOTAL_MB * 1024 * 1024
        total_bytes = sum(int(r["size_bytes"]) for r in kept)
        for row in kept:
            if total_bytes <= max_bytes:
                active_paths.add(str(Path(row["filepath"]).resolve()))
                continue
            p = Path(row["filepath"])
            sz = p.stat().st_size if p.exists() else int(row["size_bytes"])
            _unlink_safe(p)
            conn.execute("DELETE FROM downloads WHERE token = ?", (row["token"],))
            total_bytes -= int(row["size_bytes"])
            removed += 1
            freed += sz

    # Clean orphaned files in /data/files and stale dirs (>1h) in /data/tmp
    for entry in FILES_DIR.iterdir():
        if entry.is_file() and (force_all or str(entry.resolve()) not in active_paths):
            with contextlib.suppress(OSError):
                freed += entry.stat().st_size
                entry.unlink(missing_ok=True)
                removed += 1

    for entry in TMP_DIR.iterdir():
        with contextlib.suppress(OSError):
            if force_all or (now - entry.stat().st_mtime) > 3600:
                if entry.is_dir():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    entry.unlink(missing_ok=True)

    return removed, freed


def delete_token(token: str) -> bool:
    with get_db() as conn:
        row = conn.execute("SELECT filepath FROM downloads WHERE token = ?", (token,)).fetchone()
        if not row:
            return False
        _unlink_safe(Path(row["filepath"]))
        conn.execute("DELETE FROM downloads WHERE token = ?", (token,))
    return True


def _is_blocked_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET)
    )


async def validate_public_url(raw_url: str) -> str:
    url = raw_url.strip()
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must start with http:// or https:// and include a valid host.")
    host = parsed.hostname.strip(".").lower()
    if host == "localhost" or host.endswith((".local", ".internal", ".ts.net")):
        raise ValueError("Refusing private or internal hostname.")

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc

    if not infos:
        raise ValueError(f"No IP addresses resolved for '{host}'.")

    for info in infos:
        ip_str = info[4][0].split("%")[0]
        if _is_blocked_ip(ip_str):
            raise ValueError("Refusing non-public IP address.")
    return url


def external_base(request: web.Request) -> str:
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL
    proto = request.headers.get("X-Forwarded-Proto", request.scheme or "http")
    host = request.headers.get("X-Forwarded-Host", request.host)
    return f"{proto}://{host}".rstrip("/")


def cookie_status() -> dict[str, Any]:
    if not COOKIES_PATH.exists():
        return {"configured": False, "size_bytes": 0, "updated_at": None}
    st = COOKIES_PATH.stat()
    return {"configured": st.st_size > 0, "size_bytes": st.st_size, "updated_at": int(st.st_mtime)}


async def api_health(_request: web.Request) -> web.Response:
    cleanup_storage()
    with get_db() as conn:
        count, used_bytes = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM downloads"
        ).fetchone()
    disk = shutil.disk_usage(DATA_DIR)
    ck = cookie_status()
    return web.json_response(
        {
            "ok": True,
            "service": "biem-dl",
            "password_required": bool(DL_PASSWORD),
            "cookies_configured": ck["configured"],
            "active_files": int(count),
            "used_mb": round(used_bytes / (1024 * 1024), 2),
            "max_total_mb": MAX_TOTAL_MB,
            "max_file_mb": MAX_FILE_MB,
            "disk_free_gb": round(disk.free / (1024**3), 2),
        }
    )


async def api_cookies_get(_request: web.Request) -> web.Response:
    return web.json_response(cookie_status())


async def api_cookies_post(request: web.Request) -> web.Response:
    ctype = (request.headers.get("Content-Type") or "").lower()
    raw_text = ""
    passcode = extract_passcode(request)

    if "multipart/form-data" in ctype:
        reader = await request.multipart()
        while True:
            part = await reader.next()
            if part is None:
                break
            if part.name == "password" and not passcode:
                passcode = (await part.text()).strip()
            elif part.name in ("file", "content"):
                data = bytearray()
                while True:
                    chunk = await part.read_chunk(65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > 2 * 1024 * 1024:
                        return web.json_response({"error": "cookies.txt exceeds 2 MB limit."}, status=400)
                raw_text = data.decode("utf-8", errors="replace")
    else:
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid request body."}, status=400)
        if not passcode:
            passcode = extract_passcode(request, body)
        raw_text = str(body.get("content", ""))

    if not check_passcode(passcode):
        return web.json_response({"error": "Invalid or missing passcode."}, status=401)

    cleaned = raw_text.replace("\r\n", "\n").strip()
    if not cleaned:
        return web.json_response({"error": "cookies.txt content is empty."}, status=400)
    if len(cleaned.encode("utf-8")) > 2 * 1024 * 1024:
        return web.json_response({"error": "cookies.txt exceeds 2 MB limit."}, status=400)

    tmp_cookie = DATA_DIR / f".cookies_{secrets.token_hex(6)}.tmp"
    tmp_cookie.write_text(cleaned + "\n", encoding="utf-8")
    tmp_cookie.chmod(0o600)
    os.replace(tmp_cookie, COOKIES_PATH)
    return web.json_response(cookie_status())


async def api_cookies_delete(request: web.Request) -> web.Response:
    if not check_passcode(extract_passcode(request)):
        return web.json_response({"error": "Invalid or missing passcode."}, status=401)
    _unlink_safe(COOKIES_PATH)
    return web.json_response(cookie_status())


async def api_download_create(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON body."}, status=400)

    if not check_passcode(extract_passcode(request, body)):
        return web.json_response({"error": "Invalid or missing passcode."}, status=401)

    raw_url = str(body.get("url", "")).strip()
    fmt = str(body.get("format", "mp4_1080")).strip().lower()
    if fmt not in ("mp4_1080", "mp4_720", "mp3", "m4a"):
        return web.json_response({"error": "Unsupported format. Choose mp4_1080, mp4_720, mp3, or m4a."}, status=400)

    try:
        ttl = int(body.get("ttl_minutes", DEFAULT_TTL_MINUTES))
    except (TypeError, ValueError):
        ttl = DEFAULT_TTL_MINUTES
    ttl = max(5, min(ttl, MAX_TTL_MINUTES))
    delete_after = 1 if body.get("delete_after_download") else 0

    try:
        clean_url = await validate_public_url(raw_url)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)

    cleanup_storage()
    disk = shutil.disk_usage(DATA_DIR)
    free_gb = disk.free / (1024**3)
    if free_gb < MIN_FREE_DISK_GB:
        return web.json_response(
            {"error": f"Refusing download: only {free_gb:.1f} GB free (minimum {MIN_FREE_DISK_GB} GB)."},
            status=507,
        )

    async with DL_SEMAPHORE:
        token = secrets.token_urlsafe(18)
        job_dir = TMP_DIR / token
        job_dir.mkdir(parents=True, exist_ok=True)
        try:
            out_tpl = str(job_dir / "%(title).60B.%(ext)s")
            args = [
                "yt-dlp",
                "--js-runtimes",
                "node",
                "--no-playlist",
                "--no-warnings",
                "--restrict-filenames",
                "--no-part",
                "--max-filesize",
                f"{MAX_FILE_MB}M",
                "-o",
                out_tpl,
            ]
            if COOKIES_PATH.exists() and COOKIES_PATH.stat().st_size > 0:
                args += ["--cookies", str(COOKIES_PATH)]

            if fmt == "mp3":
                args += ["-x", "--audio-format", "mp3", "--audio-quality", "0"]
            elif fmt == "m4a":
                args += ["-x", "--audio-format", "m4a", "--audio-quality", "0"]
            elif fmt == "mp4_720":
                args += ["-f", "bv*[ext=mp4][height<=720]+ba[ext=m4a]/bv*[height<=720]+ba/b[height<=720]/b", "--merge-output-format", "mp4"]
            else:
                args += ["-f", "bv*[ext=mp4][height<=1080]+ba[ext=m4a]/bv*[height<=1080]+ba/b[height<=1080]/b", "--merge-output-format", "mp4"]

            args.append(clean_url)

            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=YTDLP_TIMEOUT_SECONDS)
            except asyncio.TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                await proc.wait()
                return web.json_response({"error": f"Download timed out after {YTDLP_TIMEOUT_SECONDS}s."}, status=504)

            files = sorted(
                (p for p in job_dir.iterdir() if p.is_file() and not p.name.endswith((".part", ".ytdl"))),
                key=lambda p: p.stat().st_size,
                reverse=True,
            )
            if proc.returncode != 0 or not files:
                err_msg = (stderr_b or stdout_b).decode("utf-8", errors="replace").strip()
                hint = ""
                if "Sign in to confirm" in err_msg or "cookies" in err_msg.lower():
                    hint = " (YouTube requested cookies — upload cookies.txt in the panel below.)"
                return web.json_response({"error": (err_msg[-400:] or "yt-dlp failed") + hint}, status=422)

            src_file = files[0]
            size_bytes = src_file.stat().st_size
            if size_bytes > MAX_FILE_MB * 1024 * 1024:
                return web.json_response(
                    {"error": f"File ({fmt_bytes(size_bytes)}) exceeds {MAX_FILE_MB} MB cap."},
                    status=413,
                )

            safe_name = sanitize_filename(src_file.name)
            dest = FILES_DIR / f"{token}_{safe_name}"
            shutil.move(str(src_file), str(dest))

            now = time.time()
            expires_at = now + ttl * 60
            with get_db() as conn:
                conn.execute(
                    """
                    INSERT INTO downloads (token, filename, filepath, size_bytes, source_url, created_at, expires_at, delete_after_download)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (token, safe_name, str(dest.resolve()), size_bytes, clean_url, now, expires_at, delete_after),
                )

            cleanup_storage()
            base = external_base(request)
            return web.json_response(
                {
                    "token": token,
                    "filename": safe_name,
                    "size_bytes": size_bytes,
                    "size_human": fmt_bytes(size_bytes),
                    "download_url": f"{base}/f/{token}",
                    "qr_url": f"/api/qr/{token}",
                    "expires_at": int(expires_at),
                    "ttl_minutes": ttl,
                    "delete_after_download": bool(delete_after),
                }
            )
        finally:
            shutil.rmtree(job_dir, ignore_errors=True)


async def api_files(request: web.Request) -> web.Response:
    if not check_passcode(extract_passcode(request)):
        return web.json_response({"error": "Invalid or missing passcode."}, status=401)
    cleanup_storage()
    base = external_base(request)
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT token, filename, size_bytes, created_at, expires_at, delete_after_download, download_count
            FROM downloads ORDER BY created_at DESC
            """
        ).fetchall()
    return web.json_response(
        {
            "files": [
                {
                    "token": r["token"],
                    "filename": r["filename"],
                    "size_bytes": r["size_bytes"],
                    "size_human": fmt_bytes(r["size_bytes"]),
                    "download_url": f"{base}/f/{r['token']}",
                    "expires_at": int(r["expires_at"]),
                    "delete_after_download": bool(r["delete_after_download"]),
                    "download_count": r["download_count"],
                }
                for r in rows
            ]
        }
    )


async def api_delete(request: web.Request) -> web.Response:
    if not check_passcode(extract_passcode(request)):
        return web.json_response({"error": "Invalid or missing passcode."}, status=401)
    token = request.match_info["token"]
    if not TOKEN_RE.match(token):
        return web.json_response({"error": "Invalid token."}, status=400)
    if not delete_token(token):
        return web.json_response({"error": "File not found or already deleted."}, status=404)
    return web.json_response({"deleted": True, "token": token})


async def api_purge(request: web.Request) -> web.Response:
    if not check_passcode(extract_passcode(request)):
        return web.json_response({"error": "Invalid or missing passcode."}, status=401)
    removed, freed = cleanup_storage(force_all=True)
    return web.json_response({"removed": removed, "freed_bytes": freed, "freed_human": fmt_bytes(freed)})


async def api_qr(request: web.Request) -> web.Response:
    token = request.match_info["token"]
    if not TOKEN_RE.match(token):
        raise web.HTTPBadRequest(text="Invalid token.")
    url = f"{external_base(request)}/f/{token}"
    qr = segno.make(url, error="m")
    import io
    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=6, border=2, dark="#0f172a", light="#ffffff")
    return web.Response(body=buf.getvalue(), content_type="image/svg+xml")


async def handle_file_download(request: web.Request) -> web.StreamResponse:
    token = request.match_info["token"]
    if not TOKEN_RE.match(token):
        raise web.HTTPBadRequest(text="Invalid download token.")

    with get_db() as conn:
        row = conn.execute(
            "SELECT filename, filepath, expires_at, delete_after_download FROM downloads WHERE token = ?",
            (token,),
        ).fetchone()

    if not row:
        raise web.HTTPNotFound(text="Download link not found or already deleted.")

    filepath = Path(row["filepath"])
    if row["expires_at"] <= time.time() or not filepath.exists():
        delete_token(token)
        raise web.HTTPGone(text="This download link has expired and the file was deleted.")

    size = filepath.stat().st_size
    safe_name = row["filename"]
    resp = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "application/octet-stream",
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "Content-Length": str(size),
            "Cache-Control": "no-store",
        },
    )
    await resp.prepare(request)

    completed = False
    try:
        with filepath.open("rb") as fh:
            while True:
                chunk = fh.read(256 * 1024)
                if not chunk:
                    break
                await resp.write(chunk)
        await resp.write_eof()
        completed = True
    finally:
        if completed:
            with get_db() as conn:
                conn.execute("UPDATE downloads SET download_count = download_count + 1 WHERE token = ?", (token,))
            if row["delete_after_download"]:
                delete_token(token)
    return resp


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>biem dl — Ephemeral Media Downloader</title>
<style>
  :root { color-scheme: dark; --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#3b82f6; --accent2:#2563eb; --danger:#ef4444; --ok:#10b981; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); min-height:100vh; padding:24px 16px; }
  .wrap { max-width:680px; margin:0 auto; }
  h1 { font-size:24px; margin:0 0 6px; letter-spacing:-0.02em; }
  .sub { color:var(--muted); font-size:14px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:16px; }
  label { display:block; font-size:13px; color:var(--muted); margin:12px 0 6px; }
  input[type=text], input[type=url], input[type=password], select, textarea {
    width:100%; padding:10px 12px; border-radius:8px; border:1px solid var(--border); background:#0f172a; color:var(--text); font-size:14px;
  }
  .row { display:grid; grid-template-columns:1fr 1fr; gap:12px; }
  @media (max-width:540px) { .row { grid-template-columns:1fr; } }
  .btn { width:100%; margin-top:16px; padding:12px; border:none; border-radius:10px; background:var(--accent); color:#fff; font-weight:600; font-size:15px; cursor:pointer; }
  .btn:hover:not(:disabled) { background:var(--accent2); }
  .btn:disabled { opacity:0.55; cursor:not-allowed; }
  .btn-ghost { background:#1f2937; margin-top:8px; }
  .btn-danger { background:var(--danger); margin-top:8px; }
  .chk { display:flex; align-items:center; gap:10px; margin-top:14px; font-size:13px; color:var(--text); cursor:pointer; }
  .chk input { width:16px; height:16px; accent-color:var(--accent); }
  .muted { color:var(--muted); font-size:13px; }
  .err { color:#fca5a5; background:rgba(239,68,68,0.12); border:1px solid rgba(239,68,68,0.35); padding:10px 12px; border-radius:8px; margin-top:12px; font-size:13px; display:none; word-break:break-word; }
  .ok { color:#6ee7b7; background:rgba(16,185,129,0.12); border:1px solid rgba(16,185,129,0.35); padding:10px 12px; border-radius:8px; margin-top:12px; font-size:13px; display:none; }
  .hidden { display:none !important; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }
  .badge-ok { background:rgba(16,185,129,0.18); color:#6ee7b7; }
  .badge-warn { background:rgba(245,158,11,0.18); color:#fcd34d; }
  .qr { display:flex; justify-content:center; margin:14px 0; }
  .item { display:flex; justify-content:space-between; align-items:center; gap:10px; padding:10px 0; border-bottom:1px solid var(--border); font-size:13px; }
  .item:last-child { border-bottom:none; }
  .small-btn { padding:6px 10px; border-radius:6px; border:none; cursor:pointer; font-size:12px; font-weight:600; }
</style>
</head>
<body>
<div class="wrap">
  <h1>biem dl</h1>
  <div class="sub">Ephemeral media downloader &bull; Auto-cleans after download or expiry &bull; <span id="cookieBadge" class="badge badge-warn">Checking cookies...</span></div>

  <div class="card">
    <div id="passWrap" class="hidden">
      <label>Passcode (remembered on this device)</label>
      <input type="password" id="passInput" placeholder="Enter passcode" onchange="savePassAndLoad()" />
    </div>
    <label>Video or Audio URL</label>
    <input type="url" id="urlInput" placeholder="https://www.youtube.com/watch?v=... or TikTok / X / Reddit / SoundCloud" />
    <div class="row">
      <div>
        <label>Format</label>
        <select id="fmtInput">
          <option value="mp4_1080" selected>Best MP4 Video (&le; 1080p)</option>
          <option value="mp4_720">Compact MP4 (&le; 720p)</option>
          <option value="mp3">Audio Only (MP3)</option>
          <option value="m4a">Audio Only (M4A)</option>
        </select>
      </div>
      <div>
        <label>Auto-Delete After</label>
        <select id="ttlInput">
          <option value="15">15 minutes</option>
          <option value="30" selected>30 minutes</option>
          <option value="60">1 hour</option>
          <option value="120">2 hours</option>
        </select>
      </div>
    </div>
    <label class="chk">
      <input type="checkbox" id="oneShotChk" />
      <span><strong>Delete immediately after 1st download</strong> (saves maximum disk space)</span>
    </label>
    <button class="btn" id="dlBtn" onclick="startDownload()">Fetch Media</button>
    <div class="muted" id="dlStatus" style="margin-top:8px;"></div>
    <div class="err" id="dlErr"></div>
  </div>

  <div class="card hidden" id="resultCard">
    <div style="font-weight:700; margin-bottom:4px;" id="resName"></div>
    <div class="muted" id="resMeta"></div>
    <div class="qr"><img id="resQr" width="180" height="180" alt="Download QR" style="background:#fff; padding:8px; border-radius:10px;" /></div>
    <a id="resDlAnchor" href="#" style="text-decoration:none;"><button class="btn" type="button">Download File Now</button></a>
    <label>Share Link</label>
    <input type="text" id="resLink" readonly onclick="this.select()" />
    <button class="btn btn-ghost" onclick="copyLink()">Copy Link</button>
    <button class="btn btn-danger" onclick="deleteCurrent()">Delete File Immediately</button>
    <div class="ok" id="resOk"></div>
  </div>

  <div class="card">
    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
      <strong>Cached Files on biem</strong>
      <div style="display:flex; gap:8px;">
        <button class="small-btn" style="background:#1f2937;color:#e5e7eb;" onclick="loadFiles()">Refresh</button>
        <button class="small-btn" style="background:#ef4444;color:#fff;" onclick="purgeAll()">Purge All</button>
      </div>
    </div>
    <div id="filesList" class="muted" style="margin-top:10px;">Enter passcode (if required) to view cached files.</div>
  </div>

  <div class="card">
    <details>
      <summary style="cursor:pointer; font-weight:600;">YouTube Cookies Store (cookies.txt)</summary>
      <div class="muted" style="margin-top:8px;">
        Shared automatically with Discord <code>biem-bot</code>. Only needed when YouTube flags datacenter IPs (use a secondary/burner browser profile if preferred).
      </div>
      <label>Upload cookies.txt file</label>
      <input type="file" id="cookieFile" accept=".txt,text/plain" />
      <div class="row">
        <button class="btn" style="margin-top:12px;" onclick="uploadCookies()">Save Cookies</button>
        <button class="btn btn-danger" style="margin-top:12px;" onclick="clearCookies()">Clear Cookies</button>
      </div>
      <div class="ok" id="ckOk"></div>
      <div class="err" id="ckErr"></div>
    </details>
  </div>
</div>

<script>
const LS_PASS = "biem_dl_pass_v1";
let currentToken = null;
let needPass = false;

function getPass() { return document.getElementById("passInput").value.trim(); }
function savePassAndLoad() {
  const p = getPass();
  if (p) localStorage.setItem(LS_PASS, p);
  loadFiles();
}

function esc(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function copyLink() { const el = document.getElementById("resLink"); el.select(); navigator.clipboard?.writeText(el.value); }

async function refreshHealth() {
  const r = await fetch("/api/health").catch(() => null);
  if (!r || !r.ok) return;
  const h = await r.json();
  needPass = !!h.password_required;
  if (needPass) {
    document.getElementById("passWrap").classList.remove("hidden");
    const saved = localStorage.getItem(LS_PASS);
    if (saved && !getPass()) document.getElementById("passInput").value = saved;
  }
  const b = document.getElementById("cookieBadge");
  if (h.cookies_configured) { b.textContent = "Cookies loaded"; b.className = "badge badge-ok"; }
  else { b.textContent = "No cookies"; b.className = "badge badge-warn"; }
  loadFiles();
}

async function startDownload() {
  const err = document.getElementById("dlErr");
  const st = document.getElementById("dlStatus");
  const btn = document.getElementById("dlBtn");
  err.style.display = "none";
  const url = document.getElementById("urlInput").value.trim();
  if (!url) { err.textContent = "Paste a URL first."; err.style.display = "block"; return; }

  const p = getPass();
  if (p) localStorage.setItem(LS_PASS, p);
  btn.disabled = true;
  st.textContent = "Downloading & muxing on biem... please wait (can take 5-60s).";

  try {
    const r = await fetch("/api/download", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Passcode": p },
      body: JSON.stringify({
        url,
        format: document.getElementById("fmtInput").value,
        ttl_minutes: Number(document.getElementById("ttlInput").value),
        delete_after_download: document.getElementById("oneShotChk").checked
      })
    });
    const d = await r.json();
    if (!r.ok) { err.textContent = d.error || ("HTTP " + r.status); err.style.display = "block"; st.textContent = ""; return; }
    currentToken = d.token;
    document.getElementById("resultCard").classList.remove("hidden");
    document.getElementById("resName").textContent = d.filename;
    document.getElementById("resMeta").textContent = `${d.size_human} • expires in ${d.ttl_minutes}m${d.delete_after_download ? " • deletes after 1st download" : ""}`;
    document.getElementById("resLink").value = d.download_url;
    document.getElementById("resDlAnchor").href = d.download_url;
    document.getElementById("resQr").src = d.qr_url;
    document.getElementById("resOk").style.display = "none";
    st.textContent = "Ready!";
    loadFiles();
  } catch (e) {
    err.textContent = "Request failed: " + e.message;
    err.style.display = "block";
    st.textContent = "";
  } finally {
    btn.disabled = false;
  }
}

async function deleteByToken(token) {
  const r = await fetch(`/api/delete/${encodeURIComponent(token)}`, {
    method: "POST", headers: { "X-Passcode": getPass() }
  });
  return r.ok;
}

async function deleteCurrent() {
  if (!currentToken) return;
  if (await deleteByToken(currentToken)) {
    const ok = document.getElementById("resOk");
    ok.textContent = "Deleted from biem immediately.";
    ok.style.display = "block";
    currentToken = null;
    loadFiles();
  }
}

async function loadFiles() {
  const el = document.getElementById("filesList");
  const p = getPass();
  if (needPass && !p) { el.textContent = "Enter passcode above to list cached files."; return; }
  const r = await fetch("/api/files", { headers: { "X-Passcode": p } }).catch(() => null);
  if (!r) return;
  if (r.status === 401) { el.textContent = "Passcode required to list cached files."; return; }
  const d = await r.json();
  if (!d.files.length) { el.textContent = "0 files cached (0 MB used)."; return; }
  el.innerHTML = d.files.map(f => {
    const mins = Math.max(1, Math.round((f.expires_at * 1000 - Date.now()) / 60000));
    return `<div class="item">
      <div><a href="${esc(f.download_url)}" style="color:#93c5fd;"><strong>${esc(f.filename)}</strong></a><div class="muted">${esc(f.size_human)} &bull; ~${mins}m left &bull; ${f.download_count} dl</div></div>
      <button class="small-btn" style="background:#ef4444;color:#fff;" onclick="deleteByToken('${esc(f.token)}').then(loadFiles)">Delete</button>
    </div>`;
  }).join("");
}

async function purgeAll() {
  const r = await fetch("/api/purge", { method: "POST", headers: { "X-Passcode": getPass() } });
  if (r.ok) { currentToken = null; loadFiles(); }
}

async function uploadCookies() {
  const ok = document.getElementById("ckOk"), err = document.getElementById("ckErr");
  ok.style.display = "none"; err.style.display = "none";
  const file = document.getElementById("cookieFile").files[0];
  if (!file) { err.textContent = "Pick a cookies.txt file first."; err.style.display = "block"; return; }
  const fd = new FormData();
  fd.append("file", file);
  const r = await fetch("/api/cookies", { method: "POST", headers: { "X-Passcode": getPass() }, body: fd });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { err.textContent = d.error || "Failed to save cookies."; err.style.display = "block"; return; }
  ok.textContent = `Saved cookies.txt (${d.size_bytes} bytes).`; ok.style.display = "block";
  refreshHealth();
}

async function clearCookies() {
  const ok = document.getElementById("ckOk"), err = document.getElementById("ckErr");
  ok.style.display = "none"; err.style.display = "none";
  const r = await fetch("/api/cookies", { method: "DELETE", headers: { "X-Passcode": getPass() } });
  if (!r.ok) { err.textContent = "Invalid passcode or delete failed."; err.style.display = "block"; return; }
  ok.textContent = "Cleared cookies.txt."; ok.style.display = "block";
  refreshHealth();
}

refreshHealth();
</script>
</body>
</html>
"""


async def handle_page(_request: web.Request) -> web.Response:
    return web.Response(text=HTML_PAGE, content_type="text/html")


async def reaper_task(_app: web.Application) -> None:
    while True:
        await asyncio.sleep(30)
        with contextlib.suppress(Exception):
            cleanup_storage()


async def on_startup(app: web.Application) -> None:
    app["reaper"] = asyncio.create_task(reaper_task(app))


async def on_cleanup(app: web.Application) -> None:
    app["reaper"].cancel()
    await asyncio.gather(app["reaper"], return_exceptions=True)


def create_app() -> web.Application:
    init_db()
    app = web.Application(client_max_size=4 * 1024 * 1024)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_get("/", handle_page)
    app.router.add_get("/api/health", api_health)
    app.router.add_get("/api/cookies", api_cookies_get)
    app.router.add_post("/api/cookies", api_cookies_post)
    app.router.add_delete("/api/cookies", api_cookies_delete)
    app.router.add_post("/api/download", api_download_create)
    app.router.add_get("/api/files", api_files)
    app.router.add_post("/api/delete/{token}", api_delete)
    app.router.add_post("/api/purge", api_purge)
    app.router.add_get("/api/qr/{token}", api_qr)
    app.router.add_get("/f/{token}", handle_file_download)
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host=HTTP_BIND, port=HTTP_PORT)
