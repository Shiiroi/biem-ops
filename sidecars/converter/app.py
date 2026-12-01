#!/usr/bin/env python3
"""
biem-converter: Ultra-slim, hardened file converter (Images + SVG, Audio, Video, PDF) for Tailscale Funnel.
Zero LibreOffice/Calibre/XeTeX bloat. Streams uploads in 64 KB chunks, runs 1 conversion at a time,
wipes inputs immediately after conversion, and auto-deletes outputs via 30s TTL reaper.
"""

from __future__ import annotations

import asyncio
import hmac
import os
import re
import secrets
import shutil
import sqlite3
import time
import zipfile
from collections import defaultdict, deque
from pathlib import Path

from aiohttp import web

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
OUT_DIR = DATA_DIR / "outputs"
TMP_DIR = DATA_DIR / "tmp"
DB_PATH = DATA_DIR / "convert.db"

HTTP_BIND = os.environ.get("HTTP_BIND", "127.0.0.1")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "3000"))

MAX_FILE_MB = int(os.environ.get("MAX_FILE_MB", "200"))
MAX_TOTAL_MB = int(os.environ.get("MAX_TOTAL_MB", "2048"))
MIN_FREE_DISK_GB = float(os.environ.get("MIN_FREE_DISK_GB", "6"))
OUTPUT_TTL_MINUTES = int(os.environ.get("OUTPUT_TTL_MINUTES", "30"))
CMD_TIMEOUT_SECONDS = int(os.environ.get("CMD_TIMEOUT_SECONDS", "180"))
CONVERT_PASSWORD = os.environ.get("CONVERT_PASSWORD", "").strip()

CONVERT_SEMAPHORE = asyncio.Semaphore(1)
CONVERT_HITS: dict[str, deque[float]] = defaultdict(deque)

IMAGE_EXTS = {
    "png", "jpg", "jpeg", "webp", "avif", "heic", "heif", "gif", "bmp", "tif", "tiff", "ico", "svg",
}
AUDIO_EXTS = {"mp3", "wav", "m4a", "flac", "ogg", "opus", "aac", "wma"}
VIDEO_EXTS = {"mp4", "mov", "webm", "mkv", "avi", "m4v"}

IMAGE_TARGETS = {"png", "jpg", "webp", "avif", "gif", "bmp", "tiff", "ico", "pdf", "svg"}
AUDIO_TARGETS = {"mp3", "wav", "m4a", "flac", "ogg", "opus", "aac"}
VIDEO_TARGETS = {"mp4", "webm", "gif", "mp3", "wav", "m4a"}
PDF_TARGETS = {"png-zip", "jpg-zip", "compressed-pdf", "txt"}

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def fmt_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{val:.1f} GB"


def sanitize_stem(name: str) -> str:
    base = os.path.basename(name or "converted")
    stem = os.path.splitext(base)[0]
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-")
    return clean[:100] or "converted"


def client_ip(request: web.Request) -> str:
    xff = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return xff or request.remote or "unknown"


def check_rate_limit(key: str, limit: int = 15, window_sec: int = 3600) -> bool:
    now = time.time()
    q = CONVERT_HITS[key]
    while q and now - q[0] > window_sec:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


# ---------------------------------------------------------------------------
# Database & Reaper
# ---------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS outputs (
                token TEXT PRIMARY KEY,
                filepath TEXT NOT NULL,
                filename TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )
            """
        )


def safe_unlink(path: Path, base_dir: Path) -> None:
    try:
        resolved = path.resolve()
        base = base_dir.resolve()
        if os.path.commonpath([str(base), str(resolved)]) != str(base):
            return
        if resolved.exists():
            if resolved.is_dir():
                shutil.rmtree(resolved, ignore_errors=True)
            else:
                resolved.unlink()
    except Exception as exc:
        print(f"[warn] cleanup failed for {path}: {exc}", flush=True)


def delete_output(token: str) -> None:
    with get_db() as conn:
        row = conn.execute("SELECT filepath FROM outputs WHERE token = ?", (token,)).fetchone()
        if row:
            safe_unlink(Path(row["filepath"]), OUT_DIR)
            conn.execute("DELETE FROM outputs WHERE token = ?", (token,))


def reap_expired() -> int:
    now = time.time()
    removed = 0
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    kept: set[str] = set()

    with get_db() as conn:
        rows = conn.execute(
            "SELECT token, filepath, size_bytes, created_at, expires_at FROM outputs ORDER BY created_at ASC"
        ).fetchall()
        kept_rows: list[sqlite3.Row] = []
        for r in rows:
            p = Path(r["filepath"])
            if now >= r["expires_at"] or not p.exists():
                safe_unlink(p, OUT_DIR)
                conn.execute("DELETE FROM outputs WHERE token = ?", (r["token"],))
                removed += 1
            else:
                kept.add(str(p.resolve()))
                kept_rows.append(r)

        max_bytes = MAX_TOTAL_MB * 1024 * 1024
        total = sum(r["size_bytes"] for r in kept_rows)
        for r in kept_rows:
            if total <= max_bytes:
                break
            safe_unlink(Path(r["filepath"]), OUT_DIR)
            conn.execute("DELETE FROM outputs WHERE token = ?", (r["token"],))
            kept.discard(str(Path(r["filepath"]).resolve()))
            total -= r["size_bytes"]
            removed += 1

    for entry in OUT_DIR.iterdir():
        if str(entry.resolve()) not in kept and (now - entry.stat().st_mtime > 300):
            safe_unlink(entry, OUT_DIR)
            removed += 1
    for entry in TMP_DIR.iterdir():
        if now - entry.stat().st_mtime > 300:
            safe_unlink(entry, TMP_DIR)
            removed += 1

    if removed:
        print(f"[reaper] cleaned {removed} item(s)", flush=True)
    return removed


async def reaper_task(_app: web.Application) -> None:
    reap_expired()
    try:
        while True:
            await asyncio.sleep(30)
            reap_expired()
    except asyncio.CancelledError:
        pass


# ---------------------------------------------------------------------------
# Subprocess Runner & Conversion Engines
# ---------------------------------------------------------------------------
async def run_cmd(args: list[str], *, timeout: int = CMD_TIMEOUT_SECONDS) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, "", f"Conversion timed out after {timeout}s"
    return proc.returncode or 0, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def convert_file(
    src_path: Path,
    src_ext: str,
    target: str,
    out_stem: str,
    *,
    quality: int = 85,
) -> tuple[Path, str]:
    token = secrets.token_urlsafe(24)
    work_dir = TMP_DIR / f"job_{token}"
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        if src_ext in IMAGE_EXTS and target in IMAGE_TARGETS:
            out_name = f"{out_stem}.{target}"
            out_path = OUT_DIR / f"{token}_{out_name}"

            # 1) SVG -> Raster or PDF via ImageMagick's built-in RSVG delegate (transparent-safe, crisp 192 DPI)
            if src_ext == "svg":
                if target in {"jpg", "bmp"}:
                    cmd = ["magick", "-density", "192", "-background", "white", str(src_path), "-flatten"]
                else:
                    cmd = ["magick", "-density", "192", "-background", "none", str(src_path)]
                if target in {"jpg", "webp", "avif"}:
                    cmd += ["-quality", str(max(10, min(quality, 100)))]
                if target == "ico":
                    cmd += ["-define", "icon:auto-resize=256,128,64,32,16"]
                cmd.append(str(out_path))
                code, _, err = await run_cmd(cmd)
                if code != 0 or not out_path.exists():
                    raise RuntimeError(err.strip()[-400:] or "SVG conversion failed")
                return out_path, out_name
            src_for_magick = src_path

            # 2) Raster Image -> true Vector SVG via potrace
            if target == "svg":
                pbm_path = work_dir / "trace.pbm"
                code, _, err = await run_cmd([
                    "magick", str(src_for_magick), "-auto-orient",
                    "-background", "white", "-alpha", "remove", "-alpha", "off",
                    "-colorspace", "Gray", "-threshold", "55%", str(pbm_path),
                ])
                if code != 0 or not pbm_path.exists():
                    raise RuntimeError(err.strip()[-400:] or "SVG pre-trace failed")
                code, _, err = await run_cmd(["potrace", "-s", "--tight", "-o", str(out_path), str(pbm_path)])
                if code != 0 or not out_path.exists():
                    raise RuntimeError(err.strip()[-400:] or "potrace vectorization failed")
                return out_path, out_name

            # 3) Raster / Rendered SVG -> target image or PDF via ImageMagick
            cmd = ["magick", str(src_for_magick), "-auto-orient"]
            if target in {"jpg", "bmp"}:
                cmd += ["-background", "white", "-alpha", "remove", "-alpha", "off"]
            if target in {"jpg", "webp", "avif"}:
                cmd += ["-quality", str(max(10, min(quality, 100)))]
            if target == "ico":
                cmd += ["-define", "icon:auto-resize=256,128,64,32,16"]
            cmd.append(str(out_path))
            code, _, err = await run_cmd(cmd)
            if code != 0 or not out_path.exists():
                raise RuntimeError(err.strip()[-400:] or "ImageMagick conversion failed")
            return out_path, out_name

        if (src_ext in AUDIO_EXTS or src_ext in VIDEO_EXTS) and target in AUDIO_TARGETS:
            out_name = f"{out_stem}.{target}"
            out_path = OUT_DIR / f"{token}_{out_name}"
            cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", str(src_path), "-vn"]
            if target == "mp3":
                cmd += ["-c:a", "libmp3lame", "-q:a", "2"]
            elif target in {"m4a", "aac"}:
                cmd += ["-c:a", "aac", "-b:a", "192k"]
            elif target == "opus":
                cmd += ["-c:a", "libopus", "-b:a", "128k"]
            elif target == "ogg":
                cmd += ["-c:a", "libvorbis", "-q:a", "5"]
            cmd.append(str(out_path))
            code, _, err = await run_cmd(cmd)
            if code != 0 or not out_path.exists():
                raise RuntimeError(err.strip()[-400:] or "FFmpeg audio conversion failed")
            return out_path, out_name

        if src_ext in VIDEO_EXTS and target in VIDEO_TARGETS:
            out_name = f"{out_stem}.{target}"
            out_path = OUT_DIR / f"{token}_{out_name}"
            if target == "mp4":
                cmd = [
                    "ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", str(src_path),
                    "-c:v", "libx264", "-preset", "veryfast", "-crf", "24",
                    "-pix_fmt", "yuv420p", "-movflags", "+faststart",
                    "-c:a", "aac", "-b:a", "128k", str(out_path),
                ]
            elif target == "webm":
                cmd = [
                    "ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", str(src_path),
                    "-c:v", "libvpx", "-crf", "30", "-b:v", "1M",
                    "-c:a", "libvorbis", str(out_path),
                ]
            elif target == "gif":
                cmd = [
                    "ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", str(src_path),
                    "-vf", "fps=12,scale=min(640\\,iw):-1:flags=lanczos,split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse",
                    str(out_path),
                ]
            else:
                raise ValueError(f"Unsupported video target: {target}")
            code, _, err = await run_cmd(cmd)
            if code != 0 or not out_path.exists():
                raise RuntimeError(err.strip()[-400:] or "FFmpeg video conversion failed")
            return out_path, out_name

        if src_ext == "pdf" and target in PDF_TARGETS:
            if target == "compressed-pdf":
                out_name = f"{out_stem}_compressed.pdf"
                out_path = OUT_DIR / f"{token}_{out_name}"
                cmd = [
                    "gs", "-sDEVICE=pdfwrite", "-dCompatibilityLevel=1.4",
                    "-dPDFSETTINGS=/ebook", "-dNOPAUSE", "-dQUIET", "-dBATCH",
                    f"-sOutputFile={out_path}", str(src_path),
                ]
                code, _, err = await run_cmd(cmd)
                if code != 0 or not out_path.exists():
                    raise RuntimeError(err.strip()[-400:] or "Ghostscript compress failed")
                return out_path, out_name

            if target == "txt":
                out_name = f"{out_stem}.txt"
                out_path = OUT_DIR / f"{token}_{out_name}"
                cmd = ["pdftotext", "-layout", str(src_path), str(out_path)]
                code, _, err = await run_cmd(cmd)
                if code != 0 or not out_path.exists():
                    raise RuntimeError(err.strip()[-400:] or "pdftotext failed")
                return out_path, out_name

            if target in {"png-zip", "jpg-zip"}:
                fmt_flag = "-png" if target == "png-zip" else "-jpeg"
                ext = "png" if target == "png-zip" else "jpg"
                prefix = work_dir / "page"
                cmd = ["pdftoppm", fmt_flag, "-r", "150", str(src_path), str(prefix)]
                code, _, err = await run_cmd(cmd)
                pages = sorted(work_dir.glob(f"page-*.{ext}"))
                if code != 0 or not pages:
                    raise RuntimeError(err.strip()[-400:] or "PDF page render failed")
                out_name = f"{out_stem}_pages.zip"
                out_path = OUT_DIR / f"{token}_{out_name}"
                with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for p in pages:
                        zf.write(p, arcname=p.name)
                return out_path, out_name

        raise ValueError(f"Unsupported conversion: .{src_ext} -> {target}")
    finally:
        safe_unlink(work_dir, TMP_DIR)


# ---------------------------------------------------------------------------
# API Endpoints
# ---------------------------------------------------------------------------
async def api_health(_request: web.Request) -> web.Response:
    reap_expired()
    disk = shutil.disk_usage(DATA_DIR)
    with get_db() as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM outputs").fetchone()[0]
    return web.json_response(
        {
            "ok": True,
            "service": "biem-converter",
            "password_required": bool(CONVERT_PASSWORD),
            "max_file_mb": MAX_FILE_MB,
            "output_ttl_minutes": OUTPUT_TTL_MINUTES,
            "active_outputs": cnt,
            "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        }
    )


async def api_convert(request: web.Request) -> web.Response:
    ip = client_ip(request)
    if not check_rate_limit(ip, limit=15, window_sec=3600):
        return web.json_response({"error": "Rate limit exceeded (15 conversions/hour)."}, status=429)

    reap_expired()
    disk = shutil.disk_usage(DATA_DIR)
    if disk.free / (1024 ** 3) < MIN_FREE_DISK_GB:
        return web.json_response({"error": "Server disk space is low."}, status=507)

    reader = await request.multipart()
    target = ""
    quality = 85
    password = ""
    src_tmp = TMP_DIR / f"src_{secrets.token_urlsafe(16)}"
    orig_name = ""
    written = 0
    max_bytes = MAX_FILE_MB * 1024 * 1024

    try:
        while True:
            part = await reader.next()
            if part is None:
                break
            name = part.name or ""
            if name == "target":
                target = (await part.text()).strip().lower()
            elif name == "quality":
                raw = (await part.text()).strip()
                if raw.isdigit():
                    quality = max(10, min(int(raw), 100))
            elif name == "password":
                password = (await part.text()).strip()
            elif name == "file":
                orig_name = part.filename or "upload.bin"
                src_ext = os.path.splitext(orig_name)[1].lstrip(".").lower()
                if src_ext:
                    src_tmp = src_tmp.with_suffix(f".{re.sub(r'[^a-z0-9]', '', src_ext)[:10]}")
                with open(src_tmp, "wb") as out:
                    while True:
                        chunk = await part.read_chunk(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_bytes:
                            raise web.HTTPRequestEntityTooLarge(max_size=max_bytes, actual_size=written)
                        out.write(chunk)

        if CONVERT_PASSWORD and not hmac.compare_digest(password, CONVERT_PASSWORD):
            return web.json_response({"error": "Invalid converter passcode."}, status=401)

        if not orig_name or written == 0 or not src_tmp.exists():
            return web.json_response({"error": "No file uploaded."}, status=400)

        src_ext = src_tmp.suffix.lstrip(".").lower()
        stem = sanitize_stem(orig_name)

        async with CONVERT_SEMAPHORE:
            out_path, out_name = await convert_file(src_tmp, src_ext, target, stem, quality=quality)

        token = out_path.name.split("_", 1)[0]
        size_bytes = out_path.stat().st_size
        now = time.time()
        expires_at = now + OUTPUT_TTL_MINUTES * 60

        with get_db() as conn:
            conn.execute(
                "INSERT INTO outputs (token, filepath, filename, size_bytes, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                (token, str(out_path.resolve()), out_name, size_bytes, now, expires_at),
            )
        reap_expired()

        return web.json_response(
            {
                "token": token,
                "filename": out_name,
                "size_bytes": size_bytes,
                "size_human": fmt_bytes(size_bytes),
                "download_url": f"/api/download/{token}",
                "expires_at": int(expires_at),
                "ttl_minutes": OUTPUT_TTL_MINUTES,
            }
        )
    except web.HTTPException:
        raise
    except Exception as exc:
        return web.json_response({"error": str(exc)}, status=400)
    finally:
        safe_unlink(src_tmp, TMP_DIR)


async def api_download(request: web.Request) -> web.StreamResponse:
    token = request.match_info.get("token", "").strip()
    if not TOKEN_RE.fullmatch(token):
        raise web.HTTPBadRequest(text="Invalid token.")
    with get_db() as conn:
        row = conn.execute(
            "SELECT filepath, filename, expires_at FROM outputs WHERE token = ?", (token,)
        ).fetchone()
    if not row:
        raise web.HTTPGone(text="File expired or not found.")
    fp = Path(row["filepath"]).resolve()
    if time.time() >= row["expires_at"] or not fp.exists():
        delete_output(token)
        raise web.HTTPGone(text="Converted file expired and was deleted.")
    if os.path.commonpath([str(OUT_DIR.resolve()), str(fp)]) != str(OUT_DIR.resolve()):
        raise web.HTTPForbidden(text="Forbidden.")
    return web.FileResponse(
        path=fp,
        headers={
            "Content-Disposition": f'attachment; filename="{row["filename"]}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "sandbox",
        },
    )


# ---------------------------------------------------------------------------
# Clean Single-Page Dark UI
# ---------------------------------------------------------------------------
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>biem converter — Fast Slim Converter</title>
<style>
  :root { --bg:#0b0f17; --card:#131926; --border:#232d42; --text:#f1f5f9; --muted:#94a3b8; --accent:#8b5cf6; --green:#22c55e; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); min-height:100vh; display:flex; justify-content:center; padding:24px 14px; }
  .wrap { width:100%; max-width:560px; }
  .hdr { display:flex; justify-content:space-between; align-items:center; margin-bottom:18px; }
  .hdr h1 { font-size:22px; margin:0; }
  .pill { font-size:12px; color:var(--muted); background:#182032; border:1px solid var(--border); padding:4px 10px; border-radius:999px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:16px; }
  .dz { border:2px dashed #334155; border-radius:12px; padding:28px 16px; text-align:center; cursor:pointer; margin-bottom:14px; }
  .dz:hover, .dz.drag { border-color:var(--accent); background:#1b1635; }
  label { display:block; font-size:12px; color:var(--muted); margin:10px 0 6px; }
  .targets { display:flex; flex-wrap:wrap; gap:8px; margin-top:6px; }
  .chip { padding:8px 13px; border-radius:9px; border:1px solid var(--border); background:#0d1320; color:var(--muted); font-weight:600; font-size:13px; cursor:pointer; }
  .chip.active { background:var(--accent); color:#fff; border-color:var(--accent); }
  input { width:100%; padding:10px 12px; border-radius:9px; border:1px solid var(--border); background:#0d1320; color:var(--text); font-size:14px; }
  .btn { width:100%; margin-top:16px; padding:12px; border:none; border-radius:10px; background:var(--accent); color:#fff; font-weight:700; font-size:15px; cursor:pointer; }
  .btn:disabled { opacity:0.5; cursor:not-allowed; }
  .btn-green { background:var(--green); color:#052e16; display:block; text-align:center; text-decoration:none; }
  .muted { color:var(--muted); font-size:13px; }
  .note { color:#cbd5e1; font-size:12px; margin-top:8px; }
  .err { color:#fca5a5; background:#3b1219; border:1px solid #7f1d1d; padding:10px 12px; border-radius:9px; margin-top:12px; font-size:13px; display:none; }
  .prog { display:none; margin-top:12px; background:#0d1320; border:1px solid var(--border); height:10px; border-radius:8px; overflow:hidden; }
  .prog-bar { height:100%; width:0%; background:var(--green); transition:width 0.1s; }
  .hidden { display:none; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <h1>biem converter</h1>
    <span class="pill">Images &amp; SVG • Audio • Video • PDF</span>
  </div>
  <div class="card">
    <div class="dz" id="dz" onclick="document.getElementById('fi').click()">
      <div id="dzText"><strong>Drop a file or click to pick</strong><div class="muted" style="margin-top:4px;">HEIC/PNG/JPG/WebP/AVIF/SVG • MP3/WAV/M4A/FLAC • MP4/MOV/GIF • PDF (max 200 MB)</div></div>
      <input type="file" id="fi" class="hidden" />
    </div>

    <div id="opts" class="hidden">
      <label>Convert To</label>
      <div class="targets" id="targets"></div>
      <div class="note hidden" id="svgNote">Note: Image → SVG uses vector tracing (best for logos, icons, and line art; monochrome trace).</div>
      <div id="qWrap" class="hidden" style="margin-top:12px;">
        <label>Image Quality: <span id="qVal">85</span>%</label>
        <input type="range" id="quality" min="20" max="100" value="85" oninput="document.getElementById('qVal').textContent=this.value" />
      </div>
    </div>

    <div class="hidden" id="pwWrap">
      <label>Passcode (required — remembered on this device)</label>
      <input type="password" id="pw" placeholder="Enter converter passcode" />
    </div>

    <button class="btn" id="goBtn" onclick="doConvert()" disabled>Convert File</button>
    <div class="prog" id="prog"><div class="prog-bar" id="progBar"></div></div>
    <div class="muted" id="status" style="margin-top:8px;"></div>
    <div class="err" id="err"></div>
  </div>

  <div class="card hidden" id="outCard">
    <div style="font-weight:700; font-size:16px;" id="outName"></div>
    <div class="muted" id="outMeta" style="margin-top:4px;"></div>
    <a class="btn btn-green" id="outLink" href="#">Download Converted File</a>
  </div>
</div>

<script>
const MAP = {
  image: ["png","jpg","webp","avif","gif","ico","svg","pdf"],
  audio: ["mp3","wav","m4a","flac","ogg","opus","aac"],
  video: ["mp4","webm","gif","mp3","wav","m4a"],
  pdf:   ["compressed-pdf","png-zip","jpg-zip","txt"]
};
const EXTS = {
  image: new Set(["png","jpg","jpeg","webp","avif","heic","heif","gif","bmp","tif","tiff","ico","svg"]),
  audio: new Set(["mp3","wav","m4a","flac","ogg","opus","aac","wma"]),
  video: new Set(["mp4","mov","webm","mkv","avi","m4v"]),
  pdf:   new Set(["pdf"])
};
const LS_PASS = "biem_converter_pass_v1";
let file = null, target = "", kind = "";

fetch("/api/health").then(r => r.json()).then(h => {
  if (h.password_required) {
    document.getElementById("pwWrap").classList.remove("hidden");
    const saved = localStorage.getItem(LS_PASS);
    if (saved) document.getElementById("pw").value = saved;
  }
}).catch(() => {});

const dz = document.getElementById("dz"), fi = document.getElementById("fi");
fi.addEventListener("change", () => pick(fi.files[0]));
dz.addEventListener("dragover", e => { e.preventDefault(); dz.classList.add("drag"); });
dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
dz.addEventListener("drop", e => { e.preventDefault(); dz.classList.remove("drag"); pick(e.dataTransfer.files[0]); });

function esc(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function pick(f) {
  if (!f) return;
  file = f;
  document.getElementById("err").style.display = "none";
  document.getElementById("outCard").classList.add("hidden");
  const ext = (f.name.split(".").pop() || "").toLowerCase();
  kind = Object.keys(EXTS).find(k => EXTS[k].has(ext)) || "";
  document.getElementById("dzText").innerHTML = `<strong>${esc(f.name)}</strong><div class="muted">${(f.size/1048576).toFixed(2)} MB</div>`;
  const list = (MAP[kind] || []).filter(t => t !== ext);
  const tEl = document.getElementById("targets");
  if (!list.length) {
    document.getElementById("opts").classList.add("hidden");
    document.getElementById("goBtn").disabled = true;
    document.getElementById("err").textContent = "Unsupported file type (." + ext + ").";
    document.getElementById("err").style.display = "block";
    return;
  }
  target = list[0];
  document.getElementById("opts").classList.remove("hidden");
  document.getElementById("qWrap").classList.toggle("hidden", kind !== "image");
  tEl.innerHTML = list.map((t, i) => `<button type="button" class="chip ${i===0?'active':''}" onclick="setTarget('${t}',this)">${t.toUpperCase()}</button>`).join("");
  document.getElementById("svgNote").classList.toggle("hidden", target !== "svg");
  document.getElementById("goBtn").disabled = false;
}

window.setTarget = (t, el) => {
  target = t;
  document.querySelectorAll(".chip").forEach(c => c.classList.remove("active"));
  el.classList.add("active");
  document.getElementById("svgNote").classList.toggle("hidden", target !== "svg");
};

window.doConvert = () => {
  if (!file || !target) return;
  const err = document.getElementById("err"); err.style.display = "none";
  const btn = document.getElementById("goBtn"); btn.disabled = true;
  const pw = document.getElementById("prog"), pb = document.getElementById("progBar"), st = document.getElementById("status");
  pw.style.display = "block"; pb.style.width = "0%"; st.textContent = "Uploading...";

  const fd = new FormData();
  fd.append("target", target);
  fd.append("quality", document.getElementById("quality").value);
  fd.append("password", document.getElementById("pw").value);
  fd.append("file", file);

  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/convert");
  xhr.upload.onprogress = e => {
    if (e.lengthComputable) {
      const pct = Math.round((e.loaded / e.total) * 100);
      pb.style.width = pct + "%";
      st.textContent = pct < 100 ? `Uploading... ${pct}%` : "Converting on biem...";
    }
  };
  xhr.onload = () => {
    btn.disabled = false;
    try {
      const d = JSON.parse(xhr.responseText);
      if (xhr.status >= 400) { err.textContent = d.error || ("HTTP " + xhr.status); err.style.display = "block"; st.textContent = ""; return; }
      const pwVal = document.getElementById("pw").value.trim();
      if (pwVal) localStorage.setItem(LS_PASS, pwVal);
      st.textContent = "Done!";
      document.getElementById("outName").textContent = d.filename;
      document.getElementById("outMeta").textContent = `${d.size_human} • Auto-deletes in ${d.ttl_minutes}m`;
      document.getElementById("outLink").href = d.download_url;
      document.getElementById("outCard").classList.remove("hidden");
    } catch { err.textContent = "Conversion failed (HTTP " + xhr.status + ")"; err.style.display = "block"; }
  };
  xhr.onerror = () => { btn.disabled = false; err.textContent = "Network error."; err.style.display = "block"; };
  xhr.send(fd);
};
</script>
</body>
</html>
"""


async def handle_index(_request: web.Request) -> web.Response:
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
    app.router.add_get("/", handle_index)
    app.router.add_get("/api/health", api_health)
    app.router.add_post("/api/convert", api_convert)
    app.router.add_get("/api/download/{token}", api_download)
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host=HTTP_BIND, port=HTTP_PORT)
