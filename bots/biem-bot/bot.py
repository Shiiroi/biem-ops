#!/usr/bin/env python3
"""
biem-bot: Lightweight, hardened 24/7 personal bot + ephemeral Tailscale file server + page watcher.
Runs in webhook/headless mode if DISCORD_BOT_TOKEN is unset, or full Discord slash-command mode once set.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web
from bs4 import BeautifulSoup
import discord
from discord import app_commands

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BASE_DIR = Path("/home/ubuntu/biem-bot")
CONFIG_DIR = Path.home() / ".config" / "biem-bot"
DOWNLOAD_DIR = BASE_DIR / "downloads"
DB_PATH = BASE_DIR / "state.db"
JOBS_PATH = CONFIG_DIR / "jobs.json"
YTDLP_BIN = str(BASE_DIR / "venv" / "bin" / "yt-dlp")

DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
DISCORD_BOT_TOKEN = os.environ.get("DISCORD_BOT_TOKEN", "").strip()
ALLOWED_USER_IDS = {
    int(x.strip())
    for x in os.environ.get("ALLOWED_USER_IDS", "").split(",")
    if x.strip().isdigit()
}

HTTP_BIND = os.environ.get("HTTP_BIND", "127.0.0.1")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8787"))
DOWNLOAD_BASE_URL = os.environ.get(
    "DOWNLOAD_BASE_URL", "https://biem.dragonfish-zebra.ts.net:8443"
).rstrip("/")
BIEM_DL_URL = os.environ.get("BIEM_DL_URL", "").strip().rstrip("/")
BIEM_DL_PASSWORD = os.environ.get("BIEM_DL_PASSWORD", "").strip()

DOWNLOAD_TTL_MINUTES = int(os.environ.get("DOWNLOAD_TTL_MINUTES", "30"))
MAX_DOWNLOAD_MB = int(os.environ.get("MAX_DOWNLOAD_MB", "500"))
MAX_STORAGE_MB = int(os.environ.get("MAX_STORAGE_MB", "2048"))
MIN_FREE_DISK_GB = float(os.environ.get("MIN_FREE_DISK_GB", "5"))
YTDLP_TIMEOUT_SECONDS = int(os.environ.get("YTDLP_TIMEOUT_SECONDS", "180"))
WATCH_INTERVAL_SECONDS = int(os.environ.get("WATCH_INTERVAL_SECONDS", "600"))
GITHUB_DEFAULT_REPO = os.environ.get("GITHUB_DEFAULT_REPO", "Shiiroi/mapaph")
DISCORD_DIRECT_UPLOAD_MAX = int(9.5 * 1024 * 1024)  # 9.5 MB safe under 10 MB free cap
MAX_WATCH_BODY_BYTES = 2 * 1024 * 1024  # 2 MB cap per fetched page

VERCEL_TOKEN = os.environ.get("VERCEL_TOKEN", "").strip()
VERCEL_PROJECT_ID = os.environ.get("VERCEL_PROJECT_ID", "").strip()
VERCEL_LENS_PROJECT_ID = os.environ.get("VERCEL_LENS_PROJECT_ID", "").strip()
VERCEL_TEAM_ID = os.environ.get("VERCEL_TEAM_ID", "").strip()

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")  # Tailscale / RFC 6598

DOWNLOAD_SEMAPHORE = asyncio.Semaphore(1)


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"[{ts}] {msg}", flush=True)


def fmt_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{val:.1f} GB"


def sanitize_filename(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return clean[:120] or "download.bin"


# ---------------------------------------------------------------------------
# Database (SQLite WAL mode — safe for concurrent bot + CLI access)
# ---------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS downloads (
                token TEXT PRIMARY KEY,
                filepath TEXT NOT NULL,
                filename TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                download_count INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS watchers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                keyword TEXT NOT NULL DEFAULT "",
                last_hash TEXT NOT NULL DEFAULT "",
                last_matched INTEGER NOT NULL DEFAULT -1,
                last_checked REAL NOT NULL DEFAULT 0,
                last_error TEXT NOT NULL DEFAULT ""
            )
            """
        )


def load_jobs() -> dict[str, dict[str, Any]]:
    if not JOBS_PATH.exists():
        return {}
    try:
        with open(JOBS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        log(f"WARN: failed to load {JOBS_PATH}: {exc}")
        return {}


# ---------------------------------------------------------------------------
# Security: Strict Public URL Validation (Anti-SSRF)
# ---------------------------------------------------------------------------
def _is_blocked_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if ip.version == 4 and ip in CGNAT_NET:
        return True
    return False


async def validate_public_url(url: str) -> str:
    url = url.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must start with http:// or https:// with a valid hostname.")

    host = parsed.hostname
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(
            host, parsed.port or (443 if parsed.scheme == "https" else 80)
        )
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname `{host}`: {exc}") from exc

    if not infos:
        raise ValueError(f"No DNS records for `{host}`.")

    for info in infos:
        ip_str = info[4][0]
        if _is_blocked_ip(ip_str):
            raise ValueError(f"Blocked private/internal target IP ({ip_str}).")

    return url


# ---------------------------------------------------------------------------
# Outbound Discord Webhook
# ---------------------------------------------------------------------------
async def send_webhook(content: str, *, embed: dict[str, Any] | None = None) -> bool:
    if not DISCORD_WEBHOOK_URL:
        log("WARN: DISCORD_WEBHOOK_URL unset; skipping webhook send.")
        return False
    payload: dict[str, Any] = {"username": "biem BOT"}
    if content:
        payload["content"] = content[:1950]
    if embed:
        payload["embeds"] = [embed]
    try:
        timeout = aiohttp.ClientTimeout(total=15)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(DISCORD_WEBHOOK_URL, json=payload) as resp:
                if resp.status >= 400:
                    body = await resp.text()
                    log(f"WARN: webhook HTTP {resp.status}: {body[:200]}")
                    return False
                return True
    except Exception as exc:
        log(f"WARN: webhook error: {exc}")
        return False


# ---------------------------------------------------------------------------
# Safe File Deletion & Auto-Cleanup Reaper
# ---------------------------------------------------------------------------
def _safe_unlink(path: Path) -> None:
    try:
        resolved = path.resolve()
        base = DOWNLOAD_DIR.resolve()
        if os.path.commonpath([str(base), str(resolved)]) != str(base):
            log(f"SECURITY: refused to unlink path outside DOWNLOAD_DIR: {resolved}")
            return
        if resolved.exists() and resolved.is_file():
            resolved.unlink()
    except Exception as exc:
        log(f"WARN: failed to unlink {path}: {exc}")


def cleanup_downloads(*, force_all: bool = False) -> tuple[int, int]:
    """Reaps expired, orphaned, or over-quota files. Returns (files_removed, bytes_freed)."""
    now = time.time()
    removed = 0
    freed = 0
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)

    with get_db() as conn:
        rows = conn.execute(
            "SELECT token, filepath, size_bytes, created_at, expires_at FROM downloads ORDER BY created_at ASC"
        ).fetchall()

        kept_paths: set[str] = set()
        kept_rows: list[sqlite3.Row] = []

        for row in rows:
            p = Path(row["filepath"])
            expired = force_all or (now >= row["expires_at"]) or (not p.exists())
            if expired:
                size = p.stat().st_size if p.exists() else row["size_bytes"]
                _safe_unlink(p)
                conn.execute("DELETE FROM downloads WHERE token = ?", (row["token"],))
                removed += 1
                freed += size
            else:
                kept_paths.add(str(p.resolve()))
                kept_rows.append(row)

        # Enforce total storage quota (evict oldest first)
        max_bytes = MAX_STORAGE_MB * 1024 * 1024
        total_bytes = sum(r["size_bytes"] for r in kept_rows)
        for row in kept_rows:
            if total_bytes <= max_bytes:
                break
            p = Path(row["filepath"])
            size = p.stat().st_size if p.exists() else row["size_bytes"]
            _safe_unlink(p)
            conn.execute("DELETE FROM downloads WHERE token = ?", (row["token"],))
            kept_paths.discard(str(p.resolve()))
            total_bytes -= row["size_bytes"]
            removed += 1
            freed += size

    # Sweep orphaned files not tracked in SQLite (e.g. crashed yt-dlp .part files)
    for entry in DOWNLOAD_DIR.iterdir():
        if not entry.is_file():
            continue
        res = str(entry.resolve())
        if res in kept_paths:
            continue
        age_sec = now - entry.stat().st_mtime
        if force_all or age_sec > 600:  # >10 min old orphan
            size = entry.stat().st_size
            _safe_unlink(entry)
            removed += 1
            freed += size

    if removed > 0:
        log(f"Reaper cleaned {removed} file(s), freed {fmt_bytes(freed)}")
    return removed, freed


async def reaper_loop(stop_event: asyncio.Event) -> None:
    cleanup_downloads()
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=60)
        except asyncio.TimeoutError:
            cleanup_downloads()


# ---------------------------------------------------------------------------
# System & Job Helpers
# ---------------------------------------------------------------------------
async def run_cmd(args: list[str], *, timeout: int = 15) -> tuple[int, str, str]:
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
        return 124, "", f"Command timed out after {timeout}s"
    return proc.returncode or 0, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def get_system_status() -> dict[str, Any]:
    mem_total = mem_avail = swap_total = swap_free = 0
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) < 2:
                continue
            k, v = parts[0].rstrip(":"), int(parts[1]) * 1024
            if k == "MemTotal":
                mem_total = v
            elif k == "MemAvailable":
                mem_avail = v
            elif k == "SwapTotal":
                swap_total = v
            elif k == "SwapFree":
                swap_free = v

    disk = shutil.disk_usage("/")
    with open("/proc/uptime", "r", encoding="utf-8") as f:
        up_sec = int(float(f.read().split()[0]))
    days, rem = divmod(up_sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60

    load1, load5, load15 = os.getloadavg()

    jobs = load_jobs()
    job_states = {}
    for key, info in jobs.items():
        svc = info.get("service", "")
        if svc:
            _, out, _ = await run_cmd(["systemctl", "is-active", svc], timeout=5)
            job_states[key] = out.strip() or "unknown"
        else:
            job_states[key] = "log-only"

    with get_db() as conn:
        dl_count = conn.execute("SELECT COUNT(*) FROM downloads").fetchone()[0]
        dl_bytes = conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM downloads").fetchone()[0]
        watch_count = conn.execute("SELECT COUNT(*) FROM watchers").fetchone()[0]

    return {
        "ram_used": fmt_bytes(mem_total - mem_avail),
        "ram_avail": fmt_bytes(mem_avail),
        "ram_total": fmt_bytes(mem_total),
        "swap_used": fmt_bytes(swap_total - swap_free),
        "swap_total": fmt_bytes(swap_total),
        "disk_free": fmt_bytes(disk.free),
        "disk_total": fmt_bytes(disk.total),
        "disk_pct": f"{(disk.used / disk.total) * 100:.1f}%",
        "uptime": f"{days}d {hours}h {mins}m",
        "load": f"{load1:.2f}, {load5:.2f}, {load15:.2f}",
        "jobs": job_states,
        "downloads_count": dl_count,
        "downloads_size": fmt_bytes(dl_bytes),
        "watchers_count": watch_count,
    }


def tail_file(path_str: str, lines: int = 20) -> str:
    p = Path(path_str)
    if not p.exists():
        return f"(log file not found: {path_str})"
    lines = max(1, min(lines, 50))
    with open(p, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        read_size = min(size, 32768)
        f.seek(max(0, size - read_size))
        chunk = f.read().decode("utf-8", "replace")
    tail = "\n".join(chunk.splitlines()[-lines:])
    if len(tail) > 1800:
        tail = tail[-1800:]
    return tail or "(empty log)"


# ---------------------------------------------------------------------------
# Ephemeral yt-dlp Downloader
# ---------------------------------------------------------------------------
async def download_media(
    url: str,
    *,
    audio_only: bool = False,
    ttl_minutes: int | None = None,
) -> dict[str, Any]:
    clean_url = await validate_public_url(url)
    ttl = max(5, min(ttl_minutes or DOWNLOAD_TTL_MINUTES, 120))

    if BIEM_DL_URL:
        payload = {
            "url": clean_url,
            "format": "mp3" if audio_only else "mp4_1080",
            "ttl_minutes": ttl,
            "delete_after_download": False,
        }
        headers = {"X-Passcode": BIEM_DL_PASSWORD} if BIEM_DL_PASSWORD else {}
        timeout = aiohttp.ClientTimeout(total=YTDLP_TIMEOUT_SECONDS + 30)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(f"{BIEM_DL_URL}/api/download", json=payload, headers=headers) as resp:
                data = await resp.json(content_type=None)
                if resp.status >= 400:
                    raise RuntimeError(data.get("error") or f"biem-dl HTTP {resp.status}")
                return {
                    "remote": True,
                    "token": data["token"],
                    "filepath": "",
                    "filename": data["filename"],
                    "size_bytes": int(data["size_bytes"]),
                    "expires_at": int(data["expires_at"]),
                    "ttl_minutes": int(data["ttl_minutes"]),
                    "url": data["download_url"],
                }

    # Reap expired files first so storage check reflects reality
    cleanup_downloads()

    disk = shutil.disk_usage("/")
    free_gb = disk.free / (1024 ** 3)
    if free_gb < MIN_FREE_DISK_GB:
        raise RuntimeError(
            f"Refusing download: only {free_gb:.1f} GB free (minimum {MIN_FREE_DISK_GB} GB)."
        )

    async with DOWNLOAD_SEMAPHORE:
        token = secrets.token_urlsafe(24)
        prefix = f"dl_{token}_"
        out_tpl = str(DOWNLOAD_DIR / f"{prefix}%(title).60B.%(ext)s")

        cookies_file = CONFIG_DIR / "cookies.txt"
        shared_cookies = Path("/home/ubuntu/biem-ops/sidecars/dl/data/cookies.txt")
        if not cookies_file.exists() and shared_cookies.exists():
            cookies_file = shared_cookies
        args = [
            YTDLP_BIN,
            *(["--cookies", str(cookies_file)] if cookies_file.exists() else []),
            "--no-playlist",
            "--no-warnings",
            "--max-filesize",
            f"{MAX_DOWNLOAD_MB}M",
            "--restrict-filenames",
            "--no-part",
            "-o",
            out_tpl,
        ]
        if audio_only:
            args += ["-x", "--audio-format", "mp3", "--audio-quality", "0"]
        else:
            args += [
                "-f",
                "bv*[ext=mp4][height<=1080]+ba[ext=m4a]/b[ext=mp4]/b",
                "--merge-output-format",
                "mp4",
            ]
        args.append(clean_url)

        code, out, err = await run_cmd(args, timeout=YTDLP_TIMEOUT_SECONDS)

        matched = [p for p in DOWNLOAD_DIR.iterdir() if p.is_file() and p.name.startswith(prefix)]
        if code != 0 or not matched:
            for p in matched:
                _safe_unlink(p)
            msg = (err or out or "yt-dlp failed").strip()
            raise RuntimeError(f"Download failed (exit {code}): {msg[-500:]}")

        filepath = matched[0]
        size_bytes = filepath.stat().st_size
        if size_bytes > MAX_DOWNLOAD_MB * 1024 * 1024:
            _safe_unlink(filepath)
            raise RuntimeError(
                f"Downloaded file ({fmt_bytes(size_bytes)}) exceeds {MAX_DOWNLOAD_MB} MB cap; deleted."
            )

        clean_name = sanitize_filename(filepath.name[len(prefix):])
        now = time.time()
        expires_at = now + ttl * 60

        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO downloads (token, filepath, filename, size_bytes, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (token, str(filepath.resolve()), clean_name, size_bytes, now, expires_at),
            )

        # Enforce storage quota after adding new file
        cleanup_downloads()

        return {
            "token": token,
            "filepath": str(filepath.resolve()),
            "filename": clean_name,
            "size_bytes": size_bytes,
            "expires_at": int(expires_at),
            "ttl_minutes": ttl,
            "url": f"{DOWNLOAD_BASE_URL}/dl/{token}",
        }


def remove_download_token(token: str) -> None:
    with get_db() as conn:
        row = conn.execute("SELECT filepath FROM downloads WHERE token = ?", (token,)).fetchone()
        if row:
            _safe_unlink(Path(row["filepath"]))
            conn.execute("DELETE FROM downloads WHERE token = ?", (token,))


# ---------------------------------------------------------------------------
# Web-Page Watcher Engine
# ---------------------------------------------------------------------------
async def fetch_page_text(url: str) -> str:
    clean_url = await validate_public_url(url)
    timeout = aiohttp.ClientTimeout(total=15)
    headers = {"User-Agent": "biem-watcher/1.0 (+tailscale-personal)"}
    async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
        async with session.get(clean_url, allow_redirects=True) as resp:
            # Re-check final redirect target against SSRF
            await validate_public_url(str(resp.url))
            if resp.status >= 400:
                raise RuntimeError(f"HTTP {resp.status}")
            chunks = []
            total = 0
            async for chunk in resp.content.iter_chunked(32768):
                total += len(chunk)
                if total > MAX_WATCH_BODY_BYTES:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks).decode("utf-8", "replace")

    soup = BeautifulSoup(raw, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = re.sub(r"\s+", " ", soup.get_text(" ")).strip()
    return text


async def check_single_watcher(row: sqlite3.Row) -> None:
    wid = row["id"]
    name = row["name"]
    url = row["url"]
    keyword = row["keyword"]
    now = time.time()

    try:
        text = await fetch_page_text(url)
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]

        if keyword:
            matched = 1 if keyword.lower() in text.lower() else 0
            prev_matched = row["last_matched"]
            if prev_matched != -1 and matched != prev_matched:
                state = "FOUND" if matched else "DISAPPEARED"
                await send_webhook(
                    f"🔔 **Watch Alert [{name}]** — Keyword `{keyword}` **{state}**!\n• URL: {url}"
                )
            with get_db() as conn:
                conn.execute(
                    "UPDATE watchers SET last_hash=?, last_matched=?, last_checked=?, last_error='' WHERE id=?",
                    (digest, matched, now, wid),
                )
        else:
            prev_hash = row["last_hash"]
            if prev_hash and digest != prev_hash:
                await send_webhook(
                    f"🔔 **Watch Alert [{name}]** — Page content changed!\n• URL: {url}\n• Hash: `{prev_hash}` → `{digest}`"
                )
            with get_db() as conn:
                conn.execute(
                    "UPDATE watchers SET last_hash=?, last_checked=?, last_error='' WHERE id=?",
                    (digest, now, wid),
                )
    except Exception as exc:
        log(f"WARN: watcher #{wid} ({name}) failed: {exc}")
        with get_db() as conn:
            conn.execute(
                "UPDATE watchers SET last_checked=?, last_error=? WHERE id=?",
                (now, str(exc)[:200], wid),
            )


async def watcher_loop(stop_event: asyncio.Event) -> None:
    while not stop_event.is_set():
        with get_db() as conn:
            rows = conn.execute("SELECT * FROM watchers ORDER BY id ASC").fetchall()
        for row in rows:
            if stop_event.is_set():
                break
            await check_single_watcher(row)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=WATCH_INTERVAL_SECONDS)
        except asyncio.TimeoutError:
            pass


# ---------------------------------------------------------------------------
# Ephemeral HTTP File Server (127.0.0.1:8787 -> Tailscale Serve HTTPS :8443)
# ---------------------------------------------------------------------------
async def handle_health(_request: web.Request) -> web.Response:
    disk = shutil.disk_usage("/")
    with get_db() as conn:
        dls = conn.execute("SELECT COUNT(*) FROM downloads").fetchone()[0]
        ws = conn.execute("SELECT COUNT(*) FROM watchers").fetchone()[0]
    return web.json_response(
        {
            "ok": True,
            "active_downloads": dls,
            "active_watchers": ws,
            "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        }
    )


async def handle_download(request: web.Request) -> web.StreamResponse:
    token = request.match_info.get("token", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", token):
        raise web.HTTPBadRequest(text="Invalid download token.")

    with get_db() as conn:
        row = conn.execute(
            "SELECT filepath, filename, expires_at FROM downloads WHERE token = ?", (token,)
        ).fetchone()

    if not row:
        raise web.HTTPNotFound(text="Download link not found or already deleted.")

    filepath = Path(row["filepath"])
    if time.time() >= row["expires_at"] or not filepath.exists():
        remove_download_token(token)
        raise web.HTTPGone(text="This download link has expired and the file has been deleted.")

    resolved = filepath.resolve()
    base = DOWNLOAD_DIR.resolve()
    if os.path.commonpath([str(base), str(resolved)]) != str(base):
        raise web.HTTPForbidden(text="Forbidden.")

    with get_db() as conn:
        conn.execute(
            "UPDATE downloads SET download_count = download_count + 1 WHERE token = ?", (token,)
        )

    safe_name = sanitize_filename(row["filename"])
    return web.FileResponse(
        path=resolved,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


async def start_http_server() -> web.AppRunner:
    app = web.Application()
    app.router.add_get("/health", handle_health)
    app.router.add_get("/dl/{token}", handle_download)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, HTTP_BIND, HTTP_PORT)
    await site.start()
    log(
        f"Ephemeral file server listening on http://{HTTP_BIND}:{HTTP_PORT} (Tailscale: {DOWNLOAD_BASE_URL})"
    )
    return runner


# ---------------------------------------------------------------------------
# Optional Live Vercel Analytics (/traffic)
# ---------------------------------------------------------------------------
async def fetch_vercel_summary(days: int = 1) -> str:
    if not VERCEL_TOKEN or not VERCEL_PROJECT_ID:
        return "Vercel credentials not configured in `~/.config/biem-bot/.env` (`VERCEL_TOKEN`, `VERCEL_PROJECT_ID`)."

    day_sec = 86400
    until_ts = time.time() - day_sec
    since_ts = until_ts - (days - 1) * day_sec
    since = datetime.fromtimestamp(since_ts, tz=timezone.utc).strftime("%Y-%m-%d")
    until = datetime.fromtimestamp(until_ts, tz=timezone.utc).strftime("%Y-%m-%d")

    base = "https://api.vercel.com/v1/query/web-analytics"
    headers = {"Authorization": f"Bearer {VERCEL_TOKEN}"}

    async def q(session: aiohttp.ClientSession, endpoint: str, params: dict[str, str]) -> Any:
        async with session.get(f"{base}/{endpoint}", params=params, headers=headers) as r:
            if r.status >= 400:
                raise RuntimeError(f"Vercel {endpoint} HTTP {r.status}")
            return (await r.json()).get("data")

    async def proj(session: aiohttp.ClientSession, pid: str) -> tuple[dict, list]:
        p = {"projectId": pid, "since": since, "until": until}
        if VERCEL_TEAM_ID:
            p["teamId"] = VERCEL_TEAM_ID
        counts = await q(session, "visits/count", p)
        refs = await q(session, "visits/aggregate", {**p, "by": "referrerHostname"})
        return counts or {}, refs if isinstance(refs, list) else []

    timeout = aiohttp.ClientTimeout(total=15)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        hub_c, hub_r = await proj(session, VERCEL_PROJECT_ID)
        lens_c, lens_r = (
            (await proj(session, VERCEL_LENS_PROJECT_ID)) if VERCEL_LENS_PROJECT_ID else ({}, [])
        )

    merged: dict[str, list[int]] = {}
    for row in [*hub_r, *lens_r]:
        h = (row.get("referrerHostname") or "(direct)").lower()
        cur = merged.setdefault(h, [0, 0])
        cur[0] += row.get("visitors", 0)
        cur[1] += row.get("pageviews", 0)
    top_refs = sorted(merged.items(), key=lambda kv: (kv[1][0], kv[1][1]), reverse=True)[:5]

    lines = [
        f"📊 **mapaPH Live Traffic ({since} → {until})**",
        f"• **Hub:** `{hub_c.get('visitors', 0):,}` visitors / `{hub_c.get('pageviews', 0):,}` views",
    ]
    if VERCEL_LENS_PROJECT_ID:
        lines.append(
            f"• **Lens:** `{lens_c.get('visitors', 0):,}` visitors / `{lens_c.get('pageviews', 0):,}` views"
        )
    if top_refs:
        lines.append("• **Top Referrers (Hub + Lens):**")
        for host, (vis, pv) in top_refs:
            lines.append(f"  - `{host}` — **{vis:,}** vis / {pv:,} views")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Discord Bot (Slash Commands)
# ---------------------------------------------------------------------------
def is_authorized(interaction: discord.Interaction) -> bool:
    if ALLOWED_USER_IDS:
        return interaction.user.id in ALLOWED_USER_IDS
    # Fail-closed fallback: only allow the guild owner if ALLOWED_USER_IDS wasn't explicitly set
    return interaction.guild is not None and interaction.user.id == interaction.guild.owner_id


class BiemBot(discord.Client):
    def __init__(self) -> None:
        intents = discord.Intents.none()
        intents.guilds = True
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self) -> None:
        await self.tree.sync()
        log("Discord slash commands synced.")


def build_discord_bot() -> BiemBot:
    bot = BiemBot()

    async def require_auth(interaction: discord.Interaction) -> bool:
        if is_authorized(interaction):
            return True
        await interaction.response.send_message(
            "⛔ Unauthorized. Add your Discord User ID to `ALLOWED_USER_IDS` in `~/.config/biem-bot/.env`.",
            ephemeral=True,
        )
        return False

    @bot.tree.command(
        name="status", description="Live biem RAM, disk, uptime, jobs, downloads & watchers"
    )
    async def cmd_status(interaction: discord.Interaction) -> None:
        if not await require_auth(interaction):
            return
        await interaction.response.defer(ephemeral=False)
        st = await get_system_status()
        jobs_txt = "\n".join(f"• `{k}`: **{v}**" for k, v in st["jobs"].items()) or "• None"
        embed = discord.Embed(title="🖥️ biem Live Status", color=0x22C55E)
        embed.add_field(
            name="Memory & Swap",
            value=f"RAM: **{st['ram_used']}** / {st['ram_total']} ({st['ram_avail']} avail)\nSwap: **{st['swap_used']}** / {st['swap_total']}",
            inline=True,
        )
        embed.add_field(
            name="Disk & Load",
            value=f"Disk: **{st['disk_free']}** free ({st['disk_pct']} used)\nLoad: `{st['load']}` | Up: `{st['uptime']}`",
            inline=True,
        )
        embed.add_field(name="Registered Jobs", value=jobs_txt, inline=False)
        embed.add_field(
            name="biem-bot State",
            value=f"Temp downloads: **{st['downloads_count']}** ({st['downloads_size']})\nActive watchers: **{st['watchers_count']}**",
            inline=False,
        )
        await interaction.followup.send(embed=embed)

    @bot.tree.command(name="jobs", description="List registered scalable jobs from jobs.json")
    async def cmd_jobs(interaction: discord.Interaction) -> None:
        if not await require_auth(interaction):
            return
        await interaction.response.defer()
        jobs = load_jobs()
        if not jobs:
            await interaction.followup.send("No jobs in `~/.config/biem-bot/jobs.json`.")
            return
        lines = []
        for k, info in jobs.items():
            svc = info.get("service", "")
            state = "log-only"
            if svc:
                _, out, _ = await run_cmd(["systemctl", "is-active", svc], timeout=5)
                state = out.strip() or "unknown"
            log_p = Path(info.get("log", ""))
            log_sz = fmt_bytes(log_p.stat().st_size) if log_p.exists() else "missing"
            lines.append(f"• **`{k}`** ({info.get('label', svc)}) — `{state}` | log: `{log_sz}`")
        await interaction.followup.send("\n".join(lines))

    @bot.tree.command(name="logs", description="Tail logs for a registered job (e.g. para, comelec)")
    @app_commands.describe(job="Job key from /jobs (e.g. para)", lines="Number of lines (1-40)")
    async def cmd_logs(interaction: discord.Interaction, job: str, lines: int = 15) -> None:
        if not await require_auth(interaction):
            return
        jobs = load_jobs()
        if job not in jobs:
            await interaction.response.send_message(
                f"Unknown job `{job}`. Registered: {', '.join(f'`{k}`' for k in jobs) or 'none'}",
                ephemeral=True,
            )
            return
        log_path = jobs[job].get("log", "")
        content = tail_file(log_path, min(max(lines, 1), 40))
        await interaction.response.send_message(f"**Logs for `{job}`:**\n```text\n{content}\n```")

    @bot.tree.command(
        name="dl", description="Download video or MP3 via yt-dlp with auto-expiring link"
    )
    @app_commands.describe(
        url="Video/audio URL (YouTube, X, TikTok, Instagram, Reddit, etc.)",
        format="video (mp4) or mp3",
        ttl_minutes="Auto-delete link after N minutes (5-120, default 30)",
    )
    @app_commands.choices(
        format=[
            app_commands.Choice(name="video (mp4)", value="video"),
            app_commands.Choice(name="audio (mp3)", value="mp3"),
        ]
    )
    async def cmd_dl(
        interaction: discord.Interaction,
        url: str,
        format: str = "video",
        ttl_minutes: int = DOWNLOAD_TTL_MINUTES,
    ) -> None:
        if not await require_auth(interaction):
            return
        await interaction.response.defer()
        try:
            res = await download_media(url, audio_only=(format == "mp3"), ttl_minutes=ttl_minutes)
            if res["size_bytes"] <= DISCORD_DIRECT_UPLOAD_MAX:
                if res.get("remote") and BIEM_DL_URL:
                    headers = {"X-Passcode": BIEM_DL_PASSWORD} if BIEM_DL_PASSWORD else {}
                    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60)) as session:
                        async with session.get(f"{BIEM_DL_URL}/f/{res['token']}") as fresp:
                            if fresp.status >= 400:
                                raise RuntimeError(f"Failed fetching file from biem-dl (HTTP {fresp.status})")
                            raw = await fresp.read()
                        await session.post(f"{BIEM_DL_URL}/api/delete/{res['token']}", headers=headers)
                    file_obj = discord.File(io.BytesIO(raw), filename=res["filename"])
                else:
                    file_obj = discord.File(res["filepath"], filename=res["filename"])
                    remove_download_token(res["token"])
                await interaction.followup.send(
                    content=f"✅ `{res['filename']}` ({fmt_bytes(res['size_bytes'])}) — uploaded directly & wiped from `biem`.",
                    file=file_obj,
                )
            else:
                await interaction.followup.send(
                    f"✅ **Ready:**\n"
                    f"• File: `{res['filename']}` ({fmt_bytes(res['size_bytes'])})\n"
                    f"• Link: {res['url']}\n"
                    f"• Auto-deletes: <t:{res['expires_at']}:R> (`{res['ttl_minutes']}m`)"
                )
        except Exception as exc:
            await interaction.followup.send(f"❌ {exc}")

    @bot.tree.command(name="downloads", description="List currently cached temporary downloads")
    async def cmd_downloads(interaction: discord.Interaction) -> None:
        if not await require_auth(interaction):
            return
        lines = []
        if BIEM_DL_URL:
            headers = {"X-Passcode": BIEM_DL_PASSWORD} if BIEM_DL_PASSWORD else {}
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
                async with session.get(f"{BIEM_DL_URL}/api/files", headers=headers) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for f in data.get("files", []):
                            lines.append(
                                f"• `{f['filename']}` ({fmt_bytes(f['size_bytes'])}) — expires <t:{int(f['expires_at'])}:R> (hits: {f['download_count']})"
                            )
        cleanup_downloads()
        with get_db() as conn:
            rows = conn.execute(
                "SELECT filename, size_bytes, expires_at, download_count FROM downloads ORDER BY expires_at ASC"
            ).fetchall()
        for r in rows:
            lines.append(
                f"• `{r['filename']}` ({fmt_bytes(r['size_bytes'])}) — expires <t:{int(r['expires_at'])}:R> (hits: {r['download_count']})"
            )
        if not lines:
            await interaction.response.send_message(
                "🧹 No temporary downloads stored on `biem` (0 B used)."
            )
            return
        await interaction.response.send_message("\n".join(lines[:20]))

    @bot.tree.command(name="purge", description="Immediately delete all temporary downloads on biem")
    async def cmd_purge(interaction: discord.Interaction) -> None:
        if not await require_auth(interaction):
            return
        removed, freed = cleanup_downloads(force_all=True)
        if BIEM_DL_URL:
            headers = {"X-Passcode": BIEM_DL_PASSWORD} if BIEM_DL_PASSWORD else {}
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
                async with session.post(f"{BIEM_DL_URL}/api/purge", headers=headers) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        removed += int(data.get("removed", 0))
                        freed += int(data.get("freed_bytes", 0))
        await interaction.response.send_message(
            f"🧹 Purged **{removed}** temporary file(s), freed **{fmt_bytes(freed)}**."
        )

    @bot.tree.command(name="watch", description="Watch a URL for page changes or a keyword")
    @app_commands.describe(
        name="Short label for this watch",
        url="Public HTTP/HTTPS URL to check every 10 min",
        keyword="Optional keyword to alert when it appears/disappears",
    )
    async def cmd_watch(
        interaction: discord.Interaction, name: str, url: str, keyword: str = ""
    ) -> None:
        if not await require_auth(interaction):
            return
        await interaction.response.defer()
        try:
            clean_url = await validate_public_url(url)
            text = await fetch_page_text(clean_url)
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
            matched = (1 if keyword.lower() in text.lower() else 0) if keyword else -1
            with get_db() as conn:
                cur = conn.execute(
                    "INSERT INTO watchers (name, url, keyword, last_hash, last_matched, last_checked) VALUES (?, ?, ?, ?, ?, ?)",
                    (name[:50], clean_url, keyword[:100], digest, matched, time.time()),
                )
                wid = cur.lastrowid
            mode_txt = (
                f"keyword `{keyword}` (currently {'PRESENT' if matched else 'absent'})"
                if keyword
                else f"page hash `{digest}`"
            )
            await interaction.followup.send(
                f"👀 Watching **#{wid} {name}** every {WATCH_INTERVAL_SECONDS // 60}m ({mode_txt})."
            )
        except Exception as exc:
            await interaction.followup.send(f"❌ Could not add watch: {exc}")

    @bot.tree.command(name="watches", description="List active webpage watchers")
    async def cmd_watches(interaction: discord.Interaction) -> None:
        if not await require_auth(interaction):
            return
        with get_db() as conn:
            rows = conn.execute("SELECT * FROM watchers ORDER BY id ASC").fetchall()
        if not rows:
            await interaction.response.send_message("No active watchers.")
            return
        lines = []
        for r in rows:
            extra = f"kw=`{r['keyword']}`" if r["keyword"] else f"hash=`{r['last_hash']}`"
            err = f" ⚠️ {r['last_error']}" if r["last_error"] else ""
            lines.append(f"• **#{r['id']} {r['name']}** — {r['url']} ({extra}){err}")
        await interaction.response.send_message("\n".join(lines)[:1950])

    @bot.tree.command(name="unwatch", description="Remove a webpage watcher by ID")
    @app_commands.describe(watch_id="Watcher ID from /watches")
    async def cmd_unwatch(interaction: discord.Interaction, watch_id: int) -> None:
        if not await require_auth(interaction):
            return
        with get_db() as conn:
            cur = conn.execute("DELETE FROM watchers WHERE id = ?", (watch_id,))
        if cur.rowcount:
            await interaction.response.send_message(f"🗑️ Removed watcher **#{watch_id}**.")
        else:
            await interaction.response.send_message(
                f"Watcher `#{watch_id}` not found.", ephemeral=True
            )

    @bot.tree.command(name="issue", description="Create a GitHub Issue on mapaph (or another repo)")
    @app_commands.describe(
        title="Issue title",
        body="Optional description",
        repo="owner/repo (default Shiiroi/mapaph)",
    )
    async def cmd_issue(
        interaction: discord.Interaction,
        title: str,
        body: str = "",
        repo: str = GITHUB_DEFAULT_REPO,
    ) -> None:
        if not await require_auth(interaction):
            return
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            await interaction.response.send_message(
                "Invalid repo format (`owner/repo`).", ephemeral=True
            )
            return
        await interaction.response.defer()
        code, out, err = await run_cmd(
            [
                "gh",
                "issue",
                "create",
                "-R",
                repo,
                "--title",
                title[:180],
                "--body",
                body[:1500] or "Created via biem-bot",
            ],
            timeout=20,
        )
        if code == 0:
            await interaction.followup.send(f"📝 Issue created in `{repo}`: {out.strip()}")
        else:
            await interaction.followup.send(
                f"❌ `gh issue create` failed: ```\n{(err or out)[:500]}\n```"
            )

    @bot.tree.command(name="traffic", description="Live Vercel Analytics summary for mapaPH Hub + Lens")
    @app_commands.describe(days="1 (yesterday) or 7 (last 7 days)")
    async def cmd_traffic(interaction: discord.Interaction, days: int = 1) -> None:
        if not await require_auth(interaction):
            return
        await interaction.response.defer()
        days = 7 if days >= 7 else 1
        try:
            summary = await fetch_vercel_summary(days)
            await interaction.followup.send(summary)
        except Exception as exc:
            await interaction.followup.send(f"❌ Traffic fetch failed: {exc}")

    return bot


# ---------------------------------------------------------------------------
# Main Daemon Entrypoint
# ---------------------------------------------------------------------------
async def main() -> None:
    init_db()
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    runner = await start_http_server()
    reaper_task = asyncio.create_task(reaper_loop(stop_event))
    watcher_task = asyncio.create_task(watcher_loop(stop_event))

    try:
        if DISCORD_BOT_TOKEN:
            log("Starting Discord Gateway bot (interactive /slash commands enabled)...")
            bot = build_discord_bot()
            bot_task = asyncio.create_task(bot.start(DISCORD_BOT_TOKEN))
            stop_wait = asyncio.create_task(stop_event.wait())
            done, pending = await asyncio.wait(
                [bot_task, stop_wait], return_when=asyncio.FIRST_COMPLETED
            )
            for p in pending:
                p.cancel()
            if not bot.is_closed():
                await bot.close()
            for d in done:
                if d is bot_task and not d.cancelled() and d.exception():
                    raise d.exception()
        else:
            log(
                "Running in headless webhook mode (ephemeral Tailscale file server + reaper + watchers active). "
                "Add DISCORD_BOT_TOKEN to ~/.config/biem-bot/.env and restart biem-bot.service to enable /slash commands."
            )
            await stop_event.wait()
    finally:
        stop_event.set()
        for t in (reaper_task, watcher_task):
            t.cancel()
        await asyncio.gather(reaper_task, watcher_task, return_exceptions=True)
        await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
