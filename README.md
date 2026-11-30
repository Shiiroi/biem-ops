# biem-ops

Structured infrastructure monorepo for `biem` (Oracle Always Free `VM.Standard.E2.1.Micro`, 1 GB RAM + 4 GB swap, `ap-tokyo-1`).

## Layout

- `proxy-stack/` — **Active** Caddy reverse-proxy stack with isolated Docker containers on an internal bridge network (`proxy_net`) and automatic HTTPS on `*.shhiroi.me` (with security headers & `robots.txt` disallow):
  - `caddy` (`caddy:2-alpine`) — Reverse proxy on `:80/:443` with automatic Let's Encrypt TLS.
  - `drop` (`https://drop.<DOMAIN_SUFFIX>`) — Ephemeral file sharer (1 GB streaming uploads, browser-side WebCrypto AES-256-GCM E2EE for files ≤ 150 MB with `#k=` key fragment, optional `UPLOAD_PASSWORD` gate, optional download password, early-delete manage key, customizable foreground/background/center-logo QR PNG export, 30s TTL auto-reaper).
  - `converter` (`https://converter.<DOMAIN_SUFFIX>`) — Slim Alpine file converter (Images + bidirectional SVG via `librsvg` & `potrace`, Audio, Video, PDF via `ffmpeg`, `ImageMagick`, `poppler-utils`, `ghostscript`, `qpdf`; optional `CONVERT_PASSWORD`, 30m TTL auto-reaper).
  - `it-tools` (`https://tools.<DOMAIN_SUFFIX>`) — Client-side developer toolkit (`ghcr.io/corentinth/it-tools:latest`, static JS, `~6 MiB` RAM).
  - `hbbs` / `hbbr` (`rustdesk.<DOMAIN_SUFFIX>:21115-21117`) — Self-hosted encrypted RustDesk ID & relay server (`ENCRYPTED_ONLY=1`, `-k _`).
- `sidecars/` — **Parallel** ScaleTail-style Docker Compose apps, each paired with its own `tailscale/tailscale` sidecar and Tailscale Serve/Funnel HTTPS proxy (kept ready for comparison or fallback):
  - `sidecars/converter/`
  - `sidecars/drop/`
  - `sidecars/it-tools/`
  - `sidecars/rustdesk/`
- `bots/biem-bot/` — Native `systemd` Discord bot, ephemeral Tailscale download server (`:8443`), and webpage watcher (`biem-bot.service`).
- `systemd/` — Version-controlled systemd unit files.

## Setup & Environment Variables

### `proxy-stack/.env`
Copy `proxy-stack/.env.example` to `proxy-stack/.env` (`chmod 600`):
- `DOMAIN_SUFFIX` — Custom domain suffix (e.g., `shhiroi.me`).
- `UPLOAD_PASSWORD` — Optional passcode required to upload to `drop` (recipients can still download freely).
- `CONVERT_PASSWORD` — Optional passcode required to use `converter`.
- `ALWAYS_USE_RELAY` — RustDesk relay mode (`N` = P2P + relay fallback, `Y` = always relay).

### `sidecars/<app>/.env`
Copy `.env.example` to `.env` (`chmod 600`) and set `TS_AUTHKEY` (plus `UPLOAD_PASSWORD` for `drop` if desired).

## Secrets

All `.env` files, API keys, cookies, RustDesk keys (`data/`), Caddy TLS state (`caddy-data/`), and Tailscale state directories (`ts-state/`) are gitignored. Never commit real credentials.
