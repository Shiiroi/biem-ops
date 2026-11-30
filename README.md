# biem-ops

Structured infrastructure monorepo for `biem` (Oracle Always Free `VM.Standard.E2.1.Micro`, 1 GB RAM + 4 GB swap, `ap-tokyo-1`).

## Layout

- `proxy-stack/` — **Active** Caddy reverse-proxy stack with isolated Docker containers on an internal bridge network (`proxy_net`) and automatic HTTPS on `*.shhiroi.me` (with security headers & `robots.txt` disallow):
  - `caddy` (`caddy:2-alpine`) — Reverse proxy on `:80/:443` with automatic Let's Encrypt TLS.
  - `drop` (`https://drop.<DOMAIN_SUFFIX>`) — Ephemeral file sharer (1 GB streaming uploads, single-password unified WebCrypto PBKDF2 + AES-256-GCM E2EE for files ≤ 150 MB or invisible `#k=` link key, remembered upload passcode, clean QR + link, 30s TTL auto-reaper).
  - `converter` (`https://converter.<DOMAIN_SUFFIX>`) — Slim Alpine file converter (Images + bidirectional SVG via `librsvg` & `potrace`, Audio, Video, PDF via `ffmpeg`, `ImageMagick`, `poppler-utils`, `ghostscript`, `qpdf`; optional `CONVERT_PASSWORD`, 30m TTL auto-reaper).
  - `it-tools` (`https://tools.<DOMAIN_SUFFIX>`) — Client-side developer toolkit (`sidecars/it-tools/` custom image with injected **Custom Logo QR Studio** for center logos, shapes, and PNG export on QR tools, `~3 MiB` RAM).
  - `excalidraw` + `excalidraw-room` (`https://draw.<DOMAIN_SUFFIX>`) — Self-hosted virtual whiteboard with **real-time multiplayer live collaboration** routed over `/socket.io/*` (`~40 MiB` total RAM).
  - `ntfy` (opt-in `--profile ntfy`, stopped by default) — Hardened multi-device push + email notification server (`deny-all` default auth).
  - `hbbs` / `hbbr` (opt-in `--profile rustdesk`, stopped by default) — Self-hosted encrypted RustDesk ID & relay server bound strictly to `TAILSCALE_IP` (`ENCRYPTED_ONLY=1`, `-k _`).
- `sidecars/` — **Parallel** ScaleTail-style Docker Compose apps, each paired with its own `tailscale/tailscale` sidecar and Tailscale Serve/Funnel HTTPS proxy (kept ready for comparison or fallback):
  - `sidecars/converter/`
  - `sidecars/drop/`
  - `sidecars/it-tools/`
  - `sidecars/excalidraw/`
  - `sidecars/ntfy/`
  - `sidecars/rustdesk/`
- `scripts/biem-notify.sh` — Multi-channel CLI helper for `ntfy` push + built-in SMTP email + optional Discord webhook / Twilio SMS fan-out.
- `bots/biem-bot/` — Native `systemd` Discord bot, ephemeral Tailscale download server (`:8443`), and webpage watcher (`biem-bot.service`).
- `systemd/` — Version-controlled systemd unit files.

## Setup & Environment Variables

### `proxy-stack/.env`
Copy `proxy-stack/.env.example` to `proxy-stack/.env` (`chmod 600`):
- `DOMAIN_SUFFIX` — Custom domain suffix (e.g., `shhiroi.me`).
- `UPLOAD_PASSWORD` — Optional passcode required to upload to `drop` (recipients can still download freely).
- `CONVERT_PASSWORD` — Optional passcode required to use `converter`.
- `ALWAYS_USE_RELAY` — RustDesk relay mode (`N` = P2P + relay fallback, `Y` = always relay).
- `TAILSCALE_IP` — Host Tailscale IP for private bindings (default `100.107.20.67`).
- `NTFY_TOKEN`, `NTFY_DEFAULT_TOPIC`, `NTFY_DEFAULT_EMAIL` — Credentials/defaults for `scripts/biem-notify.sh`.
- `NTFY_SMTP_SENDER_ADDR`, `NTFY_SMTP_SENDER_USER`, `NTFY_SMTP_SENDER_PASS`, `NTFY_SMTP_SENDER_FROM` — Optional SMTP config for `ntfy` built-in email delivery.
- `DISCORD_WEBHOOK_URL`, `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM`, `TWILIO_TO` — Optional extra fan-out channels for `scripts/biem-notify.sh`.

### `sidecars/<app>/.env`
Copy `.env.example` to `.env` (`chmod 600`) and set `TS_AUTHKEY` (plus service-specific optional vars).

## Secrets

All `.env` files, API keys, tokens, cookies, RustDesk keys (`data/`), `ntfy` user DB (`data/`), Caddy TLS state (`caddy-data/`), and Tailscale state directories (`ts-state/`) are gitignored. Never commit real credentials.
