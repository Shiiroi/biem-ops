# biem-ops

Structured infrastructure monorepo for `biem` (Oracle Always Free `VM.Standard.E2.1.Micro`, 1 GB RAM + 4 GB swap, `ap-tokyo-1`).

## Layout

- `sidecars/` — ScaleTail-style Docker Compose apps, each paired with its own `tailscale/tailscale` sidecar and Tailscale Serve/Funnel HTTPS proxy:
  - `sidecars/converter/` — Slim (`463 MB` Alpine image) public Tailscale Funnel converter (`https://converter.<tailnet>.ts.net/`, Images + bidirectional SVG via `librsvg` & `potrace`, Audio, Video, PDF via `ffmpeg`, `ImageMagick`, `poppler-utils`, `ghostscript`, `qpdf`; 30m TTL auto-reaper).
  - `sidecars/drop/` — Lightweight (`103 MB` Alpine image, `~18 MiB` RAM) public Tailscale Funnel ephemeral file sharer (`https://drop.<tailnet>.ts.net/`, 1 GB streaming uploads, link/code/SVG QR, optional download password + early-delete manage key, 30s TTL auto-reaper).
- `bots/biem-bot/` — Native `systemd` Discord bot, ephemeral Tailscale download server (`:8443`), and webpage watcher (`biem-bot.service`).
- `systemd/` — Version-controlled systemd unit files.

## Adding a New Tailscale Sidecar

1. Copy `sidecars/drop/` or `sidecars/converter/` to `sidecars/<app>/`.
2. Update `hostname` in `docker-compose.yml` and target port (plus `AllowFunnel` if public) in `config/serve.json`.
3. Copy `.env.example` to `.env` (`chmod 600`) and set `TS_AUTHKEY`.
4. Run `sudo docker compose up -d --build`.

## Secrets

All `.env` files, API keys, cookies, and Tailscale state directories are gitignored. Never commit real credentials.
