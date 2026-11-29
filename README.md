# biem-ops

Structured infrastructure monorepo for `biem` (Oracle Always Free `VM.Standard.E2.1.Micro`, 1 GB RAM + 4 GB swap, `ap-tokyo-1`).

## Layout

- `sidecars/` — ScaleTail-style Docker Compose apps, each paired with its own `tailscale/tailscale` sidecar and Tailscale Serve HTTPS proxy (zero public ports exposed):
  - `sidecars/convertx/` — Self-hosted file converter at `https://convertx.<tailnet>.ts.net/` (auto-deletes files every 1h, tailnet-only).
- `bots/biem-bot/` — Native `systemd` Discord bot, ephemeral Tailscale download server (`:8443`), and webpage watcher (`biem-bot.service`).
- `workers/` — Background Python workers:
  - `para-retry/` — OCI `A1.Flex` capacity watcher (`para-retry.service`).
  - `comelec-sync/` — Completed 2022 COMELEC scrape & sync script (archived).
- `systemd/` — Version-controlled systemd unit files.

## Adding a New Tailscale Sidecar

1. Copy `sidecars/convertx/` to `sidecars/<app>/`.
2. Update `hostname` in `docker-compose.yml` and target port in `config/serve.json`.
3. Copy `.env.example` to `.env` (`chmod 600`) and set `TS_AUTHKEY`.
4. Run `docker compose up -d`.

## Secrets

All `.env` files, API keys, cookies, and Tailscale state directories are gitignored. Never commit real credentials.
