#!/usr/bin/env bash
# biem-notify.sh — Multi-channel notifier for biem (ntfy push + ntfy SMTP email + optional Discord / Twilio SMS)
# Usage:
#   biem-notify.sh [options] "Title" "Message"
# Options:
#   -T, --topic <topic>      ntfy topic (default: NTFY_DEFAULT_TOPIC or biem-alerts)
#   -p, --priority <1..5>    min|low|default|high|urgent (default: default)
#   -t, --tags <csv>         comma-separated emoji tags (e.g. white_check_mark,rocket)
#   -c, --click <url>        URL to open when tapping notification
#   -e, --email [addr]       also send email via ntfy SMTP (uses NTFY_DEFAULT_EMAIL if omitted)
#   -d, --discord            also send to DISCORD_WEBHOOK_URL
#   -s, --sms [phone]        also send SMS via Twilio (uses TWILIO_TO if omitted)
#   -h, --help               show help

set -euo pipefail

ENV_FILE="${BIEM_NOTIFY_ENV:-$HOME/biem-ops/proxy-stack/.env}"
if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

TOPIC="${NTFY_DEFAULT_TOPIC:-biem-alerts}"
PRIORITY="default"
TAGS=""
CLICK=""
EMAIL_ADDR=""
USE_DISCORD=0
USE_SMS=0
SMS_TO=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -T|--topic) TOPIC="$2"; shift 2 ;;
    -p|--priority) PRIORITY="$2"; shift 2 ;;
    -t|--tags) TAGS="$2"; shift 2 ;;
    -c|--click) CLICK="$2"; shift 2 ;;
    -e|--email)
      if [[ $# -ge 2 && "$2" != -* && "$2" == *@* ]]; then
        EMAIL_ADDR="$2"; shift 2
      else
        EMAIL_ADDR="${NTFY_DEFAULT_EMAIL:-}"; shift 1
        if [[ -z "$EMAIL_ADDR" ]]; then
          echo "ERROR: --email requested but no address provided and NTFY_DEFAULT_EMAIL is empty." >&2
          exit 2
        fi
      fi
      ;;
    -d|--discord) USE_DISCORD=1; shift ;;
    -s|--sms)
      USE_SMS=1
      if [[ $# -ge 2 && "$2" == +* ]]; then
        SMS_TO="$2"; shift 2
      else
        SMS_TO="${TWILIO_TO:-}"; shift 1
      fi
      ;;
    -h|--help)
      sed -n '2,15p' "$0"
      exit 0
      ;;
    --) shift; break ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 [options] \"Title\" \"Message\"" >&2
  exit 2
fi

if [[ $# -eq 1 ]]; then
  TITLE="biem"
  MESSAGE="$1"
else
  TITLE="$1"
  MESSAGE="$2"
fi

NTFY_URL="${NTFY_URL:-https://ntfy.${DOMAIN_SUFFIX:-shhiroi.me}}"
if [[ -z "${NTFY_TOKEN:-}" ]]; then
  echo "ERROR: NTFY_TOKEN is not set in $ENV_FILE or environment." >&2
  exit 1
fi

# 1. Push (+ optional Email) via ntfy
CURL_ARGS=(
  -fsS
  -H "Authorization: Bearer ${NTFY_TOKEN}"
  -H "Title: ${TITLE}"
  -H "Priority: ${PRIORITY}"
)
[[ -n "$TAGS" ]] && CURL_ARGS+=(-H "Tags: ${TAGS}")
[[ -n "$CLICK" ]] && CURL_ARGS+=(-H "Click: ${CLICK}")
[[ -n "$EMAIL_ADDR" ]] && CURL_ARGS+=(-H "Email: ${EMAIL_ADDR}")

curl "${CURL_ARGS[@]}" -d "${MESSAGE}" "${NTFY_URL%/}/${TOPIC}" >/dev/null
echo "ntfy: sent to ${NTFY_URL%/}/${TOPIC}${EMAIL_ADDR:+ (+ email: $EMAIL_ADDR)}"

# 2. Optional Discord webhook fan-out
if [[ "$USE_DISCORD" -eq 1 ]]; then
  if [[ -z "${DISCORD_WEBHOOK_URL:-}" ]]; then
    echo "ERROR: --discord requested but DISCORD_WEBHOOK_URL is not set." >&2
    exit 1
  fi
  PAYLOAD=$(python3 -c 'import json,sys; print(json.dumps({"content": f"**{sys.argv[1]}**\n{sys.argv[2]}"}))' "$TITLE" "$MESSAGE")
  curl -fsS -H "Content-Type: application/json" -d "$PAYLOAD" "$DISCORD_WEBHOOK_URL" >/dev/null
  echo "discord: sent"
fi

# 3. Optional Twilio SMS fan-out
if [[ "$USE_SMS" -eq 1 ]]; then
  if [[ -z "${TWILIO_ACCOUNT_SID:-}" || -z "${TWILIO_AUTH_TOKEN:-}" || -z "${TWILIO_FROM:-}" || -z "${SMS_TO:-}" ]]; then
    echo "ERROR: --sms requested but TWILIO_ACCOUNT_SID/TWILIO_AUTH_TOKEN/TWILIO_FROM/TWILIO_TO are not fully configured." >&2
    exit 1
  fi
  curl -fsS -X POST "https://api.twilio.com/2010-04-01/Accounts/${TWILIO_ACCOUNT_SID}/Messages.json" \
    -u "${TWILIO_ACCOUNT_SID}:${TWILIO_AUTH_TOKEN}" \
    --data-urlencode "From=${TWILIO_FROM}" \
    --data-urlencode "To=${SMS_TO}" \
    --data-urlencode "Body=[${TITLE}] ${MESSAGE}" >/dev/null
  echo "sms: sent to ${SMS_TO}"
fi
