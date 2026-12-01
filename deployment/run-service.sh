#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "$1" in
 native) if [ -n "${VISTA_INTERFACE:-}" ]; then exec .venv/bin/python cli.py native --interface "$VISTA_INTERFACE"; else exec .venv/bin/python cli.py native; fi ;;
 dashboard) exec .venv/bin/python cli.py serve ;;
 notifications) exec .venv/bin/python cli.py notify-worker ;;
 suricata) exec .venv/bin/python cli.py monitor "${VISTA_EVE_FILE:-/var/log/suricata/eve.json}" ;;
 auth) exec .venv/bin/python cli.py monitor-auth "${VISTA_AUTH_FILE:-/var/log/auth.log}" ;;
 fail2ban) exec .venv/bin/python cli.py monitor-fail2ban "${VISTA_FAIL2BAN_FILE:-/var/log/fail2ban.log}" ;;
 *) echo 'Unknown service instance' >&2; exit 2 ;;
esac
