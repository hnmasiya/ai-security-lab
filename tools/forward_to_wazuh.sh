#!/usr/bin/env bash
# Sends new lab events to the Wazuh manager. Use --once, or leave running.
cd "$(dirname "$0")/.." || exit 1
LOG=logs/ai_assistant.jsonl
STATE=logs/.wazuh_offset
MANAGER="${MANAGER:-single-node-wazuh.manager-1}"
touch "$LOG"
# First use: treat existing lines as already sent.
[ -f "$STATE" ] || wc -l < "$LOG" > "$STATE"
[ "${1:-}" = "--init" ] && exit 0

send() {
  local sent total
  sent=$(cat "$STATE"); total=$(wc -l < "$LOG")
  [ "$total" -lt "$sent" ] && sent=0
  [ "$total" -gt "$sent" ] || return 0
  sed -n "$((sent + 1)),${total}p" "$LOG" |
    docker exec -i "$MANAGER" sh -c 'cat >> /var/ossec/logs/ai-security-lab.jsonl' &&
    echo "$total" > "$STATE"
}

if [ "${1:-}" = "--once" ]; then send; exit; fi
stop=""
trap 'stop=1' INT TERM
while [ -z "$stop" ]; do send; sleep 5; done
