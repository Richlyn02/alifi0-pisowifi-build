#!/bin/sh
# /usr/bin/pisowifi-daemon.sh
# Lightweight POSIX session manager, nftables MAC authorizer & tc bandwidth limiter
# Tuned for Ruijie RG-EW1200G PRO (128MB RAM, MT7621 dual-core)

STATE_DIR="/tmp/pisowifi"
LEDGER_FILE="/etc/pisowifi/sales.jsonl"
SESSIONS_FILE="$STATE_DIR/sessions.json"
IF_LAN="br-lan"
DOWN_RATE="10000kbit"
UP_RATE="5000kbit"

mkdir -p "$STATE_DIR" /etc/pisowifi
[ -f "$SESSIONS_FILE" ] || echo '[]' > "$SESSIONS_FILE"
[ -f "$LEDGER_FILE" ] || touch "$LEDGER_FILE"

init_tc_root() {
  tc qdisc replace dev "$IF_LAN" root handle 1: htb default 99 2>/dev/null || true
  tc class replace dev "$IF_LAN" parent 1: classid 1:99 htb rate 256kbit ceil 512kbit 2>/dev/null || true
}

apply_client_limit() {
  local IP="$1"
  local ID="$2"
  tc class replace dev "$IF_LAN" parent 1: classid 1:"$ID" htb rate "$DOWN_RATE" ceil "$DOWN_RATE" 2>/dev/null || true
  tc filter replace dev "$IF_LAN" protocol ip parent 1: prio 1 u32 match ip dst "$IP/32" flowid 1:"$ID" 2>/dev/null || true
  # Upload shaping cap hint: $UP_RATE handled on WAN ingress IFB / CAKE
}

authorize_mac() {
  local MAC="$1"
  local SEC="$2"
  nft add element inet pisowifi authorized_macs "{ $MAC timeout ${SEC}s }" 2>/dev/null || true
}

revoke_mac() {
  local MAC="$1"
  nft delete element inet pisowifi authorized_macs "{ $MAC }" 2>/dev/null || true
}

init_tc_root
logger -t pisowifi "Started PisoWiFi daemon (down=$DOWN_RATE up=$UP_RATE)"

while true; do
  NOW=$(date +%s)
  if [ -s "$SESSIONS_FILE" ]; then
    jq -c '.[]' "$SESSIONS_FILE" 2>/dev/null | while read -r row; do
      MAC=$(echo "$row" | jq -r '.mac')
      IP=$(echo "$row" | jq -r '.ip')
      EXP=$(echo "$row" | jq -r '.expiresAt // 0')
      PAUSED=$(echo "$row" | jq -r '.paused // false')
      ID=$(echo "$row" | jq -r '.classId // 10')
      if [ "$PAUSED" = "true" ] || [ "$EXP" -le "$NOW" ]; then
        revoke_mac "$MAC"
      else
        REM=$((EXP - NOW))
        authorize_mac "$MAC" "$REM"
        apply_client_limit "$IP" "$ID"
      fi
    done
  fi
  sleep 5
done
