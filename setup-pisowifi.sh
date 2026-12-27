#!/bin/sh
# setup-pisowifi.sh
# One-command installer for a Ruijie Reyee RG-EW1200G PRO already running OpenWrt 24.10.0
# Usage on router SSH:  sh /tmp/setup-pisowifi.sh
set -e

echo "==> [1/6] Setting up PisoWiFi directories..."
mkdir -p /etc/pisowifi /tmp/pisowifi /www/pisowifi /www/cgi-bin /etc/nftables.d

echo "==> [2/6] Configuring gateway 10.0.0.1/24 & DHCP..."
uci set network.lan.ipaddr='10.0.0.1'
uci set network.lan.netmask='255.255.255.0'
uci set dhcp.lan.start='10'
uci set dhcp.lan.limit='220'
uci set dhcp.lan.leasetime='12h'
uci -q delete dhcp.lan.dhcp_option
uci add_list dhcp.lan.dhcp_option='3,10.0.0.1'
uci add_list dhcp.lan.dhcp_option='6,10.0.0.1'
uci commit network
uci commit dhcp

echo "==> [3/6] Writing automatic rate settings & coinslot secret..."
cat <<'EOF' > /etc/pisowifi/config.json
{
  "hardware": "Ruijie Reyee RG-EW1200G PRO v1.1",
  "openwrt": "24.10.0",
  "gatewayIp": "10.0.0.1",
  "shopName": "KantoNet PisoWiFi",
  "welcomeTagline": "Mabilis na Fiber WiFi para sa Barangay — Insert Coin & Connect",
  "contactInfo": "GCash / Support: 0917-555-0192",
  "announcement": "Gaming priority enabled (MLBB, CODM, Valorant, Roblox). Anti-tethering active.",
  "allowPause": true,
  "minPauseRemainingMin": 5,
  "maxPausePerDay": 5,
  "autoRateBonus": true,
  "rates": [
    {
      "pesos": 1,
      "minutes": 6,
      "bonusMinutes": 0,
      "label": "Quick Browse"
    },
    {
      "pesos": 5,
      "minutes": 30,
      "bonusMinutes": 5,
      "label": "Standard"
    },
    {
      "pesos": 10,
      "minutes": 60,
      "bonusMinutes": 20,
      "label": "Sulit Pack"
    },
    {
      "pesos": 20,
      "minutes": 120,
      "bonusMinutes": 60,
      "label": "All-Afternoon"
    }
  ],
  "bandwidth": {
    "userDownloadMbps": 10,
    "userUploadMbps": 5,
    "wanDownloadMbps": 150,
    "wanUploadMbps": 100
  },
  "coinslot": {
    "mode": "esp8266_wifi",
    "deviceLabel": "ESP8266-Coinbox-01",
    "webhookSecret": "rj1200g-pwf-8841c2",
    "coinCountdownSec": 25,
    "acceptedCoins": [
      1,
      5,
      10,
      20
    ]
  },
  "protection": {
    "antiTethering": true,
    "forcedTtl": 64,
    "antiTorrent": true,
    "gamingPriority": true,
    "dscpClass": "CS5"
  }
}
EOF

echo "==> [4/6] Writing firewall rules (Anti-Tether TTL=64, Anti-Torrent, Gaming QoS)..."
cat <<'EOF' > /etc/nftables.d/20-pisowifi-protect.nft
#!/usr/sbin/nft -f
# Ruijie Reyee RG-EW1200G PRO PisoWiFi Protection Ruleset
# Loaded automatically by OpenWrt fw4 from /etc/nftables.d/20-pisowifi-protect.nft

table inet pisowifi {
  # Authorized client MAC addresses managed dynamically by /usr/bin/pisowifi-daemon.sh
  set authorized_macs {
    type ether_addr
    flags dynamic, timeout
    timeout 24h
  }

  # Coinslot ESP8266/ESP32 webhook allowlist
  set coinslot_ips {
    type ipv4_addr
    flags timeout
  }

  chain pisowifi_forward {
    type filter hook forward priority filter - 5; policy accept;

    # Always allow established replies
    ct state established,related accept

    # Drop torrent traffic even for paid clients
    # Anti-Torrent: drop BitTorrent peer ports & uTP/DHT traffic
    tcp dport { 6881-6889, 51413 } drop counter comment "block-bt-tcp"
    udp dport { 6881-6889, 51413 } drop counter comment "block-bt-udp"
    udp dport { 6771, 6881, 7881, 8999, 1337 } drop counter comment "block-bt-dht"
    ip saddr 10.0.0.0/24 tcp sport { 6881-6889 } drop counter comment "block-bt-seed"

    # Block unauthenticated clients from WAN (allow authorized MACs only)
    iifname "br-lan" oifname "wan" ether saddr @authorized_macs accept
    iifname "br-lan" oifname "wan" reject with icmp type admin-prohibited
  }

  chain pisowifi_gaming_qos {
    type filter hook forward priority mangle; policy accept;
    # Mobile Legends: Bang Bang (UDP)
    udp dport { 5000-5221,5500-5600,30000-30300 } ip dscp set cs5 counter comment "game-mlbb-udp"
    # Mobile Legends: Bang Bang (TCP)
    tcp dport { 30000-30300 } ip dscp set cs5 counter comment "game-mlbb-tcp"
    # Call of Duty: Mobile (UDP)
    udp dport { 7085-7995,10000-10099,17000-20000 } ip dscp set cs5 counter comment "game-codm-udp"
    # Call of Duty: Mobile (TCP)
    tcp dport { 3013,10000-10099 } ip dscp set cs5 counter comment "game-codm-tcp"
    # Valorant / Riot Games (UDP)
    udp dport { 7000-8000,8180-8181 } ip dscp set cs5 counter comment "game-valorant-udp"
    # Valorant / Riot Games (TCP)
    tcp dport { 2099,5222-5223,8393-8400 } ip dscp set cs5 counter comment "game-valorant-tcp"
    # Roblox (UDP)
    udp dport { 49152-65535 } ip dscp set cs5 counter comment "game-roblox-udp"
    # Free Fire / Garena (UDP)
    udp dport { 7006,10001-10009,17000-17010 } ip dscp set cs5 counter comment "game-freefire-udp"
    # Free Fire / Garena (TCP)
    tcp dport { 39003,39698,39779 } ip dscp set cs5 counter comment "game-freefire-tcp"
    # Dota 2 / Steam Relay (UDP)
    udp dport { 27000-27100 } ip dscp set cs5 counter comment "game-dota2-udp"
    # Dota 2 / Steam Relay (TCP)
    tcp dport { 27015-27030 } ip dscp set cs5 counter comment "game-dota2-tcp"
  }

  chain pisowifi_mangle_post {
    type filter hook postrouting priority mangle; policy accept;
    # Anti-Tethering: lock IPv4 TTL to 64 so phone hotspots drop packets
    oifname "br-lan" ip ttl set 64 counter comment "anti-tether-ttl-down"
    oifname "wan" ip ttl set 64 counter comment "anti-tether-ttl-up"
    oifname "br-lan" ip6 hoplimit set 64 counter comment "anti-tether-hl-down"
}

  chain pisowifi_redirect {
    type nat hook prerouting priority dstnat - 10; policy accept;
    # Skip redirect for already authorized clients
    iifname "br-lan" ether saddr @authorized_macs return
    # Skip redirect for coinslot webhook and gateway itself
    iifname "br-lan" ip daddr 10.0.0.1 return
    iifname "br-lan" tcp dport 80 dnat ip to 10.0.0.1:80
  }
}

EOF

echo "==> [5/6] Installing portal HTML, daemon, and CGI API..."
cat <<'EOF' > /www/pisowifi/index.html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>KantoNet PisoWiFi — PisoWiFi</title>
  <style>
    *{box-sizing:border-box;margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
    body{background:#f5f7f9;color:#0f172a;padding:16px;min-height:100vh;display:flex;align-items:center;justify-content:center}
    .card{width:100%;max-width:420px;background:#fff;border:1px solid #e2e7ee;border-radius:14px;overflow:hidden}
    .hero{background:#0d6e6e;color:#fff;padding:24px 20px}
    .hero h1{font-size:20px;font-weight:700;margin-bottom:4px}
    .hero p{font-size:13px;opacity:.9}
    .body{padding:20px}
    .timer{background:#f5f7f9;border:1px solid #e2e7ee;border-radius:10px;padding:16px;text-align:center;margin-bottom:16px}
    .timer .val{font-family:monospace;font-size:32px;font-weight:700;color:#0d6e6e}
    .timer .meta{font-size:12px;color:#475569;margin-top:4px}
    .btn{width:100%;padding:12px 16px;border:none;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer;margin-bottom:8px}
    .btn-primary{background:#0d6e6e;color:#fff}
    .btn-secondary{background:#e2e7ee;color:#0f172a}
    table{width:100%;border-collapse:collapse;font-size:13px;margin-top:12px}
    th,td{padding:8px 4px;border-bottom:1px solid #e2e7ee;text-align:left}
    th{color:#475569;font-weight:600}
    .note{font-size:12px;color:#475569;margin-top:12px;line-height:1.4}
  </style>
</head>
<body>
  <main class="card">
    <header class="hero">
      <h1>KantoNet PisoWiFi</h1>
      <p>Mabilis na Fiber WiFi para sa Barangay — Insert Coin & Connect</p>
    </header>
    <section class="body">
      <div class="timer">
        <div class="val" id="clock">00:00</div>
        <div class="meta" id="meta">Checking 10.0.0.1 session...</div>
      </div>
      <button class="btn btn-primary" onclick="refresh()">Refresh Session / Connect</button>
      <button class="btn btn-secondary" onclick="togglePause()" id="pauseBtn">Pause Time</button>
      <table>
        <thead><tr><th>Amount</th><th>Time</th><th>Plan</th></tr></thead>
        <tbody>
          <tr><td>₱1</td><td>6 min</td><td>Quick Browse</td></tr>
          <tr><td>₱5</td><td>35 min</td><td>Standard</td></tr>
          <tr><td>₱10</td><td>80 min</td><td>Sulit Pack</td></tr>
          <tr><td>₱20</td><td>180 min</td><td>All-Afternoon</td></tr>
        </tbody>
      </table>
      <p class="note">Gaming priority enabled (MLBB, CODM, Valorant, Roblox). Anti-tethering active.<br/>Limit: 10 Mbps down / 5 Mbps up · GCash / Support: 0917-555-0192</p>
    </section>
  </main>
  <script>
    var paused = false, expiresAt = 0;
    function fmt(s){s=Math.max(0,Math.floor(s));var h=Math.floor(s/3600),m=Math.floor((s%3600)/60),x=s%60;return(h?String(h).padStart(2,'0')+':':'')+String(m).padStart(2,'0')+':'+String(x).padStart(2,'0');}
    function refresh(){
      fetch('/cgi-bin/pisowifi?action=status').then(r=>r.json()).then(d=>{
        var s=d.session||{};paused=!!s.paused;
        expiresAt = paused ? Math.floor(Date.now()/1000)+(s.pausedRemaining||0) : (s.expiresAt||0);
        document.getElementById('meta').textContent = (d.ip||'--')+' · '+(d.mac||'--')+(paused?' · Paused':'');
        var pb=document.getElementById('pauseBtn');if(pb)pb.textContent=paused?'Resume Time':'Pause Time';
      });
    }
    function togglePause(){
      fetch('/cgi-bin/pisowifi?action='+(paused?'resume':'pause')).then(()=>refresh());
    }
    setInterval(()=>{
      var rem = paused ? (expiresAt - Math.floor(Date.now()/1000)) : (expiresAt - Math.floor(Date.now()/1000));
      document.getElementById('clock').textContent = fmt(Math.max(0,rem));
    },1000);
    refresh();
  </script>
</body>
</html>

EOF
cat <<'EOF' > /www/cgi-bin/pisowifi
#!/bin/sh
# /www/cgi-bin/pisowifi
# CGI endpoint for captive portal user dashboard & ESP8266/ESP32 coinslot pulses

CONFIG_FILE="/etc/pisowifi/config.json"
SESSIONS_FILE="/tmp/pisowifi/sessions.json"
LEDGER_FILE="/etc/pisowifi/sales.jsonl"
SECRET="rj1200g-pwf-8841c2"

echo "Content-Type: application/json"
echo "Access-Control-Allow-Origin: *"
echo ""

get_param() {
  echo "$QUERY_STRING" | tr '&' '\n' | grep "^$1=" | head -n1 | cut -d'=' -f2-
}

ACTION=$(get_param action)
CLIENT_IP="${REMOTE_ADDR:-0.0.0.0}"
CLIENT_MAC=$(awk -v ip="$CLIENT_IP" '$1==ip {print $4}' /proc/net/arp | head -n1)
[ -z "$CLIENT_MAC" ] && CLIENT_MAC="00:00:00:00:00:00"
NOW=$(date +%s)

mkdir -p /tmp/pisowifi /etc/pisowifi
[ -f "$SESSIONS_FILE" ] || echo '[]' > "$SESSIONS_FILE"
[ -f "$LEDGER_FILE" ] || touch "$LEDGER_FILE"

calc_minutes() {
  local AMT="$1"
  jq -r --argjson amt "$AMT" '
    (.rates | sort_by(-.pesos)) as $tiers |
    reduce $tiers[] as $t ({rem: $amt, min: 0};
      if .rem >= $t.pesos then
        ((.rem / $t.pesos) | floor) as $c |
        { rem: (.rem - ($c * $t.pesos)), min: (.min + ($c * ($t.minutes + ($t.bonusMinutes // 0)))) }
      else . end
    ) | .min
  ' "$CONFIG_FILE"
}

case "$ACTION" in
  config)
    cat "$CONFIG_FILE"
    ;;
  status)
    SESS=$(jq -c --arg mac "$CLIENT_MAC" 'map(select(.mac == $mac)) | .[0] // {}' "$SESSIONS_FILE")
    printf '{"ip":"%s","mac":"%s","now":%s,"session":%s}\n' "$CLIENT_IP" "$CLIENT_MAC" "$NOW" "$SESS"
    ;;
  coin)
    TOKEN=$(get_param secret)
    AMT=$(get_param amount)
    TARGET_MAC=$(get_param mac)
    [ -z "$TARGET_MAC" ] && TARGET_MAC="$CLIENT_MAC"
    if [ "$TOKEN" != "$SECRET" ]; then
      echo '{"ok":false,"error":"Invalid coinslot secret"}'
      exit 0
    fi
    MINS=$(calc_minutes "${AMT:-0}")
    ADD_SEC=$((MINS * 60))
    TMP=$(mktemp)
    jq --arg mac "$TARGET_MAC" --arg ip "$CLIENT_IP" --argjson add "$ADD_SEC" --argjson amt "${AMT:-0}" --argjson now "$NOW" '
      if any(.[]; .mac == $mac) then
        map(if .mac == $mac then
          .expiresAt = (if (.expiresAt // 0) > $now then .expiresAt + $add else $now + $add end)
          | .paused = false
          | .paidPhp = ((.paidPhp // 0) + $amt)
        else . end)
      else
        . + [{ mac: $mac, ip: $ip, expiresAt: ($now + $add), paused: false, paidPhp: $amt, classId: (10 + (length % 200)) }]
      end
    ' "$SESSIONS_FILE" > "$TMP" && mv "$TMP" "$SESSIONS_FILE"
    printf '{"ts":%s,"source":"coin","amountPhp":%s,"minutes":%s,"mac":"%s"}\n' "$NOW" "${AMT:-0}" "$MINS" "$TARGET_MAC" >> "$LEDGER_FILE"
    nft add element inet pisowifi authorized_macs "{ $TARGET_MAC timeout ${ADD_SEC}s }" 2>/dev/null || true
    printf '{"ok":true,"amountPhp":%s,"minutesAdded":%s,"mac":"%s"}\n' "${AMT:-0}" "$MINS" "$TARGET_MAC"
    ;;
  pause)
    TMP=$(mktemp)
    jq --arg mac "$CLIENT_MAC" --argjson now "$NOW" '
      map(if .mac == $mac and (.paused | not) and (.expiresAt > $now) then
        .pausedRemaining = (.expiresAt - $now) | .paused = true
      else . end)
    ' "$SESSIONS_FILE" > "$TMP" && mv "$TMP" "$SESSIONS_FILE"
    nft delete element inet pisowifi authorized_macs "{ $CLIENT_MAC }" 2>/dev/null || true
    echo '{"ok":true,"paused":true}'
    ;;
  resume)
    TMP=$(mktemp)
    jq --arg mac "$CLIENT_MAC" --argjson now "$NOW" '
      map(if .mac == $mac and .paused == true then
        .expiresAt = ($now + (.pausedRemaining // 0)) | .pausedRemaining = 0 | .paused = false
      else . end)
    ' "$SESSIONS_FILE" > "$TMP" && mv "$TMP" "$SESSIONS_FILE"
    echo '{"ok":true,"paused":false}'
    ;;
  admin_stats)
    TOTAL=$(jq -s 'map(.amountPhp) | add // 0' "$LEDGER_FILE" 2>/dev/null || echo 0)
    COINS=$(wc -l < "$LEDGER_FILE" 2>/dev/null || echo 0)
    SESSIONS=$(cat "$SESSIONS_FILE" 2>/dev/null || echo '[]')
    printf '{"totalRevenuePhp":%s,"transactions":%s,"sessions":%s}\n' "$TOTAL" "$COINS" "$SESSIONS"
    ;;
  *)
    echo '{"ok":false,"error":"Unknown action"}'
    ;;
esac

EOF
cat <<'EOF' > /usr/bin/pisowifi-daemon.sh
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

EOF
chmod +x /www/cgi-bin/pisowifi /usr/bin/pisowifi-daemon.sh

echo "==> [6/6] Enabling auto-start & reloading OpenWrt services..."
grep -q pisowifi-daemon /etc/rc.local || sed -i '/^exit 0/i /usr/bin/pisowifi-daemon.sh &' /etc/rc.local
uci set uhttpd.main.home='/www/pisowifi'
uci set uhttpd.main.listen_http='10.0.0.1:80'
uci set uhttpd.main.cgi_prefix='/cgi-bin'
uci set uhttpd.main.error_page='/index.html'
uci commit uhttpd
/etc/init.d/network restart
/etc/init.d/dnsmasq restart
/etc/init.d/firewall restart
/etc/init.d/uhttpd restart
echo "TAPOS NA! Buksan ang http://10.0.0.1 sa browser."
