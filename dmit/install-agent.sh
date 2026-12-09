#!/usr/bin/env bash
# DMIT 同步程式：每分鐘從後台拉最新的使用者名單，有變動才更新 sing-box
#
# 用法（在 DMIT 上用 root 執行）：
#   bash install-agent.sh https://gapi.dist.gg 後台給的token
#
# 裝好之後，sing-box 的使用者就由後台管理，不要再用 setup-accelerator.sh。

set -euo pipefail

URL="${1:-}"
TOKEN="${2:-}"

if [[ $EUID -ne 0 ]]; then echo "請用 root 執行" >&2; exit 1; fi
if [[ -z "$URL" || -z "$TOKEN" ]]; then
  echo "用法：bash $0 https://gapi.dist.gg 後台給的token" >&2
  exit 1
fi
command -v sing-box >/dev/null || { echo "找不到 sing-box，請先安裝" >&2; exit 1; }

echo "==> 寫入設定 /etc/distaccel-agent.env"
umask 077
cat > /etc/distaccel-agent.env <<EOF
DISTACCEL_URL=${URL%/}
DISTACCEL_TOKEN=$TOKEN
EOF
chmod 600 /etc/distaccel-agent.env

echo "==> 安裝 /usr/local/bin/distaccel-agent"
cat > /usr/local/bin/distaccel-agent <<'AGENT'
#!/usr/bin/env bash
# 從後台拉 sing-box 設定；跟現在的一樣就什麼都不做
set -euo pipefail
source /etc/distaccel-agent.env

CONFIG=/etc/sing-box/config.json
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

if ! curl -fsS --max-time 15 -H "Authorization: Bearer $DISTACCEL_TOKEN" \
     "$DISTACCEL_URL/internal/singbox" -o "$TMP"; then
  echo "無法從後台取得設定，維持現狀" >&2
  exit 1
fi

if [[ -f "$CONFIG" ]] && cmp -s "$TMP" "$CONFIG"; then
  exit 0
fi

if ! sing-box check -c "$TMP"; then
  echo "後台給的設定檢查失敗，維持現狀" >&2
  exit 1
fi

[[ -f "$CONFIG" ]] && cp "$CONFIG" "$CONFIG.bak"
install -m 600 "$TMP" "$CONFIG"
systemctl restart sing-box
echo "sing-box 設定已更新並重新啟動"
AGENT
chmod 700 /usr/local/bin/distaccel-agent

echo "==> 設定每分鐘執行一次"
cat > /etc/systemd/system/distaccel-agent.service <<'EOF'
[Unit]
Description=Sync sing-box users from DIST backend
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/distaccel-agent
EOF

cat > /etc/systemd/system/distaccel-agent.timer <<'EOF'
[Unit]
Description=Run distaccel-agent every minute

[Timer]
OnBootSec=30
OnUnitActiveSec=60
AccuracySec=5

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now distaccel-agent.timer >/dev/null 2>&1

echo "==> 先手動同步一次"
if /usr/local/bin/distaccel-agent; then
  echo "同步成功 ✅"
else
  echo "同步失敗，請確認網址和 token 是否正確" >&2
  exit 1
fi

echo
echo "完成！之後看同步記錄：journalctl -u distaccel-agent -n 20"
