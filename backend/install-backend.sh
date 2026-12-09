#!/usr/bin/env bash
# DIST 加速器後台：安裝／更新（在 GCP 那台 Debian 12 上執行）
#
# 第一次安裝：sudo bash install-backend.sh gapi.dist.gg 34.80.195.75
# 之後更新程式：sudo bash install-backend.sh gapi.dist.gg 34.80.195.75
#   （資料庫、帳號、管理員密碼都會保留）
#
# 執行前：
#   1. DNS 已經把 gapi.dist.gg 指到這台的 IP（Cloudflare 的話請用「僅 DNS」灰色雲朵）
#   2. GCP 防火牆已開放 TCP 80、443
#   3. app.py 和 requirements.txt 跟這個腳本放在同一個資料夾

set -euo pipefail

DOMAIN="${1:-}"
ENTRY="${2:-}"
APP_DIR="/opt/distaccel"
DATA_DIR="/var/lib/distaccel"
DB="$DATA_DIR/distaccel.db"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $EUID -ne 0 ]]; then echo "請用 sudo 執行" >&2; exit 1; fi
if [[ -z "$DOMAIN" || -z "$ENTRY" ]]; then
  echo "用法：sudo bash $0 網域 入口IP   例：sudo bash $0 gapi.dist.gg 34.80.195.75" >&2
  exit 1
fi
for f in app.py requirements.txt; do
  [[ -f "$SRC/$f" ]] || { echo "找不到 $SRC/$f" >&2; exit 1; }
done

echo "==> 安裝系統套件（python、caddy）"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv caddy curl >/dev/null

echo "==> 建立系統帳號與資料夾"
id distaccel >/dev/null 2>&1 || useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin distaccel
mkdir -p "$APP_DIR" "$DATA_DIR"
install -m 644 "$SRC/app.py" "$SRC/requirements.txt" "$APP_DIR/"
chown -R distaccel:distaccel "$DATA_DIR"
chmod 700 "$DATA_DIR"

echo "==> 安裝 Python 套件"
[[ -d "$APP_DIR/venv" ]] || python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
"$APP_DIR/venv/bin/pip" install -q -r "$APP_DIR/requirements.txt"

run_app() {
  sudo -u distaccel env DISTACCEL_DB="$DB" "$APP_DIR/venv/bin/python" "$APP_DIR/app.py" "$@"
}

FIRST_INSTALL=0
[[ -f "$DB" ]] || FIRST_INSTALL=1

echo "==> 初始化資料庫"
run_app init --entry "$ENTRY"

echo "==> 設定 systemd 服務"
cat > /etc/systemd/system/distaccel.service <<EOF
[Unit]
Description=DIST accelerator backend
After=network-online.target

[Service]
User=distaccel
Group=distaccel
WorkingDirectory=$APP_DIR
Environment=DISTACCEL_DB=$DB
ExecStart=$APP_DIR/venv/bin/uvicorn app:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable distaccel >/dev/null 2>&1
systemctl restart distaccel

echo "==> 設定 Caddy（自動申請 HTTPS 憑證）"
cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
	encode gzip
	reverse_proxy 127.0.0.1:8000
}
EOF
systemctl enable caddy >/dev/null 2>&1
systemctl reload caddy 2>/dev/null || systemctl restart caddy

sleep 2
if curl -fsS http://127.0.0.1:8000/api/health >/dev/null; then
  echo "後台運作中 ✅"
else
  echo "後台沒有正常啟動，請看：journalctl -u distaccel -n 50" >&2
  exit 1
fi

if [[ $FIRST_INSTALL -eq 1 ]]; then
  echo
  echo "==> 第一次安裝：設定管理員密碼（至少 10 個字元）"
  run_app set-admin-password
  echo
  echo "==> 產生 DMIT 同步用 token（裝 DMIT 同步程式時會用到）"
  run_app new-agent-token
fi

echo
echo "完成！"
echo "管理後台：https://$DOMAIN/admin"
echo "（憑證第一次申請可能要等 1 分鐘；如果打不開，看：journalctl -u caddy -n 50）"
