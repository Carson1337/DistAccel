#!/usr/bin/env bash
# DMIT 同步程式：每分鐘從後台拉最新的設定，有變動才更新 sing-box
#
# 用法（在 DMIT 上用 root 執行）：
#   bash install-agent.sh https://gapi.dist.gg 後台給的token
#
# 裝好之後，sing-box 的使用者就由後台管理，不要再用 setup-accelerator.sh。
# 會裝兩個東西：
#   distaccel-agent（每分鐘）：同步 sing-box 設定、下載中國大陸 IP 清單
#   distaccel-usage（常駐）  ：伺服器端每人流量統計，回報後台
# 要更新時重新執行本腳本即可。

set -euo pipefail

URL="${1:-}"
TOKEN="${2:-}"

if [[ $EUID -ne 0 ]]; then echo "請用 root 執行" >&2; exit 1; fi
if [[ -z "$URL" || -z "$TOKEN" ]]; then
  echo "用法：bash $0 https://gapi.dist.gg 後台給的token" >&2
  exit 1
fi
command -v sing-box >/dev/null || { echo "找不到 sing-box，請先安裝" >&2; exit 1; }
command -v python3 >/dev/null || { apt-get update -qq && apt-get install -y -qq python3 >/dev/null; }

echo "==> 寫入設定 /etc/distaccel-agent.env"
umask 077
cat > /etc/distaccel-agent.env <<ENVFILE
DISTACCEL_URL=${URL%/}
DISTACCEL_TOKEN=$TOKEN
ENVFILE
chmod 600 /etc/distaccel-agent.env
umask 022

echo "==> 安裝 /usr/local/bin/distaccel-agent"
cat > /usr/local/bin/distaccel-agent <<'AGENT'
#!/usr/bin/env bash
# 從後台拉 sing-box 設定；跟現在的一樣就什麼都不做
set -euo pipefail
source /etc/distaccel-agent.env

CONFIG=/etc/sing-box/config.json
GEOIP=/etc/sing-box/geoip-cn.srs
GEOIP_URL="https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"
TMP="$(mktemp)"
GTMP="$(mktemp)"
trap 'rm -f "$TMP" "$GTMP"' EXIT

# 中國大陸 IP 清單（目的地限制要用）：沒有或超過 30 天就重新下載；失敗就沿用舊的
if [[ ! -s "$GEOIP" ]] || [[ -n "$(find "$GEOIP" -mtime +30 2>/dev/null)" ]]; then
  if curl -fsSL --max-time 60 "$GEOIP_URL" -o "$GTMP" && [[ $(stat -c %s "$GTMP") -gt 10000 ]]; then
    install -m 644 "$GTMP" "$GEOIP"
    echo "geoip-cn.srs 已更新"
  else
    echo "geoip-cn.srs 下載失敗，沿用現有檔案" >&2
  fi
fi

if ! curl -fsS --max-time 15 -H "Authorization: Bearer $DISTACCEL_TOKEN" \
     "$DISTACCEL_URL/internal/singbox" -o "$TMP"; then
  echo "無法從後台取得設定，維持現狀" >&2
  exit 1
fi

if [[ -f "$CONFIG" ]] && cmp -s "$TMP" "$CONFIG"; then
  exit 0
fi

# 檢查失敗（例如 geoip-cn.srs 還沒下載成功）就保留舊設定，不會斷線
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

echo "==> 安裝流量統計程式 /usr/local/bin/distaccel-usage"
cat > /usr/local/bin/distaccel-usage <<'USAGE'
#!/usr/bin/env python3
"""每 3 秒讀 sing-box 本機統計介面，依使用者（出口 u-<id>）加總流量，每 30 秒回報後台。

這是伺服器端實際量到的數字，朋友那邊改不了。限制：兩次讀取之間就結束的連線，
最後那幾秒的流量會少算（遊戲、語音都是長連線，影響很小）。
"""
import json
import re
import sys
import time
import urllib.error
import urllib.request

ENV = "/etc/distaccel-agent.env"
CONFIG = "/etc/sing-box/config.json"
POLL_SEC = 3
REPORT_SEC = 30
TAG = re.compile(r"^u-\d{1,9}$")


def load_env():
    env = {}
    with open(ENV) as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                env[k] = v
    return env["DISTACCEL_URL"].rstrip("/"), env["DISTACCEL_TOKEN"]


def clash_info():
    with open(CONFIG) as f:
        c = json.load(f).get("experimental", {}).get("clash_api") or {}
    return c.get("external_controller"), c.get("secret", "")


def get_json(url, secret):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {secret}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def post_usage(base, token, users):
    req = urllib.request.Request(
        f"{base}/internal/usage", data=json.dumps({"users": users}).encode(), method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status == 200


def tally(connections, seen, pending):
    """把這次讀到的連線跟上次比，差額加進 pending；回傳新的 seen。"""
    now_seen = {}
    for conn in connections or []:
        tag = next((t for t in conn.get("chains") or [] if TAG.match(str(t))), None)
        if not tag:
            continue
        cid = conn.get("id")
        up, down = int(conn.get("upload", 0)), int(conn.get("download", 0))
        _, pu, pd = seen.get(cid, (tag, 0, 0))
        du, dd = max(0, up - pu), max(0, down - pd)
        if du or dd:
            acc = pending.setdefault(tag, [0, 0])
            acc[0] += du
            acc[1] += dd
        now_seen[cid] = (tag, up, down)
    return now_seen


def main():
    base, token = load_env()
    seen = {}      # 連線 id → (tag, up, down)
    pending = {}   # tag → [up, down]（還沒回報成功的）
    last_report = time.time()
    while True:
        try:
            addr, secret = clash_info()
            if addr:
                seen = tally(get_json(f"http://{addr}/connections", secret).get("connections"), seen, pending)
        except (OSError, ValueError, urllib.error.URLError) as e:
            seen = {}  # sing-box 重啟中或還沒開，下次重新開始算
            print(f"讀取 sing-box 統計失敗：{e}", file=sys.stderr, flush=True)

        if time.time() - last_report >= REPORT_SEC:
            last_report = time.time()
            if pending:
                try:
                    if post_usage(base, token, {t: {"up": v[0], "down": v[1]} for t, v in pending.items()}):
                        pending = {}
                except (OSError, urllib.error.URLError) as e:
                    print(f"回報後台失敗（下次一起送）：{e}", file=sys.stderr, flush=True)
        time.sleep(POLL_SEC)


if __name__ == "__main__":
    main()
USAGE
chmod 700 /usr/local/bin/distaccel-usage

echo "==> 設定 systemd"
cat > /etc/systemd/system/distaccel-agent.service <<'UNIT'
[Unit]
Description=Sync sing-box config from DIST backend
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/distaccel-agent
UNIT

cat > /etc/systemd/system/distaccel-agent.timer <<'UNIT'
[Unit]
Description=Run distaccel-agent every minute

[Timer]
OnBootSec=30
OnUnitActiveSec=60
AccuracySec=5

[Install]
WantedBy=timers.target
UNIT

cat > /etc/systemd/system/distaccel-usage.service <<'UNIT'
[Unit]
Description=Report per-user traffic from sing-box to DIST backend
After=network-online.target sing-box.service

[Service]
ExecStart=/usr/local/bin/distaccel-usage
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now distaccel-agent.timer >/dev/null 2>&1

echo "==> 先手動同步一次"
if /usr/local/bin/distaccel-agent; then
  echo "同步成功 ✅"
else
  echo "同步失敗，請確認網址和 token 是否正確（journalctl -u distaccel-agent -n 20）" >&2
  exit 1
fi

systemctl enable distaccel-usage >/dev/null 2>&1
systemctl restart distaccel-usage

echo
echo "完成！"
echo "  同步記錄：journalctl -u distaccel-agent -n 20"
echo "  流量統計：journalctl -u distaccel-usage -n 20"
