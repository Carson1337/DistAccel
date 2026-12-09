"""DIST 加速器後台 v2

- 朋友的 app：POST /api/login → GET /api/config → 連線中每 10 秒 POST /api/heartbeat
- DMIT 同步程式：GET /internal/singbox
- 管理後台：/admin

指令：
  python app.py init --entry 34.80.195.75      建立／升級資料庫
  python app.py set-admin-password             設定管理員密碼
  python app.py new-agent-token                產生 DMIT 同步用 token
  python app.py backup                         備份資料庫＋加密金鑰
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from jinja2 import DictLoader, Environment, select_autoescape

try:
    from zoneinfo import ZoneInfo

    TZ = ZoneInfo("Asia/Taipei")
except Exception:  # pragma: no cover
    TZ = timezone(timedelta(hours=8))

DB_PATH = os.environ.get("DISTACCEL_DB", "/var/lib/distaccel/distaccel.db")
DATA_DIR = os.path.dirname(DB_PATH)
KEY_PATH = os.environ.get("DISTACCEL_KEY", os.path.join(DATA_DIR, "secret.key"))
GEOIP_PATH = os.environ.get("DISTACCEL_GEOIP", os.path.join(DATA_DIR, "geoip.mmdb"))
COOKIE_SECURE = os.environ.get("DISTACCEL_COOKIE_SECURE", "1") == "1"

APP_TOKEN_DAYS = 30
ADMIN_SESSION_HOURS = 12
HEARTBEAT_SEC = 10
ONLINE_TIMEOUT_SEC = 35
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{2,32}$")
EMAIL_RE = re.compile(r"^[^@\s<>\"']+@[^@\s<>\"']+\.[^@\s<>\"']+$")
METHOD = "2022-blake3-aes-128-gcm"
PROXY_NAME = "DIST-HK"

DEFAULT_SETTINGS = {
    "entry_addr": "",
    "port": "24443",
    "processes": "cs2.exe",
    "download_url": "",
    "logo_url": "",
    "mail_from": "",
    "cf_account_id": "",
    "restrict_dest": "1",
    "tcp_allow_domains": (
        "steampowered.com steamcommunity.com steamserver.net steamcontent.com steamstatic.com "
        "steamchina.com steam-chat.com steamusercontent.com valvesoftware.com "
        "5eplay.com 5ewin.com wanmei.com pwesports.cn perfectworld.com.cn csgo.com.cn"
    ),
}

AGENT_CLASH_ADDR = "127.0.0.1:9090"   # DMIT 上 sing-box 的本機統計介面（只聽 127.0.0.1）
GEOIP_CN_PATH = "/etc/sing-box/geoip-cn.srs"
USAGE_MAX_DELTA = 50 * (1 << 30)      # 伺服器單次回報上限
ANOMALY_BYTES = 512 * 1024            # 沒開 App 卻有這麼多流量 → 異常
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


# ================================================================ 資料庫

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  ss_key TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  last_login TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  user_id INTEGER,
  csrf TEXT,
  flash TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  client_session TEXT NOT NULL,
  started_at TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  ended_at TEXT,
  ip TEXT,
  country TEXT,
  app_version TEXT,
  up_bytes INTEGER NOT NULL DEFAULT 0,
  down_bytes INTEGER NOT NULL DEFAULT 0,
  UNIQUE (user_id, client_session)
);
CREATE INDEX IF NOT EXISTS idx_usage_user ON usage_sessions (user_id, started_at);
CREATE TABLE IF NOT EXISTS daily_usage (
  user_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  up_bytes INTEGER NOT NULL DEFAULT 0,
  down_bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, day)
);
CREATE TABLE IF NOT EXISTS ip_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  ip TEXT NOT NULL,
  country TEXT,
  prev_ip TEXT,
  prev_country TEXT,
  changed INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL,
  seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_iplog_user ON ip_log (user_id, seen_at);
CREATE TABLE IF NOT EXISTS server_daily (
  user_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  up_bytes INTEGER NOT NULL DEFAULT 0,
  down_bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, day)
);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  detail TEXT NOT NULL,
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_user ON alerts (user_id, at);
"""

USER_COLUMNS = {
    "email": "TEXT NOT NULL DEFAULT ''",
    "password_enc": "TEXT",
    "last_seen": "TEXT",
    "last_ip": "TEXT",
    "last_country": "TEXT",
    "last_server_seen": "TEXT",
}


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def migrate(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    have = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
    for col, ddl in USER_COLUMNS.items():
        if col not in have:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def today_local() -> str:
    return now().astimezone(TZ).strftime("%Y-%m-%d")


def local_time(s: str | None, fmt: str = "%Y-%m-%d %H:%M") -> str:
    if not s:
        return "—"
    return parse_iso(s).astimezone(TZ).strftime(fmt)


def ago(s: str | None) -> str:
    if not s:
        return "從未"
    sec = int((now() - parse_iso(s)).total_seconds())
    if sec < 60:
        return "剛剛"
    if sec < 3600:
        return f"{sec // 60} 分鐘前"
    if sec < 86400:
        return f"{sec // 3600} 小時前"
    if sec < 86400 * 30:
        return f"{sec // 86400} 天前"
    return local_time(s, "%Y-%m-%d")


def fmt_bytes(n: int | None) -> str:
    n = n or 0
    if n >= 1 << 30:
        return f"{n / (1 << 30):.2f} GB"
    if n >= 1 << 20:
        return f"{n / (1 << 20):.1f} MB"
    if n >= 1 << 10:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def fmt_rate(bps: float | None) -> str:
    bps = bps or 0
    if bps >= 1e9:
        return f"{bps / 1e9:.2f} Gbps"
    if bps >= 1e6:
        return f"{bps / 1e6:.2f} Mbps"
    return f"{bps / 1e3:.1f} Kbps"


def fmt_duration(start: str, end: str) -> str:
    sec = max(0, int((parse_iso(end) - parse_iso(start)).total_seconds()))
    h, rem = divmod(sec, 3600)
    m = rem // 60
    return f"{h} 小時 {m} 分" if h else f"{m} 分"


def get_setting(conn: sqlite3.Connection, key: str) -> str:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if row:
        return row["value"]
    return DEFAULT_SETTINGS.get(key, "")


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


# ================================================================ 加密（可還原的密碼、API token）

_fernet: Fernet | None = None


def fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        if not os.path.exists(KEY_PATH):
            os.makedirs(os.path.dirname(KEY_PATH) or ".", exist_ok=True)
            fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(Fernet.generate_key())
        with open(KEY_PATH, "rb") as f:
            _fernet = Fernet(f.read().strip())
    return _fernet


def encrypt(s: str) -> str:
    return fernet().encrypt(s.encode()).decode()


def decrypt(s: str | None) -> str | None:
    if not s:
        return None
    try:
        return fernet().decrypt(s.encode()).decode()
    except (InvalidToken, ValueError):
        return None


# ================================================================ 密碼雜湊與 token

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt_b64, digest_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except Exception:
        return False


_DUMMY_HASH = hash_password(secrets.token_hex(8))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_ss_key() -> str:
    return base64.b64encode(secrets.token_bytes(16)).decode()


def new_password() -> str:
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(10))


def set_user_password(conn: sqlite3.Connection, user_id: int, password: str) -> None:
    conn.execute(
        "UPDATE users SET password_hash = ?, password_enc = ? WHERE id = ?",
        (hash_password(password), encrypt(password), user_id),
    )


# ================================================================ GeoIP（DB-IP Lite）

_geo_lock = threading.Lock()
_geo_reader = None
_geo_mtime = 0.0


def geo_lookup(ip: str) -> str:
    """回傳兩碼國家代號（例如 TW）；查不到回傳空字串。"""
    global _geo_reader, _geo_mtime
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_reserved:
            return ""
    except ValueError:
        return ""
    try:
        import maxminddb

        with _geo_lock:
            mtime = os.path.getmtime(GEOIP_PATH)
            if _geo_reader is None or mtime != _geo_mtime:
                if _geo_reader is not None:
                    _geo_reader.close()
                _geo_reader = maxminddb.open_database(GEOIP_PATH)
                _geo_mtime = mtime
            rec = _geo_reader.get(ip) or {}
        return ((rec.get("country") or {}).get("iso_code") or "").upper()
    except Exception:
        return ""


COUNTRY_NAMES = {
    "TW": "台灣", "HK": "香港", "MO": "澳門", "CN": "中國", "JP": "日本", "KR": "韓國",
    "SG": "新加坡", "MY": "馬來西亞", "TH": "泰國", "VN": "越南", "PH": "菲律賓", "ID": "印尼",
    "US": "美國", "CA": "加拿大", "GB": "英國", "DE": "德國", "FR": "法國", "NL": "荷蘭",
    "AU": "澳洲", "NZ": "紐西蘭", "IN": "印度", "RU": "俄羅斯",
}


def flag(code: str | None) -> str:
    if not code or len(code) != 2 or not code.isalpha():
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code.upper())


def country_label(code: str | None) -> str:
    if not code:
        return "🌐 未知"
    return f"{flag(code)} {COUNTRY_NAMES.get(code, code)}"


def record_ip(conn: sqlite3.Connection, user: sqlite3.Row, ip: str, source: str) -> None:
    """IP 跟上一次不同就記一筆（標記為變更）；第一次出現也記一筆。"""
    country = geo_lookup(ip)
    prev = user["last_ip"]
    if prev != ip:
        conn.execute(
            "INSERT INTO ip_log (user_id, ip, country, prev_ip, prev_country, changed, source, seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (user["id"], ip, country, prev, user["last_country"], 1 if prev else 0, source, iso(now())),
        )
    conn.execute(
        "UPDATE users SET last_ip = ?, last_country = ? WHERE id = ?", (ip, country, user["id"])
    )


# ================================================================ 登入失敗限制

class RateLimiter:
    def __init__(self, limit: int, window_sec: int):
        self.limit = limit
        self.window = window_sec
        self.fails: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        with self.lock:
            t = time.time()
            hits = [h for h in self.fails.get(key, []) if t - h < self.window]
            self.fails[key] = hits
            return len(hits) >= self.limit

    def fail(self, key: str) -> None:
        with self.lock:
            self.fails.setdefault(key, []).append(time.time())

    def reset(self, key: str) -> None:
        with self.lock:
            self.fails.pop(key, None)


login_limiter = RateLimiter(limit=8, window_sec=600)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


# ================================================================ 即時狀態（記憶體）

LIVE: dict[int, dict] = {}
LIVE_LOCK = threading.Lock()


def live_snapshot() -> dict[int, dict]:
    t = time.time()
    with LIVE_LOCK:
        out = {}
        for uid, s in LIVE.items():
            online = s["connected"] and t - s["ts"] < ONLINE_TIMEOUT_SEC
            out[uid] = {
                "online": online,
                "up_bps": s["up_bps"] if online else 0,
                "down_bps": s["down_bps"] if online else 0,
            }
        return out


# ================================================================ 設定檔產生

def parse_processes(text: str) -> list[str]:
    items = [p.strip() for p in re.split(r"[\s,]+", text) if p.strip()]
    for p in items:
        if not p.lower().endswith(".exe") or re.search(r"[\"'#:,]", p):
            raise ValueError(f"程式名稱格式不對：{p}")
    return items


def yaml_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def build_mihomo_yaml(conn: sqlite3.Connection, user: sqlite3.Row) -> str:
    entry = get_setting(conn, "entry_addr")
    port = int(get_setting(conn, "port"))
    psk = get_setting(conn, "server_psk")
    processes = parse_processes(get_setting(conn, "processes"))
    rules = "\n".join(f"  - PROCESS-NAME,{p},{PROXY_NAME}" for p in processes)
    return f"""# DIST 加速器 - {user['username']}
mode: rule
log-level: warning
ipv6: false
allow-lan: false
find-process-mode: always
unified-delay: true
geo-auto-update: false

proxies:
  - name: {PROXY_NAME}
    type: ss
    server: {yaml_str(entry)}
    port: {port}
    cipher: {METHOD}
    password: {yaml_str(psk + ":" + user['ss_key'])}
    udp: true

tun:
  enable: true
  device: "DIST Direct"
  stack: system
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - any:53

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
  nameserver:
    - 168.95.1.1
    - 1.1.1.1

rules:
{rules}
  - MATCH,DIRECT
"""


def parse_domains(text: str) -> list[str]:
    items = []
    for d in re.split(r"[\s,]+", text.lower()):
        d = d.strip().lstrip("*").lstrip(".")
        if not d:
            continue
        if not DOMAIN_RE.match(d):
            raise ValueError(f"網域格式不對：{d}")
        if d not in items:
            items.append(d)
    return items


def user_tag(user_id: int) -> str:
    return f"u-{user_id}"


def clash_secret(conn: sqlite3.Connection) -> str:
    sec = get_setting(conn, "clash_secret")
    if not sec:
        sec = secrets.token_urlsafe(24)
        set_setting(conn, "clash_secret", sec)
    return sec


def build_singbox_config(conn: sqlite3.Connection) -> dict:
    """DMIT 上 sing-box 的完整設定。

    - 每個使用者一個專屬的 direct 出口（u-<id>），伺服器端就能分辨流量是誰的
    - 限制目的地（可在設定關閉）：擋內網；UDP 全放行（遊戲、語音）；
      TCP 只放行白名單網域與中國大陸 IP，避免金鑰外流被當一般翻牆代理
    """
    users = conn.execute("SELECT id, username, ss_key FROM users WHERE enabled = 1 ORDER BY id").fetchall()
    restrict = get_setting(conn, "restrict_dest") == "1"
    try:
        domains = parse_domains(get_setting(conn, "tcp_allow_domains"))
    except ValueError:
        domains = []

    rules: list[dict] = [
        {"action": "resolve", "server": "local", "strategy": "prefer_ipv4"},
        {"ip_is_private": True, "action": "reject"},
    ]
    route: dict = {"final": "direct", "default_domain_resolver": "local"}
    if restrict:
        tcp_block: list[dict] = [{"network": "tcp"}, {"rule_set": "geoip-cn", "invert": True}]
        if domains:
            tcp_block.append({"domain_suffix": domains, "invert": True})
        rules.append({"type": "logical", "mode": "and", "rules": tcp_block, "action": "reject"})
        route["rule_set"] = [{"type": "local", "tag": "geoip-cn", "format": "binary", "path": GEOIP_CN_PATH}]
    rules += [{"auth_user": [u["username"]], "action": "route", "outbound": user_tag(u["id"])} for u in users]
    route["rules"] = rules

    return {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "inbounds": [
            {
                "type": "shadowsocks",
                "tag": "ss-in",
                "listen": "::",
                "listen_port": int(get_setting(conn, "port")),
                "method": METHOD,
                "password": get_setting(conn, "server_psk"),
                "users": [{"name": u["username"], "password": u["ss_key"]} for u in users],
            }
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}]
        + [{"type": "direct", "tag": user_tag(u["id"])} for u in users],
        "route": route,
        "experimental": {
            "clash_api": {"external_controller": AGENT_CLASH_ADDR, "secret": clash_secret(conn)},
        },
    }


# ================================================================ 備份

BACKUP_DIR = os.environ.get("DISTACCEL_BACKUP_DIR", os.path.join(DATA_DIR, "backups"))
BACKUP_KEEP_DAYS = 14


def snapshot_db(dest: str) -> None:
    """用 SQLite 線上備份 API 拷一份一致的快照（服務運作中也安全）。"""
    src = sqlite3.connect(DB_PATH, timeout=30)
    try:
        out = sqlite3.connect(dest)
        try:
            src.backup(out)
        finally:
            out.close()
    finally:
        src.close()


def list_backups() -> list[str]:
    if not os.path.isdir(BACKUP_DIR):
        return []
    files = [os.path.join(BACKUP_DIR, f) for f in os.listdir(BACKUP_DIR)
             if f.startswith("distaccel-") and f.endswith(".zip")]
    return sorted(files, key=os.path.getmtime)


def backup_zip_bytes() -> bytes:
    import io
    import tempfile
    import zipfile

    with tempfile.TemporaryDirectory() as tmp:
        snap = os.path.join(tmp, "distaccel.db")
        snapshot_db(snap)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(snap, "distaccel.db")
            if os.path.exists(KEY_PATH):
                z.write(KEY_PATH, "secret.key")
        return buf.getvalue()


def run_backup() -> str:
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    stamp = now().astimezone(TZ).strftime('%Y%m%d-%H%M%S')
    for i in range(100):
        name = os.path.join(BACKUP_DIR, f"distaccel-{stamp}{'-' + str(i) if i else ''}.zip")
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            continue
    else:
        raise RuntimeError("無法建立備份檔")
    with os.fdopen(fd, "wb") as f:
        f.write(backup_zip_bytes())
    cutoff = time.time() - BACKUP_KEEP_DAYS * 86400
    for old in list_backups():
        if os.path.getmtime(old) < cutoff:
            os.remove(old)
    return name


# ================================================================ Email（Cloudflare Email Service）

def _http_post_json(url: str, token: str, payload: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}


def email_configured(conn: sqlite3.Connection) -> bool:
    return bool(
        get_setting(conn, "cf_account_id")
        and decrypt(get_setting(conn, "cf_api_token_enc"))
        and get_setting(conn, "mail_from")
    )


def send_email(conn: sqlite3.Connection, to: str, subject: str, html: str, text: str) -> tuple[bool, str]:
    if not email_configured(conn):
        return False, "尚未設定 Email（請到「設定」填寫 Cloudflare 資料）"
    account = get_setting(conn, "cf_account_id")
    token = decrypt(get_setting(conn, "cf_api_token_enc")) or ""
    try:
        status, data = _http_post_json(
            f"https://api.cloudflare.com/client/v4/accounts/{account}/email/sending/send",
            token,
            {"to": to, "from": get_setting(conn, "mail_from"), "subject": subject, "html": html, "text": text},
        )
    except Exception as e:
        return False, f"無法連線到 Cloudflare：{e}"
    if data.get("success"):
        result = data.get("result") or {}
        if to in (result.get("permanent_bounces") or []):
            return False, "對方信箱退信（地址可能不存在）"
        if to in (result.get("suppressed_recipients") or []):
            return False, "這個地址在 Cloudflare 的封鎖名單中"
        return True, "已寄出"
    errors = data.get("errors") or []
    msg = "；".join(str(e.get("message", e)) for e in errors) or f"HTTP {status}"
    return False, f"Cloudflare 回應錯誤：{msg}"


def account_email(conn: sqlite3.Connection, user: sqlite3.Row, password: str, kind: str) -> tuple[str, str, str]:
    ctx = {
        "username": user["username"],
        "password": password,
        "download_url": get_setting(conn, "download_url"),
        "logo_url": get_setting(conn, "logo_url"),
        "is_reset": kind == "reset",
        "year": now().astimezone(TZ).year,
    }
    subject = "【DIST 加速器】你的密碼已重設" if kind == "reset" else "【DIST 加速器】你的測試帳號已開通"
    return subject, jinja.get_template("email.html").render(**ctx), jinja.get_template("email.txt").render(**ctx)


def send_account_email(conn: sqlite3.Connection, user: sqlite3.Row, kind: str) -> tuple[bool, str]:
    if not user["email"]:
        return False, "這個使用者沒有填 Email"
    password = decrypt(user["password_enc"])
    if not password:
        return False, "這個帳號的密碼無法顯示（舊帳號），請先重設密碼"
    subject, html, text = account_email(conn, user, password, kind)
    return send_email(conn, user["email"], subject, html, text)


# ================================================================ FastAPI

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.on_event("startup")
def _startup() -> None:
    if os.path.exists(DB_PATH):
        with db() as conn:
            migrate(conn)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if "content-security-policy" not in response.headers:
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.get("/api/health")
def health():
    return {"ok": True}


# ---------------------------------------------------------------- 朋友的 app

@app.post("/api/login")
async def api_login(request: Request):
    ip = client_ip(request)
    if login_limiter.blocked(ip):
        raise HTTPException(429, "登入失敗太多次，請 10 分鐘後再試")
    try:
        body = await request.json()
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))
    except Exception:
        raise HTTPException(400, "格式錯誤")

    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        ok = verify_password(password, user["password_hash"] if user else _DUMMY_HASH)
        if not user or not ok:
            login_limiter.fail(ip)
            raise HTTPException(401, "帳號或密碼錯誤")
        if not user["enabled"]:
            raise HTTPException(403, "這個帳號已被停用")

        login_limiter.reset(ip)
        token = secrets.token_urlsafe(32)
        expires = now() + timedelta(days=APP_TOKEN_DAYS)
        conn.execute(
            "INSERT INTO sessions (token_hash, kind, user_id, created_at, expires_at) VALUES (?, 'app', ?, ?, ?)",
            (token_hash(token), user["id"], iso(now()), iso(expires)),
        )
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (iso(now()), user["id"]))
        record_ip(conn, user, ip, "登入")
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (iso(now()),))
    return {"token": token, "username": user["username"], "expires_at": iso(expires)}


def app_user_from_auth(conn: sqlite3.Connection, authorization: str | None) -> sqlite3.Row:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "請重新登入")
    row = conn.execute(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.kind = 'app' AND s.expires_at > ?",
        (token_hash(authorization[7:].strip()), iso(now())),
    ).fetchone()
    if not row:
        raise HTTPException(401, "登入已過期，請重新登入")
    if not row["enabled"]:
        raise HTTPException(403, "這個帳號已被停用")
    return row


@app.get("/api/config")
def api_config(authorization: str | None = Header(default=None)):
    with db() as conn:
        user = app_user_from_auth(conn, authorization)
        if not get_setting(conn, "entry_addr") or not get_setting(conn, "server_psk"):
            raise HTTPException(503, "伺服器尚未設定完成")
        return {
            "username": user["username"],
            "proxy_name": PROXY_NAME,
            "server": get_setting(conn, "entry_addr"),
            "port": int(get_setting(conn, "port")),
            "processes": parse_processes(get_setting(conn, "processes")),
            "heartbeat_sec": HEARTBEAT_SEC,
            "yaml": build_mihomo_yaml(conn, user),
        }


MAX_DELTA = 2 * (1 << 30)       # 單次心跳流量上限（10 秒內不可能超過）
MAX_BPS = 10e9                  # 即時速率上限
HB_MIN_INTERVAL = 4.0           # 同一個連線兩次心跳至少間隔幾秒
NEW_SESSIONS_PER_HOUR = 30      # 每人每小時最多開幾次新連線
HB_LAST: dict[tuple[int, str], float] = {}
HB_LOCK = threading.Lock()


def heartbeat_too_fast(uid: int, sid: str, connected: bool) -> bool:
    """連線中的心跳太密就拒絕（流量會留在 App 那邊下次一起送）；斷線通知一律接受。"""
    t = time.time()
    with HB_LOCK:
        if len(HB_LAST) > 5000:  # 清掉很久沒動的
            for k in [k for k, v in HB_LAST.items() if t - v > 600]:
                HB_LAST.pop(k, None)
        last = HB_LAST.get((uid, sid))
        if connected and last is not None and t - last < HB_MIN_INTERVAL:
            return True
        HB_LAST[(uid, sid)] = t
        if not connected:
            HB_LAST.pop((uid, sid), None)
        return False


@app.post("/api/heartbeat")
async def api_heartbeat(request: Request, authorization: str | None = Header(default=None)):
    try:
        body = await request.json()
        sid = str(body.get("session_id", ""))[:64]
        connected = body.get("state") != "disconnected"
        up = max(0, min(int(body.get("up", 0)), MAX_DELTA))
        down = max(0, min(int(body.get("down", 0)), MAX_DELTA))
        up_bps = max(0.0, min(float(body.get("up_bps", 0)), MAX_BPS))
        down_bps = max(0.0, min(float(body.get("down_bps", 0)), MAX_BPS))
        version = str(body.get("version", ""))[:32]
    except Exception:
        raise HTTPException(400, "格式錯誤")
    if not re.match(r"^[A-Za-z0-9-]{8,64}$", sid):
        raise HTTPException(400, "session_id 格式錯誤")

    ip = client_ip(request)
    ts = iso(now())
    with db() as conn:
        user = app_user_from_auth(conn, authorization)
        uid = user["id"]
        if heartbeat_too_fast(uid, sid, connected):
            raise HTTPException(429, "心跳太頻繁")
        row = conn.execute(
            "SELECT id FROM usage_sessions WHERE user_id = ? AND client_session = ?", (uid, sid)
        ).fetchone()
        if row is None:
            recent = conn.execute(
                "SELECT COUNT(*) FROM usage_sessions WHERE user_id = ? AND started_at > ?",
                (uid, iso(now() - timedelta(hours=1))),
            ).fetchone()[0]
            if recent >= NEW_SESSIONS_PER_HOUR:
                with HB_LOCK:
                    HB_LAST.pop((uid, sid), None)
                raise HTTPException(429, "連線次數太多，請稍後再試")
            record_ip(conn, user, ip, "連線")
            conn.execute(
                "INSERT INTO usage_sessions (user_id, client_session, started_at, last_seen, ip, country, app_version) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (uid, sid, ts, ts, ip, geo_lookup(ip), version),
            )
        elif ip != user["last_ip"]:
            record_ip(conn, user, ip, "連線中")
        conn.execute(
            "UPDATE usage_sessions SET last_seen = ?, up_bytes = up_bytes + ?, down_bytes = down_bytes + ?, "
            "ended_at = CASE WHEN ? THEN NULL ELSE ? END WHERE user_id = ? AND client_session = ?",
            (ts, up, down, 1 if connected else 0, ts, uid, sid),
        )
        if up or down:
            conn.execute(
                "INSERT INTO daily_usage (user_id, day, up_bytes, down_bytes) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(user_id, day) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes, "
                "down_bytes = down_bytes + excluded.down_bytes",
                (uid, today_local(), up, down),
            )
        conn.execute("UPDATE users SET last_seen = ? WHERE id = ?", (ts, uid))

    with LIVE_LOCK:
        LIVE[uid] = {
            "connected": connected, "up_bps": up_bps if connected else 0,
            "down_bps": down_bps if connected else 0, "ts": time.time(),
        }
    return {"ok": True, "interval": HEARTBEAT_SEC}


@app.post("/api/logout")
def api_logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        with db() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ? AND kind = 'app'",
                (token_hash(authorization[7:].strip()),),
            )
    return {"ok": True}


# ---------------------------------------------------------------- DMIT 同步程式

def require_agent(conn: sqlite3.Connection, authorization: str | None) -> None:
    stored = get_setting(conn, "agent_token_hash")
    if (
        not stored or not authorization or not authorization.startswith("Bearer ")
        or not hmac.compare_digest(token_hash(authorization[7:].strip()), stored)
    ):
        raise HTTPException(401, "unauthorized")


@app.get("/internal/singbox")
def internal_singbox(authorization: str | None = Header(default=None)):
    with db() as conn:
        require_agent(conn, authorization)
        set_setting(conn, "agent_last_seen", iso(now()))
        return JSONResponse(build_singbox_config(conn))


@app.post("/internal/usage")
async def internal_usage(request: Request, authorization: str | None = Header(default=None)):
    """DMIT 上的統計程式回報「伺服器實際量到」的每人流量（這才是準的，App 回報的只當參考）。

    body: {"users": {"u-3": {"up": 123, "down": 456}, ...}}
    """
    try:
        body = await request.json()
        raw = body.get("users") or {}
        if not isinstance(raw, dict) or len(raw) > 1000:
            raise ValueError
        deltas: dict[int, tuple[int, int]] = {}
        for tag, v in raw.items():
            m = re.fullmatch(r"u-(\d{1,9})", str(tag))
            if not m or not isinstance(v, dict):
                continue
            up = max(0, min(int(v.get("up", 0)), USAGE_MAX_DELTA))
            down = max(0, min(int(v.get("down", 0)), USAGE_MAX_DELTA))
            if up or down:
                deltas[int(m.group(1))] = (up, down)
    except Exception:
        raise HTTPException(400, "格式錯誤")

    ts = iso(now())
    live = live_snapshot()
    with db() as conn:
        require_agent(conn, authorization)
        set_setting(conn, "agent_usage_seen", ts)
        known = {r["id"]: r for r in conn.execute("SELECT id, last_seen FROM users")}
        for uid, (up, down) in deltas.items():
            if uid not in known:
                continue
            conn.execute(
                "INSERT INTO server_daily (user_id, day, up_bytes, down_bytes) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(user_id, day) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes, "
                "down_bytes = down_bytes + excluded.down_bytes",
                (uid, today_local(), up, down),
            )
            conn.execute("UPDATE users SET last_server_seen = ? WHERE id = ?", (ts, uid))
            # 金鑰在沒開 App 的情況下被用 → 很可能是金鑰外流
            last_hb = known[uid]["last_seen"]
            app_recent = last_hb and parse_iso(last_hb) > now() - timedelta(seconds=90)
            if up + down >= ANOMALY_BYTES and not live.get(uid, {}).get("online") and not app_recent:
                dup = conn.execute(
                    "SELECT 1 FROM alerts WHERE user_id = ? AND kind = 'no_app' AND at > ?",
                    (uid, iso(now() - timedelta(hours=1))),
                ).fetchone()
                if not dup:
                    conn.execute(
                        "INSERT INTO alerts (user_id, kind, detail, at) VALUES (?, 'no_app', ?, ?)",
                        (uid, f"App 沒有連線，伺服器卻量到 {fmt_bytes(up + down)} 流量（金鑰可能外流）", ts),
                    )
    return {"ok": True}


# ================================================================ 管理後台：樣板

TEMPLATES: dict[str, str] = {}

TEMPLATES["base.html"] = """<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block title %}DIST 加速器後台{% endblock %}</title>
<style>
:root{--bg:#0b0d12;--panel:#12151c;--card:#161a23;--line:#242a36;--line2:#2e3544;--text:#e8eaf0;--muted:#8a93a6;--dim:#5d6578;
--acc:#4f8cff;--acc2:#3a6fd8;--green:#3fb950;--red:#f0554b;--amber:#e3a33d;--purple:#a78bfa}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans TC","PingFang TC",sans-serif}
a{color:inherit;text-decoration:none}
.top{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:28px;padding:0 28px;height:58px;background:rgba(11,13,18,.92);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.brand{font-weight:700;font-size:16px;letter-spacing:.3px;display:flex;align-items:center;gap:10px}
.brand i{width:9px;height:9px;border-radius:50%;background:var(--acc);box-shadow:0 0 12px var(--acc)}
.nav{display:flex;gap:4px;flex:1}
.nav a{padding:7px 12px;border-radius:7px;color:var(--muted)}
.nav a:hover{background:var(--card);color:var(--text)}
.nav a.on{background:var(--card);color:var(--text)}
main{max-width:1240px;margin:26px auto 60px;padding:0 22px}
h1{font-size:20px;margin:0 0 18px}
h2{font-size:15px;margin:0 0 14px;font-weight:600}
.grid{display:grid;gap:14px}
.g4{grid-template-columns:repeat(4,1fr)}.g2{grid-template-columns:1fr 1fr}.g3{grid-template-columns:1fr 2fr}
@media(max-width:900px){.g4{grid-template-columns:1fr 1fr}.g2,.g3{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px}
.stat .k{color:var(--muted);font-size:12px;letter-spacing:.3px}
.stat .v{font-size:24px;font-weight:650;margin-top:4px;font-variant-numeric:tabular-nums}
.stat .s{color:var(--dim);font-size:12px;margin-top:2px}
table{width:100%;border-collapse:collapse}
th{text-align:left;color:var(--muted);font-weight:500;font-size:12px;padding:10px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:11px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
tr.row:hover td{background:#1a1f2a;cursor:pointer}
tr:last-child td{border-bottom:0}
.num{font-variant-numeric:tabular-nums;white-space:nowrap}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.muted{color:var(--muted)}.dim{color:var(--dim)}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#3a4150;vertical-align:middle}
.dot.on{background:var(--green);box-shadow:0 0 0 3px rgba(63,185,80,.18),0 0 10px rgba(63,185,80,.6)}
.tag{font-size:11.5px;padding:2px 9px;border-radius:99px;white-space:nowrap}
.tag.ok{background:rgba(63,185,80,.12);color:var(--green)}.tag.off{background:rgba(240,85,75,.12);color:var(--red)}
.alert{color:var(--red);font-weight:800}
.pw{display:inline-flex;align-items:center;gap:6px}
.pw code{background:#0e1117;border:1px solid var(--line);padding:2px 8px;border-radius:6px;font-size:13px;min-width:96px;display:inline-block}
.ib{background:transparent;border:1px solid var(--line2);color:var(--muted);border-radius:6px;padding:2px 7px;font-size:12px;cursor:pointer}
.ib:hover{color:var(--text);border-color:var(--muted)}
input,textarea,select{background:#0e1117;border:1px solid var(--line2);color:var(--text);border-radius:8px;padding:8px 10px;font:inherit;outline:none}
input:focus,textarea:focus{border-color:var(--acc)}
textarea{width:100%;min-height:80px}
label.f{display:block;margin:12px 0 5px;color:var(--muted);font-size:12.5px}
.btn{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:8px 14px;font:inherit;cursor:pointer;white-space:nowrap}
.btn:hover{background:var(--acc2)}
.btn.ghost{background:transparent;border:1px solid var(--line2);color:var(--text)}
.btn.ghost:hover{border-color:var(--muted)}
.btn.danger{background:transparent;border:1px solid rgba(240,85,75,.5);color:var(--red)}
.btn.danger:hover{background:rgba(240,85,75,.1)}
.btn:disabled{opacity:.4;cursor:not-allowed}
.stat .v.rate{font-size:15px;white-space:nowrap;margin-top:8px}
.row-f{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.inline{display:inline}
.flash{background:#10213a;border:1px solid #23477a;border-radius:10px;padding:12px 16px;margin-bottom:18px}
.flash.err{background:#2a1416;border-color:#6b2a2a}
.flash code{font-size:15px;background:#0b0d12;padding:2px 9px;border-radius:6px;border:1px solid var(--line)}
.kv{display:grid;grid-template-columns:110px 1fr;gap:9px 12px}
.kv .k{color:var(--muted)}
.bars{display:flex;align-items:flex-end;gap:4px;height:150px;padding-top:8px}
.bars .b{flex:1;display:flex;flex-direction:column;justify-content:flex-end;height:100%;position:relative}
.bars .b span{display:block;background:linear-gradient(180deg,var(--acc),#2c5fc0);border-radius:3px 3px 0 0;min-height:2px}
.bars .b:hover span{background:var(--purple)}
.bars .b em{position:absolute;bottom:-18px;left:50%;transform:translateX(-50%);font-style:normal;color:var(--dim);font-size:10px;white-space:nowrap}
.pager{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}
.foot{color:var(--dim);font-size:12px;text-align:center;margin-top:36px}
.live{color:var(--green)}
</style></head><body>
{% if logged_in %}
<div class="top"><div class="brand"><i></i>DIST 加速器</div>
<nav class="nav">
<a href="/admin" class="{{ 'on' if nav=='dash' }}">總覽</a>
<a href="/admin/logs" class="{{ 'on' if nav=='logs' }}">IP 日誌</a>
<a href="/admin/settings" class="{{ 'on' if nav=='settings' }}">設定</a></nav>
<form class="inline" method="post" action="/admin/logout"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="btn ghost">登出</button></form>
</div>{% endif %}
<main>
{% if flash %}<div class="flash {{ 'err' if flash.startswith('!') }}">{{ flash.lstrip('!')|safe }}</div>{% endif %}
{% block body %}{% endblock %}
{% if logged_in %}<div class="foot">IP 地理位置資料來源：<a href="https://db-ip.com" target="_blank" rel="noopener">DB-IP</a>（CC BY 4.0）</div>{% endif %}
</main>
<script nonce="{{ nonce }}">
function fmtRate(b){if(b>=1e9)return(b/1e9).toFixed(2)+' Gbps';if(b>=1e6)return(b/1e6).toFixed(2)+' Mbps';return(b/1e3).toFixed(1)+' Kbps'}
document.addEventListener('click',function(e){
 const btn=e.target.closest('[data-act]');
 if(btn){const c=btn.parentElement.querySelector('code');if(!c||!c.dataset.pw)return;
  if(btn.dataset.act==='toggle-pw'){if(c.dataset.shown){c.textContent='••••••••••';delete c.dataset.shown;btn.textContent='顯示'}else{c.textContent=c.dataset.pw;c.dataset.shown=1;btn.textContent='隱藏'}}
  else if(btn.dataset.act==='copy-pw'){navigator.clipboard.writeText(c.dataset.pw).then(function(){const t=btn.textContent;btn.textContent='已複製';setTimeout(function(){btn.textContent=t},1200)})}
  return}
 const row=e.target.closest('tr[data-href]');
 if(row&&!e.target.closest('button,a,input'))location.href=row.dataset.href;
});
document.addEventListener('submit',function(e){const m=e.target.dataset.confirm;if(m&&!confirm(m))e.preventDefault()});
</script>
{% block script %}{% endblock %}
</body></html>"""

TEMPLATES["login.html"] = """{% extends "base.html" %}{% block body %}
<div class="card" style="max-width:380px;margin:110px auto;padding:28px">
<div class="brand" style="margin-bottom:22px"><i></i>DIST 加速器後台</div>
{% if error %}<p style="color:var(--red);margin-top:0">{{ error }}</p>{% endif %}
<form method="post" action="/admin/login">
<label class="f">管理員密碼</label><input type="password" name="password" autofocus style="width:100%">
<p style="margin-top:18px"><button class="btn" style="width:100%">登入</button></p></form></div>{% endblock %}"""

TEMPLATES["dashboard.html"] = """{% extends "base.html" %}{% block body %}
<div class="grid g4" style="margin-bottom:16px">
 <div class="card stat"><div class="k">使用者</div><div class="v">{{ users|length }}</div><div class="s">啟用 {{ enabled_count }} 人</div></div>
 <div class="card stat"><div class="k">目前在線</div><div class="v live" id="onlineCount">{{ online_count }}</div><div class="s" id="liveTotal">↓ {{ live_down }} ・ ↑ {{ live_up }}</div></div>
 <div class="card stat"><div class="k">今日流量</div><div class="v">{{ today_total }}</div><div class="s">伺服器實測・台灣時間 {{ today }}</div></div>
 <div class="card stat"><div class="k">本月流量</div><div class="v">{{ month_total }}</div><div class="s">{{ month }}</div></div>
</div>

<div class="card" style="margin-bottom:16px"><h2>新增使用者</h2>
<form method="post" action="/admin/users/create" class="row-f">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input name="username" placeholder="帳號（英文、數字、_-）" required pattern="[A-Za-z0-9_\\-]{2,32}" style="width:190px">
<input name="password" placeholder="密碼（留空自動產生）" style="width:180px">
<input name="email" type="email" placeholder="Email（選填）" style="width:220px">
<input name="note" placeholder="備註（例如本名）" style="width:150px">
<label class="muted" style="display:flex;align-items:center;gap:6px"><input type="checkbox" name="send_email" value="1" checked {{ '' if email_ready else 'disabled' }}> 寄送帳號信</label>
<button class="btn">新增</button></form>
{% if not email_ready %}<p class="dim" style="margin:10px 0 0;font-size:12.5px">還沒設定 Email，到「設定」填好 Cloudflare 資料後就能自動寄信。</p>{% endif %}
</div>

<div class="card" style="padding:6px 8px">
<table>
<tr><th></th><th>帳號</th><th>密碼</th><th>即時 ↓ / ↑</th><th title="DMIT 伺服器實測">今日</th><th title="DMIT 伺服器實測">累計</th><th>最後使用</th><th>最後 IP</th><th></th></tr>
{% for u in users %}
<tr class="row" data-href="/admin/users/{{ u.id }}">
<td style="width:28px"><span class="dot {{ 'on' if u.online }}" data-dot="{{ u.id }}" title="{{ '使用中' if u.online else '未連線' }}"></span></td>
<td><a href="/admin/users/{{ u.id }}"><b>{{ u.username }}</b></a>
 {% if not u.enabled %}<span class="tag off">停用</span>{% endif %}
 <div class="dim" style="font-size:12px">{{ u.email or u.note or '—' }}</div></td>
<td>{% if u.password %}<span class="pw"><code data-pw="{{ u.password }}">••••••••••</code><button type="button" class="ib" data-act="toggle-pw">顯示</button><button type="button" class="ib" data-act="copy-pw">複製</button></span>
 {% else %}<span class="dim" style="font-size:12px">需重設才能顯示</span>{% endif %}</td>
<td class="num mono" data-rate="{{ u.id }}">{{ u.rate }}</td>
<td class="num">{{ u.today }}</td>
<td class="num">{{ u.total }}</td>
<td class="num muted">{{ u.last_seen }}</td>
<td class="num"><span class="mono">{{ u.last_ip or '—' }}</span><div class="dim" style="font-size:12px">{{ u.country }}</div></td>
<td>{% if u.key_alert %}<span class="alert" title="最近 7 天：沒開 App 卻有流量（金鑰可能外流）">!!</span>{% elif u.ip_alert %}<span class="alert" title="最近 7 天 IP 有變動">!</span>{% endif %}</td>
</tr>{% else %}<tr><td colspan="9" class="muted" style="padding:20px">還沒有使用者</td></tr>{% endfor %}
</table></div>
{% endblock %}
{% block script %}<script nonce="{{ nonce }}">
async function poll(){try{const r=await fetch('/admin/api/live',{credentials:'same-origin'});if(!r.ok)return;const d=await r.json();
 let on=0,up=0,down=0;for(const [id,s] of Object.entries(d.users)){const dot=document.querySelector('[data-dot="'+id+'"]');
 if(dot){dot.classList.toggle('on',s.online);dot.title=s.online?'使用中':'未連線'}
 const rt=document.querySelector('[data-rate="'+id+'"]');if(rt)rt.textContent=s.online?('↓ '+fmtRate(s.down_bps)+' / ↑ '+fmtRate(s.up_bps)):'—';
 if(s.online){on++;up+=s.up_bps;down+=s.down_bps}}
 document.getElementById('onlineCount').textContent=on;document.getElementById('liveTotal').textContent='↓ '+fmtRate(down)+' ・ ↑ '+fmtRate(up)}catch(e){}}
setInterval(poll,3000);</script>{% endblock %}"""

TEMPLATES["user.html"] = """{% extends "base.html" %}{% block body %}
<div class="row-f" style="margin-bottom:16px;justify-content:space-between">
 <h1 style="margin:0;display:flex;align-items:center;gap:10px"><span class="dot {{ 'on' if online }}" id="dot"></span>{{ u.username }}
  {% if u.enabled %}<span class="tag ok">啟用</span>{% else %}<span class="tag off">停用</span>{% endif %}</h1>
 <a href="/admin" class="btn ghost">← 返回總覽</a>
</div>

<div class="grid g4" style="margin-bottom:16px">
 <div class="card stat"><div class="k">即時流量</div><div class="v mono rate" id="rate">{{ rate }}</div><div class="s" id="state">{{ '使用中' if online else '未連線' }}</div></div>
 <div class="card stat"><div class="k">今日</div><div class="v">{{ today }}</div></div>
 <div class="card stat"><div class="k">近 30 天（伺服器實測）</div><div class="v">{{ month30 }}</div><div class="s">App 回報 {{ app_month30 }}</div></div>
 <div class="card stat"><div class="k">累計</div><div class="v">{{ total }}</div></div>
</div>

<div class="grid g3" style="margin-bottom:16px">
<div class="card"><h2>帳號資訊</h2>
<div class="kv">
 <div class="k">帳號</div><div><b>{{ u.username }}</b></div>
 <div class="k">密碼</div><div>{% if password %}<span class="pw"><code data-pw="{{ password }}">••••••••••</code><button type="button" class="ib" data-act="toggle-pw">顯示</button><button type="button" class="ib" data-act="copy-pw">複製</button></span>{% else %}<span class="dim">舊帳號無法顯示，請重設密碼</span>{% endif %}</div>
 <div class="k">Email</div><div>{{ u.email or '—' }}</div>
 <div class="k">備註</div><div>{{ u.note or '—' }}</div>
 <div class="k">最後使用</div><div>{{ last_seen }}</div>
 <div class="k">伺服器最後流量</div><div>{{ server_seen }}</div>
 <div class="k">最後登入</div><div>{{ last_login }}</div>
 <div class="k">最後 IP</div><div><span class="mono">{{ u.last_ip or '—' }}</span> <span class="muted">{{ country }}</span></div>
 <div class="k">建立時間</div><div>{{ created }}</div>
</div>
<form method="post" action="/admin/users/{{ u.id }}/edit" style="margin-top:18px">
 <input type="hidden" name="csrf" value="{{ csrf }}">
 <div class="row-f"><input name="email" type="email" value="{{ u.email }}" placeholder="Email" style="flex:1;min-width:160px">
 <input name="note" value="{{ u.note }}" placeholder="備註" style="width:130px"><button class="btn ghost">儲存</button></div>
</form>
</div>

<div class="card"><h2>近 30 天每日流量（伺服器實測）</h2>
<div class="bars" style="margin-bottom:22px">
{% for d in days %}<div class="b" title="{{ d.label }}：{{ d.text }}"><span style="height:{{ d.pct }}%"></span>{% if loop.index0 % 5 == 0 %}<em>{{ d.short }}</em>{% endif %}</div>{% endfor %}
</div>
<h2 style="margin-top:28px">操作</h2>
<div class="row-f">
 <form method="post" action="/admin/users/{{ u.id }}/send-email"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="btn ghost" {{ '' if (u.email and email_ready) else 'disabled' }}>寄送帳號信</button></form>
 <form method="post" action="/admin/users/{{ u.id }}/reset-password"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="btn ghost">重設密碼</button></form>
 <form method="post" action="/admin/users/{{ u.id }}/reset-password"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="send_email" value="1"><button class="btn ghost" {{ '' if (u.email and email_ready) else 'disabled' }}>重設並寄信</button></form>
 <form method="post" action="/admin/users/{{ u.id }}/toggle"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="btn ghost">{{ '停用' if u.enabled else '啟用' }}</button></form>
 <form method="post" action="/admin/users/{{ u.id }}/rotate-key" data-confirm="更換金鑰後 {{ u.username }} 目前的連線會中斷，要重新按連線。確定？"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="btn ghost">更換金鑰</button></form>
 <form method="post" action="/admin/users/{{ u.id }}/delete" data-confirm="確定刪除 {{ u.username }}？所有流量紀錄也會一起刪除。"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="btn danger">刪除</button></form>
</div>
<p class="dim" style="font-size:12.5px;margin-bottom:0">停用、刪除、更換金鑰約 1 分鐘內同步到香港伺服器。</p>
</div></div>

{% if alerts %}<div class="card" style="margin-bottom:16px;border-color:rgba(240,85,75,.5)"><h2 style="color:var(--red)">異常紀錄</h2>
<table><tr><th>時間</th><th>內容</th></tr>
{% for a in alerts %}<tr><td class="num">{{ a.time }}</td><td>{{ a.detail }}</td></tr>{% endfor %}</table>
<p class="dim" style="font-size:12.5px;margin-bottom:0">如果不是他本人，建議按「更換金鑰」並重設密碼。</p></div>{% endif %}

<div class="grid g2">
<div class="card" style="padding:16px 8px 8px"><h2 style="padding:0 10px">連線紀錄（最近 50 次，App 回報）</h2>
<table><tr><th>開始</th><th>時長</th><th>IP</th><th>↓ 下載</th><th>↑ 上傳</th></tr>
{% for s in sessions %}<tr><td class="num">{{ s.start }}{% if s.active %} <span class="tag ok">進行中</span>{% endif %}</td><td class="num muted">{{ s.duration }}</td>
<td><span class="mono">{{ s.ip }}</span> <span class="dim">{{ s.flag }}</span></td><td class="num">{{ s.down }}</td><td class="num">{{ s.up }}</td></tr>
{% else %}<tr><td colspan="5" class="muted">還沒有連線紀錄</td></tr>{% endfor %}</table></div>

<div class="card" style="padding:16px 8px 8px"><h2 style="padding:0 10px">IP 紀錄</h2>
<table><tr><th></th><th>時間</th><th>IP</th><th>來源</th><th>變更前</th></tr>
{% for e in iplog %}<tr><td style="width:22px">{% if e.changed %}<span class="alert" title="IP 跟上一次不同">!</span>{% endif %}</td>
<td class="num">{{ e.time }}</td><td><span class="mono">{{ e.ip }}</span><div class="dim" style="font-size:12px">{{ e.country }}</div></td>
<td class="muted">{{ e.source }}</td><td>{% if e.prev_ip %}<span class="mono dim">{{ e.prev_ip }}</span><div class="dim" style="font-size:12px">{{ e.prev_country }}</div>{% else %}<span class="dim">第一次</span>{% endif %}</td></tr>
{% else %}<tr><td colspan="5" class="muted">還沒有紀錄</td></tr>{% endfor %}</table></div>
</div>
{% endblock %}
{% block script %}<script nonce="{{ nonce }}">
async function poll(){try{const r=await fetch('/admin/api/live',{credentials:'same-origin'});if(!r.ok)return;const d=await r.json();
 const s=d.users['{{ u.id }}']||{online:false};document.getElementById('dot').classList.toggle('on',s.online);
 document.getElementById('state').textContent=s.online?'使用中':'未連線';
 document.getElementById('rate').textContent=s.online?('↓ '+fmtRate(s.down_bps)+' / ↑ '+fmtRate(s.up_bps)):'—'}catch(e){}}
setInterval(poll,3000);</script>{% endblock %}"""

TEMPLATES["logs.html"] = """{% extends "base.html" %}{% block body %}
<h1>IP 日誌</h1>
<div class="row-f" style="margin-bottom:14px">
 <a class="btn {{ '' if only_changed else 'ghost' }}" href="/admin/logs?changed=1">只看 IP 變更</a>
 <a class="btn {{ 'ghost' if only_changed else '' }}" href="/admin/logs">全部</a>
</div>
<div class="card" style="padding:6px 8px">
<table><tr><th></th><th>時間</th><th>使用者</th><th>新 IP</th><th>變更前</th><th>來源</th></tr>
{% for e in rows %}<tr><td style="width:22px">{% if e.changed %}<span class="alert" title="IP 跟上一次不同">!</span>{% endif %}</td>
<td class="num">{{ e.time }}</td><td><a href="/admin/users/{{ e.user_id }}"><b>{{ e.username }}</b></a></td>
<td><span class="mono">{{ e.ip }}</span> <span class="muted">{{ e.country }}</span></td>
<td>{% if e.prev_ip %}<span class="mono dim">{{ e.prev_ip }}</span> <span class="dim">{{ e.prev_country }}</span>{% else %}<span class="dim">第一次</span>{% endif %}</td>
<td class="muted">{{ e.source }}</td></tr>
{% else %}<tr><td colspan="6" class="muted" style="padding:20px">沒有紀錄</td></tr>{% endfor %}</table></div>
<div class="pager">{% if page > 1 %}<a class="btn ghost" href="?page={{ page-1 }}{{ '&changed=1' if only_changed }}">上一頁</a>{% endif %}
{% if has_next %}<a class="btn ghost" href="?page={{ page+1 }}{{ '&changed=1' if only_changed }}">下一頁</a>{% endif %}</div>
{% endblock %}"""

TEMPLATES["settings.html"] = """{% extends "base.html" %}{% block body %}
<h1>設定</h1>
<form method="post" action="/admin/settings">
<input type="hidden" name="csrf" value="{{ csrf }}">
<div class="grid g2">
<div class="card"><h2>連線</h2>
<label class="f">朋友要連的入口位址（GCP 的 IP 或網域）</label><input name="entry_addr" value="{{ s.entry_addr }}" required style="width:100%">
<label class="f">Port</label><input name="port" value="{{ s.port }}" required>
<label class="f">要加速的程式（空白或換行分隔，需與工作管理員完全一致）</label>
<textarea name="processes">{{ s.processes }}</textarea>
<p class="dim" style="font-size:12.5px">只有這些程式走香港節點；朋友下次按「開始加速」就會套用。</p>
<p class="muted" style="font-size:13px;margin-bottom:0">DMIT 最後一次同步設定：{{ agent_last_seen }}<br>DMIT 最後一次回報流量：{{ agent_usage_seen }}</p>
</div>
<div class="card"><h2>Email（Cloudflare Email Service）</h2>
<label class="f">Cloudflare Account ID</label><input name="cf_account_id" value="{{ s.cf_account_id }}" style="width:100%">
<label class="f">API Token（需要 Email Sending 寄信權限；留空代表不修改）</label>
<input name="cf_api_token" type="password" placeholder="{{ '已設定（留空不修改）' if s.token_set else '貼上 API Token' }}" style="width:100%">
<label class="f">寄件人地址（網域需已在 Cloudflare Email Service 完成設定）</label><input name="mail_from" value="{{ s.mail_from }}" placeholder="noreply@dist.gg" style="width:100%">
<label class="f">App 下載連結（信裡的「下載」按鈕）</label><input name="download_url" value="{{ s.download_url }}" placeholder="https://github.com/.../releases/latest" style="width:100%">
<label class="f">Logo 圖片網址（選填，信件頂部顯示）</label><input name="logo_url" value="{{ s.logo_url }}" placeholder="https://dist.gg/Dist.png" style="width:100%">
</div></div>
<div class="card" style="margin-top:14px"><h2>伺服器目的地限制（防止金鑰外流被當翻牆代理）</h2>
<label class="muted" style="display:flex;align-items:center;gap:8px"><input type="checkbox" name="restrict_dest" value="1" {{ 'checked' if s.restrict_dest == '1' }}> 啟用限制（建議開著）</label>
<p class="dim" style="font-size:12.5px">開啟時：一律擋內網位址；UDP（遊戲、語音）全部放行；TCP 只放行下方網域與中國大陸 IP。<br>
如果 5E／完美某個功能突然不能用，先把這裡關掉確認是不是限制造成的，再把缺的網域加進來。約 1 分鐘同步到香港。</p>
<label class="f">TCP 允許的網域（自動包含子網域；空白或換行分隔）</label>
<textarea name="tcp_allow_domains" style="min-height:110px">{{ s.tcp_allow_domains }}</textarea>
</div>
<p><button class="btn">儲存設定</button></p>
</form>

<div class="card" style="margin-top:6px"><h2>寄測試信</h2>
<form method="post" action="/admin/settings/test-email" class="row-f">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input name="to" type="email" placeholder="你的信箱" required style="width:260px">
<button class="btn ghost" {{ '' if email_ready else 'disabled' }}>寄出範例帳號信</button></form>
<p class="dim" style="font-size:12.5px;margin-bottom:0">會用範例帳號「demo」寄一封開通信，讓你確認版面和寄送是否正常。</p></div>

<div class="card" style="margin-top:14px"><h2>備份</h2>
<p class="muted" style="font-size:13px;margin-top:0">伺服器每天自動備份一次（保留 {{ backup_days }} 天）。最近一次：{{ last_backup }}</p>
<form method="post" action="/admin/backup" class="row-f">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input name="password" type="password" placeholder="再輸入一次管理員密碼" required style="width:240px" autocomplete="current-password">
<button class="btn ghost">下載備份（資料庫＋加密金鑰）</button></form>
<p class="dim" style="font-size:12.5px;margin-bottom:0">備份裡有所有人的密碼與金鑰，請存在安全的地方（例如加密磁碟或 Vaultwarden 附件）。還原：把 zip 裡兩個檔案放回 /var/lib/distaccel/ 後重啟服務。</p></div>
{% endblock %}"""

# ---------------------------------------------------------------- Email 樣板

TEMPLATES["email.html"] = """<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DIST 加速器</title></head>
<body style="margin:0;padding:0;background:#eef0f4;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','Noto Sans TC','PingFang TC','Microsoft JhengHei',sans-serif;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef0f4;padding:28px 12px;">
<tr><td align="center">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background:#ffffff;border-radius:14px;overflow:hidden;">

<tr><td style="background:#0b0d12;padding:26px 32px;">
 {% if logo_url %}<img src="{{ logo_url }}" alt="DIST" height="38" style="display:block;height:38px;border:0;">
 {% else %}<div style="color:#ffffff;font-size:26px;font-weight:800;letter-spacing:2px;">DIST</div>{% endif %}
 <div style="color:#8a93a6;font-size:13px;margin-top:6px;">CS2 加速器 ・ 內部測試</div>
</td></tr>

<tr><td style="padding:32px 32px 8px;">
 <div style="font-size:20px;font-weight:700;color:#111827;">{% if is_reset %}你的密碼已重設{% else %}歡迎加入 DIST 加速器測試 🎮{% endif %}</div>
 <p style="font-size:15px;line-height:1.7;color:#374151;margin:14px 0 0;">
 嗨 <b>{{ username }}</b>，{% if is_reset %}管理員已經幫你重設密碼，請使用下面的新密碼登入。舊的登入狀態已失效。{% else %}你的測試帳號已經開通了！下面是你的登入資訊，請妥善保管，不要分享給任何人。{% endif %}
 </p>
</td></tr>

<tr><td style="padding:18px 32px;">
 <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f7fb;border:1px solid #e2e6ee;border-radius:10px;">
 <tr><td style="padding:18px 20px;">
  <div style="font-size:12px;color:#6b7280;letter-spacing:.5px;">帳號</div>
  <div style="font-size:18px;font-weight:700;color:#111827;font-family:Consolas,Menlo,monospace;margin-top:2px;">{{ username }}</div>
  <div style="font-size:12px;color:#6b7280;letter-spacing:.5px;margin-top:14px;">密碼</div>
  <div style="font-size:18px;font-weight:700;color:#111827;font-family:Consolas,Menlo,monospace;margin-top:2px;">{{ password }}</div>
 </td></tr></table>
</td></tr>

{% if download_url %}<tr><td align="center" style="padding:10px 32px 6px;">
 <a href="{{ download_url }}" style="display:inline-block;background:#4f8cff;color:#ffffff;font-size:15px;font-weight:700;text-decoration:none;padding:13px 30px;border-radius:9px;">下載 DIST 加速器</a>
</td></tr>{% endif %}

{% if not is_reset %}<tr><td style="padding:22px 32px 4px;">
 <div style="font-size:15px;font-weight:700;color:#111827;margin-bottom:10px;">開始使用</div>
 <table role="presentation" cellpadding="0" cellspacing="0" style="font-size:14px;line-height:1.7;color:#374151;">
 <tr><td valign="top" style="padding:3px 10px 3px 0;color:#4f8cff;font-weight:700;">1</td><td style="padding:3px 0;">下載後解壓縮，整個資料夾放在固定位置</td></tr>
 <tr><td valign="top" style="padding:3px 10px 3px 0;color:#4f8cff;font-weight:700;">2</td><td style="padding:3px 0;">完全關閉 Clash、UU 等其他加速器（包含右下角工作列）</td></tr>
 <tr><td valign="top" style="padding:3px 10px 3px 0;color:#4f8cff;font-weight:700;">3</td><td style="padding:3px 0;">執行 <b>DistAccel.exe</b>，若出現「Windows 已保護您的電腦」請點「其他資訊 → 仍要執行」</td></tr>
 <tr><td valign="top" style="padding:3px 10px 3px 0;color:#4f8cff;font-weight:700;">4</td><td style="padding:3px 0;">允許系統管理員權限，用上面的帳號密碼登入</td></tr>
 <tr><td valign="top" style="padding:3px 10px 3px 0;color:#4f8cff;font-weight:700;">5</td><td style="padding:3px 0;">按「開始加速」，再開啟 CS2 / 5E / 完美平台即可</td></tr>
 </table>
</td></tr>{% endif %}

<tr><td style="padding:22px 32px 6px;">
 <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#fff4f4;border:1px solid #f3c4c4;border-radius:10px;">
 <tr><td style="padding:14px 18px;font-size:13px;line-height:1.7;color:#9b1c1c;">
  <b>⚠ 注意事項</b><br>
  本產品僅限 DIST 內部成員測試使用，嚴禁外流、轉傳或分享帳號。違者將依法追究相關法律責任。
 </td></tr></table>
</td></tr>

{% if not is_reset %}<tr><td style="padding:12px 32px 6px;">
 <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#fffaf0;border:1px solid #f1dfb5;border-radius:10px;">
 <tr><td style="padding:14px 18px;font-size:13px;line-height:1.7;color:#8a5a00;">
  🎁 測試期間參與的成員，後續將獲得一筆測試獎勵，內容可能包括股份、現金或相對價值之產品。
 </td></tr></table>
</td></tr>{% endif %}

<tr><td style="padding:26px 32px 30px;font-size:12px;line-height:1.7;color:#9ca3af;border-top:1px solid #eef0f4;">
 這封信是系統自動寄出，請勿直接回覆。如果你沒有申請過 DIST 加速器，請忽略這封信。<br>
 © {{ year }} DIST
</td></tr>

</table></td></tr></table>
</body></html>"""

TEMPLATES["email.txt"] = """{% if is_reset %}你的 DIST 加速器密碼已重設{% else %}歡迎加入 DIST 加速器測試{% endif %}

嗨 {{ username }}，
{% if is_reset %}管理員已經幫你重設密碼，請使用下面的新密碼登入。{% else %}你的測試帳號已經開通了，請妥善保管登入資訊，不要分享給任何人。{% endif %}

帳號：{{ username }}
密碼：{{ password }}
{% if download_url %}
下載：{{ download_url }}
{% endif %}{% if not is_reset %}
開始使用：
1. 下載後解壓縮，整個資料夾放在固定位置
2. 完全關閉 Clash、UU 等其他加速器
3. 執行 DistAccel.exe（出現 Windows 保護提示請點「其他資訊 → 仍要執行」）
4. 允許系統管理員權限，用上面的帳號密碼登入
5. 按「開始加速」，再開啟 CS2 / 5E / 完美平台
{% endif %}
⚠ 本產品僅限 DIST 內部成員測試使用，嚴禁外流、轉傳或分享帳號。違者將依法追究相關法律責任。
{% if not is_reset %}
🎁 測試期間參與的成員，後續將獲得一筆測試獎勵，內容可能包括股份、現金或相對價值之產品。
{% endif %}
— DIST
"""

jinja = Environment(loader=DictLoader(TEMPLATES), autoescape=select_autoescape(["html"]))


def render(name: str, **ctx) -> HTMLResponse:
    nonce = secrets.token_urlsafe(16)
    resp = HTMLResponse(jinja.get_template(name).render(nonce=nonce, **ctx))
    resp.headers["Content-Security-Policy"] = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    return resp


# ================================================================ 管理後台：工具

def admin_session(conn: sqlite3.Connection, request: Request) -> sqlite3.Row | None:
    token = request.cookies.get("distaccel_admin")
    if not token:
        return None
    return conn.execute(
        "SELECT * FROM sessions WHERE token_hash = ? AND kind = 'admin' AND expires_at > ?",
        (token_hash(token), iso(now())),
    ).fetchone()


def require_admin(conn: sqlite3.Connection, request: Request, csrf: str | None = None):
    sess = admin_session(conn, request)
    if not sess:
        raise HTTPException(303, headers={"Location": "/admin/login"})
    if csrf is not None and not hmac.compare_digest(csrf, sess["csrf"] or ""):
        raise HTTPException(400, "表單已過期，請重新整理頁面")
    return sess


def set_flash(conn: sqlite3.Connection, sess: sqlite3.Row, html: str) -> None:
    conn.execute("UPDATE sessions SET flash = ? WHERE token_hash = ?", (html, sess["token_hash"]))


def pop_flash(conn: sqlite3.Connection, sess: sqlite3.Row) -> str | None:
    flash = sess["flash"]
    if flash:
        conn.execute("UPDATE sessions SET flash = NULL WHERE token_hash = ?", (sess["token_hash"],))
    return flash


def back(path: str = "/admin") -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def get_user_or_404(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(404, "找不到使用者")
    return row


def base_ctx(conn: sqlite3.Connection, sess: sqlite3.Row, nav: str) -> dict:
    return {"logged_in": True, "csrf": sess["csrf"], "flash": pop_flash(conn, sess), "nav": nav,
            "email_ready": email_configured(conn)}


# ================================================================ 管理後台：頁面

@app.get("/admin/login")
def admin_login_page():
    return render("login.html", logged_in=False)


@app.post("/admin/login")
def admin_login(request: Request, password: str = Form("")):
    ip = "admin:" + client_ip(request)
    if login_limiter.blocked(ip):
        return render("login.html", logged_in=False, error="失敗太多次，請 10 分鐘後再試")
    with db() as conn:
        stored = get_setting(conn, "admin_password_hash")
        if not stored or not verify_password(password, stored):
            login_limiter.fail(ip)
            return render("login.html", logged_in=False, error="密碼錯誤")
        login_limiter.reset(ip)
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions (token_hash, kind, csrf, created_at, expires_at) VALUES (?, 'admin', ?, ?, ?)",
            (token_hash(token), secrets.token_urlsafe(24), iso(now()), iso(now() + timedelta(hours=ADMIN_SESSION_HOURS))),
        )
    resp = back()
    resp.set_cookie("distaccel_admin", token, httponly=True, secure=COOKIE_SECURE, samesite="strict",
                    max_age=ADMIN_SESSION_HOURS * 3600, path="/admin")
    return resp


@app.post("/admin/logout")
def admin_logout(request: Request, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (sess["token_hash"],))
    resp = back("/admin/login")
    resp.delete_cookie("distaccel_admin", path="/admin")
    return resp


@app.get("/admin/api/live")
def admin_live(request: Request):
    with db() as conn:
        require_admin(conn, request)
    return {"users": {str(k): v for k, v in live_snapshot().items()}}


@app.get("/admin")
def admin_dashboard(request: Request):
    with db() as conn:
        sess = require_admin(conn, request)
        live = live_snapshot()
        today = today_local()
        month = today[:7]
        week_ago = iso(now() - timedelta(days=7))

        # 流量以 DMIT 伺服器實測為準（server_daily）
        totals = {r["user_id"]: r["t"] for r in conn.execute(
            "SELECT user_id, SUM(up_bytes + down_bytes) AS t FROM server_daily GROUP BY user_id")}
        todays = {r["user_id"]: r["t"] for r in conn.execute(
            "SELECT user_id, up_bytes + down_bytes AS t FROM server_daily WHERE day = ?", (today,))}
        alerts = {r["user_id"] for r in conn.execute(
            "SELECT DISTINCT user_id FROM ip_log WHERE changed = 1 AND seen_at > ?", (week_ago,))}
        key_alerts = {r["user_id"] for r in conn.execute(
            "SELECT DISTINCT user_id FROM alerts WHERE at > ?", (week_ago,))}
        month_total = conn.execute(
            "SELECT COALESCE(SUM(up_bytes + down_bytes), 0) FROM server_daily WHERE day LIKE ?", (month + "%",)
        ).fetchone()[0]

        users = []
        for r in conn.execute("SELECT * FROM users ORDER BY id"):
            lv = live.get(r["id"], {"online": False, "up_bps": 0, "down_bps": 0})
            users.append({
                "id": r["id"], "username": r["username"], "enabled": r["enabled"], "email": r["email"],
                "note": r["note"], "password": decrypt(r["password_enc"]),
                "online": lv["online"],
                "rate": f"↓ {fmt_rate(lv['down_bps'])} / ↑ {fmt_rate(lv['up_bps'])}" if lv["online"] else "—",
                "today": fmt_bytes(todays.get(r["id"])), "total": fmt_bytes(totals.get(r["id"])),
                "last_seen": ago(r["last_seen"]), "last_ip": r["last_ip"],
                "country": country_label(r["last_country"]) if r["last_ip"] else "",
                "ip_alert": r["id"] in alerts, "key_alert": r["id"] in key_alerts,
            })
        online = [v for v in live.values() if v["online"]]
        return render(
            "dashboard.html", **base_ctx(conn, sess, "dash"), users=users,
            enabled_count=sum(1 for u in users if u["enabled"]), online_count=len(online),
            live_down=fmt_rate(sum(v["down_bps"] for v in online)), live_up=fmt_rate(sum(v["up_bps"] for v in online)),
            today=today, today_total=fmt_bytes(sum(todays.values())), month=month, month_total=fmt_bytes(month_total),
        )


@app.get("/admin/users/{user_id}")
def admin_user_detail(request: Request, user_id: int):
    with db() as conn:
        sess = require_admin(conn, request)
        u = get_user_or_404(conn, user_id)
        lv = live_snapshot().get(user_id, {"online": False, "up_bps": 0, "down_bps": 0})

        today_dt = now().astimezone(TZ).date()
        start = (today_dt - timedelta(days=29)).isoformat()
        usage = {r["day"]: r["t"] for r in conn.execute(
            "SELECT day, up_bytes + down_bytes AS t FROM server_daily WHERE user_id = ? AND day >= ?", (user_id, start))}
        app_month30 = conn.execute(
            "SELECT COALESCE(SUM(up_bytes + down_bytes), 0) FROM daily_usage WHERE user_id = ? AND day >= ?",
            (user_id, start)).fetchone()[0]
        peak = max(usage.values(), default=0) or 1
        days = []
        for i in range(29, -1, -1):
            d = today_dt - timedelta(days=i)
            v = usage.get(d.isoformat(), 0)
            days.append({"label": d.isoformat(), "short": d.strftime("%m/%d"), "text": fmt_bytes(v),
                         "pct": round(v / peak * 100, 1)})
        total = conn.execute(
            "SELECT COALESCE(SUM(up_bytes + down_bytes), 0) FROM server_daily WHERE user_id = ?", (user_id,)).fetchone()[0]
        alert_rows = [{"time": local_time(a["at"], "%m-%d %H:%M"), "detail": a["detail"]} for a in conn.execute(
            "SELECT * FROM alerts WHERE user_id = ? ORDER BY at DESC LIMIT 20", (user_id,))]

        cutoff = iso(now() - timedelta(seconds=ONLINE_TIMEOUT_SEC))
        sessions = [{
            "start": local_time(s["started_at"], "%m-%d %H:%M"),
            "active": s["ended_at"] is None and s["last_seen"] > cutoff,
            "duration": fmt_duration(s["started_at"], s["ended_at"] or s["last_seen"]),
            "ip": s["ip"] or "—", "flag": flag(s["country"]) if s["ip"] else "",
            "down": fmt_bytes(s["down_bytes"]), "up": fmt_bytes(s["up_bytes"]),
        } for s in conn.execute(
            "SELECT * FROM usage_sessions WHERE user_id = ? ORDER BY started_at DESC LIMIT 50", (user_id,))]

        iplog = [{
            "changed": e["changed"], "time": local_time(e["seen_at"], "%m-%d %H:%M"), "ip": e["ip"],
            "country": country_label(e["country"]), "source": e["source"], "prev_ip": e["prev_ip"],
            "prev_country": country_label(e["prev_country"]) if e["prev_ip"] else "",
        } for e in conn.execute(
            "SELECT * FROM ip_log WHERE user_id = ? ORDER BY seen_at DESC, id DESC LIMIT 100", (user_id,))]

        return render(
            "user.html", **base_ctx(conn, sess, "dash"), u=u, password=decrypt(u["password_enc"]),
            online=lv["online"],
            rate=f"↓ {fmt_rate(lv['down_bps'])} / ↑ {fmt_rate(lv['up_bps'])}" if lv["online"] else "—",
            today=fmt_bytes(usage.get(today_dt.isoformat(), 0)), month30=fmt_bytes(sum(usage.values())),
            total=fmt_bytes(total), days=days, sessions=sessions, iplog=iplog, alerts=alert_rows,
            app_month30=fmt_bytes(app_month30),
            server_seen=f"{local_time(u['last_server_seen'])}（{ago(u['last_server_seen'])}）" if u["last_server_seen"] else "—",
            last_seen=f"{local_time(u['last_seen'])}（{ago(u['last_seen'])}）" if u["last_seen"] else "從未使用",
            last_login=local_time(u["last_login"]), created=local_time(u["created_at"]),
            country=country_label(u["last_country"]) if u["last_ip"] else "",
        )


@app.post("/admin/users/create")
def admin_create_user(
    request: Request, csrf: str = Form(""), username: str = Form(""), password: str = Form(""),
    email: str = Form(""), note: str = Form(""), send_email_flag: str = Form("", alias="send_email"),
):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        username, email = username.strip(), email.strip()
        if not USERNAME_RE.match(username):
            set_flash(conn, sess, "!帳號只能用 2～32 個英文、數字、底線或減號")
            return back()
        if email and not EMAIL_RE.match(email):
            set_flash(conn, sess, "!Email 格式不對")
            return back()
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            set_flash(conn, sess, f"!帳號 <b>{esc(username)}</b> 已經存在")
            return back()
        password = password or new_password()
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, password_enc, ss_key, email, note, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (username, hash_password(password), encrypt(password), new_ss_key(), email, note.strip()[:100], iso(now())),
        )
        msg = f"已新增 <b>{esc(username)}</b>，密碼：<code>{esc(password)}</code>"
        if email and send_email_flag:
            user = get_user_or_404(conn, cur.lastrowid)
            ok, info = send_account_email(conn, user, "new")
            msg += f"<br>帳號信：{'✅ ' if ok else '❌ '}{esc(info)}（{esc(email)}）"
        set_flash(conn, sess, msg)
    return back()


@app.post("/admin/users/{user_id}/edit")
def admin_edit_user(request: Request, user_id: int, csrf: str = Form(""), email: str = Form(""), note: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        get_user_or_404(conn, user_id)
        email = email.strip()
        if email and not EMAIL_RE.match(email):
            set_flash(conn, sess, "!Email 格式不對")
        else:
            conn.execute("UPDATE users SET email = ?, note = ? WHERE id = ?", (email, note.strip()[:100], user_id))
            set_flash(conn, sess, "已儲存")
    return back(f"/admin/users/{user_id}")


@app.post("/admin/users/{user_id}/toggle")
def admin_toggle(request: Request, user_id: int, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        u = get_user_or_404(conn, user_id)
        conn.execute("UPDATE users SET enabled = ? WHERE id = ?", (0 if u["enabled"] else 1, user_id))
        if u["enabled"]:
            conn.execute("DELETE FROM sessions WHERE kind = 'app' AND user_id = ?", (user_id,))
        set_flash(conn, sess, f"已{'停用' if u['enabled'] else '啟用'} <b>{esc(u['username'])}</b>")
    return back(f"/admin/users/{user_id}")


@app.post("/admin/users/{user_id}/reset-password")
def admin_reset_password(request: Request, user_id: int, csrf: str = Form(""),
                         send_email_flag: str = Form("", alias="send_email")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        u = get_user_or_404(conn, user_id)
        password = new_password()
        set_user_password(conn, user_id, password)
        conn.execute("DELETE FROM sessions WHERE kind = 'app' AND user_id = ?", (user_id,))
        msg = f"<b>{esc(u['username'])}</b> 的新密碼：<code>{esc(password)}</code>"
        if send_email_flag:
            ok, info = send_account_email(conn, get_user_or_404(conn, user_id), "reset")
            msg += f"<br>通知信：{'✅ ' if ok else '❌ '}{esc(info)}"
        set_flash(conn, sess, msg)
    return back(f"/admin/users/{user_id}")


@app.post("/admin/users/{user_id}/send-email")
def admin_send_email(request: Request, user_id: int, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        u = get_user_or_404(conn, user_id)
        ok, info = send_account_email(conn, u, "new")
        set_flash(conn, sess, f"{'' if ok else '!'}帳號信：{'✅ ' if ok else '❌ '}{esc(info)}")
    return back(f"/admin/users/{user_id}")


@app.post("/admin/users/{user_id}/rotate-key")
def admin_rotate_key(request: Request, user_id: int, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        u = get_user_or_404(conn, user_id)
        conn.execute("UPDATE users SET ss_key = ? WHERE id = ?", (new_ss_key(), user_id))
        set_flash(conn, sess, f"已更換 <b>{esc(u['username'])}</b> 的金鑰，他下次按連線會自動拿到新的")
    return back(f"/admin/users/{user_id}")


@app.post("/admin/users/{user_id}/delete")
def admin_delete(request: Request, user_id: int, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        u = get_user_or_404(conn, user_id)
        for table in ("sessions", "usage_sessions", "daily_usage", "server_daily", "ip_log", "alerts"):
            conn.execute(f"DELETE FROM {table} WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        set_flash(conn, sess, f"已刪除 <b>{esc(u['username'])}</b>")
    with LIVE_LOCK:
        LIVE.pop(user_id, None)
    return back()


@app.get("/admin/logs")
def admin_logs(request: Request, page: int = 1, changed: int = 0):
    page = max(1, page)
    per = 50
    with db() as conn:
        sess = require_admin(conn, request)
        where = "WHERE l.changed = 1" if changed else ""
        rows = conn.execute(
            f"SELECT l.*, u.username FROM ip_log l JOIN users u ON u.id = l.user_id {where} "
            "ORDER BY l.seen_at DESC, l.id DESC LIMIT ? OFFSET ?", (per + 1, (page - 1) * per)).fetchall()
        items = [{
            "changed": r["changed"], "time": local_time(r["seen_at"]), "user_id": r["user_id"],
            "username": r["username"], "ip": r["ip"], "country": country_label(r["country"]),
            "prev_ip": r["prev_ip"], "prev_country": country_label(r["prev_country"]) if r["prev_ip"] else "",
            "source": r["source"],
        } for r in rows[:per]]
        return render("logs.html", **base_ctx(conn, sess, "logs"), rows=items, page=page,
                      has_next=len(rows) > per, only_changed=bool(changed))


@app.get("/admin/settings")
def admin_settings_page(request: Request):
    with db() as conn:
        sess = require_admin(conn, request)
        last = get_setting(conn, "agent_last_seen")
        s = {k: get_setting(conn, k) for k in DEFAULT_SETTINGS}
        s["processes"] = "\n".join(parse_processes(s["processes"]))
        s["token_set"] = bool(decrypt(get_setting(conn, "cf_api_token_enc")))
        try:
            s["tcp_allow_domains"] = "\n".join(parse_domains(s["tcp_allow_domains"]))
        except ValueError:
            pass
        usage_seen = get_setting(conn, "agent_usage_seen")
        backups = list_backups()
        return render("settings.html", **base_ctx(conn, sess, "settings"), s=s,
                      agent_last_seen=f"{local_time(last)}（{ago(last)}）" if last else "還沒有同步過",
                      agent_usage_seen=f"{local_time(usage_seen)}（{ago(usage_seen)}）" if usage_seen else "還沒有回報過（DMIT 需要更新同步程式）",
                      backup_days=BACKUP_KEEP_DAYS,
                      last_backup=local_time(iso(datetime.fromtimestamp(os.path.getmtime(backups[-1]), timezone.utc))) if backups else "還沒有")


@app.post("/admin/settings")
def admin_settings_save(
    request: Request, csrf: str = Form(""), entry_addr: str = Form(""), port: str = Form(""),
    processes: str = Form(""), cf_account_id: str = Form(""), cf_api_token: str = Form(""),
    mail_from: str = Form(""), download_url: str = Form(""), logo_url: str = Form(""),
    restrict_dest: str = Form(""), tcp_allow_domains: str = Form(""),
):
    with db() as conn:
        sess = require_admin(conn, request, csrf)

        def fail(msg: str):
            set_flash(conn, sess, "!" + esc(msg))
            return back("/admin/settings")

        entry_addr, mail_from = entry_addr.strip(), mail_from.strip()
        download_url, logo_url, cf_account_id = download_url.strip(), logo_url.strip(), cf_account_id.strip()
        if not re.match(r"^[A-Za-z0-9.\-:]+$", entry_addr):
            return fail("入口位址格式不對")
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            return fail("Port 必須是 1～65535")
        try:
            plist = parse_processes(processes)
        except ValueError as e:
            return fail(str(e))
        if not plist:
            return fail("至少要有一個程式")
        if mail_from and not EMAIL_RE.match(mail_from):
            return fail("寄件人地址格式不對")
        for u in (download_url, logo_url):
            if u and not u.startswith("https://"):
                return fail("連結必須以 https:// 開頭")
        if cf_account_id and not re.match(r"^[A-Za-z0-9]{16,64}$", cf_account_id):
            return fail("Cloudflare Account ID 格式不對")
        try:
            dlist = parse_domains(tcp_allow_domains)
        except ValueError as e:
            return fail(str(e))

        set_setting(conn, "entry_addr", entry_addr)
        set_setting(conn, "port", port)
        set_setting(conn, "processes", " ".join(plist))
        set_setting(conn, "cf_account_id", cf_account_id)
        set_setting(conn, "mail_from", mail_from)
        set_setting(conn, "download_url", download_url)
        set_setting(conn, "logo_url", logo_url)
        set_setting(conn, "restrict_dest", "1" if restrict_dest == "1" else "0")
        set_setting(conn, "tcp_allow_domains", " ".join(dlist))
        if cf_api_token.strip():
            set_setting(conn, "cf_api_token_enc", encrypt(cf_api_token.strip()))
        set_flash(conn, sess, "已儲存")
    return back("/admin/settings")


@app.post("/admin/settings/test-email")
def admin_test_email(request: Request, csrf: str = Form(""), to: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        to = to.strip()
        if not EMAIL_RE.match(to):
            set_flash(conn, sess, "!Email 格式不對")
            return back("/admin/settings")
        demo = {"username": "demo", "email": to, "password_enc": None}
        subject, html, text = account_email(conn, demo, "Demo-Pass-42", "new")  # type: ignore[arg-type]
        ok, info = send_email(conn, to, "[測試] " + subject, html, text)
        set_flash(conn, sess, f"{'' if ok else '!'}測試信：{'✅ ' if ok else '❌ '}{esc(info)}")
    return back("/admin/settings")


@app.post("/admin/backup")
def admin_backup(request: Request, csrf: str = Form(""), password: str = Form("")):
    ip = "admin:" + client_ip(request)
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        if login_limiter.blocked(ip):
            set_flash(conn, sess, "!失敗太多次，請 10 分鐘後再試")
            return back("/admin/settings")
        if not verify_password(password, get_setting(conn, "admin_password_hash") or _DUMMY_HASH):
            login_limiter.fail(ip)
            set_flash(conn, sess, "!管理員密碼錯誤")
            return back("/admin/settings")
        login_limiter.reset(ip)
    data = backup_zip_bytes()
    name = f"distaccel-backup-{now().astimezone(TZ).strftime('%Y%m%d-%H%M')}.zip"
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/")
def root():
    return back("/admin")


# ================================================================ 指令

def cli() -> None:
    parser = argparse.ArgumentParser(description="DIST 加速器後台")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init", help="建立／升級資料庫")
    p_init.add_argument("--entry", required=True)
    p_init.add_argument("--port", default="24443")
    p_init.add_argument("--processes", default="cs2.exe")
    p_init.add_argument("--server-psk")
    sub.add_parser("set-admin-password")
    sub.add_parser("new-agent-token")
    sub.add_parser("backup", help="備份資料庫與加密金鑰（保留 14 天）")
    args = parser.parse_args()

    if args.cmd == "backup":
        print("備份完成：", run_backup())
        return

    os.makedirs(DATA_DIR, exist_ok=True)
    with db() as conn:
        migrate(conn)
        conn.execute("PRAGMA journal_mode = WAL")

        if args.cmd == "init":
            def has(key: str) -> bool:
                return conn.execute("SELECT 1 FROM settings WHERE key = ?", (key,)).fetchone() is not None

            if not has("server_psk"):
                set_setting(conn, "server_psk", args.server_psk or new_ss_key())
            if not has("entry_addr"):
                set_setting(conn, "entry_addr", args.entry)
            if not has("port"):
                set_setting(conn, "port", str(int(args.port)))
            if not has("processes"):
                set_setting(conn, "processes", " ".join(parse_processes(args.processes)))
            fernet()  # 確保加密金鑰存在
            print("資料庫已就緒：", DB_PATH)

        elif args.cmd == "set-admin-password":
            pw = getpass.getpass("新的管理員密碼：")
            if len(pw) < 10:
                sys.exit("密碼至少要 10 個字元")
            if pw != getpass.getpass("再輸入一次："):
                sys.exit("兩次輸入不一樣")
            set_setting(conn, "admin_password_hash", hash_password(pw))
            conn.execute("DELETE FROM sessions WHERE kind = 'admin'")
            print("管理員密碼已設定")

        elif args.cmd == "new-agent-token":
            token = secrets.token_urlsafe(32)
            set_setting(conn, "agent_token_hash", token_hash(token))
            print("DMIT 同步用 token（只會顯示這一次）：")
            print(token)


if __name__ == "__main__":
    cli()
