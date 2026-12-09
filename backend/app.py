"""DIST 加速器後台

- 朋友的 app：POST /api/login 取得 token → GET /api/config 取得專屬設定
- DMIT 同步程式：GET /internal/singbox 取得 sing-box 設定
- 管理後台：/admin

指令：
  python app.py init --entry 34.80.195.75      建立資料庫（第一次）
  python app.py set-admin-password             設定管理員密碼
  python app.py new-agent-token                產生 DMIT 同步用 token
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from jinja2 import DictLoader, Environment, select_autoescape

try:
    from zoneinfo import ZoneInfo

    TZ = ZoneInfo("Asia/Taipei")
except Exception:  # pragma: no cover
    TZ = timezone(timedelta(hours=8))

DB_PATH = os.environ.get("DISTACCEL_DB", "/var/lib/distaccel/distaccel.db")
COOKIE_SECURE = os.environ.get("DISTACCEL_COOKIE_SECURE", "1") == "1"

APP_TOKEN_DAYS = 30
ADMIN_SESSION_HOURS = 12
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{2,32}$")
METHOD = "2022-blake3-aes-128-gcm"
PROXY_NAME = "DIST-HK"

DEFAULT_SETTINGS = {
    "entry_addr": "",
    "port": "24443",
    "processes": "cs2.exe",
}


# ---------------------------------------------------------------- 資料庫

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
  kind TEXT NOT NULL,              -- 'app' 或 'admin'
  user_id INTEGER,                 -- app 用
  csrf TEXT,                       -- admin 用
  flash TEXT,                      -- admin 用：下一頁要顯示的訊息
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
"""


@contextmanager
def db():
    """每次開一條連線；正常結束就 commit，出錯就 rollback，最後一定關閉。"""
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


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def local_time(s: str | None) -> str:
    if not s:
        return "—"
    return parse_iso(s).astimezone(TZ).strftime("%Y-%m-%d %H:%M")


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


# ---------------------------------------------------------------- 密碼與 token

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt_b64, digest_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(digest, expected)
    except Exception:
        return False


# 用來讓「帳號不存在」和「密碼錯誤」花一樣的時間
_DUMMY_HASH = hash_password(secrets.token_hex(8))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_ss_key() -> str:
    return base64.b64encode(secrets.token_bytes(16)).decode()


def new_password() -> str:
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(10))


# ---------------------------------------------------------------- 登入失敗限制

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


# ---------------------------------------------------------------- 設定檔產生

def parse_processes(text: str) -> list[str]:
    items = [p.strip() for p in re.split(r"[\s,]+", text) if p.strip()]
    for p in items:
        if not p.lower().endswith(".exe") or re.search(r"[\"'#:,]", p):
            raise ValueError(f"程式名稱格式不對：{p}")
    return items


def yaml_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)  # JSON 字串也是合法的 YAML 字串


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


def build_singbox_config(conn: sqlite3.Connection) -> dict:
    users = conn.execute(
        "SELECT username, ss_key FROM users WHERE enabled = 1 ORDER BY id"
    ).fetchall()
    return {
        "log": {"level": "warn"},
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
        "outbounds": [{"type": "direct", "tag": "direct"}],
    }


# ---------------------------------------------------------------- FastAPI

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/health")
def health():
    return {"ok": True}


# ---- 朋友的 app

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
            "INSERT INTO sessions (token_hash, kind, user_id, created_at, expires_at) "
            "VALUES (?, 'app', ?, ?, ?)",
            (token_hash(token), user["id"], iso(now()), iso(expires)),
        )
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (iso(now()), user["id"]))
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (iso(now()),))
    return {"token": token, "username": user["username"], "expires_at": iso(expires)}


def app_user_from_auth(conn: sqlite3.Connection, authorization: str | None) -> sqlite3.Row:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "請重新登入")
    th = token_hash(authorization[7:].strip())
    row = conn.execute(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.kind = 'app' AND s.expires_at > ?",
        (th, iso(now())),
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
            "yaml": build_mihomo_yaml(conn, user),
        }


@app.post("/api/logout")
def api_logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        with db() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ? AND kind = 'app'",
                (token_hash(authorization[7:].strip()),),
            )
    return {"ok": True}


# ---- DMIT 同步程式

@app.get("/internal/singbox")
def internal_singbox(authorization: str | None = Header(default=None)):
    with db() as conn:
        stored = get_setting(conn, "agent_token_hash")
        if (
            not stored
            or not authorization
            or not authorization.startswith("Bearer ")
            or not hmac.compare_digest(token_hash(authorization[7:].strip()), stored)
        ):
            raise HTTPException(401, "unauthorized")
        return JSONResponse(build_singbox_config(conn))


# ---------------------------------------------------------------- 管理後台

TEMPLATES = {
    "base.html": """<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DIST 加速器後台</title>
<style>
:root{--bg:#0f1115;--card:#181b22;--line:#2a2f3a;--text:#e6e8ee;--muted:#8b93a7;--acc:#4f8cff;--red:#e5534b;--green:#3fb950}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI","Noto Sans TC",sans-serif}
header{display:flex;justify-content:space-between;align-items:center;padding:14px 24px;border-bottom:1px solid var(--line)}
header b{font-size:17px}header nav a{color:var(--muted);margin-left:16px;text-decoration:none}header nav a:hover{color:var(--text)}
main{max-width:1000px;margin:24px auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px;margin-bottom:18px}
h2{margin:0 0 12px;font-size:16px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
th{color:var(--muted);font-weight:500;font-size:13px}
input,textarea{background:#0f1115;border:1px solid var(--line);color:var(--text);border-radius:6px;padding:7px 9px;font:inherit}
textarea{width:100%;min-height:70px}
button{background:var(--acc);color:#fff;border:0;border-radius:6px;padding:7px 12px;font:inherit;cursor:pointer}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--text)}button.danger{background:var(--red)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.inline{display:inline}
.tag{font-size:12px;padding:2px 8px;border-radius:99px}.on{background:#123322;color:var(--green)}.off{background:#3a1717;color:var(--red)}
.flash{background:#132238;border:1px solid #234a7a;border-radius:8px;padding:12px 14px;margin-bottom:18px}
.flash code{font-size:16px;background:#0f1115;padding:2px 8px;border-radius:4px}
.muted{color:var(--muted)}label{display:block;margin:10px 0 4px;color:var(--muted);font-size:13px}
details summary{cursor:pointer;color:var(--muted)}
</style></head><body>
{% if logged_in %}<header><b>DIST 加速器後台</b><nav><a href="/admin">使用者</a><a href="/admin/settings">設定</a>
<form class="inline" method="post" action="/admin/logout"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="ghost">登出</button></form></nav></header>{% endif %}
<main>{% if flash %}<div class="flash">{{ flash|safe }}</div>{% endif %}{% block body %}{% endblock %}</main></body></html>""",
    "login.html": """{% extends "base.html" %}{% block body %}
<div class="card" style="max-width:360px;margin:80px auto">
<h2>DIST 加速器後台</h2>
{% if error %}<p style="color:var(--red)">{{ error }}</p>{% endif %}
<form method="post" action="/admin/login">
<label>管理員密碼</label><input type="password" name="password" autofocus style="width:100%">
<p><button style="width:100%">登入</button></p></form></div>{% endblock %}""",
    "users.html": """{% extends "base.html" %}{% block body %}
<div class="card"><h2>新增使用者</h2>
<form method="post" action="/admin/users/create" class="row">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input name="username" placeholder="帳號（英文、數字、_-）" required pattern="[A-Za-z0-9_\\-]{2,32}">
<input name="password" placeholder="密碼（留空自動產生）">
<input name="note" placeholder="備註（例如本名）">
<button>新增</button></form></div>

<div class="card"><h2>使用者（{{ users|length }}）</h2>
<table><tr><th>帳號</th><th>狀態</th><th>備註</th><th>最後登入</th><th>建立時間</th><th></th></tr>
{% for u in users %}<tr>
<td><b>{{ u.username }}</b></td>
<td>{% if u.enabled %}<span class="tag on">啟用</span>{% else %}<span class="tag off">停用</span>{% endif %}</td>
<td class="muted">{{ u.note }}</td><td class="muted">{{ u.last_login }}</td><td class="muted">{{ u.created_at }}</td>
<td><details><summary>操作</summary><div class="row" style="margin-top:8px">
<form method="post" action="/admin/users/{{ u.id }}/toggle"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="ghost">{% if u.enabled %}停用{% else %}啟用{% endif %}</button></form>
<form method="post" action="/admin/users/{{ u.id }}/reset-password"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="ghost">重設密碼</button></form>
<form method="post" action="/admin/users/{{ u.id }}/rotate-key" onsubmit="return confirm('更換金鑰後，{{ u.username }} 目前的連線會斷掉，要重新按連線。確定？')"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="ghost">更換金鑰</button></form>
<form method="post" action="/admin/users/{{ u.id }}/delete" onsubmit="return confirm('確定刪除 {{ u.username }}？')"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="danger">刪除</button></form>
</div></details></td></tr>{% else %}<tr><td colspan="6" class="muted">還沒有使用者</td></tr>{% endfor %}
</table><p class="muted" style="font-size:13px">停用、刪除或更換金鑰後，大約 1 分鐘內會同步到香港伺服器。</p></div>{% endblock %}""",
    "settings.html": """{% extends "base.html" %}{% block body %}
<div class="card"><h2>連線設定</h2>
<form method="post" action="/admin/settings">
<input type="hidden" name="csrf" value="{{ csrf }}">
<label>朋友要連的入口位址（GCP 的 IP 或網域）</label><input name="entry_addr" value="{{ entry_addr }}" required style="width:100%">
<label>Port</label><input name="port" value="{{ port }}" required>
<label>要加速的程式（空白或換行分隔，需完全符合工作管理員顯示的名稱）</label>
<textarea name="processes">{{ processes }}</textarea>
<p class="muted" style="font-size:13px">只有這些程式會走香港節點，其他流量都走朋友自己的網路。改完之後，朋友下次按「連線」就會套用。</p>
<p><button>儲存</button></p></form></div>
<div class="card"><h2>DMIT 同步狀態</h2>
<p class="muted">最後一次同步：{{ agent_last_seen }}</p></div>{% endblock %}""",
}

jinja = Environment(loader=DictLoader(TEMPLATES), autoescape=select_autoescape(["html"]))


def render(name: str, **ctx) -> HTMLResponse:
    return HTMLResponse(jinja.get_template(name).render(**ctx))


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
    return (
        s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    )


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
            "INSERT INTO sessions (token_hash, kind, csrf, created_at, expires_at) "
            "VALUES (?, 'admin', ?, ?, ?)",
            (token_hash(token), secrets.token_urlsafe(24), iso(now()),
             iso(now() + timedelta(hours=ADMIN_SESSION_HOURS))),
        )
    resp = back()
    resp.set_cookie(
        "distaccel_admin", token, httponly=True, secure=COOKIE_SECURE, samesite="strict",
        max_age=ADMIN_SESSION_HOURS * 3600, path="/admin",
    )
    return resp


@app.post("/admin/logout")
def admin_logout(request: Request, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (sess["token_hash"],))
    resp = back("/admin/login")
    resp.delete_cookie("distaccel_admin", path="/admin")
    return resp


@app.get("/admin")
def admin_users(request: Request):
    with db() as conn:
        sess = require_admin(conn, request)
        rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
        users = [
            {
                "id": r["id"], "username": r["username"], "enabled": r["enabled"], "note": r["note"],
                "last_login": local_time(r["last_login"]), "created_at": local_time(r["created_at"]),
            }
            for r in rows
        ]
        return render("users.html", logged_in=True, csrf=sess["csrf"], users=users,
                      flash=pop_flash(conn, sess))


@app.post("/admin/users/create")
def admin_create_user(
    request: Request, csrf: str = Form(""), username: str = Form(""),
    password: str = Form(""), note: str = Form(""),
):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        username = username.strip()
        if not USERNAME_RE.match(username):
            set_flash(conn, sess, "帳號只能用 2～32 個英文、數字、底線或減號")
            return back()
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            set_flash(conn, sess, f"帳號 <b>{esc(username)}</b> 已經存在")
            return back()
        generated = not password
        password = password or new_password()
        conn.execute(
            "INSERT INTO users (username, password_hash, ss_key, note, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, hash_password(password), new_ss_key(), note.strip()[:100], iso(now())),
        )
        msg = f"已新增 <b>{esc(username)}</b>"
        if generated:
            msg += f"，密碼：<code>{esc(password)}</code>（只會顯示這一次，請現在記下來）"
        set_flash(conn, sess, msg)
    return back()


def get_user_or_404(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(404, "找不到使用者")
    return row


@app.post("/admin/users/{user_id}/toggle")
def admin_toggle(request: Request, user_id: int, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        u = get_user_or_404(conn, user_id)
        conn.execute("UPDATE users SET enabled = ? WHERE id = ?", (0 if u["enabled"] else 1, user_id))
        if u["enabled"]:
            conn.execute("DELETE FROM sessions WHERE kind = 'app' AND user_id = ?", (user_id,))
        set_flash(conn, sess, f"已{'停用' if u['enabled'] else '啟用'} <b>{esc(u['username'])}</b>")
    return back()


@app.post("/admin/users/{user_id}/reset-password")
def admin_reset_password(request: Request, user_id: int, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        u = get_user_or_404(conn, user_id)
        password = new_password()
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), user_id))
        conn.execute("DELETE FROM sessions WHERE kind = 'app' AND user_id = ?", (user_id,))
        set_flash(conn, sess, f"<b>{esc(u['username'])}</b> 的新密碼：<code>{esc(password)}</code>（只會顯示這一次）")
    return back()


@app.post("/admin/users/{user_id}/rotate-key")
def admin_rotate_key(request: Request, user_id: int, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        u = get_user_or_404(conn, user_id)
        conn.execute("UPDATE users SET ss_key = ? WHERE id = ?", (new_ss_key(), user_id))
        set_flash(conn, sess, f"已更換 <b>{esc(u['username'])}</b> 的金鑰，他下次按連線會自動拿到新的")
    return back()


@app.post("/admin/users/{user_id}/delete")
def admin_delete(request: Request, user_id: int, csrf: str = Form("")):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        u = get_user_or_404(conn, user_id)
        conn.execute("DELETE FROM sessions WHERE kind = 'app' AND user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        set_flash(conn, sess, f"已刪除 <b>{esc(u['username'])}</b>")
    return back()


@app.get("/admin/settings")
def admin_settings_page(request: Request):
    with db() as conn:
        sess = require_admin(conn, request)
        last = get_setting(conn, "agent_last_seen")
        return render(
            "settings.html", logged_in=True, csrf=sess["csrf"], flash=pop_flash(conn, sess),
            entry_addr=get_setting(conn, "entry_addr"), port=get_setting(conn, "port"),
            processes="\n".join(parse_processes(get_setting(conn, "processes"))),
            agent_last_seen=local_time(last) if last else "還沒有同步過",
        )


@app.post("/admin/settings")
def admin_settings_save(
    request: Request, csrf: str = Form(""), entry_addr: str = Form(""),
    port: str = Form(""), processes: str = Form(""),
):
    with db() as conn:
        sess = require_admin(conn, request, csrf)
        entry_addr = entry_addr.strip()
        if not re.match(r"^[A-Za-z0-9.\-:]+$", entry_addr):
            set_flash(conn, sess, "入口位址格式不對")
            return back("/admin/settings")
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            set_flash(conn, sess, "Port 必須是 1～65535")
            return back("/admin/settings")
        try:
            plist = parse_processes(processes)
        except ValueError as e:
            set_flash(conn, sess, esc(str(e)))
            return back("/admin/settings")
        if not plist:
            set_flash(conn, sess, "至少要有一個程式")
            return back("/admin/settings")
        set_setting(conn, "entry_addr", entry_addr)
        set_setting(conn, "port", port)
        set_setting(conn, "processes", " ".join(plist))
        set_flash(conn, sess, "已儲存")
    return back("/admin/settings")


@app.middleware("http")
async def agent_last_seen(request: Request, call_next):
    response = await call_next(request)
    if request.url.path == "/internal/singbox" and response.status_code == 200:
        with db() as conn:
            set_setting(conn, "agent_last_seen", iso(now()))
    return response


@app.get("/")
def root():
    return back("/admin")


# ---------------------------------------------------------------- 指令

def cli() -> None:
    parser = argparse.ArgumentParser(description="DIST 加速器後台")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init", help="建立資料庫")
    p_init.add_argument("--entry", required=True, help="朋友要連的入口 IP，例如 34.80.195.75")
    p_init.add_argument("--port", default="24443")
    p_init.add_argument("--processes", default="cs2.exe")
    p_init.add_argument("--server-psk", help="沿用 DMIT 現有的伺服器金鑰（選填）")
    sub.add_parser("set-admin-password", help="設定管理員密碼")
    sub.add_parser("new-agent-token", help="產生 DMIT 同步用 token")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with db() as conn:
        conn.executescript(SCHEMA)
        conn.execute("PRAGMA journal_mode = WAL")

        if args.cmd == "init":
            # 只補上還沒有的設定；已經在後台改過的值不會被覆蓋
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
