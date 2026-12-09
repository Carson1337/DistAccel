"""後台自動測試：python test_app.py"""

import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import uuid

import yaml

TMP = tempfile.mkdtemp()
os.environ["DISTACCEL_DB"] = os.path.join(TMP, "t.db")
os.environ["DISTACCEL_COOKIE_SECURE"] = "0"
HERE = os.path.dirname(os.path.abspath(__file__))

# --- 模擬 v1 的舊資料庫（測升級）
old = sqlite3.connect(os.environ["DISTACCEL_DB"])
old.executescript("""
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL, ss_key TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, last_login TEXT);
INSERT INTO users (username, password_hash, ss_key, created_at) VALUES ('legacy', 'scrypt$x$y', 'AAAAAAAAAAAAAAAAAAAAAA==', '2026-12-01T00:00:00Z');
""")
old.commit()
old.close()

subprocess.run([sys.executable, os.path.join(HERE, "app.py"), "init", "--entry", "34.80.195.75",
                "--processes", "cs2.exe 5eClient.exe"], check=True, env=os.environ, capture_output=True)

sys.path.insert(0, HERE)
import app as appmod  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

with appmod.db() as conn:
    appmod.set_setting(conn, "admin_password_hash", appmod.hash_password("admin-pass-123"))
    AGENT = "agent-token-xyz"
    appmod.set_setting(conn, "agent_token_hash", appmod.token_hash(AGENT))

# 假的 GeoIP 與 client IP
FAKE_IP = {"ip": "1.1.1.1"}
GEO = {"1.1.1.1": "TW", "2.2.2.2": "HK", "3.3.3.3": "JP"}
appmod.geo_lookup = lambda ip: GEO.get(ip, "")
appmod.client_ip = lambda request: FAKE_IP["ip"]

# 假的 Cloudflare
SENT = []


def fake_post(url, token, payload):
    SENT.append((url, token, payload))
    if payload["to"].startswith("bounce"):
        return 200, {"success": True, "result": {"permanent_bounces": [payload["to"]]}}
    if token == "bad":
        return 403, {"success": False, "errors": [{"code": 10102, "message": "Authentication error"}]}
    return 200, {"success": True, "result": {"delivered": [payload["to"]]}}


appmod._http_post_json = fake_post
appmod.HB_MIN_INTERVAL = 0  # 測試裡心跳連發，先關掉頻率限制（後面單獨測）
os.environ["DISTACCEL_BACKUP_DIR"] = os.path.join(TMP, "backups")
appmod.BACKUP_DIR = os.environ["DISTACCEL_BACKUP_DIR"]

c = TestClient(appmod.app)


def csrf_of(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def flash_of(html):
    m = re.search(r'<div class="flash[^"]*">(.*?)</div>', html, re.S)
    return m.group(1) if m else ""


def hb(tok, sid, up=0, down=0, state="connected", up_bps=0, down_bps=0):
    return c.post("/api/heartbeat", headers={"Authorization": f"Bearer {tok}"},
                  json={"session_id": sid, "state": state, "up": up, "down": down,
                        "up_bps": up_bps, "down_bps": down_bps, "version": "1.1.0"})


def test_all():
    # 舊資料庫升級：欄位補上、舊帳號仍在
    with appmod.db() as conn:
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
        assert {"email", "password_enc", "last_ip"} <= cols
        assert conn.execute("SELECT username FROM users").fetchone()["username"] == "legacy"

    # 登入後台
    assert c.get("/admin", follow_redirects=False).status_code == 303
    c.post("/admin/login", data={"password": "admin-pass-123"})
    page = c.get("/admin").text
    token = csrf_of(page)
    assert "需重設才能顯示" in page  # 舊帳號沒有可還原的密碼

    # Email 未設定時新增：不寄信
    r = c.post("/admin/users/create", data={"csrf": token, "username": "kevin", "email": "kevin@example.com",
                                            "note": "凱", "send_email": "1"})
    f = flash_of(r.text)
    kevin_pw = re.search(r"密碼：<code>([^<]+)</code>", f).group(1)
    assert "尚未設定 Email" in f and not SENT

    # 後台看得到密碼（可還原）
    assert f'data-pw="{kevin_pw}"' in c.get("/admin").text

    # 設定 Email
    r = c.post("/admin/settings", data={"csrf": token, "entry_addr": "34.80.195.75", "port": "24443",
                                        "processes": "cs2.exe\n5eClient.exe", "cf_account_id": "a" * 32,
                                        "cf_api_token": "cf-token-1", "mail_from": "noreply@dist.gg",
                                        "download_url": "https://example.com/app.zip", "logo_url": ""})
    assert "已儲存" in flash_of(r.text)
    with appmod.db() as conn:
        assert appmod.get_setting(conn, "cf_api_token_enc") != "cf-token-1"  # 有加密
        assert appmod.decrypt(appmod.get_setting(conn, "cf_api_token_enc")) == "cf-token-1"
    # 留空 token 不覆蓋
    c.post("/admin/settings", data={"csrf": token, "entry_addr": "34.80.195.75", "port": "24443",
                                    "processes": "cs2.exe", "cf_account_id": "a" * 32, "cf_api_token": "",
                                    "mail_from": "noreply@dist.gg", "download_url": "https://example.com/app.zip"})
    with appmod.db() as conn:
        assert appmod.decrypt(appmod.get_setting(conn, "cf_api_token_enc")) == "cf-token-1"

    # 新增並寄信
    r = c.post("/admin/users/create", data={"csrf": token, "username": "gr", "password": "gr-pass-1",
                                            "email": "gr@example.com", "send_email": "1"})
    assert "✅ 已寄出" in flash_of(r.text)
    url, tok_used, payload = SENT[-1]
    assert url.endswith("/accounts/" + "a" * 32 + "/email/sending/send") and tok_used == "cf-token-1"
    assert payload["to"] == "gr@example.com" and payload["from"] == "noreply@dist.gg"
    assert "gr-pass-1" in payload["html"] and "gr-pass-1" in payload["text"]
    assert "https://example.com/app.zip" in payload["html"] and "嚴禁外流" in payload["html"]

    # 退信、錯誤 token
    r = c.post("/admin/users/create", data={"csrf": token, "username": "bb", "email": "bounce@x.com", "send_email": "1"})
    assert "退信" in flash_of(r.text)
    r = c.post("/admin/settings/test-email", data={"csrf": token, "to": "me@example.com"})
    assert "✅" in flash_of(r.text) and SENT[-1][2]["subject"].startswith("[測試]")

    # app 登入（記錄 IP：第一次）
    FAKE_IP["ip"] = "1.1.1.1"
    tok = c.post("/api/login", json={"username": "kevin", "password": kevin_pw}).json()["token"]
    cfg = c.get("/api/config", headers={"Authorization": f"Bearer {tok}"}).json()
    y = yaml.safe_load(cfg["yaml"])
    assert y["tun"]["device"] == "DIST Direct" and cfg["heartbeat_sec"] == 10

    # 心跳：流量、在線
    sid = str(uuid.uuid4())
    assert hb(tok, sid, up=1000, down=5000, up_bps=8000, down_bps=40000).status_code == 200
    assert hb(tok, sid, up=500, down=2500, up_bps=4000, down_bps=20000).status_code == 200
    live = c.get("/admin/api/live").json()["users"]
    kevin_id = next(k for k, v in live.items() if v["online"])
    assert live[kevin_id]["down_bps"] == 20000

    # IP 變更 → 紅色驚嘆號
    FAKE_IP["ip"] = "2.2.2.2"
    hb(tok, sid, up=100, down=100)
    detail = c.get(f"/admin/users/{kevin_id}").text
    assert 'class="alert"' in detail and "2.2.2.2" in detail and "1.1.1.1" in detail
    assert "香港" in detail and "進行中" in detail
    assert 'class="alert"' in c.get("/admin").text
    logs = c.get("/admin/logs?changed=1").text
    assert "2.2.2.2" in logs and "kevin" in logs

    # 斷線 → 不在線、流量累計正確
    hb(tok, sid, state="disconnected")
    live = c.get("/admin/api/live").json()["users"]
    assert live[kevin_id]["online"] is False
    with appmod.db() as conn:
        row = conn.execute("SELECT * FROM usage_sessions WHERE client_session = ?", (sid,)).fetchone()
        assert row["up_bytes"] == 1600 and row["down_bytes"] == 7600 and row["ended_at"]
        d = conn.execute("SELECT * FROM daily_usage WHERE user_id = ?", (int(kevin_id),)).fetchone()
        assert d["up_bytes"] + d["down_bytes"] == 9200

    # 心跳驗證
    assert hb("bad-token", sid).status_code == 401
    assert c.post("/api/heartbeat", headers={"Authorization": f"Bearer {tok}"},
                  json={"session_id": "x"}).status_code == 400

    # 重設密碼並寄信 → 舊密碼失效、新密碼可用、信件為重設版
    r = c.post(f"/admin/users/{kevin_id}/reset-password", data={"csrf": token, "send_email": "1"})
    new_pw = re.search(r"新密碼：<code>([^<]+)</code>", flash_of(r.text)).group(1)
    assert "✅" in flash_of(r.text) and "密碼已重設" in SENT[-1][2]["subject"]
    assert c.post("/api/login", json={"username": "kevin", "password": kevin_pw}).status_code == 401
    assert c.post("/api/login", json={"username": "kevin", "password": new_pw}).status_code == 200

    # 停用 → 同步名單移除
    c.post(f"/admin/users/{kevin_id}/toggle", data={"csrf": token})
    sb = c.get("/internal/singbox", headers={"Authorization": f"Bearer {AGENT}"}).json()
    assert "kevin" not in [u["name"] for u in sb["inbounds"][0]["users"]]
    assert "最後一次同步" in c.get("/admin/settings").text

    # 編輯 Email
    r = c.post(f"/admin/users/{kevin_id}/edit", data={"csrf": token, "email": "bad", "note": "x"})
    assert "格式不對" in flash_of(r.text)

    # XSS：使用者名稱與備註會被跳脫
    c.post("/admin/users/create", data={"csrf": token, "username": "xss1", "note": "<script>alert(1)</script>"})
    assert "<script>alert(1)</script>" not in c.get("/admin").text

    # 刪除 → 相關紀錄一起清除
    c.post(f"/admin/users/{kevin_id}/delete", data={"csrf": token})
    with appmod.db() as conn:
        for t in ("usage_sessions", "daily_usage", "server_daily", "ip_log", "alerts"):
            assert conn.execute(f"SELECT COUNT(*) FROM {t} WHERE user_id = ?", (int(kevin_id),)).fetchone()[0] == 0

    # CSRF
    assert c.post("/admin/users/create", data={"csrf": "bad", "username": "zz"}).status_code == 400

    test_hardening(token)
    test_singbox_and_usage(token)
    test_backup(token)
    print("ALL TESTS PASSED")


def test_hardening(token):
    # CSP：每次不同的 nonce，所有 script 都帶 nonce，沒有 inline 事件
    r1, r2 = c.get("/admin"), c.get("/admin")
    csp = r1.headers["content-security-policy"]
    n1 = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert n1 != re.search(r"'nonce-([^']+)'", r2.headers["content-security-policy"]).group(1)
    assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
    for page in ("/admin", "/admin/settings", "/admin/logs", "/admin/login"):
        html = c.get(page).text
        assert not re.search(r"\son[a-z]+=", html), page
        for tag in re.findall(r"<script[^>]*>", html):
            assert "nonce=" in tag, (page, tag)
    uid = c.get("/admin").text
    uid = re.search(r'data-href="/admin/users/(\d+)"', uid).group(1)
    html = c.get(f"/admin/users/{uid}").text
    assert not re.search(r"\son[a-z]+=", html) and "data-confirm=" in html
    assert "default-src 'none'" in c.get("/api/health").headers["content-security-policy"]
    # HSTS 只在 https
    assert "strict-transport-security" not in c.get("/api/health").headers
    hc = TestClient(appmod.app, base_url="https://testserver")
    assert "max-age=" in hc.get("/api/health").headers["strict-transport-security"]

    # 心跳頻率限制
    FAKE_IP["ip"] = "1.1.1.1"
    tok = c.post("/api/login", json={"username": "gr", "password": "gr-pass-1"}).json()["token"]
    appmod.HB_MIN_INTERVAL = 4.0
    sid = str(uuid.uuid4())
    assert hb(tok, sid, up=10).status_code == 200
    assert hb(tok, sid, up=10).status_code == 429          # 太快
    assert hb(tok, sid, state="disconnected").status_code == 200  # 斷線一律接受
    appmod.HB_MIN_INTERVAL = 0
    # 每小時新連線上限
    codes = [hb(tok, str(uuid.uuid4())).status_code for _ in range(appmod.NEW_SESSIONS_PER_HOUR + 2)]
    assert codes.count(429) >= 2 and codes[0] == 200
    # 速率上限
    with appmod.db() as conn:
        conn.execute("DELETE FROM usage_sessions")
    sid = str(uuid.uuid4())
    hb(tok, sid, up_bps=1e15, down_bps=1e15)
    gid = next(k for k, v in c.get("/admin/api/live").json()["users"].items() if v["online"])
    assert c.get("/admin/api/live").json()["users"][gid]["down_bps"] <= appmod.MAX_BPS
    hb(tok, sid, state="disconnected")


def test_singbox_and_usage(token):
    H = {"Authorization": f"Bearer {AGENT}"}
    assert c.get("/internal/singbox").status_code == 401
    # 開啟限制 + 白名單
    base = {"csrf": token, "entry_addr": "34.80.195.75", "port": "24443", "processes": "cs2.exe",
            "cf_account_id": "a" * 32, "mail_from": "noreply@dist.gg", "download_url": "", "logo_url": ""}
    r = c.post("/admin/settings", data={**base, "restrict_dest": "1", "tcp_allow_domains": "bad domain!"})
    assert "網域格式不對" in flash_of(r.text)
    r = c.post("/admin/settings", data={**base, "restrict_dest": "1",
                                        "tcp_allow_domains": "*.5eplay.com\nsteampowered.com STEAMPOWERED.com"})
    assert "已儲存" in flash_of(r.text)
    sb = c.get("/internal/singbox", headers=H).json()
    users = {u["name"] for u in sb["inbounds"][0]["users"]}
    tags = {o["tag"] for o in sb["outbounds"]}
    rules = sb["route"]["rules"]
    assert rules[0]["action"] == "resolve" and rules[1] == {"ip_is_private": True, "action": "reject"}
    logical = rules[2]
    assert logical["type"] == "logical" and logical["action"] == "reject"
    assert {"domain_suffix": ["5eplay.com", "steampowered.com"], "invert": True} in logical["rules"]
    assert sb["route"]["rule_set"][0]["path"] == "/etc/sing-box/geoip-cn.srs"
    user_rules = [r for r in rules if "auth_user" in r]
    assert {r["auth_user"][0] for r in user_rules} == users
    assert all(r["outbound"] in tags for r in user_rules)
    clash = sb["experimental"]["clash_api"]
    assert clash["external_controller"].startswith("127.0.0.1:") and len(clash["secret"]) >= 20
    assert c.get("/internal/singbox", headers=H).json()["experimental"]["clash_api"]["secret"] == clash["secret"]
    validate_schema(sb)
    # 關閉限制 → 沒有 logical 規則與 rule_set，但仍擋內網
    c.post("/admin/settings", data={**base, "tcp_allow_domains": "5eplay.com"})
    sb2 = c.get("/internal/singbox", headers=H).json()
    assert not any(r.get("type") == "logical" for r in sb2["route"]["rules"]) and "rule_set" not in sb2["route"]
    assert sb2["route"]["rules"][1]["ip_is_private"] is True
    validate_schema(sb2)
    assert "未勾選" not in c.get("/admin/settings").text

    # 伺服器實測流量
    gr = next(u for u in user_rules if u["auth_user"] == ["gr"])["outbound"]
    gid = int(gr[2:])
    assert c.post("/internal/usage", json={"users": {}}).status_code == 401
    assert c.post("/internal/usage", headers=H, json={"users": "x"}).status_code == 400
    with appmod.db() as conn:  # 模擬 gr 剛剛有開 App
        conn.execute("UPDATE users SET last_seen = ? WHERE id = ?", (appmod.iso(appmod.now()), gid))
    r = c.post("/internal/usage", headers=H, json={"users": {gr: {"up": 3 << 20, "down": 7 << 20},
                                                             "u-99999": {"up": 1, "down": 1}, "junk": 5}})
    assert r.status_code == 200
    with appmod.db() as conn:
        d = conn.execute("SELECT * FROM server_daily WHERE user_id = ?", (gid,)).fetchone()
        assert d["up_bytes"] == 3 << 20 and d["down_bytes"] == 7 << 20
        assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0  # 有開 App → 不算異常
        conn.execute("UPDATE users SET last_seen = '2020-01-01T00:00:00Z' WHERE id = ?", (gid,))
    # 沒開 App 卻有流量 → 異常（一小時只記一次）
    for _ in range(2):
        c.post("/internal/usage", headers=H, json={"users": {gr: {"up": 1 << 20, "down": 1 << 20}}})
    with appmod.db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM alerts WHERE user_id = ?", (gid,)).fetchone()[0] == 1
    # 小量不算
    with appmod.db() as conn:
        conn.execute("DELETE FROM alerts")
    c.post("/internal/usage", headers=H, json={"users": {gr: {"up": 100, "down": 100}}})
    with appmod.db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
    c.post("/internal/usage", headers=H, json={"users": {gr: {"up": 1 << 20, "down": 0}}})
    dash = c.get("/admin").text
    assert "!!" in dash and "伺服器實測" in dash
    detail = c.get(f"/admin/users/{gid}").text
    assert "異常紀錄" in detail and "金鑰可能外流" in detail
    assert "DMIT 最後一次回報流量" in c.get("/admin/settings").text


def validate_schema(cfg):
    path = "/home/claude/sagernet/sing-box/docs/schema.json"
    try:
        import jsonschema
    except ImportError:
        print("（略過 schema 驗證：沒有 jsonschema）")
        return
    if not os.path.exists(path):
        print("（略過 schema 驗證：沒有 sing-box schema）")
        return
    import json
    schema = json.load(open(path))
    jsonschema.validate(cfg, schema)


def test_backup(token):
    # CLI 備份
    out = subprocess.run([sys.executable, os.path.join(HERE, "app.py"), "backup"], env=os.environ,
                         capture_output=True, text=True, check=True).stdout
    path = out.split("：", 1)[1].strip()
    import io
    import zipfile
    z = zipfile.ZipFile(path)
    assert set(z.namelist()) == {"distaccel.db", "secret.key"}
    assert oct(os.stat(path).st_mode)[-3:] == "600"
    # 舊備份會被清掉
    old = os.path.join(appmod.BACKUP_DIR, "distaccel-20000101-000000.zip")
    open(old, "wb").write(b"x")
    os.utime(old, (0, 0))
    appmod.run_backup()
    assert not os.path.exists(old)
    # 後台下載：要再輸入一次密碼
    r = c.post("/admin/backup", data={"csrf": token, "password": "wrong"})
    assert "密碼錯誤" in flash_of(r.text)
    r = c.post("/admin/backup", data={"csrf": token, "password": "admin-pass-123"})
    assert r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    snap = os.path.join(TMP, "restored.db")
    open(snap, "wb").write(z.read("distaccel.db"))
    assert sqlite3.connect(snap).execute("SELECT COUNT(*) FROM users").fetchone()[0] >= 1
    assert c.post("/admin/backup", data={"csrf": "bad", "password": "admin-pass-123"}).status_code == 400


if __name__ == "__main__":
    test_all()
