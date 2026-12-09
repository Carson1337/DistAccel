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
        for t in ("usage_sessions", "daily_usage", "ip_log"):
            assert conn.execute(f"SELECT COUNT(*) FROM {t} WHERE user_id = ?", (int(kevin_id),)).fetchone()[0] == 0

    # CSRF
    assert c.post("/admin/users/create", data={"csrf": "bad", "username": "zz"}).status_code == 400
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    test_all()
