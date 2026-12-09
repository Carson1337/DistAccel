"""後台自動測試：python -m pytest -q test_app.py  或  python test_app.py"""

import json
import os
import re
import subprocess
import sys
import tempfile

import yaml

TMP = tempfile.mkdtemp()
os.environ["DISTACCEL_DB"] = os.path.join(TMP, "t.db")
os.environ["DISTACCEL_COOKIE_SECURE"] = "0"
HERE = os.path.dirname(os.path.abspath(__file__))


def run_cli(*args, stdin=None):
    return subprocess.run(
        [sys.executable, os.path.join(HERE, "app.py"), *args],
        input=stdin, capture_output=True, text=True, env=os.environ, check=True,
    ).stdout


run_cli("init", "--entry", "34.80.195.75", "--processes", "cs2.exe 5eClient.exe 完美世界竞技平台.exe")

sys.path.insert(0, HERE)
import app as appmod  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

# 管理員密碼與 agent token 直接寫進資料庫（CLI 用 getpass，不方便自動化）
with appmod.db() as conn:
    appmod.set_setting(conn, "admin_password_hash", appmod.hash_password("admin-pass-123"))
    AGENT = "agent-token-xyz"
    appmod.set_setting(conn, "agent_token_hash", appmod.token_hash(AGENT))

c = TestClient(appmod.app)


def csrf_of(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def test_all():
    # 未登入不能進後台
    r = c.get("/admin", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/login"

    # 錯誤密碼
    r = c.post("/admin/login", data={"password": "wrong"})
    assert "密碼錯誤" in r.text

    # 正確登入
    r = c.post("/admin/login", data={"password": "admin-pass-123"}, follow_redirects=False)
    assert r.status_code == 303 and "distaccel_admin" in r.headers["set-cookie"]
    page = c.get("/admin").text
    token = csrf_of(page)

    # CSRF 錯誤會被擋
    r = c.post("/admin/users/create", data={"csrf": "bad", "username": "x1"})
    assert r.status_code == 400

    # 新增使用者（自動產生密碼）
    r = c.post("/admin/users/create", data={"csrf": token, "username": "kevin", "password": "", "note": "凱"})
    m = re.search(r"密碼：<code>([^<]+)</code>", r.text)
    assert m, r.text
    kevin_pw = m.group(1)
    # 重新整理後訊息消失（只顯示一次）
    assert "密碼：<code>" not in c.get("/admin").text

    # 指定密碼、重複帳號、非法帳號
    c.post("/admin/users/create", data={"csrf": token, "username": "gr", "password": "gr-pass-1"})
    r = c.post("/admin/users/create", data={"csrf": token, "username": "KEVIN", "password": "x"})
    assert "已經存在" in r.text
    r = c.post("/admin/users/create", data={"csrf": token, "username": "a b", "password": "x"})
    assert "只能用" in r.text

    # app 登入
    r = c.post("/api/login", json={"username": "kevin", "password": kevin_pw})
    assert r.status_code == 200, r.text
    tok = r.json()["token"]
    assert c.post("/api/login", json={"username": "kevin", "password": "nope"}).status_code == 401
    assert c.post("/api/login", json={"username": "ghost", "password": "nope"}).status_code == 401

    # 取得設定
    r = c.get("/api/config", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    cfg = r.json()
    y = yaml.safe_load(cfg["yaml"])
    assert y["proxies"][0]["server"] == "34.80.195.75"
    assert y["proxies"][0]["password"].count(":") == 1
    assert y["rules"] == [
        "PROCESS-NAME,cs2.exe,DIST-HK",
        "PROCESS-NAME,5eClient.exe,DIST-HK",
        "PROCESS-NAME,完美世界竞技平台.exe,DIST-HK",
        "MATCH,DIRECT",
    ]
    assert y["tun"]["stack"] == "system" and y["mode"] == "rule"
    assert y["tun"]["device"] == "DIST Direct"
    assert "external-controller" not in y

    # DMIT 同步：無 token / 錯 token / 正確
    assert c.get("/internal/singbox").status_code == 401
    assert c.get("/internal/singbox", headers={"Authorization": "Bearer bad"}).status_code == 401
    sb = c.get("/internal/singbox", headers={"Authorization": f"Bearer {AGENT}"}).json()
    names = [u["name"] for u in sb["inbounds"][0]["users"]]
    assert names == ["kevin", "gr"]
    kevin_key = sb["inbounds"][0]["users"][0]["password"]
    assert y["proxies"][0]["password"] == sb["inbounds"][0]["password"] + ":" + kevin_key

    # 停用 kevin → app 被踢、同步名單移除、無法登入
    page = c.get("/admin").text
    kevin_id = re.search(r'/admin/users/(\d+)/toggle', page).group(1)
    c.post(f"/admin/users/{kevin_id}/toggle", data={"csrf": token})
    assert c.get("/api/config", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    assert c.post("/api/login", json={"username": "kevin", "password": kevin_pw}).status_code == 403
    sb = c.get("/internal/singbox", headers={"Authorization": f"Bearer {AGENT}"}).json()
    assert [u["name"] for u in sb["inbounds"][0]["users"]] == ["gr"]

    # 重新啟用、重設密碼
    c.post(f"/admin/users/{kevin_id}/toggle", data={"csrf": token})
    r = c.post(f"/admin/users/{kevin_id}/reset-password", data={"csrf": token})
    new_pw = re.search(r"新密碼：<code>([^<]+)</code>", r.text).group(1)
    assert c.post("/api/login", json={"username": "kevin", "password": kevin_pw}).status_code == 401
    assert c.post("/api/login", json={"username": "kevin", "password": new_pw}).status_code == 200

    # 更換金鑰
    c.post(f"/admin/users/{kevin_id}/rotate-key", data={"csrf": token})
    sb2 = c.get("/internal/singbox", headers={"Authorization": f"Bearer {AGENT}"}).json()
    assert sb2["inbounds"][0]["users"][0]["password"] != kevin_key

    # 設定頁：改程式清單
    r = c.post("/admin/settings", data={"csrf": token, "entry_addr": "34.80.195.75", "port": "24443",
                                        "processes": "cs2.exe\nfoo,bar.exe"})
    assert "格式不對" in r.text
    r = c.post("/admin/settings", data={"csrf": token, "entry_addr": "34.80.195.75", "port": "24443",
                                        "processes": "cs2.exe\n5eClient.exe"})
    assert "已儲存" in r.text
    assert "最後一次同步" in r.text

    # 刪除
    c.post(f"/admin/users/{kevin_id}/delete", data={"csrf": token})
    assert "kevin" not in c.get("/admin").text

    # 登入失敗太多次會被鎖
    appmod.login_limiter.fails.clear()
    for _ in range(8):
        c.post("/api/login", json={"username": "gr", "password": "bad"})
    assert c.post("/api/login", json={"username": "gr", "password": "gr-pass-1"}).status_code == 429

    # 登出後台
    r = c.post("/admin/logout", data={"csrf": token}, follow_redirects=False)
    assert r.status_code == 303
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    test_all()
