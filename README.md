# DIST 加速器

```
朋友的 DistAccel.exe ──登入──→ https://gapi.dist.gg（GCP：帳號資料庫、管理後台）
                                       ↑ 每分鐘拉一次使用者名單
朋友的 DistAccel.exe ──遊戲流量──→ GCP 轉發 ──→ DMIT 香港（sing-box）──→ 遊戲伺服器
```

| 資料夾 | 放在哪 | 內容 |
|---|---|---|
| `backend/` | GCP | 帳號資料庫、API、管理後台（FastAPI + SQLite + Caddy HTTPS） |
| `dmit/` | DMIT | 同步程式：每分鐘從後台更新 sing-box 使用者 |
| `windows/` | GitHub Actions 編譯 | 朋友用的 Windows app（WPF + mihomo 核心） |

---

## 部署順序

### 1. DNS
新增一筆 **A 記錄**：`gapi.dist.gg` → `34.80.195.75`（GCP 的 IP）。
如果 DNS 在 Cloudflare，請設成 **「僅 DNS」（灰色雲朵）**，不然自動申請憑證會失敗。

### 2. GCP 防火牆
VPC 網路 → 防火牆 → 建立規則：
- 名稱 `distaccel-web`、方向「輸入」、目標標記 `cs2-relay`
- 來源 `0.0.0.0/0`、通訊協定 **TCP 80, 443**

### 3. 安裝後台（GCP）
把 `backend/` 裡的三個檔案（`app.py`、`requirements.txt`、`install-backend.sh`）上傳到 GCP，放在同一個資料夾：
```bash
sudo bash install-backend.sh gapi.dist.gg 34.80.195.75
```
第一次安裝會要你：
1. 設定**管理員密碼**（至少 10 個字元）
2. 顯示一組 **DMIT 同步用 token** → 先複製起來，第 6 步會用到

完成後開 `https://gapi.dist.gg/admin` 登入。

### 4. 在後台設定
- **設定** 頁：確認入口位址是 `34.80.195.75`，填好要加速的程式（例如 `cs2.exe`、`5eClient.exe`、完美平台的程式名稱）
- **使用者** 頁：幫每個人建帳號。密碼留空會自動產生，**只會顯示一次**，記得抄下來

### 5. 編譯 Windows app（GitHub）
1. 在 GitHub 建一個 **Private** repo，把整個專案 push 上去
2. GitHub 會自動執行 Actions（`.github/workflows/build-windows.yml`）
3. 完成後到 Actions 頁面下載 `DistAccel-win-x64` → 裡面是 `DistAccel-win-x64.zip`
4. 想發正式版：打 tag，例如 `git tag v1.0.0 && git push --tags`，會自動建立 Release

### 6. 安裝 DMIT 同步程式 ⚠️ 會讓舊的 yaml 失效
裝好之後，sing-box 的使用者改由後台管理，**大家手上的 Clash yaml 會立刻失效**。
請在大家沒在打的時候做，做完就讓所有人改用新 app。
```bash
bash install-agent.sh https://gapi.dist.gg 第3步拿到的token
```
之後**不要再用** `setup-accelerator.sh`，它會跟同步程式互相覆蓋。

### 7. 發給朋友
1. **完全關掉 Clash Verge**（包含工作列右下角），建議直接解除安裝，兩個一起開會搶虛擬網卡
2. 解壓縮 `DistAccel-win-x64.zip`，整個資料夾放好，執行 `DistAccel.exe`
3. Windows 第一次可能會跳「Windows 已保護您的電腦」→ 點「其他資訊」→「仍要執行」（因為程式沒有付費的程式碼簽章）
4. 會要求系統管理員權限（建立虛擬網卡需要）→ 按「是」
5. 用你給的帳號密碼登入 → 按「開始加速」

---

## 日常管理

| 想做的事 | 在哪做 |
|---|---|
| 加人、停用、重設密碼、刪除 | 管理後台「使用者」 |
| 改要加速的程式、換入口 IP | 管理後台「設定」（朋友下次按連線就套用） |
| 確認 DMIT 有沒有在同步 | 管理後台「設定」頁下方的「最後一次同步」 |
| 更新後台程式 | 上傳新的 `app.py` 後重跑 `install-backend.sh`（資料會保留） |
| 看後台記錄 | GCP：`journalctl -u distaccel -n 50` |
| 看同步記錄 | DMIT：`journalctl -u distaccel-agent -n 20` |
| 資料庫備份 | GCP：`/var/lib/distaccel/distaccel.db` |

停用、刪除、更換金鑰之後，**大約 1 分鐘內**會同步到香港。
DMIT 更新使用者時會重啟 sing-box，正在打的人會斷線一兩秒，建議不要在大家打的時候改。

## 授權
加速核心是 [mihomo](https://github.com/MetaCubeX/mihomo)（GPL-3.0），未經修改，版本記在 `core/CORE_VERSION.txt`。
