# 資安情報每日日報 — GitHub Actions 版

每日台灣時間 07:00 自動執行，完全免費。

## 部署步驟

### 1. 建立 GitHub 私有 Repo
前往 https://github.com/new，建立私有 repo（如 `cyber-briefing`）

### 2. 上傳這兩個檔案
```
briefing.py
.github/workflows/daily-briefing.yml
```

### 3. 設定 Secrets
Repo → Settings → Secrets and variables → Actions → New repository secret

| 名稱 | 值 |
|---|---|
| `GEMINI_API_KEY` | Gemini API 金鑰 |
| `NOTION_TOKEN` | ntn_... |
| `NOTION_PAGE_ID` | 33457ac64d74818881f2c131ecc5dbff |

### 4. 手動觸發測試
Repo → Actions → 資安情報每日日報 → Run workflow

## 費用
- GitHub Actions 私有 repo：每月 2,000 分鐘免費
- 本案每月消耗：約 90 分鐘（每日 3 分鐘 × 30 天）
- **實際費用：$0**

## 試跑

```bash
python briefing.py --dry-run
```

照常抓新聞並呼叫 Gemini，但只印出結果，不寫入 Notion，也不發送 Telegram。
KEV 標示一律以 CISA 官方目錄為準。任何發布步驟失敗時，程式回傳非零結束碼。

## 日報查核

```bash
python verify_report.py report.md --check-links
```

查核 Markdown 日報，不使用 LLM，也不發布內容。預期日期預設為台北時間今天，可用 `--date` 指定。

| 結束碼 | 意義 |
|---|---|
| 0 | 通過，可能有警告 |
| 1 | 有錯誤，不應發布 |
| 2 | 無法查核，例如取不到 KEV 目錄 |

檢查項目：標題日期、CVE 編號格式、CISA KEV 敘述、CVSS 範圍（0–10）、新增情資的來源連結、連結網域、各嚴重性則數。
加上 `--check-links` 才會實際連線；網站拒絕存取（如 403）只列警告。

限制：不核對 CVSS 分數與 NVD 是否一致，也不判斷摘要是否符合原文。KEV 敘述以關鍵字判讀，只檢查類型 A 各則情資，不含頁首摘要。

## 測試

```bash
pip install pytest && python -m pytest
```
