# 資安情報日報工具

每日資安日報由 Claude 雲端排程產生，並以本 repo 的 `verify_report.py` 查核後發布至 Notion。
原本的 GitHub Actions 每日排程已移除，`briefing.py` 保留供手動執行。

外部排程以固定的 commit 與 SHA-256 取用 `verify_report.py`，因此本 repo 須維持公開。

## 手動執行 briefing.py

```bash
pip install -r requirements.txt
```

以環境變數提供金鑰，不得寫入檔案或提交：

| 名稱 | 用途 |
|---|---|
| `GEMINI_API_KEY` | 產生摘要（試跑也需要） |
| `NOTION_TOKEN`、`NOTION_PAGE_ID` | 寫入 Notion |
| `TELEGRAM_BOT_TOKEN`、`TELEGRAM_CHAT_ID` | 發送 Telegram |

不加 `--dry-run` 執行時，會實際寫入 Notion 並發送 Telegram。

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
