---
name: verify
description: 修改 cyber-briefing 後、宣稱完成或提交 PR 前使用。執行測試、查核器與不發布的試跑，並回報證據。
---

# 驗證 cyber-briefing

依序執行，任一步驟失敗就停下修正，不得宣稱完成。

1. **測試**

   ```bash
   pip install -r requirements.txt pytest
   python -m pytest
   ```

2. **查核器可連上官方 KEV 目錄**

   ```bash
   printf '範例\n' > /tmp/empty.md
   python verify_report.py /tmp/empty.md; echo "exit=$?"
   ```

   預期為 `exit=1`，並列出 DATE 與 EMPTY 錯誤。`exit=2` 代表取不到 KEV 目錄，須先排除。

3. **試跑**（僅在 `GEMINI_API_KEY` 已設定時執行）

   ```bash
   python briefing.py --dry-run; echo "exit=$?"
   ```

   預期為 `exit=0`，且最後一行是「試跑完成，未發布任何內容。」
   沒有金鑰時略過，並在回報中寫明「未以真實 Gemini 測試」。

## 限制

- 驗證時不得執行沒有 `--dry-run` 的 `briefing.py`，它會寫入 Notion 並發送 Telegram。
- 不得刪除測試或放寬規則來換取通過。
- 修改前先讀 `docs/SECURITY.md`。

## 回報

列出每一步的實際指令、結束碼與測試數量，並寫明略過的項目。
