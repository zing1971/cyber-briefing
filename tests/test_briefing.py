"""briefing.main 的發布與失敗行為；外部服務以替身取代。"""
import pytest

import briefing as b


@pytest.fixture
def calls(monkeypatch):
    sent = []
    data = {
        "severity": "HIGH",
        "events": [
            {"title": "a", "cve": "CVE-2026-1001", "cisa_kev_listed": False},
            {"title": "b", "cve": "CVE-2026-9999", "cisa_kev_listed": True},
            {"title": "c", "cve": None, "cisa_kev_listed": True},
        ],
    }
    monkeypatch.setattr(b, "fetch_rss_news", lambda: "news")
    monkeypatch.setattr(b, "generate_briefing", lambda news: data)
    monkeypatch.setattr(b, "load_kev", lambda: {"CVE-2026-1001"})
    monkeypatch.setattr(b, "create_child_page", lambda d: sent.append("page") or "https://n/p")
    monkeypatch.setattr(b, "append_table_row", lambda d, u: sent.append("row") or True)
    monkeypatch.setattr(b, "send_telegram_message", lambda d, u: sent.append("telegram") or True)
    sent_data = {"sent": sent, "data": data}
    return sent_data


def test_dry_run_publishes_nothing(calls, capsys):
    assert b.main(["--dry-run"]) == 0
    assert calls["sent"] == []
    assert "CVE-2026-1001" in capsys.readouterr().out


def test_normal_run_publishes_everywhere(calls):
    assert b.main([]) == 0
    assert calls["sent"] == ["page", "row", "telegram"]


def test_kev_flag_comes_from_the_catalog_not_the_model(calls):
    b.main(["--dry-run"])
    assert [e["cisa_kev_listed"] for e in calls["data"]["events"]] == [True, False, False]


def test_notion_page_failure_returns_nonzero_but_still_alerts(calls, monkeypatch):
    monkeypatch.setattr(b, "create_child_page", lambda d: "")
    assert b.main([]) == 1
    assert calls["sent"] == ["telegram"]


@pytest.mark.parametrize("step", ["append_table_row", "send_telegram_message"])
def test_other_publish_failures_return_nonzero(calls, monkeypatch, step):
    monkeypatch.setattr(b, step, lambda d, u: False)
    assert b.main([]) == 1


class Resp:
    def __init__(self, code, body):
        self.status_code, self._body, self.text = code, body, ""

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


def test_missing_notion_table_is_reported_as_failure(monkeypatch):
    monkeypatch.setattr(b.requests, "get", lambda *a, **k: Resp(200, {"results": []}))
    assert b.append_table_row({}, "u") is False


@pytest.mark.parametrize("code,ok", [(200, True), (500, False)])
def test_telegram_result_is_returned(monkeypatch, code, ok):
    monkeypatch.setattr(b, "TELEGRAM_BOT_TOKEN", "t")
    monkeypatch.setattr(b, "TELEGRAM_CHAT_ID", "c")
    monkeypatch.setattr(b.requests, "post", lambda *a, **k: Resp(code, {}))
    assert b.send_telegram_message({}, "u") is ok
