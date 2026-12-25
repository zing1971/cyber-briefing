"""verify_report 的測試。所有日報內容均為虛構。"""
import datetime

import pytest

import verify_report as v

DATE = "2026-01-15"
KEV = {"CVE-2026-1001", "CVE-2026-1002"}
SOURCE = "（來源：[範例新聞](https://example.com/a)）"


def item(emoji="🔴", title="範例漏洞〔新增〕", body="CVE-2026-1001，CISA已正式列入KEV", source=SOURCE):
    return f"## <u>{emoji} {title}</u>\n\n- {body}\n\n{source}\n"


def report(*items, date=DATE, counts=(1, 0, 0, 0)):
    c = counts
    return (
        f"<b>\\[{date}\\] 全球資安情報日報</b>\n\n"
        f"🔴嚴重 \\[{c[0]}\\] ／ 🟠高 \\[{c[1]}\\] ／ 🟡中 \\[{c[2]}\\] ／ 🟢低 \\[{c[3]}\\]\n\n"
        "# 🎯 類型 A：戰術威脅\n\n" + "\n".join(items) + "\n# 📈 類型 B：趨勢\n\n## 🟡 趨勢項目\n"
    )


def codes(text, level=None, **kw):
    found = v.verify(text, KEV, DATE, **kw)
    return [f.code for f in found if level is None or f.level == level]


def test_consistent_report_has_no_findings():
    assert codes(report(item())) == []


def test_title_date_must_match_expected_date():
    assert codes(report(item(), date="2026-01-14"), "ERROR") == ["DATE"]


def test_missing_title_is_an_error():
    assert "DATE" in codes("沒有標題的內容", "ERROR")


def test_report_without_tactical_items_is_an_error():
    assert "EMPTY" in codes(f"[{DATE}] 全球資安情報日報", "ERROR")


@pytest.mark.parametrize("bad", ["CVE-2026-XXXX", "CVE-2026-123", "CVE-26-12345"])
def test_malformed_cve_is_an_error(bad):
    assert "CVE_FORMAT" in codes(report(item(body=f"{bad}，CISA已列入KEV之CVE-2026-1001")), "ERROR")


def test_six_digit_cve_followed_by_chinese_text_is_valid():
    assert "CVE_FORMAT" not in codes(report(item(body="漏洞CVE-2026-138442正式公告")))


def test_claiming_kev_for_unlisted_cve_is_an_error():
    assert codes(report(item(body="CVE-2026-9999，CISA已列入KEV")), "ERROR") == ["KEV_FALSE"]


def test_denying_kev_for_listed_cve_is_an_error():
    assert codes(report(item(body="CVE-2026-1001，目前未列入CISA KEV")), "ERROR") == ["KEV_FALSE"]


def test_eu_kev_is_not_a_cisa_kev_claim():
    assert codes(report(item(body="CVE-2026-9999已於1/10列入歐盟KEV"))) == []


def test_partly_listed_group_is_a_warning_naming_only_the_unlisted_cve():
    found = v.verify(report(item(body="CVE-2026-1001、CVE-2026-9999，CISA已列入KEV")), KEV, DATE)
    assert [(f.level, f.code) for f in found] == [("WARN", "KEV_PARTIAL")]
    assert "CVE-2026-9999" in found[0].message
    assert "CVE-2026-1001" not in found[0].message


def test_listed_cve_without_any_kev_mention_is_a_warning():
    assert codes(report(item(body="CVE-2026-1001 重大漏洞")), "WARN") == ["KEV_MISSING"]


def test_shorthand_cve_list_is_expanded():
    assert v.extract_cves("CVE-2026-58072／58073") == ["CVE-2026-58072", "CVE-2026-58073"]


def test_cvss_above_ten_is_an_error():
    assert "CVSS_RANGE" in codes(report(item(body="CVE-2026-1001（CVSS 11.2），已列入KEV")), "ERROR")


def test_cvss_version_label_is_not_read_as_a_score():
    assert codes(report(item(body="CVE-2026-1001，CVSSv3.1為9.8，已列入KEV"))) == []


def test_new_item_without_source_link_is_an_error():
    assert codes(report(item(source="（來源：綜合搜尋結果）")), "ERROR") == ["SOURCE"]


def test_continued_item_may_refer_to_an_earlier_report():
    follow = item(title="範例漏洞〔持續追蹤〕", source="（延續來源：詳見前期彙整）")
    assert codes(report(follow)) == []


def test_link_with_non_domain_host_is_an_error():
    bad = item(body="CVE-2026-1001，已列入KEV，[惟應留意](http://%E6%83%9Fskills.sh)")
    assert codes(report(bad), "ERROR") == ["LINK_FORMAT"]


def test_severity_totals_must_match_the_items():
    found = v.verify(report(item(), counts=(2, 0, 0, 0)), KEV, DATE)
    assert [f.code for f in found] == ["COUNT"]
    assert "🔴" in found[0].message


def test_dead_link_is_an_error_and_blocked_link_a_warning():
    text = report(item(source="（來源：[a](https://a.example/x)、[b](https://b.example/y)）"))
    status = {"https://a.example/x": 404, "https://b.example/y": 403}
    found = v.verify(text, KEV, DATE, link_status=status.get)
    assert [(f.level, f.code) for f in found] == [("ERROR", "LINK_DEAD"), ("WARN", "LINK_UNKNOWN")]


def test_default_date_uses_taipei_not_utc():
    utc = datetime.datetime(2026, 1, 14, 22, 40, tzinfo=datetime.timezone.utc)
    assert v.taipei_date(utc) == "2026-01-15"


@pytest.fixture
def kev_file(tmp_path):
    p = tmp_path / "kev.json"
    p.write_text('{"vulnerabilities": [{"cveID": "CVE-2026-1001"}]}', encoding="utf-8")
    return str(p)


@pytest.mark.parametrize("date,code", [(DATE, 0), ("2026-01-16", 1)])
def test_exit_code_reflects_errors(tmp_path, kev_file, date, code):
    p = tmp_path / "r.md"
    p.write_text(report(item()), encoding="utf-8")
    assert v.main([str(p), "--date", date, "--kev-file", kev_file]) == code


def test_unusable_kev_catalog_exits_2_instead_of_passing(tmp_path):
    p, k = tmp_path / "r.md", tmp_path / "k.json"
    p.write_text(report(item()), encoding="utf-8")
    k.write_text('{"vulnerabilities": []}', encoding="utf-8")
    assert v.main([str(p), "--date", DATE, "--kev-file", str(k)]) == 2
