#!/usr/bin/env python3
"""資安情報日報查核器：以程式規則檢查日報，不使用 LLM，也不發布任何內容。

用法：python verify_report.py report.md [--date YYYY-MM-DD] [--check-links]
結束碼：0 通過（可能有警告）；1 有錯誤；2 無法查核（例如取不到 KEV 目錄）
"""
import argparse
import datetime
import json
import re
import sys
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SEVERITIES = "🔴🟠🟡🟢"
TAIPEI = datetime.timezone(datetime.timedelta(hours=8))

CVE_RE = re.compile(r"CVE-(\d{4})-(\d{4,})((?:\s*[／/]\s*\d{4,}(?![\d.]))*)")
BAD_CVE_RE = re.compile(r"CVE-(?!\d{4}-\d{4,}(?!\d))[A-Za-z0-9-]+")
CVSS_RE = re.compile(r"CVSS\s*(?:v\d(?:\.\d)?)?[^\dA-Za-z\n]{0,8}(\d+(?:\.\d+)?)")
LINK_RE = re.compile(r"\]\((https?://[^\s)]+)\)")
HOST_RE = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")


class Finding(NamedTuple):
    level: str  # ERROR 或 WARN
    code: str
    where: str
    message: str


def taipei_date(now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return now.astimezone(TAIPEI).strftime("%Y-%m-%d")


def extract_cves(text):
    """取出 CVE 編號，並展開「CVE-2026-58072／58073」的簡寫。"""
    found = []
    for year, first, rest in CVE_RE.findall(text):
        found += [f"CVE-{year}-{n}" for n in [first, *re.findall(r"\d+", rest)]]
    return list(dict.fromkeys(found))


def parse_kev(data):
    cves = {row["cveID"] for row in data["vulnerabilities"]}
    if not cves:
        raise ValueError("KEV 目錄是空的")
    return cves


def load_kev(path=None):
    if path:
        return parse_kev(json.loads(Path(path).read_text(encoding="utf-8")))
    resp = requests.get(KEV_URL, timeout=30)
    resp.raise_for_status()
    return parse_kev(resp.json())


def get_link_status(url):
    """回傳 HTTP 狀態碼；連線失敗回傳 None。"""
    try:
        with requests.get(url, timeout=15, stream=True, headers={"User-Agent": "Mozilla/5.0"}) as r:
            return r.status_code
    except requests.RequestException:
        return None


def _clean(text):
    text = re.sub(r"</?(?:u|b)>", "", text)
    return re.sub(r"\\([\[\]_])", r"\1", text)


def _tactical_items(text):
    """取出類型 A 的各則情資，回傳 (標題, 全文)。"""
    section = re.search(r"^# [^\n]*類型 A.*?(?=^# |\Z)", text, re.M | re.S)
    parts = re.split(r"^## ", section.group(), flags=re.M)[1:] if section else []
    return [(p.split("\n", 1)[0].strip(), p) for p in parts]


def _kev_claims(text):
    """判斷內文是否宣稱「已列入」或「未列入」CISA KEV。歐盟 KEV 不計。"""
    yes = no = False
    for clause in re.split(r"[，。；、（）()\n]", text):
        if "KEV" not in clause or "歐盟" in clause or not re.search("列入|收錄|列管", clause):
            continue
        if re.search("未|無|非", clause):
            no = True
        else:
            yes = True
    return yes, no


def _check_kev(title, body, kev):
    cves = extract_cves(body)
    listed = [c for c in cves if c in kev]
    unlisted = [c for c in cves if c not in kev]
    yes, no = _kev_claims(body)
    if yes and cves and not listed:
        yield Finding("ERROR", "KEV_FALSE", title, f"宣稱已列入 KEV，但官方目錄查無 {'、'.join(cves)}")
    elif yes and unlisted:
        yield Finding("WARN", "KEV_PARTIAL", title, f"同則情資中，{'、'.join(unlisted)} 不在 KEV 目錄，請確認敘述範圍")
    if no and not yes and listed:
        yield Finding("ERROR", "KEV_FALSE", title, f"宣稱未列入 KEV，但官方目錄已有 {'、'.join(listed)}")
    if listed and "KEV" not in body:
        yield Finding("WARN", "KEV_MISSING", title, f"{'、'.join(listed)} 已列入 KEV，內文未提及")


def _check_item(title, body, kev):
    yield from _check_kev(title, body, kev)
    for score in CVSS_RE.findall(body):
        if float(score) > 10:
            yield Finding("ERROR", "CVSS_RANGE", title, f"CVSS {score} 超出 0–10")
    source_lines = "\n".join(line for line in body.splitlines() if "來源：" in line)
    if "新增" in title and not LINK_RE.search(source_lines):
        yield Finding("ERROR", "SOURCE", title, "新增情資沒有來源連結")


def _check_links(text, link_status):
    for url in dict.fromkeys(LINK_RE.findall(text)):
        if not HOST_RE.fullmatch(unquote(urlsplit(url).hostname or "")):
            yield Finding("ERROR", "LINK_FORMAT", "連結", f"網域不合法：{unquote(url)}")
        elif link_status:
            status = link_status(url)
            if status in (404, 410):
                yield Finding("ERROR", "LINK_DEAD", "連結", f"HTTP {status}：{url}")
            elif status is None or status >= 400:
                yield Finding("WARN", "LINK_UNKNOWN", "連結", f"無法確認（{status or '連線失敗'}）：{url}")


def _check_counts(text, items):
    for emoji in SEVERITIES:
        stated = re.search(rf"{emoji}[^\s\[\d]{{1,2}}\s*\[(\d+)\]", text)
        actual = sum(title.startswith(emoji) for title, _ in items)
        if stated and int(stated.group(1)) != actual:
            yield Finding("ERROR", "COUNT", "統計總覽", f"{emoji} 標示 {stated.group(1)} 則，實際 {actual} 則")


def verify(text, kev, expected_date, link_status=None):
    text = _clean(text)
    found = []
    title = re.search(r"\[(\d{4}-\d{2}-\d{2})\] 全球資安情報日報", text)
    stated = title.group(1) if title else "（找不到）"
    if stated != expected_date:
        found.append(Finding("ERROR", "DATE", "標題", f"標題日期 {stated}，應為 {expected_date}（台北時間）"))
    items = _tactical_items(text)
    if not items:
        found.append(Finding("ERROR", "EMPTY", "類型 A", "找不到任何戰術威脅情資"))
    for bad in dict.fromkeys(BAD_CVE_RE.findall(text)):
        found.append(Finding("ERROR", "CVE_FORMAT", "全文", f"CVE 編號格式錯誤：{bad}"))
    for name, body in items:
        found += _check_item(name, body, kev)
    found += _check_counts(text, items)
    found += _check_links(text, link_status)
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description="查核資安情報日報")
    parser.add_argument("report", help="日報 Markdown 檔")
    parser.add_argument("--date", default=None, help="預期日期，預設為台北時間今天")
    parser.add_argument("--kev-file", help="改用本機 KEV JSON")
    parser.add_argument("--check-links", action="store_true", help="實際連線檢查來源連結")
    args = parser.parse_args(argv)
    try:
        text = Path(args.report).read_text(encoding="utf-8")
        kev = load_kev(args.kev_file)
    except (OSError, ValueError, KeyError) as e:  # requests 的例外屬於 OSError
        print(f"無法查核：{e}", file=sys.stderr)
        return 2
    found = verify(text, kev, args.date or taipei_date(), get_link_status if args.check_links else None)
    for f in found:
        print(f"[{f.level}] {f.code}｜{f.where}｜{f.message}")
    errors = sum(f.level == "ERROR" for f in found)
    print(f"結果：{errors} 項錯誤，{len(found) - errors} 項警告")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
