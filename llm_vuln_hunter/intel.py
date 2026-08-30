"""Runtime vulnerability-intelligence lookups.

The module deliberately keeps no local CVE database or cache. Each command
fetches the requested data from a public upstream API and returns normalized
records in memory.
"""
import json
import os
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0/"
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
OSV_API = "https://api.osv.dev/v1/query"


class IntelError(RuntimeError):
    """Raised when an upstream intelligence source cannot be queried."""


def _request_json(url, method="GET", payload=None, headers=None, timeout=20):
    body = None
    request_headers = {
        "Accept": "application/json",
        "User-Agent": "LLM-Vuln-Hunter/0.2",
    }
    request_headers.update(headers or {})
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
    request = Request(url, data=body, headers=request_headers, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise IntelError(f"upstream returned HTTP {exc.code}: {url}") from exc
    except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise IntelError(f"unable to query upstream: {url} ({exc})") from exc


def _nvd_description(cve):
    descriptions = cve.get("descriptions") or []
    for item in descriptions:
        if item.get("lang") == "en":
            return item.get("value", "")
    return descriptions[0].get("value", "") if descriptions else ""


def _nvd_cvss(cve):
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            metric = entries[0].get("cvssData") or {}
            return metric.get("baseScore"), metric.get("baseSeverity", "")
    return None, ""


def _normalize_nvd(item):
    cve = item.get("cve") or {}
    score, severity = _nvd_cvss(cve)
    references = [
        ref.get("url") for ref in (cve.get("references") or []) if ref.get("url")
    ]
    return {
        "id": cve.get("id", ""),
        "source": "NVD",
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "cvss_score": score,
        "severity": severity,
        "description": _nvd_description(cve),
        "references": references[:5],
    }


def fetch_latest_cves(keyword=None, days=7, limit=20, api_key=None, timeout=20):
    """Fetch recently published CVEs from NVD without persisting the feed."""
    if days < 1:
        raise ValueError("days must be at least 1")
    if limit < 1:
        raise ValueError("limit must be at least 1")
    now = datetime.now(timezone.utc)
    params = {
        "pubStartDate": (now - timedelta(days=days)).strftime(
            "%Y-%m-%dT%H:%M:%S.000Z"
        ),
        "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
    }
    if keyword:
        params["keywordSearch"] = keyword
    headers = {"apiKey": api_key} if api_key else None
    count_data = _request_json(
        f"{NVD_API}?{urlencode({**params, 'resultsPerPage': 1})}",
        headers=headers,
        timeout=timeout,
    )
    total = int(count_data.get("totalResults", 0))
    if not total:
        return []
    page_size = min(max(limit, 200), 2000)
    params.update({
        "startIndex": max(total - page_size, 0),
        "resultsPerPage": page_size,
    })
    data = _request_json(
        f"{NVD_API}?{urlencode(params)}", headers=headers, timeout=timeout
    )
    records = [_normalize_nvd(item) for item in data.get("vulnerabilities", [])]
    records.sort(key=lambda item: item.get("published", ""), reverse=True)
    return records[:limit]


def _contains_keyword(item, keyword):
    if not keyword:
        return True
    haystack = " ".join(
        str(item.get(key, ""))
        for key in (
            "cveID",
            "vendorProject",
            "product",
            "vulnerabilityName",
            "shortDescription",
        )
    )
    return keyword.lower() in haystack.lower()


def fetch_kev(keyword=None, days=30, limit=20, timeout=20):
    """Fetch CISA's known-exploited catalog, filtered in memory."""
    if days < 1:
        raise ValueError("days must be at least 1")
    if limit < 1:
        raise ValueError("limit must be at least 1")
    data = _request_json(CISA_KEV_URL, timeout=timeout)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).date()
    records = []
    for item in data.get("vulnerabilities", []):
        try:
            added = datetime.strptime(item.get("dateAdded", ""), "%Y-%m-%d").date()
        except ValueError:
            continue
        if added < cutoff or not _contains_keyword(item, keyword):
            continue
        records.append({
            "id": item.get("cveID", ""),
            "source": "CISA KEV",
            "published": "",
            "date_added": item.get("dateAdded", ""),
            "vendor": item.get("vendorProject", ""),
            "product": item.get("product", ""),
            "description": item.get("shortDescription", ""),
            "required_action": item.get("requiredAction", ""),
            "due_date": item.get("dueDate", ""),
            "known_ransomware_use": item.get("knownRansomwareCampaignUse", ""),
        })
    records.sort(key=lambda item: item.get("date_added", ""), reverse=True)
    return records[:limit]


def _normalize_osv(item):
    references = [
        ref.get("url") for ref in (item.get("references") or []) if ref.get("url")
    ]
    affected_versions = []
    fixed_versions = []
    affected_ranges = []
    cwes = []
    for affected in item.get("affected") or []:
        for version in affected.get("versions") or []:
            if version not in affected_versions:
                affected_versions.append(version)
        for version_range in affected.get("ranges") or []:
            events = version_range.get("events") or []
            range_info = {
                "type": version_range.get("type", ""),
                "events": events,
            }
            affected_ranges.append(range_info)
            for event in events:
                fixed = event.get("fixed")
                if fixed and fixed not in fixed_versions:
                    fixed_versions.append(fixed)
        database_specific = affected.get("database_specific") or {}
        for key in ("cwe", "cwes"):
            values = database_specific.get(key) or []
            if isinstance(values, str):
                values = [values]
            for cwe in values:
                if cwe not in cwes:
                    cwes.append(cwe)
    return {
        "id": item.get("id", ""),
        "source": "OSV",
        "published": item.get("published", ""),
        "last_modified": item.get("modified", ""),
        "aliases": item.get("aliases") or [],
        "summary": item.get("summary", ""),
        "description": item.get("details", ""),
        "severity": (item.get("database_specific") or {}).get("severity", ""),
        "affected_versions": affected_versions[:100],
        "fixed_versions": fixed_versions[:20],
        "affected_ranges": affected_ranges[:20],
        "cwe": cwes[:20],
        "references": references[:5],
    }


def query_osv(package, ecosystem, version=None, timeout=20):
    """Query package vulnerabilities from OSV without downloading a database."""
    if not package or not ecosystem:
        raise ValueError("package and ecosystem are required")
    payload = {"package": {"name": package, "ecosystem": ecosystem}}
    if version:
        payload["version"] = version
    data = _request_json(OSV_API, method="POST", payload=payload, timeout=timeout)
    records = []
    seen = set()
    for item in data.get("vulns", []):
        record = _normalize_osv(item)
        aliases = [alias for alias in record["aliases"] if alias.startswith("CVE-")]
        key = aliases[0] if aliases else record["id"]
        if key in seen:
            continue
        seen.add(key)
        records.append(record)
    return records


def fetch_kev_index(timeout=20):
    """Fetch the CISA KEV catalog and index it by CVE ID in memory."""
    data = _request_json(CISA_KEV_URL, timeout=timeout)
    return {
        item.get("cveID"): item
        for item in data.get("vulnerabilities", [])
        if item.get("cveID")
    }


def render_markdown(records, title):
    """Render normalized intelligence records for terminal output."""
    lines = [f"# {title}", ""]
    if not records:
        lines.append("未查询到匹配结果。")
        return "\n".join(lines)
    lines.append(f"结果数：**{len(records)}**（仅本次运行内存数据，未保存本地漏洞库）")
    lines.append("")
    for item in records:
        lines.extend([
            f"## {item.get('id', '未知漏洞')} · {item.get('source', '')}",
            "",
        ])
        if item.get("severity") or item.get("cvss_score") is not None:
            lines.append(
                f"- 风险：{item.get('severity', '未知')} "
                f"(CVSS {item.get('cvss_score', '未知')})"
            )
        for key, label in (
            ("published", "发布时间"),
            ("last_modified", "最后修改"),
            ("date_added", "加入 KEV"),
            ("vendor", "厂商"),
            ("product", "产品"),
            ("summary", "摘要"),
            ("description", "描述"),
            ("required_action", "处置建议"),
            ("due_date", "完成期限"),
            ("known_ransomware_use", "已知勒索软件利用"),
        ):
            if item.get(key):
                lines.append(f"- {label}：{item[key]}")
        for reference in item.get("references", []):
            lines.append(f"- 参考：{reference}")
        lines.append("")
    return "\n".join(lines).rstrip()


def api_key_from_env():
    return os.getenv("NVD_API_KEY") or os.getenv("NVD_APIKEY")
