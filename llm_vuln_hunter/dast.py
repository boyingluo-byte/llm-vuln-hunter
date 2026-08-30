"""Safe, same-origin Web DAST checks for authorized applications.

This module intentionally stays on the defensive side of dynamic testing:
it crawls same-origin HTML links, never submits forms, and uses only a
non-executable canary for reflected-input detection. It does not brute-force,
exploit, or mutate application state.
"""
import re
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser


DEFAULT_MAX_PAGES = 25
DEFAULT_MAX_REQUESTS = 60
DEFAULT_TIMEOUT = 8
MAX_BODY_BYTES = 1_000_000
CANARY = "LVH_REFLECTION_CANARY_7f3a"
_CHARSET = re.compile(r"charset=([^\s;]+)", re.I)


def _origin(url):
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    return scheme, host, port


def _same_origin(left, right):
    try:
        return _origin(left) == _origin(right)
    except ValueError:
        return False


def _canonical_url(base, value):
    if not value:
        return None
    candidate = urllib.parse.urljoin(base, value.strip())
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    return urllib.parse.urlunsplit((
        parsed.scheme.lower(),
        parsed.netloc,
        parsed.path or "/",
        parsed.query,
        "",
    ))


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, origin_url):
        super().__init__()
        self.origin_url = origin_url

    def redirect_request(self, req, newurl, code, msg, headers, fp):
        if not _same_origin(self.origin_url, newurl):
            raise urllib.error.URLError("cross-origin redirect blocked")
        return super().redirect_request(req, newurl, code, msg, headers, fp)


class _PageParser(HTMLParser):
    """Collect crawlable links and form actions without submitting forms."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        tag = tag.lower()
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "form":
            self.forms.append({
                "action": values.get("action", ""),
                "method": (values.get("method") or "GET").upper(),
            })


def _headers_to_dict(headers):
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _response_text(body, headers):
    content_type = headers.get("content-type", "")
    match = _CHARSET.search(content_type)
    encoding = match.group(1).strip("\"'") if match else "utf-8"
    try:
        return body.decode(encoding, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def _fetch(opener, url, timeout, headers):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "LLM-Vuln-Hunter/0.2 DAST (authorized testing)",
                 **headers},
        method="GET",
    )
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"url": url, "error": str(exc), "status": None, "headers": {},
                "body": "", "content_type": ""}

    try:
        body = response.read(MAX_BODY_BYTES + 1)
        truncated = len(body) > MAX_BODY_BYTES
        body = body[:MAX_BODY_BYTES]
        response_headers = _headers_to_dict(response.headers)
        final_url = _canonical_url(url, response.geturl()) or url
        return {
            "url": final_url,
            "status": getattr(response, "status", None) or getattr(response, "code", None),
            "headers": response_headers,
            "raw_headers": response.headers,
            "body": _response_text(body, response_headers),
            "content_type": response_headers.get("content-type", ""),
            "truncated": truncated,
            "error": None,
        }
    finally:
        response.close()


def _finding(rule_id, name, severity, cwe, confidence, url, description,
             remediation, evidence="", method="GET"):
    return {
        "line": 1,
        "rule_id": rule_id,
        "vuln_type": name,
        "severity": severity,
        "cwe": cwe,
        "confidence": confidence,
        "code": evidence[:300],
        "description": description,
        "remediation": remediation,
        "source": "dast",
        "url": url,
        "method": method,
        "evidence": evidence[:500],
    }


def _cookie_findings(response):
    findings = []
    raw_cookies = []
    # HTTPMessage.get_all preserves multiple Set-Cookie headers.
    try:
        raw_cookies = response.get("raw_headers").get_all("Set-Cookie", [])
    except AttributeError:
        raw_cookies = []

    for raw in raw_cookies:
        cookie_name = raw.split("=", 1)[0].strip() or "unnamed"
        lower = raw.lower()
        if "secure" not in lower:
            findings.append(("dast-cookie-secure", "Cookie 缺少 Secure 属性",
                             "Low", "CWE-614",
                             f"响应设置的 Cookie `{cookie_name}` 未包含 Secure，HTTPS 场景下可能被明文传输。",
                             "对仅通过 HTTPS 传输的 Cookie 设置 Secure。"))
        if "httponly" not in lower:
            findings.append(("dast-cookie-httponly", "Cookie 缺少 HttpOnly 属性",
                             "Low", "CWE-1004",
                             f"响应设置的 Cookie `{cookie_name}` 未包含 HttpOnly，脚本可读取该 Cookie。",
                             "对会话和认证 Cookie 设置 HttpOnly。"))
        if "samesite" not in lower:
            findings.append(("dast-cookie-samesite", "Cookie 缺少 SameSite 属性",
                             "Low", "CWE-1275",
                             f"响应设置的 Cookie `{cookie_name}` 未包含 SameSite，跨站请求保护可能不足。",
                             "根据业务需要设置 SameSite=Lax 或 SameSite=Strict。"))
    return findings


def _reflection_url(url):
    parsed = urllib.parse.urlsplit(url)
    params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    params.append(("__lvh_canary", CANARY))
    return urllib.parse.urlunsplit((
        parsed.scheme, parsed.netloc, parsed.path or "/",
        urllib.parse.urlencode(params), "",
    ))


def scan(target, max_pages=DEFAULT_MAX_PAGES, max_requests=DEFAULT_MAX_REQUESTS,
         timeout=DEFAULT_TIMEOUT, headers=None, reflection=True, log=print):
    """Scan an authorized HTTP(S) target and return (findings, stats).

    Forms are discovered for reporting context but never submitted. All
    redirects and crawl targets are constrained to the initial origin.
    """
    root = _canonical_url(target, target)
    if not root:
        raise ValueError("DAST target must be an absolute http:// or https:// URL")

    headers = headers or {}
    opener = urllib.request.build_opener(_SameOriginRedirectHandler(root))
    queue = [root]
    queued = {root}
    visited = set()
    findings = {}
    reported_once = set()
    requests = 0
    reflection_probes = 0
    errors = []

    def add(url, finding):
        findings.setdefault(url, []).append(finding)

    def add_once(key, url, finding):
        if key not in reported_once:
            reported_once.add(key)
            add(url, finding)

    while queue and len(visited) < max(1, max_pages) and requests < max(1, max_requests):
        url = queue.pop(0)
        if url in visited:
            continue
        visited.add(url)
        response = _fetch(opener, url, timeout, headers)
        requests += 1
        if response["error"]:
            errors.append({"url": url, "error": response["error"]})
            continue

        response_url = response["url"]
        response_headers = response["headers"]
        body = response["body"]
        is_html = "text/html" in response["content_type"].lower() or "<html" in body[:1000].lower()
        host_key = _origin(root)

        if _origin(response_url) != host_key:
            errors.append({"url": url, "error": "cross-origin redirect blocked"})
            continue

        if "strict-transport-security" not in response_headers and _origin(root)[0] == "https":
            add_once(("dast-hsts", host_key), root, _finding(
                "dast-missing-hsts", "HTTPS 响应缺少 HSTS", "Low", "CWE-693", "Medium",
                response_url, "HTTPS 页面未返回 Strict-Transport-Security 响应头。",
                "在 HTTPS 站点配置 Strict-Transport-Security，并确认所有子域名均可使用 HTTPS。"))
        if is_html and "content-security-policy" not in response_headers:
            add_once(("dast-csp", host_key), root, _finding(
                "dast-missing-csp", "HTML 响应缺少 CSP", "Low", "CWE-693", "Low",
                response_url, "HTML 响应未返回 Content-Security-Policy，浏览器端注入风险缺少纵深防护。",
                "按页面资源依赖配置严格的 Content-Security-Policy。"))
        if is_html and "x-content-type-options" not in response_headers:
            add_once(("dast-nosniff", host_key), root, _finding(
                "dast-missing-nosniff", "HTML 响应缺少 X-Content-Type-Options", "Low", "CWE-693", "Medium",
                response_url, "HTML 响应未返回 X-Content-Type-Options: nosniff。",
                "配置 X-Content-Type-Options: nosniff。"))
        if is_html and "x-frame-options" not in response_headers and "frame-ancestors" not in response_headers.get("content-security-policy", ""):
            add_once(("dast-clickjacking", host_key), root, _finding(
                "dast-clickjacking-header", "HTML 响应缺少点击劫持防护", "Low", "CWE-1021", "Medium",
                response_url, "HTML 响应未发现 X-Frame-Options 或 CSP frame-ancestors。",
                "配置 X-Frame-Options 或 CSP frame-ancestors，按业务需要允许受信任来源嵌入。"))
        if "server" in response_headers and re.search(r"\d", response_headers["server"]):
            add_once(("dast-server-banner", host_key), root, _finding(
                "dast-server-banner", "Server 响应头泄露版本信息", "Info", "CWE-200", "High",
                response_url, "Server 响应头包含疑似版本号，可能帮助攻击者进行组件指纹识别。",
                "生产环境隐藏不必要的服务器产品和版本信息。",
                response_headers["server"]))
        if "x-powered-by" in response_headers:
            add_once(("dast-powered-by", host_key), root, _finding(
                "dast-powered-by", "X-Powered-By 泄露技术栈", "Low", "CWE-200", "High",
                response_url, "响应头泄露应用运行时或框架信息。",
                "移除不必要的 X-Powered-By 响应头。",
                response_headers["x-powered-by"]))

        for rule_id, name, severity, cwe, description, remediation in _cookie_findings(response):
            add(response_url, _finding(rule_id, name, severity, cwe, "Medium",
                                       response_url, description, remediation))

        if is_html and re.search(r"<title>\s*Index of\s*/?", body, re.I):
            add(response_url, _finding(
                "dast-directory-listing", "疑似目录索引暴露", "Medium", "CWE-548", "High",
                response_url, "页面标题表现为目录索引，可能暴露部署文件和目录结构。",
                "关闭目录索引，并限制静态文件目录的可见范围。",
                re.search(r"<title>.*?</title>", body, re.I | re.S).group(0)))

        if is_html:
            parser = _PageParser()
            try:
                parser.feed(body)
            except (ValueError, TypeError):
                parser = _PageParser()
            for href in parser.links:
                next_url = _canonical_url(response_url, href)
                if next_url and _same_origin(root, next_url) and next_url not in queued:
                    queued.add(next_url)
                    queue.append(next_url)
            for form in parser.forms:
                if form["method"] != "GET":
                    continue
                action = _canonical_url(response_url, form["action"] or response_url)
                if action and _same_origin(root, action) and action not in queued:
                    queued.add(action)
                    queue.append(action)

        if reflection and is_html and requests < max(1, max_requests):
            probe_url = _reflection_url(response_url)
            reflection_response = _fetch(opener, probe_url, timeout, headers)
            requests += 1
            reflection_probes += 1
            if reflection_response["error"]:
                errors.append({"url": probe_url, "error": reflection_response["error"]})
            elif CANARY in reflection_response["body"]:
                add(response_url, _finding(
                    "dast-reflected-input", "检测到原样反射的用户输入", "Medium", "CWE-79", "Low",
                    probe_url,
                    "无害 canary 被服务器原样反射到响应中，存在潜在反射型 XSS 风险；该结果需要结合输出上下文人工或大模型复核。",
                    "对输出进行与上下文匹配的 HTML/属性/JavaScript 编码，并避免将未验证输入写入 DOM。",
                    f"canary={CANARY}"))

        if requests % 10 == 0:
            log(f"    ... DAST requests={requests}, pages={len(visited)}")

    stats = {
        "pages_scanned": len(visited),
        "requests": requests,
        "urls_discovered": len(queued),
        "reflection_probes": reflection_probes,
        "errors": errors,
    }
    return findings, stats
