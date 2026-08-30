"""Safe, same-origin Web DAST checks for authorized applications.

This module intentionally stays on the defensive side of dynamic testing:
it crawls same-origin HTML links, never submits forms, and uses only a
non-executable canary for reflected-input detection. It does not brute-force,
exploit, or mutate application state.
"""
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from html.parser import HTMLParser


DEFAULT_MAX_PAGES = 25
DEFAULT_MAX_REQUESTS = 60
DEFAULT_TIMEOUT = 8
DEFAULT_RATE_LIMIT = 0.2
MAX_BODY_BYTES = 1_000_000
CANARY = "LVH_REFLECTION_CANARY_7f3a"
_CHARSET = re.compile(r"charset=([^\s;]+)", re.I)
_SENSITIVE_PATTERNS = (
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b")),
    ("stack-trace", re.compile(r"(?:Traceback \(most recent call last\)|at [\w.$]+\([^\n]+:\d+:\d+\))")),
    ("sql-error", re.compile(r"(?i)(?:sql syntax|mysql_fetch|sqlite3\.OperationalError|postgresql.*error)")),
)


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
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        tag = tag.lower()
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "form":
            self._current_form = {
                "action": values.get("action", ""),
                "method": (values.get("method") or "GET").upper(),
                "inputs": [],
            }
            self.forms.append(self._current_form)
        elif tag == "input" and self._current_form is not None:
            name = values.get("name")
            if name:
                self._current_form["inputs"].append(name)

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self._current_form = None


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


def _fetch(opener, url, timeout, headers, method="GET", body=None):
    request = urllib.request.Request(
        url,
        data=body,
        headers={"User-Agent": "LLM-Vuln-Hunter/0.3 DAST (authorized testing)",
                 **headers},
        method=method,
    )
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"url": url, "error": str(exc), "status": None, "headers": {},
                "body": "", "content_type": "", "raw_headers": None}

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


def _render_template(value):
    if isinstance(value, str):
        return value.replace("{{canary}}", CANARY).replace(
            "{{boundary}}", "LVH_BOUNDARY_0")
    if isinstance(value, list):
        return [_render_template(item) for item in value]
    if isinstance(value, dict):
        return {key: _render_template(item) for key, item in value.items()}
    return value


def _load_post_templates(paths):
    templates = []
    for path in paths or []:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        items = data if isinstance(data, list) else [data]
        for item in items:
            if not isinstance(item, dict):
                raise ValueError(f"POST 模板必须是 JSON 对象：{path}")
            method = str(item.get("method", "POST")).upper()
            if method != "POST":
                raise ValueError(f"仅支持 POST 模板：{path}")
            if not item.get("url"):
                raise ValueError(f"POST 模板缺少 url：{path}")
            templates.append(_render_template(item))
    return templates


def _audit(audit_log, event, **data):
    if not audit_log:
        return
    record = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "event": event,
        **data,
    }
    try:
        parent = os.path.dirname(os.path.abspath(audit_log))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(audit_log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass


class _RateLimiter:
    def __init__(self, interval):
        self.interval = max(0.0, float(interval))
        self.last = 0.0

    def wait(self):
        now = time.monotonic()
        remaining = self.interval - (now - self.last)
        if remaining > 0:
            time.sleep(remaining)
        self.last = time.monotonic()


def scan(target, max_pages=DEFAULT_MAX_PAGES, max_requests=DEFAULT_MAX_REQUESTS,
         timeout=DEFAULT_TIMEOUT, headers=None, reflection=True,
         rate_limit=DEFAULT_RATE_LIMIT, post_templates=None, execute_post=False,
         openapi=True, audit_log=None, log=print):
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
    cors_probes = 0
    auth_probes = 0
    post_requests = 0
    errors = []
    limiter = _RateLimiter(rate_limit)
    auth_enabled = any(name.lower() in ("authorization", "cookie")
                       for name in headers)
    openapi_candidates = (
        "/openapi.json", "/swagger.json", "/api-docs",
        "/swagger/v1/swagger.json",
    )
    openapi_seeded = False

    def fetch(url, request_headers=None, method="GET", body=None):
        limiter.wait()
        effective_headers = headers if request_headers is None else request_headers
        result = _fetch(opener, url, timeout, effective_headers,
                        method=method, body=body)
        _audit(audit_log, "request", method=method, url=url,
               status=result.get("status"), error=result.get("error"))
        return result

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
        response = fetch(url)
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

        if response["status"] in (200, 201, 202, 204):
            for label, pattern in _SENSITIVE_PATTERNS:
                match = pattern.search(body)
                if match:
                    add(response_url, _finding(
                        f"dast-sensitive-{label}", "响应疑似泄露敏感信息", "High", "CWE-200", "Medium",
                        response_url,
                        f"响应中发现疑似 {label} 数据，可能导致凭据、内部错误或实现细节泄露。",
                        "移除敏感信息和详细错误堆栈；通过统一错误处理与密钥轮换降低暴露影响。",
                        match.group(0)[:180]))

        if "access-control-allow-origin" in response_headers:
            allow_origin = response_headers["access-control-allow-origin"].strip()
            allow_credentials = response_headers.get("access-control-allow-credentials", "").lower() == "true"
            if allow_origin == "*" and allow_credentials:
                add(response_url, _finding(
                    "dast-cors-wildcard-credentials", "CORS 通配符与凭据同时启用", "High", "CWE-942", "High",
                    response_url,
                    "响应同时允许任意来源（*）并允许凭据，跨源数据暴露风险较高。",
                    "将允许来源限制为明确的受信任 Origin，避免与凭据模式组合使用通配符。"))
            elif allow_origin == "https://lvh.invalid":
                add(response_url, _finding(
                    "dast-cors-reflected-origin", "CORS 反射任意 Origin", "High", "CWE-942", "Medium",
                    response_url,
                    "测试 Origin 被原样反射到 Access-Control-Allow-Origin，可能允许任意站点跨源读取响应。",
                    "使用严格 Origin allowlist，并仅对必要接口启用跨源访问。"))

        if auth_enabled and requests < max(1, max_requests):
            unauthenticated = fetch(response_url, request_headers={})
            requests += 1
            auth_probes += 1
            if (not unauthenticated["error"]
                    and 200 <= (unauthenticated.get("status") or 0) < 300
                    and 200 <= (response.get("status") or 0) < 300
                    and hashlib.sha256(unauthenticated["body"].encode()).digest()
                    == hashlib.sha256(body.encode()).digest()):
                add(response_url, _finding(
                    "dast-auth-bypass-candidate", "认证控制可能未生效", "Medium", "CWE-862", "Low",
                    response_url,
                    "携带认证信息与不携带认证信息时返回内容一致，可能存在认证保护缺失；公共页面会产生误报。",
                    "确认该资源是否应受保护，并在服务端对每个敏感资源执行认证和授权校验。"))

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
                if form["method"] == "POST":
                    has_csrf = any(
                        re.search(r"(?i)(?:csrf|xsrf|anti.?forgery)", name)
                        for name in form.get("inputs", [])
                    )
                    if not has_csrf:
                        add(response_url, _finding(
                            "dast-csrf-form", "POST 表单未发现 CSRF Token", "Medium", "CWE-352", "Low",
                            response_url,
                            "页面发现 POST 表单，但未发现名称包含 csrf/xsrf 的隐藏字段；需结合服务端校验确认。",
                            "为有状态的跨站请求增加不可预测且服务端校验的 CSRF Token，并配合 SameSite Cookie。"))
                if form["method"] != "GET":
                    continue
                action = _canonical_url(response_url, form["action"] or response_url)
                if action and _same_origin(root, action) and action not in queued:
                    queued.add(action)
                    queue.append(action)
            if openapi and not openapi_seeded:
                for candidate in openapi_candidates:
                    candidate_url = _canonical_url(root, candidate)
                    if candidate_url and candidate_url not in queued:
                        queued.add(candidate_url)
                        queue.append(candidate_url)
                openapi_seeded = True

        if reflection and is_html and requests < max(1, max_requests):
            probe_url = _reflection_url(response_url)
            reflection_response = fetch(probe_url)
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

        if cors_probes == 0 and requests < max(1, max_requests):
            cors_response = fetch(response_url, request_headers={"Origin": "https://lvh.invalid"})
            requests += 1
            cors_probes += 1
            if not cors_response["error"]:
                cors_headers = cors_response["headers"]
                if cors_headers.get("access-control-allow-origin") == "https://lvh.invalid":
                    response_headers.update({
                        "access-control-allow-origin": "https://lvh.invalid",
                        "access-control-allow-credentials": cors_headers.get(
                            "access-control-allow-credentials", ""),
                    })
                    if cors_headers.get("access-control-allow-credentials", "").lower() == "true":
                        add(response_url, _finding(
                            "dast-cors-reflected-origin", "CORS 反射任意 Origin", "High", "CWE-942", "High",
                            response_url,
                            "测试 Origin 被服务器反射且允许凭据，可能允许任意站点跨源读取响应。",
                            "使用严格 Origin allowlist，不要将请求 Origin 未经校验直接写入响应头。"))

        if openapi and (response_url.lower().endswith((".json", "/api-docs"))
                        or '"openapi"' in body[:500].lower()
                        or '"swagger"' in body[:500].lower()):
            _inspect_openapi(response_url, body, root, queue, queued, add)

    for template in _load_post_templates(post_templates):
        post_url = _canonical_url(root, template.get("url"))
        if not post_url or not _same_origin(root, post_url):
            _audit(audit_log, "post_template_rejected", url=template.get("url"),
                   reason="cross-origin-or-invalid")
            continue
        body_value = template.get("body", "")
        if isinstance(body_value, (dict, list)):
            body_bytes = json.dumps(body_value, ensure_ascii=False).encode("utf-8")
        else:
            body_bytes = str(body_value).encode("utf-8")
        template_headers = dict(headers)
        template_headers.update(template.get("headers") or {})
        if isinstance(body_value, (dict, list)):
            template_headers.setdefault("Content-Type", "application/json")
        if not execute_post:
            add(post_url, _finding(
                "dast-post-dry-run", "POST 模板已登记（dry-run）", "Info", "CWE-16", "High",
                post_url,
                "已加载用户明确配置的 POST 请求模板，但默认未发送请求。",
                "仅在授权测试环境中使用明确标记为安全的模板，并在执行前确认目标状态影响。",
                f"POST {post_url}"))
            _audit(audit_log, "post_template_planned", method="POST", url=post_url)
            continue
        if requests >= max(1, max_requests):
            break
        post_response = fetch(post_url, request_headers=template_headers,
                              method="POST", body=body_bytes)
        requests += 1
        post_requests += 1
        if not post_response["error"]:
            add(post_url, _finding(
                "dast-post-executed", "POST 模板响应已记录", "Info", "CWE-16", "High",
                post_url,
                "按用户明确提供的模板发送了 POST 请求；该结果记录响应，不代表接口存在漏洞。",
                "仅在隔离或明确授权的环境执行；优先使用测试数据和可回滚接口。",
                f"status={post_response.get('status')}"))
            _audit(audit_log, "post_template_executed", method="POST",
                   url=post_url, status=post_response.get("status"))

        if requests % 10 == 0:
            log(f"    ... DAST requests={requests}, pages={len(visited)}")

    stats = {
        "pages_scanned": len(visited),
        "requests": requests,
        "urls_discovered": len(queued),
        "reflection_probes": reflection_probes,
        "cors_probes": cors_probes,
        "auth_probes": auth_probes,
        "post_requests": post_requests,
        "visited_urls": sorted(visited),
        "errors": errors,
    }
    return findings, stats


def _inspect_openapi(url, body, root, queue, queued, add):
    try:
        spec = json.loads(body)
    except (TypeError, ValueError):
        return
    if not isinstance(spec, dict) or not (spec.get("openapi") or spec.get("swagger")):
        return
    for server in spec.get("servers", []):
        server_url = server.get("url", "") if isinstance(server, dict) else ""
        if server_url.lower().startswith("http://"):
            add(url, _finding(
                "dast-openapi-http-server", "OpenAPI 暴露明文 HTTP 服务地址", "Medium", "CWE-319", "High",
                url,
                f"OpenAPI servers 中发现明文地址 `{server_url}`。",
                "生产 API 使用 HTTPS，并避免在公开规范中暴露不必要的内部服务地址。",
                server_url))
    security_schemes = (spec.get("components", {}).get("securitySchemes", {})
                        if isinstance(spec.get("components"), dict) else {})
    paths = spec.get("paths", {})
    if not isinstance(paths, dict):
        return
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        endpoint = _canonical_url(url, path)
        if endpoint and _same_origin(root, endpoint) and endpoint not in queued:
            queued.add(endpoint)
            queue.append(endpoint)
        for method, operation in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete") or not isinstance(operation, dict):
                continue
            if security_schemes and "security" not in operation and "security" not in spec:
                add(url, _finding(
                    "dast-openapi-unprotected-operation", "OpenAPI 操作未声明认证要求", "Medium", "CWE-862", "Low",
                    url,
                    f"操作 `{method.upper()} {path}` 未声明 security，可能缺少认证保护。",
                    "确认该接口是否应公开；对敏感操作配置并在服务端强制认证和授权。"))
            security = operation.get("security") or spec.get("security") or []
            if security and isinstance(security, list):
                for requirement in security:
                    if isinstance(requirement, dict):
                        for scheme_name in requirement:
                            scheme = security_schemes.get(scheme_name, {})
                            if isinstance(scheme, dict) and scheme.get("in") == "query":
                                add(url, _finding(
                                    "dast-openapi-api-key-query", "API Key 通过 Query 参数传递", "Low", "CWE-598", "High",
                                    url,
                                    f"认证方案 `{scheme_name}` 将 API Key 放在 URL Query 中，可能进入日志和 Referer。",
                                    "优先使用 Authorization Header 或安全 Cookie 传递凭据。"))
