"""Optional Playwright checks for authorized same-origin Web applications."""
import urllib.parse

from .dast import CANARY, _audit, _canonical_url, _finding, _same_origin


def scan(urls, root, headers=None, max_pages=10, timeout=8,
         audit_log=None, log=print):
    """Execute same-origin JavaScript and collect runtime/browser signals.

    Playwright is optional so the core CLI remains dependency-free. This
    scanner navigates pages but does not click controls or submit forms.
    """
    try:
        from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(
            "浏览器 DAST 需要 Playwright：pip install -r requirements-browser.txt，"
            "然后执行 playwright install chromium"
        ) from exc

    queue = []
    seen = set()
    for url in urls:
        canonical = _canonical_url(root, url)
        if canonical and _same_origin(root, canonical) and canonical not in seen:
            seen.add(canonical)
            queue.append(canonical)

    findings = {}
    pages_scanned = 0
    runtime_errors = 0

    def add(url, finding):
        findings.setdefault(url, []).append(finding)

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except PlaywrightError as exc:
            raise RuntimeError(
                "Playwright 浏览器未安装：请执行 playwright install chromium"
            ) from exc
        context = browser.new_context(extra_http_headers=headers or {})
        page = context.new_page()
        current_url = root
        page_errors = []

        def on_page_error(error):
            page_errors.append(str(error))

        page.on("pageerror", on_page_error)
        while queue and pages_scanned < max(1, max_pages):
            url = queue.pop(0)
            current_url = url
            page_errors.clear()
            _audit(audit_log, "browser_request", method="GET", url=url)
            try:
                page.goto(url, wait_until="domcontentloaded",
                          timeout=max(1, timeout) * 1000)
                page.wait_for_timeout(100)
            except PlaywrightTimeoutError:
                add(url, _finding(
                    "dast-browser-timeout", "浏览器页面加载超时", "Low", "CWE-400", "Medium",
                    url, "Playwright 页面加载超过设定时间，动态行为可能未完成。",
                    "检查前端资源、第三方依赖和页面加载路径，必要时优化或配置合理超时。"))
                continue
            except Exception as exc:
                add(url, _finding(
                    "dast-browser-error", "浏览器动态加载失败", "Low", "CWE-16", "Medium",
                    url, f"浏览器加载页面时发生错误：{str(exc)[:240]}",
                    "检查页面运行环境和前端异常，确认错误不会暴露敏感信息。"))
                continue

            pages_scanned += 1
            final_url = page.url
            if not _same_origin(root, final_url):
                continue
            if page_errors:
                runtime_errors += len(page_errors)
                add(url, _finding(
                    "dast-js-runtime-error", "JavaScript 运行时错误", "Low", "CWE-755", "High",
                    url,
                    "页面执行期间产生 JavaScript 运行时错误，可能导致安全控制或认证流程失效。",
                    "修复前端异常并避免在生产响应中暴露堆栈和内部路径。",
                    "; ".join(page_errors)[:400]))

            try:
                content = page.content()
                if CANARY in content:
                    add(url, _finding(
                        "dast-dom-reflected-canary", "浏览器 DOM 中出现反射 canary", "Medium", "CWE-79", "Low",
                        url,
                        "无害 canary 在浏览器执行后出现在 DOM 中，提示可能存在 DOM/反射型注入路径；需要人工复核具体上下文。",
                        "对进入 DOM、HTML 属性或脚本上下文的数据执行正确编码，优先使用安全 DOM API。",
                        f"canary={CANARY}"))
                discovered = page.locator("a").evaluate_all(
                    "(els) => els.map((e) => e.href).filter(Boolean)")
            except Exception:
                discovered = []
            for candidate in discovered:
                parsed = urllib.parse.urlsplit(candidate)
                if parsed.scheme not in ("http", "https"):
                    continue
                canonical = _canonical_url(final_url, candidate)
                if canonical and _same_origin(root, canonical) and canonical not in seen:
                    seen.add(canonical)
                    queue.append(canonical)

            if pages_scanned % 5 == 0:
                log(f"    ... browser DAST pages={pages_scanned}")
        browser.close()

    return findings, {
        "browser_pages": pages_scanned,
        "browser_runtime_errors": runtime_errors,
    }
