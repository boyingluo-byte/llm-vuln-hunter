"""Command-line entry point for LLM Vuln Hunter.

Pipeline:
    engine (Semgrep AST/taint, or regex fallback)    ->  candidate findings
    optional git-diff filter (incremental / CI mode)  ->  changed lines only
    LLM triage (reachability / false-positive judgment, cached, concurrent)
    -> Markdown + JSON + SARIF reports.
"""
import argparse
import os
import sys
from datetime import datetime

from .rules import get_rules
from .scanner import scan_path
from .llm_client import LLMClient
from .report import build_markdown, build_json
from .sarif import build_sarif
from . import semgrep_engine, gitdiff, triage, dast, browser_dast, dependency_intel
from .cache import TriageCache


def _load_dotenv(path=".env"):
    """Tiny zero-dependency .env loader (does not overwrite real env vars)."""
    if not os.path.exists(path):
        return
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())
    except OSError:
        pass


def _build_parser():
    p = argparse.ArgumentParser(
        prog="llm-vuln-hunter",
        description="授权目标安全分析：源码 SAST/LLM 研判或 Web DAST 动态检查")
    p.add_argument("target", help="源码文件/目录，或 --dast 模式下的 http(s) URL")
    p.add_argument("-o", "--out", default="vuln_report.md",
                   help="Markdown 报告输出路径 (默认 vuln_report.md)")
    p.add_argument("--json", dest="json_out", default=None,
                   help="额外输出 JSON 结果到此路径")
    p.add_argument("--sarif", dest="sarif_out", default=None,
                   help="额外输出 SARIF 2.1.0 (GitHub Code Scanning) 到此路径")
    p.add_argument("--engine", choices=["auto", "semgrep", "regex"], default="auto",
                   help="候选检测引擎：auto=优先 Semgrep 回退正则 (默认)")
    p.add_argument("--config", action="append", default=None,
                   help="Semgrep 规则集，可重复 (默认 p/security-audit 等)")
    p.add_argument("--diff", nargs="?", const="", default=None,
                   help="仅扫描 git 变更行：--diff 比对工作区 vs HEAD；--diff <ref> 比对 <ref>")
    p.add_argument("--no-llm", action="store_true",
                   help="只跑静态扫描，不调用大模型研判")
    p.add_argument("--only-confirmed", action="store_true",
                   help="仅保留大模型确认为真实风险 (true_positive) 的问题")
    p.add_argument("--workers", type=int, default=4, help="LLM 研判并发数 (默认 4)")
    p.add_argument("--provider", default=None, help="openai | anthropic | none")
    p.add_argument("--model", default=None, help="模型名，覆盖 LLM_MODEL")
    p.add_argument("--no-intel", action="store_true",
                   help="白盒扫描不查询在线依赖漏洞情报")
    p.add_argument("--include-unused-deps", action="store_true",
                   help="也查询锁文件中未找到源码使用证据的传递依赖")
    p.add_argument("--intel-timeout", type=int, default=20,
                   help="在线漏洞情报单次请求超时秒数 (默认 20)")
    p.add_argument("--no-kev", action="store_true",
                   help="不查询 CISA KEV 在野利用标记")
    p.add_argument("--dast", action="store_true",
                   help="对授权的 http(s) 目标运行 Web DAST 检查")
    p.add_argument("--max-pages", type=int, default=25,
                   help="DAST 最多爬取同源 HTML 页面数 (默认 25)")
    p.add_argument("--max-requests", type=int, default=60,
                   help="DAST 最多发送 GET 请求数 (默认 60)")
    p.add_argument("--request-timeout", type=int, default=8,
                   help="DAST 单个请求超时秒数 (默认 8)")
    p.add_argument("--header", action="append", default=[], metavar="NAME: VALUE",
                   help="DAST 请求头，可重复，例如 Authorization: Bearer ...")
    p.add_argument("--no-reflection", action="store_true",
                   help="关闭无害 canary 反射检测")
    p.add_argument("--confirm-authorized", action="store_true",
                   help="确认目标属于你、已获授权或是自建测试环境")
    p.add_argument("--browser", action="store_true",
                   help="启用可选 Playwright 浏览器执行检查")
    p.add_argument("--cookie", default=None,
                   help="DAST Cookie 请求头")
    p.add_argument("--bearer-token", default=None,
                   help="DAST Bearer Token（仅在命令行进程中使用）")
    p.add_argument("--rate-limit", type=float, default=0.2,
                   help="DAST 请求最小间隔秒数 (默认 0.2)")
    p.add_argument("--post-template", action="append", default=[],
                   help="显式配置的 POST 模板 JSON 文件，可重复；默认 dry-run")
    p.add_argument("--execute-post", action="store_true",
                   help="执行已配置的 POST 模板；仅授权且可回滚测试接口")
    p.add_argument("--no-openapi", action="store_true",
                   help="关闭 OpenAPI/Swagger 发现与规范检查")
    p.add_argument("--audit-log", default=".vulnhunter_dast_audit.jsonl",
                   help="DAST JSONL 审计日志路径")
    return p


def _parse_headers(values):
    headers = {}
    for value in values:
        if ":" not in value:
            raise ValueError(f"请求头格式错误，应为 NAME: VALUE：{value}")
        name, content = value.split(":", 1)
        name, content = name.strip(), content.strip()
        if not name or "\r" in value or "\n" in value:
            raise ValueError(f"请求头格式错误：{value}")
        headers[name] = content
    return headers


def _run_engine(args):
    """Return (findings_by_file, engine_label). None on hard failure."""
    if args.engine == "regex":
        print(f"[*] 正则引擎预扫描: {args.target}")
        return scan_path(args.target, get_rules()), "正则规则"

    fb, mode = None, None
    try:
        fb, mode = semgrep_engine.scan(args.target, configs=args.config)
    except Exception as e:   # semgrep/docker failure -> maybe fall back
        print(f"[!] Semgrep 运行失败: {e}", file=sys.stderr)

    if fb is not None:
        print(f"[*] Semgrep 预扫描 ({mode}) 命中 "
              f"{sum(len(v) for v in fb.values())} 处候选")
        return fb, f"Semgrep({mode})"

    if args.engine == "semgrep":
        print("[!] 未找到可用的 semgrep 或 docker，无法使用 Semgrep 引擎。",
              file=sys.stderr)
        return None, None

    print("[i] 未检测到 Semgrep/Docker，回退到内置正则引擎。")
    return scan_path(args.target, get_rules()), "正则规则(回退)"


def main(argv=None):
    _load_dotenv()
    args = _build_parser().parse_args(argv)

    dast_stats = {}
    intel_stats = {}
    if (args.browser or args.execute_post or args.post_template) and not args.dast:
        print("[!] --browser、--post-template 和 --execute-post 必须配合 --dast 使用。",
              file=sys.stderr)
        return 2
    if args.dast:
        if not args.confirm_authorized:
            print("[!] DAST 需要 --confirm-authorized，确认目标属于你或已获授权。",
                  file=sys.stderr)
            return 2
        if args.execute_post and not args.post_template:
            print("[!] --execute-post 必须同时提供至少一个 --post-template。",
                  file=sys.stderr)
            return 2
        try:
            headers = _parse_headers(args.header)
            if args.cookie:
                headers["Cookie"] = args.cookie
            if args.bearer_token:
                headers["Authorization"] = f"Bearer {args.bearer_token}"
            print(f"[*] DAST 动态检查: {args.target}")
            findings_by_file, dast_stats = dast.scan(
                args.target,
                max_pages=args.max_pages,
                max_requests=args.max_requests,
                timeout=args.request_timeout,
                headers=headers,
                reflection=not args.no_reflection,
                rate_limit=args.rate_limit,
                post_templates=args.post_template,
                execute_post=args.execute_post,
                openapi=not args.no_openapi,
                audit_log=args.audit_log,
            )
            if args.browser:
                browser_findings, browser_stats = browser_dast.scan(
                    dast_stats.get("visited_urls", []),
                    args.target,
                    headers=headers,
                    max_pages=args.max_pages,
                    timeout=args.request_timeout,
                    audit_log=args.audit_log,
                )
                for url, browser_results in browser_findings.items():
                    findings_by_file.setdefault(url, []).extend(browser_results)
                dast_stats.update(browser_stats)
        except ValueError as e:
            print(f"[!] {e}", file=sys.stderr)
            return 2
        except (OSError, RuntimeError) as e:
            print(f"[!] DAST 执行失败: {e}", file=sys.stderr)
            return 2
        engine_label = "DAST(同源爬取+安全检查)"
        if args.browser:
            engine_label += "+浏览器执行"
        mode_label = "Web 动态扫描"
        print(f"[*] DAST 完成：请求 {dast_stats['requests']} 次，"
              f"页面 {dast_stats['pages_scanned']} 个，"
              f"发现 {sum(len(v) for v in findings_by_file.values())} 处")
        if dast_stats["errors"]:
            print(f"[i] {len(dast_stats['errors'])} 个请求未完成或被阻止")
    else:
        if not os.path.exists(args.target):
            print(f"[!] 目标不存在: {args.target}", file=sys.stderr)
            return 2

        findings_by_file, engine_label = _run_engine(args)
        if findings_by_file is None:
            return 2
        n_static = sum(len(v) for v in findings_by_file.values())
        print(f"[*] 源码候选 {n_static} 处，涉及 {len(findings_by_file)} 个文件")

        if not args.no_intel:
            print("[*] 在线依赖漏洞情报匹配（基于项目依赖版本与源码使用证据）")
            intel_findings, intel_stats = dependency_intel.scan_target(
                args.target,
                timeout=args.intel_timeout,
                include_unused=args.include_unused_deps,
                include_kev=not args.no_kev,
            )
            for manifest, dependency_results in intel_findings.items():
                findings_by_file.setdefault(manifest, []).extend(dependency_results)
            if intel_stats["dependency_manifests"]:
                engine_label += " + 在线依赖情报"
            if intel_stats["dependency_errors"]:
                print(f"[i] {len(intel_stats['dependency_errors'])} 个在线情报查询失败，"
                      "已保留源码扫描结果", file=sys.stderr)
            n_total = sum(len(v) for v in findings_by_file.values())
            print(f"[*] 依赖情报完成：分析 {intel_stats['dependency_packages']} 个依赖，"
                  f"匹配 {intel_stats['dependency_vulnerabilities']} 条漏洞记录，"
                  f"当前总发现 {n_total} 处")

        mode_label = "全量扫描"
        if args.diff is not None:
            repo = args.target if os.path.isdir(args.target) \
                else (os.path.dirname(args.target) or ".")
            base = args.diff or None
            ranges = gitdiff.changed_line_ranges(base=base, repo=repo)
            findings_by_file = gitdiff.filter_to_diff(findings_by_file, ranges)
            mode_label = f"git 增量 (base={base or 'HEAD/工作区'})"
            kept = sum(len(v) for v in findings_by_file.values())
            print(f"[*] 增量过滤后保留 {kept} 处 (仅 git 变更行)")

    client = LLMClient(provider=args.provider, model=args.model)
    use_llm = client.enabled and not args.no_llm
    if use_llm and findings_by_file:
        print(f"[*] 大模型研判 (provider={client.provider}, "
              f"model={client.model or '默认'}, workers={args.workers})")
        # Dynamic findings describe live responses; do not reuse a source-code
        # cache entry after the target application may have changed.
        cache = None if args.dast else TriageCache()
        findings_by_file = triage.triage(client, findings_by_file,
                                         workers=args.workers, cache=cache)
        if cache:
            cache.save()
        engine_label += " + 大模型研判"
    elif not client.enabled and not args.no_llm:
        result_kind = "DAST 检查结果" if args.dast else "静态候选"
        print(f"[i] 未配置大模型 (LLM_PROVIDER=none)，本次仅输出{result_kind}。")
        print("    配置 LLM_PROVIDER/LLM_BASE_URL/LLM_API_KEY/LLM_MODEL 即可启用 AI 研判。")

    if args.only_confirmed:
        findings_by_file = {
            fp: [f for f in fs if f.get("verdict") == "true_positive"]
            for fp, fs in findings_by_file.items()}
        findings_by_file = {fp: fs for fp, fs in findings_by_file.items() if fs}

    meta = {"target": args.target if args.dast else os.path.abspath(args.target),
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "files_scanned": len(findings_by_file),
            "engine": engine_label, "mode": mode_label}
    if intel_stats:
        meta.update(intel_stats)
    if args.dast:
        meta.update(dast_stats)
        meta["audit_log"] = args.audit_log

    with open(args.out, "w", encoding="utf-8") as f:
        f.write(build_markdown(findings_by_file, meta))
    print(f"[+] Markdown 报告已写入: {args.out}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            f.write(build_json(findings_by_file, meta))
        print(f"[+] JSON 结果已写入: {args.json_out}")

    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as f:
            f.write(build_sarif(findings_by_file, meta))
        print(f"[+] SARIF 已写入: {args.sarif_out}")

    total = sum(len(v) for v in findings_by_file.values())
    print(f"[+] 共报告 {total} 处问题。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
