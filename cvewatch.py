#!/usr/bin/env python3
"""Live CVE / exploited-vulnerability lookup for LLM Vuln Hunter."""
import argparse
import json
import sys

from llm_vuln_hunter.intel import (
    IntelError,
    api_key_from_env,
    fetch_kev,
    fetch_latest_cves,
    query_osv,
    render_markdown,
)


def build_parser():
    parser = argparse.ArgumentParser(
        description="运行时查询 NVD、CISA KEV 或 OSV，不下载本地 CVE 数据库"
    )
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--timeout", type=int, default=20)
    subparsers = parser.add_subparsers(dest="command", required=True)

    latest = subparsers.add_parser("latest", help="查询 NVD 最近发布的 CVE")
    latest.add_argument("--keyword", default=None, help="产品、厂商或技术关键词")
    latest.add_argument("--days", type=int, default=7, help="回看天数，默认 7")
    latest.add_argument("--limit", type=int, default=20, help="最多返回数量")
    latest.add_argument("--api-key", default=None, help="NVD API Key，也可用 NVD_API_KEY")
    latest.add_argument("--timeout", type=int, default=None, help="请求超时秒数")

    kev = subparsers.add_parser("kev", help="查询 CISA 已知在野利用漏洞")
    kev.add_argument("--keyword", default=None, help="产品、厂商或 CVE 关键词")
    kev.add_argument("--days", type=int, default=30, help="最近加入 KEV 的天数")
    kev.add_argument("--limit", type=int, default=20, help="最多返回数量")
    kev.add_argument("--timeout", type=int, default=None, help="请求超时秒数")

    osv = subparsers.add_parser("osv", help="查询依赖包和版本对应的漏洞")
    osv.add_argument("--ecosystem", required=True, help="如 PyPI、npm、Maven、Go")
    osv.add_argument("--package", required=True, help="包名")
    osv.add_argument("--version", default=None, help="可选，精确查询版本")
    osv.add_argument("--timeout", type=int, default=None, help="请求超时秒数")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    timeout = args.timeout if args.timeout is not None else 20
    try:
        if args.command == "latest":
            records = fetch_latest_cves(
                keyword=args.keyword,
                days=args.days,
                limit=args.limit,
                api_key=args.api_key or api_key_from_env(),
                timeout=timeout,
            )
            title = "NVD 最新 CVE"
        elif args.command == "kev":
            records = fetch_kev(
                keyword=args.keyword,
                days=args.days,
                limit=args.limit,
                timeout=timeout,
            )
            title = "CISA KEV 在野利用漏洞"
        else:
            records = query_osv(
                package=args.package,
                ecosystem=args.ecosystem,
                version=args.version,
                timeout=timeout,
            )
            title = f"OSV 依赖漏洞：{args.ecosystem}/{args.package}"
    except (IntelError, ValueError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(records, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(records, title))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
