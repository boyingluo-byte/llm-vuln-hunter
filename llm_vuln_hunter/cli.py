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
from . import semgrep_engine, gitdiff, triage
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
        description="用大模型挖洞：SAST 引擎(Semgrep/正则)预扫描 + LLM 研判的源码审计工具")
    p.add_argument("target", help="要扫描的文件或目录")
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
    return p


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

    if not os.path.exists(args.target):
        print(f"[!] 目标不存在: {args.target}", file=sys.stderr)
        return 2

    findings_by_file, engine_label = _run_engine(args)
    if findings_by_file is None:
        return 2
    n_static = sum(len(v) for v in findings_by_file.values())
    print(f"[*] 候选 {n_static} 处，涉及 {len(findings_by_file)} 个文件")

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
        cache = TriageCache()
        findings_by_file = triage.triage(client, findings_by_file,
                                          workers=args.workers, cache=cache)
        cache.save()
        engine_label += " + 大模型研判"
    elif not client.enabled and not args.no_llm:
        print("[i] 未配置大模型 (LLM_PROVIDER=none)，本次仅输出静态候选。")
        print("    配置 LLM_PROVIDER/LLM_BASE_URL/LLM_API_KEY/LLM_MODEL 即可启用 AI 研判。")

    if args.only_confirmed:
        findings_by_file = {
            fp: [f for f in fs if f.get("verdict") == "true_positive"]
            for fp, fs in findings_by_file.items()}
        findings_by_file = {fp: fs for fp, fs in findings_by_file.items() if fs}

    meta = {"target": os.path.abspath(args.target),
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "files_scanned": len(findings_by_file),
            "engine": engine_label, "mode": mode_label}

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
