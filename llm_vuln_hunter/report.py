"""Report generation: a readable Markdown report plus a JSON artifact."""
import json

_SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
_SEV_MARK = {"Critical": "[Critical]", "High": "[High]", "Medium": "[Medium]",
             "Low": "[Low]", "Info": "[Info]"}
_VERDICT = {"true_positive": "[确认] 真实风险", "false_positive": "[误报] 疑似误报",
            "uncertain": "[待核实]"}


def _sort_key(f):
    return (_SEV_ORDER.get(f.get("severity", "Info"), 5), f.get("line", 0))


def build_json(findings_by_file, meta):
    return json.dumps({"meta": meta, "results": findings_by_file},
                      ensure_ascii=False, indent=2)


def build_markdown(findings_by_file, meta):
    all_f = [f for fs in findings_by_file.values() for f in fs]
    sev_counts, verdicts = {}, {}
    for f in all_f:
        s = f.get("severity", "Info")
        sev_counts[s] = sev_counts.get(s, 0) + 1
        v = f.get("verdict")
        if v:
            verdicts[v] = verdicts.get(v, 0) + 1

    title = ("Web 动态安全测试报告" if meta.get("mode") == "Web 动态扫描"
             else "代码安全审计报告")
    resource_label = "命中资源数" if meta.get("mode") == "Web 动态扫描" else "命中文件数"
    L = [f"# LLM Vuln Hunter - {title}", ""]
    L.append(f"- 扫描目标：`{meta.get('target', '')}`")
    L.append(f"- 扫描时间：{meta.get('time', '')}")
    L.append(f"- {resource_label}：{meta.get('files_scanned', 0)}")
    L.append(f"- 分析引擎：{meta.get('engine', '')}")
    if meta.get("mode"):
        L.append(f"- 扫描范围：{meta['mode']}")
    L.append(f"- 发现问题：**{len(all_f)}** 处")
    if meta.get("requests") is not None:
        L.append(f"- 动态请求数：{meta['requests']}（页面 {meta.get('pages_scanned', 0)} 个，"
                 f"反射检测 {meta.get('reflection_probes', 0)} 次）")
        if meta.get("browser_pages") is not None:
            L.append(f"- 浏览器执行：{meta['browser_pages']} 个页面，"
                     f"JavaScript 运行时错误 {meta.get('browser_runtime_errors', 0)} 个")
        if meta.get("audit_log"):
            L.append(f"- 审计日志：`{meta['audit_log']}`")
    if meta.get("dependency_manifests") is not None:
        L.append(
            f"- 依赖情报：{meta.get('dependency_packages', 0)} 个依赖，"
            f"查询 {meta.get('dependency_queried', 0)} 个精确版本，"
            f"命中 {meta.get('dependency_vulnerabilities', 0)} 条漏洞记录"
        )
        if meta.get("dependency_unresolved_versions"):
            L.append(f"- 未匹配版本：{meta['dependency_unresolved_versions']} 个依赖未锁定精确版本")
    if verdicts:
        vs = "，".join(f"{_VERDICT.get(k, k)} {v}" for k, v in verdicts.items())
        L.append(f"- 大模型研判：{vs}")
    L.append("")
    L.append("## 概览")
    L.append("")
    L.append("| 严重级别 | 数量 |")
    L.append("| --- | --- |")
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        if sev_counts.get(sev):
            L.append(f"| {sev} | {sev_counts[sev]} |")
    L.append("")
    L.append("## 详细结果")
    L.append("")
    if not all_f:
        L.append("_未发现问题（或按条件已全部过滤）。_")
    for fp in sorted(findings_by_file):
        L.append(f"### `{fp}`")
        L.append("")
        for f in sorted(findings_by_file[fp], key=_sort_key):
            sev = f.get("severity", "Info")
            tag = f" · {_VERDICT[f['verdict']]}" if f.get("verdict") in _VERDICT else ""
            L.append(f"#### {_SEV_MARK.get(sev, '')} {f.get('vuln_type', '')} "
                     f"(line {f.get('line', '?')}, {f.get('cwe', '')}){tag}")
            L.append("")
            if f.get("code"):
                L.append("```")
                L.append(str(f["code"]))
                L.append("```")
            if f.get("url"):
                L.append(f"- **请求**：`{f.get('method', 'GET')} {f['url']}`")
            if f.get("evidence"):
                L.append(f"- **证据**：`{f['evidence']}`")
            if f.get("description"):
                L.append(f"- **说明**：{f['description']}")
            if f.get("exploit"):
                L.append(f"- **利用场景**：{f['exploit']}")
            if f.get("remediation"):
                L.append(f"- **修复建议**：{f['remediation']}")
            L.append(f"- 规则：`{f.get('rule_id', '-')}` ｜ 来源：{f.get('source', 'static')}"
                     f" ｜ 置信度：{f.get('confidence', '-')}")
            L.append("")
    L.append("---")
    L.append("_由 LLM Vuln Hunter 生成：SAST 引擎(Semgrep/正则) + 大模型研判。仅限授权 / 开源 / 自建目标使用。_")
    return "\n".join(L)
