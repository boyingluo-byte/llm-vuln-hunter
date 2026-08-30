"""LLM triage: judge each candidate finding for reachability / exploitability.

The engine (Semgrep or the regex fallback) produces candidates; the LLM then
decides whether each is a true positive, estimates confidence, and writes the
explanation, exploit scenario and fix. This is the layer that cuts false
positives -- the thing pattern/AST matching alone cannot do well, because
exploitability depends on whether attacker-controlled input actually reaches
the sink.

Findings are triaged concurrently with a bounded thread pool, and results are
cached by (file hash + finding) so repeat / CI runs are fast and cheap.
"""
import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

SYSTEM_PROMPT = (
    "You are a senior application security auditor triaging static-analysis "
    "findings. For each finding decide whether it is genuinely exploitable in "
    "context -- specifically whether attacker-controlled input can reach the "
    "sink. Be strict: label clear false positives as such. Respond with STRICT "
    "JSON only."
)

_TEMPLATE = """\
A static engine flagged a potential {vuln} in `{path}` at line {line}.

Rule: {rule}
Engine message: {message}

Code context (line numbers shown; the flagged line is {line}):
```
{context}
```

Decide the verdict and respond with STRICT JSON only (no markdown):
{{"verdict":"true_positive|false_positive|uncertain",
"severity":"Critical|High|Medium|Low|Info","confidence":"High|Medium|Low",
"cwe":"CWE-XX","description":"<why, referencing the data flow>",
"exploit":"<concrete exploitation scenario, empty if false positive>",
"remediation":"<concrete fix>"}}
"""

_DAST_TEMPLATE = """\
A Web DAST check found a potential issue on an authorized target.

URL: {url}
Method: {method}
Finding: {vuln}
Rule: {rule}
Evidence: {evidence}
Description: {description}

Decide whether the response evidence supports a real security issue. Do not
invent exploitation steps or send additional requests. Respond with STRICT
JSON only:
{{"verdict":"true_positive|false_positive|uncertain",
"severity":"Critical|High|Medium|Low|Info","confidence":"High|Medium|Low",
"cwe":"CWE-XX","description":"<reason based on the response evidence>",
"exploit":"<high-level impact only, empty if false positive>",
"remediation":"<concrete fix>"}}
"""


def _extract_json(text):
    text = (text or "").strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    s, e = text.find("{"), text.rfind("}")
    if s == -1 or e == -1 or e < s:
        return None
    try:
        return json.loads(text[s:e + 1])
    except json.JSONDecodeError:
        return None


def _context(fp, line, radius=12):
    try:
        with open(fp, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return ""
    lo, hi = max(line - radius, 1), min(line + radius, len(lines))
    return "\n".join(f"{i:4d}| {lines[i-1].rstrip()}" for i in range(lo, hi + 1))


def _triage_one(client, fp, finding):
    if finding.get("source") == "dast":
        user = _DAST_TEMPLATE.format(
            url=finding.get("url", fp),
            method=finding.get("method", "GET"),
            vuln=finding.get("vuln_type", "issue"),
            rule=finding.get("rule_id", ""),
            evidence=(finding.get("evidence", "") or "")[:500],
            description=(finding.get("description", "") or "")[:800])
    else:
        user = _TEMPLATE.format(
            vuln=finding.get("vuln_type", "issue"), path=fp,
            line=finding.get("line", "?"), rule=finding.get("rule_id", ""),
            message=(finding.get("message", "") or "")[:300],
            context=_context(fp, finding.get("line", 1)))
    data = _extract_json(client.complete(SYSTEM_PROMPT, user))
    merged = dict(finding)
    if data:
        for k in ("verdict", "severity", "confidence", "cwe",
                  "description", "exploit", "remediation"):
            if data.get(k):
                merged[k] = data[k]
        if finding.get("source") == "semgrep":
            merged["source"] = "semgrep+llm"
        elif finding.get("source") == "dependency-intel":
            merged["source"] = "dependency-intel+llm"
        else:
            merged["source"] = "llm"
    else:
        merged["verdict"] = "uncertain"
    return merged


def triage(client, findings_by_file, workers=4, cache=None, log=print):
    """Triage every finding through the LLM; return a new findings_by_file."""
    out = {fp: [] for fp in findings_by_file}
    jobs = []
    for fp, fs in findings_by_file.items():
        for f in fs:
            cached = cache.get(fp, f) if cache else None
            if cached:
                out[fp].append(cached)
            else:
                jobs.append((fp, f))

    if jobs:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            futs = {ex.submit(_triage_one, client, fp, f): (fp, f) for fp, f in jobs}
            done = 0
            for fut in as_completed(futs):
                fp, f = futs[fut]
                try:
                    res = fut.result()
                    if cache:
                        cache.put(fp, f, res)
                except RuntimeError as e:
                    res = dict(f)
                    res["verdict"] = "uncertain"
                    res["_error"] = str(e)
                out[fp].append(res)
                done += 1
                if done % 5 == 0 or done == len(jobs):
                    log(f"    ... triaged {done}/{len(jobs)}")
    return {fp: fs for fp, fs in out.items() if fs}
