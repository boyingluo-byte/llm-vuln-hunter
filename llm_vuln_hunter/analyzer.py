"""LLM analysis stage: confirm and enrich the static candidates.

The static scanner is fast but noisy. Here we hand the model the file (with
line numbers) plus the candidate lines, and ask it to confirm real issues,
drop false positives, and add anything the regexes missed — returning strict
JSON so the result is machine-mergeable.
"""
import json
import re

from .scanner import read_file_with_lines

SYSTEM_PROMPT = (
    "You are a senior application security auditor. You review source code and "
    "report only real, exploitable vulnerabilities, prioritising OWASP Top 10 "
    "classes (injection, broken access control, SSRF, insecure deserialization, "
    "crypto failures, secrets). Be precise, avoid false positives, and always "
    "respond with STRICT JSON only — no prose, no markdown."
)

_USER_TEMPLATE = """\
Audit this {lang} source file for security vulnerabilities.

A fast static pre-scan flagged these candidate lines (they may include false
positives — confirm or reject each, and add anything it missed):
{candidates}

Respond with STRICT JSON of exactly this shape (no markdown fences):
{{"findings":[{{"line":<int>,"vuln_type":"<e.g. SQL Injection>",
"severity":"Critical|High|Medium|Low|Info","cwe":"CWE-XX",
"confidence":"High|Medium|Low","description":"<why it is vulnerable>",
"exploit":"<concise exploitation scenario>","remediation":"<concrete fix>"}}]}}

Source file `{path}`:
```
{code}
```
"""


def _extract_json(text):
    """Pull a JSON object out of a model response, tolerating code fences."""
    text = (text or "").strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1 or end < start:
        return None
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return None


def analyze_file(client, path, static_findings, lang):
    """Ask the LLM to review one file; return a list of enriched findings."""
    candidates = "\n".join(
        f"  - line {f['line']}: {f['vuln_type']} -- {f['code']}"
        for f in static_findings) or "  (none)"
    code = read_file_with_lines(path)
    user = _USER_TEMPLATE.format(lang=lang, candidates=candidates,
                                 path=path, code=code)
    raw = client.complete(SYSTEM_PROMPT, user)
    data = _extract_json(raw)
    if not data or "findings" not in data:
        return []
    out = []
    for f in data["findings"]:
        if not isinstance(f, dict):
            continue
        f.setdefault("severity", "Info")
        f.setdefault("confidence", "Medium")
        f["source"] = "llm"
        out.append(f)
    return out
