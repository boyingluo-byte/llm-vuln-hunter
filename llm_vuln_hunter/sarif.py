"""Export findings to SARIF 2.1.0 for GitHub Code Scanning / IDE viewers."""
import json

from . import __version__

_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning",
          "Low": "note", "Info": "note"}
_SCORE = {"Critical": "9.5", "High": "8.0", "Medium": "5.5",
          "Low": "3.0", "Info": "1.0"}


def _uri(path):
    return path.replace("\\", "/")


def build_sarif(findings_by_file, meta):
    rules = {}
    results = []
    for fp, fs in findings_by_file.items():
        for f in fs:
            rid = f.get("rule_id") or f.get("vuln_type") or "finding"
            if rid not in rules:
                rules[rid] = {
                    "id": rid,
                    "name": (f.get("vuln_type") or rid)[:120],
                    "shortDescription": {"text": (f.get("vuln_type") or rid)[:200]},
                    "properties": {"cwe": f.get("cwe", ""),
                                   "security-severity": _SCORE.get(f.get("severity"), "5.0")},
                }
            line = max(int(f.get("line", 1) or 1), 1)
            text = f.get("description") or f.get("message") or f.get("vuln_type") or rid
            if f.get("verdict"):
                text = f"[{f['verdict']}] {text}"
            results.append({
                "ruleId": rid,
                "level": _LEVEL.get(f.get("severity", "Info"), "note"),
                "message": {"text": text},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _uri(fp)},
                    "region": {"startLine": line}}}],
                "properties": {"severity": f.get("severity"),
                               "confidence": f.get("confidence"),
                               "source": f.get("source")},
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "LLM Vuln Hunter",
                "version": __version__,
                "informationUri": "https://github.com/",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)
