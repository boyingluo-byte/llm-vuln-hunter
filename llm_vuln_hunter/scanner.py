"""Static pre-scan: walk a target path and match rules against source lines."""
import os

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist",
             "build", ".idea", ".vscode", "vendor", "site-packages", ".tox"}

DEFAULT_EXTS = {".py", ".php", ".js", ".ts", ".java", ".go", ".rb", ".c",
                ".cpp", ".cs", ".html", ".yml", ".yaml", ".env", ".ini",
                ".conf", ".sh", ".json"}

MAX_FILE_BYTES = 400_000


def _iter_files(path, exts):
    if os.path.isfile(path):
        yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            ext = os.path.splitext(name)[1].lower()
            if ext in exts:
                yield os.path.join(root, name)


def _rule_applies(rule, ext):
    langs = rule["langs"]
    return "*" in langs or ext in langs


def scan_path(path, rules, exts=None):
    """Return {filepath: [finding, ...]} for all static candidates."""
    exts = exts or DEFAULT_EXTS
    results = {}
    for fp in _iter_files(path, exts):
        try:
            if os.path.getsize(fp) > MAX_FILE_BYTES:
                continue
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            continue
        ext = os.path.splitext(fp)[1].lower()
        file_findings = []
        for i, line in enumerate(lines, start=1):
            if len(line) > 2000:
                continue
            for rule in rules:
                if not _rule_applies(rule, ext):
                    continue
                if rule["regex"].search(line):
                    file_findings.append({
                        "line": i,
                        "rule_id": rule["id"],
                        "vuln_type": rule["name"],
                        "severity": rule["severity"],
                        "cwe": rule["cwe"],
                        "confidence": rule["confidence"],
                        "code": line.strip()[:200],
                        "remediation": rule["advice"],
                        "source": "static",
                    })
        if file_findings:
            results[fp] = file_findings
    return results


def read_file_with_lines(fp, max_lines=400):
    """Return file content with line-number gutters, for LLM context."""
    try:
        with open(fp, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return ""
    out = []
    for i, line in enumerate(lines[:max_lines], start=1):
        out.append(f"{i:4d}| {line.rstrip()}")
    return "\n".join(out)
