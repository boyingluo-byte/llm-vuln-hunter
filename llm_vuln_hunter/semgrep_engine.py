"""Semgrep integration: use a real SAST engine for candidate detection.

Semgrep brings AST-based matching plus intra-file taint (dataflow) rules and
thousands of community rules -- a large step up from line-based regex. We run
it whichever way is available on the host:

  1. a native `semgrep` binary on PATH, else
  2. the official Docker image `semgrep/semgrep` (recommended on Windows,
     where native Semgrep is unreliable), else
  3. fall back to the built-in regex scanner (see scanner.py).

Findings are normalised to the same dict shape the rest of the tool uses.
"""
import json
import os
import shutil
import subprocess

DEFAULT_CONFIGS = ["p/security-audit", "p/owasp-top-ten", "p/secrets"]
DOCKER_IMAGE = "semgrep/semgrep"

_SEV = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}


def semgrep_available():
    return shutil.which("semgrep") is not None


def docker_available():
    return shutil.which("docker") is not None


def _first(x):
    if isinstance(x, list):
        return x[0] if x else ""
    return x or ""


def _parse(data, map_path):
    """Normalise Semgrep JSON into {host_path: [finding, ...]}."""
    out = {}
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cwe = meta.get("cwe")
        cwe = ", ".join(cwe) if isinstance(cwe, list) else (cwe or "")
        owasp = meta.get("owasp")
        owasp = ", ".join(owasp) if isinstance(owasp, list) else owasp
        path = map_path(r.get("path", ""))
        out.setdefault(path, []).append({
            "line": r.get("start", {}).get("line", 0),
            "end_line": r.get("end", {}).get("line", 0),
            "rule_id": r.get("check_id", ""),
            "vuln_type": owasp or meta.get("category") or r.get("check_id", ""),
            "severity": _SEV.get((extra.get("severity") or "").upper(), "Medium"),
            "cwe": cwe,
            "confidence": (meta.get("confidence") or "Medium").title(),
            "code": (extra.get("lines", "") or "").strip()[:300],
            "message": extra.get("message", ""),
            "remediation": _first(meta.get("references")),
            "source": "semgrep",
        })
    return out


def _run(cmd, timeout):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if not (proc.stdout or "").strip():
        raise RuntimeError(f"semgrep produced no output. stderr: {proc.stderr[:400]}")
    return json.loads(proc.stdout)


def scan(target, configs=None, prefer="auto", timeout=1800):
    """Return (findings_by_file, mode) or (None, None) if no engine available."""
    configs = configs or DEFAULT_CONFIGS
    cfg_args = []
    for c in configs:
        cfg_args += ["--config", c]

    if prefer in ("auto", "native") and semgrep_available():
        cmd = ["semgrep", "--json", "--quiet"] + cfg_args + [target]
        data = _run(cmd, timeout)
        cwd = os.getcwd()
        return _parse(data, lambda p: p if os.path.isabs(p) else os.path.join(cwd, p)), "native"

    if prefer in ("auto", "docker") and docker_available():
        tgt = os.path.abspath(target)
        if os.path.isfile(tgt):
            mount, scan_path, base = os.path.dirname(tgt), "/src/" + os.path.basename(tgt), os.path.dirname(tgt)
        else:
            mount, scan_path, base = tgt, "/src", tgt
        cmd = ["docker", "run", "--rm", "-v", f"{mount}:/src", DOCKER_IMAGE,
               "semgrep", "--json", "--quiet"] + cfg_args + [scan_path]
        data = _run(cmd, timeout)

        def mp(p):
            rel = p[len("/src"):].lstrip("/") if p.startswith("/src") else p
            return os.path.join(base, rel.replace("/", os.sep))
        return _parse(data, mp), "docker"

    return None, None
