"""Incremental scanning: restrict findings to lines changed in git.

Real teams run scanners on the diff of a commit / pull request, not the whole
repo -- that keeps noise low and fits pre-commit and CI. We parse
`git diff -U0` to learn which line numbers were added per file.
"""
import os
import re
import subprocess

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _repo_root(repo):
    try:
        out = subprocess.run(["git", "-C", repo, "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=30)
        if out.stdout.strip():
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return os.path.abspath(repo)


def changed_line_ranges(base=None, repo="."):
    """Return {abs_path: set(changed_line_numbers)} from a git diff.

    base=None  -> working-tree changes vs HEAD.
    base="ref" -> diff between <ref> and the working tree.
    """
    cmd = ["git", "-C", repo, "diff", "-U0", "--no-color"]
    if base:
        cmd.append(base)
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return {}
    ranges = {}
    cur = None
    root = _repo_root(repo)
    for line in out.stdout.splitlines():
        if line.startswith("+++ "):
            p = line[4:].strip()
            if p == "/dev/null":
                cur = None
            else:
                p = p[2:] if p.startswith("b/") else p
                cur = os.path.normpath(os.path.join(root, p))
                ranges.setdefault(cur, set())
        elif line.startswith("@@") and cur:
            m = _HUNK.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) else 1
                for ln in range(start, start + max(count, 1)):
                    ranges[cur].add(ln)
    return ranges


def filter_to_diff(findings_by_file, ranges):
    """Keep only findings whose line span intersects a changed range."""
    if not ranges:
        return {}
    norm = {os.path.normcase(os.path.normpath(k)): v for k, v in ranges.items()}
    out = {}
    for fp, fs in findings_by_file.items():
        changed = norm.get(os.path.normcase(os.path.normpath(fp)))
        if not changed:
            continue
        kept = []
        for f in fs:
            start = f.get("line", 0)
            end = f.get("end_line", start) or start
            if any(ln in changed for ln in range(start, end + 1)):
                kept.append(f)
        if kept:
            out[fp] = kept
    return out
