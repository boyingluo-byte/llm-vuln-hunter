"""Source-aware dependency vulnerability matching.

The scanner never asks an upstream feed for "the latest CVEs" and attaches
them blindly. It first builds an inventory from project manifests/lockfiles,
requires an exact version, looks for source-use evidence, and only then asks
OSV for vulnerabilities affecting that package version.
"""
import json
import os
import re
import tomllib
import xml.etree.ElementTree as ET

from . import intel
from .scanner import DEFAULT_EXTS, MAX_FILE_BYTES, SKIP_DIRS


_EXACT_VERSION = re.compile(
    r"^(?:==|=)?v?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?$")
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9_@./+-]+$")
_MANIFEST_NAMES = {
    "pyproject.toml", "package.json", "package-lock.json",
    "npm-shrinkwrap.json", "go.mod", "cargo.lock", "gemfile.lock",
    "composer.lock", "pom.xml",
}


def _exact_version(value):
    if value is None:
        return None
    text = str(value).strip()
    if _EXACT_VERSION.match(text):
        return text.lstrip("=").strip()
    return None


def _dep(name, ecosystem, version, manifest, line, raw, direct=True, **extra):
    return {
        "name": str(name).strip(),
        "ecosystem": ecosystem,
        "version": _exact_version(version),
        "manifest": os.path.abspath(manifest),
        "line": line,
        "raw": raw.strip()[:300],
        "direct": bool(direct),
        "manifests": [os.path.abspath(manifest)],
        "lines": [line],
        **extra,
    }


def _line_for(path, needle):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for number, line in enumerate(handle, 1):
                if needle in line:
                    return number
    except OSError:
        pass
    return 1


def _python_requirement(value):
    text = value.split(";", 1)[0].strip()
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)$", text)
    if not match:
        return None, None
    return match.group(1), _exact_version(match.group(2))


def _parse_requirements(path):
    dependencies = []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = list(handle)
    except OSError:
        return dependencies
    for line_number, line in enumerate(lines, 1):
        raw = line.strip()
        if not raw or raw.startswith("#") or raw.startswith(("-", "--")):
            continue
        name, version = _python_requirement(raw)
        if name:
            dependencies.append(_dep(name, "PyPI", version, path, line_number, raw))
    return dependencies


def _parse_pyproject(path):
    dependencies = []
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return dependencies

    project = data.get("project") or {}
    values = list(project.get("dependencies") or [])
    for optional in (project.get("optional-dependencies") or {}).values():
        values.extend(optional or [])
    poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    for name, spec in poetry.items():
        if str(name).lower() != "python":
            if isinstance(spec, dict):
                spec = spec.get("version")
            dependencies.append(_dep(
                name, "PyPI", _exact_version(spec), path,
                _line_for(path, str(name)), f"{name} = {spec}",
            ))
    for value in values:
        name, version = _python_requirement(str(value))
        if name:
            dependencies.append(_dep(
                name, "PyPI", version, path, _line_for(path, name), str(value)))
    return dependencies


def _parse_package_json(path):
    dependencies = []
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return dependencies
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            dependencies.append(_dep(
                name, "npm", _exact_version(spec), path, _line_for(path, name),
                f"{name}: {spec}"))
    return dependencies


def _parse_package_lock(path):
    dependencies = []
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return dependencies
    packages = data.get("packages") or {}
    for key, item in packages.items():
        if not key or not isinstance(item, dict) or not item.get("version"):
            continue
        marker = "node_modules/"
        if marker not in key:
            continue
        name = key.rsplit(marker, 1)[-1]
        if not _PACKAGE_NAME.match(name):
            continue
        dependencies.append(_dep(
            name, "npm", item.get("version"), path, _line_for(path, f'"{name}"'),
            f"{name}@{item.get('version')}", direct=False))
    return dependencies


def _parse_go_mod(path):
    dependencies = []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = list(handle)
    except OSError:
        return dependencies
    in_block = False
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if text.startswith("require ("):
            in_block = True
            continue
        if in_block and text == ")":
            in_block = False
            continue
        if text.startswith("require ") and not text.startswith("require ("):
            text = text[len("require "):].strip()
        elif not in_block:
            continue
        match = re.match(r"^(\S+)\s+(v\d[^\s]+)", text)
        if match:
            dependencies.append(_dep(
                match.group(1), "Go", match.group(2), path, number, text,
                direct="// indirect" not in text))
    return dependencies


def _parse_cargo_lock(path):
    dependencies = []
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return dependencies
    for item in data.get("package") or []:
        if not isinstance(item, dict) or not item.get("name") or not item.get("version"):
            continue
        dependencies.append(_dep(
            item["name"], "crates.io", item["version"], path,
            _line_for(path, f'name = "{item["name"]}"'),
            f'{item["name"]} {item["version"]}',
            direct=False))
    return dependencies


def _parse_gemfile_lock(path):
    dependencies = []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = list(handle)
    except OSError:
        return dependencies
    for number, line in enumerate(lines, 1):
        match = re.match(r"^\s{4}([A-Za-z0-9_.-]+)\s+\(([^)]+)\)", line)
        if match:
            dependencies.append(_dep(
                match.group(1), "RubyGems", match.group(2), path, number, line,
                direct=False))
    return dependencies


def _parse_composer_lock(path):
    dependencies = []
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return dependencies
    for section in ("packages", "packages-dev"):
        for item in data.get(section) or []:
            if not isinstance(item, dict) or not item.get("name") or not item.get("version"):
                continue
            dependencies.append(_dep(
                item["name"], "Packagist", item["version"], path,
                _line_for(path, f'"name": "{item["name"]}"'),
                f'{item["name"]} {item["version"]}', direct=False))
    return dependencies


def _parse_pom(path):
    dependencies = []
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return dependencies
    for item in root.iter():
        if item.tag.rsplit("}", 1)[-1] != "dependency":
            continue
        values = {}
        for child in item:
            values[child.tag.rsplit("}", 1)[-1]] = (child.text or "").strip()
        name = f"{values.get('groupId', '')}:{values.get('artifactId', '')}".strip(":")
        version = values.get("version", "")
        if name and version and "${" not in version:
            dependencies.append(_dep(
                name, "Maven", version, path, _line_for(path, name.split(":")[-1]),
                f"{name}:{version}", group_id=values.get("groupId", "")))
    return dependencies


def _parse_manifest(path):
    name = os.path.basename(path).lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements(path)
    if name == "pyproject.toml":
        return _parse_pyproject(path)
    if name == "package.json":
        return _parse_package_json(path)
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        return _parse_package_lock(path)
    if name == "go.mod":
        return _parse_go_mod(path)
    if name == "cargo.lock":
        return _parse_cargo_lock(path)
    if name == "gemfile.lock":
        return _parse_gemfile_lock(path)
    if name == "composer.lock":
        return _parse_composer_lock(path)
    if name == "pom.xml":
        return _parse_pom(path)
    return []


def _iter_project_files(target):
    if os.path.isfile(target):
        yield os.path.abspath(target)
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = [item for item in dirs if item not in SKIP_DIRS]
        for name in files:
            yield os.path.join(root, name)


def _collect_dependencies(target):
    dependencies = []
    manifests = []
    for path in _iter_project_files(target):
        base = os.path.basename(path).lower()
        if not (base in _MANIFEST_NAMES
                or (base.startswith("requirements") and base.endswith(".txt"))):
            continue
        manifests.append(path)
        dependencies.extend(_parse_manifest(path))

    merged = {}
    for dependency in dependencies:
        key = (dependency["ecosystem"], dependency["name"].lower(),
               dependency.get("version") or "")
        if key not in merged:
            dependency["usage_files"] = []
            merged[key] = dependency
            continue
        current = merged[key]
        current["direct"] = current["direct"] or dependency["direct"]
        current["manifests"].extend(
            item for item in dependency["manifests"]
            if item not in current["manifests"])
        current["lines"].extend(dependency["lines"])
        if not current.get("group_id") and dependency.get("group_id"):
            current["group_id"] = dependency["group_id"]
    return list(merged.values()), manifests


def _usage_patterns(dependency):
    name = dependency["name"]
    ecosystem = dependency["ecosystem"]
    escaped = re.escape(name)
    if ecosystem == "PyPI":
        module = re.escape(name.replace("-", "_").split("[", 1)[0])
        return [re.compile(rf"(?m)^\s*(?:from|import)\s+{module}(?:\b|[.])")]
    if ecosystem == "npm":
        return [re.compile(
            rf"""(?:from|require\s*\(|import\s*\()\s*['"]{escaped}(?:[/]['"]|['"])""")]
    if ecosystem == "Go":
        return [re.compile(rf"""["']{escaped}(?:/|["'])""")]
    if ecosystem == "Maven":
        group = re.escape(dependency.get("group_id") or name.split(":", 1)[0])
        return [re.compile(rf"\b{group}\.")]
    if ecosystem == "RubyGems":
        return [re.compile(rf"""require\s+['"]{escaped}""")]
    if ecosystem == "crates.io":
        crate = re.escape(name.replace("-", "_"))
        return [re.compile(rf"\b(?:use|extern\s+crate)\s+{crate}\b")]
    if ecosystem == "Packagist":
        vendor = re.escape(name.split("/", 1)[0])
        return [re.compile(rf"\b{vendor}\\")]
    return []


def _find_source_usage(target, dependencies):
    source_files = []
    if os.path.isfile(target):
        candidates = [os.path.abspath(target)]
    else:
        candidates = list(_iter_project_files(target))
    manifest_paths = {manifest["manifest"] for manifest in dependencies}
    contents = {}
    for path in candidates:
        if path in manifest_paths or os.path.splitext(path)[1].lower() not in DEFAULT_EXTS:
            continue
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, encoding="utf-8", errors="replace") as handle:
                contents[path] = handle.read()
                source_files.append(path)
        except OSError:
            continue

    for dependency in dependencies:
        patterns = _usage_patterns(dependency)
        for path, content in contents.items():
            if any(pattern.search(content) for pattern in patterns):
                dependency["usage_files"].append(path)
    return source_files


def _severity(record, kev_item):
    if kev_item:
        return "High"
    value = str(record.get("severity") or "").title()
    return value if value in {"Critical", "High", "Medium", "Low", "Info"} else "Medium"


def _fixed_text(record):
    fixed = record.get("fixed_versions") or []
    if fixed:
        return "、".join(str(item) for item in fixed[:5])
    return ""


def _build_finding(dependency, record, kev_item):
    aliases = [item for item in record.get("aliases") or [] if item.startswith("CVE-")]
    identifier = aliases[0] if aliases else record.get("id", "OSV-UNKNOWN")
    fixed = _fixed_text(record)
    usage_files = [
        os.path.relpath(path, os.path.dirname(dependency["manifest"]))
        for path in dependency.get("usage_files", [])
    ]
    usage_text = "源码使用证据：" + "、".join(usage_files[:8]) if usage_files else "源码中未找到直接 import/use，证据来自依赖声明"
    description = (
        f"项目在 `{os.path.basename(dependency['manifest'])}` 中使用 "
        f"`{dependency['name']} {dependency['version']}`。"
        f"在线 OSV 版本查询返回 {identifier}："
        f"{record.get('summary') or record.get('description') or '存在受影响记录'}。"
    )
    remediation = (
        f"将 `{dependency['name']}` 升级到 {fixed}。"
        if fixed else
        f"查看 {identifier} 的上游修复版本并升级 `{dependency['name']}`，随后重新运行审计。"
    )
    exploit = ""
    if kev_item:
        exploit = (
            f"CISA KEV 标记为已知在野利用（加入日期：{kev_item.get('dateAdded', '未知')}）。"
            f"处置建议：{kev_item.get('requiredAction', '尽快修复并排查影响范围')}"
        )
    return {
        "line": min(dependency.get("lines") or [1]),
        "rule_id": f"dependency-{identifier}",
        "vuln_type": f"依赖组件漏洞：{dependency['name']}",
        "severity": _severity(record, kev_item),
        "cwe": (record.get("cwe") or [""])[0],
        "confidence": "High" if dependency.get("usage_files") else "Medium",
        "code": dependency.get("raw", ""),
        "description": description,
        "exploit": exploit,
        "remediation": remediation,
        "source": "dependency-intel",
        "evidence": usage_text,
        "dependency": dependency["name"],
        "ecosystem": dependency["ecosystem"],
        "installed_version": dependency["version"],
        "manifest": dependency["manifest"],
        "usage_files": dependency.get("usage_files", []),
        "intel_id": identifier,
        "intel_source": record.get("source", "OSV"),
        "published": record.get("published", ""),
        "last_modified": record.get("last_modified", ""),
        "affected_versions": record.get("affected_versions", []),
        "fixed_versions": record.get("fixed_versions", []),
        "references": record.get("references", []),
        "known_exploited": bool(kev_item),
    }


def scan_target(target, timeout=20, include_unused=False, include_kev=True, log=print):
    """Match online vulnerability records to dependencies used by a target."""
    dependencies, manifests = _collect_dependencies(target)
    _find_source_usage(target, dependencies)
    findings = {}
    errors = []
    queried = 0
    matched = 0
    unresolved = 0
    skipped_unobserved = 0
    osv_records = []

    for dependency in dependencies:
        if not dependency.get("version"):
            unresolved += 1
            continue
        if (not dependency.get("direct")
                and not dependency.get("usage_files")
                and not include_unused):
            skipped_unobserved += 1
            continue
        queried += 1
        try:
            records = intel.query_osv(
                dependency["name"], dependency["ecosystem"],
                version=dependency["version"], timeout=timeout)
        except intel.IntelError as exc:
            errors.append({
                "dependency": dependency["name"],
                "version": dependency["version"],
                "error": str(exc),
            })
            continue
        for record in records:
            osv_records.append((dependency, record))

    kev_index = {}
    if include_kev and osv_records:
        try:
            kev_index = intel.fetch_kev_index(timeout=timeout)
        except intel.IntelError as exc:
            errors.append({"source": "CISA KEV", "error": str(exc)})

    for dependency, record in osv_records:
        aliases = [item for item in record.get("aliases") or [] if item.startswith("CVE-")]
        kev_item = next((kev_index.get(item) for item in aliases if kev_index.get(item)), None)
        finding = _build_finding(dependency, record, kev_item)
        findings.setdefault(dependency["manifest"], []).append(finding)
        matched += 1

    if queried:
        log(f"    ... 在线依赖情报查询 {queried} 个精确版本，命中 {matched} 条")
    return findings, {
        "dependency_manifests": len(manifests),
        "dependency_packages": len(dependencies),
        "dependency_queried": queried,
        "dependency_unresolved_versions": unresolved,
        "dependency_skipped_unobserved": skipped_unobserved,
        "dependency_vulnerabilities": matched,
        "dependency_errors": errors,
    }
