"""Vulnerability detection rules for the static pre-scan stage.

Each rule is a lightweight, language-aware regex that flags a *candidate*
sink. Candidates are then (optionally) confirmed and explained by the LLM
analyzer, which is what cuts down false positives — the regex layer is
intentionally broad and cheap, the LLM layer is the judgement.

severity : Critical / High / Medium / Low / Info
langs    : file extensions the rule applies to, or "*" for any language
"""
import re

_RAW_RULES = [
    # --- Command / code execution -------------------------------------
    dict(id="py-os-system", name="OS command execution (os.system)",
         severity="High", cwe="CWE-78", langs=[".py"], confidence="Medium",
         pattern=r"\bos\.system\s*\(",
         advice="Avoid the shell; use subprocess with an args list and shell=False."),
    dict(id="py-subprocess-shell", name="Subprocess with shell=True",
         severity="High", cwe="CWE-78", langs=[".py"], confidence="Medium",
         pattern=r"\bsubprocess\.(?:call|run|Popen|check_output|check_call)\s*\([^\n]*shell\s*=\s*True",
         advice="Pass arguments as a list and keep shell=False."),
    dict(id="py-eval-exec", name="Dynamic code execution (eval/exec)",
         severity="High", cwe="CWE-95", langs=[".py"], confidence="Medium",
         pattern=r"\b(?:eval|exec)\s*\(",
         advice="Never eval/exec untrusted input; use ast.literal_eval or a real parser."),
    dict(id="php-cmd", name="OS command execution",
         severity="High", cwe="CWE-78", langs=[".php"], confidence="Medium",
         pattern=r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(",
         advice="Use escapeshellarg()/escapeshellcmd(), or avoid shelling out."),
    dict(id="js-child-exec", name="child_process exec",
         severity="High", cwe="CWE-78", langs=[".js", ".ts"], confidence="Medium",
         pattern=r"child_process\.(?:exec|execSync)\s*\(",
         advice="Use execFile/spawn with an args array instead of exec."),
    dict(id="java-runtime-exec", name="Runtime.exec",
         severity="High", cwe="CWE-78", langs=[".java"], confidence="Medium",
         pattern=r"Runtime\.getRuntime\(\)\.exec\s*\(",
         advice="Do not pass user input to Runtime.exec; validate strictly."),
    # --- SQL injection -------------------------------------------------
    dict(id="py-sql-build", name="SQL built with f-string / % / .format",
         severity="High", cwe="CWE-89", langs=[".py"], confidence="Medium",
         pattern=r"(?i)(?:execute|executemany)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\+|\.format))",
         advice="Use parameterized queries (placeholders); never build SQL by string ops."),
    dict(id="php-sql-var", name="SQL query with interpolated variable",
         severity="High", cwe="CWE-89", langs=[".php"], confidence="Low",
         pattern=r"(?i)(?:mysqli_query|->query|->exec)\s*\([^\n]*\$",
         advice="Use prepared statements (PDO / mysqli bind_param)."),
    dict(id="generic-sql-concat", name="SQL keyword with concatenation",
         severity="Medium", cwe="CWE-89", langs=["*"], confidence="Low",
         pattern=r"(?i)\b(?:select|insert\s+into|update|delete\s+from)\b[^\n]{0,120}(?:\+\s*\w+|\$\w+|\.format\(|f[\"'])",
         advice="Parameterize the query."),
    # --- Path traversal / file access ---------------------------------
    dict(id="php-file-var", name="File access with user-controlled variable",
         severity="High", cwe="CWE-22", langs=[".php"], confidence="Low",
         pattern=r"\b(?:include|require|include_once|require_once|file_get_contents|fopen|readfile)\s*\([^\n]*\$",
         advice="Whitelist paths; never build file paths from user input."),
    dict(id="py-open-input", name="File open with user input",
         severity="Medium", cwe="CWE-22", langs=[".py"], confidence="Low",
         pattern=r"\bopen\s*\([^\n]*(?:request|input\(|argv|params|\.args|\.form|\.GET|\.POST)",
         advice="Canonicalize and validate paths against an allowlist."),
    # --- SSRF ----------------------------------------------------------
    dict(id="py-ssrf", name="Outbound request (possible SSRF)",
         severity="Medium", cwe="CWE-918", langs=[".py"], confidence="Low",
         pattern=r"\b(?:requests\.(?:get|post|put|delete|head)|urllib\.request\.urlopen|httpx\.(?:get|post))\s*\(",
         advice="Allowlist target hosts; block internal ranges and cloud metadata IPs."),
    dict(id="php-ssrf", name="curl / remote fetch (possible SSRF)",
         severity="Medium", cwe="CWE-918", langs=[".php"], confidence="Low",
         pattern=r"\bcurl_exec\s*\(|file_get_contents\s*\(\s*\$",
         advice="Allowlist destinations; block internal addresses."),
    # --- Insecure deserialization -------------------------------------
    dict(id="py-pickle", name="Insecure deserialization (pickle/marshal)",
         severity="High", cwe="CWE-502", langs=[".py"], confidence="Medium",
         pattern=r"\b(?:pickle|cPickle|marshal)\.loads?\s*\(",
         advice="Never unpickle untrusted data; use JSON or signed payloads."),
    dict(id="py-yaml", name="yaml.load without SafeLoader",
         severity="High", cwe="CWE-502", langs=[".py"], confidence="Medium",
         pattern=r"\byaml\.load\s*\((?![^\n]*Safe)",
         advice="Use yaml.safe_load()."),
    dict(id="php-unserialize", name="unserialize() on user data",
         severity="High", cwe="CWE-502", langs=[".php"], confidence="Low",
         pattern=r"\bunserialize\s*\(",
         advice="Avoid unserialize on user input; use json_decode."),
    # --- Weak crypto / randomness (ties into crypto background) --------
    dict(id="weak-hash", name="Weak hash (MD5/SHA1)",
         severity="Low", cwe="CWE-327", langs=["*"], confidence="Medium",
         pattern=r"(?i)hashlib\.(?:md5|sha1)\s*\(|\b(?:md5|sha1)\s*\(",
         advice="Use SHA-256+/bcrypt/argon2 as appropriate for the purpose."),
    dict(id="weak-cipher", name="Weak cipher / mode (DES/RC4/ECB)",
         severity="Medium", cwe="CWE-327", langs=["*"], confidence="Low",
         pattern=r"(?i)\b(?:DES|RC4|ECB)\b",
         advice="Use AES-GCM or another authenticated encryption mode."),
    dict(id="insecure-random", name="Insecure randomness for security use",
         severity="Low", cwe="CWE-330", langs=[".py"], confidence="Low",
         pattern=r"\brandom\.(?:random|randint|choice|randrange)\s*\(",
         advice="Use the secrets module for tokens/keys/nonces."),
    # --- Secrets & misconfiguration -----------------------------------
    dict(id="hardcoded-secret", name="Hardcoded credential / secret",
         severity="High", cwe="CWE-798", langs=["*"], confidence="Medium",
         pattern=r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token)\s*[:=]\s*[\"'][^\"']{4,}[\"']",
         advice="Load secrets from env / a secret manager; never commit them."),
    dict(id="private-key", name="Embedded private key",
         severity="Critical", cwe="CWE-798", langs=["*"], confidence="High",
         pattern=r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
         advice="Remove the key from source and rotate it immediately."),
    dict(id="tls-verify-off", name="TLS verification disabled",
         severity="Medium", cwe="CWE-295", langs=["*"], confidence="Medium",
         pattern=r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|false)",
         advice="Never disable certificate verification in production."),
    dict(id="debug-on", name="Debug mode enabled",
         severity="Low", cwe="CWE-489", langs=["*"], confidence="Low",
         pattern=r"(?i)\bdebug\s*=\s*True",
         advice="Disable debug in production builds."),
    # --- XSS (light heuristics) ---------------------------------------
    dict(id="php-xss", name="Reflected output of user input (XSS)",
         severity="Medium", cwe="CWE-79", langs=[".php"], confidence="Low",
         pattern=r"\becho\s+\$_(?:GET|POST|REQUEST)",
         advice="HTML-encode output with htmlspecialchars()."),
    dict(id="js-xss", name="DOM sink (innerHTML / document.write)",
         severity="Medium", cwe="CWE-79", langs=[".js", ".ts"], confidence="Low",
         pattern=r"\.innerHTML\s*=|document\.write\s*\(",
         advice="Use textContent or a sanitizer such as DOMPurify."),
]


def get_rules():
    """Compile every rule's regex once and return the rule list."""
    compiled = []
    for r in _RAW_RULES:
        r = dict(r)
        r["regex"] = re.compile(r["pattern"])
        compiled.append(r)
    return compiled
