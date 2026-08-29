# LLM Vuln Hunter - 代码安全审计报告

- 扫描目标：`D:\OneDrive\Desktop\llm-vuln-hunter\samples`
- 扫描时间：2026-08-26 15:49:17
- 命中文件数：2
- 分析引擎：静态规则
- 发现问题：**16** 处

## 概览

| 严重级别 | 数量 |
| --- | --- |
| High | 9 |
| Medium | 4 |
| Low | 3 |

## 详细结果

### `samples\vulnerable.php`

#### [High] SQL query with interpolated variable (line 9, CWE-89)

```
$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
```
- **修复建议**：Use prepared statements (PDO / mysqli bind_param).
- 来源：static ｜ 置信度：Low

#### [High] OS command execution (line 13, CWE-78)

```
system("ping -c 1 " . $host);
```
- **修复建议**：Use escapeshellarg()/escapeshellcmd(), or avoid shelling out.
- 来源：static ｜ 置信度：Medium

#### [High] File access with user-controlled variable (line 19, CWE-22)

```
include($_GET['page'] . ".php");
```
- **修复建议**：Whitelist paths; never build file paths from user input.
- 来源：static ｜ 置信度：Low

#### [High] unserialize() on user data (line 22, CWE-502)

```
$obj = unserialize($_COOKIE['data']);
```
- **修复建议**：Avoid unserialize on user input; use json_decode.
- 来源：static ｜ 置信度：Low

#### [Medium] SQL keyword with concatenation (line 9, CWE-89)

```
$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
```
- **修复建议**：Parameterize the query.
- 来源：static ｜ 置信度：Low

#### [Medium] Reflected output of user input (XSS) (line 16, CWE-79)

```
echo $_GET['name'];
```
- **修复建议**：HTML-encode output with htmlspecialchars().
- 来源：static ｜ 置信度：Low

### `samples\vulnerable_app.py`

#### [High] Hardcoded credential / secret (line 18, CWE-798)

```
DB_PASSWORD = "P@ssw0rd123!"        # CWE-798: hardcoded credential
```
- **修复建议**：Load secrets from env / a secret manager; never commit them.
- 来源：static ｜ 置信度：Medium

#### [High] OS command execution (os.system) (line 26, CWE-78)

```
return str(os.system("ping -c 1 " + host))
```
- **修复建议**：Avoid the shell; use subprocess with an args list and shell=False.
- 来源：static ｜ 置信度：Medium

#### [High] SQL built with f-string / % / .format (line 35, CWE-89)

```
cur.execute("SELECT * FROM users WHERE id = '%s'" % uid)
```
- **修复建议**：Use parameterized queries (placeholders); never build SQL by string ops.
- 来源：static ｜ 置信度：Medium

#### [High] Insecure deserialization (pickle/marshal) (line 59, CWE-502)

```
return str(pickle.loads(blob))
```
- **修复建议**：Never unpickle untrusted data; use JSON or signed payloads.
- 来源：static ｜ 置信度：Medium

#### [High] Subprocess with shell=True (line 66, CWE-78)

```
return subprocess.check_output(cmd, shell=True)
```
- **修复建议**：Pass arguments as a list and keep shell=False.
- 来源：static ｜ 置信度：Medium

#### [Medium] Outbound request (possible SSRF) (line 52, CWE-918)

```
return requests.get(url, verify=False).text
```
- **修复建议**：Allowlist target hosts; block internal ranges and cloud metadata IPs.
- 来源：static ｜ 置信度：Low

#### [Medium] TLS verification disabled (line 52, CWE-295)

```
return requests.get(url, verify=False).text
```
- **修复建议**：Never disable certificate verification in production.
- 来源：static ｜ 置信度：Medium

#### [Low] Insecure randomness for security use (line 71, CWE-330)

```
seed = random.randint(0, 9999)
```
- **修复建议**：Use the secrets module for tokens/keys/nonces.
- 来源：static ｜ 置信度：Low

#### [Low] Weak hash (MD5/SHA1) (line 72, CWE-327)

```
return hashlib.md5(f"{user}{seed}".encode()).hexdigest()
```
- **修复建议**：Use SHA-256+/bcrypt/argon2 as appropriate for the purpose.
- 来源：static ｜ 置信度：Medium

#### [Low] Debug mode enabled (line 76, CWE-489)

```
app.run(debug=True)
```
- **修复建议**：Disable debug in production builds.
- 来源：static ｜ 置信度：Low

---
_由 LLM Vuln Hunter 生成：静态特征预扫描 + 大模型研判。仅限授权 / 开源 / 自建目标使用。_