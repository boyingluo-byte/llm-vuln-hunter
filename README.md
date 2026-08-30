# LLM Vuln Hunter · 大模型代码挖洞工具

> **SAST 源码分析 + Web DAST 动态检查 + 浏览器执行 + 大模型研判**的应用安全分析工具。
> 先用 Semgrep 的 AST / 污点(taint)规则快速定位可疑「危险汇聚点」，再交给大模型
> 判断**攻击者可控输入是否真的能到达 sink**（可达性 / 可利用性），从而砍掉误报、
> 判定严重级别、给出利用场景与修复建议，最终产出审计报告（Markdown / JSON / SARIF）。

Python 侧只用标准库（`urllib` 直连大模型，无需任何 SDK）。Semgrep 通过本地二进制
或官方 Docker 镜像调用；两者都不可用时自动回退到内置正则引擎，保证**任何环境都能跑**。

---

## 为什么是「SAST 引擎 + 大模型」混合

- **纯规则/纯 SAST**：快、可复现，但误报高——它只看「有没有危险函数」，
  看不懂「这个危险函数的入参到底可不可控」。
- **纯大模型**：懂语义、能解释，但慢、贵，且容易漏掉大项目里的边角文件。
- **本工具**：Semgrep 负责「广撒网 + 语义匹配」找候选点，大模型负责**逐条研判可达性**——
  确认真漏洞、砍掉误报、补齐规则覆盖不到的逻辑。这一层正是纯模式匹配做不好的地方。

```
 目标代码 / Web 应用
   │
   ├─▶ SAST 引擎预扫描        semgrep_engine.py  (Semgrep 原生/Docker，回退 scanner.py 正则)
   ├─▶ 白盒依赖漏洞关联        dependency_intel.py (依赖版本 + 源码使用证据 + OSV/KEV)
   ├─▶ Web DAST 动态检查      dast.py            (同源爬取、响应头/Cookie、API/认证/反射)
   ├─▶ 浏览器动态检查         browser_dast.py    (可选 Playwright，DOM/JS 运行时信号)
   │        │  候选点 file:line
   ├─▶ [可选] git 变更过滤     gitdiff.py         (只看本次提交/PR 改动的行 → CI/pre-commit)
   │        │
   ├─▶ 大模型研判（可达性/误报） triage.py          (并发 + 磁盘缓存，逐条判 true/false positive)
   │        │
   └─▶ 报告                    report.py / sarif.py  (Markdown + JSON + SARIF 2.1.0)
```

## 覆盖的漏洞类型

命令注入 (CWE-78)、SQL 注入 (CWE-89)、路径穿越/LFI (CWE-22)、SSRF (CWE-918)、
不安全反序列化 (CWE-502)、弱哈希/弱加密/弱随机数 (CWE-327/330)、硬编码密钥
(CWE-798)、关闭 TLS 校验 (CWE-295)、Debug 开启 (CWE-489)、反射型 XSS (CWE-79) 等。
Semgrep 模式下额外获得 `p/security-audit`、`p/owasp-top-ten`、`p/secrets` 上千条社区规则，
覆盖 Python / PHP / JS·TS / Java / Go / Ruby / C# 等多种语言。

## 快速开始

```bash
# 1) 零配置演示：内置靶场样例 + 正则引擎，不调用大模型
python vulnhunter.py samples --engine regex --no-llm -o report.md

# 2) 用真正的 SAST 引擎（Semgrep）。已装原生 semgrep 直接用；否则用 Docker：
#    需要本机已安装并启动 Docker，会自动拉取 semgrep/semgrep 镜像
python vulnhunter.py samples --engine semgrep --no-llm -o report.md --sarif report.sarif

# 3) 接入大模型做 AI 研判（可达性/误报判定）。先配环境变量（见 .env.example）：
#    支持 DeepSeek / Kimi / 智谱 / 本地 Ollama 等 OpenAI 兼容接口，或 Anthropic
export LLM_PROVIDER=openai
export LLM_BASE_URL=https://api.deepseek.com
export LLM_API_KEY=sk-xxxx
export LLM_MODEL=deepseek-chat
python vulnhunter.py <目标路径> --json report.json --only-confirmed
```

也可以用模块方式运行：`python -m llm_vuln_hunter <目标路径>`。

### Web DAST 动态检查

仅对你有授权的、开源的或自己部署的 Web 应用使用。扫描器限制在初始
HTTP(S) 源站内，只发送有界 GET 请求；发现表单但不会提交，不进行爆破、
破坏性利用或跨站跳转。

```bash
# 同源爬取 + 安全响应头/Cookie/目录索引/版本泄露检查
python vulnhunter.py http://127.0.0.1:8000 --dast --confirm-authorized --no-reflection -o dast.md

# 增加无害 canary 反射检测，并输出 SARIF
python vulnhunter.py https://your-authorized-app.example \
  --dast --confirm-authorized --browser \
  --max-pages 40 --max-requests 100 --rate-limit 0.3 \
  --bearer-token YOUR_TOKEN \
  --json dast.json --sarif dast.sarif
```

DAST 结果可以继续交给大模型做证据复核；动态结果不会复用源码审计缓存，
避免服务端状态变化后误用旧结论。浏览器模式需要额外安装：

```bash
pip install -r requirements-browser.txt
playwright install chromium
```

#### 认证、POST 模板与审计日志

认证扫描支持手工提供 Cookie 或 Bearer Token。用户明确配置的 POST 模板
默认只做 dry-run，不发送请求；只有同时指定 `--execute-post` 才会执行，
并且仍受同源、请求上限和速率限制约束。模板中的 `{{canary}}` 和
`{{boundary}}` 会替换成无害测试值。

```bash
# 默认 dry-run：只登记模板，不发送 POST
python vulnhunter.py http://127.0.0.1:8000 \
  --dast --confirm-authorized \
  --post-template post-template.example.json

# 明确执行已配置的、可回滚的测试接口
python vulnhunter.py http://127.0.0.1:8000 \
  --dast --confirm-authorized --execute-post \
  --post-template post-template.example.json
```

每个请求会追加写入 JSONL 审计日志，默认是 `.vulnhunter_dast_audit.jsonl`，
日志只记录时间、方法、URL、状态和错误，不记录认证头或响应正文。

### CI / pre-commit：只扫本次改动

```bash
# 只研判相对 HEAD 的工作区改动（本地 pre-commit）
python vulnhunter.py . --diff --sarif report.sarif
# 只研判某个基线之后的改动（PR 场景，如 origin/main...HEAD）
python vulnhunter.py . --diff origin/main --sarif report.sarif
```

`--sarif` 产出的 `report.sarif` 可直接上传到 **GitHub Code Scanning**
（`github/codeql-action/upload-sarif`），漏洞会标注在 PR 的对应代码行上。

### 白盒依赖漏洞关联：不盲目匹配最新 CVE

白盒扫描默认会读取项目中的依赖清单和锁文件，只对能够确定**精确版本**
的依赖查询 OSV；结果还会关联源码中的 `import` / `require` / `use` 等使用证据。
因此不会把“最近发布的 CVE”直接当成当前项目漏洞。

支持的常见文件包括 `requirements*.txt`、`pyproject.toml`、`package.json`、
`package-lock.json`、`go.mod`、`Cargo.lock`、`Gemfile.lock`、`composer.lock`
和 `pom.xml`。默认直接依赖即使未找到 import 也会标记为“声明依赖、需人工确认”；
锁文件中的传递依赖没有源码使用证据时默认跳过。

```bash
# 白盒源码 + 精确依赖版本在线漏洞匹配
python vulnhunter.py <目标路径> --engine auto --no-llm \
  --json report.json --sarif report.sarif

# 更全面地查询锁文件中的传递依赖
python vulnhunter.py <目标路径> --include-unused-deps --no-llm

# 完全离线的源码扫描
python vulnhunter.py <目标路径> --no-intel --no-llm
```

OSV 查询使用包名、生态和版本作为条件；CISA KEV 只用于给已匹配的 CVE
增加“已知在野利用”标记，不参与无关 CVE 的盲目搜索。

### 在线漏洞情报：不落地 CVE 数据库

项目提供 `cvewatch.py` 作为独立情报入口。每次运行时通过 HTTPS 查询 NVD、
CISA KEV 或 OSV，结果只在内存中处理并输出到终端，不下载或维护本地 CVE 数据库。

```bash
# NVD：最近 30 天发布、匹配 Spring 的 CVE
python cvewatch.py latest --keyword spring --days 30 --limit 20

# CISA KEV：最近 90 天新增、匹配 nginx 的已知在野利用漏洞
python cvewatch.py kev --keyword nginx --days 90

# OSV：查询指定依赖版本
python cvewatch.py osv --ecosystem PyPI --package flask --version 2.2.0

# 机器可读输出
python cvewatch.py --format json latest --keyword spring
```

NVD 未配置 API Key 时仍可查询，但会受到上游匿名访问频率限制；设置
`NVD_API_KEY` 可以提高 NVD 接口配额。在线情报用于辅助研判，代码扫描本身仍可
在无网络环境下使用内置规则或 Semgrep。

### 常用参数

| 参数 | 说明 |
| --- | --- |
| `target` | 要扫描的文件或目录 |
| `--engine` | `auto`（默认，优先 Semgrep 回退正则）\| `semgrep` \| `regex` |
| `--config` | 追加 Semgrep 规则集，可重复（默认 `p/security-audit` 等三套） |
| `--diff [base]` | 仅扫 git 变更行；`--diff` 比对工作区↔HEAD，`--diff <ref>` 比对某基线 |
| `-o, --out` | Markdown 报告路径（默认 `vuln_report.md`） |
| `--json` / `--sarif` | 额外输出 JSON / SARIF 2.1.0 |
| `--only-confirmed` | 只保留大模型确认为真实风险 (`true_positive`) 的问题 |
| `--workers` | 大模型研判并发数（默认 4） |
| `--no-llm` | 只跑静态扫描，不调用大模型 |
| `--provider` / `--model` | 覆盖 `LLM_PROVIDER` / `LLM_MODEL` |
| `--no-intel` | 白盒扫描不查询在线依赖漏洞情报 |
| `--include-unused-deps` | 查询没有找到源码使用证据的传递依赖 |
| `--intel-timeout` | 在线依赖情报请求超时秒数 |
| `--no-kev` | 不查询 CISA KEV 在野利用标记 |
| `--dast` | 将目标解释为授权 Web URL，运行动态安全检查 |
| `--max-pages` / `--max-requests` | DAST 爬取页面数和请求数上限 |
| `--header` | DAST 请求头，可重复，用于授权测试 |
| `--cookie` / `--bearer-token` | 手工提供认证上下文 |
| `--browser` | 启用 Playwright 浏览器执行 |
| `--rate-limit` | DAST 请求最小间隔 |
| `--post-template` / `--execute-post` | 加载 POST 模板；默认 dry-run，显式开关才执行 |
| `--confirm-authorized` | DAST 必须显式确认授权范围 |
| `--audit-log` | JSONL 审计日志路径 |
| `--no-reflection` | 关闭无害 canary 反射检测 |

> 大模型研判结果按（文件哈希 + 具体发现）缓存在 `.vulnhunter_cache.json`，
> 代码不变则不会重复请求模型——重复运行 / CI 里既快又省钱。

## 示例输出（节选）

```
#### [High] OS command execution (os.system) (line 26, CWE-78) · [确认] 真实风险
- 说明：host 参数经 request.args 直接拼接进 os.system，attacker 可控且直达 sink
- 利用场景：GET /ping?host=127.0.0.1;id
- 修复建议：使用 subprocess 传参数列表并保持 shell=False
- 规则：`python.lang.security.audit.dangerous-os-system` ｜ 来源：semgrep+llm ｜ 置信度：High
```

## 项目结构

```
llm-vuln-hunter/
├─ vulnhunter.py            # 命令行入口
├─ llm_vuln_hunter/
│  ├─ cli.py                # 参数解析与流水线编排
│  ├─ semgrep_engine.py     # Semgrep 引擎：原生二进制 / Docker，归一化结果
│  ├─ scanner.py + rules.py # 内置正则引擎（无 Semgrep 时的回退）
│  ├─ gitdiff.py            # git diff -U0 解析，增量/CI 模式过滤
│  ├─ dependency_intel.py   # 白盒依赖解析、源码使用关联和 OSV/KEV 匹配
│  ├─ dast.py               # 授权 Web DAST：同源爬取与无害动态检查
│  ├─ browser_dast.py       # 可选 Playwright：DOM/JS 运行时检查
│  ├─ llm_client.py         # 大模型客户端：OpenAI 兼容 / Anthropic（纯 urllib）
│  ├─ triage.py             # 大模型研判：可达性/误报判定，并发 + 缓存
│  ├─ cache.py              # 研判结果磁盘缓存（.vulnhunter_cache.json）
│  ├─ report.py + sarif.py  # 报告：Markdown / JSON / SARIF 2.1.0
│  └─ analyzer.py           # 早期整文件分析（保留，triage.py 为其升级）
├─ samples/                 # 内置靶场样例（Python / PHP，仅供演示）
└─ .env.example             # 大模型接入配置示例
```

核心源码和基础 DAST **不需要模型 API**，设置 `LLM_PROVIDER=none` 即可运行。
模型 API 只用于对源码或动态发现做上下文复核、误报筛选和修复建议生成；
浏览器 DAST 需要额外的 Playwright 浏览器依赖。

## 合规声明

本工具仅用于 **你有授权的、开源的，或自己部署的** 代码/靶场的安全测试与学习。
请勿用于未授权目标。造成的任何后果由使用者自行承担。

## 简历描述参考

> **LLM Vuln Hunter —— 基于大模型的代码审计挖洞工具（个人项目）**
> 自研「SAST + 依赖漏洞关联 + DAST + 大模型研判」的应用安全分析平台：以 Semgrep 的 AST/污点规则
> 定位命令注入、SQL 注入、SSRF、路径穿越、不安全反序列化、硬编码密钥等危险汇聚点，
> 再由大模型逐条研判**攻击者输入能否到达 sink**（可达性/可利用性）以压制误报，
> 输出风险等级、利用场景与修复建议。支持 git 增量扫描与 SARIF 输出，可接入 GitHub
> Code Scanning 做 PR 级 CI 门禁；解析 requirements、package-lock、go.mod、Cargo.lock 等依赖清单，
> 结合源码 import/use 证据按精确版本查询 OSV，并用 CISA KEV 标记已知在野利用漏洞；同时支持
> Web DAST 和 Playwright 浏览器动态检查。纯 Python 标准库
> 实现，兼容 OpenAI / Anthropic / 本地 Ollama 等多种大模型后端。
