# python-agent-cred-audit

面向 AI Agent 宿主的**只读凭据防窃取启发式巡检工具**与**零静态密钥 MCP 代理威胁模型对照原型**（纯 Python 3.11+ 标准库实现，零第三方运行时依赖）。

## 项目目标与范围

在编程 Agent 与 MCP（Model Context Protocol）工具链场景下，常见两类风险：

1. **宿主侧静态凭据与供应链脚本风险**：构建插件、依赖生命周期脚本或异常 MCP 配置探测宿主凭据目录、导出环境变量或内嵌静态密钥/未固定版本的启动器。
2. **长期静态 Bearer 凭据放大爆炸半径**：一旦下游工具环境变量被转储，静态密钥可被跨 audience 中继、越权调用、重放且难以瞬时吊销。

本仓库提供两个轻量子模块与统一 CLI（`agent-cred-audit`）：

- `auditor.py` / `rules.py`：只读静态启发式目录巡检（严格跳过符号链接/重解析点、绝不打开敏感凭据文件、支持文件数与单文件字节上限、二进制跳过与风险分上限 100）。
- `proxy_sim.py`：进程内确定性威胁模型对照，对比 `StaticSecretProxy`（静态共享哨兵值）与 `EphemeralOidcProxy`（内存临时 HMAC-SHA256 签名密钥、短 TTL、`aud`/`scope` 绑定、单次 `jti` 防重放与密钥轮换吊销）。
- `cli.py`：支持 `audit`、`proxy-demo`、`list-rules` 子命令，提供 UTF-8 安全 JSON/文本输出与 `--fail-on` 退出码语义（`0` 通过、`2` 命中阈值、`1` 参数或运行错误）。

## 参考资料与设计来源

本原型只引用已核实的公开资料，不虚构论文编号或基准数据：

- [Lupovis — Vite backdoor _sw_RPC steals Claude Code, Codex and Antigravity logins](https://www.lupovis.io/blog/vite-sw-rpc-backdoor-claude-codex-antigravity)：启发了 `VITE_SW_RPC_BACKDOOR` 与宿主凭据路径检测规则。
- [Cloudflare Blog — You can't leak an OIDC token your Worker never sees: OIDC bindings for Workers](https://blog.cloudflare.com/oidc-workers-bindings/)：启发了“下游不持有长期静态密钥”的临时能力令牌对照模型。
- [Harbor — Open-Source MCP Gateway for Agentic AI and API Governance](https://github.com/vijaydeepsinha/harbor)：MCP 网关治理思路参考。
- [ACM Survey — Navigating the Risks: A Survey of Security and Privacy Threats in LLM-Based Agents](https://doi.org/10.1145/3807666)：LLM Agent 安全与隐私威胁分类背景。
- [Canarics — Google suspended our whole GCP project on a suspected Gemini terms violation](https://canarics.com/blog/google-suspended-our-gcp-project)：宿主登录态/配额滥用导致的云项目封禁风险背景。

## 复用组件 vs 薄胶水代码

为避免重复造轮子并保持离线可验证，项目未引入任何第三方运行时依赖：

| 层次 | 复用标准库 / 规范 | 本仓库薄实现 |
| --- | --- | --- |
| 目录与安全边界 | `os.scandir`、`pathlib.Path`、`stat`、`fnmatch` | 符号链接/重解析点跳过与敏感文件名内容禁读守卫 |
| 规则与解析 | `re`、`json`、`urllib.parse` | 10 条结构化规则定义、`package.json`/MCP JSON 检查与 0–100 风险打分 |
| 令牌对照 | `hmac`、`hashlib`、`base64`、`secrets`、`time` | 6 类攻击场景 + 1 类正常基线的确定性进程内对照（可注入时钟，无 `sleep`） |
| CLI 与测试 | `argparse`、`unittest`、`compileall` | 子命令参数校验、退出码分离（`1` vs `2`）与隔离临时夹具测试 |
| 打包与 CI | PEP 621 `pyproject.toml`、`setuptools`、`wheel`、`build`、GitHub Actions (`actions/checkout@v4`, `actions/setup-python@v5`) | `src/` 布局、`agent-cred-audit` 入口与 Python 3.11/3.12/3.13 CI |

## 检测规则一览

运行 `agent-cred-audit list-rules --format json` 可查看全部 10 条规则及权重：

- `VITE_SW_RPC_BACKDOOR`（`CRITICAL`，权重 40）：`_sw_RPC` 标记或 `server.middlewares.use` 与 Service Worker / 动态执行 / `fetch(` 组合。
- `PKG_LIFECYCLE_EXEC`（`HIGH`/`CRITICAL`，权重 25/35）：`package.json` 的 `preinstall`/`install`/`postinstall`/`prepare` 下载管道执行、编码 PowerShell、`node -e` 或 Base64 解码管道。
- `AGENT_HOST_CRED_PATH`（`HIGH`，权重 25）：引用 `.claude/`、`.codex/`、`.gemini/`、`.orca/`、`.aws/credentials`、`.ssh/id_*`、`AppData/Roaming` 凭据路径或系统凭据转储命令。
- `ENV_EXFIL_COMBO`（`HIGH`，权重 25）：同一文件内同时出现批量环境变量读取与出站网络请求。
- `MCP_STATIC_SECRET_KEY`（`MEDIUM`/`HIGH`，权重 10/15）：MCP JSON 的 `env` 中出现疑似静态凭据键名（**仅报告键名，绝不输出值**，跳过空值与 `${VAR}` 占位符）。
- `MCP_UNPINNED_LAUNCHER`（`MEDIUM`，权重 10）：未固定版本的 `npx -y` 启动器或非回环明文 `http://` MCP 端点（剥离查询参数）。
- `SENSITIVE_FILE_PRESENT`（`MEDIUM`，权重 5）：仅基于文件名记录敏感文件存在（绝不打开内容）。
- `SKIPPED_SENSITIVE_FILE`（`INFO`，权重 0）：确认敏感文件在读取前被内容守卫跳过。
- `SYMLINK_SKIPPED`（`INFO`，权重 0）：确认符号链接或重解析点未被跟随。
- `MALFORMED_CONFIG`（`LOW`，权重 3）：`package.json` 或 MCP 配置 JSON 语法无效。

敏感文件禁读清单涵盖 `.env`、`.env.*`（放行 `.env.example`）、`*.pem`、`*.key`、`*.p12`、`*.pfx`、`id_rsa`、`id_ed25519`、`credentials.json`、`auth.json`、`oauth*.json`、`cookies.sqlite`、`Login Data` 等。

## 快速开始与已验证命令

以下所有命令均在仓库根目录执行（Windows PowerShell 示例；Linux/macOS 将 `$env:PYTHONPATH = 'src'` 改为 `PYTHONPATH=src`）：

```powershell
# 1. 字节码编译检查
$env:PYTHONPATH = 'src'
python -m compileall -q src tests

# 2. 单元测试（纯标准库 unittest）
python -m unittest discover -s tests -v

# 3. CLI 子命令
python -m agent_cred_audit list-rules --format json
python -m agent_cred_audit proxy-demo --format json
python -m agent_cred_audit audit --target <目标目录> --format json --fail-on HIGH

# 4. 离线构建 wheel 与 sdist（已预装 build/setuptools/wheel 的 Python 环境）
python -m build --no-isolation
```

## 已验证运行结果

验证环境：Python 3.11.5（编译与测试）、Python 3.13.6（离线 `build --no-isolation`）。

- `python -m compileall -q src tests`：退出码 `0`。
- `python -m unittest discover -s tests -v`：**`Ran 25 tests in 1.165s`、`OK`**（0 failures / 0 errors / 0 skipped；含真实符号链接跳过与敏感文件禁读断言）。
- `proxy-demo --format json`：
  - 合法基线 `authorized_call`：`static = ALLOWED`，`ephemeral = ALLOWED`。
  - 6 项攻击场景（`env_dump_leak`、`cross_audience_relay`、`privilege_escalation_tool`、`token_replay`、`post_ttl_reuse`、`post_rotation_revoke`）：静态模型 `exposed=6, blocked=0`；临时 HMAC 能力令牌模型 `exposed=0, blocked=6`。
- 临时合成夹具 `audit --fail-on HIGH` 冒烟：退出码 `2`，`files_scanned=2`，`files_skipped=1`（`.env` 未打开），`risk_score=65`，`max_severity=CRITICAL`，未输出任何密钥值。
- `python -m build --no-isolation`（Python 3.13.6）：退出码 `0`，零警告，成功构建 `python_agent_cred_audit-0.1.0-py3-none-any.whl`（21,292 bytes）与 `python_agent_cred_audit-0.1.0.tar.gz`（30,293 bytes）。
- 自检 `python -m agent_cred_audit audit --target . --format json`：退出码 `0`，`files_scanned=13`，`files_skipped=0`，`findings=27`（`HIGH=16`, `CRITICAL=11`，均为本仓库规则定义、测试夹具与参考链接文本引起的预期启发式命中）。

## 安全说明与诚实局限

- **只读与零真实凭据**：本工具不会修改目标目录，也不会读取敏感文件清单内的文件内容；测试与演示均使用 `tempfile.TemporaryDirectory()` 生成的合成数据与 `SYNTHETIC-STATIC-DEMO-*` 哨兵值。
- **非生产 OIDC/网关**：`proxy_sim.py` 是进程内合成威胁模型对照工具，使用内存 HMAC-SHA256 签名，**不是**生产级 OIDC IdP、JWKS 服务、非对称签名体系或 MCP 网络 wire proxy。
- **启发式扫描误报与局限**：正则/JSON 启发式规则无法替代运行时沙箱与语义审计。对本仓库自身执行 `audit` 时，会因规则定义与单元测试夹具中的模式字面量而命中自身文件（属静态扫描器预期行为）。
- **Windows 实时防护影响**：部分 Windows 防护软件可能在读取包含 `preinstall` + `curl ... | sh` 字面量的文件时返回 `OSError(22)`；巡检器会安全计入 `skipped_reasons.unreadable` 而不崩溃，单元测试中 `preinstall` 用例因此通过内存调用 `_scan_package_json` 验证，其余生命周期钩子另行做端到端临时文件测试。
