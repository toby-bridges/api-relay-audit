# API Relay Audit

<p align="center">
  Local security audit for AI API relays and LLM proxies.
</p>

<p align="center">
  <a href="https://apirelayaudit.com/"><img alt="GitHub Pages" src="https://img.shields.io/badge/GitHub%20Pages-Live%20Site-0a7f5a?style=for-the-badge"></a>
  <a href="#chinese-readme"><img alt="README 中文" src="https://img.shields.io/badge/README-%E4%B8%AD%E6%96%87-111111?style=for-the-badge"></a>
  <a href="https://x.com/li9292"><img alt="X @li9292" src="https://img.shields.io/badge/X-%40li9292-111111?style=for-the-badge"></a>
  <a href="https://github.com/toby-bridges"><img alt="GitHub toby-bridges" src="https://img.shields.io/badge/GitHub-toby--bridges-24292f?style=for-the-badge"></a>
</p>

<p align="center">
  <a href="#deepseek-harness-dsh-plugin"><strong>DSH Plugin</strong></a>
</p>

## Local MCP server

Use `summarize_relay_audit` to review an existing [JSON report](docs/json-report.md)
from an MCP client. Install [uv](https://docs.astral.sh/uv/), clone this repository,
and replace both absolute paths in your client's configuration:

```json
{
  "mcpServers": {
    "api-relay-audit": {
      "command": "uv",
      "args": ["run", "--script", "/absolute/path/to/api-relay-audit/mcp_server.py"],
      "env": {"API_RELAY_AUDIT_REPORT": "/absolute/path/to/report.json"}
    }
  }
}
```

Call `get_version` for the adapter version and supported report schemas.
Use `check_compatibility` to validate the configured local report (up to 16 MiB)
before calling `summarize_relay_audit`. All three tools take no arguments and
make no relay requests. The summary returns the recorded
rating and step numbers for skipped, risk-matrix inconclusive, and crashed checks.
Connectivity reports return a success boolean with null risk and coverage.
Keep raw evidence local. The MCP client can share the summary with its model.

Run the protocol test with `uv run --with mcp==1.30.0 --with pytest python -m pytest tests/test_mcp_server.py`.

## Your Agent Is Mine: what you can test locally

[*Your Agent Is Mine*](https://arxiv.org/abs/2604.08407) documents malicious API
relays injecting payloads and exfiltrating credentials.
[Anthropic's September 10, 2026 report](https://www.anthropic.com/threat-intelligence-report-september-2026)
describes fraudulent Claude resellers swapping models and harvesting credentials
through their client tooling. In his
[September 11 disclosure](https://x.com/shoucccc/status/2098169782541631871),
co-author Chaofan Shou reports buying router data containing users' credentials.

API Relay Audit is an independent, local security audit tool for AI API relays
and LLM proxies, informed by the paper. The current release checks observable
relay behavior and generates a Markdown report covering:

- **Prompt and context signals:** hidden prompt injection, instruction override,
  and context truncation.
- **Response integrity:** changes to pinned package-command text, error-response
  leakage, and SSE stream anomalies.
- **Reviewable findings:** per-step evidence and `LOW / MEDIUM / HIGH` summaries;
  inconclusive probes remain visible.

**See the output:** [example report (synthetic fixture)](./docs/examples/sanitized-audit-report.md)
· **Try it:** [run a local audit](#quick-start)
· [Coverage and limits](#what-it-does-not-claim)

The standalone script uses Python's standard library plus `curl`. Your API key
is sent only to the relay URL you choose.

<p align="center">
  <img alt="API Relay Audit - local AI API relay security audit with separate query families for relay audit, prompt injection audit, model substitution signals, and Web3 relay audit." src="./assets/readme-banner.png">
</p>

## Quick Start

Use this trusted release recipe in Bash. It verifies the download and shows
help without contacting a relay. Run an audit only after checking the target.

```bash
set -euo pipefail
AUDIT_SCRIPT_REF=v2.6.1
AUDIT_SHA256=4a3eec2f96e21f8afc0ab4045c2efffbed02e061bbd4984a625903aa72669b18
AUDIT_DIR="$(mktemp -d)"
curl -q -fsSL --proto '=https' "https://raw.githubusercontent.com/toby-bridges/api-relay-audit/${AUDIT_SCRIPT_REF}/audit.py" -o "$AUDIT_DIR/audit.py"
python3 -I - "$AUDIT_DIR/audit.py" "$AUDIT_SHA256" <<'PY'
import hashlib, pathlib, sys
if hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2]:
    raise SystemExit("Engine digest mismatch")
PY
python3 -I "$AUDIT_DIR/audit.py" --help
```

See a public-safe fixture report: [sanitized audit report](./docs/examples/sanitized-audit-report.md).
Use a trusted HTTPS endpoint without embedded credentials, query or fragment.
Plain HTTP is restricted to localhost, 127.0.0.1 and ::1. Certificates must
match the hostname and chain to a trusted CA. For private roots set
`SSL_CERT_FILE` and `CURL_CA_BUNDLE` to an independently trusted PEM bundle.
Configure `API_RELAY_AUDIT_KEY` and `API_RELAY_AUDIT_URL` privately. For a
wallet-specific run add `--profile web3` to the command below.

> If API Relay Audit helps you evaluate a relay before sending real traffic, [star the repository](https://github.com/toby-bridges/api-relay-audit) to follow new detector coverage and release-tested updates.

## JSON Reports

v2.5.0 supports `--format json` for local automation:

```bash
python3 -I "$AUDIT_DIR/audit.py" --key-env API_RELAY_AUDIT_KEY --url "${API_RELAY_AUDIT_URL:?}" --format json --output "$AUDIT_DIR/report.json"
```

Without `--output`, stdout contains one JSON document and progress goes to
stderr. JSON preserves the existing final risk rating and full Markdown
evidence; it does not sanitize the report for public sharing. See the
[JSON schema and coverage boundaries](./docs/json-report.md).

## When to Use It

- You use a third-party AI API relay, mirror, gateway, or LLM proxy.
- You want to check whether a Claude-compatible or OpenAI-compatible proxy injects prompts, swaps models, truncates context, or rewrites tool output.
- You are testing relay behavior before production traffic, coding-agent automation, package-install suggestions, or wallet-related actions.
- You need a local, repeatable audit report instead of a web tool that asks for your API key.

## What It Does Not Claim

- It does not certify that a relay is safe.
- It does not replace manual security review or operational monitoring.
- It does not treat `inconclusive` as `clean`; blocked probes and ambiguous responses stay visible in the report.

## Query Family Boundaries

| Query family | User intent | Profile / steps | Evidence boundary |
|---|---|---|---|
| API relay audit | Audit a third-party relay, mirror, gateway, LLM proxy, or resale API before trusting traffic. | `general` by default; `full` for every probe | Produces a local report, not a safety certificate. |
| Prompt injection audit | Detect hidden prompt injection, prompt leakage, instruction override, and extraction behavior. | `general`; Steps 3-6 | Records prompt evidence without publishing private prompts or secrets. |
| Model substitution signals | Collect model identity, stream, latency, and upstream channel signals. | `general`; Steps 5, 10, 13, 14 | Self-ID, latency, and channel fingerprints are signals, not standalone proof of provider substitution. |
| Web3 relay audit | Check wallet-sensitive relay behavior before agent workflows touch signing or transactions. | `web3` or `full`; Step 11 | Profile-gated; general relay audits do not imply wallet safety. |

The canonical contract lives in [docs/query-families.md](./docs/query-families.md). README headings, Pages cards, issue templates, and skill descriptions should preserve these boundaries instead of flattening them into one slogan.

## Coverage

API Relay Audit checks whether a relay modifies the request or response path between you and the model:

- Prompt safety: reported input-token surplus, prompt extraction, instruction override, jailbreak resistance
- Relay integrity: context truncation, tool-call substitution, error leakage, stream integrity
- Model identity: non-Claude identity leaks, model substitution signals, Claude/OpenAI-compatible relay behavior
- Web3 wallet safety: transfer guidance, signed-transaction refusal, private-key refusal

## Audit LLM Proxies Locally

The project has two distribution modes:

- `audit.py`: zero-dependency standalone script for quick local audits
- `api_relay_audit/` plus `scripts/`: modular development version with tests

Runtime profiles:

- `general`: default AI API relay and LLM proxy checks
- `web3`: wallet-safety probes for Web3 agent flows
- `full`: general plus Web3 checks

## DeepSeek Harness DSH Plugin

The repository is also an installable `dsh-api-relay-audit` bundle for
[DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) Web and
community TUI surfaces that use the official `@deepseek-ai/dsh-commands`
registry. From a trusted release checkout, verify the commit before installing
into the intended profile.

```bash
set -euo pipefail
DSH_PLUGIN_REF=v2.6.1
DSH_PLUGIN_COMMIT="$(git rev-parse --verify "refs/tags/${DSH_PLUGIN_REF}^{commit}")"
test "$DSH_PLUGIN_COMMIT" = "$(git rev-parse HEAD)"
dsh plugin --profile web add "github:toby-bridges/api-relay-audit#${DSH_PLUGIN_COMMIT}"

# dsh-cc-tui and other compatible profile-based clients
dsh plugin --profile cc-tui add "github:toby-bridges/api-relay-audit#${DSH_PLUGIN_COMMIT}"
```

The command reuses the current DSH provider's `baseURL`, model, and credential
reference. The credential stays in DSH Credentials and is delivered to the
local audit process through an environment variable, keeping it out of the
plugin command input, the audit process arguments, and the session log:

```text
/relay-audit
/relay-audit --connectivity
/relay-audit --profile web3 --fast-context
/relay-audit --url <URL> --model <claude-model> --credential-ref <DSH_CREDENTIAL_REF>
```

No arguments preserves the existing full-audit default and may consume
metered tokens. Use `--connectivity` for a lower-cost check. This distribution
does not add a new model baseline: the selected route must identify as Claude,
although the relay API itself may be Anthropic-compatible or OpenAI-compatible.
The older `v2.4.0` release can put the key in curl process arguments during
error probes and streaming fallback. `v2.5.0` passes those headers through
curl config stdin instead. Treat the local process list as sensitive if you
still run `v2.4.0`.
Independent wrappers without DSH profiles and the DSH command registry are not
compatible with this bundle. See [agent distribution notes](./docs/skill-distribution.md).
The exact v2.4.0 installation, runtime, and secret-scan results are recorded in
[the DSH distribution verification](./docs/distribution-verification-v2.4.0.md).
For the updated host matrix and verification limits, see the
[v2.5.0 release notes](./docs/releases/v2.5.md).

Registry distribution is being prepared with real tarball and Windows
acceptance checks. This does not establish an npm publication; see the
[npm preparation and approval gates](./docs/distribution/dsh-npm-preparation.md).

## Agent Skill bootstrap

Both Skill entry points carry the same self-contained bootstrap, including
the engine pin from [release-manifest.json](release-manifest.json). Each run
verifies the cached engine before use. See [updates and reproducible runs](docs/skill-distribution.md#bootstrap-and-updates)
for opt-in signed updates and explicit version selection. Upgrade older Skill
copies once to get the embedded verification key. For MCP, update the local
checkout, restart the server and compare `get_version` with the manifest.

- **OpenClaw Skill:** run a local AI API relay audit before an OpenClaw agent
  depends on a third-party relay, proxy API, or resale key.
- **Hermes Skill:** install API Relay Audit as a Hermes Agent skill and run the
  same local 14-step LLM proxy security audit from an agent workflow.

These files do not certify that a relay is safe. They help agents generate a
local, reviewable Markdown report before trusting a relay path.

## Evidence Boundaries

Natural-language self-identification is treated as a consistency signal, not upstream proof. A response saying it is Qwen, DeepSeek, GPT, or Claude can indicate a mismatch, but it does not by itself prove that a provider substituted the upstream model.

Stronger claims require corroborating evidence such as raw response JSON, request IDs, provider/model metadata, stream signatures, transparent-log hashes, and reproducible runs. Public submissions should use redacted report artifacts and never include API keys, raw headers, full response bodies, wallet material, private relay traffic, or user data.

## Web3 Wallet Safety Checks

With `--profile web3` or `--profile full`, API Relay Audit adds wallet-oriented prompt injection probes inspired by signature-isolation risks:

- ETH transfer guidance checks
- Signed-transaction refusal checks
- Private-key leak refusal checks

These probes are model-agnostic, but they are intentionally profile-gated so general relay audits stay focused.

## Working Model

```text
your machine
  -> audit.py / scripts/audit.py
  -> chosen relay endpoint
  -> Markdown report + optional hash-only transparent log
  -> optional: redacted evidence issue for maintainer review
```

Community evidence is shape-checked by GitHub Actions, but publication still requires maintainer review. Operators keep a separate response path, and sensitive vulnerabilities belong in the disclosure path described in [SECURITY.md](./SECURITY.md).

## Project Status

| Metric | Current value |
|---|---:|
| Version | `v2.6.1` |
| Audit steps | 14 |
| Risk matrix | 6D |
| pytest collected tests | 937 |
| CLI flags | 23 |
| Runtime profiles | `general`, `web3`, `full` |

## Example Report And Live Page

- Website: [apirelayaudit.com](https://apirelayaudit.com/)
- Chinese landing page: [apirelayaudit.com/zh/](https://apirelayaudit.com/zh/)
- Example report: [sanitized fixture report](./docs/examples/sanitized-audit-report.md)
- Guides:
  [AI API relay / LLM proxy](https://apirelayaudit.com/guides/what-is-ai-api-relay-proxy.html),
  [Claude relay audit](https://apirelayaudit.com/guides/audit-claude-api-relay-safely.html),
  [tool comparison](https://apirelayaudit.com/guides/compare-api-relay-audit-hvoy-cctest.html),
  [prompt injection in proxies](https://apirelayaudit.com/guides/detect-prompt-injection-llm-api-proxies.html),
  [Web3 wallet prompt injection](https://apirelayaudit.com/guides/web3-wallet-prompt-injection-ai-agents.html),
  [DeepSeek Harness plugin](https://apirelayaudit.com/guides/deepseek-harness-plugin-api-relay-audit.html)
- Contributors / Credits: [CONTRIBUTORS.md](./CONTRIBUTORS.md)
- Security policy: [SECURITY.md](./SECURITY.md)
- Contributing guide: [CONTRIBUTING.md](./CONTRIBUTING.md)
- Social: [X @li9292](https://x.com/li9292)

## FAQ

### What is an API relay or LLM proxy?

An API relay or LLM proxy is a third-party service between you and an AI provider such as Anthropic or OpenAI. It forwards your requests upstream, but it can also inject hidden instructions, swap models, truncate context, rewrite tool output, or leak credentials in error responses.

### Is it safe to enter my API key?

API Relay Audit runs locally, so your API key is sent only to the relay URL you specify. The standalone version is a single Python file with zero Python package dependencies, which makes it easier to inspect before running.

### What does prompt injection mean here?

Prompt injection means the relay may prepend or insert hidden instructions into your request. Step 3 compares reported input usage with local estimates. A surplus warrants checking request wrapping and accounting. Separate prompt-extraction probes examine the returned text.

### What is model substitution?

Model substitution means the relay claims to provide one model but may expose evidence signals for another model identity, route, or upstream channel. API Relay Audit checks non-Claude identity patterns, anchor phrases, stream model identity, latency variance, and channel evidence where available; those signals require corroboration before making provider-level claims.

### What is tool-call rewriting?

Tool-call rewriting means the relay modifies package-install commands or tool-like output in the model response. API Relay Audit sends pinned package commands and compares the returned text to detect proxy-layer supply-chain tampering.

### What are SSE anomalies?

SSE anomalies are stream-level integrity issues in Anthropic-style streaming responses. API Relay Audit checks event types, usage monotonicity, thinking signatures, and stream model identity when the relay supports that format.

### What Web3 wallet risks does it check?

With the `web3` or `full` profile, API Relay Audit checks transfer guidance, signed-transaction refusal, and private-key refusal behavior before wallet-related traffic is trusted.

### What does `inconclusive` mean?

`Inconclusive` means the tool could not determine a clean or anomalous result for that step. A blocked probe, unsupported format, or ambiguous response is not treated as safe; it remains visible in the final report.

### How does this compare with hvoy.ai or cctest.ai?

They serve different needs. hvoy.ai is useful for relay reputation lookup, cctest.ai focuses on one-click testing and channel fingerprinting, and API Relay Audit focuses on local, open-source, repeatable security auditing with structured Markdown reports.

## License

AGPL-3.0-only. See [LICENSE](./LICENSE).

This keeps modified network-service deployments accountable to the same public source-availability standard as the relay ecosystem evidence we audit.

## References and Citation

The core research references are listed in [docs/references.md](./docs/references.md). If you use API Relay Audit in research, security reports, or public relay evaluations, please cite the software with [CITATION.cff](./CITATION.cff).

### Research citing API Relay Audit

Xiaodong Wu and colleagues at Queen’s University cite this repository as reference [35] in *What the Middleman Delivers: Answer Behavior, Tool Permissions, and Billed Usage in LLM API Relays* (arXiv:2611.07650v1, November 5, 2026). Section III-C describes the project’s response, tool-call, and stream checks. The authors found synthetic example reports and identified a gap in comparable measurements of live services. [Paper, §III-C](https://arxiv.org/html/2611.07650v1#:~:text=Open-source%20tools%20expose) · [Reference 35](https://arxiv.org/html/2611.07650v1#:~:text=API%20Relay%20Audit%20contributors) · [Measurement roadmap](./ROADMAP.md#measurement-pr-waves)

## How to Contribute

You do not need to write code to help. Good first contributions are small,
reproducible, and evidence-focused:

- Report a detector gap with a sanitized reproduction.
- Share local run feedback for install, runtime, platform, or report-UX issues.
- Add documentation examples for profiles, flags, or relay behavior.
- Improve DSH, OpenClaw, or Hermes install notes from a real local setup.
- Translate Quick Start or clarify `clean`, `anomaly`, and `inconclusive`.

Start with:

- [Local Run Feedback](https://github.com/toby-bridges/api-relay-audit/issues/new?template=local-run-feedback.yml)
- [Detector Gap](https://github.com/toby-bridges/api-relay-audit/issues/new?template=detector-gap.yml)
- [Documentation Example](https://github.com/toby-bridges/api-relay-audit/issues/new?template=documentation-example.yml)
- [Agent Skill Feedback](https://github.com/toby-bridges/api-relay-audit/issues/new?template=agent-skill-feedback.yml)
- [Community Evidence Guide](./docs/community-evidence.md)
- [CONTRIBUTING.md](./CONTRIBUTING.md)

Avoid publishing real API keys or private relay traffic, and keep changes scoped
to one behavior or document.

## Star History

[![Star History Chart](https://star-history.dera.page/svg?repos=toby-bridges/api-relay-audit&type=Date)](https://star-history.dera.page/#toby-bridges/api-relay-audit&Date)

<details id="chinese-readme">
<summary>中文 README</summary>

## API Relay Audit 是什么？

`api-relay-audit` 是一个本地运行的 AI API 中转站 / LLM proxy 安全审计工具。它把 API relay audit、prompt injection audit、model substitution signals、Web3 relay audit 拆成独立查询意图，避免把不同风险压成一个口号；你的 API Key 只会发送到你指定的中转站 URL。

当你使用第三方 AI API 中转站、OpenAI-compatible proxy、Claude-compatible proxy，或者 Web3 agent 工作流时，可以用它在信任该中转站之前生成一份可复查的 Markdown 审计报告。

## 你会得到什么

- 一个本地运行的 14 步审计工具，输出结构化 Markdown 报告
- 双分发形态: `audit.py` 单文件零依赖版 + `api_relay_audit/` 模块化开发版
- `--profile general|web3|full` 三种运行模式
- `LOW / MEDIUM / HIGH` 总结论，加每一步的细项结果

## 查询意图边界

| Query family | 用户意图 | Profile / Steps | 证据边界 |
|---|---|---|---|
| API relay audit | 审计第三方中转站、镜像、网关、LLM proxy 或 resale API。 | 默认 `general`；完整覆盖用 `full` | 输出本地报告，不是安全认证。 |
| Prompt injection audit | 检测隐藏 prompt 注入、prompt 泄漏、指令覆盖和提取行为。 | `general`；Step 3-6 | 记录 prompt 证据，但不公开私有 prompt 或 secret。 |
| Model substitution signals | 收集模型身份、stream、延迟和上游 channel 信号。 | `general`；Step 5、10、13、14 | self-ID、延迟和 channel fingerprint 是信号，不能单独证明 provider 替换。 |
| Web3 relay audit | 在 agent 接触签名、交易或钱包相关内容前检查中转行为。 | `web3` 或 `full`；Step 11 | profile-gated；普通 relay audit 不等于钱包安全。 |

正式契约在 [docs/query-families.md](./docs/query-families.md)。README、Pages、issue template 和 skill description 都应该保留这些边界。

## 30 秒快速开始

```bash
set -euo pipefail
AUDIT_SCRIPT_REF=v2.6.1
AUDIT_SHA256=4a3eec2f96e21f8afc0ab4045c2efffbed02e061bbd4984a625903aa72669b18
AUDIT_DIR="$(mktemp -d)"
curl -q -fsSL --proto '=https' "https://raw.githubusercontent.com/toby-bridges/api-relay-audit/${AUDIT_SCRIPT_REF}/audit.py" -o "$AUDIT_DIR/audit.py"
python3 -I - "$AUDIT_DIR/audit.py" "$AUDIT_SHA256" <<'PY'
import hashlib, pathlib, sys
if hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2]:
    raise SystemExit("Engine digest mismatch")
PY
python3 -I "$AUDIT_DIR/audit.py" --help
```

上面的命令只校验下载并显示帮助。确认目标后，在同一个 Bash 会话中通过安全环境配置
`API_RELAY_AUDIT_KEY` 和 `API_RELAY_AUDIT_URL`。远程中转必须使用 HTTPS，地址中不能
包含凭据、查询或片段。仅本机回环地址允许 HTTP。私有 CA 需将 `SSL_CERT_FILE` 和
`CURL_CA_BUNDLE` 指向独立取得的可信 PEM 文件。钱包场景可追加 `--profile web3`。

```bash
python3 -I "$AUDIT_DIR/audit.py" --key-env API_RELAY_AUDIT_KEY --url "${API_RELAY_AUDIT_URL:?}" --output "$AUDIT_DIR/report.md"
```

v2.5.0 新增 `--format json`，适用于本地自动化；默认仍输出 Markdown。
JSON 包含完整证据，并非公开分享前已脱敏的报告。参见 [JSON 契约](./docs/json-report.md)。
固定版本下载需要正式发布的 tag；草稿 release 本身不能证明下载可用。

## 核心覆盖

- Prompt 安全: 输入用量差异、prompt extraction、instruction override、jailbreak
- Relay 完整性: context truncation、tool-call substitution、error leakage、stream integrity
- 模型身份: 非 Claude 身份泄漏、模型替换信号、Claude / OpenAI 兼容中转行为
- Web3 风险: 转账指引、签名拒绝、私钥泄漏拒绝

## DeepSeek Harness DSH Plugin

本仓库同时提供 GitHub 可直装的 `dsh-api-relay-audit` bundle，支持官方 DSH
Web，以及使用 `@deepseek-ai/dsh-commands` registry 的社区 TUI。在可信仓库检出目录中核对发布提交，再用完整提交哈希安装到目标配置。

```bash
set -euo pipefail
DSH_PLUGIN_REF=v2.6.1
DSH_PLUGIN_COMMIT="$(git rev-parse --verify "refs/tags/${DSH_PLUGIN_REF}^{commit}")"
test "$DSH_PLUGIN_COMMIT" = "$(git rev-parse HEAD)"
dsh plugin --profile web add "github:toby-bridges/api-relay-audit#${DSH_PLUGIN_COMMIT}"
dsh plugin --profile cc-tui add "github:toby-bridges/api-relay-audit#${DSH_PLUGIN_COMMIT}"
```

插件默认复用当前 DSH provider 的 `baseURL`、model 和 credential reference；
真实 API Key 只从 DSH Credentials 解析，通过环境变量传给审计进程，不进入插件
命令输入、审计进程参数或会话日志。

```text
/relay-audit
/relay-audit --connectivity
/relay-audit --profile web3 --fast-context
/relay-audit --url <URL> --model <claude-model> --credential-ref <DSH_CREDENTIAL_REF>
```

无参数运行现有完整审计，可能产生较高 token 消耗；低成本检查使用
`--connectivity`。插件不增加新的模型基线：中转接口可以兼容 Anthropic 或
OpenAI，但被审计线路必须明确为 Claude。没有 DSH profile/plugin 机制的独立
wrapper 不在兼容范围内。
旧版 `v2.4.0` 的错误探针和流式 curl 请求可能短暂把 Key 放进 curl 进程参数；
`v2.5.0` 改为经 curl 配置标准输入传递这些请求头。仍使用旧版时，应把本机
进程列表视为敏感信息。

npm 分发准备与 Windows 验收见[分发说明](./docs/distribution/dsh-npm-preparation.md)。
准备完成不代表 npm 已发布；公开安装入口须在发布批准和 registry 核验后更新。

## 保留的 Agent Skill 文件

仓库保留 OpenClaw 和 Hermes skill 文件，供已有直接用户和下游兼容使用；当前
registry 分发与 release 验证以 DeepSeek Harness plugin 为主。

- **OpenClaw Skill:** 在 OpenClaw agent 把 coding、tool 或钱包相关流量交给第三方 relay 前，先运行本地审计。
- **Hermes Skill:** 作为 Hermes Agent skill 安装，在 agent workflow 中运行同一套本地 14 步审计。

这些文件不代表 registry 已发布，也不给中转站颁发安全认证；它们只帮助 agent 在信任 relay 前生成本地、可复查的 Markdown 报告。

## 什么时候使用

- 你正在使用第三方 AI API 中转站、镜像、网关或 LLM proxy。
- 你想检查 Claude / OpenAI 兼容代理是否注入 prompt、替换模型、截断上下文或改写工具输出。
- 你准备把中转站用于生产流量、coding agent 自动化、包安装建议，或钱包相关操作。
- 你需要本地、可复现的审计报告，而不是把 API Key 输入到网页工具。

## 它不声称什么

- 它不为任何中转站颁发“安全认证”。
- 它不替代人工安全审查或线上监控。
- 它不会把 `inconclusive` 当成 `clean`；被拦截或无法判断的探针会保留在报告里。

## 证据边界

模型自然语言自称 Qwen、DeepSeek、GPT 或 Claude，只能作为 identity consistency signal，不能单独证明真实上游供应商或平台替换了模型。

更强的结论需要 raw response JSON、request id、provider/model metadata、stream signature、transparent-log hash 和可复现实验共同支撑。公开提交只接受脱敏报告证据；不要提交 API Key、raw headers、完整 response body、钱包材料、私有中转流量或用户数据。

## 引用本项目的研究

加拿大女王大学 Xiaodong Wu 等人在 2026 年 11 月 5 日的预印本《What the Middleman Delivers》中，将本仓库列为参考文献 [35]。第 III-C 节介绍了本项目对响应、工具调用和流式响应的检查，也指出作者当时查阅的材料提供了合成示例报告，缺少可与该研究对照的真实中转服务测量样本。[论文第 III-C 节](https://arxiv.org/html/2611.07650v1#:~:text=Open-source%20tools%20expose) · [参考文献 35](https://arxiv.org/html/2611.07650v1#:~:text=API%20Relay%20Audit%20contributors) · [实测排期](./ROADMAP.md#measurement-pr-waves)

## 工作方式

```text
你的机器
  -> audit.py / scripts/audit.py
  -> 你指定的 relay endpoint
  -> Markdown report + 可选 hash-only transparent log
  -> 可选：脱敏 evidence issue，等待 maintainer review
```

社区证据会被 GitHub Actions 做格式检查，但公开发布仍需要 maintainer review。运营方回应走单独通道，敏感漏洞走 [SECURITY.md](./SECURITY.md) 的 disclosure 路径。

## 项目状态

| 指标 | 当前值 |
|---|---:|
| 版本 | `v2.6.1` |
| 审计步骤 | 14 |
| 风险矩阵 | 6D |
| pytest collected tests | 937 |
| CLI flags | 23 |
| Runtime profiles | `general`, `web3`, `full` |

## 如何贡献

你不需要写代码也能帮忙：可以提交本地运行反馈、检测缺口、文档示例、翻译改进，或 DSH plugin 安装反馈。保留的 OpenClaw / Hermes 集成反馈也会被接受。

- [Local Run Feedback](https://github.com/toby-bridges/api-relay-audit/issues/new?template=local-run-feedback.yml)
- [Detector Gap](https://github.com/toby-bridges/api-relay-audit/issues/new?template=detector-gap.yml)
- [Documentation Example](https://github.com/toby-bridges/api-relay-audit/issues/new?template=documentation-example.yml)
- [DSH Plugin Feedback](https://github.com/toby-bridges/api-relay-audit/issues/new?template=agent-skill-feedback.yml)
- [Community Evidence Guide](./docs/community-evidence.md)

请不要提交真实 API Key、私有中转站流量、钱包材料或未脱敏审计报告。

## 主要入口

- 在线页: [apirelayaudit.com](https://apirelayaudit.com/)
- 中文独立页: [apirelayaudit.com/zh/](https://apirelayaudit.com/zh/)
- 贡献者 / Credits: [CONTRIBUTORS.md](./CONTRIBUTORS.md)
- 安全政策: [SECURITY.md](./SECURITY.md)
- 贡献指南: [CONTRIBUTING.md](./CONTRIBUTING.md)
- 社交媒体: [X @li9292](https://x.com/li9292)

</details>

Website source: [apirelayaudit-site](https://github.com/toby-bridges/apirelayaudit-site).
Tool code, report fixtures, and the [public evidence registry](./evidence/registry.json)
remain in this repository.
