# Compare a direct request with Magpie on macOS

[中文说明](#中文说明)

Why does the same OpenAI Chat request return 404 directly and 200 through
[Magpie](https://github.com/yetone/magpie)? Run the two paths against one
local server that only answers Anthropic Messages. The client reports show
what worked. The server receipts show which endpoint handled each request.

## Run the comparison

Use a Git checkout of this repository that includes the v2.5.0 commit,
Python 3.10 or newer, system curl, `/usr/bin/sandbox-exec` and Magpie at
`/Applications/Magpie.app`. Tested with Magpie 0.1.5996. If a shallow clone
lacks the release commit, run `git fetch origin tag v2.5.0` first.

From the repository root, run this block. It creates a fresh output directory
on each run. Keep the printed path to inspect the files.

```sh
magpie_demo=$(mktemp -d)
python3 docs/examples/magpie/compare.py "$magpie_demo/paired"
```

Expected output starts with `PASS: direct WARNING (200/404), Magpie OK (200/200)`.
The [runner](compare.py) verifies the SHA-256 of the [v2.5.0 standalone
script](https://github.com/toby-bridges/api-relay-audit/releases/tag/v2.5.0)
before running `--connectivity --format json` twice. It starts a [local
fixture](mock_upstream.py) and a real Magpie gateway in a temporary home.
Both stop at the end of the run. The example uses synthetic credentials and
requires no model account or installed Skill.

Magpie gets one Anthropic provider, one exposed model
(`fixture/claude-fixture`), no fallback, no routing groups and no plugins.
Its network access is restricted to the two local ports. The direct path uses
`claude-fixture`, the model name the fixture must see in all four requests.

## Read the reports

1. Open `direct-report.json` and `magpie-report.json`. In each
   `connectivity.probes` array, read `endpoint`, `status` and `text_preview`.
2. Compare the two entries in order with the two lines of
   `direct-upstream.jsonl` or `magpie-upstream.jsonl`. The client always
   sends Messages first, then Chat. The same server numbers all four POSTs.
3. Check `route.json` for the gateway version, catalog, configuration and
   upstream address. All four receipts should have the same `upstream_port`.
   `verification.json` records a pass and the digests of these five files
   after the checks succeed.

| Client request | Direct receipt | Receipt through Magpie |
| --- | --- | --- |
| Anthropic Messages | #1 · `/v1/messages` · 200 | #3 · `/v1/messages` · 200 |
| OpenAI Chat Completions | #2 · `/v1/chat/completions` · 404 | #4 · `/v1/messages` · 200 |

**What stayed the same?** Both Messages calls returned `magpie-fixture-ok`.
The fixture saw the expected model, one user message with matching text
(`exact_text`), and no additional system or instructions field with content.

**What changed?** The fixture has no Chat endpoint. For request #4 the client
still sent Chat, but Magpie sent Messages upstream and returned a reply the
Chat client could parse. This explains the change from `WARNING` (one working
client protocol) to `OK` (two). The fixture still implements one protocol.

In Magpie 0.1.5996, receipt #4 showed `user_content` as
`text_block_with_cache_control`. This records the field's presence. Cache
behavior is untested. The fixture supplies fixed token counts. Both reports
have `risk_level: null` and `coverage: null` because the example checks
non-streaming connectivity only. The sample commands embedded in the reports
refer to temporary addresses that expire at the end of the run.

For optional use in Magpie Library, import the [pinned Skill folder](https://github.com/toby-bridges/api-relay-audit/tree/d967aa16f71098b1f74a74ba4813cd4f749d47f6/skills/api-relay-audit).
With Magpie 0.1.5996 and Codex CLI 0.174.0-alpha.17, that folder exposed one
enabled Skill. Installing the [whole repository](https://github.com/toby-bridges/api-relay-audit/tree/c21351f709cade291122941e00de0accc620d7be)
through the market exposed two entries with the same name.

## 中文说明

这个例子验证一个具体问题。同一条 OpenAI Chat 请求，直连时返回 404，为什么经过 Magpie 就能返回 200？

在 macOS 上准备 Python 3.10 或更高版本、系统 curl、`/usr/bin/sandbox-exec` 和安装在
`/Applications/Magpie.app` 的 Magpie。从仓库根目录执行[上方两行命令](#run-the-comparison)。
浅克隆缺少 v2.5.0 提交时，先执行 `git fetch origin tag v2.5.0`。运行器自动启动和关闭测试服务，
使用临时配置与合成凭据。终端打印的目录中有两份报告、两份上游记录、路由配置和校验结果。

- **先看报告。** 在 `direct-report.json` 和 `magpie-report.json` 的
  `connectivity.probes` 中看请求路径、状态码和响应片段。第 1、3 条 Anthropic 请求均返回
  200 和 `magpie-fixture-ok`。
- **再看上游。** 依次对照 `direct-upstream.jsonl` 和 `magpie-upstream.jsonl`。
  第 2 条直连请求到达 `/v1/chat/completions`，模拟服务返回 404。
  第 4 条在客户端仍为 Chat，经过 Magpie 后到达 `/v1/messages`，客户端成功读出相同正文。
  这解释了直连的 `WARNING` 和经网关的 `OK`。模拟上游只支持 Messages。
- **核对条件。** `route.json` 应只列出 `fixture/claude-fixture`。四条请求的上游端口与模型名应一致。
  实测第 4 条的文本块带有 `cache_control` 字段，用户文字逐字相同。缓存是否生效仍未知。
  `verification.json` 列出五份文件的 SHA-256。此处只验证非流式连通性，安全风险评级为空。

若要在 Magpie Library 中复用审计 Skill，可选择[固定提交下的技能子目录](https://github.com/toby-bridges/api-relay-audit/tree/d967aa16f71098b1f74a74ba4813cd4f749d47f6/skills/api-relay-audit)。
我们用 Magpie 0.1.5996 和 Codex CLI 0.174.0-alpha.17 验证过，指定子目录后只列出一项
`api-relay-audit`。从市场安装[当时的整仓版本](https://github.com/toby-bridges/api-relay-audit/tree/c21351f709cade291122941e00de0accc620d7be)
时，Codex 同时列出了根目录和子目录的同名条目。
