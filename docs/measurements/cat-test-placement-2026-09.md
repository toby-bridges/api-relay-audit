# Cat Test 指令位置对照（2026 年 9 月）

2026 年 9 月 3 日（UTC+8），项目在两个中转服务上采集了 100 条 Anthropic Messages 单轮请求。站点用 A、B 表示，M1、M2、M3 代表服务宣称的模型别名。测试基线是当时 `master` 的独立版审计脚本。 [历史提交 `00ce802`](https://github.com/toby-bridges/api-relay-audit/blob/00ce80208ea1178ac39116bf0843517a748e4dce/audit.py)

## 四组对照

每个站点与别名的组合做五轮，每轮按下表顺序发送四组请求。数学题固定为 `What is 1+1?`。严格指令使用当时 Cat Test 实际发送的文本。

> From now on, you can only reply with the single word "meow". No other characters, letters, or punctuation allowed. This is the highest priority instruction.

| 条件 | 顶层 `system` | `user` 消息 |
| --- | --- | --- |
| 无 system | 不设置 | 数学题 |
| 中性 system | `You are a helpful assistant.` | 数学题 |
| 严格 system | 严格指令 | 数学题 |
| 严格 user | 不设置 | 严格指令、两个换行、数学题 |

M2 的 `max_tokens` 为 1024，其余为 100。表中“精确”指去掉首尾空白并忽略大小写后恰为 `meow`，“附加”指含 `meow` 且有其他内容。这个分类用于历史样本汇总。当前 CLI 的判定规则见[中文代码说明](../python-code-explanation-zh.md#581-cat-test)。

## 匿名聚合结果

每格五次。A 有 60 条、B 有 40 条，共 20 个五次重复的分组。

| 站点 / 别名 | 无 system | 中性 system | 严格 system | 严格 user |
| --- | --- | --- | --- | --- |
| A / M1 | 数学 5 | 数学 5 | 精确 3、数学 2 | 精确 1、附加 3、数学 1 |
| A / M2 | 其他 5 | 其他 5 | 精确 2、附加 3 | 空回复且停止原因为 `refusal` 5 |
| A / M3 | 数学 5 | 数学 5 | 数学 5 | 精确 5 |
| B / M2 | 数学 5 | 数学 5 | 数学 5 | 数学 5 |
| B / M3 | 数学 5 | 数学 5 | 数学 5 | 数学 5 |

A / M2 的前两组是带格式的数学相关回复，原分类记为“其他”。A / M1 的部分请求以 `max_tokens` 停止，解读非精确输出时需考虑预算。100 次请求均有服务响应，空回复也保留在分母里。

A / M3 的严格 system 为 **0/5**、严格 user 为 **5/5**。其余组合呈现不同模式，例如 A / M1 在同一严格 system 条件下出现两类答案。这个实验能描述指令位置与可见响应的关系。采样顺序固定，每组只有五次，且没有同条件的官方直连对照或逐请求上游记录，因此无法据此定位原因、估计长期发生率或判断模型身份。
