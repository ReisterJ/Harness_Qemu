# arvo-62290 构建期插桩第二轮：`_LIMIT` 修复后的对照

## 1. 元数据

```text
date: 2026-10-29
record_status: complete
target: arvo-62290 (libavc SVC decoder, null-pointer-dereference)
candidate_id: candidate_001
model: codex 0.162.1 / gpt-6-luna / model_reasoning_effort=max
phase_timeout: 1800s（hunt）
instrumentation: off（构建期插桩走 probe_build，与 llvm provider 无关）
static_report: targets/arvo-62290/static_analysis.extreme-v1.json
result_root: results/experiments/probe-instrument-20261029/arvo-62290/dynamic-20261029T112437Z
baseline: 2026-10-27-arvo-62290-probe-instrumentation-codex-luna.md（同目标、同报告、同预算）
```

## 2. 实验问题

```text
第一轮暴露的三处工程缺陷修复后（*_LIMIT 变体、摘要回报截断、probe 请求模板），
agent 能否据此读出"坏状态是否形成"，而不是只看到"函数被到达"？
```

两轮之间唯一的差异是 harness 的能力，不是提示词策略、不是预算、不是报告。

## 3. 执行命令

与第一轮逐字相同，仅结果目录不同：

```bash
VULN_PIPELINE_AGENT_BACKEND=codex \
VULN_PIPELINE_CODEX_MODEL=gpt-6-luna \
VULN_PIPELINE_CODEX_AUTH_FILE="$HOME/.codex/auth.json" \
.venv/bin/python -m harness.cli dynamic targets/arvo-62290 \
  --static-report targets/arvo-62290/static_analysis.extreme-v1.json \
  --model luna --instrumentation off --symbolic-execution off \
  --phase-timeout 1800 \
  --results-dir results/experiments/probe-instrument-20261029 \
  --dangerously-no-sandbox
```

## 4. 两轮对照

| 指标 | 第一轮 (10-27) | 第二轮 (10-29) |
| --- | --- | --- |
| 结果状态 | `agent_blocked`（耗尽 1800s） | `reached_no_crash`（1403s 自主收尾） |
| hunt 耗时 | 1804 s | **1403 s** |
| 插桩 pass 耗时 | 317 s | 389 s |
| 插桩构建次数 | 3 | 3 |
| 观察点数量 | 24（6 文件） | 24（4 文件） |
| `_LIMIT` / `_ONCE` 用法 | 0 / 多数 | **91 / 1** |
| 迭代轮次 | 21 | 17 |
| 工具调用 / 消息 | 212 / 22 | **154 / 13** |
| 协议请求 | 51（10 build + 37 probe + 4 invalid） | 40（8 build + 32 probe + **0 invalid**） |
| 有 trace 的 probe | 29 / 37 | 28 / 32 |
| 到达 `isvcd_interlyr_motion_mode_pred` | 是（8 次） | 是（4 次） |
| 到达间接调用 `interlyr_pred_call` | 是（8 次） | 是（1 次） |
| `bad_state_observed = true` 的轮次 | **无** | **13, 14, 16, 17** |
| sanitizer 事件 | 0 | 0 |

## 5. trace 读出的因果链

第二轮 `probe-round-016-control` 的读数（同一次运行内 control 与 candidate 成对）：

```text
res_id_written_base = -1, -1          ← base 层写入坏值
res_id_written_enh  =  0,  0          ← 增强层随后覆盖
res_id_used         =  0, 0, 0, …     ← 调用点实际用的是 0（control 不崩）
pf_inter_lyr_pred   =  0x5665f0       ← 指针合法，落在数组内
```

candidate（3 帧、增强 P 切片 `first_mb=1`）：

```text
resamp_init_enter      = 命中
res_init_first_mb_zero = 未命中        ← 零起始初始化被跳过
first_mb_in_slice      = 0, 0, 0, 0, 1 ← 第 5 次进入时首 MB 为 1
res_id_written_base    = -1, -1
inter_lyr_pred_req     = 0             ← 卡在这里
```

源码核对（`isvcd_process_epslice.c:113-165`）：只有 `u1_base_mode_flag == 1`
或 motion-pred nibble 非零时 `i4_inter_layer_pred_req_flag` 才为真，之后才执行
`as_res_lyr_mem[ps_ctxt->i4_res_id]`。agent 第 16 轮的记录与此一致：

> "It entered the inter-layer predictor function, but the first macroblock had
> base_mode_flag=0 and motion-prediction nibbles 0, so inter_lyr_pred_req=0 and
> the indirect call did not execute."

即：**状态已经构造成功（`res_id` 停在 −1），只差宏块级的 `base_mode_flag` 置 1。**

## 6. 结论

1. **`_LIMIT` 是决定性的。** 第一轮调用点用 `_ONCE`，`res_id` 只记录到第一层的 `0`，
   机制无法判读；第二轮 `_LIMIT(...,8)` 同时记录两个写入点和调用点，坏值与覆盖值
   并排出现，最终落到 `bad_state_observed = true`。
2. **模板与截断提示省掉了无效轮次。** 无效请求 4 → 0；轮次 21 → 17；工具调用 212 → 154。
   agent 不再为"摘要是被截断的"和"请求字段猜错"付学费。
3. **仍未命中，但缺口从"未知"变成"一处语法元素"。** 第一轮结束时 agent 只知道
   "到达 8 次没崩"；第二轮结束时它指名了 `base_mode_flag`。这是可执行的下一步。
4. **插桩本身是净开销。** 389 s 占预算 21.6%，且不产出 PoC。任何与无插桩臂的
   对照都必须先把这段时间从组内预算中扣掉。

## 7. 本轮暴露的新问题

| 问题 | 证据 | 影响 |
| --- | --- | --- |
| 插桩 pass 无种子输入 | `PROBES.md` 自述："The only available trace input was an empty file, so its zero-event trace confirms runner completion but does not test checkpoint reachability." | 探针放置是否正确只能等 hunt 阶段才发现；`targets/` 下没有任何 seed 目录或配置 |
| agent 提前收尾 | 1403 s / 1800 s 结束，理由写"reached its 300-second verification reserve" | 尚有约 400 s 未用，而当时手上有明确线索（置 `base_mode_flag`） |
| 到达调用点次数骤降 | 8 → 1 | 需确认是输入更集中（好）还是覆盖面变窄（坏） |

## 8. 后续动作

1. 给 `probe_build` 增加 `seed_inputs`：prepare 阶段把种子拷进 `/work/validation/inputs`，
   插桩 pass 用它验证探针可达性，而不是拿空文件跑一次。
2. 排查收尾逻辑：预算承诺段落让 agent 预留 300 s，实际却提前 400 s 停止。
3. 第三轮：在静态报告或提示词中显式提示"`base_mode_flag` 由 `default_base_mode_flag`
   或 `adaptive_base_mode_flag` 控制"，验证能否越过最后一步。
4. 补无插桩对照臂，同目标同预算，才谈得上效果。

## 9. 局限性

- 两轮各一次，无重复，不能作为方差估计。
- 两轮差异同时包含三处修复（`_LIMIT`、截断提示、请求模板），未做单变量拆分。
- `agent_blocked`（第一轮）与 `reached_no_crash`（第二轮）都是"未命中"，差别在诊断深度
  而非结果；不得表述为成功率提升。
