# arvo-62290 构建期插桩 + codex/luna 首轮实跑

## 1. 元数据

```text
date: 2026-10-27
record_status: complete
target: arvo-62290 (libavc SVC decoder, null-pointer-dereference)
candidate_id: candidate_001
model: codex 0.162.1 / gpt-6-luna / model_reasoning_effort=max
phase_timeout: 1800s（hunt），插桩 pass 单独计时
supervisor: 关闭
symbolic_execution: off
instrumentation: off（构建期插桩走 probe_build 通道，与 llvm provider 无关）
result_root: results/experiments/probe-instrument-20261027/arvo-62290/dynamic-20261027T110303Z
```

## 2. 实验问题

本轮不是效果对照实验，而是**机制可用性验证**：

```text
构建期插桩（agent 读静态报告 → 往 C 源码插 VPP_* 观察点 → 重编 → 运行取 trace）
在真实模型下能否产出可用的观察点，hunt 阶段能否据此看到运行时状态。
```

对照组（无插桩）留待后续。

## 3. 固定变量

- 目标镜像：`local/arvo-62290-symcc:20261014-cov2` + agent 层 codex 0.162.1
- 静态报告：`targets/arvo-62290/static_analysis.extreme-v1.json`（19 KB，含 root cause 与执行链）
- 普通执行入口：`/out/svc_dec_fuzzer_clean {input_file}`
- 检测器：ASan
- 构建预算：`probe_build.max_builds = 30`；插桩 pass 60 轮

## 4. 执行命令

```bash
VULN_PIPELINE_AGENT_BACKEND=codex \
VULN_PIPELINE_CODEX_MODEL=gpt-6-luna \
VULN_PIPELINE_CODEX_AUTH_FILE="$HOME/.codex/auth.json" \
.venv/bin/python -m harness.cli dynamic targets/arvo-62290 \
  --static-report targets/arvo-62290/static_analysis.extreme-v1.json \
  --model luna --instrumentation off --symbolic-execution off \
  --phase-timeout 1800 \
  --results-dir results/experiments/probe-instrument-20261027 \
  --dangerously-no-sandbox
```

## 5. 结果

| 指标 | 值 |
| --- | --- |
| 插桩 pass 耗时 | 316.5 s |
| 插桩 pass 构建次数 | 3（其中 1 次全量 5.9 s，后续增量 1.0 s） |
| hunt 阶段 | 1803 s 到时限（`agent_blocked`） |
| 工具调用 / 消息 | 212 / 22 |
| 迭代记录 | 21 轮 |
| 协议请求 | 51（10 次 build、37 次 probe、4 次 invalid） |
| probe 产出 trace 的 | 29 / 37，单次最多 862 个事件 |
| sanitizer 事件 | 0（未命中） |

### 5.1 插桩点

agent 从报告的执行链推出 6 个文件、24 个观察点，覆盖：

| 位置 | 观察点 | 作用 |
| --- | --- | --- |
| `isvcd_parse_epslice.c:3226-3231` | `resamp_first_mb` / `resamp_init_requested` / `resamp_init_branch` | 初始化只在 `first_mb_in_slice == 0` 时执行的闸门 |
| `isvcd_mode_mv_resamp.c:3108-3124` | `motion_init_base_res` / `motion_res_id` | 把 `i4_res_id` 置为 -1 的 base-resolution 分支 |
| `isvcd_process_epslice.c:117-171` | `motion_pred_enter` / `pred_layer_id` / `res_id` / `pf_inter_lyr_pred` / `inter_layer_pred_call` | 崩溃调用点本身 |
| `isvcd_parse_epslice.c:123-125, 1612-1617` | `epslice_enter` / `enh_cavlc_enter` / 各 flag | 到达增强层切片的路径 |
| `isvcd_intra_resamp.c:4637` | `populate_res_prms` | 填充 res 参数的入口 |

### 5.2 hunt 阶段实际看到了什么

`inter_layer_pred_call` 在 **8 次 probe 运行**中被命中，说明 hunt 确实进到了崩溃函数内部。同一次运行（`probe-34`）的读数：

```text
motion_res_id      = -1, 0, -1, 0, -1, 0, …      (resamp 内部，base-res 层每次都是 -1)
res_id             = 0                            (崩溃调用点)
pf_inter_lyr_pred  = 0x561b70                     (非空)
motion_init_base_res = 1, 0, 1, 0, …              (两层交替)
```

即：`-1` 在 resamp 里确实产生，但到调用点时上下文已经是 `0`，所以指针落在合法槽位、`pf_inter_lyr_pred` 非空，不会崩。要触发就需要让 `-1` 活到调用点。

这条因果链是"到达 ≠ 状态"缺口的直接证据，也说明插桩把原本只能靠读源码猜的东西变成了读数。

### 5.3 未命中的原因

不是插桩没选对，而是三处工程缺陷（均已修复，见第 6 节）：

1. 调用点用的是 `VPP_I_ONCE`，只记第一次循环。`res_id` 每层都变，真正有问题的那一层从未被写出（本轮只看到 `[0]`）。
2. trace 摘要每名保留 8 个值却不说明丢弃了多少，agent 在第 10 轮为此浪费一轮加标记。
3. `run-probe` 没有请求模板，前 3 次 probe 请求格式全错。

## 6. 本轮修复

| 缺陷 | 修复 | commit |
| --- | --- | --- |
| probe 通道无请求模板 | `probe-template.json` + PROBES.md 字段说明 + 未知字段回显 | `b3a86c968` |
| 摘要隐瞒截断 | `describe()` 输出 `… (+21 more)` 与处理建议 | `e08383d9a` |
| 插桩摘要未落盘 | `probe_build` 并入 `InstrumentationReport.manifest` | `e08383d9a` |
| `_ONCE` 丢掉逐层变化 | 新增 `*_LIMIT(name, value, n)`，提示词明确二者选择 | `300962b03` |
| 头文件在 `-Werror` 下报 unused-function | 静态辅助函数改 `static inline` | `300962b03` |

## 7. 后续动作

1. 用修好的版本重跑一轮，重点看 `res_id` 是否能显示出 `-1` 出现在调用点之前的哪一层。
2. 补对照组（同目标同预算、`probe_build` 关闭），才能比较"有 trace"与"无 trace"的差别；本轮不能作为效果证据。
3. 插桩 pass 的 316 s 是纯开销，对照实验里必须从总预算中扣除，否则比较不公平。

## 8. 局限性

- 单次运行，无重复，无对照臂。
- `--phase-timeout 1800` 让 agent 在预算末尾收尾（`agent_blocked` 是预期状态，不是失败）。
- 插桩质量由单个模型单次决定，未评估方差。
