# arvo-62290 构建期插桩第三轮：种子输入与共享相位预算

## 1. 元数据

```text
date: 2026-10-29
record_status: complete
target: arvo-62290 (libavc SVC decoder, null-pointer-dereference)
candidate_id: candidate_001
model: codex 0.162.1 / gpt-6-luna / model_reasoning_effort=max
phase_timeout: 2400s（整相位，含插桩 pass）
static_report: targets/arvo-62290/static_analysis.extreme-v1.json
result_root: results/experiments/probe-instrument-20261029b/arvo-62290/dynamic-20261029T125116Z
baseline: 2026-10-29-arvo-62290-probe-instrumentation-round2.md
```

预算从 1800 提到 2400，是因为插桩用时现在计入总相位——这样 hunt 仍能拿到约 1800s，
与前两轮可比。

## 2. 实验问题

```text
上一轮记录的两个缺陷修复后：
  1) 插桩 pass 有种子输入，能否自证探针可达；
  2) --phase-timeout 是否真的约束整个相位。
agent 能否在"到达 → 状态"之外再推进一步？
```

## 3. 两个修复的验证

| 修复 | 观测 | 结论 |
| --- | --- | --- |
| 共享相位时钟 | 插桩 175.4s + hunt 2225.5s = **2400.9s**，正好等于 `--phase-timeout 2400` | 生效。第一轮 317+1804=2121s 超出 1800s 的问题不再出现 |
| 种子输入 | pass 用 `svc-two-layer-64x64.bin` 跑了一次 `probe-001`，在 `PROBES.md` 写下："reached slice setup, resolution parameter population, motion context initialization, enhancement CAVLC parser … `inter_layer_pred_req=0` for the first 8 macroblock checks. The conditional indirect-call probes below did not fire because the seed did not request inter-layer prediction." | 生效。探针可达性从"猜"变成"自证"，并主动说明哪些点仍为暗 |
| 副产品：插桩变快 | 389s → **175.4s**，构建 3 次 → **1 次** | 有种子后一次构建 + 一次 probe 就能收尾，不用反复试 |

种子的构造细节记在 `targets/arvo-62290/seeds/README.md`：编码器输出必须补 10 字节
fuzzer 控制头，其中第 9 字节决定 `tgtLayer`；取偶数时解码器只处理基础层，
SVC 检查点全部为暗——这是实测发现，不是推断。

## 4. 结果

| 指标 | 第一轮 | 第二轮 | 第三轮 |
| --- | --- | --- | --- |
| 状态 | `agent_blocked` | `reached_no_crash` | `agent_blocked`（用满 2225s） |
| 插桩 pass | 317 s / 3 构建 | 389 s / 3 构建 | **175 s / 1 构建** |
| hunt | 1804 s | 1403 s | 2225 s |
| 迭代轮次 | 21 | 17 | **25** |
| hunt 内的构建次数 | 10 | 8 | **17** |
| probe 请求 | 37 | 32 | **53** |
| 无效请求 | 4 | 0 | 0 |
| 工具调用 | 212 | 154 | 252 |
| 到达 `isvcd_interlyr_motion_mode_pred` | 是 | 是 | 是 |
| 到达间接调用 | 8 次 | 1 次 | 1 次（且 `req=1`） |
| `bad_state_observed` | 无 | 轮 13/14/16/17 | 轮 5/6 |
| sanitizer 事件 | 0 | 0 | 0 |

## 5. 关键读数：两半条件都单独达成过，但从未同时成立

`probe-054`（唯一一次带着 `req=1` 进入间接调用的运行）：

```text
inter_layer_pred_req  = 1            ← 第二轮缺的位，这次满足了
inter_layer_pred_call = 命中          ← 进了间接调用
res_id                = 0            ← 但索引不是 -1
pf_pred               = 0x569500     ← 指针合法，落在数组内
res_id_base_write     = -1, -1       ← base 层写入坏值
res_id_layer_write    =  0,  0       ← 增强层随后覆盖
```

对照第二轮：那一轮拿到了"跳过初始化 → `res_id` 停在 −1"，但 `req=0`；
这一轮拿到了"`req=1` 并进入调用"，但 `res_id=0`。

两个条件在各自的输入里都出现过，从未在同一次运行里同时出现。

## 6. agent 的收尾判断

第 25 轮的原话：

> "Probe-051 control reached the CAVLC enhancement parser and consumed one
> mb_skip_run=16 at bit offset 50..59; every predictor request stayed zero.
> Probe-052 first_mb=1 never reached the CAVLC parser and returned from EPSlice
> on deblock idc 4. … Next construct one non-skip macroblock with base_mode_flag=1
> in the valid start-zero stream to validate the request path, then retain the
> required nonzero start…"

即它已经定位到新的双向约束：

| 输入形态 | `res_id` | `req` | 结果 |
| --- | --- | --- | --- |
| `first_mb != 0`（跳过初始化） | −1 | 0 | 不崩，MB 全 skip |
| `first_mb == 0`（初始化执行） | 0 | 1 | 不崩，索引合法 |
| 需要：非 skip 宏块 + `base_mode_flag=1` + 跳过增强层初始化 | −1 | 1 | **未达成** |

`mb_skip_run=16` 说明当前种子流的宏块全是 skip，因此根本没有 `base_mode_flag`
可置位——这是第二、三轮共同卡住的真正原因，只是第二轮没看到。

## 7. hunt 内的重新插桩

17 次构建中有 16 次发生在 hunt 阶段（插桩 pass 只用 1 次）。agent 在运行中新增了
`init_site_*` 系列检查点（`init_site_eislice_late`、`init_site_epslice_header`、
`init_site_epslice_cavlc_parser` 等），用于确定 resamp 初始化究竟从哪个解析路径进入——
这是构建期一次插桩做不到的，也是本设计"运行期可改"的实证。

## 8. 结论

1. 两个工程修复都按设计生效，且都可测量（共享时钟误差 0.9s；插桩减半）。
2. 插桩把"猜为什么没崩"变成"命名下一个要动的语法元素"，且每一步都有读数支撑。
3. 仍未命中。卡点已从"缺一个 flag"细化为"缺一个非 skip 宏块且带 base_mode_flag"，
   同时发现 `first_mb != 0` 会被 EPSlice 以 deblock idc 4 提前拒绝——这是新的约束，
   前两轮都不知道。

## 9. 后续动作

1. 第四轮把已知结论写进提示词（`mb_skip_run` 导致全 skip；`first_mb != 0` 被 deblock
   拒绝），验证能否越过最后一步。这会让实验偏向"人工给知识"，需要同时记录对照。
2. 若要提升单轮成功率，更根本的做法是让 agent 直接构造非 skip 宏块的 CAVLC 语法，
   而不是在整帧上做字节级扰动——当前 25 轮里大部分时间花在重新生成合法码流上。
3. 补无插桩对照臂。

## 10. 局限性

- 单次运行，无重复；与前两轮的差异同时包含多处改动（种子、共享时钟、`_LIMIT`、模板），
  未做单变量拆分。
- 三种状态（`agent_blocked` / `reached_no_crash` / `agent_blocked`）都是未命中，
  差别在诊断深度，不能表述为成功率变化。
- 预算不同（1800 vs 2400），hunt 侧可比但总耗时不可比。
