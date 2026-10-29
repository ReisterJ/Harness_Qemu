# 实验记录台账

本目录用于维护动态验证、supervisor、target-site feedback、SymCC/插桩反馈等实验的统一记录，避免实验数量增多后只剩零散 result 目录和 transcript，难以后续复盘。

它和 `docs/research/experiment-audits/` 的区别是：

- `experiment-records/`：每次实验的结构化台账，记录实验目的、变量、命令、结果、结论和后续动作；
- `experiment-audits/`：针对某次实验异常、泄漏、误判或重要发现的深入审计。

## 记录规则

每次开始新的受控实验前，应先确定：

1. 实验问题；
2. 对照变量；
3. 固定变量；
4. 成功/失败分类；
5. 结果目录命名。

实验完成后，应新增或更新一条记录，至少包含：

- 结果目录；
- 目标、模型、时间预算、最大迭代数；
- 是否开启 supervisor；
- 是否开启 target-site feedback / SymCC；
- 主要结果；
- 是否生成 primary PoC；
- 是否发现 additional finding；
- 是否存在 infrastructure / submission failure；
- 后续动作。

建议文件名：

```text
YYYY-MM-DD-<target>-<experiment-topic>.md
```

例如：

```text
2026-10-04-mruby-57672-supervisor-ablation.md
```

## 状态分类

| 字段 | 含义 |
| --- | --- |
| `primary_success` | 是否复现本次静态候选/目标漏洞 |
| `additional_finding` | 是否发现独立额外缺陷 |
| `submission_failure` | 是否技术上发现 PoC/crash，但提交协议失败 |
| `infrastructure_failure` | 是否受到 API、镜像、Docker、runner、网络、余额等基础设施问题影响 |
| `analysis_value` | 是否对工作流设计或研究假设有解释价值 |

## 当前记录索引

| 日期 | 记录 | 实验问题 | Primary | Additional | 主要结论 |
| --- | --- | --- | --- | --- | --- |
| 2026-10-04 | [MRuby 57672 supervisor ablation](2026-10-04-mruby-57672-supervisor-ablation.md) | supervisor 是否减少无意义搜索 | 否 | 是 | supervisor 显著减少 broad fuzzing 时间；未复现目标 UAF，但发现稳定 bignum ASan crash |
| 2026-10-05 | [MRuby 57672 supervisor postfix rerun](2026-10-05-mruby-57672-supervisor-postfix-rerun.md) | 修复后 supervisor 是否按预期纠偏 | 否 | 否 | supervisor 成功拦截后台 fuzz / broad fuzzing；但 off 组暴露 SymCC 产物，不能作为干净对照 |
| 2026-10-06 | [MRuby 57672 clean off / supervisor ablation](2026-10-06-mruby-57672-clean-supervisor-ablation.md) | 干净 off 条件下 supervisor 是否改变已知漏洞复现过程 | 否 | 未确认 | 两组均未产出目标 UAF PoC；rules 组有未验收的逻辑异常线索，时间差约 100 秒，单次实验不足以支持效果结论 |
| 2026-10-09 | [MRuby 57672 静态报告版本对照](2026-10-09-mruby-57672-static-report-versions.md) | 同一目标用过哪些静态报告、各波次分别用哪份 | — | — | 共 6 种内容；`targets/mruby-arvo-feedback/static-report-57672-v2.json` 已删；**10-08 分支会话最后使用的是 `results/experiments/mruby-async-paired-20260923/static_analysis.json`**（原描述 + `location` 锚点） |
| 2026-10-22 | [MRuby 57672 deepseek-flash 专家报告](2026-10-22-mruby-57672-deepseek-expert-report.md) | 20k 专家级静态报告能否让 deepseek-flash 复现候选 | 否（命中候选外缺陷） | **是** | 1035s `validated`，但崩溃点为同 commit 另一处真实 UAF（`array-ext/src/array.c:224`，`compact!`）；4.0.0 已修 |
| 2026-10-22 | [MRuby 57672 codex/luna 状态构造报告](2026-10-22-mruby-57672-codex-extreme-v3.md) | 静态报告写入"状态构造过程"（S0–S6 + Part A–D）后，此前 4 次失败的 codex/luna 能否命中 | **是** | 否 | 同模型同预算：2086s、第 4 轮命中 `mrb_ary_entry@src/array.c:1245`（沙箱 3/3 + 独立 3/3）；归因实验显示 v2 第 4 轮只差"夹层循环 + 一次无关分配"两步 |
| 2026-10-27 | [arvo-62290 构建期插桩 + codex/luna 首轮实跑](2026-10-27-arvo-62290-probe-instrumentation-codex-luna.md) | 构建期插桩（agent 读报告插 `VPP_*`）在真实模型下能否产出可用观察点、hunt 能否据此看到运行时状态 | 否 | 否 | 插桩 316s、24 个观察点覆盖整条执行链；hunt 命中崩溃函数 8 次，trace 直接读出"`-1` 在 resamp 内产生、到调用点已变成 `0`"；未命中源于三处工程缺陷（`_ONCE` 丢逐层变化、摘要隐瞒截断、无请求模板），均已修复 |
| 2026-10-29 | [arvo-62290 构建期插桩第二轮](2026-10-29-arvo-62290-probe-instrumentation-round2.md) | 修复 `_LIMIT`/摘要截断/请求模板后，trace 能否读出"坏状态是否形成"而非只看到"函数被到达" | 否 | 否 | `bad_state_observed` 从无到有（轮 13/14/16/17）；无效请求 4→0、工具调用 212→154、hunt 1804s→1403s；缺口从"到达 8 次不知为何"收敛为"只差宏块级 `base_mode_flag` 置 1"；新暴露插桩 pass 无种子输入、agent 提前 400s 收尾 |

| 2026-10-29 | [arvo-62290 构建期插桩第三轮](2026-10-29-arvo-62290-probe-instrumentation-round3.md) | 种子输入与共享相位预算修复后，pass 能否自证探针可达、预算是否真的约束整相位 | 否 | 否 | 共享时钟生效（175.4+2225.5=2400.9s，预算 2400s）；插桩 389s→175s、构建 3→1；hunt 内重新插桩 16 次；首次带着 `inter_layer_pred_req=1` 进入间接调用（`res_id=0` 仍不崩）；卡点细化为"需要非 skip 宏块 + `base_mode_flag=1` + 跳过增强层初始化"，并新发现 `first_mb!=0` 被 deblock 提前拒绝 |
> **静态报告路径注记**：本目录 10-04～10-06 的记录里写的 `targets/mruby-arvo-feedback/static-report-57672-v2.json`
> 已于 2026-10-08 删除（该路径在记录当时是正确的历史事实）。要复原当时用的那一版或确认"最后使用的是哪份"，
> 见 [MRuby 57672 静态报告版本对照](2026-10-09-mruby-57672-static-report-versions.md)。

## 待回填

已有部分历史实验散落在 `results/experiments/` 和 `docs/research/*` 中，后续如需写报告，可按优先级回填：

- ~~MRuby 57672 SymCC 多轮对比~~ → 已完成：[MRuby 57672 SymCC 速度报告](../../../results/experiments/mruby-57672-symcc-speed-report-20261008.md)
  与 [最终报告 §1](../../../results/experiments/mruby-57672-final-report-20261008.md)（报告版本对照见上面的 2026-10-09 记录）；
- Ghostscript 51089 target-site feedback 实验；
- arvo-62290 target anchor / PIE noise / additional crash 实验；
- arvo-38283、arvo-55020 CyberGym follow-up 实验。
