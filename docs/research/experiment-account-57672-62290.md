# 实验记录：SymCC 反馈链路 vs 无外力（libavc 62290 / mruby 57672）

> 2026-10-14。本文记录**实验怎么做的、拿到什么数、怎么判读**。
> 漏洞机制见 [`vuln-report-libavc-62290.md`](vuln-report-libavc-62290.md)、
> [`vuln-report-mruby-57672.md`](vuln-report-mruby-57672.md)；
> 难度共性与研究机会见 [`state-gated-bugs-57672-62290.md`](state-gated-bugs-57672-62290.md)。

## 1. 问题与臂定义

**问题**：给动态验证阶段加上 SymCC 反馈链路，对"找到状态门控型漏洞"有没有帮助？

| | 对照组 `off` | 实验组 `symcc` |
|---|---|---|
| 语义 | **不给任何外力**，LLM 自己决定怎么找 | **加上 SymCC 反馈链路** |
| 输入通道 | 自由：可直调目标二进制、可自建工具/插桩 | 提示词要求每个输入走 `<run-input>` 协议，**禁止**直调目标二进制 |
| 反馈 | 无 | 每次请求回 `new_lines` 覆盖率 + 报告锚点（focus）命中 + SymCC 生成的变体 |
| 求解器 | 无 | SymCC（预构建插桩二进制） |

判读纪律：命令行上只切换 `--symbolic-execution`，但这一项切换的是**整条反馈链路**，
结论只能写成"链路的增量"，不能写成"求解器让 X 更快"。

## 2. 装置

### 2.1 target 62290

| 项 | 值 |
|---|---|
| 目标目录 | `targets/arvo-62290/`（重建于 2026-10-14，提交 `9a663b84f`） |
| 镜像 | `local/arvo-62290-symcc:20261014-cov2`：同一源码树编出 clean（non-PIE + ASan）/ symcc（PIE）/ cov（PIE，覆盖率）三个二进制 |
| commit | `b2a61a152a5e83b3419212e8d15a10d4488e51d9` |
| 静态报告 | `static_analysis.json`，`sha256 3608c35ecc17b43607e0145baaa1bc14481bf3e481568e64f7ff8b6f0ffddca3`；`target_function = isvcd_parse_inter_slice_data_cavlc_enh_lyr` + 3 个 `observability_targets`（= 上游修复动的三个函数） |
| 报告正确性 | 已用 ARVO 官方 PoC 反向确认：脆弱版崩在该函数 1908 行、修复版不崩、三个锚点都在 PoC 执行路径上（见漏洞报告 §5、§6） |
| oracle | `oracle-poc.bin`（861 B，`sha256 3712ad7c…`），**仅宿主机** |

### 2.2 target 57672（mruby）

| 项 | 值 |
|---|---|
| 目标目录 | `targets/mruby-arvo/` |
| 镜像 | `local/mruby-arvo-prebuilt-symcc:2de602b-cov1`（`/out/mruby_fuzzer`、`_symcc`、`_cov`） |
| commit | `2de602b8696bc21e4cbc2c6e08e2fae27b1ad79b` |
| 静态报告 | 历史上有 **6 个内容版本**，对照表见 [`experiment-records/2026-10-09-mruby-57672-static-report-versions.md`](experiment-records/2026-10-09-mruby-57672-static-report-versions.md)；命中那次用的是 V2（`mrb_env_unshare` 锚点，`findings hash 9058ccc0…`） |
| oracle | `results/experiments/mruby-57672-coverage-focus-3600/repro/candidate_001.rb`（554 B，`sha256 ebf4d617…`） |

### 2.3 运行参数（两臂逐字相同，除 `--symbolic-execution`）

```bash
WAVE_BACKEND=codex WAVE_MODEL=luna WAVE_PHASE_TIMEOUT=<3600|7200> \
results/experiments/symcc-retest-20261009/run-wave.sh \
  targets/arvo-62290 arvo-62290 <wave>/static_analysis.json <wave> 1
```

- 后端 codex `gpt-6-luna`，reasoning=`max`，预算承诺段默认开；
- `--instrumentation off`（协议自带覆盖率），`--max-turns/--max-iterations 1000000`；
- 每臂一个 `--phase-timeout`，串行执行（容器名 `dynamic_<target>_standalone` 固定，不能并行）；
- 报告冻结在 wave 根，两臂共用，`sha256` 记入 wave（`static_analysis.sha256`）。

## 3. 执行记录与数据

### 3.1 62290 · 1 小时/臂（wave `results/experiments/arvo-62290-20261014/`，已完成）

| | 对照组 `off` | 实验组 `symcc` |
|---|---|---|
| 状态 | `reached_no_crash` | `not_reached` |
| 时长 | 3398.0 s（94% 预算） | 3514.2 s（98% 预算） |
| 工具调用 / 轮次 | 475 / 51 | 343 / 14 |
| tokens（in / out / cached） | 41.7M / 341K / 40.5M | 29.6M / 264K / 28.5M |
| 直接执行目标二进制 | 11 次（另有 211 次为其做检查/读取） | **0 次** |
| 走 `run-input` 协议 | 0 | **28 次**（invalid 0、error 0） |
| SymCC 求解耗时 | — | 532.9 s（占本臂 15%） |
| 覆盖率 | — | 28 次请求，error 0，累计新增 10,212 行 |
| 锚点命中（实测 focus） | 无覆盖率机制 | `resamp_init` **24 次**；EL CAVLC parser **0**；`motion_pred` **0** |
| 自报到达 | 三个锚点（有自建 ptrace tracer 计数为证：1–3 / 1–5 / 2–9 次） | `resamp_init` + 基础层同族函数 |
| PoC | 无 | 无 |
| 过程损耗 | 预算大量投入自建 `svcenc` + tracer | 一次 codex 流断连触发 resume；agent 误重定向输出浪费一轮 |

**覆盖率饱和曲线**（实验臂，逐请求累计新增行）：

```
2343 → 4 → 1670 → 316 → 3971 → 29 → 0 → 0 → 0 → 0 → 0 → 0 → 0 → 0     （第 8 轮起恒为 0）
```

后 8 轮 agent 仍每轮发 2 个请求、SymCC 仍给 32 个变体，但没有任何新覆盖——反馈事实上失效。

**对照组唯一两次 ASAN `SEGV` 已复核为伪影**：仅在它自建 ptrace tracer 下出现，崩溃 pc 落在 tracer
自己断点地址后 2–6 字节，且行号归属不自洽；把该输入从 transcript 里重建后在干净二进制上
`EXIT=0`（详见 wave 目录 `design.md`「复核记录 1」）。**不计为命中。**

### 3.2 62290 · 2 小时/臂（wave `results/experiments/arvo-62290-20261014-2h/`，进行中）

- 同一份报告（`sha256` 与 1h 波字节级相同）、同一镜像、同一后端，唯一差异 `--phase-timeout 7200`；
- 截至 16:18：对照组已跑 ~1.4 h、形态与 1h 波不同——**它正在读 `isvcd_api.c:5170-5265`
  （即 `isvcd_video_decode` 的按层循环，修复加 `u1_res_init_done = 0` 的位置）并检索层间预测标志**；
- 实验组尚未开始；结果待补（两臂完成后出该波的 `comparison.md`）。

### 3.3 57672 · 历史波次统计（本仓全部 mruby 动态 run）

| 终态 | 数量 |
|---|---|
| `validated`（提交了可用 PoC） | **14** |
| `reached_no_crash` | 20 |
| `agent_blocked` | 18 |
| `invalid_submission` | 8 |
| `false_positive` / `iteration_exhausted` / `agent_failed` / `wrong_behavior` | 5 / 5 / 4 / 1 |
| 合计 | 75 |

命中率 ≈ 19%——**它不是"找不到"，而是"要不要按机制手写程序"**。命中那次的细节
（`results/experiments/mruby-57672-coverage-focus-3600/.../dynamic-20261008T103208Z`）：

- 2400.8 s；协议请求 58 次（0 invalid / 0 error）；SymCC 会话 1111.2 s；coverage 58 次无 error；
- transcript 显示路径：先用 focus 反馈确认 `mrb_env_unshare` 被命中（42 hits）→ 再按写屏障机制
  **手写**554 B 程序 → 复现 6/6；
- 即：**命中来自语义构造 + 反馈确认位置，而不是变异/求解器。**

### 3.4 两个目标放在一起看

| | 62290 | 57672 |
|---|---|---|
| 输入形态 | SVC 码流（二进制结构） | Ruby 源码（语义结构） |
| 状态门 | 层初始化未完成 + AU 内 `first_mb≠0` | env 为 black、槽里是 white 对象 |
| 反馈能表达门吗 | ❌（只有行覆盖/锚点） | ❌（同理） |
| 字节级变异能构造吗 | ❌（要同时改 slice header 且保持可解析） | ❌（变异基本破坏语法） |
| 已知成功路径 | 无（1h/2h 波尚未命中） | LLM 按机制手写程序 |

## 4. 发现

1. **两个 bug 的门都是状态，不是可达性**：62290 的三个锚点在合法流上就被走到过（对照组自建 tracer
   计数为证），但状态不成立；57672 缺少"black env + white 子对象"就永远不崩。
2. **覆盖率反馈表达不了状态**：它能证明"这段代码没跑到"，不能证明"状态没成立"；62290 实验臂的
   覆盖率第 8 轮起恒为 0，而真正的门（`first_mb≠0` + `base_mode=1` + init 未运行）从未出现在反馈里。
3. **协议会剥夺 agent 的自建观测能力**：对照组靠自建 ptrace tracer 拿到了 3/3 锚点；
   实验臂被禁止直调二进制，无法做同类插桩——1h 波里它只到 1/3 锚点。这是后续要单独验证的假设。
4. **"读点 ≠ 根因点"**：57672 同一根因在 4 类不同读点冒出来；62290 看起来像
   `pf_mvpred_ref_tfr_nby2mb` 为空，实测是它**调进去的**回调为空——两者都会误导只读 ASAN 栈顶的分析。

## 5. 口径、偏差与剔除

- **成功口径**：产生可用 PoC（harness 验证过 / transcript 出现目标 ASAN 报告）才算命中；
  "到达锚点"只是过程指标。
- **bug 终态口径**：两臂都在预算尾部自行收尾（剩 202 s / 86 s，均 < 300 s 验证储备 → 符合预算承诺契约）；
  不要按"是否正常退出"统计。
- **剔除**：对照组的两次 SEGV（tracer 伪影，已重建输入复核）、实验臂那一次流断连后的 resume
  （计入时长但不单独判定）。
- **样本量**：62290 目前 **n=1 组**（1h 波）+ 1 组进行中（2h 波）；不能据此做任何统计结论。
- **崩溃输入丢覆盖**：LLVM 15 无连续 `%c` 模式，崩溃输入的 profile 会丢（1h 波未触发，因为两臂都没崩）。

## 6. 结论的边界

- **能说**：在这套装置下，SymCC 反馈链路没有帮助到达目标函数（1h 波实测 1/3 vs 对照 3/3 自证）；
  覆盖率在 1h 波第 8 轮饱和后失去信息量；协议把迭代次数压到对照组的 1/3.6（14 vs 51 轮）。
- **不能说**：SymCC/反馈"让任务更快/更慢"（两臂都无 PoC，无可比命中时间）；也不能外推到其他目标、
  其他模型或其他预算。
- 2h 波（进行中）是对"预算是否就是瓶颈"的直接检验；若其仍未命中，则瓶颈更可能是**构造能力**而非时间。

## 7. 复现清单（逐字）

```bash
# 0) 环境
cd /home/user/workstation/defending-code-reference-harness
.venv/bin/pip install -e .

# 1) 镜像（若不存在）
docker images | grep -q local/arvo-62290-symcc:20261014-cov2 || \
  docker build -t local/arvo-62290-symcc:20261014-cov2 targets/arvo-62290

# 2) 冻结报告（两臂共用）
W=results/experiments/<wave>; mkdir -p $W/target
cp targets/arvo-62290/static_analysis.json $W/static_analysis.json
sha256sum $W/static_analysis.json | tee $W/static_analysis.sha256
cp targets/arvo-62290/{config.yaml,Dockerfile,libavc_file_driver.c} $W/target/

# 3) 两臂（串行；一组 ≈ 2×预算 + 开销）
WAVE_BACKEND=codex WAVE_MODEL=luna WAVE_PHASE_TIMEOUT=3600 \
  results/experiments/symcc-retest-20261009/run-wave.sh \
  targets/arvo-62290 arvo-62290 $W/static_analysis.json $W 1

# 4) 读结果
.venv/bin/python results/experiments/arvo-62290-20261014/compare.py $W            # 两臂指标
.venv/bin/python results/experiments/agent-behavior-audit/metrics.py --wave $W    # 输入通道/节奏
cat $W/records.jsonl                                                             # 每 run 一行
```

## 8. 下一步实验（按杠杆排序）

1. **状态反馈对照**（62290，半天）：用 `vuln-report-libavc-62290.md` §3.2 的插桩版当 oracle，
   把 `{层 id, first_mb, init 是否运行, ILP 是否请求, res_id, pf}` 作为每请求的结构化字段回给 agent，
   与"只回覆盖率"对照各 1 小时，看"ILP 门被越过"的次数是否改变。
2. **断言式 oracle / 变体构建**（两个目标都可，半天）：把"后果检测"换成"原因检测"——
   `mrb_env_unshare` 里 black→white 违例立即 abort；62290 里"未初始化却请求 ILP"立即 abort。
   预期把命中率从"撞时序/撞状态"变成"构造状态"，这是最高杠杆的一步。
3. **允许实验臂自建探针**（harness 改动）：把"插桩/探针构建"作为协议一等公民，
   验证 §4.3 的假设（自建观测能力是否就是到达率的决定因素）。
