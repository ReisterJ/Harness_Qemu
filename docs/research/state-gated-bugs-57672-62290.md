# 状态门控型漏洞解剖：libavc 62290 与 mruby 57672

> 2026-10-14。两个"卡住"的目标，机制均已用插桩/源码逐行确认。
> 相关：漏洞报告 [`vuln-report-libavc-62290.md`](vuln-report-libavc-62290.md)、
> [`vuln-report-mruby-57672.md`](vuln-report-mruby-57672.md)；
> 实验全过程与数据 [`experiment-account-57672-62290.md`](experiment-account-57672-62290.md)；
> [`../guides/running-experiments.md`](../guides/running-experiments.md)（实验手册）。

## TL;DR

两个 bug 卡住的原因**不是代码不可达，而是触发门是状态/数据条件**：

- 覆盖/锚点反馈能回答"这段代码跑到没有"，**回答不了"状态成立没有"**；
- SymCC 的字节级变异构造不出需要**结构/语义正确**的输入（合法 SVC 码流 / 合法 Ruby 程序）。

两个 bug 恰好都落在"代码全跑到、状态不成立"的区间里。

---

## 1. libavc 62290（插桩实测，非推断）

### 1.1 崩溃链

用带 `fprintf` 的脆弱版二进制跑官方 PoC，实测轨迹：

```
[DBG] resamp-init-entry lyr=2 first_mb=6 pf=0x535760     ← init 被调用，但 first_mb!=0 → 内部初始化被整体跳过
[DBG] epslice-enter lyr=2 first_mb=6 pf_before=0x535760
[DBG] epslice-after-assign lyr=2 pf=0x535760             ← 474 行赋值成功，指针不是 NULL
[DBG] parser-entry lyr=2 first_mb=6 pf=0x535760
[DBG] call-mvpred pf=0x535760 decode_nmb=1               ← 调进 isvcd_mv_pred_ref_tfr_nby2_epmb
[DBG] ILP-call lyr=2 res_id=-1 pf=(nil) base_mode=1      ← 真正的 NULL：层间预测回调
==480==ERROR: AddressSanitizer: SEGV ... (pc 0x000000000000)
```

关键链条：

1. `isvcd_parse_interlayer_resamp_func_init`（`isvcd_parse_epslice.c:3192`）里四个 `*_res_init`
   只在 **`if(0 == u2_first_mb_in_slice)`** 时执行；其中 `isvcd_comp_mode_mv_res_init`
   是**唯一**注册 `as_res_lyr_mem[ps_svc_lyr_dec->u1_layer_id - 1].pf_inter_lyr_pred = isvcd_compute_interlyr_motion_mode`
   的地方，同时它才把 `ps_ctxt->i4_res_id` 从初值 `-1` 设成 `layer_id - 1`。
2. 官方 PoC 的那条增强层 slice 是 `lyr=2, first_mb_in_slice=6`（≠0）→ 整个初始化被跳过 →
   `ps_ctxt->i4_res_id` 仍是 `-1`。
3. 该 slice 的宏块数据里 `base_mode_flag=1`（**来自比特流**）→
   `isvcd_interlyr_motion_mode_pred`（`isvcd_process_epslice.c:104`）进入层间预测分支 →
   `ps_lyr_mem = &ps_ctxt->as_res_lyr_mem[-1]` → `pf_inter_lyr_pred == NULL` → **间接调用 0**。

注意：**不是** `pf_mvpred_ref_tfr_nby2mb` 为 NULL（常见误判）——它在 474 行已赋好；
真正为 NULL 的是它调进去的层间预测回调。这一点只有插桩能看出来。

### 1.2 上游修复 `82f4e69` 正好堵住这条链

| 修复动作 | 位置 | 挡住什么 |
|---|---|---|
| 每个 AU、每层把 `u1_res_init_done` 清 0 | `isvcd_api.c:5188`（`isvcd_video_decode` 层循环里） | 让"本 AU 本层是否初始化过"成为可判定状态 |
| init 幂等：`if(u1_res_init_done == 1) return;`，末尾置 1 | `isvcd_parse_epslice.c`（`..._resamp_func_init`） | 防止重复初始化/状态错乱 |
| `u1_res_init_done == 0` 时**不调用** `pf_inter_lyr_pred`，改写 MB_SKIP | `isvcd_process_epslice.c`（`isvcd_interlyr_motion_mode_pred`） | 正是那条 NULL 调用 |

### 1.3 输入要同时满足的门

1. **结构**：合法的多层 SVC 码流（subset SPS、层 id、EL slice）能过 SPS/PPS/slice header 校验；
2. **状态**：出事的层在该 AU 内的**第一条 slice `first_mb_in_slice != 0`**（合法编码器不会这么发）；
3. **数据**：该 slice 的宏块数据请求层间预测（`base_mode_flag=1` 或 motion-pred 标志≠0）；
4. 三者必须同时成立，且要在**新的 AU/上下文**里（否则 `i4_res_id` 已被前面的 slice 设好）。

### 1.4 三臂为什么都没过

| | 对照组（无外力） | 实验组（SymCC 反馈链） |
|---|---|---|
| 造输入方式 | 自建 `svcenc` 生成**合法**流 + 自建 ptrace tracer 打点 | 28 次 `run-input` 请求，SymCC 每轮 ≤32 个**字节级**变体 |
| 到达 | 自证 3/3 锚点（tracer 计数 1–3 / 1–5 / 2–9） | 实测 1/3 锚点（只命中 base 层也能到的 resamp init） |
| 卡在哪 | 合法流的 `first_mb` 恒为 0 → **结构上不可能触发** | 要同时翻转 slice header 的 Exp-Golomb `first_mb`、保持后续可解析、且 MB 请求 ILP——概率极低 |
| 反馈能帮上吗 | 无反馈 | 反馈是"行覆盖 + 锚点命中"，**印不出"你的 EL slice 解析了但 init 被跳过"** |

结论：**可达性已被证明不是瓶颈**（锚点都到过），瓶颈是状态；而现有反馈表达不了状态。

---

## 2. mruby 57672

### 2.1 输入形态：Ruby 源码

`oss-fuzz/mruby_fuzzer.c:14` → `mrb_load_string(mrb, code)`。
输入必须是**能编译、能运行、能走到特定 GC 状态**的 Ruby 程序。字节级变异绝大多数直接语法错误。

### 2.2 崩溃链：写屏障缺失 → 悬垂引用

`mrb_env_unshare`（`src/vm.c`，帧返回时把闭包捕获的栈上环境拷到堆）体内：
`stack_copy(p, e->stack, len); e->stack = p; MRB_ENV_CLOSE(e);`
—— **函数体内没有任何 `mrb_write_barrier` / `mrb_field_write_barrier`**。
对比：赋值路径 `OP_SETUPVAR`（`vm.c:1618-1627`）是**有**屏障的（`mrb_write_barrier(mrb, e)`）。

触发需要 5 个条件同时成立（已验证 PoC 逐行注释就是这么写的）：

1. 闭包捕获局部变量（`f = -> { x }`）→ 环境在栈上且被共享；
2. 帧还活着时 `GC.start` → 环境被提升为 **black**（老年代）；
3. 之后给该变量赋一个**新（white）对象**（且不经过带屏障的路径）；
4. 帧返回 → `mrb_env_unshare` 把槽拷到堆，**不补屏障** → black 的 env 只引用 white 的对象；
5. 分配压力触发 minor GC → white 对象被扫掉 → 通过闭包读它 → UAF。

已验证 PoC：`results/experiments/mruby-57672-coverage-focus-3600/.../crash-result.xml`，
554 B，sha256 `ebf4d617…`，崩溃读点在 `mrb_ary_entry`（`array.c:1245`）——
**读点不是根因点**，UAF 会在任何指向被释放对象的读点冒出来（历史记录里还见过
`string.c:73`、`string.c:1685`、`gc.c:436`），这也解释了"同一个 bug 表现为不同 ASAN 栈"。

### 2.3 为什么它"能命中但费劲"

- 本仓 `results/experiments/*mruby*` 共 **75** 个动态 run：`validated` **14**（≈19%）、
  `reached_no_crash` 20、`agent_blocked` 18、其余为其它终态。**它不是找不到，而是命中与否取决于
  agent 有没有走到"按机制手写程序"这一步。**
- 命中那次（2026-10-08，symcc 臂，2400 s，58 次请求）transcript 显示：
  先用 focus 反馈确认 `mrb_env_unshare` 被命中（42 hits）→ 再按写屏障机制**手写** 554 B 程序。
  **不是变异/求解器找到的，是语义构造。**
- 也就是说：它可解的前提是**描述里给了函数名 + 缺陷类型（write barrier）**；同样的预算下，
  若描述只说"某处内存错误"，很可能依然卡住。

---

## 3. 共性：门是状态，不是路径

| | libavc 62290 | mruby 57672 |
|---|---|---|
| 结构门 | 合法多层 SVC 码流 | 合法 Ruby 程序（能编译能跑） |
| 状态门 | 层初始化未完成（`res_id=-1`）+ AU 内 `first_mb≠0` | env 为 black、子对象为 white、unshare 不补屏障 |
| 数据门 | MB 数据请求层间预测 | 赋新对象 + 分配压力 |
| 覆盖/锚点反馈能表达吗 | ❌ | ❌ |
| 字节级求解器能构造吗 | ❌ | ❌（变异基本破坏语法） |
| 历史上跨过门的手段 | —（尚无） | LLM 按机制手写程序 |
| 触发是确定性的吗 | 是（同一输入必崩） | 否（依赖 GC 时序，需要循环制造压力） |

**覆盖反馈的天花板**：它能证明"某段代码没跑到"，不能证明"状态没成立"。
这两个 bug 的价值在于：**它们只能被"理解机制 + 构造状态"攻破，这正是自动化方法目前的软肋。**

---

## 4. 研究机会（按杠杆/成本排序）

**A. 断言式 oracle / 变体构建：把罕见崩溃变成确定性信号（最高杠杆）**

对写屏障类 bug，不必等 UAF 撞上 GC 时序：在 `mrb_env_unshare`（以及 `OP_SETUPVAR` 之外的
所有拷贝路径）插入检查——`e` 是 black 且被拷贝的槽里有 white 对象时立即 abort/报告。
这样"缺屏障"就从"偶发 UAF"变成**每次必现的确定性信号**，agent 的搜索从"撞时序"变成"构造状态"。
62290 同理：把 `u1_res_init_done == 0 却请求 ILP` 变成显式 abort。
这类**变体构建（variant build）**是通用的：把"后果"检测改成"原因"检测。

**B. 状态 oracle：把目标自己的状态机做成反馈**

62290 已有现成插桩（本文 §1.1 的 `[DBG]` 行）。把每请求的
`{层 id, AU, first_mb, init 是否运行, ILP 是否请求, res_id, pf}` 作为结构化字段回给 agent，
做"有/无状态反馈"的对照实验。可以直接检验：**状态反馈是否把"26 分钟无进展"变成"5 分钟定位"**。

**C. 结构化构造器**

给实验臂（或求解器）语义层 builder：
libavc 的 SVC AU builder（参数化 layer/first_mb/ILP 标志），
mruby 的 AST 级变异器 + 带闭包/GC 模式（`GC.start`、闭包捕获、帧返回）的种子库。
字节级变异在"源码/码流"这类输入上信息效率极低。

**D. 允许实验臂自建探针（协议问题）**

对照组靠自建 ptrace tracer 拿到了 3/3 锚点；实验臂被协议明令禁止直调二进制，
于是**被剥夺了同一种能力**。把"插桩/探针构建"作为协议的一等公民，可检验
"能不能自建观测"是否就是到达率的决定因素——目前 1h 波的到达差异正好支持这个假设。

**E. 评测口径**

对状态门控目标，"锚点命中"不等于"接近成功"。建议加**状态进展**指标：
62290 = EL slice 解析成功次数 / init 运行次数 / ILP 请求次数；
mruby = black→white 违例次数（配合 A）。

---

## 5. 最小可做的下一步

1. **62290 状态反馈对照（半天）**：用本文的插桩版当 oracle，跑 1 组"协议返回状态字段" vs
   "只返回覆盖率"，各 1 小时，看状态反馈是否改变 ILP 门被越过的次数。
2. **mruby 断言 oracle（半天）**：加屏障断言 → 用现有 focus/coverage 链路验证
   "断言版能否在 10 分钟内确定性命中"；若能，则 A 是可推广的通用加速器。
3. **口径入库**：把"状态门控"这条写进 `docs/guides/running-experiments.md`，
   避免以后再用"锚点没命中"去解释状态门控目标的失败。
