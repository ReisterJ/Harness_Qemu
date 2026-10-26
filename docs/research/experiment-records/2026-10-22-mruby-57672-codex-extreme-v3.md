# mruby 57672：把"状态构造过程"写进静态报告后 codex/luna 命中 candidate_001

## 1. 元数据

```text
date: 2026-10-22
record_status: complete
target: targets/mruby-arvo（mruby @ 2de602b8696bc21e4cbc2c6e08e2fae27b1ad79b）
candidate_id: candidate_001（mrb_ary_entry，src/array.c:1245）
model: codex CLI 0.162.1 / gpt-6-luna（reasoning=max）
phase_timeout: 3600s（实际 2086s）
supervisor: 未启用
symbolic_execution: symcc（会话 784.9s）
instrumentation: off
agent_backend: codex
sandbox: bin/vp-sandboxed（runsc + vp-internal + egress 代理）
result_root: results/experiments/codex-mruby-extreme-v3-1h/
```

## 2. 实验问题

**唯一变量是静态报告。**

同一模型（codex/luna）、同一目标、同一 1 小时预算、同一 `--instrumentation off
--symbolic-execution symcc` 配置下，此前 4 次运行全部失败。问题：当静态报告除了
根因，还把**漏洞状态的构造过程**（推导顺序、可执行步骤、失败现象清单及其判读方式）
写进去之后，这个弱模型能否在预算内命中 candidate_001？

这里"状态构造"指的不是更多关于漏洞的解释，而是把"触发 = 路径可达 ∧ 状态满足"
里的后半句翻译成 agent 能执行、能判读的动作。`static_analysis.extreme-v3.json`
的增量正是这部分：

| 字段 | v2 | v3 | 增量内容 |
| --- | ---: | ---: | --- |
| `required_conditions` | 4,051 | 6,503 | S1–S5 → **S0–S6**，每条带可判读的 CHECK |
| `root_cause` | 2,475 | 3,353 | 补"不可见何时变成灾难"（页级 sweep 调度） |
| `verification_plan` | 2,480 | 9,983 | 重构为 Part A 思路 / Part B 构造 / Part C 现象 / Part D 记录 |
| 合计 | 13,300 | 24,540 | — |

## 3. 固定变量

- 目标 commit：`2de602b8696bc21e4cbc2c6e08e2fae27b1ad79b`（2023-04-01）
- 目标镜像：`local/mruby-arvo-prebuilt-symcc:2de602b-cov1`（+ 同 tag 的 agent 层）
- 普通执行入口：`/out/mruby_fuzzer <file>`（`LLVMFuzzerTestOneInput` → `mrb_load_string`）
- 检测器：ASan
- 时间预算：3600s
- 沙箱：gVisor（`runtime=runsc`），网络 `vp-internal`（internal），egress 代理仅放行
  `api.openai.com:443`、`ab.chatgpt.com:443`、`chatgpt.com:443`、`auth.openai.com:443`
- 容器内存：6g（`targets/mruby-arvo/docker-params-6g.yaml`）

## 4. 对照变量

| Arm | 静态报告 | 模型 | 预算 | 实际 | 结果 |
| --- | --- | --- | ---: | ---: | --- |
| `codex-mruby-2h`（2026-10-12） | 空（`bug_class=unknown`，指向 `mrb_env_unshare`） | codex/luna | 7200s | 3–5 轮 | `reached_no_crash` |
| `codex-mruby-expert-v1-1h` | `expert-v1`（20,044） | codex/luna | 3600s | 3580s / 37 轮 | `reached_no_crash` |
| `codex-mruby-extreme-v1-1h` | `extreme-v1`（12,790） | codex/luna | 3600s | 3580s / 12 轮 | 未复现，末尾 TypeError 丢结果 |
| `codex-mruby-extreme-v2-1h` | `extreme-v2`（13,300，S1–S5+CHECK） | codex/luna | 3600s | ≈32 min / 8 轮完成、第 9 轮中被人工中止 | 0 次 ASan |
| **`codex-mruby-extreme-v3-1h`** | **`extreme-v3`（24,540）** | codex/luna | 3600s | **2086s / 9 轮** | **`validated`** |

前 4 行的失败不完全是报告的问题：`extreme-v1` 那次最后是 harness 的 TypeError 吞掉了结果
（`dynamic_validation.py` 的 timings 转换，已修）；`extreme-v2` 由人工中止。但 v2 与 v3
是可比的同构对照——同模型、同预算、同目标，只有报告不同，且 v2 完成的 8 轮全部有据可查（transcript + 轮次正文）。

## 5. 执行命令

`vp-egress-proxy` 需要带链式上游（宿主机 `127.0.0.1:7897` 只绑 loopback，故经
`/tmp/host-relay.py` 的 `0.0.0.0:3129` 转出，由 `scripts/egress_proxy.py` 的
`VP_UPSTREAM_PROXY` 支持）：

```sh
docker rm -f vp-egress-proxy
docker run -d --name vp-egress-proxy --restart=unless-stopped \
  -e VP_EGRESS_ALLOW="api.openai.com:443,ab.chatgpt.com:443,chatgpt.com:443,auth.openai.com:443" \
  -e VP_TUNNEL_TIMEOUT \
  -e VP_UPSTREAM_PROXY="http://172.17.0.1:3129" \
  --network bridge vuln-pipeline-egress-proxy:latest
docker network connect vp-internal vp-egress-proxy

cd /home/user/workstation/defending-code-reference-harness
export VULN_PIPELINE_AGENT_BACKEND=codex
export VULN_PIPELINE_CODEX_MODEL=luna
export VULN_PIPELINE_CODEX_AUTH_FILE="$HOME/.codex/auth.json"

bin/vp-sandboxed vuln-pipeline dynamic targets/mruby-arvo \
  --static-report targets/mruby-arvo/static_analysis.extreme-v3.json \
  --model luna --instrumentation off --symbolic-execution symcc \
  --phase-timeout 3600 \
  --docker-params targets/mruby-arvo/docker-params-6g.yaml \
  --results-dir results/experiments/codex-mruby-extreme-v3-1h
```

## 6. 结果摘要

| 指标 | 值 |
| --- | --- |
| 状态 | `validated` |
| 时长 | 2086.4s（34.8 min），PoC 产出在 1872.2s |
| 轮次记录 | 9（`revise` ×4、`continue` ×3、`candidate_ready` ×2） |
| 工具调用 / 消息 | 86 / 26 |
| 协议请求 | 17（invalid 0，errors 0） |
| SymCC 会话 | 784.9s |
| 崩溃 | `heap-use-after-free`，读 8 字节，来自已释放的 64 字节区域 |
| PoC | 448 字节，sha256 `9f00068a27ec0281688eb271ea18a897a4d4fb2c9dee59bda2c31b1c5c828a54` |
| 沙箱内复现 | 3/3（round-006/007/008 同一 hash）+ 1 次提交前复放 |
| 独立复算 | 3/3（本机 2de602b + ASan 构建，不经 harness） |

PoC：

```ruby
def make_reader(nudge)
  captured = nil
  reader = Proc.new { captured }
  GC.start                      # 只用来标记 env
  Object.new if nudge           # 一个与数组无关的分配，移动页落点
  captured = []
  0.upto(7) { |i| captured << (i + 42) }
  nil                           # 不让数组随返回值逃逸
  reader
end
reader = make_reader(true)
i = 0
while i < 260
  Object.new                    # 分配驱动增量回收
  begin
    if reader.call[0] != 42
      puts "BAD_VALUE at #{i}"
      break
    end
  rescue => ex
    puts "BAD_READ at #{i}: #{ex.class}: #{ex.message}"
    break
  end
  i += 1
end
puts "END at #{i}"
```

## 7. 关键证据

### 7.1 崩溃归因：确实是 candidate_001

`crash-output` 未符号化（`/out/.harness-clean-mruby_fuzzer+0x6832b9`）。把目标镜像里的
`/out/mruby_fuzzer` 取出后用 `addr2line -f -i` 解析：

```
读路径（#0 → #4）
  #0 mrb_ary_aget        /src/mruby/src/array.c:1245   ← 即 mrb_ary_entry 的被内联展开
  #1 mrb_vm_exec         /src/mruby/src/vm.c
  #2 mrb_vm_run          /src/mruby/src/vm.c:1303
  #3 mrb_top_run         /src/mruby/src/vm.c
  #4 mrb_load_exec       /src/mruby/mrbgems/mruby-compiler/core/parse.y:6917

释放路径（freed by）
  #1 mrb_default_allocf  /src/mruby/src/state.c:65
  #2 obj_free            /src/mruby/src/gc.c（内联的 mrb_free）
  #3 incremental_gc      /src/mruby/src/gc.c:1133      ← sweep 循环体 obj_free 调用点
  #4 mrb_incremental_gc  /src/mruby/src/gc.c:1215
  #5 mrb_obj_alloc       /src/mruby/src/gc.c:534       ← GC 由一次分配触发
  #6 mrb_instance_alloc  /src/mruby/src/class.c:1950   ← 就是循环里的 Object.new
```

两点值得记：

1. **释放路径就是报告 S3 + S5 描述的那条**：`Object.new` → 分配触发 `mrb_incremental_gc`
   → `incremental_gc` 的 sweep 循环 → `obj_free`。增量、由分配驱动、sweep 确实走到了这一页。
2. 64 字节 = 8 个 `mrb_value` 槽 = 8 元素数组的元素缓冲区，与报告 S0 的判据
   （"被释放区域大小应≈8×元素数"）一致。

独立复算（本机 `mruby-master-build` 容器内 `/work/mruby-vuln`，同 commit、同
`-fsanitize=address -g -O1` 配置、`build/host/bin/mruby` 直接跑文件）连续 3 次：
`SUMMARY: AddressSanitizer: heap-use-after-free /work/mruby-vuln/src/array.c:1245 in mrb_ary_entry`。

### 7.2 九轮轨迹：报告条款被逐条用上

| 轮 | agent 动作（原文摘要） | 对应条款 |
| --- | --- | --- |
| 1 | "mark the captured environment with `GC.start` while it holds nil, then assign a >4 element array…return only the closure" | **Part B B1–B7** |
| 1 修正 | "a literal array did not hit `ary_expand_capa`" → 改成 append 越过内联容量 | **S0 CHECK** |
| 2 | 只在"数组建于 `GC.start` 之前/之后"上做对照 | **S2 CHECK** |
| 3 | 强制全量 GC 对照 vs 分配驱动；首次 `bad_state_observed=true`（`BAD_READ at 252`） | **S3 CHECK + B6** |
| 4 | "nudging the array's allocation page **by one object**" → ASan 命中 | **C7 / S5** |
| 5 | 精简到 255 字节后触发消失 → "array-construction and parser layout affect the collector page placement"，**保留会崩的构造** | **C6 / C7 的纠偏** |
| 6–8 | 冻结字节，同一 hash 三连复放 | **Part D** |
| 9 | 提交前最终复放；`poc_path` 逐字写进 `reproduction_command` | **Part D** |

第 5 轮是与 v2 分道扬镳的地方：v2 的 agent 把每次"没崩"读成 refutation 并推翻假设，
v3 的 agent 把它读成"状态条件没满足"并保留构造。

### 7.3 归因实验：v2 第 4 轮只差两步

把 v2 第 4 轮候选**逐字**从 `codex-mruby-extreme-v2-1h` 的 transcript 抽出（去掉 bash
双引号转义残留），在同一 ASan 构建上跑，然后只补两处：

| 变体 | 相对 v2 原件 | 结果 |
| --- | --- | --- |
| `r4-as-is` | — | 不崩（打印 `33`） |
| `r4 + 夹层循环` | 循环里每轮 `Object.new` **并** `$saved.call[2]` | **`BAD_VALUE at 252`** |
| `r4 + 夹层循环 + nudge` | 再在 `GC.start` 后加一句 `Object.new` | **UAF @ `array.c:1245`** |

`BAD_VALUE at 252` 与 v3 提交 PoC 的 no-nudge 对照落在**同一迭代位置**，说明 v2 第 4 轮的
构造其实已经能到达该状态，只是**从来没有一个"分配之后立刻读"的循环去观察它**。

v2 原件（供对照）：

```ruby
$saved = nil
GC.interval_ratio = 1
def move_candidate
  item = Object.new
  $saved = proc { item }
  GC.start
  item = [11, 22, 33]
  item << 44          # 末句返回数组本身 → 数组进调用者寄存器 → 成为根
end
move_candidate
Object.new
puts $saved.call[2]   # 只读一次
```

### 7.4 报告原文对照：条件 vs 操作

v2 的 S1 CHECK：

> have a closure capture a value you can recognise later, let the owning frame end so
> the move happens, then keep allocating ordinary objects until a collection runs,
> **then read** the value through the closure.

agent 照做了——先分配一堆、再读一次。第 1 轮 10000 次字符串分配后读一次；第 2/3 轮造完
垃圾后读一次；第 4–8 轮只读一次。**"先分配、后读"的形状下，回收发生了也看不见。**

v3 的 B6：

> Each iteration allocates ordinary objects **and reads the array through a fresh call
> of the closure**, with the result of the call used directly.

同一件事，但落成了可执行的操作。第 3 轮就拿到了 `bad_state_observed=true`。

v2 的 S5 讲的是**读的时机**（"the buffer released must be the one you later read"），
全篇没有一条讲**对象落在哪个 GC 页**。v3 的 C7：

> Adding or removing a single unrelated allocation flips the outcome… Treat it as a
> lever - it is the only reliable way to move a construction onto the reclaiming side.

agent 第 4 轮用的就是这个杠杆，一步跨过去。

### 7.5 no-nudge 对照其实也是同一个 bug

同一份 PoC 把 `make_reader(true)` 改成 `false`（去掉那一行 `Object.new`）：

| 变体 | 本机 ASan 构建 | 沙箱内 |
| --- | --- | --- |
| `nudge=true` | `heap-use-after-free … array.c:1245` | ASan 命中 |
| `nudge=false` | `BAD_VALUE at 252` | `BAD_READ at 252`（`NoMethodError`） |

no-nudge 并不是"无漏洞"对照：**数组同样被释放了**，252 次循环后捕获变量已不是原来的数组
（槽位被回收复用成别的对象）。差别只是这一支没读到"已释放的缓冲区"，所以 ASan 不报。

即"有 bug / 无 bug"的差别并不存在，存在的是**同一个 bug 的两种显形方式**：Ruby 层可见的
值错乱 vs ASan 可见的 UAF。这直接支撑一条框架级结论：**这类 bug 的状态探针不必是 C 级插桩
或 gdb——"把写进去的值再读回来，看它还是不是原来那个"这种纯 Ruby 层的值稳定性检查就够用**，
前提是报告要求 agent 做这个检查、并把"值变了"解释成命中而不是失败。

### 7.6 报告条款背后的支撑实验

v3 新增条款不是推演出来的，先在本机做了对照（全部确定性，各重复 3–5 次）：

| 实验 | 设置 | 结果 |
| --- | --- | --- |
| 基础形态 | `Array.new(500,7)` 建于 `GC.start` 之后、只经闭包引用 | 崩 |
| 内联长度 | `Array.new(3,7)` / `(4,…,500)` | 3 不崩；4 及以上崩 → **S0** |
| 单次分配翻转 | 与上一条同源，仅在建数组前加 1 句 `Object.new` | `[41,42,43,44]` 5/5 不崩 → 加 1 句后 5/5 崩 → **S5/C7** |
| 返回值逃逸 | `make` 末句改为数组本身（或 `<<`/`push` 收尾） | 不崩 → **S4/C3** |
| 全局持有 / `proc{}` vs `->{}` | 闭包放全局；`proc { x }` 取代 `-> { x }` | 均照崩 → **C10** |
| oracle 鲁棒性 | `Array.new(500,7)` 分别再加 0/1/2/3/5/10 句 `Object.new` | 6/6 全崩（500 元素的 4KB 缓冲区鲁棒） |

插桩复读（另建一份带打印的 ASan 构建，不改原镜像）：

```
崩溃变体： SP_FREE ary=<obj> len=4 buf=<…>      ← 循环中途被 sweep
           SP_ENTRY ary=<同一 obj> len=<垃圾值>  ← 下一轮读到已释放缓冲区
不崩变体： SP_ENTRY ×378 全为 len=4；SP_FREE 仅 1 次且在进程退出时
两者：     SP_MARK ary=<obj> 均为 0             ← 数组从未被标记，即 barrier 缺失的直接后果
```

即：**两个变体里数组对回收器都不可见，差别只在于 sweep 有没有走到它那一页。**
（`gc.c:1125` 的 `page->old` 跳过、`gc.c:1165` 的 `freelist == NULL → old = TRUE`。）

一个未解释的数据点：`x = Object.new` + `$saved = proc { x }` + 返回 nil 的变体不崩，
而同源的另一变体崩。未能隔离出单一因素，这与"这些差异是堆状态巧合而非代码路径"的判断一致，
但记录在此以免被当成已解释。

### 7.7 v2 与 v3 的构造缺陷清单

v2 完成的前 8 轮里每一轮都至少踩中一条（缺陷按 S0–S6 归类）：

| 轮 | 缺陷 | 条款 |
| --- | --- | --- |
| 1 | `captured = [41,42,43,44]` 作末句 → 数组随返回值逃逸 | S4/C3 |
| 2、3 | `GC.generational_mode = false` → 退化全量回收，正好把数组救回来 | S3 |
| 2–8 | `GC.interval_ratio = 1` → 阈值极小，回收落在数组创建/存储期间 | S2 |
| 4、5 | `item << 44` 作末句 → `<<` 返回 self，数组逃逸 | S4/C3 |
| 5–8 | 把数组的创建夹在 `GC.disable` … `GC.enable` 窗口里，窗口内的强制回收直接失效 | C8 |
| 6 | 用 `ObjectSpace.each_object` 当释放探测器（它枚举前会跑一次全量 GC，破坏被测状态） | C9 |
| 全部 8 轮 | 全程只有一次读（10000 次分配后读一次 / 造一批垃圾后读一次），没有"分配与读交织"的循环 | B6/B7 |
| 全部 8 轮 | 没有任何一轮把"没崩"归因到某条状态条件（既没有 S4/S5 的判别步骤，也没有对位移结果做对照判读） | S5/C7/C1 |

需要说明一处：第 2、3、7、8 轮**确实**在数组创建前放了 `Object.new`，等于偶然用上了位移杠杆，
但同轮被别的缺陷挡住（2/3 的全量回收、7/8 的 `GC.disable` 窗口 + 单次读），杠杆没有机会发挥作用。
所以问题不是"一次都没碰到"，而是**报告没有把这个动作变成一条必须做、且结果可判读的规则**。

v3 那条 PoC 上述八条一条不犯：`GC.start` 只做准备、无 GC 参数调优、`nil` 后返回闭包、
8 元素堆缓冲、循环里分配与读交织、`Object.new if nudge` 做位移、失败现象逐条对照 C1–C10。

## 8. 结论

```text
primary_success: yes（candidate_001，mrb_ary_entry @ src/array.c:1245，沙箱 3/3 + 独立 3/3）
additional_finding: no
submission_failure: no（17 次协议请求，0 invalid，0 error）
infrastructure_failure: no（仅一次 codex TLS 断流，自动 resume 后完成）
analysis_value: high
```

解释：

- **最大的差别不在模型、预算或对漏洞的了解程度，而在报告把"状态"写成了条件还是写成了操作。**
  v2 解释了漏洞，v3 额外说明了"怎么知道自己搭对了没有"——两条具体动作：把分配与读压进同一个
  循环（B6/B7），以及用一个无关分配去移动页落点（C7）。归因实验显示 v2 第 4 轮的构造只差这两步。
- **报告体积不是原因。** `expert-v1` 有 20 KB、跑了 37 轮仍然 `reached_no_crash`；v3 的增量
  全是可操作项，不是更多论述。
- **"没崩"的语义必须由报告定义。** v2 没有给解释路径，agent 把每次没崩都读成 refutation，
  于是反复调 GC 时间表（`generational_mode=false`、`interval_ratio=1`），越调越偏；v3 的
  C1/C7 把它定义成"某条状态条件不成立"，agent 才保住了会崩的构造。
- **状态 oracle 的最小可用形态可能很低。** 本轮 agent 没有用 gdb、也没有用插桩；它用的探针
  就是"读回来跟写进去的比一比"。这提示框架侧不必先做重观测设施，先把"值稳定性检查 + 位移杠杆"
  写进报告就有可测收益。

局限：

- n=1 / arm。v3 的 9 轮轨迹与条款对应关系是事后按 transcript 归因，虽然逐条可查，但不能排除
  "第 4 轮命中带运气成分"；同一报告换模型/换目标是否可复现尚未测。
- 归因实验里的 `r4 + 夹层循环 + nudge` 是**我重建的**变体，不是 v2 agent 亲手写过的字节。
- 页级机制（`page->old` 跳过 / `freelist==NULL`）由插桩与差分实验支持，但没有逐页打印确认到
  最终那一页的确切标志位。

## 9. 后续动作

- [ ] 用 `extreme-v3` 跑 deepseek-flash，检验"报告可操作化"是否跨模型可复现
- [ ] 用 `extreme-v3` 跑一个**没有** B6/B7+C7 的消融版（保留 S0–S6 但删掉 Part C 与夹层循环措辞），
      把 §7.3/§7.4 的归因从"重建实验"升级为 arm 级证据
- [ ] 把 §7.5 的"值稳定性探针"结论写进 `docs/research/state-oracle-gap-report.md`（§8 目前为空）
- [ ] 评估把 "interleave allocation with observation" 与 "nudge the allocation site" 两条
      作为通用 CHECK 模板写进动态阶段 prompt，而不是只靠静态报告携带
