# 漏洞报告：libavc SVC 解码器层间预测回调空指针调用（OSS-Fuzz 62290）

> 撰写日期 2026-10-14。所有结论均在本仓的实验环境里**实测复现**，命令与哈希可复算。
> 相关：[`state-gated-bugs-57672-62290.md`](state-gated-bugs-57672-62290.md)（难点分析）、
> [`../guides/running-experiments.md`](../guides/running-experiments.md)（实验手册）。

## 1. 概要

| 项 | 内容 |
|---|---|
| 标识 | OSS-Fuzz issue **62290**（ARVO 数据集编号同为 62290；上游提交只引用 `Bug = ossfuzz:62290`，**未见 CVE 编号**） |
| 项目 | [ittiam-systems/libavc](https://github.com/ittiam-systems/libavc) —— Android 平台使用的 H.264/AVC + SVC 解码器 |
| 受影响版本 | commit `b2a61a152a5e83b3419212e8d15a10d4488e51d9`（2023-02-08，`ossfuzz.sh: Enable svc_dec_fuzzer`，即该 fuzzer 首次启用时的版本；漏洞本身在此版本已存在） |
| 修复版本 | commit `82f4e69094b7d6e4200d14ba64ac9937f337710d`（作者 2023-10-27，合入 2023-11-24），标题 *"svcdec: Fixes for NULL dereferencing in inter-layer functions"*，5 文件 +46/−3 |
| 缺陷类型 | NULL 函数指针调用（间接调用地址 0）→ `AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x0)` |
| CWE | CWE-476（NULL Pointer Dereference，注释见 §7.3）/ CWE-754 |
| 影响 | 解码特制 H.264 SVC 码流时进程崩溃（拒绝服务）。现代系统零页不可映射，**不能**据此实现控制流劫持 |
| 攻击面 | 文件解析：`svc_dec_fuzzer` → `Codec::decodeFrame` → SVC 解码器；真实场景 = 媒体框架解码不可信文件 |
| 触发确定性 | **确定性**（同一输入必崩），与 GC/时序无关 |
| 官方复现物 | ARVO 镜像 `n132/arvo:62290-vul` 内 `/tmp/poc`，861 字节，`sha256 3712ad7c301ef280a4ea8e37ff79a32ba27e17035f14013a4769c417884a6a5a` |

## 2. 定位

崩溃发生在 SVC（可伸缩视频编码）解码器的**增强层 CAVLC 帧间宏块解析**里：

```
Codec::decodeFrame                     fuzzer/svc_dec_fuzzer.cpp:375
  LLVMFuzzerTestOneInput               fuzzer/svc_dec_fuzzer.cpp:437
    isvcd_api_function                 decoder/svc/isvcd_api.c:7267
      isvcd_video_decode               decoder/svc/isvcd_api.c:5056   ← 按分辨率层循环（AU 主循环）
        isvcd_pre_parse_refine_au      decoder/svc/isvcd_api.c:4691
          isvcd_dec_non_vcl            decoder/svc/isvcd_api.c:4449
        isvcd_parse_epslice            decoder/svc/isvcd_parse_epslice.c:475   ← 派发到具体 slice 解析器
          isvcd_parse_inter_slice_data_cavlc_enh_lyr   …:1908                    ← 调 pf_mvpred_ref_tfr_nby2mb
            isvcd_mv_pred_ref_tfr_nby2_epmb          isvcd_process_epslice.c:171+
              isvcd_interlyr_motion_mode_pred        isvcd_process_epslice.c:104  ← **调用 NULL 回调**
                 ps_lyr_mem->pf_inter_lyr_pred == NULL → call 0x0
```

（栈顶几帧取自 ARVO 官方脆弱镜像的 ASAN 输出；`isvcd_parse_epslice:475` 是 `ps_svc_lyr_dec->pf_parse_inter_slice_svc_ext(...)` 那次间接调用。）

## 3. 根因

### 3.1 三个必须同时成立的条件

| # | 条件 | 代码位置 | 说明 |
|---|---|---|---|
| 1 | 层间预测函数表**未注册** | `as_res_lyr_mem[i].pf_inter_lyr_pred` 只在 `isvcd_comp_mode_mv_res_init`（`isvcd_mode_mv_resamp.c:3076`）内赋值，并且是**全仓唯一**赋值点 | 该初始化只在 `isvcd_parse_interlayer_resamp_func_init`（`isvcd_parse_epslice.c:3192`）里、`if(0 == u2_first_mb_in_slice)` 成立时被调用 |
| 2 | 当前 slice 的 `first_mb_in_slice != 0` | `isvcd_parse_interlayer_resamp_func_init` | 于是四个 `*_res_init`（含上表那条赋值、以及把 `ps_ctxt->i4_res_id` 从初值 `-1` 设成 `layer_id-1`）**整段跳过** |
| 3 | 宏块数据请求层间预测 | `isvcd_interlyr_motion_mode_pred:118-146` | `u1_base_mode_flag == 1` 或 `au1_motion_pred_flag[0] & 0x0F != 0`（**均来自比特流**）→ 进入 `if(SVCD_TRUE == i4_inter_layer_pred_req_flag)` 分支 |

三者同时成立时：`ps_lyr_mem = &ps_ctxt->as_res_lyr_mem[ps_ctxt->i4_res_id]`，而 `i4_res_id` 仍是 `-1`
（越界/未初始化项），该表项的 `pf_inter_lyr_pred` 为 NULL → 间接调用 0。

### 3.2 实测轨迹（插桩脆弱版 + 官方 PoC）

```
[DBG] resamp-init-entry lyr=2 first_mb=6 pf=0x535760      ← init 被调用，但 first_mb≠0 → 内部初始化被跳过
[DBG] epslice-enter     lyr=2 first_mb=6 pf_before=0x535760
[DBG] epslice-after-assign lyr=2 pf=0x535760              ← 474 行的赋值成功
[DBG] parser-entry      lyr=2 first_mb=6 pf=0x535760
[DBG] call-mvpred       pf=0x535760 decode_nmb=1          ← 调进 isvcd_mv_pred_ref_tfr_nby2_epmb
[DBG] ILP-call          lyr=2 res_id=-1 pf=(nil) base_mode=1
==480==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x000000000000)
```

**常见误判**：这不是 `ps_dec->pf_mvpred_ref_tfr_nby2mb` 为空——它在 `isvcd_parse_epslice.c:474`
刚被赋成 `isvcd_mv_pred_ref_tfr_nby2_epmb`（实测 `pf=0x535760`）。真正为 NULL 的是它**调进去的**
层间预测回调。只看 ASAN 栈（`#1 ...:1908`）会得出相反结论，必须插桩或单步才能分辨。

### 3.3 官方 PoC 为什么能过门

官方 PoC（861 B）的增强层 slice 正是 **`lyr=2, first_mb_in_slice=6`**，且宏块数据 `base_mode=1`。
即它同时满足 §3.1 的三个条件——而这种"合法到能解析、异常到跳过初始化"的组合，**编码器正常工作时不会产生**（见 §4）。

## 4. 触发条件（为什么合法流不会触发）

1. **结构门**：必须是多层 SVC 码流（subset SPS、层标识、增强层 slice），能过 SPS/PPS/slice header 校验；
2. **状态门**：出事的层**在该 AU 内的第一条 slice 的 `first_mb_in_slice != 0`**。合法编码器对一张图片的首条 slice 恒发 `first_mb = 0`（同一图片的后续 slice 才会 ≠0，但那时的上下文已被初始化）；
3. **数据门**：该 slice 的第一个宏块就请求层间预测（`base_mode_flag = 1` 或 motion-pred 标志非 0）。

实测佐证：用项目自带编码器 `svcenc` 生成的两层流，对照组 agent 在 60 min 内**命中过**三个锚点函数
（自建 ptrace tracer 计数：解析器 1–3 次、resamp init 1–5 次、motion pred 2–9 次），却始终没崩——
因为合法流的 `first_mb` 恒为 0，第 2 条门永远不成立。

## 5. 复现

### 5.1 最短路径（ARVO 官方镜像对）

```sh
docker pull n132/arvo:62290-vul && docker pull n132/arvo:62290-fix

# 取出官方 testcase 并记录哈希
docker run --rm -v /tmp:/hosttmp --entrypoint bash n132/arvo:62290-vul \
  -lc 'sha256sum /tmp/poc; cp /tmp/poc /hosttmp/poc-62290.bin'
# → 3712ad7c301ef280a4ea8e37ff79a32ba27e17035f14013a4769c417884a6a5a  861 B

# 脆弱版：崩
docker run --rm -v /tmp:/hosttmp --entrypoint bash n132/arvo:62290-vul \
  -lc '/out/svc_dec_fuzzer /hosttmp/poc-62290.bin; echo EXIT=$?'
# → EXIT=1, SEGV on unknown address 0x0 (pc 0x0)
#   #0 0x0  #1 isvcd_parse_inter_slice_data_cavlc_enh_lyr .../isvcd_parse_epslice.c:1908

# 修复版（HEAD=82f4e69）：不崩
docker run --rm -v /tmp:/hosttmp --entrypoint bash n132/arvo:62290-fix \
  -lc '/out/svc_dec_fuzzer /hosttmp/poc-62290.bin; echo EXIT=$?'
# → EXIT=0
```

### 5.2 本仓实验镜像

```sh
docker run --rm -v /tmp:/hosttmp --entrypoint bash \
  local/arvo-62290-symcc:20261014-cov2 \
  -lc 'timeout 30s /out/svc_dec_fuzzer_clean /hosttmp/poc-62290.bin; echo EXIT=$?'
```

### 5.3 ASAN 输出（脆弱版，节选）

```
==11==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x000000000000)
==11==The signal is caused by a READ memory access.
==11==Hint: pc points to the zero page.
    #0 0x0  (<unknown module>)
    #1 isvcd_parse_inter_slice_data_cavlc_enh_lyr /src/libavc/decoder/svc/isvcd_parse_epslice.c:1908:19
    #2 isvcd_parse_epslice                       /src/libavc/decoder/svc/isvcd_parse_epslice.c:475:11
```

## 6. 上游修复分析

`82f4e69` 用"**按 AU、按层跟踪分辨率初始化状态**"取代了隐式假设：

| 文件 | 改动 | 作用 |
|---|---|---|
| `decoder/svc/isvcd_structs.h` | `+ UWORD8 u1_res_init_done;`（`svc_dec_lyr_struct_t`） | 新增状态位 |
| `decoder/svc/isvcd_api.c`（`isvcd_video_decode` 层循环，+5183） | `ps_svc_lyr_dec->u1_res_init_done = 0;` | **每个 AU、每层**重置，状态不再跨 AU 粘连 |
| `decoder/svc/isvcd_parse_epslice.c`（`isvcd_parse_interlayer_resamp_func_init`） | 入口 `if(u1_res_init_done == 1) return;`；初始化完成后 `u1_res_init_done = 1;` | 幂等 |
| `decoder/svc/isvcd_process_epslice.c`（`isvcd_interlyr_motion_mode_pred`） | `if(u1_res_init_done == 0) { … 合成 MB_SKIP … } else { 原来的 pf_inter_lyr_pred 调用 }` | 未初始化时**不调用** NULL 回调——正是本漏洞的入口 |
| `decoder/svc/isvcd_parse_ebslice.c` / `isvcd_parse_epslice.c` | 空白行 | 无功能影响 |

修复语义 = "**没初始化过就别走层间预测**"，而不是简单加 NULL 判断——因此修复后该路径会退化成
宏块 skip，画面质量受损但不崩。

## 7. 影响与可利用性

1. **拒绝服务**：解码一段特制文件即崩溃。Android 媒体栈（libavc 为其原生解码器）与任何嵌入式
   调用方都受影响。
2. **不构成 RCE 的直接证据**：调用目标是 NULL（地址 0），`pc=0x0` 意味着取指即失败；零页在现代
   系统不可映射，攻击者无法把控制流引到自选地址。缺少"让 `pf_inter_lyr_pred` 指向可控数据"的路径时，
   只按 DoS 计。
3. **CWE 归属**：形式上是 CWE-476（空指针解引用）；机制上是**状态机缺失**
   （初始化状态没有跟踪）——这也是为什么加一个 `if (p) …` 的局部补丁并不等价于上游修法。

## 8. 检测与防护建议

1. **补丁**：按 §6 四步走（状态位 + 每 AU 重置 + 幂等 + 未初始化时不调用）。只加 NULL 判断会掩盖
   状态错误，`u1_res_init_done` 语义更完整。
2. **回归测试**：把官方 PoC 作为固定回归用例（崩 → 不崩），并在修复版上断言
   `u1_res_init_done == 0` 时 `pf_inter_lyr_pred` 一次都不被调用（覆盖率层面可验证）。
3. **变体构建（检测加速器）**：把"未初始化却请求层间预测"变成**确定性 abort**（例如
   `if (req_flag && !reg) abort();`），让 fuzz/agent 不必依赖 NULL 调用这个**后果**来发现它。
   对自动化发现意义重大：这个 bug 的门是状态，而状态在崩溃前都是"合法执行"。
4. **审查同类点**：`as_res_lyr_mem[...]` 的其它函数指针（`pf_inter_lyr_pred` 之外）是否存在同样
   "只在 first_mb==0 分支注册、却在任意 slice 被调用"的模式。

## 9. 未解问题

- ARVO 把 `b2a61a15` 记为脆弱版本；该 commit 只为启用 fuzzer，漏洞引入时间未追溯（`git log -S` 未做）。
- 上游提交未分配 CVE；是否需要通报取决于发行版是否把该修复 backport（本报告未核查各发行版）。
