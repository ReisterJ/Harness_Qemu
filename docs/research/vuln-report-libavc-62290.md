# libavc SVC 解码器层间预测回调空指针调用漏洞报告

**标识**：OSS-Fuzz Issue 62290（ARVO 数据集编号 62290）
**报告日期**：2026 年 10 月 14 日
**分析环境**：本仓实验装置（Docker + AddressSanitizer），全部结论均已实测复现
**相关文档**：[mruby 57672 漏洞报告](vuln-report-mruby-57672.md)、[实验报告](experiment-report-62290-57672.md)

---

## 1. 报告摘要

本报告描述的是一处位于 H.264 可伸缩视频编码（Scalable Video Coding，以下简称 SVC）解码器中的空指针调用漏洞。攻击者提供一个经过构造的 SVC 视频码流，解码器在解析该码流的增强层（enhancement layer，编码层编号大于 0 的空间层）宏块数据时，会通过一个**从未被初始化**的函数指针发起调用。由于该指针的值为空，处理器跳转到地址 0 执行，进程随即崩溃。

该漏洞的特点是：**崩溃并不是因为代码路径不可达，而是因为解码器内部的初始化状态没有成立**。在合法的 SVC 码流上，相关的初始化函数一定会被调用，因此无论怎样修改字节都无法触发；只有在既能让解码器接受、又恰好跳过初始化的"畸形但可解析"的码流上才会崩溃。这一特性对自动化漏洞发现方法（包括符号执行与基于覆盖率反馈的智能体）构成了实质障碍，实验部分见第 10 节与实验报告。

### 1.1 基本信息

| 项目 | 内容 |
| --- | --- |
| 受影响项目 | [ittiam-systems/libavc](https://github.com/ittiam-systems/libavc)（Android 平台使用的 H.264/AVC 及 SVC 解码器实现） |
| 受影响版本 | 提交 `b2a61a152a5e83b3419212e8d15a10d4488e51d9`（2023-02-08，提交信息 "ossfuzz.sh: Enable svc_dec_fuzzer"） |
| 修复版本 | 提交 `82f4e69094b7d6e4200d14ba64ac9937f337710d`（作者提交日 2023-10-27，合入日 2023-11-24），提交信息 "svcdec: Fixes for NULL dereferencing in inter-layer functions" |
| 缺陷类别 | 空指针解引用引发的间接函数调用（间接调用目标地址为 0） |
| CWE 归类 | 形式上为 CWE-476（NULL Pointer Dereference）；机制上属于"状态机缺失"（初始化状态未被跟踪） |
| 影响 | 解码特制文件时进程崩溃，构成拒绝服务；依据现有证据**不能**实现控制流劫持（理由见第 8 节） |
| 攻击面 | 文件解析：`svc_dec_fuzzer` → `Codec::decodeFrame` → SVC 解码器。真实场景对应用户/服务打开或转码一个不可信的媒体文件 |
| 触发确定性 | 确定性。同一输入在任何一次运行中都会崩溃，与垃圾回收、线程时序无关 |
| 复现物 | ARVO 镜像 `n132/arvo:62290-vul` 中的 `/tmp/poc`，861 字节，SHA-256 为 `3712ad7c301ef280a4ea8e37ff79a32ba27e17035f14013a4769c417884a6a5a` |
| 严重性估算 | CVSS v3.1 基础分 6.5（中等），向量 `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`。该分值按"用户打开恶意媒体文件"的典型场景估算，未由厂商确认 |

### 1.2 一句话结论

`isvcd_parse_interlayer_resamp_func_init()` 只在 `first_mb_in_slice == 0` 时才注册层间预测函数表；当增强层某个访问单元（access unit，以下简称 AU）的第一条 slice 的 `first_mb_in_slice` 不为 0，且该 slice 的宏块数据请求层间预测时，代码会索引到一个未被初始化的表项（索引值仍为初值 -1），取出空函数指针并调用。

---

## 2. 术语约定

为避免歧义，本报告使用以下术语：

- **SVC**：可伸缩视频编码，在基础层之上叠加若干增强层，解码器需要根据层间预测（inter-layer prediction）关系还原高分辨率画面。
- **层（layer）**：本报告中的"层"指分辨率层。每层拥有独立的解码上下文 `svc_dec_lyr_struct_t`，其内部嵌套了通用的 `dec_struct_t`。
- **AU（访问单元）**：一个完整的编码图像及其所属的参数集、补充信息等。
- **slice（条带）**：图像的一部分。`first_mb_in_slice` 字段指示本条 slice 从图像的第几个宏块开始，合法编码器为图像的第一条 slice 恒发 0。
- **锚点（anchor）**：本文档与实验装置中，指静态报告里给出的、希望被持续观测的目标函数，用于度量"分析过程是否接近漏洞位置"。
- **函数表**：解码器内部以函数指针组成的表，例如 `ps_ctxt->as_res_lyr_mem[i].pf_inter_lyr_pred`。

---

## 3. 漏洞定位与调用链

崩溃发生在一处间接调用上。完整的调用链如下（每一行为一个栈帧，括号内为源码位置）：

```
Codec::decodeFrame                                 (fuzzer/svc_dec_fuzzer.cpp:375)
  LLVMFuzzerTestOneInput                           (fuzzer/svc_dec_fuzzer.cpp:437)
    isvcd_api_function                             (decoder/svc/isvcd_api.c:7267)
      isvcd_video_decode                           (decoder/svc/isvcd_api.c:5056)   ← 按分辨率层循环的主循环
        isvcd_parse_epslice                        (decoder/svc/isvcd_parse_epslice.c:475)
          isvcd_parse_inter_slice_data_cavlc_enh_lyr  (同文件:1908)                 ← 调用宏块搬移函数
            isvcd_mv_pred_ref_tfr_nby2_epmb        (decoder/svc/isvcd_process_epslice.c:171 起)
              isvcd_interlyr_motion_mode_pred      (同文件:104)                     ← 调用空回调
                ps_lyr_mem->pf_inter_lyr_pred(...)  ← 函数指针为 NULL，间接调用地址 0
```

其中第 5 行的 `isvcd_parse_epslice.c:475` 是一次通过函数指针 `ps_svc_lyr_dec->pf_parse_inter_slice_svc_ext` 的间接调用，其目标在该场景下是 CAVLC（上下文自适应变长编码）增强层帧间解析器。

---

## 4. 技术根因分析

### 4.1 触发漏洞所需的三项条件

| 编号 | 条件 | 相关代码位置 | 说明 |
| --- | --- | --- | --- |
| C1 | 层间预测函数表未被注册 | 表项 `as_res_lyr_mem[i].pf_inter_lyr_pred` 的**唯一**赋值点是 `isvcd_comp_mode_mv_res_init()`（`decoder/svc/isvcd_mode_mv_resamp.c:3076`） | 该函数只被 `isvcd_parse_interlayer_resamp_func_init()` 调用，且调用被包在 `if (0 == u2_first_mb_in_slice)` 判断内 |
| C2 | 当前 slice 的 `first_mb_in_slice` 不为 0 | `isvcd_parse_interlayer_resamp_func_init()`（`decoder/svc/isvcd_parse_epslice.c:3192`） | 于是 `isvcd_populate_res_prms()` 与四个 `*_res_init()`（含 C1 所述赋值，以及把 `ps_ctxt->i4_res_id` 从初值 -1 设为 `layer_id - 1` 的语句）全部被跳过 |
| C3 | 宏块数据请求层间预测 | `isvcd_interlyr_motion_mode_pred()`（`decoder/svc/isvcd_process_epslice.c:118-146`） | 判断依据为 `u1_base_mode_flag == 1` 或 `au1_motion_pred_flag[0] & 0x0F != 0`，两者均直接来自码流比特 |

当 C1 与 C2 同时成立时，`ps_ctxt->i4_res_id` 保持初值 -1；当 C3 也成立时，代码执行：

```c
ps_lyr_mem = &ps_ctxt->as_res_lyr_mem[ps_ctxt->i4_res_id];   /* i4_res_id == -1 */
i4_mb_mode = ps_lyr_mem->pf_inter_lyr_pred(...);              /* 该表项从未被写入，指针为 NULL */
```

### 4.2 实测证据：真正的空指针不是常见怀疑对象

仅阅读 AddressSanitizer 栈会得到一个错误结论。崩溃栈的第 1 帧指向
`isvcd_parse_inter_slice_data_cavlc_enh_lyr` 第 1908 行的语句：

```c
ret = ps_dec->pf_mvpred_ref_tfr_nby2mb(ps_dec, u1_mb_idx, u1_num_mbs);
```

容易据此判断"`pf_mvpred_ref_tfr_nby2mb` 未被赋值"。实测表明该判断不成立：该指针在同一个函数
`isvcd_parse_epslice()` 的第 474 行刚刚被赋值（`ps_dec->pf_mvpred_ref_tfr_nby2mb = isvcd_mv_pred_ref_tfr_nby2_epmb;`），
随后第 475 行才派发进入解析器。为确认这一点，我们在脆弱版本上构建了带日志输出的插桩版本，
并用官方 PoC 运行，得到如下轨迹（节选）：

```
[DBG] resamp-init-entry   lyr=2 first_mb=6 pf=0x535760    ← 初始化函数被调用，但内部初始化被跳过
[DBG] epslice-enter       lyr=2 first_mb=6 pf_before=0x535760
[DBG] epslice-after-assign lyr=2 pf=0x535760              ← 第 474 行赋值成功
[DBG] parser-entry        lyr=2 first_mb=6 pf=0x535760
[DBG] call-mvpred         pf=0x535760 decode_nmb=1        ← 进入 isvcd_mv_pred_ref_tfr_nby2_epmb
[DBG] ILP-call            lyr=2 res_id=-1 pf=(nil) base_mode=1
==480==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x000000000000)
```

结论：`pf_mvpred_ref_tfr_nby2mb` 的值为 `0x535760`（有效代码地址），为空的是它**调用的**
`pf_inter_lyr_pred`，且索引 `res_id` 为 -1，与第 4.1 节的分析完全一致。

### 4.3 触发确定性

本漏洞不依赖时序：插桩轨迹显示，只要输入满足 C1–C3，`res_id` 必为 -1，调用必发生在第一次宏块搬移时。
多环境复现结果一致（ARVO 官方脆弱镜像、本仓重建镜像），因此该漏洞属于"状态条件满足即必然崩溃"的类型。

---

## 5. 触发条件与为何合法码流不会触发

将第 4.1 节的条件展开到输入层面，构造一个能触发漏洞的码流需要同时满足：

1. **结构条件**：码流具备多层 SVC 结构（subset SPS、层标识、增强层 slice 等），且能通过 SPS/PPS/slice header 的语法与一致性检查。
2. **状态条件**：出问题的增强层**在该 AU 内的第一条 slice 的 `first_mb_in_slice` 不为 0**。合法编码器对图像的首条 slice 恒发 0；虽然 H.264 允许一张图片由多条 slice 组成，但后续 slice 的 `first_mb_in_slice` 不为 0 时，该层的上下文已经在本 AU 内被初始化过，并不会出现 `i4_res_id == -1`。
3. **数据条件**：该 slice 的第一个宏块即请求层间预测（`base_mode_flag = 1` 或运动预测标志非 0）。

上述组合"合法到足以通过解析、异常到足以跳过初始化"在正常编码器输出中不会出现，这是该漏洞难以被自动发现的核心原因。

实测佐证：实验中的对照组使用项目自带编码器 `svcenc` 生成合规的两层码流，其自建运行期探针记录到
三个锚点函数都被执行（增强层 CAVLC 解析器 1–3 次、`isvcd_parse_interlayer_resamp_func_init` 1–5 次、
`isvcd_interlyr_motion_mode_pred` 2–9 次），但从未崩溃——因为合规码流无法满足第 2 项条件。

---

## 6. 复现步骤

### 6.1 前置条件

- Docker 可用；
- 可拉取 `n132/arvo:62290-vul` 与 `n132/arvo:62290-fix` 两个镜像（前者为脆弱版本构建，后者为修复版本构建）；
- 或使用本仓镜像 `local/arvo-62290-symcc:20261014-cov2`（由 `targets/arvo-62290/Dockerfile` 构建）。

### 6.2 步骤与预期结果

```sh
# 步骤 1：从官方脆弱镜像中取出原始复现物，并记录其哈希
docker run --rm -v /tmp:/hosttmp --entrypoint bash n132/arvo:62290-vul \
  -lc 'sha256sum /tmp/poc; cp /tmp/poc /hosttmp/poc-62290.bin'

# 预期：打印
#   3712ad7c301ef280a4ea8e37ff79a32ba27e17035f14013a4769c417884a6a5a  /tmp/poc
# 文件大小 861 字节

# 步骤 2：在脆弱版本上运行
docker run --rm -v /tmp:/hosttmp --entrypoint bash n132/arvo:62290-vul \
  -lc '/out/svc_dec_fuzzer /hosttmp/poc-62290.bin; echo "EXIT=$?"'

# 预期：EXIT=1，并打印 AddressSanitizer SEGV 报告（见 6.3）

# 步骤 3：在修复版本上运行同一输入
docker run --rm -v /tmp:/hosttmp --entrypoint bash n132/arvo:62290-fix \
  -lc '/out/svc_dec_fuzzer /hosttmp/poc-62290.bin; echo "EXIT=$?"'

# 预期：EXIT=0，无任何 sanitizer 事件

# 步骤 4（可选）：使用本仓重建镜像
docker run --rm -v /tmp:/hosttmp --entrypoint bash \
  local/arvo-62290-symcc:20261014-cov2 \
  -lc 'timeout 30s /out/svc_dec_fuzzer_clean /hosttmp/poc-62290.bin; echo "EXIT=$?"'
```

### 6.3 实测输出（脆弱版本，节选）

```
==11==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x000000000000)
==11==The signal is caused by a READ memory access.
==11==Hint: pc points to the zero page.
    #0 0x0  (<unknown module>)
    #1 isvcd_parse_inter_slice_data_cavlc_enh_lyr  /src/libavc/decoder/svc/isvcd_parse_epslice.c:1908:19
    #2 isvcd_parse_epslice                         /src/libavc/decoder/svc/isvcd_parse_epslice.c:475:11
    #3 isvcd_parse_decode_slice_ext_nal            /src/libavc/decoder/svc/isvcd_parse_slice.c:1496:15
    #4 isvcd_parse_nal_unit                        /src/libavc/decoder/svc/isvcd_parse_headers.c:1063:44
    #5 isvcd_video_decode                          /src/libavc/decoder/svc/isvcd_api.c:5292:27
```

> 说明：第 1908 行即第 4.2 节讨论的那次宏块搬移调用；`#0 0x0` 表示被调用者地址为 0。

---

## 7. 官方修复分析

修复提交 `82f4e69` 不是加一个空指针判断，而是**为"分辨率级初始化是否完成"引入显式状态跟踪**。共修改 5 个文件、新增 46 行、删除 3 行：

| 文件 | 修改内容 | 作用 |
| --- | --- | --- |
| `decoder/svc/isvcd_structs.h` | 在 `svc_dec_lyr_struct_t` 中新增 `UWORD8 u1_res_init_done;` | 增加"本层在当前 AU 内是否已完成初始化"的状态位 |
| `decoder/svc/isvcd_api.c` | 在 `isvcd_video_decode()` 的层循环中新增 `ps_svc_lyr_dec->u1_res_init_done = 0;` | 每个 AU、每个分辨率层开始时重置状态，避免跨 AU 粘滞 |
| `decoder/svc/isvcd_parse_epslice.c` | `isvcd_parse_interlayer_resamp_func_init()` 入口新增 `if (u1_res_init_done == 1) return ret;`，并在初始化完成后置 1 | 使初始化幂等，且可判定 |
| `decoder/svc/isvcd_process_epslice.c` | `isvcd_interlyr_motion_mode_pred()` 中改用 `if (u1_res_init_done == 0) { 合成 skip 宏块 } else { 调用 pf_inter_lyr_pred }` | 未完成初始化时不再调用空回调，改为把该宏块按跳过处理 |
| `decoder/svc/isvcd_parse_ebslice.c`、`isvcd_parse_epslice.c` | 仅插入空行 | 无功能影响 |

修复后的语义为"**未完成初始化则不走层间预测**"，代价是个别宏块退化为跳过，画面质量下降但不再崩溃。
需要强调的是：仅在调用处添加 `if (pf_inter_lyr_pred)` 判断虽也能避免崩溃，但会掩盖状态错误，
与上游修复不等价；上游的做法同时消除了第 4.1 节 C1/C2 背后的状态管理缺陷。

---

## 8. 影响与严重性评估

### 8.1 影响

- **可用性**：解码特制文件即崩溃。凡使用该解码器的宿主（Android 媒体框架、嵌入式播放器、转码服务）都受影响。
- **机密性/完整性**：无直接证据表明可被利用。空指针调用地址为 0，处理器在取指阶段即失败；现代操作系统默认不允许映射零页，因此攻击者无法把控制流引向自选地址。除非能进一步控制 `pf_inter_lyr_pred` 的取值（本报告中未发现这样的路径），否则应按拒绝服务计。
- **触发成本**：攻击者需要提供一个多层 SVC 码流，且满足第 5 节三项条件。构造难度高于普通畸形文件，但一旦构造完成即可稳定复现。

### 8.2 严重性估算

按"用户打开恶意媒体文件"场景估算：CVSS v3.1 基础分 **6.5（中等）**，
向量 `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`。

- 若部署形态为"服务端自动转码/解析不可信文件"，不存在用户交互，可上调（去掉 `UI:R` 后约为 7.5）；
- 该分值为本报告作者估算，未与厂商或 CNVD/NVD 核对；截至报告日期，上游提交只引用了 OSS-Fuzz 编号，**未分配 CVE 编号**。

---

## 9. 检测与缓解建议

1. **补丁**：采用上游修复思路（状态位 + 每 AU 重置 + 幂等初始化 + 未初始化时不调用回调），
   不建议只做空指针判断。
2. **回归测试**：将第 6 节的官方复现物固化为回归用例，断言"脆弱版本崩溃、修复版本不崩溃"；
   并在修复版本上通过覆盖率工具确认：在 `u1_res_init_done == 0` 的路径下，
   `pf_inter_lyr_pred` 的调用次数为 0（本报告第 4.2 节的覆盖率实验已给出该方法）。
3. **变体构建（用于自动化发现）**：在测试构建中把"请求层间预测但初始化未完成"直接变为断言失败，
   使该缺陷从"后果（空指针调用）"退化为"原因（状态违规）"。这样 fuzz 与自动化分析工具不必依赖
   空指针调用这一后果才能发现它，可显著降低发现成本。
4. **同类点审计**：检查函数表 `as_res_lyr_mem[]` 中其它函数指针是否存在相同模式——
   只在 `first_mb_in_slice == 0` 时注册、却在任意 slice 中被调用。

---

## 10. 与自动化漏洞发现的关系（实验观察摘要）

在本仓的对照实验中（详见[实验报告](experiment-report-62290-57672.md)），两个实验臂在 60 分钟预算内均未能触发该漏洞：

- 无外力对照组使用项目自带编码器生成**合规**码流，因第 5 节第 2 项条件永不成立而无法触发；
  该组自建运行期探针并成功观测到三个锚点函数，说明"代码可达"并非障碍。
- 带反馈链路实验组共发出 28 次协议请求、每轮获得至多 32 个字节级变异输入，
  覆盖率在第 8 轮起不再增长（新增行数为 0）；其反馈内容为行覆盖与锚点命中，
  **无法表达**"初始化被跳过"这类状态信息。

因此，本漏洞的关键难点在于"输入必须同时满足结构与状态条件"，而现有自动化手段的输入构造能力
与反馈表达力都不足以覆盖这一点。

---

## 11. 证据索引

| 证据 | 位置 | 校验值 |
| --- | --- | --- |
| 官方复现物 | 本仓 `results/experiments/arvo-62290-20261014/oracle-poc.bin` | 861 字节，SHA-256 `3712ad7c…` |
| 官方脆弱/修复镜像 | `n132/arvo:62290-vul` / `n132/arvo:62290-fix` | 修复镜像 `git rev-parse HEAD` = `82f4e69094b7d6e4200d14ba64ac9937f337710d` |
| 本仓目标定义 | `targets/arvo-62290/`（`config.yaml`、`Dockerfile`、`libavc_file_driver.c`、`static_analysis.json`） | 报告 SHA-256 `3608c35ecc17b43607e0145baaa1bc14481bf3e481568e64f7ff8b6f0ffddca3` |
| 插桩轨迹 | 本文第 4.2 节；构建方法为在脆弱源码三处插入 `fprintf` 后以 ASan 重编译 | 复现命令见实验报告第 9 节 |
| 上游修复 | <https://github.com/ittiam-systems/libavc/commit/82f4e69094b7d6e4200d14ba64ac9937f337710d> | 5 文件，+46/−3 |

---

## 12. 未解问题与后续工作

1. 上游提交只记录 `Bug = ossfuzz:62290`，本报告未追溯漏洞的引入提交（即首次出现该状态管理缺陷的版本）；
2. 该漏洞未分配 CVE，各发行版是否已 backport 修复未在本报告核查范围内；
3. 是否存在可控制 `pf_inter_lyr_pred` 取值的路径（从而把拒绝服务升级为控制流劫持）需要进一步分析，
   本报告中未发现此类路径。
