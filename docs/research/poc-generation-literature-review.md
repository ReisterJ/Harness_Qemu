# PoC 生成、执行反馈与约束求解：文献清单

整理日期：2026-10-13。范围：本次对话检索、讨论过的相关工作，以及查重时保留的直接相关补充文献。

本文收录 **46 个文献条目：33 个重点条目、13 个补充条目**。SUSHI 的研究论文与工具演示论文分别列出，但属于同一系统；同一预印本的不同版本不重复计数。这里的“全部”指本次调研保留的相关文献，不表示已经穷尽该领域。本文先完成文献整理、方法比较和结论归档，不展开研究计划或实验排期。

研究关注点是：给定疑似漏洞位点、源码和一批已到达但未触发的执行，自动建立包含对象身份、生命周期、跨阶段关系的约束模型，用执行与预测的差异修正模型，并生成能从真实入口触发错误的输入。本文中的 PoC/PoV 指可回放的漏洞触发或复现证据。个别原论文题名使用 exploit，保留原题名以便检索；这里只讨论其漏洞验证与测试生成机制。

## 1. 阅读状态与比较口径

**M：已核对方法。** 已读原论文中与本课题相关的方法章节，必要时核对实验或局限性；不表示逐页精读全文，也不表示已经复现系统。

**A：摘要或书目级核实。** 已核对作者、出版方、会议或 arXiv 提供的摘要/条目；全文方法仍需阅读。此类条目只能支持摘要明确陈述的能力，不能据此断言其支持或不支持完整方案。

全文区分以下概念：

- **达到位点**：控制流经过目标位置；**触发错误**：同一次执行满足漏洞条件，并由适当的 oracle 确认。二者不能互换。
- **LLM 描述约束**、**fuzz/search 搜索满足条件的输入**、**SMT/符号执行求解**是不同机制。“constraint-guided”不必然意味着调用 SMT。
- **状态模型的解**、**通过合法 API 构建状态的测试**、**从项目原始入口执行的输入**是不同层次的结果。
- **反馈重试**、**候选代码修复**、**约束模型精化**需要分别记录；不能把任何失败后的再生成都称为 CEGAR。
- 文中的“未展示”仅描述已核对论文的任务与证据范围，不代表该方法理论上不可能扩展到该能力。
- 出版信息以正式来源为优先；只核实到预印本的条目按预印本记录。不同论文的数据集、已知信息和预算不同，本文不横向排列原文成功率。

## 2. 重点文献索引

| 编号 | 工作 | 年份／所核实版本 | 主要关联 | 阅读 |
| --- | --- | --- | --- | --- |
| [A01](#a01) | DrillAgent | 2026，预印本 | 执行状态反馈、到达与触发阶段 | M |
| [A02](#a02) | PoCGen | 2025 首发；2026 v4 | 静态污点路径与 PoC 生成 | M |
| [A03](#a03) | PBFuzz | 2025 首发；2026 v2 | 触发假设、约束、PBT 搜索、调试反馈 | M |
| [A04](#a04) | POVGEN | 2026，预印本 | LLM 约束提取、SMT 支持的 PoV 生成 | M |
| [A05](#a05) | VulnSage | 2026，预印本 | 污点路径理解、约束引导与反思 | M |
| [A06](#a06) | PAGENT | 2026，预印本 | 给定位点的程序分析引导生成 | M |
| [A07](#a07) | SAILOR | 2026，预印本 | 静态分析、LLM harness、KLEE 与回放 | M |
| [A08](#a08) | PoC-Gym | 2026 v3 | PoC 验证 oracle 的可信度 | M |
| [A09](#a09) | VulEUT | FORGE 2025 | 库级触发输入向客户端测试迁移 | M |
| [B01](#b01) | ConcoLLMic | IEEE S&P 2026 | 执行轨迹到约束、agent 辅助求解 | M |
| [B02](#b02) | COTTONTAIL | IEEE S&P 2026 | SymCC、结构化输入与约束满足 | M |
| [B03](#b03) | Gordian | 2026 预印本 v2 | 难求解片段、ghost code、全局一致性 | M |
| [B04](#b04) | Agolic | 2026，预印本 | 符号执行的运行间规划与输入开放范围 | M |
| [B05](#b05) | COHEC | ASE 2026，作者稿 | 堆约束、对象图、初始化代码、验证修正 | M |
| [B06](#b06) | AutoBug／早期 AutoExe | PACMPL 2025 | 代码形式的路径分解与 LLM 推理 | M |
| [C01](#c01) | SAVIOR | IEEE S&P 2020 | 到达危险操作后求解错误条件 | M |
| [C02](#c02) | ZESTI | ICSE 2012 | 扩展已有测试，检查已覆盖的危险操作 | M |
| [C03](#c03) | CAFL | USENIX Security 2021 | 有序位点与数据条件引导 fuzzing | M |
| [C04](#c04) | UAFL | ICSE 2020 | UAF typestate 与操作序列 | M |
| [C05](#c05) | UAFuzz | RAID 2020 | 二进制 UAF 定向复现 | M |
| [C06](#c06) | UAFDetect | ICSRS 2023 | typestate 与定向符号执行 | M |
| [C07](#c07) | SDFuzz | USENIX Security 2024 | 调用上下文、目标顺序与静态报告验证 | M |
| [C08](#c08) | GCFuzz | TOSEM 35(2)，2026 | GC 事件覆盖与内存状态探索 | M |
| [C09](#c09) | LTL-Fuzzer | ICSE 2022 | 复杂时序性质引导 fuzzing | M |
| [C10](#c10) | T-Fuzz | IEEE S&P 2018 | 程序变换消解检查、在原程序重建约束 | M |
| [D01](#d01) | Spec-Agent | 2026，预印本 | 堆规格生成与执行反例修正 | M |
| [D02](#d02) | SLING | PLDI 2019 | 从位点执行状态推断堆不变式 | M |
| [D03](#d03) | DASH | ISSTA 2008 | 具体测试、别名关系与抽象精化 | M |
| [D04](#d04) | SAVD | SANER 2026 | 断言失败约束与验证器反例精化 | A |
| [E01](#e01) | SUSHI：研究论文 | ISSTA 2017 | 从堆路径条件到合法调用序列 | M |
| [E02](#e02) | SUSHI：工具论文 | ICSE Companion 2018 | 同一系统的工具实现入口 | M |
| [E03](#e03) | Hopper | CCS 2023 | 运行反馈学习 API 约束与有效调用序列 | M |
| [E04](#e04) | IntTestGen／早期 MocklessTester | 2026 预印本 v2 | 真实依赖、对象构造与调用顺序 | A |

## 3. A 类：直接面向 PoC／PoV 或漏洞触发测试

<a id="a01"></a>

### A01. DrillAgent

**题名：** Execution-State-Aware LLM Reasoning for Automated Proof-of-Vulnerability Generation。**书目：** 2026，arXiv:2602.13574v1。**阅读：M。** [摘要与版本](https://arxiv.org/abs/2602.13574)；[正文](https://arxiv.org/html/2602.13574v1)。

- **问题与方法：** 面向 C/C++ 漏洞复现，以源码、漏洞相关信息和具体执行反馈推进假设—验证—修正。区分路径探索与崩溃触发，利用覆盖及运行状态约束下一次输入构造。
- **与本课题关系：** “先到达，再触发”和“执行状态驱动 LLM 修正”已有直接先例；§3.2 的静态污点寻路讨论也是本次调研的起点。
- **边界／评述：** 静态分析建议、动态反馈和系统实际实现应分别引用。所核对流程没有展示自动合成并精化跨阶段对象生命周期模型的专门求解算法；不能因此否认它已有语义约束推理。

<a id="a02"></a>

### A02. PoCGen

**题名：** PoCGen: Generating Proof-of-Concept Exploits for Vulnerabilities in Npm Packages。**书目：** arXiv:2506.04962，2025 首发，所核对为 2026 v4。**阅读：M。** [论文](https://arxiv.org/abs/2506.04962v4)。

- **问题与方法：** 从 npm 漏洞报告与项目代码生成和验证 PoC；结合 LLM、静态污点路径以及动态执行、调试反馈。
- **与本课题关系：** “静态 source–sink 路径用于动态验证与输入生成”已有明确实例，不能仅以把污点路径接入 agent 作为贡献。
- **边界／评述：** 重点是 JavaScript 包和相关安全 sink。所核对方法没有展示通用 C/C++ 生命周期约束求解器；污点可达性也不等于错误状态可达性。

<a id="a03"></a>

### A03. PBFuzz

**题名：** PBFuzz: Agentic Directed Fuzzing for PoV Generation。**书目：** arXiv:2512.04611，2025 首发，所核对为 2026 v2。**阅读：M。** [论文](https://arxiv.org/abs/2512.04611v2)；[正文](https://arxiv.org/html/2512.04611)。

- **问题与方法：** 将可达性和触发条件转成假设、参数域与输入生成程序，使用 property-based testing（PBT）搜索，结合调试结果修改假设、约束或生成器。
- **与本课题关系：** 是“反馈与求解结合”最直接的 PoV 先例之一；约束在这里不只是自然语言提示，还参与结构化输入搜索。
- **边界／评述：** 主要求解机制是受约束的生成与搜索，不能笼统写成 SMT 系统。其失效分析涉及远距离依赖遗漏、约束映射不完整等问题，值得与跨阶段关系学习比较。

<a id="a04"></a>

### A04. POVGEN

**题名：** Neuro-Symbolic Proof-of-Vulnerability Generation with Open-Weight Models。**书目：** 2026，arXiv:2608.04217。**阅读：M。** [论文](https://arxiv.org/abs/2608.04217)；[正文](https://arxiv.org/html/2608.04217)。

- **问题与方法：** 定位漏洞相关区域，开展路径敏感的可达性分析，以 LLM 提取和求解约束，并由 SMT 提供支持；区分离线训练数据生成与在线 PoV 生成。
- **与本课题关系：** 已直接覆盖“程序分析＋LLM 约束推理＋求解器＋PoV”。
- **边界／评述：** 所核对在线算法没有展示以多轮预测—回放差异持续学习生命周期模型的完整 CEGAR 流程。评估时应进一步区分是否提供补丁、漏洞信息和原始触发输入。

<a id="a05"></a>

### A05. VulnSage

**题名：** A Multi-Agent Framework for Automated Exploit Generation with Constraint-Guided Comprehension and Reflection。**书目：** 2026，arXiv:2604.05130。**阅读：M。** [论文](https://arxiv.org/abs/2604.05130)。

- **问题与方法：** 利用静态分析得到的路径和上下文理解候选漏洞，通过约束引导的分析、生成与反思验证候选问题。
- **与本课题关系：** 说明“静态路径＋LLM 约束理解＋反馈修正”已有相近框架，尤其适合与污点类验证比较。
- **边界／评述：** “constraint-guided”不能自动理解为显式 SMT 求解。其主要任务与 C/C++ 的对象保活、释放和跨阶段引用关系仍有区别。

<a id="a06"></a>

### A06. PAGENT

**题名：** Program Analysis Guided LLM Agent for Proof-of-Concept Generation。**书目：** 2026，arXiv:2604.07624。**阅读：M。** [论文](https://arxiv.org/abs/2604.07624)。

- **问题与方法：** 给定项目源码和疑似漏洞位点，用程序分析提供调用路径等信息，并通过插桩／断言和执行反馈指导 agent 生成 PoC。
- **与本课题关系：** 任务输入与“给定疑似位点、源码”非常接近，是后续端到端任务比较的重要候选。
- **边界／评述：** 程序分析辅助生成与生命周期约束求解需要分开看；所核对方法没有展示针对对象身份和历史关系的专门模型学习流程。

<a id="a07"></a>

### A07. SAILOR

**题名：** Guiding Symbolic Execution with Static Analysis and LLMs for Vulnerability Discovery。**书目：** 2026，arXiv:2604.06506。**阅读：M。** [论文](https://arxiv.org/abs/2604.06506)；[PDF](https://arxiv.org/pdf/2604.06506)。

- **问题与方法：** 以静态分析发现的候选问题为目标，LLM 构造或修正符号执行 harness、依赖模型与断言，调用 KLEE，并区分未到达、已到达、已触发等结果；对候选输入开展具体回放。
- **与本课题关系：** 已把静态候选位点、LLM、符号执行和动态验证接在一起。
- **边界／评述：** 必须核对回放入口和环境：在生成的 driver 中调用原库函数，与从项目原始 CLI／脚本入口自然到达该状态，是不同的可实现性要求。

<a id="a08"></a>

### A08. PoC-Gym

**题名：** PoC-Gym: Towards More Reliable LLM-Assisted Proof-of-Concept Exploit Generation。**书目：** 2026，arXiv:2602.04165v3。**阅读：M。** [论文](https://arxiv.org/abs/2602.04165v3)。

- **问题与方法：** 研究 LLM 生成 PoC 的可靠验证：打印标记、生成文件或出现某些运行副作用，未必意味着目标漏洞真正触发。
- **与本课题关系：** 为“什么算成功”提供直接参考，尤其应防止把 agent 自述、目标覆盖、无关崩溃或不充分的运行信号计为有效 PoC。
- **边界／评述：** 属于验证与评估方面的重要文献，不应把它作为生命周期约束求解算法来比较。

<a id="a09"></a>

### A09. VulEUT

**题名：** Vulnerability-Triggering Test Case Generation from Third-Party Libraries。**书目：** FORGE 2025；arXiv:2409.16701v3。**阅读：M。** [论文与出版说明](https://arxiv.org/abs/2409.16701v3)。

- **问题与方法：** 将第三方库漏洞的触发信息用于客户端项目测试生成，考察客户端输入能否传播到库中的漏洞。
- **与本课题关系：** 直接涉及“库级局部可触发”与“客户端真实使用中可触发”的区别，是输入向上游入口迁移的重要参考。
- **边界／评述：** 已知库级触发信息的迁移，与从没有触发输入的疑似位点开始发现条件，属于不同任务设置。

## 4. B 类：LLM 与符号执行、混合约束求解

<a id="b01"></a>

### B01. ConcoLLMic

**题名：** Agentic Concolic Execution。**书目：** IEEE Symposium on Security and Privacy，2026。**阅读：M。** [作者 PDF](https://zhaohuanqdcn.github.io/assets/files/sp26.pdf)。

- **方法：** 根据实际执行轨迹组织路径约束，使用 agent 提取、概括、修改约束，再借助推理、脚本或求解工具生成新输入并执行。
- **与本课题关系：** 已有“轨迹→LLM 约束→工具辅助求解→新执行”的循环。
- **边界／评述：** 应区分求解工具可用与实际调用；也应区分约束概括错误、求解结果不满足约束和环境建模不足。论文主要展示一般路径探索，不能直接等同于目标漏洞的生命周期建模。

<a id="b02"></a>

### B02. COTTONTAIL

**题名：** COTTONTAIL: Large Language Model-Driven Concolic Execution for Highly Structured Test Input Generation。**书目：** IEEE S&P，2026。**阅读：M。** [作者 PDF](https://haoxintu.github.io/files/sp2026-cottontail.pdf)。

- **方法：** 在 SymCC 上构造 Expressive Coverage Tree，选择与输入结构相关的路径约束；利用 LLM 的 Solve–Complete 流程、约束检查和修正生成结构化输入，并结合历史信息获取种子。
- **与本课题关系：** 是本项目 SymCC＋LLM 路线的重要参考，针对“数值解满足路径，但文件／语言结构失效”的问题。
- **边界／评述：** 结构化语法与路径约束的一致性，不等于对象生命周期条件已被表达；主要目标也是覆盖探索，而非给定漏洞的触发模型学习。

<a id="b03"></a>

### B03. Gordian

**题名：** Defusing Logic Bombs in Symbolic Execution with LLM-Generated Ghost Code。**书目：** 2026，arXiv:2603.19239v2；本清单按所核实预印本记录。**阅读：M。** [论文](https://arxiv.org/abs/2603.19239v2)；[正文](https://arxiv.org/html/2603.19239)。

- **方法：** 对求解器难处理的程序片段生成逆向或替代代码，结合符号执行维持前后路径约束的一致性，并在实际程序中验证候选结果；也处理部分堆形态选择问题。
- **与本课题关系：** 已覆盖“LLM 处理难语义，传统求解器维护全局约束”的关键分工。
- **边界／评述：** 有界搜索或候选逆函数失败，不能直接解释为原始路径不可行。需进一步比较跨阶段历史条件是否进入求解模型，而不是只看是否使用 ghost code。

<a id="b04"></a>

### B04. Agolic

**题名：** Agentic Planning for Symbolic Execution。**书目：** 2026，arXiv:2608.06397。**阅读：M。** [论文](https://arxiv.org/abs/2608.06397)；[正文](https://arxiv.org/html/2608.06397)。

- **方法：** 根据有界符号执行的结果，规划下一轮目标、调用方式与符号输入范围。利用已有 witness 的前缀引导执行，再开放后续搜索。
- **与本课题关系：** 直接涉及“已有能到达的执行如何变成更有效的符号执行起点”。
- **边界／评述：** 过早开放会扩大搜索，过晚开放可能固定关键结构选择。它主要规划如何使用现有引擎，不能概括为自动学习漏洞生命周期约束。

<a id="b05"></a>

### B05. COHEC

**题名：** Verifier-in-the-Loop LLM Solving of Heap Constraints for Concolic Execution。**书目：** ASE 2026，作者提供版本。**阅读：M。** [作者 PDF，重点 §3](https://zhendong2050.github.io/res/ASE26.pdf)。

- **方法：** 区分基本类型与堆约束；LLM 依次生成运行时类型、对象图、初始化代码。验证器检查空值、别名、不等关系、类型和字段链接，并将诊断反馈到对应阶段。
- **与本课题关系：** “对象身份约束→候选堆模型→可执行构造→验证修正”已有非常直接的先例。
- **边界／评述：** 面向 Java concolic 的堆输入，不能把受支持的堆原子等同于完整的 C/C++ 生命周期和 GC 历史模型。生成或验证失败可能只是 UNKNOWN；论文的路径、赋值和异常指标也不等于目标漏洞 PoC 成功率。

<a id="b06"></a>

### B06. AutoBug／早期 AutoExe

**题名：** Large Language Model Powered Symbolic Execution。**书目：** PACMPL，2025；DOI:10.1145/3763163；arXiv:2505.13452。**阅读：M。** [出版方正文](https://doi.org/10.1145/3763163)；[预印本](https://arxiv.org/abs/2505.13452)。

- **方法：** 将程序分析问题分解为表示路径或路径集合的代码片段，让 LLM 直接对代码形式的条件进行推理，减轻转换为传统求解语言的限制。
- **与本课题关系：** 是利用 LLM 处理循环、堆和环境语义的相关先例。
- **边界／评述：** LLM 的近似判断不能视为 SMT 的可靠 SAT/UNSAT 结论。出版正文使用 AutoBug，早期摘要使用 AutoExe；它与 [F13](#f13) 中用于循环不变式生成的 LLM-SE 是不同工作。

## 5. C 类：从覆盖到错误、生命周期与时序条件

<a id="c01"></a>

### C01. SAVIOR

**题名：** SAVIOR: Towards Bug-Driven Hybrid Testing。**书目：** IEEE S&P，2020；预印本始于 2019。**阅读：M。** [作者出版页](https://sw.longlu.org/publication/savior/)；[PDF](https://www.longlu.org/publication/savior/savior.pdf)。

- **方法：** 按潜在错误机会调度混合测试，对执行路径上的危险位点求解错误条件，生成具体测试输入。
- **与本课题关系：** 对“位点已经到达，却没有触发错误”的问题有直接研究；“到达后调用求解器”不能作为新的总体思想。
- **边界／评述：** 其错误条件来自支持的检查／建模机制，不能自动推广为未知跨阶段关系发现。使用约束放松的候选结果还需具体回放确认。

<a id="c02"></a>

### C02. ZESTI

**题名：** make test-zesti: A Symbolic Execution Solution for Improving Regression Testing。**书目：** ICSE，2012。**阅读：M。** [作者 PDF](https://www.doc.ic.ac.uk/~cristic/papers/zesti-icse-12.pdf)。

- **方法：** 利用已有回归测试的路径进行符号检查，检查其经过的敏感操作，并探索附近偏离路径，放大现有测试的错误发现能力。
- **与本课题关系：** “从已有未触发执行出发，进一步求解危险操作”是很早就存在的研究路线。
- **边界／评述：** 围绕已有路径的符号检查不等于自动合成新的语义模型；若错误需要大幅改变对象构造或早期历史，局部探索的适用性需要另行考察。

<a id="c03"></a>

### C03. CAFL

**题名：** CAFL: Constraint-guided Directed Greybox Fuzzing。**书目：** USENIX Security，2021。**阅读：M。** [会议页](https://www.usenix.org/conference/usenixsecurity21/presentation/lee-gwangmu)；[PDF](https://www.usenix.org/system/files/sec21-lee-gwangmu.pdf)。

- **方法：** 用有序的位点和数据条件描述目标，依据当前未满足条件的距离推进 fuzzing；可从支持类型的崩溃信息或补丁模式提取条件。
- **与本课题关系：** 已超出单一覆盖目标，包含“条件序列＋数据要求”。
- **边界／评述：** 条件距离指导变异与 SMT 求解不同；基于模式提取条件，也不同于从源码和 near-miss 执行自动发现任意生命周期关系。

<a id="c04"></a>

### C04. UAFL

**题名：** Typestate-Guided Fuzzer for Discovering Use-after-Free Vulnerabilities。**书目：** ICSE，2020。**阅读：M。** [作者 PDF](https://scqin.github.io/papers/icse2020-uafl.pdf)。

- **方法：** 用 typestate 分析获得可能导致 UAF 的操作序列，引导 fuzzing 满足这些序列，并借助信息流相关分析指导输入变异。
- **与本课题关系：** 对象生命周期与操作顺序已经用于漏洞触发搜索。
- **边界／评述：** UAF 状态与操作的定义是方法基础，不等于为每个漏洞自动学习对象保活、回调、异常展开等跨阶段关系。

<a id="c05"></a>

### C05. UAFuzz

**题名：** Binary-level Directed Fuzzing for Use-After-Free Vulnerabilities。**书目：** RAID，2020；arXiv:2002.10751。**阅读：M。** [论文](https://arxiv.org/abs/2002.10751)；[作者代码仓库](https://github.com/strongcourage/uafuzz)。

- **方法：** 根据已知 UAF 的分配、释放和使用信息，在二进制层面进行定向 fuzzing，强调相关位点的执行顺序。
- **与本课题关系：** 复现漏洞需要满足生命周期历史，而不只是经过最后的使用位置。
- **边界／评述：** 已知漏洞轨迹提供了重要先验，不能直接等同于从未触发执行推断条件。UAF 可能没有原生崩溃，应使用适当内存错误检测证据确认。

<a id="c06"></a>

### C06. UAFDetect

**题名：** Targeted Symbolic Execution for UAF Vulnerabilities。**书目：** ICSRS，2023。**阅读：M。** [作者 PDF](https://facsrv.cs.depaul.edu/~zhuang28/ICSRS2023.pdf)。

- **方法：** 在符号执行中维护指针 typestate，结合静态可达性、别名分析及搜索策略，寻找分配、释放、使用导致的错误状态。
- **与本课题关系：** “生命周期状态机＋符号执行求解”已有直接先例，是提出新生命周期求解方案时必须比较的方法。
- **边界／评述：** 采用预定义的状态／操作体系；是否能覆盖特定 GC、跨语言引用和多阶段保活机制，需要额外模型与实验证据。

<a id="c07"></a>

### C07. SDFuzz

**题名：** SDFuzz: Target States Driven Directed Fuzzing。**书目：** USENIX Security，2024。**阅读：M。** [PDF](https://www.usenix.org/system/files/usenixsecurity24-li-penghui.pdf)。

- **方法：** 从漏洞报告等信息构造目标状态，利用调用上下文、执行顺序、选择性插桩与反馈指导 fuzzing；论文也展示了对静态分析结果的动态验证。
- **与本课题关系：** “把静态分析结果用于动态验证”和“超越单个位点进行定向”已有先例。
- **边界／评述：** 文中的 target state 主要表达调用栈／位置上下文及顺序，不应泛化成完整堆状态或任意对象关系约束。

<a id="c08"></a>

### C08. GCFuzz

**题名：** Exploring JVM Garbage Collector Testing with Event-Coverage。**书目：** ACM TOSEM 35(2)，Article 52，2026；DOI:10.1145/3733598。**阅读：M。** [出版方正文](https://doi.org/10.1145/3733598)；[作者仓库](https://github.com/BurryPotter/GCFuzz)。

- **方法：** 以收集器类型、GC 操作、堆变化等形成事件模式和 Event-Coverage，指导代码生成、种子变异及 GC 配置探索。
- **与本课题关系：** 对 mruby/解释器类实验有启发：代码覆盖不能充分区分 GC 执行历史。
- **边界／评述：** JVM GC 的事件覆盖不等于对目标对象的精确保活与释放约束；论文主要面向 GC 测试和错误发现，不是给定漏洞的自动条件求解。

<a id="c09"></a>

### C09. LTL-Fuzzer

**题名：** Linear-time Temporal Logic guided Greybox Fuzzing。**书目：** ICSE，2022；DOI:10.1145/3510003.3510082。**阅读：M。** [作者 PDF](https://mengrj.github.io/pdfs/LTL-Fuzzer_finalVersion.pdf)；[预印本](https://arxiv.org/abs/2109.02312)。

- **方法：** 输入 C/C++ 程序和 LTL 性质，通过灰盒 fuzzing 搜索性质违反轨迹，支持比简单目标顺序更复杂的时序要求。
- **与本课题关系：** “复杂事件顺序指导触发搜索”已有研究；仅引入时序逻辑不构成明显的新意。
- **边界／评述：** 性质需要提供。自动发现漏洞相关事件、对象对应关系与错误性质，是另一层任务；找到违反轨迹也不等于完成全程序验证。

<a id="c10"></a>

### C10. T-Fuzz

**题名：** T-Fuzz: Fuzzing by Program Transformation。**书目：** IEEE S&P，2018，pp. 697–710；DOI:10.1109/SP.2018.00056（IEEE Xplore 文档号 8418632）。**阅读：M，方法与部分评估章节。** [作者 PDF](https://nebelwelt.net/publications/files/18Oakland.pdf)；[出版方](https://doi.org/10.1109/SP.2018.00056)。

- **方法：** 覆盖率 fuzzer 跑到不再新增路径后，用累积覆盖定位受阻检查：一条边**源节点执行过、但从未被任何已生成输入走成**，即列为非关键检查（NCC）候选；再用静态二进制改写**翻转条件跳转**消解这些检查，得到若干变体继续 fuzzing。对变体上的崩溃维护两套约束：变换后程序的约束 `C_T` 与原程序的约束 `C_O`；命中被翻转的跳转时把该条件的**否定**计入 `C_O`，并把崩溃原因（如越界读的操作数）编码成约束，`SAT(C_O)` 可满足即解出能在**原程序**复现的输入，否则判为假阳性。刻意采用翻转跳转而非插桩，是为了保持基本块地址不变、使变体 trace 与原程序逐块对应，从而可重建原程序路径条件。
- **与本课题关系：** 直接处理"窗口已经到达却卡在一条条件上、无法继续"的情形，并给出了一条此前未纳入讨论的路线：**不观测条件，而是消解条件先拿到见证，再把条件重建为约束、在原程序中求回**。其 NCC 判据只依赖累积覆盖，不需要输入格式知识或语义理解，因而可以移植成运行期反馈——"哪些分支已被到达却从未走通"。这也回应了本仓实验中反复出现的空白：`distance_to_candidate` 只有 0/1/2/None 时，`None` 不携带任何方向信息。
- **边界／评述：** 消解对象是**输入值的 sanity check**（magic value、checksum、长度），全文未处理堆、对象生命周期或 GC 状态（文中出现的 state 指协议状态，且见于相关工作一节），因此"消解堆／GC 状态要求"不在其覆盖范围内，属可延伸而非已有先例。假阳性来源是 NCC 候选混入了关键检查（CC），需 pruning 加符号验证两道防线；另有变换后仍无法暴露缺陷的情形（文中记为 transformational difficulty）。工程上是重量级的：需要为每个程序做二进制改写与符号执行，与本课题"不改目标、只在原始入口喂输入"的口径不同，引用其机制时必须说明这一差异。

## 6. D 类：从执行建模、规格生成与反例精化

<a id="d01"></a>

### D01. Spec-Agent

**题名：** Agentic Separation Logic Specification Synthesis。**书目：** 2026，arXiv:2605.27531。**阅读：M。** [论文](https://arxiv.org/abs/2605.27531)；[正文，重点 §3、§6](https://arxiv.org/html/2605.27531)。

- **方法：** 根据 C++ 源码等信息生成前／后置规格，使用静态特征与运行时堆访问选择逻辑语言；将已有测试泛化为 fuzz harness，执行候选规格并用反例修正。
- **与本课题关系：** “LLM 生成堆规格＋运行反例修正”已有直接组合。
- **边界／评述：** 堆跟踪主要辅助规格语言选择，不能直接解读为完整生命周期轨迹学习。规格描述程序行为，不自动等于漏洞触发模型；未发现 fuzz 反例不能证明规格完备或正确。

<a id="d02"></a>

### D02. SLING

**题名：** SLING: Using Dynamic Analysis to Infer Program Invariants in Separation Logic。**书目：** PLDI，2019；DOI:10.1145/3314221.3314634。**阅读：M。** [作者 PDF](https://roars.dev/pubs/le2019sling.pdf)。

- **方法：** 输入 C 程序、位置、样例输入和预定义堆谓词；在该位置采集栈与堆状态，分解内存区域并推断分离逻辑不变式。
- **与本课题关系：** 与“利用已到达位点的执行建立对象／堆关系模型”高度相关。
- **边界／评述：** 依赖候选谓词，主要从状态快照推断关系；观测到的不变式不等于漏洞触发的必要充分条件，也不是完整生命周期历史模型。

<a id="d03"></a>

### D03. DASH

**题名：** Proofs from Tests。**书目：** ISSTA，2008。**阅读：M。** [会议论文 PDF](https://www.cs.umd.edu/~pugh/ISSTA08/issta2008/p3.pdf)；[微软研究院条目](https://www.microsoft.com/en-us/research/publication/proofs-from-tests/)。

- **方法：** 同时维护具体测试和抽象模型，尝试将执行扩展至错误区域；测试生成不可行时精化抽象。WPα 利用具体测试相关的别名关系指导精化，支持过程间分析。
- **与本课题关系：** “具体执行提供对象关系→尝试求解→失败后修正抽象”已有传统先例。
- **边界／评述：** 错误目标须给定／编码。形式化不可行性导致的精化，和“生成输入没有崩溃”并不等价；LLM 近似模型未必满足 DASH 的可靠性前提。

<a id="d04"></a>

### D04. SAVD

**题名：** Synergizing LLM-Driven Semantic Reasoning with Assertion-Guided Analysis for Enhanced Vulnerability Detection。**书目：** IEEE SANER，2026；DOI:10.1109/SANER67736.2026.00075。**阅读：A，尚未核查完整方法。** [官方摘要](https://ieeexplore.ieee.org/abstract/document/11576675)。

- **摘要明确的机制：** 依赖分析提取断言相关路径，LLM 生成断言失败约束，验证器用反例反馈迭代精化。
- **与本课题关系：** 与“自动建立错误条件并用反例修正”的表述直接重合，是最高优先级的待全文核查项。
- **尚不能下结论：** 是否处理堆身份、生命周期、跨阶段关系；反例来自什么验证器；是否产出真实入口可回放输入。不能把这些未知项写成“支持”或“不支持”。

## 7. E 类：内部约束到可执行输入、调用序列与真实依赖

<a id="e01"></a>

### E01. SUSHI：研究论文

**题名：** Combining Symbolic Execution and Search-Based Testing for Programs with Complex Heap Inputs。**书目：** ISSTA，2017。**阅读：M。** [作者 PDF，重点 §3](https://andreamattavelli.github.io/papers/17-issta-sushi.pdf)。

- **方法：** 符号执行得到包含数值、引用相等和新对象等条件的堆路径约束，将其转成搜索目标函数，再搜索合法方法调用序列以构造目标输入状态。
- **与本课题关系：** “内部堆状态满足约束→找到实际能构造它的输入操作”已有直接先例。
- **边界／评述：** 方法调用序列避免任意改写堆导致的不可实现状态，但 Java 单元测试入口不自动等于原项目 CLI／脚本入口；原方法也不是漏洞历史关系的在线学习系统。

<a id="e02"></a>

### E02. SUSHI：工具演示论文

**题名：** SUSHI: A Test Generator for Programs with Complex Structured Inputs。**书目：** ICSE Companion，2018，工具演示论文。**阅读：M。** [作者 PDF](https://andreamattavelli.github.io/papers/18-icse-demo.pdf)。

- **内容：** 介绍同一 SUSHI 系统如何把符号路径条件转换为搜索适应度，并生成可执行的方法序列测试。
- **使用方式：** 理解实现接口与工具组成时阅读本篇；论证算法创新与方法边界时主要引用 [E01](#e01)。两篇不能被计为两个独立算法基线。

<a id="e03"></a>

### E03. Hopper

**题名：** Hopper: Interpretative Fuzzing for Libraries。**书目：** ACM CCS，2023；arXiv:2309.03496。**阅读：M。** [作者 PDF，重点 §3.4](https://www.cs.ucdavis.edu/~hchen/paper/chen2023hopper.pdf)；[预印本](https://arxiv.org/abs/2309.03496)。

- **方法：** 将库 API 使用表示为可解释的 DSL 程序；从运行反馈学习参数约束，结合签名关系、覆盖变化及删减操作发现并保留有效调用上下文。
- **与本课题关系：** 已有“在线学习约束＋生成有状态调用序列”。
- **边界／评述：** 跨 API 关系主要以有效程序／片段保留和复用，不能直接概括成完整的形式化时序模型；论文也需要区分 API 误用造成的伪崩溃与真实漏洞。

<a id="e04"></a>

### E04. IntTestGen／早期 MocklessTester

**题名：** LLM-based Low-Level Integration Test Generation for Java。**书目：** arXiv:2605.26851v2，2026；早期题名为 LLM-based Mockless Unit Test Generation for Java。**阅读：A。** [版本与摘要](https://arxiv.org/abs/2605.26851)；[全文入口](https://arxiv.org/html/2605.26851)。

- **摘要级关联：** 面向真实项目依赖的低层集成测试，涉及对象构造、API 调用序列，以及利用项目分析与约束支持生成／修复。
- **后续需核对：** typestate 模型如何建立和更新，调用约束如何检查，修复反馈是否改变模型。它是输入构造方面的相关工作，不能据摘要当作已实现生命周期 PoC 求解。
- **版本说明：** 同一 arXiv 条目更名，只计一条工作。

## 8. F 类：补充文献与待深入阅读项

以下条目保留完整检索入口，避免查重线索丢失。除 F06 已核对部分方法段落外，均为 A 级；不以摘要推断完整实现能力。

| 编号 | 题名、年份与来源 | 已核实内容／保留原因 |
| --- | --- | --- |
| <a id="f01"></a>F01 | **LCTD: Test-guided proofs for C programs on LLVM**，JLAMP 85(6)，2016。[出版方](https://www.sciencedirect.com/science/article/pii/S2352220815001157) | DASH 在 LLVM/C 上的实现；讨论指针、数组与基于最弱前置条件的精化。是 D03 的工程相关后续，待核查实现可用性。 |
| <a id="f02"></a>F02 | **Abstraction-driven Concolic Testing**，2015 预印本。[arXiv:1511.02615](https://arxiv.org/abs/1511.02615) | 将 concolic 测试与基于抽象精化的模型检查结合，针对难覆盖目标和路径爆炸；用于补齐传统反馈—求解谱系。 |
| <a id="f03"></a>F03 | **Enhancing Symbolic Execution of Heap-based Programs with Separation Logic for Test Input Generation**，2017 首发，2019 v5。[arXiv:1712.06025](https://arxiv.org/abs/1712.06025) | 用分离逻辑表达堆上的符号值并支持测试输入生成；需核查与“预定义谓词／自动学习谓词”的边界。 |
| <a id="f04"></a>F04 | **Oracle-Guided Heap Interpolant Synthesis**，Nishant Totla，2016，Berkeley EECS-2016-158，硕士论文／技术报告。[机构记录](https://digicoll.lib.berkeley.edu/record/138729?ln=en)；[PDF](https://www2.eecs.berkeley.edu/Pubs/TechRpts/2016/EECS-2016-158.pdf) | 堆插值与 oracle 引导合成的理论背景；仅核实书目，不把它当作已核实的 PoC 系统。 |
| <a id="f05"></a>F05 | **Counterexample Guided Path Reduction for Static Program Analysis**，2010，LNCS 5930，322–341。[作者出版目录](https://cgi.cse.unsw.edu.au/~rhuuck/publications.html)；[作者稿](https://www.cse.unsw.edu.au/~rhuuck/fhs08.pdf) | 区间约束与反例引导的路径缩减，减少静态分析误报。正式出版年按作者目录记为 2010，不沿用早期稿文件名推断年份。 |
| <a id="f06"></a>F06 | **A Formal Lens on Android Permissions System: Modeling, Verification, and Exploitation Using LLMs and Model Checking**，ACM TOPS 29(2)，2026。[出版方正文](https://doi.org/10.1145/3799897) | **M，部分方法。** LLM 辅助从源码／文档建模，TLC 检查性质，再将违反轨迹映射到实际系统操作；存在人工建模审查和验证，不能写成自动闭环。这里只保留建模与验证关联。 |
| <a id="f07"></a>F07 | **ClassInvGen: Class Invariant Synthesis Using Large Language Models**，SAIV 2025。[作者书目与摘要](https://theory.stanford.edu/~barrett/pubs/SAC%2B25-abstract.html)；[arXiv:2502.18917](https://arxiv.org/abs/2502.18917) | 联合生成 C++ 可执行类不变式和测试输入，以测试和变异评估规格；是“生成模型与生成测试相互作用”的补充先例。 |
| <a id="f08"></a>F08 | **Enchanting Program Specification Synthesis by Large Language Models using Static Analysis and Program Verification**（AutoSpec），CAV 2024。[arXiv:2404.00762](https://arxiv.org/abs/2404.00762)；[出版方](https://doi.org/10.1007/978-3-031-65630-9_16) | 程序分解、LLM 规格候选、静态分析与验证器反馈；需进一步阅读其精化规则及指针支持。 |
| <a id="f09"></a>F09 | **SpecGen: Automated Generation of Formal Program Specifications via Large Language Models**，ICSE 2025，2024 预印本。[arXiv:2401.08807](https://arxiv.org/abs/2401.08807)；[作者 artifact](https://github.com/Lezhi-Ma/SpecGen-Artifact) | LLM 生成 Java 规格，结合规格变异、选择和 OpenJML 验证。生成可验证规格与生成触发输入是不同输出目标。 |
| <a id="f10"></a>F10 | **Fun2spec: Code Contract Synthesis At Scale**，FSE 2026 Industry Track。[会议页](https://conf.researchr.org/details/fse-2026/fse-2026-industry-papers/60/Fun2spec-Code-Contract-Synthesis-At-Scale)；[作者 PDF](https://shubhamugare.github.io/assets/pdf/fun2spec.pdf) | 大规模 C++ 合约／后置条件生成及错误驱动验证反馈。与 Spec-Agent 有方法联系，但应分别引用。 |
| <a id="f11"></a>F11 | **Can Large Language Models Transform Natural Language Intent into Formal Method Postconditions?**（nl2postcond），FSE 2024。[arXiv:2310.01831](https://arxiv.org/abs/2310.01831)；[DOI](https://doi.org/10.1145/3660791) | 从自然语言意图生成可检查后置条件，并研究其正确性与区分错误实现的能力；适合思考漏洞 oracle 如何建立。 |
| <a id="f12"></a>F12 | **The Daikon system for dynamic detection of likely invariants**，Science of Computer Programming 69(1–3)，2007。[作者书目与摘要](https://homes.cs.washington.edu/~mernst/pubs/daikon-tool-scp2007-abstract.html) | 从观测执行推断可能不变式的经典基础；尤其需要保留“likely”限定，不能将有限样本规律当作普遍真理。 |
| <a id="f13"></a>F13 | **Towards General Loop Invariant Generation: A Benchmark of Programs with Memory Manipulation**（LIG-MM／LLM-SE），NeurIPS 2024 Datasets and Benchmarks。[正式页面](https://papers.nips.cc/paper_files/paper/2024/hash/e93b673c55d6768cdd39ce90de8c4d4c-Abstract-Datasets_and_Benchmarks_Track.html)；[arXiv:2311.10483](https://arxiv.org/abs/2311.10483) | 内存操作程序的不变式基准，提出协调 LLM 与符号执行的循环不变式生成框架；与 B06 的 AutoBug 不同。 |

## 9. 对当前设想的交叉比较

本表是基于上述文献的方法比较，不是各系统理论能力的完整判定。

| 拟采用的想法 | 必须比较的先例 | 当前不能直接作为创新点的表述 | 仍需具体核查的区别 |
| --- | --- | --- | --- |
| 静态路径辅助动态验证 | [PoCGen](#a02)、[VulnSage](#a05)、[PAGENT](#a06)、[SAILOR](#a07)、[SDFuzz](#c07) | “把污点分析／寻路信息给 LLM” | 信息如何变成可求解、可验证的对象与历史关系 |
| 先到达，再求解触发条件 | [DrillAgent](#a01)、[SAVIOR](#c01)、[ZESTI](#c02) | “覆盖目标后再开始求解” | 为何已到达执行仍不足，缺失条件如何自动发现 |
| 消解阻塞条件、再在原程序重建 | [T-Fuzz](#c10)；[SAVIOR](#c01) 的约束放松后回放 | “用程序变换绕过卡住的条件” | 消解对象是输入检查还是堆／生命周期状态；重建后的输入能否从原始入口回放 |
| LLM 与传统求解器结合 | [POVGEN](#a04)、[ConcoLLMic](#b01)、[COTTONTAIL](#b02)、[Gordian](#b03) | “LLM 负责语义，SMT 负责数值” | 约束分工、组合一致性、失败定位及不确定结果处理 |
| 反馈修正输入生成 | [PBFuzz](#a03)、[DrillAgent](#a01)、[Hopper](#e03) | “失败后根据反馈再生成” | 修改的是输入、生成器，还是可检查的模型关系 |
| 执行中学习堆模型 | [SLING](#d02)、[Spec-Agent](#d01)、[Daikon](#f12) | “从测试／执行推断对象约束” | 是否学习目标漏洞专属、跨阶段且绑定对象实例的关系 |
| 对象身份与堆约束求解 | [COHEC](#b05)、[SUSHI](#e01) | “加入别名、对象图、字段约束” | 如何联系分配实例、生命周期历史和输入操作 |
| 生命周期和复杂时序 | [UAFL](#c04)、[UAFuzz](#c05)、[UAFDetect](#c06)、[LTL-Fuzzer](#c09)、[GCFuzz](#c08) | “使用状态机／事件顺序／GC 反馈” | 性质是否预定义；对象关系、保活条件和阶段语义如何发现 |
| 反例驱动模型修正 | [DASH](#d03)、[Spec-Agent](#d01)、[COHEC](#b05)、[SAVD](#d04) | “加入 CEGAR 闭环” | 反例是什么、反驳哪条关系、如何修正、依据是否可靠；SAVD 待全文 |
| 从内部解生成可执行输入 | [SUSHI](#e01)、[COHEC](#b05)、[VulEUT](#a09)、[Hopper](#e03) | “求出堆状态后生成代码” | 是否满足项目真实入口；状态实现与预测不一致时如何联合修正 |

## 10. 现阶段可保留的结论

**已有直接先例的部分。** 执行反馈辅助生成、覆盖后检查错误条件、LLM 与求解器结合、对象／堆关系建模、生命周期引导、反例精化、从内部状态构造可执行调用序列，分别有上述工作支持。不能把这些组件的出现本身写成首次贡献。

**T-Fuzz 带来的补充（2026-10-27 补入）。** “受阻条件与被消解条件”的关系可以不是推断出来的，而是从累积覆盖直接读出（源节点已到、边未走成）；“消解条件、拿到见证、再把条件重建为约束在原程序求回”是 S&P 2018 已发表并大规模验证过的路线，因此**不能**把“先放松条件再验证”本身当作新意。它未覆盖的是消解对象为堆状态、对象身份或生命周期的情况——那些条件不是输入值的比较，没有可翻转的条件跳转。

**尚未确认的部分。** 在本次已核对的方法中，尚未确认有一套系统完整实现：以一批已到达但未触发的执行为起点，自动发现目标漏洞所需的跨阶段对象关系，明确定位预测与实际执行的差异，并联合修正触发模型及真实入口输入构造。这个结论是“本次未确认”，不是“证明无人做过”；尤其要补读 SAVD。

**较值得保留的研究假设。** 潜在区别在于自动发现和修正“缺失的触发关系”，例如分配实例对应、某条引用的保活作用、某个阶段对后续对象状态的影响，以及这些关系如何映射到输入操作。要落到表示方法、精化规则和可回放结果上，才能与既有流程组合区分。这是调研评述，尚无本项目实验支持。

**两个概念约束。** 普通未崩溃执行不自动构成模型反例；模型明确预测了事件或关系而回放不符合，才有可定位的精化依据。正常执行中的统计规律也不能直接取反当作漏洞条件，需要源码、目标错误性质和进一步执行证据支持。

## 11. 阅读顺序与未完成的文献核查

1. **最直接的查重：** [Spec-Agent](#d01)、[COHEC](#b05)、[SAVD](#d04)、[DASH](#d03)、[SUSHI](#e01)。分别检查堆模型生成、求解与代码实现、断言失败精化、测试驱动抽象精化、合法状态构造。
2. **同任务与近任务：** [DrillAgent](#a01)、[PBFuzz](#a03)、[POVGEN](#a04)、[PAGENT](#a06)、[SAILOR](#a07)。核对输入先验、目标定义、循环真正修改的内容和回放入口。
3. **复杂状态问题：** [UAFDetect](#c06)、[UAFL](#c04)、[CAFL](#c03)、[LTL-Fuzzer](#c09)、[GCFuzz](#c08)、[SLING](#d02)、[T-Fuzz](#c10)。对照预定义模型与自动推断关系的边界，以及“推断条件”与“消解条件”两条路线的差别。
4. **实现参考：** [COTTONTAIL](#b02)、[ConcoLLMic](#b01)、[Gordian](#b03)、[Agolic](#b04)、[Hopper](#e03)，再读 F 类中与具体方法相符的条目。

待补齐：SAVD 全文；A 级条目的方法章节；关键系统的代码／artifact 可用性与复现条件；各方法对原始入口的具体保证；不同实验中 oracle、先验信息与预算的可比性。本清单尚未执行这些系统，也未据此确定最终基线或宣称课题创新性成立。
