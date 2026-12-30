<p align="center">
  <img src="assets/banner.svg" alt="scale-probe — 面向 AI 编程智能体的实证 Big-O、对抗最坏情况与 ReDoS 实验室" width="100%" />
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://github.com/pengchengli456-dev/scale-probe/actions/workflows/ci.yml"><img src="https://github.com/pengchengli456-dev/scale-probe/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab.svg" alt="Python 3.9+" />
  <img src="https://img.shields.io/badge/dependencies-zero-10b981.svg" alt="零外部依赖" />
  <img src="https://img.shields.io/badge/spec-agentskills.io-818cf8.svg" alt="Agent Skills 开放规范" />
  <a href="https://www.agensi.io/skills/scale-probe-empirical-big-o-worst-case-redos-lab"><img src="https://img.shields.io/badge/Agensi.io-Free%20Skill-0ea5e9.svg" alt="已在 Agensi.io 免费上架" /></a>
</p>

> **AI 写的代码在 `N = 10` 的单元测试里全绿通过，一上生产遇到 `N = 100,000` 就直接雪崩。**
>
> **`scale-probe`** 是一个**零外部依赖的计算机科学实证复杂度分析 Skill 与 CLI 工具**，兼容 Antigravity、Claude Code、Cursor、GitHub Copilot、Codex、Gemini CLI 等主流 AI 编程智能体。它不靠大模型“猜”复杂度，而是通过**真实多规模压测拟合、6 种对抗拓扑最坏情况 Fuzz、正则 AST + 沙箱 ReDoS PoC 验证、以及等价性校验的统计显著 A/B 加速证明**，在代码合并前彻底拦截算法性能地雷。

---

## 核心创新点（为什么与众不同？）

市面上的“Big-O Skill”几乎全是纯 Markdown 提示词清单，让 LLM 看着代码凭感觉猜复杂度。`scale-probe` 内置了完整的纯 Python 标准库计算引擎：

1. **实证时间 + 空间 Big-O 自动拟合 (`profile`)**：
   - 采用**相对误差加权最小二乘 (WLS) + 贝叶斯信息准则 (BIC)**，在 `O(1)`、`O(log N)`、`O(N)`、`O(N log N)`、`O(N²)`、`O(N² log N)`、`O(N³)`、`O(c^N)` 8 个渐近模型中精准识别，并用 `T(N)/N` vs `ln N` 相关性精准区分 `O(N)` 与 `O(N log N)`。
   - 同时基于 `tracemalloc` 拟合**峰值内存空间复杂度**，并外推生产规模悬崖（如 *"在 `N=1,000,000` 时预计耗时 41.8 分钟；100ms SLA 最大安全上限 `N=6,358`"*）。
   - 支持 **Python 函数**、**Node.js 导出函数**，以及通过 `--cmd "./bench {n}"` 压测 **Rust / Go / C++ / Java 任意可执行程序**！

2. **6 种对抗输入拓扑最坏情况探测器 (`--adversarial`)**：
   - 自动构造 `random`（随机）、`sorted`（有序）、`reverse`（逆序）、`all_equal`（全重复）、`pipe_organ`（山形）、`sawtooth`（锯齿）6 种经典算法杀手输入。
   - 专门捕捉 **“平均 `O(N log N)`、最坏暴跌成 `O(N²)`”** 的隐蔽悬崖（如朴素快排、退化树结构、分区失衡等）。

3. **正则 AST + 128 位 ASCII 位掩码 ReDoS 检测与沙箱 PoC 实证 (`redos --verify`)**：
   - 内置递归下降正则表达式解析器，用 128 位整数位掩码精确计算字符集交集，识别嵌套量词、重叠分支、相邻歧义量词、链式通配符等 5 类灾难性回溯。
   - 自动合成最小攻击载荷，并在**带硬超时保护的独立子进程**中实测验证（永不卡死宿主机），甚至能实证拟合出 `^(a|aa)+$` 的精确黄金分割指数基数 `O(1.62^N)`！

4. **等价性校验 + 交替 A/B 统计显著加速证明 (`compare`)**：
   - 防止 AI “为了提速偷偷改坏边界逻辑”：压测前先跑 11 组空/单元素/随机/对抗拓扑等价性测试，不一致立即以退出码 `3` 拦截。
   - 采用严格交替 `A-B-A-B` 采样消除 CPU 降频漂移，并用纯标准库实现精确 **Welch t 检验**（基于正则化不完全 Beta 连分式）与 **Mann-Whitney U 检验**，给出 `p-value` 与百万级外推收益。

5. **多语言静态算法地雷扫描 + CI 复杂度门禁 (`scan` / `--max-complexity`)**：
   - 支持 **Python (深度 AST + 容器类型追踪，不会误报 `set`/`dict`)、JS/TS、Java、Go、Rust、C/C++**。
   - 支持输出 ASCII 终端曲线、PR Markdown、JSON、**SARIF 2.1.0（直连 GitHub Security 代码扫描）** 以及**零外链单文件交互式 HTML 仪表盘（支持线性 / 对数双坐标切换）**。

<p align="center">
  <img src="assets/architecture.svg" alt="scale-probe 五阶段实证分析架构" width="100%" />
</p>

<p align="center">
  <img src="assets/demo-report-preview.svg" alt="scale-probe 实测报告预览" width="100%" />
</p>

---

## 一键安装

遵循开放的 [`agentskills.io`](https://agentskills.io/specification) 规范，仅需 **Python 3.9+**，无需 `pip install` 任何第三方依赖：

```bash
# GitHub 官方 CLI（推荐）
gh skill install pengchengli456-dev/scale-probe scale-probe

# Vercel Skills CLI（支持 Claude Code / Cursor / Codex / Copilot / Antigravity 等 70+ 智能体）
npx skills add pengchengli456-dev/scale-probe

# Antigravity 原生插件安装
agy plugin install https://github.com/pengchengli456-dev/scale-probe.git
```

也可以直接在 **[Agensi.io 应用商店（免费）](https://www.agensi.io/skills/scale-probe-empirical-big-o-worst-case-redos-lab)** 一键安装（已通过平台安全扫描，支持 30+ AI 编程智能体），或访问[创作者主页](https://www.agensi.io/creators/pengchengli456-dev)。

或者克隆后直接作为独立命令行工具使用：

```bash
git clone https://github.com/pengchengli456-dev/scale-probe.git
cd scale-probe

# 1. 扫描多语言示例代码中的复杂度地雷和 ReDoS
python skills/scale-probe/scripts/scale_probe.py scan examples/

# 2. 探测朴素快排在 6 种对抗输入下的 O(N log N) -> O(N^2) 性能悬崖
python skills/scale-probe/scripts/scale_probe.py profile examples/quicksort_cliff.py:quicksort_naive_pivot --adversarial

# 3. 静态分析 + 沙箱实证验证 ReDoS 正则炸弹
python skills/scale-probe/scripts/scale_probe.py redos examples/redos_traps.py --verify

# 4. 等价性校验 + 统计显著 A/B 优化证明并生成交互式 HTML 报告
python skills/scale-probe/scripts/scale_probe.py compare \
  --before examples/naive_dedupe.py:dedupe_slow \
  --after  examples/naive_dedupe.py:dedupe_fast \
  --html report.html
```

---

## 运行测试

```bash
python -m unittest discover -s tests -v
```

---

## 开源协议

MIT License © [pengchengli456-dev](https://github.com/pengchengli456-dev)

如果 `scale-probe` 帮你提前拦截了一个隐藏的 `O(N²)` 悬崖或 ReDoS 炸弹，欢迎点一颗 ⭐ Star 支持！
