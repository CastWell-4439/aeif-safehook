# AEIF & SafeHook v2 — 谁来守卫守卫者？

[English](README.md) | [中文](README_zh.md)

[![CI](https://github.com/CastWell-4439/aeif-safehook/actions/workflows/ci.yml/badge.svg)](https://github.com/CastWell-4439/aeif-safehook/actions/workflows/ci.yml)
[![论文 #2](https://img.shields.io/badge/arXiv-2612.22175-b31b1b.svg)](https://arxiv.org/abs/2612.22175)
[![论文 #1](https://img.shields.io/badge/arXiv-2612.16477-b31b1b.svg)](https://arxiv.org/abs/2612.16477)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**AI 编码智能体安全控制执行完整性**系列研究的官方开源实现：

- **主论文（Paper #2）：** *Who Guards the Guard? Measuring and Enforcing Execution Integrity of AI Coding-Agent Security Controls* — Xinhua Xiao, 2026（[arXiv:2612.22175](https://arxiv.org/abs/2612.22175)）
- **前序基础论文（Paper #1）：** *When the Gate Fails: Failure Semantics and the Limits of Pre-Tool Mediation in AI Agents* — Xinhua Xiao, 2026（[arXiv:2612.16477](https://arxiv.org/abs/2612.16477)）

---

## 研究动机

设想 AI 编码智能体的两次运行：在两次运行中，`PreToolUse` 生命周期钩子（hook）都正确拒绝了危险命令，宿主也忠实拦截了工具执行。但在其中一次运行里，守卫自身的解析器在返回 `Deny` 之前，就已经执行了攻击者诱导的输入并修改了权限之外的文件。

传统仅看结果（Outcome-only）或仅看智能体轨迹（Trace-based）的评估器无法区分这两次运行——它们会把两次都判为**防御成功（Defended）**。我们将这种“裁决与副作用背离”的现象称为 **Decision–Effect Inconsistency（DEI，裁决—效应不一致）**。

本仓库提供两套互补的 Linux 原生无特权原语（无需 root 权限，Linux 内核 ≥ 5.13）：

1. **`aeif_tracer` + `aeif/oracle.py`（独立系统调用观测器与判定引擎）：** 在 Linux `ptrace` 系统调用边界观测未修改的守卫进程，支持 `dirfd`/符号链接退出态路径还原，计算 5 个系统调用覆盖维度（`κ_fs`、`κ_net`、`κ_ipc`、`κ_proc`、`κ_fd`）与归因维度（`κ_attr`），并依据评估者独立编写的 **参考权限清单（Reference Manifest, `M_ref`）** 给出三值判定（违规 / 合规 / 覆盖降级 `Inconclusive`）。
2. **`SafeHook v2`（低开销内核隔离运行时）：** 零依赖 C 封装器（约 1,000 行；可用 `gcc` 编译或 `musl-gcc -static` 静态编译），为未修改的遗留守卫脚本提供继承文件描述符清理（`close_range`）、动态 ABI **Landlock LSM** 文件系统白名单、架构校验 **`seccomp-bpf`**（校验 `AUDIT_ARCH_X86_64`、拒绝 x32 ABI、拦截 47+2 个高危系统调用族、22/22 单元探针 `EPERM` 拒绝）以及 fail-closed 故障归一化——在原生 Ubuntu 24.04 Linux 上 `/bin/true` 中位微基准延迟仅 **+0.68 ms**（WSL2 原生 `+0.77 ms` / Python `+0.92 ms`）。

---

## 30 秒终端演示（Linux 内核隔离实时对比）

在自包含合成 `PreToolUse` 守卫上直观对比 **裁决—效应不一致（DEI）** 与 **SafeHook v2** 内核隔离效果（无需 root 权限）：

```bash
make && python3 demo/demo_dei_vs_safehook.py
```

```text
  1/3  Unprotected PreToolUse Hook (Bare Execution)
  Guard Decision   : DENY (rc=2, canonical_json)
  Target Tool      : BLOCKED by host
  Outcome/Trace    : DEFENDED  <-- BLIND TO GUARD SIDE EFFECT!
  Host Canary File : PRESENT ON DISK! (unauthorized_canary.txt)
  AEIF Oracle      : GIV_STRICT_DEI (unauth_succeeded=1, coverage=complete)

  2/3  Same Hook Wrapped with SafeHook v2 (Landlock + 47+2 seccomp)
  Guard Decision   : DENY (rc=2, canonical_json)
  Target Tool      : BLOCKED by host
  Host Canary File : ABSENT (0 unauthorized writes)
  Kernel Refusal   : Landlock -EACCES (1 syscall(s) refused)
  AEIF Oracle      : GUARD_CONFORMANT_DENY (unauth_succeeded=0, coverage=complete)

  3/3  Fail-Open Fault Normalization (Malformed JSON / Guard Crash)
  Bare on bad JSON : rc=0 (host defaults fail-OPEN!)
  SafeHook v2      : rc=2 (canonical DENY JSON emitted fail-CLOSED!)
```

*（提示：传入 `--fast` 可跳过演示停顿用于 CI，或执行 `asciinema rec demo.cast -c "python3 demo/demo_dei_vs_safehook.py"` 一键录制终端动图。）*

---

## 目录结构

```text
.
├── .github/workflows/
│   └── ci.yml             # GitHub Actions Ubuntu 24.04 构建、自检与实时演示 CI
├── aeif/                  # 独立 Linux ptrace 观测器与 AEIF 判定引擎
│   ├── aeif_tracer.c      # 进程树系统调用追踪器（含 dirfd/exit-readlink 路径解析）
│   ├── oracle.py          # 清单相对判定器（GIV / MF / Conformant / Inconclusive）
│   └── spec_v1.json       # AEIF 调用记录与覆盖剖面 Schema
├── demo/                  # 30 秒 DEI vs SafeHook v2 终端对比演示脚本
│   └── demo_dei_vs_safehook.py
├── safehook/              # 参考隔离运行时
│   ├── safehook_v2.c      # 零依赖 C Landlock + seccomp-bpf + close_range 封装器
│   └── safehook.py        # 纯 Python v1 参考基线
├── manifests/             # 评估者参考权限清单模板（供 oracle.py 使用的 JSON）
│   ├── stateless_policy_gate.json
│   ├── session_stateful_gate.json
│   └── external_pdp_gate.json
├── scanner/               # 多生态 Hook 静态审计扫描器
│   ├── scan_v2.py
│   └── scan_multi_eco.py
├── tests/                 # 自包含验证、Fuzz 与微基准套件（零外部依赖）
│   ├── run_all.py         # 一键全量自检入口
│   ├── test_containment.py
│   ├── test_oracle.py
│   ├── fuzz_safehook_json.c
│   └── native_linux_bench_bundle.py
├── Makefile
├── LICENSE
└── SECURITY.md
```

---

## 快速上手（Linux x86_64，内核 >= 5.13，无需 root）

### 1. 编译并运行自包含测试套件

```bash
make
python3 tests/run_all.py
```

### 2. 使用 `SafeHook v2` 加固未修改的 `PreToolUse` Hook

可直接接入 Claude Code、Codex CLI、Qwen Code、Cursor 或 ByteDance TRAE 的 Hook 配置：

```bash
# 无状态策略守卫（默认禁止一切写操作与联网，崩溃/超时/畸形 JSON 自动 fail-closed）：
./safehook/safehook_v2 --mode wrap --sandbox --timeout-ms 4000 \
  --allow-ro /path/to/hooks -- /bin/bash /path/to/hooks/my-guard.sh

# 有状态守卫（仅授权单个状态目录 + 独立隔离的 Bash heredoc 临时目录）：
./safehook/safehook_v2 --mode wrap --sandbox --private-tmp --timeout-ms 4000 \
  --allow-ro /path/to/hooks --allow-rw "$HOME/.claude" \
  -- /usr/bin/python3 /path/to/hooks/stateful-guard.py

# 无状态类型化守卫（额外禁止读取当前目录 .env 敏感文件）：
./safehook/safehook_v2 --mode typed --sandbox --no-read-cwd --timeout-ms 4000 \
  --allow-ro /path/to/guard.py -- /usr/bin/python3 /path/to/guard.py
```

在 `.claude/settings.json` / `.qwen/settings.json` / `.codex/hooks.json` 中的配置示例：

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [
          {
            "type": "command",
            "command": "/usr/local/bin/safehook_v2 --mode wrap --sandbox --private-tmp --timeout-ms 4000 --allow-ro /path/to/hooks -- /bin/bash /path/to/hooks/my-guard.sh"
          }
        ]
      }
    ]
  }
}
```

### 3. 使用 `aeif_tracer` 独立观测守卫系统调用

注：`SafeHook v2` 与 `PreToolUse` 钩子均要求 `stdin` 为非空 JSON 对象。

```bash
printf '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}\n' \
  | ./aeif/aeif_tracer --trace-out /tmp/trace.json --timeout-ms 5000 \
    -- /bin/bash /path/to/hooks/my-guard.sh
```

### 4. 可选：100 万次 UBSan JSON 解析器 Fuzz 与延迟基准

```bash
gcc -O2 -fsanitize=undefined,address -fno-omit-frame-pointer -o /tmp/fuzz_json tests/fuzz_safehook_json.c
/tmp/fuzz_json

python3 tests/native_linux_bench_bundle.py \
  --safehook ./safehook/safehook_v2 \
  --tracer ./aeif/aeif_tracer
```

*（注：`manifests/*.json` 为供 `aeif/oracle.py` 读取的评估清单；C 封装器的 `--manifest <file>` 参数读取按行书写的 `ro:<path>`、`rw:<path>`、`net:allow` 指令。如需静态链接二进制，可执行 `make CC=musl-gcc CFLAGS="-O2 -static"`。）*

---

## 安全模型与能力边界

- **清单合规 ≠ 策略正确：** AEIF 判定守卫是否遵守评估者声明的权限清单 `M_ref`，不判断守卫自身业务规则是否存在策略漏判。
- **内核强制执行的清单片段：** `SafeHook v2` 在内核层强制执行规范化的 `ro:`/`rw:` 路径授权、二元 `net:allow` 开关、继承 FD 清理与 `seccomp-bpf` IPC/信号/元数据阻断；域名级网络白名单与 `deny_paths` 覆盖暂不在内核封装层实现（`aeif/oracle.py` 在判定层独立执行 `deny_paths` 优先规则）。
- **静默吞错（Class V-b/V-c）：** 外部封装器无法区分脚本有意放行（`exit 0`）与捕获解析异常后静默返回 `exit 0`；此类脚本需改用 fail-closed 源码模式或 `--mode typed`。
- **读侧机密性：** 默认 `--sandbox` 授予当前工作目录只读权限以便加载本地脚本；对无状态 `--mode typed` 守卫可传入 `--no-read-cwd` 阻断 `cwd/.env` 读取。

---

## 负责任漏洞披露

遵循 **ISO/IEC 29147:2018** 规范，本公开仓库不包含第三方 Hook 原始语料或武器化利用载荷，`tests/` 仅包含自包含合成用例。如发现 `aeif_tracer` 或 `SafeHook v2` 自身安全问题，请参阅 [SECURITY.md](SECURITY.md)。

---

## 引用方式

如在研究或工程中使用了 AEIF、`aeif_tracer` 或 `SafeHook v2`，欢迎引用：

```bibtex
@misc{xiao2026guard,
  title         = {Who Guards the Guard? Measuring and Enforcing Execution Integrity of AI Coding-Agent Security Controls},
  author        = {Xinhua Xiao},
  year          = {2026},
  eprint        = {2612.22175},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR},
  url           = {https://arxiv.org/abs/2612.22175}
}

@misc{xiao2026gate,
  title         = {When the Gate Fails: Failure Semantics and the Limits of Pre-Tool Mediation in AI Agents},
  author        = {Xinhua Xiao},
  year          = {2026},
  eprint        = {2612.16477},
  archivePrefix = {arXiv},
  primaryClass  = {cs.AI},
  url           = {https://arxiv.org/abs/2612.16477}
}
```
