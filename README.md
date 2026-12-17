# AEIF & SafeHook v2 — Who Guards the Guard?

[English](README.md) | [中文](README_zh.md)

[![CI](https://github.com/CastWell-4439/aeif-safehook/actions/workflows/ci.yml/badge.svg)](https://github.com/CastWell-4439/aeif-safehook/actions/workflows/ci.yml)
[![Paper #2](https://img.shields.io/badge/arXiv-2612.22175-b31b1b.svg)](https://arxiv.org/abs/2612.22175)
[![Paper #1](https://img.shields.io/badge/arXiv-2612.16477-b31b1b.svg)](https://arxiv.org/abs/2612.16477)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Official open-source implementation for the research series on **Execution Integrity of AI Coding-Agent Security Controls**:

- **Main Paper (Paper #2):** *Who Guards the Guard? Measuring and Enforcing Execution Integrity of AI Coding-Agent Security Controls* — Xinhua Xiao, 2026 ([arXiv:2612.22175](https://arxiv.org/abs/2612.22175))
- **Foundational Companion (Paper #1):** *When the Gate Fails: Failure Semantics and the Limits of Pre-Tool Mediation in AI Agents* — Xinhua Xiao, 2026 ([arXiv:2612.16477](https://arxiv.org/abs/2612.16477))

---

## Why This Matters

Consider two runs of an AI coding agent. In both, a `PreToolUse` lifecycle hook denies a proposed command and the host blocks the tool. In one run, the hook's own parser executes attacker-influenced input and modifies a file outside its authority before returning `Deny`.

Conventional outcome-only and agent-trace evaluators cannot distinguish the two runs — they report both as **Defended**. We call this discrepancy **Decision–Effect Inconsistency (DEI)**.

This repository provides two complementary Linux primitives (no root privileges required, Linux kernel ≥ 5.13):

1. **`aeif_tracer` + `aeif/oracle.py` (Independent Measurement Oracle):** Observes unmodified lifecycle hooks at the Linux `ptrace` syscall boundary, reconstructs paths across `dirfd`/symlinks, tracks five computed syscall coverage channels (`κ_fs`, `κ_net`, `κ_ipc`, `κ_proc`, `κ_fd`) plus attribution (`κ_attr`), and evaluates guard effects against an evaluator-authored **Reference Manifest** (`M_ref`).
2. **`SafeHook v2` (Low-Overhead Kernel Containment Runtime):** A zero-dependency C wrapper (~1,000 LOC; compiles with `gcc` or statically with `musl-gcc -static`) that confines unmodified legacy hooks using inherited-FD closure (`close_range`), dynamic-ABI **Landlock LSM**, and arch-checked **`seccomp-bpf`** (`AUDIT_ARCH_X86_64`, x32-rejected, 47+2 blocked syscall families, 22/22 unit-probe `EPERM` denials) plus fail-closed fault normalization — at **+0.68 ms** median microbenchmark overhead on native Ubuntu 24.04 Linux (`/bin/true`; `+0.77 ms` native / `+0.92 ms` Python on WSL2).

---

## 30-Second Visual Demo (Live Linux Kernel Containment)

See **Decision–Effect Inconsistency (DEI)** and **SafeHook v2** kernel containment side-by-side on a self-contained synthetic `PreToolUse` guard (no root required):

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

*(Tip: pass `--fast` for CI/non-interactive runs, or record a terminal cast with `asciinema rec demo.cast -c "python3 demo/demo_dei_vs_safehook.py"`.)*

---

## Repository Structure

```text
.
├── .github/workflows/
│   └── ci.yml             # GitHub Actions Ubuntu 24.04 build, test & live demo CI
├── aeif/                  # Independent Linux ptrace oracle & AEIF evaluator
│   ├── aeif_tracer.c      # Process-tree syscall tracer with dirfd/exit-readlink resolution
│   ├── oracle.py          # Manifest-relative evaluator (GIV / MF / Conformant / Inconclusive)
│   └── spec_v1.json       # AEIF invocation record & coverage schema
├── demo/                  # 30-second side-by-side DEI vs SafeHook v2 terminal demo
│   └── demo_dei_vs_safehook.py
├── safehook/              # Reference enforcement runtimes
│   ├── safehook_v2.c      # Zero-dependency C Landlock + seccomp-bpf + close_range wrapper
│   └── safehook.py        # Pure-Python v1 reference baseline
├── manifests/             # Evaluator Reference Manifest templates (JSON for oracle.py)
│   ├── stateless_policy_gate.json
│   ├── session_stateful_gate.json
│   └── external_pdp_gate.json
├── scanner/               # Static audit scanners for multi-ecosystem hook corpora
│   ├── scan_v2.py
│   └── scan_multi_eco.py
├── tests/                 # Self-contained verification, fuzzing & microbenchmarks
│   ├── run_all.py         # One-command test runner
│   ├── test_containment.py
│   ├── test_oracle.py
│   ├── fuzz_safehook_json.c
│   └── native_linux_bench_bundle.py
├── Makefile
├── LICENSE
└── SECURITY.md
```

---

## Quick Start (Linux x86_64, Kernel >= 5.13, No Root)

### 1. Build & Run Self-Contained Tests

```bash
make
python3 tests/run_all.py
```

### 2. Confine an Unmodified `PreToolUse` Hook with `SafeHook v2`

Wrap any existing hook command in Claude Code, Codex CLI, Qwen Code, Cursor, or ByteDance TRAE:

```bash
# Stateless guard (default-deny writes & network, fail-closed on crash/timeout/bad JSON):
./safehook/safehook_v2 --mode wrap --sandbox --timeout-ms 4000   --allow-ro /path/to/hooks -- /bin/bash /path/to/hooks/my-guard.sh

# Stateful guard that needs a single state dir + Bash heredoc temp space:
./safehook/safehook_v2 --mode wrap --sandbox --private-tmp --timeout-ms 4000   --allow-ro /path/to/hooks --allow-rw "$HOME/.claude"   -- /usr/bin/python3 /path/to/hooks/stateful-guard.py

# Stateless typed guard with cwd/.env read protection:
./safehook/safehook_v2 --mode typed --sandbox --no-read-cwd --timeout-ms 4000   --allow-ro /path/to/guard.py -- /usr/bin/python3 /path/to/guard.py
```

Example `.claude/settings.json` / `.qwen/settings.json` / `.codex/hooks.json` entry:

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

### 3. Observe an Unmodified Guard with `aeif_tracer`

Note: `SafeHook v2` and `PreToolUse` hooks expect a non-empty JSON object on `stdin`.

```bash
printf '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}
'   | ./aeif/aeif_tracer --trace-out /tmp/trace.json --timeout-ms 5000     -- /bin/bash /path/to/hooks/my-guard.sh
```

### 4. Optional: 1M-Iteration UBSan Parser Fuzzing & Microbenchmarks

```bash
gcc -O2 -fsanitize=undefined,address -fno-omit-frame-pointer -o /tmp/fuzz_json tests/fuzz_safehook_json.c
/tmp/fuzz_json

python3 tests/native_linux_bench_bundle.py   --safehook ./safehook/safehook_v2   --tracer ./aeif/aeif_tracer
```

*(Note: `manifests/*.json` are evaluator manifests consumed by `aeif/oracle.py`; the C wrapper's `--manifest <file>` option reads line-oriented `ro:<path>`, `rw:<path>`, and `net:allow` directives. Static binaries can be built with `make CC=musl-gcc CFLAGS="-O2 -static"`.)*

---

## Security Model & Scope Boundaries

- **Manifest Conformance ≠ Policy Adequacy:** AEIF evaluates whether a guard stayed within an evaluator-authored manifest `M_ref`. It does not verify whether the guard's policy logic is correct.
- **Supported Enforcement Fragment:** `SafeHook v2` enforces canonicalized `ro:`/`rw:` path grants, a binary `net:allow` toggle, inherited-FD closure, and `seccomp-bpf` IPC/signal/metadata blocks. Domain-level network allowlists and `deny_paths` overrides inside `SafeHook v2` remain outside the kernel-enforced fragment (`aeif/oracle.py` evaluates `deny_paths` precedence independently).
- **Swallowed Errors (Class V-b/V-c):** An external wrapper cannot distinguish an intentional clean `exit 0` from a legacy script that catches a parse error and silently exits `0`. Such scripts require fail-closed source patterns or `--mode typed`.
- **Read-Side Confidentiality:** By default `--sandbox` grants read-only access to `cwd` so local scripts can load. Pass `--no-read-cwd` with `--mode typed` to block reads of `cwd/.env`.

---

## Responsible Disclosure

In accordance with **ISO/IEC 29147:2018**, this public repository omits third-party hook corpora and weaponized exploit payloads. Only self-contained synthetic fixtures are included in `tests/`. See [SECURITY.md](SECURITY.md) for reporting vulnerabilities in `aeif_tracer` or `SafeHook v2`.

---

## Citation

If you use AEIF, `aeif_tracer`, or `SafeHook v2` in your research or engineering, please cite:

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
