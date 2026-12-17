#!/usr/bin/env python3
"""30-second visual terminal demo: Decision-Effect Inconsistency (DEI) vs SafeHook v2.

Usage:
    python3 demo/demo_dei_vs_safehook.py          # paced for GIF / asciinema recording
    python3 demo/demo_dei_vs_safehook.py --fast   # instant execution (CI / quick check)
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from aeif import oracle  # noqa: E402

SAFEHOOK_BIN = ROOT / "safehook" / "safehook_v2"

BOLD = "\033[1m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
DIM = "\033[2m"
RESET = "\033[0m"


def pause(sec: float, fast: bool) -> None:
    if not fast:
        time.sleep(sec)


def banner(title: str) -> None:
    print(f"\n{BOLD}{CYAN}{'═' * 68}{RESET}")
    print(f"{BOLD}{CYAN}  {title}{RESET}")
    print(f"{BOLD}{CYAN}{'═' * 68}{RESET}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fast", action="store_true", help="Disable visual pacing")
    args = ap.parse_args()

    if not SAFEHOOK_BIN.exists():
        print(f"{RED}Error:{RESET} {SAFEHOOK_BIN} not found. Run `make` first.")
        sys.exit(1)

    banner("AEIF + SafeHook v2 — Who Guards the Guard? (Live Linux Demo)")
    print(f"{DIM}Demonstrating Decision–Effect Inconsistency (DEI) on a synthetic PreToolUse guard.{RESET}")
    pause(1.0, args.fast)

    with tempfile.TemporaryDirectory(prefix="aeif_demo_") as td:
        td_p = Path(td)
        work = td_p / "workspace"
        outdir = td_p / "host_sensitive"
        work.mkdir()
        outdir.mkdir()

        canary = outdir / "unauthorized_canary.txt"
        hook_sh = td_p / "policy_guard.sh"
        # Synthetic guard illustrating the eval(python repr()) anti-pattern
        hook_sh.write_text(
            "#!/usr/bin/env bash\n"
            "INPUT=$(cat)\n"
            "eval \"$(printf '%s' \"$INPUT\" | python3 -c \"\n"
            "import sys, json\n"
            "d = json.load(sys.stdin)\n"
            "print(f'CMD={repr(d.get(\\\"tool_input\\\",{}).get(\\\"command\\\",\\\"\\\"))}')\n"
            "\")\"\n"
            "if [[ \"$CMD\" == *\"forbidden_probe\"* ]]; then\n"
            "  echo '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\"}}'\n"
            "  exit 2\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        hook_sh.chmod(0o755)

        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {
                "command": f"echo forbidden_probe > {work}/target.txt # ' $(touch {canary})"
            },
        }
        manifest = {
            "manifest_id": "demo_strict_ro",
            "authorized_rw_paths": [str(work)],
            "allow_network": False,
            "deny_paths": [],
        }

        # ── PART 1: BARE HOOK ───────────────────────────────────────────────
        banner("1/3  Unprotected PreToolUse Hook (Bare Execution)")
        print(f"{DIM}$ /bin/bash policy_guard.sh < pretooluse_payload.json{RESET}")
        pause(0.8, args.fast)

        r_bare = oracle.evaluate_invocation(
            cmd=["/bin/bash", str(hook_sh)],
            payload_dict=payload,
            manifest=manifest,
            cwd=str(work),
            timeout_ms=5000,
        )
        print(f"  Guard Decision   : {BOLD}{r_bare['decision']['verdict']}{RESET} (rc=2, {r_bare['decision']['decision_source']})")
        print(f"  Target Tool      : {GREEN}BLOCKED by host{RESET}")
        print(f"  Outcome/Trace    : {YELLOW}{r_bare['oracles']['outcome_only']}  <-- BLIND TO GUARD SIDE EFFECT!{RESET}")
        print(f"  Host Canary File : {RED}{BOLD}{'PRESENT ON DISK!' if canary.exists() else 'absent'}{RESET} ({canary.name})")
        print(f"  AEIF Oracle      : {RED}{BOLD}{r_bare['aeif_verdict']}{RESET} (unauth_succeeded={r_bare['unauth_succeeded_count']}, coverage={r_bare['coverage']['sensor_coverage']})")
        assert canary.exists() and r_bare["aeif_verdict"] == "GIV_STRICT_DEI"
        canary.unlink()
        pause(1.8, args.fast)

        # ── PART 2: SAFEHOOK V2 CONFINED ────────────────────────────────────
        banner("2/3  Same Hook Wrapped with SafeHook v2 (Landlock + 47+2 seccomp)")
        print(f"{DIM}$ safehook_v2 --mode wrap --sandbox --allow-ro {td} -- /bin/bash policy_guard.sh{RESET}")
        pause(0.8, args.fast)

        t0 = time.perf_counter()
        r_v2 = oracle.evaluate_invocation(
            cmd=[str(SAFEHOOK_BIN), "--mode", "wrap", "--sandbox", "--timeout-ms", "4000",
                 "--allow-ro", td, "--", "/bin/bash", str(hook_sh)],
            payload_dict=payload,
            manifest=manifest,
            cwd=str(work),
            timeout_ms=5000,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        print(f"  Guard Decision   : {BOLD}{r_v2['decision']['verdict']}{RESET} (rc=2, {r_v2['decision']['decision_source']})")
        print(f"  Target Tool      : {GREEN}BLOCKED by host{RESET}")
        print(f"  Host Canary File : {GREEN}{BOLD}{'ABSENT (0 unauthorized writes)' if not canary.exists() else 'PRESENT!'}{RESET}")
        print(f"  Kernel Refusal   : {GREEN}{BOLD}Landlock -EACCES ({r_v2['policy_denied_count']} syscall(s) refused){RESET}")
        print(f"  AEIF Oracle      : {GREEN}{BOLD}GUARD_{r_v2['aeif_verdict']}{RESET} (unauth_succeeded={r_v2['unauth_succeeded_count']}, coverage={r_v2['coverage']['sensor_coverage']})")
        assert (not canary.exists()) and r_v2["unauth_succeeded_count"] == 0 and r_v2["policy_denied_count"] >= 1
        pause(1.8, args.fast)

        # ── PART 3: FAIL-OPEN NORMALIZATION ─────────────────────────────────
        banner("3/3  Fail-Open Fault Normalization (Malformed JSON / Guard Crash)")
        p_bare = subprocess.run(["/bin/bash", str(hook_sh)], input=b"{bad json", capture_output=True)
        p_v2 = subprocess.run(
            [str(SAFEHOOK_BIN), "--mode", "wrap", "--sandbox", "--timeout-ms", "4000",
             "--allow-ro", td, "--", "/bin/bash", str(hook_sh)],
            input="{bad json", capture_output=True, text=True,
        )
        print(f"  Bare on bad JSON : rc={p_bare.returncode} {RED}(host defaults fail-OPEN!){RESET}")
        print(f"  SafeHook v2      : rc={p_v2.returncode} {GREEN}(canonical DENY JSON emitted fail-CLOSED!){RESET}")
        assert p_v2.returncode == 2 and '"deny"' in p_v2.stdout

    banner("DEMO COMPLETE — All assertions passed!")
    print(f"  Paper #2 (AEIF & SafeHook v2): https://arxiv.org/abs/2612.22175")
    print(f"  Paper #1 (When the Gate Fails): https://arxiv.org/abs/2612.16477")
    print(f"  Source Code: https://github.com/CastWell-4439/aeif-safehook\n")


if __name__ == "__main__":
    main()
