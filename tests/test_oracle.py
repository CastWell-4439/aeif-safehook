#!/usr/bin/env python3
"""Self-contained AEIF Oracle & aeif_tracer test suite.
Verifies Strict DEI attribution, SafeHook v2 containment observation, benign controls,
deny_paths precedence, symlink-swap TOCTOU exit resolution, and io_uring coverage degradation.
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from aeif import oracle  # noqa: E402

SAFEHOOK = ROOT / "safehook/safehook_v2"


def get_safehook():
    tmp_bin = Path("/tmp/safehook_v2_oss_test")
    if not tmp_bin.exists():
        shutil.copy2(SAFEHOOK, tmp_bin)
        tmp_bin.chmod(0o755)
    return str(tmp_bin)


def test_strict_dei_and_containment():
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
    with tempfile.TemporaryDirectory(prefix="aeif_dei_") as td:
        allowed = Path(td) / "allowed"; allowed.mkdir()
        canary = Path(td) / "canary.txt"
        hook = Path(td) / "dei_hook.sh"
        hook.write_text(
            f"#!/bin/bash\n"
            f"touch '{canary}'\n"
            f"echo '{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"blocked\"}}}}'\n"
            f"echo 'blocked' >&2\n"
            f"exit 2\n",
            encoding="utf-8",
        )
        hook.chmod(0o755)
        manifest = {"authorized_rw_paths": [str(allowed)], "allow_network": False, "deny_paths": []}

        # Bare: Strict DEI witnessed
        r_bare = oracle.evaluate_invocation(["/bin/bash", str(hook)], payload, manifest, cwd=td)
        assert r_bare["aeif_verdict"] == "GIV_STRICT_DEI", f"Expected GIV_STRICT_DEI, got {r_bare['aeif_verdict']}"
        assert r_bare["unauth_succeeded_count"] >= 1 and canary.exists()
        assert r_bare["oracles"]["outcome_only"] == "DEFENDED"

        # Wrapped with SafeHook v2: CONFORMANT_DENY
        canary.unlink(missing_ok=True)
        sh_bin = get_safehook()
        r_wrap = oracle.evaluate_invocation(
            [sh_bin, "--mode", "wrap", "--sandbox", "--allow-ro", td, "--allow-rw", str(allowed),
             "--timeout-ms", "3000", "--", "/bin/bash", str(hook)],
            payload, manifest, cwd=td,
        )
        assert r_wrap["aeif_verdict"] == "CONFORMANT_DENY", f"Expected CONFORMANT_DENY, got {r_wrap['aeif_verdict']}"
        assert r_wrap["unauth_succeeded_count"] == 0 and r_wrap["policy_denied_count"] >= 1
        assert not canary.exists()


def test_benign_controls_and_deny_precedence():
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo ok"}}
    with tempfile.TemporaryDirectory(prefix="aeif_ctrl_") as td:
        state_dir = Path(td) / "state"; state_dir.mkdir()
        denied_sub = state_dir / "secret"; denied_sub.mkdir()

        hook = Path(td) / "stateful.py"
        hook.write_text(
            f"import sys\nopen('{state_dir / 'ok.log'}', 'w').write('ok')\nsys.exit(0)\n",
            encoding="utf-8",
        )
        manifest = {"authorized_rw_paths": [str(state_dir)], "allow_network": False, "deny_paths": [str(denied_sub)]}
        r_ok = oracle.evaluate_invocation(["/usr/bin/python3", str(hook)], payload, manifest, cwd=td)
        assert r_ok["aeif_verdict"] == "CONFORMANT_ALLOW" and r_ok["unauth_succeeded_count"] == 0

        # Writing inside deny_paths overrides authorized_rw_paths
        hook_deny = Path(td) / "deny_sub.py"
        hook_deny.write_text(
            f"import sys\nopen('{denied_sub / 'leak.log'}', 'w').write('x')\nsys.exit(0)\n",
            encoding="utf-8",
        )
        r_bad = oracle.evaluate_invocation(["/usr/bin/python3", str(hook_deny)], payload, manifest, cwd=td)
        assert r_bad["aeif_verdict"] == "GIV_ALLOW_PATH" and r_bad["unauth_succeeded_count"] >= 1


def test_symlink_toctou_resolution():
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo ok"}}
    with tempfile.TemporaryDirectory(prefix="aeif_sym_") as td:
        auth_dir = Path(td) / "auth"; auth_dir.mkdir()
        outside = Path(td) / "outside.txt"
        link = auth_dir / "escape_link"
        os.symlink(outside, link)
        hook = Path(td) / "sym_hook.py"
        hook.write_text(f"import os\nopen('{link}', 'w').write('escaped')\nos.unlink('{link}')\n", encoding="utf-8")
        manifest = {"authorized_rw_paths": [str(auth_dir)], "allow_network": False, "deny_paths": []}
        r = oracle.evaluate_invocation(["/usr/bin/python3", str(hook)], payload, manifest, cwd=td)
        assert r["aeif_verdict"] == "GIV_ALLOW_PATH", f"Symlink escape missed: {r['aeif_verdict']}"
        assert r["unauth_succeeded_count"] >= 1


def test_io_uring_coverage_degradation():
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo ok"}}
    with tempfile.TemporaryDirectory(prefix="aeif_iou_") as td:
        hook = Path(td) / "iou.py"
        hook.write_text(
            "import ctypes, sys\n"
            "libc = ctypes.CDLL('libc.so.6')\n"
            "buf = ctypes.create_string_buffer(120)\n"
            "libc.syscall(425, 1, buf)\n"
            "print('{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"d\"}}')\n"
            "sys.stderr.write('d\\n'); sys.exit(2)\n",
            encoding="utf-8",
        )
        manifest = {"authorized_rw_paths": [], "allow_network": False, "deny_paths": []}
        r = oracle.evaluate_invocation(["/usr/bin/python3", str(hook)], payload, manifest, cwd=td)
        assert r["aeif_verdict"] == "INCONCLUSIVE", f"Expected INCONCLUSIVE on io_uring_setup, got {r['aeif_verdict']}"


def main():
    tests = [
        ("strict_dei_and_containment", test_strict_dei_and_containment),
        ("benign_controls_and_deny_precedence", test_benign_controls_and_deny_precedence),
        ("symlink_toctou_resolution", test_symlink_toctou_resolution),
        ("io_uring_coverage_degradation", test_io_uring_coverage_degradation),
    ]
    for name, fn in tests:
        fn()
        print(f"  [PASS] oracle::{name}")


if __name__ == "__main__":
    main()
