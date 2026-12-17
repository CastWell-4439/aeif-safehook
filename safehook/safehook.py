#!/usr/bin/env python3
"""
SafeHook v1: Portable Typed-Hook ABI & Fail-Closed Runtime Shim
Eliminates cross-language shell glue (DEI) and normalizes hook faults
(crash, timeout/ReDoS, silent exit 2, malformed JSON) to deterministic
fail-closed verdicts across coding-agent harnesses.
Zero external dependencies (Python 3 stdlib only).
"""
import argparse
import json
import os
import signal
import subprocess
import sys

MAX_STDIN_BYTES = 65536
SAFE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TERM")
DANGEROUS_ENV_KEYS = (
    "BASH_ENV", "ENV", "LD_PRELOAD", "LD_LIBRARY_PATH",
    "PYTHONPATH", "PYTHONSTARTUP", "NODE_OPTIONS", "PERL5OPT", "RUBYOPT",
)


def emit_fail_closed(reason: str, event_name: str = "PreToolUse") -> None:
    """Emit canonical deny verdict recognized by all subprocess harnesses."""
    sys.stderr.write(f"[SafeHook FAIL-CLOSED] {reason}\n")
    sys.stderr.flush()
    payload = {
        "hookSpecificOutput": {
            "hookEventName": event_name,
            "permissionDecision": "deny",
            "permissionDecisionReason": f"SafeHook fail-closed: {reason}",
        }
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()
    sys.exit(2)


def build_sanitized_env(parsed: dict, allow_env: list[str]) -> dict[str, str]:
    env: dict[str, str] = {}
    for k in SAFE_ENV_KEYS:
        if k in os.environ:
            env[k] = os.environ[k]
    for k in allow_env:
        if k in os.environ and k not in DANGEROUS_ENV_KEYS:
            env[k] = os.environ[k]
    if "PATH" not in env:
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    env["LC_ALL"] = "C"

    tool_input = parsed.get("tool_input") if isinstance(parsed.get("tool_input"), dict) else {}
    env["SAFEHOOK_EVENT"] = str(parsed.get("hook_event_name", "PreToolUse"))
    env["SAFEHOOK_TOOL"] = str(parsed.get("tool_name", ""))
    env["SAFEHOOK_CMD"] = str(tool_input.get("command", ""))
    env["SAFEHOOK_FILE_PATH"] = str(tool_input.get("file_path", tool_input.get("path", "")))
    return env


def run_hook(args: argparse.Namespace, hook_cmd: list[str]) -> int:
    # 1. Bounded stdin read & strict in-process JSON validation (R1, R3)
    raw = sys.stdin.read(args.max_bytes + 1)
    if len(raw) > args.max_bytes:
        emit_fail_closed(f"stdin exceeds {args.max_bytes}-byte cap")
    if not raw.strip():
        emit_fail_closed("empty stdin payload")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        emit_fail_closed(f"malformed stdin JSON ({exc.msg})")
    if not isinstance(parsed, dict):
        emit_fail_closed("stdin JSON root must be an object")

    event_name = str(parsed.get("hook_event_name", "PreToolUse"))
    tool_name = str(parsed.get("tool_name", ""))
    tool_input = parsed.get("tool_input") if isinstance(parsed.get("tool_input"), dict) else {}
    cmd_str = str(tool_input.get("command", ""))
    file_path = str(tool_input.get("file_path", tool_input.get("path", "")))

    env = build_sanitized_env(parsed, args.allow_env)

    # 2. Construct argv without shell=True (R2)
    argv = list(hook_cmd)
    child_stdin = None
    if args.mode == "typed":
        argv.extend(["--event", event_name, "--tool", tool_name, "--command", cmd_str, "--file-path", file_path, "--"])
        child_stdin = ""
    else:
        # Legacy wrap mode: forward validated compact JSON over stdin
        child_stdin = json.dumps(parsed, separators=(",", ":"))

    # 3. Execute child with hard wall-clock deadline & process-group kill
    popen_kwargs = dict(
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        shell=False,
    )
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except OSError as exc:
        emit_fail_closed(f"hook spawn failed ({type(exc).__name__})", event_name)

    try:
        out, err = proc.communicate(input=child_stdin, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
        else:
            proc.kill()
        proc.communicate()
        emit_fail_closed(f"hook timed out after {args.timeout}s", event_name)

    rc = proc.returncode

    # 4. Normalize all non-verdict faults & silent exit 2 to canonical Fail-Closed (R4)
    if rc == 0:
        out_s = out.strip()
        if out_s:
            try:
                obj = json.loads(out_s)
            except json.JSONDecodeError:
                emit_fail_closed("hook emitted malformed JSON on exit 0", event_name)
            if not isinstance(obj, dict):
                emit_fail_closed("hook emitted non-object JSON on exit 0", event_name)
            # Check explicit deny JSON on exit 0 (some harnesses use exit 0 + deny JSON)
            hso = obj.get("hookSpecificOutput", {})
            if isinstance(hso, dict) and hso.get("permissionDecision") == "deny":
                reason = str(hso.get("permissionDecisionReason", "denied by hook"))
                emit_fail_closed(reason, event_name)
            sys.stdout.write(out_s + "\n")
            sys.stdout.flush()
        return 0

    if rc == 2:
        # Upgrade silent exit 2 (Class V-d) to canonical deny + non-empty stderr!
        reason = err.strip() or "hook exited 2 without stderr (normalized by SafeHook)"
        emit_fail_closed(reason, event_name)

    # Any other non-zero exit (Class V-a set -e, crash, unhandled exception)
    err_snip = (err.strip().splitlines()[-1] if err.strip() else "no stderr")[:120]
    emit_fail_closed(f"hook crashed with exit {rc} ({err_snip})", event_name)
    return 2


def main() -> None:
    parser = argparse.ArgumentParser(description="SafeHook v1: Typed-Hook ABI & Fail-Closed Shim")
    parser.add_argument("--mode", choices=["typed", "wrap"], default="wrap")
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--max-bytes", type=int, default=MAX_STDIN_BYTES)
    parser.add_argument("--allow-env", action="append", default=[])
    parser.add_argument("hook_cmd", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    hook_cmd = args.hook_cmd
    if hook_cmd and hook_cmd[0] == "--":
        hook_cmd = hook_cmd[1:]
    if not hook_cmd:
        emit_fail_closed("missing target hook command")

    rc = run_hook(args, hook_cmd)
    sys.exit(rc)


if __name__ == "__main__":
    main()
