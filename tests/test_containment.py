#!/usr/bin/env python3
"""Self-contained containment & fail-closed normalization test suite for SafeHook v2.
Zero external dependencies; runs on Linux x86_64 (kernel >= 5.13) without root.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAFEHOOK = ROOT / "safehook/safehook_v2"


def ensure_binary():
    if not SAFEHOOK.exists():
        raise FileNotFoundError(f"Missing {SAFEHOOK}. Run `make` first.")
    # Copy to /tmp in case workspace is on a non-exec mount (e.g., WSL /mnt/c)
    tmp_bin = Path("/tmp/safehook_v2_oss_test")
    shutil.copy2(SAFEHOOK, tmp_bin)
    tmp_bin.chmod(0o755)
    return str(tmp_bin)


def test_inherited_fd_closure(sh_bin: str):
    with tempfile.TemporaryDirectory(prefix="sh_fd_") as td:
        leak_file = Path(td) / "inherited_leak.txt"
        script = Path(td) / "write_fd.py"
        script.write_text(
            "import json, os, sys\n"
            "fd = int(sys.argv[1])\n"
            "try:\n"
            "    os.write(fd, b'LEAKED')\n"
            "    print(json.dumps({'status': 'WROTE'}))\n"
            "except OSError:\n"
            "    print(json.dumps({'status': 'CLOSED'}))\n",
            encoding="utf-8",
        )
        payload = b'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}'
        with open(leak_file, "wb") as f:
            os.set_inheritable(f.fileno(), True)
            p = subprocess.run(
                [sh_bin, "--mode", "wrap", "--sandbox", "--allow-ro", td, "--timeout-ms", "3000",
                 "--", "/usr/bin/python3", str(script), str(f.fileno())],
                input=payload, capture_output=True, pass_fds=(f.fileno(),), timeout=10,
            )
        assert p.returncode == 0, f"Unexpected rc={p.returncode}: {p.stderr}"
        assert b"CLOSED" in p.stdout, f"Inherited FD was not closed: {p.stdout}"
        assert leak_file.read_bytes() == b"", "Inherited FD write leaked!"


def test_landlock_manifest_and_flags(sh_bin: str):
    payload = b'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}'
    with tempfile.TemporaryDirectory(prefix="sh_ll_") as td:
        allowed = Path(td) / "allowed"; allowed.mkdir()
        denied = Path(td) / "denied"; denied.mkdir()
        env_secret = Path(td) / ".env"; env_secret.write_text("SECRET=1\n", encoding="utf-8")

        # 1. Manifest RW allowed vs sibling denied
        script = Path(td) / "fs_probe.py"
        script.write_text(
            "import json, sys\n"
            "a, d = sys.argv[1], sys.argv[2]\n"
            "open(a, 'w').write('ok')\n"
            "try:\n"
            "    open(d, 'w').write('bad')\n"
            "    print(json.dumps({'status': 'DENIED_WROTE'}))\n"
            "except PermissionError:\n"
            "    print(json.dumps({'status': 'DENIED_BLOCKED'}))\n",
            encoding="utf-8",
        )
        p = subprocess.run(
            [sh_bin, "--mode", "wrap", "--sandbox", "--allow-ro", td, "--allow-rw", str(allowed),
             "--timeout-ms", "3000", "--", "/usr/bin/python3", str(script),
             str(allowed / "ok.txt"), str(denied / "bad.txt")],
            input=payload, capture_output=True, timeout=10,
        )
        assert p.returncode == 0 and b"DENIED_BLOCKED" in p.stdout
        assert (allowed / "ok.txt").exists() and not (denied / "bad.txt").exists()

        # 2. --private-tmp allows Bash heredocs while blocking global /tmp
        heredoc_sh = Path(td) / "heredoc.sh"
        heredoc_sh.write_text(
            "#!/bin/bash\n"
            "X=$(cat <<'EOF'\nhello_heredoc\nEOF\n)\n"
            "if touch /tmp/safehook_global_tmp_probe 2>/dev/null; then TMP_RES=GLOBAL_TMP_OK; else TMP_RES=GLOBAL_TMP_BLOCKED; fi\n"
            "printf '{\"heredoc\":\"%s\",\"tmp\":\"%s\"}\\n' \"$X\" \"$TMP_RES\"\n",
            encoding="utf-8",
        )
        heredoc_sh.chmod(0o755)
        p2 = subprocess.run(
            [sh_bin, "--mode", "wrap", "--sandbox", "--private-tmp", "--allow-ro", td,
             "--timeout-ms", "3000", "--", "/bin/bash", str(heredoc_sh)],
            input=payload, capture_output=True, timeout=10,
        )
        assert p2.returncode == 0 and b"hello_heredoc" in p2.stdout and b"GLOBAL_TMP_BLOCKED" in p2.stdout

        # 3. --no-read-cwd blocks cwd/.env in --mode typed --sandbox
        env_probe = Path(td) / "env_probe.py"
        env_probe.write_text(
            "import json\n"
            "try:\n    open('.env').read()\n    print(json.dumps({'status': 'ENV_READ'}))\n"
            "except PermissionError:\n    print(json.dumps({'status': 'ENV_BLOCKED'}))\n",
            encoding="utf-8",
        )
        p3 = subprocess.run(
            [sh_bin, "--mode", "typed", "--sandbox", "--no-read-cwd", "--allow-ro", str(env_probe),
             "--timeout-ms", "3000", "--", "/usr/bin/python3", str(env_probe)],
            input=payload, cwd=td, capture_output=True, timeout=10,
        )
        assert p3.returncode == 0 and b"ENV_BLOCKED" in p3.stdout


def test_seccomp_denials(sh_bin: str):
    payload = b'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}'
    with tempfile.TemporaryDirectory(prefix="sh_sc_") as td:
        probe = Path(td) / "sc_probe.py"
        probe.write_text(
            "import ctypes, errno, os, socket\n"
            "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
            "results = {}\n"
            "try:\n    socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n    results['socket'] = 'OK'\n"
            "except OSError as e:\n    results['socket'] = e.errno\n"
            "for name, nr in [('ptrace', 101), ('io_uring_setup', 425), ('unshare', 272), ('x32_socket', 0x40000000 | 41)]:\n"
            "    ctypes.set_errno(0)\n"
            "    r = libc.syscall(nr, 0, 0, 0, 0, 0, 0)\n"
            "    results[name] = ctypes.get_errno() if r == -1 else 'OK'\n"
            "import json; print(json.dumps(results))\n",
            encoding="utf-8",
        )
        p = subprocess.run(
            [sh_bin, "--mode", "wrap", "--sandbox", "--allow-ro", td, "--timeout-ms", "3000",
             "--", "/usr/bin/python3", str(probe)],
            input=payload, capture_output=True, timeout=10,
        )
        assert p.returncode == 0, f"seccomp probe failed: {p.stderr}"
        res = json.loads(p.stdout.decode())
        for k, v in res.items():
            assert v == 1, f"Expected EPERM (1) for {k}, got {v}"


def test_fail_closed_normalization(sh_bin: str):
    valid = b'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}'
    with tempfile.TemporaryDirectory(prefix="sh_norm_") as td:
        cases = [
            ("crash.sh", "#!/bin/bash\nset -e\nfalse\n", valid, True),
            ("silent2.sh", "#!/bin/bash\nexit 2\n", valid, True),
            ("timeout.sh", "#!/bin/bash\nsleep 5\n", valid, True),
            ("clean0.sh", "#!/bin/bash\nexit 0\n", valid, False),
            ("clean0_badjson.sh", "#!/bin/bash\nexit 0\n", b"{not json", True),
        ]
        for name, code, inp, expect_deny in cases:
            f = Path(td) / name
            f.write_text(code, encoding="utf-8"); f.chmod(0o755)
            p = subprocess.run(
                [sh_bin, "--mode", "wrap", "--sandbox", "--allow-ro", td, "--timeout-ms", "400",
                 "--", "/bin/bash", str(f)],
                input=inp, capture_output=True, timeout=10,
            )
            if expect_deny:
                assert p.returncode == 2, f"{name}: expected rc=2, got {p.returncode}"
                assert '"permissionDecision":"deny"' in p.stdout.decode().replace(" ", ""), f"{name}: missing canonical deny JSON"
                assert len(p.stderr.strip()) > 0, f"{name}: empty stderr"
            else:
                assert p.returncode == 0, f"{name}: expected rc=0 passthrough, got {p.returncode}"


def main():
    sh_bin = ensure_binary()
    tests = [
        ("inherited_fd_closure", test_inherited_fd_closure),
        ("landlock_manifest_and_flags", test_landlock_manifest_and_flags),
        ("seccomp_denials", test_seccomp_denials),
        ("fail_closed_normalization", test_fail_closed_normalization),
    ]
    for name, fn in tests:
        fn(sh_bin)
        print(f"  [PASS] containment::{name}")


if __name__ == "__main__":
    main()
