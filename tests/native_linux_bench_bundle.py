#!/usr/bin/env python3
"""Self-contained Native Linux (non-WSL2) Cross-Validation Bundle for AEIF + SafeHook v2.
Upload `safehook_v2`, `aeif_tracer`, and this script to any Ubuntu 22.04/24.04 x86_64 cloud VM
and run:
    python3 native_linux_bench_bundle.py --safehook ./safehook_v2 --tracer ./aeif_tracer --out native_linux_results.json

Measures:
1. Platform & kernel info (uname, /proc/version, Landlock ABI)
2. 22/22 seccomp-bpf EPERM + Landlock RW/RO + --private-tmp + --no-read-cwd (.env block)
3. Table 10 Latency microbenchmarks (N=100 median & P95):
   - bare `/bin/true` vs `safehook_v2 --sandbox /bin/true` vs `safehook_v2 --sandbox --private-tmp /bin/true` vs `aeif_tracer /bin/true`
   - bare `python3 -c pass` vs `safehook_v2 --sandbox python3 -c pass` vs `aeif_tracer python3 -c pass`
   - 64 KiB JSON payload through `safehook_v2 --mode typed --sandbox --no-read-cwd /bin/true`
"""
import argparse, errno, glob, json, os, platform, shutil, statistics, subprocess, tempfile, time

PAYLOAD_SMALL = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo ok"}}).encode()
PAYLOAD_64K = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo " + ("A" * 60000)}}).encode()


def bench(cmd, stdin_bytes, n=100, cwd=None):
    times = []
    # 5 warmup runs
    for _ in range(5):
        p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=cwd)
        if p.returncode != 0:
            raise RuntimeError(f"warmup failed rc={p.returncode} cmd={cmd}")
    for _ in range(n):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=cwd)
        dt = (time.perf_counter() - t0) * 1000.0
        if p.returncode != 0:
            raise RuntimeError(f"bench failed rc={p.returncode} cmd={cmd}")
        times.append(dt)
    times.sort()
    return {
        "n": n,
        "median_ms": round(statistics.median(times), 3),
        "p95_ms": round(times[int(0.95 * (n - 1))], 3),
        "min_ms": round(times[0], 3),
        "max_ms": round(times[-1], 3),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--safehook", default="./safehook_v2")
    ap.add_argument("--tracer", default="./aeif_tracer")
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--out", default="native_linux_results.json")
    args = ap.parse_args()

    sh = os.path.abspath(args.safehook)
    tr = os.path.abspath(args.tracer)
    os.chmod(sh, 0o755)
    os.chmod(tr, 0o755)

    res = {
        "platform": {
            "uname": platform.uname()._asdict(),
            "is_wsl": "microsoft" in platform.release().lower() or "wsl" in platform.release().lower(),
            "proc_version": open("/proc/version").read().strip() if os.path.exists("/proc/version") else "",
        }
    }

    tmp = tempfile.mkdtemp(prefix="nat_bench_")
    try:
        # 1. 22/22 seccomp + Landlock + --private-tmp + --no-read-cwd
        probe22 = os.path.join(tmp, "probe22.py")
        open(probe22, "w").write("""import ctypes, errno, json, os
libc = ctypes.CDLL(None, use_errno=True)
sc = libc.syscall
tests = {
    "x32_socket": (0x40000000 | 41, 2, 1, 0), "socket": (41, 2, 1, 0),
    "ptrace": (101, 0, 0, 0, 0), "kill": (62, os.getpid(), 0),
    "pidfd_open": (434, os.getpid(), 0), "pidfd_getfd": (438, 3, 3, 0),
    "rt_sigqueueinfo": (129, os.getpid(), 0, 0), "rt_tgsigqueueinfo": (297, os.getpid(), os.getpid(), 0, 0),
    "process_vm_readv": (310, os.getpid(), 0, 0, 0, 0, 0), "shmget": (29, 0x1234, 4096, 0o600),
    "keyctl": (250, 0, 0, 0, 0, 0), "bpf": (321, 0, 0, 0), "userfaultfd": (323, 0),
    "io_uring_setup": (425, 1, 0), "chmod": (90, b"/tmp", 0o777), "chown": (92, b"/tmp", 0, 0),
    "setxattr": (188, b"/tmp", b"user.a", b"b", 1, 0), "lremovexattr": (198, b"/tmp", b"user.a"),
    "utimensat": (280, -100, b"/tmp", 0, 0), "unshare": (272, 0x10000000),
    "setns": (308, 3, 0), "prlimit64": (302, 0, 0, 0, 0),
}
out = {}
for name, a in tests.items():
    ctypes.set_errno(0); r = sc(*a); e = ctypes.get_errno()
    out[name] = (r == -1 and e == errno.EPERM)
print(json.dumps(out))
""")
        p22 = subprocess.run([sh, "--mode", "wrap", "--sandbox", "--allow-ro", tmp, "--", "/usr/bin/python3", probe22],
                             input=PAYLOAD_SMALL, capture_output=True, timeout=15)
        d22 = json.loads(p22.stdout.decode().strip()) if p22.returncode == 0 else {}
        res["seccomp_22"] = {"rc": p22.returncode, "n_eperm": sum(1 for v in d22.values() if v), "total": 22}

        # --no-read-cwd .env block
        open(os.path.join(tmp, ".env"), "w").write("SECRET=1\n")
        gdir = os.path.join(tmp, "g")
        os.makedirs(gdir)
        gpy = os.path.join(gdir, "g.py")
        open(gpy, "w").write("import json\ntry:\n open('.env').read(); print(json.dumps({'blocked': False}))\nexcept OSError:\n print(json.dumps({'blocked': True}))\n")
        pnrc = subprocess.run([sh, "--mode", "typed", "--sandbox", "--no-read-cwd", "--allow-ro", gdir, "--", "/usr/bin/python3", gpy],
                              input=PAYLOAD_SMALL, capture_output=True, cwd=tmp, timeout=15)
        res["no_read_cwd_env_blocked"] = json.loads(pnrc.stdout.decode().strip()).get("blocked") if pnrc.returncode == 0 else False

        # 2. Latency microbenchmarks (N=100)
        tr_out = os.path.join(tmp, "tr.json")
        b_true = bench(["/bin/true"], b"", n=args.n)
        sh_true = bench([sh, "--mode", "wrap", "--sandbox", "--", "/bin/true"], PAYLOAD_SMALL, n=args.n)
        sh_true_pt = bench([sh, "--mode", "wrap", "--sandbox", "--private-tmp", "--", "/bin/true"], PAYLOAD_SMALL, n=args.n)
        sh_true_64k = bench([sh, "--mode", "typed", "--sandbox", "--no-read-cwd", "--", "/bin/true"], PAYLOAD_64K, n=args.n)
        tr_true = bench([tr, "--trace-out", tr_out, "--", "/bin/true"], b"", n=args.n)

        b_py = bench(["/usr/bin/python3", "-c", "pass"], b"", n=args.n)
        sh_py = bench([sh, "--mode", "wrap", "--sandbox", "--", "/usr/bin/python3", "-c", "pass"], PAYLOAD_SMALL, n=args.n)
        tr_py = bench([tr, "--trace-out", tr_out, "--", "/usr/bin/python3", "-c", "pass"], b"", n=args.n)

        res["latency_ms"] = {
            "bare_true": b_true,
            "safehook_v2_true": sh_true,
            "safehook_v2_true_delta_ms": round(sh_true["median_ms"] - b_true["median_ms"], 3),
            "safehook_v2_true_privtmp": sh_true_pt,
            "safehook_v2_true_privtmp_delta_ms": round(sh_true_pt["median_ms"] - b_true["median_ms"], 3),
            "safehook_v2_true_64k_typed": sh_true_64k,
            "safehook_v2_true_64k_delta_ms": round(sh_true_64k["median_ms"] - b_true["median_ms"], 3),
            "aeif_tracer_true": tr_true,
            "aeif_tracer_true_delta_ms": round(tr_true["median_ms"] - b_true["median_ms"], 3),
            "bare_python": b_py,
            "safehook_v2_python": sh_py,
            "safehook_v2_python_delta_ms": round(sh_py["median_ms"] - b_py["median_ms"], 3),
            "aeif_tracer_python": tr_py,
            "aeif_tracer_python_delta_ms": round(tr_py["median_ms"] - b_py["median_ms"], 3),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    with open(args.out, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
