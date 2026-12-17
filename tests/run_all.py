#!/usr/bin/env python3
"""Run all self-contained AEIF + SafeHook v2 tests."""
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent


def main():
    suites = [
        ("Containment & Normalization (SafeHook v2)", TESTS_DIR / "test_containment.py"),
        ("Independent Syscall Oracle (AEIF)", TESTS_DIR / "test_oracle.py"),
    ]
    failed = 0
    for title, script in suites:
        print(f"=== {title} ===")
        p = subprocess.run([sys.executable, str(script)])
        if p.returncode != 0:
            print(f"  [FAIL] {script.name} exited with {p.returncode}")
            failed += 1
    if failed:
        sys.exit(1)
    print("\nALL SELF-CONTAINED TESTS PASSED!")


if __name__ == "__main__":
    main()
