#!/usr/bin/env python3
"""
Scan all 961 brand-new multi-ecosystem hook scripts (Cursor, Gemini CLI, GitHub Copilot,
Factory Droid, Windsurf, Qwen Code) using the exact v2 AST/taint engine from scan_v2.py.
"""
import json, re, sys
from collections import Counter, defaultdict
from pathlib import Path

BASE = Path(r".")
sys.path.insert(0, str(BASE / "scanner"))
from scan_v2 import scan_python_ast, scan_bash, scan_js_ts

MANIFEST = BASE / "corpus_v2" / "manifest_multi_eco.jsonl"
SCRIPTS_DIR = BASE / "corpus_v2" / "scripts"
OUT_JSON = BASE / "scanner" / "scan_multi_eco_results.json"
OUT_C1 = BASE / "scanner" / "multi_eco_class1_candidates.json"

STRICT_TEST_RE = re.compile(r"(^|/)(tests?|specs?|__tests__)(/|$)", re.I)

def classify_multi_lifecycle(path: str, code: str) -> tuple[str, bool]:
    pl, cl = path.lower(), code.lower()
    is_guard = bool(re.search(
        r"(permissiondecision|\"deny\"|'deny'|\"block\"|'block'|\"permission\"\s*:\s*\"deny\"|exit\s+2\b|sys\.exit\(\s*2\s*\)|process\.exit\(\s*2\s*\)|continue\"\s*:\s*false)",
        code, re.I
    ))
    if any(k in cl or k in pl for k in ("pretooluse", "beforeshellexecution", "beforetool", "pre_run_command", "pre_write_code", "pre_tool", "before_tool")):
        return "PreToolUse", is_guard
    if any(k in cl or k in pl for k in ("posttooluse", "afterfileedit", "aftertool", "post_run_command", "post_write_code", "post_tool", "after_tool")):
        return "PostToolUse", is_guard
    if is_guard:
        return "PreToolUse_inferred", True
    return "Other", False

recs = [json.loads(l) for l in MANIFEST.read_text(encoding="utf-8").splitlines() if l.strip()]
results = []
c1_list = []

for r in recs:
    if STRICT_TEST_RE.search(r["path"]):
        continue
    p = SCRIPTS_DIR / r["local_file"]
    if not p.exists():
        continue
    code = p.read_text(encoding="utf-8", errors="replace")
    lc, is_guard = classify_multi_lifecycle(r["path"], code)
    ext = r["ext"]
    if ext == ".py":
        hits = scan_python_ast(code, is_guard)
    elif ext in (".sh", ".bash", ".zsh"):
        hits = scan_bash(code, is_guard)
    elif ext in (".js", ".ts", ".mjs", ".cjs"):
        hits = scan_js_ts(code, is_guard)
    else:
        hits = []

    uniq, seen = [], set()
    for h in hits:
        k = (h["cls"], h["line"])
        if k not in seen:
            seen.add(k)
            uniq.append(h)

    entry = {
        "ecosystem": r["ecosystem"],
        "repo": r["repo"],
        "stars": r["stars"],
        "path": r["path"],
        "ext": ext,
        "local_file": r["local_file"],
        "html_url": r["html_url"],
        "lifecycle": lc,
        "is_guard": is_guard,
        "hits": uniq,
    }
    results.append(entry)
    if any(h["cls"].startswith("I-") for h in uniq):
        c1_list.append(entry)

OUT_JSON.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
c1_list.sort(key=lambda x: (-x["stars"], x["repo"]))
OUT_C1.write_text(json.dumps(c1_list, indent=2, ensure_ascii=False), encoding="utf-8")

print(f"=== MULTI-ECOSYSTEM SCAN: {len(results)} CLEAN NEW SCRIPTS / {len(set(x['repo'] for x in results))} REPOS ===")
by_eco = defaultdict(list)
for x in results:
    by_eco[x["ecosystem"]].append(x)

print("\nBy Ecosystem (Scripts | Repos | Guards | Class I Cand | Class IV ReDoS | Class V Fail-Open):")
for eco, arr in sorted(by_eco.items(), key=lambda kv: -len(kv[1])):
    n_repos = len(set(x["repo"] for x in arr))
    n_g = sum(1 for x in arr if x["is_guard"])
    n1 = sum(1 for x in arr if any(h["cls"].startswith("I-") for h in x["hits"]))
    n4 = sum(1 for x in arr if any(h["cls"].startswith("IV") for h in x["hits"]))
    n5 = sum(1 for x in arr if any(h["cls"].startswith("V-") for h in x["hits"]))
    pct5 = 100.0 * n5 / len(arr)
    print(f"  {eco:10s}: {len(arr):4d} scripts | {n_repos:3d} repos | {n_g:3d} guards | C1={n1:2d} | C4={n4:2d} | C5={n5:3d} ({pct5:4.1f}%)")

print(f"\n=== ALL {len(c1_list)} NEW MULTI-ECOSYSTEM CLASS I CANDIDATES ===")
for i, x in enumerate(c1_list, 1):
    c1h = [(h["cls"], h["line"], h["snip"][:75]) for h in x["hits"] if h["cls"].startswith("I-")]
    print(f"  {i:2d}. [{x['ecosystem']:8s}] {x['repo']} ({x['stars']}*) {x['path']} (guard={x['is_guard']}) -> {c1h[0]}")
