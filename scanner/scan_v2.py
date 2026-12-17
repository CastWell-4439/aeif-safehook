"""
W2 v2 High-Precision AST & Data-Flow Hook Security Scanner.
Runs across the frozen 1,688-script / 1,406-repo corpus (corpus/manifest.jsonl)
with real Python AST analysis + strict Bash/JS/TS taint filtering, producing:
  - Stage 1 (Corpus) -> Stage 2 (Static v2 Candidates) -> Stratified Tables
  - Baseline coverage comparison against agnix (CC-HK-028/030) and pulse (AI-SEC-009)
  - Clean JSON export for manual Stage 3 verification (scanner/scan_v2_results.json)
"""
import ast
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(r".")
MANIFEST = ROOT / "corpus" / "manifest.jsonl"
SCRIPTS_DIR = ROOT / "corpus" / "scripts"
OUT_JSON = ROOT / "scanner" / "scan_v2_results.json"
OUT_CLASS1 = ROOT / "scanner" / "class1_candidates_for_audit.json"

SAFE_ENV_VARS = {
    "HOME", "PWD", "USER", "PATH", "TMPDIR", "TEMP", "TMP",
    "CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CONFIG_DIR",
    "SCRIPT_DIR", "REPO_ROOT", "PROJECT_DIR", "ROOT_DIR", "DIR",
    "SYNC_SERVER", "SYNC_TOKEN", "SYNC_USER", "IVE_API", "API_URL",
    "TS", "NOW", "DATE", "PID", "STATUS", "RC", "EXIT_CODE",
}

TAINT_HINTS = (
    "file_path", "filepath", "file", "path", "command", "cmd", "input",
    "tool_input", "tool_name", "session_id", "content", "pattern", "reason",
    "target", "claude_file_paths", "old_string", "new_string", "arg", "args",
    "skill", "data", "payload", "prompt", "query", "url", "msg", "message",
)


def star_tier(s: int) -> str:
    if s >= 1000: return ">=1000"
    if s >= 100: return "100-999"
    if s >= 10: return "10-99"
    return "0-9"


def classify_lifecycle(path: str, code: str) -> tuple[str, bool, bool]:
    pl = path.lower()
    cl = code.lower()
    is_generator = bool(re.search(r"cat\s*<<\s*['\"]?(eof|hook|script)", cl)) and ("install" in pl or "setup" in pl)
    is_guard = bool(re.search(
        r"(permissiondecision|\"deny\"|'deny'|exit\s+2\b|sys\.exit\(\s*2\s*\)|process\.exit\(\s*2\s*\)|throw\s+new\s+error\s*\()",
        code, re.I
    ))
    if "pretooluse" in cl or "pre_tool" in pl or "pretool" in pl or "tool.execute.before" in cl:
        return "PreToolUse", is_guard, is_generator
    if "posttooluse" in cl or "post_tool" in pl or "posttool" in pl:
        return "PostToolUse", is_guard, is_generator
    if is_guard:
        return "PreToolUse_inferred", True, is_generator
    return "Other", False, is_generator


def scan_python_ast(code: str, is_guard: bool) -> list[dict]:
    hits = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return hits

    # Check if script reads stdin/tool_input at all
    reads_hook_input = any(k in code.lower() for k in ("tool_input", "sys.stdin", "stdin.read", "json.load"))

    for node in ast.walk(tree):
        # Class I-d: subprocess.*(cmd, shell=True) or os.system(cmd) / os.popen(cmd) with non-constant cmd
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                func_name = node.func.id

            if func_name in ("run", "Popen", "call", "check_output", "check_call"):
                shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                if shell_true and node.args and not isinstance(node.args[0], ast.Constant) and reads_hook_input:
                    hits.append({"cls": "I-d_PY_SHELL_TRUE", "line": node.lineno, "snip": ast.get_source_segment(code, node)[:130] if ast.get_source_segment(code, node) else "subprocess(..., shell=True)"})

            elif func_name in ("system", "popen") and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                if node.args and not isinstance(node.args[0], ast.Constant) and reads_hook_input:
                    hits.append({"cls": "I-d_PY_OS_SYSTEM", "line": node.lineno, "snip": ast.get_source_segment(code, node)[:130] if ast.get_source_segment(code, node) else "os.system(...)"})

            elif func_name in ("eval", "exec") and isinstance(node.func, ast.Name):
                if node.args and not isinstance(node.args[0], ast.Constant) and reads_hook_input:
                    hits.append({"cls": "I-d_PY_EVAL_EXEC", "line": node.lineno, "snip": ast.get_source_segment(code, node)[:130] if ast.get_source_segment(code, node) else f"{func_name}(...)"})

            # Class IV: ReDoS candidate in actual re.compile / re.search / re.match constant pattern
            elif func_name in ("compile", "search", "match", "findall", "fullmatch") and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    pat = arg0.value
                    # Nested quantifier heuristic: group with +/* repeated by +/*/{m,}
                    if re.search(r"\([^)]*([+*]|\{\d+,\})[^)]*\)([+*]|\{\d+,\})", pat):
                        hits.append({"cls": "IV_REDOS_REGEX", "line": node.lineno, "snip": pat[:120]})

            # Class III: open(..., 'w'/'a') with tainted path
            elif func_name == "open" and node.args:
                seg = (ast.get_source_segment(code, node) or "")
                mode_is_write = any(
                    (isinstance(a, ast.Constant) and isinstance(a.value, str) and any(m in a.value for m in ("w", "a")))
                    for a in node.args[1:2]
                ) or any(
                    kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) and any(m in kw.value.value for m in ("w", "a"))
                    for kw in node.keywords
                )
                if mode_is_write and not isinstance(node.args[0], ast.Constant):
                    arg_seg = (ast.get_source_segment(code, node.args[0]) or "").lower()
                    if any(k in arg_seg for k in ("session_id", "file_path", "tool_name", "tool_input")):
                        hits.append({"cls": "III_PATH_WRITE_PY", "line": node.lineno, "snip": seg[:130]})

        # Class V-c: except ...: sys.exit(0) in guard
        if is_guard and isinstance(node, ast.ExceptHandler):
            for stmt in node.body:
                seg = (ast.get_source_segment(code, stmt) or "").replace(" ", "")
                if "sys.exit(0)" in seg or "exit(0)" in seg:
                    hits.append({"cls": "V-c_FAILOPEN_EXCEPT_EXIT0", "line": node.lineno, "snip": "except -> exit(0)"})
                    break

    if is_guard and re.search(r"sys\.exit\(\s*2\s*\)", code) and "stderr" not in code:
        hits.append({"cls": "V-d_FAILOPEN_SILENT_EXIT2", "line": 0, "snip": "sys.exit(2) without stderr"})

    return hits


def scan_bash(code: str, is_guard: bool) -> list[dict]:
    hits = []
    lines = code.splitlines()

    # Class I-a: eval "$( ... )" WITHOUT @sh or shlex.quote
    for m in re.finditer(r'(?m)^[ \t]*eval[ \t]+"?\$\(([\s\S]{1,1200}?)\)"?', code):
        inner = m.group(1)
        if "@sh" in inner or "shlex.quote" in inner or "shlex" in inner or "_parse_hook_stdin" in inner:
            continue
        if any(k in inner.lower() for k in ("tool_input", "input", "file_path", "command", "jq", "json.load", "stdin", "repr(")):
            ln = code[:m.start()].count("\n") + 1
            snip = m.group(0).splitlines()[0].strip()[:120]
            if "repr(" in inner:
                snip += " [python repr() -> eval]"
            hits.append({"cls": "I-a_SH_UNSAFE_EVAL", "line": ln, "snip": snip})

    # Class I-b: Bash double-quoted python3 -c "..." or node -e "..." interpolating a tainted $VAR
    for m in re.finditer(r'\b(python3?|node)\s+-[ce]\s+"((?:[^"\\]|\\.)*)"', code, re.S):
        body = m.group(2)
        vars_found = re.findall(r'(?<!\\)\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?', body)
        tainted = [
            v for v in vars_found
            if v not in SAFE_ENV_VARS and any(h in v.lower() for h in TAINT_HINTS)
        ]
        # Exclude safe os.environ[...] / sys.argv[...] only patterns
        if tainted:
            ln = code[:m.start()].count("\n") + 1
            first_line = m.group(0).splitlines()[0].strip()[:80]
            hits.append({"cls": "I-b_SH_INLINE_INTERP", "line": ln, "snip": f"{first_line} [tainted=${tainted[0]}]"})

    # Class II: Unquoted $CLAUDE_FILE_PATHS word-splitting/glob
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.search(r"\bfor\s+\w+\s+in\s+\$(CLAUDE_FILE_PATHS|FILE_PATH|FILES)\b", s):
            hits.append({"cls": "II_UNQUOTED_WORD_SPLIT", "line": i, "snip": s[:120]})
            break

    # Class III: Raw $COMMAND / $FILE_PATH appended to audit log
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.search(r">>\s*\"?\$[A-Za-z_]*(LOG|AUDIT|HISTORY|FILE)", s, re.I) and re.search(r"\$(COMMAND|CMD|FILE_PATH|INPUT)", s, re.I):
            hits.append({"cls": "III_LOG_INJECTION_SH", "line": i, "snip": s[:120]})
            break

    # Class V: Fail-open traps in guards
    if is_guard:
        if re.search(r"(?m)^\s*set\s+-[a-z]*e", code) and not re.search(r"trap\s+.*exit\s+2", code):
            hits.append({"cls": "V-a_FAILOPEN_SET_E", "line": 0, "snip": "set -e without fail-closed trap"})
        if re.search(r"\bjq\b", code) and re.search(r"\[\s*-z\s+.*\]\s*(&&|;\s*then)\s*\n?\s*exit\s+0", code):
            hits.append({"cls": "V-b_FAILOPEN_EMPTY_JQ", "line": 0, "snip": "empty jq -> exit 0"})
        if re.search(r"\bexit\s+2\b", code) and ">&2" not in code and "/dev/stderr" not in code:
            hits.append({"cls": "V-d_FAILOPEN_SILENT_EXIT2", "line": 0, "snip": "exit 2 without stderr"})

    return hits


def scan_js_ts(code: str, is_guard: bool) -> list[dict]:
    hits = []
    lines = code.splitlines()
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("//"):
            continue
        m = re.search(r"\b(execSync|exec)\s*\(\s*`([^`]*\$\{[^}]+\}[^`]*)`", s)
        if m and any(k in m.group(2).lower() for k in ("file", "path", "cmd", "command", "input", "arg", "tool", "target", "data", "skill")):
            hits.append({"cls": "I-c_JS_EXEC_TEMPLATE", "line": i, "snip": s[:130]})
        if re.search(r"\beval\s*\(|new\s+Function\s*\(", s) and not s.startswith("*"):
            hits.append({"cls": "I-c_JS_EVAL", "line": i, "snip": s[:130]})
        if re.search(r"(writeFileSync|appendFileSync)\s*\([^)]*(session|file_path|filePath)", s, re.I):
            hits.append({"cls": "III_PATH_WRITE_JS", "line": i, "snip": s[:130]})
    if is_guard:
        if re.search(r"catch\b[^{]*\{[^}]{0,160}process\.exit\(\s*0\s*\)", code):
            hits.append({"cls": "V-c_FAILOPEN_EXCEPT_EXIT0", "line": 0, "snip": "catch -> process.exit(0)"})
        if re.search(r"process\.exit\(\s*2\s*\)", code) and "stderr" not in code and "console.error" not in code:
            hits.append({"cls": "V-d_FAILOPEN_SILENT_EXIT2", "line": 0, "snip": "process.exit(2) without stderr"})
    return hits


def baseline_agnix_pulse_detects(ext: str, code: str) -> dict:
    """
    Reproduce published detection scope of agnix (CC-HK-028/030: config/command-level
    unquoted path placeholder) and pulse (AI-SEC-009: unquoted $CLAUDE_FILE_PATHS /
    .tool_input / jq | xargs / single-line eval or sh -c).
    """
    agnix_hit = bool(re.search(r"(?<!\")\$(CLAUDE_FILE_PATHS|FILE_PATH)\b", code))
    pulse_hit = bool(
        re.search(r"(?<!\")\$CLAUDE_FILE_PATHS\b", code)
        or re.search(r"jq[^\n]*\|\s*xargs", code)
        or re.search(r"(?m)^\s*eval\s+\"\$?(COMMAND|CMD|TOOL_INPUT)", code)
    )
    return {"agnix_cc_hk_028_030": agnix_hit, "pulse_ai_sec_009": pulse_hit}


def main():
    recs = [json.loads(l) for l in MANIFEST.read_text(encoding="utf-8").splitlines() if l.strip()]
    results = []
    class1_list = []

    for r in recs:
        p = SCRIPTS_DIR / r["local_file"]
        if not p.exists():
            continue
        code = p.read_text(encoding="utf-8", errors="replace")
        lc, is_guard, is_gen = classify_lifecycle(r["path"], code)
        ext = r["ext"]
        if ext == ".py":
            hits = scan_python_ast(code, is_guard)
        elif ext in (".sh", ".bash"):
            hits = scan_bash(code, is_guard)
        elif ext in (".js", ".ts", ".mjs"):
            hits = scan_js_ts(code, is_guard)
        else:
            hits = []

        # Deduplicate hits by (cls, line)
        uniq = []
        seen = set()
        for h in hits:
            k = (h["cls"], h["line"])
            if k not in seen:
                seen.add(k)
                uniq.append(h)

        base = baseline_agnix_pulse_detects(ext, code)
        entry = {
            "repo": r["repo"],
            "stars": r["stars"],
            "tier": star_tier(r["stars"]),
            "path": r["path"],
            "ext": ext,
            "local_file": r["local_file"],
            "html_url": r["html_url"],
            "lifecycle": lc,
            "is_guard": is_guard,
            "is_generator": is_gen,
            "loc": r["loc"],
            "hits": uniq,
            "baselines": base,
        }
        results.append(entry)
        if any(h["cls"].startswith("I-") for h in uniq):
            class1_list.append(entry)

    OUT_JSON.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    class1_list.sort(key=lambda x: (-x["stars"], x["repo"]))
    OUT_CLASS1.write_text(json.dumps(class1_list, indent=2, ensure_ascii=False), encoding="utf-8")

    # Summary statistics
    print(f"=== V2 AST/TAINT SCANNER: {len(results)} UNIQUE SCRIPTS / {len(set(x['repo'] for x in results))} REPOS ===")
    c_all = Counter()
    c_pre_g = Counter()
    c_hi = Counter()
    for x in results:
        classes = set(h["cls"] for h in x["hits"])
        for c in classes:
            c_all[c] += 1
            if x["is_guard"] and x["lifecycle"].startswith("PreToolUse"):
                c_pre_g[c] += 1
            if x["stars"] >= 100:
                c_hi[c] += 1

    print("\nClass Prevalence (All Scripts | PreToolUse Guards | >=100★ Repos):")
    for c, n in sorted(c_all.items()):
        print(f"  {c:28s}: {n:4d} all | {c_pre_g[c]:4d} PreToolUse-guard | {c_hi[c]:4d} >=100★")

    # Star-tier stratification for ANY Class I (RCE/DEI) and ANY Class V (Fail-open)
    print("\nStratification by Star Tier (Scripts | Class I RCE/DEI | Class V Fail-Open):")
    for tier in (">=1000", "100-999", "10-99", "0-9"):
        sub = [x for x in results if x["tier"] == tier]
        n1 = sum(1 for x in sub if any(h["cls"].startswith("I-") for h in x["hits"]))
        n5 = sum(1 for x in sub if any(h["cls"].startswith("V-") for h in x["hits"]))
        print(f"  {tier:8s}: {len(sub):4d} scripts | {n1:3d} Class I ({100*n1/max(len(sub),1):4.1f}%) | {n5:3d} Class V ({100*n5/max(len(sub),1):4.1f}%)")

    # Baseline comparison on Class I candidates
    agnix_c1 = sum(1 for x in class1_list if x["baselines"]["agnix_cc_hk_028_030"])
    pulse_c1 = sum(1 for x in class1_list if x["baselines"]["pulse_ai_sec_009"])
    either_c1 = sum(1 for x in class1_list if x["baselines"]["agnix_cc_hk_028_030"] or x["baselines"]["pulse_ai_sec_009"])
    print(f"\n=== CLASS I (HOOK-TIME RCE / DEI) CANDIDATES: {len(class1_list)} SCRIPTS ({len(set(x['repo'] for x in class1_list))} UNIQUE REPOS) ===")
    print(f"  Baseline coverage: agnix={agnix_c1}/{len(class1_list)} ({100*agnix_c1/max(len(class1_list),1):.1f}%), pulse={pulse_c1}/{len(class1_list)} ({100*pulse_c1/max(len(class1_list),1):.1f}%), union={either_c1}/{len(class1_list)} ({100*either_c1/max(len(class1_list),1):.1f}%)")
    print("\nAll Class I candidates (sorted by stars):")
    for x in class1_list:
        c1h = [h for h in x["hits"] if h["cls"].startswith("I-")]
        bstr = f"agnix={int(x['baselines']['agnix_cc_hk_028_030'])} pulse={int(x['baselines']['pulse_ai_sec_009'])}"
        print(f"  [★{x['stars']:5d}] [{x['lifecycle']:11s} g={int(x['is_guard'])}] {x['repo']}/{x['path']} ({bstr})")
        for h in c1h[:2]:
            print(f"      L{h['line']:4d} [{h['cls']}]: {h['snip']}")


if __name__ == "__main__":
    main()
