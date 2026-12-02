"""Build demo/cases.json for the demo page from the final results archive.

No model is called: the page replays the answers recorded in the experiment.

    python demo/build_demo_data.py --archive <path to vulnctx_results>

<path to vulnctx_results> is the unpacked vulnctx_results.zip from the final package. It holds
runs/01_qwen..., runs/02_..., runs/03_..., runs/04_... and combined/.
The sampled functions, context and findings come from inputs/ in this repository.
"""
import argparse
import csv
import difflib
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONDS = ["A", "B", "C", "D", "Bp", "Cs"]

RUNS = [
    # key, folder, display name, note, has explanations
    ("qwen", "01_qwen2.5-coder-7b_T0.7_vote3", "Qwen2.5-Coder 7B", "open model on a laptop-class GPU · T 0.7, majority of 3 runs", False),
    ("mini07", "02_gpt-4.1-mini_T0.7", "GPT-4.1 mini (T 0.7)", "OpenAI API · one run", True),
    ("mini0", "03_gpt-4.1-mini_T0", "GPT-4.1 mini (T 0)", "OpenAI API · one run", True),
    ("gpt41", "04_gpt-4.1_T0", "GPT-4.1 (T 0)", "OpenAI API · one run", True),
]

CWE_NAMES = {
    "CWE-787": "Writing past the end of a buffer", "CWE-125": "Reading past the end of a buffer",
    "CWE-119": "Unsafe memory access", "CWE-120": "Buffer overflow", "CWE-122": "Heap buffer overflow",
    "CWE-703": "Unhandled error case", "CWE-476": "Using a null pointer",
    "CWE-416": "Using memory after it was freed", "CWE-415": "Freeing memory twice",
    "CWE-401": "Memory leak", "CWE-772": "Resource leak", "CWE-369": "Divide by zero",
    "CWE-200": "Leaking private information", "CWE-20": "Trusting unchecked input",
    "CWE-190": "Integer overflow", "CWE-191": "Integer underflow", "CWE-189": "Number handling error",
    "CWE-193": "Off-by-one error", "CWE-362": "Race condition", "CWE-617": "Crash via assertion",
    "CWE-284": "Missing access control", "CWE-269": "Wrong privilege handling",
    "CWE-276": "Wrong default permissions", "CWE-22": "Path traversal", "CWE-835": "Infinite loop",
    "CWE-834": "Excessive looping", "CWE-400": "Resource exhaustion",
    "CWE-908": "Using uninitialised memory", "CWE-909": "Missing initialisation",
    "CWE-843": "Type confusion", "CWE-134": "Unsafe format string", "CWE-252": "Ignoring a return value",
    "CWE-399": "Resource management error", "CWE-354": "Missing integrity check",
    "CWE-295": "Bad certificate validation", "CWE-345": "Missing authenticity check",
    "CWE-704": "Wrong type conversion", "CWE-94": "Code injection", "CWE-59": "Unsafe link following",
    "CWE-672": "Using a resource after release", "CWE-264": "Permission error",
    "CWE-398": "Code quality issue", "CWE-120/CWE-785": "Buffer overflow", "CWE-126": "Buffer over-read",
}


def jl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def api_answers(run_dir):
    out = {}
    for r in jl(run_dir / "raw_outputs.jsonl"):
        if r["run"] == 0 and r["condition"] in CONDS:
            out[(r["sample_id"], r["condition"])] = {
                "vuln": bool(r["pred_label"]), "conf": r["pred_confidence"], "cwe": r["pred_cwe"],
                "lines": r["pred_lines"] or [], "why": r["pred_explanation"] or "",
            }
    return out


def qwen_answers(results_dir):
    out = {}
    with open(results_dir / "predictions_majority.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["condition"] in CONDS:
                out[(r["sample_id"], r["condition"])] = {
                    "vuln": r["pred"] == "True", "cwe": r["pred_cwe"] or None,
                    "lines": json.loads(r["pred_lines"] or "[]"), "agree": r["label_agree"] == "True",
                }
    return out


def changed_lines(a, b):
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    ra, rb = [], []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            ra += range(i1 + 1, i2 + 1)
            rb += range(j1 + 1, j2 + 1)
    return ra, rb


def fnd(xs):
    return [{"tool": x["tool"], "line": x["line"], "msg": x["message"]} for x in (xs or [])][:10]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", type=Path, required=True, help="unpacked vulnctx_results folder")
    ap.add_argument("--max-lines", type=int, default=60)
    ap.add_argument("--out", type=Path, default=ROOT / "demo" / "cases.json")
    args = ap.parse_args()

    ans = {}
    for key, folder, *_ in RUNS:
        d = args.archive / "runs" / folder
        ans[key] = qwen_answers(d / "results") if key == "qwen" else api_answers(d)

    # summary metrics for every run and condition
    summary = defaultdict(dict)
    name_of = {folder: key for key, folder, *_ in RUNS}
    with open(args.archive / "combined/summary_all_runs.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            k = name_of[r["run"]]
            summary[k][r["condition"]] = {
                m: round(float(r[c]), 4) for m, c in [
                    ("acc", "accuracy"), ("mcc", "mcc"), ("recall", "recall"), ("fpr", "fpr"),
                    ("pc", "P-C"), ("pv", "P-V"), ("pb", "P-B"), ("pr", "P-R"),
                    ("top1", "hit_top1"), ("dist", "mean_distance_when_predicted"),
                    ("cons", "consistency_label"), ("in_tok", "input_tokens_mean")]
            }
    tests = defaultdict(list)
    with open(args.archive / "combined/tests_all_runs.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if not r["comparison"] or "vs" not in r["comparison"]:
                continue
            num = lambda c: float(r[c]) if r[c] not in ("", None) else None
            tests[name_of[r["run"]]].append({
                "cmp": r["comparison"], "acc": num("acc_diff"), "lo": num("ci_low"), "hi": num("ci_high"),
                "pc": num("pc_diff"), "p_acc": num("p_mcnemar_holm"), "p_pc": num("p_mcnemar_pair_correct_holm"),
            })

    # identical-prompt check (B = Bp when there is no context, C = Cs when there are no findings)
    same_prompt = {}
    for key, folder, *_ in RUNS:
        if key == "qwen":
            continue
        rows = defaultdict(dict)
        for r in jl(args.archive / "runs" / folder / "raw_outputs.jsonl"):
            rows[r["sample_id"]][r["condition"]] = r
        n = ch = 0
        for d in rows.values():
            for a, b in (("B", "Bp"), ("C", "Cs")):
                if d[a]["prompt_hash"] == d[b]["prompt_hash"]:
                    n += 1
                    ch += d[a]["pred_label"] != d[b]["pred_label"]
        same_prompt[key] = {"n": n, "changed": ch}

    manifest = {r["id"]: r for r in jl(ROOT / "inputs/manifest.jsonl")}
    prepared = {r["id"]: r for r in jl(ROOT / "inputs/prepared.jsonl")}
    pairs = defaultdict(dict)
    for r in manifest.values():
        pairs[r["pair_id"]][r["version"]] = r

    def right(m, v, f, c):
        return ans[m][(v["id"], c)]["vuln"] and not ans[m][(f["id"], c)]["vuln"]

    stories = defaultdict(list)
    for pid, p in pairs.items():
        if set(p) != {"vuln", "patched"}:
            continue
        v, f = p["vuln"], p["patched"]
        a, b = v["code"].split("\n"), f["code"].split("\n")
        if not (6 <= len(a) <= args.max_lines and 6 <= len(b) <= args.max_lines):
            continue
        ra, rb = changed_lines(a, b)
        if not (ra or rb) or len(ra) + len(rb) > 12:
            continue
        if any((s["id"], c) not in ans[m] for m in ans for s in (v, f) for c in CONDS):
            continue
        pv, pf = prepared[v["id"]], prepared[f["id"]]
        # prefer pairs where the extra information exists, so conditions B-D have something to show
        missing = sum(not pr.get("context_text") for pr in (pv, pf)) + sum(not pr.get("findings") for pr in (pv, pf))
        has_findings = bool(pv.get("findings") or pf.get("findings"))
        size = (missing, len(a) + len(b))

        # 1. qwen repeats the line numbers of shuffled (unrelated) warnings
        for s, pr in ((v, pv), (f, pf)):
            q = ans["qwen"][(s["id"], "Cs")]
            shuf = {x["line"] for x in pr.get("shuffled_findings") or []}
            if q["vuln"] and q["lines"] and set(q["lines"]) <= shuf:
                stories["copy"].append((size, pid, s["version"], q["lines"][0]))
                break
        # 2. qwen right with code only, wrong once real warnings are added (accuracy can't see this)
        if right("qwen", v, f, "A") and not right("qwen", v, f, "C") and has_findings:
            stories["defer"].append((size, pid, None, None))
        # 3. gpt-4.1 helped by real warnings but not by shuffled ones
        if not right("gpt41", v, f, "A") and right("gpt41", v, f, "C") and not right("gpt41", v, f, "Cs") and has_findings:
            stories["gain"].append((size, pid, None, None))
        # 4. qwen: real context right, placebo context wrong
        if right("qwen", v, f, "B") and not right("qwen", v, f, "Bp") and pv.get("context_text"):
            stories["placebo"].append((size, pid, None, None))
        # 5. same answer for the bug and its fix, from every model, with code only
        if all(ans[m][(v["id"], "A")]["vuln"] == ans[m][(f["id"], "A")]["vuln"] for m in ans):
            stories["same"].append((size, pid, None, None))

    TAGS = {
        "same": ("Same answer for bug and fix",
                 "Every model gives the buggy and the fixed version the same verdict with code only. That is why the framework scores pairs: a model that calls everything vulnerable still gets half of all functions right."),
        "defer": ("Accuracy misses it",
                  "Qwen separates this bug from its fix with code only, then loses it once real analyser warnings are added. Across all pairs its accuracy stayed at 51.0% while its pair-correct rate fell from 10.0% to 2.4%."),
        "copy": ("Copying the tool's line numbers",
                 "Switch to “Shuffled warnings”: the warnings come from a different function, yet Qwen points at line {line}, a line one of those decoy warnings names."),
        "placebo": ("Placebo control",
                    "Qwen gets this pair right with the real surrounding code but not with placebo code of the same length. Across all pairs, real context only made up for the harm that extra text did; it never beat code only."),
        "gain": ("Where findings helped",
                 "GPT-4.1 misses this pair with code only, separates it with the real warnings, and misses it again with shuffled ones. GPT-4.1 was the only model whose pair-correct rate rose with findings (8.0% to 14.4%)."),
    }
    order = [("same", 2), ("defer", 2), ("copy", 2), ("placebo", 2), ("gain", 2)]
    used_pairs, used_projects, picked = set(), set(), []
    for tag, n in order:
        took = 0
        for size, pid, ver, line in sorted(stories[tag]):
            proj = pairs[pid]["vuln"]["project"]
            if pid in used_pairs or proj in used_projects or took >= n:
                continue
            picked.append((tag, pid, ver, line))
            used_pairs.add(pid)
            used_projects.add(proj)
            took += 1

    def side(rec, changed):
        pr = prepared[rec["id"]]
        return {
            "id": rec["id"], "code": rec["code"], "changed": changed,
            "context": (pr.get("context_text") or "")[:3000],
            "placebo": (pr.get("placebo_context_text") or "")[:3000],
            "findings": fnd(pr.get("findings")),
            "shuffled": fnd(pr.get("shuffled_findings")),
            "answers": {m: {c: ans[m][(rec["id"], c)] for c in CONDS} for m in ans},
        }

    cases = []
    for tag, pid, ver, line in picked:
        v, f = pairs[pid]["vuln"], pairs[pid]["patched"]
        ra, rb = changed_lines(v["code"].split("\n"), f["code"].split("\n"))
        cwe = (v["cwes"] or [None])[0]
        title, note = TAGS[tag]
        cases.append({
            "tag": tag, "tag_title": title, "note": note.format(line=line),
            "start": {"v": "vuln" if ver in (None, "vuln") else "fixed",
                      "c": {"copy": "Cs", "defer": "C", "gain": "C", "placebo": "Bp", "same": "A"}[tag],
                      "m": {"copy": "qwen", "defer": "qwen", "placebo": "qwen", "gain": "gpt41", "same": "gpt41"}[tag]},
            "pair": pid, "project": v["project"], "project_url": v["project_url"], "commit": v["commit_id"],
            "file": v["file_name"], "func": v["func_name"], "cve": v.get("cve"),
            "cwe": cwe, "cwe_name": CWE_NAMES.get(cwe, cwe),
            "vuln": side(v, ra), "fixed": side(f, rb),
        })

    out = {
        "runs": [{"key": k, "name": n, "note": note, "explains": e} for k, _, n, note, e in RUNS],
        "summary": summary, "tests": tests, "same_prompt": same_prompt,
        "cwe_names": CWE_NAMES, "cases": cases,
    }
    args.out.write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print({k: len(v) for k, v in stories.items()})
    print(f"wrote {len(cases)} cases to {args.out} ({args.out.stat().st_size // 1024} KB)")
    for c in cases:
        print(" ", c["tag"], c["project"], c["func"], len(c["vuln"]["code"].splitlines()), c["note"][:90])


if __name__ == "__main__":
    main()
