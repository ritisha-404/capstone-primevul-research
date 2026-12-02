"""Build demo/cases.json for the demo page from the finished runs.

No model is called: the page replays answers the models already gave.

    python demo/build_demo_data.py --qwen <folder with qwen results/>

--qwen is the `results/` folder of the qwen2.5-coder 7B run
(vulnctx_results/runs/01_qwen2.5-coder-7b_T0.7_vote3/results in the final archive).
Without it the page shows the two GPT models only.
"""
import argparse
import csv
import difflib
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONDS = ["A", "B", "C", "D"]

CWE_NAMES = {
    "CWE-787": "Writing past the end of a buffer",
    "CWE-125": "Reading past the end of a buffer",
    "CWE-119": "Unsafe memory access",
    "CWE-120": "Buffer overflow",
    "CWE-122": "Heap buffer overflow",
    "CWE-703": "Unhandled error case",
    "CWE-476": "Using a null pointer",
    "CWE-416": "Using memory after it was freed",
    "CWE-415": "Freeing memory twice",
    "CWE-401": "Memory leak",
    "CWE-772": "Resource leak",
    "CWE-369": "Divide by zero",
    "CWE-200": "Leaking private information",
    "CWE-20": "Trusting unchecked input",
    "CWE-190": "Number too large (integer overflow)",
    "CWE-191": "Number too small (integer underflow)",
    "CWE-189": "Number handling error",
    "CWE-193": "Off-by-one error",
    "CWE-362": "Race condition",
    "CWE-617": "Crash via assertion",
    "CWE-284": "Missing access control",
    "CWE-269": "Wrong privilege handling",
    "CWE-276": "Wrong default permissions",
    "CWE-22": "Path traversal",
    "CWE-835": "Infinite loop",
    "CWE-834": "Excessive looping",
    "CWE-400": "Resource exhaustion",
    "CWE-908": "Using uninitialised memory",
    "CWE-909": "Missing initialisation",
    "CWE-843": "Type confusion",
    "CWE-134": "Unsafe format string",
    "CWE-252": "Ignoring a return value",
    "CWE-399": "Resource management error",
    "CWE-354": "Missing integrity check",
    "CWE-295": "Bad certificate validation",
    "CWE-345": "Missing authenticity check",
    "CWE-704": "Wrong type conversion",
    "CWE-94": "Code injection",
    "CWE-59": "Unsafe link following",
    "CWE-672": "Using a resource after release",
    "CWE-264": "Permission error",
}


def jl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def gpt_answers(run_dir):
    out = {}
    for r in jl(run_dir / "raw_outputs.jsonl"):
        if r["run"] != 0 or r["condition"] not in CONDS:
            continue
        out[(r["sample_id"], r["condition"])] = {
            "vuln": bool(r["pred_label"]),
            "conf": r["pred_confidence"],
            "cwe": r["pred_cwe"],
            "lines": r["pred_lines"] or [],
            "why": r["pred_explanation"] or "",
        }
    return out


def qwen_answers(results_dir):
    out = {}
    with open(results_dir / "predictions_majority.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["condition"] not in CONDS:
                continue
            out[(r["sample_id"], r["condition"])] = {
                "vuln": r["pred"] == "True",
                "cwe": r["pred_cwe"] or None,
                "lines": json.loads(r["pred_lines"] or "[]"),
                "agree": r["label_agree"] == "True",
            }
    return out


def summary(results_dir):
    rows = {}
    with open(results_dir / "summary_by_condition.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["condition"] in CONDS:
                rows[r["condition"]] = {
                    "accuracy": float(r["accuracy"]),
                    "recall": float(r["recall"]),
                    "fpr": float(r["fpr"]),
                    "pair_correct": float(r["P-C"]),
                    "both_vuln": float(r["P-V"]),
                    "both_safe": float(r["P-B"]),
                    "reversed": float(r["P-R"]),
                }
    return rows


def changed_lines(a, b):
    """1-based line numbers removed from a and added in b."""
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    ra, rb = [], []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            ra += range(i1 + 1, i2 + 1)
            rb += range(j1 + 1, j2 + 1)
    return ra, rb


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qwen", type=Path, help="results/ folder of the qwen run")
    ap.add_argument("--max-lines", type=int, default=45)
    ap.add_argument("--cases", type=int, default=14)
    ap.add_argument("--out", type=Path, default=ROOT / "demo" / "cases.json")
    args = ap.parse_args()

    models = [
        ("gpt41", "GPT-4.1", "OpenAI, large", ROOT / "runs/gpt41_t0"),
        ("mini", "GPT-4.1 mini", "OpenAI, small and cheap", ROOT / "runs/gpt41mini_t0"),
    ]
    answers = {k: gpt_answers(d) for k, _, _, d in models}
    summ = {k: summary(d / "results") for k, _, _, d in models}
    meta = [{"key": k, "name": n, "blurb": b, "explains": True} for k, n, b, _ in models]
    if args.qwen:
        answers["qwen"] = qwen_answers(args.qwen)
        summ["qwen"] = summary(args.qwen)
        meta.append({"key": "qwen", "name": "Qwen2.5-Coder 7B",
                     "blurb": "open model, runs on a laptop GPU", "explains": False})

    manifest = {r["id"]: r for r in jl(ROOT / "inputs/manifest.jsonl")}
    prepared = {r["id"]: r for r in jl(ROOT / "inputs/prepared.jsonl")}
    pairs = defaultdict(dict)
    for r in manifest.values():
        pairs[r["pair_id"]][r["version"]] = r

    candidates = []
    for pid, p in pairs.items():
        if set(p) != {"vuln", "patched"}:
            continue
        v, f = p["vuln"], p["patched"]
        a, b = v["code"].split("\n"), f["code"].split("\n")
        if not (8 <= len(a) <= args.max_lines and 8 <= len(b) <= args.max_lines):
            continue
        ra, rb = changed_lines(a, b)
        if not (ra or rb) or len(ra) + len(rb) > 10:
            continue
        pv, pf = prepared[v["id"]], prepared[f["id"]]
        if not (pv.get("context_text") and (pv.get("findings") or pf.get("findings"))):
            continue
        if any((s["id"], c) not in answers[m] for m in answers for s in (v, f) for c in CONDS):
            continue
        # how often each model got the pair fully right, across A-D
        score = {m: sum(answers[m][(v["id"], c)]["vuln"] and not answers[m][(f["id"], c)]["vuln"]
                        for c in CONDS) for m in answers}
        candidates.append((pid, v, f, ra, rb, score))

    # Mix: cases some model solves, cases whose answer changes with the evidence, cases all miss.
    def changes(c):
        return sum(0 < s < 4 for s in c[5].values())
    solved = sorted([c for c in candidates if max(c[5].values()) > 0],
                    key=lambda c: (-changes(c), -sum(c[5].values())))
    missed = [c for c in candidates if max(c[5].values()) == 0]
    picked, projects = [], set()
    for pool, n in ((solved, args.cases - 4), (missed, 4)):
        took = 0
        for c in pool:
            proj = c[1]["project"]
            if proj in projects or took >= n:
                continue
            picked.append(c)
            projects.add(proj)
            took += 1

    def side(rec, changed):
        pr = prepared[rec["id"]]
        return {
            "id": rec["id"],
            "code": rec["code"],
            "changed": changed,
            "context": (pr.get("context_text") or "")[:2500],
            "findings": [{"tool": x["tool"], "line": x["line"], "msg": x["message"],
                          "sev": x.get("severity")} for x in (pr.get("findings") or [])][:8],
            "answers": {m: {c: answers[m][(rec["id"], c)] for c in CONDS} for m in answers},
        }

    cases = []
    for pid, v, f, ra, rb, _ in picked:
        cwe = (v["cwes"] or [None])[0]
        cases.append({
            "pair": pid,
            "project": v["project"],
            "project_url": v["project_url"],
            "commit": v["commit_id"],
            "file": v["file_name"],
            "func": v["func_name"],
            "cve": v.get("cve"),
            "cwe": cwe,
            "cwe_name": CWE_NAMES.get(cwe, cwe),
            "vuln": side(v, ra),
            "fixed": side(f, rb),
        })

    out = {"models": meta, "summary": summ, "cwe_names": CWE_NAMES, "cases": cases}
    args.out.write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"{len(candidates)} candidate pairs, wrote {len(cases)} to {args.out} "
          f"({args.out.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
