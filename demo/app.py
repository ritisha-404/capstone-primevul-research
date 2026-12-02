"""Run the study's pipeline on any C/C++ function, from a GitHub link or pasted code.

    python demo/app.py            then open http://localhost:8000/try.html

Three ways in:
  * a GitHub fix commit (github.com/<owner>/<repo>/commit/<sha>): the function is analysed
    before the fix (parent commit) and after it, so the answers can be scored as a pair
  * a file on GitHub (github.com/<owner>/<repo>/blob/<ref>/<path>): one version
  * pasted code: one version, no surrounding file (no context, analysers run on the function)

Everything else is the study's own code: comment stripping, Tree-sitter/regex context from
the same file (1,500 tokens), Cppcheck/Flawfinder/Semgrep findings, the six prompt conditions,
the placebo context and shuffled findings drawn from the experiment's own functions, and the
same model settings. Models:
  gpt-4.1, gpt-4.1-mini : need OPENAI_API_KEY (about $0.01-0.05 per run of 12 prompts)
  qwen                   : needs Ollama with qwen2.5-coder:7b pulled (free, local)
  fake                   : offline stand-in to check the setup; its answers mean nothing
Set GITHUB_TOKEN for the fix-commit mode if GitHub's API rate limit (60 requests/hour) is hit.
Analysers that are not installed are skipped, and the page says which.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sys
import tempfile
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vulnctx import cparse, llm, parse, prompts  # noqa: E402
from vulnctx.context import Context, ContextBuilder  # noqa: E402
from vulnctx.data import Sample  # noqa: E402
from vulnctx.repo import SourceFetcher  # noqa: E402
from vulnctx.static_analysis import EvidenceCollector, Finding, make_analyzers  # noqa: E402

CACHE = ROOT / "demo" / ".cache"
CONDS = ["A", "B", "C", "D", "Bp", "Cs"]
MAX_FUNC_TOKENS = 3000          # the GPT runs' limit
MAX_PROMPT_TOKENS = 5500
C_FILE = re.compile(r"\.(c|cc|cpp|cxx|h|hh|hpp|hxx)$", re.I)

# Same settings as the study's runs. qwen: 3 runs at T 0.7, majority vote.
MODELS = {
    "gpt-4.1": {"label": "GPT-4.1 (T 0)", "runs": 1,
                "cfg": {"provider": "openai", "model": "gpt-4.1", "temperature": 0.0, "max_tokens": 400, "seed": 1234, "json_mode": True}},
    "gpt-4.1-mini": {"label": "GPT-4.1 mini (T 0)", "runs": 1,
                     "cfg": {"provider": "openai", "model": "gpt-4.1-mini", "temperature": 0.0, "max_tokens": 400, "seed": 1234, "json_mode": True}},
    "qwen": {"label": "Qwen2.5-Coder 7B via Ollama (T 0.7, vote of 3)", "runs": 3,
             "cfg": {"provider": "ollama", "model": "qwen2.5-coder:7b", "temperature": 0.7, "max_tokens": 400, "seed": 1234,
                     "json_mode": True, "num_ctx": 8192}},
    "fake": {"label": "Offline test model (answers are meaningless)", "runs": 1,
             "cfg": {"provider": "fake", "model": "fake-detector", "temperature": 0.0, "max_tokens": 400, "malformed_rate": 0.0}},
}


class UserError(Exception):
    pass


# --------------------------------------------------------------------------- GitHub

def http_get(url: str, api: bool = False):
    import requests
    headers = {"User-Agent": "vulnctx-demo", "Accept": "application/vnd.github+json" if api else "*/*"}
    if api and os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    r = requests.get(url, headers=headers, timeout=60)
    if r.status_code == 404:
        raise UserError(f"GitHub returned 404 for {url}. Check the link, and that the repository is public.")
    if r.status_code in (403, 429):
        raise UserError("GitHub refused the request (rate limit or access). Set GITHUB_TOKEN and restart, or try again later.")
    r.raise_for_status()
    return r


_file_cache: dict = {}


def raw_file(owner: str, repo: str, ref: str, path: str) -> str:
    key = (owner, repo, ref, path)
    if key not in _file_cache:
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}"
        _file_cache[key] = http_get(url).content.decode("utf8", errors="replace")
    return _file_cache[key]


def parse_link(url: str) -> dict:
    url = url.strip()
    m = re.search(r"github\.com/([^/\s]+)/([^/\s]+)/(?:pull/\d+/)?commits?/([0-9a-fA-F]{7,40})", url)
    if m:
        return {"kind": "commit", "owner": m[1], "repo": m[2], "sha": m[3]}
    m = re.search(r"github\.com/([^/\s]+)/([^/\s]+)/blob/([^/\s]+)/([^#?\s]+)(?:[^#]*#L(\d+)(?:-L(\d+))?)?", url)
    if m:
        return {"kind": "file", "owner": m[1], "repo": m[2], "ref": m[3], "path": m[4],
                "line": int(m[5]) if m[5] else None}
    m = re.search(r"raw\.githubusercontent\.com/([^/\s]+)/([^/\s]+)/([^/\s]+)/([^#?\s]+)", url)
    if m:
        return {"kind": "file", "owner": m[1], "repo": m[2], "ref": m[3], "path": m[4], "line": None}
    raise UserError("Paste a GitHub link to a fix commit (…/commit/<sha>) or to a C/C++ file (…/blob/<branch or commit>/<path>).")


def functions_in(text: str, lang: str) -> list:
    st = cparse.parse_file(cparse.strip_comments(text), lang)
    return [d for d in st.by_kind("function") if d.names and d.names[0] != "?"]


def commit_info(owner: str, repo: str, sha: str) -> dict:
    fetcher = SourceFetcher(str(CACHE), method="github")
    try:
        meta = fetcher._commit_meta(f"https://github.com/{owner}/{repo}", sha, "github")
    except Exception as e:
        raise UserError(f"Could not read the commit from GitHub's API ({type(e).__name__}). "
                        "Set GITHUB_TOKEN if you have hit the rate limit.")
    if meta is None:
        raise UserError("GitHub has no such commit in that repository.")
    if not meta.get("parent"):
        raise UserError("That commit has no parent, so there is no 'before the fix' version.")
    return meta


# --------------------------------------------------------------------------- loading

def load(link: str) -> dict:
    """Return the files and functions a user can pick from."""
    L = parse_link(link)
    if L["kind"] == "file":
        if not C_FILE.search(L["path"]):
            raise UserError("That file is not C or C++ (.c, .h, .cpp, .cc, …).")
        text = raw_file(L["owner"], L["repo"], L["ref"], L["path"])
        lang = cparse.guess_language(L["path"], text)
        fns = functions_in(text, lang)
        pre = None
        if L["line"]:
            hit = [d for d in fns if d.start_line <= L["line"] <= d.end_line]
            pre = hit[0].names[0] if hit else None
        return {"kind": "file", "files": [{"path": L["path"], "functions": sorted({d.names[0] for d in fns}),
                                           "preselect": pre}]}
    meta = commit_info(L["owner"], L["repo"], L["sha"])
    files = [f for f in meta["files"] if C_FILE.search(f)][:10]
    if not files:
        raise UserError("This commit changes no C or C++ files.")
    out = []
    for path in files:
        try:
            old = raw_file(L["owner"], L["repo"], meta["parent"], path)
            new = raw_file(L["owner"], L["repo"], L["sha"], path)
        except UserError:
            continue          # added or deleted file: no before/after pair
        lang = cparse.guess_language(path, new)
        a = {d.names[0]: d.text for d in functions_in(old, lang)}
        b = {d.names[0]: d.text for d in functions_in(new, lang)}
        changed = sorted(n for n in a.keys() & b.keys() if a[n] != b[n])
        if changed:
            out.append({"path": path, "functions": changed, "preselect": changed[0]})
    if not out:
        raise UserError("No function exists both before and after this commit with a change, so there is nothing to compare.")
    return {"kind": "commit", "files": out}


# --------------------------------------------------------------------------- the pipeline

_donors = None


def donors():
    """Functions of the experiment, used for placebo context and shuffled findings exactly as in the study."""
    global _donors
    if _donors is None:
        rows = [json.loads(l) for l in open(ROOT / "inputs/prepared.jsonl", encoding="utf8") if l.strip()]
        proj = {json.loads(l)["id"]: json.loads(l)["project"] for l in open(ROOT / "inputs/manifest.jsonl", encoding="utf8") if l.strip()}
        _donors = [{"id": r["id"], "project": proj.get(r["id"], ""), "context": r.get("context_text") or "",
                    "findings": r.get("findings") or []} for r in rows]
    return _donors


def make_controls(code: str, ctx_text: str, findings: list, project: str, seed_text: str):
    rng = random.Random(int(hashlib.sha256(seed_text.encode()).hexdigest(), 16) % (2 ** 32))
    pool = list(donors())
    rng.shuffle(pool)
    target = cparse.approx_tokens(ctx_text) if ctx_text.strip() else 0
    placebo = ""
    if target > 0:
        ds = [d for d in pool if d["context"].strip()]
        ds = [d for d in ds if d["project"] != project] + [d for d in ds if d["project"] == project]
        chunks = []
        for d in ds:
            chunks.append(d["context"])
            if cparse.approx_tokens("\n\n".join(chunks)) >= target:
                break
        placebo = prompts.truncate_to_tokens("\n\n".join(chunks), target)
    shuffled = []
    k = len(findings)
    if k:
        n_lines = code.count("\n") + 1
        for d in (d for d in pool if d["findings"]):
            for f in d["findings"]:
                g = dict(f)
                g["line"] = (int(f["line"]) - 1) % n_lines + 1
                shuffled.append(Finding.from_dict(g))
                if len(shuffled) == k:
                    break
            if len(shuffled) == k:
                break
    return placebo, shuffled


def prepare_version(code: str, file_text, path: str, func: str, lang: str, project_url: str, sha: str, tag: str) -> dict:
    s = Sample(id=f"user-{tag}", pair_id="user", version="vuln" if tag == "before" else "patched", label=tag == "before",
               code=code, cwes=[], project=project_url, project_url=project_url, commit_id=sha, file_name=path or "func.c",
               func_name=func, language=lang)
    ctx = ContextBuilder(max_tokens=1500).extract(s, file_text) if file_text else Context(status="no-source")
    analyzers = [a for a in make_analyzers(["cppcheck", "flawfinder", "semgrep"]) if a.available()]
    with tempfile.TemporaryDirectory() as raw_dir:
        findings, sa_status = EvidenceCollector(analyzers, raw_dir, max_findings=15).collect(s, file_text)
    ctx_text = ctx.render()
    placebo, shuffled = make_controls(code, ctx_text, findings, project_url, code)
    return {"tag": tag, "code": code, "lang": lang, "context": ctx_text, "context_status": ctx.status,
            "placebo": placebo, "findings": findings, "shuffled": shuffled, "sa_status": sa_status}


def compose(v: dict, cond: str) -> prompts.Prompt:
    c = prompts.CONDITIONS[cond]
    ctx = v["placebo"] if c.context_source == "placebo" else v["context"]
    fs = v["shuffled"] if c.evidence_source == "shuffled" else v["findings"]
    composer = prompts.PromptComposer(MAX_PROMPT_TOKENS)
    p = composer.compose(v["code"], c, ctx if c.use_context else "", fs if c.use_evidence else None)
    budget = cparse.approx_tokens(ctx)
    while c.use_context and ctx and not composer.within_budget(p) and budget > 50:
        budget = int(budget * 0.8)          # shrink context to fit, as the runner does
        p = composer.compose(v["code"], c, prompts.truncate_to_tokens(ctx, budget), fs if c.use_evidence else None)
    return p


def ask(client, p: prompts.Prompt, n_lines: int, runs: int) -> dict:
    preds, toks, errs = [], 0, []
    for i in range(runs):
        r = client.query(p.messages, run_idx=i)
        toks += r.input_tokens + r.output_tokens
        if r.error:
            errs.append(r.error)
        preds.append(parse.parse_response(r.text, n_lines))
    votes = Counter(bool(x.label) for x in preds)           # unparseable counts as "not vulnerable"
    label = votes[True] > votes[False]
    rep = next((x for x in preds if bool(x.label) == label), preds[0])
    return {"vuln": label, "cwe": rep.cwe, "lines": rep.lines, "conf": rep.confidence, "why": rep.explanation,
            "parse_ok": all(x.parse_ok for x in preds), "votes": f"{votes[True]} of {runs} said vulnerable" if runs > 1 else "",
            "tokens": toks, "error": "; ".join(errs)[:300]}


def run(req: dict) -> dict:
    model = MODELS.get(req.get("model"))
    if not model:
        raise UserError("Choose a model.")
    if model["cfg"]["provider"] == "openai" and not os.environ.get("OPENAI_API_KEY"):
        raise UserError("OPENAI_API_KEY is not set. Set it in the terminal and restart the app, or pick another model.")

    versions = []
    if req.get("mode") == "paste":
        code = cparse.strip_comments(req.get("code") or "").strip("\n")
        if not code.strip():
            raise UserError("Paste a C or C++ function first.")
        lang = cparse.guess_language("", code)
        name = cparse.function_name(code) or "func"
        versions.append(prepare_version(code, None, "", name, lang, "", "", "single"))
    else:
        L = parse_link(req.get("link") or "")
        path, func = req.get("path"), req.get("func")
        if not path or not func:
            raise UserError("Load the link and pick a function first.")
        url = f"https://github.com/{L['owner']}/{L['repo']}"
        refs = [("before", None), ("after", L["sha"])] if L["kind"] == "commit" else [("single", L["ref"])]
        if L["kind"] == "commit":
            refs[0] = ("before", commit_info(L["owner"], L["repo"], L["sha"])["parent"])
        for tag, ref in refs:
            text = cparse.strip_comments(raw_file(L["owner"], L["repo"], ref, path))
            lang = cparse.guess_language(path, text)
            d = cparse.parse_file(text, lang).function(func)
            if d is None:
                raise UserError(f"Function {func} was not found in {path} at {ref[:10]}.")
            versions.append(prepare_version(d.text, text, path, func, lang, url, ref, tag))
    for v in versions:
        if cparse.approx_tokens(v["code"]) > MAX_FUNC_TOKENS:
            raise UserError(f"The function is longer than {MAX_FUNC_TOKENS} tokens, the study's limit. Pick a shorter one.")

    client = llm.make_client(model["cfg"])
    jobs = [(vi, c) for vi in range(len(versions)) for c in CONDS]
    built = {(vi, c): compose(versions[vi], c) for vi, c in jobs}
    workers = 1 if model["cfg"]["provider"] == "ollama" else 6

    def one(job):
        vi, c = job
        return job, ask(client, built[job], versions[vi]["code"].count("\n") + 1, model["runs"])

    with ThreadPoolExecutor(workers) as ex:
        answers = dict(ex.map(one, jobs))

    out = []
    for vi, v in enumerate(versions):
        out.append({
            "tag": v["tag"], "code": v["code"], "context": v["context"], "context_status": v["context_status"],
            "placebo": v["placebo"], "findings": [f.to_dict() for f in v["findings"]],
            "shuffled": [f.to_dict() for f in v["shuffled"]], "sa_status": v["sa_status"],
            "answers": {c: answers[(vi, c)] for c in CONDS},
            "prompts": {c: built[(vi, c)].user for c in CONDS},
        })
    tools = {a.name: a.available() for a in make_analyzers(["cppcheck", "flawfinder", "semgrep"])}
    return {"model": model["label"], "versions": out, "tools": tools,
            "calls": len(jobs) * model["runs"], "tokens": sum(a["tokens"] for a in answers.values())}


def models_status() -> dict:
    out = {}
    for k, m in MODELS.items():
        p = m["cfg"]["provider"]
        if p == "openai":
            ok, why = bool(os.environ.get("OPENAI_API_KEY")), "OPENAI_API_KEY not set"
        elif p == "ollama":
            try:
                import requests
                tags = requests.get("http://localhost:11434/api/tags", timeout=2).json()
                ok = any(t.get("name", "").startswith("qwen2.5-coder:7b") for t in tags.get("models", []))
                why = "Ollama is running but qwen2.5-coder:7b is not pulled"
            except Exception:
                ok, why = False, "Ollama is not running"
        else:
            ok, why = True, ""
        out[k] = {"label": m["label"], "ok": ok, "why": "" if ok else why}
    tools = {a.name: a.available() for a in make_analyzers(["cppcheck", "flawfinder", "semgrep"])}
    return {"models": out, "tools": tools, "tree_sitter": cparse.tree_sitter_available()}


# --------------------------------------------------------------------------- server

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(ROOT / "demo"), **kw)

    def log_message(self, fmt, *args):
        sys.stderr.write("  " + fmt % args + "\n")

    def _json(self, code: int, obj: dict):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/status":
            return self._json(200, models_status())
        if self.path in ("/", ""):
            self.path = "/try.html"
        return super().do_GET()

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(n) or b"{}")
            if self.path == "/api/load":
                return self._json(200, load(req.get("link", "")))
            if self.path == "/api/run":
                return self._json(200, run(req))
            return self._json(404, {"error": "unknown endpoint"})
        except UserError as e:
            return self._json(400, {"error": str(e)})
        except llm.QuotaExhausted as e:
            return self._json(429, {"error": f"The model API refused: {e}"})
        except Exception as e:  # keep the server alive and tell the page
            import traceback
            traceback.print_exc()
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    CACHE.mkdir(parents=True, exist_ok=True)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Open http://localhost:{args.port}/try.html  (the replay page is at /index.html). Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
