# Demo

Two pages:

| Page | What it does | Needs |
|---|---|---|
| `index.html` | Walks through the framework and replays the recorded answers from the study on 10 real bug/fix pairs, with all results. | Nothing; also published online. |
| `try.html` | Runs the study's pipeline on any C/C++ function: a GitHub fix commit (before vs after, scored as a pair), a file on GitHub, or pasted code. | `python demo/app.py` on your computer. |

## Run it on your own code

```bash
pip install -r demo/requirements-demo.txt
```

```bash
export OPENAI_API_KEY=sk-...
```

```bash
python demo/app.py
```

Then open http://localhost:8000/try.html. Click one of the example fix commits, or paste a link such as
`https://github.com/<owner>/<repo>/commit/<sha>` or `https://github.com/<owner>/<repo>/blob/<branch>/<path>.c#L120`.

- **Models.** GPT-4.1 and GPT-4.1 mini need `OPENAI_API_KEY` (a fix commit is 12 calls, a few cents). Qwen2.5-Coder 7B needs [Ollama](https://ollama.com) running with `ollama pull qwen2.5-coder:7b`; like the study, it runs 3 times at temperature 0.7 and takes the majority. "Offline test model" needs nothing and only checks the setup; its answers mean nothing.
- **Analysers.** Flawfinder installs with pip. Cppcheck comes from your package manager (`apt install cppcheck`, `brew install cppcheck`, or the Windows installer from cppcheck.sourceforge.io). Semgrep is optional (`pip install semgrep`). Missing tools are skipped and the page says so.
- **Tree-sitter** is in the requirements. Without it a simpler parser is used, which finds fewer functions and less context.
- **GitHub.** Fix-commit mode reads the commit through GitHub's API, which allows 60 requests an hour without a token. Set `GITHUB_TOKEN` if you hit that. Downloaded files are cached in `demo/.cache/`.

What it does, all with the study's own code in `vulnctx/`: strip comments, extract context from the same file (up to 1,500 tokens), run the analysers on the file and keep the findings inside the function, build the six prompts (A, B, C, D, placebo context Bp, shuffled findings Cs), and send them with the study's model settings. The placebo context and shuffled findings are drawn from the study's own 500 functions, the same way the experiment made them. In fix-commit mode the version before the commit is treated as vulnerable and the version after as fixed, so only use commits that fix a security bug.

Answers from one run on one function are anecdotes, not results: the study found that the API models change their answer on 3–5% of identical prompts.

## Rebuild the replay data

```bash
python demo/build_demo_data.py --archive <unpacked vulnctx_results folder>
```

## Publish on GitHub Pages

`.github/workflows/pages.yml` publishes the replay page whenever `demo/index.html` or `demo/cases.json` changes on `main`. It runs `demo/build_site.py`, which wraps the page in a full HTML document. One-time setup: Settings → Pages → Source: **GitHub Actions**.
