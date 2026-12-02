# An Empirical Evaluation of Program Context and Static Analysis Evidence for LLM-Based Software Vulnerability Detection

BTech Capstone, MIT-WPU

**[▶ Open the interactive demo](https://ritisha-404.github.io/capstone-primevul-research/)**: the framework, real cases with every model's recorded answers, and all results. To run the same pipeline on your own code, see [`demo/README.md`](demo/README.md).

---

## 1. Research Question

Does adding (a) program context and/or (b) static-analysis evidence to the prompt improve an LLM's ability to detect vulnerabilities in C/C++ functions, compared to showing the function alone?

## 2. Experimental Design

A controlled 2x2 experiment. Only the evidence in the prompt changes; the model, temperature, and output format stay fixed.

| Condition | Function code | Program context (Tree-sitter) | Static analysis (Cppcheck, Flawfinder, Semgrep) |
|-----------|:---:|:---:|:---:|
| **A** Baseline | yes | no | no |
| **B** Context | yes | yes | no |
| **C** Static analysis | yes | no | yes |
| **D** Combined | yes | yes | yes |

- **Models:** GPT-4.1 and GPT-4.1-mini, temperature 0 (TODO: confirm final model list)
- **Repeats:** 3 runs per condition
- **Metrics:** accuracy, precision, recall, F1, and paired-pair metrics (TODO: list the ones you actually report)

## 3. Dataset

- **Source:** PrimeVul (TODO: state clearly whether the final sample comes from PrimeVul or VulGate, and which split)
- **Sampling:** (TODO: sample size, class balance, random seed, filters applied)
- **Fields used:** `project`, `commit_id`, `target`, `func`, `cwe`, `idx`, `hash`, `size`, `message`
- **Context fetching (Conditions B/D):** source file is pulled from `raw.githubusercontent.com` at the recorded commit, cached locally, and dead repos fall back gracefully. A GitHub token is needed to avoid rate limits.

## 4. Repository Structure

```
.
├── inputs/                   # Sampled dataset and prepared prompt inputs
├── vulnctx/                  # Context extraction + static-analysis tooling
├── runs/                     # Raw per-run model outputs
├── run_gpt41mini.py          # Runner for GPT-4.1-mini experiments
├── colab_gpt_t0.ipynb        # Colab notebook for GPT-4.1 (T=0) runs
├── gpt41_t0_results.zip      # Packaged GPT-4.1 results
├── gpt41mini_t0_results.zip  # Packaged GPT-4.1-mini results
├── README_GPT41MINI.md       # Notes specific to the GPT-4.1-mini runs
└── requirements-min.txt      # Minimal dependencies
```

(TODO: add one line per file inside `inputs/`, `vulnctx/`, `runs/` once you confirm their contents.)

## 5. Setup

```bash
git clone https://github.com/prachie05/capstone-primevul-research.git
cd capstone-primevul-research
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-min.txt
export OPENAI_API_KEY=...        # required
export GITHUB_TOKEN=...          # required for context fetching (B/D)
```

Static-analysis tools (only for Conditions C/D) must be installed separately: Cppcheck, Flawfinder, Semgrep.

## 6. Reproducing the Experiments

```bash
# Example: GPT-4.1-mini (TODO: replace with the real flags from run_gpt41mini.py)
python run_gpt41mini.py --condition A --runs 3
```

- GPT-4.1 runs are executed through `colab_gpt_t0.ipynb`.
- See `README_GPT41MINI.md` for mini-specific details.
- Pre-computed outputs are in the two `*_results.zip` files, so you can inspect results without calling the API.

## 7. Results

(TODO: paste your final table.)

| Condition | Model | Accuracy | Precision | Recall | F1 |
|-----------|-------|---------:|----------:|-------:|---:|
| A | GPT-4.1-mini | | | | |
| B | GPT-4.1-mini | | | | |
| C | GPT-4.1-mini | | | | |
| D | GPT-4.1-mini | | | | |
| A-D | GPT-4.1 | | | | |

**Key findings** (TODO: 3 bullets max).

## 8. Limitations

- Function-level, C/C++ only; results may not transfer to other languages or repo-level detection.
- Single model family; prompt wording is fixed and not tuned per condition.
- Some repos or commits are unavailable, so context is missing for those samples.
- Possible training-data contamination, since PrimeVul functions come from public repos.

