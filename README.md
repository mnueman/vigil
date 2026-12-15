# Vigil: security review of pull requests with Claude Haiku

Vigil reviews a pull request for four things:

- vulnerabilities the change introduces;
- security bugs;
- code that weakens security elsewhere in the repository;
- deliberately malicious code (backdoors, exfiltration, obfuscation, supply-chain tricks, text written to manipulate the reviewer).

It works on any language, with the deepest coverage for Go. It reports security findings only, never style or operational issues. A hard per-PR cap (default $0.35) bounds the spend; typical PRs cost 1–3 cents on Haiku 5.5.

The GitHub/Git integration is out of scope. Vigil takes two revisions of a checkout (or a diff file) and writes text, JSON, SARIF 2.1.0 (for GitHub code scanning) or Markdown (for a PR comment).

The design is based on the research in `reports/AI security review of pull requests.md`, with notes in `research_notes/`.

## Usage

```
py -3 -m venv .venv && .venv/Scripts/pip install anthropic
ant auth login            # or set ANTHROPIC_API_KEY

python -m vigil review --repo /path/to/checkout --base origin/main --head pr-branch \
    --format md,sarif,json --out-dir out/ --fail-on high --fail-closed
python -m vigil review --diff change.patch --repo /path/to/checkout   # diff file, repo used for context
python -m vigil signals --repo ... --base ... --head ...                # deterministic layer only, no LLM
```

| Flag | Effect |
|---|---|
| `--max-usd` | Hard spend cap per PR. Planning drops extra samples first, then the lowest-risk review units, and reports `partial`. |
| `--min-severity` | Default `medium`. Non-malicious findings below this level are dropped; suspected malicious code is always reported. |
| `--use-pr-text` | Shows the PR title and body to the model. Off by default, because PR text is a known channel for manipulating the reviewer. Deterministic checks always scan it. |
| `--fail-on` | Exit 1 when a finding at or above this severity is reported. |
| `--fail-closed` | Exit 3 when the review is not `complete` (refusal, error or budget). |
| `--config` | TOML file of `ReviewConfig` fields. Load it only from a trusted location, never from the PR. |
| `--backend` | `anthropic` (SDK; uses prompt caching and structured outputs), or `claude-cli` (headless `claude -p`; used for testing on this machine). |

Statuses:

- `complete`: every unit was reviewed and every candidate verified.
- `partial`: the budget cut some units.
- `degraded`: a model call was refused or failed. Review those parts by hand.

Verified findings are `confirmed`. Serious candidates the verifier could not settle are `needs_review`.

## Pipeline

1. **Safe diff.** Vigil runs git read-only against the merge-base, with external diff, textconv and fsmonitor disabled. It never executes or loads anything from the PR, including its config.
2. **Deterministic signals** (free; `vigil/signals/`):
   - Hidden Unicode: bidi controls, tag characters, invisible characters, homoglyph identifiers.
   - Reviewer-manipulation text.
   - Secrets.
   - Per-language sink and source hints.
   - Malicious heuristics: exfiltration hosts, environment dumps, encoded blobs, time bombs, CI gating.
   - Go-specific checks: `go:generate`, cgo flags, build constraints, `init()` side effects, and a per-package capability diff (a package newly gaining network, exec or unsafe access).
   - `go.mod` and other manifest changes: replace directives, typosquats.
   - GitHub Actions script injection and `pull_request_target` misuse.
   - Evasion: scanner-suppression comments, `godebug` settings, fake "Code generated" headers.
   - Removed security controls, binary blobs in test directories, and vendored edits.
3. **Review units.** Changed regions, cut along whole Go and other declarations, are packed by directory with the riskiest first. Each unit also gets its own callers, callees and types from `git grep` at HEAD, plus a short repository profile.
4. **Hunting.** Four lens prompts run on every unit: injection, access control, crypto/secrets, and malicious intent. Each lens runs twice. Each prompt carries short checklists for the languages present, and all untrusted content is wrapped in nonce-tagged blocks. The output is structured JSON with evidence quotes.
5. **Evidence check.** Quoted code must exist in the file. A finding is re-anchored if its quote turns up at another line, and dropped if it quotes code that doesn't exist.
6. **Clustering and voting.** Matching candidates from different lenses, samples and signals are merged, and the agreement count feeds confidence.
7. **Hard exclusions.** DoS, rate limiting, ReDoS, memory safety in memory-safe languages, test-only code, docs, logging and hardening suggestions are dropped. This list repeats what the prompt says, because prompt-level exclusions leak.
8. **Verification.** Each cluster goes to a fresh-context call that sees the full changed regions plus related code and a short check for its category. The verdict is confirmed, rejected or uncertain. An uncertain verdict triggers one round that fetches the code the verifier asked for.
9. **Decision.** Calibrated confidence, the severity floor, deduplication, and folding of duplicate root causes. Unverified serious or malicious candidates are reported as `needs_review` rather than dropped.

## Benchmarks (`bench/`)

```
python bench/run_bench.py --suite dev --name myrun --backend claude-cli --case-workers 3
```

| Suite | Contents | Use |
|---|---|---|
| `dev` | 14 synthetic Go PRs: 10 vulnerable or malicious, 4 benign | Tuning |
| `cve` | 20 reverted real Go CVE fixes from late 2026 (past the model's training data), each paired with its fix as a benign control | Evaluation only |
| `heldout` | A blind set written separately | Evaluation only; never read or tuned on |

The case format and scoring rules are in `bench/README.md`. A finding counts as a hit when it is in the same file within ±5 lines of the expected issue.
