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

## Why it is built this way (sources)

Each design choice comes from published evidence. The full argument, with 107 linked sources, is in `reports/AI security review of pull requests.md`. The raw notes (about 570 source URLs) are in `research_notes/`.

| Design choice | Evidence |
|---|---|
| Per-class lenses instead of one generic "find security bugs" prompt | Per-class prompts found dozens of true positives where a generic security-review prompt found one, and one generic run gave 3, 6 and then 11 findings on identical runs ([Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)). Small focused tasks beat one big prompt ([GitHub Security Lab Taskflow](https://github.blog/security/ai-supported-vulnerability-triage-with-the-github-security-lab-taskflow-agent/)). |
| Several samples, with votes as confidence | Bugbot ran 8 passes with majority voting and called voting "one of the most effective early quality improvements" ([Cursor](https://cursor.com/blog/building-bugbot)). Across five repeats, 134 of 158 true matches recurred in every run, while about half of unmatched findings appeared once ([arXiv 2606.15762](https://arxiv.org/abs/2606.15762)). Self-rated severity is "nearly random" ([Greptile](https://www.greptile.com/blog/make-llms-shut-up)). |
| Show the change in context (before/after, callers, callees) rather than asking "is this function vulnerable?" | Asked in isolation, small models answer near chance: Haiku 5.5 reached an MCC of +0.19 with 28% recall ([Recall Without Discrimination](https://arxiv.org/html/2602.17875v2)). Models choose the right member of a vulnerable/fixed pair only 5–13% of the time ([PrimeVul](https://arxiv.org/html/2403.18624v2)). Targeted callers and callees beat stuffing the context with code ([JitVul](https://arxiv.org/html/2503.03586v2)). |
| Separate fresh-context verifier, with short category-specific checks | A CWE-specific rubric plus a source-to-sink trace brought a 20B model to F1 0.88–0.90 on alert triage ([ZeroFalse](https://arxiv.org/html/2510.02534v1)). Verifying without the finder's reasoning, Trail of Bits found that "half of false positives collapse at this step" ([fp-check](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/fp-check/skills/fp-check/SKILL.md)). |
| Quoted code must exist (hallucination check) | Taskflow treats unsupported claims as likely hallucinations and moves checks into code ([GitHub Blog](https://github.blog/security/ai-supported-vulnerability-triage-with-the-github-security-lab-taskflow-agent/)). |
| "What not to report" list in the prompt, repeated as a code filter | Anthropic's security-review Action drops DoS, rate limiting, resource leaks, ReDoS and memory-safety terms in memory-safe languages with a deterministic pass ([findings_filter.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/findings_filter.py)). Cloudflare gives each specialist a "What NOT to Flag" list ([Cloudflare](https://blog.cloudflare.com/ai-code-review)). |
| Deterministic tripwires before any LLM call | Meta's LlamaFirewall resolves about 90% of inputs with regex before a Semgrep tier ([paper](https://arxiv.org/pdf/2505.03574)). Datadog's malicious-PR detection credits prompts, curated data and documented false positives more than newer models ([Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)). |
| Malicious-code signals: CI and publish scripts, binary test fixtures, capability changes | xz hid its payload in binary test fixtures and a release-only build script ([Russ Cox](https://research.swtch.com/xz-script)). The Nx compromise edited a publish script to exfiltrate a token ([Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)). A Go typosquat survived for three years through module-proxy caching ([Socket](https://socket.dev/blog/malicious-package-exploits-go-module-proxy-caching-for-persistence)). The Go capability diff follows [Capslock](https://github.com/google/capslock). |
| PR text hidden from the model; nonce-tagged untrusted input; never run PR code or config; no secrets in reach | A PR title injected into Anthropic's own security-review Action made it post `ANTHROPIC_API_KEY` and `GITHUB_TOKEN` ([CSA, "Comment and Control"](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/)). CodeRabbit ran a PR-supplied linter config and leaked its GitHub App key ([Kudelski Security](https://kudelskisecurity.com/research/how-we-exploited-coderabbit-from-a-simple-pr-to-rce-and-write-access-on-1m-repositories)). |
| Fail closed on refusal or error (status `degraded`) | A malicious package opened with refusal-bait text that made Claude refuse, so the payload was never read ([JFrog](https://research.jfrog.com/post/prompt-injection-vs-scanners/)). |
| Go-specific checks (parser differentials, `GODEBUG`, races) | [Trail of Bits on Go parsers](https://blog.trailofbits.com/2025/06/17/unexpected-security-footguns-in-gos-parsers/), [GODEBUG](https://go.dev/doc/godebug), [Uber on Go data races](https://www.uber.com/blog/data-race-patterns-in-go/), [gosec rules](https://github.com/securego/gosec/blob/master/RULES.md). |
| Haiku 5.5 cost model, prompt caching, structured outputs | [Anthropic pricing](https://platform.claude.com/docs/en/about-claude/pricing), [prompt caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching), [structured outputs](https://platform.claude.com/docs/en/build-with-claude/structured-outputs). |

Two parts came from this project's own measurements, not from prior work:
- **The removed-check rule.** When a change deletes a guard, the verifier must show the protection still exists elsewhere instead of dismissing the finding as theoretical. On the real-CVE suite this lifted PRs caught from 12/20 to 18/20, with no new false positives.
- **The second opinion.** When the verifier rejects, on a judgement call, a candidate that at least 3 of 4 hunting passes flagged, a second verifier decides.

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
