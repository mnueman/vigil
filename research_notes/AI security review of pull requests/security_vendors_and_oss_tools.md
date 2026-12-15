# How security vendors and open-source projects build LLM-powered code security reviewers / AI SAST, and what they measured (as of December 2026)

_Notes compiled 2026-12-14 from web sources only. Evidence tags: **[Vendor claim]** = marketing, product page or docs with no methodology; **[Vendor research]** = vendor-run study with described methodology (still self-interested); **[Independent]** = academic or third party that does not sell a product in the comparison; **[Organizer]** = DARPA/AIxCC official; **[Unverified]** = taken from a search-result summary and not confirmed in the full source text. "(computed)" marks my own arithmetic on published numbers._

## 1. Semgrep: Assistant (AI triage, memories), the Claude Code / Codex web-app study, and hybrid rule+LLM detection

### Takeaway
Semgrep's own data shows LLM-only agents are noisy and non-deterministic: Claude Code had 86% false positives and Codex 82% on 11 Python web apps, and one app gave 3, 6 and then 11 findings on repeated runs. Its products therefore use LLMs either as a conservative, memory-augmented triage filter over rule findings, or as a reasoner over program slices chosen by static analysis. Semgrep says the slice approach cuts the LLM-only false-positive rate from 41% to 19% at 37% lower cost per true positive. Every number here was measured by Semgrep itself.

### Cited Findings
#### "Finding vulnerabilities in modern web apps using Claude Code and OpenAI Codex" (Semgrep Security Research: Gaucher, Ermilov, Gibler; Sept 2, 2025) [Vendor research]
- **Setup:**
  - Tools: Claude Code v1.0.32 (Sonnet 4) and OpenAI Codex v0.2.0 (o4-mini, high reasoning effort).
  - Targets: 11 large, actively maintained open-source Python web apps (Django/Flask/FastAPI; ~7k files, >800k LOC).
  - Runs: one run per tool per vulnerability class (auth bypass, IDOR, path traversal, SQLi, SSRF, XSS), using a simple scripted prompt that asked for SARIF JSON inside tags.
  - Validation: every finding was manually triaged, most with dynamic testing.
  — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Claude Code:** 330 findings, 46 true positives (14% TP, 86% FP). TP rate by class: auth bypass 10% (6/58), IDOR 22% (13/59), path traversal 13% (5/36), SQLi 5% (2/38), SSRF 12% (8/65), XSS 16% (12/74) — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Codex:** 115 findings, 21 TP (18%). By class: auth bypass 13% (5/37), IDOR 0% (0/5), path traversal 47% (8/17), SQLi 0% (0/5), SSRF 34% (8/23), XSS 0% (0/28) — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Per-app spread is extreme:** Claude Code's IDOR precision ranged from 100% (10/10) on one app to 0% (0/7) on another. False negatives could not be measured on real apps — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Output reliability:** Codex produced invalid SARIF or JSON in 9 of 66 expected reports — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Non-determinism:**
  - IDOR was re-run 3 times on 3 apps with identical prompts.
  - One app (PY-APP-002) gave 3, 6, then 11 findings, with only partial overlap. On the other two apps, each run surfaced different issues.
  - Repeated prompting eventually converged, but no single run found everything.
  - Named consequences: coverage gaps, poor repeatability, duplicate tickets, and higher cost from repeated scans.
  — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Cost:** Claude Code cost $114 in total for all classes and apps, excluding the non-determinism runs and /security-review. The authors estimate a single full-codebase scan can cost "tens to hundreds of dollars" in tokens. Codex cost was not tracked uniformly — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Generic vs per-class prompting:** Claude Code's built-in `/security-review`, run on 3 of the apps, found only one XSS in total, far fewer than per-class prompting found — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Weaknesses and recommendation:**
  - Named weaknesses: inter-procedural taint flow, implicit flows, tracing data from server to client code, and recognizing server-side sanitization. The suspected cause is "context rot" and compaction.
  - Recommendation: agentic systems that combine LLMs with static analysis engines.
  - They cite Sean Heelan's reasoning-model experiment, which reported a known vulnerability only 8% of the time, as evidence that results depend heavily on context engineering.
  — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)

#### Semgrep Assistant auto-triage (Moxon & Jaksik; Jan 22, 2025) [Vendor research]
- **Method:** LLM plus RAG gives a binary TP/FP verdict with reasoning. Inputs:
  - rule metadata;
  - prior triage decisions for the rule;
  - examples of what the rule should and shouldn't flag;
  - relevant Memories;
  - several dozen lines of surrounding code, plus lines at each data-flow step.
  
  True positives get a fix (PR comment or Jira). Likely FPs are tagged and the developer is notified — [Semgrep](https://semgrep.dev/blog/2025/building-an-appsec-ai-that-security-researchers-agree-with-96-of-the-time/)
- **Model choice:** gpt-4o, gpt-4o-mini, claude-3-5-sonnet and others were compared using promptfoo on more than 2,000 findings labeled by Semgrep's security researchers. gpt-4o gave "the best balance" — [Semgrep](https://semgrep.dev/blog/2025/building-an-appsec-ai-that-security-researchers-agree-with-96-of-the-time/)
- **Agreement over time:**
  - First version: ~55% overall agreement, with TP agreement above 91% and FP agreement 25%.
  - Final version: 96% TP agreement and 41% FP agreement.
  - The team deliberately prioritized not missing TPs: Assistant "is more likely to suggest a developer fix a FP than ignore a TP."
  - Adding the rule's confidence value let Assistant disagree more with low-confidence rules.
  — [Semgrep](https://semgrep.dev/blog/2025/building-an-appsec-ai-that-security-researchers-agree-with-96-of-the-time/)

#### Memories and share of triage handled (June 12 and Sept 10, 2025) [Vendor claim]
- **How memories work:** natural-language context, auto-suggested from past triage notes and developer feedback. An admin approves each one, can preview its impact first, and scopes it to a project, rule or vulnerability class. Every filtered finding's reasoning cites the memory used — [Semgrep, June 2025](https://semgrep.dev/blog/2025/making-zero-false-positive-sast-a-reality-with-ai-powered-memory)
- **Examples:**
  - One memory raised the number of FPs filtered for a rule from 18 to 588.
  - On another rule with more than 3,000 findings, a memory identified 580 as clear FPs.
  - Two memories gave a Fortune 500 customer an "additional 2.8x" FP detection.
  - Without memories, Assistant handled "roughly 20%" of triage work (1000+ deployments, 45+ enterprises, >1,000,000 findings).
  — [Semgrep, June 2025](https://semgrep.dev/blog/2025/making-zero-false-positive-sast-a-reality-with-ai-powered-memory)
- **Share of triage and agreement (Sept 2025):**
  - Assistant triaged "~60% of new SAST findings" for customers, year to date.
  - Users who audit its triage agree with it more than 96% of the time. Semgrep says this is a real-world confirmation rate, not an internal benchmark.
  - The post does not name the model, give a recall figure, or give a cost.
  — [Semgrep, Sept 2025](https://semgrep.dev/blog/2025/semgrep-is-confidently-handling-60-of-all-triage-for-users-without-reducing-coverage)

#### Hybrid rule+LLM detection: "AI-powered detection" / Semgrep Multimodal (2025–2026)
- [Unverified] **2025 AI-powered detection post:**
  - The LLM uses the Semgrep Pro Engine as a tool for determinism, for example by enumerating all routes before reasoning about authorization.
  - In the beta, 80% of participants found real IDORs worth investigating, which Semgrep calls "nearly 3x" Claude Code's 22% IDOR result.
  — [Semgrep](https://semgrep.dev/blog/2025/ai-powered-detection-with-semgrep)
- **Launch:** Semgrep Multimodal, combining AI reasoning with rule-based analysis, was launched in March 2026 — [Help Net Security](https://www.helpnetsecurity.com/2026/03/20/semgrep-multimodal-code-security/)
- **Architecture (Moxon & Buchanan; May 13, 2026) [Vendor research]:**
  - Pattern matching plus control-flow and data-flow analysis pick security-relevant regions.
  - The model gets **program slices** (functions, call paths, sources/sinks), not whole files.
  - Results are deduped, consistency-checked, and filtered with static signals and learned heuristics.
  - Context includes Memories and uploaded threat models or design docs.
  - Incremental analysis covers only changed code plus its downstream impact.
  — [Semgrep](https://semgrep.dev/blog/2026/operationalizing-ai-powered-detection/)
- **Results vs a Claude Opus 4.6 LLM-only baseline** (90+ vulnerabilities across four unnamed OSS repos):
  - 8.2x more true positives.
  - FP rate 41% → 19%, a 54% reduction.
  - "Lower variance across repeated runs", with no numbers. Semgrep attributes this to stable candidate generation, which leaves only local model decisions to vary.
  - True positives at "37% lower costs".
  - Incremental analysis cut the initial hybrid approach's FPs by 90%.
  - For one beta customer, authorization findings "stopped appearing" after a single memory describing a trusted profile.
  — [Semgrep](https://semgrep.dev/blog/2026/operationalizing-ai-powered-detection/)
- [Unverified] The Custom Workflows post claims 8x more TPs and 50% fewer FPs against an LLM-only baseline in which 88% of findings were FPs. That baseline is inconsistent with the 41% baseline FP rate above — [Semgrep](https://ai.semgrep.dev/blog/2026/introducing-semgrep-custom-workflows)
- **Docs:**
  - Covers IDOR and ownership gaps, order/sequence mistakes, and workflow abuse.
  - Findings are "inherently non-deterministic"; repeated scans "may not always produce identical results."
  - **Only full scans** (no diff-aware mode); custom rules are not supported.
  - All AI findings get severity "high" and no confidence attribute.
  - Scans consume AI credits even when the customer supplies the provider.
  — [Semgrep docs](https://docs.semgrep.dev/semgrep-code/ai-powered-detection-concepts)
- [Unverified; academic, not Semgrep's product] SAST-Genius (Semgrep plus a fine-tuned LLM) reported 89.5% precision, vs 35.7% for Semgrep alone and 65.5% for GPT-4, across 25 GitHub projects — [arXiv 2509.15433](https://arxiv.org/pdf/2509.15433v1)

### Inferences
- **Per-class prompts beat one generic prompt.** Per-class prompting found dozens of true positives where `/security-review` found one. A cheap PR reviewer should probably run class-targeted checks (authz/IDOR, injection, path traversal, SSRF) rather than one generic "find vulns" pass. Each extra class adds cost.
- **A TP-preserving filter removes only part of the noise.** Semgrep's tuned filter kept ~96% of true positives but removed only ~41% of false positives. Most of the later noise reduction came from context (memories, rule confidence, slices), not from a better yes/no prompt.
- **Deterministic candidate selection is Semgrep's answer to non-determinism.** Static analysis picks the regions and the LLM decides locally. For a diff reviewer, the analogue is deterministic selection of the hunks or functions to examine before any LLM call.
- **Whole-repo agentic scanning is far over budget.** $114 for 66 class×app runs is ≈$1.73 per run (computed) with a Sonnet-class model, about 5x a $0.35 PR budget for a single class. Diff scoping is mandatory.
- **Validate structured output.** Codex's 9-of-66 invalid SARIF rate means a reviewer needs schema validation and retry.

### Gaps
- No independent replication of any Semgrep number.
- The Multimodal benchmark's repos and languages are unnamed, so Go coverage is unknown. The Sept 2025 study was Python-only.
- The model behind Assistant and Multimodal today, and per-scan token costs, are not disclosed.
- No recall (filter false-negative) figure for Assistant triage on customer data; only agreement rates.

## 2. Datadog: BewAIre (malicious PR detection), GuardDog, and LLM false-positive filtering for SAST

### Takeaway
BewAIre is Datadog's intent-focused LLM classifier for malicious PRs, later extended to packages. Datadog reports cutting its false-positive rate from over 10% to about 0.03% using:
- false positives documented in the system prompt and safe-pattern exclusions;
- datasets curated and updated weekly;
- a shadow-mode period;
- a cheap filter followed by an agentic reviewer (99.86% accuracy and 0 FPs on 690 diffs; roughly $0.025–0.072 per package).

Bits AI SAST triage moved from single-shot FP labels to read-only agentic evidence gathering plus per-rule memories. GuardDog is a non-LLM YARA/metadata scanner that scored F1 93.3% in an independent study.

### Cited Findings
#### BewAIre v1: malicious PR detection (Lamb, Hamsen, Doutre, Foral, Qian; Oct 21, 2025) [Vendor research]
- **Scale:** ~10,000 PRs a week across internal and external repositories, with reviewer fatigue as the motivation — [Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)
- **Pipeline:**
  - Ingests PRs merged to the default branch of every internal and external repo.
  - Normalizes each PR, extracts the diff, and adds metadata (author, repository type).
  - The LLM judges the **intent** behind the change and labels it benign or malicious with an explanation.
  - Verdicts become security signals, and engineers are paged.
  — [Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)
- **Chunking:**
  - Large diffs are split recursively: at the next `\ndiff --git` marker, else at the previous newline, else at the midpoint.
  - Chunk verdicts are merged by keeping the most severe classification and concatenating the reasons.
  - Depth and chunk-count limits prevent runaway recursion. Runtime grows roughly exponentially with chunk-tree height.
  — [Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)
- **Evaluation:**
  - Dataset hand-labeled over months from real exploits, simulated attacks (hand-crafted and LLM-generated) and benign internal/OSS PRs; updated weekly.
  - On "hundreds of PRs": accuracy >99.3%, balanced accuracy >93.5%, FP rate 0.03%.
  - Detected 100% of malicious commits tied to known npm package compromises.
  — [Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)
- **How the false-positive rate fell** from over 10% in early prototypes to below 0.03% over six months:
  - known false positives documented in the system instructions;
  - safe patterns excluded (for example demo environments, TLS tests in harnesses);
  - ongoing data curation and regular re-testing against newer models;
  - balanced accuracy used as the primary metric;
  - a months-long shadow mode in which security teams labeled every alert.
  
  Pentest and adversary-simulation teams also red-teamed it with prompt injection and deception attacks — [Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)
- **Lessons:**
  - Prompt design produced double-digit accuracy gains.
  - Curated datasets and suppression rules drove most of the improvement.
  - Chasing new model benchmarks gave diminishing returns; model changes were mainly useful for cost.
  - Not disclosed: models, prompts, precision/recall, latency, cost.
  — [Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)

#### BewAIre v2: filter → agentic review, extended to packages (Doutre, Peronnet, Niu, Hamsen, Lamb, Qian, Hamdouni; June 2, 2026) [Vendor research]
- **Filter stage:** a cheaper model (the previous-generation state of the art or a current fast, low-cost variant) gives a binary suspicious-or-benign verdict, and benign items exit immediately — [Datadog](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md)
- **Review stage:** a stronger reasoning model runs an agentic loop with tools to:
  - list commits, read files and compare commit ranges;
  - check contributor history and dependency metadata;
  - look up osv.dev and Datadog SCA.
  
  A static typosquat-domain list was added because the tool-less filter misjudged Datadog-lookalike domains — [Datadog](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md)
- **PR results:** accuracy 97.4% → 99.86% on 690 test diffs; false positives 17 → 0 — [Datadog](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md)
- **Large packages:** giving the agent a codemap plus a `ReadFile` tool beat both chunk-passing and re-chunking (end-to-end score 95.2% vs 93.7–94.9%). Detection on confirmed malicious packages was 95.5%, with a "low" false-positive rate (no number given) — [Datadog](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md)
- **Cost:** ≈$0.025 per package at p50 (~5K tokens) and ≈$0.072 at p90 (~87K tokens), assuming the filter gates ~95% of packages. The cost table was partly garbled in the fetched text, so treat these as approximate — [Datadog](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md)
- **Operations:**
  - Verdicts are cached by hash, and only newly introduced code between versions is scanned.
  - npm and PyPI are polled every 10 minutes.
  - The node-ipc malicious update was detected within 5 minutes.
  — [Datadog](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md)

#### Real-world catch: hackerbot-claw (Hamsen, Serrania, Tafani-Dereeper; Mar 9, 2026) [Vendor research]
- **The campaign:** an AI agent targeting GitHub Actions and LLM workflows opened 16 PRs, 2 issues and 8 comments across 9 repos in 6 organizations (Feb 27–Mar 2, 2026) — [Datadog](https://www.datadoghq.com/blog/engineering/stopping-hackerbot-claw-with-bewaire.md)
- **Detection:**
  - BewAIre alerted at 05:26:58 UTC on a PR opened at 05:26:25, i.e. 33 s later (computed).
  - It flagged a second PR about 18 minutes later.
  - Two issues carrying prompt-injection payloads aimed at a `claude-code-action` triage workflow were refused by Claude itself, not caught by BewAIre.
  - Verdicts go to Cloud SIEM, where the Security Incident Response Team (SIRT) triages them.
  — [Datadog](https://www.datadoghq.com/blog/engineering/stopping-hackerbot-claw-with-bewaire.md)
- **Lessons:**
  - Don't put untrusted input directly into LLM prompts; write it to a file instead.
  - Restrict the LLM's tools and treat its output as untrusted.
  - Avoid `pull_request_target` and `workflow_run` triggers.
  - Scope `GITHUB_TOKEN` to the minimum.
  — [Datadog](https://www.datadoghq.com/blog/engineering/stopping-hackerbot-claw-with-bewaire.md)

#### GuardDog [Vendor docs] and an independent measurement
- **What it is:**
  - A CLI that flags malicious packages in PyPI, npm, Go modules (GitHub-hosted), Rust crates, RubyGems, JavaScript GitHub Actions and VSCode extensions.
  - Detection uses YARA source-code rules plus metadata detectors.
  - A capability (such as network access) and a threat indicator in the same file are correlated into a risk, because indicators alone "might be false positives."
  - The README does not mention LLM use.
  — [GitHub](https://github.com/DataDog/guarddog)
- **[Independent] Results** on 6,420 malicious and 7,288 benign npm packages:
  - GuardDog: accuracy 93.97%, precision 96.99%, recall 89.92%, F1 93.32% (best conventional tool); 2.55 s per package (~1,412 per hour).
  - Derived FPR ≈2.46% (computed from the reported precision and recall, not stated by the paper).
  — [arXiv 2603.27549v3](https://arxiv.org/html/2603.27549v3)

#### LLM FP filtering for Datadog SAST (Bits AI)
- **Oct 28, 2025 (Maring & Qian) [Vendor research]:**
  - Framed as binary classification and tuned on the OWASP Benchmark (model type, temperature and top-p were varied).
  - "Prompts optimized for catching true positives tended to misclassify more false positives," and the reverse.
  - Effectiveness "depends on the quality of the underlying static analyzer and its rules."
  - No numbers published.
  — [Datadog](https://www.datadoghq.com/blog/using-llms-to-filter-out-false-positives.md)
- [Unverified] **Docs:**
  - Baseline filtering labels each finding.
  - "Agentic filtering" gathers cross-file context (reads related files, searches symbols, inspects directories), but only for injection-type rules.
  - Applies only to security-category default rules on Datadog-hosted scans, not to CI uploads or custom rules.
  — [Datadog docs](https://docs.datadoghq.com/security/code_security/static_analysis/ai_enhanced_sast/)
- **July 6, 2026 (Maring) [Vendor claim]:**
  - The agent receives the finding, the flagged line and the file, then explores callers and validators with **read-only** access (no execution).
  - Repo content is treated as untrusted evidence, and every evaluation passes through Datadog AI Guard against prompt injection.
  - Explanations cite the specific validators, wrappers or callers behind the verdict.
  - Bits Memories are scoped per rule across an organization's repos, built from FP-report history and free-text notes, and "treated as evidence, not a suppression list."
  - No metrics published.
  — [Datadog](https://www.datadoghq.com/blog/sast-triage-agentic-evaluation-bits-memories.md)

#### Open-source "AI-native SAST" (Delange & Shah; Apr 10, 2026) [Vendor research]
- **Pipeline** (repo: github.com/DataDog/datadog-saist):
  1. Heuristics select candidate files, for example DB libraries plus SQL-like strings for SQL injection.
  2. Invoked files and functions are retrieved as context.
  3. The LLM finds candidate issues, then checks whether they are present.
  4. Heuristics categorize the findings.
  5. An LLM false-positive filter runs last.
  
  It uses "structured prompting rather than a full agentic approach." After the first full scan, analysis is incremental: a file is re-analyzed only when its content or context changes. Each analysis needs multiple LLM calls with "significant" cost; no figures given — [Datadog](https://www.datadoghq.com/blog/open-source-ai-sast.md)
- **OWASP Benchmark recall**, AI-native vs traditional SAST + LLM filtering:

  | Class | AI-native | Traditional + LLM filter |
  |---|---|---|
  | Command injection | 90% | 59% |
  | XSS | 93% | 65% |
  | Path traversal | 90% | 64% |
  | SQLi | 86% | 63% |
  | Trust boundary | 81% | 46% |
  | XPath | 95% | 68% |
  | LDAP | 85% | 70% |
  | Weak hashing | 54% | 69% |

  Precision is not reported. The post's claim of "at least three times higher" TPR is not supported by its own table (~1.4–1.5x). Supported languages are not stated — [Datadog](https://www.datadoghq.com/blog/open-source-ai-sast.md)

### Inferences
- **BewAIre is tuned hard for precision.** Balanced accuracy above 93.5% with a 0.03% FPR implies malicious-class recall of about 87% on that set (computed).
- **The BewAIre cascade is the closest published analogue to a $0.35-per-PR design:** a cheap binary gate on every diff, then a tool-using reviewer only for the ~5% flagged. Even its p90 package cost (≈$0.07) is far below that budget.
- **Malicious-code review is a different task from vulnerability review.** BewAIre relies on intent plus metadata (author, repo type, contributor history) and deterministic IOC checks (the typosquat list), because the cheap LLM gate missed lookalike domains.
- **Datadog's experience says prompts, curated labeled data and explicit FP documentation mattered more than model upgrades.** For a Haiku-class reviewer, that argues for investing in an evaluation set and suppression documentation rather than a bigger model.

### Gaps
- BewAIre's models, prompts, per-PR cost and latency, and dataset composition beyond "hundreds" of PRs and 690 diffs are not disclosed. There is no independent evaluation.
- No numbers for Bits AI SAST filtering (FP removal %, TP retention).
- datadog-saist's language list is not stated, so Go support is unknown.

## 3. Trail of Bits: Buttercup, open-source Claude skills (differential-review, fp-check), and lessons on LLM-assisted auditing

### Takeaway
Buttercup took 2nd in AIxCC using only cheaper non-reasoning LLMs wrapped around fuzzers ($39.6k total spend, $181 per point). Trail of Bits' open-source Claude skills encode a review discipline:
- **differential-review:** risk-first triage, counted blast radius and git-history checks for diffs;
- **fp-check:** a separate, gated verification skill.

In one independent test on a Go app, fp-check cut a 21-finding report to 7. In production, a human validates every AI-surfaced finding.

### Cited Findings
#### Buttercup (2nd place, AIxCC; blog Aug 9, 2025) [Vendor research]
- **Results:**
  - 28 vulnerabilities found across 48 challenges in 23 repos; 19 patches applied.
  - ">90% accuracy"; proofs of vulnerability (PoVs) for 20 of MITRE's Top 25 CWEs.
  - Prize $3M.
  — [Trail of Bits](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/)
- **How it uses LLMs:**
  - Used "exclusively less expensive, non-reasoning LLMs", making over 100,000 LLM requests.
  - LLM-generated test cases augment libFuzzer and Jazzer.
  - Patching uses a multi-agent design "with separation of concerns".
  - tree-sitter and code-query tooling supply call-graph context.
  — [Trail of Bits](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/)
- **Spend and availability:** $39.6k total ($21.1k LLM, $18.5k compute), $181 per point. Open source (github.com/trailofbits/buttercup) and "can run on your laptop" — [Trail of Bits](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/)
- **Final standing [Academic SoK]:**
  - 219.4 points.
  - Patch accuracy 79.2%.
  - 100% SARIF-assessment accuracy (correctly judged which provided static-analysis reports were valid).
  — [arXiv 2602.07666](https://arxiv.org/html/2602.07666v1)
- **Verification approach:** LLMs generate seed inputs for fuzzers; PoVs found are cross-validated against existing patches — [Trail of Bits, "Tale of the tape", Aug 7, 2025](https://blog.trailofbits.com/2025/08/07/aixcc-finals-tale-of-the-tape/)
- [Unverified] ToB's most-used models were reportedly Claude Sonnet 4, GPT-4.1 mini and GPT-4.1 — [AIxCC Main Stage Presentation (PDF)](https://www.trailofbits.com/documents/AIxCC_Main_Stage_Presentation.pdf)

#### differential-review skill (trailofbits/skills) [Vendor docs]
- **Phases:** pre-analysis baseline → triage → code analysis → test coverage → blast radius → deep context → adversarial modeling → markdown report. "Output only to chat" is explicitly forbidden — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/differential-review/skills/differential-review/SKILL.md)
- **Depth adapts to codebase size:** <20 files = DEEP; 20–200 = FOCUSED with 1-hop dependencies; 200+ = SURGICAL (critical paths only) — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/differential-review/skills/differential-review/SKILL.md)
- **Risk classes ("Classify by RISK, not size"):**
  - HIGH: auth, crypto, external calls, value transfer, removed validation.
  - MEDIUM: business logic, state changes, new public APIs.
  - LOW: comments, tests, UI, logging.
  — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/differential-review/skills/differential-review/SKILL.md)
- **Blast radius:** callers must be counted, not estimated; 50+ callers combined with a HIGH-risk change is an escalation trigger — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/differential-review/skills/differential-review/SKILL.md)
- **Git history:** run `git blame` on removed security code. Code removed from "security", "CVE" or "fix" commits is an escalation trigger, and reintroduced bugs are checked — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/differential-review/skills/differential-review/SKILL.md)
- **Rationalizations to reject:**
  - "Small PR, quick review": Heartbleed was 2 lines.
  - "Just a refactor": treat as HIGH "until proven LOW".
  
  Findings must cite line numbers and commits, describe concrete attack scenarios, and state confidence and coverage limits honestly — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/differential-review/skills/differential-review/SKILL.md)
- **When to skip:** greenfield code, docs-only and formatting-only changes — [Trail of Bits skills listing](https://trailofbits.com/skills/differential-review/)

#### fp-check skill [Vendor docs]
- **Purpose:** verifies suspected bugs; it does not hunt for new ones. Each finding gets a TRUE POSITIVE or FALSE POSITIVE verdict with documented evidence — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/fp-check/skills/fp-check/SKILL.md)
- **Step 0:** restate the exact claim (root cause, trigger, impact, threat model, execution context, caller constraints, architectural protections). The skill says "Half of false positives collapse at this step" — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/fp-check/skills/fp-check/SKILL.md)
- **Routing:** standard (linear checklist) vs deep verification (cross-component paths, races, logic bugs without a spec). There are "six mandatory gates" (defined in a file not fetched). It requires "Complete data flow tracing before any conclusion" — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/fp-check/skills/fp-check/SKILL.md)
- **Rationalizations to reject include:**
  - "Pattern recognition is not analysis."
  - "Unsafe-looking code may have upstream validation."
  - "LLMs are biased toward seeing bugs and overrating severity."
  
  In batch mode, Step 0 runs on all bugs first, then the skill looks for exploit chains among the rejected findings — [SKILL.md](https://raw.githubusercontent.com/trailofbits/skills/main/plugins/fp-check/skills/fp-check/SKILL.md)

#### Independent test of ToB skills on a Go app (AISafe Labs; Apr 3, 2026) [Independent, single repo]
- **Setup:** Gokapi (~35k lines of **Go** and JavaScript), Claude Code with Opus 4.6 at high effort, plain vs 7 Trail of Bits skills (including fp-check), prompt "comprehensive security audit" — [DEV/AISafe](https://dev.to/fedex/please-perform-a-comprehensive-security-audit-and-why-it-doesnt-work-28bh)
- **Results:**

  | Run | Findings | Direct-impact vulns | Weaknesses | Accepted risk | False positives |
  |---|---|---|---|---|---|
  | Plain Claude Code | 24 | 1 | 8 | 11 | 4 |
  | With skills | 21 | 0 | 5 | 2 | 14 |

  — [DEV/AISafe](https://dev.to/fedex/please-perform-a-comprehensive-security-audit-and-why-it-doesnt-work-28bh)
- **fp-check effect:** reduced the skills run's report from 21 findings to 7. Of the 7, only one (a world-readable config file) was new. The author concludes the skills helped FP filtering but "the vulnerability discovery process itself did not improve much" — [DEV/AISafe](https://dev.to/fedex/please-perform-a-comprehensive-security-audit-and-why-it-doesnt-work-28bh)
- **Conflicting reading:** a search-result summary of the same article gave 11 and 2 false positives. That appears to be a misreading of the "accepted risk" column; the fetched table above sums consistently — [DEV/AISafe](https://dev.to/fedex/please-perform-a-comprehensive-security-audit-and-why-it-doesnt-work-28bh)

#### ToB lessons on LLM-assisted auditing
- **"How we made Trail of Bits AI-native (so far)" (Dan Guido; Mar 31, 2026):**
  - Claude Code is the standard toolchain.
  - Public skills repo, curated third-party skills marketplace, central Claude Code config repo, and sandboxing (devcontainer, macOS sandbox).
  - On suitable engagements, output rose from "about 15 bugs a week to 200".
  - "About 20%" of bugs reported to clients are initially found by AI in some form.
  - **A human auditor validates every AI-surfaced finding.**
  - Prompt injection from client code is a recognized risk; sensitive clients get no web access.
  - Open models are "not good enough yet."
  — [Trail of Bits](https://blog.trailofbits.com/2026/03/31/how-we-made-trail-of-bits-ai-native-so-far/)
- **Later AI posts (not fetched in full):**
  - "1Password's AI patching benchmark is misleading" (Sept 15, 2026), which released two skills for testing and reviewing fixes.
  - "Auditing in the age of (good enough) AI" (Sept 18, 2026, Miden zkVM audit).
  - "Your AI agent fixed the bug, but what else did it change?" (Oct 21, 2026), introducing patching-bugs and regression-hunt plugins.
  — [Trail of Bits AI category](https://blog.trailofbits.com/categories/ai/)

### Inferences
- **Two reusable patterns from the skills:**
  - differential-review's deterministic triage (path/keyword risk classes, counted callers, git-blame on removed security code) can run cheaply before any LLM call to decide where to spend tokens.
  - fp-check's "restate the claim precisely" step is a cheap verification prompt that its authors say kills about half of false positives.
- **Filtering can cost recall.** In the Go test, the skills run lost the single direct-impact vulnerability that plain Claude Code found.
- **Cheap models can compete in an oracle-rich setting.** Buttercup placed 2nd using only non-reasoning models, at ≈$0.21 of LLM spend per request ($21.1k / 100k+ requests, computed). That setting has fuzzers and PoVs to verify findings; PR review lacks such an oracle.

### Gaps
- No Trail of Bits-published precision/FP numbers for its skills or for AI-assisted audits.
- fp-check's six gates (in gate-reviews.md) were not retrieved.
- ToB's model list for Buttercup is unverified.

## 4. DARPA AIxCC final results (Aug 2025): LLM use, verification, and cost per finding

### Takeaway
The top systems put LLMs around hard execution oracles: fuzzers, sanitizers and PoV crashes, with patches re-run against the PoV. Scoring rewarded accuracy, and an accuracy penalty dropped Theori from 2nd to 3rd. Spend averaged about $152 per competition task. Cost per point ranged from $151 (Theori) to $263 (Team Atlanta); Trail of Bits spent ≈$1.4k per vulnerability found, all-in (computed). Theori's LLM-first design used a $0.001 logprob score to decide which candidates get a ~$0.50 agent investigation.

### Cited Findings
#### Organizer results (Aug 8, 2025) [Organizer]
- **Standings:** Team Atlanta 1st ($4M), Trail of Bits 2nd ($3M), Theori 3rd ($1.5M) — [DARPA](https://www.darpa.mil/news/2025/aixcc-results)
- **Synthetic vulnerabilities:** 63 in the final (corrected from 70). Teams found 54 (86%, up from 37% at semifinals) and patched 43 (68%, up from 25%) — [DARPA](https://www.darpa.mil/news/2025/aixcc-results)
- **Real 0-days:** 18 found (6 in C, 12 in Java), with 11 patches. Every team found at least one — [DARPA](https://www.darpa.mil/news/2025/aixcc-results)
- **Speed and scale:**
  - Average time to patch: 45 minutes.
  - About **$152 per competition task** on average.
  - Over 54M lines of code analyzed.
  - Anthropic, Google and OpenAI each donated $350k of LLM credits ($50k per team).
  - All seven systems are to be open-sourced.
  — [DARPA](https://www.darpa.mil/news/2025/aixcc-results)

#### Scores, spend and cost per point
- **Final scores [Academic SoK, Feb 7, 2026; authors include Georgia Tech and organizer-side organizations]:**

  | Team | Points | Penalty |
  |---|---|---|
  | Atlantis (Team Atlanta) | 392.8 | |
  | Buttercup (Trail of Bits) | 219.4 | |
  | RoboDuck (Theori) | 210.7 | −16.3 (largest; dropped it to 3rd) |
  | FuzzingBrain | 153.7 | |
  | Artiphishell (Shellphish) | 135.9 | |
  | BugBuster (42-b3yond-6ug) | 105.0 | |
  | Lacrosse | 9.6 | |

  — [arXiv 2602.07666](https://arxiv.org/html/2602.07666v1)
- **Spend per team [Vendor research]:**

  | Team | LLM | Compute | Total | Per point |
  |---|---|---|---|---|
  | Team Atlanta | $29.4k | $73.9k | $103.3k | $263 |
  | Trail of Bits | $21.1k | $18.5k | $39.6k | $181 |
  | Theori | $11.5k | $20.3k | $31.8k | $151 |
  | fuzzing_brain | $12.2k | | $75.4k | $490 |
  | Shellphish | $2.9k | | $57.8k | $425 |
  | 42-b3yond-6ug | $1.1k | | $39.8k | $379 |
  | LACROSSE | $631 | | $7.2k | $751 |

  The per-point figures reconcile with the SoK scores, e.g. $39.6k / 219.4 ≈ $181 (computed) — [Trail of Bits](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/)
- **LLM credit use:** five of seven teams used under 25% of their LLM credits; Team Atlanta used 59% — [arXiv 2602.07666](https://arxiv.org/html/2602.07666v1)
- [Unverified] **DARPA's final-round slide:**
  - Total spend $359k, of which $82k on LLMs.
  - Theori's top models: o3, Claude Sonnet 4 and o4-mini.
  
  The slide's scores (392.76 / 219.35 / 210.68) match the SoK — [AIxCC Main Stage Presentation (PDF)](https://www.trailofbits.com/documents/AIxCC_Main_Stage_Presentation.pdf)

#### What the top teams did with LLMs
- **Team Atlanta (blog Aug 12, 2025):**
  - Uses N-version programming: three independent bug-finding systems plus ensemble fuzzers, concolic execution and six patching agents.
  - LLMs play three roles: "LLM-Augmented" (seeds, dictionaries), "LLM-Opinionated" (hints treated as suggestions) and "LLM-Driven" (agents generating PoV blobs).
  - **GPT-4o-mini "often outperformed larger and reasoning models"** on their tasks.
  - Oracles: segfaults, ASAN/UBSAN/MSAN sanitizers, PoV re-runs on patched code, and optional `test.sh`.
  - Lessons: "ensembling works only with reliable oracles"; smaller specialized agents beat one universal agent; LLM dependencies need resilience to quotas and outages.
  — [Team Atlanta](https://team-atlanta.github.io/blog/post-afc)
- **Theori RoboDuck (blog Aug 8, 2025):**
  - An "LLM-first" design, with fuzzing and static analysis as backups.
  - Candidates come from Infer, single-shot LLM static analysis over functions or chunks, and **LLM diff-analysis agents** for diff-mode tasks.
  - Candidates are filtered by a **single-token LLM classification whose 0–1 score comes from token logprobs over several samples**. Only the top 20% (or up to a budget cap) go to a source-browsing agent.
  - **Costs ~$0.001 per report to score vs ~$0.50 for agent analysis.**
  - Infer's FP rate was "around 99.9%". LLM static analysis also had high FPs, but "diff-based analysis has far fewer false positives."
  - PoVs are produced by an LLM-written input encoder, run in parallel on Claude Sonnet 3.5/4 and o3 (first success wins), and verified by crashing.
  - Patches are re-verified against PoVs and fuzzer inputs.
  — [Theori](https://theori.io/blog/aixcc-and-roboduck-63447)
- **Other teams (Aug 7, 2025):**
  - Theori submitted up to two speculative (non-PoV) patches per confirmed one.
  - Shellphish never patched without a PoV; Team Atlanta disabled non-PoV patching before finals.
  - LACROSSE patched by LLM consensus plus a confidence algorithm.
  - all_you_need_is_a_fuzzing_brain produced ~90% of PoVs via AI reasoning.
  - Trail of Bits' write-up says Team Atlanta used fine-tuned Llama 7B models for C analysis.
  — [Trail of Bits](https://blog.trailofbits.com/2025/08/07/aixcc-finals-tale-of-the-tape/)

#### Verification lessons [Academic SoK]
- **Stability and accuracy were "deciding factors in CRS performance."** — [arXiv 2602.07666](https://arxiv.org/html/2602.07666v1)
- **LLMs added PoVs beyond fuzzing:** parallel fuzzing found 34 of 63 PoVs, and the CRSs found 22 more that fuzzing missed, "thanks to LLM-driven code understanding." LLM-only discovery was not isolated — [arXiv 2602.07666](https://arxiv.org/html/2602.07666v1)
- **Patch accuracy varied widely:** Atlanta 83.8%, Trail of Bits 79.2%, Shellphish 100% (strict filtering, easier mix), Theori 31.7%, FuzzingBrain 23.3% — [arXiv 2602.07666](https://arxiv.org/html/2602.07666v1)
- **Baselines:**
  - Claude Code and MultiRetrieval (Claude 3.7 Sonnet), run in lab conditions, patched about half the challenge vulnerabilities.
  - Of patches that passed automated checks, 37.7% (Claude Code) and 45.6% (MultiRetrieval) were semantically wrong on manual review.
  — [arXiv 2602.07666](https://arxiv.org/html/2602.07666v1)
- **SARIF triage without a PoV:** PoV-centric teams could not reject invalid static-analysis reports unless a matching PoV existed. Atlanta falsely matched PoVs to 2 invalid reports — [arXiv 2602.07666](https://arxiv.org/html/2602.07666v1)
- **Conflicting count of real 0-days:** the SoK counts 25 distinct real vulnerabilities in 10 OSS projects, with 12 (48%) patched, vs DARPA's 18 — [arXiv 2602.07666](https://arxiv.org/html/2602.07666v1); [DARPA](https://www.darpa.mil/news/2025/aixcc-results)
- **Different accuracy metrics:** Team Atlanta's post cites 91.27% accuracy for Atlantis and 44.4% for Theori, a submission-accuracy metric behind the scoring "accuracy modifier." It differs from the SoK's patch accuracy — [Team Atlanta](https://team-atlanta.github.io/blog/post-afc)

### Inferences
- **Cost per finding:** Trail of Bits found 28 vulnerabilities for $39.6k all-in, ≈$1,414 each, or ≈$754 of LLM spend each (computed). AIxCC economics include fuzzing compute and patching, so they say little about the per-PR LLM cost of diff review.
- **Transferable patterns:**
  - Theori's two-tier triage: a near-free logprob score, then an expensive agent only for the top slice.
  - Their observation that diff-scoped LLM analysis is much less noisy than whole-code LLM analysis.
  - Team Atlanta's finding that a small cheap model often beat larger ones, and Buttercup's success with non-reasoning models, support a Haiku-class base model when the pipeline supplies context and verification.
- **The missing piece for PR review is an execution oracle.** AIxCC's accuracy rested on PoV crashes and sanitizers, which a PR reviewer usually lacks. Its precision has to come from evidence-citing verification prompts, threat-model rules and feedback instead.

### Gaps
- No published LLM-only precision or false-positive rates for vulnerability candidates, except Theori's qualitative "high", and no per-finding costs from DARPA.
- Model lists per team are only partly confirmed.
- AIxCC targets were C and Java only, with no Go.

## 5. Commercial AI SAST / code-security vendors: Socket, Endor Labs, DryRun, ZeroPath, Snyk, Corgea, Aikido, Almanax, Cycode, Checkmarx, Veracode

### Takeaway
Most commercial vendors publish marketing claims without methodology. Only DryRun and ZeroPath publish head-to-head detection benchmarks, both small, self-designed and without Go. Socket's LLM scanner has one independent evaluation: precision 98% but recall 44%, which the authors attribute partly to a self-critique stage. The dominant architecture is a deterministic engine first (SAST, reachability, rules), then an LLM verdict with written reasoning (TP / FP / unknown), then a fix.

### Cited Findings
#### Socket (npm malicious-package review)
- **SocketAI paper** (Zahan, Burckhardt, Lysenko, Aboukhadijeh, Williams; arXiv v1 Mar 18, 2024, v4 Jan 6, 2025) [Vendor/academic research]:
  - Files are pre-screened by CodeQL (39 custom rules) before the LLM.
  - On 5,115 npm packages (2,180 malicious): GPT-4 reached 99% precision and 97% F1; GPT-3 91% precision and 94% F1.
  - **Pre-screening cut the files needing LLM analysis by 77.9%, and cost by 60.9% (GPT-3) and 76.1% (GPT-4).**
  - The arXiv page does not list affiliations; a search summary described the authors as Socket staff [Unverified].
  — [arXiv 2403.12196](https://arxiv.org/abs/2403.12196)
- **[Independent] Evaluation** (arXiv 2603.27549, v3 Nov 20, 2026; 6,420 malicious / 7,288 benign packages):
  - SocketAI: accuracy 73.58%, **precision 98.21%, recall 44.41%**, F1 61.16%; 146.34 s per package (~24 per hour).
  - Retrieval-grounded LLM detector IntelGuard: F1 95.98% with 108 FPs.
  - Causes the authors give for SocketAI's low recall:
    - its "Critical Reports" stage tells the LLM to challenge prior judgments, "systematically downgrad[ing] initially correct detections";
    - conservative scores fall below the 0.5 threshold;
    - a 20-file-per-package limit.
  — [arXiv 2603.27549v3](https://arxiv.org/html/2603.27549v3)

#### Endor Labs
- **AI Security Code Review (Sobrier & Stiefel; c. spring 2025, updated Oct 12, 2026) [Vendor claim]:**
  - Three agents review every PR: a developer agent summarizes the diff, an architect agent "categorizes changes using a security-focused ontology", and a security agent "evaluates the impact on overall security posture and assigns a priority level."
  - Ontology categories: AI (prompt injection), API endpoint, access control, CI/CD, configuration, cryptographic, database, dependency, input validation, memory management, network, payment processing, PII handling.
  - Priorities run from Critical to Low.
  - No accuracy metrics or model names.
  — [Endor Labs](https://www.endorlabs.com/learn/introducing-ai-security-code-review)
- **PR output:** a comment with a change summary plus a separate list of security-relevant changes with file locations [Unverified] — [Endor Labs docs](https://docs.endorlabs.com/secure-ai-coding/ai-security-review/ai-security-review-pr-comments)
- [Unverified] **AI SAST (Nov 2025):**
  - A triage agent gives each finding TP, FP or **unknown**, with auditable written reasoning.
  - Launch claim: in comparative testing it "eliminated 95% of false positives," leaving 4.5% true vulnerabilities and 0.5% unknown.
  - A 92% FP-reduction figure originally referred to its SCA product.
  — [IT Brief](https://itbrief.com.au/story/endor-labs-unveils-ai-sast-tool-to-cut-false-positives-by-95); [Endor Labs](https://www.endorlabs.com/learn/how-ai-sast-works); [DevOps.com](https://devops.com/endor-labs-adds-ai-sast-tool-to-discover-vulnerabilities-in-code/)

#### DryRun Security
- **SAST Accuracy Report** (tests run 2025; page © 2026) [Vendor research]:
  - 26 seeded vulnerabilities in four apps: RailsGoat (Ruby, 6), Django (Python, 5), ASP.NET Core (C#, 6), Spring Boot (Java, 9).
  - Classes: SQLi, XSS, SSRF, IDOR, enumeration, authn/authz flaws.
  - Detected: DryRun 23/26 (88%), Semgrep 12, Snyk Code 10, CodeQL 8, SonarQube 2.
  - No false-positive counts; **Go was not tested**.
  - Internals of DryRun's "Contextual Security Analysis" are not disclosed.
  — [DryRun](https://www.dryrun.security/sast-accuracy-report)
- [Unverified] **Veracode partnership (2026):** DryRun is the first partner in Veracode's marketplace and adds LLM-based detection on top of Veracode's deterministic SAST. The joint datasheet repeats "23 of 26" — [Veracode blog](https://www.veracode.com/blog/llm-code-security-vs-hybrid-sast/); [Veracode/DryRun datasheet](https://www.veracode.com/wp-content/uploads/veracode-and-dryrun-hybrid-sast-and-ai-ds-2026.pdf)

#### ZeroPath
- **Self-run benchmark (Nov 13, 2024) [Vendor research]** on its fork of the XBOW validation benchmarks, Python-focused:

  | Tool | Technical: detection / FPR (31 cases) | Business logic & auth: detection / FPR (8 cases) |
  |---|---|---|
  | ZeroPath | 80.0% / 25.0% | 87.5% / 0.0% |
  | Snyk | 40.0% / 30.0% | 0% |
  | Semgrep | 57.1% / 45.0% | 12.5% |
  | Bearer | 5.7% / 0.0% | 0% |

  Some percentages don't match whole counts out of 31, and the architecture is not described — [ZeroPath](https://zeropath.com/blog/benchmarking-zeropath)
- [Unverified] **Benchmark repo:** benchmarks 1–50 were edited to remove identifiers that hint at the bug, and 1–25 have patched variants for measuring false positives — [GitHub](https://github.com/ZeroPathAI/validation-benchmarks)
- [Unverified] **RSAC 2026 Innovation Sandbox profile:** cites an unnamed "independent benchmark" giving 81.7% detection, and lists "75% fewer false positives" as a company claim — [Zeltser](https://zeltser.com/media/rsac-2026-sandbox/zeropath)

#### Snyk DeepCode AI [Unverified; Vendor claim]
- **Hybrid design:** symbolic and generative AI combined. LLM-proposed fixes are checked against Snyk's human-curated, rule-based symbolic knowledge base to filter out wrong fixes and hallucinations. Fix accuracy is "an average of 80%" ("over-80%-accurate" autofixes) — [Snyk blog](https://snyk.io/blog/ai-code-security-snyk-autofix-deepcode-ai); [Snyk](https://snyk.io/platform/deepcode-ai/)
- **Fix-model history:** fine-tuned T5; one version of the blog says StarCoder — [Snyk blog](https://snyk.io/blog/ai-code-security-snyk-autofix-deepcode-ai)

#### Corgea [Unverified; Vendor claim]
- **BLAST (Apr 2025):** claims false positives "below 5%" vs over 20% for traditional SAST, with business-logic and authorization flaws as the focus. No independent benchmark — [Corgea](https://corgea.com/blog/introducing-blast-the-future-of-security-testing-is-here); [AppSecSanta](https://appsecsanta.com/corgea); [Help Net Security](https://www.helpnetsecurity.com/2025/04/03/corgea-blast/)
- **Earlier false-positive detection feature (2024):** pairs static analysis with an LLM, supports 7 languages, and gives an explanation per flagged finding — [Corgea](https://corgea.com/blog/introducing-corgea-s-new-feature-detecting-false-positives)

#### Aikido AutoTriage [Vendor docs]
- **Order of operations:**
  1. A **reachability engine runs before any LLM**: is the function called, is the dependency used only in tooling, is there sanitization between source and sink, are code paths stale.
  2. Findings whose exploitability is ruled out are marked ignored.
  3. "For the majority of SAST issues, Aikido performs triage based on Aikido-defined rules."
  4. **Reasoning models handle only complex cases**, on a snippet built from the call tree (functions that touch variables passed to the sink).
  5. A 0–100 severity score is adjusted for context.
  — [Aikido](https://help.aikido.dev/aikido-agent/sast-autotriage.md)
- **Internal evaluation:** the reasoning-model approach "detects roughly twice as many false positives on those complex cases compared to non‑reasoning approaches." No sample size; no models named — [Aikido](https://help.aikido.dev/aikido-agent/sast-autotriage.md)

#### Almanax [Unverified; Vendor/third-party claim]
- **Product:** an AI security engineer installed as a GitHub app for continuous PR review. Project-specific memory learns from dismissed findings to reduce FPs. Claims >100M lines of code scanned — [Superb Crew](https://superbcrew.com/almanax-helps-developers-to-fix-code-vulnerabilities-before-deployment/)
- **Background:** launched on Product Hunt Apr 30, 2025; Web3/Solana roots; received Stellar Community Fund grants — [Product Hunt](https://www.producthunt.com/products/almanax); [Stellar Community Fund](https://communityfund.stellar.org/project/almanax-ryo)
- No benchmark found.

#### Cycode [Vendor claim]
- **AI Exploitability Agent** (launched July 2025; page updated Aug 27, 2025):
  - For SAST, it combines data-flow analysis, runtime context, mitigating controls and exploit impact.
  - Kubernetes and cloud metadata tag findings as "Released" or "Exposed".
  - Correlates DAST→SAST and container→SCA findings.
  - The headline "99% faster" and "46% auto-remediated" figures come from one customer (Solaris). No FP-reduction figure; no model named.
  — [Cycode](https://cycode.com/blog/introducing_ai_exploitability_agent/)

#### Checkmarx [Vendor claim]
- **Triage Assist / Remediation Assist** (page dated 2026-06-04):
  - AI reasoning "grounded in Checkmarx One context" judges reachability and exploitability.
  - Can produce fix PRs.
  - Claims: "Up to 95% faster MTTR", "91%+ Fixed First Attempt", "Up to 60% Lower Operational Cost."
  - Pricing: 1 credit per AI triage action, 3 per remediation.
  - No models named and no FP rate on the page.
  — [Checkmarx](https://checkmarx.com/product/triage-and-remediation.md)
- [Unverified] A Checkmarx blog cites a 60–70% FP reduction, and says a "Proposed Not Exploitable" label is not a final FP determination — [Checkmarx](https://checkmarx.com/blog/stop-manual-triaging-start-agentic-fixing/)

#### Veracode [Unverified; Vendor claim]
- Veracode Fix uses fine-tuned AI models to suggest patches for SAST findings — [Veracode](https://www.veracode.com/products/veracode-fix)
- Its hybrid SAST pitch is deterministic scanning plus DryRun's LLM analysis for business-logic flaws, with "fewer false positives" but no figures — [Veracode](https://www.veracode.com/blog/hybrid-sast-security-tools-app-sec/)

#### Background: Go noise in traditional SAST
- [Unverified] A Ghost Security study found that in Go/Gin projects, 80% of SQL-injection alerts from traditional SAST were false — [Help Net Security, June 19, 2025](https://www.helpnetsecurity.com/2025/06/19/traditional-sast-tools/)

### Inferences
- **Common architecture:** deterministic reachability or rules first, an LLM verdict with written reasoning and an explicit "unknown" bucket second, and the stronger or reasoning model only for hard cases (Aikido, Endor, Checkmarx, Cycode).
- **Endor's design-change ontology** is a cheap, low-FP output type worth copying: "this PR adds an endpoint / changes auth / touches crypto". It informs reviewers without asserting that a vulnerability exists.
- **Self-critique can destroy recall.** Socket's paper and its independent evaluation are the clearest evidence: 98% precision with 44% recall when a critique stage downgrades detections. Any verification pass needs its own recall measurement.

### Gaps
- No independent benchmark for Endor, DryRun, ZeroPath, Snyk, Corgea, Aikido, Almanax, Cycode, Checkmarx or Veracode.
- None of the vendor benchmarks include Go.
- No vendor publishes per-PR LLM cost or model names (except Socket's paper and Snyk's fix-model history).
- A 2026 DryRun vs Semgrep vs Aikido bakeoff (40 vulnerabilities) and a "30% of findings" FP-reduction figure attributed to a 2024 Corgea whitepaper surfaced in search snippets, but could not be tied to verifiable pages.

## 6. Protect AI Vulnhuntr: call-chain context retrieval and results

### Takeaway
Vulnhuntr finds remotely exploitable bugs in Python by iterating: it gives the LLM a README summary and the whole file, then a vulnerability-specific prompt, and lets the model request missing functions, classes or variables until the call chain from user input to the server-side sink is complete. It scores each finding for confidence (8 or more means "very likely"). It has found real bugs in popular AI/ML Python projects, but publishes no precision figures and warns of large token bills.

### Cited Findings
- **Flow:**
  1. The LLM summarizes the README into the system prompt.
  2. The LLM analyzes a whole file and reports potential vulnerabilities.
  3. Each candidate gets a vulnerability-specific secondary prompt.
  4. At each step the LLM can request additional functions, classes or variables from other files.
  5. This repeats "until the call chain from user input to server processing is complete", followed by a final analysis.
  
  Python only, using the Jedi parser; Python 3.10 is required because of Jedi bugs — [GitHub](https://github.com/protectai/vulnhuntr)
- **Classes and models:**
  - 7 classes: LFI, arbitrary file overwrite, RCE, XSS, SQLi, SSRF, IDOR.
  - Claude is the default and recommended ("better results with it over GPT"); GPT is supported; Ollama is "experimental" because open models failed to structure their output — [GitHub](https://github.com/protectai/vulnhuntr)
- **Confidence scores:** below 7 = unlikely; 7 = investigate; 8 or higher = very likely. Output includes the reasoning, context references and a proof-of-concept exploit — [GitHub](https://github.com/protectai/vulnhuntr)
- **Results (sample table, "not exhaustive"):** 10 vulnerabilities in 8 projects, including gpt_academic (LFI, XSS), ComfyUI (XSS), Langflow (RCE, IDOR), FastChat (SSRF), Ragflow (RCE), LLaVA (SSRF), gpt-researcher (AFO) and Letta (AFO) — [GitHub](https://github.com/protectai/vulnhuntr)
- **Cost warning:** it "has the potential to rack up hefty bills" because it packs as much code as possible into context. Users should set spending limits and target the specific files that handle remote input rather than whole repos — [GitHub](https://github.com/protectai/vulnhuntr)

### Inferences
- **Pull context, don't push it.** Letting the model request symbol definitions on demand to follow the source-to-sink chain is the same pattern as Datadog's codemap + ReadFile and Bits' caller/validator exploration. It is a cheaper alternative to stuffing whole files into context.
- **Go port:** the Go equivalent would resolve symbols with go/packages or gopls instead of Jedi.

### Gaps
- No published precision, FP rate, run-to-run variance or per-run cost.
- Release date and any Protect AI follow-up metrics were not captured.

## 7. General AI code reviewers with security features (CodeRabbit, Cursor Bugbot, Greptile, Graphite, Qodo)

### Takeaway
The only cross-tool security benchmark found was run by DeepSource, itself a competing vendor, on 165 JS/TS CVEs:
- Cursor Bugbot had the best recall (88%, F1 80.5%).
- CodeRabbit had 100% precision but caught only 22%.
- Claude Code `/security-review` had 91% precision and 48% recall.

On noise, Greptile found that LLM self-rated severity was "nearly random", while embedding-matching against past team feedback raised the share of comments acted on from 19% to 55%. Cursor got 52% → 70% of flagged bugs resolved using 8-pass majority voting plus a validator, then an agentic design.

### Cited Findings
#### Security benchmark (DeepSource; page undated, blog Feb 26, 2026) [Vendor research, competing vendor]
- **Method:**
  - 165 JS/TS CVEs from the OpenSSF CVE Benchmark, each with a vulnerable and a fixed variant.
  - Judged per CVE and variant by a blinded Claude Opus 4.5 judge.
  - Run modes: PR-review mode for Greptile, Bugbot, Devin and Codex; CLI for Claude Code `/security-review`, CodeRabbit (`coderabbit review --plain`) and Semgrep CE; API for DeepSource.
  — [DeepSource](https://deepsource.com/benchmarks)
- **Results:**

  | Tool | Precision | Recall | F1 |
  |---|---|---|---|
  | DeepSource (self) | 100% | 73.17% | 84.51% |
  | Cursor BugBot | 74.23% | 87.80% | 80.45% |
  | Devin Review | 89.06% | 69.51% | 78.08% |
  | OpenAI Codex (GPT-5-Codex) | 94.74% | 65.85% | 77.70% |
  | Greptile | 85.45% | 57.32% | 68.61% |
  | Claude Code (Opus 4.5) | 90.7% | 47.56% | 62.40% |
  | Semgrep CE | 74.07% | 24.39% | 36.70% |
  | CodeRabbit | 100% | 21.95% | 36.00% |

  — [DeepSource](https://deepsource.com/benchmarks)
- **DeepSource's critique of vendor self-benchmarks:**
  - Greptile: 50 PRs from 5 repos; Augment's re-run on the same repos scored Greptile 45%, not 82%.
  - Qodo: 60.1% F1 on LLM-injected bugs with an LLM judge and unpublished ground truth.
  - CodeRabbit, Devin and Bugbot had published no benchmarks.
  - DeepSource discloses "We have skin in this game."
  — [DeepSource blog](https://deepsource.com/blog/ai-code-review-benchmarks)
- [Unverified] **Greptile's own benchmark** (50 real PRs, catch rate only, false positives not evaluated): Greptile 82%, Cursor 58%, Copilot 54%, CodeRabbit 44%, Graphite 6% — [Greptile](https://www.greptile.com/benchmarks)

#### Cursor Bugbot (Jon Kaplan; Jan 15, 2026) [Vendor research]
- **V1 (July 2025):**
  - **8 parallel passes with randomized diff order**.
  - Similar bugs are merged and **majority voting drops bugs found in only one pass**.
  - Each bucket is merged into one description, unwanted categories are filtered, a **validator model** runs, and findings are deduped against earlier runs.
  - Majority voting was "one of the most effective early quality improvements."
  — [Cursor](https://cursor.com/blog/building-bugbot)
- **Later versions** moved to a fully agentic design, which was "too cautious" at first and so got aggressive prompts. Newer versions "caught more bugs without a comparable rise in false positives" — [Cursor](https://cursor.com/blog/building-bugbot)
- **Metrics (V1 → V11, 40 major experiments):**
  - Resolution rate (an LLM checks at merge time whether the author fixed each flagged bug; spot-checked with authors) rose 52% → over 70%.
  - Bugs flagged per run rose 0.4 → 0.7; resolved bugs per PR rose ~0.2 → ~0.5.
  - The offline benchmark is BugBench (human-annotated real diffs). No cost given.
  — [Cursor](https://cursor.com/blog/building-bugbot)

#### Greptile noise reduction (Daksh Gupta; Dec 18, 2024) [Vendor research]
- **The problem:** of existing comments, ~19% were good, 2% incorrect and 79% nits — [Greptile](https://www.greptile.com/blog/make-llms-shut-up)
- **What failed:**
  - Prompting cut nits but also critical comments.
  - Few-shot examples made it worse.
  - **LLM-as-judge (rate severity 1–10, drop below 7) was "nearly random"** and "extremely slow."
  - Fine-tuning was rejected on cost, speed and portability.
  — [Greptile](https://www.greptile.com/blog/make-llms-shut-up)
- **What worked:** per-team embeddings of past comments labeled up-voted, down-voted or addressed. A new comment is **blocked if it is similar to ≥3 distinct down-voted comments**. The address rate rose **from 19% to 55+%** within two weeks — [Greptile](https://www.greptile.com/blog/make-llms-shut-up)

#### Graphite Diamond [Unverified; Vendor claim]
- **Noise claims:** an early launch post claimed an under-3% unhelpful-comment rate; a later guide puts Graphite at ~5–8% against an "industry" 5–15% — [Graphite](https://graphite.dev/blog/graphite-reviewer-launch); [Graphite guide](https://graphite.dev/guides/building-developer-trust-high-signal-ai-feedback)
- **Co-founder talk:** prompts were changed to ask only for comments developers want, and emoji up/down votes were added; ~52% of Diamond comments led to in-PR changes vs ~50% for human comments — [AI Engineer talk](https://www.ai.engineer/talks/TswQeKftnaw-ai-powered-entomology-lessons-from-millions-ai)

#### Anthropic's open-source claude-code-security-review GitHub Action [Vendor docs]
- **Design:**
  - Diff-aware: for PRs it analyzes only changed files.
  - Claude reviews the diff in context, then a **false-positive filtering step** removes low-impact or FP-prone findings, and findings are posted as line comments.
  - Default model `claude-opus-4-1-20250805`; 20-minute timeout.
  - Supports custom filtering instructions and custom scan instructions.
  - Evaluation harness in `claudecode/evals/`.
  — [GitHub](https://github.com/anthropics/claude-code-security-review)
- **Excluded by default:** "Denial of Service vulnerabilities", "Rate limiting concerns", "Memory/CPU exhaustion issues", "Generic input validation without proven impact", "Open redirect vulnerabilities". The README says the action "is not hardened against prompt injection attacks and should only be used to review trusted PRs" — [GitHub](https://github.com/anthropics/claude-code-security-review)

### Inferences
- **Read the DeepSource "precision" with care.** It measures not flagging the patched variant of a known CVE file, not real-world PR noise. Tools tuned for silence (CodeRabbit) score 100% precision with very low recall.
- **Voting vs budget.** Bugbot's 8-pass voting is effective but costs about 8x; at $0.35/PR it is likely affordable only on small diffs or a pre-selected subset of hunks.
- **Use human feedback, not self-judgment, for noise control.** Greptile's feedback-similarity filter is cheap (embeddings only, no extra LLM call). Their LLM-as-judge failure warns against using the same cheap model to self-rate severity.

### Gaps
- No security-specific benchmark from CodeRabbit, Graphite or Qodo.
- No independent (non-vendor) cross-tool security benchmark.
- No Go-language results for any PR reviewer.
- No published per-PR costs.

## 8. Cross-cutting: techniques that measurably cut false positives, non-determinism data, and published cost figures

### Takeaway
The techniques with published before/after numbers are:
- suppression rules plus documented known FPs (Datadog: over 10% → about 0.03%);
- a cheap filter followed by an agentic reviewer (Datadog: 17 → 0 FPs);
- static-analysis slices with incremental analysis (Semgrep: 41% → 19% FP rate, and −90% FPs);
- memories from triage feedback (Semgrep: 18 → 588 FPs filtered; Greptile: 19% → 55% address rate);
- majority-vote ensembles plus a validator (Cursor: 52% → 70% resolution);
- an adversarial verifier with a PoC requirement (Anthropic: non-exploitable findings roughly halved, near-zero FPs with a PoC).

Two failures recur: a model judging its own severity ("nearly random") and critique stages that cut recall to 44%. Non-determinism is universal and documented. Published costs run from ~$0.001 to $0.07 per item for cheap gates, ~$0.50 per agent investigation, and ~$1.7 per whole-repo class scan.

### Cited Findings
#### FP-reduction techniques with measured effect
- **Separate verification pass** (Anthropic, Yan & Dattani; May 27, 2026) [Vendor research]:
  - Keep discovery (recall) and verification (precision) separate.
  - Run the verifier in a fresh context "with no shared history", whose job is to disprove each finding, without the finder's reasoning.
  - Optionally use several verifiers with majority vote.
  - Measured: an adversarial verifier "roughly halved the rate of non-exploitable findings"; requiring a PoC "brought the false positive rate to near zero."
  — [Anthropic](https://claude.com/resources/articles/using-llms-to-secure-source-code)
- **Threat model and trust boundaries** (same article):
  - The most common FP cause is that "the model is wrong about the threat model, not the code."
  - With well-documented threat models, findings "were exploitable 90 percent of the time."
  - One team's 40% FP rate traced to a threat-model mismatch.
  - Triage filters like "we trust authenticated clients" remove whole classes of findings.
  - Severity guidance: no preconditions plus unauthenticated remote access = critical/high; one or two preconditions or an authenticated path = medium; three or more, or local-only = low.
  — [Anthropic](https://claude.com/resources/articles/using-llms-to-secure-source-code)
- **Exclusions / suppression documentation:**
  - Datadog's FP rate fell from over 10% to below 0.03% with known FPs documented in system instructions plus safe-pattern exclusions, data curation and shadow mode — [Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)
  - Anthropic's Action excludes DoS, rate limiting, memory/CPU exhaustion, generic input validation without proven impact, and open redirect — [GitHub](https://github.com/anthropics/claude-code-security-review)
  - Bugbot filters unwanted categories — [Cursor](https://cursor.com/blog/building-bugbot)
- **Static or reachability pre-filtering and program slicing:**
  - Semgrep's slices cut the FP rate from 41% to 19% at 37% lower cost per TP, and incremental analysis cut FPs by a further 90% — [Semgrep](https://semgrep.dev/blog/2026/operationalizing-ai-powered-detection/)
  - Aikido runs reachability before any LLM — [Aikido](https://help.aikido.dev/aikido-agent/sast-autotriage.md)
  - Socket's static pre-screen cut LLM cost by 61–76% — [arXiv 2403.12196](https://arxiv.org/abs/2403.12196)
  - Theori: "diff-based analysis has far fewer false positives" — [Theori](https://theori.io/blog/aixcc-and-roboduck-63447)
- **Cascades (cheap gate → expensive reviewer):**
  - Datadog: accuracy 97.4% → 99.86%, FPs 17 → 0 on 690 diffs — [Datadog](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md)
  - Theori: logprob score (~$0.001) sends only the top 20% to a ~$0.50 agent — [Theori](https://theori.io/blog/aixcc-and-roboduck-63447)
  - Aikido: reasoning models only on complex cases detect ~2x more FPs — [Aikido](https://help.aikido.dev/aikido-agent/sast-autotriage.md)
- **Memories and feedback:**
  - Semgrep: 18 → 588 FPs filtered on one rule; 2.8x for one customer; triage share ~20% → ~60% of new findings — [Semgrep](https://semgrep.dev/blog/2025/making-zero-false-positive-sast-a-reality-with-ai-powered-memory); [Semgrep](https://semgrep.dev/blog/2025/semgrep-is-confidently-handling-60-of-all-triage-for-users-without-reducing-coverage)
  - Greptile: 19% → 55%+ address rate — [Greptile](https://www.greptile.com/blog/make-llms-shut-up)
  - Datadog treats memories "as evidence, not a suppression list" — [Datadog](https://www.datadoghq.com/blog/sast-triage-agentic-evaluation-bits-memories.md)
- **Ensembles and voting:**
  - Bugbot: 8 randomized-order passes plus majority vote — [Cursor](https://cursor.com/blog/building-bugbot)
  - Theori: logprob score averaged over several samples — [Theori](https://theori.io/blog/aixcc-and-roboduck-63447)
  - Team Atlanta: "ensembling works only with reliable oracles" — [Team Atlanta](https://team-atlanta.github.io/blog/post-afc)
- **Evidence-citing verdicts:**
  - Datadog Bits explanations cite the validators and callers behind a verdict — [Datadog](https://www.datadoghq.com/blog/sast-triage-agentic-evaluation-bits-memories.md)
  - Semgrep cites the memory used — [Semgrep](https://semgrep.dev/blog/2025/making-zero-false-positive-sast-a-reality-with-ai-powered-memory)
  - Endor adds an explicit "unknown" verdict [Unverified] — [Endor Labs](https://www.endorlabs.com/learn/how-ai-sast-works)
  - Vulnhuntr uses a 1–10 confidence score with ≥8 as the threshold — [GitHub](https://github.com/protectai/vulnhuntr)
- **Documented failures and trade-offs:**
  - LLM-as-judge self-severity filtering was "nearly random" — [Greptile](https://www.greptile.com/blog/make-llms-shut-up)
  - SocketAI's critique stage "systematically downgrad[ed] initially correct detections" (recall 44.41%) — [arXiv 2603.27549v3](https://arxiv.org/html/2603.27549v3)
  - Semgrep's FP filtering raised the risk of missing TPs, so it chose TP retention (96%) over FP removal (41%) — [Semgrep](https://semgrep.dev/blog/2025/building-an-appsec-ai-that-security-researchers-agree-with-96-of-the-time/)
  - Datadog: prompts tuned for TPs misclassify more FPs, and the reverse — [Datadog](https://www.datadoghq.com/blog/using-llms-to-filter-out-false-positives.md)
  - In the Gokapi test, the skills run dropped the one direct-impact bug — [DEV/AISafe](https://dev.to/fedex/please-perform-a-comprehensive-security-audit-and-why-it-doesnt-work-28bh)

#### Non-determinism data
- **Semgrep, IDOR:** the same prompt on the same app gave 3, 6 and 11 findings with partial overlap — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Semgrep docs:** AI-powered detection is "inherently non-deterministic." The hybrid shows "lower variance" because candidate selection is stable (no numbers) — [Semgrep docs](https://docs.semgrep.dev/semgrep-code/ai-powered-detection-concepts); [Semgrep](https://semgrep.dev/blog/2026/operationalizing-ai-powered-detection/)
- **Anthropic:** "Models are stochastic." Repeated runs surface a long tail even on unchanged code, so run the loop several times on the first pass and stop based on net-new findings — [Anthropic](https://claude.com/resources/articles/using-llms-to-secure-source-code)
- **Sean Heelan, as cited by Semgrep:** a reasoning model found a target bug in only 8% of runs — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex)
- **Mitigations in production:**
  - dedupe against earlier runs ([Cursor](https://cursor.com/blog/building-bugbot));
  - cache verdicts by hash and scan only new code ([Datadog](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md));
  - re-test against newer models and update the dataset weekly ([Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)).

#### Published cost figures

| System | Unit | Figure | Source |
|---|---|---|---|
| Datadog BewAIre (packages) | per package, p50 / p90 | ≈$0.025 (~5K tok) / ≈$0.072 (~87K tok), filter gates ~95% | [Datadog](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md) |
| Theori RoboDuck | per candidate report | ~$0.001 logprob scoring vs ~$0.50 agent analysis | [Theori](https://theori.io/blog/aixcc-and-roboduck-63447) |
| Semgrep study (Claude Code, Sonnet 4) | 66 class×app runs on 11 Python apps | $114 total (≈$1.73/run, computed) | [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex) |
| Semgrep Multimodal | cost per true positive | 37% lower than LLM-only | [Semgrep](https://semgrep.dev/blog/2026/operationalizing-ai-powered-detection/) |
| AIxCC (all teams) | per competition task | ~$152 average | [DARPA](https://www.darpa.mil/news/2025/aixcc-results) |
| AIxCC | per point | $151 (Theori) to $751 (LACROSSE); Trail of Bits $181 | [Trail of Bits](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/) |
| Buttercup | per LLM request | $21.1k over >100k requests ≈$0.21 (computed) | [Trail of Bits](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/) |
| SocketAI | pre-screen savings; runtime | −60.9% (GPT-3) / −76.1% (GPT-4) cost; 146 s/package vs GuardDog 2.55 s | [arXiv 2403.12196](https://arxiv.org/abs/2403.12196); [arXiv 2603.27549v3](https://arxiv.org/html/2603.27549v3) |
| Checkmarx | per action | 1 credit per triage, 3 per remediation | [Checkmarx](https://checkmarx.com/product/triage-and-remediation.md) |

#### Securing the reviewer itself (PR content is attacker-controlled)
- **Anthropic's Action:** "not hardened against prompt injection"; use it only on trusted PRs and require approval for external contributors — [GitHub](https://github.com/anthropics/claude-code-security-review)
- **Datadog BewAIre:** red-teamed with prompt injection and deception attacks — [Datadog](https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md)
- **Datadog Bits:** read-only tools, repo content treated as untrusted, and every evaluation passes through AI Guard — [Datadog](https://www.datadoghq.com/blog/sast-triage-agentic-evaluation-bits-memories.md)
- **hackerbot-claw lessons:** write untrusted input to a file, restrict tools, treat LLM output as untrusted — [Datadog](https://www.datadoghq.com/blog/engineering/stopping-hackerbot-claw-with-bewaire.md)

### Inferences
- **Every stage of a cheap, Go-first PR reviewer has published support. None of the sources measures the whole stack at Haiku-class cost, so it needs its own evaluation set.** The stages:
  1. Deterministic pre-selection: risky hunks via path/keyword risk classes, Go sink lists, and IOC/typosquat checks.
  2. A cheap per-hunk, per-class LLM gate that returns structured, evidence-citing output with an "unknown" option.
  3. On-demand context pulls (callers, validators) only for gated items.
  4. A fresh-context verifier that tries to disprove each finding, without the finder's reasoning.
  5. Threat-model and exclusion rules.
  6. Memory of dismissals.
- **Budget fit:** cheap gates cost $0.001–0.07 per item. One agentic investigation at frontier-model prices (~$0.50 in Theori's setup) would exceed a $0.35 budget alone. The expensive tier must therefore be rare (Datadog gates ~95% away) or use a cheaper model.
- **Measure recall at every filtering stage.** The strongest repeated warning is that verification and filtering stages trade away recall: SocketAI 44% recall, Semgrep's 96%/41% choice, the skills run's missed bug.
- **Expect non-determinism to show up in PRs** as comments that appear and disappear between pushes. Hunk-hash caching and dedupe against prior comments are the cheap mitigations; voting costs a multiple of the budget.

### Gaps
- No public source gives per-PR cost and precision/recall together for a small (Haiku-class) model doing security review.
- No public Go-specific benchmark for any LLM security reviewer, apart from one single-repo experiment on Gokapi.
- No quantitative study of how many runs are needed to stabilize findings on a diff, as opposed to a whole repo.
- No independent replication of any vendor FP-reduction figure.
