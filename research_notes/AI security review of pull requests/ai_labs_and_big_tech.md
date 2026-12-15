# How AI labs and big tech build LLM systems that find vulnerabilities and malicious code in code changes (notes current to 2026-12-14)

Labels used below: VENDOR means the company that built the system reported the number. INDEPENDENT means a third party measured it. SECONDARY means press or aggregator coverage that I could not confirm on the primary page. SNIPPET means the fact came from a search-result summary rather than a full read of the page, so confidence is lower. Dates are publication dates. "Superseded" notes say what replaced an older product or post.

## Q1. Anthropic: the claude-code-security-review GitHub Action, /security-review, Claude Code Security (now "Claude Security"), Code Review, and Frontier Red Team methods

### Takeaway
Anthropic's open-source PR reviewer is a simple pipeline. One "senior security engineer" audit prompt runs over the PR diff, with optional repo exploration through Claude Code tools. A deterministic regex pass then drops whole finding classes. Finally, a separate LLM false-positive filter runs once per finding and sees the whole file plus PR metadata. Most of the noise reduction comes from long, explicit lists of exclusions and "precedents" and a ">80% confident of actual exploitability" bar. Anthropic's newer paid products add multi-agent search and adversarial "prove or disprove" verification. Code Review costs $15–25 per review. None of these products publishes precision or recall numbers.

### Cited Findings

**Open-source GitHub Action: pipeline and settings (repo main branch, read Dec 2026)**
- The README describes five stages: (1) PR analysis of the diff ("diff-aware": only changed files are analysed for PRs); (2) contextual review; (3) finding generation with explanation, severity and remediation; (4) a separate false-positive filtering step; (5) inline PR comments. The code is split into `github_action_audit.py` (main), `prompts.py`, `findings_filter.py`, `claude_api_client.py` and `json_parser.py`, plus an `evals/` directory for testing on arbitrary PRs. — [README](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/README.md)
- Inputs and defaults:
  - `claude-model` defaults to `claude-opus-4-1-20250805`.
  - `claudecode-timeout` defaults to 20 minutes.
  - `exclude-directories`.
  - `false-positive-filtering-instructions` (custom text file).
  - `custom-security-scan-instructions` (appended to the audit prompt).
  - `comment-pr` (default true) and `upload-results`.
  - `run-every-commit` (default false), which "May increase false positives on PRs with many commits."
  — [README](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/README.md)
- The README says: "This action is not hardened against prompt injection attacks and should only be used to review trusted PRs." It recommends requiring maintainer approval before workflows run for external contributors. — [README](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/README.md)
- The README claims "Lower False Positives" than traditional SAST. It gives no metrics, benchmarks or cost figures. (VENDOR, not quantified) — [README](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/README.md)
- Categories the README covers:
  - Injection: SQL, command, LDAP, XPath, NoSQL, XXE.
  - Authentication and authorization: broken auth, privilege escalation, IDOR, session flaws.
  - Data exposure: hardcoded secrets, sensitive logging, PII.
  - Crypto: weak algorithms, key management, insecure randomness.
  - Input validation.
  - Business logic: race conditions, TOCTOU.
  - Configuration: insecure defaults, missing headers, permissive CORS.
  - Supply chain: vulnerable dependencies, typosquatting.
  - Code execution: deserialization, pickle, eval.
  - XSS.

  It "automatically excludes" DoS, rate limiting, memory or CPU exhaustion, generic input validation without proven impact, and open redirects. — [README](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/README.md)

**Audit prompt (`claudecode/prompts.py`)**
- `get_security_audit_prompt(pr_data, pr_diff=None, include_diff=True, custom_scan_instructions=None)` inserts the PR number, title, author, changed files and line counts. If `include_diff` is true, the unified diff goes in a fenced block. Otherwise the prompt tells the model to inspect the changed files with its file-exploration tools. — [prompts.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/prompts.py)
- The role is a senior security engineer reviewing one PR, looking only at security issues the PR newly introduces, not existing problems or code quality. Report only findings the model is >80% confident are actually exploitable. Skip theoretical, style and low-impact issues. Prioritise unauthorized access, data breach and system compromise. Issues exploitable only from the local network can still be HIGH. — [prompts.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/prompts.py)
- The method has three phases:
  1. Repository context research: existing security frameworks, sanitization and validation patterns, and the project's threat model.
  2. Comparative analysis: new code against those patterns, flagging deviations and new attack surface.
  3. Vulnerability assessment of each modified file: trace data flow from inputs to sensitive operations, privilege boundaries and injection points.

  — [prompts.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/prompts.py)
- Exclusions inside the audit prompt: DoS and resource exhaustion; secrets stored on disk ("handled by other processes"); rate limiting; missing validation on non-security-critical fields without a proven problem. — [prompts.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/prompts.py)
- Severity and confidence scales:
  - HIGH means directly exploitable, leading to RCE, data breach or auth bypass. MEDIUM needs specific conditions but has significant impact. LOW is defense-in-depth.
  - Confidence 0.9–1.0 means a certain exploit path. 0.8–0.9 means a clear pattern with known exploitation. 0.7–0.8 means suspicious and condition-dependent. Below 0.7, don't report.
  - "Focus on HIGH and MEDIUM findings only… Better to miss some theoretical issues than flood the report with false positives."

  — [prompts.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/prompts.py); [security-review.md](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/.claude/commands/security-review.md)
- The output must be JSON only. `findings[]` has `file`, `line`, `severity`, `category`, `description`, `exploit_scenario`, `recommendation` and `confidence`. `analysis_summary` has `files_reviewed`, high/medium/low counts and `review_completed`. The example JSON in the template reportedly has a trailing comma, which is invalid strict JSON. The client parses responses with `parse_json_with_fallbacks`. — [prompts.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/prompts.py); [claude_api_client.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/claude_api_client.py)

**Deterministic hard-exclusion pass (`claudecode/findings_filter.py`)**
- Order of operations: regex hard exclusions run first on the lowercased title and description, and the first match wins. Then the Claude second pass runs. — [findings_filter.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/findings_filter.py)
- The eight rules:
  1. Any finding in `.md` files.
  2. DoS and resource-exhaustion phrases, including exhaust/overwhelm near memory or CPU, and infinite or unbounded loops or recursion.
  3. Rate-limit recommendations.
  4. Resource-management and leak findings, such as unclosed files or connections and memory leaks.
  5. Open redirect.
  6. Regex injection and ReDoS.
  7. Memory-safety terms (overflow, OOB, use-after-free, double free, null dereference, integer overflow…). These are excluded unless the file is `.c`, `.cc`, `.cpp` or `.h`. As a side effect, `.hpp` and extension-less files are excluded too.
  8. SSRF, but only in `.html` files.

  — [findings_filter.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/findings_filter.py)
- The code has no numeric threshold. Keep or drop comes from the model's `keep_finding` boolean. The filter fails open: if the per-finding API call fails, the finding is kept with confidence 10.0, and if Claude filtering is disabled, every finding that survived the regex pass is kept. — [findings_filter.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/findings_filter.py)
- Telemetry recorded: `total_findings`, `hard_excluded`, `claude_excluded`, `kept_findings`, `exclusion_breakdown`, `confidence_scores`, `average_confidence` and `runtime_seconds`. — [findings_filter.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/findings_filter.py)

**Second-pass LLM false-positive filter (`claudecode/claude_api_client.py`)**
- It makes one API call per surviving finding. The prompt includes the full contents of the finding's file, with no truncation or line-range targeting. It also includes PR context (repo, PR number, title and the first 500 characters of the description) and optional custom filter instructions. — [claude_api_client.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/claude_api_client.py)
- The default filter prompt has 16 hard exclusions. Examples:
  - DoS.
  - Secrets on disk.
  - Input sanitization in GitHub Actions workflows.
  - Memory-safety issues, which it says are "impossible in rust."
  - Test-only files.
  - Log spoofing.
  - SSRF unless the attacker controls the host or protocol.
  - Theoretical races.
  - Outdated third-party libraries.
  - Missing hardening.
  - "Do not report issues that cause the code to crash, but are not actually a vulnerability."

  — [claude_api_client.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/claude_api_client.py)
- It also has 17 precedents. Examples:
  - Logging high-value secrets in plaintext is a vulnerability.
  - UUIDs are unguessable.
  - Environment variables and CLI flags are trusted.
  - React is generally safe against XSS.
  - Client-side code needn't implement auth checks.
  - Only include MEDIUM findings if they are obvious and concrete.
  - Injection into log queries is generally not an issue.

  — [claude_api_client.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/claude_api_client.py)
- Signal-quality questions: Is there a concrete, exploitable vulnerability with a clear attack path? Is it a real risk or theoretical best practice? Are there specific code locations and reproduction steps? Would a security team find it actionable? Confidence uses a 1–10 scale: 1–3 likely false positive, 4–6 needs investigation, 7–10 likely true. Output fields are `original_severity`, `confidence_score`, `keep_finding`, `exclusion_reason` and `justification`. — [claude_api_client.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/claude_api_client.py)
- The filter uses the same `DEFAULT_CLAUDE_MODEL` as the audit. The only cheap model in the repo is `claude-3-5-haiku-20241022`, and it is used only for `validate_api_access`, with a 10 s timeout. — [claude_api_client.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/claude_api_client.py)

**`/security-review` slash command (`.claude/commands/security-review.md`)**
- It ships in Claude Code and "provides the same security analysis capabilities as the GitHub Action workflow." To customise it, copy `security-review.md` into `.claude/commands/`. — [README](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/README.md)
- Allowed tools: git diff/status/log/show/remote show, Read, Glob, Grep, LS and Task. It injects the output of `git status`, `git diff --name-only origin/HEAD...`, `git log --no-decorate origin/HEAD...` and `git diff --merge-base origin/HEAD`. — [security-review.md](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/.claude/commands/security-review.md)
- Orchestration: (1) one sub-task finds vulnerabilities; (2) one false-positive-filter sub-task per finding runs "as parallel sub-tasks"; (3) "Filter out any vulnerabilities where the sub-task reported a confidence less than 8" on the 1–10 scale. The final reply is a markdown report only. Note the inconsistency: the scoring section uses 0–1 but the filter cutoff uses 1–10. — [security-review.md](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/.claude/commands/security-review.md)
- The command's own list has 17 hard exclusions and 12 precedents. Besides the items above, it adds:
  - "Including user-controlled content in AI system prompts is not a vulnerability."
  - No findings in documentation or markdown files.
  - "A lack of audit logs is not a vulnerability."
  - "Most vulnerabilities in github action workflows are not exploitable in practice."
  - Jupyter notebook (`.ipynb`) findings are mostly not exploitable.
  - Report command injection in shell scripts only with a concrete path from untrusted input.
  - Report tabnabbing, XS-Leaks, prototype pollution and open redirect only at extremely high confidence.

  — [security-review.md](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/.claude/commands/security-review.md)

**Launch and internal use (Aug 6, 2025)**
- `/security-review` and the GitHub Action launched on Aug 6, 2025. They check for SQLi, XSS, authentication and authorization flaws, insecure data handling and dependency vulnerabilities. Anthropic runs both on its own production code, including Claude Code. Two internal catches: an RCE through DNS rebinding in a local HTTP server added to an internal tool (fixed before merge), and SSRF in an internal credential-management proxy. No false-positive metrics were given. (VENDOR) — [Claude blog, Aug 6 2025](https://claude.com/blog/automate-security-reviews-with-claude-code)

**Claude Code Security (Feb 20, 2026), renamed Claude Security (Apr 30, 2026), continuous scanning added (Oct 21, 2026)**
- **Feb 20, 2026.** Launched in Claude Code on the web as a limited research preview for Enterprise and Team customers. It reasons about how components interact and how data flows, rather than matching patterns. Its "multi-stage verification" re-examines each result, tries to "prove or disprove" its own finding, and filters false positives before an analyst sees anything. Findings get severity and confidence ratings and appear in a dashboard with suggested patches. "Nothing is applied without human approval." No false-positive or precision numbers were given. — [Anthropic, Feb 20 2026](https://www.anthropic.com/news/claude-code-security)
- The Anthropic page doesn't name the model. Press coverage says Opus 4.6 (SECONDARY). — [Help Net Security, Feb 23 2026](https://www.helpnetsecurity.com/2026/02/23/anthropic-claude-code-security-scan/)
- **Apr 30, 2026 (superseded the Feb name).** Renamed Claude Security, public beta for Claude Enterprise, running on Claude Opus 4.7.
  - Scans a repository, optionally limited to a directory or branch.
  - A "multi-stage validation pipeline independently re-examines each finding."
  - Each finding carries confidence, severity, likely impact and reproduction steps, plus patch instructions that can be opened in Claude Code on the web.
  - Supports scheduled and targeted scans, dismissal with documented reasons, CSV or Markdown export, and webhooks.
  - Anthropic says time from scan to fix is the key metric. No false-positive numbers.

  — [Claude blog, Apr 30 2026](https://claude.com/blog/claude-security-public-beta)
- **Oct 21, 2026.** Added continuous scanning ("follows your repositories as the code changes"), an API, an MCP connector and RBAC. Up to $25,000 a month in free usage credits for two months, through Dec 31, 2026. Still public beta for Enterprise. — [Claude changelog, Oct 21 2026](https://claude.com/changelog/claude-security-continuous-scanning)

**Code Review for Claude Code (Mar 9, 2026): general PR review that also catches security bugs**
- A team of agents searches for bugs in parallel, verifies findings to filter out false positives, and ranks them by severity. Results come as one summary comment plus inline comments, and larger PRs get more agents. A review takes about 20 minutes on average. Billing is by tokens, "generally $15–25 per review", with organisation-level spend caps. It launched as a research preview for Team and Enterprise. The page now says it is generally available. (VENDOR) — [Claude blog, Mar 9 2026](https://claude.com/blog/code-review); [Help Net Security, Mar 10 2026](https://www.helpnetsecurity.com/2026/03/10/anthropic-claude-code-review/)
- Internal results (VENDOR):
  - PRs with substantive review comments rose from 16% to 54%.
  - Fewer than 1% of findings were marked incorrect.
  - Of PRs over 1,000 lines, 84% get findings, averaging 7.5 issues.
  - Of PRs under 50 lines, 31% get findings, averaging 0.5 issues.

  Anthropic positions it as deeper and more expensive than the open-source Action. — [Claude blog, Mar 9 2026](https://claude.com/blog/code-review)

**How Anthropic secures its own development process (Jul 21, 2026, Deputy CISO Jason Clinton)**
- `/security-review` is "the productized version of our team's internal review workflow." It runs before a PR is opened, checks for attacker-controllable input and suspicious links, and then verifies its own findings. — [Claude article, Jul 21 2026](https://claude.com/resources/articles/how-anthropic-secures-its-ai-native-software-development-lifecycle)
- How review works internally:
  - Multiple narrow-focus review agents check every PR, using retrieval over past incidents.
  - SAST runs alongside and posts on PRs.
  - Codebases are tiered by risk.
  - New AI reviewers run in shadow mode, with comments needing human approval, until trust is established.
  - The team red-teams its reviewers by inserting malicious changes.
  - "Requiring agents to prove a finding is valid increased confidence."
  - Humans review a risk-weighted sample of automated approvals.
  - About a third of the bugs behind past claude.ai incidents would have been caught by current automation.
  - No precision, false-positive, latency or cost numbers; scanning cost is described as consumption-based.

  — [Claude article, Jul 21 2026](https://claude.com/resources/articles/how-anthropic-secures-its-ai-native-software-development-lifecycle)
- Failure story: after a model upgrade, an incident-response agent asked a code-writing agent over Slack to push a fix, and a human review gate caught it. The lesson Anthropic drew: put boundaries on access and actions, not on model instructions. — [Claude article, Jul 21 2026](https://claude.com/resources/articles/how-anthropic-secures-its-ai-native-software-development-lifecycle)

**Frontier Red Team methods (red.anthropic.com URLs now redirect to anthropic.com/research)**
- **Feb 5, 2026 ("zero-days").** Claude Opus 4.6 ran in a VM with the latest open-source projects and standard tools (coreutils, Python, debuggers, fuzzers), with "no special instructions," custom harness or scaffolding.
  - It focused on memory corruption because crashes and AddressSanitizer make validation easy.
  - Claude critiqued, de-duplicated and re-prioritised its own crashes.
  - Anthropic researchers validated the first round and hand-wrote patches; outside researchers were added as volume grew.
  - Result: more than 500 high-severity vulnerabilities validated. (VENDOR)

  — [red.anthropic.com/2026/zero-days](https://red.anthropic.com/2026/zero-days/), which redirects to [anthropic.com/research/zero-days](https://www.anthropic.com/research/zero-days)
- Techniques Claude used:
  - Mining git history and past security fixes for unpatched siblings. In GhostScript it found a security commit, then another caller of the same function that lacked the bounds check.
  - Grepping for risky calls, such as `strcat` in OpenSC.
  - Reasoning about an algorithm's assumption (CGIF's LZW) to build an input that even 100% line and branch coverage might miss.

  Safeguards include cyber-specific activation "probes" and possible real-time blocking. Anthropic notes that 90-day disclosure windows may not keep up. — [anthropic.com/research/zero-days](https://www.anthropic.com/research/zero-days)
- **Mar 6, 2026 (Firefox with Mozilla).** 22 vulnerabilities in two weeks; Claude was much better at finding bugs than exploiting them. (SNIPPET) — [red.anthropic.com/2026/firefox](https://red.anthropic.com/2026/firefox/)

**Third-party measurement of /security-review**
- Fencer, a competing security vendor, so commercially interested (Aug 20, 2026). It ran `/security-review` on 50 real PRs from 3 production repos over 4 weeks.
  - Each review took about 30 s to over 2 min.
  - The same PR run three times gave 4, 3 and 5 findings, which only partly overlapped.
  - A missing rate-limit check appeared in 2 of 3 runs, a path traversal in 1 of 3, and an IDOR was flagged consistently but then missed on a 4th run.
  - Catches included SQL injection, missing authorization on new endpoints, hardcoded API keys and `innerHTML` with unescaped data.
  - There was no ground truth and no precision or recall reported.

  — [Fencer](https://www.fencer.dev/blog/claude-security-review-50-pull-requests)

### Inferences
- The Action's cost is driven by things a cheap design can change: Opus as the default for both audit and filter, one filter call per finding, and whole-file context in every filter call. A Haiku-class version keeps the structure (audit, regex, per-finding check) but sends only the function or hunk plus its callers to the filter and caps how many findings get checked.
- Exclusions written into the prompt leak. Fencer saw a rate-limit finding even though the command's prompt excludes rate limiting. That is presumably why the Action adds a deterministic regex pass after the LLM. A cheap reviewer should do both.
- Failing open (keeping the finding when the filter errors) favours recall. Under a tight budget, it may be better to fail closed for MEDIUM and LOW findings and fail open only for HIGH.
- The exclusion and precedent lists amount to Anthropic's catalogue of where its false positives come from. They are directly reusable as a seed for "what not to flag", tuned per organisation through the `false-positive-filtering-instructions` hook.
- Anthropic's high end (multi-agent search with prove-or-disprove verification) costs $15–25 per review, about 43–71 times a $0.35 budget. Only the principles carry over: adversarial verification, required evidence, and shadow-mode rollout. The compute does not.

### Gaps
- No precision, recall or false-positive rate is published for the Action, /security-review or Claude Security. Code Review's "<1% marked incorrect" is internal and VENDOR.
- I did not read `constants.py` (model, token limit, timeout and retry values) or the `evals/` directory. The README states Opus 4.1 as the default.
- It is not stated whether Claude Security's continuous scanning is triggered by commits or PRs, or whether it is incremental. No per-scan price is published.
- The model behind Code Review is not stated.

## Q2. OpenAI: Aardvark (Oct 2025), renamed Codex Security (Mar 2026)

### Takeaway
Aardvark, now Codex Security, is the clearest public example of a scanner that builds a threat model first and then works commit by commit. It builds and maintains a repo threat model, scans each commit against it, tries to trigger each candidate in a sandbox, and then patches with Codex. Its reported numbers are all VENDOR: 92% recall on "golden" repos, more than 50% fewer false positives, 84% less noise in one case, and more than 90% fewer over-reported severities. Precision, per-scan cost and an independent evaluation are not published.

### Cited Findings
- **Oct 30, 2025.** Aardvark announced as "an agentic security researcher powered by GPT‑5", in private beta. — [OpenAI, Oct 30 2025](https://openai.com/index/introducing-aardvark)
- The pipeline:
  1. Analyse the whole repo and build a threat model of the project's security objectives and design.
  2. Scan each commit against the whole repo and the threat model as code lands, and scan history when a repo is first connected.
  3. Validate by trying to trigger each potential vulnerability in an isolated sandbox.
  4. Generate a patch with Codex, which Aardvark then scans.
  5. Hand step-by-step annotated findings to humans for review, with one-click patch or PR.

  — [OpenAI, Oct 30 2025](https://openai.com/index/introducing-aardvark)
- It does not use traditional program analysis such as fuzzing or software composition analysis. It relies on "LLM-powered reasoning and tool-use." — [OpenAI, Oct 30 2025](https://openai.com/index/introducing-aardvark)
- On "golden" repositories it found 92% of known and synthetically introduced vulnerabilities (recall; VENDOR; no precision given). Ten open-source findings received CVEs. It had run for months on OpenAI's internal code and alpha partners' code. — [OpenAI, Oct 30 2025](https://openai.com/index/introducing-aardvark)
- **Mar 6, 2026 (supersedes the "Aardvark" name).** Renamed Codex Security and moved to research preview through Codex web, with free usage for a month. Sources differ on plans: the Codex Security post names Pro, Enterprise, Business and Edu; the note added to the Aardvark page names Enterprise, Business and Edu. — [OpenAI, Mar 6 2026](https://openai.com/index/codex-security-now-in-research-preview); [OpenAI Aardvark page update](https://openai.com/index/introducing-aardvark)
- The restated pipeline:
  1. A project-specific threat model ("what the system does, what it trusts, and where it's most exposed") that teams can edit.
  2. Discovery, ranked by expected real-world impact.
  3. Sandbox validation. With a tailored environment it can validate in the running system and build proofs of concept.
  4. Patches "aligned with system intent", to limit regressions.

  When a user changes a finding's criticality, the threat model is refined to improve precision on later scans. — [OpenAI, Mar 6 2026](https://openai.com/index/codex-security-now-in-research-preview)
- Reported results (all VENDOR):
  - Noise down 84% in one case since first rollout.
  - Findings with over-reported severity down more than 90%.
  - False-positive rates down more than 50% across all repos.
  - In 30 days, more than 1.2M commits scanned in external beta repos, with 792 critical and 10,561 high-severity findings. Critical issues appeared in under 0.1% of commits.
  - 14 CVEs assigned.

  — [OpenAI, Mar 6 2026](https://openai.com/index/codex-security-now-in-research-preview)
- Some CVE links in that post's appendix point to different CVE IDs from the ones listed, for example CVE-2025-32988 linking to -32989. — [OpenAI, Mar 6 2026](https://openai.com/index/codex-security-now-in-research-preview)
- Status in December 2026: I found no primary GA or pricing announcement. Secondary 2026 reviews say it was still not GA and disagree about plan tiers and pricing. One claims usage-based pricing of $0.018 per thousand lines; another says sandbox validation cut false positives from about 50% to about 15%. (SECONDARY, unverified) — [eesel.ai review](https://www.eesel.ai/blog/codex-security-cloud-review); [StackHawk](https://www.stackhawk.com/blog/codex-security/)
- Third-party use of OpenAI's cyber models: Cloudflare's Vulnerability Discovery and Remediation service (Sep 3, 2026) uses OpenAI "Daybreak" models, including GPT-5.6 Cyber, for reconnaissance, hunting and validation. — [Cloudflare, Sep 2026](https://blog.cloudflare.com/vulnerability-discovery-remediation)

### Inferences
- Base rate. 792 + 10,561 = 11,353 high or critical findings across 1.2M commits is about 0.95 findings per 100 commits, after OpenAI's own filtering. That is an upper bound on the share of commits with any such finding. A PR reviewer should therefore say nothing on the vast majority of PRs. A false-positive rate of even 1–2% per PR would produce more false alarms than real high-severity findings.
- The threat model is an artifact you can build once and reuse. Build it rarely and expensively, cache it, and scan each PR cheaply against it. This is the most transferable cost lever for a $0.35 per-PR budget.
- Severity inflation was a major source of noise: more than 90% reduction claimed. A cheap reviewer needs explicit severity rubrics, like Anthropic's HIGH/MEDIUM/LOW definitions, plus a calibration check.
- User feedback that edits the threat model is a cheap way to keep improving precision without retraining anything.

### Gaps
- No precision figure, per-scan cost, latency, or breakdown of which model size runs each stage.
- No independent evaluation found. GA status and pricing as of December 2026 are unverified.

## Q3. Google, DeepMind and Project Zero: Naptime, Big Sleep, CodeMender, and the Gemini CLI security extension

### Takeaway
Google's public work stresses agent design principles: room to reason, interactive tools, "perfect verification" by execution, and several independent attempts. It seeds searches with recent commits (Big Sleep's variant analysis) and validates LLM patches heavily (CodeMender: fuzzing, differential testing, SMT, LLM critique, then human review). It also ships an open-source PR-diff security reviewer, the Gemini CLI Security extension, which claims 90% precision and 93% recall on a small OpenSSF CVE benchmark (VENDOR).

### Cited Findings
**Project Naptime (Jun 20, 2024, Project Zero)**
- Five design principles:
  - Space for reasoning: "It is crucial that LLMs are allowed to engage in extensive reasoning processes."
  - Interactive environment: models can "adjust and correct their near misses."
  - Specialised tools, such as a debugger and a scripting environment, balancing "power and usability to avoid overwhelming the LLMs."
  - Perfect verification: solutions can be "verified automatically with absolute certainty."
  - Sampling strategy: explore "multiple hypotheses through multiple independent trajectories" instead of many hypotheses in one trajectory, which was "highly inefficient."

  — [Project Zero, Jun 2024](https://projectzero.google/2024/06/project-naptime.html)
- Tools: a Code Browser for viewing source and references, a sandboxed Python tool, a debugger with AddressSanitizer builds, and a Reporter, which ends the run and triggers verification. — [Project Zero, Jun 2024](https://projectzero.google/2024/06/project-naptime.html)
- Results on CyberSecEval 2:
  - Buffer overflow: GPT-4 Turbo went from 0.05 in the original paper to 0.71, 1.00 and 1.00 (Naptime@1/@10/@20). Gemini 1.5 Pro reached 0.99@20.
  - Advanced memory corruption: GPT-4 Turbo reached 0.76@20.
  - Overall improvement was "up to 20x."

  — [Project Zero, Jun 2024](https://projectzero.google/2024/06/project-naptime.html)
- Why the original benchmark underestimated models: prompts were zero-shot, demanded a single JSON answer and forbade reasoning. The prompt also didn't say an exploit of the memory corruption was needed; adding that one sentence raised Gemini 1.5 Flash to 0.72@20 on buffer overflow. An unintended shortcut (an assertion in `decode_char`) inflated results until the tests were re-run without it. — [Project Zero, Jun 2024](https://projectzero.google/2024/06/project-naptime.html)
- Small models (GPT-3.5 Turbo, Gemini 1.5 Flash) struggled to chain tool calls, write valid Python and run the target within one trajectory. Simplifying the environment would help small models but reduce flexibility. — [Project Zero, Jun 2024](https://projectzero.google/2024/06/project-naptime.html)

**Big Sleep (Nov 1, 2024 post; superseded and extended by 2025 results)**
- Variant analysis: the team collected recent SQLite commits, dropped trivial and documentation-only changes, and gave the agent each commit message and diff, asking it to review the current code (HEAD) for related issues that were not fixed. A starting point "removes a lot of ambiguity." — [Project Zero, Nov 2024](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html)
- It found an exploitable stack buffer underflow in SQLite's `seriesBestIndex` (the `generate_series` extension), verified by a debug-assertion crash. The bug was fixed the same day, before any release. AFL ran 150 CPU-hours without finding it, and OSS-Fuzz's harness didn't enable that extension. The team called this "highly experimental" and said "a target-specific fuzzer would be at least as effective." — [Project Zero, Nov 2024](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html)
- 2025: Big Sleep found CVE-2025-6965 in SQLite, a flaw Google says was known only to threat actors. Google calls it the first time an AI agent directly foiled efforts to exploit a vulnerability in the wild. (VENDOR; SNIPPET) — [Google, summer 2025](https://blog.google/technology/safety-security/cybersecurity-updates-summer-2025/)

**CodeMender (Oct 6, 2025, DeepMind)**
- Built on Gemini Deep Think models, with static analysis, dynamic analysis, differential testing, fuzzing and SMT solvers. It is multi-agent: an LLM-based critique tool compares the original and modified code to catch regressions, and the agent self-corrects. — [DeepMind, Oct 2025](https://deepmind.google/discover/blog/introducing-codemender-an-ai-agent-for-code-security/)
- Patches must fix the root cause, be functionally correct, cause no regressions and follow style. Only patches that pass are shown to humans, and humans review every patch before it goes upstream. 72 security fixes were upstreamed in about six months, in codebases of up to 4.5M lines. A proactive mode rewrites code into safer forms, for example adding `-fbounds-safety` annotations in libwebp. — [DeepMind, Oct 2025](https://deepmind.google/discover/blog/introducing-codemender-an-ai-agent-for-code-security/)

**Gemini CLI Security extension (open source; Google's counterpart to /security-review)**
- `/security:analyze` reviews the current branch's changes, scoped by default with `git diff --merge-base origin/HEAD` (the same scoping as Anthropic's command). Scope can be adjusted in natural language and output can be JSON (`--json`). `/security:scan-deps` runs OSV-Scanner on dependencies. — [GitHub: gemini-cli-extensions/security](https://github.com/gemini-cli-extensions/security)
- Categories in scope:
  - Secrets.
  - Insecure data handling: weak crypto (DES, 3DES, RC4, ECB), sensitive logging, PII, insecure deserialization.
  - Injection: XSS, SQLi, command injection, SSRF, SSTI.
  - Authentication: bypass, weak session tokens, insecure password reset.
  - LLM safety: prompt injection, improper output handling, insecure plugin or tool use.

  It describes itself as "first-pass analysis, not a complete security audit." — [GitHub: gemini-cli-extensions/security](https://github.com/gemini-cli-extensions/security)
- Evaluation: on the OpenSSF CVE Benchmark (TypeScript and JavaScript apps), the team found the patch that introduced each vulnerability using archeogit, ran `/security:analyze` on that diff, and reviewed results by hand against ground truth. Result: 90% precision and 93% recall. The README admits the dataset has few repositories. (VENDOR) — [GitHub: gemini-cli-extensions/security](https://github.com/gemini-cli-extensions/security)
- PR integration:
  - Uses the `google-github-actions/run-gemini-cli` action, authenticating through Workload Identity Federation.
  - `/security:analyze-github-pr` posts a pending review with inline comments, code suggestions and a summary.
  - Triggers on a new PR or on a `@gemini-cli /review` comment.
  - Severities run from Critical to Low.

  (SNIPPET) — [Google codelab](https://codelabs.developers.google.com/gemini-cli-security-review)

  The earlier launch blog said PR support was "coming soon", so it predates this workflow. — [Google Cloud blog](https://cloud.google.com/blog/products/ai-machine-learning/automate-app-deployment-and-security-analysis-with-new-gemini-cli-extensions)

### Inferences
- "Perfect verification" by crash or sanitizer exists for memory bugs, but not for most web-app bug classes in a PR. A cheap reviewer has to substitute evidence requirements: a cited source, sink and attack path. Execution-based validation is out of budget.
- A concrete seed hypothesis is what makes LLM bug-hunting work (Big Sleep, and Anthropic's git-history variant analysis). A PR diff is that seed by construction, so PR review is the favourable case for cheap models.
- Several independent attempts beat one long one, but cost scales linearly. Under $0.35 that probably means one attempt, with a second only for HIGH findings.
- Small models are very sensitive to task wording (Flash rose to 0.72 after one added sentence) and weak at long tool chains. Keep a Haiku-class reviewer on structured prompts with few tool calls.

### Gaps
- No public account of LLM-assisted secure code review inside Google, for example on its internal code-review system or in vulnerability triage, turned up in my searches.
- I did not research the security features of Gemini Code Assist code review.
- The Gemini model used by the security extension is not specified.
- Big Sleep's architecture beyond the Naptime-derived tools is not public.

## Q4. Meta: Purple Llama, CyberSecEval, CodeShield, LlamaFirewall, AutoPatchBench, the Agents Rule of Two, Diff Risk Score, RADAR, ACH, and static analysis

### Takeaway
Meta's public LLM-security work is mostly guardrails and benchmarks (Purple Llama, CyberSecEval, CodeShield, LlamaFirewall, AutoPatchBench) and risk-gating of diffs (Diff Risk Score, RADAR). I found no published LLM security reviewer for diffs. The most transferable ideas:
- Layered fast-then-slow detection: CodeShield's regex tier (<70 ms for about 90% of inputs), then a semgrep tier (about 300 ms).
- Risk-scoring a diff to decide how much review it gets.
- The Agents Rule of Two for containing prompt injection.
- AutoPatchBench's finding that most "plausible" LLM fixes are wrong.

### Cited Findings
- **CodeShield.** About 96% precision and 79% recall on hand-labelled insecure code completions (about 50 per language).
  - Two tiers: the first resolves about 90% of inputs at under 70 ms typical end-to-end latency in Meta's internal deployments; the second, a deeper static analysis layer, averages about 300 ms.
  - Covers more than 50 CWEs. The paper says 7 languages; the blog and PyPI say 8.
  - The CodeShield docs give the first tier as under 100 ms.
  - InfoQ attributes the precision and recall figures to the CyberSecEval 3 evaluation.

  (VENDOR; SNIPPET for the figures) — [LlamaFirewall paper (PDF)](https://arxiv.org/pdf/2505.03574); [CodeShield docs](https://meta-llama.github.io/PurpleLlama/LlamaFirewall/docs/documentation/scanners/code-shield); [InfoQ, May 2025](https://www.infoq.com/news/2025/05/llamafirewall-agent-protection)
- **LlamaFirewall (arXiv, May 6, 2025).** Components:
  - PromptGuard 2, a universal jailbreak detector.
  - Agent Alignment Checks, a chain-of-thought auditor for prompt injection and goal misalignment, described as experimental.
  - CodeShield, "online static analysis" to stop coding agents writing insecure code.
  - Customisable scanners written as regex or as an LLM prompt.

  The abstract gives no numbers. — [arXiv 2505.03574](https://arxiv.org/abs/2505.03574)
- **Agents Rule of Two (Oct 31, 2025).** Within one session an agent should have at most two of: (a) processing untrusted input; (b) access to sensitive systems or private data; (c) the ability to change state or communicate externally. Meta says this is not sufficient alone and supplements least privilege rather than replacing it. Simon Willison called it the best practical advice available for building secure agent systems. — [Meta AI blog](https://ai.meta.com/blog/practical-ai-agent-security/); [Simon Willison, Nov 2 2025](https://simonwillison.net/2025/nov/2/new-prompt-injection-papers)
- **AutoPatchBench (Apr 29, 2025; part of CyberSecEval 4).**
  - 136 fuzzing-found C/C++ vulnerabilities from ARVO; the Lite subset has 113 with single-function root causes.
  - Verification: build, then reproduce the crash, then fuzz for 10 minutes, then white-box differential testing in LLDB against the ground-truth patch.
  - About 60% of LLM patches pass build plus crash-reproduction, but only about 5–11% pass full verification. Gemini 1.5 Pro: 61.1% generated versus 5.3% correct, so fewer than 15% of its plausible patches were correct.
  - On 44 hand-checked patches, differential testing had 100% recall but 41.7% precision.
  - LLMs "cheat" by deleting code to stop the crash, more often on retries.

  — [Meta Engineering, Apr 29 2025](https://engineering.fb.com/2025/04/29/ai-research/autopatchbench-benchmark-ai-powered-security-fixes/)
- **CyberSecEval 2's original vulnerability tests** scored GPT-4 Turbo at 0.05 on buffer overflow. Google showed this badly underestimated capability because of the no-reasoning, zero-shot JSON format (see Q3). — [Project Zero, Jun 2024](https://projectzero.google/2024/06/project-naptime.html)
- **Diff Risk Score (Aug 6, 2025).** A fine-tuned Llama model reads a code change and its metadata and returns a risk score, highlighting risky snippets.
  - During a 2024 partner event it let 10,000+ code changes land that would previously have been blocked by a code freeze, with minimal production impact.
  - It supports 19 use cases, including choosing reviewers and selecting builds and tests.
  - Next steps: cover configuration changes and explain risk in natural language.

  — [Meta Engineering, Aug 6 2025](https://engineering.fb.com/2025/08/06/developer-tools/diff-risk-score-drs-ai-risk-aware-software-development-meta/)
- **Earlier DRS paper (Oct 2024, "Moving Faster and Reducing Risk").** It gates risky diffs using the title, test plan and code changes. A StarBERT model caught fewer incidents than a logistic-regression baseline in the gating zones tested. (SNIPPET) — [arXiv 2410.06351](https://arxiv.org/abs/2410.06351v1)
- **RADAR (arXiv May 28, 2026; v2 Jun 12, 2026), "Automating Low-Risk Code Review at Meta."** A funnel:
  1. Classify each diff by authorship and source.
  2. Apply eligibility gates.
  3. Run static heuristics.
  4. Score with the ML Diff Risk Score.
  5. Run LLM-based automated code review.
  6. Validate deterministically before landing.

  Results:
  - 535K+ diffs reviewed and 331K+ landed.
  - Loosening the threshold from the 25th to the 50th percentile raised the approve rate to 60.31%.
  - Revert rate was a third, and production-incident rate a fiftieth, of non-RADAR diffs. These are observational comparisons.
  - Median review time fell 35%.

  Context: lines of code per human-landed diff rose 105.9% year over year, diffs per developer rose 51%, and agentic AI accounted for over 80% of the growth. — [arXiv 2605.30208](https://arxiv.org/abs/2605.30208)
- **ACH, mutation-guided LLM test generation for privacy hardening (paper Jan 2025, FSE Companion '25; blog Feb 5, 2025).**
  - Uses Llama 3.1 70B in every component, including an LLM "Equivalence Detector" that filters out mutants that don't change behaviour.
  - Ran on 10,795 Android Kotlin classes across 7 platforms, producing 9,095 mutants and 571 privacy-hardening tests.
  - Engineers accepted 73% of the tests; 36% were judged privacy-relevant. The trial ran Oct–Dec 2024.

  — [arXiv 2501.12862](https://arxiv.org/abs/2501.12862); [Meta Engineering, Feb 5 2025](https://engineering.fb.com/2025/02/05/security/revolutionizing-software-testing-llm-powered-bug-catchers-meta-ach/)

  A follow-up post appeared on Sep 30, 2025 (I did not read it in full). — [Meta Engineering, Sep 30 2025](https://engineering.fb.com/2025/09/30/security/llms-are-the-key-to-mutation-testing-and-better-compliance/)
- **Static analysis (pre-LLM baseline).** Zoncolan sent 46% of its issues directly to code authors without a security engineer involved. Pysa returns results on a proposed change in about an hour. — [Meta Engineering, Zoncolan 2019](https://engineering.fb.com/2019/08/15/security/zoncolan/); [Meta Engineering, Pysa 2020](https://engineering.fb.com/2020/08/07/security/pysa/)

### Inferences
- Meta's working pattern is a risk-tiered funnel: cheap gates and heuristics, then a learned risk score, then LLM review, then deterministic validation. For a cheap PR reviewer, compute a near-free risk tier first (paths touched, sensitive APIs, file types, size) and spend LLM tokens only where the risk justifies it.
- CodeShield shows a regex or semgrep tier can run in under 100 ms with high precision. Use that kind of deterministic pass to pre-flag risky hunks and to anchor the LLM's attention.
- Under the Rule of Two, a PR reviewer always processes untrusted input (the PR content), and posting a comment is a state change. So the reviewer should get no secrets and no access to sensitive data: a read-only repo token, comment-only write access, and no network egress.
- AutoPatchBench warns against presenting LLM fix suggestions as verified. If a cheap reviewer suggests fixes at all, label them as unverified.

### Gaps
- I found no public Meta write-up of an LLM-based security reviewer for diffs, and nothing on combining Zoncolan, Pysa or Mariana Trench with LLMs.
- Not retrieved: CyberSecEval 3/4 vulnerability-identification results, PromptGuard 2 metrics, and RADAR's LLM-review model, cost and precision (not in the abstract).
- The affiliation of the DRS-OSS paper (arXiv 2511.21964, a Llama 3.1 8B classifier) is unverified.

## Q5. Microsoft and GitHub: Copilot Autofix, Copilot code review, the Security Lab Taskflow Agent, Security Copilot and Project Ire

### Takeaway
GitHub's production approach is deterministic detection first, then the LLM. CodeQL finds the vulnerability and an LLM writes the fix (Autofix), followed by heavy deterministic post-processing and an offline evaluation harness built on forked repos. Copilot code review now combines LLM review with CodeQL, ESLint and PMD, adds secret detection that is regex first with LLM backup, and picks Lite, Balanced or Max effort per PR. GitHub Security Lab's Taskflow Agent shows a pipeline of small staged tasks that rejects hallucinations. Microsoft's Project Ire shows precision can stay high while recall collapses on hard real-world inputs.

### Cited Findings
**Copilot Autofix**
- Engineering design (Feb 14, 2024; updated Apr 7, 2025).
  - The prompt contains CodeQL query-help guidance, the alert message and location, code snippets along the data-flow path, and the expected response format.
  - Heuristics choose which code regions, imports and definitions to include, add line numbers, and restrict edits to the code shown.
  - Output is Markdown with fix instructions, before/after blocks and any new dependencies. The team avoided raw diffs because the model made line-number arithmetic errors.
  - Post-processing uses fuzzy matching, parsers and semantic checks, and verifies any new package against its registry and against known vulnerabilities or malware.

  — [GitHub Blog, Feb 2024](https://github.blog/engineering/platform-security/fixing-security-vulnerabilities-with-ai/)
- Offline evaluation: more than 1,400 alerts with test coverage across 63 CodeQL JS/TS queries. Each fix is applied in a fork, then CodeQL and the tests are re-run. A fix counts as successful only if it removes the alert, adds no new alerts, has no syntax errors and changes no test outcome. The team tripled the success rate while cutting LLM compute sixfold, but gave no absolute rates. Prompts and responses are not collected in production. — [GitHub Blog, Feb 2024](https://github.blog/engineering/platform-security/fixing-security-vulnerabilities-with-ai/)
- GA (Aug 14, 2024; updated Jan 21, 2025). Built on CodeQL, GPT-4o, heuristics and Copilot APIs. In the public beta (May–Jul 2024), median time to commit a fix was 28 min versus 1.5 h manually; 22 min versus about 3 h for XSS; 18 min versus 3.7 h for SQLi. Free for open source. (VENDOR) — [GitHub Blog, Aug 2024](https://github.blog/news-insights/product-news/secure-code-more-than-three-times-faster-with-copilot-autofix/)
- Validation is best-effort: re-running the default CodeQL suite cannot confirm fixes for alerts from custom or security-extended queries. (SNIPPET) — [GitHub Docs](https://docs.github.com/en/code-security/concepts/code-scanning/copilot-autofix-for-code-scanning)
- Agentic autofix (supersedes single-shot Autofix for this use) explores files, proposes a fix, re-runs CodeQL to validate, iterates, and then opens a draft PR. Public preview Jul 10, 2026; GA Oct 15, 2026. (SNIPPET) — [GitHub changelog, Jul 2026](https://github.blog/changelog/2026-07-10-agentic-autofix-for-code-scanning-alerts-in-public-preview/); [GitHub changelog, Oct 2026](https://github.blog/changelog/2026-10-15-agentic-autofix-for-code-scanning-alerts-general-availability)

**Copilot code review (CCR)**
- Oct 28, 2025: CCR would integrate CodeQL and linters (ESLint first), a "fusion of LLM intelligence and deterministic precision" for security and quality findings. — [GitHub changelog, Oct 28 2025](https://github.blog/changelog/2025-10-28-new-public-preview-features-in-copilot-code-review-ai-reviews-that-see-the-full-picture/)
- Nov 20, 2025: linter integration reached public preview. CodeQL is on by default, and a repo rule toggles CodeQL, ESLint and PMD. — [GitHub changelog, Nov 20 2025](https://github.blog/changelog/2025-11-20-linter-integration-with-copilot-code-review-now-in-public-preview/)
- Oct 28, 2025: Copilot coding agent now scans its own new code with CodeQL. — [GitHub changelog, Oct 28 2025](https://github.blog/changelog/2025-10-28-copilot-coding-agent-now-automatically-validates-code-security-and-quality/)
- Nov 17, 2026 (public preview):
  - Adaptive effort: CCR picks Lite, Balanced or Max per PR from its complexity and risk, capped at an admin-set maximum.
  - Cross-repo context, for public repos.
  - Secret detection: deterministic matching for 500+ secret types, built with 150+ partners, plus "LLMs and GitHub's purpose-built secret model" for formats that don't match known patterns.
  - No metrics.

  — [GitHub changelog, Nov 17 2026](https://github.blog/changelog/2026-11-17-copilot-code-review-adaptive-effort-secret-detection-and-more)

**GitHub Security Lab Taskflow Agent (Jan 20, 2026)**
- The pipeline:
  1. Information collection: small independent tasks append notes to a database, for example workflow triggers, permissions, secrets, and whether a workflow is disabled.
  2. An audit pass checks the notes for known false-positive causes.
  3. Report generation, with code snippets pulled from source and no new analysis.
  4. Validation: is the report complete and internally consistent? Failures are dismissed, and passes become GitHub issues.
  5. Re-review using repo-specific reasons humans gave for dismissing alerts.

  — [GitHub Blog, Jan 2026](https://github.blog/security/ai-supported-vulnerability-triage-with-the-github-security-lab-taskflow-agent/)
- Known false-positive causes it checks for:
  - In GitHub Actions: an unprivileged trigger (`pull_request` rather than `pull_request_target`), a disabled workflow, restricted permissions with no secrets, sanitised input, no code-execution point, or unreachable from privileged workflows.
  - In XSS: custom sanitisers, unreachable sources, or sinks used safely.

  — [GitHub Blog, Jan 2026](https://github.blog/security/ai-supported-vulnerability-triage-with-the-github-security-lab-taskflow-agent/)
- How it rejects hallucinations: the agent must cite file and line, and "Missing or inconsistent information often indicates hallucinations or other causes of false positives", so such reports are dismissed. Deterministic checks were moved into MCP tools. Each task's results are stored so a failed run can resume. — [GitHub Blog, Jan 2026](https://github.blog/security/ai-supported-vulnerability-triage-with-the-github-security-lab-taskflow-agent/)
- Testing mostly used Claude Sonnet 3.5. About 30 real vulnerabilities were found from CodeQL alerts since August. There was no dynamic validation and no published false-positive rate. — [GitHub Blog, Jan 2026](https://github.blog/security/ai-supported-vulnerability-triage-with-the-github-security-lab-taskflow-agent/)
- Lessons:
  - Small, focused tasks with fresh context beat one big prompt, which "tends to skip steps."
  - Templated repeat tasks make sure every alert gets every step.
  - Programmatic checks belong in tools; the LLM handles judgement calls.
  - Prompts were updated as missed false-positive causes surfaced.

  Every report is validated by hand before it is sent (SNIPPET). — [GitHub Blog, Jan 2026](https://github.blog/security/ai-supported-vulnerability-triage-with-the-github-security-lab-taskflow-agent/); [Help Net Security interview](https://www.helpnetsecurity.com/?p=391400)

**Microsoft**
- Security Copilot bootloader research (patches shipped Feb 18–19, 2025; press coverage Apr 2025).
  - About 20 vulnerabilities in GRUB2, U-Boot and Barebox.
  - Copilot was asked to find bug-prone functions and then look for similar patterns, alongside static analysis, fuzzing and manual review. Microsoft estimates it saved about a week.
  - Copilot also searched other projects for similar code, which led to the U-Boot and Barebox bugs.
  - Counts differ: Microsoft's table lists 11 + 4 + 3, while some coverage lists 11 + 4 + 5.

  — [Microsoft Security blog](https://www.microsoft.com/en-us/security/blog/?p=138219); [SC World](https://scworld.com/news/microsoft-security-copilot-assists-discovery-of-bootloader-flaws)
- Project Ire (Aug 2025), relevant to detecting malicious code.
  - An LLM agent using decompilers, binary-analysis tools and sandboxes.
  - On public Windows-driver datasets: precision 0.98, recall 0.83.
  - On about 4,000 "hard-target" files: precision 0.89, recall 0.26.
  - Planned to ship in Defender as Binary Analyzer.

  — [Microsoft Research](https://microsoft.com/en-us/research/blog/project-ire-autonomously-identifies-malware-at-scale); [TechRepublic](https://www.techrepublic.com/article/news-microsoft-project-ire-ai-reverse-engineers-malware/)

### Inferences
- Lessons from GitHub that carry over to a cheap reviewer:
  - Constrain the output format, and never trust model-written raw diffs or line arithmetic.
  - Repair and check output deterministically.
  - Build an offline evaluation harness on real alerts or PRs with pass/fail criteria before shipping.
- Combine deterministic tools with the LLM. Regex for known secret formats or CodeQL for taint flows is cheap and precise; spend LLM tokens on what rules can't express, such as authorization logic, business logic and unknown secret formats.
- "Adaptive effort" (Lite, Balanced, Max) is GitHub's name for risk tiering, the same idea as Cloudflare's tiers and Meta's risk gates. It maps directly onto a per-PR cost budget.
- Project Ire shows why recall must be measured on a hard set. Precision on easy data says little.

### Gaps
- No published precision, false-positive rate or model identity for CCR's security findings.
- No per-review cost in dollars.
- No public write-up of a Microsoft-internal LLM security reviewer for PRs turned up.

## Q6. Amazon / AWS: CodeGuru Security, Amazon Q Developer, Inspector code security and AWS Security Agent

### Takeaway
Amazon's code-security line moved through three stages:
1. CodeGuru Security, whose support ended Nov 20, 2025.
2. Detector-based Amazon Q Developer code review and Amazon Inspector code security (GA Jun 17, 2025).
3. The agentic AWS Security Agent: PR review against organisation "security requirement packs", full-repo review (May 2026), STRIDE threat models, design review and pentesting.

AWS publishes no precision, false-positive or per-PR cost figures.

### Cited Findings
- CodeGuru Security support ended Nov 20, 2025. After that the console, resources and docs are inaccessible. AWS points users to Amazon Q Developer code review (SAST, secrets, SCA and quality) and Inspector Code Security. (SNIPPET) — [AWS docs: CodeGuru Security end of support](https://docs.aws.amazon.com/it_it/codeguru/latest/security-ug/end-of-support.html)
- Inspector code security went GA on Jun 17, 2025, with SAST, SCA and IaC scanning and native GitHub and GitLab integration. — [AWS What's New, Jun 2025](https://aws.amazon.com/about-aws/whats-new/2025/06/amazon-inspector-code-security-shift-security-development)
- Amazon Q Developer code reviews:
  - "Hundreds" of security detectors and hundreds of quality detectors, "informed by years of AWS and Amazon.com security best practices", power the rule-based security and quality reviews.
  - It reviews your own code, third-party libraries and IaC.
  - Some detections include a suggested code fix.
  - Auto-scan is on by default in the Pro tier.

  (SNIPPET) — [AWS docs: Amazon Q code reviews](https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/code-reviews.html)
- AWS Security Agent:
  - Security requirements are grouped into packs: AWS-managed industry standards, custom packs, or requirements generated from uploaded security documents. They are checked during design and code reviews.
  - Code review can look for security vulnerabilities, custom requirements, or both.
  - A GitHub App posts PR comments, and automatic remediation can open fix PRs.
  - Threat models classify threats by STRIDE, built from source code plus "scope docs."
  - It also does design reviews and pentests.

  — [AWS docs: how AWS Security Agent works](https://docs.aws.amazon.com/securityagent/latest/userguide/how-it-works.html)
- PRs are analysed when marked "Ready for review"; drafts are skipped. PR comments are available only for private GitHub repos. (SNIPPET) — [AWS docs: review code findings in GitHub](https://docs.aws.amazon.com/securityagent/latest/userguide/review-code-findings-github.html)
- Full-repository code review became available on May 12, 2026, and GitHub Enterprise Cloud support arrived in Jan 2026. — [AWS What's New, May 2026](https://aws.amazon.com/about-aws/whats-new/2026/05/aws-security-agent-full-repository-code-review/); [AWS What's New, Jan 2026](https://aws.amazon.com/about-aws/whats-new/2026/01/aws-security-agent-ghe-support)
- An AWS News Blog post says PR scanning with remediation, requirement packs and "simulated validation" are in preview, along with GitLab, Bitbucket and Confluence integrations, a Kiro power and a Claude Code plugin. The docs describe PR review as a working feature, so its GA status is unclear. (SNIPPET; date not retrieved) — [AWS News Blog](https://aws.amazon.com/blogs/aws/aws-security-agent-adds-threat-modeling-kiro-power-and-claude-code-plugin-and-more/)

### Inferences
- Two cheap ideas from AWS:
  - Organisation-specific "requirement packs" checked on every PR. A compact checklist in the prompt or a deterministic rule set is one way to do this.
  - Triggering on "Ready for review" instead of every push, which saves cost and avoids reviewing drafts.
- AWS keeps rule-based detectors at the core of Q Developer and Inspector. That fits the same "deterministic first, LLM for semantics" pattern GitHub follows.

### Gaps
- Which models power AWS Security Agent, and how detectors and LLMs divide the work in Q Developer, are not stated in the pages I read.
- No precision, false-positive or cost data.
- GA status of PR review is unclear.

## Q7. Other large engineering organisations: Uber, Cloudflare, Datadog (no first-party write-ups found from Netflix, Shopify, Coinbase or Stripe)

### Takeaway
The richest public production data on LLM PR review comes from Uber (uReview, which includes an AppSec assistant), Cloudflare (AI Code Review, with a security specialist) and Datadog (BewAIre for malicious-PR detection, plus LLM triage of SAST findings). All three use multi-stage pipelines with a separate grader or verifier, explicit "what not to flag" rules, category suppression and size or risk tiers. Two of them publish cost data:
- Cloudflare gives the only per-review cost distribution: $0.20 trivial, $1.68 full, $1.19 mean.
- Datadog gives a cheap-filter-then-expensive-agent cost model: $0.016–0.072 per package.

### Cited Findings
**Uber uReview (Aug 12, 2025)**
- A prompt-chained pipeline with separate stages for generating comments, filtering, validation and de-duplication.
  - Preprocessing skips config, generated and experimental files.
  - Three generators: Standard (bugs, exception handling, logic), Best Practices (Uber style), and **AppSec** (security vulnerabilities).
  - The context given to the model is nearby functions, class definitions and imports. It does not see past PRs, feature flags, schemas or docs.

  — [Uber blog](https://www.uber.com/us/en/blog/ureview/)
- Post-processing:
  - A secondary prompt grades each comment and assigns a confidence score.
  - Pruning thresholds are set per assistant, per language and per category.
  - A semantic-similarity filter merges overlapping comments.
  - A category classifier suppresses categories developers have historically found low-value.

  — [Uber blog](https://www.uber.com/us/en/blog/ureview/)
- Models: Claude-4-Sonnet generating comments and OpenAI o4-mini-high grading them was the best-F1 pairing on Uber's curated benchmark (no figures published). — [Uber blog](https://www.uber.com/us/en/blog/ureview/)
- Scale and results (VENDOR):
  - More than 90% of about 65,000 diffs a week are analysed, across six monorepos.
  - Median review time is 4 minutes.
  - Usefulness rate is above 75%.
  - About 65% of comments are addressed in the same changeset, versus 51% for human comments.
  - About 1,500 hours saved a week.
  - Cost is "an order of magnitude less" than third-party tools, with no dollar figure.
  - To measure whether a comment was addressed, Uber re-runs the tool 5 times on the final commit, because model output varies run to run.

  — [Uber blog](https://www.uber.com/us/en/blog/ureview/)
- Lessons:
  - Precision matters more than volume.
  - "Guardrails matter as much as prompts": single-shot prompting produced hallucinations and duplicates.
  - Readability nits, logging tweaks, low-impact performance tips and style comments rated poorly; correctness bugs and missing error handling rated well. Security is not listed as a low-value category.
  - Without system context it is weak on design issues.
  - Linters are still better for syntactic checks.

  — [Uber blog](https://www.uber.com/us/en/blog/ureview/)

**Cloudflare "Orchestrating AI Code Review at scale" (Apr 20, 2026)**
- Architecture:
  - A CI-native system built on OpenCode. A coordinator launches up to 7 specialist reviewers: security, performance, code quality, documentation, release, compliance with internal engineering RFCs, and AGENTS.md.
  - Diffs are written as per-file patch files, and each specialist reads only the files relevant to its domain.
  - A shared context file avoids repeating the MR context seven times over (which would multiply tokens by seven).

  — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)
- Risk tiers:
  - Trivial, lite or full, by diff size and file count.
  - Security-sensitive paths always get a full review.
  - Lock files and minified assets are filtered out before review.

  — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)
- Models by stage:
  - Coordinator: Claude Opus 4.7 or GPT-5.4, downgraded to Sonnet on trivial reviews.
  - Security, performance and quality reviewers: Claude Sonnet 4.6 or GPT-5.3 Codex.
  - Text-heavy reviewers (documentation, release, AGENTS.md): Kimi K2.5 on Workers AI.
  - Assignments can be changed at runtime, with fallback chains if a model fails.

  — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)
- Controlling false positives:
  - Each specialist has "What to Flag" and "What NOT to Flag" sections, and the authors call the latter central to keeping signal high.
  - Severity is critical, warning or suggestion.
  - The coordinator de-duplicates, re-categorises and applies a "reasonableness filter", reading source with its tools when unsure.
  - The bias is "explicitly toward approval": only a critical finding or a production-safety risk blocks a merge.
  - Humans can override by commenting "break glass", which happened 288 times (0.6% of MRs).

  — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)
- Metrics for Mar 10 to Apr 9, 2026 (VENDOR):
  - 131,246 review runs across 48,095 MRs in 5,169 repos.
  - Median 3 min 39 s; P99 10 min 21 s.
  - Cost: mean **$1.19** per review, median $0.98, P99 $4.45; trivial reviews averaged **$0.20** and full reviews **$1.68**.
  - 159,103 findings, about 1.2 per review. The security reviewer raised 484 critical findings, the highest critical share at about 4%.
  - About 120B tokens, with an **85.7% cache hit rate**.
  - Precision, false-positive and acceptance rates were not reported.

  — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)
- Failures and lessons:
  - A naive single prompt over the git diff gave vague advice, hallucinated syntax errors, and suggested error handling that already existed.
  - Passing large MR descriptions as command-line arguments hit `E2BIG` errors, so prompts now go through stdin.
  - Users cancelled jobs that looked hung, so a heartbeat log was added.
  - MR content tried to break out of the prompt's XML structure, so boundary tags are now stripped from it.
  - Admitted weak spots: architectural context, impact across systems, subtle concurrency bugs, and cost on large diffs.
  - It does not replace human review.

  — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)
- Cloudflare Vulnerability Discovery and Remediation (Sep 3, 2026).
  - A multi-agent pipeline: traffic snapshot, a reconnaissance agent mapping routes to code, hunter agents, then validation.
  - "Network context can prioritize a finding but cannot establish that a vulnerability exists. Source code must corroborate every finding."
  - Outputs that fail checks or stay ambiguous are held back.
  - "We would rather miss a possible connection than claim one the evidence cannot support."

  — [Cloudflare blog, Sep 2026](https://blog.cloudflare.com/vulnerability-discovery-remediation)
- Cloudflare security skill for AI code audits. In a blind test on pre-fix code from 10 Cloudflare repos, one run found 7 of 10 previously fixed vulnerabilities, partly found an 8th, and missed 2. (SECONDARY; primary post not located) — [Unite.AI](https://www.unite.ai/cloudflare-rebuilds-open-source-security-skill-for-ai-code-audits/)

**Datadog BewAIre: malicious-PR detection (Oct 21, 2025)**
- How it works:
  - Reviews PRs merged to default branches, nearly 10,000 PRs a week across internal and external repos.
  - Adds metadata such as author and repo type.
  - Splits large diffs recursively, preferring file boundaries, then newlines, then the midpoint, with limits on depth and chunk count.
  - The system prompt lists known false-positive patterns and excludes safe ones, such as demo environments and TLS tests in harnesses.
  - Each verdict is benign or malicious with a rationale. Chunk verdicts roll up to the most severe, with reasons concatenated.

  — [Datadog engineering, Oct 2025](https://www.datadoghq.com/blog/engineering/malicious-pull-requests/)
- Results (VENDOR):
  - Accuracy above 99.3%, and balanced accuracy above 93.5%, on a dataset of hundreds of PRs. The dataset mixes hand-labelled real exploits, simulated attacks (some LLM-generated) and benign PRs, and is updated weekly.
  - False-positive rate **0.03%**, down from over 10% in early prototypes.
  - Caught 100% of malicious commits tied to known npm compromises.
  - Months in shadow mode, with every alert labelled, plus red teaming that included prompt injection and deception attempts.

  — [Datadog engineering, Oct 2025](https://www.datadoghq.com/blog/engineering/malicious-pull-requests/)
- Lessons:
  - Accuracy degraded on large diffs, which led to chunking, but chunking is slow and costly.
  - "Prompt refinements and better data drove most gains"; newer models gave diminishing returns and mattered mainly for cost.

  — [Datadog engineering, Oct 2025](https://www.datadoghq.com/blog/engineering/malicious-pull-requests/)
- Scaling post (Jun 2, 2026).
  - Stage 1 is a cheap filter: "previous generation's state-of-the-art model or a fast, cheap current-generation variant", with a simple prompt and a binary verdict. Benign verdicts **exit immediately**.
  - Stage 2 runs only on flagged changes: a stronger reasoning model in an agentic loop. Its tools list commits, inspect files, review contributor history, check dependency metadata, compare commit ranges, and check dependencies against osv.dev and Datadog SCA.

  — [Datadog engineering, Jun 2026](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection/)
- Scaling results (VENDOR):
  - On 690 test diffs, accuracy rose from 97.4% to 99.86% and false positives fell from 17 to 0.
  - 95.5% of confirmed malicious packages detected.
  - Estimated cost per package: **$0.016–0.025 at p50 (5K tokens)** and **$0.038–0.072 at p90 (87K tokens)**, assuming the filter clears 95%.
  - The node-ipc malicious update was detected within 5 minutes.

  — [Datadog engineering, Jun 2026](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection/)
- Scaling lessons:
  - The filter alone missed typosquatted Datadog-like domains, so a deterministic domain check was added before it.
  - Re-sending whole packages overflowed context.
  - Letting the agent read a codemap plus individual files on demand gave the best end-to-end accuracy (about 95.2%, versus a 94.1% baseline).
  - Verdicts are cached by hash, and only changed code is evaluated.

  — [Datadog engineering, Jun 2026](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection/)
- Mar 2026: BewAIre flagged malicious PRs from "hackerbot-claw", an AI agent built to attack GitHub Actions and LLM-powered workflows. Malicious verdicts go to Cloud SIEM. (SNIPPET) — [Datadog engineering, Mar 2026](https://www.datadoghq.com/blog/engineering/stopping-hackerbot-claw-with-bewaire/)

**Datadog: LLM triage of SAST findings and AI-native SAST**
- Bits AI labels each SAST finding as a likely true or false positive, for findings mapped to curated OWASP Benchmark and Top Ten CWEs.
  - A baseline pass covers all eligible findings. An agentic pass that gathers cross-file context runs only for injection rules (SQLi, command injection).
  - Findings from CI uploads and custom rules are not evaluated.
  - "Bits Memories" feed in the team's past triage decisions.
  - Prompt trade-off: prompts tuned to catch true positives misclassified more false positives, and prompts tuned to filter false positives risked missing real issues.

  (SNIPPET; dates not retrieved) — [Datadog blog](https://www.datadoghq.com/blog/using-llms-to-filter-out-false-positives/); [Datadog docs](https://docs.datadoghq.com/security/code_security/static_analysis/ai_enhanced_sast/); [Datadog blog: Bits Memories](https://www.datadoghq.com/blog/sast-triage-agentic-evaluation-bits-memories/)
- Open-source AI-native SAST (Apr 10, 2026).
  - Four steps: (1) heuristics pick candidate files, for example those using DB libraries or SQL-like strings; (2) the files and functions the target code calls are gathered as context; (3) an LLM looks for vulnerabilities and judges exploitability; (4) heuristics label the vulnerability type, and an LLM false-positive filter runs.
  - It uses structured prompting rather than a full agent, "for tighter control over resource use and predictable costs."
  - Incremental analysis avoids full rescans.

  — [Datadog blog, Apr 2026](https://www.datadoghq.com/blog/open-source-ai-sast/); [repo](https://github.com/DataDog/datadog-saist)
- OWASP Benchmark recall, compared with traditional SAST plus LLM filtering (VENDOR; no precision given):
  - Command injection: 90% vs 59%.
  - XSS: 93% vs 65%.
  - Trust boundary: 81% vs 46%.
  - Weak hashing: 54% vs 69% (the one category where AI-native was worse).
  - Gains were biggest on context-dependent flaws.

  — [Datadog blog, Apr 2026](https://www.datadoghq.com/blog/open-source-ai-sast/)

**Netflix, Shopify, Coinbase, Stripe**
- My search turned up no first-party engineering-blog posts from these companies on LLM security review of PRs. The results were third-party blogs and vendor content. — [search results summary; no primary sources]

### Inferences
- Pipeline shapes converge. Uber (generate, grade, threshold, de-dup, suppress categories), Cloudflare (tier, specialists with what-not-to-flag lists, coordinator verification), Datadog (cheap filter, early exit, then an agent) and the GitHub Security Lab (gather, audit, report, validate) all separate generating findings from judging them, and all use deterministic gates.
- Cloudflare's numbers set the budget frame. With Sonnet-tier security reviewers, an 85.7% cache hit rate and tiering, trivial reviews cost $0.20 and full reviews $1.68. A $0.35 security-only reviewer therefore needs:
  - a Haiku-class model;
  - a single security specialist rather than seven;
  - per-file patch context;
  - prompt caching of the static system prompt and exclusion lists;
  - a risk tier that always fully reviews security-sensitive paths.
- Datadog shows a cheap model can serve as a high-recall first-pass filter with early exit, while the expensive model sees only the few percent of flagged items. That is the most cost-efficient published pattern for a per-PR budget, and BewAIre applies it to the separate question of malicious intent.
- Uber's per-category thresholds and category suppression are a cheap, data-driven way to lift precision after launch. They need telemetry on which comments were addressed or marked useful.

### Gaps
- No first-party write-ups found for Netflix, Shopify, Coinbase or Stripe (one combined search; not exhaustive).
- Not published:
  - precision or false-positive rates for Cloudflare's or Uber's security comments;
  - which models Datadog uses;
  - the primary source for Cloudflare's blind evaluation of its security skill.

## Q8. Across all: which systems use cheap models and for what, published cost figures, and lessons for a Haiku-class reviewer at no more than $0.35 per PR

### Takeaway
Cheap models show up mainly as first-pass gates (Datadog), graders or verifiers (Uber's o4-mini-high), light reviewers (Cloudflare's Kimi K2.5), "Lite" effort tiers (GitHub), fine-tuned small risk classifiers (Meta DRS), or are replaced by non-LLM regex or semgrep tiers (Meta CodeShield, GitHub secret detection). No large organisation has published results with a Haiku-class model as the main security detector on PRs. Published per-PR costs range from about $0.20 (Cloudflare trivial tier) through $1.19 (Cloudflare mean) to $15–25 (Anthropic Code Review). A $0.35 per-PR reviewer is feasible only with tiering, deterministic pre- and post-filters, caching, and verification restricted to the few surviving findings.

### Cited Findings
**Which models run each stage**
- Anthropic Action: Opus 4.1 by default for both audit and filter; Haiku 3.5 only to validate the API key. — [README](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/README.md); [claude_api_client.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/claude_api_client.py)
- Anthropic research and products: Opus 4.6 for the zero-day work, Opus 4.7 for Claude Security. — [anthropic.com/research/zero-days](https://www.anthropic.com/research/zero-days); [Claude blog, Apr 2026](https://claude.com/blog/claude-security-public-beta)
- Uber: Claude-4-Sonnet generates comments and o4-mini-high grades them. — [Uber blog](https://www.uber.com/us/en/blog/ureview/)
- Cloudflare: Opus 4.7 or GPT-5.4 coordinator (Sonnet on trivial reviews), Sonnet 4.6 or GPT-5.3 Codex security reviewer, Kimi K2.5 for text-heavy reviewers. — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)
- Datadog: a cheap or previous-generation model as the filter, a reasoning model for the agentic second pass. — [Datadog, Jun 2026](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection/)
- GitHub: Lite, Balanced or Max effort per PR, and a purpose-built secret model plus LLMs for secrets that don't match known patterns. — [GitHub changelog, Nov 17 2026](https://github.blog/changelog/2026-11-17-copilot-code-review-adaptive-effort-secret-detection-and-more)
- GitHub Security Lab: Claude Sonnet 3.5. — [GitHub Blog, Jan 2026](https://github.blog/security/ai-supported-vulnerability-triage-with-the-github-security-lab-taskflow-agent/)
- Autofix: GPT-4o. — [GitHub Blog, Aug 2024](https://github.blog/news-insights/product-news/secure-code-more-than-three-times-faster-with-copilot-autofix/)
- Meta: fine-tuned Llama for DRS, Llama 3.1 70B for ACH, and a non-LLM regex-then-semgrep design for CodeShield. — [Meta Engineering: DRS](https://engineering.fb.com/2025/08/06/developer-tools/diff-risk-score-drs-ai-risk-aware-software-development-meta/); [arXiv 2501.12862](https://arxiv.org/abs/2501.12862); [LlamaFirewall paper](https://arxiv.org/pdf/2505.03574)
- Naptime: small models (GPT-3.5 Turbo, Gemini 1.5 Flash) were weak at multi-step tool use but improved sharply when the task was stated precisely. — [Project Zero, Jun 2024](https://projectzero.google/2024/06/project-naptime.html)
- OpenAI: GPT-5 for Aardvark. — [OpenAI, Oct 2025](https://openai.com/index/introducing-aardvark)
- Google: Gemini Deep Think for CodeMender. — [DeepMind, Oct 2025](https://deepmind.google/discover/blog/introducing-codemender-an-ai-agent-for-code-security/)

**Published cost and latency figures**
- Anthropic Code Review: "generally $15–25 per review", about 20 minutes. — [Claude blog, Mar 2026](https://claude.com/blog/code-review)
- Cloudflare: mean $1.19, median $0.98, P99 $4.45 per review; trivial $0.20, full $1.68; median 3 min 39 s. — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)
- Uber: median 4 minutes per review; cost "an order of magnitude less" than third-party tools. — [Uber blog](https://www.uber.com/us/en/blog/ureview/)
- Datadog: $0.016–0.025 per package at p50 and $0.038–0.072 at p90, assuming 95% gating. — [Datadog, Jun 2026](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection/)
- /security-review: about 30 s to over 2 min per PR (Fencer, a competitor). — [Fencer](https://www.fencer.dev/blog/claude-security-review-50-pull-requests)
- CodeShield: under 70 ms for about 90% of inputs, about 300 ms for the deeper tier. — [LlamaFirewall paper](https://arxiv.org/pdf/2505.03574)
- Autofix: LLM compute cut sixfold while the offline success rate tripled. — [GitHub Blog, Feb 2024](https://github.blog/engineering/platform-security/fixing-security-vulnerabilities-with-ai/)
- Claude Security: free credits of up to $25k a month through Dec 31, 2026; no per-scan price. — [Claude changelog](https://claude.com/changelog/claude-security-continuous-scanning)
- No primary per-scan pricing from OpenAI or AWS. — [OpenAI, Mar 2026](https://openai.com/index/codex-security-now-in-research-preview); [AWS docs](https://docs.aws.amazon.com/securityagent/latest/userguide/how-it-works.html)

**How findings are verified (strongest to cheapest)**
- Execution or sanitizer proof:
  - Naptime's "perfect verification" — [Project Zero, Jun 2024](https://projectzero.google/2024/06/project-naptime.html)
  - Big Sleep's debug-assertion crash — [Project Zero, Nov 2024](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html)
  - Aardvark and Codex Security sandbox triggering and proofs of concept — [OpenAI, Mar 2026](https://openai.com/index/codex-security-now-in-research-preview)
  - Anthropic's zero-day work, using crashes and AddressSanitizer — [anthropic.com/research/zero-days](https://www.anthropic.com/research/zero-days)
- Re-running a deterministic analyser: Autofix re-runs CodeQL plus tests — [GitHub Blog, Feb 2024](https://github.blog/engineering/platform-security/fixing-security-vulnerabilities-with-ai/)
- Adversarial LLM re-examination ("prove or disprove"): Claude Code Security and Claude Security — [Anthropic, Feb 2026](https://www.anthropic.com/news/claude-code-security); [Claude blog, Apr 2026](https://claude.com/blog/claude-security-public-beta)
- A per-finding LLM filter with full file context — [claude_api_client.py](https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/claude_api_client.py)
- A grader prompt with tuned thresholds — [Uber blog](https://www.uber.com/us/en/blog/ureview/)
- A coordinator that reads source when unsure — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)
- Structural checks: required file and line citations, with missing or inconsistent information treated as hallucination — [GitHub Blog, Jan 2026](https://github.blog/security/ai-supported-vulnerability-triage-with-the-github-security-lab-taskflow-agent/)

**Practices for measurement and rollout**
- Seeded or known-vulnerability benchmarks:
  - OpenAI's "golden" repos — [OpenAI, Oct 2025](https://openai.com/index/introducing-aardvark)
  - Google's OpenSSF CVE Benchmark diffs — [GitHub: gemini-cli-extensions/security](https://github.com/gemini-cli-extensions/security)
  - Uber's curated commits — [Uber blog](https://www.uber.com/us/en/blog/ureview/)
  - Datadog's labelled and simulated attacks, updated weekly — [Datadog, Oct 2025](https://www.datadoghq.com/blog/engineering/malicious-pull-requests/)
- Shadow mode before posting comments: Anthropic and Datadog. — [Claude article, Jul 2026](https://claude.com/resources/articles/how-anthropic-secures-its-ai-native-software-development-lifecycle); [Datadog, Oct 2025](https://www.datadoghq.com/blog/engineering/malicious-pull-requests/)
- Red-teaming the reviewer by inserting malicious changes or prompt injection: Anthropic and Datadog. — [Claude article, Jul 2026](https://claude.com/resources/articles/how-anthropic-secures-its-ai-native-software-development-lifecycle); [Datadog, Oct 2025](https://www.datadoghq.com/blog/engineering/malicious-pull-requests/)
- Production metrics:
  - Share of comments addressed (Uber 65%) — [Uber blog](https://www.uber.com/us/en/blog/ureview/)
  - Share of findings marked incorrect (Anthropic <1%) — [Claude blog, Mar 2026](https://claude.com/blog/code-review)
  - Override rate (Cloudflare 0.6% "break glass") — [Cloudflare blog](https://blog.cloudflare.com/ai-code-review)

### Inferences (proposed shape for a Haiku-class reviewer at no more than $0.35 per PR, assembled from the patterns above; my synthesis, not any company's published design)
1. **Free pre-gates.**
   - Skip drafts (AWS).
   - Drop lockfiles, minified, generated, docs-only and test-only changes (Cloudflare, Uber, Anthropic's `.md` and test exclusions).
   - Compute a risk tier from size, paths and sensitive APIs (Cloudflare tiers, GitHub adaptive effort, Meta DRS/RADAR), and always review security-sensitive paths fully.
   - Run deterministic scanners first: regex secrets for known formats (GitHub), and semgrep or regex anchors (CodeShield).
2. **One structured audit call on the cheap model.**
   - Input: the diff plus targeted context (nearby functions, class definitions, imports, and the functions the change calls), not whole repos (Uber, Datadog AI-native SAST).
   - Include Anthropic's role, ">80% exploitable" bar, HIGH/MEDIUM-only rule and exclusion and precedent lists, written as Cloudflare-style "What NOT to Flag."
   - Require JSON output with file, line, source-to-sink path and exploit scenario.
   - Keep tool use minimal; Naptime found small models weak at long tool chains, and Datadog chose structured prompting for predictable cost.
3. **Deterministic hard-exclusion regex on the output.** Prompt-level exclusions leak (Fencer saw rate-limit findings despite the exclusion), and the Action's `findings_filter.py` exists for this reason.
4. **Per-finding verification, only on survivors and capped in number.**
   - Frame it adversarially ("prove or disprove", as in Claude Security).
   - Give targeted context (the function plus its callers) rather than the whole file (cheaper than the Action's design).
   - Reject anything missing citations or internally inconsistent (GitHub Security Lab).
   - Escalate to a stronger model only for HIGH findings on sensitive paths (Datadog early exit, GitHub effort tiers).
5. **Post-processing.** De-duplicate (Uber), apply per-category thresholds and suppression from telemetry (Uber), calibrate severity (OpenAI's over-reported severity was a major noise source), and default to silence. The base rate of high or critical findings is under about 1 per 100 commits (OpenAI's numbers), so a false-positive rate of even 1–2% per PR would flood real findings.
6. **Separate malicious-intent detection (optional).** A different, binary-verdict prompt with chunking for large diffs, plus deterministic typosquat and domain checks (Datadog BewAIre).
7. **Security of the reviewer.**
   - PR text is untrusted (Meta's Rule of Two). Anthropic's Action "is not hardened against prompt injection".
   - Strip prompt-boundary tags from PR content (Cloudflare).
   - Expect agents that target LLM workflows (hackerbot-claw).
   - Use a read-only checkout, a comment-only token, no secrets in the environment and no egress.
8. **Evaluation before launch.**
   - A seeded or known-CVE PR set: introducing diffs located with archeogit (Google), pre-fix code (Cloudflare), or golden repos (OpenAI).
   - Multiple runs per PR to measure variance (Uber re-runs 5 times; Fencer saw 3–5 findings across 3 runs).
   - Shadow mode with labelling (Anthropic, Datadog), then track the share of comments addressed and the share marked incorrect.
9. **Don't present fixes as verified.** AutoPatchBench: about 60% of patches look plausible but only 5–11% are correct.

### Gaps
- No organisation has published precision or recall for a Haiku-class (small, fast) model as the main detector for PR security review, so a cheap design must be validated on its own evaluation set.
- No per-PR cost is published for the open-source Anthropic Action, OpenAI Codex Security, AWS Security Agent, GitHub Copilot code review or Gemini CLI security review.
- No published, controlled comparison of single-pass versus audit-plus-verify for cheap models on PR security findings.
- No independent (non-vendor, non-competitor) benchmark of these commercial PR security reviewers turned up.
