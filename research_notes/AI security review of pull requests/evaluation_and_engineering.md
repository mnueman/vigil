# Evaluating an LLM-powered pull-request security reviewer, and running one cheaply (notes compiled 2026-12-14)

Source-handling legend used below: **[F]** = page fetched and read on 2026-12-14; **[S]** = taken from a search-engine result summary of that URL, full text not opened (lower confidence; verify before quoting). Dates are the source's own publication/revision dates where known.

---

## 1. Datasets of vulnerability-fixing and vulnerability-introducing commits usable for diff-level evaluation (Go coverage, label noise)

### Takeaway
The only large datasets that can contain Go at scale are the language-independent fix-commit miners, MoreFixes and CVEfixes. Neither publishes Go-specific counts, and both inherit NVD noise. The curated, de-noised datasets (PrimeVul, JitVul, CleanVul, ReposVul, Big-Vul) are mostly C/C++ or other non-Go languages. For Go, the best-curated ground truth is the Go vulnerability database (vuln.go.dev, OSV format), which has symbol-level "vulnerable function" data and a REVIEWED/UNREVIEWED flag. Labels are noisy at every level. Function-level labels mined from fix commits were about 29% correct before cleaning, and SZZ-style "introducing commit" labels show about 0.5 precision. An exploit-based audit found that 47% of the commits it labelled "vulnerability-contributing" were already exploitable in the parent commit.

### Cited Findings

#### Large multi-language fix-commit datasets (the plausible Go sources)
- **MoreFixes** (PROMISE 2024, presented 16 Jul 2024; DOI 10.1145/3663533.3664036): 26,617 unique CVEs, 6,945 unique GitHub projects and 31,883 unique fix commits. It reports 397% more CVEs, 295% more projects and 480% more fix commits than prior work. The authors call it "the largest programming language-independent real-world dataset" of CVE fix commits. It covers CVEs up to 24 Jan 2024 and ships as a 14 GB PostgreSQL DB plus patch files and the collection tool, including "files and methods changed by each commit" and CWE mappings [F] — [PROMISE 2024 page](https://conf.researchr.org/details/promise-2024/promise-2024-papers/1/MoreFixes-A-Large-Scale-Dataset-of-CVE-Fix-Commits-Mined-through-Enhanced-Repository)
- A MoreFixes Zenodo release labelled v3 (15 Jun 2026) reportedly holds 40,802 unique commits (as SQL) and 46,319 patch commit files [S]. The record returned HTTP 410 Gone when fetched on 2026-12-14 — [Zenodo record](https://zenodo.org/records/20702039)
- Third-party view of MoreFixes label quality: the authors reduced noise with a manual review and a score threshold, but "the resulting dataset might still include some irrelevant commits". It also inherits inaccurate CVE/CWE labels from NVD [S] — [PatchSeeker, arXiv 2509.07540](https://arxiv.org/pdf/2509.07540)
- **CVEfixes** v1.0.8 was published 28 Jul 2024 and covers all CVEs published up to 23 Jul 2024. The zip is about 12.7 GB [S] — [Zenodo v1.0.8](https://zenodo.org/records/13118970). The full SQLite DB is about 50 GB, and per-language subsets are extracted by SQL query [S] — [CodeSecTools CVEfixes page](https://oppida.github.io/CodeSecTools/dataset/supported/cvefixes.j2.html). The 2021 initial release had 5,495 vulnerability-fixing commits across 1,754 projects [S] — [CVEfixes paper](https://arxiv.org/pdf/2107.08760v1.pdf)
- A 2026 JS/TS dataset paper reports "significant data quality issues impacting the identification, selection, and retrieval of relevant commits" in existing datasets, including CVEfixes [S] — [arXiv 2609.38012](https://arxiv.org/pdf/2609.38012)

#### Curated or de-noised datasets (mostly non-Go)
- **PrimeVul** (ICSE 2025) uses new labeling techniques, "rigorous data de-duplication" and a "chronological data splitting strategy to mitigate data leakage". Headline result: "a state-of-the-art 7B model scored 68.26% F1 on BigVul but only 3.09% F1 on PrimeVul". GPT-3.5 and GPT-4 gave "results akin to random guessing in the most stringent settings" [F] — [arXiv 2403.18624](https://arxiv.org/abs/2403.18624). Its labeling uses expert analysis from CVE entries and changes unique to a commit, and it argues that automatic labeling wrongly marks surrounding, unrelated code as vulnerable [S] — [ar5iv](https://ar5iv.labs.arxiv.org/html/2403.18624)
- **CleanVul / VulSifter** (arXiv 2411.17274) uses an LLM plus heuristics to strip unrelated changes from fix commits. "Correctness" (the share of truly vulnerable functions) rose from 28.7% to 90.6% on a manually labelled sample of 487 functions, ranging from 37.5% to 97.3% across thresholds. For comparison: SVEN 94.0% (803 functions) and PrimeVul 86.0% (6,968 functions). Dataset size differs by version: 11,632 functions in the v2 abstract versus 8,203 in a later version [S] — [CleanVul v6](https://arxiv.org/html/2411.17274v6). A literature review notes that CleanVul filters labels with an LLM confidence score from 0 to 4 [S] — [SLR arXiv 2507.22659](https://arxiv.org/pdf/2507.22659)
- **JitVul** (ACL 2025) is built on PrimeVul, using CVEs fixed by a single commit that modifies a single function. It has 879 CVEs over 91 CWEs (at most 10 CVEs per CWE) and 1,758 pairwise samples (879 vulnerable, 879 benign). The vulnerable function is analysed at the vulnerability-introducing repo version and the benign one at the fix version. The introducing commit is "the last commit that changed it into the vulnerable version", following Lomio et al. 2022, and the authors flag this as approximate. The paper never states a language restriction, but its tooling (CFlow, "C source files") and examples are C/C++ [F] — [arXiv 2503.03586v2](https://arxiv.org/html/2503.03586v2); [ACL Anthology](https://aclanthology.org/2025.acl-long.1490)
- **ReposVul** (ICSE 2024 Industry Challenge Track): 6,134 CVEs, 236 CWEs, 1,491 projects, four languages. An "untangling" module combines LLM judgments and static analysis to separate vulnerability-fixing files from unrelated edits. File-path and commit-time trace filters remove outdated patches [S] — [GitHub Eshe0922/ReposVul](https://github.com/Eshe0922/ReposVul); [arXiv 2401.13169](https://arxiv.org/abs/2401.13169)
- **Big-Vul** has 3,754 CVEs, compared with 8,254 for MegaVul and 6,134 for ReposVul [S] — [BinPool paper table, arXiv 2504.19055](https://arxiv.org/pdf/2504.19055)
- Label-noise audits:
  - Croft et al. (ICSE 2023) found that 20–71% of vulnerability labels in real-world datasets are inaccurate and 17–99% of data points are duplicated [S] — [ICSE 2023 page](https://conf.researchr.org/details/icse-2023/icse-2023-technical-track/45/Data-Quality-for-Software-Vulnerability-Datasets)
  - VulValidate (arXiv 2610.05103, Oct 2026) re-checked labels with executable evidence. In BigVul, 43.39% of instances originally labelled vulnerable were corrected; PrimeVul had a 92.22% confirmation rate [S] — [VulValidate](https://arxiv.org/pdf/2610.05103)

#### Go-specific ground truth
- **Go vulnerability database** (vuln.go.dev):
  - Reports use the OSV schema with IDs "GO-<YEAR>-<ENTRYID>". `affected[].ecosystem_specific.imports[]` lists `path` (the vulnerable package import path), `symbols` ("the names of the symbols (function or method) that contains the vulnerability") and optional `goos`/`goarch`. The standard library uses the module name `stdlib` and the go command uses `toolchain`.
  - `database_specific.review_status` is either `UNREVIEWED` ("automatically generated based on another source, such as a CVE or GHSA... not been verified by the Go team") or `REVIEWED`; an absent field means REVIEWED.
  - Excluded reports (NOT_GO_CODE, NOT_IMPORTABLE, EFFECTIVELY_PRIVATE, DEPENDENT_VULNERABILITY, NOT_A_VULNERABILITY, WITHDRAWN) sit in x/vulndb/data/excluded and are not served by the API.
  - Bulk download is at vuln.go.dev/vulndb.zip, with per-ID JSON at /ID/$id.json and indexes at /index/modules.json (which carries `fixed` versions) and /index/vulns.json.
  - The page warns: "Do not rely on the contents of the x/vulndb Git repository", whose YAML internal format may change, and says that when version mapping fails a report may "conservatively list all Go versions as affected" [F] — [go.dev vuln database docs](https://go.dev/doc/security/vuln/database)
- **OSV schema** v1.9.3 (30 Nov 2026):
  - `references[].type` includes **FIX** ("A source code browser link to the fix (e.g., a GitHub commit)") and **INTRODUCED** ("A source code browser link to the introduction of the vulnerability"). Both are for browsers; tools analysing commit ranges should use `GIT`-typed `affected[].ranges`.
  - A GIT range's `introduced`/`fixed` values are full-length commit hashes, evaluated against the commit graph, and `repo` is required [F] — [OSV schema](https://ossf.github.io/osv-schema/)
- **Golang ecosystem vulnerability life cycle** (ICSE 2024): "66.10% of modules in the Golang ecosystem were affected by vulnerabilities". It identifies two kinds of lag that slow the spread of fixes [F] — [arXiv 2401.00515](https://arxiv.org/abs/2401.00515). The paper body reportedly collected 1,837 Go vulnerabilities from Snyk and NVD, 1,269 of them with fixing commits, across 441 modules [S] — [PDF](https://arxiv.org/pdf/2401.00515)
- Fixseeker (silent-fix detection) mined NVD references for fixing commits across six languages including Go, with 603 Go commits [S; the summary was ambiguous about scope] — [arXiv 2503.20265](https://arxiv.org/pdf/2503.20265)
- An Oct 2026 study of LLM vulnerability-patching benchmarks curates 112 historical bugs across 84 C/C++, Go and Rust projects, each with a PoC and regression tests. Its appendix lists Go entries with GHSA IDs and fix-commit hashes [S] — [arXiv 2610.10150](https://arxiv.org/html/2610.10150)
- GitBug-Actions built a proof-of-concept, reproducible, non-security Go bug-fix benchmark; 17 of 21 candidates were judged high quality [S] — [arXiv 2310.15642](https://arxiv.org/pdf/2310.15642)
- VICBench, a 2026 multi-language detection benchmark, covers only Python, Java and C++ and notes it may not generalise to Go [S] — [arXiv 2608.12246](https://arxiv.org/pdf/2608.12246)
- Go in general AI-review benchmarks:
  - Greptile's benchmark has 10 bugs from Grafana (Go) [F] — [Greptile benchmarks](https://www.greptile.com/benchmarks)
  - GitHub's ReviewBench has 19 PRs whose primary language is Go [F] — [ReviewBench post](https://blog.github.com/ai-and-ml/reviewbench-an-open-benchmark-for-ai-code-review/)

#### Vulnerability-introducing commit (VIC/VCC) datasets and SZZ accuracy
- On a cleaned set of 284 C/C++ vulnerability introductions from the V-SZZ dataset, V-SZZ scored precision 0.52, recall 0.79 and F1 0.63. It was the best of four SZZ variants, but a vulnerability can have several introducing commits [S] — [CommitShield, arXiv 2501.03626](https://arxiv.org/pdf/2501.03626)
- The V-SZZ dataset contains 100 C/C++ and 69 Java cases. LLM-based SZZ variants report higher F1 than the baseline [S] — [MAS-SZZ, arXiv 2604.24398](https://arxiv.org/pdf/2604.24398)
- **Exploit-based audit of VCC datasets** (Lopes, Zampino et al., ESEM 2026):
  - Covered six datasets and 3,105 VCC samples; only 168 (5.41%) had public exploits that made validation possible.
  - Of the exploit-reproduced cases, 47.0% were labelled VCC although the vulnerability was already exploitable in the parent commit.
  - The false-positive rate was 79.2% overall and 88.4% in the subset with verdicts resting entirely on runtime reproduction.
  - The authors call for parent-commit checks [S] — [Dagstuhl LIPIcs ESEM 2026.46](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ESEM.2026.46)
- Earlier, gentler estimate: DeepCVA's manual check found 85% of SZZ-derived VCCs valid [S] — [DeepCVA, arXiv 2108.08041](https://arxiv.org/pdf/2108.08041)
- Aladics et al. (2022) built a Java VIC dataset by running SZZ on fix commits and filtering candidates by a similarity score [S] — [SciTePress](https://scitepress.org/PublishedPapers/2022/112752/pdf/index.html). SZZ accuracy against a developer-informed oracle on the Linux kernel is studied in [arXiv 2308.05060](https://arxiv.org/pdf/2308.05060) [S]
- Charoenwet et al. (ISSTA 2024) used 815 VCCs from 92 C/C++ projects, which led to 319 exploitable vulnerabilities, as a secure-code-review testbed for SAST tools [S] — [arXiv 2407.12241](https://arxiv.org/abs/2407.12241)

### Inferences
- For a Go PR-security evaluation set, a practical pipeline is:
  1. Start from vuln.go.dev REVIEWED reports, which carry symbol-level ground truth and a curation signal.
  2. Join them to fix commits from OSV FIX references or GIT ranges, and from MoreFixes/CVEfixes rows filtered to Go.
  3. Clean with a CleanVul/ReposVul-style untangling step.
  4. Hand-verify a sample. Given the audits above, an uncleaned function-level label is wrong more often than right.
- The Go DB's `symbols` field gives a natural Go-specific matching unit: a finding counts as a hit if it names, or sits inside, a listed vulnerable function or method. This is more robust than exact-line matching.
- SZZ-derived "introducing commit" labels are too noisy to use without verification (about 0.5 precision, and the ESEM parent-commit result). If introducing commits are used, run a parent-commit sanity check, such as a PoC or test that fails before and passes after, on at least a sample.
- UNREVIEWED Go reports and reports listing "all versions affected" should be excluded or down-weighted when building ground truth.

### Gaps
- No source found giving Go-specific commit or CVE counts for CVEfixes v1.0.8 or MoreFixes; these must be computed by querying the databases.
- The four ReposVul languages were not named in the sources reached, so whether Go is included is unconfirmed.
- The Go DB documentation does not say how consistently reports carry FIX references or GIT ranges; that coverage is unmeasured here.
- No canonical, widely adopted Go vulnerability-detection or security-review benchmark was found. CrossVul and CWEval, both reportedly including Go, were not checked in this pass.
- The ESEM 2026 PDF did not parse, so its figures come from a search summary of the Dagstuhl page.

---

## 2. Methodology: synthesizing vulnerable diffs, benign negatives, finding-matching, LLM-as-judge, false positives per PR, run-to-run variance, and contamination

### Takeaway
Current practice (2025–2026) works like this:
- **Replay real history.** Re-open the introducing change, or revert the fix, as a fresh PR on a fork, with default tool settings.
- **Score per bug.** Score each ground-truth issue, not each PR. A hit is a line-level comment on the right file that names the faulty code and its impact.
- **Judge and report.** Use one LLM judge, or a 2-of-3 judge panel, validated against humans at roughly 90–97% agreement. Report grounded precision and recall, with "augmented" precision crediting valid out-of-ground-truth findings only as a diagnostic.

Known pitfalls:
- Function-level and revert-based labels can be wrong or context-free.
- Most published benchmarks run each tool once, although LLM findings are unstable across runs: about half of the "extra" findings appear only once in five identical runs.
- Contamination checks rely on post-cutoff CVEs. Several 2026 studies find little measurable memorization advantage on CVEfixes-style data, but time windows only delay contamination.

### Cited Findings

#### Synthesizing vulnerable PRs (replay or revert) and the pitfalls
- **Greptile benchmark** (July 2025):
  - 50 bugs, each tied to a real PR, from 5 repos with 10 each: Sentry (Python), Cal.com (TypeScript), Grafana (Go), Keycloak (Java), Discourse (Ruby).
  - Each bug-fix PR was traced back to the bug-introducing commit. Branches were made "before the bug" and "after the fix", and a fresh PR reintroduced the original change, replicated across 5 clean forks (one per tool).
  - "Extremely large or single-file changes were excluded"; tools ran on default hosted settings, once per case [F] — [Greptile benchmarks](https://www.greptile.com/benchmarks)
- **Luxor (formerly Tenki) re-scoring** (published 20 May 2026):
  - The same 50 PRs were "replayed in reverse so the bug is back in the diff".
  - Ground truth was expanded to 122 bugs: the regressions each fix addressed plus other bugs found in the same diffs. Severity: 7 critical, 53 high, 52 medium, 10 low [F] — [Luxor blog](https://luxor.ai/blog/benchmarking-ai-code-reviewers) (tenki.cloud now redirects here)
- **SWR-Bench**: an unofficial mirror describes 500 clean PRs alongside 500 PRs with introduced changes [S, unofficial] — [Gitee mirror](https://gitee.com/schaibo/SWRench)
- **Pitfall – the introducing commit is approximate.** JitVul's introducing commit is the last commit that turned the function vulnerable, and the authors say tracing "may not be perfect" [F] — [JitVul](https://arxiv.org/html/2503.03586v2). The ESEM 2026 audit found 47.0% of exploit-checked "VCCs" were already exploitable in the parent commit [S] — [Dagstuhl](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ESEM.2026.46)
- **Pitfall – tangled fix commits.** Only 28.7% of functions touched by vulnerability fixes were genuinely vulnerable before LLM/heuristic cleaning [S] — [CleanVul](https://arxiv.org/html/2411.17274v6)
- **Pitfall – function-level framing lacks context.** Risse, Liu and Böhme (ISSTA 2025) report that "the vulnerability of a function cannot be decided without further context for more than 90% of functions". Of 81 ML4VD papers from 2020–2024, 88% frame the task as function-level binary classification, and high accuracy is achievable from word counts alone (spurious features) [S] — [arXiv 2408.12986](https://arxiv.org/abs/2408.12986v2); [ISSTA'25 PDF](https://mboehme.github.io/paper/ISSTA25-topscore.pdf)
- **Pitfall – models can't separate vulnerable from patched code.** VulnPatchPairs (USENIX Security 2024) has 26.2k C functions from FFmpeg and QEMU, half vulnerable (from Devign) and half their patched versions. All six ML techniques tested could not distinguish the two [S] — [arXiv 2306.17193](https://arxiv.org/html/2306.17193v2); [USENIX](https://www.usenix.org/conference/usenixsecurity24/presentation/risse). JitVul likewise found LLMs and agents "often analyzed vulnerable and patched versions inconsistently" [S] — [arXiv 2503.03586](https://arxiv.org/pdf/2503.03586)
- **Pitfall – adaptive attackers.** AFCRA (4 Oct 2026) has an attacker iteratively revise vulnerable code using the AI reviewer's own feedback until approval. It was tested on AFCRA-Bench (159 disclosed vulnerabilities with executable exploits) against Sonnet 5 and GPT-5.5 reviewers over five rounds, and reached success rates "2.5x and 12.5x" those of the strongest text- or comment-based attack [F] — [arXiv 2610.05399](https://arxiv.org/abs/2610.05399)

#### Choosing benign negatives
- JitVul pairs each vulnerable function with its fixed counterpart and reports **pairwise accuracy**, "the proportion of pairs where both functions are correctly labeled", alongside F1. The authors note the label-balanced design may bias F1 [F] — [JitVul](https://arxiv.org/html/2503.03586v2)
- **Similar-but-patched (SBP) code** (ICSE 2025): the FVF filter removed 65.1% of false alarms from four clone-based detectors across 1,081 projects. The resulting set of 6,827 SBP functions defeated four state-of-the-art deep-learning detectors. The authors propose it as a strict benchmark of detector sensitivity [F] — [arXiv 2412.20740](https://arxiv.org/abs/2412.20740)
- The OpenSSF CVE Benchmark runs each tool on both the vulnerable and the patched code. Per CVE it asks whether the tool detects the vulnerability (otherwise a false negative) and whether it "recognizes the validated patch" (otherwise a false positive). It covers over 200 JS/TS CVEs and integrates ESLint, NodeJSScan and CodeQL; the README says "This project has only just started" [F] — [ossf-cve-benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark)
- ReviewBench sampled 219 PRs (79 features, 59 bug fixes, 78 PRs over 1,000 changed lines, 17 PRs of 50 or fewer lines) based on an analysis of 103.9M GitHub PRs. PR size was deliberately weighted toward the middle and tail [F] — [ReviewBench](https://blog.github.com/ai-and-ml/reviewbench-an-open-benchmark-for-ai-code-review/)

#### Scoring a finding as a match (location, CWE, explanation)
- Greptile counts a hit only when the tool "explicitly identified the faulty code in a line-level comment and explained the impact". Summary-only mentions do not count, and false positives did not affect catch rate [F] — [Greptile](https://www.greptile.com/benchmarks)
- Luxor applies the same hit rule, and comments on the wrong file do not count. Three LLM judges vote on each finding: an OpenAI Codex model and a Claude model every time, plus Gemini or Claude Opus. Two of three votes decide, and no human judging is described.
  - The file/line tolerance is **not specified**.
  - Precision = caught / (caught + unmatched line comments), so valid issues outside the ground truth count as false positives because "the strict definition is easier to defend" [F] — [Luxor](https://luxor.ai/blog/benchmarking-ai-code-reviewers)
- **ReviewBench** (GitHub) metrics:
  - **Grounded** precision, recall and F1 use only gold labels.
  - **Augmented** metrics let the judge classify unmatched findings, so valid novel findings get credit. Grounded recall is the headline cross-system number, because augmented recall's denominator depends on each agent's own findings.
  - The judge is Claude Sonnet 5 with a published prompt and configuration. Senior engineers who did not build the dataset re-labelled every ground-truth finding and agreed with ReviewBench 96.6% of the time.
  - Ground truth merges human review comments, issues inferred from follow-up commits, deterministic tools and several frontier LLMs. A finding is a true positive only if it is "true, relevant, and non-trivial" [F] — [ReviewBench](https://blog.github.com/ai-and-ml/reviewbench-an-open-benchmark-for-ai-code-review/)
- **SWR-Bench** (FSE 2026): an LLM verifies whether issues from a structured ground-truth report are covered by the generated review, with "~90" agreement with human judgment [F] — [arXiv 2509.01494](https://arxiv.org/abs/2509.01494)
- SAST-for-review studies score at **function level** ("warnings in vulnerable functions") [S] — [Charoenwet et al.](https://arxiv.org/abs/2407.12241)
- GitHub shows a code-scanning alert in a PR check only if all the lines it identifies are in the PR diff and were added or edited, not deleted [F] — [GitHub SARIF docs](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)

#### False positives per PR and noise
- Luxor counted line comments across 50 PRs: Luxor posted 289 (197 unmatched) and Greptile 283 (233 unmatched). Grounded precision was 0.16–0.51 across tools [F] — [Luxor](https://luxor.ai/blog/benchmarking-ai-code-reviewers)
- Greptile's audit of its own bot (Dec 2024) found comments were about 19% good, 2% incorrect and 79% nits. One example PR with 20 changes got up to 10 comments, and authors ignored them all [F] — [Greptile blog](https://greptile.com/blog/make-llms-shut-up)
- **Anthropic Code Review** (launched 9 Mar 2026) internal results:
  - PRs getting substantive review comments went from 16% to 54%.
  - Large PRs (over 1,000 lines): 84% get findings, averaging 7.5 issues.
  - Small PRs (under 50 lines): 31% get findings, averaging 0.5 issues.
  - "Less than 1% of findings are marked incorrect" [F] — [Claude blog](https://claude.com/blog/code-review)
- In secure code review, at least 76% of SAST warnings in vulnerable functions were unrelated to the commit's vulnerability [S] — [Charoenwet et al.](https://arxiv.org/abs/2407.12241)
- Anthropic's open-source security-review Action hard-excludes whole classes to cut false positives: DoS, rate limiting, memory/CPU exhaustion, "generic input validation without proven impact" and open redirects [F] — [claude-code-security-review](https://github.com/anthropics/claude-code-security-review)

#### Run-to-run variance (non-determinism) and repeats
- **Snyk VulnBench JS 1.0** (14 Jun 2026) ran 300 repeated scans of JS code with the same prompt and harness, with five identical repetitions per configuration.
  - "80 of 161 unique unmatched findings appeared in only one of five identical repetitions" and 22 appeared in all five.
  - "134 of 158 unique reference-matched findings appeared in all five repetitions."
  - The authors recommend combining LLM review with deterministic SAST [F] — [arXiv 2606.15762](https://arxiv.org/abs/2606.15762)
  - Setup was 10 tasks × 6 configurations × 5 repetitions; the best LLM configuration reached 75.4% F1 against Snyk's reference, which is Snyk's own output with a lenient scorer [S] — [Snyk blog](https://snyk.io/de/blog/snyk-vulnbench-js-1-0-llm-security-review-repeatability/)
- **SecLLMHolmes** found all models changed answers across runs for one or more tests. Merely renaming functions or variables, or adding library functions, gave incorrect answers in 26% and 17% of cases (PaLM2 and GPT-4 examples) [S] — [arXiv 2312.12575](https://arxiv.org/abs/2312.12575v2)
- At temperature 0 with context cleared and identical prompts repeated five times, responses still varied ("limited test-retest reliability") [S] — [arXiv 2502.20747](https://arxiv.org/abs/2502.20747v1). An earlier security-code-review study measured consistency as the entropy over three responses per file [S] — [arXiv 2401.16310](https://arxiv.org/pdf/2401.16310)
- Repeats in practice: ReviewBench final submissions run all 219 PRs over **three rounds**, with a separate 25-PR tuning set, but report no confidence intervals [F] — [ReviewBench](https://blog.github.com/ai-and-ml/reviewbench-an-open-benchmark-for-ai-code-review/). Greptile and Luxor ran **once** per tool [F] — [Greptile](https://www.greptile.com/benchmarks); [Luxor](https://luxor.ai/blog/benchmarking-ai-code-reviewers)
- **Statistics guidance** (Miller, Nov 2024):
  - Report standard errors computed via the central limit theorem.
  - Use **clustered** standard errors for correlated items; on popular evals these can be more than 3× naive standard errors.
  - Reduce variance by resampling and next-token probabilities.
  - Compare models with **paired** question-level differences [S] — [arXiv 2411.00640](https://arxiv.org/abs/2411.00640); [Anthropic post](https://www.anthropic.com/engineering/statistical-approach-to-model-evals)
- Counterpoint: CLT-based intervals dramatically underestimate uncertainty on small datasets; the CLT should be used only with "a few hundred datapoints or more" [S] — [Bowyer et al., arXiv 2503.01747](https://web3.arxiv.org/pdf/2503.01747). The `errorbars` package implements paired comparisons, cluster-robust standard errors and McNemar tests [S] — [PyPI errorbars](https://pypi.org/project/errorbars/)

#### Data contamination and memorization of known CVEs
- PrimeVul uses chronological splits to limit leakage [F] — [arXiv 2403.18624](https://arxiv.org/abs/2403.18624)
- **"Learned or Memorized?"** (ICSE 2026, 15 Apr 2026) is a perturbation-based measure of memorization advantage across 8 open code LLMs and 19 benchmarks. CVEFixes "remains below 0.1", while StarCoder reached up to 0.8 sensitivity on some benchmarks. Both CVEFixes and Defects4J "show low memorization advantage across models" [F] — [arXiv 2604.13997](https://arxiv.org/abs/2604.13997)
- A Linux-kernel fine-tuning study reports that 84% of nominally contaminated samples carry no usable memorization signal, and that contamination gave no measurable advantage on post-cutoff data (preprint) [S] — [arXiv 2606.20502](https://arxiv.org/pdf/2606.20502)
- An ASE 2025 paper reports roughly a 20-percentage-point average F1 drop between the open-source CWE-Bench-Java results and other (newer or closed-source) data. Two search summaries described the comparison differently, and its temporal split on open-source data was described as inconclusive [S, conflicting summaries] — [Teamscale ASE 2025 PDF](https://teamscale.com/hubfs/Publications/ASE_2025_vulnerability_detection.pdf)
- Post-cutoff curation is the common control: VulnSage tests vulnerabilities discovered after training cutoffs [S] — [arXiv 2503.17885](https://arxiv.org/html/2503.17885v1)
- Caveats on cutoffs:
  - A CVE date after the cutoff assumes no earlier research or exploit was public [S] — [arXiv 2504.10112](https://arxiv.org/pdf/2504.10112)
  - Time windows "can only delay but not eradicate" contamination; suggested mitigations include canary strings and randomized identifiers [S] — [PentestEval, arXiv 2512.14233](https://arxiv.org/pdf/2512.14233)
- Code LLMs do memorize training data, as natural-language LLMs do [S] — [Al-Kaswan et al., ICSE 2024](https://arxiv.org/pdf/2312.11658)

### Inferences
- For a security PR reviewer, the cleanest unit of evaluation is one ground-truth vulnerability per replayed PR, with per-bug recall. A hit should require:
  1. the correct file;
  2. a location on or near an added or modified line inside the vulnerable function or symbol (for Go, the vuln.go.dev `symbols` list);
  3. an explanation of the right weakness class. CWE-family-level agreement is more forgiving than exact CWE, because NVD CWE labels are noisy.
- Revert-or-replay PRs should be paired with negatives:
  - (a) the post-fix version of the same PR (pairwise accuracy, as in JitVul);
  - (b) similar-but-patched code (hard negatives);
  - (c) a random sample of ordinary non-security PRs from the same repos, to estimate false positives per PR on realistic traffic.

  Count every unmatched security finding on negatives as a false positive (grounded). Separately, adjudicate a sample of them with a judge and a human (augmented).
- Given Snyk's 5-run result (about half of unmatched findings appear once, while about 85% of true matches appear in all five), at least 3–5 repeats per case are needed to separate a stable capability from noise. Also report per-case hit probability, the mean over repeats, with standard errors clustered by repository or CVE.
- Arithmetic sketch for planning: for a binary per-case recall with n independent cases, the standard error is about sqrt(p(1−p)/n). At p=0.5 and n=100, SE ≈ 0.05, so a ±10pp 95% CI. Detecting a few-point difference between prompts or models needs several hundred cases and a paired design, consistent with the "few hundred datapoints" caution.
- Contamination controls that fit diff-level review:
  - (a) a post-cutoff CVE stratum (Go DB entries published after the model's cutoff);
  - (b) identifier renaming and comment stripping, run as a paired ablation; a large drop suggests memorization;
  - (c) checking whether the model can name the CVE ID from the diff.

  The 2026 findings suggest memorization gains may be small, but the renaming sensitivity reported by SecLLMHolmes means renaming itself perturbs accuracy, so compare against non-CVE controls.
- Because AFCRA shows adaptive evasion, a security-reviewer evaluation should include a robustness slice: semantics-preserving rewrites of the vulnerable diff, and adversarial PR text or comments.

### Gaps
- No public benchmark found that specifies an explicit line-distance tolerance (for example ±N lines) for matching AI review findings. Luxor explicitly leaves it unspecified.
- No study found that quantifies how many repeats are statistically sufficient for LLM PR review. Snyk's 5-run data is the best empirical anchor.
- No study found that specifically measures memorization of Go CVEs or the effect of identifier renaming on Go diffs.
- No study found that systematically quantifies the "revert of fix ≠ realistic introducing change" bias (fix-revert diffs are small and localised, while real introductions are often embedded in feature work). This remains an argued pitfall rather than a measured one.

---

## 3. Existing benchmarks for AI code review (general and security) and what they measured

### Takeaway
Most published AI-code-review benchmarks are vendor-run, small (about 50 PRs), single-run, and score bug catch rate, sometimes with precision. Results swing widely depending on who runs them: Greptile scored itself 82% on its own benchmark but 0.36 per-bug recall when Luxor re-scored the same PRs. The most methodologically transparent general benchmarks are GitHub's ReviewBench (Oct 2026), SWR-Bench (FSE 2026), AACR-Bench and CodeReviewBench (Nov 2026; developer-action signal at scale). Security-specific evidence comes from the OpenSSF CVE Benchmark (JS/TS), Snyk VulnBench JS (repeatability), JitVul (C/C++), Charoenwet et al. (SAST on VCCs) and AFCRA-Bench (adversarial).

### Cited Findings
- **Greptile AI Code Review Benchmark** (July 2025): 50 bugs across 5 repos and 5 languages; metric is catch rate (a line-level comment plus impact).
  - Overall: Greptile 82%, Cursor Bugbot 58%, Copilot 52%, CodeRabbit 44%, Graphite 6%.
  - Grafana (Go) bugs caught out of 10: Greptile 8, Bugbot 7, Copilot 5, CodeRabbit 5, Graphite 3.
  - Single run; false positives not scored [F] — [Greptile](https://www.greptile.com/benchmarks)
- **Luxor re-scoring** (20 May 2026) of the same 50 PRs, scored per bug against 122 bugs. Luxor and Devin ran in Apr 2026; the other tools' comments came from Greptile's July 2025 run.

  | Tool | Recall | Precision | F1 |
  |---|---|---|---|
  | Luxor | 0.69 | 0.30 | 0.42 |
  | Greptile | 0.36 | 0.16 | 0.22 |
  | CodeRabbit | 0.29 | 0.25 | 0.27 |
  | Copilot | 0.25 | 0.19 | 0.21 |
  | Graphite | 0.03 | 0.50 | 0.06 |
  | Devin | 0.36 | 0.47 | 0.41 |
  | Cursor | 0.32 | 0.51 | 0.39 |

  Luxor argues per-PR scoring hides multi-bug PRs: the top four look close at 30–32 of 50 PRs. Judge prompts are not published [F] — [Luxor](https://luxor.ai/blog/benchmarking-ai-code-reviewers)
- **Kodus** (vendor, 2026): 38 PRs with known issues. Kodus 79%, Cursor Bugbot 58%, Copilot 53%, CodeRabbit 39% [S] — [Kodus](https://kodus.io/en/ai-code-review-tools/)
- **DeepSource** (vendor; page "Last updated: March 2026"):
  - Reports F1 on the "OpenSSF CVE Benchmark": DeepSource 84.51%, Cursor Bugbot 80.45%, Devin 78.08%, Codex 77.70%, Greptile 68.61%, Claude Code 62.40%, Semgrep CE 36.70%, CodeRabbit 36.00% (36.19% elsewhere on the page).
  - The CVE count is inconsistent ("200+" vs "165") and the run conditions and matching criteria are not disclosed [F] — [DeepSource](https://deepsource.com/resources/ai-code-review-tools)
- **GitHub ReviewBench** (page dated 5 Oct 2026; a search result showed a URL variant dated 2026-01-14, which conflicts):
  - 219 PRs from 187 repos in 19 languages: TypeScript 68, Python 41, C# 25, Go 19, JavaScript 15, other 51.
  - Grounded and augmented precision, recall, F1 and Fβ; judge is Claude Sonnet 5; 96.6% human agreement on ground truth; three rounds per submission.
  - The dataset, judge prompt and runner are public at review-bench.ai, and scores are posted only after maintainer approval.
  - Reported offline-vs-online validation for a Copilot code review "lite-tier multi-model ensemble":
    - precision +4.45% offline vs +8.00% online (addressed rate);
    - recall +12.88% vs +13.58%;
    - cost per review −23.7% vs −8.00% [F] — [ReviewBench](https://blog.github.com/ai-and-ml/reviewbench-an-open-benchmark-for-ai-code-review/)
- **SWR-Bench** (arXiv Sep 2025; FSE 2026): 1,000 manually verified GitHub PRs with full project context. The LLM judge checks coverage of structured ground truth with about 90% human agreement. Findings: "current systems underperform", tools are better at functional errors, and a multi-review strategy raised F1 "by up to 43.67%" [F] — [arXiv 2509.01494](https://arxiv.org/abs/2509.01494); [FSE 2026](https://conf.researchr.org/details/fse-2026/fse-2026-research-papers/78/SWR-Bench-Assessing-LLM-Performance-in-Real-World-Code-Review-Comment-Generation). The PRs reportedly come from 12 Python projects [S] — [alphaXiv](https://alphaxiv.org/abs/2509.01494)
- **AACR-Bench**: 200 real-world PRs, 10 languages, 1,505 expert-verified comments. It was used by **OpenCodeReview** (Alibaba et al., Aug 2026), which reports "up to 2.17x higher SEM-F1 (25.10% vs. 11.57%)" than Claude Code or Codex used as reviewers [F] — [arXiv 2608.09290](https://arxiv.org/abs/2608.09290)
- **CodeReviewBench** (submitted 20 Nov 2026): signal "mined daily from the public GitHub event stream, yielding 500K+ judged PRs across 18 tools". A suggestion counts as useful if the developer acts on it. It agrees with an independent offline benchmark on precision rankings [F] — [arXiv 2611.26942](https://arxiv.org/abs/2611.26942). Name collision: a Qodo glossary describes a small "CodeReviewBench" (30 merged PRs from 5 projects, 95 confirmed bugs; one run per model) that reports precision, recall, F1 and cost per PR [S] — [Qodo glossary](https://www.qodo.ai/glossary/what-is-ai-code-review-benchmarks/)
- **Security-specific benchmarks**
  - OpenSSF CVE Benchmark: 200+ JS/TS CVEs; pre- and post-patch runs [F] — [GitHub](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark)
  - Snyk VulnBench JS 1.0: repeatability of LLM security review [F] — [arXiv 2606.15762](https://arxiv.org/abs/2606.15762)
  - JitVul: ReAct agents with caller, callee and definition tools beat plain LLMs on pairwise accuracy, while plain LLMs often scored higher F1 [S] — [alphaXiv overview](https://alphaxiv.org/overview/2503.03586v2); setup [F] — [arXiv](https://arxiv.org/html/2503.03586v2)
  - Charoenwet et al. (ISSTA 2024), five C/C++ SAST tools on 815 VCCs:
    - a single tool warned in the vulnerable functions for 52% of VCCs, and combining tools reached 78%;
    - 22% were missed because of rule limits;
    - ranking changed functions by warnings improved precision by 12% and recall by 5.6%, and cut initial false-alarm lines by 13% [S] — [arXiv 2407.12241](https://arxiv.org/abs/2407.12241)
  - AFCRA-Bench (Oct 2026): 159 exploit-verified vulnerabilities for adversarial evasion of AI PR reviewers [F] — [arXiv 2610.05399](https://arxiv.org/abs/2610.05399)

### Inferences
- Vendor benchmarks are useful for methodology templates (fork replay, line-level hit rule, per-bug scoring, judge panel) but not for neutral rankings. Every vendor-run benchmark found ranks its own product first.
- For a Go security reviewer, no existing public benchmark is adequate on its own. The closest reusable pieces are the Grafana slice of the Greptile/Luxor PRs (10 PRs, general bugs), the 19 Go PRs in ReviewBench (general review) and the ReviewBench judge and runner design.

### Gaps
- The full papers for SWR-Bench, CodeReviewBench and AACR-Bench were not read, so per-tool precision/recall, judge details and language breakdowns are missing here.
- ReviewBench leaderboard values for non-GitHub systems were not visible on the post.
- No independent replication of the DeepSource OpenSSF numbers was found.

---

## 4. Engineering cheap, fast LLM review pipelines: large PRs, repo context, caching, structured output, parallelism, cost and latency budgets

### Takeaway
Production reviewers keep cost down with several layers of control:
- **Deterministic triage.** File and language filters, dropping deletion-only hunks, skipping trivial changes, and rule-based dispatch.
- **Token-budgeted packing or per-file fan-out.** Each file or group fits one model call, and files are reviewed in parallel by sub-agents.
- **Cheap models for summarization and context, stronger models only where reasoning matters.**
- **On-demand repo context.** Tree-sitter repo maps, caller/callee/definition tools, and grep-style agentic search rather than always-on embedding RAG.
- **A fixed, cached prompt prefix plus a fixed JSON schema.**
- **A separate verification or reflection pass to cut false positives.**

Published per-PR costs range from cents for single-pass small-model reviews to $15–25 average for Anthropic's multi-agent Code Review. As of 2026-12-14, Claude Haiku 5.5 lists at $0.10/$0.50 per million input/output tokens for prompts up to 100k tokens, so a single-pass small-model PR review costs well under a cent in raw tokens.

### Cited Findings

#### Large-PR handling, filtering and chunking
- **PR-Agent / Qodo Merge compression strategy**:
  1. Exclude binary and non-code files and group files by the repo's main languages.
  2. "Prioritize additions over deletions": deletion-only hunks are removed, and deleted files are folded into one "deleted files" list.
  3. Within each language, sort files by token count, largest first (counted with tiktoken), and add patches until a buffer below the maximum. The rest go in as "other modified files", then deleted files, each with a hard stop.
  4. Context extension: `patch_extra_lines_before` = 5 and `patch_extra_lines_after` = 1 by default, and "dynamic context" can extend to the enclosing function or class [F] — [PR-Agent docs](https://raw.githubusercontent.com/qodo-ai/pr-agent/main/docs/docs/core-abilities/compression_strategy.md)
- PR-Agent's "self-reflection", a follow-up call that scored and re-ranked its own suggestions, no longer exists. Since v0.51, `/improve` runs `/review` instead, and the old scoring and reflection settings were removed [F] — [PR-Agent docs](https://raw.githubusercontent.com/qodo-ai/pr-agent/main/docs/docs/core-abilities/self_reflection.md)
- **CodeRabbit** (22 Dec 2023):
  - gpt-3.5-turbo compressed large diffs into summaries and triaged each file as trivial or complex; gpt-4 then reviewed per file. "Low-risk changes such as documentation updates, variable renames... are thus excluded".
  - Incremental reviews skip files whose new change summary is semantically similar to the previous one, judged by the cheap model; vector similarity was judged unsuitable.
  - Rate limits of 3 reviews per hour for open-source users, with a burst of 2.
  - Reported savings: "almost 50%" from model tiering plus trivial-change filtering, "almost 20%" from rate limiting and "almost 20%" from caching [F] — [CodeRabbit blog](https://coderabbit.ai/blog/how-we-built-cost-effective-generative-ai-application)
- CodeRabbit (2026) added NVIDIA Nemotron for context gathering and summarization, with frontier OpenAI and Anthropic models for reasoning and writing comments (initially for self-hosted customers) [S] — [DEV/CodeRabbit](https://dev.to/coderabbitai/coderabbits-ai-code-reviews-now-support-nvidia-nemotron-4a65). It builds a code-dependency graph for every review [S] — [CodeRabbit context engineering](https://coderabbit.ai/blog/context-engineering-ai-code-reviews), and describes "context discipline, smart LLM routing, and prompt caching" [S] — [CodeRabbit "mergemaxxing"](https://coderabbit.ai/blog/out-with-tokenmaxxing-in-with-mergemaxxing)
- **OpenCodeReview** (Aug 2026) replaces agent freedom with determinism at three points:
  - "Rule-Guided Dispatch": multi-layer rules select files and review criteria.
  - "Grounded File Review": a curated tool set inside a ReAct loop.
  - "Parallel SubAgents": file-level agents that fetch cross-file dependencies on demand.

  An "Independent Reflection" filter, which "sees only the diff, not the agent's exploration", removes hallucinated comments. The result is "5-15x fewer tokens" than mainstream coding agents and higher SEM-F1 [F] — [arXiv 2608.09290](https://arxiv.org/abs/2608.09290)
- **Anthropic Code Review** (9 Mar 2026; now GA for Team and Enterprise) dispatches a team of agents that "verify bugs to filter out false positives" and "rank bugs by severity". Output is one overview comment plus inline comments [F] — [Claude blog](https://claude.com/blog/code-review). The number of agents scales with PR size and complexity [S] — [InfoQ](https://infoq.com/news/2026/04/claude-code-review)
- **anthropics/claude-code-security-review** GitHub Action:
  - Pipeline: PR diff analysis, contextual review, finding generation, false-positive filtering (via `findings_filter.py` and a separate Claude API client), then line-level PR comments plus a JSON results file.
  - "Diff-Aware Scanning: For PRs, only analyzes changed files".
  - Inputs include `exclude-directories`, `claude-model` (default `claude-opus-4-1-20250805`), `claudecode-timeout` (default 20 minutes), `false-positive-filtering-instructions` and `custom-security-scan-instructions`.
  - "Not hardened against prompt injection attacks and should only be used to review trusted PRs" [F] — [GitHub README](https://github.com/anthropics/claude-code-security-review)

#### Repo-context retrieval
- **Aider repo map** (22 Oct 2023):
  - Tree-sitter parses files to find definitions and references.
  - A "graph ranking algorithm" over a file-dependency graph picks "the most important identifiers... most often referenced".
  - The budget is set by `--map-tokens` (default "1k tokens"). The model can then request specific files, which aider adds to context.
  - It replaced the earlier ctags-based map: richer signatures, many languages via pip and no universal-ctags install [F] — [Aider blog](https://aider.chat/2023/10/22/repomap.html)
- **JitVul context strategies**:
  - "Dep-Aug" adds the top-5 similar callers and callees by Jaccard similarity.
  - A ReAct agent uses `get_callers`, `get_callees` and `get_definition` on demand (GPT-4o and GPT-4o-mini at temperature 0) [F] — [JitVul](https://arxiv.org/html/2503.03586v2)
- **Embeddings vs grep**:
  - A 2026 source-code study of eleven coding agents reports Claude Code uses "no embeddings", relying on ripgrep keyword search, Bash and on-demand file reads [S] — [arXiv 2609.00006](https://arxiv.org/pdf/2609.00006)
  - Boris Cherny reportedly said on a May 2025 podcast that an early Claude Code used RAG with Voyage embeddings before settling on agentic search [S, secondary source] — [Huxiu](https://www.huxiu.com/article/4871341.html?f=rss)
  - Arguments raised: embeddings go stale as files change, grep returns every match rather than top-K, and semantic search helps when names don't match the query words [S] — [DEV](https://dev.to/harrisonsec/agent-retrieval-is-a-cost-curve-problem-why-claude-code-doesnt-use-rag-5c6m)
  - Sourcegraph's Cody whitepaper calls embeddings the preferred retrieval with keyword search as fallback, while current docs say keyword search works "out of the box without any additional setup" [S] — [Cody context architecture](https://sourcegraph.com/resources/a-lp-cody-context-architecture); [Cody keyword search docs](https://sourcegraph.com/docs/cody/core-concepts/keyword-search)

#### Prompt caching (Anthropic, as of 2026-12-14)
- Multipliers on base input price:
  - 5-minute cache write 1.25×; 1-hour write 2×.
  - Cache read 0.1× on most models: 0.05× on Opus 5.5 and Sonnet 5.5, 0.025× on Fable/Mythos 5.1 and 5.2.
  - Caching pays off "after one cache read" with 5-minute writes and after two with 1-hour writes. Discounts stack with Batch [F] — [Anthropic pricing](https://platform.claude.com/docs/en/about-claude/pricing)
- Mechanics:
  - Minimum cacheable prompt is **512 tokens for Claude Haiku 5.5** and **4,096 for Haiku 4.5**; "Shorter prompts cannot be cached... and no error is returned".
  - Up to 4 cache breakpoints. The cache covers `tools` → `system` → `messages`, and a change at any level invalidates it and everything after.
  - Reads look back up to 20 blocks. Breakpoints should sit on "the last block that stays identical across requests" [F] — [Anthropic prompt caching docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)

#### Structured outputs
- Anthropic structured outputs are **stable**: JSON outputs via `output_config.format` with `type: "json_schema"`, and/or `strict: true` tool use. Supported models include `claude-haiku-5-5` and `claude-haiku-4-5-20251001`.
- Schema limits: no recursive schemas, no `oneOf` (use `anyOf`), no `not`; objects need `additionalProperties: false`; `minItems` only 0 or 1. SDK helpers strip constraints such as `minimum` and `maxLength` and validate them client-side.
- The first use of a schema adds grammar-compilation latency; compiled grammars are cached for 24 hours from last use.
- Changing `output_config.format` "invalidates any prompt cache for that conversation thread" [F] — [Anthropic structured outputs docs](https://platform.claude.com/docs/en/build-with-claude/structured-outputs)
- If a response hits the token limit first, the model returns incomplete JSON even with structured outputs enabled [S] — [AWS Bedrock docs](https://docs.aws.amazon.com/bedrock/latest/userguide/structured-output.html)
- Anthropic's security-review Action ships "Robust JSON parsing utilities" (`json_parser.py`) [F] — [GitHub](https://github.com/anthropics/claude-code-security-review)

#### Model prices relevant to a "small cheap model" (Anthropic list prices, 2026-12-14)

| Model | Input / output per MTok | Cache hit per MTok | Batch input / output per MTok |
|---|---|---|---|
| Claude Haiku 5.5, prompts up to 100k tokens | $0.10 / $0.50 | $0.01 | $0.05 / $0.25 |
| Claude Haiku 5.5, prompts over 100k tokens | $0.50 / $2.50 | — | — |
| Claude Haiku 4.5 | $1 / $5 | $0.10 | — |
| Claude Sonnet 5 | $2 / $10 | — | — |
| Claude Sonnet 4.6 | $3 / $15 | — | — |

- The Batch API gives a 50% discount on input and output.
- For Haiku 5.5, a request whose prompt exceeds 100k tokens, cache reads included, pays the higher price for the whole request.
- "Claude 4.7 and later models... use a newer tokenizer" that produces "approximately 30% more tokens for the same text" [F] — [Anthropic pricing](https://platform.claude.com/docs/en/about-claude/pricing)
- Claude Opus 4.1, the security-review Action's default model, is listed as retired except on some cloud platforms [F] — [Anthropic pricing](https://platform.claude.com/docs/en/about-claude/pricing)

#### Published per-PR cost, latency and budget numbers
- **Anthropic Code Review**: billed on tokens, "generally average $15–25", scaling with PR size and complexity. The "average review takes around 20 minutes". Admins can set monthly organization caps and per-repo enablement [F] — [Claude blog](https://claude.com/blog/code-review)
- **ReviewBench / Copilot code review**: a lite-tier multi-model ensemble cut cost per review by 23.7% offline and 8.00% online [F] — [ReviewBench](https://blog.github.com/ai-and-ml/reviewbench-an-open-benchmark-for-ai-code-review/)
- **OpenCodeReview**: 5–15× fewer tokens than mainstream coding agents [F] — [arXiv 2608.09290](https://arxiv.org/abs/2608.09290)
- **CodeHealth study** (15 Oct 2026; 465 agent-authored PRs from 246 repos, a five-agent review-and-fix pipeline, 3 LLMs): each CodeHealth point was associated with 3.5–6.1% lower token cost, mediated by file size, mostly in the review stage [F] — [arXiv 2610.21914](https://arxiv.org/abs/2610.21914)
- **Third-party estimates (unverified blogs)**:
  - For 25,000 input plus 1,500 output tokens, about $0.0039 per review on DeepSeek V4 Flash, $0.0093 on GPT-5 mini, $0.0975 on Claude Sonnet 4.6 and $0.17 on GPT-5.5 [S] — [aicostcheck](https://aicostcheck.com/blog/ai-code-review-costs-2026)
  - About $0.02 for a small bug-fix review and about $2.00 for a large feature PR with extensive context [S] — [ai-cost-estimator](https://ai-cost-estimator.com/blog/real-cost-ai-code-review-token-usage-pr-sizes)
- **Latency and timeouts**: the security-review Action times out after 20 minutes by default [F] — [GitHub](https://github.com/anthropics/claude-code-security-review); CodeRabbit used hourly per-user limits on reviews [F] — [CodeRabbit](https://coderabbit.ai/blog/how-we-built-cost-effective-generative-ai-application)

### Inferences
- A cheap pipeline consistent with these sources:
  1. **Deterministic pre-filter.** Drop generated, vendored, test-fixture, binary and deletion-only changes. For Go, `vendor/`, `*_test.go` (optional), `*.pb.go` and generated mocks are obvious candidates.
  2. **Risk triage.** Rules first (paths touching auth, crypto, `net/http` handlers, `os/exec`, `database/sql`, `unsafe`, templates), then a cheap model.
  3. **Per-file or per-function fan-out in parallel.** Each call keeps its prompt at or under 100k tokens to stay in Haiku 5.5's low price band.
  4. **Shared cached prefix.** System rubric, CWE checklist, Go-specific guidance and a token-budgeted repo map, at least 512 tokens for Haiku 5.5 or 4,096 for Haiku 4.5 to be cacheable.
  5. **On-demand context tools.** Definitions, callers and callees via tree-sitter, gopls or ctags, plus grep, rather than a standing embedding index.
  6. **One fixed JSON schema for findings.** Changing the format busts the prompt cache.
  7. **Independent verification pass** on each candidate finding (falsification-first, sees the diff plus the cited code).
  8. **Deduplicate, then threshold** (see Q5).
- Rough cost arithmetic from list prices (not a measured figure):
  - One Haiku 5.5 pass with 50k input and 3k output tokens costs about $0.005 + $0.0015 ≈ $0.0065 uncached.
  - Ten parallel 20k-token file calls with 1k output each cost about $0.02 + $0.005 = $0.025 before caching.
  - The same workload on Haiku 4.5 costs about 10× more.
  - Both are two to three orders of magnitude below the $15–25 multi-agent review.
- For evaluation runs (N cases × 3–5 repeats × model or prompt variants), the 50% Batch discount and caching stack. Offline benchmark sweeps should therefore go through Batch, while live PR reviews use the synchronous API.
- Because Anthropic's newer tokenizer yields about 30% more tokens for the same text, token budgets measured on an older model or tokenizer should be re-measured before setting the 100k chunk ceiling.

### Gaps
- No primary-source per-PR token counts were found for CodeRabbit, Greptile, Copilot or PR-Agent in 2026. The CodeRabbit numbers are from 2023 and relative only.
- OpenAI and Google cache and price terms for their small models were not verified in this pass; only Anthropic's pages were fetched.
- No published latency distributions (p50/p95 per PR) were found for small-model single-pass reviewers.
- How CodeRabbit chunks very large PRs today, and any file-count limits, was not verified.

---

## 5. Calibration, deduplication and ranking of findings, and reporting formats (SARIF for GitHub code scanning)

### Takeaway
Do not trust an LLM's self-stated confidence or severity. Verbalized confidence clusters at 80–100%, Greptile found its 1–10 self-ratings "nearly random", and a 2026 ICSME study finds overconfidence prevalent in security judgments on code, getting worse at repository level. Better ranking signals are empirical: whether a finding recurs across repeated runs, agreement from an independent verifier, and learned feedback such as embeddings of upvoted and downvoted comments. Thresholds should be calibrated on a labelled set, for example with Platt or isotonic fitting, to meet a target false-positive-per-PR budget. For reporting, GitHub code scanning takes SARIF 2.1.0:
- dedupes alerts via `partialFingerprints.primaryLocationLineHash`;
- maps a numeric `security-severity` to critical/high/medium/low;
- orders results by level and `precision`;
- shows alerts in a PR only on lines the PR adds or edits.

### Cited Findings

#### Calibration of LLM confidence
- Xiong et al. ("Can LLMs Express Their Uncertainty?"):
  - LLMs "tend to be highly overconfident when verbalizing their confidence", with values "predominantly" in the 80–100% range, and some models have average ECE above 0.377.
  - Prompting strategies reduce ECE, but failure prediction remains hard.
  - Consistency-based (multi-sample) methods outperform verbalized confidence in most cases [S] — [arXiv 2306.13063](https://arxiv.org/abs/2306.13063)
- Greptile (Dec 2024) had the LLM rate each comment's severity from 1 to 10 and dropped scores below 7. "The LLMs judgment of its own output was nearly random", and it added an extra inference call. Few-shot good/bad examples made results worse [F] — [Greptile blog](https://greptile.com/blog/make-llms-shut-up)
- Siddiq, Rahman and Santos (ICSME 2026, arXiv 30 Jun 2026) studied GPT-4o-mini, Gemini-2.0-Flash and Qwen3-Coder-Next.
  - "Overconfidence is prevalent".
  - Functional calibration is worse than security calibration.
  - Architectural gating helps on controlled benchmarks, but calibration "deteriorates in repository-level settings".
  - Calibration-guided repair gave "only limited improvements" [F] — [arXiv 2606.31159](https://arxiv.org/abs/2606.31159)
- Post-hoc methods (temperature scaling, Platt scaling, isotonic regression) "can partially correct miscalibration without retraining". Verbalized confidence "may reflect linguistic bias rather than true uncertainty" [S] — [arXiv 2606.31159 PDF](https://arxiv.org/pdf/2606.31159)
- ConfidenceBench (2026) tested 15 frontier LLMs: the most accurate model is not the best calibrated, and several score worse than a calibrated-random Brier baseline [S] — [arXiv 2607.20526](https://arxiv.org/pdf/2607.20526)
- Fine-tuning with a proper scoring rule (ConfTuner) is proposed to make verbalized confidence track correctness, while prompt-only methods "have shown limited effects" [S] — [arXiv 2508.18847](https://arxiv.org/html/2508.18847v1)
- Stability across runs as a signal: in Snyk's 5-run study, 134 of 158 reference-matched findings appeared in all five runs, while 80 of 161 unmatched findings appeared in only one [F] — [arXiv 2606.15762](https://arxiv.org/abs/2606.15762). Separately, an informal 51-run experiment argues majority voting "picks persistence, not correctness" [S, non-peer-reviewed] — [DEV](https://dev.to/tauridev/i-had-a-local-llm-review-the-same-code-51-times-majority-voting-picks-persistence-not-correctness-4g15)

#### Filtering, deduplication and ranking in practice
- Greptile's effective filter:
  - Per-team embeddings of past comments, labelled by developer reactions, stored in a vector DB.
  - A new comment is blocked if its cosine similarity exceeds a threshold (value not given) with at least 3 unique downvoted comments, and passes if similar to 3 upvoted ones.
  - The addressed rate went from 19% to "55+%" within two weeks [F] — [Greptile blog](https://greptile.com/blog/make-llms-shut-up)
  - Greptile's docs claim an 80% reduction in ignored comments and 3× higher suggestion adoption (self-reported) [S] — [Greptile docs](https://www.greptile.com/docs/how-greptile-works/memory-and-learning)
- Verification passes: Anthropic Code Review agents verify bugs to filter false positives and rank by severity [F] — [Claude blog](https://claude.com/blog/code-review). OpenCodeReview's reflector "sees only the diff" and applies a falsification-first filter [F] — [arXiv 2608.09290](https://arxiv.org/abs/2608.09290). The security-review Action runs an LLM false-positive filter plus hard exclusions, with custom filtering instructions [F] — [GitHub](https://github.com/anthropics/claude-code-security-review)
- Aggregating several reviews (the SWR-Bench "multiple review" strategy) increased F1 by up to 43.67% [F] — [arXiv 2509.01494](https://arxiv.org/abs/2509.01494)
- ReviewBench semantically deduplicated overlapping candidate findings from multiple sources when building ground truth [F] — [ReviewBench](https://blog.github.com/ai-and-ml/reviewbench-an-open-benchmark-for-ai-code-review/)
- Ranking changed functions by whether static analysis flagged them improved precision by 12% and recall by 5.6% in secure code review [S] — [Charoenwet et al.](https://arxiv.org/abs/2407.12241)
- The security-review Action's `run-every-commit` option (default false) skips its cache check and "may increase false positives on PRs with many commits" [F] — [GitHub](https://github.com/anthropics/claude-code-security-review)

#### SARIF and GitHub code scanning (docs fetched 2026-12-14)
- Only **SARIF 2.1.0** is supported. Required properties include `version`, `runs[]`, `tool.driver`, `results[]`, `message.text`, `locations[]`, `partialFingerprints` and the `physicalLocation` region fields; empty strings are not supported [F] — [GitHub SARIF docs](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)
- **Deduplication across runs** (same source):
  - GitHub uses only `partialFingerprints.primaryLocationLineHash`, and `ruleId` and file paths must stay stable or duplicates appear.
  - `upload-sarif` fills in missing fingerprints from source. API uploads without fingerprints may show duplicates; the codeql-action `src/fingerprints.ts` is the suggested reference implementation.
- **Severity and ordering** (same source):
  - `properties.security-severity` applies when tags include "security": over 9.0 is critical, 7.0–8.9 high, 4.0–6.9 medium, 0.1–3.9 low, and 0.0 or out of range means none.
  - `precision` takes very-high, high, medium or low, and results are ordered by level and then precision.
  - `level` is note, warning or error.
  - `properties.tags[]` are used for filtering.
- **Limits** (same source): 10 MB gzip per file; 20 runs per file; 25,000 results per run, with only the top 5,000 by severity displayed; 25,000 rules per run; 1,000 locations per result, with 100 shown; 20 tags per rule, with 10 shown; 1,000,000 alerts overall. The docs internally conflict on locations, saying "up to a maximum of 10" in one place.
- **Multiple analyses** (same source): `runAutomationDetails.id` is parsed as `category/run-id`. Categories separate analyses of the same tool and commit.
- **PR display** (same source): an alert appears in a PR check only if all its identified lines are in the diff and were added or edited, not deleted.

### Inferences
- A calibration recipe consistent with the evidence:
  1. Collect candidate findings over k = 3–5 samples per PR on a labelled dev set.
  2. Build features: recurrence count across samples, verifier verdict (and votes, if more than one verifier), rule/CWE category, whether the location is on added lines, and the self-reported severity (as a weak feature only).
  3. Fit an isotonic or Platt model to the probability that a finding is a true positive.
  4. Choose the threshold that meets a target expected false-positives-per-PR on benign PRs.

  Recalibrate whenever the model, prompt or schema changes, since calibration is model-specific.
- Within-PR dedup key: the tuple (file, enclosing function or Go symbol, normalized CWE family), plus embedding or semantic similarity of explanations to merge paraphrases from different chunks or samples. Keep the highest-calibrated instance and attach the recurrence count.
- For SARIF output, set the following so that GitHub dedups and orders the results:

  | SARIF field | Value |
  |---|---|
  | `ruleId` | A stable ID, e.g. `go/sql-injection` or a CWE-based ID |
  | `level` | From calibrated severity |
  | `security-severity` | Numeric severity (e.g. 7.5 for high) |
  | `precision` | Calibrated-probability bins mapped to very-high, high, medium or low |
  | `partialFingerprints.primaryLocationLineHash` | Computed from normalized line content, so results survive line shifts across pushes |

  Anchor each result's primary location to an added or modified line, or it won't appear on the PR.
- Hard-exclusion lists, as in Anthropic's Action, are a cheap first-order filter. They trade recall in excluded classes (for example DoS and open redirect) for fewer false positives, so the evaluation should report recall with and without excluded classes.

### Gaps
- No source found reporting calibration curves (ECE or Brier) specifically for LLM PR-security findings on Go or any language at diff level. The ICSME 2026 abstract gives no numbers.
- Greptile does not publish its cosine-similarity threshold. No public data was found comparing embedding-feedback filters with calibrated verifier thresholds.
- The SARIF 2.1.0 OASIS specification itself was not fetched (only GitHub's subset documentation). Semantics of SARIF `rank` and `baselineState` for PR-only "new findings" views were not verified.
- Snyk's full paper was not read, so its cross-run matching criteria (file/line tolerance) and any majority-vote analysis are unknown.
