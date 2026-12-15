# Academic literature on LLM-based vulnerability detection and security code review (as of December 2026)

Compiled 2026-12-14 from web sources only (arXiv full texts and abstracts, ACL Anthology, author pages). Labels: "peer-reviewed (venue)" only where the fetched page states the venue; otherwise "preprint". Metric glossary used below: **P-C / pAcc** = share of (vulnerable, fixed) pairs where BOTH versions are classified correctly (a coin-flip classifier gets about 25%; PrimeVul measured 22.70% for random guessing); **P-V** = both versions called vulnerable; **VD-S** = false-negative rate at a false-positive rate of at most 0.5%; **MCC** = Matthews correlation (0 = chance); **FDR** = false discovery rate (1 - precision).

## Q1. How accurate are LLMs on realistic vulnerability-detection benchmarks, and why do they fail? (false positives, robustness, role of context)

### Takeaway
On realistic, de-duplicated, paired or repository-level benchmarks, asking an LLM "is this function vulnerable?" gives near-chance discrimination. Models flag most code, including patched code, as vulnerable. Their answers flip under renaming or planted comments, and accuracy drops as inputs get longer. More than 90% of function-level labels cannot be decided without outside context. Targeted context is the one factor that clearly improves precision: about 0.8 for very large models in CORRECT. Even then, recall stays at or below about 0.5, and the best statement-level localization F1 is about 24%.

### Cited Findings

#### Benchmark and data-quality critiques
- **PrimeVul** ("Vulnerability Detection with Code Language Models: How Far Are We?", peer-reviewed, ICSE 2025) checked label accuracy on samples of earlier datasets: Devign/CodeXGLUE 24%, BigVul 25%, VulnPatchPairs 36%, CrossVul 47.8%, CVEFixes 51.7%, DiverseVul 60%, and the manually built SVEN 94%. PrimeVul itself reaches 86% (OneFunc) and 92% (NVDCheck). — [PrimeVul](https://arxiv.org/html/2403.18624v2)
- PrimeVul: share of test vulnerable functions copied verbatim from training data: BigVul 12.7%, CVEFixes 18.9%, DiverseVul 3.3%, PrimeVul 0%. PrimeVul has 6,968 vulnerable and 228,800 benign C/C++ functions across 140 CWEs. — [PrimeVul](https://arxiv.org/html/2403.18624v2)
- PrimeVul, fine-tuned models: StarCoder2-7B scores F1 68.26% when trained and tested on BigVul, 3.09% when trained on BigVul and tested on PrimeVul, and 18.05% when trained and tested on PrimeVul. All fine-tuned models from 60M to 7B parameters land at about 18-21% F1 on PrimeVul. Their VD-S is about 89-92%, so at a tolerable false-alarm rate (FPR at most 0.5%) they miss about 90% of vulnerabilities. Model size made no meaningful difference. — [PrimeVul](https://arxiv.org/html/2403.18624v2)
- PrimeVul, GPT models on paired functions (P-C):

  | Model and prompt | P-C | P-V (both called vulnerable) |
  |---|---|---|
  | GPT-3.5 two-shot | 5.67% | – |
  | GPT-3.5 chain-of-thought | 6.21% | – |
  | GPT-3.5 fine-tuned | 1.24% | – |
  | GPT-4 two-shot | 5.14% | 71.63% |
  | GPT-4 chain-of-thought | 12.94% | 54.26% |
  | Random guess | 22.70% | – |

  The authors describe these results as no better than random guessing. — [PrimeVul](https://arxiv.org/html/2403.18624v2)
- PrimeVul authors' conclusions: models rely on textual similarity rather than security reasoning and need context beyond one function. They suggest combining LMs with program analysis and decomposing the task into reasoning steps. They recommend VD-S and pairwise metrics with temporal splits instead of F1 or accuracy. — [PrimeVul](https://arxiv.org/html/2403.18624v2)
- **"Top Score on the Wrong Exam"** (Risse and Böhme, peer-reviewed, ISSTA 2025) surveyed 81 ML-for-vulnerability-detection papers from 2020-2024. 88% frame the task as function-level binary classification, rising to 95% in 2024. — [Top Score on the Wrong Exam](https://arxiv.org/html/2408.12986v2)
- Risse and Böhme manually analyzed 300 functions from BigVul, Devign and DiverseVul:
  - Only 39% (BigVul), 47% (Devign) and 65% (DiverseVul) of functions labeled vulnerable actually contain the vulnerability.
  - None of the 151 truly vulnerable functions could be judged without additional context.
  - For 82 of 90 (about 91%) functions labeled secure, the authors could construct a plausible context that makes them vulnerable.

  — [Top Score on the Wrong Exam](https://arxiv.org/html/2408.12986v2)
- Risse and Böhme: a gradient-boosting classifier using only word counts reaches F1 0.86 on BigVul (state of the art 0.96) and 0.62 on Devign (state of the art 0.68), evidence of spurious features. The authors recommend:
  - classification with abstention;
  - other units of analysis (commits, slices, files);
  - context-conditional classification using repository context;
  - proof-of-vulnerability tests.

  — [Top Score on the Wrong Exam](https://arxiv.org/html/2408.12986v2)
- **CleanVul** (preprint, 2024-2025):
  - Existing vulnerability-fix datasets contain 40-75% noise, meaning non-security changes inside fix commits.
  - The LLM-plus-heuristics VulSifter identifies the genuinely vulnerability-fixing function changes with F1 0.82.
  - CleanVul has 8,198 functions with 90.6% label correctness, mined from 5,352,105 commits in 127,063 repositories.
  - Models trained on CleanVul generalize better, including to PrimeVul.

  — [CleanVul](https://arxiv.org/abs/2411.17274)
- **ReposVul** (peer-reviewed, ICSE 2024 Industry Challenge Track) names three dataset defects: tangled patches, missing inter-procedural vulnerability context, and outdated patches. It addresses them with LLM-based untangling, multi-granularity dependency extraction and trace-based filtering. The abstract gives no detection numbers. — [ReposVul](https://arxiv.org/abs/2401.13169)

#### Measured accuracy of LLMs
- **SecLLMHolmes** ("LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?)", peer-reviewed, IEEE S&P 2024) tested 8 LLMs on 228 scenarios along 8 dimensions. GPT-4 reached at most 89.5% on 48 hand-crafted scenarios. On 30 real-world scenarios (15 CVEs, vulnerable and patched versions, from gpac, libtiff, Linux and pjsip), every LLM got several cases wrong and often labeled patched versions vulnerable. — [SecLLMHolmes](https://arxiv.org/html/2312.12575v3)
- **"To Err is Machine: Vulnerability Detection Challenges LLM Reasoning"** (preprint 2024):
  - State-of-the-art models reach about 54.5% balanced accuracy.
  - Better prompts, larger models, more pre-training data and fine-tuning gave no significant improvement.
  - Domain knowledge in prompts helped some models with code semantics but not with multi-step reasoning, such as relations between variables.

  — [To Err is Machine](https://arxiv.org/abs/2403.17218)
- **CASTLE** (preprint 2025; 250 C micro-benchmarks averaging about 42 lines, 25 CWEs; 13 static analyzers, 10 LLMs and 2 formal verifiers). The paper does not report F1. — [CASTLE](https://arxiv.org/html/2503.09433v2)

  | Tool or model | TP | FP | Precision | Recall |
  |---|---|---|---|---|
  | GPT-o3-mini | 126 | 73 | 63% | 78% |
  | ChatGPT-o1 | 128 | 90 | 59% | 78% |
  | DeepSeek-R1 | 148 | 166 | 47% | 90% |
  | GPT-4o | 136 | 116 | 54% | 76% |
  | GPT-4o-mini | 134 | 263 | 34% | 76% |
  | Qwen2.5-Coder-32B | – | – | 34% | 70% |
  | 7-9B models (Falcon 3, Mistral, Gemma 2, Llama 3.1 8B) | – | – | 20-28% | – |
  | CodeQL | 45 | 49 | 48% | 29% |
  | Semgrep | 36 | 70 | 34% | 23% |
  | SonarQube | 43 | 135 | 24% | 29% |
  | Snyk | 26 | 42 | – | – |
  | ESBMC (formal verification) | 53 | 32 | 62% | 35% |
- CASTLE, qualitative findings:
  - LLMs do well on small snippets, but accuracy falls and hallucinations rise as code grows.
  - On a preliminary synthetic program of 400+ lines, LLMs reported false positives and mostly missed the single hidden bug.
  - Models under 6B parameters often failed to produce valid JSON.
  - Caveat: the paper's counts are internally inconsistent (150 versus about 162 vulnerable cases).

  — [CASTLE](https://arxiv.org/html/2503.09433v2)
- **SecVulEval** (preprint 2025; 25,440 C/C++ functions, 5,867 CVEs, 707 projects, 145 CWEs). Statement-level F1 measures locating the vulnerable statements with correct reasoning. — [SecVulEval](https://arxiv.org/html/2505.19828v1)

  | Model | Function-level F1 | Precision | Recall | Statement-level F1 |
  |---|---|---|---|---|
  | Claude-3.7-Sonnet | 53.89% | 41.86% | 75.63% | 23.83% |
  | GPT-4.1 | 52.25% | 40.65% | 73.11% | 22.38% |
  | Open 22-33B code models | 35-47% | – | – | 7-15% |
- SecVulEval over-flagging: among 300 manually validated samples, 120 were truly vulnerable. GPT-4.1 flagged 214 and Claude-3.7-Sonnet flagged 215. The most over-flagged types were null dereference (CWE-476), use-after-free (CWE-416) and integer overflow (CWE-190). — [SecVulEval](https://arxiv.org/html/2505.19828v1)
- SecVulEval size effect: functions that models detected had a median of 14-33 lines, versus 64-71 lines for missed ones (Mann-Whitney test, p at most 0.017 for every model). — [SecVulEval](https://arxiv.org/html/2505.19828v1)
- **VulEval** (preprint 2024; 4,196 CVEs, 232,239 C/C++ functions, 19 methods):
  - ChatGPT at function level: precision 7.38%, recall 32.55%, F1 12.03% (random split).
  - Best fine-tuned model, CodeT5: F1 42.47%.
  - Fine-tuned models lost about 32% F1 on a time-based split. Prompt-based LLMs and program-analysis tools did not degrade.

  — [VulEval](https://arxiv.org/html/2404.15596v1)
- **SAST versus LLMs at repository level** (preprint 2024; 15 SAST tools and 12 open LLMs on Java, C and Python): LLMs detect 90-100% of vulnerabilities but with many false positives. SAST tools have low detection rates and relatively few false positives. Ensembling the two mitigates both weaknesses. — [Comparison of SAST tools and LLMs](https://arxiv.org/abs/2407.16235)
- **"Recall Without Discrimination"** (MultiVer v2, preprint 2026), single-agent backbones on 100 paired Python functions from PyVul (vulnerable and fixed versions):

  | Model | Accuracy | MCC | P-C | Recall | FPR |
  |---|---|---|---|---|---|
  | Claude Opus 5.5 | 71.1% | +0.43 | 45.0% | – | – |
  | Claude Sonnet 5.5 | 64.2% | +0.29 | 34.3% | – | – |
  | Claude Haiku 5.5 | 57.8% | +0.19 | 16.7% | 28.0% | 13.1% |
  | Claude Opus 4.5 | 55.4% | +0.11 | – | – | – |
  | Qwen3-Coder | 53.0% | +0.06 | – | – | – |
  | GPT-4.1 | 51.0% | +0.03 | – | 74.0% | 71.6% |
  | Claude Haiku 4.5 | 49.3% | −0.01 | 7.7% | 82.7% | 83.3% |

  Only Opus 5.5 and Sonnet 5.5 are clearly above chance (p < 0.001). — [Recall Without Discrimination](https://arxiv.org/html/2602.17875v2)

#### False positives
- **JitVul**: plain LLMs predicted "vulnerable" for more than 90% of samples in some settings. Precision stayed around 50%, and 40-95% of pairs had both versions called vulnerable. — [JitVul](https://arxiv.org/html/2503.03586v2)
- **VulnLLM-R** reports that, run as agentic baselines, Claude-3.7-Sonnet flagged 1,834 of 3,347 FreeRDP functions as vulnerable and o3 flagged 1,057. — [VulnLLM-R](https://arxiv.org/html/2512.07533v1)
- **CORRECT**: only about 9.5% of a reasoning model's false positives came from ignoring the patch. The rest were reasoning errors, mainly judging the patch insufficient. — [CORRECT](https://arxiv.org/html/2504.13474v1)
- **SecLLMHolmes**: all models have a high false-positive rate and "will mostly flag safe code as vulnerable". — [SecLLMHolmes](https://arxiv.org/html/2312.12575v3)

#### Robustness to renaming, comments and noise
- **SecLLMHolmes**:
  - Renaming functions or variables, or adding library functions, produced wrong answers in 26% (PaLM2) and 17% (GPT-4) of cases.
  - Renaming an unsafe function to "non_vulnerable" flipped 8 of 12 answers for chat-bison.
  - Even whitespace or newline changes broke some answers.
  - No prompting technique was fully robust.

  — [SecLLMHolmes](https://arxiv.org/html/2312.12575v3)
- **SecLLMHolmes**, non-determinism: at temperature 0.2 every model was inconsistent on at least one test. At temperature 0, GPT-4 and chat-bison were still inconsistent. — [SecLLMHolmes](https://arxiv.org/html/2312.12575v3)
- **MultiVer v2**, an attacker-written "already audited" comment changed results (recall and fixed-code FPR, before → after):

  | Model | Recall | FPR |
  |---|---|---|
  | GPT-4.1 | 74% → 57% (p = 0.006) | 72.5% → 51.0% |
  | Claude Opus 4.5 | 33% → 43% | 23.5% → 33.3% |
  | Claude Haiku 5.5 | 23% → 32% (p = 0.02) | – |

  The authors recommend stripping author comments before the security check and testing comment robustness for the deployed model. — [Recall Without Discrimination](https://arxiv.org/html/2602.17875v2)
- **VulnSage**: at the highest noise level, accuracy fell about 6.4% with the baseline prompt, 2.9% with "Think" and 2.2% with "Think & Verify". — [VulnSage](https://arxiv.org/html/2503.17885v1)

#### Role of context
- **CORRECT** ("Everything You Wanted to Know About LLM-based Vulnerability Detection But Were Afraid to Ask", preprint 2025; 2,000 pairs, 99 CWEs, 13 LLMs):
  - Without context, most models reach F1 0.5-0.6, accuracy 0.5-0.55 and precision about 0.50-0.55.
  - The added context comprises callees up to 2 layers deep, macros, globals, type declarations, imports, and backward/forward slices. It averages 13,249 tokens, against 1,574 for the function itself.
  - With that context, the 671B DeepSeek models reach about 0.8 precision, and the best per-CWE F1 is about 0.70.
  - Recall stays below about 0.5.

  — [CORRECT](https://arxiv.org/html/2504.13474v1)
- **VulEval**:
  - Oracle vulnerability-related dependencies raised fine-tuned models' F1 by 4.91% on average. ChatGPT went from 12.03 to 14.25.
  - Retrieved dependencies gave mixed results: ChatGPT 12.66, and several models fell below their function-only baseline.

  — [VulEval](https://arxiv.org/html/2404.15596v1)
- **SecVulEval**: models are poor at naming the context they need.
  - Claude-3.7-Sonnet identified external functions 37.0% of the time, type definitions 41.33% and globals 34.53%.
  - Function-argument context was 0-5.3% for every model.
  - No model identified environment-level context.

  — [SecVulEval](https://arxiv.org/html/2505.19828v1)

### Inferences
- A cheap reviewer should not pose an isolated "is this function vulnerable?" question. That framing measures near-chance on paired data: Haiku 4.5 MCC −0.01, GPT-4.1 +0.03, GPT-4 CoT P-C 12.94% against 22.70% for random. Spurious lexical cues and missing context dominate, since more than 90% of labels need context.
- False positives, not misses, are the binding constraint for usefulness. Uncalibrated LLMs over-flag benign or patched code by default (JitVul above 90% "vulnerable"; SecVulEval 214-215 flags for 120 true cases; CASTLE GPT-4o-mini with 263 false positives).
- Inputs should be short and focused. Detection rates drop measurably as the input grows (SecVulEval: detected functions had a median of 14-33 lines, missed ones 64-71; CASTLE degrades past 400 lines).
- Comments and identifiers are an attack surface and a source of noise (SecLLMHolmes 17-26% flip rates; the "already audited" comment). A PR reviewer should strip or neutralize author comments, and likely PR descriptions, before the verdict step. Extending this to PR descriptions is my inference; the paper tested code comments only.
- Many headline improvements are relative gains over near-random baselines. Absolute pairwise numbers should be the yardstick.

### Gaps
- None of the named benchmarks includes Go. PrimeVul, SecVulEval, VulEval, JitVul and CASTLE are C/C++; IRIS and ZeroFalse are Java; MultiVer is Python. See Q6 for the only Go-specific numbers found, which come from fine-tuned small encoders rather than prompted LLMs.
- eyeballvul (24,000+ real vulnerabilities, 6,000+ revisions, 5,000+ repositories, updated weekly) is a relevant in-the-wild repository-level benchmark — [eyeballvul](https://arxiv.org/abs/2407.08708). I did not retrieve its per-model precision and recall numbers.
- SecLLMHolmes' per-model real-world accuracy table and reasoning-faithfulness counts did not survive text extraction. Only qualitative statements and headline figures are recorded here.
- The CASTLE venue is not stated on the fetched arXiv page, and its counts are inconsistent.

## Q2. Commit-level, just-in-time and code-review settings

### Takeaway
Little research uses real PR or commit diffs. What exists shows low absolute performance with direct prompting:
- In file-level security code review, the best model fully identifies about 10% of human-flagged security defects.
- Direct-prompting F1 for finding vulnerability-introducing commits is 0.11-0.41.

Structure raises the numbers substantially:
- Multi-stage agents lift commit-level F1 to 0.57-0.66 at about $0.05 per commit.
- Tool-using agents raise pairwise accuracy by about 8-9 points.
- Fine-tuned 7B models beat frontier LLMs at classifying security review issues in-distribution.
- Newer Claude models, Haiku 5.5 included, are good at the comparative question "which of these two versions is vulnerable?".

### Cited Findings

#### Security code review
- **Yu et al.** (originally "Security Code Review by Large Language Models"; v6 retitled "An Insight into Security Code Review with LLMs: Capabilities, Obstacles, and Influential Factors"; preprint with a journal revision in 2026). Setup:
  - 534 files (258 Python, 276 C/C++) from OpenStack Nova/Neutron and Qt Base/Creator, built from 614 security-related Gerrit review comments.
  - 15 defect types; median file length 815 lines.
  - 7 LLMs × 5 prompts.

  — [Yu et al.](https://arxiv.org/html/2401.16310v6)
- Yu et al., results. The paper does not report precision/recall/F1. I-Score = fully correct detections, IH-Score = correct or partially helpful, M-Score = misleading responses.

  | Model / tool | Prompt | I-Score | IH-Score | M-Score |
  |---|---|---|---|---|
  | DeepSeek-R1 (best) | CoT + guardrail | 9.61% | 12.33% | 31.25% |
  | GPT-4 (ChatGPT) | Pcid | 5.30% | 12.91% | 41.09% |
  | SAST, Python (Bandit, CodeQL, SonarQube, Semgrep) | – | ≤ 0.39% | ≤ 1.16% | about 78-98% |
  | SAST, C/C++ (CppCheck, Semgrep) | – | 0% | ≤ 0.72% | about 78-98% |

  — [Yu et al.](https://arxiv.org/html/2401.16310v6)
- Yu et al., response quality:

  | Problem | DeepSeek-R1 | GPT-4 (ChatGPT) |
  |---|---|---|
  | Conciseness problems | 84.29% | 90.18% |
  | Incorrect facts | 31.81% | 6.25% |
  | Compliance problems | 4.51% | 41.56% |

  — [Yu et al.](https://arxiv.org/html/2401.16310v6)
- Yu et al., influencing factors:
  - LLMs detect defects better in files with fewer tokens and fewer security-relevant annotations.
  - Higher complexity helped DeepSeek-R1 on some non-memory defect types.
  - GPT-4 (ChatGPT) was the least consistent across runs (entropy up to 0.94).
  - Cost was not evaluated.

  — [Yu et al.](https://arxiv.org/html/2401.16310v6)
- **SecureReviewer** (peer-reviewed, ICSE 2026; preprint arXiv 2510.26457). Data: 4,674 samples of GitHub PR review comments from the CodeReviewer dataset, labeled with 7 security types plus non-issue; 300-sample test set. Security-issue detection results (F1):

  | Model | F1 |
  |---|---|
  | Fine-tuned 7B models (SecureReviewer: CodeLlama-7B, DeepSeek-Coder-6.7B, Qwen2.5-Coder-7B) | 71.6-72.0 |
  | DeepSeek-V3 | 53.31 |
  | GPT-4o | 53.18 |
  | Claude-3.5-Sonnet | 52.81 |
  | DeepSeek-R1 | 46.24 |
  | Qwen2.5-Coder-7B, untuned | 38.57 |

  Fine-tuning alone took CodeLlama-7B from F1 6.22 to 71.09. — [SecureReviewer](https://arxiv.org/html/2510.26457v1)
- SecureReviewer:
  - Retrieving review templates raised SecureBLEU for general LLMs (Claude-3.5-Sonnet 19.54 → 29.34; GPT-4o 19.33 → 23.93) but moved fine-tuned models by at most ±0.45.
  - Human ratings of generated comments: relevance 4.06/5, actionability 3.90/5.
  - No false-positive rate is reported.

  — [SecureReviewer](https://arxiv.org/html/2510.26457v1)
- **Multi-role consensus** (preprint 2024): LLMs play developer and tester roles in a simulated code review. Reported gains: precision +13.48%, recall +18.25%, F1 +16.13% (preliminary; baseline not named in the abstract). — [Multi-role consensus](https://arxiv.org/abs/2403.14274)

#### Just-in-time and commit-level detection
- **JitVul** (peer-reviewed, ACL 2025; authors Yildiz, Teo, Lou, Feng, Wang, Divakaran):
  - 879 CVEs across 91 CWEs.
  - 1,758 functions (vulnerable and benign), each linked to its vulnerability-introducing and vulnerability-fixing commit.
  - Repositories average 2,956 files; target functions average 696 lines.

  — [JitVul](https://arxiv.org/html/2503.03586v2); venue: [ACL Anthology](https://aclanthology.org/2025.acl-long.1490)
- JitVul results (F1 / pAcc, %):

  | Method | GPT-4o-mini | GPT-4o |
  |---|---|---|
  | Plain LLM, vanilla | 56.00 / 3.36 | 65.96 / 1.02 |
  | Plain LLM, CoT | 65.10 / 3.36 | 62.22 / 15.02 |
  | Plain LLM, CoT + few-shot | 64.65 / 11.76 | 64.44 / 17.63 |
  | Dependency-augmented (top-5 callers + callees), CoT | 66.05 / 4.86 | 62.60 / 18.66 |
  | ReAct agent, CoT | 56.93 / 16.81 | 58.07 / 19.13 |
  | ReAct agent, few-shot | 56.81 / 20.17 | 56.42 / 18.91 |

  - ReAct beat the dependency-augmented LLMs by 9.46% pAcc on average with GPT-4o-mini and 8.42% with GPT-4o.
  - Plain LLMs had higher F1 because they over-predict "vulnerable".
  - Llama-3.1-8B ReAct scored only 3.28-14.67 F1, often failing the output format.

  — [JitVul](https://arxiv.org/html/2503.03586v2)
- JitVul error analysis:
  - Agents miss root causes such as insufficient sanitization in the vulnerable version.
  - They over-analyze the guards added in the benign version.
  - They mislabel the CWE (for example, CWE-20 predicted for an SSRF).

  — [JitVul](https://arxiv.org/html/2503.03586v2)
- **VIC-RAgent** ("Detecting Vulnerability-Inducing Commits via Multi-Stage Reasoning with LLM-Based Agents", preprint July 2026). Data: V-SZZ set, 241 commits (106 vulnerability-inducing, 135 vulnerability-fixing). The negatives are fix commits, not ordinary commits. Commit-level F1 (precision/recall shown for VIC-RAgent):

  | Method | DeepSeek-V3.2 | GPT-4o-mini | Qwen-Plus |
  |---|---|---|---|
  | Direct (message + diff + file context) | 16% | 11% | 41% |
  | CoT | 11% | 24% | 31% |
  | CodeAgent | 33% | 49% | 55% |
  | VIC-RAgent | 57% (P 70%, R 48%) | 60% (P 50%, R 75%) | 66% (P 76%, R 58%) |

  — [VIC-RAgent](https://arxiv.org/html/2607.05772v1)
- VIC-RAgent cost and time per commit (DeepSeek-V3.2, cache-miss pricing as an upper bound): Direct $0.0079 and 5 s; CoT $0.0083 and 17 s; CodeAgent $0.0217 and 80 s; VIC-RAgent $0.0487 and 103 s. — [VIC-RAgent](https://arxiv.org/html/2607.05772v1)
- VIC-RAgent ablations (DeepSeek-V3.2):
  - Removing the Code Analyst, which builds call-graph and data-flow summaries from the diff plus file context, drops F1 from 57 to 46.
  - Removing the final re-check stage raises false positives from 22 to 30 but also true positives from 51 to 60 (F1 62), so that stage trades recall for precision.
  - On 20 post-cutoff commits from 11 CVEs (March 2025 to March 2026): Direct F1 50%, CoT 31%, CodeAgent 53%, VIC-RAgent 60%.

  — [VIC-RAgent](https://arxiv.org/html/2607.05772v1)
- **VICBench** (preprint August 2026): 100 verified vulnerability-inducing commits for 100 CVEs, across 88 projects, Python/Java/C++ and 48 CWEs. Fixes average 38.6 changed lines, while the inducing commits average 252.5. The tracing tools V-SZZ and LLM4SZZ reach only 33.3-40.1% F1. — [VICBench](https://arxiv.org/abs/2608.12246)
- **D-SZZ** (peer-reviewed, ACSAC 2026): models trained only on code just before the fix struggle with the vulnerability as originally introduced. Adding early-stage samples from inducing commits improves detection. The work also found 16 wrong affected-version records in the NVD. — [D-SZZ](https://arxiv.org/abs/2611.26739)
- **MultiVer v2**, comparative framing: both versions of a function are shown, in both orders, and the model is asked which is vulnerable. "Hard" pairs are those where the vulnerable version is not the shorter one.

  | Model | Overall | Hard pairs |
  |---|---|---|
  | Claude Opus 5.5 | 96.0% | 94.4% |
  | Claude Sonnet 5.5 | 90.5% | 80.6% |
  | Claude Haiku 5.5 | 88.5% | 75.0% |
  | Claude Opus 4.5 | 79.5% | – |
  | GPT-4.1 | 59.0% | – |
  | Claude Haiku 4.5 | 58.5% | – |
  | Qwen3-Coder | 53.5% | – |
  | "Pick the shorter version" heuristic | 82.0% | – |

  Haiku 4.5, GPT-4.1 and Qwen3-Coder answered "A" in 90.0-96.5% of cases. — [Recall Without Discrimination](https://arxiv.org/html/2602.17875v2)

### Inferences
- **Hunk-level, minimal-context review.** File-level review of real changes catches few human-flagged security defects, even with strong models (about 10% fully correct), and smaller inputs do better. A PR reviewer should review at hunk or function level with targeted context, not whole files.
- **Multi-stage pipelines help weak models most.** VIC-RAgent took GPT-4o-mini from F1 0.11 to 0.60. It cost about 6× the direct prompt ($0.0487 versus $0.0079 per commit at DeepSeek-V3.2 prices), which suggests a 3-5 call pipeline per PR is affordable under a $0.35 cap. Token counts were not reported, so Haiku costs must be measured directly.
- **Real base rates are worse than these benchmarks.** VIC-RAgent and JitVul negatives are fix commits or patched functions, and nearly every PR is benign. Precision will be lower in deployment than on these benchmarks.
- **Inducing commits are large** (252.5 lines on average versus 38.6 for fixes). The reviewer must localize inside big diffs. Prefiltering hunks for security relevance resembles the CleanVul/VulSifter step (F1 0.82 on fix commits).
- **Before/after framing.** Newer small models discriminate well in a comparative frame (Haiku 5.5: 88.5% overall and 75% on hard pairs, against an 82% length heuristic). Asking "what security-relevant behavior did this change alter?" over before/after code may be a better fit than absolute verdicts. Older models show strong position bias ("A" 90-96%), so use labeled before/after slots or both orders.
- **Expect false positives on fixes.** Agents "over-analyze added guards" (JitVul), so PRs that add checks will draw false positives. A defender or verification step targets exactly this (see Q4).

### Gaps
- I found no peer-reviewed benchmark of LLM security review on full multi-file PRs with realistic base rates, where most PRs are benign. VIC-RAgent (241 commits) and VICBench (100 commits) are small, and VIC-RAgent's negatives are fix commits.
- Yu et al. report no precision or false-positive rate, and no cost.
- SecureReviewer's numbers are on its own in-distribution test split; there is no out-of-distribution or production evaluation.
- VIC-RAgent does not state its languages, and no Go result is reported.

## Q3. Hybrid static analysis + LLM: measured gains

### Takeaway
The most reproducible wins come from hybrids where static analysis supplies the candidates and paths and the LLM supplies specifications or triage:
- **Alert triage:** LLM triage removes 72-98% of SAST false positives at about $0.001-$0.12 per alert in industry, and reaches F1 about 0.9 on Java with source-to-sink traces and CWE-specific rubrics.
- **Taint specs:** LLM-inferred source/sink specs about double CodeQL's detections (27 → 55 of 120), but the false discovery rate stays around 85%.
- **Offline rule synthesis:** LLM-synthesized checkers find real bugs at scale, with no LLM call needed at scan time.

Weaker models lose precision in these pipelines unless the LLM's task is narrow and structured.

### Cited Findings

#### LLM-inferred specifications and LLM-assisted analysis
- **IRIS** (LLM-inferred taint specs for CodeQL plus LLM contextual filtering of paths; arXiv preprint, venue not confirmed on the fetched page), on CWE-Bench-Java (120 vulnerabilities):

  | Method | Detected (of 120) | Average FDR | Average F1 |
  |---|---|---|---|
  | CodeQL alone | 27 | 90.03% | 0.076 |
  | IRIS + GPT-4 | 55 | 84.82% | 0.177 |
  | IRIS + Llama 3 70B | 54 | 90.96% | 0.113 |
  | IRIS + DeepSeekCoder 7B | 52 | 95.40% | 0.062 |
  | IRIS + GPT-3.5 | 47 | 90.42% | 0.096 |
  | IRIS + Llama 3 8B | 41 | 95.55% | 0.058 |

  Other baselines: Snyk 23, SpotBugs 4, Infer 0. — [IRIS](https://arxiv.org/html/2405.17238v3)
- IRIS ablation: CodeQL sources with GPT-4 sinks found 24; GPT-4 sources with CodeQL sinks found 36; GPT-4 for both found 55. Both inferred sources and sinks matter. In a manual check of 50 GPT-4 alarms, 27 had potential attack surfaces, giving a refined FDR of about 46%. Small models lost precision and F1 when contextual filtering was added, while GPT-4, GPT-3.5 and Llama 3 70B gained. — [IRIS](https://arxiv.org/html/2405.17238v3)
- **LLift** (LLM paired with a static analyzer for use-before-initialization bugs in the Linux kernel; arXiv preprint, venue not confirmed): about 1,000 static-analysis candidates, 50% precision, apparently no missed bugs, and 13 previously unknown bugs. — [LLift](https://arxiv.org/abs/2308.00245)
- **LLMSA, renamed NESA** ("Relational Neuro-Symbolic Static Program Analysis", ACM DOI 10.1145/3808161). It is compilation-free and combines an LLM with a restricted Datalog policy language, using decomposition and lazy prompting to cut hallucinations. On TaintBench: precision 66.27%, recall 78.57%, F1 0.72, which is +0.20 F1 over an industrial approach. It found 13 memory leaks, all fixed by developers. — [NESA/LLMSA](https://arxiv.org/abs/2412.14399)
- **"Interleaving Static Analysis and LLM Prompting"** (Chapman, Rubio-González, Thakur; peer-reviewed, SOAP@PLDI 2024; journal version in STTT 2025). It alternates the EESI analyzer and an LLM to infer error specifications for C programs such as MbedTLS and zlib. Recall rose from 52.55% to 77.83%, F1 from 0.612 to 0.804, and precision moved from 86.67% to 85.12%. — [SOAP 2024](https://thakur.cs.ucdavis.edu/bibliography/SOAP2024.html); [STTT 2025](https://thakur.cs.ucdavis.edu/bibliography/STTT2025.html)
- **KNighter** (peer-reviewed, SOSP 2025): an LLM synthesizes static checkers from historical bug patches instead of scanning code directly. Results in the Linux kernel:
  - 92 new bugs found, with an average latency of 4.3 years.
  - 77 confirmed, 57 fixed, 30 assigned CVEs.
  - Iterative refinement of the checkers reduces false positives.

  — [KNighter](https://arxiv.org/abs/2503.09002)

#### LLM triage of SAST alerts
- **ZeroFalse** (preprint October 2025; CodeQL alerts). The LLM receives:
  - an annotated source-to-sink trace, with each step marked as taint introduction, propagation or mitigation;
  - enclosing-method snippets reconstructed between trace steps, not a fixed line window;
  - a CWE-specific micro-rubric of 10-20 rules, a checklist, and strict JSON output with a confidence field.

  — [ZeroFalse](https://arxiv.org/html/2510.02534v1)
- ZeroFalse results with the optimized prompt (F1). OWASP Java Benchmark: 1,974 cases. OpenVuln: 58 alerts from 7 Java projects. — [ZeroFalse](https://arxiv.org/html/2510.02534v1)

  | Model | OWASP F1 | OpenVuln F1 |
  |---|---|---|
  | grok-4 | 0.912 | 0.923 |
  | GPT-5 | 0.811 | 0.955 (P 1.0, R 0.914) |
  | gpt-oss-120b | 0.897 | 0.853 |
  | gpt-oss-20b | 0.884 | 0.904 |
  | o4-mini | 0.872 | 0.877 |
  | Gemini 2.5 Pro | 0.910 | 0.372 (P 1.0, R 0.229) |
  | DeepSeek-R1 | 0.791 | 0.654 (R 0.486) |
  | Mixtral-8x7B | 0.217 | 0.769 |
- ZeroFalse, generic versus optimized prompt: the optimized prompt raised F1 by up to +0.381 (gpt-oss-20b on OpenVuln, 0.523 → 0.904). It regressed some models: DeepSeek-R1 −0.104 on OWASP, Gemini 2.5 Pro −0.243 on OpenVuln. The bundle of changes is not ablated, and no per-alert cost is given. — [ZeroFalse](https://arxiv.org/html/2510.02534v1)
- **Industrial study at Tencent** ("Reducing False Positives in Static Bug Detection with LLMs", preprint January 2026):
  - 433 alarms (328 false, 105 true) across three bug types.
  - Manual inspection takes 10-20 minutes per alarm.
  - Hybrid LLM plus static-analysis techniques eliminate 94-98% of false positives "with high recall".
  - Per-alarm cost: 2.1-109.5 seconds and $0.0011-$0.12.

  — [Tencent industrial study](https://arxiv.org/abs/2601.18844)
- **LLM4PFA** (path-feasibility analysis by an LLM agent; preprint 2025): filters 72-96% of static-analysis false positives, outperforms baselines by 41.1-105.7%, and misses 3 of 45 true bugs. — [LLM4PFA](https://arxiv.org/abs/2506.10322)
- **BugLens** ("The Hitchhiker's Guide to Program Analysis, Part II"; ASE 2025 per the authors' page). It refines Suture's Linux-kernel taint reports, which are about 90% false positives raw. Precision rose from 0.10 to 0.72, against 0.50 for a semi-automated refinement, and it found 4 new vulnerabilities. — [BugLens](https://arxiv.org/abs/2504.11711); [ASE'25 PDF](https://www.cs.ucr.edu/%7Ezhiyunq/pub/ase25_buglens.pdf)
- **"Towards Effective Complementary Security Analysis using LLMs"** (preprint 2025), counting false positives flagged with no genuine weakness missed:

  | Dataset | Best single LLM | Several LLMs combined |
  |---|---|---|
  | OWASP Benchmark v1.2 | about 62.5% | about 78.9% |
  | Real-world (5 SAST tools, 3 languages) | 33.85% | 38.46% |

  Chain-of-thought and self-consistency substantially improved false-positive detection. — [Complementary security analysis](https://arxiv.org/abs/2506.16899)

#### Agents that ground claims in code facts
- **RepoAudit** (repository-level auditing agent with a validator that checks data-flow facts and path satisfiability; arXiv preprint, venue not confirmed):
  - 40 true bugs across 15 projects, at 78.43% precision.
  - 0.44 hours and $2.54 per project.
  - 185 new bugs found, 174 of them confirmed or fixed.

  — [RepoAudit](https://arxiv.org/abs/2501.18160)
- **SAST plus LLM ensembles**: combining SAST tools and LLMs mitigates LLMs' high false positives and SAST's low detection. — [Comparison of SAST tools and LLMs](https://arxiv.org/abs/2407.16235)
- Tangential (secure code generation, not detection): hybrid pipelines that combine static analysis with multi-LLM ensembles beat collaborative LLM-only pipelines by 19.81-26.78%. "Smaller, structured multi-model ensembles consistently beat large monolithic LLMs." — [Multi-LLMSecCodeEval](https://arxiv.org/abs/2603.22717)

### Inferences
- **Per-PR flow.** Run deterministic analyzers on the changed code, for Go likely gosec, Semgrep and CodeQL-Go (my choice of tools; their Go capabilities are not verified here). Then use the cheap LLM as a narrowly scoped triager, given:
  - the source-to-sink trace;
  - snippets of the enclosing methods;
  - a short CWE-specific rubric;
  - JSON output with a confidence field.

  This is the configuration with the strongest numbers, and gpt-oss-20b nearly matched frontier models under it. The Tencent per-alarm costs ($0.0011-$0.12) fit within $0.35 for a handful of alerts per PR.
- **Offline spec and rule generation.** Use the LLM away from the per-PR path to infer framework-specific sources and sinks for Go libraries the analyzers don't model (IRIS-style), and to synthesize rules from historical fix commits (KNighter-style). Per-PR cost then stays mostly deterministic.
- **Precision risk with small models.** In IRIS, small models lost precision during contextual filtering. A Haiku-class triager should be evaluated before trusting its suppressions.
- **Asymmetric suppression.** A conservative policy (suppress only when confident; LLM4PFA missed 3 of 45 true bugs) keeps false negatives bounded.
- **Static analyzers alone are weak in code review.** Yu et al. measured at most 0.39% I-Score for SAST in file review. Their value is as a candidate generator and fact source, not as the reviewer.

### Gaps
- None of these hybrids report Go results.
- ZeroFalse does not give per-alert cost, and does not isolate the effect of the trace from the rubric.
- I could not confirm venues for IRIS, LLift or RepoAudit from the fetched pages.
- The Tencent study's "high recall" is not quantified in its abstract.

## Q4. Pipeline techniques: multi-agent and debate, self-verification, self-consistency and voting, CoT, reasoning models, CWE knowledge and retrieval

### Takeaway
What helps:
- **Verification and defense stages** measurably cut false positives:
  - VulAgent's hypothesis-validation lowers FPR by about 36%.
  - VulTrial's defender role is essential: removing it raises the number of pairs with both versions called vulnerable (P-V) from 154 to 277.
  - "Think & Verify" halves ambiguous answers (20.3% → 9.1%).
- **CWE-specific rubrics** help, as do retrieval of distilled knowledge from historical fixes (Vul-RAG, +16-24% accuracy) and parallel sampling with universal self-consistency (CORRECT).

What doesn't:
- Gains are mostly relative to near-chance baselines; VulTrial's absolute pairwise accuracy is about 19-22%.
- OR-style voting across agents or samples raises recall and FPR together.
- More debate rounds and longer reasoning can hurt.
- Generic knowledge injection often hurts outside its sweet spot.
- CoT is inconsistent.

### Cited Findings

#### Multi-agent, debate and verifier setups
- **VulTrial** (mock-court multi-agent; peer-reviewed, ICSE 2026), on 435 PrimeVul test pairs. P-C is a count of correctly classified pairs out of 435.

  | Method | P-C (of 435) | Precision | Recall | FPR |
  |---|---|---|---|---|
  | VulTrial, GPT-4o | 81 | 0.53 | 0.60 | 0.52 |
  | CoT, GPT-4o | 40 | 0.53 | 0.19 | 0.17 |
  | GPTLens, GPT-4o | 44 | 0.51 | 0.65 | 0.62 |
  | VulTrial, GPT-3.5 | 68 | – | – | – |
  | CoT, GPT-3.5 | 18 | – | – | – |

  — [VulTrial](https://arxiv.org/html/2505.10961v2)
- VulTrial details:
  - Instruction-tuning only the moderator raised P-C to 96, at about $17 per agent tuned.
  - One debate round scored best: 1 round P-C 96, 2 rounds 87, 3 rounds 81.
  - Ablation: without the code-author (defense) role, P-V rose from 154 to 277. Without moderator and review board, P-V reached 407 and P-C fell to 9.
  - Whole-test-set cost: VulTrial with GPT-4o about $32, versus $8.10 for a single GPT-4o agent and $7.46 for VulTrial with GPT-3.5.

  — [VulTrial](https://arxiv.org/html/2505.10961v2)
- **MAVUL** (peer-reviewed, IEEE TPS 2025): more than 62% higher pairwise accuracy than other multi-agent systems and more than 600% higher average performance than single-agent systems. More communication rounds helped, which conflicts with VulTrial's round results. — [MAVUL](https://arxiv.org/abs/2510.00317)
- **VulAgent** (hypothesis-validation multi-agent, with specialized agents such as memory and authorization; preprint 2025): accuracy +6.6% on average over two datasets; correctly identified vulnerable-fixed pairs up to +450% (+246% on average); false-positive rate about −36% versus LLM baselines. — [VulAgent](https://arxiv.org/abs/2509.11523)
- **SecVulEval's 5-agent pipeline** (normalize → plan → context → detect → validate, up to 3 iterations) took 5-8 minutes per function with open 22-33B models. — [SecVulEval](https://arxiv.org/html/2505.19828v1)
- **MultiVer v2**, multi-agent union voting on paired data:

  | Configuration | Recall | FPR | MCC | P-C |
  |---|---|---|---|---|
  | Union of four agents | 82.7% | 85.0% | −0.03 | 2.0% |
  | Flag everything (reference) | 100% | 100% | – | – |

  - Flagging everything scores a higher F1 (66.2) than the union (61.4).
  - Each added agent raised recall and FPR together; Youden's J stayed within ±0.08 across all 15 agent subsets.
  - Taking the union of three Opus 5.5 runs moved recall from 78.3% to 86.0% and FPR from 35.9% to 46.1%.

  — [Recall Without Discrimination](https://arxiv.org/html/2602.17875v2)
- **DVDR-LLM** (ensemble of diverse LLMs with majority voting; preprint December 2025):
  - 10-12% higher detection accuracy than the average individual model.
  - On multi-file vulnerabilities, recall +18% and F1 +11.8%.
  - Trade-off: fewer false positives in verification tasks but more false negatives in detection tasks, so the agreement threshold must be tuned per context.

  — [DVDR-LLM](https://arxiv.org/abs/2512.12536)

#### Self-verification, CoT and structured prompting
- **VulnSage** (preprint 2025; 593 Linux, Mozilla and Xen vulnerabilities; 10 open models). Average accuracy across models on vulnerable / patched code:

  | Prompt strategy | Vulnerable | Patched |
  |---|---|---|
  | Baseline yes/no | 36.70% | 33.98% |
  | CoT | 44.93% | 54.86% |
  | Think | 55.46% | 51.64% |
  | Think & Verify | 57.94% | 57.70% |

  Think & Verify asks for a confidence score and requires verification when confidence is at or above 90%, re-analyzing otherwise. Ambiguous answers fell from 20.3% (CoT) to 9.1% (Think & Verify). Code-specialized models beat general ones. — [VulnSage](https://arxiv.org/html/2503.17885v1)
- **VSP**, CoT-inspired vulnerability-semantics prompting (preprint 2024): relative to baselines, F1 +553.3% for identification, +36.5% for discovery and +30.8% for patching. Gains are relative to low baselines, across 3 LLMs and 2 datasets. — [VSP](https://arxiv.org/abs/2402.17230)
- CoT is inconsistent across studies:
  - It raised GPT-4's P-C on PrimeVul from 5.14% to 12.94%. — [PrimeVul](https://arxiv.org/html/2403.18624v2)
  - It raised GPT-4o's JitVul pAcc from 1.02% to 15.02%. — [JitVul](https://arxiv.org/html/2503.03586v2)
  - It lowered commit-level recall in VIC-RAgent (DeepSeek-V3.2: 9% → 6%; Qwen-Plus: 28% → 19%). — [VIC-RAgent](https://arxiv.org/html/2607.05772v1)
  - It made Phi-3 worse on every metric in every language in LLM4Vuln. — [LLM4Vuln](https://arxiv.org/html/2401.16185v4)
- **SecLLMHolmes**, prompting:
  - Few-shot beat zero-shot (p = 0.003), but few-shot did not help on real CVEs.
  - Human-style step-by-step prompts were best for GPT models.
  - Adding vulnerability definitions helped only GPT-4 and CodeLlama-34B.

  — [SecLLMHolmes](https://arxiv.org/html/2312.12575v3)

#### Self-consistency and test-time scaling, reasoning models
- **CORRECT**, test-time scaling:
  - o3-mini's high reasoning effort (about 5,000+ thinking tokens) uses about 5× the medium budget (about 1,000+) for under 0.05 accuracy gain.
  - Sequential scaling (r1-qn-14b, up to 10,000 tokens) rises, peaks, then falls below the starting point, with about 10% lower recall from growing conservatism.
  - Parallel sampling with universal self-consistency (3, 5 or 8 samples at temperature 0.6) generally raises accuracy, with recall steady or higher (except CWE-707).

  — [CORRECT](https://arxiv.org/html/2504.13474v1)
- CORRECT, reasoning versus non-reasoning model:
  - The reasoning model is more prone to "mis-corrected reasoning", where a right answer is changed to wrong: 6 cases versus 0.
  - It also had more procedural errors: 13 versus 8.

  — [CORRECT](https://arxiv.org/html/2504.13474v1)
- Reasoning models elsewhere:
  - DeepSeek-R1 was the best security code reviewer but had 31.81% incorrect-fact problems, against 6.25% for GPT-4. — [Yu et al.](https://arxiv.org/html/2401.16310v6)
  - DeepSeek-R1 scored the lowest F1 (46.24) of the API models on security review classification. — [SecureReviewer](https://arxiv.org/html/2510.26457v1)
  - o3-mini had the best CASTLE precision (63%). — [CASTLE](https://arxiv.org/html/2503.09433v2)
  - In ZeroFalse, reasoning models led on OpenVuln, but Gemini 2.5 Pro (recall 0.229) and DeepSeek-R1 (recall 0.486) suppressed too much. — [ZeroFalse](https://arxiv.org/html/2510.02534v1)

#### CWE knowledge and retrieval
- **Vul-RAG** (knowledge-level RAG that distills knowledge from historical vulnerabilities and fixes; preprint): baseline LLMs score only 0.06-0.14 accuracy at telling vulnerable code from its similar patched version. Vul-RAG raised accuracy by 16-24%, and its explanations raised human detection accuracy from 60% to 77%. It found 10 new Linux kernel bugs, 6 of which received CVEs. — [Vul-RAG](https://arxiv.org/abs/2406.11147)
- **LLM4Vuln** (NTU technical report; 294 samples, 3,528 scenarios, 6 models including GPT-4.1, o4-mini, DeepSeek-R1 and QwQ-32B). Effect of injected vulnerability knowledge:
  - **Solidity:** knowledge nearly doubled F1 on average for non-reasoning models.
  - **Java and C/C++:** 89 of 96 combinations had fewer true positives with knowledge, and 80 of 96 had lower precision.
  - **Why:** the retrieval audit found aligned knowledge for 68 of 100 Solidity positives versus 36 of 100 Java positives.
  - **Model types:** reasoning models gained less from knowledge and context, and benefited more consistently from CoT.

  — [LLM4Vuln](https://arxiv.org/html/2401.16185v4)
- **ZeroFalse**: CWE-specialized prompting consistently beat generic prompts across models, though the optimized prompt bundles several changes. — [ZeroFalse](https://arxiv.org/abs/2510.02534)

### Inferences
- **Recommended pipeline shape for a capped budget:**
  - (a) A narrow finder pass over hunks.
  - (b) A single-round defender/verifier pass that argues the change is safe. This mirrors VulTrial's code-author role, the most important component for reducing pairs called vulnerable on both sides.
  - (c) A judge that emits calibrated JSON with confidence and abstains when context is insufficient.

  More debate rounds are not supported by VulTrial's data.
- **Voting.** Never OR-aggregate multiple agents or samples. If sampling k times, require k-of-n agreement or use universal self-consistency, and tune the threshold on paired vulnerable/fixed data using MCC and P-C, not on vulnerable-only recall.
- **Reasoning effort.** Keep it low or medium. Longer reasoning buys little accuracy, costs tokens, and drifts toward conservatism or "mis-correction".
- **Knowledge injection.** Prefer short, category-specific rubrics and checklists (ZeroFalse) over pasting generic CWE text or retrieved reports. Badly aligned retrieval actively hurt LLM4Vuln on Java and C/C++. If retrieving past fixes, as Vul-RAG does, gate retrieval on high similarity, as VIC-RAgent does (cosine above 0.85, top-1 only).
- **Absolute numbers stay low.** Relative gains of 2× to 6× mostly start from near-random pairwise baselines. VulTrial's best 96/435 is 22.1% P-C, roughly a coin-flip classifier's level; this ratio is my calculation from the paper's counts. Every pipeline change should be validated on a paired held-out set.

### Gaps
- No study isolates self-consistency over a single model's samples versus cross-model voting for detection on paired data. CORRECT's universal self-consistency result is the closest.
- I found no study of cascades in which a cheap model screens and an expensive model verifies only the flagged items for vulnerability detection.
- MAVUL and VulAgent abstracts give relative gains only; I did not retrieve their absolute numbers or costs.
- MAVUL and VulTrial disagree on whether more debate rounds help.

## Q5. Context retrieval: which context helps, and how to get it cheaply

### Takeaway
Targeted context helps: callee definitions, types and globals, data-flow slices and source-to-sink traces. Bulk context hurts: whole files, more tokens, unrelated retrieved dependencies. Agent-driven, on-demand tool retrieval (get callers, callees, definitions) beats statically stuffing the top-k callers and callees into the prompt. Cheap lexical retrieval (Jaccard, edit similarity) is competitive with embeddings. Models cannot reliably tell what context they need, so deterministic program analysis should pick it.

### Cited Findings

#### What context helps
- **CORRECT**: the context types that lifted precision to about 0.8 for the largest models were callees and macros (two-layer depth limit, standard-library definitions excluded), global variables, type declarations, library imports, and backward/forward slicing with irrelevant parameters marked. With this context, model scaling starts to matter. Without context, the 8B distilled R1 performed about as well as the full DeepSeek-R1. — [CORRECT](https://arxiv.org/html/2504.13474v1)
- **LLMxCPG** (Code Property Graph-guided slicing; peer-reviewed, USENIX Security 2025): slicing cuts code size by 67.84-90.93% while keeping the vulnerability context. It improves F1 by 15-40% over state-of-the-art baselines, handles multi-function vulnerabilities, and is robust to syntactic code changes. — [LLMxCPG](https://arxiv.org/abs/2507.16585)
- **JitVul**, static top-5 versus agent-driven context:
  - Statically adding the top-5 callers and top-5 callees (ranked by Jaccard similarity) did not improve pairwise accuracy over plain prompting.
  - A ReAct agent with get_callers, get_callees and get_definition tools (built on CFlow and Universal CTags) gained about 8-9% pAcc over the dependency-augmented LLMs.

  — [JitVul](https://arxiv.org/html/2503.03586v2)
- JitVul, tool-call volume:
  - The agent typically called 1-3 tools with GPT-4o.
  - GPT-4o-mini averaged 5.85 calls on vulnerable versions versus 1.79 on benign ones, so tool use itself carried signal.

  — [JitVul](https://arxiv.org/html/2503.03586v2)
- **VulEval**, dependency retrieval (precision at k):

  | Retrieval method | Pre@1 | Pre@3 | Pre@5 |
  |---|---|---|---|
  | Jaccard (lexical), random split | 69.70% | 70.68% | 77.94% |
  | Edit similarity (lexical), time split | 67.77% | 76.18% | 86.17% |
  | CodeBERT (semantic) | 68.48% | – | – |
  | UniXcoder (semantic) | 61.82% | – | – |
  | Random | 56.90% | – | – |

  Oracle dependencies help detection, but retrieved ones gave mixed results, so retrieval is the bottleneck. — [VulEval](https://arxiv.org/html/2404.15596v1)
- **ZeroFalse**: snippets reconstructed between the steps of the static trace, rather than a fixed ±5-line window, are part of the prompt that raised F1 by up to +0.38. — [ZeroFalse](https://arxiv.org/html/2510.02534v1)
- **VIC-RAgent**: the diff plus file context is summarized into simplified call graphs and data-flow patterns. Removing this analyst drops F1 by 11 points (57 → 46). Knowledge-base retrieval is limited to the top-1 case with cosine similarity above 0.85. — [VIC-RAgent](https://arxiv.org/html/2607.05772v1)
- **VulnLLM-R scaffold**: picks functions using a CodeQL call graph with type-based edges for indirect calls, samples 3 call paths from each entry point, and offers a fetch-function-by-name tool. Interaction rounds are capped for speed. — [VulnLLM-R](https://arxiv.org/html/2512.07533v1)
- **RepoAudit**: agent memory explores code on demand along feasible paths, and a validator checks data-flow facts. Cost was $2.54 and 0.44 hours per project. — [RepoAudit](https://arxiv.org/abs/2501.18160)

#### When context hurts
- **Size effects:**
  - Smaller files gave better security review results. — [Yu et al.](https://arxiv.org/html/2401.16310v6)
  - Missed functions were about 2-4× longer than detected ones. — [SecVulEval](https://arxiv.org/html/2505.19828v1)
  - A 400+ line program triggered false positives. — [CASTLE](https://arxiv.org/html/2503.09433v2)
- **VulnSage**: moving from single-function to multi-function and multi-file granularity often helped vulnerability detection but hurt patch verification. DeepSeek-v2's baseline patch accuracy fell from 7.41% to 1.86%. — [VulnSage](https://arxiv.org/html/2503.17885v1)
- **LLM4Vuln**, adding callers and callees:
  - Raised true positives in 28 of 36 C/C++ combinations, but only 18 up versus 15 down for Java.
  - Reasoning models often did better without context; QwQ-32B had its best C/C++ F1 without it.

  — [LLM4Vuln](https://arxiv.org/html/2401.16185v4)
- **IRIS**: giving path context for filtering helped GPT-4, GPT-3.5 and Llama 3 70B, but lowered precision and F1 for small models. — [IRIS](https://arxiv.org/html/2405.17238v3)
- **SecVulEval**: models identified the context they needed poorly, at best 37-41% for external functions and type definitions. — [SecVulEval](https://arxiv.org/html/2505.19828v1)

### Inferences
- **Deterministic context assembly.** For Go, context should be built by program analysis rather than requested by the model. Plausible sources:
  - the go/packages and go/types type checker for types, globals and imports;
  - a call graph for callees one or two levels deep;
  - a taint slice from untrusted inputs (HTTP handlers, RPC, CLI and environment) to sinks (SQL, exec, file paths, templates, crypto).

  Callees, types, globals and slices are the context types CORRECT and LLMxCPG validated. The tool choices are my suggestion.
- **Cap the context.** Prefer slices over files. The 13k-token average in CORRECT served 671B models; a Haiku-class model likely needs much tighter slices, given its sensitivity to input size.
- **Cheap retrieval first.** Lexical similarity (Jaccard or edit distance) for "related code" is a cheap baseline, about as good as embeddings in VulEval.
- **Bounded on-demand lookups.** If the model gets tools, cap them at about 1-3 calls (JitVul's typical count) and treat heavy tool use as a risk signal.

### Gaps
- No study measures Go-specific context needs such as interfaces, goroutines/channels or context.Context propagation, or Go-specific slicing.
- No study gives the optimal context token budget for small models. CORRECT's context budget was tested mostly on large models.

## Q6. Small versus large models: how much cheap models lose, and what closes the gap

### Takeaway
Out of the box, small and cheap models lose a lot:
- Haiku 4.5 is at chance on paired single-function verdicts; Haiku 5.5 is conservative (recall 28%, FPR 13%).
- GPT-4o-mini's precision is 34%, against 54-63% for GPT-4o and o3-mini.
- 7-9B models have 20-28% precision.
- Small models break agent output formats and are hurt by extra context.

Structure closes much of the gap:
- Multi-stage agents take GPT-4o-mini's commit-level F1 from 0.11 to 0.60.
- VulTrial with Llama-3.1-8B matches or beats untuned VulTrial with GPT-4o.
- gpt-oss-20b nearly matches frontier models with ZeroFalse prompts.
- Newer small models (Haiku 5.5) discriminate well in a comparative two-version framing.

Fine-tuning or distillation of 1.5-7B models beats frontier models on in-distribution tests.

### Cited Findings
- **MultiVer v2**, Claude Haiku as a single agent on paired PyVul functions:
  - Haiku 4.5: recall 82.7%, FPR 83.3%, MCC −0.01. It flags almost everything, and its order bias is extreme (answers "A" 90-96% of the time in comparisons).
  - Haiku 5.5: recall 28.0%, FPR 13.1%, MCC +0.19, P-C 16.7%.
  - In the comparative test, Haiku 5.5 scores 88.5% (75.0% on hard pairs), against 90.5% for Sonnet 5.5 and 96.0% for Opus 5.5.

  — [Recall Without Discrimination](https://arxiv.org/html/2602.17875v2)
- **CASTLE**, precision: GPT-4o-mini 34% (263 false positives), GPT-4o 54%, o3-mini 63%; 7-9B models 20-28%. Models under 6B often produce invalid JSON. — [CASTLE](https://arxiv.org/html/2503.09433v2)
- **IRIS**: DeepSeekCoder 7B detects 52 vulnerabilities against GPT-4's 55, but with a higher FDR (95.40% versus 84.82%) and F1 0.062 versus 0.177. Llama 3 8B detects 41. — [IRIS](https://arxiv.org/html/2405.17238v3)
- **JitVul**: Llama-3.1-8B could not follow the ReAct format, scoring 3.28-14.67 F1. GPT-4o-mini was close to GPT-4o in several settings; for example, ReAct few-shot pAcc was 20.17 versus 18.91. — [JitVul](https://arxiv.org/html/2503.03586v2)
- **CORRECT**: without context, scale doesn't help (an 8B distilled model performs about like DeepSeek-R1). With rich context, a clear scaling trend appears. — [CORRECT](https://arxiv.org/html/2504.13474v1)
- **Scale without structure**: model scale gave no significant gain. — [To Err is Machine](https://arxiv.org/abs/2403.17218); fine-tuned 60M-7B models were indistinguishable on PrimeVul. — [PrimeVul](https://arxiv.org/html/2403.18624v2)
- **Structure closes the gap**:
  - GPT-4o-mini commit-level F1: Direct 11% → VIC-RAgent 60% (recall 75%). — [VIC-RAgent](https://arxiv.org/html/2607.05772v1)
  - Llama-3.1-8B: VulTrial P-C 89 (recall 0.48, FPR 0.45) versus 4 with CoT, above untuned GPT-4o VulTrial (81). — [VulTrial](https://arxiv.org/html/2505.10961v2)
  - gpt-oss-20b with the ZeroFalse prompt: F1 0.884 (OWASP) and 0.904 (OpenVuln), up from 0.690 and 0.523 with a generic prompt. — [ZeroFalse](https://arxiv.org/html/2510.02534v1)
- **R2Vul** (preprint 2025; reasoning distilled via RLAIF/ORPO from a Qwen2.5-Coder-32B teacher into 0.5-7B students; 18,000 samples in 5 languages). Macro-F1 on the in-distribution test:

  | Model | Macro-F1 |
  |---|---|
  | R2Vul 1.5B | 81.03 |
  | R2Vul 7B | 81.47 |
  | Claude-Opus-4 | 69.19 |
  | Claude-Sonnet-4 | 68.95 |
  | 32B teacher with CoT | 66.48 |
  | GPT-4.1 | 61.62 |
  | GPT-4o | 60.31 |
  | Semgrep | 5.90 |
  | SonarQube | 2.61 |

  On an external Java set, the 1.5B model reached precision 80.65, recall 94.34 and F1 86.96. — [R2Vul](https://arxiv.org/html/2504.04699v2)
- **R2Vul**, base-rate effect for the 1.5B model on Python:
  - **Balanced data (1:1):** FPR 28%, precision 75.29.
  - **At 1:10 vulnerable-to-benign:** FPR 38% and precision only 18.37.
  - **Threshold calibration at 1:10:** τ = 0.99 cuts FPR to 15% with precision 26.96 and recall 55.13.

  — [R2Vul](https://arxiv.org/html/2504.04699v2)
- **VulnLLM-R** (7B distilled from DeepSeek-R1 and QwQ-32B; preprint December 2025; UCSB/UChicago/Berkeley/UIUC):
  - Reported to beat its teachers, o3 and Claude-3.7-Sonnet on its benchmarks while being at least 30× smaller.
  - Found 15 zero-days across 5 maintained projects.
  - Summary-based training cut test time by about 80%. RL (GRPO/DAPO) degraded results by raising false negatives.

  — [VulnLLM-R](https://arxiv.org/html/2512.07533v1)
- **SecureReviewer**: LoRA fine-tuned 7B models reach F1 about 72 on security code-review classification, versus about 53 for GPT-4o and Claude-3.5-Sonnet. — [SecureReviewer](https://arxiv.org/html/2510.26457v1)
- **VulnSage**: code-specialized models consistently beat general-purpose ones among 7-34B open models. — [VulnSage](https://arxiv.org/abs/2503.17885)
- **Go-specific numbers** (the only ones found; preprint December 2024; fine-tuned small encoders, not prompted LLMs). On a CVEFixes-Go subset (6,283 samples, 1,880 vulnerable):

  | Model | F1 | Precision | Recall | FPR |
  |---|---|---|---|---|
  | UniXcoder (125M) | 55.10% | 44.26% | 72.97% | 6.12% |
  | CodeBERT | 43.17% | 29.41% | – | – |
  | DeepSeek-Coder-1.3B | 41.61% | 27.68% | – | – |
  | CodeT5 | 37.25% | – | – | – |

  — [Vulnerability detection in popular languages](https://arxiv.org/html/2412.15905v2)
- **Ensembles of models**: a diverse-LLM ensemble gives 10-12% higher accuracy than the average model. — [DVDR-LLM](https://arxiv.org/abs/2512.12536)

### Inferences
- **Precision-first with a cheap model.** A Haiku-class reviewer should be designed for precision first: few, high-confidence findings. Older Haiku over-flags at chance; newer Haiku is conservative with low recall. Raise recall through structure rather than permissive prompting:
  - SAST anchoring;
  - before/after comparative framing;
  - a multi-stage finder → defender → judge flow.
- **Keep each call narrow.** Small models are the most fragile to long inputs, extra context, open-ended agent loops and strict output formats. Constrain each call to one small task with schema-validated JSON and bounded tool use.
- **Fine-tuned specialists are possible but not with an API model.** Fine-tuned 1.5-7B specialists can beat frontier models in-distribution (R2Vul, SecureReviewer, VulnLLM-R), but those gains are in-distribution and don't transfer to an API-only Haiku design. For an API model, the levers are structure, rubrics, SAST anchoring and threshold calibration.
- **Calibrate for realistic base rates.** Precision collapses at realistic imbalance (R2Vul: 18-27% at 1:10). Calibrate thresholds on a benign-heavy PR sample, and report or count findings sparingly.

### Gaps
- No published evaluation of any Claude Haiku model on Go vulnerability detection or Go PR security review was found. The Haiku numbers come from Python function pairs (MultiVer v2, a 6-page preprint with 100 pairs).
- No prompted-LLM benchmark for Go was found. A web search for Go/Golang LLM vulnerability benchmarks returned only GNN/transformer models and multi-language studies that exclude Go: [Benchmarking LLMs for Multi-Language SVD](https://arxiv.org/abs/2503.01449) covers Python, Java and JavaScript, and [LLMs for Secure Code Assessment](https://arxiv.org/abs/2408.06428) (DeepTest 2026) covers Python, C, C++, Java and JavaScript.
- No per-PR dollar costs for Haiku-class models appear in the literature. The reported costs use other models: $0.0487 per commit (DeepSeek-V3.2, VIC-RAgent); about $0.037 per function for VulTrial with GPT-4o, which is my calculation of $32 over 870 functions; $0.0011-$0.12 per alarm (Tencent); and $2.54 per repository (RepoAudit).
