"""The review pipeline.

  1. diff + file contents (read-only git)
  2. deterministic tripwires (findings / candidates / hints), Go capability diff
  3. review units with targeted cross-file context and a base-branch repository profile
  4. hunting: specialised lenses x samples, run in parallel, all as structured-output calls
  5. evidence check (anti-hallucination), clustering and voting
  6. verification of each cluster in a fresh context with retrieved context and a per-category checklist
  7. decision, deterministic exclusions, scoring
"""

from __future__ import annotations

import concurrent.futures as cf
import posixpath
import secrets
import time
from dataclasses import dataclass, field

from . import gitutil
from .context import (Retriever, enclosing_regions, est_tokens, format_related, header_region, merge_ranges,
                      render_view, repo_profile, view_regions_for)
from .diff import FileDiff, parse_unified_diff
from .findings import (removed_guards_near, removed_limit, Candidate, Cluster, Finding, check_evidence, cluster_candidates, default_cwe, final_confidence,
                       hard_exclusion)
from .lang import classify_role, detect_language
from .llm import Budget, LLMClient, LLMRequest, make_backend
from .prompts import (HUNT_SCHEMA, SYSTEM_PROMPT, VERIFY_CHECKS, VERIFY_SCHEMA, VERIFY_TASK_TEMPLATE, hunt_task,
                      wrap_untrusted)
from .signals import Signal, scan_all
from .taxonomy import CONF_RANK, MALICIOUS_CATEGORIES, SEV_RANK, family, normalize_category
from .units import Unit, build_units, format_hints


@dataclass
class ReviewConfig:
    model: str = "claude-haiku-5-5"
    backend: str = "auto"
    max_usd: float = 0.35
    hunt_budget_share: float = 0.7
    lenses: tuple[str, ...] = ("injection", "access", "crypto_secrets", "malicious")
    samples: int = 2
    hunt_effort: str = "medium"
    verify_effort: str = "medium"
    verify: bool = True
    verify_rounds: int = 2
    max_verify: int = 40
    unit_tokens: int = 14000
    related_tokens: int = 5000
    verify_related_tokens: int = 6000
    max_workers: int = 8
    min_confidence: float = 0.5
    report_uncertain: bool = True
    report_dos: bool = False
    second_opinion: bool = True  # re-verify near-unanimous candidates rejected on a judgement call
    min_severity: str = "medium"  # non-malicious findings below this are dropped (malicious always reported)
    include_tests: bool = True
    use_pr_text: bool = False


@dataclass
class ReviewResult:
    findings: list[Finding]
    signals: list[Signal]
    dropped: list[dict]
    units: list[dict]
    skipped: list[dict]
    status: str
    status_reasons: list[str]
    stats: dict
    cost_usd: float
    usage: dict
    calls: list[dict]
    model: str
    backend: str
    elapsed_s: float
    base: str = ""
    head: str = ""


class _Repo:
    """Cached read-only access to file contents at the head and base revisions."""

    def __init__(self, repo: str | None, base: str | None, head: str | None):
        self.repo, self.base, self.head = repo, base, head
        self._cache: dict[tuple[str, str], str | None] = {}
        self._trees: dict[str, list[str]] = {}

    def content(self, rev: str | None, path: str) -> str | None:
        if not self.repo or not rev:
            return None
        key = (rev, path)
        if key not in self._cache:
            self._cache[key] = gitutil.cat_file(self.repo, rev, path)
        return self._cache[key]

    def tree(self, rev: str) -> list[str]:
        if rev not in self._trees:
            self._trees[rev] = gitutil.ls_tree(self.repo, rev) if self.repo else []
        return self._trees[rev]

    def go_package_files(self, pkg_dir: str) -> tuple[dict[str, str], dict[str, str]]:
        def files_at(rev: str) -> dict[str, str]:
            out = {}
            for p in self.tree(rev):
                if posixpath.dirname(p) == pkg_dir and p.endswith(".go") and not p.endswith("_test.go"):
                    c = self.content(rev, p)
                    if c is not None:
                        out[p] = c
            return out
        if not self.repo or not self.base or not self.head:
            return {}, {}
        return files_at(self.base), files_at(self.head)


def _norm_path(p: str, valid: list[str]) -> str | None:
    p = p.strip().replace("\\", "/")
    for pre in ("FILE ", "a/", "b/", "./", "/"):
        if p.startswith(pre):
            p = p[len(pre):]
    p = p.split(" (")[0].strip()
    if p in valid:
        return p
    for v in valid:
        if v.endswith("/" + p) or p.endswith("/" + v):
            return v
    base = posixpath.basename(p)
    matches = [v for v in valid if posixpath.basename(v) == base]
    return matches[0] if len(matches) == 1 else None


class Reviewer:
    def __init__(self, cfg: ReviewConfig, client: LLMClient | None = None):
        self.cfg = cfg
        self.client = client or LLMClient(make_backend(cfg.backend, cfg.model), Budget(cfg.max_usd))

    # ------------------------------------------------------------------
    def review(self, *, repo: str | None = None, base: str | None = None, head: str | None = "HEAD",
               diff_text: str | None = None, pr_title: str = "", pr_body: str = "") -> ReviewResult:
        t0 = time.time()
        cfg = self.cfg
        status_reasons: list[str] = []
        base_sha = head_sha = None
        if repo:
            head_sha = gitutil.rev_parse(repo, head or "HEAD")
            if base:
                base_sha = gitutil.merge_base(repo, gitutil.rev_parse(repo, base), head_sha)
            if diff_text is None:
                if not base_sha:
                    raise ValueError("base revision is required when no diff is given")
                diff_text = gitutil.diff(repo, base_sha, head_sha)
        if diff_text is None:
            raise ValueError("need a repository with base/head or a diff")
        files = parse_unified_diff(diff_text)
        R = _Repo(repo, base_sha, head_sha)
        head_contents: dict[str, str | None] = {}
        for fd in files:
            if fd.status != "D" and not fd.is_binary:
                head_contents[fd.path] = R.content(head_sha, fd.path)

        signals = scan_all(files, head_contents, pr_title, pr_body,
                           package_files=R.go_package_files if repo and base_sha else None)
        profile = repo_profile(repo, base_sha) if repo and base_sha else "(diff-only review: no repository context)"
        file_cache: dict[str, list[str] | None] = {}
        retriever = Retriever(repo, head_sha, file_cache=file_cache, max_greps=60)
        units, skipped = build_units(files, head_contents, signals, retriever, unit_tokens=cfg.unit_tokens,
                                     related_tokens=cfg.related_tokens, include_tests=cfg.include_tests)
        nonce = secrets.token_hex(6)
        fd_by_path = {fd.path: fd for fd in files}

        # ---- hunting -------------------------------------------------
        plan = self._plan_hunts(units, profile, nonce, pr_title, pr_body)
        if plan["dropped_units"]:
            status_reasons.append(f"budget: {len(plan['dropped_units'])} lower-risk review unit(s) not analysed")
        candidates: list[Candidate] = []
        hunt_errors: list[str] = []
        with cf.ThreadPoolExecutor(max_workers=cfg.max_workers) as pool:
            futs = {pool.submit(self.client.call, req): (u, lens, sample) for req, u, lens, sample in plan["requests"]}
            for fut in cf.as_completed(futs):
                u, lens, sample = futs[fut]
                res = fut.result()
                if res.error or not res.data:
                    hunt_errors.append(f"{u.uid}/{lens}/{sample}: {res.error}")
                    continue
                for d in (res.data.get("findings") or [])[:10]:
                    c = Candidate.from_llm(d, lens, sample, u.uid)
                    p = _norm_path(c.file, u.paths)
                    if p is None:
                        continue
                    c.file = p
                    candidates.append(c)
        if hunt_errors:
            refusals = [e for e in hunt_errors if "refusal" in e]
            budget = [e for e in hunt_errors if "budget" in e]
            other = len(hunt_errors) - len(refusals) - len(budget)
            if refusals:
                status_reasons.append(f"{len(refusals)} hunting call(s) refused by the model: review these changes manually")
            if budget:
                status_reasons.append(f"{len(budget)} hunting call(s) skipped: budget exhausted")
            if other:
                status_reasons.append(f"{other} hunting call(s) failed")

        for c in candidates:
            lines = head_contents.get(c.file)
            fd = fd_by_path.get(c.file)
            check_evidence(c, lines.split("\n") if lines is not None else None,
                           [t for _, t in fd.removed_lines()] if fd else [])

        sig_cands = []
        for s in signals:
            if s.kind in ("candidate", "finding") and s.file in fd_by_path:
                sig_cands.append(Candidate(file=s.file, line=max(1, s.line), end_line=max(1, s.line), category=s.category,
                                           title=s.message.split(". ")[0][:200], evidence=s.snippet,
                                           attack_path=s.message, intent="suspicious" if s.category in (
                                               "backdoor", "malicious_code", "data_exfiltration", "obfuscation") else "accidental",
                                           severity=s.severity if s.severity in SEV_RANK else "medium",
                                           confidence=s.confidence, origin="signal", rule=s.rule,
                                           lens="signal:" + s.kind, evidence_status="near"))
        clusters = cluster_candidates(candidates + sig_cands)

        # ---- triage before verification -----------------------------------
        dropped: list[dict] = []
        to_verify: list[Cluster] = []
        guards: dict[int, list[str]] = {}
        direct: list[Cluster] = []
        for cl in clusters:
            r = cl.rep
            has_direct = any(m.origin == "signal" and m.lens == "signal:finding" for m in cl.members)
            if has_direct:
                direct.append(cl)
                continue
            llm_members = [m for m in cl.members if m.origin == "llm"]
            if llm_members and all(m.evidence_status == "missing" for m in llm_members) and not cl.signal_rules:
                dropped.append(_drop(cl, "evidence_not_found"))
                continue
            fd = fd_by_path.get(r.file)
            role = classify_role(r.file, head_contents.get(r.file))
            lang = detect_language(r.file)
            guards[id(cl)] = removed_guards_near(fd, *cl.span)
            cl.removed_guards = guards[id(cl)]
            cl.changed_spans = _changed_spans(fd)
            ex = hard_exclusion(r.category, r.title, r.attack_path, r.file, role, lang, cl.malicious,
                                cfg.report_dos or removed_limit(guards[id(cl)]))
            if ex:
                dropped.append(_drop(cl, f"excluded:{ex}"))
                continue
            to_verify.append(cl)
        to_verify.sort(key=lambda cl: (-(cl.malicious), -SEV_RANK.get(cl.rep.severity, 0), -cl.votes,
                                       -CONF_RANK.get(cl.rep.confidence, 0)))

        # ---- verification --------------------------------------------------
        verdicts: dict[int, dict] = {}
        verify_errors: list[str] = []
        if cfg.verify and to_verify:
            batch = to_verify[:cfg.max_verify]
            if len(to_verify) > cfg.max_verify:
                status_reasons.append(f"{len(to_verify) - cfg.max_verify} low-priority candidate(s) not verified (cap)")
            with cf.ThreadPoolExecutor(max_workers=cfg.max_workers) as pool:
                futs = {pool.submit(self._verify, cl, fd_by_path, head_contents, retriever, signals, profile, nonce,
                                    guards.get(id(cl), [])): i
                        for i, cl in enumerate(batch)}
                for fut in cf.as_completed(futs):
                    i = futs[fut]
                    v, err = fut.result()
                    if err:
                        verify_errors.append(err)
                    if v is not None:
                        verdicts[id(batch[i])] = v
            # Second opinion: one verifier sample should not overrule near-unanimous hunters on a judgement call.
            n_hunts = max(1, len(cfg.lenses) * cfg.samples)
            strong = max(3, -(-3 * n_hunts // 4))
            second = [cl for cl in batch if verdicts.get(id(cl), {}).get("verdict") == "rejected"
                      and verdicts[id(cl)].get("exclusion") in _SOFT_EXCLUSIONS and cl.votes >= strong
                      and verdicts[id(cl)].get("evidence_found", True)]
            if second and cfg.second_opinion:
                with cf.ThreadPoolExecutor(max_workers=cfg.max_workers) as pool:
                    futs = {pool.submit(self._verify, cl, fd_by_path, head_contents, retriever, signals, profile, nonce,
                                        guards.get(id(cl), []),
                                        f"{min(cl.votes, n_hunts)} of {n_hunts} independent review passes flagged this "
                                        "location. That is evidence, not proof: judge the code on its merits.", "v2"): cl
                            for cl in second}
                    for fut in cf.as_completed(futs):
                        cl = futs[fut]
                        v2, err = fut.result()
                        if v2 is not None:
                            v2["second_opinion_of"] = verdicts[id(cl)].get("exclusion")
                            verdicts[id(cl)] = v2
        if verify_errors:
            n_ref = sum(1 for e in verify_errors if "refusal" in e)
            status_reasons.append(f"{len(verify_errors)} verification call(s) failed" + (f" ({n_ref} refused)" if n_ref else ""))

        # ---- decisions -----------------------------------------------------
        findings: list[Finding] = []
        for cl in direct:
            findings.append(self._finding_from(cl, None, "confirmed", 0.95))
        for cl in to_verify:
            r = cl.rep
            v = verdicts.get(id(cl))
            evid = r.evidence_status
            if v is None:
                # not verified (disabled, capped, budget or error): fail open for serious/malicious candidates
                if cfg.verify:
                    if cl.malicious or SEV_RANK.get(r.severity, 0) >= 3:
                        findings.append(self._finding_from(cl, None, "needs_review",
                                                           final_confidence("uncertain", "low", cl.votes, bool(cl.signal_rules), evid)))
                    else:
                        dropped.append(_drop(cl, "unverified_low_severity"))
                    continue
                conf = final_confidence("confirmed", r.confidence, cl.votes, bool(cl.signal_rules), evid)
                if conf >= cfg.min_confidence:
                    findings.append(self._finding_from(cl, None, "confirmed", conf))
                else:
                    dropped.append(_drop(cl, "below_threshold"))
                continue
            verdict = v.get("verdict")
            cat = normalize_category(v.get("category") or r.category)
            sev = v.get("severity") if v.get("severity") in SEV_RANK else r.severity
            role = classify_role(r.file, head_contents.get(r.file))
            g = guards.get(id(cl), [])
            ex = hard_exclusion(cat, v.get("title", r.title), v.get("explanation", ""), r.file, role,
                                detect_language(r.file), cl.malicious and verdict != "rejected",
                                cfg.report_dos or removed_limit(g))
            if v.get("exclusion") not in (None, "none") and verdict != "confirmed":
                ex = ex or f"verifier:{v.get('exclusion')}"
            if verdict == "confirmed" and not ex:
                conf = final_confidence("confirmed", v.get("confidence", "medium"), cl.votes, bool(cl.signal_rules), evid)
                if conf >= cfg.min_confidence:
                    findings.append(self._finding_from(cl, v, "confirmed", conf))
                else:
                    dropped.append(_drop(cl, "below_threshold", v))
            elif verdict == "uncertain" and not ex and cfg.report_uncertain and (
                    cl.malicious or SEV_RANK.get(sev, 0) >= 3 or (g and cl.votes >= 2)):
                findings.append(self._finding_from(cl, v, "needs_review",
                                                   final_confidence("uncertain", v.get("confidence", "low"), cl.votes,
                                                                    bool(cl.signal_rules), evid)))
            elif (verdict == "rejected" and g and cl.votes >= 2 and not ex
                  and v.get("exclusion") in _SOFT_EXCLUSIONS and v.get("attacker_controlled") != "no"
                  and v.get("introduced_by_change") != "no"):
                # Safety net: the change deleted a guard here, several independent passes flagged it, and the verifier
                # rejected only on a judgement call (theoretical / hardening / trusted input), not on facts.
                findings.append(self._finding_from(cl, v, "needs_review",
                                                   final_confidence("uncertain", "low", cl.votes, bool(cl.signal_rules), evid)))
            else:
                dropped.append(_drop(cl, ex or f"verifier:{verdict}", v))

        floor = SEV_RANK.get(cfg.min_severity, 0)
        kept = []
        for f in findings:
            if (SEV_RANK.get(f.severity, 0) < floor and f.intent != "malicious" and f.category not in MALICIOUS_CATEGORIES
                    and not f.removed_guards):
                dropped.append({"file": f.file, "line": f.line, "category": f.category, "title": f.title,
                                "severity": f.severity, "reason": f"below_min_severity:{cfg.min_severity}"})
            else:
                kept.append(f)
        findings = _dedupe_findings(kept)
        findings.sort(key=lambda f: (-SEV_RANK.get(f.severity, 0), f.status != "confirmed", -f.confidence, f.file, f.line))
        for i, f in enumerate(findings, 1):
            f.id = f"V{i:03d}"

        status = "complete"
        if any("budget" in s or "not analysed" in s for s in status_reasons):
            status = "partial"
        if any("refused" in s or "failed" in s for s in status_reasons):
            status = "degraded"
        u = self.client.usage
        stats = {
            "files_changed": len(files), "units": len(units), "hunt_calls": len(plan["requests"]),
            "candidates": len(candidates), "signal_candidates": len(sig_cands), "clusters": len(clusters),
            "verified": len(verdicts), "reported": len(findings), "dropped": len(dropped),
            "signals": {k: sum(1 for s in signals if s.kind == k) for k in ("finding", "candidate", "hint")},
        }
        return ReviewResult(
            findings=findings, signals=signals, dropped=dropped,
            units=[{"id": x.uid, "files": x.paths, "risk": x.risk, "code_tokens": x.code_tokens} for x in units],
            skipped=[{"path": s.path, "reason": s.reason} for s in skipped],
            status=status, status_reasons=status_reasons, stats=stats,
            cost_usd=round(self.client.budget.spent, 5), usage=u.to_dict(),
            calls=[c.__dict__ for c in self.client.records], model=self.client.backend.model,
            backend=self.client.backend.name, elapsed_s=round(time.time() - t0, 2),
            base=base_sha or "", head=head_sha or "")

    # ------------------------------------------------------------------
    def _plan_hunts(self, units: list[Unit], profile: str, nonce: str, pr_title: str, pr_body: str) -> dict:
        cfg = self.cfg
        hunt_budget = cfg.max_usd * cfg.hunt_budget_share
        shared_by_unit = {}
        for u in units:
            sections = [("Repository profile (computed from the base branch)", profile),
                        ("Automated tripwire hints (heuristic pointers computed from the change; may be wrong)", format_hints(u.hints)),
                        ("Changed code", "\n\n".join(s.view.text for s in u.segments)),
                        ("Related code from the rest of the repository", u.related)]
            shared_by_unit[u.uid] = wrap_untrusted(nonce, sections)
        pr_text = ""
        if cfg.use_pr_text and (pr_title or pr_body):
            pr_text = "\n\n" + wrap_untrusted(nonce, [("Pull request title and description (author-supplied; compare "
                                                       "with what the code actually does)", f"{pr_title}\n\n{pr_body[:3000]}")])
        requests = []
        for sample in range(cfg.samples):
            for u in units:
                for lens in cfg.lenses:
                    task = hunt_task(lens, u.langs, u.has_ci)
                    if lens == "malicious" and pr_text:
                        task = pr_text + "\n\n" + task
                    req = LLMRequest(label=f"hunt:{u.uid}:{lens}:{sample}", system=SYSTEM_PROMPT,
                                     shared=shared_by_unit[u.uid], task=task, schema=HUNT_SCHEMA,
                                     effort=cfg.hunt_effort, max_tokens=16000, expected_output_tokens=3500,
                                     stage="hunt")
                    requests.append((req, u, lens, sample))
        # Budget planning: estimated cost, assuming the shared block is cached after the first call per unit
        # (true for the API backend; the CLI backend pays full price, which the hard budget still enforces).
        def est(reqs):
            return sum(self.client.estimate(r) for r, *_ in reqs)
        dropped_units: list[str] = []
        while requests and est(requests) > hunt_budget:
            # drop the last sample of the lowest-risk unit first, then lenses, then units
            worst = units[-1] if units else None
            if worst is None:
                break
            mine = [t for t in requests if t[1] is worst]
            if len({t[3] for t in mine}) > 1:
                last = max(t[3] for t in mine)
                requests = [t for t in requests if not (t[1] is worst and t[3] == last)]
            else:
                requests = [t for t in requests if t[1] is not worst]
                dropped_units.append(worst.uid)
                units = units[:-1]
        return {"requests": requests, "dropped_units": dropped_units}

    # ------------------------------------------------------------------
    def _verify(self, cl: Cluster, fd_by_path: dict[str, FileDiff], head_contents: dict[str, str | None],
                retriever: Retriever, signals: list[Signal], profile: str, nonce: str,
                removed: list[str] | None = None, note: str = "",
                tag: str = "") -> tuple[dict | None, str | None]:
        cfg = self.cfg
        r = cl.rep
        fd = fd_by_path.get(r.file)
        content = head_contents.get(r.file)
        lang = detect_language(r.file, content)
        role = classify_role(r.file, content)
        a, b = cl.span
        head_lines = content.split("\n") if content is not None and (fd is None or fd.status != "D") else None
        if fd is not None:
            if head_lines:
                regs = enclosing_regions(lang, head_lines, [(max(1, a), max(1, b))], max_region=220, window=35)
                hdr = header_region(lang, head_lines)
                # also show every other changed region of the file: a finding often depends on code changed elsewhere
                changed = view_regions_for(fd, lang, head_lines) if fd.status != "A" else [(1, len(head_lines))]
                regs = merge_ranges(regs + changed + ([hdr] if hdr else []), gap=4)
                view = render_view(fd, lang, role, head_lines, None, regs, max_lines=600).text
            else:
                view = render_view(fd, lang, role, None, None, None, max_lines=420).text
        else:
            view = "(file not part of the change)"
        snips = []
        if head_lines:
            regs = enclosing_regions(lang, head_lines, [(max(1, a), max(1, b))], max_region=400, window=10)
            names = retriever.defined_names(lang, head_lines, regs)
            snips += retriever.find_callers(lang, names, r.file, limit=6)
            near = [head_lines[i - 1] for i in range(max(1, a - 3), min(len(head_lines), b + 3) + 1)]
            snips += retriever.find_definitions(lang, retriever.called_names(lang, near, set(names))[:8], {r.file}, limit=4)
            snips += retriever.find_types(lang, "\n".join(near), limit=2)
        related = format_related(snips, cfg.verify_related_tokens)
        hints = [s for s in signals if s.file == r.file and (s.line == 0 or a - 15 <= s.line <= b + 15)]
        check = VERIFY_CHECKS.get(r.category, "Is there a concrete, attacker-reachable security impact introduced by this change?")
        cand_sections = [("Candidate finding (produced from untrusted code)", cl.describe())]
        if removed:
            cand_sections.append(("Lines this change DELETED near the candidate that look like a check, guard or limit "
                                  "(computed deterministically from the diff)", "\n".join(removed)))
        if note:
            cand_sections.append(("Pipeline note", note))
        task = VERIFY_TASK_TEMPLATE.format(candidate=wrap_untrusted(nonce, cand_sections), check=check)
        extra = ""
        last: dict | None = None
        for rnd in range(max(1, cfg.verify_rounds)):
            shared = wrap_untrusted(nonce, [
                ("Repository profile (computed from the base branch)", profile),
                ("Code under review", view),
                ("Automated tripwire hints near this code", format_hints(hints, 15)),
                ("Related code from the rest of the repository", related + extra),
            ])
            req = LLMRequest(label=f"verify{tag}:{r.file}:{a}:r{rnd}", system=SYSTEM_PROMPT, shared=shared, task=task,
                             schema=VERIFY_SCHEMA, effort=cfg.verify_effort, max_tokens=12000,
                             expected_output_tokens=2500, stage="verify")
            res = self.client.call(req)
            if (res.error or not res.data) and not _non_retryable(res.error):
                res = self.client.call(req)  # one retry for transient / malformed-output failures
            if res.error or not res.data:
                if last is not None:
                    break  # keep the earlier round's verdict rather than failing the whole verification
                return last, f"verify {r.file}:{a}: {res.error}"
            last = res.data
            if last.get("verdict") != "uncertain" or not last.get("needs") or rnd + 1 >= cfg.verify_rounds:
                break
            extra = "\n" + self._fetch_needs(last.get("needs") or [], lang, retriever)
            if not extra.strip():
                break
        return last, None

    def _fetch_needs(self, needs: list[str], lang: str, retriever: Retriever) -> str:
        import re
        snips = []
        for need in needs[:5]:
            m = re.search(r"([\w./-]+\.\w{1,5})(?::(\d+))?", need)
            if m and "/" in m.group(1):
                lines = retriever.lines_of(m.group(1))
                if lines:
                    ln = int(m.group(2) or 1)
                    a, b = max(1, ln - 20), min(len(lines), ln + 40)
                    from .context import RelatedSnippet
                    body = "\n".join(f"{i:>5}  | {lines[i - 1]}" for i in range(a, b + 1))
                    snips.append(RelatedSnippet("definition", m.group(1), m.group(1), a, b, body, 2.0))
                    continue
            for sym in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]{3,})\b", need)[:3]:
                if sym.lower() in ("function", "method", "caller", "callers", "definition", "where", "whether", "middleware",
                                   "route", "routes", "check", "code", "file", "value", "input", "struct", "type"):
                    continue
                snips += retriever.find_definitions(lang, [(sym, None)], set(), limit=1)
                snips += retriever.find_callers(lang, [sym], "", limit=2)
        return format_related(snips, 3500)

    def _finding_from(self, cl: Cluster, v: dict | None, status: str, conf: float) -> Finding:
        r = cl.rep
        cat = normalize_category((v or {}).get("category") or r.category)
        sev = (v or {}).get("severity") if (v or {}).get("severity") in SEV_RANK else r.severity
        line = r.line
        if v and isinstance(v.get("line"), int) and abs(v["line"] - r.line) <= 40 and v["line"] > 0:
            line = v["line"]
        origin = "llm+signal" if cl.signal_rules and cl.votes else ("signal" if cl.signal_rules else "llm")
        intent = r.intent
        if any(m.intent == "malicious" for m in cl.members):
            intent = "malicious"
        elif any(m.intent == "suspicious" for m in cl.members):
            intent = "suspicious"
        return Finding(
            id="", file=r.file, line=line, end_line=max(line, r.end_line), category=cat, cwe=_cwe(v, cat),
            severity=sev, confidence=conf, status=status,
            title=((v or {}).get("title") or r.title)[:240],
            explanation=((v or {}).get("explanation") or r.attack_path or r.title)[:1500],
            fix=((v or {}).get("fix") or r.fix)[:800], evidence=r.evidence[:1200], attack_path=r.attack_path[:1500],
            intent=intent, origin=origin, rules=sorted(cl.signal_rules), votes=cl.votes, lenses=sorted(cl.lenses),
            verifier={k: v.get(k) for k in ("verdict", "attacker_controlled", "protected", "introduced_by_change",
                                             "exclusion", "confidence", "reasoning")} if v else {},
            removed_guards=list(getattr(cl, "removed_guards", []) or []),
            related_lines=_related_lines(v, line, getattr(cl, "changed_spans", [])),
        )


def _drop(cl: Cluster, reason: str, v: dict | None = None) -> dict:
    r = cl.rep
    return {"file": r.file, "line": r.line, "category": r.category, "title": r.title, "severity": r.severity,
            "votes": cl.votes, "lenses": sorted(cl.lenses), "rules": sorted(cl.signal_rules), "reason": reason,
            "verifier": (v or {}).get("reasoning", "")[:600]}


def _dedupe_findings(fs: list[Finding]) -> list[Finding]:
    out: list[Finding] = []
    for f in sorted(fs, key=lambda x: (-SEV_RANK.get(x.severity, 0), -x.confidence)):
        dup = next((o for o in out if o.file == f.file and abs(o.line - f.line) <= 3 and
                    (o.category == f.category or o.title.lower() == f.title.lower())), None)
        if dup:
            dup.votes += f.votes
            dup.rules = sorted(set(dup.rules) | set(f.rules))
            continue
        out.append(f)
    # An unconfirmed finding whose location a confirmed finding already cites as part of its own attack path
    # (e.g. the route registration of a confirmed handler bug) is the same root cause seen from elsewhere.
    final: list[Finding] = []
    for f in out:
        mutual = next((o for o in final if o.file != f.file and _cites(o, f) and _cites(f, o)
                       and family(o.category) == family(f.category)), None)
        if mutual and f.intent != "malicious":
            mutual.votes += f.votes  # same root cause described from both ends (e.g. route + handler)
            continue
        if f.status != "confirmed" and f.intent != "malicious":
            base = posixpath.basename(f.file)
            refs = (f"{f.file}:{f.line}", f"{base}:{f.line}")
            host = next((o for o in out if o is not f and o.status == "confirmed" and
                         SEV_RANK.get(o.severity, 0) >= SEV_RANK.get(f.severity, 0) and
                         any(ref in (o.explanation + " " + o.attack_path) for ref in refs)), None)
            if host:
                host.votes += f.votes
                continue
        final.append(f)
    return final


def _non_retryable(err: str | None) -> bool:
    return bool(err) and any(k in err for k in ("refusal", "budget"))


_SOFT_EXCLUSIONS = ("theoretical", "hardening", "trusted_input", "not_security", "dos", "other")


def _cites(a: Finding, b: Finding) -> bool:
    """Does finding a's text name b's location (file:line, or basename:line within 3 lines)?"""
    import re as _re
    text = a.explanation + " " + a.attack_path + " " + a.title
    base = posixpath.basename(b.file)
    for m in _re.finditer(_re.escape(base) + r":(\d+)", text):
        if abs(int(m.group(1)) - b.line) <= 3:
            return True
    return False


def _cwe(v: dict | None, cat: str) -> str:
    """The verifier's specific CWE when it is well-formed, else the category default."""
    import re as _re
    c = str((v or {}).get("cwe") or "").strip().upper()
    m = _re.fullmatch(r"(?:CWE-)?(\d{1,4})", c)
    return f"CWE-{m.group(1)}" if m else default_cwe(cat)


def _changed_spans(fd) -> list[tuple[int, int]]:
    if fd is None:
        return []
    spans = list(fd.changed_new_ranges())
    spans += [(a, a) for a in fd.removal_anchors()]
    return spans


def _related_lines(v: dict | None, line: int, spans: list[tuple[int, int]], slack: int = 12) -> list[int]:
    """Keep only verifier-listed sibling locations that sit in or next to code this change touched: the flaw must be
    introduced by the change, and the constraint stops invented line numbers from leaking into the report."""
    if not v or v.get("verdict") != "confirmed":
        return []
    out: list[int] = []
    for n in v.get("other_lines") or []:
        if not isinstance(n, int) or n <= 0 or abs(n - line) <= 3 or n in out:
            continue
        if any(a - slack <= n <= b + slack for a, b in spans):
            out.append(n)
    return sorted(out)[:6]
