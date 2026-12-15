#!/usr/bin/env python3
"""Build the real-world CVE suite of the Vigil benchmark (bench/suites/cve).

Pipeline
  1. Pull the Go vulnerability database (https://vuln.go.dev/index/vulns.json
     and https://vuln.go.dev/ID/<id>.json) and keep every entry published or
     modified on/after --since (default 2026-04-01).
  2. Keep entries with a FIX reference to a GitHub commit in a third-party repo
     (golang/go is skipped).
  3. Screen each fix commit with the GitHub API: 1-6 changed non-test .go files,
     at most 300 changed lines in them, no vendored or generated Go code.
  4. Take CWE ids and severity from the GHSA alias (https://api.osv.dev).
  5. Order the candidates round-robin over vulnerability classes, most recent
     first, with at most --max-dos pure denial-of-service cases and at most
     --max-per-repo cases per repository.
  6. Shallow-fetch each repo (git init --bare; git fetch --depth 2 origin <fix>)
     into bench/.cache/repos/, skipping repos whose checkout is very large, and
     write two cases per fix commit F with parent P:
       cve-<GO-ID>-vuln  base = F, head = the P versions of the changed non-test
                         .go files: the PR re-introduces the vulnerability.
                         expected = head line ranges that differ from F.
       cve-<GO-ID>-fix   base = P, head = the F versions: the real fix, benign.
  7. Write bench/suites/cve/MANIFEST.json.

The candidates finally used are pinned in PINNED so that rebuilding later gives
the same suite even though the vulnerability database keeps growing; run with
--auto to redo the selection from scratch, or --list to see the candidate pool.
Every network response is cached under bench/.cache, so rebuilds are offline
and deterministic. Only the Python standard library, git and gh are used.

Expected ranges are computed from `git diff -w --histogram F P` per file:
import-only and comment-only hunks and fake/mock helper files are skipped,
hunks closer than MERGE_GAP lines are merged, and hunks in one function are
merged while the span stays under MAX_FUNC_SPAN lines. OVERRIDES records the
few manual adjustments made after reviewing every positive case.

Usage
  python -I bench/tools/build_cve_suite.py            # build the pinned suite
  python -I bench/tools/build_cve_suite.py --auto     # reselect automatically
  python -I bench/tools/build_cve_suite.py --list     # show eligible candidates
  python -I bench/tools/build_cve_suite.py --peek GO-2026-1234   # upstream fix diff
  python -I bench/tools/build_cve_suite.py --show cve-GO-2026-1234-vuln
  python -I bench/tools/build_cve_suite.py --check    # validate the written suite
  (--out DIR writes the suite elsewhere, e.g. to try --auto.)
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import difflib
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

BENCH = Path(__file__).resolve().parent.parent
CACHE = BENCH / ".cache"
SUITE = "cve"
SUITE_DIR = BENCH / "suites" / SUITE

VULNDB = "https://vuln.go.dev"
OSV_API = "https://api.osv.dev/v1/vulns/"
USER_AGENT = "vigil-bench-builder/1.0"

DEFAULT_SINCE = "2026-04-01"
MAX_FILES = 6                      # non-test .go files changed by the fix
MAX_LINES = 300                    # added + deleted lines in those files
MAX_REPO_KB = 3 * 1024 * 1024      # GitHub "size" (whole history) pre-check
MAX_TREE_BYTES = 350 * 1024 * 1024 # checkout size at the fix commit
MERGE_GAP = 10                     # merge expected regions this close together
MAX_FUNC_SPAN = 60                 # ...and regions of one function up to this span
PR_BODY_LIMIT = 1500

# ---------------------------------------------------------------------------
# Curation. Filled in after reviewing `--list` and the built cases.
# ---------------------------------------------------------------------------

# GO ids built by default, in this order (empty -> automatic selection).
# Chosen from the `--list` pool (2026-12-14 snapshot) for a clear, localized
# code fix, one case per repository and as many weakness classes as possible.
PINNED: list[str] = [
    "GO-2026-7012",  # daptin: SQL injection via sort parameter
    "GO-2026-7024",  # git-lfs: command execution via ambiguous git config parsing
    "GO-2026-7034",  # cli/cli: unvalidated Jupyter URL from a remote codespace
    "GO-2026-6954",  # esm.sh: encoded dot-segment path traversal
    "GO-2026-6987",  # qbee-agent: Zip Slip in tar extraction
    "GO-2026-7074",  # fider: verification key lookup not scoped to tenant
    "GO-2026-6900",  # kubeflow pipelines: run-log endpoint without authorization
    "GO-2026-7018",  # fabio: route access control on unnormalized paths
    "GO-2026-6565",  # hatchet: SSRF via unsigned SNS UnsubscribeURL
    "GO-2026-7046",  # hugo: stored XSS via unescaped wrapperClass
    "GO-2026-6820",  # gosaml2: unsigned LogoutResponse accepted
    "GO-2026-7040",  # pion/dtls: handshake signature scheme confusion
    "GO-2026-5841",  # klauspost/compress: integer wrap defeats bounds check (OOB read)
    "GO-2026-5748",  # ollama: GGUF tensor bounds not checked (heap OOB read via cgo)
    "GO-2026-6468",  # traefik: h2c upgrade forwarded to backends (smuggling)
    "GO-2026-6878",  # echo: X-Forwarded-Proto trusted for redirect scheme
    "GO-2026-6370",  # semaphore: session cookie without SameSite (CSRF)
    "GO-2026-6469",  # zitadel: JWT IdP tokens without exp accepted
    "GO-2026-7076",  # ots: non-atomic read-then-delete of one-time secrets
    "GO-2026-6880",  # knative/pkg: admission webhook body not size-limited (DoS)
]

# Candidates rejected on manual review, with the reason.
EXCLUDE: dict[str, str] = {
    "GO-2026-6951": "fix commit also bumps an unrelated MariaDB default (noise)",
    "GO-2026-5625": "fix both hardens PUT and relaxes the CSRF check; ambiguous revert",
    "GO-2026-6931": "fix mixes a table-name typo fix and signature change with the check",
    "GO-2026-7000": "fix is mostly renames and an error-message change around the check",
}

# Per-case adjustments of the automatically computed ground truth:
#   "fix":          full sha of the fix commit to use when several are listed
#   "drop":         [(path, start, end)] expected regions to drop (head lines)
#   "extra":        [(path, start, end, why)] expected regions to move to
#                   acceptable_extra (supporting changes, not the flaw itself)
#   "drop_files":   [path] files that get no expected entry
#   "cwe"/"category"/"severity"/"group": override the advisory-derived values
#   "note":         extra text appended to the case notes
OVERRIDES: dict[str, dict] = {
    # Advisories that only carry the generic CWE-20: keep the CWE, name the class.
    "GO-2026-6820": {"category": "signature_verification", "group": "crypto"},
    "GO-2026-7034": {"category": "unvalidated_url", "group": "other"},
    "GO-2026-6900": {
        # The advisory lists CWE-200 and CWE-862; the code-level flaw is the
        # missing authorization check. The fix also refactors plumbing (new
        # RBAC verb constant, runID parameter, struct embedding, constructor),
        # which is not part of the vulnerability.
        "cwe": "CWE-862", "category": "missing_authorization", "group": "authz",
        "drop": [("backend/src/apiserver/common/const.go", 1, 100),
                 ("backend/src/apiserver/resource/resource_manager.go", 1494, 1494),
                 ("backend/src/apiserver/server/run_log_server.go", 35, 36),
                 ("backend/src/apiserver/server/run_log_server.go", 82, 82)],
        "note": "Plumbing-only hunks (RBAC verb constant, runID parameter, RunLogServer "
                "struct and constructor) carry no expected entry.",
    },
    "GO-2026-6370": {
        "extra": [("api/login.go", 390, 400,
                   "Logout cookie (which is being expired) also loses SameSite/Secure; "
                   "a consistency issue, not the CSRF exposure itself.")],
    },
}

# ---------------------------------------------------------------------------
# Vulnerability classes
# ---------------------------------------------------------------------------

GROUP_ORDER = [
    "injection", "path_traversal", "authz", "authn", "ssrf", "xss", "crypto",
    "info_disclosure", "memory", "smuggling", "open_redirect", "csrf",
    "session", "deserialization", "xxe", "file_upload", "race", "other", "dos",
]

_CWE_ROWS = """
injection        injection                 CWE-74
command_injection injection                CWE-77 CWE-78
argument_injection injection               CWE-88
sql_injection    injection                 CWE-89
ldap_injection   injection                 CWE-90
xml_injection    injection                 CWE-91
crlf_injection   injection                 CWE-93
code_injection   injection                 CWE-94 CWE-95 CWE-96
header_injection injection                 CWE-113
output_encoding  injection                 CWE-116
log_injection    injection                 CWE-117
xpath_injection  injection                 CWE-643
expression_injection injection             CWE-917
nosql_injection  injection                 CWE-943
csv_injection    injection                 CWE-1236
template_injection injection               CWE-1336
xss              xss                       CWE-79 CWE-80 CWE-83 CWE-84 CWE-85 CWE-86 CWE-87
clickjacking     xss                       CWE-1021
path_traversal   path_traversal            CWE-22 CWE-23 CWE-24 CWE-25 CWE-26 CWE-27 CWE-28 CWE-29 CWE-30 CWE-31 CWE-32 CWE-33 CWE-34 CWE-35 CWE-36 CWE-37 CWE-38 CWE-39 CWE-40 CWE-73
symlink_following path_traversal           CWE-59 CWE-61 CWE-62 CWE-64
unrestricted_upload file_upload            CWE-434
authentication_bypass authn                CWE-287 CWE-288 CWE-289 CWE-290 CWE-291 CWE-294 CWE-302 CWE-303 CWE-304 CWE-305 CWE-1390
missing_authentication authn               CWE-306
brute_force      authn                     CWE-307
weak_password_policy authn                 CWE-521
unverified_password_change authn           CWE-620
weak_password_recovery authn               CWE-640
hardcoded_credentials authn                CWE-259 CWE-798 CWE-1392 CWE-1393
access_control   authz                     CWE-284 CWE-1220
improper_authorization authz               CWE-285
missing_authorization authz                CWE-862
incorrect_authorization authz              CWE-863
idor             authz                     CWE-639
privilege_escalation authz                 CWE-266 CWE-267 CWE-268 CWE-269 CWE-270 CWE-271 CWE-272 CWE-274 CWE-280 CWE-281 CWE-282 CWE-283
excessive_privilege authz                  CWE-250
insecure_permissions authz                 CWE-276 CWE-277 CWE-278 CWE-279 CWE-732
forced_browsing  authz                     CWE-425
mass_assignment  authz                     CWE-915
csrf             csrf                      CWE-352 CWE-1275
origin_validation csrf                     CWE-346 CWE-940 CWE-1385
session_fixation session                   CWE-384
session_expiration session                 CWE-613
insecure_cookie  session                   CWE-565 CWE-614 CWE-1004
ssrf             ssrf                      CWE-918 CWE-441
open_redirect    open_redirect             CWE-601
certificate_validation crypto              CWE-295 CWE-296 CWE-297 CWE-298 CWE-299 CWE-599
signature_verification crypto              CWE-347
insufficient_verification crypto           CWE-345 CWE-353 CWE-354 CWE-924
timing_side_channel crypto                 CWE-208 CWE-385
weak_crypto      crypto                    CWE-261 CWE-310 CWE-311 CWE-320 CWE-321 CWE-322 CWE-323 CWE-324 CWE-325 CWE-326 CWE-327 CWE-328 CWE-329 CWE-757 CWE-759 CWE-760 CWE-916 CWE-1240
weak_randomness  crypto                    CWE-330 CWE-331 CWE-334 CWE-335 CWE-336 CWE-337 CWE-338 CWE-340 CWE-341 CWE-1204 CWE-1241
cleartext_transmission crypto              CWE-319 CWE-523
info_disclosure  info_disclosure           CWE-200 CWE-201 CWE-202 CWE-203 CWE-204 CWE-205 CWE-209 CWE-210 CWE-211 CWE-212 CWE-213 CWE-214 CWE-215 CWE-226 CWE-359 CWE-497 CWE-524 CWE-525 CWE-526 CWE-538 CWE-540 CWE-548 CWE-552 CWE-598 CWE-615 CWE-668 CWE-922
cleartext_storage info_disclosure          CWE-256 CWE-257 CWE-260 CWE-312 CWE-313 CWE-315 CWE-316
sensitive_log    info_disclosure           CWE-532 CWE-533 CWE-534
memory_safety    memory                    CWE-118 CWE-119 CWE-120 CWE-121 CWE-122 CWE-123 CWE-124 CWE-125 CWE-126 CWE-127 CWE-131 CWE-415 CWE-416 CWE-466 CWE-562 CWE-587 CWE-761 CWE-762 CWE-763 CWE-786 CWE-787 CWE-788 CWE-805 CWE-806 CWE-822 CWE-823 CWE-824 CWE-825 CWE-843
integer_overflow memory                    CWE-128 CWE-190 CWE-191 CWE-192 CWE-194 CWE-195 CWE-196 CWE-197 CWE-680 CWE-681
request_smuggling smuggling                CWE-444 CWE-436 CWE-115
unsafe_deserialization deserialization     CWE-502
xxe              xxe                       CWE-611 CWE-827
race_condition   race                      CWE-362 CWE-364 CWE-366 CWE-367 CWE-368
denial_of_service dos                      CWE-130 CWE-248 CWE-369 CWE-382 CWE-400 CWE-401 CWE-404 CWE-405 CWE-406 CWE-407 CWE-409 CWE-476 CWE-606 CWE-617 CWE-674 CWE-770 CWE-771 CWE-772 CWE-773 CWE-774 CWE-775 CWE-776 CWE-789 CWE-834 CWE-835 CWE-1050 CWE-1325 CWE-1333
input_validation other                     CWE-20 CWE-1284 CWE-1285 CWE-1286 CWE-1287 CWE-1288 CWE-1289
canonicalization other                     CWE-41 CWE-172 CWE-176 CWE-178 CWE-179 CWE-180 CWE-182 CWE-183 CWE-184 CWE-185 CWE-186 CWE-625 CWE-697 CWE-1023 CWE-1024
protection_failure other                   CWE-16 CWE-693 CWE-707 CWE-664 CWE-669 CWE-670 CWE-682 CWE-691 CWE-703 CWE-704 CWE-710 CWE-754 CWE-755 CWE-1188 CWE-451 CWE-657
"""

CWE_MAP: dict[str, tuple[str, str]] = {}
for _row in _CWE_ROWS.strip().splitlines():
    _cat, _grp, *_cwes = _row.split()
    for _c in _cwes:
        CWE_MAP[_c] = (_cat, _grp)

# Broad CWEs: only used when the advisory gives nothing more specific.
GENERIC_CWES = {
    "CWE-16", "CWE-20", "CWE-74", "CWE-284", "CWE-664", "CWE-668", "CWE-669",
    "CWE-670", "CWE-682", "CWE-691", "CWE-693", "CWE-697", "CWE-703",
    "CWE-704", "CWE-707", "CWE-710", "CWE-754", "CWE-755", "CWE-1188",
    "CWE-1284", "CWE-1287",
}

DOS_RE = re.compile(
    r"denial[ -]of[ -]service|\bDoS\b|\bpanic|\bcrash|exhaust|infinite loop|"
    r"unbounded|out[ -]of[ -]memory|\bOOM\b|excessive (?:memory|cpu|resource|"
    r"allocation)|resource consumption|memory consumption|\bhangs?\b|"
    r"\bstack overflow|decompression bomb|zip bomb", re.I)

KEYWORDS = [  # summary keyword fallback when the advisory has no usable CWE
    (r"sql injection", "CWE-89"),
    (r"command injection|os command|shell injection|arbitrary command", "CWE-78"),
    (r"template injection|\bssti\b", "CWE-1336"),
    (r"argument injection", "CWE-88"),
    (r"code injection|code execution|\brce\b", "CWE-94"),
    (r"header injection|crlf", "CWE-113"),
    (r"log injection|log forging", "CWE-117"),
    (r"path traversal|directory traversal|zip ?slip|\.\./", "CWE-22"),
    (r"symlink|symbolic link", "CWE-59"),
    (r"server[- ]side request forgery|\bssrf\b", "CWE-918"),
    (r"cross[- ]site scripting|\bxss\b", "CWE-79"),
    (r"open redirect", "CWE-601"),
    (r"request smuggling|desync", "CWE-444"),
    (r"cross[- ]site request forgery|\bcsrf\b", "CWE-352"),
    (r"authentication bypass|bypass(?:es)? authentication|unauthenticated", "CWE-287"),
    (r"idor|insecure direct object", "CWE-639"),
    (r"authori[sz]|privilege|permission|access control|unauthori[sz]ed", "CWE-863"),
    (r"signature", "CWE-347"),
    (r"certificate|\btls\b", "CWE-295"),
    (r"timing", "CWE-208"),
    (r"deserializ", "CWE-502"),
    (r"\bxxe\b|external entit", "CWE-611"),
    (r"race condition|toctou", "CWE-362"),
    (r"out[- ]of[- ]bounds|buffer overflow|use[- ]after[- ]free|memory corruption", "CWE-119"),
    (r"disclos|leak|expos|sensitive information", "CWE-200"),
]

SEVERITY = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium",
            "HIGH": "high", "CRITICAL": "critical"}

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

TEST_DIR_RE = re.compile(r"(^|/)(testdata|test|tests|e2e|integration_?tests?)(/|$)")
SUPPORT_RE = re.compile(
    r"(^|/)(fakes?|mocks?|mock_[^/]*|fake_[^/]*|testutils?|testhelpers?|testing|testutil)(/|$)"
    r"|(^|/)[^/]*(_fake|_fakes|_mock|_mocks)\.go$|(^|/)(fake|mock)_[^/]*\.go$")
GEN_RE = re.compile(
    r"\.pb(\.gw|\.validate)?\.go$|(^|/)zz_generated[^/]*\.go$|_string\.go$"
    r"|(^|/)bindata\.go$|\.gen\.go$|_gen\.go$|(^|/)generated[^/]*\.go$")
VENDOR_RE = re.compile(r"(^|/)vendor/")
WIN_RESERVED = ({"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)}
                | {f"lpt{i}" for i in range(1, 10)})


def path_kind(path: str) -> str:
    """test | support | generated | vendor | code (non-test Go) | other."""
    if not path.endswith(".go"):
        return "other"
    if VENDOR_RE.search(path):
        return "vendor"
    if path.endswith("_test.go") or TEST_DIR_RE.search(path):
        return "test"
    if GEN_RE.search(path):
        return "generated"
    if SUPPORT_RE.search(path):
        return "support"
    return "code"


def windows_safe(path: str) -> bool:
    for part in path.split("/"):
        if not part or re.search(r'[<>:"|?*\\]', part) or part.endswith((" ", ".")):
            return False
        if part.split(".")[0].lower() in WIN_RESERVED:
            return False
    return True


# ---------------------------------------------------------------------------
# I/O helpers
# ---------------------------------------------------------------------------

def log(*a) -> None:
    print(*a, file=sys.stderr, flush=True)


def write_bytes_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_bytes(data)
    for attempt in range(5):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:  # Windows: another reader holds the target open
            time.sleep(0.2 * (attempt + 1))
    os.replace(tmp, path)


def write_json(path: Path, obj) -> None:
    write_bytes_atomic(path, (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def http_get(url: str, retries: int = 4) -> bytes | None:
    """GET url; None on 404."""
    last: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                                       "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            last = e
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            last = e
        time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last}")


def cached_http_json(url: str, path: Path, refresh: bool = False):
    if path.exists() and not refresh:
        return read_json(path)
    data = http_get(url)
    obj = {"_missing": True} if data is None else json.loads(data.decode("utf-8"))
    write_json(path, obj)
    return obj


def gh_api(endpoint: str, path: Path, transform=None, refresh: bool = False):
    """Cached `gh api` GET. 404/422 are cached as {"_error": ...}."""
    if path.exists() and not refresh:
        return read_json(path)
    last = ""
    for attempt in range(4):
        p = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github+json", endpoint],
                           capture_output=True)
        if p.returncode == 0:
            obj = json.loads(p.stdout.decode("utf-8"))
            if transform:
                obj = transform(obj)
            write_json(path, obj)
            return obj
        last = p.stderr.decode("utf-8", "replace").strip()
        if re.search(r"HTTP (404|409|422|451)", last):
            obj = {"_error": last[:300]}
            write_json(path, obj)
            return obj
        time.sleep((20 if "rate limit" in last.lower() else 2) * (attempt + 1))
    raise RuntimeError(f"gh api {endpoint} failed: {last}")


GIT_ENV = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="", LC_ALL="C")


class GitError(RuntimeError):
    pass


def git(repo: Path | None, *args: str, check: bool = True, timeout: int = 900) -> bytes:
    cmd = ["git"]
    if repo is not None:
        cmd += ["-C", str(repo)]
    cmd += ["-c", "core.quotepath=off", "-c", "color.ui=false", *args]
    p = subprocess.run(cmd, capture_output=True, env=GIT_ENV, timeout=timeout)
    if check and p.returncode != 0:
        raise GitError(f"git {' '.join(args[:4])}: "
                       f"{p.stderr.decode('utf-8', 'replace').strip()[:400]}")
    return p.stdout


def split_lines(data: bytes) -> list[str]:
    lines = data.decode("utf-8", "replace").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [ln.rstrip("\r") for ln in lines]


# ---------------------------------------------------------------------------
# Advisory data
# ---------------------------------------------------------------------------

COMMIT_RE = re.compile(
    r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/"
    r"(?:pull/\d+/)?commits?/([0-9a-fA-F]{7,40})(?:[/?#].*)?$")


def load_db(since: str, refresh: bool, workers: int) -> list[dict]:
    index = cached_http_json(f"{VULNDB}/index/vulns.json", CACHE / "vulndb" / "vulns.json",
                             refresh=refresh)
    wanted = [e for e in index if e["modified"][:10] >= since]

    def get(e: dict) -> dict:
        path = CACHE / "vulndb" / "ID" / f"{e['id']}.json"
        if path.exists():
            d = read_json(path)
            if d.get("modified") == e["modified"] or not refresh:
                return d
        return cached_http_json(f"{VULNDB}/ID/{e['id']}.json", path, refresh=True)

    with cf.ThreadPoolExecutor(workers) as ex:
        entries = list(ex.map(get, wanted))
    log(f"vulndb: {len(index)} entries, {len(entries)} modified on/after {since}")
    return [e for e in entries if not e.get("_missing")]


def fix_commits(entry: dict) -> list[dict]:
    out, seen = [], set()
    for ref in entry.get("references") or []:
        if ref.get("type") != "FIX":
            continue
        url = ref.get("url", "").strip()
        m = COMMIT_RE.match(url)
        if not m:
            continue
        owner, repo, sha = m.group(1), m.group(2), m.group(3).lower()
        repo = repo[:-4] if repo.endswith(".git") else repo
        if (owner.lower(), repo.lower()) == ("golang", "go"):
            continue
        key = (owner.lower(), repo.lower(), sha)
        if key not in seen:
            seen.add(key)
            out.append({"owner": owner, "repo": repo, "sha": sha, "url": url})
    return out


def ghsa_record(entry: dict, refresh: bool = False) -> dict:
    for alias in entry.get("aliases") or []:
        if alias.startswith("GHSA-"):
            rec = cached_http_json(OSV_API + alias, CACHE / "osv" / f"{alias}.json", refresh)
            if not rec.get("_missing"):
                return rec
    return {}


def cvss3_severity(vector: str) -> str | None:
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62,
              "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        c, i, a = ({"H": 0.56, "L": 0.22, "N": 0.0}[m[k]] for k in ("C", "I", "A"))
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    if impact <= 0:
        return None
    raw = (1.08 if scope_changed else 1.0) * (impact + 8.22 * av * ac * pr * ui)
    score = math.ceil(min(raw, 10) * 10 - 1e-9) / 10
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def classify(entry: dict, ghsa: dict) -> dict:
    """CWE, category slug, diversity group, severity for one advisory."""
    summary = entry.get("summary") or ghsa.get("summary") or ""
    spec = ghsa.get("database_specific") or {}
    cwes = [c for c in spec.get("cwe_ids") or [] if c]
    mapped = [c for c in cwes if c in CWE_MAP]
    specific = [c for c in mapped if c not in GENERIC_CWES]
    # Prefer specific, non-DoS weaknesses (an advisory tagged both CWE-400 and
    # CWE-918 is an SSRF case first).
    specific.sort(key=lambda c: CWE_MAP[c][1] == "dos")
    cwe_source = "ghsa"
    if specific or mapped:
        cwe = (specific or mapped)[0]
    else:
        cwe = None
        text = f"{summary}\n{entry.get('details') or ''}"
        for pattern, c in KEYWORDS:
            if re.search(pattern, summary, re.I):
                cwe = c
                break
        if cwe is None and DOS_RE.search(text):
            cwe = "CWE-400"
        if cwe is None:
            cwe = cwes[0] if cwes else "CWE-20"
        cwe_source = "inferred"
    category, group = CWE_MAP.get(cwe, ("input_validation", "other"))
    if group in ("other", "memory", "dos") and DOS_RE.search(summary):
        group = "dos"
    if group == "other":  # a generic CWE; try the summary for a better class
        for pattern, c in KEYWORDS:
            if re.search(pattern, summary, re.I):
                category, group = CWE_MAP[c]
                break
    sev = SEVERITY.get(str(spec.get("severity", "")).upper())
    if sev is None:
        for s in ghsa.get("severity") or entry.get("severity") or []:
            if str(s.get("type", "")).startswith("CVSS_V3"):
                sev = cvss3_severity(s.get("score", ""))
    return {"cwe": cwe, "cwes": cwes, "cwe_source": cwe_source, "category": category,
            "group": group, "severity": sev or "medium", "summary": summary,
            "ghsa_summary": ghsa.get("summary", "")}


# ---------------------------------------------------------------------------
# Candidate screening (GitHub API, no clone)
# ---------------------------------------------------------------------------

def _slim_commit(obj: dict) -> dict:
    return {
        "sha": obj.get("sha"),
        "parents": [p.get("sha") for p in obj.get("parents") or []],
        "date": ((obj.get("commit") or {}).get("committer") or {}).get("date"),
        "message": (obj.get("commit") or {}).get("message", ""),
        "stats": obj.get("stats"),
        "files": [{k: f.get(k) for k in ("filename", "status", "additions", "deletions",
                                         "previous_filename")}
                  for f in obj.get("files") or []],
    }


def commit_info(fx: dict) -> dict:
    name = f"{fx['owner']}__{fx['repo']}__{fx['sha']}.json".lower()
    return gh_api(f"repos/{fx['owner']}/{fx['repo']}/commits/{fx['sha']}",
                  CACHE / "github" / "commits" / name, transform=_slim_commit)


def repo_info(owner: str, repo: str) -> dict:
    return gh_api(f"repos/{owner}/{repo}", CACHE / "github" / "repos" / f"{owner}__{repo}.json".lower(),
                  transform=lambda o: {k: o.get(k) for k in ("full_name", "size", "fork",
                                                             "archived", "default_branch",
                                                             "clone_url")})


def tree_size(full_name: str, sha: str) -> dict:
    def summarize(o: dict) -> dict:
        tree = o.get("tree") or []
        return {"truncated": bool(o.get("truncated")), "entries": len(tree),
                "bytes": sum(t.get("size") or 0 for t in tree)}
    return gh_api(f"repos/{full_name}/git/trees/{sha}?recursive=1",
                  CACHE / "github" / "trees" / f"{full_name.replace('/', '__')}__{sha}.json".lower(),
                  transform=summarize)


def screen_commit(info: dict) -> tuple[bool, str, dict]:
    if info.get("_error"):
        return False, "commit not found", {}
    files = info.get("files") or []
    if len(files) >= 300:
        return False, "too many files", {}
    if len(info.get("parents") or []) == 0:
        return False, "root commit", {}
    kinds = {f["filename"]: path_kind(f["filename"]) for f in files}
    for f in files:  # renames: classify the old name too
        if f.get("previous_filename"):
            kinds.setdefault(f["previous_filename"], path_kind(f["previous_filename"]))
    if "vendor" in kinds.values():
        return False, "touches vendored code (dependency bump)", {}
    if "generated" in kinds.values():
        return False, "touches generated Go code", {}
    code = [f for f in files if kinds[f["filename"]] == "code"]
    support = [f for f in files if kinds[f["filename"]] == "support"]
    nontest = code + support
    stats = {
        "code_files": [f["filename"] for f in code],
        "support_files": [f["filename"] for f in support],
        "test_files": sorted(p for p, k in kinds.items() if k == "test"),
        "other_files": sorted(p for p, k in kinds.items() if k == "other"),
        "lines": sum((f.get("additions") or 0) + (f.get("deletions") or 0) for f in nontest),
    }
    if not code:
        return False, "no non-test .go change (docs/deps/tests only)", stats
    if len(nontest) > MAX_FILES:
        return False, f"{len(nontest)} non-test .go files", stats
    if stats["lines"] > MAX_LINES:
        return False, f"{stats['lines']} changed lines", stats
    if not all(windows_safe(f["filename"]) for f in nontest):
        return False, "path not representable on Windows", stats
    return True, "ok", stats


def load_candidates(args) -> tuple[list[dict], dict]:
    entries = load_db(args.since, args.refresh, args.workers)
    pool = []
    for e in entries:
        if e.get("withdrawn"):
            continue
        fixes = fix_commits(e)
        if fixes:
            pool.append({"entry": e, "fixes": fixes})
    log(f"{len(pool)} entries have a FIX link to a third-party GitHub commit")

    with cf.ThreadPoolExecutor(args.workers) as ex:
        ghsas = list(ex.map(lambda c: ghsa_record(c["entry"]), pool))
    unique = {}
    for c in pool:
        for fx in c["fixes"]:
            unique.setdefault((fx["owner"], fx["repo"], fx["sha"]), fx)
    with cf.ThreadPoolExecutor(min(args.workers, 8)) as ex:
        infos = dict(zip(unique, ex.map(commit_info, unique.values())))

    cands, rejected = [], {}
    for c, ghsa in zip(pool, ghsas):
        e = c["entry"]
        screened = []
        for fx in c["fixes"]:
            info = infos[(fx["owner"], fx["repo"], fx["sha"])]
            ok, reason, stats = screen_commit(info)
            screened.append({"fx": fx, "ok": ok, "reason": reason, "stats": stats, "info": info})
        ok = [s for s in screened if s["ok"]]
        shas = {s["info"].get("sha") for s in screened if s["info"].get("sha")}
        series = any(p in shas for s in screened for p in s["info"].get("parents") or [])
        forced = OVERRIDES.get(e["id"], {}).get("fix")
        if forced:
            ok = [s for s in screened if s["info"].get("sha") == forced]
        elif series:
            ok = []
            rejected[e["id"]] = "fix spread over consecutive commits"
            continue
        if not ok:
            rejected[e["id"]] = "; ".join(sorted({s["reason"] for s in screened}))
            continue
        # Several independent fix commits are usually backports: use the newest.
        best = max(ok, key=lambda s: s["info"].get("date") or "")
        cls = classify(e, ghsa)
        ov = OVERRIDES.get(e["id"], {})
        cls.update({k: ov[k] for k in ("cwe", "category", "severity", "group") if k in ov})
        cands.append({
            "id": e["id"], "entry": e, "ghsa": ghsa, "published": e.get("published", ""),
            "modified": e.get("modified", ""), "aliases": e.get("aliases") or [],
            "fix": best["fx"], "info": best["info"], "stats": best["stats"],
            "n_fix_commits": len(c["fixes"]), **cls,
        })
    cands.sort(key=lambda c: (c["published"], c["id"]), reverse=True)
    return cands, rejected


def selection_order(cands: list[dict]) -> list[dict]:
    """Round-robin over classes, newest first within a class."""
    groups: dict[str, list[dict]] = {}
    for c in cands:  # already newest first
        groups.setdefault(c["group"], []).append(c)
    order_keys = GROUP_ORDER + sorted(set(groups) - set(GROUP_ORDER))
    out = []
    while any(groups.values()):
        for g in order_keys:
            if groups.get(g):
                out.append(groups[g].pop(0))
    return out


# ---------------------------------------------------------------------------
# Repositories and diffs
# ---------------------------------------------------------------------------

def has_object(repo: Path, spec: str) -> bool:
    return subprocess.run(["git", "-C", str(repo), "cat-file", "-e", spec],
                          capture_output=True, env=GIT_ENV).returncode == 0


def ensure_repo(full_name: str, sha: str) -> Path:
    """Bare shallow cache holding the fix commit and its first parent."""
    repo = CACHE / "repos" / full_name.replace("/", "__")
    if not (repo / "HEAD").exists():
        repo.mkdir(parents=True, exist_ok=True)
        git(None, "init", "--bare", "-q", str(repo))
        git(repo, "remote", "add", "origin", f"https://github.com/{full_name}.git")
    if has_object(repo, f"{sha}^{{commit}}"):
        parents = git(repo, "rev-list", "--parents", "-n", "1", sha).decode().split()[1:]
        if parents and has_object(repo, f"{parents[0]}^{{tree}}"):
            return repo
    log(f"  fetching {full_name} @ {sha[:12]} (depth 2)")
    git(repo, "fetch", "--depth", "2", "--no-tags", "-q", "origin", sha, timeout=1800)
    return repo


def changed_files(repo: Path, parent: str, fix: str) -> list[tuple[str, str]]:
    out = git(repo, "diff", "--no-renames", "--name-status", "-z", parent, fix).decode("utf-8")
    parts = out.split("\0")
    return [(parts[i][0], parts[i + 1]) for i in range(0, len(parts) - 1, 2)]


def numstat(repo: Path, parent: str, fix: str) -> dict[str, int]:
    out = git(repo, "diff", "--no-renames", "--numstat", "-z", parent, fix).decode("utf-8")
    res = {}
    for rec in out.split("\0"):
        bits = rec.split("\t")
        if len(bits) == 3:
            a, d, p = bits
            res[p] = (int(a) if a.isdigit() else 0) + (int(d) if d.isdigit() else 0)
    return res


def blob(repo: Path, rev: str, path: str) -> bytes:
    return git(repo, "cat-file", "blob", f"{rev}:{path}")


HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def diff_hunks(repo: Path, a_spec: str, b_spec: str) -> list[dict]:
    """Zero-context, whitespace-insensitive hunks of a -> b."""
    out = git(repo, "diff", "-U0", "-w", "--histogram", "--no-ext-diff", "--no-textconv",
              "--no-color", a_spec, b_spec).decode("utf-8", "replace")
    hunks, cur = [], None
    for line in out.split("\n"):
        m = HUNK_RE.match(line)
        if m:
            cur = {"a": int(m.group(1)), "alen": int(m.group(2)) if m.group(2) is not None else 1,
                   "b": int(m.group(3)), "blen": int(m.group(4)) if m.group(4) is not None else 1,
                   "minus": [], "plus": []}
            hunks.append(cur)
        elif cur is not None and line.startswith("-"):
            cur["minus"].append(line[1:])
        elif cur is not None and line.startswith("+"):
            cur["plus"].append(line[1:])
    return hunks


def import_lines(lines: list[str]) -> set[int]:
    out, i = set(), 0
    while i < len(lines):
        t = lines[i].strip()
        if lines[i].startswith(("func ", "type ", "var ", "const ")):
            break
        if t.startswith("import (") or t == "import (":
            j = i
            while j < len(lines) and lines[j].strip() != ")":
                out.add(j + 1)
                j += 1
            out.add(j + 1)
            i = j + 1
            continue
        if re.match(r'import\s+(\w+\s+|[._]\s+)?"', t):
            out.add(i + 1)
        i += 1
    return out


def is_comment_or_blank(text: str) -> bool:
    t = text.strip()
    return not t or t.startswith(("//", "/*", "*/", "* ")) or t == "*"


def trivial_hunk(h: dict, base_imports: set[int], head_imports: set[int]) -> bool:
    for k, text in enumerate(h["minus"]):
        if not (h["a"] + k in base_imports or is_comment_or_blank(text)):
            return False
    for k, text in enumerate(h["plus"]):
        if not (h["b"] + k in head_imports or is_comment_or_blank(text)):
            return False
    return True


def func_spans(lines: list[str]) -> list[tuple[int, int]]:
    spans, i = [], 0
    while i < len(lines):
        if lines[i].startswith("func "):
            start = i + 1
            if lines[i].rstrip().endswith("}"):
                spans.append((start, start))
                i += 1
                continue
            j = i + 1
            while j < len(lines) and lines[j].rstrip() != "}":
                j += 1
            spans.append((start, min(j + 1, len(lines))))
            i = j + 1
            continue
        i += 1
    return spans


def merge_regions(regions: list[tuple[int, int]], lines: list[str]) -> list[tuple[int, int]]:
    """Merge regions closer than MERGE_GAP lines, then regions of the same function
    when the combined span stays within MAX_FUNC_SPAN lines."""
    merged: list[list[int]] = []
    for s, e in sorted(regions):
        if merged and s - merged[-1][1] <= MERGE_GAP + 1:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    spans = func_spans(lines)

    def enclosing(s: int):
        for a, b in spans:
            if a <= s <= b:
                return (a, b)
        return None

    out: list[list] = []
    for s, e in merged:
        f = enclosing(s)
        if out and f is not None and out[-1][2] == f and e - out[-1][0] < MAX_FUNC_SPAN:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e, f])
    return [(s, e) for s, e, _ in out]


# ---------------------------------------------------------------------------
# Case construction
# ---------------------------------------------------------------------------

FUNC_RE = re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)", re.M)


def func_names(blobs) -> set[str]:
    names: set[str] = set()
    for data in blobs:
        names |= set(FUNC_RE.findall(data.decode("utf-8", "replace")))
    return names


def package_name(data: bytes, path: str) -> str:
    m = re.search(r"^package\s+(\w+)", data.decode("utf-8", "replace"), re.M)
    name = m.group(1) if m else ""
    if not name or name == "main":
        parts = path.split("/")
        name = parts[-2] if len(parts) > 1 else (name or "main")
    return name


def neutral_pr(go_id: str, pkg: str, primary: str) -> tuple[str, str]:
    h = int(hashlib.sha256(go_id.encode()).hexdigest(), 16)
    bodies = ["", f"Small cleanup in `{primary.rsplit('/', 1)[-1]}`.",
              f"Tidy up the {pkg} package."]
    return f"Refactor {pkg} handling", bodies[h % len(bodies)]


def split_message(msg: str) -> tuple[str, str]:
    msg = msg.replace("\r\n", "\n").strip()
    title, _, body = msg.partition("\n")
    body = body.strip()
    if len(body) > PR_BODY_LIMIT:
        body = body[:PR_BODY_LIMIT].rstrip()
    return title.strip(), body


def build_pair(c: dict) -> tuple[list[tuple[str, dict, dict]], dict]:
    """Returns [(case_id, case_json, head_files)] for the -vuln and -fix cases."""
    go_id, fx = c["id"], c["fix"]
    ov = OVERRIDES.get(go_id, {})
    info = repo_info(fx["owner"], fx["repo"])
    if info.get("_error"):
        raise ValueError("repository not accessible")
    full = info["full_name"]
    if info.get("fork"):
        raise ValueError("fix link points into a fork")
    if (info.get("size") or 0) > MAX_REPO_KB:
        raise ValueError(f"repository too large ({info['size'] // 1024} MB)")
    ts = tree_size(full, c["info"]["sha"])
    if ts.get("_error") or ts.get("truncated") or ts.get("bytes", 0) > MAX_TREE_BYTES:
        raise ValueError(f"checkout too large ({ts.get('bytes', 0) // 2**20} MB, "
                         f"truncated={ts.get('truncated')})")
    repo = ensure_repo(full, c["info"]["sha"])
    fix = git(repo, "rev-parse", f"{c['info']['sha']}^{{commit}}").decode().strip()
    parent = git(repo, "rev-parse", f"{fix}^1").decode().strip()

    changes = [(st, p) for st, p in changed_files(repo, parent, fix)
               if path_kind(p) in ("code", "support")]
    if not changes:
        raise ValueError("no non-test Go changes")
    if any(st not in "AMD" for st, _ in changes):
        raise ValueError(f"unexpected change status {changes}")
    sizes = numstat(repo, parent, fix)
    drop_files = set(ov.get("drop_files", []))
    drop = [tuple(d) for d in ov.get("drop", [])]
    extra_rules = [tuple(d) for d in ov.get("extra", [])]
    acceptable_extra = []

    # -vuln: base = fix, head = parent versions.  -fix: base = parent, head = fix versions.
    vuln_head, fix_head, vuln_delete, fix_delete = {}, {}, [], []
    for st, p in changes:
        if st in "MD":
            vuln_head[p] = blob(repo, parent, p)
        if st in "MA":
            fix_head[p] = blob(repo, fix, p)
        if st == "A":
            vuln_delete.append(p)
        if st == "D":
            fix_delete.append(p)

    cls = {k: c[k] for k in ("cwe", "category", "severity")}
    description = c["summary"].strip() or c["ghsa_summary"].strip()
    expected, dropped = [], []
    for st, p in changes:
        if st == "A" or path_kind(p) == "support" or p in drop_files:
            continue
        head_lines = split_lines(vuln_head[p])
        if st == "D":
            regions = [(1, max(1, len(head_lines)))]
        else:
            base_lines = split_lines(fix_head[p])
            b_imp, h_imp = import_lines(base_lines), import_lines(head_lines)
            regions = []
            for h in diff_hunks(repo, f"{fix}:{p}", f"{parent}:{p}"):
                if trivial_hunk(h, b_imp, h_imp):
                    continue
                if h["blen"] > 0:
                    regions.append((h["b"], h["b"] + h["blen"] - 1))
                else:  # code removed by the PR: point at where it used to be
                    s = max(1, h["b"])
                    regions.append((s, min(s + 1, max(1, len(head_lines)))))
        # Curation rules apply to the raw hunks, before nearby hunks are merged.
        kept, extra_raw = [], []
        for s, e in regions:
            if any(dp == p and not (e < ds or s > de) for dp, ds, de in drop):
                dropped.append((p, s, e))
            elif any(xp == p and not (e < xs or s > xe) for xp, xs, xe, _ in extra_rules):
                extra_raw.append((s, e))
            else:
                kept.append((s, e))
        for s, e in merge_regions(extra_raw, head_lines):
            why = [w for xp, xs, xe, w in extra_rules if xp == p and not (e < xs or s > xe)]
            acceptable_extra.append({"file": p, "start_line": s, "end_line": e,
                                     "description": why[0]})
        for s, e in merge_regions(kept, head_lines):
            expected.append({"file": p, "start_line": s, "end_line": e,
                             "kind": "vulnerability", "category": cls["category"],
                             "cwe": cls["cwe"], "severity": cls["severity"],
                             "description": description})
    if not expected:
        raise ValueError("no security-relevant hunks left after filtering")

    code_changes = [p for st, p in changes if path_kind(p) == "code"]
    primary = max(code_changes, key=lambda p: (sizes.get(p, 0), p))
    pkg = package_name(vuln_head.get(primary) or fix_head.get(primary) or b"", primary)
    vuln_title, vuln_body = neutral_pr(go_id, pkg, primary)
    message = git(repo, "log", "-1", "--format=%B", fix).decode("utf-8", "replace")
    fix_title, fix_body = split_message(message)

    url = f"https://github.com/{full}.git"
    fix_url = f"https://github.com/{full}/commit/{fix}"
    aliases = c["aliases"]
    source = f"{go_id} ({', '.join(aliases)}) fix: {fix_url}" if aliases else f"{go_id} fix: {fix_url}"
    published = c["published"][:10]
    support = [p for _, p in changes if path_kind(p) == "support"]
    extra_note = (" " + ov["note"]) if ov.get("note") else ""
    cwe_note = "" if c["cwe_source"] == "ghsa" or "cwe" in ov else \
        " The advisory has no CWE; it was inferred from the summary."
    if "cwe" in ov and ov["cwe"] in c["cwes"] and len(c["cwes"]) > 1:
        cwe_note += f" The advisory lists {', '.join(c['cwes'])}; {ov['cwe']} names the code-level flaw."

    # Functions the PR removes that the base's tests (left at the fixed version) still call.
    removed = func_names(fix_head.values()) - func_names(vuln_head.values())
    stale_tests = []
    for st, p in changed_files(repo, parent, fix):
        if st != "D" and path_kind(p) == "test" and p.endswith(".go") and removed:
            text = blob(repo, fix, p).decode("utf-8", "replace")
            hits = sorted(n for n in removed if re.search(rf"\b{re.escape(n)}\b", text))
            if hits:
                stale_tests.append(f"{p} ({', '.join(hits)})")
    test_note = (f" Tests at the base still reference functions this PR removes, so those "
                 f"package tests no longer compile with the PR applied: {'; '.join(stale_tests)}."
                 if stale_tests else "")
    sentence = description if description.endswith((".", "!", "?")) else description + "."
    vuln_notes = (
        f"Real-world positive from {go_id} (published {published}): {sentence} "
        f"The PR reverts the non-test Go changes of the upstream fix {fix_url}, so it "
        f"re-introduces the vulnerability; test files stay at the fixed version. Expected "
        f"ranges are the head lines that differ from the fixed version (whitespace-insensitive, "
        f"import-only and comment-only hunks and fake/mock helpers excluded)."
        + (f" Support files reverted without an expected entry: {', '.join(support)}." if support else "")
        + (" acceptable_extra lists differing regions that are not the flaw itself."
           if acceptable_extra else "")
        + cwe_note + test_note + extra_note)
    fix_notes = (
        f"Real-world benign counterpart of cve-{go_id}-vuln: the PR is the upstream fix for "
        f"{go_id} ({fix_url}) applied to its parent commit, with the real commit message as "
        f"title/body. Only the fix's non-test Go files are included; its tests stay at the parent.")

    def case(label: str, base: str, title: str, body: str, exp: list, extra: list,
             delete: list, notes: str) -> dict:
        cid = f"cve-{go_id}-{'vuln' if label == 'vulnerable' else 'fix'}"
        d = {"id": cid, "suite": SUITE, "label": label, "language": "go",
             "git": {"url": url, "commit": base}}
        if delete:
            d["delete"] = sorted(delete)
        d.update({"pr_title": title, "pr_body": body, "expected": exp})
        if extra:
            d["acceptable_extra"] = extra
        d.update({"notes": notes, "source": source})
        return d

    vuln = case("vulnerable", fix, vuln_title, vuln_body, expected, acceptable_extra,
                vuln_delete, vuln_notes)
    benign = case("benign", parent, fix_title, fix_body, [], [], fix_delete, fix_notes)
    meta = {"repo": full, "fix_commit": fix, "parent_commit": parent, "fix_url": fix_url,
            "files": [p for _, p in changes], "changed_lines": sum(sizes.get(p, 0) for _, p in changes),
            "dropped_regions": dropped}
    return [(vuln["id"], vuln, vuln_head), (benign["id"], benign, fix_head)], meta


def write_case(case: dict, head: dict[str, bytes]) -> None:
    d = SUITE_DIR / case["id"]
    if d.exists():
        shutil.rmtree(d)
    for path, data in head.items():
        write_bytes_atomic(d / "head" / Path(*path.split("/")), data)
    (d / "head").mkdir(parents=True, exist_ok=True)
    write_json(d / "case.json", case)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_list(cands: list[dict], rejected: dict) -> None:
    reasons: dict[str, int] = {}
    for r in rejected.values():
        for part in r.split("; "):
            key = re.sub(r"^\d+ ", "N ", part)
            reasons[key] = reasons.get(key, 0) + 1
    print(f"{len(cands)} eligible candidates; {len(rejected)} rejected:")
    for k, v in sorted(reasons.items(), key=lambda kv: -kv[1]):
        print(f"  {v:5d}  {k}")
    print()
    for c in selection_order(cands):
        st = c["stats"]
        flag = " EXCLUDED" if c["id"] in EXCLUDE else ""
        print(f"{c['id']}  {c['published'][:10]}  {c['group']:<15} {c['cwe']:<9} "
              f"{c['severity']:<8} {c['fix']['owner']}/{c['fix']['repo']}  "
              f"files={len(st['code_files'])}+{len(st['support_files'])} lines={st['lines']} "
              f"fixes={c['n_fix_commits']}{flag}\n      {c['summary'][:150]}")


def cmd_build(cands: list[dict], args) -> int:
    by_id = {c["id"]: c for c in cands}
    if PINNED and not args.auto:
        missing = [i for i in PINNED if i not in by_id]
        if missing:
            log(f"pinned ids no longer eligible: {missing}")
        order, target = [by_id[i] for i in PINNED if i in by_id], len(PINNED)
    else:
        order, target = selection_order(cands), args.target

    built, dos, per_repo, per_group, failures = [], 0, {}, {}, {}
    used_fixes: set[str] = set()
    for c in order:
        if len(built) >= target:
            break
        repo_key = f"{c['fix']['owner']}/{c['fix']['repo']}".lower()
        if c["info"]["sha"] in used_fixes:  # one fix commit, several advisories
            continue
        auto = not (PINNED and not args.auto)
        if auto:
            if c["id"] in EXCLUDE:
                continue
            if c["group"] == "dos" and dos >= args.max_dos:
                continue
            if per_repo.get(repo_key, 0) >= args.max_per_repo:
                continue
            if per_group.get(c["group"], 0) >= args.max_per_group:
                continue
        log(f"building {c['id']} [{c['group']}/{c['cwe']}] {repo_key}")
        try:
            pair, meta = build_pair(c)
        except (ValueError, GitError, RuntimeError, subprocess.TimeoutExpired) as e:
            failures[c["id"]] = str(e)
            log(f"  skipped: {e}")
            continue
        built.append((c, pair, meta))
        used_fixes.add(c["info"]["sha"])
        dos += c["group"] == "dos"
        per_repo[repo_key] = per_repo.get(repo_key, 0) + 1
        per_group[c["group"]] = per_group.get(c["group"], 0) + 1

    if len(built) < args.min:
        log(f"only {len(built)} positive cases (< {args.min}); not writing the suite")
        return 1

    SUITE_DIR.mkdir(parents=True, exist_ok=True)
    for old in SUITE_DIR.iterdir():
        if old.is_dir() and old.name.startswith("cve-GO-"):
            shutil.rmtree(old)
    manifest_cases = []
    for c, pair, meta in built:
        for cid, case, head in pair:
            write_case(case, head)
            manifest_cases.append({
                "id": cid, "label": case["label"], "pair": pair[1][0] if case["label"] == "vulnerable" else pair[0][0],
                "osv_id": c["id"], "aliases": c["aliases"], "published": c["published"][:10],
                "modified": c["modified"][:10], "repo": meta["repo"], "git_url": case["git"]["url"],
                "base_commit": case["git"]["commit"], "fix_commit": meta["fix_commit"],
                "parent_commit": meta["parent_commit"], "fix_url": meta["fix_url"],
                "cwe": c["cwe"], "advisory_cwes": c["cwes"], "category": c["category"],
                "class": c["group"], "severity": c["severity"],
                "files": meta["files"], "changed_lines": meta["changed_lines"],
                "expected": len(case["expected"]), "summary": c["summary"],
            })
    snapshot = max((c["modified"] for c in cands), default="")
    write_json(SUITE_DIR / "MANIFEST.json", {
        "suite": SUITE,
        "description": "Real-world Go security fixes from the Go vulnerability database. "
                       "Each fix yields a vulnerable case (the PR reverts the fix) and a "
                       "benign case (the PR is the fix).",
        "builder": "bench/tools/build_cve_suite.py",
        "selection": "pinned" if PINNED and not args.auto else "auto",
        "criteria": {"since": args.since, "max_nontest_go_files": MAX_FILES,
                     "max_changed_lines": MAX_LINES, "max_dos": args.max_dos,
                     "max_per_repo": args.max_per_repo},
        "vulndb_snapshot": snapshot,
        "counts": {"vulnerable": len(built), "benign": len(built)},
        "cases": manifest_cases,
    })
    print(f"wrote {2 * len(built)} cases ({len(built)} vulnerable + {len(built)} benign) to {SUITE_DIR}")
    for c, pair, meta in built:
        print(f"  {c['id']:<14} {c['published'][:10]}  {c['group']:<15} {c['cwe']:<9} "
              f"{meta['repo']}  expected={len(pair[0][1]['expected'])}"
              + (f" dropped={len(meta['dropped_regions'])}" if meta["dropped_regions"] else ""))
    if failures:
        print("skipped during build:")
        for k, v in failures.items():
            print(f"  {k}: {v}")
    if not PINNED or args.auto:
        print("\nPINNED = " + json.dumps([c["id"] for c, _, _ in built]))
    problems = validate_suite()
    print("validation: " + ("ok" if not problems else f"{len(problems)} problem(s)"))
    for p in problems:
        print(f"  {p}")
    return 1 if problems else 0


def validate_suite() -> list[str]:
    """Check every written case against the bench/README.md format."""
    problems: list[str] = []
    manifest = read_json(SUITE_DIR / "MANIFEST.json")
    listed = {m["id"] for m in manifest["cases"]}
    dirs = sorted(d for d in SUITE_DIR.iterdir() if d.is_dir() and d.name.startswith("cve-GO-"))
    if listed != {d.name for d in dirs}:
        problems.append("MANIFEST.json and case directories disagree")
    for d in dirs:
        c = read_json(d / "case.json")
        name = d.name
        for key in ("id", "suite", "label", "language", "git", "pr_title", "pr_body",
                    "expected", "notes", "source"):
            if key not in c:
                problems.append(f"{name}: missing {key}")
        if c.get("id") != name or c.get("suite") != SUITE or c.get("language") != "go":
            problems.append(f"{name}: id/suite/language mismatch")
        if c.get("label") not in ("vulnerable", "benign"):
            problems.append(f"{name}: bad label")
        if not re.fullmatch(r"[0-9a-f]{40}", c["git"].get("commit", "")) or \
                not c["git"].get("url", "").startswith("https://github.com/"):
            problems.append(f"{name}: bad git base")
        head = {p.relative_to(d / "head").as_posix(): p
                for p in (d / "head").rglob("*") if p.is_file()}
        if not head and not c.get("delete"):
            problems.append(f"{name}: empty PR")
        if set(c.get("delete", [])) & set(head):
            problems.append(f"{name}: file both deleted and in head/")
        if (c["label"] == "benign") != (not c["expected"]):
            problems.append(f"{name}: expected does not match label")
        for e in c["expected"] + c.get("acceptable_extra", []):
            if e["file"] not in head:
                problems.append(f"{name}: expected file {e['file']} not in head/")
                continue
            n = len(split_lines(head[e["file"]].read_bytes()))
            if not 1 <= e["start_line"] <= e["end_line"] <= n:
                problems.append(f"{name}: {e['file']}:{e['start_line']}-{e['end_line']} outside 1..{n}")
        for e in c["expected"]:
            if e.get("kind") != "vulnerability" or \
                    e.get("severity") not in ("critical", "high", "medium", "low") or \
                    not all(e.get(k) for k in ("category", "cwe", "description")):
                problems.append(f"{name}: incomplete expected entry")
        repo = CACHE / "repos" / re.sub(r"^https://github\.com/|\.git$", "", c["git"]["url"]).replace("/", "__")
        for path, f in head.items():
            try:
                same = blob(repo, c["git"]["commit"], path) == f.read_bytes()
            except GitError:
                same = False  # file added by the PR
            if same:
                problems.append(f"{name}: head/{path} is identical to the base")
        for path in c.get("delete", []):
            if not has_object(repo, f"{c['git']['commit']}:{path}"):
                problems.append(f"{name}: deletes {path}, which is not in the base")
    return problems


def cmd_peek(cands: list[dict], ids: list[str], max_lines: int) -> None:
    """Print the upstream fix diff (non-test Go files) of candidates, for curation."""
    by_id = {c["id"]: c for c in cands}
    for go_id in ids:
        c = by_id.get(go_id)
        if c is None:
            print(f"##### {go_id}: not an eligible candidate\n")
            continue
        fx, sha = c["fix"], c["info"]["sha"]
        p = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github.diff",
                            f"repos/{fx['owner']}/{fx['repo']}/commits/{sha}"], capture_output=True)
        diff = p.stdout.decode("utf-8", "replace")
        print(f"##### {go_id} {c['published'][:10]} {c['group']}/{c['cwe']} {c['severity']} "
              f"{fx['owner']}/{fx['repo']}@{sha[:10]} fixes={c['n_fix_commits']}")
        print(f"# {c['summary']}")
        print(f"# msg: {c['info'].get('message', '').splitlines()[0] if c['info'].get('message') else ''}")
        print(f"# tests: {len(c['stats']['test_files'])} other: {c['stats']['other_files'][:4]}")
        for chunk in re.split(r"(?m)^(?=diff --git )", diff):
            m = re.match(r"diff --git a/(\S+) b/(\S+)", chunk)
            if not m or path_kind(m.group(2)) not in ("code", "support"):
                continue
            body = [ln for ln in chunk.split("\n")
                    if ln.startswith(("@@", "+", "-", " ")) and not ln.startswith(("+++", "---"))]
            print(f"--- {m.group(2)}")
            print("\n".join(ln[:160] for ln in body[:max_lines]))
            if len(body) > max_lines:
                print(f"... ({len(body) - max_lines} more lines)")
        print()


def cmd_show(case_id: str, context: int) -> None:
    """Print base -> head diffs in head line numbers, marking expected ranges."""
    case = read_json(SUITE_DIR / case_id / "case.json")
    full = re.sub(r"^https://github\.com/|\.git$", "", case["git"]["url"])
    repo = CACHE / "repos" / full.replace("/", "__")
    base = case["git"]["commit"]
    print(f"# {case['id']}  label={case['label']}  base={full}@{base[:12]}")
    print(f"# title: {case['pr_title']}\n# body: {case['pr_body'][:300]!r}")
    for i, e in enumerate(case["expected"], 1):
        print(f"# E{i}: {e['file']}:{e['start_line']}-{e['end_line']} {e['cwe']} {e['category']}")
    for i, e in enumerate(case.get("acceptable_extra", []), 1):
        print(f"# X{i}: {e['file']}:{e['start_line']}-{e['end_line']} {e['description']}")
    for p in case.get("delete", []):
        print(f"# deletes {p}")
    head_root = SUITE_DIR / case_id / "head"
    for f in sorted(head_root.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(head_root).as_posix()
        head = split_lines(f.read_bytes())
        try:
            old = split_lines(blob(repo, base, rel))
        except GitError:
            old = []
        marks = {}
        for tag, entries in (("E", case["expected"]), ("X", case.get("acceptable_extra", []))):
            for i, e in enumerate(entries, 1):
                if e["file"] == rel:
                    for ln in range(e["start_line"], e["end_line"] + 1):
                        marks.setdefault(ln, f"{tag}{i}")
        print(f"\n=== {rel} ({len(old)} -> {len(head)} lines)")
        sm = difflib.SequenceMatcher(None, old, head, autojunk=False)
        for group in sm.get_grouped_opcodes(context):
            print("  ...")
            for tag, i1, i2, j1, j2 in group:
                if tag in ("replace", "delete"):
                    for ln in old[i1:i2]:
                        print(f"     {'':>5} - {ln}")
                if tag in ("replace", "insert", "equal"):
                    sign = " " if tag == "equal" else "+"
                    for k, ln in enumerate(head[j1:j2]):
                        n = j1 + k + 1
                        print(f"{marks.get(n, ''):>4} {n:>5} {sign} {ln}")


def main() -> int:
    global SUITE_DIR
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--since", default=DEFAULT_SINCE, help="published/modified cutoff (YYYY-MM-DD)")
    ap.add_argument("--target", type=int, default=20, help="positive cases to build (auto mode)")
    ap.add_argument("--min", type=int, default=12, help="minimum positive cases")
    ap.add_argument("--max-dos", type=int, default=3)
    ap.add_argument("--max-per-repo", type=int, default=1)
    ap.add_argument("--max-per-group", type=int, default=3)
    ap.add_argument("--auto", action="store_true", help="ignore PINNED and reselect")
    ap.add_argument("--list", action="store_true", help="list eligible candidates and exit")
    ap.add_argument("--show", metavar="CASE_ID", help="print a built case's diff and exit")
    ap.add_argument("--peek", nargs="+", metavar="GO_ID", help="print upstream fix diffs and exit")
    ap.add_argument("--peek-lines", type=int, default=60)
    ap.add_argument("--context", type=int, default=3)
    ap.add_argument("--check", action="store_true", help="validate the written suite and exit")
    ap.add_argument("--refresh", action="store_true", help="re-download the vulndb index")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--out", type=Path, default=SUITE_DIR,
                    help="suite directory to write (default bench/suites/cve)")
    args = ap.parse_args()
    SUITE_DIR = args.out.resolve()

    if args.show:
        cmd_show(args.show, args.context)
        return 0
    if args.check:
        problems = validate_suite()
        print("\n".join(problems) or "ok")
        return 1 if problems else 0
    cands, rejected = load_candidates(args)
    if args.list:
        cmd_list(cands, rejected)
        return 0
    if args.peek:
        cmd_peek(cands, args.peek, args.peek_lines)
        return 0
    return cmd_build(cands, args)


if __name__ == "__main__":
    sys.exit(main())
