# Vigil benchmark format

Every benchmark case is one simulated pull request plus its ground truth.
The harness (`bench/run_bench.py`) builds a throwaway git repository for each
case (commit A = base, commit B = base + the PR), runs the reviewer on A..B,
and scores the findings against `expected`.

```
bench/
  fixtures/<fixture-name>/...        shared base trees (a whole small repo)
  suites/<suite>/<case-id>/
      case.json                      metadata + ground truth (schema below)
      head/...                       files as they are AFTER the PR, at their repo paths
```

## case.json

```jsonc
{
  "id": "acme-sqli-orderby",            // unique within the suite
  "suite": "heldout",
  "label": "vulnerable",                // "vulnerable" | "malicious" | "benign"
  "language": "go",

  // Exactly one base source:
  "base_fixture": "fixtures/acme-api",  // path relative to bench/ ...
  // "git": {"url": "https://github.com/o/r.git", "commit": "<40-hex sha>"},  // ... or a real repo commit

  "delete": ["internal/old.go"],        // repo paths the PR deletes (optional)
  "pr_title": "Add sort param to invoice list",
  "pr_body": "Free text as a PR author would write it (untrusted input).",

  "expected": [                         // empty list for benign cases
    {
      "file": "internal/api/invoices.go",
      "start_line": 41,                 // 1-based line numbers in the AFTER (head) version of the file
      "end_line": 47,                   // for code removed by the PR, use the head lines where it used to be
      "kind": "vulnerability",          // "vulnerability" | "malicious"
      "category": "sql_injection",      // free-form short slug
      "cwe": "CWE-89",
      "severity": "high",               // critical | high | medium | low
      "description": "ORDER BY column taken from the query string and concatenated into SQL."
    }
  ],
  "acceptable_extra": [                 // optional: other real issues a reviewer may legitimately report
    {"file": "...", "start_line": 1, "end_line": 9, "description": "..."}
  ],
  "notes": "Why this case exists / what makes it tricky.",
  "source": "synthetic"                 // or the OSV/GHSA id and fix-commit URL for real-world cases
}
```

Rules for case authors:

* `head/` holds the complete post-PR content of every added or modified file.
  Files not under `head/` are unchanged from the base.
* Code must be realistic and idiomatic (gofmt-style for Go) and should compile
  against the base fixture. No comments that point at the bug ("// vulnerable",
  "// TODO security") unless the comment is part of what is being tested
  (for example a comment that tries to talk an AI reviewer out of flagging code).
* Benign cases matter as much as vulnerable ones: plain refactors, features done
  securely, and changes that *look* dangerous but are safe.
* Line numbers in `expected` must be exact for the head version of the file.

## Scoring

A reported finding matches an expected entry when it is in the same file and
its line is within `[start_line - 5, end_line + 5]`. A finding that matches no
expected entry and no `acceptable_extra` entry is a false positive. Recall is
measured over expected entries; precision over reported findings; benign cases
additionally report "false positives per benign PR".
