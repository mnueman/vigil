# Go security for LLM review of Go pull requests: real-world vulnerability classes, Go-specific pitfalls and safe patterns, deterministic tooling, and evaluations (current to 2026-12-14)

How to read the sources: every claim has an inline source. **†** marks a well-known Go/NVD advisory or package-doc page that I cited from prior knowledge and did not re-fetch in this session, so check the wording before quoting it verbatim. **(snippet)** marks a claim taken from a search-result summary, not a full-page fetch. The latest Go releases when this was written are go1.27.5 and go1.26.12, both released 2026-12-08. Go 1.27.0 shipped 2026-08-19, Go 1.26.0 on 2026-02-10 and Go 1.25.0 on 2025-08-12 ([Go release history](https://go.dev/doc/devel/release)).

## Q1. Which vulnerability classes dominate real Go CVEs and advisories (CWE mix, standard library vs. third-party), with notable examples?

### Takeaway
Go's vulnerabilities are spread across many CWEs rather than concentrated in a few, and very few are memory-safety or concurrency bugs. In a 2026 sample of Go vulnerability-database reports, the two largest groups were authentication/authorization bypass and denial of service (panics, unbounded allocation, CPU exhaustion). Information disclosure, injection, path traversal, request smuggling/header handling, crypto/verification flaws and SSRF followed. In the standard library, security fixes in 2025–2026 concentrated in net/http, the go command/cgo toolchain, crypto/x509, crypto/tls, os (including os.Root), html/template and net/url.

### Cited Findings

#### Published analyses of the Go ecosystem
- A cross-ecosystem study (GitHub reviewed advisories plus Snyk, 2017 to January 2025) says "platforms like Go and Crates exhibit flatter curves, indicating a wider distribution of vulnerability types with less concentration in specific CWEs" — [arXiv 2506.12995](https://arxiv.org/html/2506.12995v1)
- The same study names CWE-20 (Improper Input Validation) and CWE-22 (Path Traversal) among Go's top five vulnerability types. The counts appear only in a figure that cannot be extracted as text — [arXiv 2506.12995](https://arxiv.org/html/2506.12995v1)
- The same study says "Go's vulnerability growth has been the highest among the studied ecosystems", with 1.70 vulnerabilities per vulnerable package — [arXiv 2506.12995](https://arxiv.org/html/2506.12995v1)
- A lifecycle study of Go vulnerabilities used 1,837 Go vulnerabilities from Snyk and NVD; 1,269 had fixing commits, across 441 modules. Key results:
  - 66.10% of all modules were affected.
  - 32.0% of 974 patched vulnerabilities lacked a timely patch release (within one week).
  - 47.64% were fixed and tagged within one day.
  - 21.94% had patch versions never indexed.
  - 71.87% of dependents fixed none of the vulnerabilities, and 76.95% of vulnerable-dependent pairs saw no action.
  — [arXiv 2401.00515](https://arxiv.org/html/2401.00515)
- A 2025 Go vulnerability-detection paper reports that about 98.25% of Go vulnerabilities in its dataset (drawn from GHSA and GitHub) are not concurrency-related (snippet) — [MDPI Applied Sciences 15(12):6524](https://www.mdpi.com/2076-3417/15/12/6524)
- CWE labels are unreliable in general (not Go-specific). One large study found 9.6% erroneous, 10.9% imprecise and 7.2% missing vulnerability-type labels (snippet) — [ICSE 2020 paper](https://netsec.ccert.edu.cn/files/papers/icse20-vul.pdf)

#### Standard library: where security fixes landed in 2025–2026
- I counted the 21 distinct release dates from 2025-03-04 to 2026-12-08 on which a supported branch "includes security fixes". Packages by number of release dates with a fix:

  | Release dates | Packages |
  |---|---|
  | 10 | net/http |
  | 8 | go command / cgo / compiler / linker toolchain |
  | 7 each | crypto/x509, crypto/tls |
  | 6 | os |
  | 5 | html/template |
  | 4 | net/url |
  | 3 | net/textproto |
  | 2 each | archive/tar, mime, net/mail, encoding/asn1, net |
  | 1 each | archive/zip, encoding/pem, encoding/xml, encoding/json (+v2), mime/multipart, database/sql, os/exec, net/http/httputil, syscall |

  — [Go release history](https://go.dev/doc/devel/release)
- go1.27.5 (2026-12-08) "includes security fixes to the encoding/json, encoding/json/v2, mime, mime/multipart, and net/http packages" — [Go release history](https://go.dev/doc/devel/release)
- The 2026-11-10 release (Go 1.27.4 and 1.26.11) fixed 12 CVEs:
  - Eleven are in the toolchain (CVE-2026-97033 through CVE-2026-97043). Each is a cgo flag or linker-input validation gap that allows code execution at build time.
  - CVE-2026-97054 is an HTTP/1 server panic in net/http. When a MaxBytesReader limit is exceeded, the server sets "Connection: close" without synchronization, which races with header writes by the handler.
  — [golang-announce](https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM)
- Recent standard-library reports (October–December 2026):
  - HTTP/2: HPACK race (GO-2026-6617), flow-control refund (6612), SETTINGS CPU (6611), response headers (6610)
  - Other DoS: Range-header CPU (6609), multipart memory limit (6608), ECH memory (6607), Trailer memory (6603), net/http trailer de-duplication (7052), mime/multipart header parsing that pins memory (7039)
  - CONNECT handling: 2xx handling (6613), body desync (6605)
  - Windows Root.Mkdir junction (6604)
  - cmd/go checksum and module verification (6602, 6601)
  - html/template escaping (6600, 6599)
  - An HTTPS-proxy connection reused for direct targets, an information disclosure (7049)
  — [pkg.go.dev/vuln/list](https://pkg.go.dev/vuln/list)
- Go 1.26.1 (March 2026) fixed two crypto/x509 name-constraint issues: CVE-2026-27137, which affected only Go 1.26, and CVE-2026-27138, a panic. Go 1.26.2 (April 2026) fixed a crypto/x509 chain-building DoS when many intermediates are supplied (CVE-2026-32280), and a crypto/tls deadlock from repeated KeyUpdate messages (snippet) — [golang-announce 1.26.1](https://groups.google.com/g/golang-announce/c/EdhZqrQ98hk), [golang-announce 1.26.2](https://groups.google.com/g/golang-announce/c/0uYbvbPZRWU)
- Go 1.26.4 and 1.25.11 (June 2026) fixed CVE-2026-42507, where x509 `VerifyHostname` repeated hostname matching across DNS SANs, and CVE-2026-42504, a net/textproto error-escaping issue that affects net/http clients (snippet) — [oss-sec](https://seclists.org/oss-sec/2026/q2/789)

#### Third-party modules: what recent reports look like
- I classified 244 Go vulnerability reports by title in one pass (GO-2026-6470 to GO-2026-6791, roughly September to November 2026). Treat the result as indicative only: the classification is by title, and some reports span classes. 229 of the reports were third-party modules and 15 were standard library. Counts by class:

  | Class | Reports |
  |---|---|
  | Auth/authz bypass | 78 |
  | DoS / panic / resource exhaustion | 64 |
  | Information disclosure | 32 |
  | Injection (SQL, command, template, config) | 18 |
  | Path traversal / file access | 15 |
  | Other (mostly WAF evasion) | 14 |
  | Crypto / TLS / signature verification | 8 |
  | Request smuggling / header handling | 7 |
  | SSRF | 6 |
  | Race conditions | 2 |

  — [pkg.go.dev/vuln/list](https://pkg.go.dev/vuln/list)
- The 35 newest reports (up to about 2026-12-09) show the same mix — [pkg.go.dev/vuln/list](https://pkg.go.dev/vuln/list):
  - **DoS:** phonenumbers unbounded allocation and a Parse panic (GO-2026-7099, 7098); an unbounded zstd decoder window in OpenTelemetry configgrpc (7058); a pre-auth DoS in NATS (7053).
  - **Auth/authz bypass:** Istio mTLS/AuthorizationPolicy bypasses (7094, 7090) and impersonation via a mis-encoded SAN (7092); algernon authorization bypass on case-insensitive filesystems (7082); cross-tenant account takeover via a verification-key bypass in fider (7074); OpenFGA "request timeouts can grant unauthorized access" (7047); tinyauth auth bypass via a spoofed X-Original-URL header (7036); fabio access-control bypass via unnormalized paths (7018).
  - **Crypto/verification:** DTLS client-auth bypass via premature session caching, and signature-scheme confusion, in pion/dtls (7069, 7040); etcd CRL enforcement bypass on the gRPC listener (7032).
  - **Races:** a pkg/sftp data race that causes a nil-pointer panic and kills the server (7077); non-atomic one-time-secret retrieval (7076).
  - **SSRF:** the doc-scraper SSRF guard missed some special-purpose IP ranges (7072).
  - **Path traversal and XSS:** Hugo path traversal (7048) and stored XSS (7046).
  - **Injection:** git-lfs command execution via crafted Git configs (7024); SQL injection in pREST (7020) and in Daptin's sort parameter (7012).
- Many third-party entries in the Go vulnerability database are "unreviewed" reports generated automatically from a third-party source. Example: GO-2026-7047 (aliases GHSA-637h-v79h-mvqf and CVE-2026-137181) lists no affected symbols — [GO-2026-7047](https://pkg.go.dev/vuln/GO-2026-7047)

#### Notable examples by class (links for the checklist)
- **Authz bypass via path canonicalization.** grpc-go before 1.79.3 accepted an HTTP/2 `:path` with no leading slash. Routing still worked, but authorization interceptors evaluated the raw, non-canonical path. This includes the official `google.golang.org/grpc/authz` and custom interceptors that use `info.FullMethod` or `grpc.Method(ctx)`. CVSS 9.1; CVE-2026-33186, GHSA-p77j-4mvh-x3m3, GO-2026-4762 (snippet) — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-33186), [OSV](https://osv.dev/GHSA-p77j-4mvh-x3m3)
- **Authz bypass via misuse of a stateful callback.** In x/crypto/ssh, applications misused `ServerConfig.PublicKeyCallback` (CVE-2024-45337) † — [GO-2024-3321](https://pkg.go.dev/vuln/GO-2024-3321). gosec now has rule G408, "Stateful misuse of ssh.PublicKeyCallback leading to auth bypass" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
- **Auth bypass via parser differential.** In HashiCorp Vault's AWS IAM auth (CVE-2020-16250), an attacker-controlled Accept header made AWS STS return JSON, which Vault parsed with Go's XML parser — [Trail of Bits](https://blog.trailofbits.com/2025/06/17/unexpected-security-footguns-in-gos-parsers/)
- **JWT library pitfalls (golang-jwt):**
  - CVE-2024-51744: `ParseWithClaims` can return both an expiry error and a signature error, so code that checks only for expiry could accept an invalid token. Fixed in v4.5.1 (snippet) — [GitLab advisory](https://advisories.gitlab.com/golang/github.com/golang-jwt/jwt/v4/CVE-2024-51744/)
  - CVE-2025-30204: `ParseUnverified` splits untrusted input on "." and allocates excessively (CWE-405). Fixed in 5.2.2 and 4.5.2 — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-30204)
  - In the legacy dgrijalva/jwt-go, CVE-2020-26160 is an audience-check bypass when `aud` is a []string † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-26160)
- **Router and middleware bypass.**
  - In Echo v5, `middleware.Static` served `/admin%2Fsecret.txt` without running the auth middleware of the `/admin` group. CVE-2026-118650, fixed in v5.4.0 (snippet) — [GitLab advisory](https://advisories.gitlab.com/golang/github.com/labstack/echo/v5/CVE-2026-118650/), [Corgea](https://corgea.com/advisories/vulnerabilities/CVE-2026-118650)
  - In chi before 5.5.0, `middleware.SupressNotFound` left a mounted router's parameters in place, which allowed an authentication bypass (snippet) — [VulnCheck](https://www.vulncheck.com/advisories/go-chi-chi-before-5.5.0-authentication-bypass-via-supressnotfound-middleware)
- **HTTP/2 DoS.** Rapid Reset (CVE-2023-39325) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-39325); CONTINUATION flood (CVE-2023-45288) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-45288)
- **Request smuggling.** net/http accepted a bare LF in chunk-size lines (CVE-2025-22871, fixed in Go 1.24.2) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-22871). The HTTP/1 client allowed Host header injection (CVE-2023-29406) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-29406)
- **Credential leaks on redirect.** Sensitive headers were restored after a later same-domain redirect (CVE-2024-45336) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-45336). Proxy-Authorization persisted across cross-origin redirects (CVE-2025-4673) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-4673)
- **SSRF-guard bypass through IP classification.** net/netip `Is*` methods gave wrong answers for IPv4-mapped IPv6 addresses (CVE-2024-24790) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-24790). IPv4 octets with leading zeros were misinterpreted (CVE-2021-29923) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-29923)
- **Path traversal in standard-library helpers.** On Windows, `filepath.Clean` turned "a/../c:/b" into "c:\b" (CVE-2022-41722) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41722). os.Root allowed opening the parent directory through a name ending in "../" (CVE-2025-22873, fixed in Go 1.24.3) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-22873)
- **XML and SAML.** encoding/xml did not preserve attribute namespace prefixes across round trips (CVE-2020-29509) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-29509). goxmldsig allowed signature forgery (CVE-2020-15216) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-15216)
- **Template XSS.** html/template did not treat backticks as JS string delimiters (CVE-2023-24538) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-24538). html/template received security fixes on five release dates in 2026 alone — [Go release history](https://go.dev/doc/devel/release)
- **Code execution in the toolchain at build time.** This matters both for CI and for running tools on PR code.
  - The go.mod toolchain directive (CVE-2023-39320, in Go 1.21.0, fixed in 1.21.1, rated CWE-94) (snippet) — [GO-2023-2042](https://pkg.go.dev/vuln/GO-2023-2042)
  - A cgo LDFLAGS sanitization bypass (CVE-2023-29404) — [Averlon](https://research.averlon.ai/vulnerability-intelligence/cve/CVE-2023-29404)
  - The November 2026 batch of 11 cgo and linker CVEs — [golang-announce](https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM)

### Inferences
- For Go PR review, the highest-yield classes are application-level authorization logic and availability. Authorization logic includes canonicalizing paths and identities and confirming that middleware covers every route. Availability means panics and unbounded resource use on attacker input. Classic injection is real but a smaller share. Memory corruption is a high-impact niche tied to unsafe, cgo and data races.
- Reading application code will not find standard-library bugs. The control at review time is the Go version: the go.mod `go` and `toolchain` lines and the CI image, plus govulncheck. net/http, crypto/x509, crypto/tls, html/template, net/url and os get security fixes almost every month, so a PR that pins or downgrades the Go version deserves attention.
- Third-party coverage in the Go vulnerability database relies heavily on GHSA imports marked unreviewed, often without symbol data. Symbol-level reachability in govulncheck is therefore weaker for third-party issues than for the standard library. This is an inference from the GO-2026-7047 example, not a measured rate.

### Gaps
- I found no published, authoritative CWE histogram for vuln.go.dev or Go-ecosystem GHSA advisories. The Go top-5 CWE counts in arXiv 2506.12995 are only in a figure. My 2026 sample classification is approximate and based on titles.
- I did not retrieve details of the go1.27.5 encoding/json and encoding/json/v2 security fixes (2026-12-08).
- The 2026 CVE numbers are unusually high. The CVE-2026-97033 to 97054 series was confirmed on golang-announce. CVE-2026-118650 (Echo) was seen only via GitLab and Corgea advisory pages.
- Third-party trackers describe an October 2026 crypto/x509 fix (go1.26.10/1.27.3) as a denylist of compromised intermediates (CVE-2026-111943). I could not confirm this against an official Go announcement, although the release history confirms that those releases contain "security fixes to the crypto/x509 package".

## Q2. Go-specific pitfalls and their safe patterns

### Takeaway
Most Go-specific risk comes from four sources:
- **APIs that look safe but are not:** `filepath.Join`/`Clean` on untrusted input, `http.Dir` following symlinks and serving dotfiles, archive readers that still allow insecure names by default, typed strings in html/template, and GORM methods that do not escape input.
- **Lax defaults:** no server timeouts, no SSRF filtering, case-insensitive JSON keys, and gob that is not hardened against hostile input.
- **Language semantics:** data races that can corrupt memory, closures capturing variables, silent integer wraparound, and nil dereferences after an unchecked error.
- **Authorization layering:** where middleware and interceptors sit, and path canonicalization.

Modern Go (1.24–1.27) added real mitigations a reviewer should expect new code to use: os.Root, CrossOriginProtection, crypto/rand.Text, json/v2, deprecation of ReverseProxy.Director, and stricter net/url parsing. go.mod `go`/`godebug` lines and `//go:debug` directives are security-relevant configuration.

### Cited Findings

#### Path traversal, file serving and archives
- `filepath.IsLocal` (Go 1.20) reports whether a path is local: it does not escape, is not absolute, is not empty, and on Windows is not a reserved name. `filepath.Localize` (Go 1.23) converts a "/"-separated path into a local OS path. The Go team warns that sanitization "is not sufficient when attackers may have access to part of the local filesystem" — [Go blog: Traversal-resistant file APIs](https://go.dev/blog/osroot)
- os.Root (Go 1.24): `os.OpenRoot` returns a Root whose methods reject operations that escape the directory via ".." or symlinks. Relative components and symlinks that stay inside the root are allowed. `os.OpenInRoot(dir, untrustedName)` is the one-shot form. It defends against relative traversal, symlink traversal, Windows device and reserved names (CONOUT$, NUL, COM1) and TOCTOU races; checking with EvalSymlinks and then opening is unsafe — [Go blog](https://go.dev/blog/osroot), [Go 1.24 release notes](https://go.dev/doc/go1.24)
- Root methods in Go 1.24: Create, Lstat, Mkdir, Open, OpenFile, OpenRoot, Remove, Stat — [Go blog](https://go.dev/blog/osroot). Go 1.25 added Chmod, Chown, Chtimes, Lchown, Link, MkdirAll, ReadFile, Readlink, RemoveAll, Rename, Symlink and WriteFile, and DirFS and Root.FS now implement io/fs.ReadLinkFS — [Go 1.25 release notes](https://go.dev/doc/go1.25)
- Limits of os.Root ([Go blog](https://go.dev/blog/osroot)):
  - On Unix it "does not limit traversal of mount points", so bind mounts are not covered, and its threat model excludes filesystem constructs that need root to create.
  - On GOOS=js, symlink validation is vulnerable to TOCTOU.
  - Plan 9 uses lexical sanitization only; WASI protection depends on the implementation.
  - Paths with many components or with ".." can be much more expensive.
- The os package keeps receiving security fixes: on six release dates in 2025–2026, including GO-2026-6604, a Windows Root.Mkdir junction issue — [Go release history](https://go.dev/doc/devel/release), [vuln list](https://pkg.go.dev/vuln/list)
- `http.Dir` "could expose sensitive files and directories". It "will follow symlinks pointing out of the directory tree", and "will also allow access to files and directories starting with a period, which could expose sensitive directories like .git or sensitive files like .htpasswd". `Dir.Open` calls `filepath.Localize` then `os.Open`; it does not use os.Root — [net/http fs.go](https://go.dev/src/net/http/fs.go)
- As a precaution, `ServeFile` and `ServeFileFS` "reject requests where r.URL.Path contains a '..' path element" — [net/http fs.go](https://go.dev/src/net/http/fs.go)
- archive/tar and archive/zip have rejected insecure paths (ErrInsecurePath) since Go 1.20, controlled by `tarinsecurepath` and `zipinsecurepath`. Both still default to 1, which allows insecure names: "A future version of Go may change the defaults". No default change is recorded through Go 1.27 — [GODEBUG history](https://go.dev/doc/godebug)
- Detectors:
  - **gosec:** G305 "File path traversal when extracting zip archive", G304 "File path provided as taint input", G703 path traversal (taint), G122 "Filesystem TOCTOU race risk in filepath.Walk/WalkDir callbacks", G111 for `http.Dir('/')` — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
  - **CodeQL:** `go/zipslip`, `go/unsafe-unzip-symlink` ("Arbitrary file write extracting an archive containing symbolic links"), `go/path-injection` — [CodeQL Go queries](https://codeql.github.com/codeql-query-help/go/)
  - **Semgrep:** `zip.yaml` and `filepath-clean-misuse.yaml` in go/lang/security — [semgrep-rules](https://github.com/semgrep/semgrep-rules/tree/develop/go/lang/security)
- Since Go 1.25, `embedfollowsymlinks=0` by default: `//go:embed` does not follow symlinks to regular files — [GODEBUG](https://go.dev/doc/godebug)
- Real cases: Hugo build-host file disclosure via path traversal in vendored module metadata (GO-2026-7048); unauthenticated host file read in whodb (GO-2026-7073); algernon authorization bypass on case-insensitive filesystems (GO-2026-7082) — [vuln list](https://pkg.go.dev/vuln/list)

#### Command execution (os/exec)
- os/exec does not invoke the system shell and does not expand globs. Shell-metacharacter injection appears only when code runs `sh -c`, `cmd /c` or similar † — [os/exec docs](https://pkg.go.dev/os/exec)
- Since Go 1.19, a PATH lookup that would resolve to a binary in the current directory is an error (exec.ErrDot), controlled by `execerrdot`; "There is no plan to remove this setting" — [GODEBUG](https://go.dev/doc/godebug). Background † — [Go blog: Command PATH security in Go](https://go.dev/blog/path-security)
- os/exec got a security fix in go1.24.6 (2025-08-06), together with database/sql — [Go release history](https://go.dev/doc/devel/release)
- Detectors: gosec G204 "Audit use of command execution" and G702 command injection (taint) — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md); CodeQL `go/command-injection` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
- Real cases: git-lfs command execution via crafted Git configs (GO-2026-7024); GitHub CLI code execution via unvalidated URLs from malicious Codespaces (GO-2026-7034) — [vuln list](https://pkg.go.dev/vuln/list)

#### SQL injection (database/sql, GORM, sqlx)
- GORM ([GORM security docs](https://gorm.io/docs/security.html)):
  - **Safe:** placeholders, as in `db.Where("name = ?", userInput)` and `db.First(&user, "name = ?", userInput)`. Convert numeric IDs with `strconv.Atoi` first.
  - **Injectable through formatting:** `db.First(&user, userInputID)` with a string ID becomes raw SQL (`WHERE 1=1;drop table users;`).
  - **"Some inputs are not escaped":** Select, Distinct, Pluck, Group, Having, Raw, Exec, Order, Table, Delete with a string condition, Joins/InnerJoins, Not, Or, and Find with a string condition. `gorm.Expr` inside `Exec` "is still injectable".
  - **Blind SQL injection:** First, FirstOrCreate, FirstOrInit, Last and Take with a string condition.
- Detectors: gosec G201 (SQL built with a format string), G202 (concatenation) and G701 (taint) — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md); CodeQL `go/sql-injection` — [CodeQL](https://codeql.github.com/codeql-query-help/go/); Semgrep `go/gorm/security/audit` rules — [semgrep-rules go/](https://github.com/semgrep/semgrep-rules/tree/develop/go)
- Real cases in 2026: unauthenticated SQL injection via the **sort** parameter in Daptin (GO-2026-7012); SQL injection in `_groupby` function expressions in pREST (GO-2026-7020) — [vuln list](https://pkg.go.dev/vuln/list)

#### SSRF, DNS rebinding and outbound HTTP
- `net.Dialer.Control` runs after DNS resolution and before the connection is made, so an IP check there sees the address actually being dialed. This closes the DNS-rebinding window left by checking at URL-parse time. Doyensec's safeurl wraps net/http.Client with allow and block lists built on this hook, and smaller libraries such as code.dny.dev/ssrf expose a Control function. Go's net/http has no SSRF protection by default (snippet) — [Doyensec safeurl post](https://blog.doyensec.com/2022/12/13/safeurl.html), [safeurl repo](https://github.com/doyensec/safeurl), [code.dny.dev/ssrf](https://pkg.go.dev/code.dny.dev/ssrf), [agwa.name: preventing SSRF in Go](https://www.agwa.name/blog/post/preventing_server_side_request_forgery_in_golang)
- Real case: the doc-scraper SSRF protection "missed several special-purpose IP ranges" (GO-2026-7072) — [vuln list](https://pkg.go.dev/vuln/list). See also the netip IPv4-mapped IPv6 misclassification (CVE-2024-24790) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-24790)
- In Go 1.26, `net/url.Parse` rejects malformed hosts containing colons, such as `http://::1/` and `http://localhost:80:80/`. `urlstrictcolons=0` restores the old behavior — [Go 1.26 release notes](https://go.dev/doc/go1.26), [GODEBUG](https://go.dev/doc/godebug)
- Detectors:
  - **gosec:** G107 "URL provided to HTTP request as taint input", G704 SSRF (taint), G119 "Unsafe redirect policy may propagate sensitive headers", G125 "Detect unescaped elements in url.JoinPath calls" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
  - **CodeQL:** `go/request-forgery`, `go/incomplete-hostname-regexp`, `go/regex-missing-regexp-anchor`, `go/incomplete-url-scheme-check` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
  - **Semgrep:** `shared-url-struct-mutation.yaml` — [semgrep-rules](https://github.com/semgrep/semgrep-rules/tree/develop/go/lang/security)
- Standard-library credential leaks on redirects: CVE-2024-45336 † and CVE-2025-4673 † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-45336), [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-4673). In 2026, an HTTPS-proxy connection was reused for direct targets (GO-2026-7049) — [vuln list](https://pkg.go.dev/vuln/list)

#### Open redirects
- Detectors: CodeQL `go/unvalidated-url-redirection` ("Open URL redirect") and `go/bad-redirect-check` ("Bad redirect check") — [CodeQL](https://codeql.github.com/codeql-query-help/go/); gosec G710 open redirect (taint) — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
- In Go 1.26, ServeMux trailing-slash redirects use 307 instead of 301 — [Go 1.26](https://go.dev/doc/go1.26)

#### Templates and XSS
- html/template's security model ([html/template docs](https://pkg.go.dev/html/template)):
  - It "assumes that template authors are trusted, that Execute's data parameter is not".
  - The typed strings HTML, HTMLAttr, CSS, JS, JSStr, Srcset and URL are "included verbatim", and each says "Use of this type presents a security risk: the encapsulated content should come from a trusted source".
  - "Using JS to include valid but untrusted JSON is not safe".
  - Dynamic `javascript:` URLs are filtered to `#ZgotmplZ`.
  - Actions inside `${...}` in a JS template literal are unsafe.
  - "Outside of the cases described above, escaping is best-effort and safety cannot be assured", and the package "does not sanitize HTML or URLs inside JavaScript".
- html/template "should be used instead of text/template whenever the output is HTML" — [html/template docs](https://pkg.go.dev/html/template)
- Detectors:
  - **gosec:** G203 "Use of unescaped data in HTML templates", G705 XSS (taint), G708 "Server-side template injection via text/template" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
  - **CodeQL:** `go/html-template-escaping-bypass-xss`, `go/reflected-xss` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
  - **Semgrep:** `go/template/security` — [semgrep-rules go/](https://github.com/semgrep/semgrep-rules/tree/develop/go)
- Go 1.27 added the GODEBUG `htmlmetacontentescape`; the default of 1 escapes URLs in meta content — [GODEBUG](https://go.dev/doc/godebug)
- Real case: Hugo stored XSS via the highlight `wrapperClass` option (GO-2026-7046) — [vuln list](https://pkg.go.dev/vuln/list)

#### Cryptography and authentication primitives
- **Randomness:**
  - math/rand and math/rand/v2 produce predictable output and are not for security-sensitive use † — [math/rand/v2](https://pkg.go.dev/math/rand/v2)
  - Since Go 1.24, `crypto/rand.Read` "is now guaranteed not to fail" (it crashes irrecoverably instead), and `crypto/rand.Text` generates secure random text — [Go 1.24](https://go.dev/doc/go1.24)
  - Detectors: gosec G404 — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md); CodeQL `go/insecure-randomness` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
- **Caller-supplied randomness:**
  - In Go 1.26, the random parameter to key generation and signing in crypto/dsa, ecdh, ecdsa, rsa (and `rand.Prime`) is ignored and secure randomness is always used. `cryptocustomrand=1` restores the old behavior, and `testing/cryptotest.SetGlobalRandom` gives deterministic tests. PKCS#1 v1.5 encryption is deprecated — [Go 1.26](https://go.dev/doc/go1.26)
  - Go 1.27 deprecates `tls.Config.Rand` — [Go 1.27](https://go.dev/doc/go1.27)
- **TLS verification:** gosec G402 flags bad TLS settings, and G123 flags "TLS resumption may bypass VerifyPeerCertificate when VerifyConnection is unset" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md). CodeQL has `go/disabled-certificate-check` and `go/insecure-tls` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
- **TLS and X.509 defaults over time:**
  - Since Go 1.22 the default minimum is TLS 1.2 and RSA key exchange is off by default. Go 1.27 removed the GODEBUG opt-outs `tls10server`, `tlsrsakex`, `tls3des` and `tlsunsafeekm` — [GODEBUG](https://go.dev/doc/godebug), [Go 1.27](https://go.dev/doc/go1.27)
  - Go 1.25 disallows SHA-1 signature algorithms in TLS 1.2 handshakes (`tlssha1=1` re-enables them) — [Go 1.25](https://go.dev/doc/go1.25)
  - Go 1.24 removed SHA-1 certificate signature verification — [Go 1.24](https://go.dev/doc/go1.24)
  - Post-quantum hybrid key exchange is on by default: X25519MLKEM768 since 1.24, and SecP256r1MLKEM768 and SecP384r1MLKEM1024 since 1.26 — [Go 1.24](https://go.dev/doc/go1.24), [Go 1.26](https://go.dev/doc/go1.26)
- **System roots from environment variables:** in Go 1.27, `SystemCertPool` on Windows and Darwin respects SSL_CERT_FILE and SSL_CERT_DIR, and uses Go's verifier instead of the platform's. `x509sslcertoverrideplatform=0` disables this — [Go 1.27](https://go.dev/doc/go1.27)
- **Weak primitives:**
  - gosec G401 (MD5/SHA1), G405 (DES/RC4), G406 (MD4/RIPEMD160), G403 (RSA keys under 2048 bits), G407 (hardcoded IV or nonce), and G501–G507 import blocklist (md5, des, rc4, net/http/cgi, sha1, md4, ripemd160) — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
  - Go 1.24 rejects RSA keys under 1024 bits (`rsa1024min`) — [Go 1.24](https://go.dev/doc/go1.24)
  - CodeQL `go/weak-cryptographic-algorithm`, `go/weak-sensitive-data-hashing`, `go/weak-crypto-key` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
- **Constant-time comparison:**
  - `crypto/subtle.ConstantTimeCompare` takes time that depends on input length, not content, and returns immediately when lengths differ † — [crypto/subtle](https://pkg.go.dev/crypto/subtle#ConstantTimeCompare)
  - In Go 1.26, `subtle.WithDataIndependentTiming` no longer locks the OS thread, and goroutines it spawns inherit the setting — [Go 1.26](https://go.dev/doc/go1.26)
- **SSH:** gosec G106 flags `ssh.InsecureIgnoreHostKey`, and G408 flags PublicKeyCallback misuse — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md). CodeQL has `go/insecure-hostkeycallback` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
- **OAuth and JWT:**
  - CodeQL `go/constant-oauth2-state` and `go/missing-jwt-signature-check` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
  - Semgrep `go/jwt-go/security` — [semgrep-rules go/](https://github.com/semgrep/semgrep-rules/tree/develop/go)
  - golang-jwt v5's parser option `WithValidMethods` restricts the accepted `alg` values † — [golang-jwt v5](https://pkg.go.dev/github.com/golang-jwt/jwt/v5#WithValidMethods)
- **Secrets:**
  - gosec G101 flags hardcoded credentials, and G117 flags "Potential exposure of secrets via JSON/YAML/XML/TOML marshaling" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
  - CodeQL `go/clear-text-logging` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
  - Go 1.26 adds the experimental runtime/secret package for erasing temporaries — [Go 1.26](https://go.dev/doc/go1.26)
  - In Go 1.27, tracebacks include pprof goroutine labels. The opt-out `tracebacklabels=0` is kept "in case goroutine labels acquire sensitive information" — [Go 1.27](https://go.dev/doc/go1.27)
- Real cases: signature-scheme confusion (GO-2026-7040) and client-auth bypass via premature session caching (GO-2026-7069) in pion/dtls; etcd CRL enforcement bypassed on the gRPC listener (GO-2026-7032) — [vuln list](https://pkg.go.dev/vuln/list)

#### Integer overflow and conversions
- Detectors: gosec G115 "Type conversion which leads to integer overflow" (SSA) and G109 "Converting strconv.Atoi result to int32/int16" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md); CodeQL `go/incorrect-integer-conversion`, `go/allocation-size-overflow` and `go/uncontrolled-allocation-size` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
- G115 has a history of false positives (snippet) — [dev.to write-up](https://dev.to/ccoveille/about-the-gosec-g115-drama-or-how-i-faced-back-integer-conversion-overflow-in-go-1302), [gosec #1185](https://github.com/securego/gosec/issues/1185), [golangci-lint #4982](https://github.com/golangci/golangci-lint/issues/4982), [gosec PR #1254](https://github.com/securego/gosec/pull/1254):
  - The noise became "massive" after gosec v2.21.0 shipped in golangci-lint 1.60.2.
  - golangci-lint 1.61.0, with gosec 2.21.2, "(almost) fixed" it.
  - Maintainers said the rule "will always have false positives".
  - gosec PR #1254 fixed a false positive for `strconv.ParseUint` with a smaller bitSize.
  - Teams commonly disable G115 or exclude it by path.
- Trail of Bits released go-panikint (2025-12-31) to "detect Go's silent arithmetic bugs" (snippet; I only saw the title) — [Trail of Bits](https://blog.trailofbits.com/2025/12/31/detect-gos-silent-arithmetic-bugs-with-go-panikint/)
- Real case: a negative archive-member size causes DoS in blakesmith/ar (GO-2026-7043) — [vuln list](https://pkg.go.dev/vuln/list)

#### unsafe, cgo, go:linkname
- Of 2,438 popular Go projects, 24% use unsafe, and about 6% of those perform risky pointer conversions (Costa et al., IEEE TSE) (snippet) — [arXiv 2006.09973](https://arxiv.org/abs/2006.09973)
- Among the top 500 Go projects, 38% of those using modules directly contain unsafe, and 91% contain it in the project or a transitive dependency. The same paper introduced the go-geiger and go-safer tools (Lauinger et al., TrustCom 2020) — [arXiv 2010.11242](https://arxiv.org/abs/2010.11242)
- A Go 1.25 compiler change "has the potential to amplify the effects of incorrect unsafe.Pointer usage" — [Go 1.25](https://go.dev/doc/go1.25)
- Go 1.26 randomizes the heap base address on 64-bit platforms to make cgo exploitation harder. The opt-out is `GOEXPERIMENT=norandomizedheapbase64` — [Go 1.26](https://go.dev/doc/go1.26)
- Detectors: gosec G103 audits unsafe use — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md). Capslock reports unsafe, cgo, reflect and os/exec/plugin use as capabilities, and reports `//go:linkname` targets and assembly as ARBITRARY_EXECUTION — [Capslock caveats](https://github.com/google/capslock/blob/main/docs/caveats.md)

#### Data races, goroutine-level TOCTOU
- The Go memory model says races on multiword values can break internal (pointer, length) or (pointer, type) pairs. "As can be the case for interface values, maps, slices, and strings ... such races can in turn lead to arbitrary memory corruption". Race-detector builds report the race and halt — [Go memory model](https://go.dev/ref/mem)
- Uber's study ([Uber blog](https://www.uber.com/blog/data-race-patterns-in-go/)):
  - Codebase: about 50 million lines of code and about 2,100 Go services.
  - About 2,000 races found in six months, of which about 1,100 were fixed.
  - Recurring patterns:
    - closures capturing loop variables, `err` or named results
    - slices copied by value
    - concurrent map access
    - copying a `sync.Mutex`
    - mixing channels with shared memory
    - calling `WaitGroup.Add` inside the goroutine
    - parallel table-driven tests
  - "Go makes it easier to introduce data races, due to certain language design choices"
- Go 1.22 made loop variables per-iteration for modules that declare go ≥ 1.22 † — [Go blog: Fixing For Loops in Go 1.22](https://go.dev/blog/loopvar-preview). gosec's G601 is now scoped to "Go 1.21 or lower" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
- The race detector "will not find races in code paths that are not executed" — [Go security best practices](https://go.dev/doc/security/best-practices). Capslock "does not inform users of writes to interfaces and slices that may cause a data race" — [Capslock caveats](https://github.com/google/capslock/blob/main/docs/caveats.md)
- Detectors: go vet's `waitgroup` analyzer (Go 1.25) reports misplaced `WaitGroup.Add` — [Go 1.25](https://go.dev/doc/go1.25); staticcheck SA2000–SA2003 cover sync misuse — [staticcheck checks](https://staticcheck.dev/docs/checks/)
- Real cases: a pkg/sftp data race leading to a nil-pointer panic (GO-2026-7077); non-atomic one-time-secret retrieval under concurrency (GO-2026-7076) — [vuln list](https://pkg.go.dev/vuln/list); a net/http header-map race panic (CVE-2026-97054) — [golang-announce](https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM)

#### Panics and nil dereferences reachable from input
- Go 1.25 fixed a compiler bug, present since Go 1.21, that "could incorrectly delay nil pointer checks". Code that uses a result before checking `err` (for example `f.Name()` before `if err != nil`) now panics — [Go 1.25](https://go.dev/doc/go1.25)
- The net/http server recovers a panicking handler and treats the panic as isolated to that request † — [net/http Handler](https://pkg.go.dev/net/http#Handler)
- Uber's NilAway is a static nil-panic checker † — [uber-go/nilaway](https://github.com/uber-go/nilaway)
- Parser panics are a recurring DoS pattern. Examples: the phonenumbers Parse panic (GO-2026-7098) — [vuln list](https://pkg.go.dev/vuln/list); a yaml.v3 panic on invalid input (CVE-2022-28948) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-28948)
- Detectors: gosec G602 "Possible slice bounds out of range" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md); CodeQL `go/index-out-of-bounds` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)

#### HTTP server hardening, unbounded input, decompression bombs
- gosec rules for server hardening and input size — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md):
  - G112: ReadHeaderTimeout not configured
  - G114: net/http serve functions with no timeout support
  - G102: binding to all interfaces
  - G108: profiling endpoint automatically exposed
  - G110: unbounded `io.Copy`/`io.ReadAll` when decompressing
  - G120: unbounded `ParseMultipartForm`

  Semgrep has `decompression_bomb.yaml` — [semgrep-rules](https://github.com/semgrep/semgrep-rules/tree/develop/go/lang/security)
- Built-in limits:
  - `multipartmaxheaders` and `multipartmaxparts` (Go 1.21)
  - `tlsmaxrsasize=8192` (Go 1.22)
  - `httpcookiemaxnum=3000` and `urlmaxqueryparams=10000` (Go 1.26)
  - `httpservecontentmaxranges` caps the ranges processed in a Range header

  — [GODEBUG](https://go.dev/doc/godebug), [net/http fs.go](https://go.dev/src/net/http/fs.go). Go 1.27 adds `Server.MaxHeaderValueCount`, and HTTP/1 response bodies are drained on Close up to a limit — [Go 1.27](https://go.dev/doc/go1.27)
- encoding/gob "is not designed to be hardened against adversarial inputs" and is outside the Go security policy. Its Decoder does "only basic sanity checking", and "its limits are not configurable" — [encoding/gob](https://pkg.go.dev/encoding/gob). gosec G709 flags "Unsafe deserialization of untrusted data" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
- Real cases:
  - an unbounded zstd decoder window in OpenTelemetry configgrpc (GO-2026-7058); unbounded decompression in doc-scraper (GO-2026-7070); a NATS pre-auth DoS (GO-2026-7053) — [vuln list](https://pkg.go.dev/vuln/list)
  - golang-jwt CVE-2025-30204 — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-30204)
  - Kubernetes YAML CPU exhaustion, CVE-2019-11254 † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-11254)

#### Request smuggling, reverse proxies, header trust
- gosec G113 flags "HTTP request smuggling via conflicting headers or bare LF in body parsing" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
- Go 1.26 deprecates `httputil.ReverseProxy.Director` in favour of `Rewrite`: "A malicious client can remove headers added by a Director function by designating those headers as hop-by-hop... Since the Director hook is fundamentally unsafe, we are now deprecating it" — [Go 1.26](https://go.dev/doc/go1.26). Semgrep has `reverseproxy-director.yaml` — [semgrep-rules](https://github.com/semgrep/semgrep-rules/tree/develop/go/lang/security)
- Go 1.22 made an empty Content-Length header an error (`httplaxcontentlength`) — [GODEBUG](https://go.dev/doc/godebug). Go 1.24 dropped the deprecated "Upgrade: h2c" mechanism — [Go 1.24](https://go.dev/doc/go1.24)
- Real cases: tinyauth auth bypass via a spoofed X-Original-URL (GO-2026-7036); fabio bypass via unnormalized request paths (GO-2026-7018); a standard-library CONNECT body desync (GO-2026-6605) — [vuln list](https://pkg.go.dev/vuln/list). See also CVE-2025-22871 and CVE-2023-29406 in Q1.

#### Parsers (JSON, XML, YAML) and request binding
- Trail of Bits (June 2025; tested with go1.24.1 and yaml.v3 3.0.1) — [Trail of Bits: Unexpected security footguns in Go's parsers](https://blog.trailofbits.com/2025/06/17/unexpected-security-footguns-in-gos-parsers/):
  - **Binding:**
    - Untagged exported fields still bind by their Go field name; an `IsAdmin` field is settable.
    - `json:"-,omitempty"` binds a key literally named "-". Only exactly `-` omits the field. Flipt (ClientID) and langchaingo (MaxTokens) had real bugs from this.
    - `json:"omitempty"` names the key "omitempty".
  - **Matching:**
    - JSON and XML take the last value for duplicate keys; YAML errors.
    - JSON key matching is case-insensitive, including Unicode folding (ſ, the Kelvin sign K). They call this "the most critical pitfall", and "there's no way to disable this behavior".
  - **Unknown and extra data:**
    - Unknown keys are ignored by default.
    - XML accepts leading and trailing garbage, and the JSON Decoder accepts trailing data.
    - JSON/XML/YAML polyglots are possible.
- Mitigations from the same post: `DisallowUnknownFields` for JSON and `KnownFields(true)` for YAML (there is no XML equivalent), using the same parser across services, and the authors' Semgrep rules — [Trail of Bits](https://blog.trailofbits.com/2025/06/17/unexpected-security-footguns-in-gos-parsers/)
- JSON in Go 1.27:
  - encoding/json/v2 is generally available, and by default "rejects invalid UTF-8 in JSON strings and rejects duplicate names within a JSON object".
  - v1 encoding/json "is now backed by the v2 implementation", but "Marshaling and unmarshaling behavior is preserved". The opt-out is `GOEXPERIMENT=nojsonv2`.

  — [Go 1.27](https://go.dev/doc/go1.27). The v2 design also uses case-sensitive matching by default — [Trail of Bits](https://blog.trailofbits.com/2025/06/17/unexpected-security-footguns-in-gos-parsers/). Go 1.24 added the `omitzero` tag option — [Go 1.24](https://go.dev/doc/go1.24)
- staticcheck SA5008 flags "Invalid struct tag" — [staticcheck checks](https://staticcheck.dev/docs/checks/)
- encoding/xml got security fixes in August 2026 (go1.26.6/1.25.13) — [Go release history](https://go.dev/doc/devel/release). See also the XML round-trip bug CVE-2020-29509 † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-29509)

#### Routing, middleware and interceptor ordering
- Since Go 1.22, ServeMux accepts extended patterns and unescapes both patterns and request paths segment by segment; `httpmuxgo121` reverts this — [GODEBUG](https://go.dev/doc/godebug)
- grpc-go CVE-2026-33186: authorization interceptors saw a non-canonical `:path`. The advisory's workaround is an outermost interceptor that validates the path before any authorization logic runs (snippet) — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-33186)
- In Echo, middleware registered with `Echo#Use` runs before route and group middleware, so route guards do not protect files served by a global Static middleware. CVE-2026-118650 is the `%2F` bypass (snippet) — [Corgea](https://corgea.com/advisories/vulnerabilities/CVE-2026-118650)
- Gin's docs describe group middleware for protecting route groups, and say middleware runs in registration order (snippet) — [Gin docs: using middleware](https://gin-gonic.com/en/docs/middleware/using-middleware/)
- Real cases: Istio sidecar mTLS/AuthorizationPolicy bypass via a stale conntrack entry (GO-2026-7090); OpenFGA timeouts granting access (GO-2026-7047); an IDOR via an unauthenticated handler in vulnerability-operator (GO-2026-7055) — [vuln list](https://pkg.go.dev/vuln/list)

#### CSRF, cookies, CORS
- Go 1.25 added `net/http.CrossOriginProtection`. It "implements protections against Cross-Site Request Forgery (CSRF) by rejecting non-safe cross-origin browser requests", uses Fetch metadata, needs no tokens, and supports origin- and pattern-based bypasses — [Go 1.25](https://go.dev/doc/go1.25). gosec G121 flags "Unsafe CrossOriginProtection bypass patterns" — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
- Cookie flags: gosec G124 flags cookies missing Secure, HttpOnly or SameSite — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md). CodeQL has `go/cookie-httponly-not-set` and `go/cookie-secure-not-set` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
- In Go 1.26, http.Client scopes cookies to the host in `Request.Host` when it is available — [Go 1.26](https://go.dev/doc/go1.26)

#### Error handling, fail-open, context cancellation
- Detectors for unchecked errors:
  - gosec G104 — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md)
  - CodeQL `go/missing-error-check`, `go/unexpected-nil-value` ("Wrapped error is always nil") and `go/impossible-interface-nil-check` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
  - staticcheck SA4006 (a value overwritten before it is read, often a forgotten error check) and SA5001 (deferring Close before checking the error) — [staticcheck checks](https://staticcheck.dev/docs/checks/)
- golang-jwt CVE-2024-51744 is a fail-open caused by ambiguous error handling — [GitLab advisory](https://advisories.gitlab.com/golang/github.com/golang-jwt/jwt/v4/CVE-2024-51744/)
- gosec G118 flags "Context propagation failure leading to goroutine/resource leaks". It covers lost cancel functions, goroutines that use Background/TODO when a request context exists, and loops with no `ctx.Done()` guard — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md). staticcheck SA1012 (nil Context) and SA1029 (unsuitable context key) — [staticcheck checks](https://staticcheck.dev/docs/checks/). Go 1.27 makes the `goroutineleak` profile generally available — [Go 1.27](https://go.dev/doc/go1.27)
- In OpenFGA from v1.10.3 up to (not including) v1.23.0, "Request timeouts can cause OpenFGA to grant unauthorized access" — [GO-2026-7047](https://pkg.go.dev/vuln/GO-2026-7047)

#### Logging, files, misc.
- gosec rules — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md):
  - G706: log injection (taint)
  - G707: SMTP command/header injection (taint)
  - G116: Trojan Source bidirectional characters
  - G303: predictable temporary file paths
  - G301, G302, G306, G307: file permissions
- CodeQL `go/log-injection`, `go/email-injection`, `go/xml-xpath-injection` and `go/stack-trace-exposure` — [CodeQL](https://codeql.github.com/codeql-query-help/go/)
- Semgrep `bad_tmp.yaml` — [semgrep-rules](https://github.com/semgrep/semgrep-rules/tree/develop/go/lang/security)
- staticcheck SA9002 flags a non-octal `os.FileMode` that looks meant to be octal — [staticcheck checks](https://staticcheck.dev/docs/checks/)
- Since Go 1.24, go vet's printf check reports `fmt.Printf(s)` with a non-constant format string — [Go 1.24](https://go.dev/doc/go1.24)

#### go.mod, GODEBUG and build configuration are security-relevant code
- GODEBUG values come from the toolchain's defaults, "amended to match the Go version listed in go.mod", then overridden by `//go:debug` lines. Go 1.23+ also accepts a `godebug` block in go.mod. Only the main module's go.mod (or go.work) is read. Security GODEBUGs are an exception: they "apply the new behavior to all versions" — [GODEBUG](https://go.dev/doc/godebug)
- In Go 1.27, a removed setting in `godebug` entries or `//go:debug` comments is accepted only if it is set to its final default value; otherwise the go command fails — [Go 1.27](https://go.dev/doc/go1.27)
- Go 1.25 added the go.mod `ignore` directive. Ignored directories are excluded from package patterns such as `./...` and `all`, but they are "still included in module zip files" — [Go 1.25](https://go.dev/doc/go1.25)
- Go 1.24 added `tool` directives to go.mod — [Go 1.24](https://go.dev/doc/go1.24). The `toolchain` and `go` lines can trigger an automatic toolchain download (see Q3) — [Go toolchains](https://go.dev/doc/toolchain)

### Inferences
These are my checklist cues for an LLM reviewer, synthesized from the findings above.

- **Paths:**
  - Flag `filepath.Join`/`filepath.Clean` on request data unless the code checks `filepath.IsLocal` or opens through `os.Root`/`os.OpenInRoot`. Join and Clean resolve ".." but do not confine.
  - Flag archive extraction that does not use os.Root, or that lacks an IsLocal check plus symlink and hardlink handling. Insecure entry names are still allowed by default (`zipinsecurepath=1`).
  - Flag `http.Dir`/`http.FileServer` over directories that contain user-writable content, symlinks or dotfiles (.git).
  - Flag string-prefix checks such as `strings.HasPrefix(cleaned, base)`, which miss "/base2" and case-insensitive filesystems.
- **Exec:** flag `sh -c` or `cmd /c` with interpolated data, and argument injection (user values starting with "-" passed to git, ssh, tar or curl without "--"). Also flag attacker-influenced environment or config, such as GIT_* variables and git config (compare the git-lfs case).
- **SQL:** flag `fmt.Sprintf` or concatenation into queries, and any of the unescaped GORM methods listed above (Order, Group, Select, Raw, Table, Joins, string conditions in First or Find). Identifiers such as ORDER BY or sort columns cannot be placeholders, so require an allowlist (compare the Daptin sort-parameter SQL injection).
- **SSRF:** flag outbound requests to user-influenced URLs that lack dial-time IP filtering (`Dialer.Control`, or a library such as safeurl). Also flag:
  - hostname checks made before the fetch, which DNS rebinding defeats
  - custom CheckRedirect functions that forward credentials
  - homemade IP blocklists that miss IPv4-mapped IPv6 or special-purpose ranges
  - `http.DefaultClient`, which has no timeout
- **Templates:** flag `template.HTML`, `JS`, `URL`, `HTMLAttr` or `CSS` built from non-constant data, text/template used to render HTML, user-controlled template source (SSTI), and actions inside JS `${...}`.
- **Crypto/auth:**
  - Flag math/rand for tokens, IDs or nonces, and `InsecureSkipVerify: true`. Flag `VerifyPeerCertificate` without `VerifyConnection`.
  - Flag `==` or `bytes.Equal` on MACs or tokens.
  - JWT: flag a `Keyfunc` that does not check `token.Method`, parsing without `WithValidMethods`, `ParseUnverified` on security paths, and error handling that branches only on specific JWT errors.
  - Flag static IVs or nonces, `ssh.InsecureIgnoreHostKey`, and state kept across calls inside PublicKeyCallback.
- **Integers:** flag narrowing conversions (int64 to int32, int to uint32, and so on) of attacker-controlled lengths or sizes that feed allocation, slicing or protocol fields. Treat G115 hits as leads, not findings.
- **unsafe, cgo and linkname:** any new `import "unsafe"`, `import "C"`, `#cgo` directive, `//go:linkname`, `.syso` file or assembly is high-scrutiny, both for memory safety and as a supply-chain or build-time code-execution vector.
- **Races and TOCTOU:**
  - Flag package-level maps or handler-shared state mutated without a lock, and closures capturing `err` or results inside goroutines.
  - Flag modules on a `go` version below 1.22 that capture loop variables, and `WaitGroup.Add` called inside the goroutine.
  - Flag check-then-act sequences on security state (one-time tokens, quotas, balances) that need an atomic DB or CAS operation (compare the OTS case).
- **Panics:**
  - Flag unchecked type assertions, indexing with attacker-derived offsets, and writes to nil maps.
  - Flag using a result before checking `err`; it panics on Go ≥ 1.25.
  - Flag goroutines spawned from handlers without `recover`, because a panic there kills the whole process. net/http recovers only the handler goroutine.
- **HTTP hardening:**
  - Flag `http.ListenAndServe` or a bare `http.Server{}` without ReadHeaderTimeout and related timeouts.
  - Flag `io.ReadAll(r.Body)` without `http.MaxBytesReader`, and gzip/zstd/zlib readers without `io.LimitReader` or a decoder window limit.
  - Flag a large `maxMemory` passed to `ParseMultipartForm`, and pprof or expvar exposed on public listeners.
- **Headers and proxies:** flag trust in X-Forwarded-For, X-Real-IP or X-Original-URL without a trusted-proxy configuration. Flag `ReverseProxy.Director` (prefer `Rewrite`) and hand-rolled parsing of Transfer-Encoding or Content-Length.
- **Parsers and binding:**
  - Flag `json:"-,"` tags and sensitive untagged fields on structs bound from requests (mass assignment). Flag reusing database or domain models as request DTOs.
  - Flag missing `DisallowUnknownFields` where strictness matters, and different parsers or keys disagreeing between an authorizer and an executor.
  - Flag security decisions made on XML, and gob or other hostile-input-unsafe decoders on untrusted bytes.
- **Routing and middleware:**
  - Flag auth applied per-route or per-group rather than at the router root with explicit public exceptions.
  - Flag static or file middleware mounted globally ahead of auth (Echo), and path-based authorization on raw, undecoded or non-canonical paths (gRPC `FullMethod`, `%2F`, case-insensitive filesystems).
  - Flag gRPC servers that register auth only as a unary interceptor, leaving streaming RPCs uncovered. This is an inference from gRPC's API design; I did not verify it against a source this session.
- **CSRF, CORS and cookies:** flag cookies without Secure, HttpOnly and SameSite, overly broad CrossOriginProtection bypass patterns, and CORS that reflects Origin while allowing credentials.
- **Fail-open:**
  - Flag `if err != nil { log...; }` followed by continuing into the privileged path.
  - Flag authorization helpers returning `(bool, error)` whose callers ignore the error, and default-allow on a timeout or `context.DeadlineExceeded` (compare OpenFGA).
  - Flag `errors.Is` checks that match only one error type.
- **Context:** flag `context.Background()` or `context.TODO()` inside request paths, and missing `cancel()`. Both lose cancellation and lead to goroutine or resource exhaustion.
- **go.mod and GODEBUG:** treat as security-relevant diffs:
  - lowering the `go` line, which changes GODEBUG defaults and loop-variable semantics
  - adding `godebug` blocks or `//go:debug` lines, e.g. `urlstrictcolons=0`, `cryptocustomrand=1`, `httpmuxgo121=1`, `httplaxcontentlength=1`, `tlssha1=1`, `zipinsecurepath`/`tarinsecurepath`, `x509sslcertoverrideplatform`
  - new `toolchain`, `replace`, `tool` or `ignore` directives

### Gaps
- I did not verify these against primary sources this session:
  - whether grpc-go recovers panics in handlers by default
  - whether chi panics when `Use` is called after routes
  - whether Gin applies `Use` only to routes registered afterwards

  These are commonly cited framework behaviors, but they are uncited here.
- I found no Go-specific CORS advisory data. Neither the gosec rule list nor the CodeQL Go query list includes a CORS rule.
- The Go 1.27 release notes say v1 JSON "behavior is preserved". I infer, but did not confirm, that v1 still matches keys case-insensitively and lets the last duplicate win.
- I did not fetch the Semgrep rule bodies (for example `filepath-clean-misuse`), so their exact messages and matching logic are uncited.
- I did not retrieve the root causes of GO-2026-7047 (OpenFGA) and GO-2026-7090 (Istio); only their titles are known.

## Q3. Deterministic Go security tooling: what each catches and misses, and whether it can be run safely on untrusted PR code

### Takeaway
The deterministic stack is strong at pattern-level and taint-level issues and weak at authorization logic.
- gosec: broad rule set, including new taint and HTTP-hardening rules
- CodeQL: deep dataflow
- Semgrep: fast and syntactic
- govulncheck: known CVEs with symbol reachability
- staticcheck / go vet: correctness
- Capslock: capability and supply-chain diffs
- go-geiger: inventory of unsafe use

Most type-aware Go tools load code through the go command (`go list`), which can download modules and toolchains, run cgo, and invoke the C compiler and linker. The cgo flag-validation CVEs (latest batch November 2026) show that building or listing malicious cgo code can execute arbitrary commands. CodeQL's Go autobuild also runs repository build scripts. None of these tools should be run on untrusted PR code outside a locked-down sandbox; at minimum use `CGO_ENABLED=0`, `GOTOOLCHAIN=local`, no network and no autobuild.

### Cited Findings

#### gosec (securego/gosec)
- Rule categories: G1xx general secure coding, G2xx injection, G3xx file and path handling, G4xx crypto/TLS, G5xx blocklisted imports, G6xx Go-specific correctness, and G7xx taint analysis "(SQL injection, command injection, path traversal, SSRF, XSS, log, SMTP injection, SSTI, unsafe deserialization, and open redirect)" — [gosec README](https://github.com/securego/gosec)
- Full current rule list — [gosec RULES.md](https://github.com/securego/gosec/blob/master/RULES.md):
  - **G101–G125:**
    - G101 hardcoded credentials
    - G102 bind to all interfaces
    - G103 unsafe
    - G104 unchecked errors
    - G106 `ssh.InsecureIgnoreHostKey`
    - G107 tainted URL in an HTTP request
    - G108 pprof endpoint exposed
    - G109 `Atoi` result converted to int32/int16
    - G110 decompression bomb
    - G111 `http.Dir('/')`
    - G112 ReadHeaderTimeout not set
    - G113 request smuggling
    - G114 serve functions with no timeouts
    - G115 integer-overflow conversion
    - G116 Trojan Source
    - G117 secret exposure via marshaling
    - G118 context propagation failure
    - G119 unsafe redirect policy propagating headers
    - G120 unbounded `ParseMultipartForm`
    - G121 CrossOriginProtection bypass patterns
    - G122 Walk/WalkDir TOCTOU
    - G123 TLS resumption bypassing VerifyPeerCertificate
    - G124 insecure cookies
    - G125 unescaped `url.JoinPath`
  - **G201–G204:** SQL built with a format string; SQL built by concatenation; unescaped HTML template data; command execution
  - **G301–G307:** directory permissions; file/chmod permissions; predictable temp files; tainted file path; zip traversal; WriteFile permissions; `os.Create` permissions
  - **G401–G408:** MD5/SHA1; bad TLS settings; RSA < 2048; insecure `rand`; DES/RC4; MD4/RIPEMD160; hardcoded IV/nonce; PublicKeyCallback misuse
  - **G501–G507:** import blocklist
  - **G601–G602:** range aliasing (Go ≤ 1.21); slice bounds
  - **G701–G710:** taint rules for SQL, command, path, SSRF, XSS, log, SMTP, SSTI, deserialization and open redirect
  - **Retired or reused IDs:** G105 is retired. G307's old meaning is retired. G113 now covers request smuggling.
- **Suppression** ([gosec README](https://github.com/securego/gosec)):
  - Format: `#nosec [RuleList] [-- Justification]` on the reported line, or `//gosec:disable`.
  - `-nosec=true` ignores annotations.
  - `-nosec-require-rules` and `-nosec-require-justification` reject bare annotations.
  - `-track-suppressions` records suppressions (SARIF and JSON output only).
  - `-exclude-generated` skips files carrying the standard "Code generated ... DO NOT EDIT." comment.
- **Loading** ([gosec README](https://github.com/securego/gosec)):
  - gosec "loads packages using Go modules", and dependencies are "resolved automatically during scanning".
  - Module version detection uses `go list`; `GOSECGOVERSION` can supply the version instead.
  - "gosec requires Go 1.25 or newer".
- **AI autofix:** gosec "will call an AI API to receive a suggestion for a security finding". Providers include Claude (default `claude-sonnet-4-6`), Gemini, OpenAI, Atlas Cloud and OpenAI-compatible endpoints. `ai-skip-ssl` disables certificate verification for that API — [gosec README](https://github.com/securego/gosec)
- **Precision:** see the G115 false-positive history in Q2 — [dev.to](https://dev.to/ccoveille/about-the-gosec-g115-drama-or-how-i-faced-back-integer-conversion-overflow-in-go-1302), [golangci-lint #4982](https://github.com/golangci/golangci-lint/issues/4982)

#### govulncheck (golang.org/x/vuln)
- **Modes** ([govulncheck docs](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)):
  - Source mode (`govulncheck ./...`) uses static analysis to narrow reports to vulnerable functions the code can reach, with call-stack summaries.
  - Binary mode (`-mode binary`) uses the symbol table and shows no call stacks.
  - `-mode extract` produces a smaller blob from a binary.
  - `-tags` and `-test` select build tags and test files.
  - Output can be streaming JSON, SARIF or OpenVEX.
- **Limitations** ([govulncheck docs](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)):
  - Function-pointer and interface calls are analyzed "conservatively, which may result in false positives".
  - Calls made through reflect "are not visible to static analysis".
  - "Use of the unsafe package may result in false negatives".
  - Binary mode "may also report false positives for code that is in the binary but unreachable".
  - "There is no support for silencing vulnerability findings".
  - Binaries built before Go 1.18 get standard-library results only.
- **Operation** ([govulncheck docs](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)): source analysis uses the go command on PATH. govulncheck contacts vuln.go.dev, or another database set with `-db`. The exit code is non-zero when vulnerabilities are found, except with `-json` or `-format sarif|openvex`, which always exit 0.
- The Go team recommends govulncheck in CI and in editors, along with fuzzing, `go test -race`, `go vet` and keeping Go up to date — [Go security best practices](https://go.dev/doc/security/best-practices)

#### CodeQL for Go
- There are 56 Go queries in the query-help index. Security-relevant ones — [CodeQL Go query help](https://codeql.github.com/codeql-query-help/go/):
  - **Archives:** zipslip, unsafe-unzip-symlink
  - **Injection:** command-injection, sql-injection, email-injection, log-injection, xml-xpath-injection
  - **Request and URL handling:** request-forgery, path-injection, unvalidated-url-redirection, bad-redirect-check, incomplete-url-scheme-check, incomplete-hostname-regexp, regex-missing-regexp-anchor, suspicious-character-in-regex
  - **XSS:** reflected-xss, html-template-escaping-bypass-xss
  - **TLS and SSH:** disabled-certificate-check, insecure-tls, insecure-hostkeycallback
  - **Crypto:** weak-cryptographic-algorithm, weak-sensitive-data-hashing, weak-crypto-key, insecure-randomness, constant-oauth2-state
  - **Auth tokens:** missing-jwt-signature-check
  - **Cookies:** cookie-httponly-not-set, cookie-secure-not-set
  - **Information exposure:** clear-text-logging, stack-trace-exposure
  - **Integers and allocation:** incorrect-integer-conversion, allocation-size-overflow, uncontrolled-allocation-size
  - **Error handling and bounds:** missing-error-check, unexpected-nil-value, index-out-of-bounds
  - **Other:** unsafe-quoting
- I found no CORS query and no hardcoded-credentials query in that list — [CodeQL Go query help](https://codeql.github.com/codeql-query-help/go/)
- **Build modes:** Go is not among the languages that support `build-mode: none` (C/C++, C#, Java, Rust). Go uses `autobuild` or manual build steps — [GitHub Docs: CodeQL for compiled languages](https://docs.github.com/en/code-security/code-scanning/creating-an-advanced-setup-for-code-scanning/codeql-code-scanning-for-compiled-languages)
- **Go autobuild** (snippet) — [GitHub Docs: build options for compiled languages](https://docs.github.com/en/code-security/reference/code-scanning/codeql/build-options-for-compiled-languages):
  - It "invokes make, ninja, ./build or ./build.sh, in that order, until one succeeds and a later go list ./... also succeeds"; otherwise it runs `go get` (or dep/glide).
  - Extraction is similar to `go build ./...`.
  - Vendor directories are excluded from analysis.

#### Semgrep (community rules)
- Rule folders under `go/`: aws-lambda/security, gorilla/security/audit, gorm/security/audit, grpc/security, jwt-go/security, lang, otto/security/audit, template/security — [semgrep-rules go/](https://github.com/semgrep/semgrep-rules/tree/develop/go)
- go/lang/security contains audit/, deserialization/ and injection/, plus bad_tmp, decompression_bomb, filepath-clean-misuse, reverseproxy-director, shared-url-struct-mutation and zip rules — [semgrep-rules go/lang/security](https://github.com/semgrep/semgrep-rules/tree/develop/go/lang/security)
- Trail of Bits published Semgrep rules for the `json:"-,"` and `omitempty` tag footguns. They note the `-` bug is "a hard bug to detect with unit tests" — [Trail of Bits](https://blog.trailofbits.com/2025/06/17/unexpected-security-footguns-in-gos-parsers/)

#### staticcheck and go vet
- staticcheck's categories are SA (correctness), S (simplifications), ST (style) and QF (quick fixes). It has no dedicated security category — [staticcheck checks](https://staticcheck.dev/docs/checks/)
- Security-adjacent staticcheck checks — [staticcheck checks](https://staticcheck.dev/docs/checks/):
  - **Format strings:** SA1006 (Printf with a dynamic format string)
  - **Context:** SA1012 (nil Context), SA1029 (unsuitable context key)
  - **Concurrency:** SA2000–SA2003
  - **Errors and nil:** SA4006, SA5000 (assignment to nil map), SA5001
  - **Recursion and tags:** SA5007 (infinite recursion), SA5008 (invalid struct tag)
  - **Dubious constructs:** SA9001 (defer in range loop), SA9002 (non-octal FileMode), SA9003 (empty branch)
  - **Networking:** SA1020 (invalid host:port), SA1021 (`bytes.Equal` on net.IP)
- New go vet analyzers ([Go 1.24](https://go.dev/doc/go1.24), [Go 1.25](https://go.dev/doc/go1.25), [Go 1.27](https://go.dev/doc/go1.27)):
  - Go 1.24: printf reports non-constant format strings; a `tests` analyzer
  - Go 1.25: `waitgroup` and `hostport`
  - Go 1.27: `go test` runs `stdversion` by default, and printf flags `%w` with a pointer to a type that implements error
- In Go 1.26, `go fix` hosts the "modernizers" and a `//go:fix inline` source-level inliner — [Go 1.26](https://go.dev/doc/go1.26)

#### golangci-lint
- golangci-lint bundles gosec, so gosec's rule changes ship through it. The G115 noise appeared when gosec v2.21.0 landed in golangci-lint 1.60.2 (snippet) — [dev.to](https://dev.to/ccoveille/about-the-gosec-g115-drama-or-how-i-faced-back-integer-conversion-overflow-in-go-1302)
- Custom linters come in two forms (snippet) — [golangci-lint module plugins](https://golangci-lint.run/docs/plugins/module-plugins/), [golangci-lint Go plugins](https://golangci-lint.run/docs/plugins/go-plugins/):
  - **Module plugins:** declared in `.custom-gcl.yml` and built into a custom binary with `golangci-lint custom`.
  - **Go `.so` plugins:** loaded at runtime; they require CGO_ENABLED and Linux, FreeBSD or macOS.

#### Capslock (google/capslock)
- "A capability analysis CLI for Go packages that informs users of which privileged operations a given package can access", by following transitive calls into privileged standard-library operations. It is intended for least privilege and supply-chain risk assessment — [Capslock](https://github.com/google/capslock)
- Caveats ([Capslock caveats](https://github.com/google/capslock/blob/main/docs/caveats.md)):
  - It is static analysis and treats every block in a function as reachable.
  - It is imprecise for interfaces.
  - reflect, unsafe, os/exec and plugin use are each reported as a capability.
  - `go:linkname` targets and assembly are reported as ARBITRARY_EXECUTION, and cgo as CGO.
  - It does not report data races.
  - It honors build constraints; `-buildtags`, `-goos` and `-goarch` change them.
  - It must read the same source as the go tool, so run it from the project directory.
  - It does not check logic: "some degree of trust in the authors is required".

#### go-geiger and go-safer
- go-geiger finds unsafe use in a project and its dependencies; it was used to study the top 500 Go projects. go-safer is a static analysis tool for "dangerous and common usage patterns" of unsafe — [arXiv 2010.11242 (TrustCom 2020)](https://arxiv.org/abs/2010.11242)

#### Can these tools run safely on untrusted PR code?
- **go list and cgo:**
  - To compute CompiledGoFiles, `go list -compiled` invokes the full cgo pipeline, including compilation and linking (snippet) — [golang/go #34229](https://github.com/golang/go/issues/34229)
  - gopls calls `go list` with `-compiled`, which also compiles C/C++ files to object files (snippet) — [golang/go #62362](https://github.com/golang/go/issues/62362)
- **cgo flags as code execution:**
  - "The go command may execute arbitrary code at build time when using cgo. This may occur when running 'go get' on a malicious module, or when running any other command which builds untrusted code" (CVE-2023-29404, via #cgo LDFLAGS) — [Averlon](https://research.averlon.ai/vulnerability-intelligence/cve/CVE-2023-29404)
  - The November 2026 fixes describe new vectors: malicious cgo packages running code via `--sysroot`, `-target`, `-isysroot` and `-x` flags (CVE-2026-97033), GCC spec files (97034), `-gen-*`/`-gnat*` flags (97035), Darwin `-l to_library` (97036), linker scripts (97037), crafted `.syso` files and linker inputs (97038, 97040), `#cgo pkg-config:` (97039), commas in `//go:cgo_*` directives (97041), DLL names in `cgo_import_dynamic` (97042), and escaped quotes in `//go:cgo_ldflag` (97043) — [golang-announce](https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM)
  - The CVE-2026-97033 advisory suggests `CGO_ENABLED=0` as a mitigation (snippet) — [Red Hat CVE-2026-97033](https://access.redhat.com/security/cve/cve-2026-97033)
- **Toolchain switching:**
  - The default `GOTOOLCHAIN=auto` means "When the go or toolchain line is newer than the bundled toolchain, the go command runs the newer toolchain instead", downloading it if needed. Downloads are verified against the checksum database, and fail if `GOSUMDB=off`. `GOTOOLCHAIN=local` "always runs the bundled Go toolchain" — [Go toolchains](https://go.dev/doc/toolchain)
  - CVE-2023-39320: in Go 1.21.0 the toolchain directive could "execute scripts and binaries relative to the root of the module" (snippet) — [GO-2023-2042](https://pkg.go.dev/vuln/GO-2023-2042)
- **VCS metadata:** the go command "may execute unexpected commands when operating in untrusted VCS repositories" (CVE-2025-4674, fixed in go1.24.5) † — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-4674), [Go release history](https://go.dev/doc/devel/release)
- **CodeQL Go autobuild** runs `make`, `ninja`, `./build` or `./build.sh` from the repository (snippet) — [GitHub Docs](https://docs.github.com/en/code-security/reference/code-scanning/codeql/build-options-for-compiled-languages)
- **golangci-lint `.so` plugins** are native shared objects loaded at runtime (snippet) — [golangci-lint Go plugins](https://golangci-lint.run/docs/plugins/go-plugins/)
- **Network access:** gosec resolves dependencies automatically during scanning — [gosec README](https://github.com/securego/gosec). govulncheck contacts vuln.go.dev — [govulncheck docs](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)

### Inferences
- **Safe-run recipe for untrusted PRs** (my synthesis):
  - **Isolation:** run in a disposable sandbox with no secrets and egress limited to a pinned module proxy, or none if modules are pre-vendored or the cache is pre-populated.
  - **Environment:** set `CGO_ENABLED=0`, so cgo files are excluded and no C compiler or linker runs, and `GOTOOLCHAIN=local`.
  - **Flags and inputs:** pass `GOFLAGS=-mod=readonly`, or `-mod=vendor` after verification. Never run `go generate`, `go test`, `make` or CodeQL autobuild on PR code.
  - **Configuration:** use your own trusted tool configs instead of the repository's `.golangci.yml`, which could point at `.so` plugins or disable linters, and ignore `.custom-gcl.yml`.
  - **Analyzing the binary:** for govulncheck, prefer binary mode on artifacts built by trusted CI, or source mode inside the same sandbox.
- **What the recipe removes:** most type-aware Go analyzers (gosec, staticcheck, govulncheck, Capslock, golangci-lint) load code through golang.org/x/tools/go/packages, which shells out to `go list` (often with `-compiled`). This is my inference from the go list/go/packages issues and from how these tools resolve modules; I did not see it stated on each tool's page. Their exposure is therefore the go command's: module downloads, toolchain switching, and cgo execution when cgo is enabled. The recipe removes the cgo path and the toolchain-download path.
- **Semgrep:** syntactic, single-file matching without a Go build should not execute repository code. I found no Semgrep page saying so this session.
- **How a malicious PR can evade the tools:**
  - **Suppressions and generated code:** adding `#nosec` or `//gosec:disable` annotations, or a "Code generated ... DO NOT EDIT." header (when `-exclude-generated` is on). Run with `-nosec=true` or `-track-suppressions` and diff suppressions.
  - **go.mod directives:** a go.mod `ignore` directive that hides directories from `./...`.
  - **Build tags and GOOS:** code behind non-default build tags or GOOS values that analyzers do not load (govulncheck and Capslock analyze only the configured tags and platform).
  - **Vendored code:** changes under `vendor/`, which CodeQL excludes.
  - **Indirect calls:** reflection or `go:linkname`, which govulncheck cannot see and which Capslock reports only as a generic capability.
- **What each tool covers:**
  - **gosec / CodeQL / Semgrep:** injection, crypto misuse, TLS, cookies, HTTP hardening, archives and integer conversion.
  - **govulncheck:** known CVEs in dependencies and the standard library.
  - **Capslock:** new privileged capabilities in dependency or diff changes (diff mode was not confirmed this session).
  - **go vet / staticcheck / race tests:** correctness bugs that become DoS.
  - **The LLM reviewer:** authorization logic, middleware coverage, canonicalization, fail-open error paths, business-logic races and parser differentials. These dominate real advisories but have weak deterministic coverage.

### Gaps
- I could not open the official golangci-lint Go-plugin page to confirm the exact YAML key and whether settings in the repository's `.golangci.yml` alone can trigger loading a `.so` file.
- I did not confirm the following details this session (they are commonly cited but uncited here):
  - govulncheck's `-scan module|package|symbol` levels
  - that govulncheck, staticcheck, Capslock and gosec all load code through go/packages
  - a Capslock comparison or diff mode
  - Semgrep's "no build" property
- I did not verify current golangci-lint defaults for G115 or which linters are enabled by default in golangci-lint v2.
- I found no published, rule-by-rule false-positive rates for gosec. Precision data exists only anecdotally (the G115 history).

## Q4. Are there published evaluations of LLMs (or SAST tools) at finding vulnerabilities specifically in Go code?

### Takeaway
Go-specific evidence is thin. The main detection study (fine-tuned code models on CVEFixes-derived Go functions) found high accuracy but low F1 (37–55%) and low precision, and its authors suggest Go vulnerability patterns are harder to learn. Go appears in several multi-language benchmarks for patching or detection, but I found no Go-only LLM code-review benchmark. I also found no head-to-head Go evaluation of gosec, CodeQL and Semgrep; the available SAST comparisons are Java-centric.

### Cited Findings
- "Vulnerability Detection in Popular Programming Languages with Language Models" (CVEFixes-derived) — [arXiv 2412.15905](https://arxiv.org/html/2412.15905):
  - Go subset: 1,880 vulnerable and 4,403 non-vulnerable samples (6,283 total).
  - Models fine-tuned and tested: CodeT5, CodeBERT, UnixCoder and DeepSeek-Coder.
  - Go results:

    | Model | Accuracy | F1 | Precision | Recall | FPR |
    |---|---|---|---|---|---|
    | CodeT5 | 89.19 | 37.25 | 29.23 | 51.35 | 8.29 |
    | CodeBERT | 86.66 | 43.17 | 29.41 | 81.08 | 12.97 |
    | UnixCoder | 92.57 | 55.10 | 44.26 | 72.97 | 6.12 |
    | DeepSeek-Coder | 85.30 | 41.61 | 27.68 | 83.78 | 14.59 |

  - The authors: "vulnerability patterns in Go might be more complex or harder to learn with the current model architectures". They "could not find alternative Go datasets for validation".
- PatchEval covers Go, JavaScript and Python, with 1,000 vulnerabilities from CVEs reported 2015–2025 across 65 CWEs. It evaluates patching, not detection (snippet) — [arXiv 2511.11019](https://arxiv.org/html/2511.11019)
- An execution-calibrated evaluation of LLM vulnerability patching in JavaScript, Python, Go and Java finds that similarity metrics and LLM judges do not reliably measure whether a patch preserves functionality (snippet) — [MDPI Journal of Cybersecurity and Privacy 6(5):153](https://www.mdpi.com/2624-800X/6/5/153)
- Vidoc Security Lab's benchmark includes Go among real-world, manually reviewed snippets in ten vulnerability types, comparing static analysis tools with LLM approaches. I did not see Go-specific numbers (snippet) — [Vidoc](https://blog.vidocsecurity.com/blog/detecting-complex-vulnerabilities-in-real-world-code-llm-benchmark-for-enhanced-software-security)
- A community suite has a 12-test Go section; it is small and not peer-reviewed (snippet) — [rapticore/llm-security-benchmark](https://github.com/rapticore/llm-security-benchmark)
- A 2025 graph-neural-network Go vulnerability detector, which is not an LLM, reports that about 98.25% of Go vulnerabilities in its dataset are not concurrency-related (snippet) — [MDPI Applied Sciences 15(12):6524](https://www.mdpi.com/2076-3417/15/12/6524)
- Non-Go context for comparing SAST tools: on the Java OWASP Benchmark, one study reports a CodeQL false-positive rate of 68.2% against Semgrep's 74.8%. That figure came via a secondary page (snippet) — [arXiv 2601.22952 "Sifting the Noise"](https://arxiv.org/pdf/2601.22952). Another study finds Semgrep's default rules miss findings, and reports a CodeQL detection rate of 15.3% on its CVE set; it is not Go-specific (snippet) — [ACM 10.1145/3661167.3661262](https://dl.acm.org/doi/pdf/10.1145/3661167.3661262)
- gosec now has an LLM-backed autofix mode that calls Claude, Gemini, OpenAI and other APIs for fix suggestions on findings — [gosec README](https://github.com/securego/gosec)
- Trail of Bits found its Go parser-footgun bugs in real projects (Flipt, langchaingo, Gitea, Kustomize, btcd, evcc) and shipped Semgrep rules, because the `-` tag bug is "a hard bug to detect with unit tests" — [Trail of Bits](https://blog.trailofbits.com/2025/06/17/unexpected-security-footguns-in-gos-parsers/)

### Inferences
- **Calibrate for low precision:** the low precision of the fine-tuned models on Go (28–44%) means an LLM reviewer should require concrete evidence before reporting. That evidence is a reachable source-to-sink path, or a named Go API semantic from the pitfall list. False-positive control matters more than recall for PR comments. This extrapolates from small fine-tuned models to frontier LLMs and has not been validated.
- **Divide the work with deterministic tools:** real Go advisories are dominated by authorization and logic bugs and by DoS, while the deterministic tools cover injection, crypto and configuration patterns well. The most useful split is for the LLM to focus on authorization and middleware coverage, canonicalization, fail-open error paths, parser differentials and state races, and to treat gosec, CodeQL and govulncheck output as inputs to triage, not ground truth.
- **Build Go ground truth from the Go vulnerability database:** fix commits linked from GO-/GHSA reports would make a Go-specific evaluation set for any PR-review system, since no public Go-only LLM review benchmark exists.

### Gaps
- I found no peer-reviewed evaluation of frontier LLMs (2025–2026) doing security review of Go pull requests or Go diffs specifically.
- Two late-2026 papers turned up but I could not read their content, so I don't know whether they include Go: "Can Agentic Code Review Catch Vulnerabilities Before They Are Merged?" ([arXiv 2610.33509](https://arxiv.org/pdf/2610.33509)) and "Evaluating LLM Security Review Agents with Operationally Sourced Ground Truth" ([arXiv 2611.31606](https://arxiv.org/pdf/2611.31606)).
- I found no Go-specific comparison of gosec, CodeQL and Semgrep (precision and recall on real Go CVEs), and no measured false-positive rates for gosec's newer G7xx taint rules or G113–G125.
