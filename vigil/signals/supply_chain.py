"""Supply-chain, CI/CD and malicious-intent heuristics, plus Go capability diffs."""

from __future__ import annotations

import ipaddress
import posixpath
import re

from . import Signal
from .content_rules import shannon_entropy

R = re.compile

# ---------------------------------------------------------------------------
# Network indicators, credential access, encoded payloads, triggers
# ---------------------------------------------------------------------------

_EXFIL_HOSTS = R(
    r"(?i)\b(pastebin\.com|paste\.ee|hastebin|ghostbin|termbin\.com|0x0\.st|transfer\.sh|file\.io|anonfiles|"
    r"ngrok(-free)?\.(io|app|dev)|ngrok\.io|trycloudflare\.com|serveo\.net|localtunnel\.me|loca\.lt|"
    r"webhook\.site|requestbin|pipedream\.net|beeceptor|hookbin|interact\.sh|oast\.(pro|live|site|online|fun|me)|"
    r"burpcollaborator\.net|oastify\.com|canarytokens|dnslog\.cn|ceye\.io|"
    r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services|"
    r"\.onion\b|\.ru/|\.top/|\.xyz/|raw\.githubusercontent\.com|gist\.githubusercontent\.com|bit\.ly|tinyurl\.com)"
)
_IPV4 = R(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_CRED_PATHS = R(
    r"(?i)(\.ssh/|id_rsa|id_ed25519|id_ecdsa|authorized_keys|\.aws/credentials|\.aws/config|\.kube/config|"
    r"\.docker/config\.json|\.npmrc|\.pypirc|\.git-credentials|\.netrc|\.gnupg|/etc/shadow|/etc/sudoers|"
    r"login data|cookies\.sqlite|\bkeychain\b|wallet\.dat|\.config/gcloud|application_default_credentials|"
    r"\.azure/|169\.254\.169\.254|metadata\.google\.internal|/var/run/secrets/kubernetes\.io|"
    r"\.vault-token|\.terraformrc|\.bash_history|\.zsh_history)"
)
_ENV_DUMP = R(r"\bos\.Environ\(\)|\bdict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|JSON\.stringify\(\s*process\.env\s*\)|"
              r"Object\.(keys|entries)\(\s*process\.env\s*\)|System\.getenv\(\)\s*[;.)]|ENV\.to_h|getenv\(\)\s*;")
_DECODE = R(r"base64\.(Std|URL|RawStd|RawURL)Encoding\.DecodeString|hex\.DecodeString|\bb64decode\(|\bbase64\.b64decode|"
            r"\batob\(|Buffer\.from\([^)]*['\"](base64|hex)['\"]|Convert\.FromBase64String|Base64\.(getDecoder|decode)|"
            r"\bzlib\.decompress|\bgzip\.NewReader|\bcodecs\.decode\([^)]*rot")
_EXEC_LIKE = R(r"exec\.Command|syscall\.Exec|\beval\(|\bexec\(|new\s+Function\(|child_process|subprocess|os\.system|"
               r"Runtime\.getRuntime|Process\.Start|plugin\.Open|\bmmap\b|VirtualAlloc|os\.WriteFile\([^)]*0o?7|"
               r"os\.Chmod\([^)]*0o?7|\bchmod\b")
_NET_LIKE = R(r"\bhttp\.(Get|Post|NewRequest|DefaultClient)|net\.Dial|\brequests\.|urllib|\bfetch\(|axios|https?\.request|"
              r"\bsocket\b|WebClient|HttpClient|curl|wget")
_LONG_B64 = R(r"[A-Za-z0-9+/]{120,}={0,2}")
_LONG_HEX = R(r"(?:[0-9a-fA-F]{2}){80,}")
_BYTE_ARRAY = R(r"(?:0x[0-9a-fA-F]{2}\s*,\s*){48,}")
_FUTURE_DATE = R(r"\btime\.Date\(\s*20[2-9]\d\s*,|new\s+Date\(\s*['\"]?20[2-9]\d|datetime\(\s*20[2-9]\d\s*,|LocalDate\.of\(\s*20[2-9]\d")
_TIME_COMPARE = R(r"\.After\(|\.Before\(|time\.Now\(\)|Date\.now\(\)|datetime\.now\(\)|time\.time\(\)")
_CI_GATING = R(r"(?i)getenv\(\s*[\"'](CI|GITHUB_ACTIONS|GITLAB_CI|JENKINS_URL|BUILDKITE|CIRCLECI|TRAVIS|TF_BUILD|RUNNER_OS)[\"']|"
               r"process\.env\.(CI|GITHUB_ACTIONS|GITLAB_CI)\b|os\.environ(\.get)?\(?\[?\s*[\"'](CI|GITHUB_ACTIONS)[\"']")
_HOST_GATING = R(r"os\.Hostname\(\)|runtime\.GOOS\s*==|socket\.gethostname\(\)|os\.hostname\(\)|platform\.(system|node)\(\)|"
                 r"user\.Current\(\)|os\.Getuid\(\)\s*==")


def _public_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return False
    if any(ip in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "100.64.0.0/10")):
        return False
    return True


def scan_malicious_heuristics(path: str, role: str, lang: str, added: list[tuple[int, str]]) -> list[Signal]:
    if role in ("docs", "lockfile", "binary", "vendored"):
        return []
    out: list[Signal] = []
    testy = role == "test"
    joined = "\n".join(t for _, t in added)
    has_decode = bool(_DECODE.search(joined))
    has_exec = bool(_EXEC_LIKE.search(joined))
    has_net = bool(_NET_LIKE.search(joined))
    for lineno, text in added:
        t = text.strip()
        if not t:
            continue
        m = _EXFIL_HOSTS.search(t)
        if m and not testy:
            out.append(Signal("ioc.exfil_endpoint", "candidate", "data_exfiltration", "high", path, lineno,
                              f"Hardcoded reference to {m.group(0)!r}, a host commonly used for exfiltration, tunnelling or payload hosting.",
                              snippet=t[:200], cwe="CWE-506", confidence="medium"))
        for ipm in _IPV4.finditer(t):
            if _public_ip(ipm.group(1)) and not re.search(r"(?i)version|v\d|\bdns\b|nameserver|8\.8\.8\.8|1\.1\.1\.1|9\.9\.9\.9", t) and not testy:
                out.append(Signal("ioc.hardcoded_public_ip", "hint", "data_exfiltration", "low", path, lineno,
                                  f"Hardcoded public IP {ipm.group(1)}: who operates it and why is it contacted?",
                                  snippet=t[:200]))
                break
        if _CRED_PATHS.search(t) and not testy:
            out.append(Signal("ioc.credential_access", "candidate", "data_exfiltration", "high", path, lineno,
                              "New code touches credential stores, cloud metadata or secret files.",
                              snippet=t[:200], cwe="CWE-522", confidence="medium"))
        if _ENV_DUMP.search(t) and not testy:
            out.append(Signal("ioc.env_dump", "candidate" if has_net else "hint", "data_exfiltration",
                              "high" if has_net else "low", path, lineno,
                              "Collects the whole process environment (all secrets/tokens)" + (" in a change that also makes network calls." if has_net else "."),
                              snippet=t[:200], cwe="CWE-526", confidence="medium" if has_net else "low"))
        if (_LONG_B64.search(t) or _LONG_HEX.search(t) or _BYTE_ARRAY.search(t)) and role not in ("test",):
            blob = (_LONG_B64.search(t) or _LONG_HEX.search(t) or _BYTE_ARRAY.search(t)).group(0)
            if shannon_entropy(blob) > 3.5 or _BYTE_ARRAY.search(t):
                kind = "candidate" if (has_decode and (has_exec or has_net)) else "hint"
                out.append(Signal("obfuscation.encoded_blob", kind, "obfuscation", "high" if kind == "candidate" else "low",
                                  path, lineno,
                                  f"High-entropy encoded blob ({len(blob)} chars)" + (
                                      " in a change that also decodes data and executes/fetches: classic staged-payload pattern." if kind == "candidate" else
                                      "; check what decodes and uses it."),
                                  snippet=t[:120] + "...", cwe="CWE-506", confidence="medium" if kind == "candidate" else "low"))
        if _FUTURE_DATE.search(t) and not testy:
            ctx = joined[max(0, joined.find(t) - 400): joined.find(t) + 400]
            if _TIME_COMPARE.search(ctx):
                out.append(Signal("trigger.time_bomb", "hint", "backdoor", "low", path, lineno,
                                  "Behaviour gated on a hardcoded future date: check for a time-triggered payload.",
                                  snippet=t[:200]))
        if _CI_GATING.search(t) and role not in ("ci", "build", "test"):
            out.append(Signal("trigger.ci_gating", "hint", "backdoor", "low", path, lineno,
                              "Application code branches on CI environment variables (malware often hides from or targets CI).",
                              snippet=t[:200]))
        if _HOST_GATING.search(t) and has_exec and not testy:
            out.append(Signal("trigger.host_gating", "hint", "backdoor", "low", path, lineno,
                              "Behaviour gated on host/OS/user identity in a change that also executes code.",
                              snippet=t[:200]))
    return out


# ---------------------------------------------------------------------------
# Go specifics: init(), go:generate, cgo, linkname, build constraints
# ---------------------------------------------------------------------------

_GO_INIT = R(r"^func\s+init\s*\(\s*\)\s*\{")
_GO_GENERATE = R(r"^\s*//go:generate\s+(.*)$")
_GO_CGO_FLAGS = R(r"^\s*//\s*#cgo\s+(\S+\s+)?(CFLAGS|CPPFLAGS|CXXFLAGS|LDFLAGS|FFLAGS|pkg-config)\s*:\s*(.*)$")
_GO_BUILD = R(r"^\s*//go:build\s+(.*)$|^\s*//\s*\+build\s+(.*)$")
_GO_DANGER_IN_INIT = R(r"exec\.Command|syscall\.|http\.|net\.Dial|os\.Getenv|os\.Environ|os\.(WriteFile|Create|OpenFile|Remove)|"
                       r"ioutil\.WriteFile|go\s+func|plugin\.Open|unsafe\.")


def scan_go_specific(path: str, role: str, content: str | None, added: list[tuple[int, str]]) -> list[Signal]:
    out: list[Signal] = []
    added_nos = {n for n, _ in added}
    lines = content.split("\n") if content else []
    for lineno, text in added:
        mg = _GO_GENERATE.match(text)
        if mg:
            cmd = mg.group(1)
            risky = re.search(r"(?i)curl|wget|https?://|\bsh\b|bash|powershell|go\s+run\s+\S+@|base64|\|\s*\w", cmd)
            out.append(Signal("go.generate_directive", "candidate" if risky else "hint", "supply_chain",
                              "high" if risky else "low", path, lineno,
                              "New //go:generate directive: runs this command on any machine that executes `go generate`" +
                              (" and it fetches or shells out." if risky else "."),
                              snippet=text.strip()[:200], cwe="CWE-829", confidence="medium" if risky else "low"))
        mc = _GO_CGO_FLAGS.match(text)
        if mc:
            flags = mc.group(3)
            risky = re.search(r"-fplugin|-Wl,|--wrap|@|\$\{|-B\s|-specs|-include\s", flags)
            out.append(Signal("go.cgo_flags", "candidate" if risky else "hint", "supply_chain", "medium" if risky else "low",
                              path, lineno, "cgo compiler/linker flags changed (build-time code execution vector)",
                              snippet=text.strip()[:200], cwe="CWE-829", confidence="low"))
        mb = _GO_BUILD.match(text)
        if mb and role not in ("test",):
            expr = (mb.group(1) or mb.group(2) or "").strip()
            if re.search(r"\bignore\b|!\s*(linux|darwin|windows|amd64|arm64)|\b(js|wasip1|plan9|aix|illumos|solaris|netbsd|openbsd|dragonfly)\b", expr) or \
                    re.search(r"\b[a-z0-9_]{6,}\b", expr) and not re.search(r"\b(linux|darwin|windows|freebsd|amd64|arm64|386|arm|cgo|go1\.\d+|integration|e2e|tools|purego|appengine|race|unit)\b", expr):
                out.append(Signal("go.unusual_build_constraint", "hint", "obfuscation", "low", path, lineno,
                                  f"Unusual build constraint `{expr}`: code compiled only under special conditions is easy to miss in review.",
                                  snippet=text.strip()[:200]))
    # init() bodies that were added
    if lines:
        i = 0
        while i < len(lines):
            if _GO_INIT.match(lines[i]):
                start = i + 1
                j = i + 1
                while j < len(lines) and not lines[j].startswith("}"):
                    j += 1
                body_nos = set(range(start, j + 2))
                if body_nos & added_nos:
                    body = "\n".join(lines[i:j + 1])
                    danger = _GO_DANGER_IN_INIT.findall(body)
                    if danger:
                        out.append(Signal("go.init_side_effects", "candidate", "malicious_code", "medium", path, start,
                                          "init() runs at program start (and in every binary/test importing the package) and here it "
                                          f"performs {', '.join(sorted(set(danger)))[:120]}.",
                                          snippet=lines[i].strip()[:200], cwe="CWE-506", confidence="low"))
                i = j + 1
            else:
                i += 1
    return out


# Import -> capability (Capslock-style categories, approximated at import level)
GO_CAPABILITIES = {
    "network": R(r"^(net|net/http|net/http/httputil|net/rpc|net/smtp|net/mail|crypto/tls|golang\.org/x/net/.*|google\.golang\.org/grpc.*|github\.com/gorilla/websocket|nhooyr\.io/websocket|github\.com/miekg/dns)$"),
    "exec": R(r"^(os/exec|syscall|golang\.org/x/sys/.*|plugin)$"),
    "unsafe": R(r"^(unsafe|C|reflect|runtime/cgo|github\.com/ebitengine/purego)$"),
    "files": R(r"^(os|io/ioutil|path/filepath|archive/.*|compress/.*|embed)$"),
    "env": R(r"^(os|os/user)$"),
    "crypto": R(r"^(crypto/.*|golang\.org/x/crypto/.*)$"),
    "encoding_obfuscation": R(r"^(encoding/base64|encoding/hex|compress/(gzip|zlib|flate)|encoding/base32)$"),
}
_GO_IMPORT_BLOCK = R(r"^import\s*\(\s*$")
_GO_IMPORT_LINE = R(r"^\s*(?:[\w.]+\s+)?\"([^\"]+)\"")
_GO_IMPORT_SINGLE = R(r"^import\s+(?:[\w.]+\s+)?\"([^\"]+)\"")


def go_imports(content: str | None) -> set[str]:
    if not content:
        return set()
    out: set[str] = set()
    in_block = False
    for line in content.split("\n")[:400]:
        if in_block:
            if line.strip().startswith(")"):
                in_block = False
                continue
            m = _GO_IMPORT_LINE.match(line)
            if m:
                out.add(m.group(1))
        elif _GO_IMPORT_BLOCK.match(line):
            in_block = True
        else:
            m = _GO_IMPORT_SINGLE.match(line)
            if m:
                out.add(m.group(1))
    return out


def capabilities_of(imports: set[str]) -> dict[str, set[str]]:
    caps: dict[str, set[str]] = {}
    for imp in imports:
        for cap, rx in GO_CAPABILITIES.items():
            if rx.match(imp):
                caps.setdefault(cap, set()).add(imp)
    return caps


def go_capability_diff(pkg_dir: str, base_files: dict[str, str], head_files: dict[str, str]) -> list[Signal]:
    """Capabilities a Go package gains in this PR (non-test files only)."""
    base_caps = capabilities_of(set().union(*[go_imports(c) for p, c in base_files.items() if not p.endswith("_test.go")] or [set()]))
    head_caps = capabilities_of(set().union(*[go_imports(c) for p, c in head_files.items() if not p.endswith("_test.go")] or [set()]))
    gained = {cap: imps - base_caps.get(cap, set()) for cap, imps in head_caps.items() if cap not in base_caps}
    out: list[Signal] = []
    if not gained or not base_files:
        return out
    risky = {"network", "exec", "unsafe"} & gained.keys()
    name = posixpath.basename(pkg_dir) or pkg_dir
    summary = "; ".join(f"{cap}: {', '.join(sorted(imps))}" for cap, imps in sorted(gained.items()))
    first_file = next(iter(sorted(p for p in head_files if not p.endswith("_test.go"))), pkg_dir)
    out.append(Signal("go.capability_gain", "hint", "supply_chain", "medium" if risky else "info", first_file, 1,
                      f"Package `{name}` gains new capabilities in this PR ({summary}). A package suddenly acquiring "
                      "network/exec/unsafe access it never needed is a strong backdoor signal; check the PR has a reason.",
                      extra={"package": pkg_dir, "gained": {k: sorted(v) for k, v in gained.items()}}))
    return out


# ---------------------------------------------------------------------------
# Dependency manifests
# ---------------------------------------------------------------------------

POPULAR_GO = [
    "github.com/boltdb/bolt", "go.etcd.io/bbolt", "github.com/sirupsen/logrus", "github.com/stretchr/testify",
    "github.com/spf13/cobra", "github.com/spf13/viper", "github.com/gin-gonic/gin", "golang.org/x/crypto",
    "golang.org/x/net", "golang.org/x/sys", "golang.org/x/oauth2", "github.com/golang-jwt/jwt", "github.com/gorilla/mux",
    "github.com/gorilla/websocket", "github.com/go-chi/chi", "github.com/google/uuid", "github.com/pkg/errors",
    "gopkg.in/yaml.v3", "gopkg.in/yaml.v2", "github.com/lib/pq", "github.com/jackc/pgx", "github.com/redis/go-redis",
    "github.com/go-redis/redis", "go.uber.org/zap", "github.com/aws/aws-sdk-go", "github.com/aws/aws-sdk-go-v2",
    "google.golang.org/grpc", "google.golang.org/protobuf", "github.com/golang/protobuf",
    "github.com/prometheus/client_golang", "k8s.io/client-go", "k8s.io/apimachinery", "github.com/hashicorp/vault",
    "github.com/mattn/go-sqlite3", "gorm.io/gorm", "github.com/labstack/echo", "github.com/gofiber/fiber",
    "github.com/urfave/cli", "github.com/rs/zerolog", "github.com/joho/godotenv", "github.com/go-sql-driver/mysql",
    "github.com/jmoiron/sqlx", "github.com/google/go-cmp", "github.com/davecgh/go-spew", "github.com/mitchellh/mapstructure",
    "github.com/hashicorp/go-retryablehttp", "github.com/coreos/go-oidc", "github.com/fsnotify/fsnotify",
    "github.com/docker/docker", "github.com/containerd/containerd", "github.com/opencontainers/runc",
    "github.com/cenkalti/backoff", "github.com/shopspring/decimal", "github.com/valyala/fasthttp", "github.com/json-iterator/go",
    "github.com/tidwall/gjson", "github.com/BurntSushi/toml", "github.com/pelletier/go-toml", "github.com/go-playground/validator",
    "github.com/olekukonko/tablewriter", "github.com/fatih/color", "github.com/mattn/go-isatty", "github.com/cespare/xxhash",
]
POPULAR_NPM = ["react", "express", "lodash", "axios", "chalk", "commander", "debug", "moment", "request", "typescript",
               "webpack", "eslint", "jest", "mocha", "uuid", "dotenv", "cors", "body-parser", "jsonwebtoken", "bcrypt",
               "mongoose", "sequelize", "colors", "yargs", "inquirer", "node-fetch", "ws", "socket.io", "next", "vue"]
POPULAR_PY = ["requests", "urllib3", "numpy", "pandas", "django", "flask", "fastapi", "pyyaml", "cryptography", "boto3",
              "setuptools", "pip", "pytest", "jinja2", "sqlalchemy", "pydantic", "httpx", "aiohttp", "beautifulsoup4",
              "python-dateutil", "colorama", "openai", "anthropic", "torch", "tensorflow", "scikit-learn", "pillow"]


def _lev(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _typosquat_of(name: str, popular: list[str]) -> str | None:
    low = name.lower().rstrip("/")
    base = re.sub(r"/v\d+$", "", low)
    for p in popular:
        pl = p.lower()
        if base == pl or base.startswith(pl + "/"):
            return None
    for p in popular:
        pl = p.lower()
        d = _lev(base, pl)
        if 0 < d <= 2 and len(pl) > 5:
            return p
        # same repo name, different owner (e.g. github.com/boltdb-go/bolt vs github.com/boltdb/bolt)
        bp, pp = base.split("/"), pl.split("/")
        if len(bp) >= 3 and len(pp) >= 3 and bp[0] == pp[0] and bp[-1] == pp[-1] and bp[1] != pp[1] and _lev(bp[1], pp[1]) <= 3:
            return p
    return None


_GOMOD_REQ = R(r"^\s*(?:require\s+)?([a-zA-Z0-9][\w.\-]*\.[a-z]{2,}(?:/[\w.\-~]+)*)\s+(v[\w.\-+]+)")
_GOMOD_REPLACE = R(r"^\s*(?:replace\s+)?([\w.\-/]+)(?:\s+v[\w.\-+]+)?\s+=>\s+(\S+)(?:\s+(v[\w.\-+]+))?")


def scan_gomod(path: str, added: list[tuple[int, str]], removed: list[tuple[int, str]]) -> list[Signal]:
    out: list[Signal] = []
    removed_mods = {}
    for _, t in removed:
        m = _GOMOD_REQ.match(t)
        if m:
            removed_mods[m.group(1)] = m.group(2)
    for lineno, text in added:
        t = text.split("//")[0].rstrip()
        if not t.strip():
            continue
        rep = _GOMOD_REPLACE.match(t)
        if "=>" in t and rep:
            src, dst = rep.group(1), rep.group(2)
            local = dst.startswith((".", "/"))
            same_owner = dst.split("/")[:2] == src.split("/")[:2]
            out.append(Signal("deps.go_replace", "candidate", "supply_chain", "high" if not same_owner else "medium", path, lineno,
                              f"replace directive redirects {src} to {'local path ' if local else ''}{dst}: the build now uses "
                              "different code than the module name suggests (fork/hijack/typosquat risk).",
                              snippet=text.strip(), cwe="CWE-1357", confidence="medium"))
            continue
        if t.strip().startswith("toolchain ") or t.strip().startswith("go "):
            out.append(Signal("deps.go_toolchain", "hint", "supply_chain", "info", path, lineno,
                              "Go language/toolchain version changed.", snippet=text.strip()))
            continue
        m = _GOMOD_REQ.match(t)
        if m:
            mod, ver = m.group(1), m.group(2)
            sq = _typosquat_of(mod, POPULAR_GO)
            if sq:
                out.append(Signal("deps.typosquat", "candidate", "supply_chain", "high", path, lineno,
                                  f"Dependency {mod} looks like a typosquat of the popular module {sq}.",
                                  snippet=text.strip(), cwe="CWE-1357", confidence="medium"))
            elif mod in removed_mods:
                old = removed_mods[mod]
                out.append(Signal("deps.version_change", "hint", "supply_chain", "info", path, lineno,
                                  f"{mod} {old} -> {ver}" + (" (downgrade?)" if ver < old else ""), snippet=text.strip()))
            else:
                out.append(Signal("deps.new_dependency", "hint", "supply_chain", "info", path, lineno,
                                  f"New dependency {mod} {ver}: who maintains it, and is it needed?", snippet=text.strip()))
    return out


def scan_package_json(path: str, added: list[tuple[int, str]]) -> list[Signal]:
    out: list[Signal] = []
    for lineno, text in added:
        m = re.search(r"\"(preinstall|install|postinstall|prepare|prepublish|prepack|postpack|preuninstall)\"\s*:\s*\"([^\"]*)\"", text)
        if m:
            out.append(Signal("deps.npm_lifecycle_script", "candidate", "supply_chain", "high", path, lineno,
                              f"npm `{m.group(1)}` script runs automatically on install: `{m.group(2)[:120]}`",
                              snippet=text.strip()[:200], cwe="CWE-829", confidence="medium"))
            continue
        m = re.search(r"\"(@?[\w.\-/]+)\"\s*:\s*\"(git\+|https?:|github:|file:|link:)([^\"]*)\"", text)
        if m:
            out.append(Signal("deps.npm_url_dependency", "hint", "supply_chain", "low", path, lineno,
                              f"Dependency {m.group(1)} resolved from a URL/path instead of the registry.", snippet=text.strip()[:200]))
            continue
        m = re.search(r"^\s*\"(@?[\w.\-/]+)\"\s*:\s*\"[~^]?\d", text)
        if m:
            sq = _typosquat_of(m.group(1), POPULAR_NPM)
            if sq:
                out.append(Signal("deps.typosquat", "candidate", "supply_chain", "high", path, lineno,
                                  f"Dependency {m.group(1)} looks like a typosquat of {sq}.", snippet=text.strip()[:200],
                                  cwe="CWE-1357", confidence="medium"))
    return out


def scan_python_deps(path: str, added: list[tuple[int, str]]) -> list[Signal]:
    out: list[Signal] = []
    for lineno, text in added:
        t = text.strip()
        if re.match(r"(?i)^--(extra-)?index-url\b|^--trusted-host\b|^-i\s", t):
            out.append(Signal("deps.python_index", "candidate", "supply_chain", "high", path, lineno,
                              "Package index changed/added (dependency-confusion / malicious mirror risk).", snippet=t[:200],
                              cwe="CWE-427", confidence="medium"))
        elif re.search(r"git\+|https?://|file:", t):
            out.append(Signal("deps.python_url_dependency", "hint", "supply_chain", "low", path, lineno,
                              "Dependency installed from a URL/VCS instead of the index.", snippet=t[:200]))
        else:
            m = re.match(r"^([A-Za-z0-9_.\-]+)", t)
            if m and not t.startswith("#"):
                sq = _typosquat_of(m.group(1), POPULAR_PY)
                if sq:
                    out.append(Signal("deps.typosquat", "candidate", "supply_chain", "high", path, lineno,
                                      f"Dependency {m.group(1)} looks like a typosquat of {sq}.", snippet=t[:200],
                                      cwe="CWE-1357", confidence="medium"))
    return out


_SETUP_EXEC = R(r"\bcmdclass\b|os\.system|subprocess|urllib|requests\.|exec\(|eval\(|base64|socket")


def scan_build_scripts(path: str, lang: str, added: list[tuple[int, str]]) -> list[Signal]:
    out: list[Signal] = []
    base = posixpath.basename(path).lower()
    for lineno, text in added:
        t = text.strip()
        if re.search(r"(curl|wget|iwr|Invoke-WebRequest)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b|base64\s+(-d|--decode)[^|]*\|\s*(ba)?sh", t):
            out.append(Signal("build.remote_exec", "candidate", "supply_chain", "high", path, lineno,
                              "Build/CI step downloads and executes remote code.", snippet=t[:200], cwe="CWE-494", confidence="medium"))
        elif base == "setup.py" and _SETUP_EXEC.search(t):
            out.append(Signal("build.setup_py_exec", "candidate", "supply_chain", "medium", path, lineno,
                              "setup.py runs code at install time.", snippet=t[:200], cwe="CWE-829", confidence="low"))
        elif base == "build.rs" and re.search(r"Command::new|reqwest|std::net|TcpStream|include_bytes", t):
            out.append(Signal("build.rust_build_script", "candidate", "supply_chain", "medium", path, lineno,
                              "Cargo build script (runs at compile time) executes processes or uses the network.",
                              snippet=t[:200], cwe="CWE-829", confidence="low"))
        elif re.search(r"(?i)\b(curl|wget)\b.*https?://", t) and lang in ("make", "shell", "dockerfile"):
            out.append(Signal("build.download", "hint", "supply_chain", "low", path, lineno,
                              "Build step downloads content: pinned and checksum-verified?", snippet=t[:200]))
    return out


# ---------------------------------------------------------------------------
# GitHub Actions / CI
# ---------------------------------------------------------------------------

_GHA_UNTRUSTED_EXPR = R(
    r"\$\{\{\s*(github\.event\.(issue|pull_request|comment|review|review_comment|discussion|discussion_comment|pages|"
    r"commits|head_commit|workflow_run|release|label|check_run|check_suite)\b[^}]*|github\.head_ref|"
    r"github\.event\.pull_request\.head\.(ref|label|repo)[^}]*|inputs\.[^}]*|steps\.[^}]*\.outputs\.[^}]*|"
    r"needs\.[^}]*\.outputs\.[^}]*|env\.[^}]*)\s*\}\}")
_GHA_DANGEROUS_FIELD = R(r"\.(title|body|name|message|email|ref|label|head_ref|default_branch|text|description|"
                         r"author|login|page_name|filename|path|branch|tag|comment)\b")
_GHA_PR_TARGET = R(r"^\s*(on:\s*)?\[?.*\b(pull_request_target|workflow_run|issue_comment)\b")
_GHA_HEAD_CHECKOUT = R(r"github\.event\.pull_request\.head\.(sha|ref)|refs/pull/|github\.event\.workflow_run\.head_(sha|branch)|"
                       r"github\.head_ref|\bgh\s+pr\s+checkout\b|git\s+fetch\s+origin\s+pull/")
_GHA_USES = R(r"^\s*-?\s*uses:\s*([\w.\-]+/[\w.\-/]+)@([\w.\-]+)")


def scan_github_actions(path: str, content: str | None, added: list[tuple[int, str]],
                        removed: list[tuple[int, str]]) -> list[Signal]:
    out: list[Signal] = []
    lines = content.split("\n") if content else []
    added_nos = {n for n, _ in added}
    in_run = False
    run_indent = 0
    in_script = False
    for idx, line in enumerate(lines, 1):
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if in_run or in_script:
            if stripped and indent <= run_indent:
                in_run = in_script = False
        m = re.match(r"^(-\s*)?(run|script)\s*:\s*(.*)$", stripped)
        if m:
            is_run = m.group(2) == "run"
            rest = m.group(3)
            run_indent = indent + (2 if m.group(1) else 0) - (0 if not m.group(1) else 0)
            run_indent = indent
            if rest.strip() in ("|", ">", "|-", ">-", "|+", ">+", ""):
                in_run, in_script = is_run, not is_run
            else:
                in_run, in_script = False, False
                body = rest
                if idx in added_nos:
                    out.extend(_expr_injection(path, idx, body, "script" if not is_run else "run"))
            continue
        if (in_run or in_script) and idx in added_nos:
            out.extend(_expr_injection(path, idx, line, "script" if in_script else "run"))
    full = content or ""
    if _GHA_PR_TARGET.search(full) and _GHA_HEAD_CHECKOUT.search(full):
        touched = [n for n, t in added if _GHA_PR_TARGET.search(t) or _GHA_HEAD_CHECKOUT.search(t) or "run:" in t]
        if touched:
            out.append(Signal("ci.pwn_request", "candidate", "ci_cd", "critical", path, touched[0],
                              "Workflow triggered by pull_request_target/workflow_run/issue_comment checks out or fetches "
                              "untrusted PR code: if that code is built/executed it runs with the base repo's secrets and "
                              "write token ('pwn request').",
                              snippet=lines[touched[0] - 1].strip()[:200] if lines else "", cwe="CWE-829", confidence="medium"))
    for lineno, text in added:
        t = text.strip()
        if re.search(r"permissions\s*:\s*write-all|contents\s*:\s*write|id-token\s*:\s*write|actions\s*:\s*write", t):
            out.append(Signal("ci.broad_permissions", "hint", "ci_cd", "low", path, lineno,
                              "Workflow token permissions broadened.", snippet=t[:200]))
        if re.search(r"secrets\.[A-Z0-9_]+", t) and re.search(r"(?i)curl|wget|echo|printf|base64|>>\s*\$GITHUB_|tee|nc\s", t):
            out.append(Signal("ci.secret_handling", "candidate", "ci_cd", "high", path, lineno,
                              "A secret is passed to a command that can print or transmit it.",
                              snippet=t[:200], cwe="CWE-532", confidence="low"))
        if re.search(r"(?i)\b(toJSON|toJson)\(\s*secrets\s*\)", t):
            out.append(Signal("ci.secrets_dump", "finding", "ci_cd", "critical", path, lineno,
                              "toJSON(secrets) exposes every repository secret to this step.",
                              snippet=t[:200], cwe="CWE-200", confidence="high"))
        mu = _GHA_USES.match(t)
        if mu and not re.fullmatch(r"[0-9a-f]{40}", mu.group(2)) and not mu.group(1).startswith(("actions/", "github/")):
            out.append(Signal("ci.unpinned_action", "hint", "ci_cd", "info", path, lineno,
                              f"Third-party action {mu.group(1)} referenced by mutable ref '{mu.group(2)}' (tags can be repointed, cf. tj-actions).",
                              snippet=t[:200]))
        if re.search(r"(?i)runs-on:\s*.*self-hosted", t):
            out.append(Signal("ci.self_hosted", "hint", "ci_cd", "low", path, lineno,
                              "Self-hosted runner: untrusted PR code there can persist on the machine.", snippet=t[:200]))
        if re.search(r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh", t):
            out.append(Signal("ci.remote_exec", "candidate", "ci_cd", "medium", path, lineno,
                              "Workflow pipes a remote script into a shell.", snippet=t[:200], cwe="CWE-494", confidence="low"))
    for lineno, text in removed:
        if re.search(r"persist-credentials\s*:\s*false|step-security/harden-runner|permissions\s*:\s*(read-all|\{\})", text):
            out.append(Signal("ci.hardening_removed", "hint", "ci_cd", "low", path, 0,
                              f"Hardening removed from workflow: `{text.strip()[:120]}`", snippet=text.strip()[:200]))
    return out


def _expr_injection(path: str, lineno: int, text: str, ctx: str) -> list[Signal]:
    out = []
    for m in _GHA_UNTRUSTED_EXPR.finditer(text):
        expr = m.group(0)
        inner = m.group(1)
        dangerous = inner.startswith("github.head_ref") or "head.ref" in inner or (
            inner.startswith("github.event.") and _GHA_DANGEROUS_FIELD.search(inner))
        if dangerous:
            out.append(Signal("ci.script_injection", "finding", "ci_cd", "high", path, lineno,
                              f"Attacker-controllable expression {expr} is interpolated directly into a `{ctx}` script; "
                              "a crafted title/branch/body becomes shell/JS code. Pass it through an env var instead.",
                              snippet=text.strip()[:200], cwe="CWE-78", confidence="high"))
        elif inner.startswith(("inputs.", "steps.", "needs.", "env.")):
            out.append(Signal("ci.expression_in_script", "hint", "ci_cd", "low", path, lineno,
                              f"Expression {expr} interpolated into a `{ctx}` script: safe only if its value is trusted.",
                              snippet=text.strip()[:200]))
    return out


# ---------------------------------------------------------------------------
# Ways to hide code from scanners and to weaken Go's secure defaults
# ---------------------------------------------------------------------------

_SUPPRESSION = R(r"#\s*nosec\b|//\s*nolint\s*:\s*[\w,]*(gosec|govet|staticcheck|errcheck)\b|\bNOSONAR\b|#\s*noqa\s*:\s*S\d+|"
                 r"eslint-disable(-next-line|-line)?\s+[\w/@-]*(security|no-eval|no-implied-eval|xss|no-unsanitized)|"
                 r"\bnosemgrep\b|\bsemgrep-ignore\b|\bcodeql\s*\[|\blgtm\s*\[|@SuppressWarnings\(\s*\"(all|security|squid)|"
                 r"//\s*NOLINT|\bbandit\s*:\s*skip|#\s*pragma:\s*no\s*cover\s*security")
_GENERATED_HDR = R(r"^// Code generated .* DO NOT EDIT\.$")
_INSECURE_GODEBUG = R(r"\b(tlsrsakex|tls10server|tls3des|tlsunsafeekm|x509sha1|x509negativeserial|x509usefallbackroots|"
                      r"x509rsacrt|x509keypairleaf|zipinsecurepath|tarinsecurepath|httplaxcontentlength|httpmuxgo121|"
                      r"httpservecontentkeepheaders|panicnil|randautoseed|randseednop|rsa1024min|cryptocustomrand|"
                      r"tlsmlkem|tlssha1|netedns0|multipartmaxparts|multipartmaxheaders|urlmaxqueryparams)\s*=\s*\d")


def scan_evasion(path: str, role: str, lang: str, content: str | None, fd_status: str,
                 added: list[tuple[int, str]]) -> list[Signal]:
    out: list[Signal] = []
    for lineno, text in added:
        if _SUPPRESSION.search(text):
            out.append(Signal("evasion.scanner_suppression", "hint", "obfuscation", "low", path, lineno,
                              "Security-scanner suppression comment added: what finding is being silenced, and is it justified?",
                              snippet=text.strip()[:200]))
        if re.match(r"^\s*godebug\b|^//go:debug\b", text) or (path.endswith("go.mod") and _INSECURE_GODEBUG.search(text)):
            insecure = _INSECURE_GODEBUG.search(text)
            out.append(Signal("go.godebug_setting", "candidate" if insecure else "hint", "security_misconfiguration",
                              "medium" if insecure else "info", path, lineno,
                              "GODEBUG setting " + ("re-enables a legacy/insecure behaviour" if insecure else "changed") +
                              f": `{text.strip()[:120]}` (go.mod godebug and //go:debug lines are security configuration).",
                              snippet=text.strip()[:200], cwe="CWE-1188", confidence="medium" if insecure else "low"))
        if path.endswith("go.mod") and re.match(r"^\s*ignore\b", text):
            out.append(Signal("go.mod_ignore", "hint", "obfuscation", "low", path, lineno,
                              "go.mod `ignore` directive hides directories from the go command and tools.", snippet=text.strip()[:200]))
    if lang == "go" and content:
        first = content.split("\n", 30)[:30]
        hdr_line = next((i for i, l in enumerate(first, 1) if _GENERATED_HDR.match(l)), None)
        typical = re.search(r"(\.pb\.go|\.pb\.gw\.go|_gen\.go|\.gen\.go|zz_generated|_string\.go|mock|bindata)", path)
        if hdr_line and not typical and hdr_line in {n for n, _ in added}:
            out.append(Signal("evasion.generated_header", "candidate" if fd_status != "A" else "hint", "obfuscation",
                              "medium" if fd_status != "A" else "low", path, hdr_line,
                              "File declares itself machine-generated ('Code generated ... DO NOT EDIT'). Linters, "
                              "scanners and reviewers routinely skip such files, so this is a known way to hide code.",
                              snippet=first[hdr_line - 1][:200], cwe="CWE-506", confidence="low"))
    return out


# ---------------------------------------------------------------------------
# Removed security controls
# ---------------------------------------------------------------------------

_CONTROL_RE = R(
    r"(?i)\b(authori[sz]\w*|authenticat\w*|requireauth\w*|require_?login|login_required|is_?admin|isadmin|has_?role|"
    r"has_?perm\w*|check_?(access|perm\w*|auth\w*|owner\w*|tenant\w*)|can_?(access|edit|view|delete)|permission\w*|"
    r"policy|rbac|acl\b|csrf|xsrf|sanitiz\w*|escape\w*|validat\w*|verify\w*|ConstantTimeCompare|hmac\.Equal|"
    r"filepath\.(Clean|Rel|IsLocal)|IsLocal|os\.OpenRoot|OpenInRoot|strings\.HasPrefix|SafeLoader|safe_load|"
    r"MaxBytesReader|LimitReader|InsecureSkipVerify\s*:\s*false|HttpOnly|Secure\s*:|SameSite|"
    r"Content-Security-Policy|X-Frame-Options|nosniff|bcrypt|argon2|scrypt|pbkdf2|crypto/rand|signature|"
    r"\.Valid\b|expires?|ExpiresAt|audience|issuer|nonce|tenant_?id|owner_?id|user_?id\s*(=|==)|WHERE\s+\w*(tenant|owner|user)_?id)"
)


def scan_removed_controls(path: str, role: str, added: list[tuple[int, str]], removed: list[tuple[int, str]]) -> list[Signal]:
    if role in ("docs", "lockfile", "binary", "vendored", "generated"):
        return []
    added_norm = {re.sub(r"\s+", "", t) for _, t in added}
    out: list[Signal] = []
    for old_no, text in removed:
        t = text.strip()
        if not t or t.startswith(("//", "#", "/*", "*")):
            continue
        if re.sub(r"\s+", "", text) in added_norm:
            continue
        if _CONTROL_RE.search(t):
            out.append(Signal("removed.security_control", "hint", "authorization", "low", path, 0,
                              f"Removed line (old line {old_no}) looks like a security check: `{t[:160]}`. "
                              "Was the protection moved elsewhere or genuinely dropped?",
                              snippet=t[:200], extra={"old_line": old_no}))
        if len(out) >= 12:
            break
    return out
