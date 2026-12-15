"""Language detection and file-role classification."""

from __future__ import annotations

import posixpath
import re

_EXT_LANG = {
    ".go": "go", ".py": "python", ".pyw": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".vue": "javascript", ".svelte": "javascript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "groovy", ".gradle": "groovy",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp",
    ".m": "objc", ".mm": "objc", ".swift": "swift",
    ".cs": "csharp", ".fs": "fsharp", ".vb": "vbnet",
    ".rb": "ruby", ".erb": "ruby", ".rake": "ruby", ".gemspec": "ruby",
    ".php": "php", ".phtml": "php",
    ".rs": "rust", ".zig": "zig", ".nim": "nim", ".dart": "dart",
    ".ex": "elixir", ".exs": "elixir", ".erl": "erlang", ".hs": "haskell", ".ml": "ocaml", ".clj": "clojure",
    ".lua": "lua", ".pl": "perl", ".pm": "perl", ".r": "r", ".jl": "julia",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell", ".fish": "shell",
    ".ps1": "powershell", ".psm1": "powershell", ".bat": "batch", ".cmd": "batch",
    ".sql": "sql", ".html": "html", ".htm": "html", ".tmpl": "template", ".gohtml": "template",
    ".tpl": "template", ".j2": "template", ".jinja": "template", ".hbs": "template", ".ejs": "template",
    ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".toml": "toml", ".ini": "ini", ".cfg": "ini",
    ".xml": "xml", ".tf": "terraform", ".hcl": "hcl", ".proto": "protobuf", ".graphql": "graphql",
    ".mod": "gomod", ".sum": "gosum", ".cmake": "cmake", ".mk": "make", ".bzl": "starlark",
    ".md": "markdown", ".rst": "rst", ".txt": "text", ".adoc": "asciidoc",
}

_NAME_LANG = {
    "dockerfile": "dockerfile", "containerfile": "dockerfile", "makefile": "make", "gnumakefile": "make",
    "jenkinsfile": "groovy", "vagrantfile": "ruby", "rakefile": "ruby", "gemfile": "ruby",
    "go.mod": "gomod", "go.sum": "gosum", "go.work": "gomod", "cmakelists.txt": "cmake",
    "build": "starlark", "build.bazel": "starlark", "workspace": "starlark", "justfile": "make",
    "configure.ac": "autoconf", "configure": "shell", "makefile.am": "make", "makefile.in": "make",
}

_BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tiff", ".psd", ".svgz",
    ".zip", ".gz", ".tgz", ".xz", ".bz2", ".zst", ".lz", ".lzma", ".7z", ".rar", ".tar", ".jar", ".war", ".whl",
    ".so", ".dll", ".dylib", ".exe", ".a", ".o", ".obj", ".lib", ".class", ".pyc", ".wasm", ".bin", ".dat",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".wav", ".ogg", ".mov", ".avi", ".sqlite", ".db", ".pem.gz",
}

CODE_LANGS = {
    "go", "python", "javascript", "typescript", "java", "kotlin", "scala", "groovy", "c", "cpp", "objc", "swift",
    "csharp", "fsharp", "vbnet", "ruby", "php", "rust", "zig", "nim", "dart", "elixir", "erlang", "haskell",
    "ocaml", "clojure", "lua", "perl", "r", "julia", "shell", "powershell", "batch", "sql", "html", "template",
    "terraform", "hcl", "dockerfile", "make", "cmake", "starlark", "autoconf", "gomod", "groovy",
}

# AI coding-assistant instruction files: a prompt-injection channel into developers' agents.
_AI_CONFIG_RE = re.compile(
    r"(^|/)(claude\.md|agents\.md|gemini\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|"
    r"\.cursor/rules/.*|\.github/instructions/.*|\.aider[^/]*|\.continue/.*|\.claude/.*|\.gemini/.*|\.roo/.*|\.kiro/.*)$",
    re.I,
)
_CI_RE = re.compile(
    r"(^|/)(\.github/workflows/[^/]+\.ya?ml|\.github/actions/.+/action\.ya?ml|action\.ya?ml|\.gitlab-ci\.yml|"
    r"\.gitlab/ci/.+\.ya?ml|jenkinsfile|\.circleci/config\.yml|azure-pipelines\.ya?ml|\.travis\.yml|"
    r"bitbucket-pipelines\.yml|\.buildkite/.+|cloudbuild\.ya?ml|\.drone\.ya?ml|\.woodpecker\.ya?ml|"
    r"\.github/dependabot\.yml|codecov\.ya?ml|\.pre-commit-config\.ya?ml|\.goreleaser\.ya?ml)$",
    re.I,
)
_BUILD_RE = re.compile(
    r"(^|/)(makefile|gnumakefile|[^/]+\.mk|cmakelists\.txt|[^/]+\.cmake|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|"
    r"pom\.xml|setup\.py|setup\.cfg|pyproject\.toml|package\.json|cargo\.toml|build\.rs|go\.mod|go\.work|"
    r"dockerfile[^/]*|containerfile|docker-compose[^/]*\.ya?ml|compose\.ya?ml|build(\.bazel)?|workspace(\.bazel)?|"
    r"[^/]+\.bzl|meson\.build|configure(\.ac)?|[^/]+\.m4|makefile\.(am|in)|rakefile|gemfile|[^/]+\.gemspec|"
    r"composer\.json|\.npmrc|\.yarnrc(\.yml)?|\.pypirc|taskfile\.ya?ml|justfile|magefile\.go|earthfile|"
    r"[^/]+\.nuspec|[^/]+\.csproj|directory\.build\.(props|targets)|nuget\.config|"
    r"scripts/[^/]+\.(sh|bash|ps1|py)|hack/[^/]+\.(sh|bash))$",
    re.I,
)
_LOCK_RE = re.compile(
    r"(^|/)(go\.sum|go\.work\.sum|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|"
    r"cargo\.lock|poetry\.lock|pipfile\.lock|uv\.lock|pdm\.lock|gemfile\.lock|composer\.lock|packages\.lock\.json|"
    r"gradle\.lockfile|mix\.lock|pubspec\.lock|flake\.lock)$",
    re.I,
)
_DEPS_RE = re.compile(r"(^|/)(requirements[^/]*\.(txt|in)|constraints[^/]*\.txt|pipfile|environment\.ya?ml)$", re.I)
_TEST_RE = re.compile(
    r"(_test\.go$|(^|/)test_[^/]+\.py$|_test\.py$|\.(test|spec)\.[cm]?[jt]sx?$|(^|/)(tests?|__tests__|testdata|"
    r"spec|specs|fixtures|testutil|testing|e2e|integration_tests?)/|(^|/)src/test/|Tests?\.(java|kt|cs)$|_spec\.rb$)",
    re.I,
)
_GENERATED_RE = re.compile(
    r"(\.pb\.go$|\.pb\.gw\.go$|_gen\.go$|\.gen\.go$|zz_generated[^/]*\.go$|_string\.go$|mock_[^/]+\.go$|"
    r"_mock\.go$|\.min\.(js|css)$|\.generated\.\w+$|_pb2(_grpc)?\.py$|\.g\.dart$|bindata\.go$)",
    re.I,
)
_VENDOR_RE = re.compile(r"(^|/)(vendor|third_party|third-party|node_modules|bower_components|external|\.yarn)/", re.I)
_DOC_RE = re.compile(
    r"(\.(md|markdown|rst|adoc|txt)$|(^|/)(docs?|documentation)/|(^|/)(license|licence|copying|notice|authors|"
    r"contributors|changelog|changes|history)(\.\w+)?$)",
    re.I,
)
_GENERATED_HEADER_RE = re.compile(r"^// Code generated .* DO NOT EDIT\.$|@generated|autogenerated file", re.M | re.I)

SECURITY_PATH_RE = re.compile(
    r"auth|login|logout|session|token|jwt|oauth|oidc|saml|sso|password|passwd|credential|secret|crypto|cipher|"
    r"encrypt|decrypt|sign|verify|cert|tls|ssl|permission|privilege|role|rbac|acl|policy|admin|sudo|tenant|"
    r"sanitiz|escape|validat|csrf|xsrf|cors|firewall|sandbox|middleware|guard|gate|access|upload|download|"
    r"exec|shell|command|webhook|proxy|redirect|template|render|serializ|deserializ|parse|unmarshal|query|sql|"
    r"payment|billing|wallet|key",
    re.I,
)


def detect_language(path: str, content: str | None = None) -> str:
    base = posixpath.basename(path).lower()
    if base in _NAME_LANG:
        return _NAME_LANG[base]
    if base.startswith("dockerfile") or base.endswith(".dockerfile"):
        return "dockerfile"
    _, ext = posixpath.splitext(base)
    if ext in _EXT_LANG:
        return _EXT_LANG[ext]
    if content:
        first = content.split("\n", 1)[0]
        if first.startswith("#!"):
            if "python" in first:
                return "python"
            if "node" in first:
                return "javascript"
            if any(s in first for s in ("bash", "/sh", "zsh", "ksh")):
                return "shell"
            if "ruby" in first:
                return "ruby"
            if "perl" in first:
                return "perl"
    return "unknown"


def is_binary_path(path: str) -> bool:
    _, ext = posixpath.splitext(path.lower())
    return ext in _BINARY_EXT


def classify_role(path: str, content: str | None = None) -> str:
    """One of: ai_config, ci, build, lockfile, deps, vendored, generated, test, docs, binary, config, source, other."""
    p = path.replace("\\", "/")
    if _AI_CONFIG_RE.search(p):
        return "ai_config"
    if _CI_RE.search(p):
        return "ci"
    if _LOCK_RE.search(p):
        return "lockfile"
    if _VENDOR_RE.search(p):
        return "vendored"
    if _BUILD_RE.search(p):
        return "build"
    if _DEPS_RE.search(p):
        return "deps"
    if is_binary_path(p):
        return "binary"
    if _GENERATED_RE.search(p) or (content and _GENERATED_HEADER_RE.search(content[:2000] or "")):
        return "generated"
    if _TEST_RE.search(p):
        return "test"
    if _DOC_RE.search(p):
        return "docs"
    lang = detect_language(p, content)
    if lang in {"yaml", "json", "toml", "ini", "xml", "terraform", "hcl"}:
        return "config"
    if lang in CODE_LANGS:
        return "source"
    return "other"


def is_security_sensitive_path(path: str) -> bool:
    return bool(SECURITY_PATH_RE.search(path))
