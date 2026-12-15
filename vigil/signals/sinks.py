"""Per-language dangerous-API and untrusted-input tables (hints for the hunting passes).

These are deliberately broad: they never become findings on their own. Their job is
to point a small model at the lines that deserve its attention and to remind it of
the language-specific trap behind each API.
"""

from __future__ import annotations

import re

from . import Signal

R = re.compile

# (rule, regex, category, note)
GO = [
    ("go.exec", R(r"\bexec\.Command(Context)?\(|\bsyscall\.(Exec|ForkExec|StartProcess)\(|\bos\.StartProcess\("), "command_injection",
     "process execution: is any argument attacker-influenced? is a shell (sh -c / bash -c / cmd /c) involved? can an argument start with '-' (option injection)?"),
    ("go.sql_build", R(r"(\.(Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Prepare|PrepareContext|Raw|Exec|Select|Get|NamedExec|NamedQuery)\(\s*(fmt\.Sprintf|[a-zA-Z_][\w.]*\s*\+|\"[^\"]*\"\s*\+))|fmt\.Sprintf\(\s*[\"`]\s*(?i:select|insert|update|delete|with|order by|where)\b|\.(Order|Where|Having|Group|Joins|Raw)\(\s*(fmt\.Sprintf|[a-zA-Z_][\w.]*\s*\+)"), "sql_injection",
     "SQL text built from strings: identifiers (ORDER BY, column/table names) cannot be bound as parameters and need an allow-list"),
    ("go.file_path", R(r"\bos\.(Open|OpenFile|Create|ReadFile|WriteFile|Remove|RemoveAll|Mkdir|MkdirAll|Rename|Symlink|Link|Chmod|Chown|ReadDir)\(|\bioutil\.(ReadFile|WriteFile|ReadDir)\(|\bhttp\.ServeFile\(|\bhttp\.Dir\(|\bos\.DirFS\("), "path_traversal",
     "filesystem access: filepath.Join/Clean do not stop '../' or absolute paths escaping a base dir; check filepath.IsLocal/os.Root/Rel+prefix, symlinks"),
    ("go.filepath_join", R(r"\bfilepath\.Join\(|\bpath\.Join\("), "path_traversal",
     "filepath.Join with untrusted input still allows '..' traversal and absolute components after Clean"),
    ("go.archive", R(r"\b(zip\.OpenReader|zip\.NewReader|tar\.NewReader|gzip\.NewReader)\("), "path_traversal",
     "archive extraction: entry names can contain '../' or absolute paths (zip slip) and links; sizes can be bombs"),
    ("go.outbound_http", R(r"\bhttp\.(Get|Post|Head|PostForm|NewRequest|NewRequestWithContext)\(|\.Do\(\s*req|\bnet\.Dial(Timeout|er)?\b|\bhttputil\.(NewSingleHostReverseProxy|ReverseProxy)\b"), "ssrf",
     "outbound request: is the URL/host attacker-controlled? redirects, DNS rebinding, internal/metadata IPs (169.254.169.254)"),
    ("go.template_bypass", R(r"\btemplate\.(HTML|JS|JSStr|URL|CSS|HTMLAttr|Srcset)\("), "xss",
     "html/template trusted-type conversion disables escaping for this value"),
    ("go.text_template", R(r"\"text/template\""), "xss",
     "text/template performs no HTML escaping; using it to render HTML is XSS"),
    ("go.response_write", R(r"\bfmt\.Fprint(f|ln)?\(\s*w\b|\bw\.Write\(\s*\[\]byte\(|io\.WriteString\(\s*w\b"), "xss",
     "writing to http.ResponseWriter without escaping (check Content-Type and whether data is user-controlled)"),
    ("go.math_rand", R(r"\"math/rand(/v2)?\""), "insecure_randomness",
     "math/rand is predictable; tokens, IDs, nonces, passwords and keys need crypto/rand"),
    ("go.weak_crypto", R(r"\b(md5|sha1|des|rc4)\.(New|Sum|NewCipher|NewTripleDESCipher)\b|\bcipher\.NewCBC(En|De)crypter\b"), "crypto",
     "weak or legacy primitive: fine for checksums, not for passwords, signatures, MACs or confidentiality"),
    ("go.tls_skip", R(r"InsecureSkipVerify\s*:\s*true|MinVersion\s*:\s*tls\.Version(SSL30|TLS10|TLS11)\b|VerifyPeerCertificate\s*:"), "tls_verification",
     "TLS verification weakened"),
    ("go.jwt", R(r"\bjwt\.(Parse|ParseWithClaims|ParseUnverified|NewParser)\b|SigningMethodNone|UnsafeAllowNoneSignatureType|jws\.Verify|jwt\.WithoutClaimsValidation"), "authentication",
     "JWT handling: is the algorithm pinned (keyfunc must check token.Method)? exp/nbf/aud/iss validated? key confusion?"),
    ("go.secret_compare", R(r"(?i)\b\w*(token|secret|password|passwd|signature|sig|hmac|apikey|api_key|digest|mac)\w*\s*(==|!=)\s*\w+|(==|!=)\s*\w*(?i:token|secret|password|signature|hmac|apikey)\w*\b|bytes\.Equal\(.*(?i:mac|sig|hash|token)"), "crypto",
     "secret compared with ==/bytes.Equal (timing side channel); use crypto/subtle.ConstantTimeCompare or hmac.Equal"),
    ("go.unsafe", R(r"\bunsafe\.(Pointer|Slice|String|StringData|SliceData|Add)\b|\breflect\.(SliceHeader|StringHeader)\b"), "memory_safety",
     "unsafe pointer arithmetic / header manipulation: bounds and lifetime are no longer checked"),
    ("go.cgo", R(r"^\s*import\s+\"C\"|^\s*//\s*#cgo\s"), "memory_safety",
     "cgo: C memory safety rules apply; #cgo flags run at build time"),
    ("go.linkname", R(r"^\s*//go:linkname\b"), "supply_chain",
     "go:linkname reaches into unexported runtime/stdlib symbols"),
    ("go.int_conversion", R(r"\b(u?int(8|16|32))\(\s*\w+|\bint\(\s*\w+\s*\)"), "integer_overflow",
     "narrowing integer conversion: silently truncates/wraps (gosec G115); dangerous before bounds checks, allocation sizes or indexing"),
    ("go.cookie", R(r"\bhttp\.Cookie\{|\bSetCookie\("), "session_management",
     "cookie attributes: Secure, HttpOnly, SameSite, scope and lifetime for session/auth cookies"),
    ("go.cors", R(r"Access-Control-Allow-(Origin|Credentials)|AllowedOrigins|AllowOrigins|AllowCredentials|AllowOriginFunc|CheckOrigin\s*:"), "cors",
     "CORS/WebSocket origin policy: reflected origins with credentials = cross-site data theft"),
    ("go.redirect", R(r"\bhttp\.Redirect\(|\.Redirect\(\s*(http\.Status|\d{3})"), "open_redirect",
     "redirect target: attacker-controlled URLs (including '//evil.com' and '/\\evil.com') = open redirect"),
    ("go.deserialize", R(r"\bgob\.NewDecoder\(|\bxml\.(NewDecoder|Unmarshal)\(|\byaml\.(Unmarshal|NewDecoder)\("), "deserialization",
     "decoding untrusted data: size limits, type confusion, entity/alias expansion"),
    ("go.json_decode_bind", R(r"json\.NewDecoder\(\s*r\.Body\s*\)\.Decode\(|\bc\.(Bind|ShouldBind|BindJSON|ShouldBindJSON)\(|json\.Unmarshal\("), "authorization",
     "decoding a request into a struct: privileged fields (role, is_admin, tenant/owner id, price) become client-settable (mass assignment)"),
    ("go.body_read", R(r"\bio\.ReadAll\(\s*r\.Body\b|ioutil\.ReadAll\(\s*r\.Body\b"), "denial_of_service",
     "unbounded request body read (no http.MaxBytesReader)"),
    ("go.log_secret", R(r"(?i)\blog\w*\.\w*(print|info|debug|warn|error)\w*\(.*\b(password|passwd|secret|token|authorization|api_?key|cookie|private)"), "information_disclosure",
     "possible secret/credential written to logs"),
    ("go.plugin", R(r"\bplugin\.Open\("), "code_injection", "loads native code at runtime"),
    ("go.reflect_call", R(r"\breflect\.ValueOf\([^)]*\)\.MethodByName\(|\.Call\(\s*\[\]reflect\.Value"), "code_injection",
     "reflection-driven dispatch: is the method name attacker-controlled?"),
    ("go.permissions", R(r"\b0o?7[0-7]7\b|\b0o?66[0-7]\b|os\.ModePerm"), "security_misconfiguration",
     "world-writable/readable file or directory mode"),
    ("go.listen_all", R(r"ListenAndServe(TLS)?\(\s*\"(0\.0\.0\.0)?:\d+\"|\bpprof\b|net/http/pprof"), "security_misconfiguration",
     "service exposure: debug endpoints (pprof) or listeners on all interfaces"),
]

GO_SOURCES = R(r"\br\.(URL\.Query\(\)|FormValue|PostFormValue|Form\b|PostForm\b|URL\.Path|URL\.RawQuery|Header\.Get|Cookie\(|Body\b|PathValue\()|"
               r"\bmux\.Vars\(|\bchi\.URLParam\(|\bc\.(Param|Query|PostForm|FormValue|GetHeader|Cookie|Bind)\w*\(|\bctx\.(Param|Query|FormValue)\(|"
               r"\bos\.Args\b|\bos\.Getenv\(|\bflag\.\w+\(")

PYTHON = [
    ("py.eval", R(r"\b(eval|exec|compile)\s*\(|\b__import__\s*\(|\bimportlib\.import_module\("), "code_injection", "dynamic code execution"),
    ("py.shell", R(r"\bsubprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.(system|popen|exec\w*|spawn\w*)\(|\bcommands\.getoutput\("), "command_injection", "shell command execution"),
    ("py.subprocess", R(r"\bsubprocess\.(run|call|Popen|check_output|check_call)\("), "command_injection", "process execution: argument injection / shell"),
    ("py.deserialize", R(r"\b(pickle|cPickle|dill|shelve|marshal|jsonpickle)\.(loads?|open|decode)\(|\byaml\.(load|unsafe_load|full_load)\((?![^)]*SafeLoader)|\btorch\.load\("), "deserialization", "unsafe deserialization"),
    ("py.sql", R(r"\.(execute|executemany|raw|extra)\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))|\btext\(\s*f[\"']|RawSQL\("), "sql_injection", "SQL built with string formatting"),
    ("py.ssti", R(r"\brender_template_string\(|\bjinja2\.(Template|Environment)\((?![^)]*autoescape\s*=\s*True)|\bTemplate\(\s*\w+\s*\)\.render"), "template_injection", "template rendering from dynamic strings / autoescape off"),
    ("py.markup", R(r"\b(Markup|mark_safe|SafeString)\(|\|\s*safe\b|autoescape\s+false"), "xss", "escaping disabled for this value"),
    ("py.path", R(r"\bopen\(|\bsend_file\(|\bsend_from_directory\(|\bos\.path\.join\(|\bpathlib\.Path\(|\bshutil\.(copy\w*|move|rmtree)\("), "path_traversal", "filesystem access with possibly untrusted path"),
    ("py.archive", R(r"\.extractall\(|\.extract\(|\btarfile\.open\(|\bzipfile\.ZipFile\("), "path_traversal", "archive extraction (tar/zip slip; use filter='data')"),
    ("py.ssrf", R(r"\b(requests|httpx|aiohttp|urllib3)\.\w*(get|post|put|delete|head|request|patch)\w*\(|\burllib\.request\.urlopen\(|\bClientSession\(\)"), "ssrf", "outbound request"),
    ("py.tls", R(r"verify\s*=\s*False|\bssl\._create_unverified_context|\bCERT_NONE\b|check_hostname\s*=\s*False"), "tls_verification", "TLS verification disabled"),
    ("py.random", R(r"\brandom\.(random|randint|randrange|choice|choices|getrandbits|sample|shuffle)\("), "insecure_randomness", "non-cryptographic RNG (use secrets)"),
    ("py.hash", R(r"\bhashlib\.(md5|sha1)\("), "crypto", "weak hash"),
    ("py.jwt", R(r"\bjwt\.decode\(|verify_signature|algorithms\s*=\s*\[?[\"']?none"), "authentication", "JWT validation"),
    ("py.xml", R(r"\b(lxml\.etree|xml\.etree\.ElementTree|xml\.dom\.minidom|xml\.sax)\.(parse|fromstring|XML|parseString)\(|resolve_entities\s*=\s*True"), "xxe", "XML parsing (entities)"),
    ("py.csrf", R(r"@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|csrf_protect\s*=\s*False"), "csrf", "CSRF protection disabled"),
    ("py.debug", R(r"\bDEBUG\s*=\s*True|\.run\([^)]*debug\s*=\s*True|ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*"), "security_misconfiguration", "debug mode / permissive hosts"),
    ("py.redirect", R(r"\bredirect\(\s*request\.|HttpResponseRedirect\(\s*request\."), "open_redirect", "redirect to request-controlled URL"),
]
PY_SOURCES = R(r"\brequest\.(args|form|values|json|data|files|cookies|headers|GET|POST|body|query_params|path_params)\b|\bsys\.argv\b|\binput\(")

JS = [
    ("js.eval", R(r"\beval\(|\bnew\s+Function\(|\bset(Timeout|Interval)\(\s*[\"'`]|\bvm\.(runIn\w+Context|Script|compileFunction)\b"), "code_injection", "dynamic code execution"),
    ("js.exec", R(r"\bchild_process\b|\b(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\(|shell\s*:\s*true"), "command_injection", "process execution"),
    ("js.dom_xss", R(r"\.(innerHTML|outerHTML)\s*[+]?=|insertAdjacentHTML\(|document\.write(ln)?\(|dangerouslySetInnerHTML|v-html\b|\[innerHTML\]|bypassSecurityTrust\w+\(|\$\(\s*[^)]*\)\.html\("), "xss", "HTML sink"),
    ("js.sql", R(r"\.(query|execute|raw|whereRaw|orderByRaw|joinRaw|unsafe)\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)|sequelize\.query\(\s*`"), "sql_injection", "SQL built with template/concatenation"),
    ("js.nosql", R(r"\$where|\.find\(\s*req\.(body|query)|\$regex\s*:\s*req\."), "sql_injection", "NoSQL query from request object (operator injection)"),
    ("js.fs", R(r"\bfs\.(promises\.)?(readFile|writeFile|appendFile|createReadStream|createWriteStream|unlink|rm|readdir|rename|copyFile|open)\w*\(|\bres\.(sendFile|download)\(|\bpath\.(join|resolve)\("), "path_traversal", "filesystem access"),
    ("js.ssrf", R(r"\baxios(\.\w+)?\(|\bfetch\(|\bhttps?\.(get|request)\(|\bgot(\.\w+)?\(|\bneedle\(|\bsuperagent\b"), "ssrf", "outbound request"),
    ("js.redirect", R(r"\bres\.redirect\(|window\.location(\.href)?\s*=|location\.(assign|replace)\("), "open_redirect", "redirect/navigation sink"),
    ("js.proto", R(r"\b(Object\.assign|_\.(merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)|\$\.extend)\(|\[\s*(key|k|prop|name|path)\s*\]\s*=|__proto__|constructor\s*\[\s*[\"']prototype"), "code_injection", "prototype pollution pattern"),
    ("js.deserialize", R(r"\b(node-serialize|serialize-javascript|funcster|cryo)\b|\bunserialize\(|\byaml\.load\((?![^)]*(JSON_SCHEMA|FAILSAFE))"), "deserialization", "unsafe deserialization"),
    ("js.jwt", R(r"\bjwt\.(verify|decode)\(|algorithms\s*:\s*\[[^\]]*none|ignoreExpiration\s*:\s*true"), "authentication", "JWT validation"),
    ("js.crypto", R(r"createHash\(\s*[\"'](md5|sha1)[\"']|createCipher\(|Math\.random\(\)"), "crypto", "weak crypto / predictable randomness"),
    ("js.tls", R(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED"), "tls_verification", "TLS verification disabled"),
    ("js.cors", R(r"\bcors\(\s*\{[^}]*origin\s*:\s*(true|[\"']\*[\"'])|Access-Control-Allow-Origin|credentials\s*:\s*true"), "cors", "CORS policy"),
    ("js.cookie", R(r"(httpOnly|secure)\s*:\s*false|sameSite\s*:\s*[\"']?none"), "session_management", "cookie flags"),
    ("js.postmessage", R(r"postMessage\([^)]*[\"']\*[\"']|addEventListener\(\s*[\"']message[\"']"), "xss", "postMessage origin handling"),
    ("js.regex", R(r"new\s+RegExp\(\s*(req\.|params|query|input|user)"), "denial_of_service", "user-controlled regex (ReDoS)"),
]
JS_SOURCES = R(r"\breq\.(query|body|params|headers|cookies|files|url|originalUrl)\b|\bctx\.(query|request\.body|params)\b|location\.(hash|search|href)|document\.(URL|referrer|cookie)|\bprocess\.argv\b")

JAVA = [
    ("java.exec", R(r"Runtime\.getRuntime\(\)\.exec\(|new\s+ProcessBuilder\("), "command_injection", "process execution"),
    ("java.deserialize", R(r"new\s+ObjectInputStream\(|\.readObject\(\)|XMLDecoder|XStream|new\s+Yaml\(\s*\)|enableDefaultTyping|activateDefaultTyping|JsonTypeInfo\.Id\.(CLASS|MINIMAL_CLASS)|readUnshared"), "deserialization", "unsafe deserialization"),
    ("java.sql", R(r"(createStatement|executeQuery|executeUpdate|execute|createQuery|createNativeQuery|prepareStatement)\(\s*(\"[^\"]*\"\s*\+|[a-zA-Z_]\w*\s*\+|String\.format)"), "sql_injection", "SQL/JPQL built with concatenation"),
    ("java.xxe", R(r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|SAXReader|SAXBuilder)\.newInstance\(|new\s+SAXReader\("), "xxe", "XML parser: external entities/DTDs disabled?"),
    ("java.file", R(r"new\s+File(InputStream|OutputStream|Reader|Writer)?\(|Paths\.get\(|Path\.of\(|Files\.(read\w*|write\w*|copy|move|delete\w*|newInputStream|newOutputStream)\("), "path_traversal", "filesystem access"),
    ("java.ssrf", R(r"new\s+URL\(|\.openConnection\(|RestTemplate|WebClient|HttpClient\.new|HttpRequest\.newBuilder"), "ssrf", "outbound request"),
    ("java.crypto", R(r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"|Cipher\.getInstance\(\s*\"(DES|DESede|RC4|AES/ECB|AES\")|new\s+Random\(|SecureRandom\.getInstance\(\s*\"SHA1PRNG\""), "crypto", "weak crypto / RNG"),
    ("java.tls", R(r"X509TrustManager|HostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustAllStrategy|setHostnameVerifier"), "tls_verification", "custom trust/hostname verification"),
    ("java.expr", R(r"SpelExpressionParser|ExpressionParser|\bOgnl\b|MVEL|ScriptEngineManager|\.eval\(|InitialContext\(\)\.lookup|\.lookup\(\s*\w"), "code_injection", "expression/script evaluation or JNDI lookup"),
    ("java.spring_sec", R(r"permitAll\(\)|csrf\(\)\.disable\(\)|csrf\(\s*\w+\s*->\s*\w+\.disable\(\)\)|@CrossOrigin|anyRequest\(\)\.permitAll|ignoring\(\)"), "authorization", "Spring Security rules"),
    ("java.reflection", R(r"Class\.forName\(|\.getMethod\([^)]*\)\.invoke\(|\.newInstance\(\)"), "code_injection", "reflection with dynamic names"),
    ("java.redirect", R(r"sendRedirect\(|\"redirect:\"\s*\+"), "open_redirect", "redirect target"),
]
JAVA_SOURCES = R(r"getParameter(Values|Map)?\(|getHeader\(|getCookies\(|getInputStream\(|getQueryString\(|@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)\b")

C_CPP = [
    ("c.unsafe_str", R(r"\b(strcpy|strcat|sprintf|vsprintf|gets|stpcpy|wcscpy|wcscat)\s*\("), "memory_safety", "unbounded string operation"),
    ("c.mem", R(r"\b(memcpy|memmove|memset|alloca|realloc|strncpy|strncat|snprintf)\s*\("), "memory_safety", "length arithmetic: overflow/truncation/off-by-one"),
    ("c.alloc", R(r"\b(malloc|calloc|realloc|new\s+\w+\s*\[)\s*\(?[^;]*\*"), "integer_overflow", "allocation size computed with multiplication"),
    ("c.free", R(r"\bfree\s*\(|\bdelete(\s*\[\])?\s+\w"), "memory_safety", "lifetime: use-after-free / double free"),
    ("c.exec", R(r"\b(system|popen|execl|execlp|execle|execv|execvp|execve|ShellExecute\w*|WinExec|CreateProcess\w*)\s*\("), "command_injection", "process execution"),
    ("c.format", R(r"\b(printf|fprintf|syslog|snprintf|sprintf)\s*\(\s*(\w+\s*,\s*)?[a-zA-Z_]\w*\s*[,)]"), "memory_safety", "non-literal format string"),
    ("c.tmp", R(r"\b(mktemp|tmpnam|tempnam)\s*\("), "race_condition", "insecure temp file (TOCTOU)"),
    ("c.rand", R(r"\b(rand|srand|random)\s*\("), "insecure_randomness", "non-cryptographic RNG"),
    ("c.priv", R(r"\b(setuid|setgid|seteuid|chmod|chown)\s*\("), "security_misconfiguration", "privilege/permission change"),
]

RUST = [
    ("rs.unsafe", R(r"\bunsafe\s*(\{|fn|impl|trait)|\bmem::(transmute|zeroed|uninitialized|forget)\b|from_raw_parts|\.set_len\(|get_unchecked(_mut)?\(|ptr::(read|write|copy)"), "memory_safety", "unsafe Rust: invariants are on you"),
    ("rs.exec", R(r"\bCommand::new\("), "command_injection", "process execution"),
    ("rs.sql", R(r"(query|execute)\(\s*&?format!\(|sqlx::query\(\s*&format!"), "sql_injection", "SQL built with format!"),
    ("rs.tls", R(r"danger_accept_invalid_(certs|hostnames)\(\s*true\)|dangerous\(\)\.set_certificate_verifier"), "tls_verification", "TLS verification disabled"),
    ("rs.path", R(r"\b(File::(open|create)|fs::(read\w*|write|remove\w*|create_dir\w*|copy|rename))\(|\.join\("), "path_traversal", "filesystem access"),
    ("rs.build", R(r"\binclude_bytes!|\binclude_str!|\bproc_macro\b"), "supply_chain", "compile-time code/data inclusion"),
]

RUBY = [
    ("rb.eval", R(r"\b(eval|instance_eval|class_eval|module_eval|instance_exec|send|public_send|constantize|safe_constantize)\b"), "code_injection", "dynamic evaluation / dispatch"),
    ("rb.exec", R(r"\b(system|exec|spawn|IO\.popen|Open3\.\w+|%x\(|`[^`]*#\{)"), "command_injection", "process execution"),
    ("rb.deserialize", R(r"Marshal\.load|YAML\.(load|unsafe_load)\b(?!_file\s*\(.*safe)|Oj\.load|JSON\.load\("), "deserialization", "unsafe deserialization"),
    ("rb.sql", R(r"\b(find_by_sql|where|order|pluck|select|group|having|joins|exists\?)\(\s*[\"'][^\"']*#\{|\.(order|where)\(\s*params"), "sql_injection", "SQL with interpolation"),
    ("rb.xss", R(r"\.html_safe\b|\braw\(|<%==|sanitize\(.*tags"), "xss", "escaping bypass"),
    ("rb.csrf", R(r"skip_before_action\s+:verify_authenticity_token|protect_from_forgery\s+except|permit!"), "csrf", "CSRF/mass-assignment protection disabled"),
    ("rb.redirect", R(r"redirect_to\(?\s*params"), "open_redirect", "redirect to params"),
]

PHP = [
    ("php.eval", R(r"\b(eval|assert|create_function)\s*\(|preg_replace\s*\(\s*[\"'].*\/e[\"']"), "code_injection", "dynamic code execution"),
    ("php.exec", R(r"\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|`[^`]*\$"), "command_injection", "process execution"),
    ("php.deserialize", R(r"\bunserialize\s*\(|phar://"), "deserialization", "unsafe deserialization"),
    ("php.include", R(r"\b(include|require)(_once)?\s*\(?\s*\$"), "code_injection", "dynamic include (LFI/RFI)"),
    ("php.sql", R(r"(mysqli?_query|->query|->exec|pg_query)\s*\([^)]*\$"), "sql_injection", "SQL with variables"),
    ("php.xss", R(r"\becho\s+\$_(GET|POST|REQUEST|COOKIE)|print\s+\$_(GET|POST)"), "xss", "reflected output"),
    ("php.file", R(r"\b(file_get_contents|fopen|readfile|file_put_contents|unlink|move_uploaded_file)\s*\(\s*\$"), "path_traversal", "file access with variable path"),
    ("php.extract", R(r"\bextract\s*\(\s*\$_|parse_str\s*\(\s*\$[^,]+\)\s*;"), "code_injection", "variable overwrite"),
]

CSHARP = [
    ("cs.exec", R(r"Process\.Start\(|new\s+ProcessStartInfo\("), "command_injection", "process execution"),
    ("cs.sql", R(r"new\s+SqlCommand\(\s*(\$\"|\"[^\"]*\"\s*\+)|ExecuteSqlRaw\(|FromSqlRaw\(\s*\$\"|CommandText\s*=\s*(\$\"|\"[^\"]*\"\s*\+)"), "sql_injection", "SQL built from strings"),
    ("cs.deserialize", R(r"BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|TypeNameHandling\.(All|Auto|Objects|Arrays)|SimpleTypeResolver"), "deserialization", "unsafe deserialization"),
    ("cs.xxe", R(r"DtdProcessing\.Parse|XmlResolver\s*=\s*new|new\s+XmlTextReader\("), "xxe", "XML entity processing"),
    ("cs.xss", R(r"Html\.Raw\(|@Html\.Raw|new\s+HtmlString\("), "xss", "unencoded output"),
    ("cs.tls", R(r"ServerCertificate(Custom)?ValidationCallback|RemoteCertificateValidationCallback|=>\s*true\s*;"), "tls_verification", "certificate validation override"),
    ("cs.crypto", R(r"\b(MD5|SHA1|DES|TripleDES|RC2)\.Create\(|new\s+Random\(|CipherMode\.ECB"), "crypto", "weak crypto / RNG"),
    ("cs.path", R(r"Path\.Combine\(|File\.(ReadAll\w*|WriteAll\w*|Open\w*|Delete|Copy|Move)\("), "path_traversal", "filesystem access"),
    ("cs.authz", R(r"\[AllowAnonymous\]"), "authorization", "anonymous access"),
]

SHELL = [
    ("sh.pipe_shell", R(r"(curl|wget|fetch|iwr|Invoke-WebRequest)\b[^|]*\|\s*(sudo\s+)?(ba|z|k)?sh\b|\b(iex|Invoke-Expression)\b"), "supply_chain", "remote script piped to an interpreter"),
    ("sh.eval", R(r"^\s*eval\s|\$\(\s*echo\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64\s+-d"), "code_injection", "eval / decoded payload"),
    ("sh.revshell", R(r"/dev/tcp/|\bnc\s+(-\w+\s+)*-e\b|\bbash\s+-i\b|mkfifo\s+/tmp/"), "backdoor", "reverse-shell pattern"),
    ("sh.perm", R(r"chmod\s+(-R\s+)?(777|666|a\+w|o\+w)\b|chmod\s+[ug]?\+s\b"), "security_misconfiguration", "dangerous permissions"),
    ("sh.tls", R(r"curl\s[^#\n]*\s(-k|--insecure)\b|wget\s[^#\n]*--no-check-certificate"), "tls_verification", "TLS verification disabled"),
]

DOCKER = [
    ("docker.pipe_shell", R(r"(curl|wget)\b[^|]*\|\s*(ba)?sh\b"), "supply_chain", "remote script piped to a shell at build time"),
    ("docker.add_url", R(r"^\s*ADD\s+https?://"), "supply_chain", "ADD from a URL (unpinned, unverified download)"),
    ("docker.secret_env", R(r"^\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE)\w*\s*="), "secrets_exposure", "secret baked into image"),
    ("docker.root", R(r"--privileged|^\s*USER\s+(root|0)\s*$"), "security_misconfiguration", "privileged/root container"),
]

IAC = [
    ("iac.open_cidr", R(r"0\.0\.0\.0/0|::/0"), "security_misconfiguration", "open to the internet"),
    ("iac.k8s_priv", R(r"privileged\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|allowPrivilegeEscalation\s*:\s*true|runAsUser\s*:\s*0\b|hostPath\s*:"), "security_misconfiguration", "privileged workload"),
    ("iac.public", R(r"publicly_accessible\s*=\s*true|acl\s*=\s*\"public-read(-write)?\"|block_public_acls\s*=\s*false|\"Principal\"\s*:\s*\"\*\""), "security_misconfiguration", "public resource"),
    ("iac.wildcard_iam", R(r"\"Action\"\s*:\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"\s*\]|\"Resource\"\s*:\s*\"\*\""), "authorization", "wildcard IAM"),
    ("iac.encryption_off", R(r"encrypted\s*=\s*false|storage_encrypted\s*=\s*false|enable_ssl\s*=\s*false|sslmode=disable"), "crypto", "encryption disabled"),
]

LANG_TABLES = {
    "go": (GO, GO_SOURCES),
    "python": (PYTHON, PY_SOURCES),
    "javascript": (JS, JS_SOURCES),
    "typescript": (JS, JS_SOURCES),
    "java": (JAVA, JAVA_SOURCES),
    "kotlin": (JAVA, JAVA_SOURCES),
    "scala": (JAVA, JAVA_SOURCES),
    "c": (C_CPP, None),
    "cpp": (C_CPP, None),
    "objc": (C_CPP, None),
    "rust": (RUST, None),
    "ruby": (RUBY, None),
    "php": (PHP, None),
    "csharp": (CSHARP, None),
    "shell": (SHELL, None),
    "dockerfile": (DOCKER, None),
    "terraform": (IAC, None),
    "hcl": (IAC, None),
    "yaml": (IAC, None),
}

_COMMENT_ONLY = re.compile(r"^\s*(//|#|/\*|\*|--|;)")


def scan_sinks(path: str, lang: str, added: list[tuple[int, str]], max_per_file: int = 25) -> list[Signal]:
    table = LANG_TABLES.get(lang)
    if not table:
        return []
    rules, sources = table
    out: list[Signal] = []
    seen: set[str] = set()
    for lineno, text in added:
        if len(out) >= max_per_file:
            break
        if _COMMENT_ONLY.match(text) and not text.lstrip().startswith(("//go:", "// #cgo", "//#cgo")):
            continue
        for rule, rx, cat, note in rules:
            if rx.search(text):
                key = f"{rule}:{lineno}"
                if key in seen:
                    continue
                seen.add(key)
                out.append(Signal(rule, "hint", cat, "info", path, lineno, note, snippet=text.strip()[:200]))
        if sources is not None and sources.search(text):
            out.append(Signal(f"{lang}.input_source", "hint", "input_validation", "info", path, lineno,
                              "untrusted input enters here", snippet=text.strip()[:200]))
    return out[:max_per_file]
