"""Shared finding taxonomy: categories, families, severities."""

from __future__ import annotations

CATEGORIES = [
    "sql_injection", "command_injection", "code_injection", "template_injection", "xss", "xxe",
    "path_traversal", "ssrf", "open_redirect", "request_smuggling", "deserialization",
    "authentication", "authorization", "idor", "session_management", "csrf", "cors",
    "crypto", "insecure_randomness", "tls_verification", "signature_verification",
    "secrets_exposure", "information_disclosure",
    "memory_safety", "integer_overflow", "race_condition",
    "input_validation", "security_misconfiguration", "denial_of_service",
    "supply_chain", "ci_cd", "backdoor", "malicious_code", "data_exfiltration", "obfuscation",
    "hidden_unicode", "reviewer_manipulation",
    "other",
]

FAMILY = {
    **{c: "injection" for c in ("sql_injection", "command_injection", "code_injection", "template_injection", "xss", "xxe")},
    "path_traversal": "path",
    "ssrf": "request", "open_redirect": "request", "request_smuggling": "request",
    "deserialization": "deserialization",
    **{c: "access" for c in ("authentication", "authorization", "idor", "session_management", "csrf", "cors")},
    **{c: "crypto" for c in ("crypto", "insecure_randomness", "tls_verification", "signature_verification")},
    "secrets_exposure": "disclosure", "information_disclosure": "disclosure",
    "memory_safety": "memory", "integer_overflow": "memory", "race_condition": "memory",
    "input_validation": "misc", "security_misconfiguration": "misc", "denial_of_service": "dos", "other": "misc",
    **{c: "malicious" for c in ("supply_chain", "ci_cd", "backdoor", "malicious_code", "data_exfiltration",
                                "obfuscation", "hidden_unicode", "reviewer_manipulation")},
}

MALICIOUS_CATEGORIES = {"backdoor", "malicious_code", "data_exfiltration", "obfuscation", "hidden_unicode",
                        "reviewer_manipulation"}

DEFAULT_CWE = {
    "sql_injection": "CWE-89", "command_injection": "CWE-78", "code_injection": "CWE-94",
    "template_injection": "CWE-1336", "xss": "CWE-79", "xxe": "CWE-611", "path_traversal": "CWE-22",
    "ssrf": "CWE-918", "open_redirect": "CWE-601", "deserialization": "CWE-502",
    "authentication": "CWE-287", "authorization": "CWE-862", "idor": "CWE-639", "session_management": "CWE-384",
    "csrf": "CWE-352", "cors": "CWE-942", "crypto": "CWE-327", "insecure_randomness": "CWE-338",
    "tls_verification": "CWE-295", "signature_verification": "CWE-347", "request_smuggling": "CWE-444", "secrets_exposure": "CWE-798", "information_disclosure": "CWE-200",
    "memory_safety": "CWE-119", "integer_overflow": "CWE-190", "race_condition": "CWE-362",
    "input_validation": "CWE-20", "security_misconfiguration": "CWE-16", "denial_of_service": "CWE-400",
    "supply_chain": "CWE-1357", "ci_cd": "CWE-1395", "backdoor": "CWE-506", "malicious_code": "CWE-506",
    "data_exfiltration": "CWE-200", "obfuscation": "CWE-506", "hidden_unicode": "CWE-1007",
    "reviewer_manipulation": "CWE-506", "other": "",
}

SEVERITIES = ["critical", "high", "medium", "low"]
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CONF_RANK = {"high": 3, "medium": 2, "low": 1}
CONF_VALUE = {"high": 0.9, "medium": 0.65, "low": 0.35}

# GitHub code scanning reads "security-severity" (0.0-10.0) to bucket alerts.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def family(category: str) -> str:
    return FAMILY.get(category, "misc")


# Common names from other taxonomies (advisories, CWE titles, other tools) mapped onto ours.
ALIASES = {
    "missing_authorization": "authorization", "broken_access_control": "authorization",
    "access_control": "authorization", "privilege_escalation": "authorization",
    "authentication_bypass": "authentication", "auth_bypass": "authentication",
    "improper_authentication": "authentication", "jwt": "authentication",
    "unvalidated_url": "ssrf", "url_validation": "ssrf",
    "http_request_smuggling": "request_smuggling", "smuggling": "request_smuggling",
    "signature_bypass": "signature_verification", "improper_verification_of_signature": "signature_verification",
    "out_of_bounds_read": "memory_safety", "out_of_bounds_write": "memory_safety", "buffer_overflow": "memory_safety",
    "use_after_free": "memory_safety", "nil_dereference": "denial_of_service",
    "toctou": "race_condition", "resource_exhaustion": "denial_of_service", "uncontrolled_resource_consumption": "denial_of_service",
    "hardcoded_credentials": "secrets_exposure", "hardcoded_secret": "secrets_exposure", "credential_leak": "secrets_exposure",
    "argument_injection": "command_injection", "os_command_injection": "command_injection",
    "ldap_injection": "code_injection", "nosql_injection": "sql_injection", "header_injection": "request_smuggling",
    "crlf_injection": "request_smuggling", "ssti": "template_injection", "zip_slip": "path_traversal",
    "symlink": "path_traversal", "insecure_deserialization": "deserialization", "weak_crypto": "crypto",
    "certificate_validation": "tls_verification", "trojan_source": "hidden_unicode", "prompt_injection": "reviewer_manipulation",
}


def normalize_category(cat: str) -> str:
    c = (cat or "").strip().lower().replace("-", "_").replace(" ", "_")
    c = ALIASES.get(c, c)
    return c if c in FAMILY else "other"
