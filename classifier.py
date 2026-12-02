"""Lightweight keyword classifier for tagging vulnerability records."""
import re

# Order matters a little for the fallback "first match wins" tag, but we
# return every match found, not just one.
_PATTERNS: list[tuple[str, list[str]]] = [
    ("SQLi", [r"\bsql[\s_-]*inj", r"\bsqli\b", r"\bblind sql\b"]),
    ("XSS", [r"\bxss\b", r"cross[\s-]*site script"]),
    ("SSRF", [r"\bssrf\b", r"server[\s-]*side request forgery"]),
    ("IDOR", [r"\bidor\b", r"insecure direct object", r"broken object level auth", r"\bbola\b"]),
    ("RCE", [r"\brce\b", r"remote code exec", r"arbitrary code exec", r"command injection"]),
    ("XXE", [r"\bxxe\b", r"xml external entity"]),
    ("CSRF", [r"\bcsrf\b", r"cross[\s-]*site request forgery"]),
    ("Auth Bypass", [r"auth(entication)? bypass", r"privilege escalation", r"broken access control",
                      r"account takeover", r"\bato\b"]),
    ("Open Redirect", [r"open redirect"]),
    ("Path Traversal", [r"path traversal", r"directory traversal", r"\blfi\b", r"local file inclusion"]),
    ("Deserialization", [r"insecure deserial", r"\bdeserial"]),
    ("Subdomain Takeover", [r"subdomain takeover"]),
    ("Race Condition", [r"race condition"]),
    ("Clickjacking", [r"clickjack"]),
    ("Info Disclosure", [r"information disclosure", r"data (expos|leak)", r"sensitive (data|information) expos"]),
    ("DoS", [r"\bdos\b", r"denial of service"]),
    ("SSTI", [r"server[\s-]*side template injection", r"\bssti\b"]),
    ("Misconfiguration", [r"misconfigur", r"default credential", r"exposed (admin|panel|endpoint)"]),
]

_COMPILED = [(label, [re.compile(p, re.IGNORECASE) for p in pats]) for label, pats in _PATTERNS]


def classify(text: str) -> list[str]:
    """Return every vuln-class label whose patterns match the given text."""
    if not text:
        return []
    hits = []
    for label, patterns in _COMPILED:
        if any(p.search(text) for p in patterns):
            hits.append(label)
    return hits


def severity_emoji(severity: str | None, cvss: float | None = None) -> str:
    """Map a severity word or CVSS score to a quick-scan emoji."""
    s = (severity or "").lower()
    if s in ("critical",) or (cvss is not None and cvss >= 9.0):
        return "🔴"
    if s in ("high",) or (cvss is not None and cvss >= 7.0):
        return "🟠"
    if s in ("medium", "moderate") or (cvss is not None and cvss >= 4.0):
        return "🟡"
    if s in ("low",) or (cvss is not None and cvss >= 0.1):
        return "🟢"
    return "⚪"
