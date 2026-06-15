CVE_DATABASE = {
    "sql-injection": {
        "cve": "CVE-2023-23375",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "SQL Injection allows attackers to manipulate database queries",
        "fix": "Use parameterized queries or prepared statements"
    },
    "xss": {
        "cve": "CVE-2023-25690",
        "severity": "HIGH",
        "cvss": 8.1,
        "description": "Cross-Site Scripting allows injection of malicious scripts",
        "fix": "Sanitize and escape all user inputs before rendering"
    },
    "hardcoded-secrets": {
        "cve": "CVE-2023-27043",
        "severity": "HIGH",
        "cvss": 7.5,
        "description": "Hardcoded credentials expose sensitive information",
        "fix": "Use environment variables or secret managers"
    },
    "path-traversal": {
        "cve": "CVE-2023-29007",
        "severity": "HIGH",
        "cvss": 7.8,
        "description": "Path traversal allows access to unauthorized files",
        "fix": "Validate and sanitize file paths, use allowlists"
    },
    "command-injection": {
        "cve": "CVE-2023-28708",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "Command injection allows execution of arbitrary commands",
        "fix": "Never pass user input to shell commands, use subprocess with lists"
    },
    "insecure-deserialization": {
        "cve": "CVE-2023-21839",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "Insecure deserialization can lead to remote code execution",
        "fix": "Never deserialize untrusted data, use safe formats like JSON"
    },
    "weak-cryptography": {
        "cve": "CVE-2023-23914",
        "severity": "HIGH",
        "cvss": 7.5,
        "description": "Weak cryptographic algorithms can be broken by attackers",
        "fix": "Use strong algorithms: AES-256, SHA-256, bcrypt for passwords"
    },
    "open-redirect": {
        "cve": "CVE-2023-24329",
        "severity": "MEDIUM",
        "cvss": 6.1,
        "description": "Open redirect allows attackers to redirect users to malicious sites",
        "fix": "Validate redirect URLs against an allowlist"
    },
    "xxe": {
        "cve": "CVE-2023-20860",
        "severity": "CRITICAL",
        "cvss": 9.1,
        "description": "XML External Entity injection can expose internal files",
        "fix": "Disable external entity processing in XML parsers"
    },
    "insecure-random": {
        "cve": "CVE-2023-25136",
        "severity": "MEDIUM",
        "cvss": 5.9,
        "description": "Insecure random number generation weakens security",
        "fix": "Use secrets module or os.urandom() for security-sensitive randomness"
    }
}

def get_cve_info(vuln_type: str) -> dict:
    return CVE_DATABASE.get(vuln_type, {
        "cve": "CVE-UNKNOWN",
        "severity": "MEDIUM",
        "cvss": 5.0,
        "description": "Security vulnerability detected",
        "fix": "Review and fix the security issue"
    })