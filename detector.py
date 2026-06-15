import os
import json
import re
from groq import Groq
from dotenv import load_dotenv
from cve_database import get_cve_info

load_dotenv()

client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

def rule_based_scan(code: str) -> list:
    findings = []
    
    patterns = {
        "sql-injection": [
            r'execute\s*\(\s*["\'].*%s',
            r'execute\s*\(\s*f["\']',
            r'SELECT.*\+.*input',
            r'query\s*=\s*["\'].*\+',
            r'cursor\.execute\([^,)]*\+',
        ],
        "xss": [
            r'innerHTML\s*=',
            r'document\.write\(',
            r'eval\s*\(',
            r'\.html\(\s*\w*input',
            r'render_template_string.*request',
        ],
        "hardcoded-secrets": [
            r'password\s*=\s*["\'][^"\']{4,}["\']',
            r'secret\s*=\s*["\'][^"\']{4,}["\']',
            r'api_key\s*=\s*["\'][^"\']{4,}["\']',
            r'token\s*=\s*["\'][^"\']{4,}["\']',
            r'AWS_SECRET.*=.*["\'][^"\']{4,}["\']',
        ],
        "path-traversal": [
            r'open\s*\(\s*.*\+',
            r'open\s*\(\s*.*request',
            r'os\.path\.join.*request',
            r'send_file.*request',
        ],
        "command-injection": [
            r'os\.system\s*\(',
            r'subprocess\.call\s*\(.*shell\s*=\s*True',
            r'subprocess\.run\s*\(.*shell\s*=\s*True',
            r'exec\s*\(\s*.*input',
            r'eval\s*\(\s*.*input',
        ],
        "insecure-deserialization": [
            r'pickle\.loads\s*\(',
            r'yaml\.load\s*\([^,)]*\)',
            r'marshal\.loads\s*\(',
        ],
        "weak-cryptography": [
            r'md5\s*\(',
            r'sha1\s*\(',
            r'DES\s*\(',
            r'hashlib\.md5',
            r'hashlib\.sha1',
        ],
        "insecure-random": [
            r'random\.random\s*\(',
            r'random\.randint\s*\(',
            r'random\.choice\s*\(',
        ],
        "xxe": [
            r'xml\.etree\.ElementTree\.parse',
            r'lxml\.etree\.parse',
            r'minidom\.parseString',
        ],
        "open-redirect": [
            r'redirect\s*\(\s*request',
            r'HttpResponseRedirect\s*\(\s*request',
        ]
    }
    
    lines = code.split('\n')
    for vuln_type, pattern_list in patterns.items():
        for pattern in pattern_list:
            for i, line in enumerate(lines):
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append({
                        "type": vuln_type,
                        "line": i + 1,
                        "code": line.strip()
                    })
    
    return findings

def llm_analyze(code: str, rule_findings: list) -> list:
    findings_text = "\n".join([
        f"Line {f['line']}: {f['type']} — {f['code']}"
        for f in rule_findings
    ]) if rule_findings else "No rule-based findings"

    prompt = f"""Analyze this code for security vulnerabilities.

Rule-based scanner found:
{findings_text}

Code to analyze:
{code[:3000]}

Return ONLY a JSON array like this:
[
  {{
    "type": "sql-injection",
    "line": 5,
    "severity": "CRITICAL",
    "description": "User input directly concatenated into SQL query",
    "vulnerable_code": "query = 'SELECT * FROM users WHERE id = ' + user_id",
    "fixed_code": "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))"
  }}
]

Types: sql-injection, xss, hardcoded-secrets, path-traversal, command-injection, insecure-deserialization, weak-cryptography, insecure-random, xxe, open-redirect

If no vulnerabilities found, return empty array: []
Return ONLY the JSON array, nothing else."""

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        temperature=0.0,
        max_tokens=2000
    )
    
    text = response.choices[0].message.content.strip()
    text = text.replace("```json", "").replace("```", "").strip()
    
    try:
        return json.loads(text)
    except:
        return []

def scan_code(code: str) -> dict:
    print("🔍 Running rule-based scan...")
    rule_findings = rule_based_scan(code)
    
    print("🧠 Running LLM analysis...")
    llm_findings = llm_analyze(code, rule_findings)
    
    vulnerabilities = []
    seen = set()
    
    for finding in llm_findings:
        key = f"{finding['type']}-{finding.get('line', 0)}"
        if key not in seen:
            seen.add(key)
            cve_info = get_cve_info(finding['type'])
            vulnerabilities.append({
                **finding,
                "cve": cve_info["cve"],
                "cvss": cve_info["cvss"],
                "fix_description": cve_info["fix"]
            })
    
    return {
        "total_vulnerabilities": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
        "severity_summary": {
            "CRITICAL": len([v for v in vulnerabilities if v.get("severity") == "CRITICAL"]),
            "HIGH": len([v for v in vulnerabilities if v.get("severity") == "HIGH"]),
            "MEDIUM": len([v for v in vulnerabilities if v.get("severity") == "MEDIUM"]),
            "LOW": len([v for v in vulnerabilities if v.get("severity") == "LOW"])
        }
    }