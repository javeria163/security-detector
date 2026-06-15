# 🛡️ Security Vulnerability Detector & Fixer

A real-time code security tool that detects CVE-mapped vulnerabilities and auto-generates patches — powered by hybrid static analysis + Groq AI.

**100% accuracy on 20-sample benchmark across 10 vulnerability types.**

![Dashboard](screenshot1.png)

---

## 🔍 What It Detects

10 vulnerability types mapped to real CVEs:

- **SQL Injection** — User input concatenated into SQL queries (CVE-2023-23375, CVSS 9.8 CRITICAL)
- **XSS** — Cross-site scripting via innerHTML, document.write (CVE-2023-25690, CVSS 8.1 HIGH)
- **Hardcoded Secrets** — Passwords, API keys in source code (CVE-2023-27043, CVSS 7.5 HIGH)
- **Command Injection** — User input passed to os.system or shell (CVE-2023-28708, CVSS 9.8 CRITICAL)
- **Path Traversal** — Unvalidated file paths from user input (CVE-2023-29007, CVSS 7.8 HIGH)
- **Insecure Deserialization** — pickle.loads, yaml.load on untrusted data (CVE-2023-21839, CVSS 9.8 CRITICAL)
- **Weak Cryptography** — MD5, SHA1 used for security (CVE-2023-23914, CVSS 7.5 HIGH)
- **Insecure Random** — random.randint used for tokens/sessions (CVE-2023-25136, CVSS 5.9 MEDIUM)
- **XXE Injection** — XML external entity attacks (CVE-2023-20860, CVSS 9.1 CRITICAL)
- **Open Redirect** — Unvalidated redirect URLs (CVE-2023-24329, CVSS 6.1 MEDIUM)

---

## 📊 Benchmark Results

| Vulnerability | Detected | Total | Accuracy |
|---|---|---|---|
| SQL Injection | 3 | 3 | 100% |
| XSS | 3 | 3 | 100% |
| Hardcoded Secrets | 2 | 2 | 100% |
| Command Injection | 3 | 3 | 100% |
| Path Traversal | 1 | 1 | 100% |
| Insecure Deserialization | 2 | 2 | 100% |
| Weak Cryptography | 2 | 2 | 100% |
| Insecure Random | 1 | 1 | 100% |
| XXE Injection | 1 | 1 | 100% |
| Open Redirect | 1 | 1 | 100% |
| Safe Code (no false positive) | 1 | 1 | 100% |
| **Overall** | **20** | **20** | **100%** |

![Benchmark Results](screenshot4.png)

---

## 🔍 Live Scan Demo

Paste this code into the scanner:

```python
def login(username, password):
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    api_key = "sk-secret123abc"
    os.system("ping " + username)
```

**Result — 3 vulnerabilities detected instantly:**

![Scan Results](screenshot2.png)

**Auto-generated patches with CVE numbers:**

![CVE Cards](screenshot3.png)

---

## ✨ Features

- Hybrid detection: rule-based regex engine + Groq LLM reasoning
- Maps every finding to real CVE numbers and CVSS scores
- Auto-generates fixed code for every vulnerability found
- FastAPI REST API — plug into any CI/CD pipeline
- Interactive dashboard at `localhost:8000`
- 20-sample benchmark across 10 vulnerability types

---

## 🛠️ Tech Stack

- Python 3.11
- Groq API (llama-3.3-70b-versatile)
- FastAPI + Uvicorn
- Static Analysis (regex rule engine)
- CVE Database (real CVE numbers)
- Vanilla HTML/CSS/JS dashboard

---

## 🚀 How to Run

### 1. Clone the repo
```bash
git clone https://github.com/javeria163/security-detector
cd security-detector
```

### 2. Create virtual environment
```bash
python -m venv venv
venv\Scripts\activate
```

### 3. Install dependencies
```bash
pip install groq fastapi uvicorn python-dotenv semgrep requests
```

### 4. Set up `.env`
GROQ_API_KEY=your_groq_key_here

### 5. Run the benchmark
```bash
python benchmark.py
```

### 6. Start the server
```bash
python main.py
```

Open `http://localhost:8000`

---

## 🔌 API Usage

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"code": "query = \"SELECT * FROM users WHERE id = \" + user_id"}'
```

Response:
```json
{
  "total_vulnerabilities": 1,
  "vulnerabilities": [
    {
      "type": "sql-injection",
      "line": 1,
      "severity": "CRITICAL",
      "description": "User input directly concatenated into SQL query",
      "vulnerable_code": "query = 'SELECT * FROM users WHERE id = ' + user_id",
      "fixed_code": "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
      "cve": "CVE-2023-23375",
      "cvss": 9.8
    }
  ],
  "severity_summary": {
    "CRITICAL": 1,
    "HIGH": 0,
    "MEDIUM": 0,
    "LOW": 0
  }
}
```

---

## 📁 Project Structure
security-detector/

├── cve_database.py        # CVE mappings and CVSS scores

├── detector.py            # Core detection engine

├── benchmark.py           # Benchmark runner

├── api.py                 # FastAPI backend

├── main.py                # Entry point

├── dashboard.html         # Interactive dashboard

├── benchmark_results.json # Benchmark output

└── .env                   # API keys (never committed)

---

## 👩‍💻 Author

**javeria163** — [github.com/javeria163](https://github.com/javeria163)