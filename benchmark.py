import json
from detector import scan_code

TEST_SAMPLES = [
    {
        "id": 1,
        "name": "SQL Injection - String Concatenation",
        "expected": "sql-injection",
        "code": """
def get_user(user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    return cursor.fetchone()
"""
    },
    {
        "id": 2,
        "name": "SQL Injection - Format String",
        "expected": "sql-injection",
        "code": """
def login(username, password):
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
"""
    },
    {
        "id": 3,
        "name": "XSS - innerHTML",
        "expected": "xss",
        "code": """
function showMessage(userInput) {
    document.getElementById('output').innerHTML = userInput;
}
"""
    },
    {
        "id": 4,
        "name": "XSS - document.write",
        "expected": "xss",
        "code": """
function displayName(name) {
    document.write('<h1>Welcome ' + name + '</h1>');
}
"""
    },
    {
        "id": 5,
        "name": "Hardcoded Password",
        "expected": "hardcoded-secrets",
        "code": """
def connect_db():
    password = "supersecret123"
    conn = psycopg2.connect(host="localhost", password=password)
    return conn
"""
    },
    {
        "id": 6,
        "name": "Hardcoded API Key",
        "expected": "hardcoded-secrets",
        "code": """
def call_api():
    api_key = "sk-abc123xyz789secret"
    headers = {"Authorization": f"Bearer {api_key}"}
    return requests.get(url, headers=headers)
"""
    },
    {
        "id": 7,
        "name": "Command Injection - os.system",
        "expected": "command-injection",
        "code": """
def ping_host(hostname):
    os.system("ping " + hostname)
"""
    },
    {
        "id": 8,
        "name": "Command Injection - subprocess shell",
        "expected": "command-injection",
        "code": """
def run_command(user_input):
    subprocess.run(user_input, shell=True)
"""
    },
    {
        "id": 9,
        "name": "Path Traversal",
        "expected": "path-traversal",
        "code": """
def read_file(filename):
    with open("/var/www/" + filename) as f:
        return f.read()
"""
    },
    {
        "id": 10,
        "name": "Insecure Deserialization - pickle",
        "expected": "insecure-deserialization",
        "code": """
def load_data(data):
    return pickle.loads(data)
"""
    },
    {
        "id": 11,
        "name": "Weak Cryptography - MD5",
        "expected": "weak-cryptography",
        "code": """
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
"""
    },
    {
        "id": 12,
        "name": "Weak Cryptography - SHA1",
        "expected": "weak-cryptography",
        "code": """
def generate_token(user_id):
    return hashlib.sha1(str(user_id).encode()).hexdigest()
"""
    },
    {
        "id": 13,
        "name": "Insecure Random",
        "expected": "insecure-random",
        "code": """
def generate_session_token():
    return str(random.randint(100000, 999999))
"""
    },
    {
        "id": 14,
        "name": "XXE Injection",
        "expected": "xxe",
        "code": """
def parse_xml(xml_data):
    tree = xml.etree.ElementTree.parse(xml_data)
    return tree.getroot()
"""
    },
    {
        "id": 15,
        "name": "Open Redirect",
        "expected": "open-redirect",
        "code": """
def login_redirect(request):
    next_url = request.GET.get('next')
    return redirect(request.GET.get('next', '/'))
"""
    },
    {
        "id": 16,
        "name": "Insecure Deserialization - yaml",
        "expected": "insecure-deserialization",
        "code": """
def load_config(config_data):
    return yaml.load(config_data)
"""
    },
    {
        "id": 17,
        "name": "SQL Injection - ORM Raw Query",
        "expected": "sql-injection",
        "code": """
def search_users(search_term):
    query = "SELECT * FROM users WHERE name LIKE '%" + search_term + "%'"
    return db.execute(query)
"""
    },
    {
        "id": 18,
        "name": "XSS - Template Injection",
        "expected": "xss",
        "code": """
@app.route('/hello')
def hello():
    name = request.args.get('name')
    return render_template_string('<h1>Hello ' + name + '</h1>')
"""
    },
    {
        "id": 19,
        "name": "Command Injection - eval",
        "expected": "command-injection",
        "code": """
def calculate(expression):
    result = eval(input("Enter expression: "))
    return result
"""
    },
    {
        "id": 20,
        "name": "Safe Code - No Vulnerability",
        "expected": "none",
        "code": """
def get_user(user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()
"""
    }
]

def run_benchmark():
    print("🚀 Starting Security Detector Benchmark...")
    print("=" * 50)
    
    results = []
    passed = 0
    failed = 0
    
    for sample in TEST_SAMPLES:
        print(f"\n🔍 Test {sample['id']}/20: {sample['name']}")
        
        result = scan_code(sample["code"])
        
        detected_types = [v["type"] for v in result["vulnerabilities"]]
        
        if sample["expected"] == "none":
            success = len(result["vulnerabilities"]) == 0
        else:
            success = sample["expected"] in detected_types
        
        if success:
            passed += 1
            status = "✅ PASSED"
        else:
            failed += 1
            status = "❌ FAILED"
        
        print(f"{status} — Expected: {sample['expected']} | Detected: {detected_types}")
        
        results.append({
            "id": sample["id"],
            "name": sample["name"],
            "expected": sample["expected"],
            "detected": detected_types,
            "vulnerabilities": result["vulnerabilities"],
            "status": status,
            "passed": success
        })
    
    print("\n" + "=" * 50)
    print("📊 BENCHMARK RESULTS")
    print("=" * 50)
    print(f"✅ Passed: {passed}/20")
    print(f"❌ Failed: {failed}/20")
    print(f"📈 Accuracy: {(passed/20)*100:.1f}%")
    print("=" * 50)
    
    with open("benchmark_results.json", "w") as f:
        json.dump({
            "passed": passed,
            "failed": failed,
            "accuracy": f"{(passed/20)*100:.1f}%",
            "results": results
        }, f, indent=2)
    
    print("💾 Results saved to benchmark_results.json")
    return passed, failed

if __name__ == "__main__":
    run_benchmark()