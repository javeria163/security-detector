import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from detector import scan_code
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(
    title="Security Vulnerability Detector",
    description="Paste any code — get CVE-mapped vulnerabilities and auto-generated patches",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)

class CodeInput(BaseModel):
    code: str
    language: str = "python"

@app.get("/")
async def root():
    return FileResponse("dashboard.html")

@app.post("/scan")
async def scan(input: CodeInput):
    print(f"📥 Scanning {input.language} code ({len(input.code)} chars)...")
    result = scan_code(input.code)
    print(f"✅ Found {result['total_vulnerabilities']} vulnerabilities")
    return result

@app.get("/health")
async def health():
    return {"status": "running", "model": "llama-3.3-70b-versatile"}