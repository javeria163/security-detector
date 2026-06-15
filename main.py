import uvicorn
import os
import json
from dotenv import load_dotenv

load_dotenv()

# Add benchmark endpoint to api
from api import app
from fastapi.responses import JSONResponse

@app.get("/benchmark")
async def get_benchmark():
    try:
        with open("benchmark_results.json") as f:
            return JSONResponse(json.load(f))
    except:
        return JSONResponse({"error": "Run benchmark.py first"}, status_code=404)

if __name__ == "__main__":
    print("🛡️ Security Vulnerability Detector Starting...")
    print("🌐 Dashboard: http://localhost:8000")
    print("📚 API Docs: http://localhost:8000/docs")
    
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )