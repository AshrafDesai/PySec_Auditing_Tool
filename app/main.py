from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import asyncio
import os

# Import the runner that aggregates your checks
from src.scanner.api_runner import run_scan

app = FastAPI(title="PySec Auditor — Web UI")

# Serve static assets for the dashboard
app.mount("/static", StaticFiles(directory="app/static"), name="static")
# Serve saved JSON reports so they can be downloaded in the browser
reports_dir = os.path.join("PySec_Auditor", "reports")
os.makedirs(reports_dir, exist_ok=True)
app.mount("/reports", StaticFiles(directory=reports_dir), name="reports")

templates = Jinja2Templates(directory="app/templates")

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Dashboard page"""
    return templates.TemplateResponse("index.html", {"request": request})

@app.post("/api/scan")
async def api_scan(payload: dict):
    """
    Accepts JSON { "target": "https://example.com" }
    Runs run_scan in a background thread and returns the JSON result,
    including the saved report filename under 'report_file'.
    """
    target = payload.get("target")
    if not target:
        return JSONResponse({"error": "missing target"}, status_code=400)

    # run the blocking scan in a thread so the event loop is not blocked
    report = await asyncio.to_thread(run_scan, target)
    return JSONResponse(report)

@app.get("/api/reports")
async def list_reports():
    """List JSON report files created by the scanner (PySec_Auditor/reports)"""
    out = []
    if os.path.isdir(reports_dir):
        for f in sorted(os.listdir(reports_dir), reverse=True):
            if f.lower().endswith(".json"):
                out.append(f)
    return {"reports": out}
