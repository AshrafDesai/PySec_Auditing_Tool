from pathlib import Path
import json
from datetime import datetime

TEMPLATE = """<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>PySec Auditor Report - {target}</title>
  <style>
    body{font-family:inter, system-ui, Arial, sans-serif; padding:20px; line-height:1.5}
    pre{{background:#f6f8fa;padding:12px;border-radius:6px;overflow:auto}}
    h1,h2{{color:#0b568f}}
    .meta{{color:#666;font-size:0.9rem}}
  </style>
</head>
<body>
  <h1>Report: {target}</h1>
  <div class="meta">Generated: {generated}</div>
  <h2>TLS</h2>
  <pre>{tls}</pre>
  <h2>Headers</h2>
  <pre>{headers}</pre>
  <h2>Cookies</h2>
  <pre>{cookies}</pre>
  <h2>CORS & Probes</h2>
  <pre>{cors}</pre>
  <h2>Traversal Tests</h2>
  <pre>{traversal}</pre>
</body>
</html>
"""

def dump(report: dict, filename: str):
    content = TEMPLATE.format(
        target=report.get("target", ""),
        generated=datetime.utcnow().isoformat() + "Z",
        tls=json.dumps(report.get("tls"), indent=2, ensure_ascii=False),
        headers=json.dumps(report.get("headers"), indent=2, ensure_ascii=False),
        cookies=json.dumps(report.get("cookies"), indent=2, ensure_ascii=False),
        cors=json.dumps(report.get("cors"), indent=2, ensure_ascii=False),
        traversal=json.dumps(report.get("traversal"), indent=2, ensure_ascii=False),
    )
    p = Path(filename)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
