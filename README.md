# 🧠 PySec Auditing Tool

A modular **Web Application Security Auditing Framework** built with **FastAPI** and **Python**,  
designed to help ethical hackers, auditors, and DevSecOps professionals identify common web vulnerabilities efficiently.

---

## 🚀 Features

- 🔍 **Header Security Check** — Detects missing headers like CSP, X-Frame-Options, etc.  
- 🔒 **TLS Certificate Scanner** — Fetches SSL/TLS details and expiration dates.  
- 🧱 **Directory Brute Force** — Scans for sensitive files & folders (`.env`, `/admin/`, `/backup.zip`, etc.).  
- ⚙️ **SQL Injection Test** — Injects common payloads and observes responses safely.  
- 🧼 **XSS Reflection Test** — Checks for reflected cross-site scripting vulnerabilities.  
- 🌐 **CORS & Cookie Analysis** — Evaluates origin policies and session cookie protection.  
- 💡 **File Traversal Detection** — Probes for `../` traversal vulnerabilities.  
- 🧰 **FastAPI Web UI** — Clean and responsive dashboard for managing scans.  
- 📅 **Automated Reports** — Generates timestamped JSON & CSV reports.

---

## 🧩 Folder Structure

PySec_Audit_Tool/
│
├── app/
│ ├── main.py # FastAPI entry point
│ ├── templates/ # Jinja2 HTML templates
│ └── static/ # Static assets (CSS/JS)
│
├── src/
│ ├── core/ # Core vulnerability modules
│ │ ├── headers.py
│ │ ├── tls.py
│ │ ├── traversal.py
│ │ ├── sqli.py
│ │ ├── xss.py
│ │ ├── cookies.py
│ │ └── cors.py
│ └── scanner/ # API orchestrator and runners
│ └── api_runner.py
│
├── tests/ # Unit tests
├── document/ # Scan reports & exports
├── run.py # CLI launcher
├── run_scan.ps1 # PowerShell automation script
├── requirements.txt
├── .gitignore
└── README.md


---

## ⚙️ Installation

```bash
# Clone the repository
git clone https://github.com/AshrafDesai/PySec_Auditing_Tool.git
cd PySec_Auditing_Tool

# Create and activate a virtual environment
python -m venv venv
.\venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

uvicorn app.main:app --reload --host 127.0.0.1 --port 8000


📊 Example Output

{
  "target": "https://www.surfatechintegratedsolutions.com/",
  "headers": {
    "missing_headers": ["X-Frame-Options", "Content-Security-Policy"]
  },
  "tls": {
    "issuer": "Let's Encrypt",
    "valid_to": "2025-12-24"
  },
  "dir_bruteforce": {
    "admin/": 200,
    "robots.txt": 200
  }
}
🧠 Future Enhancements

🚀 Add subdomain enumeration

🧩 Integrate OWASP Top 10 coverage

🕵️‍♂️ Add active vulnerability exploitation simulator

📈 Interactive dashboards with historical reports

🧑‍💻 Author

Ashraf Desai
💼 Ethical Hacker | Security Analyst | Developer
🔗 GitHub

📜 License

This project is licensed under the MIT License — feel free to use and modify with credit.