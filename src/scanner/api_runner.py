"""
run_scan(target) wrapper used by FastAPI to run checks and save JSON reports.

Saves each JSON report to PySec_Auditor/reports/security_report_<timestamp>.json
and returns the report dict with an additional "report_file" field.
"""
from datetime import datetime
import json
import os
import traceback

# import core modules (assumes src/core/* exist)
from src.core import headers as hdr_mod
from src.core import tls as tls_mod
from src.core import traversal as trav_mod
from src.core import sqli as sqli_mod
from src.core import xss as xss_mod
from src.core import dir_bruteforce as dbf_mod
from src.core import cors as cors_mod
from src.core import cookies as ck_mod

REPORTS_DIR = os.path.join("PySec_Auditor", "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

def run_scan(target):
    report = {"target": target, "timestamp": datetime.utcnow().isoformat() + "Z"}
    try:
        # headers
        try:
            report["headers"] = hdr_mod.scan_headers(target)
        except Exception as e:
            report["headers_error"] = str(e)

        # tls
        try:
            report["tls"] = tls_mod.check_tls(target)
        except Exception as e:
            report["tls_error"] = str(e)

        # traversal
        try:
            report["traversal"] = trav_mod.test_traversal(target)
        except Exception as e:
            report["traversal_error"] = str(e)

        # sqli
        try:
            report["sqli"] = sqli_mod.test_sqli(target)
        except Exception as e:
            report["sqli_error"] = str(e)

        # xss reflection
        try:
            report["xss"] = xss_mod.test_xss_reflection(target)
        except Exception as e:
            report["xss_error"] = str(e)

        # dir bruteforce
        try:
            report["dir_bruteforce"] = dbf_mod.brute_paths(target)
        except Exception as e:
            report["dir_bruteforce_error"] = str(e)

        # cors
        try:
            report["cors"] = cors_mod.check_cors_and_exposure(target)
        except Exception as e:
            report["cors_error"] = str(e)

        # cookies
        try:
            report["cookies"] = ck_mod.analyze_cookies(target)
        except Exception as e:
            report["cookies_error"] = str(e)

    except Exception:
        report["fatal_error"] = traceback.format_exc()

    # Save a JSON copy of the report
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"security_report_{timestamp}.json"
    filepath = os.path.join(REPORTS_DIR, filename)
    try:
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        report["report_file"] = filename
    except Exception as e:
        report["report_save_error"] = str(e)

    return report
