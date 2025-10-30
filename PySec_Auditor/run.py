#!/usr/bin/env python3
import requests, csv, json, os
from datetime import datetime
from src.core import traversal, sqli, xss, dir_bruteforce, # headers etc. may exist
    headers as hdr_mod, tls as tls_mod, cookies as ck_mod, cors as cors_mod

# above import line split for readability; ensure your src/core has the modules

def write_csv(filename, data):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    with open(filename, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Section", "Finding", "Details"])
        # flatten data
        for k, v in data.items():
            if isinstance(v, list):
                for item in v:
                    w.writerow([k, item, ""])
            else:
                w.writerow([k, json.dumps(v, ensure_ascii=False)])
    print("[+] Report saved as", filename)

def write_json(filename, data):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print("[+] JSON saved as", filename)

def run_scan(target):
    out = {"url": target, "timestamp": datetime.utcnow().isoformat() + "Z"}
    try:
        resp = requests.get(target, timeout=10)
        out["status_code"] = resp.status_code
    except Exception as e:
        out["error"] = str(e)
        return out

    # headers
    try:
        header_res = hdr_mod.scan_headers(target)
        out["headers"] = header_res
    except Exception as e:
        out["headers_error"] = str(e)

    # tls
    try:
        tls_res = tls_mod.check_tls(target)
        out["tls"] = tls_res
    except Exception as e:
        out["tls_error"] = str(e)

    # cookies
    try:
        ck_res = ck_mod.analyze_cookies(target)
        out["cookies"] = ck_res
    except Exception:
        out["cookies_error"] = "cookies check error"

    # cors
    try:
        cors_res = cors_mod.check_cors_and_exposure(target)
        out["cors"] = cors_res
    except Exception:
        out["cors_error"] = "cors check error"

    # traversal
    try:
        trav = traversal.test_traversal(target)
        out["traversal"] = trav
    except Exception as e:
        out["traversal_error"] = str(e)

    # sqli
    try:
        s = sqli.test_sqli(target)
        out["sqli"] = s
    except Exception as e:
        out["sqli_error"] = str(e)

    # xss
    try:
        x = xss.test_xss_reflection(target)
        out["xss"] = x
    except Exception as e:
        out["xss_error"] = str(e)

    # dir bruteforce
    try:
        d = dir_bruteforce.brute_paths(target)
        out["dir_bruteforce"] = d
    except Exception as e:
        out["dir_bruteforce_error"] = str(e)

    return out

def main():
    target = input("Enter target URL: ").strip()
    if not target:
        print("No target specified")
        return
    print("Running full scan on", target)
    report = run_scan(target)
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    csvfile = os.path.join("PySec_Auditor", "reports", f"security_report_{timestamp}.csv")
    jsonfile = os.path.join("PySec_Auditor", "reports", f"security_report_{timestamp}.json")
    write_csv(csvfile, report)
    write_json(jsonfile, report)
    print("Scan done. Reports written to reports/")

if __name__ == "__main__":
    main()
