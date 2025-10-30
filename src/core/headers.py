import requests

def scan_headers(url, timeout=10):
    """
    Return a dict with status, found_headers (list), and missing_headers (list of dicts)
    """
    required_headers = {
        "Strict-Transport-Security": "Prevents HTTP downgrade attacks (HSTS)",
        "X-Frame-Options": "Prevents clickjacking",
        "X-Content-Type-Options": "Prevents MIME type sniffing",
        "Referrer-Policy": "Controls referrer info leakage",
        "Content-Security-Policy": "Prevents XSS and data injection",
        "Permissions-Policy": "Controls access to browser features"
    }
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True)
        headers = {k: v for k, v in r.headers.items()}
        found = list(headers.keys())
        missing = []
        for h, reason in required_headers.items():
            if h not in headers:
                missing.append({"header": h, "reason": reason})
        return {"status": r.status_code, "found_headers": found, "missing_headers": missing}
    except Exception as e:
        return {"error": str(e)}
