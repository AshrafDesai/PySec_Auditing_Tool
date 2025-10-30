import requests
from urllib.parse import urljoin

COMMON_PATHS = [
    "robots.txt", "admin/", "administrator/", "login", "wp-login.php",
    "backup.zip", ".env", ".git/", "config.php", "phpinfo.php"
]

def brute_paths(base_url, timeout=6):
    """
    Probe common paths and return dict { path: {status, length} }
    """
    out = {}
    for p in COMMON_PATHS:
        target = urljoin(base_url.rstrip("/") + "/", p)
        try:
            r = requests.get(target, timeout=timeout, allow_redirects=True)
            out[p] = {"status": r.status_code, "length": len(r.content)}
        except Exception as e:
            out[p] = {"error": str(e)}
    return out
