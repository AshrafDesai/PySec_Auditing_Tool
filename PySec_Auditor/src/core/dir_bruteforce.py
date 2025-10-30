import requests
from urllib.parse import urljoin

# small default wordlist; replace with larger wordlist file if needed
COMMON_PATHS = [
    "robots.txt", "admin/", "administrator/", "login", "wp-login.php", "backup.zip",
    ".env", ".git/", "config.php", "phpinfo.php"
]

def brute_paths(base_url, timeout=6):
    results = {}
    for p in COMMON_PATHS:
        target = urljoin(base_url.rstrip("/") + "/", p)
        try:
            r = requests.get(target, timeout=timeout, allow_redirects=True)
            results[p] = {"status": r.status_code, "length": len(r.content)}
        except Exception as e:
            results[p] = {"error": str(e)}
    return results
