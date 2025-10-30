import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

class HttpClient:
    def __init__(self, timeout=10, retries=2, user_agent=None):
        self.timeout = timeout
        self.s = requests.Session()
        retry = Retry(
            total=retries,
            backoff_factor=0.3,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset(["GET", "POST", "HEAD", "OPTIONS"])
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.s.mount("https://", adapter)
        self.s.mount("http://", adapter)
        self.s.headers.update({
            "User-Agent": user_agent or "PySec-Auditor/1.0 (+https://example.com)"
        })

    def get(self, url, **kwargs):
        return self.s.get(url, timeout=self.timeout, allow_redirects=True, **kwargs)

    def head(self, url, **kwargs):
        return self.s.head(url, timeout=self.timeout, allow_redirects=True, **kwargs)

    def options(self, url, **kwargs):
        return self.s.options(url, timeout=self.timeout, allow_redirects=True, **kwargs)
