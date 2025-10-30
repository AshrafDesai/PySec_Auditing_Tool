import requests
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from bs4 import BeautifulSoup

# simple XSS payloads (reflective checks)
PAYLOADS = [
    "<script>__xss_test__</script>",
    "\"><script>__xss_test__</script>",
    "\'><script>__xss_test__</script>",
    "<img src=x onerror=alert(1) />",
]

def test_xss_reflection(url, timeout=8):
    parsed = urlparse(url)
    qs = dict(parse_qsl(parsed.query))
    results = {}

    if not qs:
        return {"note": "no_query_parameters"}

    for param in list(qs.keys()):
        orig = qs[param]
        results[param] = []
        for payload in PAYLOADS:
            qs[param] = payload
            new_q = urlencode(qs)
            new_url = urlunparse(parsed._replace(query=new_q))
            try:
                r = requests.get(new_url, timeout=timeout, allow_redirects=True)
                body = r.text or ""
                # naive reflection detection: payload string present in body
                reflected = "__xss_test__" in body or payload in body
                # extra: try to detect if payload appears inside script/tag context (basic)
                soup = BeautifulSoup(body, "html.parser")
                scripts = "".join([s.get_text() for s in soup.find_all("script")])
                script_reflect = "__xss_test__" in scripts
                results[param].append({
                    "payload": payload,
                    "url": new_url,
                    "status": r.status_code,
                    "length": len(body),
                    "reflected": reflected,
                    "script_reflection": script_reflect
                })
            except Exception as e:
                results[param].append({"payload": payload, "url": new_url, "error": str(e)})
        qs[param] = orig
    return results
