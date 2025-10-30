import requests
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from bs4 import BeautifulSoup

PAYLOADS = [
    "<script>__xss_test__</script>",
    "\"'><script>__xss_test__</script>",
    "<img src=x onerror=alert(1)>"
]

def test_xss_reflection(url, timeout=8):
    """
    Injects simple reflective payloads into query parameters and checks if they appear in response.
    Returns dict per param with payload results.
    """
    parsed = urlparse(url)
    qs = dict(parse_qsl(parsed.query))
    if not qs:
        return {"note": "no_query_parameters"}

    results = {}
    for param in list(qs.keys()):
        orig = qs[param]
        results[param] = []
        for p in PAYLOADS:
            qs[param] = p
            new_q = urlencode(qs)
            new_url = urlunparse(parsed._replace(query=new_q))
            try:
                r = requests.get(new_url, timeout=timeout, allow_redirects=True)
                body = r.text or ""
                reflected = "__xss_test__" in body or p in body
                # check if reflected inside <script>
                soup = BeautifulSoup(body, "html.parser")
                scripts_text = "".join([s.get_text() for s in soup.find_all("script")])
                script_reflect = "__xss_test__" in scripts_text
                results[param].append({
                    "payload": p,
                    "url": new_url,
                    "status": r.status_code,
                    "length": len(body),
                    "reflected": reflected,
                    "script_reflection": script_reflect
                })
            except Exception as e:
                results[param].append({"payload": p, "url": new_url, "error": str(e)})
        qs[param] = orig
    return results
