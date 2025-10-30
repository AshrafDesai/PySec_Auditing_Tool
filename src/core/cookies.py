import requests
from http.cookies import SimpleCookie

def analyze_cookies(url, client=None, timeout=10):
    """
    Analyze Set-Cookie headers; client optional to support httpx/requests clients.
    Returns list of cookies with secure/httponly/samesite attributes.
    """
    try:
        if client is None:
            r = requests.get(url, timeout=timeout, allow_redirects=True)
            headers = r.headers
        else:
            # try to use provided client's get method (duck-typing)
            r = client.get(url, timeout=timeout)
            headers = r.headers

        set_cookie = headers.get("Set-Cookie")
        result = []
        if not set_cookie:
            # also inspect cookies from response object if available
            try:
                cookies = getattr(r, "cookies", None)
                if cookies:
                    for c in cookies:
                        result.append({
                            "name": c.name,
                            "secure": getattr(c, "secure", False),
                            "httponly": "httponly" in getattr(c, "rest", {}),
                            "samesite": getattr(c, "rest", {}).get("samesite")
                        })
                if not result:
                    return {"info": "No cookies detected"}
            except Exception:
                return {"info": "No cookies detected"}
            return {"cookies": result}

        # parse Set-Cookie header(s)
        # there could be multiple Set-Cookie headers concatenated with commas; parse robustly
        cookies = SimpleCookie()
        cookies.load(set_cookie)
        for name, morsel in cookies.items():
            result.append({
                "name": name,
                "value": morsel.value,
                "secure": bool(morsel.get("secure")),
                "httponly": bool(morsel.get("httponly")),
                "samesite": morsel.get("samesite")
            })
        return {"cookies": result}
    except Exception as e:
        return {"error": str(e)}
