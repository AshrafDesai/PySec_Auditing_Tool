import requests

def check_cors_and_exposure(url, timeout=8):
    """
    Check Access-Control-Allow-Origin header and probe a few sensitive files.
    """
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True)
        headers = r.headers
        cors_result = {}
        origin = headers.get("Access-Control-Allow-Origin")
        if origin == "*":
            cors_result["warning"] = "CORS allows any origin (*)"
        elif origin:
            cors_result["origin"] = origin
        else:
            cors_result["info"] = "No CORS header found"

        # probe sensitive filenames
        sensitive = [".env", ".git/config", "backup.zip", "robots.txt"]
        probes = {}
        base = url.rstrip("/")
        for s in sensitive:
            probe_url = base + "/" + s
            try:
                pr = requests.get(probe_url, timeout=timeout, allow_redirects=True)
                probes[s] = {"status": pr.status_code, "length": len(pr.content)}
            except Exception as e:
                probes[s] = {"error": str(e)}
        return {"cors": cors_result, "exposed_files": probes}
    except Exception as e:
        return {"error": str(e)}
