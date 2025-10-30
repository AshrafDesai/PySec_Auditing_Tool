import httpx

def test_sqli(url, client=None):
    """
    Basic SQLi test: appends payloads like `' OR '1'='1` to parameters
    and checks for SQL error responses.
    """
    payloads = ["' OR '1'='1", "\" OR \"1\"=\"1", "' UNION SELECT null--", "';--"]
    results = []
    if client is None:
        client = httpx.Client(follow_redirects=True)

    for payload in payloads:
        test_url = f"{url}{payload}"
        try:
            resp = client.get(test_url)
            errors = ["sql syntax", "mysql", "sqlite", "postgresql", "odbc"]
            found = any(err in resp.text.lower() for err in errors)
            results.append({"payload": payload, "status": resp.status_code, "vulnerable": found})
        except Exception as e:
            results.append({"payload": payload, "error": str(e)})
    return results
