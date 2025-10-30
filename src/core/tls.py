import ssl
import socket
from datetime import datetime

def check_tls(url, timeout=5):
    """
    Connect to host:443 and extract basic certificate info using ssl socket.
    Returns a dict with subject, issuer, valid_from, valid_to, expired (bool).
    """
    try:
        host = url.replace("https://", "").replace("http://", "").split("/")[0]
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        # cert fields notBefore / notAfter look like: 'Oct 30 00:00:00 2025 GMT'
        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")
        # safe parse
        fmt = "%b %d %H:%M:%S %Y %Z"
        try:
            valid_from = datetime.strptime(not_before, fmt).isoformat() if not_before else None
            valid_to = datetime.strptime(not_after, fmt).isoformat() if not_after else None
        except Exception:
            valid_from = not_before
            valid_to = not_after
        issuer = {t[0][0]: t[0][1] for t in cert.get("issuer", [])} if cert.get("issuer") else {}
        subject = {t[0][0]: t[0][1] for t in cert.get("subject", [])} if cert.get("subject") else {}
        expired = False
        try:
            if valid_to and isinstance(valid_to, str):
                exp = datetime.fromisoformat(valid_to)
                expired = datetime.utcnow() > exp
        except Exception:
            pass
        return {
            "subject": subject,
            "issuer": issuer,
            "valid_from": valid_from,
            "valid_to": valid_to,
            "expired": expired
        }
    except Exception as e:
        return {"error": str(e)}
