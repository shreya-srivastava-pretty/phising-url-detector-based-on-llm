import socket
import httpx
from urllib.parse import urlparse

async def check_exists(url: str) -> bool:
    try:
        # Add https:// if missing
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        parsed = urlparse(url)
        hostname = parsed.hostname
        print(f"[DEBUG] Checking hostname: {hostname}")

        if not hostname:
            print("[DEBUG] No hostname found")
            return False

        # DNS check
        try:
            info = socket.getaddrinfo(hostname, None, socket.AF_INET)
            print(f"[DEBUG] DNS OK: {info[0][4][0]}")
        except socket.gaierror as e:
            print(f"[DEBUG] DNS FAILED: {e}")
            return False

        # If DNS passes, site exists — return True immediately
        # Don't bother with HTTP since many sites block bots
        print("[DEBUG] DNS resolved — site exists")
        return True

    except Exception as e:
        print(f"[DEBUG] Unexpected error: {e}")
        return False
