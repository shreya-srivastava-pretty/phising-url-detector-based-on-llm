import os
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import validators

from llm_analyzer import analyze_url
from existence_checker import check_exists

limiter = Limiter(key_func=get_remote_address)
app = FastAPI()
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "..", "frontend")

class URLRequest(BaseModel):
    url: str

def sanitize_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    if not validators.url(url):
        raise ValueError("Invalid URL format")
    return url

# API route MUST be defined before static files mount
@app.post("/api/check")
@limiter.limit("10/minute")
async def check_url(req: URLRequest, request: Request):
    url = sanitize_url(req.url)
    phishing_result = await analyze_url(url)
    exists = await check_exists(url)

    return {
        "phishing": phishing_result["is_phishing"],
        "score": phishing_result["score"],
        "reason": phishing_result["reason"],
        "exists": exists
    }

# Static files mount LAST — otherwise it swallows all routes
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
