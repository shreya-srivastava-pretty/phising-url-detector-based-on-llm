import json
import re
import anthropic
from urllib.parse import urlparse

# Known real domains of popular brands
KNOWN_BRANDS = {
    "netflix": "netflix.com",
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "google": "google.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "apple": "apple.com",
    "microsoft": "microsoft.com",
    "whatsapp": "whatsapp.com",
    "twitter": "twitter.com",
    "youtube": "youtube.com",
    "linkedin": "linkedin.com",
    "bank": None,  # any domain with "bank" in it that isn't a real bank
}

SAFE_TLDS = [".ac.in", ".edu.in", ".gov.in", ".edu", ".gov"]
SUSPICIOUS_TLDS = [".xyz", ".tk", ".ml", ".top", ".gq", ".cf", ".ga"]

def rule_based_check(url: str):
    """Fast rule-based phishing detection before asking Claude."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        hostname = hostname.lower()

        # Always safe: educational and government domains
        for tld in SAFE_TLDS:
            if hostname.endswith(tld):
                return {"is_phishing": False, "confidence": 99, "reason": "Trusted educational or government domain"}

        # Check if hostname contains a brand name but isn't the real domain
        for brand, real_domain in KNOWN_BRANDS.items():
            if brand in hostname:
                if real_domain and hostname == real_domain:
                    return {"is_phishing": False, "confidence": 99, "reason": "Official brand domain"}
                if real_domain and not hostname.endswith(real_domain):
                    return {"is_phishing": True, "confidence": 95,
                            "reason": f"Domain contains '{brand}' but is not the official {real_domain}"}

        # Suspicious TLDs
        for tld in SUSPICIOUS_TLDS:
            if hostname.endswith(tld):
                return {"is_phishing": True, "confidence": 85,
                        "reason": f"Suspicious TLD '{tld}' commonly used in phishing"}

        # IP address as hostname
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", hostname):
            return {"is_phishing": True, "confidence": 90,
                    "reason": "IP address used as hostname — typical phishing pattern"}

        return None  # No rule matched — ask Claude

    except Exception:
        return None


PHISHING_PROMPT = """
You are a cybersecurity expert. Analyze this URL for phishing.

URL: {url}

Only flag as phishing if you are very confident. 
Legitimate sites like iitp.ac.in, iitd.ac.in, gov.in are always safe.

Respond in JSON only:
{{"is_phishing": true or false, "confidence": 0-100, "reason": "one sentence"}}
"""

def parse_json(text: str) -> dict:
    text = text.strip().replace("```json", "").replace("```", "").strip()
    return json.loads(text)
async def try_gemini(url: str) -> dict:
    import google.generativeai as genai
    import os
    genai.configure(api_key=os.environ["GEMINI_API_KEY"])
    model = genai.GenerativeModel("gemini-1.5-flash")
    response = model.generate_content(PHISHING_PROMPT.format(url=url))
    return parse_json(response.text)

async def try_openai(url: str) -> dict:
    import openai
    client = openai.AsyncOpenAI()
    response = await client.chat.completions.create(
        model="gpt-3.5-turbo",
        max_tokens=200,
        messages=[{"role": "user", "content": PHISHING_PROMPT.format(url=url)}]
    )
    return parse_json(response.choices[0].message.content)

async def analyze_url(url: str) -> dict:
    print(f"[ANALYZE] Checking: {url}")

    # Step 1: Fast rule-based check first
    rule_result = rule_based_check(url)
    if rule_result:
        print(f"[RULES] {rule_result}")
        return {
            "is_phishing": rule_result["is_phishing"],
            "score": rule_result["confidence"],
            "reason": rule_result["reason"]
        }

    # Step 2: Ask Claude only if rules didn't catch it
    try:
        client = anthropic.AsyncAnthropic()
        msg = await client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=200,
            messages=[{"role": "user", "content": PHISHING_PROMPT.format(url=url)}]
        )
        raw = msg.content[0].text
        print(f"[CLAUDE RAW] {raw}")
        result = parse_json(raw)
        print(f"[CLAUDE RESULT] {result}")
        return {
            "is_phishing": result.get("is_phishing", False),
            "score": result.get("confidence", 0),
            "reason": result.get("reason", "No issues found")
        }
    except Exception as e:
        print(f"[CLAUDE FAILED] {e} — trying Gemini...")
        try:
            result = await try_gemini(url)
            return {"is_phishing": result.get("is_phishing", False),
                    "score": result.get("confidence", 0),
                    "reason": result.get("reason", "No issues found")}
        except Exception as e2:
            print(f"[GEMINI FAILED] {e2} — trying OpenAI...")
            try:
                result = await try_openai(url)
                return {"is_phishing": result.get("is_phishing", False),
                        "score": result.get("confidence", 0),
                        "reason": result.get("reason", "No issues found")}
            except Exception as e3:
                print(f"[OPENAI FAILED] {e3}")
                return {"is_phishing": False, "score": 0, "reason": "Could not analyze URL"}