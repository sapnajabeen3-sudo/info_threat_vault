import re
from urllib.parse import urlparse
import tldextract

SUSPICIOUS_TLDS = {"xyz", "top", "zip", "mov", "click", "tk", "ml", "ga", "cf", "gq", "pw"}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"}
PHISHING_KEYWORDS = {"login", "verify", "update", "secure", "account", "banking", "paypal", "signin", "wallet"}

def defang_url(url: str) -> str:
    """Makes a malicious URL unclickable for safe storage and sharing."""
    defanged = url.replace("http://", "hxxp://").replace("https://", "hxxps://")
    defanged = defanged.replace(".", "[.]")
    return defanged

def analyze_url(url: str) -> dict:
    # Ensure URL has a scheme so urlparse works properly
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    extracted = tldextract.extract(url)
    domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else extracted.domain
    
    score = 0
    flags = []

    # Check 1: Unencrypted HTTP
    if parsed.scheme == "http":
        score += 15
        flags.append("Uses unencrypted HTTP instead of HTTPS")

    # Check 2: IP Address used instead of a domain name
    ip_pattern = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
    if ip_pattern.match(parsed.hostname or ""):
        score += 40
        flags.append("Uses raw IP address instead of domain name")

    # Check 3: Suspicious Top-Level Domain (TLD)
    if extracted.suffix.lower() in SUSPICIOUS_TLDS:
        score += 25
        flags.append(f"High-risk TLD detected (.{extracted.suffix})")

    # Check 4: URL Shortener (Hides true destination)
    if domain.lower() in URL_SHORTENERS:
        score += 20
        flags.append("URL shortener detected (masks final destination)")

    # Check 5: Excessive Subdomains (e.g., login.secure.apple.com.evil.com)
    subdomains = extracted.subdomain.split(".") if extracted.subdomain else []
    if len(subdomains) >= 3:
        score += 25
        flags.append(f"Excessive subdomains ({len(subdomains)} levels deep)")

    # Check 6: Phishing Keywords in URL path or subdomain
    url_lower = url.lower()
    found_keywords = [kw for kw in PHISHING_KEYWORDS if kw in url_lower]
    if found_keywords:
        score += min(len(found_keywords) * 10, 30)
        flags.append(f"Suspicious keywords found: {', '.join(found_keywords)}")

    # Check 7: '@' symbol trick (browsers ignore everything before '@')
    if "@" in url:
        score += 35
        flags.append("Contains '@' symbol (credential/redirect obfuscation)")

    # Cap score at 100
    score = min(score, 100)

    # Determine Verdict
    if score >= 60:
        verdict = "Malicious"
    elif score >= 25:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    return {
        "original_url": url,
        "defanged_url": defang_url(url),
        "risk_score": score,
        "verdict": verdict,
        "flags": flags
    }