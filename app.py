
import argparse
import ipaddress
import json
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit


SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "bank",
    "password", "secure", "update", "signin"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "shorturl.at"
]


def analyze_url(url):
    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if "://" not in url:
        url = "https://" + url

    parsed = urlsplit(url)
    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Invalid URL or missing hostname.")

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    score = 0
    findings = []

    def flag(points, message):
        nonlocal score
        score += points
        findings.append(message)

    # Check HTTPS
    if parsed.scheme != "https":
        flag(15, "Website does not use HTTPS.")

    # Check IP address
    try:
        ipaddress.ip_address(hostname)
        flag(25, "URL uses an IP address instead of a domain.")
    except ValueError:
        pass

    # Check suspicious characters
    if "@" in url:
        flag(25, "URL contains an @ symbol.")

    # Check suspicious keywords
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url.lower():
            flag(10, f"Suspicious keyword detected: {keyword}")
            break

    # Check URL length
    if len(url) > 100:
        flag(10, "URL is unusually long.")

    # Check subdomains
    if len(hostname.split(".")) > 3:
        flag(10, "URL contains many subdomains.")

    # Check domain encoding
    if "xn--" in hostname.lower():
        flag(15, "Domain contains Punycode encoding.")

    # Check URL shorteners
    if hostname.lower() in SHORTENERS:
        flag(15, "URL uses a known URL shortening service.")

    # Check unusual ports
    try:
        port = parsed.port
        if port is not None and port not in (80, 443):
            flag(10, "URL uses a non-standard port.")
    except ValueError:
        flag(15, "URL contains an invalid port.")

    score = min(score, 100)

    if score >= 50:
        risk = "HIGH"
    elif score >= 20:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return {
        "url": url,
        "risk_score": score,
        "risk_level": risk,
        "findings": findings,
        "analyzed_at": datetime.now().isoformat(timespec="seconds")
    }


def main():
    parser = argparse.ArgumentParser(
        description="PhishGuard - Suspicious URL Analyzer"
    )

    parser.add_argument("url", help="URL to analyze")
    parser.add_argument(
        "--report",
        action="store_true",
        help="Save analysis report as JSON"
    )

    args = parser.parse_args()

    try:
        result = analyze_url(args.url)

        print("\n========== PHISHGUARD ==========")
        print("URL:", result["url"])
        print("Risk Score:", result["risk_score"], "/ 100")
        print("Risk Level:", result["risk_level"])

        print("\nSecurity Findings:")

        if result["findings"]:
            for finding in result["findings"]:
                print(" -", finding)
        else:
            print("No suspicious indicators detected.")

        print("\n================================")

        if args.report:
            Path("reports").mkdir(exist_ok=True)
            filename = "reports/analysis_report.json"

            with open(filename, "w", encoding="utf-8") as file:
                json.dump(result, file, indent=4)

            print("Report saved:", filename)

    except ValueError as error:
        print("Error:", error)


if __name__ == "__main__":
    main()
