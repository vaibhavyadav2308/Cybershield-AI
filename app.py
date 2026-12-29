from flask import Flask, render_template, request, redirect, url_for
from datetime import datetime
from urllib.parse import urlparse
from dotenv import load_dotenv
import ipaddress
import requests
import os
import json

load_dotenv()

app = Flask(__name__)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

# Scan History File
HISTORY_FILE = os.path.join(
    os.path.dirname(__file__),
    "scan_history.json"
)


# Load Scan History
def load_history():
    try:
        if os.path.exists(HISTORY_FILE):
            with open(HISTORY_FILE, "r", encoding="utf-8") as file:
                data = json.load(file)

                if isinstance(data, list):
                    return data[-50:]

    except (OSError, json.JSONDecodeError) as e:
        print("History Load Error:", str(e))

    return []


# Save Scan History
def save_history():
    try:
        with open(HISTORY_FILE, "w", encoding="utf-8") as file:
            json.dump(scan_history, file, indent=4)

    except OSError as e:
        print("History Save Error:", str(e))


scan_history = load_history()


# VirusTotal Integration
def virustotal_scan(url):

    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        return {
            "status": "API KEY MISSING",
            "report": {}
        }

    # Do not submit private IP addresses
    try:
        domain = urlparse(url).hostname

        try:
            ip = ipaddress.ip_address(domain)

            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
            ):
                return {
                    "status": "PRIVATE IP NOT ALLOWED",
                    "report": {}
                }

        except ValueError:
            pass

    except (ValueError, TypeError):
        return {
            "status": "INVALID URL",
            "report": {}
        }

    headers = {
        "x-apikey": api_key
    }

    try:

        # Submit URL to VirusTotal
        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url},
            timeout=20
        )

        print("VT RESPONSE CODE:", response.status_code)

        if response.status_code not in [200, 201]:

            print("VT RESPONSE BODY:", response.text[:500])

            return {
                "status": f"API ERROR: {response.status_code}",
                "report": {}
            }

        analysis_id = response.json()["data"]["id"]

        # Get Analysis Report
        report_response = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=headers,
            timeout=20
        )

        print("VT REPORT CODE:", report_response.status_code)

        if report_response.status_code != 200:

            print("VT REPORT ERROR:", report_response.text[:500])

            return {
                "status": f"REPORT ERROR: {report_response.status_code}",
                "report": {}
            }

        report_data = report_response.json()

        analysis_status = report_data.get(
            "data", {}
        ).get("attributes", {}).get("status", "unknown")

        return {
            "status": analysis_status.upper(),
            "report": report_data
        }

    except requests.RequestException as e:

        print("VirusTotal Network Error:", str(e))

        return {
            "status": "NETWORK ERROR",
            "report": {}
        }

    except (KeyError, ValueError) as e:

        print("VirusTotal Response Error:", str(e))

        return {
            "status": "RESPONSE ERROR",
            "report": {}
        }


# URL Scanner
def scan_url(url):

    suspicious_words = [
        "login",
        "verify",
        "password",
        "free",
        "gift",
        "update",
        "secure"
    ]

    shortener_domains = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "shorturl.at"
    ]

    # URL Validation
    url = url.strip()

    try:
        parsed = urlparse(url)
        domain = (parsed.hostname or "").lower()
        port = parsed.port

    except ValueError:
        return "Invalid URL! Please enter a valid URL.", "", 0

    if (
        parsed.scheme not in ["http", "https"]
        or not parsed.netloc
        or not domain
        or len(domain) > 253
        or " " in url
        or parsed.username is not None
        or parsed.password is not None
    ):
        return "Invalid URL! Please enter a valid URL.", "", 0

    # Domain and IP Validation
    try:
        ipaddress.ip_address(domain)

    except ValueError:

        labels = domain.split(".")

        if (
            len(labels) < 2
            or any(
                not label
                or len(label) > 63
                or not label[0].isalnum()
                or not label[-1].isalnum()
                or not all(
                    char.isalnum() or char == "-"
                    for char in label
                )
                for label in labels
            )
        ):
            return "Invalid URL! Please enter a valid URL.", "", 0

    risk_score = 0
    warnings = []
    security_details = []

    # HTTPS Detection
    if parsed.scheme == "https":

        security_details.append("HTTPS: Enabled")

    else:

        security_details.append("HTTPS: Not Enabled")
        risk_score += 20
        warnings.append("Website is not using HTTPS")

    # Domain Details
    security_details.append("Domain: " + domain)
    security_details.append("Domain format: Valid")

    # URL Shortener Detection
    if domain in shortener_domains:

        risk_score += 20
        warnings.append("URL shortener detected")
        security_details.append("URL Shortener: Detected")

    else:

        security_details.append("URL Shortener: Not detected")

    # IP Address Detection
    try:

        ipaddress.ip_address(domain)

        risk_score += 30
        warnings.append("IP address used instead of domain")

    except ValueError:
        pass

    # Suspicious Keyword Detection
    suspicious_found = []

    for word in suspicious_words:

        if word in url.lower():
            suspicious_found.append(word)

    if suspicious_found:

        risk_score += min(len(suspicious_found) * 5, 20)

        warnings.append("Suspicious keywords detected")

        security_details.append(
            "Keywords: " + ", ".join(suspicious_found)
        )

    # URL Obfuscation Detection
    if "%" in url or "\\" in url:

        risk_score += 10
        warnings.append("URL contains encoded or unusual characters")

        security_details.append(
            "URL Obfuscation: Detected"
        )

    # Suspicious Subdomain Detection
    subdomain_parts = domain.split(".")

    if len(subdomain_parts) > 3:

        risk_score += 15
        warnings.append("Multiple subdomains detected")

        security_details.append(
            "Subdomain Structure: Unusual"
        )

    # Domain Spoofing Detection
    lookalike_chars = ["0", "1"]

    if any(char in domain for char in lookalike_chars):

        risk_score += 10
        warnings.append("Potential lookalike domain detected")

        security_details.append(
            "Lookalike Characters: Detected"
        )

    # Maximum Risk Score
    risk_score = min(risk_score, 100)

    # Risk Classification
    if risk_score >= 50:

        status = "HIGH RISK"
        risk_class = "high-risk"

    elif risk_score >= 20:

        status = "MEDIUM RISK"
        risk_class = "medium-risk"

    else:

        status = "LOW RISK"
        risk_class = "low-risk"

    # Final Result
    result = (
        f"Risk Score: {risk_score}/100 | {status}\n"
        + "\n".join(warnings)
        if warnings
        else f"Risk Score: {risk_score}/100 | {status}\n"
             "No obvious suspicious patterns found."
    )

    result += "\n\n--- SECURITY DETAILS ---\n"

    result += "\n".join(security_details)

    # Security Recommendations
    if risk_class == "high-risk":

        result += "\n\n--- SECURITY RECOMMENDATIONS ---\n"
        result += "High risk detected. Avoid opening this URL."
        result += "\nDo not enter passwords or personal information."
        result += "\nVerify the website through its official source."

    elif risk_class == "medium-risk":

        result += "\n\n--- SECURITY RECOMMENDATIONS ---\n"
        result += "Be careful before opening this URL."
        result += "\nCheck the domain name carefully."
        result += "\nAvoid sharing sensitive information."

    else:

        result += "\n\n--- SECURITY RECOMMENDATIONS ---\n"
        result += "No obvious suspicious patterns detected."
        result += "\nAlways verify the website before sharing information."

    return result, risk_class, risk_score


# Clear Scan History
@app.route("/clear-history")
def clear_history():

    scan_history.clear()

    save_history()

    return redirect(url_for("home"))


# Home Route
@app.route("/", methods=["GET", "POST"])
def home():

    result = ""
    risk_class = ""
    result_score = 0

    vt_stats = {
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0
    }

    vt_status = ""

    if request.method == "POST":

        url = request.form.get("url", "").strip()

        parsed_url = urlparse(url)

        if (
            parsed_url.scheme in ["http", "https"]
            and parsed_url.netloc
            and "." in parsed_url.netloc
        ):

            result, risk_class, result_score = scan_url(url)

            # VirusTotal Scan
            if risk_class:

                result += "\n\n--- VIRUSTOTAL REPORT ---\n"

                vt_report = virustotal_scan(url)

                vt_status = vt_report.get("status", "UNKNOWN")
                report_data = vt_report.get("report", {})

                if vt_status == "COMPLETED":
                    vt_stats = report_data.get(
                        "data", {}
                    ).get("attributes", {}).get("stats", {})

                result += f"VirusTotal Status: {vt_status}"

                if vt_status == "COMPLETED":

                    stats = vt_stats

                    malicious = stats.get("malicious", 0)
                    suspicious = stats.get("suspicious", 0)
                    harmless = stats.get("harmless", 0)
                    undetected = stats.get("undetected", 0)

                    result += (
                        f"\nMalicious: {malicious}"
                        f"\nSuspicious: {suspicious}"
                        f"\nHarmless: {harmless}"
                        f"\nUndetected: {undetected}"
                    )

                elif vt_status in ["QUEUED", "IN-PROGRESS"]:
                    result += (
                        "\nAnalysis is not completed yet."
                        "\nPlease scan again later."
                    )

                else:
                    result += (
                        "\nVirusTotal could not complete the report."
                        "\nCheck the status above and terminal output."
                    )

            # Save Scan History
            scan_history.append({
                "url": url,
                "score": result_score,
                "status": risk_class,
                "timestamp": datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
            })

            if len(scan_history) > 50:
                scan_history.pop(0)

            save_history()

        else:
            result = (
                "Invalid URL! Please enter a valid URL "
                "starting with http:// or https://"
            )

    # Dashboard Statistics
    total_scans = len(scan_history)

    high_risk = sum(
        1 for item in scan_history
        if item["status"] == "high-risk"
    )

    medium_risk = sum(
        1 for item in scan_history
        if item["status"] == "medium-risk"
    )

    low_risk = sum(
        1 for item in scan_history
        if item["status"] == "low-risk"
    )

    return render_template(
        "index.html",
        result=result,
        risk_class=risk_class,
        result_score=result_score,
        scan_history=scan_history,
        total_scans=total_scans,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        vt_stats=vt_stats,
        vt_status=vt_status
    )

# Run Flask Application
if __name__ == "__main__":
    app.run(debug=False)