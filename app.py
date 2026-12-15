
from flask import Flask, render_template, request
from urllib.parse import urlparse
from datetime import datetime
import sqlite3
import ipaddress
import os
import re

# =====================================
# 1. FLASK APPLICATION
# =====================================

app = Flask(__name__)

DATABASE = os.path.join(app.root_path, "phishguard.db")


# =====================================
# 2. DATABASE CONFIGURATION
# =====================================

def init_db():
    conn = sqlite3.connect(DATABASE)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            risk TEXT NOT NULL,
            score INTEGER NOT NULL,
            scanned_at TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


init_db()


# =====================================
# 3. URL INPUT VALIDATION
# =====================================

def validate_url(url):

    url = url.strip()

    if not url:
        return None, "Please enter a website URL."

    if len(url) > 2048:
        return None, "URL is too long. Maximum length is 2048 characters."

    if any(char.isspace() for char in url):
        return None, "URL must not contain spaces."

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        port = parsed.port

    except ValueError:
        return None, "Invalid URL format or port number."

    if parsed.scheme.lower() not in ("http", "https"):
        return None, "Only HTTP and HTTPS URLs are supported."

    if not hostname:
        return None, "Please enter a valid website domain."

    # Validate IP addresses or domain names
    try:
        ipaddress.ip_address(hostname)

    except ValueError:

        hostname = hostname.rstrip(".")

        if "." not in hostname:
            return None, "Please enter a valid domain name."

        labels = hostname.split(".")

        for label in labels:
            if (
                len(label) > 63
                or not re.fullmatch(
                    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",
                    label
                )
            ):
                return None, "The domain name format is invalid."

    return url, None


# =====================================
# 4. PHISHING DETECTION ENGINE
# =====================================

def check_url(url):

    reasons = []
    score = 0

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port

    if parsed.scheme.lower() == "http":
        reasons.append("Website does not use HTTPS")
        score += 10

    if parsed.username is not None or parsed.password is not None:
        reasons.append("URL contains potentially misleading user information")
        score += 25

    if len(url) > 75:
        reasons.append("Unusually long URL")
        score += 10

    if len(url) > 120:
        reasons.append("URL is exceptionally long")
        score += 10

    try:
        ipaddress.ip_address(hostname)

        reasons.append("Website uses an IP address instead of a domain")
        score += 30

    except ValueError:
        pass

    if "xn--" in hostname.lower():
        reasons.append("Domain contains encoded international characters")
        score += 20

    if len(hostname.split(".")) > 3:
        reasons.append("Domain contains multiple subdomains")
        score += 15

    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "ow.ly"
    ]

    if any(
        hostname == s or hostname.endswith("." + s)
        for s in shorteners
    ):
        reasons.append("URL uses a link shortening service")
        score += 20

    suspicious_keywords = [
        "login",
        "verify",
        "account",
        "password",
        "bank",
        "secure",
        "update",
        "payment"
    ]

    url_content = (
        hostname + parsed.path + parsed.query
    ).lower()

    if any(word in url_content for word in suspicious_keywords):
        reasons.append("URL contains potentially sensitive keywords")
        score += 10

    if port is not None and port not in (80, 443):
        reasons.append("Website uses an unusual port")
        score += 15

    score = min(score, 100)

    if score >= 50:
        risk = "High"
    elif score >= 20:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "url": url,
        "risk": risk,
        "score": score,
        "reasons": reasons
    }


# =====================================
# 5. MAIN HOMEPAGE AND URL SCANNER
# =====================================

@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    error = None

    if request.method == "POST":

        submitted_url = request.form.get("url", "")

        url, error = validate_url(submitted_url)

        if url and not error:

            result = check_url(url)

            try:
                conn = sqlite3.connect(DATABASE)

                conn.execute("""
                    INSERT INTO scans
                    (url, risk, score, scanned_at)
                    VALUES (?, ?, ?, ?)
                """, (
                    result["url"],
                    result["risk"],
                    result["score"],
                    datetime.now().strftime(
                        "%d-%m-%Y %I:%M:%S %p"
                    )
                ))

                conn.commit()
                conn.close()

            except sqlite3.Error:
                conn.close()
                error = "Scan completed, but the result could not be saved."

    return render_template(
        "index.html",
        result=result,
        error=error
    )


# =====================================
# 6. CYBER SECURITY AWARENESS
# =====================================

@app.route("/awareness")
def awareness():

    return render_template("awareness.html")


# =====================================
# 7. SCAN HISTORY
# =====================================

@app.route("/history")
def history():

    conn = sqlite3.connect(DATABASE)

    scans = conn.execute("""
        SELECT id, url, risk, score, scanned_at
        FROM scans
        ORDER BY id DESC
        LIMIT 50
    """).fetchall()

    conn.close()

    return render_template(
        "history.html",
        scans=scans
    )


# =====================================
# 8. RUN APPLICATION
# =====================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
