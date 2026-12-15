# PhishGuard
### Phishing Website Detection & Cyber Security Awareness System

<p align="center">
  <strong>Identify suspicious URL patterns. Learn safer browsing habits.</strong>
</p>

<p align="center">
  <a href="https://phishguard-phishing-website-detection.onrender.com/"><strong>Live Demo</strong></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/mayurloading/PhishGuard-Phishing-Website-Detection"><strong>Source Code</strong></a>
</p>

---

## Overview

PhishGuard is an educational web application built with Python and Flask. It analyzes submitted website URLs for potentially suspicious characteristics, assigns a heuristic risk score, and provides a cyber security awareness page to help users learn about phishing.

The project is designed to demonstrate introductory URL analysis, input validation, web application development, and basic database integration.

## Live Application

**Try PhishGuard:**  
https://phishguard-phishing-website-detection.onrender.com/

The application includes three main pages:

| Page | Description |
|---|---|
| URL Scanner | Submit a URL for heuristic analysis and view its risk level, score, and detected indicators. |
| Scan History | View up to the 50 most recent scans saved in the SQLite database. |
| Awareness Guide | Read information about phishing warning signs and safer browsing practices. |

## Features

- **URL input validation** — checks for empty input, excessive length, whitespace, unsupported schemes, and malformed domain labels.
- **Heuristic URL analysis** — looks for indicators such as HTTP instead of HTTPS, IP-address hosts, misleading user information, unusually long URLs, encoded internationalized domain labels, multiple subdomains, known URL-shortening services, potentially sensitive keywords, and unusual ports.
- **Risk assessment** — assigns a score from 0 to 100 and displays a Low, Medium, or High risk label.
- **Scan findings** — shows the URL characteristics that contributed to the score.
- **Scan history** — stores scan records in SQLite and displays the latest 50 records.
- **Cyber security awareness** — provides guidance on phishing and safer online behaviour.

## How the Risk Score Works

PhishGuard adds points when it detects configured URL indicators. The total is capped at 100 and mapped to the following labels:

| Score | Displayed level |
|---:|---|
| 0–19 | Low |
| 20–49 | Medium |
| 50–100 | High |

The score is a rule-based heuristic. It is **not** a probability, a reputation verdict, or confirmation that a website is malicious or safe.

## Technology Stack

| Technology | Use |
|---|---|
| Python | Application logic and URL analysis |
| Flask | Web framework and application routes |
| HTML | Page structure |
| CSS | User interface styling |
| SQLite | Local scan-history storage |
| Gunicorn | WSGI server used for deployment |
| Git & GitHub | Version control and source-code hosting |
| Render | Web application hosting |

## Project Structure

```text
PhishGuard/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   ├── index.html
│   ├── awareness.html
│   └── history.html
└── static/
    └── style.css
```

The SQLite database file (`phishguard.db`) is created automatically when the application starts. It is a runtime file and is excluded from the Git repository.

## Run Locally

### Prerequisites

- Python 3.11 or later
- Git (optional, for cloning the repository)

### 1. Clone the repository

```bash
git clone https://github.com/mayurloading/PhishGuard-Phishing-Website-Detection.git
cd PhishGuard-Phishing-Website-Detection
```

### 2. (Recommended) Create and activate a virtual environment

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Start the application

```bash
python app.py
```

### 5. Open the application

Visit **http://127.0.0.1:5000** in your browser.

## Application Routes

| Route | Purpose |
|---|---|
| `/` | Main URL scanner |
| `/history` | Recent scan history |
| `/awareness` | Cyber security awareness guide |

## Deployment

The project is configured for deployment on Render using the repository's `requirements.txt`.

- **Build command:** `pip install -r requirements.txt`
- **Start command:** `gunicorn app:app`

The deployed application is available at:

https://phishguard-phishing-website-detection.onrender.com/

## Database and Hosting Note

The application uses SQLite and creates `phishguard.db` in the application directory. On hosting plans with an ephemeral filesystem, locally stored scan history may be lost when the service restarts or is redeployed. Persistent scan history in production would require a persistent disk or a managed database such as PostgreSQL.

## Important Limitations and Disclaimer

PhishGuard uses URL-based heuristic checks only. It does not currently query a live threat-intelligence feed, inspect website content, or verify a site's reputation.

- A **Low** score does not mean a website is safe.
- A **High** score does not by itself prove that a website is a phishing site.
- Legitimate websites may trigger indicators, and phishing websites may avoid them.
- HTTPS alone does not establish that a website is trustworthy.

Use this project for learning and demonstration. Do not enter passwords, OTPs, session tokens, or other confidential information into suspicious websites.

## Project Purpose

This capstone project demonstrates how a basic web application can apply URL validation and rule-based analysis to raise awareness of phishing indicators and encourage safer browsing.

---

<p align="center">
  <strong>PhishGuard · Cyber Security Awareness Project</strong>
</p>
