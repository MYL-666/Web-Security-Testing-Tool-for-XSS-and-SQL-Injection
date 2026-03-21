# 🔐 Lightweight Web Security Scanner

A lightweight Python-based web security testing tool designed for controlled environments, capable of detecting **Reflected XSS** and **basic SQL Injection vulnerabilities** through automated payload injection and response analysis.

## 🚀 Features

- 🔍 Automated HTML form discovery
- 💥 Reflected XSS detection via payload reflection
- 🧨 Basic SQL Injection detection via error pattern analysis
- 🔐 Session-based authentication handling (DVWA login with CSRF token support)
- 📄 Structured JSON report generation
- 🧩 Modular architecture (crawler, detectors, reporter)

## 💼 How It Works

1. The scanner logs into the target application (DVWA) using a session and CSRF token.
2. It crawls the target page to identify forms and input fields.
3. It injects predefined payloads into input parameters.
4. It submits requests and analyses server responses.
5. If malicious payloads are reflected or database errors are detected, vulnerabilities are recorded.
6. Results are saved as a structured JSON report.

## 🔧 Technologies Used

- Python 3
- `requests` (HTTP session handling)
- `BeautifulSoup4` (HTML parsing)
- `argparse` (CLI interface)

## 🧪 Testing Environment

- **DVWA** (Damn Vulnerable Web Application)
- Security level: **Low**

## ▶️ Usage

- Run the scanner:
  python3 cli.py --url http://localhost:8080/vulnerabilities/xss_r/
- Specify output file:
  python3 cli.py --url http://localhost:8080/vulnerabilities/sqli/ --output results/sqli_report.json

## 📊 Example Output

```json
{
  "Target": "http://localhost:8080/vulnerabilities/sqli",
  "Summary": {
    "Total_issue_found": 3,
    "Most frequent vulnerability type": "SQL Injection appears 3 times",
    "Most frequent detected payload": "' OR '1'='1 appears 1 times",
    "Most frequent severity": "High appears 3 times"
  },
  "Fidings": [
    {
      "type": "SQL Injection",
      "target": "http://localhost:8080/vulnerabilities/sqli",
      "payload": "' OR '1'='1",
      "evidence": "Detected error: mysql",
      "severity": "High"
    },
    {
      "type": "SQL Injection",
      "target": "http://localhost:8080/vulnerabilities/sqli",
      "payload": "' UNION SELECT NULL--",
      "evidence": "Detected error: sql syntax",
      "severity": "High"
    },
    {
      "type": "SQL Injection",
      "target": "http://localhost:8080/vulnerabilities/sqli",
      "payload": "1' OR '1'=1",
      "evidence": "Detected error: sql syntax",
      "severity": "High"
    }
  ]
}
```

## 🧠 Key Learning Outcomes

- Understanding of web vulnerability classes (XSS, SQL Injection)
- Practical experience with HTTP request manipulation and session handling
- Implementation of a modular security scanning pipeline
- Experience with CLI-based tool development

## Dashboard Preview

<img src="./screenshots/Dashboard.png" width="700"/>
