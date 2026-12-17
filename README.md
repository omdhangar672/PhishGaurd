
# PhishGuard - Cybersecurity URL Analyzer

## About
PhishGuard is a Python-based cybersecurity project
that analyzes URLs and identifies suspicious
characteristics commonly associated with phishing.

## Features
- URL security analysis
- HTTPS detection
- IP address detection
- Suspicious keyword detection
- URL length analysis
- Punycode detection
- URL risk scoring
- JSON security reports
- Automated unit tests

## Technologies
- Python
- Git
- GitHub
- VS Code

## Installation

Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

Enter the project directory:

```bash
cd PhishGuard
```

## Usage

Analyze a URL:

```bash
python app.py https://example.com
```

Generate a JSON report:

```bash
python app.py http://example.com/login --report
```

Run tests:

```bash
python -m unittest discover -s tests -v
```

## Project Structure

```text
PhishGuard/
├── app.py
├── README.md
├── requirements.txt
├── .gitignore
├── reports/
└── tests/
    └── test_app.py
```

## Disclaimer
This project is for educational and defensive
cybersecurity purposes. Its heuristic results
are not a guarantee of website safety.

## Author
Your Name
OM Dhangar
