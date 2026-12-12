# JRBA Cybersecurity Analyst Assessment

## Project Overview
This project performs cybersecurity log analysis, threat detection, phishing email analysis, vulnerability review, and security utility testing.

## Requirements
- Python 3.11 or later
- Install dependencies using `pip install -r requirements.txt`

## How to Run

| Task | Command |
|---|---|
| Log triage | `python triage.py` |
| Security detections | `python detections.py` |
| Phishing analysis | `python phishing.py` |
| Vulnerability review | `python vulnreview.py` |
| Run all tests | `python -m pytest -v` |

## Testing
Run `python -m pytest -v` to execute the complete test suite.

## Bug Fix Documentation
See [BUGS.md](BUGS.md) for details of the six identified bugs and their fixes.

## Continuous Integration
GitHub Actions automatically runs the pytest suite on pushes and pull requests.
