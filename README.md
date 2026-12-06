# kev-watch

CLI triage tool that cross-references a local technology stack (stack.txt) against the CISA Known Exploited Vulnerabilities (KEV) catalog and enriches matches with FIRST EPSS exploit probability scores and remediation SLA countdowns.

## Prioritization Logic
- P1 - PATCH TODAY: Overdue, due within 3 days, known ransomware campaign usage, or EPSS >= 50%
- P2 - THIS WEEK: Due within 7 days or EPSS >= 10%
- P3 - SCHEDULED: Remaining KEV entries matching the watchlist

## Usage
1. python -m venv venv
2. .\venv\Scripts\Activate.ps1
3. pip install -r requirements.txt
4. python kev_watch.py

Edit stack.txt to list the vendors or products in your environment (one per line).
