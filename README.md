# LinkGuardGH

LinkGuardGH - Check if a link is safe in Ghana. A web app that checks URLs for common phishing warning signs and compares their domains with a local blocklist.

## Features

- Flags long URLs, many subdomains, IP-address links, suspicious keywords, possible brand impersonation, and missing HTTPS.
- Shows a risk score with explanations for detected warnings.
- Checks domains against an editable local blocklist.
- Keeps the five most recent scans in browser storage.
- Includes search metadata, a favicon, and crawler discovery files.

## Run locally

1. Make sure Python 3.10 or later is installed.
2. From this folder, run `.\.venv\Scripts\python.exe server.py` in PowerShell if using the included workspace environment. Otherwise run `python server.py` from your activated Python environment.
3. Open [http://127.0.0.1:8000](http://127.0.0.1:8000).

Add one domain or IP per line to `blocklist.txt`. The included `phishing-demo.test` entry is a reserved example, not a live threat-intelligence feed.
