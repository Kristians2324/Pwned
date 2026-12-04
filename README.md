# PwnedGuard Desktop — Have I Been Pwned Password Checker

A privacy-preserving desktop password breach auditor built with **Python 3.12** and **CustomTkinter**, integrating the official **Have I Been Pwned (Pwned Passwords v3) API** via SHA-1/NTLM **k-Anonymity** and Cloudflare **response padding** (`Add-Padding: true`).

---

## Features

- **Zero Plaintext Exposure (k-Anonymity):** Hashes passwords locally in memory (`SHA-1` or pure-Python `NTLM`) and sends only the first **5 hex characters** (`16^5 = 1,048,576` prefix buckets) to `https://api.pwnedpasswords.com/range/{prefix}`.
- **Anti-Fingerprinting Defense:** Enables `Add-Padding: true` and strips synthetic `:0` records locally during constant-time suffix matching (`hmac.compare_digest`).
- **Live Telemetry Inspector:** Displays the full local digest, 5-character transmitted prefix, locally matched suffix, padding statistics, response latency, and character-pool entropy estimate.
- **In-Memory Batch Auditor:** Audits lists of candidate passwords concurrently without writing credentials to disk.

---

## Quick Start

### Prerequisites
- **Python 3.12+**

### Install & Run
```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r .\hibp_desktop_app\requirements.txt pytest

# Launch Desktop GUI
.\.venv\Scripts\python.exe .\hibp_desktop_app\app.py

# Run Unit & Live HIBP Integration Tests
.\.venv\Scripts\python.exe -m pytest .\hibp_desktop_app\test_hibp.py -v
```
*(On Windows, you can also double-click `run_hibp_app.bat`.)*

---

## Project Structure

```text
├── hibp_desktop_app/
│   ├── app.py               # CustomTkinter desktop GUI (Single check, Batch audit, k-Anonymity guide)
│   ├── hibp_client.py       # HIBP Range API client (SHA-1, pure-Python MD4/NTLM, padding, entropy)
│   ├── test_hibp.py         # Pytest suite (hash test vectors + live API checks)
│   └── requirements.txt
├── .vscode/                 # VS Code Run/Debug & Task configs
└── run_hibp_app.bat         # One-click desktop app launcher
```
