# PwnedGuard & AI-Assisted AppSec Evaluation

A two-part cybersecurity engineering project featuring:
1. **PwnedGuard Desktop** — A privacy-preserving desktop password breach auditor built with Python and CustomTkinter, integrating the official **Have I Been Pwned (Pwned Passwords v3) API** via SHA-1/NTLM **k-Anonymity** and Cloudflare **response padding** (`Add-Padding: true`).
2. **Autonomous AI Security Framework Evaluation** — Automated tooling and workflow scripts to evaluate **Strix** (multi-agent SAST + DAST security framework) inside an isolated Docker sandbox against local web applications.

---

## Features

### Part 1: PwnedGuard Desktop (`hibp_desktop_app/`)
- **Zero Plaintext Exposure (k-Anonymity):** Hashes passwords locally in memory (`SHA-1` or pure-Python `NTLM`) and sends only the first **5 hex characters** (`16^5 = 1,048,576` prefix buckets) to `https://api.pwnedpasswords.com/range/{prefix}`.
- **Anti-Fingerprinting Defense:** Enables `Add-Padding: true` and strips synthetic `:0` records locally during constant-time suffix matching (`hmac.compare_digest`).
- **Live Telemetry Inspector:** Displays the full local digest, 5-character transmitted prefix, locally matched suffix, padding statistics, response latency, and character-pool entropy estimate.
- **In-Memory Batch Auditor:** Audits lists of candidate passwords concurrently without writing credentials to disk.

### Part 2: AI Security Testing Workflow (`run_strix_audit.ps1`)
- One-command PowerShell / `.bat` orchestration for **Strix (`strix-agent`)** with isolated Docker container execution, configurable LLM providers (`LiteLLM`), and hard USD/turn safety circuit breakers (`--max-budget`, `--max-turns`).
- Includes a lightweight Flask web companion (`hibp_web_app/`) and local static-site hosting helper for safe `localhost` dynamic verification.

---

## Quick Start

### Prerequisites
- **Python 3.12+** (with [uv](https://docs.astral.sh/uv/) recommended)
- **Docker Desktop** *(required only for Part 2's isolated Strix container)*

### 1. Install Dependencies & Run PwnedGuard Desktop
```powershell
uv venv .venv
uv pip install --python .venv\Scripts\python.exe customtkinter requests flask pytest

# Launch Desktop GUI
.\.venv\Scripts\python.exe .\hibp_desktop_app\app.py

# Run Unit & Live HIBP Integration Tests
.\.venv\Scripts\python.exe -m pytest .\hibp_desktop_app\test_hibp.py -v
```
*(On Windows, you can also double-click `run_hibp_app.bat`.)*

### 2. Run Strix Security Assessment Locally
```powershell
# Install Strix CLI
uv tool install strix-agent

# Launch bounded assessment (prompts for LLM model & API key on first run)
powershell -ExecutionPolicy Bypass -File .\run_strix_audit.ps1

# Open local report viewer
.\view_strix_results.bat
```

---

## Project Structure

```text
├── hibp_desktop_app/
│   ├── app.py               # CustomTkinter desktop GUI (Single check, Batch audit, k-Anonymity guide)
│   ├── hibp_client.py       # HIBP Range API client (SHA-1, pure-Python MD4/NTLM, padding, entropy)
│   ├── test_hibp.py         # Pytest suite (hash test vectors + live API checks)
│   └── requirements.txt
├── hibp_web_app/
│   └── server.py            # Optional localhost Flask companion app (127.0.0.1:5050)
├── .vscode/                 # Preconfigured VS Code Run/Debug & Tasks
├── run_hibp_app.bat         # One-click desktop app launcher
├── run_strix_audit.ps1      # Automated local server + Strix assessment launcher
├── run_strix_lights_on.bat  # One-click Strix launcher
└── view_strix_results.bat   # Opens local `strix view` dashboard
```
