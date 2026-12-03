"""
Local Companion Web App (PwnedGuard Web) — bound strictly to 127.0.0.1:5050.

Gives you a local web application that you own and control on localhost so you can
safely run Exercise 2's AI security scanner against both source code and a live HTTP endpoint
if you do not want to scan an external site.
"""

from __future__ import annotations

from pathlib import Path
import sys

from flask import Flask, jsonify, render_template_string, request

# Reuse the HIBP client from Exercise 1
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "hibp_desktop_app"))

from hibp_client import check_password_pwned, estimate_entropy  # noqa: E402

app = Flask(__name__)

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>PwnedGuard Local Web Portal</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; max-width: 720px; margin: 40px auto; padding: 0 20px; }
    .card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 24px; margin-bottom: 20px; }
    input[type=password], input[type=text] { width: 70%; padding: 10px; border-radius: 6px; border: 1px solid #30363d; background: #0d1117; color: #fff; }
    button { padding: 10px 18px; border-radius: 6px; border: none; background: #2f81f7; color: #fff; font-weight: 600; cursor: pointer; }
    .safe { color: #56d364; font-weight: bold; }
    .warn { color: #ff7b72; font-weight: bold; }
    code { background: #0d1117; padding: 2px 6px; border-radius: 4px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>PwnedGuard Local Web Companion</h1>
    <p>Local web interface for Exercise 1 &amp; Exercise 2 security validation testing.</p>
    <form method="post" action="/check">
      <input type="password" name="password" placeholder="Enter password to check..." required>
      <button type="submit">Check HIBP</button>
    </form>
  </div>
  {% if result %}
  <div class="card">
    {% if result.is_pwned %}
      <p class="warn">Found in {{ "{:,}".format(result.breach_count) }} known breaches!</p>
    {% else %}
      <p class="safe">Not found in known breaches (0 hits).</p>
    {% endif %}
    <p>5-char k-Anonymity Prefix Sent: <code>{{ result.prefix_sent }}</code></p>
    <p>Local Entropy: <code>{{ result.entropy.entropy_bits }} bits ({{ result.entropy.strength_label }})</code></p>
    <p>{{ result.recommendation }}</p>
  </div>
  {% endif %}
</body>
</html>
"""


@app.get("/")
def index() -> str:
    return render_template_string(INDEX_HTML, result=None)


@app.post("/check")
def check_form() -> tuple[str, int] | str:
    pwd = request.form.get("password", "")
    if not pwd:
        return "Password is required", 400
    res = check_password_pwned(pwd, mode="sha1", use_padding=True)
    return render_template_string(INDEX_HTML, result=res)


@app.post("/api/v1/entropy")
def api_entropy():
    payload = request.get_json(silent=True) or {}
    pwd = str(payload.get("password", ""))
    rep = estimate_entropy(pwd)
    return jsonify(
        {
            "length": rep.length,
            "pool_size": rep.pool_size,
            "entropy_bits": rep.entropy_bits,
            "strength_label": rep.strength_label,
        }
    )


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "pwnedguard-web"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=False)
