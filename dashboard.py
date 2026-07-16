import csv
import os
from flask import Flask, render_template_string
import config

app = Flask(__name__)

HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="refresh" content="3">
  <title>Rule Based File Analysis Dashboard</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: 'Segoe UI', Arial, sans-serif;
      background: #0d1117;
      color: #e6edf3;
      padding: 32px 40px;
      min-height: 100vh;
    }
    h1 { font-size: 20px; color: #ff6b6b; margin-bottom: 4px; font-weight: 600; }
    .subtitle { font-size: 12px; color: #8b949e; margin-bottom: 28px; }

    /* Stat cards */
    .cards { display: flex; gap: 14px; margin-bottom: 28px; flex-wrap: wrap; }
    .card {
      background: #161b22;
      border: 1px solid #30363d;
      border-radius: 10px;
      padding: 16px 24px;
      min-width: 120px;
    }
    .card .num { font-size: 30px; font-weight: 700; line-height: 1; }
    .card .lbl { font-size: 11px; color: #8b949e; margin-top: 4px; }
    .num-m { color: #ff6b6b; }
    .num-s { color: #ffd166; }
    .num-ok { color: #06d6a0; }
    .num-n  { color: #aaaaaa; }

    /* Table */
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th {
      background: #161b22;
      color: #8b949e;
      text-align: left;
      padding: 10px 14px;
      border-bottom: 1px solid #30363d;
      font-weight: 500;
      white-space: nowrap;
    }
    td { padding: 9px 14px; border-bottom: 1px solid #21262d; }
    tr:hover td { background: #161b22; }

    /* Verdict badges */
    .badge {
      display: inline-block;
      padding: 2px 10px;
      border-radius: 20px;
      font-size: 10px;
      font-weight: 600;
      white-space: nowrap;
    }
    .badge-M    { background: #3d1a1a; color: #ff6b6b; border: 1px solid #6e2020; }
    .badge-S    { background: #3d2e0a; color: #ffd166; border: 1px solid #6e4e0a; }
    .badge-SAFE { background: #0d2818; color: #06d6a0; border: 1px solid #0e4a2b; }
    .badge-NA   { background: #1e1e1e; color: #888888; border: 1px solid #444444; }

    .empty {
      text-align: center;
      padding: 80px 0;
      color: #8b949e;
      font-size: 14px;
    }
    .footer { font-size: 11px; color: #484f58; margin-top: 14px; }
  </style>
</head>
<body>
  <h1>Rule Based File Analysis Dashboard</h1>
  <p class="subtitle">
    Auto-refreshes every 3 seconds &nbsp;&bull;&nbsp;
    Log: {{ log_path }}
  </p>

  <div class="cards">
    <div class="card">
      <div class="num num-m">{{ counts.malicious }}</div>
      <div class="lbl">Malicious</div>
    </div>
    <div class="card">
      <div class="num num-s">{{ counts.suspicious }}</div>
      <div class="lbl">Suspicious</div>
    </div>
    <div class="card">
      <div class="num num-ok">{{ counts.safe }}</div>
      <div class="lbl">Safe</div>
    </div>
    <div class="card">
      <div class="num num-n">{{ counts.total }}</div>
      <div class="lbl">Total scanned</div>
    </div>
  </div>

  {% if rows %}
  <table>
    <thead>
      <tr>
        <th>Time</th>
        <th>Filename</th>
        <th>Score</th>
        <th>Score verdict</th>
        <th>ML verdict</th>
        <th>Final verdict</th>
        <th>Action taken</th>
      </tr>
    </thead>
    <tbody>
      {% for row in rows | reverse %}
      <tr>
        <td>{{ row.timestamp }}</td>
        <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"
            title="{{ row.filename }}">{{ row.filename }}</td>
        <td>{{ row.score }}</td>
        <td>
          {% set sv = row.score_verdict %}
          {% if sv == 'MALICIOUS' %}
            <span class="badge badge-M">MALICIOUS</span>
          {% elif sv == 'SUSPICIOUS' %}
            <span class="badge badge-S">SUSPICIOUS</span>
          {% elif sv == 'SAFE' %}
            <span class="badge badge-SAFE">SAFE</span>
          {% else %}
            <span class="badge badge-NA">{{ sv }}</span>
          {% endif %}
        </td>
        <td>
          {% set mv = row.ml_verdict %}
          {% if mv == 'MALICIOUS' %}
            <span class="badge badge-M">MALICIOUS</span>
          {% elif mv == 'SUSPICIOUS' %}
            <span class="badge badge-S">SUSPICIOUS</span>
          {% elif mv == 'SAFE' %}
            <span class="badge badge-SAFE">SAFE</span>
          {% else %}
            <span class="badge badge-NA">{{ mv }}</span>
          {% endif %}
        </td>
        <td>
          {% set fv = row.final_verdict %}
          {% if fv == 'MALICIOUS' %}
            <span class="badge badge-M">MALICIOUS</span>
          {% elif fv == 'SUSPICIOUS' %}
            <span class="badge badge-S">SUSPICIOUS</span>
          {% elif fv == 'SAFE' %}
            <span class="badge badge-SAFE">SAFE</span>
          {% else %}
            <span class="badge badge-NA">{{ fv }}</span>
          {% endif %}
        </td>
        <td style="color:#8b949e">{{ row.action }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <div class="empty">No events yet — drop a file into Downloads to begin.</div>
  {% endif %}

  <p class="footer">Page auto-refreshes every 3 seconds.</p>
</body>
</html>
"""

def _read_log() -> list:
    if not os.path.exists(config.LOG_FILE):
        return []
    try:
        with open(config.LOG_FILE, newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))
    except Exception as e:
        print(f"[Dashboard] Could not read log: {e}")
        return []


@app.route("/")
def index():
    rows = _read_log()
    counts = {
        "total":      len(rows),
        "malicious":  sum(1 for r in rows if r.get("final_verdict") == "MALICIOUS"),
        "suspicious": sum(1 for r in rows if r.get("final_verdict") == "SUSPICIOUS"),
        "safe":       sum(1 for r in rows if r.get("final_verdict") == "SAFE"),
    }
    return render_template_string(
        HTML,
        rows=rows,
        counts=counts,
        log_path=os.path.abspath(config.LOG_FILE),
    )

if __name__ == "__main__":
    print(f"[Dashboard] Starting at http://localhost:{config.DASHBOARD_PORT}")
    print("[Dashboard] Press Ctrl+C to stop.")
    app.run(host="0.0.0.0", port=config.DASHBOARD_PORT, debug=False)
