import os
from pathlib import Path

# Folders 
WATCH_FOLDER    = str(Path.home() / "Downloads")
QUARANTINE_DIR  = os.path.join(os.path.dirname(__file__), "quarantine")
LOG_FILE        = os.path.join(os.path.dirname(__file__), "threat_log.csv")
MODEL_FILE      = os.path.join(os.path.dirname(__file__), "model.pkl")
SCALER_FILE     = os.path.join(os.path.dirname(__file__), "scaler.pkl")

POLL_INTERVAL = 2

# Threat rules 
RISKY_EXTENSIONS = {
    ".apk", ".exe", ".bat", ".cmd", ".js", ".vbs",
    ".ps1", ".msi", ".scr", ".jar", ".hta", ".pif"
}

SUSPICIOUS_KEYWORDS = [
    "crack", "hack", "keygen", "patch", "free", "loader",
    "payment", "invoice", "urgent", "verify", "account",
    "mod", "nulled", "warez", "cheat", "serial", "activator"
]

IMAGE_MIMICS = [
    "img", "image", "photo", "pic", "screenshot",
    "whatsapp", "dcim", "camera", "gallery", "wallpaper"
]

# Magic byte signatures: extension -> (offset, expected_hex_prefix)
FILE_SIGNATURES = {
    ".jpg":  (0, "ffd8ff"),
    ".jpeg": (0, "ffd8ff"),
    ".png":  (0, "89504e47"),
    ".pdf":  (0, "25504446"),
    ".zip":  (0, "504b0304"),
}

# Score thresholds (0-100 scale)
MALICIOUS_THRESHOLD  = 70
SUSPICIOUS_THRESHOLD = 35

# ── Dashboard ────
DASHBOARD_PORT = 5000