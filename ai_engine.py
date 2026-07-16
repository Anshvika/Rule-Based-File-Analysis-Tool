import os
import random
import threading
import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report

import config

random.seed(42)
np.random.seed(42)

# All extensions the one-hot encoder knows about (must be stable)
ALL_EXTENSIONS = [
    ".apk", ".exe", ".bat", ".js", ".zip", ".pdf",
    ".jpg", ".png", ".docx", ".txt", ".vbs", ".ps1",
    ".msi", ".jar", ".cmd"
]

# Global model state — loaded asynchronously
_model  = None
_scaler = None
_model_ready = False
_model_lock  = threading.Lock()

# Feature extraction


def _check_magic_bytes(filepath: str) -> int:
  
    _, ext = os.path.splitext(filepath.lower())
    if ext not in config.FILE_SIGNATURES:
        return 0
    offset, expected_hex = config.FILE_SIGNATURES[ext]
    expected = bytes.fromhex(expected_hex)
    try:
        with open(filepath, "rb") as f:
            f.seek(offset)
            actual = f.read(len(expected))
        return 0 if actual == expected else 1
    except Exception:
        return 0  # can't read = don't penalise


def extract_features(filepath: str) -> dict:
    filename   = os.path.basename(filepath)
    name_lower = filename.lower()
    parts      = name_lower.split(".")

    # Extension = last dotted segment (with dot prefix)
    ext = ("." + parts[-1]) if len(parts) > 1 else ""

    # File size — safe fallback if file is already gone
    try:
        size_kb = os.path.getsize(filepath) / 1024.0
    except OSError:
        size_kb = 0.0

    # Keyword detection
    kw_hits = [kw for kw in config.SUSPICIOUS_KEYWORDS if kw in name_lower]

    # Stem = everything before the first dot (the "true" filename)
    stem = parts[0] if parts else ""

    return {
        "filepath":               filepath,
        "filename":               filename,
        "extension":              ext,
        "size_kb":                size_kb,
        "is_risky_extension":     int(ext in config.RISKY_EXTENSIONS),
        "has_double_extension":   int(len(parts) >= 3),
        "mimics_image":           int(any(m in stem for m in config.IMAGE_MIMICS)),
        "has_suspicious_keyword": int(bool(kw_hits)),
        "keyword_count":          len(kw_hits),
        "magic_byte_mismatch":    _check_magic_bytes(filepath),
    }


# Approach 1: Rule-based scoring engine

# Each rule: (feature_key, condition_lambda, score_points, description)
SCORING_RULES = [
    ("is_risky_extension",     lambda v: v == 1, 50, "risky file extension"),
    ("magic_byte_mismatch",    lambda v: v == 1, 45, "file disguised (signature mismatch)"),
    ("has_double_extension",   lambda v: v == 1, 40, "double extension (.jpg.apk etc.)"),
    ("mimics_image",           lambda v: v == 1, 30, "filename mimics an image file"),
    ("keyword_count",          lambda v: v >= 2,  25, "multiple suspicious keywords"),
    ("has_suspicious_keyword", lambda v: v == 1, 20, "suspicious keyword in filename"),
    ("size_kb",                lambda v: v > 50000, 5, "unusually large file (>50 MB)"),
]


def score_file(features: dict) -> tuple:
 
    score   = 0
    reasons = []
    for key, condition, points, description in SCORING_RULES:
        if key in features and condition(features[key]):
            score  += points
            reasons.append(f"+{points} pts: {description}")
    return min(score, 100), reasons


def _classify_score(score: int) -> str:
    if score >= config.MALICIOUS_THRESHOLD:
        return "MALICIOUS"
    if score >= config.SUSPICIOUS_THRESHOLD:
        return "SUSPICIOUS"
    return "SAFE"


# Approach 2: Random Forest ML model
def _generate_synthetic_dataset(n_per_class: int = 500) -> pd.DataFrame:

    def safe_sample():
        ext = random.choice([".jpg", ".png", ".pdf", ".txt", ".docx", ".mp4"])
        return {
            "extension": ext, "size_kb": random.uniform(10, 5000),
            "is_risky_extension": 0, "has_double_extension": 0,
            "mimics_image": 0, "has_suspicious_keyword": 0,
            "keyword_count": 0, "magic_byte_mismatch": 0, "label": "SAFE"
        }

    def suspicious_sample():
        ext = random.choice([".zip", ".pdf", ".exe", ".apk", ".js"])
        return {
            "extension": ext, "size_kb": random.uniform(100, 20000),
            "is_risky_extension": int(ext in config.RISKY_EXTENSIONS),
            "has_double_extension": random.choice([0, 0, 1]),
            "mimics_image": random.choice([0, 1]),
            "has_suspicious_keyword": 1,
            "keyword_count": random.randint(1, 2),
            "magic_byte_mismatch": random.choice([0, 0, 1]),
            "label": "SUSPICIOUS"
        }

    def malicious_sample():
        ext = random.choice([".apk", ".exe", ".bat", ".vbs", ".ps1"])
        return {
            "extension": ext, "size_kb": random.uniform(200, 80000),
            "is_risky_extension": 1,
            "has_double_extension": random.choice([0, 1, 1]),
            "mimics_image": 1,
            "has_suspicious_keyword": random.choice([0, 1, 1]),
            "keyword_count": random.randint(0, 4),
            "magic_byte_mismatch": 1,
            "label": "MALICIOUS"
        }

    rows = (
        [safe_sample()       for _ in range(n_per_class)] +
        [suspicious_sample() for _ in range(n_per_class)] +
        [malicious_sample()  for _ in range(n_per_class)]
    )
    random.shuffle(rows)
    return pd.DataFrame(rows)


def _build_feature_matrix(df: pd.DataFrame) -> pd.DataFrame:

    feat = df[[
        "size_kb", "is_risky_extension", "has_double_extension",
        "mimics_image", "has_suspicious_keyword",
        "keyword_count", "magic_byte_mismatch"
    ]].copy()
    # One-hot encode extension
    for ext in ALL_EXTENSIONS:
        feat[f"ext_{ext.lstrip('.')}"] = (df["extension"] == ext).astype(int)
    return feat


def _train_model() -> tuple:
    
    print("[AI] Generating training data and fitting Random Forest...")
    df = _generate_synthetic_dataset(500)
    X  = _build_feature_matrix(df)
    y  = df["label"]

    scaler = StandardScaler()
    X_s    = X.copy()
    X_s["size_kb"] = scaler.fit_transform(X[["size_kb"]])

    X_train, X_test, y_train, y_test = train_test_split(
        X_s, y, test_size=0.2, random_state=42, stratify=y
    )
    clf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)

    acc = (clf.predict(X_test) == y_test).mean()
    print(f"[AI] Model trained. Test accuracy: {acc:.1%}")

    joblib.dump(clf,    config.MODEL_FILE)
    joblib.dump(scaler, config.SCALER_FILE)
    print(f"[AI] Saved {config.MODEL_FILE}")
    return clf, scaler


def _load_or_train_background():
 
    global _model, _scaler, _model_ready
    try:
        if os.path.exists(config.MODEL_FILE) and os.path.exists(config.SCALER_FILE):
            print("[AI] Loading existing ML model from disk...")
            clf    = joblib.load(config.MODEL_FILE)
            scaler = joblib.load(config.SCALER_FILE)
        else:
            clf, scaler = _train_model()
        with _model_lock:
            _model       = clf
            _scaler      = scaler
            _model_ready = True
        print("[AI] ML model is ready.")
    except Exception as e:
        print(f"[AI] Could not load/train model: {e}. Scoring-only mode active.")


def start_model_loading():
    t = threading.Thread(target=_load_or_train_background, daemon=True)
    t.start()

def _features_to_vector(features: dict, scaler: StandardScaler) -> np.ndarray:

    row = {
        "size_kb":                features["size_kb"],
        "is_risky_extension":     features["is_risky_extension"],
        "has_double_extension":   features["has_double_extension"],
        "mimics_image":           features["mimics_image"],
        "has_suspicious_keyword": features["has_suspicious_keyword"],
        "keyword_count":          features["keyword_count"],
        "magic_byte_mismatch":    features["magic_byte_mismatch"],
    }
    for ext in ALL_EXTENSIONS:
        row[f"ext_{ext.lstrip('.')}"] = int(features["extension"] == ext)
    df = pd.DataFrame([row])
    df["size_kb"] = scaler.transform(df[["size_kb"]])
    return df.values


def _ml_predict(features: dict) -> tuple:
    with _model_lock:
        ready  = _model_ready
        model  = _model
        scaler = _scaler
    if not ready:
        return None, None
    try:
        vec       = _features_to_vector(features, scaler)
        label     = model.predict(vec)[0]
        probs     = model.predict_proba(vec)[0]
        class_idx = list(model.classes_).index(label)
        return label, float(probs[class_idx])
    except Exception as e:
        print(f"[AI] ML prediction error: {e}")
        return None, None

# Combined analysis — public API used by folder_monitor

_severity = {"SAFE": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
def analyse_file(filepath: str) -> dict:
    features       = extract_features(filepath)
    score, reasons = score_file(features)
    score_verdict  = _classify_score(score)
    ml_verdict, ml_conf = _ml_predict(features)

    # Final = most severe of the two approaches
    if ml_verdict and _severity.get(ml_verdict, 0) > _severity.get(score_verdict, 0):
        final_verdict = ml_verdict
    else:
        final_verdict = score_verdict

    return {
        "filepath":       filepath,
        "filename":       features["filename"],
        "features":       features,
        "score":          score,
        "score_verdict":  score_verdict,
        "reasons":        reasons,
        "ml_verdict":     ml_verdict or "N/A",
        "ml_confidence":  ml_conf,
        "final_verdict":  final_verdict,
    }
