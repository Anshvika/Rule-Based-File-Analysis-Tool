import os
import csv
import time
import shutil
import datetime
import threading
import multiprocessing

import config
os.makedirs(config.QUARANTINE_DIR, exist_ok=True)

# Initialise CSV with header row if the file doesn't exist yet
if not os.path.exists(config.LOG_FILE):
    with open(config.LOG_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "timestamp", "filename", "score",
            "score_verdict", "ml_verdict", "final_verdict", "action"
        ])

# Sound

def _play_alarm_worker():
    try:
        import winsound           # Windows built-in
        for _ in range(5):
            winsound.Beep(1100, 350)
            time.sleep(0.08)
        return
    except ImportError:
        pass
    try:
        from playsound import playsound        # pip install playsound==1.2.2
        playsound("alert.wav")
        return
    except Exception:
        pass
    # Last resort: terminal bell
    print("\a\a\a\a\a", end="", flush=True)


def play_alarm():
    threading.Thread(target=_play_alarm_worker, daemon=True).start()

# Tkinter popup — runs in a SEPARATE PROCESS (not a thread)

def _popup_process_target(filename: str, verdict: str, score: int,
                           reasons: list, ml_verdict: str, ml_confidence):
    try:
        import tkinter as tk
        from tkinter import font as tkfont

        COLOR_MAP = {
            "MALICIOUS":  "#E24B4A",
            "SUSPICIOUS": "#EF9F27",
            "SAFE":       "#1D9E75",
        }
        color = COLOR_MAP.get(verdict, "#888780")

        root = tk.Tk()
        root.title(f"{verdict} — AI Threat Detection")
        root.geometry("500x300")
        root.resizable(False, False)
        root.configure(bg="#0d1117")
        root.attributes("-topmost", True)   # always on top

        # Centre window on screen
        root.update_idletasks()
        sw = root.winfo_screenwidth()
        sh = root.winfo_screenheight()
        root.geometry(f"500x300+{(sw - 500) // 2}+{(sh - 300) // 2}")

        bold   = tkfont.Font(family="Arial", size=13, weight="bold")
        normal = tkfont.Font(family="Arial", size=10)
        small  = tkfont.Font(family="Arial", size=9)

        # Coloured top strip
        tk.Frame(root, bg=color, height=6).pack(fill="x")

        # Verdict heading
        tk.Label(
            root,
            text=f"{verdict}: {filename}",
            font=bold, fg=color, bg="#0d1117",
            wraplength=460, justify="center"
        ).pack(pady=(14, 4))

        # Score
        tk.Label(
            root,
            text=f"Threat score:  {score} / 100",
            font=normal, fg="#e0e0e0", bg="#0d1117"
        ).pack()

        # Top reasons (up to 3)
        for reason in reasons[:3]:
            tk.Label(
                root, text=f"  {reason}",
                font=small, fg="#aaaaaa", bg="#0d1117"
            ).pack()

        # ML verdict if available
        if ml_verdict and ml_verdict != "N/A":
            conf_str = f"{ml_confidence:.0%}" if ml_confidence else "?"
            tk.Label(
                root,
                text=f"ML model:      {ml_verdict}  ({conf_str} confidence)",
                font=normal, fg="#e0e0e0", bg="#0d1117"
            ).pack(pady=(6, 0))

        # Quarantine note for malicious files
        if verdict == "MALICIOUS":
            tk.Label(
                root,
                text="File has been moved to quarantine/",
                font=small, fg="#06d6a0", bg="#0d1117"
            ).pack(pady=(4, 0))

        # Timestamp
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        tk.Label(
            root, text=f"Time: {ts}",
            font=small, fg="#555555", bg="#0d1117"
        ).pack(pady=(4, 0))

        # Dismiss button
        tk.Button(
            root, text="Dismiss", command=root.destroy,
            font=normal, bg=color, fg="white",
            activebackground="#444444", relief="flat",
            padx=20, pady=6, cursor="hand2"
        ).pack(pady=12)

        # Auto-close after 12 seconds so it never sticks around forever
        root.after(12_000, root.destroy)
        root.mainloop()

    except Exception as e:
        # Popup errors must never propagate to the parent process
        print(f"[Popup] Error in subprocess: {e}")


def show_popup(result: dict):
    # Extract only plain-type data; never pass complex objects across processes
    p = multiprocessing.Process(
        target=_popup_process_target,
        args=(
            result.get("filename", "unknown"),
            result.get("final_verdict", "SAFE"),
            result.get("score", 0),
            result.get("reasons", []),
            result.get("ml_verdict", "N/A"),
            result.get("ml_confidence"),
        ),
        daemon=True   # killed automatically when parent exits
    )
    p.start()
    # Do NOT call p.join() — that would block the monitor loop

# CSV logging

_log_lock = threading.Lock()   # prevent garbled lines from concurrent writes


def log_event(result: dict, action: str):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    row = [
        ts,
        result.get("filename", ""),
        result.get("score", ""),
        result.get("score_verdict", ""),
        result.get("ml_verdict", "N/A"),
        result.get("final_verdict", ""),
        action,
    ]
    with _log_lock:
        with open(config.LOG_FILE, "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(row)
            f.flush()
            try:
                os.fsync(f.fileno())   # guarantee write on Windows
            except Exception:
                pass

# Quarantine

def quarantine_file(filepath: str) -> str:
    ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    name = os.path.basename(filepath)
    dest = os.path.join(config.QUARANTINE_DIR, f"{ts}_{name}")
    try:
        shutil.move(filepath, dest)
        return dest
    except Exception as e:
        print(f"  [!] Quarantine failed for {name}: {e}")
        return ""

# Terminal output

def print_alert(result: dict):
    verdict = result.get("final_verdict", "SAFE")
    sep     = "=" if verdict == "MALICIOUS" else ("~" if verdict == "SUSPICIOUS" else "-")
    ts      = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(f"\n{sep * 56}")
    print(f"  {verdict}: {result.get('filename', '?')}")
    print(f"  Score : {result.get('score', 0)}/100   |   {ts}")
    for r in result.get("reasons", [])[:3]:
        print(f"  {r}")
    ml_v = result.get("ml_verdict", "N/A")
    ml_c = result.get("ml_confidence")
    if ml_v and ml_v != "N/A" and ml_c:
        print(f"  ML    : {ml_v} ({ml_c:.0%} confidence)")
    print(f"{sep * 56}\n")

# Main dispatch — called by folder_monitor for every detected file

def handle_result(result: dict):
    verdict = result.get("final_verdict", "SAFE")

    # Always print to terminal
    print_alert(result)

    if verdict == "SAFE":
        log_event(result, "allowed")

    elif verdict == "SUSPICIOUS":
        log_event(result, "popup warning shown")
        show_popup(result)

    elif verdict == "MALICIOUS":
        q_path = quarantine_file(result["filepath"])
        action = f"quarantined → {q_path}" if q_path else "quarantine failed"
        log_event(result, action)
        play_alarm()
        show_popup(result)
