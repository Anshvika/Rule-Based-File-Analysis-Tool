import os
import sys
import time
import multiprocessing
multiprocessing.freeze_support()
def main():
    import config
    import ai_engine
    import alert_system
    import folder_monitor
    print("=" * 58)
    print("  Rule Based File Analysis Dashboard")
    print("=" * 58)
    print(f"  Watching  : {config.WATCH_FOLDER}")
    print(f"  Quarantine: {os.path.abspath(config.QUARANTINE_DIR)}")
    print(f"  Log file  : {os.path.abspath(config.LOG_FILE)}")
    print(f"  Poll every: {config.POLL_INTERVAL}s")
    print("=" * 58)
    os.makedirs(config.QUARANTINE_DIR, exist_ok=True)
    os.makedirs(config.WATCH_FOLDER,   exist_ok=True)

    if not os.path.isdir(config.WATCH_FOLDER):
        print(f"\n[ERROR] Watch folder does not exist: {config.WATCH_FOLDER}")
        print("        Edit WATCH_FOLDER in config.py and try again.")
        sys.exit(1)
    ai_engine.start_model_loading()
    monitor = folder_monitor.FolderMonitor()
    monitor.start()
    
    print("\n[*] System active.")
    print("[*] Drop any file into your Downloads folder to test detection.")
    print("[*] Run  python dashboard.py  in a second terminal for the web dashboard.")
    print("[*] Press Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
        monitor.stop()
        print("[*] Goodbye.")

if __name__ == "__main__":
    main()
