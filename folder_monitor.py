import os
import time
import threading
import config
import ai_engine
import alert_system

def _wait_for_file_stable(filepath: str, timeout: float = 10.0) -> bool:
    prev_size = -1
    deadline  = time.time() + timeout
    while time.time() < deadline:
        try:
            size = os.path.getsize(filepath)
        except OSError:
            return False   # file disappeared
        if size == prev_size and size > 0:
            return True    # size unchanged → write is complete
        prev_size = size
        time.sleep(0.5)
    return True   # timed out but proceed anyway


def _analyse_and_alert(filepath: str):
    try:
        if not _wait_for_file_stable(filepath):
            print(f"[Monitor] Skipping unstable file: {os.path.basename(filepath)}")
            return
        result = ai_engine.analyse_file(filepath)
        alert_system.handle_result(result)
    except Exception as e:
        print(f"[Monitor] Error analysing {os.path.basename(filepath)}: {e}")

class FolderMonitor:
    def __init__(self):
        self.watch_folder = config.WATCH_FOLDER
        self._known_files = set()    # filenames seen so far
        self._stop_event  = threading.Event()
        self._thread      = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        try:
            self._known_files = set(os.listdir(self.watch_folder))
            print(f"[Monitor] Baseline: {len(self._known_files)} file(s) ignored.")
        except Exception as e:
            print(f"[Monitor] Could not read watch folder: {e}")
            self._known_files = set()
        self._thread.start()
        print(f"[Monitor] Polling '{self.watch_folder}' every {config.POLL_INTERVAL}s")

    def stop(self):
        self._stop_event.set()
        self._thread.join(timeout=5)
        print("[Monitor] Stopped.")

    def _loop(self):
        while not self._stop_event.is_set():
            try:
                self._poll()
            except Exception as e:
                print(f"[Monitor] Poll error: {e}")
            # Sleep in small increments so stop() is responsive
            for _ in range(config.POLL_INTERVAL * 4):
                if self._stop_event.is_set():
                    return
                time.sleep(0.25)

    def _poll(self):
        try:
            current_files = set(os.listdir(self.watch_folder))
        except Exception as e:
            print(f"[Monitor] Cannot list folder: {e}")
            return

        new_files = current_files - self._known_files

        for fname in sorted(new_files):
            # Skip hidden files, temp browser download files, and directories
            if fname.startswith("."):
                continue
            if fname.endswith(".crdownload") or fname.endswith(".part"):
                continue   # Chrome/Firefox partial download — not ready yet

            filepath = os.path.join(self.watch_folder, fname)
            if os.path.isdir(filepath):
                self._known_files.add(fname)
                continue
            self._known_files.add(fname)
            print(f"[Monitor] New file detected: {fname}")
            t = threading.Thread(
                target=_analyse_and_alert,
                args=(filepath,),
                daemon=True
            )
            t.start()
