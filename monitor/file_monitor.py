import time
import getpass
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from utils.file_utils import read_file_safely
from detection.pii_detector import detect_pii
from enforcement.policy_engine import decide_action
from enforcement.quarantine import quarantine_file
from logging.event_logger import log_event
from logging.incident_logger import log_incident
from utils.file_hash import hash_file  #for duplicate detection


# Dictionary to store file hashes for duplicate detection
file_hashes = {}  # key: hash, value: file path


class DLPHandler(FileSystemEventHandler):

    def on_created(self, event):
        if not event.is_directory:
            user = getpass.getuser()
            # Log every file creation
            log_event("CREATED", event.src_path, user)
            # Process file for duplicates + PII
            self.process(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            user = getpass.getuser()
            # Log every file modification
            log_event("MODIFIED", event.src_path, user)
            # Process file for duplicates + PII
            self.process(event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            user = getpass.getuser()
            # Log file deletions
            log_event("DELETED", event.src_path, user)

    def process(self, path):
        """
        Process a file for duplicate detection and PII scanning
        """
        user = getpass.getuser()

        # ------------------
        # Duplicate detection
        # ------------------
        file_hash = hash_file(path)
        if file_hash:
            if file_hash in file_hashes:
                original_path = file_hashes[file_hash]
                alert_message = f"[DUPLICATE ALERT] {path} is a duplicate of {original_path}"
                print(alert_message)
                # Log duplicate as an incident
                log_incident(user, path, ["DUPLICATE"], "ALERT")
                # Optional: quarantine duplicate
                # quarantine_file(path)
                return
            else:
                # Store new file hash
                file_hashes[file_hash] = path

        # ------------------
        # PII detection
        # ------------------
        content = read_file_safely(path)
        if not content:
            return

        pii_found = detect_pii(content)
        if not pii_found:
            return

        action = decide_action(pii_found)

        # Print alert to console
        print(f"[ALERT] {action} → {path} → {pii_found}")

        # Log PII incidents
        log_incident(user, path, pii_found, action)

        # Quarantine if required
        if action == "QUARANTINE":
            quarantine_file(path)


def start_monitor(path):
    """
    Starts the DLP monitoring observer on a given path
    """
    observer = Observer()
    handler = DLPHandler()
    observer.schedule(handler, path, recursive=True)
    observer.start()

    print(f"[DLP] Monitoring started on: {path}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[DLP] Monitoring stopped.")
        observer.stop()

    observer.join()