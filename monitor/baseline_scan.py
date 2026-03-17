import os
from utils.file_utils import read_file_safely
import getpass
from logging.event_logger import log_event
from logging.incident_logger import log_incident
from detection.pii_detector import detect_pii

def baseline_scan(path):
    user = getpass.getuser()
    total_files = 0

    # Log baseline scan start
    log_event("BASELINE_SCAN_START", "System startup", user)
    print("[DLP] Starting baseline scan...")

    for root, _, files in os.walk(path):
        for file in files:
            total_files += 1
            full_path = os.path.join(root, file)


            content = read_file_safely(full_path)
            if not content:
                continue

            pii_found = detect_pii(content)
            if pii_found:
                print(f"[BASELINE ALERT] PII detected in {full_path} → {pii_found}")
                # Log PII incidents separately
                log_incident(user, full_path, pii_found, "LOG_ONLY")  # or "QUARANTINE" if you want to quarantine

    print("[DLP] Baseline scan completed.")

    # Log baseline scan end
    log_event("BASELINE_SCAN_END", f"Scanned {total_files} files", user)