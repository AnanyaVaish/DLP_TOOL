import os
import time
from threading import Thread
from config import MONITOR_PATH, QUARANTINE_DIR
from monitor.file_monitor import start_monitor
from monitor.baseline_scan import baseline_scan
from monitor.email_monitor_sent_gmail import monitor_sent_emails_gmail

if __name__ == "__main__":
    # Ensure quarantine folder exists
    os.makedirs(QUARANTINE_DIR, exist_ok=True)

    # --------------------------
    # Baseline Scan
    # --------------------------
    print("[DLP] Running baseline scan...")
    baseline_scan(MONITOR_PATH)
    print("[DLP] Baseline scan completed.")

    # --------------------------
    # Start File Monitoring
    # --------------------------
    file_monitor_thread = Thread(target=start_monitor, args=(MONITOR_PATH,), daemon=True)
    file_monitor_thread.start()
    print("[DLP] File monitoring started.")

    # --------------------------
    # Start Sent Email Monitoring (GMAIL)
    # --------------------------
    Thread(target=monitor_sent_emails_gmail, daemon=True).start()
    print("[DLP] Gmail sent email monitoring started.")

    # --------------------------
    # Keep main thread alive
    # --------------------------
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[DLP] Stopping DLP tool...")
