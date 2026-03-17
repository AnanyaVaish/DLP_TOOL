
import time
from config import LOG_EVENT_FILE

def log_event(event_type, path, user=None):
    """
    Logs every file system event (created/modified/deleted)
    """
    timestamp = time.ctime()
    user = user or "SYSTEM"
    log_message = f"{timestamp} | USER={user} | EVENT={event_type} | FILE={path}"

    # Write to file
    with open(LOG_EVENT_FILE, "a") as log:
        log.write(log_message + "\n")

    # Print to console
    print(f"[EVENT] {log_message}")