
import time
from config import LOG_INCIDENT_FILE

def log_incident(user, path, pii_types, action):
    """
    Logs only PII detections and the action taken
    """
    timestamp = time.ctime()
    with open(LOG_INCIDENT_FILE, "a") as log:
        log.write(
            f"{timestamp} | USER={user} | FILE={path} | "
            f"PII={','.join(pii_types)} | ACTION={action}\n"
        )