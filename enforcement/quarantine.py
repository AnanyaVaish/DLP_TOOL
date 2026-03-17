import os
import shutil
from config import QUARANTINE_DIR

def quarantine_file(path):
    try:
        filename = os.path.basename(path)
        destination = os.path.join(QUARANTINE_DIR, filename)
        shutil.move(path, destination)
        print(f"[QUARANTINED] {path}")
    except Exception as e:
        print(f"[ERROR] Quarantine failed for {path}: {e}")