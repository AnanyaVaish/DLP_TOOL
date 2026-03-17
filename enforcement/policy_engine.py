
from config import DLP_POLICY

def decide_action(pii_types):
    """
    Returns the strongest action required for detected PII
    """
    for pii in pii_types:
        action = DLP_POLICY.get(pii)
        if action == "QUARANTINE":
            return "QUARANTINE"
    return "LOG_ONLY"