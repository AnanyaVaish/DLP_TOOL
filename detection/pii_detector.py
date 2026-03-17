import re
from config import PII_PATTERNS

def detect_pii(content):
    detected = []
    for pii_type, pattern in PII_PATTERNS.items():
        if re.search(pattern, content):
            detected.append(pii_type)
    return detected