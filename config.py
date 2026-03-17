import os

# Paths
MONITOR_PATH = r"C:\Users\Public"
LOG_EVENT_FILE = r"C:\Users\Ananya Vaish\OneDrive\Desktop\dlp_tool\logging\dlp_events.log"
LOG_INCIDENT_FILE = r"C:\Users\Ananya Vaish\OneDrive\Desktop\dlp_tool\logging\dlp_incidents.log"
QUARANTINE_DIR = r"C:\Users\Ananya Vaish\OneDrive\Desktop\dlp_tool\dlp_quarantine"

# DLP Policy
DLP_POLICY = {
    # High-risk PII (strict action)
    "AADHAAR": "QUARANTINE",
    "PASSPORT": "QUARANTINE",
    "BANK_ACCOUNT": "QUARANTINE",
    "CREDIT_CARD": "QUARANTINE",

    # Medium-risk PII
    "PAN": "LOG_ONLY",
    "DRIVING_LICENSE": "LOG_ONLY",
    "VOTER_ID": "LOG_ONLY",

    # Digital PII
    "EMAIL": "LOG_ONLY",
    "PHONE": "LOG_ONLY",
    "IP_ADDRESS": "LOG_ONLY"
}

# PII Regex Patterns
PII_PATTERNS = {
    # Indian identifiers
    "AADHAAR": r"\b\d{4}\s\d{4}\s\d{4}\b",
    "PAN": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
    "VOTER_ID": r"\b[A-Z]{3}[0-9]{7}\b",
    "DRIVING_LICENSE": r"\b[A-Z]{2}[0-9]{13}\b",

    # Financial
    "BANK_ACCOUNT": r"\b\d{9,18}\b",
    "CREDIT_CARD": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",

    # Digital PII
    "EMAIL": r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
    "PHONE": r"\b[6-9]\d{9}\b",
    "IP_ADDRESS": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",

    # Passport (Indian format – basic)
    "PASSPORT": r"\b[A-Z][0-9]{7}\b"
}

# E-mail Settingd
EMAIL_SETTINGS = {
    "EMAIL": "this.is.just.an.example.mail@gmail.com",       # Gmail address
    "PASSWORD": "wbrs wesq pjha scwz",       # App password
    "IMAP_SERVER": "imap.gmail.com",
    "IMAP_PORT": 993,
    "FOLDER": "[Gmail]/Sent Mail"          # Gmail Sent folder
}