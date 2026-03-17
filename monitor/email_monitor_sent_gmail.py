# monitor/email_monitor_sent_gmail_text_only.py
import imaplib
import email
import time
import getpass
from detection.pii_detector import detect_pii
from logging.incident_logger import log_incident
from logging.event_logger import log_event
from config import EMAIL_SETTINGS

def extract_text_from_attachment(filename, content_bytes):
    """
    Extract text from .txt or .csv attachments
    """
    text = ""
    if filename.endswith(".txt") or filename.endswith(".csv"):
        try:
            text = content_bytes.decode(errors='ignore')
        except Exception:
            pass
    return text

def monitor_sent_emails_gmail(interval=60):
    """
    Monitors Gmail sent folder for PII in outgoing emails and text-based attachments
    """
    user = getpass.getuser()
    print("[DLP] Starting Gmail sent email monitoring (text attachments only)...")

    while True:
        try:
            # Connect and login
            mail = imaplib.IMAP4_SSL(EMAIL_SETTINGS["IMAP_SERVER"], EMAIL_SETTINGS["IMAP_PORT"])
            mail.login(EMAIL_SETTINGS["EMAIL"], EMAIL_SETTINGS["PASSWORD"])
            folder = EMAIL_SETTINGS["FOLDER"]

            # List folders and find exact Sent folder
            result, folders = mail.list()
            folder_names = [f.decode().split(' "/" ')[-1].replace('"','') for f in folders]
            if folder not in folder_names:
                print(f"[DLP] Folder '{folder}' not found. Available folders: {folder_names}")
                return

            # SELECT the folder (wrap in quotes to avoid BAD SELECT)
            mail.select(f'"{folder}"')
            print(f"[DLP] Connected to Gmail Sent folder: {folder}")
            break
        except Exception as e:
            print(f"[DLP] Gmail connection failed: {e}. Retrying in {interval}s...")
            time.sleep(interval)

    seen_uids = set()

    while True:
        try:
            result, data = mail.uid('search', None, "ALL")
            if result != 'OK':
                time.sleep(interval)
                continue

            uids = data[0].split()
            for uid in uids:
                if uid in seen_uids:
                    continue
                seen_uids.add(uid)

                result, msg_data = mail.uid('fetch', uid, '(RFC822)')
                if result != 'OK':
                    continue

                raw_email = msg_data[0][1]
                msg = email.message_from_bytes(raw_email)
                to_addr = msg['To']
                subject = msg['Subject']

                # Extract body
                body = ""
                attachments_text = ""
                if msg.is_multipart():
                    for part in msg.walk():
                        ctype = part.get_content_type()
                        disposition = part.get_content_disposition()
                        payload = part.get_payload(decode=True)

                        # Body
                        if ctype in ["text/plain", "text/html"] and disposition is None:
                            try:
                                body += payload.decode(errors='ignore')
                            except Exception:
                                continue

                        # Attachments (.txt and .csv only)
                        if disposition == "attachment" and payload:
                            filename = part.get_filename()
                            if filename and (filename.endswith(".txt") or filename.endswith(".csv")):
                                attachment_text = extract_text_from_attachment(filename, payload)
                                if attachment_text:
                                    attachments_text += f"\n[Attachment: {filename}]\n{attachment_text}"

                else:
                    try:
                        body = msg.get_payload(decode=True).decode(errors='ignore')
                    except Exception:
                        body = ""

                # Combine body + text attachments for PII detection
                full_text = body + attachments_text

                # Detect PII
                pii_found = detect_pii(full_text)
                if pii_found:
                    print(f"[EMAIL ALERT] PII detected in sent email to {to_addr} → {pii_found}")
                    log_incident(user, f"Sent email to {to_addr} | Subject: {subject}", pii_found, "ALERT")
                    log_event("EMAIL_SENT_MONITORED", f"Sent email to {to_addr} | Subject: {subject}", user)

            time.sleep(interval)

        except KeyboardInterrupt:
            print("\n[DLP] Gmail monitoring stopped by user.")
            break

        except Exception as e:
            print(f"[DLP] Error monitoring Gmail: {e}. Retrying in {interval}s...")
            time.sleep(interval)
