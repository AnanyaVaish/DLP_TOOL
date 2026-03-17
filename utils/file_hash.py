
import hashlib
from utils.file_utils import read_file_safely

def hash_file(path):
    """
    Compute SHA-256 hash of a file safely
    """
    try:
        content = read_file_safely(path)
        if not content:
            return None
        sha = hashlib.sha256()
        sha.update(content.encode('utf-8'))
        return sha.hexdigest()
    except Exception:
        return None