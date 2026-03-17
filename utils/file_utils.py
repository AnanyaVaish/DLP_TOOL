def read_file_safely(path):
    try:
        if path.lower().endswith((".txt", ".log", ".csv")):
            with open(path, "r", errors="ignore") as f:
                return f.read()
    except Exception:
        pass
    return None