from pathlib import Path
import magic

# Dozwolone typy MIME dla typowych rozszerzeń (uwzględnia niuanse libmagic, np. .docx jako zip)
EXPECTED_MIMES = {
    ".pdf": {"application/pdf"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
    },
    ".xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/zip",
    },
    ".doc": {"application/msword", "application/x-ole-storage", "application/CDFV2"},
    ".htm": {"text/html", "text/plain", "application/xhtml+xml", "text/xml"},
    ".html": {"text/html", "text/plain", "application/xhtml+xml", "text/xml"},
    ".iso": {"application/x-iso9660-image", "application/octet-stream"},
    ".ics": {"text/calendar", "text/plain"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".png": {"image/png"},
    ".gif": {"image/gif"},
    ".txt": {"text/plain"},
}

HIGH_RISK_EXTENSIONS = {
    ".exe", ".dll", ".lnk", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta",
    ".iso", ".img", ".zip", ".rar", ".7z",
    ".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx",
    ".htm", ".html", ".svg", ".ics",
}

HIGH_RISK_MIMES = {
    "application/x-dosexec",
    "application/x-executable",
    "application/x-msdownload",
    "application/x-iso9660-image",
    "application/pdf",
    "text/html",
    "application/javascript",
    "text/javascript",
    "application/zip",
    "application/x-rar",
    "application/x-7z-compressed",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}

BENIGN_SKIP_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".txt"}


def inspect_file(file_path: Path) -> dict:
    ext = file_path.suffix.lower()
    if not file_path.exists():
        return {
            "extension": ext,
            "detected_mime": "missing",
            "extension_mismatch": False,
            "size_bytes": 0,
        }

    detected_mime = magic.from_file(str(file_path), mime=True) or "application/octet-stream"
    expected = EXPECTED_MIMES.get(ext)
    mismatch = bool(expected and detected_mime not in expected)

    return {
        "extension": ext,
        "detected_mime": detected_mime,
        "extension_mismatch": mismatch,
        "size_bytes": file_path.stat().st_size,
    }


def should_detonate(triage: dict, yara_matches: list[dict]) -> tuple[bool, str]:
    valid_yara = [m for m in yara_matches if m.get("rule") != "FILE_MISSING"]
    ext = triage.get("extension", "")
    mime = triage.get("detected_mime", "")

    if mime == "missing":
        return False, "file_missing"
    if triage.get("extension_mismatch"):
        return True, f"extension_mismatch ({ext} vs {mime})"
    if valid_yara:
        return True, f"yara_match ({len(valid_yara)})"
    if ext in HIGH_RISK_EXTENSIONS or mime in HIGH_RISK_MIMES:
        return True, f"high_risk_type ({ext or mime})"
    if ext in BENIGN_SKIP_EXTENSIONS:
        return False, f"benign_static_asset ({ext})"
    return False, f"low_risk_other ({ext or mime})"
