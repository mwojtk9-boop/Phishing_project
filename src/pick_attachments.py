import email
from email import policy
import hashlib
import random
import shutil
from collections import Counter
from pathlib import Path

BASE_DIR = Path.home() / "phishing-project"
POT_DIR = BASE_DIR / "data" / "raw" / "phishing_pot" / "email"
TARGET_DIR = BASE_DIR / "data" / "phishing_modern"

TARGET_COUNT = 15
MAX_PER_EXT = 5
INTERESTING_EXTS = {
    ".pdf", ".html", ".htm", ".svg", ".zip", ".rar", ".7z",
    ".doc", ".docx", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx",
    ".js", ".vbs", ".iso", ".ics", ".eml", ".shtml", ".xht"
}


def find_interesting_attachment(eml_path: Path):
    raw = eml_path.read_bytes()
    # Szybki filtr przed pełnym parsowaniem MIME
    if b"filename" not in raw.lower() and b"attachment" not in raw.lower():
        return None

    msg = email.message_from_bytes(raw, policy=policy.default)
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if not filename:
            continue
        ext = Path(filename).suffix.lower()
        if ext in INTERESTING_EXTS:
            payload = part.get_payload(decode=True) or b""
            if len(payload) < 100:  # pomiń puste/uszkodzone
                continue
            sha256 = hashlib.sha256(payload).hexdigest()
            return filename, ext, sha256, len(payload)
    return None


def main():
    all_files = list(POT_DIR.glob("*.eml"))
    random.shuffle(all_files)

    selected = []
    seen_hashes = set()
    ext_counts = Counter()

    print(f"Przeszukuję {len(all_files)} plików w phishing_pot...")

    for eml_path in all_files:
        try:
            info = find_interesting_attachment(eml_path)
        except Exception:
            continue

        if not info:
            continue

        filename, ext, sha256, size = info
        if sha256 in seen_hashes:
            continue
        if ext_counts[ext] >= MAX_PER_EXT:
            continue

        seen_hashes.add(sha256)
        ext_counts[ext] += 1
        selected.append((eml_path, filename, ext, size))
        print(f"  [{len(selected):02d}/{TARGET_COUNT}] {eml_path.name} -> {filename} ({size} B)")

        if len(selected) >= TARGET_COUNT:
            break

    if not selected:
        print("Nie znaleziono pasujących załączników.")
        return

    # Podmień końcowe pliki w phishing_modern (phish_36.eml .. phish_50.eml)
    start_idx = 51 - len(selected)
    for offset, (src_path, filename, ext, _) in enumerate(selected):
        dst_path = TARGET_DIR / f"phish_{start_idx + offset:02d}.eml"
        shutil.copy2(src_path, dst_path)

    print("\nPodmieniono pliki:", f"phish_{start_idx:02d}.eml .. phish_50.eml")
    print("Rozkład rozszerzeń:", dict(ext_counts))


if __name__ == "__main__":
    main()
