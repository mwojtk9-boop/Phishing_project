import email
from email import policy
from email.utils import parseaddr
import hashlib
import json
import re
from pathlib import Path
from bs4 import BeautifulSoup

BASE_DIR = Path.home() / "phishing-project"
INPUT_DIRS = {
    "ham": BASE_DIR / "data" / "ham",
    "phishing": BASE_DIR / "data" / "phishing_modern",
}
OUT_JSON_DIR = BASE_DIR / "output" / "json"
OUT_ATT_DIR = BASE_DIR / "output" / "attachments"

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_domain(addr_header: str) -> str:
    _, addr = parseaddr(addr_header or "")
    return addr.split("@")[-1].lower().strip(">") if "@" in addr else ""


def parse_auth_results(msg) -> dict:
    raw_headers = msg.get_all("Authentication-Results", []) + msg.get_all("Received-SPF", [])
    joined = " | ".join(str(h) for h in raw_headers)

    def find_status(proto: str) -> str:
        m = re.search(rf"\b{proto}\s*=\s*([a-zA-Z0-9_-]+)", joined, re.IGNORECASE)
        return m.group(1).lower() if m else "none"

    return {
        "spf": find_status("spf"),
        "dkim": find_status("dkim"),
        "dmarc": find_status("dmarc"),
        "raw": [str(h) for h in raw_headers],
    }


def parse_eml(eml_path: Path, label: str) -> dict:
    with open(eml_path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    from_hdr = str(msg.get("From", ""))
    return_path = str(msg.get("Return-Path", ""))
    reply_to = str(msg.get("Reply-To", ""))

    from_domain = extract_domain(from_hdr)
    rp_domain = extract_domain(return_path)
    reply_domain = extract_domain(reply_to)

    # Ścieżka relayów (odwrócona: od nadawcy do odbiorcy)
    received_raw = [str(r) for r in reversed(msg.get_all("Received", []))]
    relay_ips = []
    for r in received_raw:
        for ip in IP_REGEX.findall(r):
            if ip not in relay_ips and not ip.startswith(("127.", "10.", "192.168.")):
                relay_ips.append(ip)

    text_parts, html_parts, attachments = [], [], []
    urls = set()

    mail_att_dir = OUT_ATT_DIR / eml_path.stem

    for part in msg.walk():
        if part.is_multipart():
            continue

        ctype = part.get_content_type()
        disp = str(part.get_content_disposition() or "")
        filename = part.get_filename()

        if filename or "attachment" in disp:
            payload = part.get_payload(decode=True) or b""
            sha256 = hashlib.sha256(payload).hexdigest()
            safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", filename or f"unnamed_{sha256[:8]}")
            mail_att_dir.mkdir(parents=True, exist_ok=True)
            saved_path = mail_att_dir / safe_name
            saved_path.write_bytes(payload)

            attachments.append({
                "filename": filename or safe_name,
                "content_type": ctype,
                "size_bytes": len(payload),
                "sha256": sha256,
                "saved_path": str(saved_path),
            })
        elif ctype == "text/plain":
            try:
                content = part.get_content()
            except Exception:
                content = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
            text_parts.append(content)
            urls.update(URL_REGEX.findall(content))
        elif ctype == "text/html":
            try:
                html = part.get_content()
            except Exception:
                html = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
            html_parts.append(html)
            soup = BeautifulSoup(html, "lxml")
            for a in soup.find_all("a", href=True):
                href = a["href"].strip()
                if href.startswith(("http://", "https://")):
                    urls.add(href)
            urls.update(URL_REGEX.findall(soup.get_text(" ", strip=True)))

    body_text = "\n".join(text_parts).strip()
    if not body_text and html_parts:
        body_text = BeautifulSoup("\n".join(html_parts), "lxml").get_text("\n", strip=True)

    return {
        "file": eml_path.name,
        "ground_truth": label,
        "headers": {
            "from": from_hdr,
            "to": str(msg.get("To", "")),
            "subject": str(msg.get("Subject", "")),
            "date": str(msg.get("Date", "")),
            "return_path": return_path,
            "reply_to": reply_to,
            "from_domain": from_domain,
            "return_path_domain": rp_domain,
            "from_vs_return_path_mismatch": bool(from_domain and rp_domain and from_domain != rp_domain),
            "from_vs_reply_to_mismatch": bool(from_domain and reply_domain and from_domain != reply_domain),
        },
        "auth": parse_auth_results(msg),
        "relays": {
            "hop_count": len(received_raw),
            "public_ips": relay_ips,
            "received_chain": received_raw,
        },
        "urls": sorted(urls),
        "attachments": attachments,
        "body_text_preview": body_text[:4000],
    }


def main():
    OUT_JSON_DIR.mkdir(parents=True, exist_ok=True)
    OUT_ATT_DIR.mkdir(parents=True, exist_ok=True)

    stats = {"processed": 0, "errors": 0, "with_attachments": 0, "with_urls": 0}

    for label, folder in INPUT_DIRS.items():
        for eml_file in sorted(folder.glob("*.eml")):
            try:
                result = parse_eml(eml_file, label)
                out_file = OUT_JSON_DIR / f"{eml_file.stem}.json"
                out_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
                stats["processed"] += 1
                if result["attachments"]:
                    stats["with_attachments"] += 1
                if result["urls"]:
                    stats["with_urls"] += 1
            except Exception as e:
                print(f"[BŁĄD] {eml_file.name}: {e}")
                stats["errors"] += 1

    print("Gotowe! Podsumowanie:", stats)


if __name__ == "__main__":
    main()
