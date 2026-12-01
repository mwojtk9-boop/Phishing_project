import email
from email import policy
from email.utils import parseaddr
import hashlib
import json
import re
import sys
from pathlib import Path
from bs4 import BeautifulSoup
import extract_msg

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


def parse_auth_results(header_obj) -> dict:
    if not header_obj:
        return {"spf": "none", "dkim": "none", "dmarc": "none", "raw": []}

    raw_headers = header_obj.get_all("Authentication-Results", []) + header_obj.get_all("Received-SPF", [])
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


def parse_relays(header_obj) -> dict:
    if not header_obj:
        return {"hop_count": 0, "public_ips": [], "received_chain": []}

    received_raw = [str(r) for r in reversed(header_obj.get_all("Received", []))]
    relay_ips = []
    for r in received_raw:
        for ip in IP_REGEX.findall(r):
            if ip not in relay_ips and not ip.startswith(("127.", "10.", "192.168.")):
                relay_ips.append(ip)

    return {
        "hop_count": len(received_raw),
        "public_ips": relay_ips,
        "received_chain": received_raw,
    }


def save_attachment(payload: bytes, filename: str, ctype: str, mail_att_dir: Path) -> dict:
    sha256 = hashlib.sha256(payload).hexdigest()
    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", filename or f"unnamed_{sha256[:8]}")
    mail_att_dir.mkdir(parents=True, exist_ok=True)
    saved_path = mail_att_dir / safe_name
    saved_path.write_bytes(payload)

    return {
        "filename": filename or safe_name,
        "content_type": ctype or "application/octet-stream",
        "size_bytes": len(payload),
        "sha256": sha256,
        "saved_path": str(saved_path),
    }


def extract_urls_from_html(html: str) -> tuple[set, str]:
    urls = set()
    soup = BeautifulSoup(html, "lxml")
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("http://", "https://")):
            urls.add(href)
    plain = soup.get_text("\n", strip=True)
    urls.update(URL_REGEX.findall(plain))
    return urls, plain


def build_result(
    file_path: Path,
    label: str,
    from_hdr: str,
    to_hdr: str,
    subject: str,
    date_hdr: str,
    return_path: str,
    reply_to: str,
    header_obj,
    urls: set,
    attachments: list,
    body_text: str,
) -> dict:
    from_domain = extract_domain(from_hdr)
    rp_domain = extract_domain(return_path)
    reply_domain = extract_domain(reply_to)

    return {
        "file": file_path.name,
        "format": file_path.suffix.lower().lstrip("."),
        "ground_truth": label,
        "headers": {
            "from": from_hdr,
            "to": to_hdr,
            "subject": subject,
            "date": date_hdr,
            "return_path": return_path,
            "reply_to": reply_to,
            "from_domain": from_domain,
            "return_path_domain": rp_domain,
            "from_vs_return_path_mismatch": bool(from_domain and rp_domain and from_domain != rp_domain),
            "from_vs_reply_to_mismatch": bool(from_domain and reply_domain and from_domain != reply_domain),
        },
        "auth": parse_auth_results(header_obj),
        "relays": parse_relays(header_obj),
        "urls": sorted(urls),
        "attachments": attachments,
        "body_text_preview": body_text[:4000],
    }


def parse_eml(eml_path: Path, label: str = "unknown") -> dict:
    with open(eml_path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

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
            attachments.append(save_attachment(payload, filename, ctype, mail_att_dir))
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
            html_urls, _ = extract_urls_from_html(html)
            urls.update(html_urls)

    body_text = "\n".join(text_parts).strip()
    if not body_text and html_parts:
        _, body_text = extract_urls_from_html("\n".join(html_parts))

    return build_result(
        file_path=eml_path,
        label=label,
        from_hdr=str(msg.get("From", "")),
        to_hdr=str(msg.get("To", "")),
        subject=str(msg.get("Subject", "")),
        date_hdr=str(msg.get("Date", "")),
        return_path=str(msg.get("Return-Path", "")),
        reply_to=str(msg.get("Reply-To", "")),
        header_obj=msg,
        urls=urls,
        attachments=attachments,
        body_text=body_text,
    )


def parse_msg(msg_path: Path, label: str = "unknown") -> dict:
    msg = extract_msg.openMsg(str(msg_path))
    try:
        header_obj = msg.header  # obiekt email.message.Message z nagłówkami transportowymi (jeśli obecne)
        from_hdr = str(msg.sender or (header_obj.get("From", "") if header_obj else ""))
        to_hdr = str(msg.to or (header_obj.get("To", "") if header_obj else ""))
        subject = str(msg.subject or (header_obj.get("Subject", "") if header_obj else ""))
        date_hdr = str(msg.date or (header_obj.get("Date", "") if header_obj else ""))
        return_path = str(header_obj.get("Return-Path", "")) if header_obj else ""
        reply_to = str(header_obj.get("Reply-To", "")) if header_obj else ""

        urls = set()
        body_text = (msg.body or "").strip()
        if body_text:
            urls.update(URL_REGEX.findall(body_text))

        html_body = msg.htmlBody
        if html_body:
            if isinstance(html_body, bytes):
                html_body = html_body.decode("utf-8", errors="replace")
            html_urls, html_plain = extract_urls_from_html(html_body)
            urls.update(html_urls)
            if not body_text:
                body_text = html_plain

        attachments = []
        mail_att_dir = OUT_ATT_DIR / msg_path.stem
        for att in msg.attachments:
            data = getattr(att, "data", None)
            if isinstance(data, bytes):
                fname = getattr(att, "longFilename", None) or getattr(att, "shortFilename", None) or "unnamed.bin"
                ctype = getattr(att, "mimetype", None) or "application/octet-stream"
                attachments.append(save_attachment(data, fname, ctype, mail_att_dir))

        return build_result(
            file_path=msg_path,
            label=label,
            from_hdr=from_hdr,
            to_hdr=to_hdr,
            subject=subject,
            date_hdr=date_hdr,
            return_path=return_path,
            reply_to=reply_to,
            header_obj=header_obj,
            urls=urls,
            attachments=attachments,
            body_text=body_text,
        )
    finally:
        msg.close()


def parse_message(file_path: Path, label: str = "unknown") -> dict:
    ext = file_path.suffix.lower()
    if ext == ".eml":
        return parse_eml(file_path, label)
    if ext == ".msg":
        return parse_msg(file_path, label)
    raise ValueError(f"Nieobsługiwany format pliku: {ext}")


def main():
    OUT_JSON_DIR.mkdir(parents=True, exist_ok=True)
    OUT_ATT_DIR.mkdir(parents=True, exist_ok=True)

    # Tryb pojedynczego pliku: python src/phase2_parser.py sciezka/do/pliku.msg
    if len(sys.argv) > 1:
        target = Path(sys.argv[1])
        result = parse_message(target)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return

    stats = {"processed": 0, "errors": 0, "with_attachments": 0, "with_urls": 0}

    for label, folder in INPUT_DIRS.items():
        files = sorted(list(folder.glob("*.eml")) + list(folder.glob("*.msg")))
        for mail_file in files:
            try:
                result = parse_message(mail_file, label)
                out_file = OUT_JSON_DIR / f"{mail_file.stem}.json"
                out_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
                stats["processed"] += 1
                if result["attachments"]:
                    stats["with_attachments"] += 1
                if result["urls"]:
                    stats["with_urls"] += 1
            except Exception as e:
                print(f"[BŁĄD] {mail_file.name}: {e}")
                stats["errors"] += 1

    print("Gotowe! Podsumowanie:", stats)


if __name__ == "__main__":
    main()
