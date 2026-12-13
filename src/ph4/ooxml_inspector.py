from __future__ import annotations

import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

MAX_XML_BYTES = 5 * 1024 * 1024  # Zabezpieczenie przed zip-bombą

HYPERLINK_INSTR_RE = re.compile(r'HYPERLINK\s+"?(https?://[^"\s]+)"?', re.IGNORECASE)
URL_IN_TEXT_RE = re.compile(
    r'(?:https?://[^\s<>"\')]+|www\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s<>"\')]*)?)',
    re.IGNORECASE,
)
PHONE_OR_ID_RE = re.compile(r"(?:\+?\d[\d\s\-().]{7,}\d)")

# Ogólne, niezależne od marek wzorce dla callback phishingu (TOAD)
BILLING_PATTERNS: dict[str, re.Pattern[str]] = {
    "auto_renewal": re.compile(r"\bauto[- ]?renew(?:al|ing)?\b", re.IGNORECASE),
    "renewal": re.compile(r"\brenewal\b", re.IGNORECASE),
    "subscription": re.compile(r"\bsubscription\b", re.IGNORECASE),
    "membership": re.compile(r"\bmembership\b", re.IGNORECASE),
    "billing_or_invoice": re.compile(r"\b(?:billing|invoice|direct payment|charge[ds]?|charged)\b", re.IGNORECASE),
    "refund": re.compile(r"\brefund\b", re.IGNORECASE),
    "currency_amount": re.compile(r"(?:[$€£]\s?\d[\d,]*(?:\.\d{2})?|\b\d[\d,]*(?:\.\d{2})?\s?(?:USD|EUR|GBP|PLN)\b)"),
}

CALLBACK_PATTERNS: dict[str, re.Pattern[str]] = {
    "call_or_contact_support": re.compile(
        r"\b(?:call|contact)\s+(?:our\s+)?(?:customer\s+(?:care|service|support)|support|helpdesk|billing\s+team|the\s+number)\b",
        re.IGNORECASE,
    ),
    "toll_free": re.compile(r"\btoll[- ]?free\b", re.IGNORECASE),
    "cancel_action": re.compile(
        r"\bcancel\s+(?:auto[- ]?renewal|the\s+subscription|your\s+(?:subscription|order|membership|plan))\b",
        re.IGNORECASE,
    ),
    "refund_urgency": re.compile(r"\b(?:immediate\s+refund|request\s+a\s+refund)\b", re.IGNORECASE),
    "short_deadline": re.compile(r"\bwithin\s+(?:the\s+next\s+)?\d+\s*hours?\b", re.IGNORECASE),
}


def _normalize_host(raw_url: str) -> str:
    candidate = raw_url.strip().rstrip(".,;:)")
    if not candidate.lower().startswith(("http://", "https://")):
        candidate = f"http://{candidate}"
    host = (urlparse(candidate).hostname or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def _hosts_are_related(host_a: str, host_b: str) -> bool:
    if not host_a or not host_b:
        return True
    return (
        host_a == host_b
        or host_a.endswith(f".{host_b}")
        or host_b.endswith(f".{host_a}")
    )


def _read_xml_safely(zf: zipfile.ZipFile, member: str) -> bytes | None:
    info = zf.getinfo(member)
    if info.file_size > MAX_XML_BYTES:
        return None
    return zf.read(member)


def _load_hyperlink_rels(zf: zipfile.ZipFile, xml_part: str) -> dict[str, str]:
    part_name = Path(xml_part).name
    rels_path = f"word/_rels/{part_name}.rels"
    if rels_path not in zf.namelist():
        return {}
    raw = _read_xml_safely(zf, rels_path)
    if not raw:
        return {}
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return {}

    rels: dict[str, str] = {}
    for rel in root:
        if rel.tag.rsplit("}", 1)[-1] != "Relationship":
            continue
        rel_type = rel.attrib.get("Type", "")
        target = rel.attrib.get("Target", "").strip()
        rid = rel.attrib.get("Id", "").strip()
        if rid and target.lower().startswith(("http://", "https://")) and "hyperlink" in rel_type.lower():
            rels[rid] = target
    return rels


def _extract_links_from_xml(root: ET.Element, rels_map: dict[str, str]) -> list[tuple[str, str, str]]:
    """Zwraca listę krotek (target_url, display_text, source)."""
    links: list[tuple[str, str, str]] = []
    field_stack: list[dict[str, Any]] = []

    for elem in root.iter():
        local = elem.tag.rsplit("}", 1)[-1]

        # 1. Nowoczesne <w:hyperlink r:id="...">
        if local == "hyperlink":
            rid = elem.attrib.get(f"{{{R_NS}}}id") or elem.attrib.get("id")
            if rid and rid in rels_map:
                display = " ".join(t.strip() for t in elem.itertext() if t.strip())
                links.append((rels_map[rid], display, "hyperlink_rel"))

        # 2. Proste pole <w:fldSimple w:instr='HYPERLINK "..."'>
        elif local == "fldSimple":
            instr = elem.attrib.get(f"{{{W_NS}}}instr") or elem.attrib.get("instr") or ""
            m = HYPERLINK_INSTR_RE.search(instr)
            if m:
                display = " ".join(t.strip() for t in elem.itertext() if t.strip())
                links.append((m.group(1), display, "fld_simple"))

        # 3. Złożone pole Worda: <w:fldChar begin> -> <w:instrText> -> separate -> <w:t> -> end
        elif local == "fldChar":
            fld_type = elem.attrib.get(f"{{{W_NS}}}fldCharType") or elem.attrib.get("fldCharType")
            if fld_type == "begin":
                field_stack.append({"phase": "instr", "instr": [], "display": []})
            elif fld_type == "separate" and field_stack:
                field_stack[-1]["phase"] = "display"
            elif fld_type == "end" and field_stack:
                field = field_stack.pop()
                instr_text = "".join(field["instr"])
                display_text = " ".join("".join(field["display"]).split())
                m = HYPERLINK_INSTR_RE.search(instr_text)
                if m:
                    links.append((m.group(1), display_text, "field_code"))

        elif local == "instrText" and field_stack and field_stack[-1]["phase"] == "instr":
            if elem.text:
                field_stack[-1]["instr"].append(elem.text)

        elif local == "t" and field_stack and field_stack[-1]["phase"] == "display":
            if elem.text:
                field_stack[-1]["display"].append(elem.text)

    return links


def inspect_docx(file_path: Path, detected_mime: str | None = None) -> dict[str, Any]:
    """Bezpiecznie rozpakowuje .docx i wykrywa podmianę URL-i oraz wskaźniki TOAD."""
    empty_result: dict[str, Any] = {
        "analyzed": False,
        "status": "skipped",
        "text_length": 0,
        "media_files": [],
        "extracted_urls": [],
        "spoofed_links": [],
        "toad_indicators": {
            "suspected": False,
            "billing_matches": [],
            "callback_matches": [],
            "phone_like_strings": [],
            "has_embedded_media": False,
        },
        "flags": [],
    }

    is_docx = file_path.suffix.lower() == ".docx" or detected_mime == DOCX_MIME
    if not is_docx:
        return empty_result

    if not file_path.exists():
        empty_result["status"] = "missing_file"
        return empty_result

    try:
        zf = zipfile.ZipFile(file_path, "r")
    except (zipfile.BadZipFile, OSError):
        empty_result["status"] = "invalid_zip"
        return empty_result

    extracted_urls: list[str] = []
    seen_urls: set[str] = set()
    spoofed_links: list[dict[str, str]] = []
    seen_spoofs: set[tuple[str, str]] = set()
    text_chunks: list[str] = []

    with zf:
        names = zf.namelist()
        media_files = [n for n in names if n.startswith("word/media/") and not n.endswith("/")]
        xml_parts = [
            n
            for n in names
            if n.startswith("word/")
            and n.endswith(".xml")
            and any(k in Path(n).name for k in ("document", "header", "footer"))
        ]

        for part in xml_parts:
            raw_xml = _read_xml_safely(zf, part)
            if not raw_xml:
                continue
            try:
                root = ET.fromstring(raw_xml)
            except ET.ParseError:
                continue

            rels_map = _load_hyperlink_rels(zf, part)
            for target_url, display_text, source in _extract_links_from_xml(root, rels_map):
                clean_target = target_url.strip().rstrip(".,;:)")
                if clean_target and clean_target not in seen_urls:
                    seen_urls.add(clean_target)
                    extracted_urls.append(clean_target)

                target_host = _normalize_host(clean_target)
                for disp_match in URL_IN_TEXT_RE.findall(display_text):
                    clean_disp = disp_match.strip().rstrip(".,;:)")
                    display_host = _normalize_host(clean_disp)
                    if target_host and display_host and not _hosts_are_related(target_host, display_host):
                        pair = (target_host, display_host)
                        if pair not in seen_spoofs:
                            seen_spoofs.add(pair)
                            spoofed_links.append(
                                {
                                    "target_url": clean_target,
                                    "target_host": target_host,
                                    "display_url": clean_disp,
                                    "display_host": display_host,
                                    "source": source,
                                }
                            )

            # Tekst widoczny (pomijamy surowe <w:instrText>, żeby nie mieszać kodów pól z treścią)
            visible_parts = [
                elem.text.strip()
                for elem in root.iter()
                if elem.tag.rsplit("}", 1)[-1] == "t" and elem.text and elem.text.strip()
            ]
            if visible_parts:
                text_chunks.append(" ".join(visible_parts))

    full_text = re.sub(r"\s+", " ", " ".join(text_chunks)).strip()

    # Wyłap także jawne URL-e z treści dokumentu
    for raw_url in URL_IN_TEXT_RE.findall(full_text):
        clean_u = raw_url.strip().rstrip(".,;:)")
        if clean_u.lower().startswith(("http://", "https://")) and clean_u not in seen_urls:
            seen_urls.add(clean_u)
            extracted_urls.append(clean_u)

    billing_matches = sorted(name for name, pat in BILLING_PATTERNS.items() if pat.search(full_text))
    callback_matches = sorted(name for name, pat in CALLBACK_PATTERNS.items() if pat.search(full_text))
    phone_like = PHONE_OR_ID_RE.findall(full_text)[:5]

    # Wymagamy współwystępowania min. 2 sygnałów rozliczeniowych ORAZ min. 2 sygnałów presji/kontaktu
    toad_suspected = len(billing_matches) >= 2 and len(callback_matches) >= 2

    flags: list[str] = []
    if spoofed_links:
        flags.append("ooxml_spoofed_hyperlink")
    if toad_suspected:
        flags.append("ooxml_toad_callback_lure")

    return {
        "analyzed": True,
        "status": "ok",
        "text_length": len(full_text),
        "media_files": media_files,
        "extracted_urls": extracted_urls,
        "spoofed_links": spoofed_links,
        "toad_indicators": {
            "suspected": toad_suspected,
            "billing_matches": billing_matches,
            "callback_matches": callback_matches,
            "phone_like_strings": phone_like,
            "has_embedded_media": bool(media_files),
        },
        "flags": flags,
    }
