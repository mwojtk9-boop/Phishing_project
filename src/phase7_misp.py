from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from email.utils import parseaddr
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
import urllib3
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[1]
DEFAULT_JSON_DIR = BASE_DIR / "output" / "json"
DEFAULT_CACHE_PATH = BASE_DIR / "output" / "misp_export_cache.json"
DEFAULT_DRY_RUN_DIR = BASE_DIR / "output" / "misp_events"

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Domena legalnej infrastruktury ochronnej / komunikatorów — nigdy nie ustawiamy to_ids=True,
# aby eksport nie spowodował zablokowania usług Microsoft/Symantec w SIEM/IDS.
SAFE_INFRA_SUFFIXES = (
    "safelinks.protection.outlook.com",
    "clicktime.symantec.com",
    "urldefense.proofpoint.com",
    "wa.me",
)

MALICIOUS_SANDBOX_VERDICTS = {"MALICIOUS", "LIKELY_MALICIOUS"}
MALICIOUS_YARA_SEVERITIES = {"high", "medium"}


class MispApiError(RuntimeError):
    """Błąd komunikacji z REST API MISP."""


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_valid_domain(value: str) -> bool:
    host = value.strip().lower().rstrip(".")
    if not host or "." not in host or " " in host or "/" in host:
        return False
    if _is_ip(host):
        return False
    return bool(re.match(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+$", host))


def _is_safe_infra(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    return any(h == suffix or h.endswith("." + suffix) for suffix in SAFE_INFRA_SUFFIXES)


def _clean_email(raw_header: str) -> str:
    _, addr = parseaddr(raw_header or "")
    addr = addr.strip()
    if "@" in addr and "." in addr.split("@", 1)[1] and " " not in addr:
        return addr
    return ""


def _sanitize_filename(name: str) -> str:
    return re.sub(r"[/\\|\r\n]+", "_", (name or "").strip())


def extract_iocs(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Ekstrahuje z raportu PH.2–PH.5 zwalidowane i odfiltrowane atrybuty MISP."""
    attrs: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add_attr(attr_type: str, category: str, value: str, to_ids: bool, comment: str = "") -> None:
        val = (value or "").strip()
        if not val:
            return
        key = (attr_type, val.lower() if attr_type in ("domain", "ip-dst", "email-src", "sha256") else val)
        if key in seen:
            return
        seen.add(key)
        item: dict[str, Any] = {
            "type": attr_type,
            "category": category,
            "value": val,
            "to_ids": to_ids,
        }
        if comment:
            item["comment"] = comment[:250]
        attrs.append(item)

    # 1. Kontekst wiadomości z PH.2 (to_ids=False — nadawca bywa spoofowany)
    headers = report.get("headers") or {}
    raw_from = str(headers.get("from") or headers.get("From") or "")
    sender = _clean_email(raw_from)
    if sender:
        add_attr("email-src", "Payload delivery", sender, to_ids=False, comment="Adres nadawcy (nagłówek From)")

    subject = str(headers.get("subject") or headers.get("Subject") or "").strip()
    if subject:
        add_attr("email-subject", "Payload delivery", subject[:250], to_ids=False, comment="Temat wiadomości")

    # 2. Złośliwe hosty i domeny z PH.3 (Threat Intel)
    malicious_hosts: dict[str, str] = {}
    ti = report.get("threat_intel") or {}
    hosts = ti.get("hosts") or {}
    if isinstance(hosts, dict):
        for raw_host, info in hosts.items():
            if not isinstance(info, dict):
                continue
            host = str(raw_host).strip().lower().rstrip(".")
            vt = info.get("virustotal") or {}
            vt_mal = int(vt.get("malicious") or 0)
            uh = info.get("urlhaus") or {}
            uh_hit = uh.get("query_status") == "ok" or int(uh.get("url_count") or 0) > 0

            reasons: list[str] = []
            if vt_mal >= 2:
                reasons.append(f"VirusTotal malicious={vt_mal}")
            if uh_hit:
                reasons.append("abuse.ch URLhaus hit")

            if reasons:
                malicious_hosts[host] = "; ".join(reasons)

    # 3. Ukryte linki z PH.4 (OOXML spoofed hyperlinks)
    aa = report.get("attachment_analysis") or {}
    aa_items = aa.get("items") or []
    spoofed_urls: list[tuple[str, str]] = []

    for it in aa_items:
        ooxml = it.get("ooxml_analysis") or {}
        for sp in ooxml.get("spoofed_links") or []:
            th = str(sp.get("target_host") or "").strip().lower().rstrip(".")
            tu = str(sp.get("target_url") or "").strip()
            dh = str(sp.get("display_host") or "?")
            note = f"OOXML spoofed hyperlink (wyświetlany jako {dh})"
            if th and th not in malicious_hosts:
                malicious_hosts[th] = note
            if tu.startswith(("http://", "https://")):
                spoofed_urls.append((tu, note))

    # Dodanie hostów jako domain lub ip-dst
    for host, note in sorted(malicious_hosts.items()):
        safe = _is_safe_infra(host)
        comment = f"{note} [safe-infra: to_ids=False]" if safe else note
        if _is_ip(host):
            add_attr("ip-dst", "Network activity", host, to_ids=not safe, comment=comment)
        elif _is_valid_domain(host):
            add_attr("domain", "Network activity", host, to_ids=not safe, comment=comment)

    # 4. Złośliwe URL-e (tylko powiązane z potwierdzonymi hostami lub OOXML spoofed_links)
    for tu, note in spoofed_urls:
        parsed_host = (urlparse(tu).hostname or "").lower().rstrip(".")
        add_attr("url", "Network activity", tu, to_ids=not _is_safe_infra(parsed_host), comment=note)

    raw_urls = report.get("urls") or report.get("extracted_urls") or []
    if isinstance(raw_urls, list):
        for entry in raw_urls:
            url_str = entry.get("url", "") if isinstance(entry, dict) else str(entry)
            url_str = url_str.strip()
            if not url_str.startswith(("http://", "https://")):
                continue
            host = (urlparse(url_str).hostname or "").lower().rstrip(".")
            if host in malicious_hosts:
                safe = _is_safe_infra(host)
                add_attr(
                    "url",
                    "Network activity",
                    url_str,
                    to_ids=not safe,
                    comment=f"URL powiązany z hostem: {malicious_hosts[host]}",
                )

    # 5. Złośliwe załączniki (SHA-256) z PH.3 i PH.4
    ti_files = ti.get("files") or {}
    aa_by_sha: dict[str, dict[str, Any]] = {}
    for it in aa_items:
        sha = str(it.get("sha256") or "").strip().lower()
        if sha:
            aa_by_sha[sha] = it

    attachments = report.get("attachments") or []
    for att in attachments:
        sha = str(att.get("sha256") or "").strip().lower()
        if not SHA256_RE.match(sha):
            continue
        fname = _sanitize_filename(str(att.get("filename") or ""))

        file_reasons: list[str] = []
        file_ti = ti_files.get(sha) or ti_files.get(sha.upper()) or {}
        if isinstance(file_ti, dict):
            vt_f = file_ti.get("virustotal") or {}
            vt_f_mal = int(vt_f.get("malicious") or 0)
            if vt_f_mal >= 3:
                file_reasons.append(f"VT file malicious={vt_f_mal}")
            mb = file_ti.get("malwarebazaar") or {}
            if mb.get("query_status") == "ok" or mb.get("found") is True:
                file_reasons.append("MalwareBazaar hit")

        aa_item = aa_by_sha.get(sha) or {}
        if (aa_item.get("triage") or {}).get("extension_mismatch"):
            file_reasons.append("MIME/extension mismatch")

        for m in aa_item.get("yara_matches") or []:
            rname = m.get("rule")
            sev = str(m.get("severity") or (m.get("meta") or {}).get("severity") or "low").lower()
            if rname and rname != "FILE_MISSING" and sev in MALICIOUS_YARA_SEVERITIES:
                file_reasons.append(f"YARA:{rname}")

        ooxml_flags = (aa_item.get("ooxml_analysis") or {}).get("flags") or []
        if ooxml_flags:
            file_reasons.append(f"OOXML:{','.join(ooxml_flags)}")

        sb_verdict = str((aa_item.get("sandbox") or {}).get("verdict") or "").upper()
        if sb_verdict in MALICIOUS_SANDBOX_VERDICTS:
            file_reasons.append(f"Sandbox:{sb_verdict}")

        if file_reasons:
            comment = "; ".join(file_reasons)
            if fname:
                add_attr("filename|sha256", "Payload delivery", f"{fname}|{sha}", to_ids=True, comment=comment)
            else:
                add_attr("sha256", "Payload delivery", sha, to_ids=True, comment=comment)

    # 6. Uzasadnienie werdyktu z PH.5 jako komentarz analityczny
    scoring = report.get("scoring") or {}
    explanation = str(scoring.get("summary_explanation") or "").strip()
    if explanation:
        add_attr("comment", "Other", explanation, to_ids=False, comment="Uzasadnienie werdyktu PH.5")

    return attrs


def build_misp_event(report: dict[str, Any], source_file: str) -> dict[str, Any]:
    """Buduje kompletny payload JSON zdarzenia MISP (kompatybilny z POST /events/add)."""
    scoring = report.get("scoring") or {}
    verdict = str(scoring.get("verdict") or "UNKNOWN").upper()
    score = int(scoring.get("score") or 0)
    subject = str((report.get("headers") or {}).get("subject") or "").strip()
    short_subj = (subject[:70] + "...") if len(subject) > 70 else subject

    info = f"[Phishing Pipeline] {source_file} | {verdict} ({score}/100)"
    if short_subj:
        info = f"{info} | {short_subj}"

    threat_level_id = "1" if verdict == "PHISHING" else "2"

    tags = [
        {"name": "tlp:amber"},
        {"name": "type:phishing"},
        {"name": f"phishing-pipeline:verdict=\"{verdict.lower()}\""},
    ]

    ooxml_flags = set(((report.get("attachment_analysis") or {}).get("summary") or {}).get("ooxml_flags") or [])
    if "ooxml_spoofed_hyperlink" in ooxml_flags:
        tags.append({"name": "phishing:spoofed-link"})
    if "ooxml_toad_callback_lure" in ooxml_flags:
        tags.append({"name": "phishing:toad"})

    attributes = extract_iocs(report)

    return {
        "Event": {
            "info": info,
            "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "distribution": "0",
            "threat_level_id": threat_level_id,
            "analysis": "2",
            "published": False,
            "Tag": tags,
            "Attribute": attributes,
        }
    }


class MispClient:
    """Lekki klient REST API dla MISP (2.4 / 2.5 / 3.0)."""

    def __init__(self, url: str, api_key: str, verify_ssl: bool = False, timeout: int = 20) -> None:
        self.base_url = url.rstrip("/")
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        if not verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )

    def create_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        endpoint = f"{self.base_url}/events/add"
        try:
            resp = self.session.post(
                endpoint,
                json=payload,
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise MispApiError(f"Błąd połączenia z MISP ({endpoint}): {exc}") from exc

        if resp.status_code >= 400:
            raise MispApiError(f"MISP HTTP {resp.status_code}: {resp.text[:400]}")

        data = resp.json()
        event = data.get("Event")
        if not isinstance(event, dict) or not event.get("id"):
            raise MispApiError(f"Nieoczekiwana odpowiedź MISP: {str(data)[:400]}")

        return {
            "event_id": str(event["id"]),
            "event_uuid": str(event.get("uuid") or ""),
            "attribute_count": len(event.get("Attribute") or payload["Event"]["Attribute"]),
        }


def _load_cache(cache_path: Path) -> dict[str, Any]:
    if cache_path.exists():
        try:
            return json.loads(cache_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
    return {}


def _save_cache(cache_path: Path, cache: dict[str, Any]) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(cache, indent=2, ensure_ascii=False), encoding="utf-8")


def export_reports(
    json_dir: Path = DEFAULT_JSON_DIR,
    misp_client: MispClient | None = None,
    cache_path: Path = DEFAULT_CACHE_PATH,
    dry_run: bool = False,
    dry_run_dir: Path = DEFAULT_DRY_RUN_DIR,
    include_suspicious: bool = False,
    only_file: str = "",
    force: bool = False,
    write_json: bool = True,
) -> dict[str, Any]:
    """Eksportuje wybrane raporty z PH.5 do MISP (lub zapisuje payloady JSON w trybie --dry-run)."""
    allowed_verdicts = {"PHISHING", "SUSPICIOUS"} if include_suspicious else {"PHISHING"}
    json_files = [json_dir / only_file] if only_file else sorted(json_dir.glob("*.json"))
    cache = _load_cache(cache_path) if not dry_run else {}

    stats = {
        "scanned": 0,
        "exported": 0,
        "dry_run_saved": 0,
        "from_cache": 0,
        "skipped": 0,
        "errors": 0,
        "total_attributes": 0,
        "total_ids_attributes": 0,
    }
    exported_items: list[dict[str, Any]] = []

    if dry_run:
        dry_run_dir.mkdir(parents=True, exist_ok=True)

    for jf in json_files:
        stats["scanned"] += 1
        rep = json.loads(jf.read_text(encoding="utf-8"))
        scoring = rep.get("scoring") or {}
        verdict = str(scoring.get("verdict") or "").upper()

        if verdict not in allowed_verdicts:
            stats["skipped"] += 1
            continue

        payload = build_misp_event(rep, jf.name)
        attrs = payload["Event"]["Attribute"]
        ids_count = sum(1 for a in attrs if a.get("to_ids"))

        if dry_run:
            out_file = dry_run_dir / f"{jf.stem}_misp.json"
            out_file.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            stats["dry_run_saved"] += 1
            stats["total_attributes"] += len(attrs)
            stats["total_ids_attributes"] += ids_count
            record = {
                "file": jf.name,
                "status": "dry_run",
                "output_path": str(out_file),
                "attribute_count": len(attrs),
                "ids_attribute_count": ids_count,
            }
            exported_items.append(record)
            continue

        if not force and jf.name in cache:
            cached = cache[jf.name]
            stats["from_cache"] += 1
            record = {
                "file": jf.name,
                "status": "cached",
                "event_id": cached.get("event_id"),
                "event_uuid": cached.get("event_uuid"),
                "attribute_count": cached.get("attribute_count", len(attrs)),
                "ids_attribute_count": cached.get("ids_attribute_count", ids_count),
            }
            exported_items.append(record)
            continue

        if misp_client is None:
            raise ValueError("Brak skonfigurowanego klienta MISP (uruchom z --dry-run lub ustaw MISP_URL/MISP_API_KEY).")

        try:
            res = misp_client.create_event(payload)
            exported_at = datetime.now(timezone.utc).isoformat()
            export_meta = {
                "status": "exported",
                "event_id": res["event_id"],
                "event_uuid": res["event_uuid"],
                "exported_at": exported_at,
                "attribute_count": res["attribute_count"],
                "ids_attribute_count": ids_count,
            }
            cache[jf.name] = export_meta
            _save_cache(cache_path, cache)

            if write_json:
                rep["misp_export"] = export_meta
                jf.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")

            stats["exported"] += 1
            stats["total_attributes"] += res["attribute_count"]
            stats["total_ids_attributes"] += ids_count
            exported_items.append({"file": jf.name, **export_meta})
        except MispApiError as exc:
            stats["errors"] += 1
            exported_items.append({"file": jf.name, "status": "error", "detail": str(exc)})

    return {"stats": stats, "items": exported_items}


def build_misp_client_from_env() -> MispClient:
    load_dotenv(BASE_DIR / ".env")
    url = os.getenv("MISP_URL", "").strip()
    api_key = os.getenv("MISP_API_KEY", "").strip()
    verify_ssl = os.getenv("MISP_VERIFY_SSL", "false").strip().lower() in ("1", "true", "yes")
    if not url or not api_key:
        raise SystemExit("Brak MISP_URL lub MISP_API_KEY w pliku .env!")
    return MispClient(url=url, api_key=api_key, verify_ssl=verify_ssl)


def main() -> None:
    parser = argparse.ArgumentParser(description="PH.7: Eksport zweryfikowanych IoC z raportów PH.5 do MISP")
    parser.add_argument("--json-dir", type=Path, default=DEFAULT_JSON_DIR, help="Katalog z raportami JSON")
    parser.add_argument("--only-file", type=str, default="", help="Wyeksportuj pojedynczy plik (np. phish_47.json)")
    parser.add_argument("--include-suspicious", action="store_true", help="Eksportuj też werdykty SUSPICIOUS (threat_level=2)")
    parser.add_argument("--dry-run", action="store_true", help="Zapisz zdarzenia MISP lokalnie bez wysyłki do API")
    parser.add_argument("--force", action="store_true", help="Ignoruj cache i utwórz nowe zdarzenie w MISP")
    parser.add_argument("--no-write-json", action="store_true", help="Nie zapisuj sekcji misp_export do output/json/")
    args = parser.parse_args()

    client = None if args.dry_run else build_misp_client_from_env()
    out = export_reports(
        json_dir=args.json_dir,
        misp_client=client,
        dry_run=args.dry_run,
        include_suspicious=args.include_suspicious,
        only_file=args.only_file,
        force=args.force,
        write_json=not args.no_write_json,
    )

    for item in out["items"]:
        st = item["status"]
        if st == "exported":
            print(
                f"[MISP EXPORT] {item['file']} -> event_id={item['event_id']} "
                f"(uuid={item['event_uuid']}, attrs={item['attribute_count']}, to_ids={item['ids_attribute_count']})"
            )
        elif st == "cached":
            print(f"[MISP CACHE]  {item['file']} -> już wyeksportowano jako event_id={item['event_id']}")
        elif st == "dry_run":
            print(
                f"[DRY-RUN]     {item['file']} -> {item['output_path']} "
                f"(attrs={item['attribute_count']}, to_ids={item['ids_attribute_count']})"
            )
        elif st == "error":
            print(f"[MISP ERROR]  {item['file']} -> {item['detail']}")

    print("Gotowe! Podsumowanie:", out["stats"])


if __name__ == "__main__":
    main()
