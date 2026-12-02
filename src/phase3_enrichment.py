import argparse
import ipaddress
import json
import os
import time
from pathlib import Path
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

BASE_DIR = Path.home() / "phishing-project"
JSON_DIR = BASE_DIR / "output" / "json"
CACHE_PATH = BASE_DIR / "output" / "ti_cache.json"

VT_SLEEP_SECONDS = 15.5  # darmowy limit VT: max 4 zapytania / minutę
HTTP_TIMEOUT = 20

# Szum techniczny w HTML/XML, który nie wnosi wartości TI i marnuje limit API
NOISE_DOMAINS = {
    "w3.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "purl.org",
    "xmlns.com",
    "example.com",
    "example.org",
    "localhost",
}


class QuotaExceededError(Exception):
    pass


def load_cache(path: Path) -> dict:
    default = {"vt_host": {}, "vt_file": {}, "urlhaus_url": {}, "mb_file": {}}
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        for k in default:
            data.setdefault(k, {})
        return data
    return default


def save_cache(path: Path, cache: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=2, ensure_ascii=False), encoding="utf-8")


def extract_host(url: str) -> str:
    try:
        host = (urlparse(url).hostname or "").lower().strip(".")
    except Exception:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def is_noise_host(host: str) -> bool:
    if not host or "." not in host:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_reserved
    except ValueError:
        pass
    return any(host == d or host.endswith(f".{d}") for d in NOISE_DOMAINS)


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class ThreatIntelClient:
    def __init__(self, vt_key: str, abusech_key: str, cache: dict, cache_path: Path):
        self.vt_key = vt_key
        self.abusech_key = abusech_key
        self.cache = cache
        self.cache_path = cache_path
        self.last_vt_call = 0.0
        self.vt_quota_hit = False
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "KRYCY26Z-Phishing-Pipeline/1.0"})

    def _vt_wait(self):
        elapsed = time.time() - self.last_vt_call
        if elapsed < VT_SLEEP_SECONDS:
            time.sleep(VT_SLEEP_SECONDS - elapsed)
        self.last_vt_call = time.time()

    def _vt_get(self, endpoint: str) -> dict:
        if not self.vt_key:
            return {"status": "skipped_no_key"}
        if self.vt_quota_hit:
            return {"status": "skipped_quota"}

        self._vt_wait()
        resp = self.session.get(
            f"https://www.virustotal.com/api/v3/{endpoint}",
            headers={"x-apikey": self.vt_key},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "found": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "reputation": attrs.get("reputation"),
                "categories": attrs.get("categories", {}),
            }
        if resp.status_code == 404:
            return {"found": False, "malicious": 0, "suspicious": 0}
        if resp.status_code == 429:
            self.vt_quota_hit = True
            raise QuotaExceededError("Osiągnięto limit zapytań VirusTotal (HTTP 429).")
        return {"error": f"HTTP {resp.status_code}"}

    def check_vt_host(self, host: str) -> dict:
        if host in self.cache["vt_host"]:
            return self.cache["vt_host"][host]
        endpoint = f"ip_addresses/{host}" if is_ip_address(host) else f"domains/{host}"
        res = self._vt_get(endpoint)
        if "error" not in res and "status" not in res:
            self.cache["vt_host"][host] = res
            save_cache(self.cache_path, self.cache)
        return res

    def check_vt_file(self, sha256: str) -> dict:
        if sha256 in self.cache["vt_file"]:
            return self.cache["vt_file"][sha256]
        res = self._vt_get(f"files/{sha256}")
        if "error" not in res and "status" not in res:
            self.cache["vt_file"][sha256] = res
            save_cache(self.cache_path, self.cache)
        return res

    def check_urlhaus_url(self, url: str) -> dict:
        if url in self.cache["urlhaus_url"]:
            return self.cache["urlhaus_url"][url]
        if not self.abusech_key:
            return {"status": "skipped_no_key"}

        resp = self.session.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            headers={"Auth-Key": self.abusech_key},
            data={"url": url},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            body = resp.json()
            qstatus = body.get("query_status", "unknown")
            res = {
                "found": qstatus == "ok",
                "query_status": qstatus,
                "threat": body.get("threat"),
                "url_status": body.get("url_status"),
                "tags": body.get("tags") or [],
            }
            self.cache["urlhaus_url"][url] = res
            save_cache(self.cache_path, self.cache)
            return res
        return {"error": f"HTTP {resp.status_code}"}

    def check_malwarebazaar_file(self, sha256: str) -> dict:
        if sha256 in self.cache["mb_file"]:
            return self.cache["mb_file"][sha256]
        if not self.abusech_key:
            return {"status": "skipped_no_key"}

        resp = self.session.post(
            "https://mb-api.abuse.ch/api/v1/",
            headers={"Auth-Key": self.abusech_key},
            data={"query": "get_info", "hash": sha256},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            body = resp.json()
            qstatus = body.get("query_status", "unknown")
            entry = (body.get("data") or [{}])[0] if qstatus == "ok" else {}
            res = {
                "found": qstatus == "ok",
                "query_status": qstatus,
                "signature": entry.get("signature"),
                "tags": entry.get("tags") or [],
            }
            self.cache["mb_file"][sha256] = res
            save_cache(self.cache_path, self.cache)
            return res
        return {"error": f"HTTP {resp.status_code}"}


def collect_email_iocs(report: dict) -> tuple[list[str], list[str], list[dict]]:
    urls = report.get("urls", [])
    clean_urls = []
    hosts = []
    for u in urls:
        h = extract_host(u)
        if not is_noise_host(h):
            clean_urls.append(u)
            if h not in hosts:
                hosts.append(h)
    attachments = report.get("attachments", [])
    return clean_urls, hosts, attachments


def enrich_report(report: dict, client: ThreatIntelClient) -> dict:
    clean_urls, hosts, attachments = collect_email_iocs(report)

    host_results = {}
    for h in hosts:
        host_results[h] = {"virustotal": client.check_vt_host(h)}

    url_results = {}
    for u in clean_urls:
        url_results[u] = {"urlhaus": client.check_urlhaus_url(u)}

    file_results = {}
    for att in attachments:
        sha = att.get("sha256", "")
        if not sha:
            continue
        file_results[sha] = {
            "filename": att.get("filename"),
            "virustotal": client.check_vt_file(sha),
            "malwarebazaar": client.check_malwarebazaar_file(sha),
        }

    vt_mal_hosts = sum(1 for v in host_results.values() if v["virustotal"].get("malicious", 0) > 0)
    vt_mal_files = sum(1 for v in file_results.values() if v["virustotal"].get("malicious", 0) > 0)
    urlhaus_hits = sum(1 for v in url_results.values() if v["urlhaus"].get("found"))
    mb_hits = sum(1 for v in file_results.values() if v["malwarebazaar"].get("found"))
    vt_max_mal = max(
        [0]
        + [v["virustotal"].get("malicious", 0) for v in host_results.values()]
        + [v["virustotal"].get("malicious", 0) for v in file_results.values()]
    )

    report["threat_intel"] = {
        "summary": {
            "checked_hosts": len(hosts),
            "checked_urls": len(clean_urls),
            "checked_files": len(file_results),
            "vt_malicious_hosts": vt_mal_hosts,
            "vt_malicious_files": vt_mal_files,
            "vt_max_malicious_engines": vt_max_mal,
            "urlhaus_hits": urlhaus_hits,
            "malwarebazaar_hits": mb_hits,
        },
        "hosts": host_results,
        "urls": url_results,
        "files": file_results,
    }
    return report


def main():
    load_dotenv(BASE_DIR / ".env")
    parser = argparse.ArgumentParser(description="PH.3: Wzbogacanie IoC (VirusTotal + abuse.ch)")
    parser.add_argument("--dry-run", action="store_true", help="Policz brakujące zapytania bez wywoływania API")
    parser.add_argument("--limit", type=int, default=0, help="Przetwórz tylko N pierwszych plików JSON (0 = wszystkie)")
    parser.add_argument("--only", choices=["all", "phishing", "ham"], default="all", help="Filtruj podzbiór maili")
    args = parser.parse_args()

    json_files = sorted(JSON_DIR.glob("*.json"))
    if args.only == "phishing":
        json_files = [p for p in json_files if p.name.startswith("phish_")]
    elif args.only == "ham":
        json_files = [p for p in json_files if p.name.startswith("ham_")]
    if args.limit > 0:
        json_files = json_files[: args.limit]

    cache = load_cache(CACHE_PATH)

    if args.dry_run:
        new_vt_hosts, new_vt_files, new_uh_urls, new_mb_files = set(), set(), set(), set()
        for jf in json_files:
            rep = json.loads(jf.read_text(encoding="utf-8"))
            clean_urls, hosts, atts = collect_email_iocs(rep)
            for h in hosts:
                if h not in cache["vt_host"]:
                    new_vt_hosts.add(h)
            for u in clean_urls:
                if u not in cache["urlhaus_url"]:
                    new_uh_urls.add(u)
            for a in atts:
                sha = a.get("sha256", "")
                if sha and sha not in cache["vt_file"]:
                    new_vt_files.add(sha)
                if sha and sha not in cache["mb_file"]:
                    new_mb_files.add(sha)

        vt_total = len(new_vt_hosts) + len(new_vt_files)
        est_min = (vt_total * VT_SLEEP_SECONDS) / 60
        print(f"Plików do sprawdzenia: {len(json_files)}")
        print(f"Nowe zapytania VirusTotal: {vt_total} (domeny/IP: {len(new_vt_hosts)}, pliki: {len(new_vt_files)})")
        print(f"Szacowany czas dla VT (limit 4/min): ~{est_min:.1f} min")
        print(f"Nowe zapytania abuse.ch: URLhaus={len(new_uh_urls)}, MalwareBazaar={len(new_mb_files)}")
        return

    vt_key = os.getenv("VT_API_KEY", "").strip()
    abusech_key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    if not vt_key:
        print("[UWAGA] Brak VT_API_KEY w .env — pomijam VirusTotal.")
    if not abusech_key:
        print("[UWAGA] Brak ABUSECH_AUTH_KEY w .env — pomijam abuse.ch.")

    client = ThreatIntelClient(vt_key, abusech_key, cache, CACHE_PATH)
    totals = {"enriched": 0, "vt_mal_mails": 0, "abusech_hits": 0}

    try:
        for i, jf in enumerate(json_files, 1):
            rep = json.loads(jf.read_text(encoding="utf-8"))
            rep = enrich_report(rep, client)
            jf.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")

            s = rep["threat_intel"]["summary"]
            totals["enriched"] += 1
            if s["vt_malicious_hosts"] > 0 or s["vt_malicious_files"] > 0:
                totals["vt_mal_mails"] += 1
            if s["urlhaus_hits"] > 0 or s["malwarebazaar_hits"] > 0:
                totals["abusech_hits"] += 1

            print(
                f"[{i:03d}/{len(json_files):03d}] {jf.name}: "
                f"VT_host_mal={s['vt_malicious_hosts']}, VT_file_mal={s['vt_malicious_files']}, "
                f"URLhaus={s['urlhaus_hits']}, MB={s['malwarebazaar_hits']}"
            )
    except QuotaExceededError as e:
        print(f"\n[PRZERWANO] {e}")
        print("Dotychczasowe wyniki zostały zapisane w output/ti_cache.json — uruchom skrypt ponownie później.")

    print("\nPodsumowanie:", totals)


if __name__ == "__main__":
    main()
