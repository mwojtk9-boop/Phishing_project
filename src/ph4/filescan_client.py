import json
import time
from pathlib import Path
import requests

HTTP_TIMEOUT = 30


class FilescanQuotaError(Exception):
    pass


def load_sandbox_cache(path: Path) -> dict:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


def save_sandbox_cache(path: Path, cache: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=2, ensure_ascii=False), encoding="utf-8")


def _extract_tags(raw_tags) -> list[str]:
    tags = []
    for item in raw_tags or []:
        if isinstance(item, str):
            tags.append(item)
        elif isinstance(item, dict):
            name = item.get("name") or (item.get("tag") or {}).get("name")
            if name:
                tags.append(str(name))
    return sorted(set(tags))[:20]


def _extract_signals(raw_groups) -> list[dict]:
    signals = []
    for g in raw_groups or []:
        if isinstance(g, dict):
            signals.append(
                {
                    "description": g.get("description") or g.get("name") or "",
                    "strength": g.get("averageSignalStrength"),
                }
            )
    return signals[:15]


class FilescanClient:
    def __init__(self, api_key: str, cache_path: Path, base_url: str = "https://www.filescan.io"):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.cache_path = cache_path
        self.cache = load_sandbox_cache(cache_path)
        self.session = requests.Session()
        self.session.headers.update(
            {
                "X-Api-Key": self.api_key,
                "accept": "application/json",
                "User-Agent": "KRYCY26Z-Phishing-Pipeline/1.0",
            }
        )

    def submit_file(self, file_path: Path) -> str:
        with open(file_path, "rb") as f:
            resp = self.session.post(
                f"{self.base_url}/api/scan/file",
                files={"file": (file_path.name, f)},
                timeout=60,
            )
        if resp.status_code == 429:
            raise FilescanQuotaError("Przekroczono limit zapytań filescan.io (HTTP 429).")
        resp.raise_for_status()
        body = resp.json()
        flow_id = body.get("flow_id")
        if not flow_id:
            raise RuntimeError(f"Brak flow_id w odpowiedzi filescan.io: {body}")
        return str(flow_id)

    def poll_report(self, flow_id: str, max_wait: int = 180) -> dict:
        deadline = time.time() + max_wait
        params = [
            ("filter", "general"),
            ("filter", "overallState"),
            ("filter", "finalVerdict"),
            ("filter", "allTags"),
            ("filter", "allSignalGroups"),
        ]
        while time.time() < deadline:
            resp = self.session.get(
                f"{self.base_url}/api/scan/{flow_id}/report",
                params=params,
                timeout=HTTP_TIMEOUT,
            )
            if resp.status_code == 429:
                raise FilescanQuotaError("Przekroczono limit pollingu filescan.io (HTTP 429).")
            resp.raise_for_status()
            data = resp.json()
            if data.get("allFinished"):
                return self._summarize(flow_id, data)
            pause = max(3, min(int(data.get("pollPause", 5)), 15))
            time.sleep(pause)

        return {"engine": "filescan.io", "status": "timeout", "flow_id": flow_id}

    def _summarize(self, flow_id: str, raw: dict) -> dict:
        reports = raw.get("reports") or {}
        if not reports:
            return {"engine": "filescan.io", "status": "no_reports", "flow_id": flow_id}

        # Wybierz raport z najwyższym threatLevel, jeśli archiwum/kontener rozpakował podpliki
        best_rep = max(
            reports.values(),
            key=lambda r: float((r.get("finalVerdict") or {}).get("threatLevel") or -1),
        )
        fv = best_rep.get("finalVerdict") or {}
        threat_level = fv.get("threatLevel")
        # Przeskalowanie threatLevel (0..1) na skalę 0..10 spójną z CAPE/Tria.ge
        score_10 = round(max(0.0, float(threat_level)) * 10.0, 2) if isinstance(threat_level, (int, float)) else 0.0

        return {
            "engine": "filescan.io",
            "status": best_rep.get("overallState", "finished"),
            "flow_id": flow_id,
            "report_url": f"{self.base_url}/uploads/{flow_id}",
            "verdict": fv.get("verdict", "UNKNOWN"),
            "threat_level": threat_level,
            "score_0_10": score_10,
            "confidence": fv.get("confidence"),
            "tags": _extract_tags(best_rep.get("allTags")),
            "signals": _extract_signals(best_rep.get("allSignalGroups")),
            "subreports_count": len(reports),
        }

    def analyze_file(self, file_path: Path, sha256: str) -> dict:
        if sha256 and sha256 in self.cache:
            cached = dict(self.cache[sha256])
            cached["from_cache"] = True
            return cached

        flow_id = self.submit_file(file_path)
        summary = self.poll_report(flow_id)
        if sha256 and summary.get("status") in {"success", "success_partial"}:
            self.cache[sha256] = summary
            save_sandbox_cache(self.cache_path, self.cache)
        summary["from_cache"] = False
        return summary
