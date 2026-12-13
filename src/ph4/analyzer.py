import argparse
import json
import os
import time
from pathlib import Path
from dotenv import load_dotenv

from ph4.file_triage import inspect_file, should_detonate
from ph4.filescan_client import FilescanClient, FilescanQuotaError
from ph4.ooxml_inspector import inspect_docx
from ph4.yara_scanner import compile_yara_rules, scan_file_yara

BASE_DIR = Path.home() / "phishing-project"
JSON_DIR = BASE_DIR / "output" / "json"
RULES_PATH = BASE_DIR / "rules" / "phishing_attachments.yar"
SANDBOX_CACHE_PATH = BASE_DIR / "output" / "sandbox_cache.json"


def analyze_report_attachments(report: dict, rules, sandbox_client=None, dry_run: bool = False) -> dict:
    attachments = report.get("attachments", [])
    items = []
    total_yara_hits = 0
    mime_mismatches = 0
    detonation_candidates = 0
    max_sandbox_score = 0.0
    sandbox_verdicts = []
    ooxml_flags_set = set()
    ooxml_spoofed_links = 0
    ooxml_toad_hits = 0

    for att in attachments:
        saved_path = Path(att.get("saved_path", ""))
        sha256 = att.get("sha256", "")

        # 1. File triage (python-magic)
        triage = inspect_file(saved_path)
        if triage.get("extension_mismatch"):
            mime_mismatches += 1

        # 2. YARA (lokalnie, zawsze dla wszystkich załączników)
        yara_hits = scan_file_yara(saved_path, rules)
        valid_yara = [h for h in yara_hits if h.get("rule") != "FILE_MISSING"]
        total_yara_hits += len(valid_yara)

        # 3. Inspekcja statyczna OOXML (.docx — rozpakowany XML, ukryte linki, TOAD)
        ooxml_res = inspect_docx(saved_path, detected_mime=triage.get("detected_mime"))
        ooxml_flags_set.update(ooxml_res.get("flags", []))
        ooxml_spoofed_links += len(ooxml_res.get("spoofed_links", []))
        if ooxml_res.get("toad_indicators", {}).get("suspected"):
            ooxml_toad_hits += 1

        # 4. Bramka decyzyjna
        send_to_sandbox, reason = should_detonate(triage, yara_hits)
        if send_to_sandbox:
            detonation_candidates += 1

        # 5. Sandbox (tylko dla zakwalifikowanych plików)
        if not send_to_sandbox:
            sandbox_res = {"status": "skipped_by_triage", "reason": reason}
        elif dry_run or sandbox_client is None:
            sandbox_res = {"status": "queued_dry_run" if dry_run else "not_configured", "reason": reason}
        else:
            try:
                sandbox_res = sandbox_client.analyze_file(saved_path, sha256)
                score = sandbox_res.get("score_0_10")
                if isinstance(score, (int, float)):
                    max_sandbox_score = max(max_sandbox_score, float(score))
                if sandbox_res.get("verdict"):
                    sandbox_verdicts.append(sandbox_res["verdict"])
            except FilescanQuotaError:
                raise
            except Exception as e:
                sandbox_res = {"status": "error", "detail": str(e)}

        items.append(
            {
                "filename": att.get("filename"),
                "sha256": sha256,
                "triage": {**triage, "send_to_sandbox": send_to_sandbox, "decision_reason": reason},
                "yara_matches": yara_hits,
                "ooxml_analysis": ooxml_res,
                "sandbox": sandbox_res,
            }
        )

    report["attachment_analysis"] = {
        "summary": {
            "attachments_scanned": len(attachments),
            "mime_mismatches": mime_mismatches,
            "yara_total_matches": total_yara_hits,
            "ooxml_flags": sorted(ooxml_flags_set),
            "ooxml_spoofed_links": ooxml_spoofed_links,
            "ooxml_toad_hits": ooxml_toad_hits,
            "detonation_candidates": detonation_candidates,
            "sandbox_max_score": max_sandbox_score,
            "sandbox_verdicts": sorted(set(sandbox_verdicts)),
        },
        "items": items,
    }
    return report


def build_sandbox_client(engine: str):
    if engine == "none":
        return None
    if engine == "filescan":
        key = os.getenv("FILESCAN_API_KEY", "").strip()
        if not key:
            raise SystemExit("Brak FILESCAN_API_KEY w pliku .env!")
        return FilescanClient(api_key=key, cache_path=SANDBOX_CACHE_PATH)
    raise ValueError(f"Nieznany silnik sandbox: {engine}")


def main():
    load_dotenv(BASE_DIR / ".env")
    parser = argparse.ArgumentParser(description="PH.4: Triage (python-magic) + YARA + OOXML + Sandbox (filescan.io)")
    parser.add_argument("--sandbox", choices=["none", "filescan"], default="filescan", help="Wybierz silnik sandboxa")
    parser.add_argument("--dry-run", action="store_true", help="Uruchom triage, YARA i OOXML bez wysyłania plików do API")
    parser.add_argument("--only-file", type=str, default="", help="Przetwórz pojedynczy raport JSON (np. phish_48.json)")
    parser.add_argument("--pause", type=float, default=4.0, help="Pauza (s) między nowymi wysyłkami do sandboxa")
    args = parser.parse_args()

    rules = compile_yara_rules(RULES_PATH)
    sandbox_client = None if args.dry_run else build_sandbox_client(args.sandbox)
    json_files = [JSON_DIR / args.only_file] if args.only_file else sorted(JSON_DIR.glob("*.json"))

    stats = {
        "processed": 0,
        "mails_with_attachments": 0,
        "yara_hit_mails": 0,
        "ooxml_flagged_mails": 0,
        "mime_mismatches": 0,
        "detonation_candidates": 0,
        "sandbox_analyzed": 0,
    }

    try:
        for jf in json_files:
            rep = json.loads(jf.read_text(encoding="utf-8"))
            rep = analyze_report_attachments(rep, rules, sandbox_client=sandbox_client, dry_run=args.dry_run)
            jf.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")

            s = rep["attachment_analysis"]["summary"]
            stats["processed"] += 1
            if s["attachments_scanned"] > 0:
                stats["mails_with_attachments"] += 1
            if s["yara_total_matches"] > 0:
                stats["yara_hit_mails"] += 1
            if s["ooxml_flags"]:
                stats["ooxml_flagged_mails"] += 1
            stats["mime_mismatches"] += s["mime_mismatches"]
            stats["detonation_candidates"] += s["detonation_candidates"]

            for item in rep["attachment_analysis"]["items"]:
                ooxml_flags = (item.get("ooxml_analysis") or {}).get("flags", [])
                if ooxml_flags:
                    print(f"[OOXML] {jf.name} | {item['filename']} -> flags={ooxml_flags}")

                sb = item["sandbox"]
                if sb.get("engine"):
                    stats["sandbox_analyzed"] += 1
                    print(
                        f"[SANDBOX] {jf.name} | {item['filename']} -> "
                        f"verdict={sb.get('verdict')} score={sb.get('score_0_10')} "
                        f"cache={sb.get('from_cache')} ({item['triage']['detected_mime']})"
                    )
                    if not sb.get("from_cache") and args.pause > 0:
                        time.sleep(args.pause)
                elif item["triage"]["extension_mismatch"]:
                    print(f"[MIME MISMATCH] {jf.name} | {item['filename']}: {item['triage']['decision_reason']}")
                elif args.dry_run and item["triage"]["send_to_sandbox"]:
                    print(f"[DRY-RUN -> SEND] {jf.name} | {item['filename']} ({item['triage']['detected_mime']}) | powód: {item['triage']['decision_reason']}")
                elif args.dry_run:
                    print(f"[DRY-RUN -> SKIP] {jf.name} | {item['filename']} ({item['triage']['detected_mime']}) | powód: {item['triage']['decision_reason']}")
    except FilescanQuotaError as e:
        print(f"\n[PRZERWANO] {e}\nDotychczasowe wyniki zapisano w output/sandbox_cache.json.")

    print("Gotowe! Podsumowanie:", stats)


if __name__ == "__main__":
    main()
