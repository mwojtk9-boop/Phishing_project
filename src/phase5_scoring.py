from __future__ import annotations

import argparse
import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parents[1]
DEFAULT_JSON_DIR = BASE_DIR / "output" / "json"
DEFAULT_CSV_PATH = BASE_DIR / "output" / "ph5_results.csv"
DEFAULT_MD_PATH = BASE_DIR / "output" / "ph5_report.md"

THRESHOLD_SUSPICIOUS = 30
THRESHOLD_PHISHING = 60
AUTH_MAX_POINTS = 45

# Ogólna, wielojęzyczna heurystyka socjotechniki (EN/DE/PT/PL) — Opcja A
SE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "pilność/blokada",
        re.compile(
            r"\b(immediate\s+action|urgent\s+action|account\s+(?:suspended|disabled|locked|restricted)|"
            r"cloud\s+services\s+disabled|unusual\s+sign[\s-]?in|verify\s+your\s+account|"
            r"konto\s+(?:zablokowane|zawieszone)|pilna\s+weryfikacja|sofortig\w*|seu\s+pedido\s+est[aá]\s+retido)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "płatność/faktura",
        re.compile(
            r"\b(invalid\s+billing|order\s+confirmation|auto[\s-]?renew(?:al)?|billing\s+payment|"
            r"fatura|faktura\s+do\s+zapłaty|payment\s+(?:failed|declined)|refund\s+request)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "nagroda/bonus",
        re.compile(
            r"\b(claim\s+your\s+bonus|promo\s+code|free\s+(?:chance|spins)|freispiele|gewinntag|"
            r"sonderrabatt|annual\s+rewards|assets\s+are\s+approved|novo\s+limite\s+de\s+cr[eé]dito|"
            r"congratulations\s*[-–]|wygrałeś)\b",
            re.IGNORECASE,
        ),
    ),
]

YARA_WEIGHTS: dict[str, int] = {"high": 45, "medium": 30, "low": 15}
SANDBOX_WEIGHTS: dict[str, int] = {
    "MALICIOUS": 65,
    "LIKELY_MALICIOUS": 45,
    "SUSPICIOUS": 25,
}


def _extract_vt_categories(vt_obj: dict[str, Any]) -> list[str]:
    cats = vt_obj.get("categories")
    if isinstance(cats, dict):
        return [str(v).lower() for v in cats.values() if v]
    if isinstance(cats, list):
        return [str(v).lower() for v in cats if v]
    return []


def _add_reason(
    reasons: list[dict[str, Any]],
    layer: str,
    points: int,
    code: str,
    detail: str,
) -> None:
    reasons.append(
        {
            "layer": layer,
            "points": points,
            "code": code,
            "detail": detail,
        }
    )


def score_report(report: dict[str, Any]) -> dict[str, Any]:
    """Oblicza wynik ryzyka (0-100), werdykt oraz czytelne uzasadnienie na podstawie PH.2–PH.4."""
    reasons: list[dict[str, Any]] = []
    ph2_pts = 0
    ph3_pts = 0
    ph4_pts = 0

    # =========================================================================
    # WARSTWA PH.2: Nagłówki, autentykacja i heurystyka socjotechniki
    # =========================================================================
    headers = report.get("headers") or {}
    auth = report.get("auth") or {}

    auth_pts = 0
    spf = str(auth.get("spf") or "").strip().lower()
    dkim = str(auth.get("dkim") or "").strip().lower()
    dmarc = str(auth.get("dmarc") or "").strip().lower()

    if spf in ("fail", "softfail") or spf.startswith(("fail", "softfail")):
        auth_pts += 20
        _add_reason(reasons, "PH.2", 20, "auth_spf_fail", f"Błąd autentykacji SPF ({spf})")
    if dkim == "fail" or dkim.startswith("fail"):
        auth_pts += 20
        _add_reason(reasons, "PH.2", 20, "auth_dkim_fail", f"Błąd autentykacji DKIM ({dkim})")
    if dmarc == "fail" or dmarc.startswith("fail"):
        auth_pts += 20
        _add_reason(reasons, "PH.2", 20, "auth_dmarc_fail", f"Błąd polityki DMARC ({dmarc})")

    if auth_pts > AUTH_MAX_POINTS:
        excess = auth_pts - AUTH_MAX_POINTS
        _add_reason(
            reasons,
            "PH.2",
            -excess,
            "auth_cap",
            f"Ograniczenie sumy punktów autentykacji do maks. {AUTH_MAX_POINTS} pkt",
        )
        auth_pts = AUTH_MAX_POINTS
    ph2_pts += auth_pts

    if headers.get("from_vs_reply_to_mismatch"):
        ph2_pts += 5
        _add_reason(reasons, "PH.2", 5, "reply_to_mismatch", "Niezgodność domen nagłówków From i Reply-To")

    # from_vs_return_path_mismatch ma celowo wagę 0 (częste w listach dyskusyjnych i ESP)

    subject = str(headers.get("subject") or "")
    body_prev = str(report.get("body_text_preview") or "")[:300]
    text_for_se = f"{subject}\n{body_prev}"
    se_hits = [label for label, pat in SE_PATTERNS if pat.search(text_for_se)]
    if se_hits:
        ph2_pts += 15
        _add_reason(
            reasons,
            "PH.2",
            15,
            "social_engineering_lure",
            f"Wzorce socjotechniki w temacie/treści ({', '.join(se_hits)})",
        )

    # =========================================================================
    # WARSTWA PH.3: Threat Intelligence (VirusTotal + abuse.ch)
    # =========================================================================
    ti = report.get("threat_intel") or {}
    hosts = ti.get("hosts") or {}
    files = ti.get("files") or {}

    max_host_mal = 0
    max_host_mal_name = ""
    max_host_susp = 0
    max_host_susp_name = ""
    has_vt_phish_cat = False
    vt_phish_cat_hosts: list[str] = []
    urlhaus_hosts: list[str] = []

    if isinstance(hosts, dict):
        for host, info in hosts.items():
            if not isinstance(info, dict):
                continue
            vt = info.get("virustotal") or {}
            mal = int(vt.get("malicious") or 0)
            susp = int(vt.get("suspicious") or 0)
            if mal > max_host_mal:
                max_host_mal = mal
                max_host_mal_name = host
            if susp > max_host_susp:
                max_host_susp = susp
                max_host_susp_name = host

            cats = _extract_vt_categories(vt)
            if any("phish" in c or "malware" in c for c in cats):
                has_vt_phish_cat = True
                vt_phish_cat_hosts.append(host)

            uh = info.get("urlhaus") or {}
            if uh.get("query_status") == "ok" or int(uh.get("url_count") or 0) > 0:
                urlhaus_hosts.append(host)

    if max_host_mal >= 5:
        ph3_pts += 60
        _add_reason(
            reasons,
            "PH.3",
            60,
            "vt_host_high",
            f"VirusTotal: host {max_host_mal_name} oznaczony jako złośliwy przez {max_host_mal} silników",
        )
    elif max_host_mal >= 2:
        ph3_pts += 35
        _add_reason(
            reasons,
            "PH.3",
            35,
            "vt_host_medium",
            f"VirusTotal: host {max_host_mal_name} oznaczony jako złośliwy przez {max_host_mal} silniki",
        )
    elif max_host_mal == 1:
        ph3_pts += 10
        _add_reason(
            reasons,
            "PH.3",
            10,
            "vt_host_single",
            f"VirusTotal: pojedyncza detekcja dla hosta {max_host_mal_name} (malicious=1)",
        )
    elif max_host_susp >= 1:
        ph3_pts += 5
        _add_reason(
            reasons,
            "PH.3",
            5,
            "vt_host_suspicious",
            f"VirusTotal: host {max_host_susp_name} oznaczony jako podejrzany (suspicious={max_host_susp})",
        )

    if has_vt_phish_cat:
        ph3_pts += 15
        hosts_str = ", ".join(sorted(set(vt_phish_cat_hosts))[:3])
        _add_reason(
            reasons,
            "PH.3",
            15,
            "vt_phishing_category",
            f"VirusTotal: kategoria phishing/malware dla domeny ({hosts_str})",
        )

    if urlhaus_hosts:
        ph3_pts += 55
        _add_reason(
            reasons,
            "PH.3",
            55,
            "urlhaus_hit",
            f"abuse.ch URLhaus: wykryto złośliwy host ({', '.join(sorted(set(urlhaus_hosts))[:3])})",
        )

    max_file_mal = 0
    max_file_sha = ""
    mb_hashes: list[str] = []

    if isinstance(files, dict):
        for sha, info in files.items():
            if not isinstance(info, dict):
                continue
            vt = info.get("virustotal") or {}
            mal = int(vt.get("malicious") or 0)
            if mal > max_file_mal:
                max_file_mal = mal
                max_file_sha = sha
            mb = info.get("malwarebazaar") or {}
            if mb.get("query_status") == "ok" or mb.get("found") is True:
                mb_hashes.append(sha[:12])

    if max_file_mal >= 3:
        ph3_pts += 65
        _add_reason(
            reasons,
            "PH.3",
            65,
            "vt_file_high",
            f"VirusTotal: załącznik ({max_file_sha[:12]}...) wykryty przez {max_file_mal} silników",
        )
    elif max_file_mal >= 1:
        ph3_pts += 20
        _add_reason(
            reasons,
            "PH.3",
            20,
            "vt_file_low",
            f"VirusTotal: załącznik ({max_file_sha[:12]}...) wykryty przez {max_file_mal} silnik(i)",
        )

    if mb_hashes:
        ph3_pts += 70
        _add_reason(
            reasons,
            "PH.3",
            70,
            "malwarebazaar_hit",
            f"abuse.ch MalwareBazaar: znana próbka malware ({', '.join(mb_hashes[:3])})",
        )

    # =========================================================================
    # WARSTWA PH.4: Analiza załączników (Triage, YARA, OOXML, Sandbox)
    # =========================================================================
    aa = report.get("attachment_analysis") or {}
    summary = aa.get("summary") or {}
    items = aa.get("items") or []

    if int(summary.get("mime_mismatches") or 0) > 0:
        ph4_pts += 40
        _add_reason(
            reasons,
            "PH.4",
            40,
            "mime_extension_mismatch",
            "Niezgodność rozszerzenia załącznika z rzeczywistym typem MIME (python-magic)",
        )

    yara_rules: dict[str, str] = {}
    for it in items:
        for m in it.get("yara_matches") or []:
            rname = m.get("rule")
            if not rname or rname == "FILE_MISSING":
                continue
            sev = str(m.get("severity") or (m.get("meta") or {}).get("severity") or "low").lower()
            if rname not in yara_rules or YARA_WEIGHTS.get(sev, 15) > YARA_WEIGHTS.get(yara_rules[rname], 15):
                yara_rules[rname] = sev

    if yara_rules:
        best_sev = max(yara_rules.values(), key=lambda s: YARA_WEIGHTS.get(s, 15))
        base_yara = YARA_WEIGHTS.get(best_sev, 15)
        extra_yara = min(10, (len(yara_rules) - 1) * 5)
        yara_pts = base_yara + extra_yara
        ph4_pts += yara_pts
        _add_reason(
            reasons,
            "PH.4",
            yara_pts,
            f"yara_{best_sev}",
            f"YARA ({best_sev}): dopasowano reguły {', '.join(sorted(yara_rules))}",
        )

    ooxml_flags: set[str] = set(summary.get("ooxml_flags") or [])
    spoof_details: list[str] = []
    for it in items:
        ooxml = it.get("ooxml_analysis") or {}
        ooxml_flags.update(ooxml.get("flags") or [])
        for sp in ooxml.get("spoofed_links") or []:
            th = sp.get("target_host", "?")
            dh = sp.get("display_host", "?")
            spoof_details.append(f"{th} jako {dh}")

    if "ooxml_spoofed_hyperlink" in ooxml_flags:
        ph4_pts += 45
        suffix = f" ({', '.join(sorted(set(spoof_details))[:3])})" if spoof_details else ""
        _add_reason(
            reasons,
            "PH.4",
            45,
            "ooxml_spoofed_hyperlink",
            f"OOXML: wykryto podmienione hiperłącze w pliku .docx{suffix}",
        )
    if "ooxml_toad_callback_lure" in ooxml_flags:
        ph4_pts += 35
        _add_reason(
            reasons,
            "PH.4",
            35,
            "ooxml_toad_callback_lure",
            "OOXML: wykryto wskaźniki callback phishingu (TOAD) wewnątrz pliku .docx",
        )

    verdicts: set[str] = {str(v).upper() for v in (summary.get("sandbox_verdicts") or []) if v}
    for it in items:
        v = (it.get("sandbox") or {}).get("verdict")
        if v:
            verdicts.add(str(v).upper())

    best_sb_verdict = None
    best_sb_pts = 0
    for v in sorted(verdicts):
        pts = SANDBOX_WEIGHTS.get(v, 0)
        if pts > best_sb_pts:
            best_sb_pts = pts
            best_sb_verdict = v

    if best_sb_pts > 0 and best_sb_verdict:
        ph4_pts += best_sb_pts
        _add_reason(
            reasons,
            "PH.4",
            best_sb_pts,
            f"sandbox_{best_sb_verdict.lower()}",
            f"Sandbox (filescan.io): werdykt {best_sb_verdict}",
        )

    # =========================================================================
    # AGREGACJA I WERDYKT KOŃCOWY
    # =========================================================================
    raw_score = ph2_pts + ph3_pts + ph4_pts
    final_score = max(0, min(100, raw_score))

    if final_score >= THRESHOLD_PHISHING:
        verdict = "PHISHING"
    elif final_score >= THRESHOLD_SUSPICIOUS:
        verdict = "SUSPICIOUS"
    else:
        verdict = "BENIGN"

    if reasons:
        summary_explanation = "; ".join(
            f"[{r['layer']}] {r['points']:+d} pkt: {r['detail']}" for r in reasons
        )
    else:
        summary_explanation = "Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4."

    return {
        "score": final_score,
        "raw_score": raw_score,
        "verdict": verdict,
        "thresholds": {
            "suspicious": THRESHOLD_SUSPICIOUS,
            "phishing": THRESHOLD_PHISHING,
        },
        "layer_scores": {
            "ph2": ph2_pts,
            "ph3": ph3_pts,
            "ph4": ph4_pts,
        },
        "reasons": reasons,
        "summary_explanation": summary_explanation,
    }


def compute_metrics(records: list[dict[str, Any]], threshold: int) -> dict[str, Any]:
    """Wylicza macierz pomyłek oraz Precision, Recall, F1 i Accuracy dla zadanego progu."""
    tp = fp = tn = fn = 0
    evaluated = 0

    for rec in records:
        gt = str(rec.get("ground_truth") or "").lower()
        if gt not in ("ham", "phishing"):
            continue
        evaluated += 1
        is_phish = gt == "phishing"
        pred_phish = int(rec["score"]) >= threshold

        if is_phish and pred_phish:
            tp += 1
        elif not is_phish and pred_phish:
            fp += 1
        elif not is_phish and not pred_phish:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / evaluated if evaluated else 0.0

    return {
        "threshold": threshold,
        "evaluated": evaluated,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
    }


def write_csv_report(records: list[dict[str, Any]], csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "file",
        "ground_truth",
        "score",
        "raw_score",
        "verdict",
        "ph2_pts",
        "ph3_pts",
        "ph4_pts",
        "subject",
        "summary_explanation",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow(
                {
                    "file": r["file"],
                    "ground_truth": r["ground_truth"],
                    "score": r["score"],
                    "raw_score": r["raw_score"],
                    "verdict": r["verdict"],
                    "ph2_pts": r["layer_scores"]["ph2"],
                    "ph3_pts": r["layer_scores"]["ph3"],
                    "ph4_pts": r["layer_scores"]["ph4"],
                    "subject": r["subject"],
                    "summary_explanation": r["summary_explanation"],
                }
            )


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def write_markdown_report(records: list[dict[str, Any]], md_path: Path) -> None:
    md_path.parent.mkdir(parents=True, exist_ok=True)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    m_quarantine = compute_metrics(records, THRESHOLD_SUSPICIOUS)
    m_block = compute_metrics(records, THRESHOLD_PHISHING)

    lines: list[str] = [
        "# Raport skuteczności silnika scoringowego (PH.5)",
        "",
        f"- **Data wygenerowania:** {now_str}",
        f"- **Liczba przeanalizowanych wiadomości:** {len(records)}",
        f"- **Progi decyzyjne:** `BENIGN` (0–{THRESHOLD_SUSPICIOUS - 1}), "
        f"`SUSPICIOUS` ({THRESHOLD_SUSPICIOUS}–{THRESHOLD_PHISHING - 1}), "
        f"`PHISHING` ({THRESHOLD_PHISHING}–100)",
        "",
        "## 1. Rozkład werdyktów według etykiety bazowej (`ground_truth`)",
        "",
        "| Klasa rzeczywista | Liczba | BENIGN | SUSPICIOUS | PHISHING |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]

    for gt in ("ham", "phishing"):
        sub = [r for r in records if r["ground_truth"] == gt]
        b = sum(1 for r in sub if r["verdict"] == "BENIGN")
        s = sum(1 for r in sub if r["verdict"] == "SUSPICIOUS")
        p = sum(1 for r in sub if r["verdict"] == "PHISHING")
        lines.append(f"| `{gt}` | {len(sub)} | {b} | {s} | {p} |")

    lines.extend(
        [
            "",
            "## 2. Metryki klasyfikacji i macierz pomyłek",
            "",
            "| Tryb operacyjny | Próg | TP | FP | TN | FN | Precision | Recall | F1-score | Accuracy |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            (
                f"| **Detekcja / kwarantanna** (`SUSPICIOUS` + `PHISHING`) | >= {THRESHOLD_SUSPICIOUS} | "
                f"{m_quarantine['tp']} | {m_quarantine['fp']} | {m_quarantine['tn']} | {m_quarantine['fn']} | "
                f"**{m_quarantine['precision'] * 100:.1f}%** | **{m_quarantine['recall'] * 100:.1f}%** | "
                f"**{m_quarantine['f1'] * 100:.1f}%** | {m_quarantine['accuracy'] * 100:.1f}% |"
            ),
            (
                f"| **Automatyczna blokada** (tylko `PHISHING`) | >= {THRESHOLD_PHISHING} | "
                f"{m_block['tp']} | {m_block['fp']} | {m_block['tn']} | {m_block['fn']} | "
                f"**{m_block['precision'] * 100:.1f}%** | **{m_block['recall'] * 100:.1f}%** | "
                f"**{m_block['f1'] * 100:.1f}%** | {m_block['accuracy'] * 100:.1f}% |"
            ),
            "",
            "## 3. Wkład poszczególnych warstw pipeline'u (liczba maili z punktami > 0)",
            "",
            "| Warstwa | Opis | HAM (>0 pkt) | PHISHING (>0 pkt) |",
            "| :--- | :--- | :---: | :---: |",
        ]
    )

    for key, label in [
        ("ph2", "Nagłówki, autentykacja SPF/DKIM/DMARC, socjotechnika"),
        ("ph3", "Threat Intelligence (VirusTotal, URLhaus, MalwareBazaar)"),
        ("ph4", "Załączniki (python-magic, YARA, OOXML, filescan.io)"),
    ]:
        ham_hits = sum(1 for r in records if r["ground_truth"] == "ham" and r["layer_scores"][key] > 0)
        phish_hits = sum(1 for r in records if r["ground_truth"] == "phishing" and r["layer_scores"][key] > 0)
        lines.append(f"| **{key.upper()}** | {label} | {ham_hits} | {phish_hits} |")

    # Sekcja FP
    fps = [r for r in records if r["ground_truth"] == "ham" and r["score"] >= THRESHOLD_SUSPICIOUS]
    lines.extend(["", f"## 4. Analiza False Positives (`ham` z wynikiem >= {THRESHOLD_SUSPICIOUS}): {len(fps)}", ""])
    if fps:
        lines.append("| Plik | Wynik | Werdykt | Uzasadnienie |")
        lines.append("| :--- | :---: | :---: | :--- |")
        for r in fps:
            lines.append(
                f"| `{r['file']}` | {r['score']} | `{r['verdict']}` | {_escape_md(r['summary_explanation'])} |"
            )
    else:
        lines.append("Brak fałszywych alarmów w zbiorze `ham`.")

    # Sekcja FN
    fns = [r for r in records if r["ground_truth"] == "phishing" and r["score"] < THRESHOLD_SUSPICIOUS]
    lines.extend(["", f"## 5. Analiza False Negatives (`phishing` jako `BENIGN`, wynik < {THRESHOLD_SUSPICIOUS}): {len(fns)}", ""])
    if fns:
        lines.append("| Plik | Wynik | Temat | Uzasadnienie |")
        lines.append("| :--- | :---: | :--- | :--- |")
        for r in fns:
            lines.append(
                f"| `{r['file']}` | {r['score']} | {_escape_md(r['subject'][:60])} | "
                f"{_escape_md(r['summary_explanation'])} |"
            )
    else:
        lines.append("Brak przypadków False Negatives.")

    # Sekcja SUSPICIOUS w phishing
    phish_susp = [
        r
        for r in records
        if r["ground_truth"] == "phishing" and THRESHOLD_SUSPICIOUS <= r["score"] < THRESHOLD_PHISHING
    ]
    lines.extend(
        [
            "",
            f"## 6. Próbki `phishing` w strefie kwarantanny (`SUSPICIOUS`, {THRESHOLD_SUSPICIOUS}–{THRESHOLD_PHISHING - 1}): {len(phish_susp)}",
            "",
        ]
    )
    if phish_susp:
        lines.append("| Plik | Wynik | Uzasadnienie |")
        lines.append("| :--- | :---: | :--- |")
        for r in phish_susp:
            lines.append(f"| `{r['file']}` | {r['score']} | {_escape_md(r['summary_explanation'])} |")
    else:
        lines.append("Brak próbek `phishing` w strefie `SUSPICIOUS`.")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_pipeline(
    json_dir: Path = DEFAULT_JSON_DIR,
    csv_path: Path | None = DEFAULT_CSV_PATH,
    md_path: Path | None = DEFAULT_MD_PATH,
    only_file: str = "",
    write_json: bool = True,
) -> dict[str, Any]:
    """Przetwarza raporty JSON z PH.2–PH.4, zapisuje werdykty oraz generuje raporty zbiorcze."""
    json_files = [json_dir / only_file] if only_file else sorted(json_dir.glob("*.json"))
    records: list[dict[str, Any]] = []

    for jf in json_files:
        rep = json.loads(jf.read_text(encoding="utf-8"))
        scoring = score_report(rep)
        rep["scoring"] = scoring

        if write_json:
            jf.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")

        records.append(
            {
                "file": jf.name,
                "ground_truth": str(rep.get("ground_truth") or "unknown").lower(),
                "subject": str((rep.get("headers") or {}).get("subject") or ""),
                **scoring,
            }
        )

    if not only_file:
        if csv_path is not None:
            write_csv_report(records, csv_path)
        if md_path is not None:
            write_markdown_report(records, md_path)

    return {
        "records": records,
        "metrics_quarantine": compute_metrics(records, THRESHOLD_SUSPICIOUS),
        "metrics_block": compute_metrics(records, THRESHOLD_PHISHING),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="PH.5: Silnik scoringowy, werdykty i raport metryk")
    parser.add_argument("--json-dir", type=Path, default=DEFAULT_JSON_DIR, help="Katalog z raportami JSON")
    parser.add_argument("--out-csv", type=Path, default=DEFAULT_CSV_PATH, help="Ścieżka wyjściowego raportu CSV")
    parser.add_argument("--out-md", type=Path, default=DEFAULT_MD_PATH, help="Ścieżka wyjściowego raportu Markdown")
    parser.add_argument("--only-file", type=str, default="", help="Oceń tylko jeden raport JSON (np. phish_47.json)")
    parser.add_argument("--no-write-json", action="store_true", help="Nie modyfikuj plików w output/json/")
    args = parser.parse_args()

    out = run_pipeline(
        json_dir=args.json_dir,
        csv_path=args.out_csv,
        md_path=args.out_md,
        only_file=args.only_file,
        write_json=not args.no_write_json,
    )
    records = out["records"]

    if args.only_file and records:
        r = records[0]
        print(f"=== {r['file']} (ground_truth={r['ground_truth']}) ===")
        print(f"Wynik: {r['score']}/100 (surowy: {r['raw_score']}) -> WERDYKT: {r['verdict']}")
        print(f"Warstwy: PH.2={r['layer_scores']['ph2']} | PH.3={r['layer_scores']['ph3']} | PH.4={r['layer_scores']['ph4']}")
        print(f"Uzasadnienie: {r['summary_explanation']}")
        return

    mq = out["metrics_quarantine"]
    mb = out["metrics_block"]
    print(f"Przeanalizowano raportów: {len(records)}")
    print(
        f"[KWARANTANNA >= {THRESHOLD_SUSPICIOUS}] "
        f"TP={mq['tp']} FP={mq['fp']} TN={mq['tn']} FN={mq['fn']} | "
        f"Precision={mq['precision']*100:.1f}% Recall={mq['recall']*100:.1f}% F1={mq['f1']*100:.1f}%"
    )
    print(
        f"[BLOKADA     >= {THRESHOLD_PHISHING}] "
        f"TP={mb['tp']} FP={mb['fp']} TN={mb['tn']} FN={mb['fn']} | "
        f"Precision={mb['precision']*100:.1f}% Recall={mb['recall']*100:.1f}% F1={mb['f1']*100:.1f}%"
    )
    print(f"Zapisano CSV:      {args.out_csv}")
    print(f"Zapisano Markdown: {args.out_md}")


if __name__ == "__main__":
    main()
