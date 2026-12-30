from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = BASE_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import phase2_parser
import phase3_enrichment
from ph4 import analyzer as ph4_analyzer

BLIND_DATA_DIR = BASE_DIR / "data" / "blind_test"
BLIND_OUT_DIR = BASE_DIR / "output" / "blind_test"
BLIND_JSON_DIR = BLIND_OUT_DIR / "json"
BLIND_ATT_DIR = BLIND_OUT_DIR / "attachments"
BLIND_CSV = BASE_DIR / "output" / "x2_blind_results.csv"
BLIND_MD = BASE_DIR / "output" / "x2_blind_report.md"
DEV_JSON_DIR = BASE_DIR / "output" / "json"


def run_with_argv(func, argv: list[str]) -> None:
    old_argv = sys.argv[:]
    sys.argv = argv
    try:
        func()
    finally:
        sys.argv = old_argv


def run_phase2() -> None:
    print("\n=== [X.2] ETAP PH.2: Parsowanie 50 świeżych maili ===")
    BLIND_JSON_DIR.mkdir(parents=True, exist_ok=True)
    BLIND_ATT_DIR.mkdir(parents=True, exist_ok=True)

    phase2_parser.INPUT_DIRS = {
        "ham": BLIND_DATA_DIR / "ham",
        "phishing": BLIND_DATA_DIR / "phishing",
    }
    phase2_parser.OUT_JSON_DIR = BLIND_JSON_DIR
    phase2_parser.OUT_ATT_DIR = BLIND_ATT_DIR

    run_with_argv(phase2_parser.main, ["phase2_parser.py"])


def run_phase3(dry_run: bool) -> None:
    print(f"\n=== [X.2] ETAP PH.3: Wzbogacanie TI (dry_run={dry_run}) ===")
    phase3_enrichment.JSON_DIR = BLIND_JSON_DIR
    argv = ["phase3_enrichment.py"]
    if dry_run:
        argv.append("--dry-run")
    run_with_argv(phase3_enrichment.main, argv)


def run_phase4(sandbox: str, dry_run: bool, pause: int | None) -> None:
    print(f"\n=== [X.2] ETAP PH.4: Załączniki + YARA + OOXML + Sandbox={sandbox} (dry_run={dry_run}) ===")
    ph4_analyzer.JSON_DIR = BLIND_JSON_DIR
    argv = ["phase4_analysis.py", "--sandbox", sandbox]
    if dry_run:
        argv.append("--dry-run")
    if pause is not None:
        argv.extend(["--pause", str(pause)])
    run_with_argv(ph4_analyzer.main, argv)


def run_phase5() -> None:
    print("\n=== [X.2] ETAP PH.5: Zamrożony scoring i raport X.2 ===")
    cmd = [
        sys.executable,
        str(SRC_DIR / "phase5_scoring.py"),
        "--json-dir",
        str(BLIND_JSON_DIR),
        "--out-csv",
        str(BLIND_CSV),
        "--out-md",
        str(BLIND_MD),
    ]
    subprocess.run(cmd, check=True)


def _pct(num: int, den: int) -> str:
    return f"{(100.0 * num / den):.1f}%" if den else "0.0%"


def _f1(tp: int, fp: int, fn: int) -> str:
    denom = 2 * tp + fp + fn
    return f"{(100.0 * 2 * tp / denom):.1f}%" if denom else "0.0%"


def summarize_dir(json_dir: Path) -> dict:
    dist = {"ham": Counter(), "phishing": Counter()}
    total = 0
    for jf in sorted(json_dir.glob("*.json")):
        rep = json.loads(jf.read_text(encoding="utf-8"))
        gt = rep.get("ground_truth")
        verdict = (rep.get("scoring") or {}).get("verdict")
        if gt in dist and verdict in ("BENIGN", "SUSPICIOUS", "PHISHING"):
            dist[gt][verdict] += 1
            total += 1

    def calc_mode(positive_verdicts: set[str]) -> dict:
        tp = sum(dist["phishing"][v] for v in positive_verdicts)
        fn = sum(dist["phishing"][v] for v in ("BENIGN", "SUSPICIOUS", "PHISHING") if v not in positive_verdicts)
        fp = sum(dist["ham"][v] for v in positive_verdicts)
        tn = sum(dist["ham"][v] for v in ("BENIGN", "SUSPICIOUS", "PHISHING") if v not in positive_verdicts)
        return {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": _pct(tp, tp + fp),
            "recall": _pct(tp, tp + fn),
            "f1": _f1(tp, fp, fn),
            "accuracy": _pct(tp + tn, tp + fp + tn + fn),
        }

    return {
        "total": total,
        "dist": dist,
        "quarantine": calc_mode({"SUSPICIOUS", "PHISHING"}),
        "block": calc_mode({"PHISHING"}),
    }


def append_comparison_report() -> None:
    dev = summarize_dir(DEV_JSON_DIR)
    blind = summarize_dir(BLIND_JSON_DIR)

    lines = [
        "",
        "## Porównanie: Zbiór główny (PH.6) vs Ślepy test (X.2)",
        "",
        "Wszystkie wagi i progi PH.5 (`30` / `60`) pozostały zamrożone bez modyfikacji.",
        "",
        "| Tryb operacyjny | Zbiór | N | TP | FP | TN | FN | Precision | Recall | F1-score | Accuracy |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for mode_label, mode_key in (
        ("Kwarantanna (`>= 30`)", "quarantine"),
        ("Automatyczna blokada (`>= 60`)", "block"),
    ):
        for set_label, stats in (("PH.6 (główny)", dev), ("X.2 (ślepy)", blind)):
            m = stats[mode_key]
            lines.append(
                f"| {mode_label} | {set_label} | {stats['total']} | "
                f"{m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | "
                f"**{m['precision']}** | **{m['recall']}** | **{m['f1']}** | {m['accuracy']} |"
            )

    block_text = "\n".join(lines) + "\n"
    print(block_text)

    if BLIND_MD.exists():
        current = BLIND_MD.read_text(encoding="utf-8")
        marker = "## Porównanie: Zbiór główny (PH.6) vs Ślepy test (X.2)"
        if marker in current:
            current = current.split(marker)[0].rstrip() + "\n"
        BLIND_MD.write_text(current + block_text, encoding="utf-8")
        print(f"Zapisano porównanie w: {BLIND_MD}")


def main() -> None:
    parser = argparse.ArgumentParser(description="X.2: Uruchomienie zamrożonego pipeline'u PH.2–PH.5 na zbiorze ślepym")
    parser.add_argument("--dry-run", action="store_true", help="Sprawdź liczbę brakujących zapytań API bez wywoływania sieci")
    parser.add_argument("--skip-parse", action="store_true", help="Pomiń PH.2, jeśli output/blind_test/json/ już istnieje")
    parser.add_argument("--only-score", action="store_true", help="Uruchom tylko PH.5 i tabelę porównawczą")
    parser.add_argument("--sandbox", choices=["none", "filescan"], default="filescan", help="Silnik sandboxa dla PH.4")
    parser.add_argument("--pause", type=int, default=None, help="Opcjonalna pauza (s) między wysyłkami w PH.4")
    args = parser.parse_args()

    if not (BLIND_DATA_DIR / "ham").exists() or not (BLIND_DATA_DIR / "phishing").exists():
        raise SystemExit("Brak data/blind_test/. Najpierw uruchom: python src/prepare_blind_test_x2.py")

    if not args.only_score:
        if not args.skip_parse:
            run_phase2()
        run_phase3(dry_run=args.dry_run)
        run_phase4(sandbox=args.sandbox, dry_run=args.dry_run, pause=args.pause)

    if args.dry_run:
        print("\n[DRY-RUN ZAKOŃCZONY] Sprawdź liczbę zapytań API powyżej. Aby uruchomić właściwy ślepy test:")
        print("  python src/run_blind_test_x2.py --skip-parse")
        return

    run_phase5()
    append_comparison_report()


if __name__ == "__main__":
    main()
