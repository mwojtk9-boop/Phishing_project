from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
USED_DIRS = [
    BASE_DIR / "data" / "ham",
    BASE_DIR / "data" / "phishing_modern",
    BASE_DIR / "data" / "spam",
]
RAW_HAM_DIR = BASE_DIR / "data" / "raw" / "easy_ham"
RAW_PHISH_DIR = BASE_DIR / "data" / "raw" / "phishing_pot" / "email"
BLIND_DIR = BASE_DIR / "data" / "blind_test"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_used_hashes() -> set[str]:
    hashes: set[str] = set()
    for folder in USED_DIRS:
        if not folder.exists():
            continue
        for f in folder.iterdir():
            if f.is_file():
                hashes.add(sha256_file(f))
    return hashes


def sample_unique_files(
    candidates: list[Path],
    count: int,
    excluded_hashes: set[str],
    rng: random.Random,
) -> list[tuple[Path, str]]:
    pool = list(candidates)
    rng.shuffle(pool)

    picked: list[tuple[Path, str]] = []
    seen_hashes = set(excluded_hashes)

    for path in pool:
        if len(picked) >= count:
            break
        if not path.is_file() or path.stat().st_size < 100:
            continue
        digest = sha256_file(path)
        if digest in seen_hashes:
            continue
        seen_hashes.add(digest)
        picked.append((path, digest))

    if len(picked) < count:
        raise RuntimeError(f"Znaleziono tylko {len(picked)}/{count} unikalnych plików.")
    return picked


def main() -> None:
    parser = argparse.ArgumentParser(description="X.2: Budowa czystego zbioru ślepego (deduplikacja po SHA-256)")
    parser.add_argument("--per-class", type=int, default=25, help="Liczba maili na klasę (domyślnie 25 -> 50 łącznie)")
    parser.add_argument("--seed", type=int, default=42, help="Ziarno generatora losowego dla powtarzalności")
    parser.add_argument("--force", action="store_true", help="Nadpisz istniejący katalog data/blind_test/")
    args = parser.parse_args()

    if BLIND_DIR.exists():
        if not args.force:
            raise SystemExit(f"Katalog {BLIND_DIR} już istnieje. Użyj --force, aby wygenerować go ponownie.")
        shutil.rmtree(BLIND_DIR)

    rng = random.Random(args.seed)
    excluded_hashes = collect_used_hashes()

    ham_candidates = sorted(
        p for p in RAW_HAM_DIR.iterdir()
        if p.is_file() and p.name != "cmds" and not p.name.startswith(".")
    )
    phish_candidates = sorted(
        p for p in RAW_PHISH_DIR.iterdir()
        if p.is_file() and p.suffix.lower() == ".eml"
    )

    picked_ham = sample_unique_files(ham_candidates, args.per_class, excluded_hashes, rng)
    picked_phish = sample_unique_files(
        phish_candidates,
        args.per_class,
        excluded_hashes | {h for _, h in picked_ham},
        rng,
    )

    out_ham = BLIND_DIR / "ham"
    out_phish = BLIND_DIR / "phishing"
    out_ham.mkdir(parents=True, exist_ok=True)
    out_phish.mkdir(parents=True, exist_ok=True)

    manifest_items = []
    for idx, (src, digest) in enumerate(picked_ham, start=1):
        dst = out_ham / f"blind_ham_{idx:02d}.eml"
        shutil.copy2(src, dst)
        manifest_items.append({
            "blind_file": dst.name,
            "ground_truth": "ham",
            "source_path": str(src.relative_to(BASE_DIR)),
            "sha256": digest,
        })

    for idx, (src, digest) in enumerate(picked_phish, start=1):
        dst = out_phish / f"blind_phish_{idx:02d}.eml"
        shutil.copy2(src, dst)
        manifest_items.append({
            "blind_file": dst.name,
            "ground_truth": "phishing",
            "source_path": str(src.relative_to(BASE_DIR)),
            "sha256": digest,
        })

    blind_hashes = {item["sha256"] for item in manifest_items}
    overlap = len(blind_hashes & excluded_hashes)
    assert overlap == 0, f"Wykryto przeciek danych: {overlap} powtórzonych hashy!"

    manifest = {
        "seed": args.seed,
        "per_class": args.per_class,
        "total": len(manifest_items),
        "excluded_dev_hashes": len(excluded_hashes),
        "overlap_with_dev_set": overlap,
        "items": manifest_items,
    }
    (BLIND_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    print(
        f"Gotowe! Utworzono zbiór ślepy X.2 w {BLIND_DIR}: "
        f"{args.per_class} ham + {args.per_class} phishing = {len(manifest_items)} plików "
        f"(wykluczono {len(excluded_hashes)} hashy ze zbioru głównego, przeciek={overlap})."
    )


if __name__ == "__main__":
    main()
