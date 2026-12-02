from pathlib import Path
import yara


def compile_yara_rules(rules_path: Path) -> yara.Rules:
    return yara.compile(filepath=str(rules_path))


def scan_file_yara(file_path: Path, rules: yara.Rules) -> list[dict]:
    if not file_path.exists():
        return [{"rule": "FILE_MISSING", "tags": [], "meta": {"error": str(file_path)}}]

    matches = rules.match(str(file_path))
    return [
        {
            "rule": m.rule,
            "tags": list(m.tags),
            "meta": dict(m.meta),
        }
        for m in matches
    ]
