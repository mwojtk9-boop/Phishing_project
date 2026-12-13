import csv
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import phase5_scoring as ph5


def test_benign_email_ignores_return_path_and_tolerates_single_vt_hit():
    report = {
        "ground_truth": "ham",
        "headers": {
            "subject": "Re: Weekly Linux digest",
            "from_vs_return_path_mismatch": True,
            "from_vs_reply_to_mismatch": True,
        },
        "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        "body_text_preview": "Hello everyone, here are the notes from our meeting.",
        "threat_intel": {
            "hosts": {
                "old-list.example.org": {"virustotal": {"malicious": 1, "suspicious": 0, "categories": {}}}
            },
            "files": {},
        },
        "attachment_analysis": {"summary": {}, "items": []},
    }

    res = ph5.score_report(report)

    assert res["layer_scores"] == {"ph2": 5, "ph3": 10, "ph4": 0}
    assert res["score"] == 15
    assert res["verdict"] == "BENIGN"
    assert sum(r["points"] for r in res["reasons"]) == res["raw_score"]


def test_auth_cap_and_domain_rot_stay_in_suspicious_zone():
    # Wszystkie 3 mechanizmy autentykacji fail -> limit 45 pkt (nie 60) -> SUSPICIOUS
    auth_report = {
        "headers": {"subject": "Quarterly report"},
        "auth": {"spf": "fail", "dkim": "fail", "dmarc": "fail"},
        "body_text_preview": "Attached are the Q3 numbers.",
        "threat_intel": {"hosts": {}, "files": {}},
        "attachment_analysis": {"summary": {}, "items": []},
    }
    res_auth = ph5.score_report(auth_report)
    assert res_auth["layer_scores"]["ph2"] == 45
    assert res_auth["score"] == 45
    assert res_auth["verdict"] == "SUSPICIOUS"
    assert sum(r["points"] for r in res_auth["reasons"]) == res_auth["raw_score"]

    # Przypadek typu ham_31 (domain rot: VT mal=4 + kategoria phishing = 50 -> SUSPICIOUS, bez blokady)
    domain_rot_report = {
        "headers": {"subject": "Re: The Big Jump"},
        "auth": {"spf": "none", "dkim": "none", "dmarc": "none"},
        "body_text_preview": "Check out this old sports site.",
        "threat_intel": {
            "hosts": {
                "legrandsaut.org": {
                    "virustotal": {
                        "malicious": 4,
                        "suspicious": 1,
                        "categories": {"Webroot": "Phishing and Other Frauds"},
                    }
                }
            },
            "files": {},
        },
        "attachment_analysis": {"summary": {}, "items": []},
    }
    res_rot = ph5.score_report(domain_rot_report)
    assert res_rot["score"] == 50
    assert res_rot["verdict"] == "SUSPICIOUS"


def test_ooxml_toad_and_spoofed_link_not_penalized_by_sandbox_no_threat():
    base_sandbox_no_threat = {
        "verdict": "NO_THREAT",
        "score_0_10": 2.5,
    }

    # TOAD (+35) + temat faktury/zamówienia (+15) = 50 -> SUSPICIOUS
    toad_report = {
        "headers": {"subject": "Your Order Confirmation #NP12345"},
        "auth": {},
        "body_text_preview": "",
        "threat_intel": {"hosts": {}, "files": {}},
        "attachment_analysis": {
            "summary": {"ooxml_flags": ["ooxml_toad_callback_lure"], "sandbox_verdicts": ["NO_THREAT"]},
            "items": [{"ooxml_analysis": {"flags": ["ooxml_toad_callback_lure"]}, "sandbox": base_sandbox_no_threat}],
        },
    }
    res_toad = ph5.score_report(toad_report)
    assert res_toad["layer_scores"] == {"ph2": 15, "ph3": 0, "ph4": 35}
    assert res_toad["score"] == 50
    assert res_toad["verdict"] == "SUSPICIOUS"

    # Spoofed hyperlink (+45) + temat rozliczeniowy (+15) = 60 -> PHISHING
    spoof_report = {
        "headers": {"subject": "Invalid Billing Payment Notice"},
        "auth": {},
        "body_text_preview": "",
        "threat_intel": {"hosts": {}, "files": {}},
        "attachment_analysis": {
            "summary": {"ooxml_flags": ["ooxml_spoofed_hyperlink"], "sandbox_verdicts": ["NO_THREAT"]},
            "items": [
                {
                    "ooxml_analysis": {
                        "flags": ["ooxml_spoofed_hyperlink"],
                        "spoofed_links": [{"target_host": "qrco.de", "display_host": "amazon.com"}],
                    },
                    "sandbox": base_sandbox_no_threat,
                }
            ],
        },
    }
    res_spoof = ph5.score_report(spoof_report)
    assert res_spoof["score"] == 60
    assert res_spoof["verdict"] == "PHISHING"
    assert "qrco.de jako amazon.com" in res_spoof["summary_explanation"]


def test_hard_evidence_caps_score_at_100_including_abusech_and_sandbox():
    report = {
        "headers": {"subject": "Immediate Action Required"},
        "auth": {"spf": "softfail"},
        "body_text_preview": "",
        "threat_intel": {
            "hosts": {
                "evil.test": {
                    "virustotal": {"malicious": 12, "suspicious": 0, "categories": {"Google": "malware"}},
                    "urlhaus": {"query_status": "ok", "url_count": 3},
                }
            },
            "files": {
                "abcdef1234567890": {
                    "virustotal": {"malicious": 25},
                    "malwarebazaar": {"query_status": "ok", "found": True},
                }
            },
        },
        "attachment_analysis": {
            "summary": {"mime_mismatches": 1, "sandbox_verdicts": ["MALICIOUS"]},
            "items": [
                {
                    "yara_matches": [
                        {"rule": "Rule_High", "severity": "high"},
                        {"rule": "Rule_Med", "severity": "medium"},
                        {"rule": "FILE_MISSING", "severity": "high"},
                    ],
                    "sandbox": {"verdict": "MALICIOUS", "score_0_10": 10.0},
                }
            ],
        },
    }

    res = ph5.score_report(report)
    assert res["raw_score"] > 100
    assert res["score"] == 100
    assert res["verdict"] == "PHISHING"
    codes = {r["code"] for r in res["reasons"]}
    assert {"vt_host_high", "urlhaus_hit", "vt_file_high", "malwarebazaar_hit", "mime_extension_mismatch", "yara_high", "sandbox_malicious"} <= codes
    assert sum(r["points"] for r in res["reasons"]) == res["raw_score"]


def test_end_to_end_pipeline_updates_json_and_writes_csv_and_markdown(tmp_path):
    json_dir = tmp_path / "json"
    json_dir.mkdir()

    samples = {
        "ham_01.json": {
            "ground_truth": "ham",
            "headers": {"subject": "Lunch tomorrow?"},
            "auth": {"spf": "pass"},
            "threat_intel": {"hosts": {}, "files": {}},
            "attachment_analysis": {"summary": {}, "items": []},
        },
        "ham_02.json": {
            "ground_truth": "ham",
            "headers": {"subject": "Old link"},
            "auth": {},
            "threat_intel": {
                "hosts": {"aged.test": {"virustotal": {"malicious": 3, "categories": {}}}}
            },
            "attachment_analysis": {"summary": {}, "items": []},
        },
        "phish_01.json": {
            "ground_truth": "phishing",
            "headers": {"subject": "Account suspended"},
            "auth": {"spf": "fail"},
            "threat_intel": {"hosts": {}, "files": {}},
            "attachment_analysis": {"summary": {}, "items": []},
        },
        "phish_02.json": {
            "ground_truth": "phishing",
            "headers": {"subject": "Invoice"},
            "auth": {},
            "threat_intel": {
                "hosts": {"bad.test": {"virustotal": {"malicious": 8, "categories": {}}}}
            },
            "attachment_analysis": {"summary": {}, "items": []},
        },
    }

    for name, payload in samples.items():
        (json_dir / name).write_text(json.dumps(payload), encoding="utf-8")

    csv_path = tmp_path / "ph5_results.csv"
    md_path = tmp_path / "ph5_report.md"

    out = ph5.run_pipeline(json_dir=json_dir, csv_path=csv_path, md_path=md_path, write_json=True)

    # Weryfikacja metryk: kwarantanna (>=30): TP=2, FP=1, TN=1, FN=0; blokada (>=60): TP=1, FP=0, TN=2, FN=1
    mq = out["metrics_quarantine"]
    mb = out["metrics_block"]
    assert (mq["tp"], mq["fp"], mq["tn"], mq["fn"]) == (2, 1, 1, 0)
    assert (mb["tp"], mb["fp"], mb["tn"], mb["fn"]) == (1, 0, 2, 1)

    # JSON zawiera nową sekcję scoring
    updated = json.loads((json_dir / "phish_02.json").read_text(encoding="utf-8"))
    assert updated["scoring"]["verdict"] == "PHISHING"
    assert updated["scoring"]["score"] == 60

    # CSV ma nagłówek i 4 wiersze
    with csv_path.open("r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 4
    assert {r["file"]: r["verdict"] for r in rows} == {
        "ham_01.json": "BENIGN",
        "ham_02.json": "SUSPICIOUS",
        "phish_01.json": "SUSPICIOUS",
        "phish_02.json": "PHISHING",
    }

    # Raport Markdown zawiera sekcje metryk i analizę FP
    md_text = md_path.read_text(encoding="utf-8")
    assert "Raport skuteczności silnika scoringowego (PH.5)" in md_text
    assert "`ham_02.json`" in md_text
    assert "100.0%" in md_text
