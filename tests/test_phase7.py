import json
from pathlib import Path
from unittest.mock import MagicMock
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import phase7_misp as ph7


def test_extract_iocs_filters_benign_hosts_and_sets_to_ids_properly():
    sha_bad = "a" * 64
    sha_clean = "b" * 64
    report = {
        "headers": {
            "from": "Fake Billing <alerts@spoofed-sender.test>",
            "subject": "Urgent payment verification",
        },
        "urls": [
            "https://evil-phish.test/login",
            "https://clean.example.org/help",
            "https://na01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil-phish.test",
        ],
        "attachments": [
            {"filename": "invoice.htm", "sha256": sha_bad},
            {"filename": "logo.png", "sha256": sha_clean},
        ],
        "threat_intel": {
            "hosts": {
                "evil-phish.test": {"virustotal": {"malicious": 6}},
                "198.51.100.42": {"urlhaus": {"query_status": "ok", "url_count": 2}},
                "clean.example.org": {"virustotal": {"malicious": 0}},
                "noisy-single.example.org": {"virustotal": {"malicious": 1}},
                "na01.safelinks.protection.outlook.com": {"virustotal": {"malicious": 2}},
            },
            "files": {
                sha_bad: {"virustotal": {"malicious": 12}},
                sha_clean: {"virustotal": {"malicious": 0}},
            },
        },
        "attachment_analysis": {"summary": {}, "items": []},
        "scoring": {
            "score": 95,
            "verdict": "PHISHING",
            "summary_explanation": "[PH.3] +60 pkt: VirusTotal host evil-phish.test",
        },
    }

    attrs = ph7.extract_iocs(report)
    by_pair = {(a["type"], a["value"]): a for a in attrs}

    assert ("email-src", "alerts@spoofed-sender.test") in by_pair
    assert by_pair[("email-src", "alerts@spoofed-sender.test")]["to_ids"] is False
    assert ("email-subject", "Urgent payment verification") in by_pair

    # Złośliwe hosty i IP -> to_ids=True
    assert by_pair[("domain", "evil-phish.test")]["to_ids"] is True
    assert by_pair[("ip-dst", "198.51.100.42")]["to_ids"] is True
    assert by_pair[("url", "https://evil-phish.test/login")]["to_ids"] is True

    # Czyste i pojedyncze detekcje (mal=1) pominięte; SafeLinks bez to_ids
    assert ("domain", "clean.example.org") not in by_pair
    assert ("domain", "noisy-single.example.org") not in by_pair
    assert by_pair[("domain", "na01.safelinks.protection.outlook.com")]["to_ids"] is False

    # Tylko złośliwy załącznik wyeksportowany
    assert by_pair[("filename|sha256", f"invoice.htm|{sha_bad}")]["to_ids"] is True
    assert ("filename|sha256", f"logo.png|{sha_clean}") not in by_pair


def test_extract_iocs_includes_ooxml_spoofed_links_and_docx_hash():
    sha_doc = "c" * 64
    report = {
        "headers": {"from": "billing@fake.test", "subject": "Invalid Billing Payment"},
        "attachments": [{"filename": "AMGV2UG.docx", "sha256": sha_doc}],
        "threat_intel": {"hosts": {}, "files": {}},
        "attachment_analysis": {
            "summary": {"ooxml_flags": ["ooxml_spoofed_hyperlink"]},
            "items": [
                {
                    "filename": "AMGV2UG.docx",
                    "sha256": sha_doc,
                    "ooxml_analysis": {
                        "flags": ["ooxml_spoofed_hyperlink"],
                        "spoofed_links": [
                            {
                                "target_host": "qrco.de",
                                "target_url": "https://qrco.de/beGfog",
                                "display_host": "amazon.com",
                            }
                        ],
                    },
                    "sandbox": {"verdict": "NO_THREAT"},
                }
            ],
        },
        "scoring": {
            "score": 60,
            "verdict": "PHISHING",
            "summary_explanation": "[PH.4] +45 pkt: OOXML spoofed hyperlink (qrco.de jako amazon.com)",
        },
    }

    event = ph7.build_misp_event(report, "phish_47.json")["Event"]
    by_pair = {(a["type"], a["value"]): a for a in event["Attribute"]}
    tag_names = {t["name"] for t in event["Tag"]}

    assert event["threat_level_id"] == "1"
    assert {"tlp:amber", "type:phishing", "phishing:spoofed-link"} <= tag_names
    assert by_pair[("domain", "qrco.de")]["to_ids"] is True
    assert by_pair[("url", "https://qrco.de/beGfog")]["to_ids"] is True
    assert by_pair[("filename|sha256", f"AMGV2UG.docx|{sha_doc}")]["to_ids"] is True


def test_export_pipeline_dry_run_respects_verdict_filter(tmp_path):
    json_dir = tmp_path / "json"
    dry_dir = tmp_path / "misp_events"
    json_dir.mkdir()

    samples = {
        "ham_01.json": {"headers": {"subject": "Hello"}, "scoring": {"score": 0, "verdict": "BENIGN"}},
        "phish_01.json": {"headers": {"subject": "Alert"}, "scoring": {"score": 45, "verdict": "SUSPICIOUS"}},
        "phish_02.json": {"headers": {"subject": "Bank"}, "scoring": {"score": 80, "verdict": "PHISHING"}},
    }
    for name, payload in samples.items():
        (json_dir / name).write_text(json.dumps(payload), encoding="utf-8")

    # Domyślnie tylko PHISHING
    out_strict = ph7.export_reports(json_dir=json_dir, dry_run=True, dry_run_dir=dry_dir, include_suspicious=False)
    assert out_strict["stats"]["dry_run_saved"] == 1
    assert out_strict["stats"]["skipped"] == 2
    assert (dry_dir / "phish_02_misp.json").exists()
    assert not (dry_dir / "phish_01_misp.json").exists()

    # Z flagą include_suspicious -> PHISHING + SUSPICIOUS
    out_all = ph7.export_reports(json_dir=json_dir, dry_run=True, dry_run_dir=dry_dir, include_suspicious=True)
    assert out_all["stats"]["dry_run_saved"] == 2
    susp_payload = json.loads((dry_dir / "phish_01_misp.json").read_text(encoding="utf-8"))
    assert susp_payload["Event"]["threat_level_id"] == "2"


def test_export_pipeline_calls_misp_client_and_caches_result(tmp_path):
    json_dir = tmp_path / "json"
    cache_path = tmp_path / "misp_cache.json"
    json_dir.mkdir()

    sample_path = json_dir / "phish_99.json"
    sample_path.write_text(
        json.dumps(
            {
                "headers": {"from": "bad@evil.test", "subject": "Verify now"},
                "threat_intel": {"hosts": {"evil.test": {"virustotal": {"malicious": 9}}}},
                "scoring": {"score": 75, "verdict": "PHISHING", "summary_explanation": "VT high"},
            }
        ),
        encoding="utf-8",
    )

    mock_client = MagicMock()
    mock_client.create_event.return_value = {
        "event_id": "42",
        "event_uuid": "uuid-42",
        "attribute_count": 4,
    }

    # Pierwsze uruchomienie wysyła zdarzenie i zapisuje ślad w JSON oraz cache
    out1 = ph7.export_reports(json_dir=json_dir, misp_client=mock_client, cache_path=cache_path)
    assert out1["stats"]["exported"] == 1
    assert out1["stats"]["from_cache"] == 0
    mock_client.create_event.assert_called_once()

    updated = json.loads(sample_path.read_text(encoding="utf-8"))
    assert updated["misp_export"]["event_id"] == "42"
    assert updated["misp_export"]["event_uuid"] == "uuid-42"

    # Drugie uruchomienie korzysta z cache i nie duplikuje zdarzenia w MISP
    out2 = ph7.export_reports(json_dir=json_dir, misp_client=mock_client, cache_path=cache_path)
    assert out2["stats"]["exported"] == 0
    assert out2["stats"]["from_cache"] == 1
    mock_client.create_event.assert_called_once()
