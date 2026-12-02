from pathlib import Path
from unittest.mock import MagicMock
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import phase3_enrichment as p3


def test_extract_host_and_noise_filter():
    assert p3.extract_host("https://www.WorldWideSupp.com/login?id=1") == "worldwidesupp.com"
    assert p3.is_noise_host("w3.org") is True
    assert p3.is_noise_host("schemas.microsoft.com") is True
    assert p3.is_noise_host("192.168.1.10") is True
    assert p3.is_noise_host("worldwidesupp.com") is False


def test_enrich_report_uses_cache_without_network(tmp_path):
    cache = {
        "vt_host": {
            "evil.test": {"found": True, "malicious": 8, "suspicious": 1, "harmless": 50, "undetected": 30}
        },
        "vt_file": {
            "abc123": {"found": True, "malicious": 15, "suspicious": 0, "harmless": 40, "undetected": 20}
        },
        "urlhaus_url": {
            "https://evil.test/pay": {"found": True, "query_status": "ok", "threat": "malware_download", "url_status": "online", "tags": ["exe"]}
        },
        "mb_file": {
            "abc123": {"found": False, "query_status": "hash_not_found", "signature": None, "tags": []}
        },
    }

    client = p3.ThreatIntelClient("fake-vt", "fake-ab", cache, tmp_path / "cache.json")
    client.session = MagicMock()  # blokuje prawdziwe wywołania sieciowe

    report = {
        "urls": ["https://evil.test/pay", "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd"],
        "attachments": [{"filename": "invoice.iso", "sha256": "abc123"}],
    }

    enriched = p3.enrich_report(report, client)
    summary = enriched["threat_intel"]["summary"]

    assert summary["checked_hosts"] == 1
    assert summary["vt_malicious_hosts"] == 1
    assert summary["vt_malicious_files"] == 1
    assert summary["vt_max_malicious_engines"] == 15
    assert summary["urlhaus_hits"] == 1
    assert summary["malwarebazaar_hits"] == 0
    client.session.get.assert_not_called()
    client.session.post.assert_not_called()
