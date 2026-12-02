from pathlib import Path
from unittest.mock import MagicMock
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ph4 import analyzer
from ph4.file_triage import inspect_file, should_detonate
from ph4.yara_scanner import compile_yara_rules, scan_file_yara


def test_file_triage_detects_spoofed_extension_and_skips_benign_png(tmp_path):
    # Fałszywy JPG, który w środku jest plikiem HTML
    spoofed = tmp_path / "faktura.jpg"
    spoofed.write_text("<html><body><script>eval(atob('MQ=='))</script></body></html>", encoding="utf-8")
    triage_spoof = inspect_file(spoofed)
    send, reason = should_detonate(triage_spoof, [])

    assert triage_spoof["extension_mismatch"] is True
    assert send is True
    assert "extension_mismatch" in reason

    # Prawdziwy nagłówek PNG (8 bajtów + IHDR), brak trafień YARA -> pomijamy sandbox
    png = tmp_path / "logo.png"
    png.write_bytes(
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    )
    triage_png = inspect_file(png)
    send_png, reason_png = should_detonate(triage_png, [])

    assert triage_png["detected_mime"] == "image/png"
    assert triage_png["extension_mismatch"] is False
    assert send_png is False
    assert "benign_static_asset" in reason_png


def test_yara_rules_detect_phishing_vectors_and_ignore_benign(tmp_path):
    rules = compile_yara_rules(analyzer.RULES_PATH)

    html_sample = tmp_path / "lure.htm"
    html_sample.write_text("<script>eval(atob('YWxlcnQoMSk='))</script>", encoding="utf-8")

    pdf_sample = tmp_path / "doc.pdf"
    pdf_sample.write_bytes(b"%PDF-1.7\n1 0 obj << /AA << /O << /URI (https://evil.test) >> >> /Annot >>")

    benign_sample = tmp_path / "notes.txt"
    benign_sample.write_text("Zwykla notatka ze spotkania w czwartek o 10:00.", encoding="utf-8")

    html_rules = {m["rule"] for m in scan_file_yara(html_sample, rules)}
    pdf_rules = {m["rule"] for m in scan_file_yara(pdf_sample, rules)}

    assert "Phish_HTML_Smuggling_Or_Obfuscation" in html_rules
    assert "Phish_PDF_Active_Actions" in pdf_rules
    assert scan_file_yara(benign_sample, rules) == []


def test_analyzer_pipeline_with_mocked_sandbox(tmp_path):
    rules = compile_yara_rules(analyzer.RULES_PATH)
    sample = tmp_path / "lure.htm"
    sample.write_text("<script>eval(atob('dGVzdA=='))</script>", encoding="utf-8")
    png = tmp_path / "footer.png"
    png.write_bytes(
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    )

    mock_sb = MagicMock()
    mock_sb.analyze_file.return_value = {
        "engine": "filescan.io",
        "status": "success",
        "verdict": "MALICIOUS",
        "score_0_10": 10.0,
        "from_cache": False,
    }

    report = {
        "attachments": [
            {"filename": "lure.htm", "sha256": "aaa111", "saved_path": str(sample)},
            {"filename": "footer.png", "sha256": "bbb222", "saved_path": str(png)},
        ]
    }

    out = analyzer.analyze_report_attachments(report, rules, sandbox_client=mock_sb)
    s = out["attachment_analysis"]["summary"]

    assert s["attachments_scanned"] == 2
    assert s["yara_total_matches"] == 1
    assert s["detonation_candidates"] == 1
    assert s["sandbox_max_score"] == 10.0
    assert s["sandbox_verdicts"] == ["MALICIOUS"]
    mock_sb.analyze_file.assert_called_once_with(sample, "aaa111")
