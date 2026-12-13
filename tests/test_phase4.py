from pathlib import Path
from unittest.mock import MagicMock
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ph4 import analyzer
from ph4.file_triage import inspect_file, should_detonate
from ph4.ooxml_inspector import inspect_docx
from ph4.yara_scanner import compile_yara_rules, scan_file_yara


def _build_docx(path: Path, document_xml: str, rels_xml: str | None = None, add_media: bool = False) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", document_xml)
        if rels_xml:
            zf.writestr("word/_rels/document.xml.rels", rels_xml)
        if add_media:
            zf.writestr("word/media/image1.png", b"\x89PNG\r\n\x1a\n")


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
    assert s["ooxml_flags"] == []
    mock_sb.analyze_file.assert_called_once_with(sample, "aaa111")


def test_ooxml_inspector_detects_field_code_and_rel_spoofed_links(tmp_path):
    docx_path = tmp_path / "billing_alert.docx"
    doc_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
                xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
      <w:body>
        <w:p>
          <w:r><w:fldChar w:fldCharType="begin"/></w:r>
          <w:r><w:instrText> HYPERLINK "https://qrco.de/beGfog" </w:instrText></w:r>
          <w:r><w:fldChar w:fldCharType="separate"/></w:r>
          <w:r><w:t>https://amazon.com</w:t></w:r>
          <w:r><w:fldChar w:fldCharType="end"/></w:r>
        </w:p>
        <w:p>
          <w:hyperlink r:id="rId1">
            <w:r><w:t>https://bank.example.com/login</w:t></w:r>
          </w:hyperlink>
        </w:p>
        <w:p>
          <w:hyperlink r:id="rId2">
            <w:r><w:t>https://example.org</w:t></w:r>
          </w:hyperlink>
        </w:p>
      </w:body>
    </w:document>"""
    rels_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
      <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"
                    Target="https://evil-phish.test/steal" TargetMode="External"/>
      <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"
                    Target="https://docs.example.org/help" TargetMode="External"/>
    </Relationships>"""

    _build_docx(docx_path, doc_xml, rels_xml)
    res = inspect_docx(docx_path)

    assert res["analyzed"] is True
    assert res["status"] == "ok"
    assert "ooxml_spoofed_hyperlink" in res["flags"]
    spoof_pairs = {(s["target_host"], s["display_host"]) for s in res["spoofed_links"]}
    assert ("qrco.de", "amazon.com") in spoof_pairs
    assert ("evil-phish.test", "bank.example.com") in spoof_pairs
    assert ("docs.example.org", "example.org") not in spoof_pairs


def test_ooxml_inspector_detects_toad_and_ignores_benign_docx(tmp_path):
    toad_path = tmp_path / "renewal.docx"
    toad_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
      <w:body>
        <w:p><w:r><w:t>Your annual subscription auto-renewal ($299.00) has been confirmed.</w:t></w:r></w:p>
        <w:p><w:r><w:t>Call customer care within 24 hours at +1-800-555-0199 to cancel the subscription for an immediate refund.</w:t></w:r></w:p>
      </w:body>
    </w:document>"""
    _build_docx(toad_path, toad_xml, add_media=True)

    res_toad = inspect_docx(toad_path)
    assert res_toad["toad_indicators"]["suspected"] is True
    assert "ooxml_toad_callback_lure" in res_toad["flags"]
    assert res_toad["toad_indicators"]["has_embedded_media"] is True

    # Zwykła faktura bez presji kontaktu telefonicznego nie powinna uruchamiać TOAD
    benign_path = tmp_path / "normal_invoice.docx"
    benign_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
      <w:body>
        <w:p><w:r><w:t>Invoice #2025-04 for consulting services. Amount due: $450.00. Payment via bank transfer in 30 days.</w:t></w:r></w:p>
      </w:body>
    </w:document>"""
    _build_docx(benign_path, benign_xml)

    res_benign = inspect_docx(benign_path)
    assert res_benign["toad_indicators"]["suspected"] is False
    assert res_benign["flags"] == []

    # Plik inny niż .docx jest pomijany bez błędu
    txt_path = tmp_path / "notes.txt"
    txt_path.write_text("hello", encoding="utf-8")
    assert inspect_docx(txt_path)["analyzed"] is False


def test_analyzer_pipeline_aggregates_ooxml_flags(tmp_path):
    rules = compile_yara_rules(analyzer.RULES_PATH)
    docx_path = tmp_path / "prime_update.docx"
    doc_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
      <w:body>
        <w:p><w:r><w:t>Your subscription auto-renewal ($299.00). Call customer care within 24 hours for an immediate refund.</w:t></w:r></w:p>
        <w:p>
          <w:r><w:fldChar w:fldCharType="begin"/></w:r>
          <w:r><w:instrText> HYPERLINK "https://qrco.de/beGfog" </w:instrText></w:r>
          <w:r><w:fldChar w:fldCharType="separate"/></w:r>
          <w:r><w:t>https://amazon.com</w:t></w:r>
          <w:r><w:fldChar w:fldCharType="end"/></w:r>
        </w:p>
      </w:body>
    </w:document>"""
    _build_docx(docx_path, doc_xml)

    mock_sb = MagicMock()
    mock_sb.analyze_file.return_value = {
        "engine": "filescan.io",
        "status": "success",
        "verdict": "NO_THREAT",
        "score_0_10": 2.5,
        "from_cache": True,
    }

    report = {
        "attachments": [
            {"filename": "prime_update.docx", "sha256": "ccc333", "saved_path": str(docx_path)},
        ]
    }

    out = analyzer.analyze_report_attachments(report, rules, sandbox_client=mock_sb)
    s = out["attachment_analysis"]["summary"]

    assert s["yara_total_matches"] == 0
    assert s["sandbox_verdicts"] == ["NO_THREAT"]
    assert s["ooxml_spoofed_links"] == 1
    assert s["ooxml_toad_hits"] == 1
    assert s["ooxml_flags"] == ["ooxml_spoofed_hyperlink", "ooxml_toad_callback_lure"]
