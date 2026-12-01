from pathlib import Path
from unittest.mock import MagicMock, patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import phase2_parser as p2


def test_parse_eml_headers_urls_and_attachment(tmp_path):
    eml_content = (
        "From: Billing <fake@evil-example.com>\r\n"
        "To: victim@pw.edu.pl\r\n"
        "Return-Path: <bounce@other-domain.net>\r\n"
        "Reply-To: hacker@phish.org\r\n"
        "Subject: Pilna faktura\r\n"
        "Authentication-Results: mx.pw.edu.pl; spf=fail; dkim=none; dmarc=fail\r\n"
        "Received: from bad.host (198.51.100.42) by mx.pw.edu.pl; Tue, 1 Dec 2026 12:00:00 +0100\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\r\n"
        "--BOUND\r\n"
        "Content-Type: text/html; charset=utf-8\r\n\r\n"
        "<p>Kliknij <a href=\"https://evil-login.test/verify\">tutaj</a></p>\r\n"
        "--BOUND\r\n"
        "Content-Type: application/pdf; name=\"faktura.pdf\"\r\n"
        "Content-Disposition: attachment; filename=\"faktura.pdf\"\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n"
        "JVBERi0xLjQK\r\n"
        "--BOUND--\r\n"
    ).encode("utf-8")

    eml_file = tmp_path / "sample.eml"
    eml_file.write_bytes(eml_content)

    with patch.object(p2, "OUT_ATT_DIR", tmp_path / "att"):
        res = p2.parse_message(eml_file, label="phishing")

    assert res["format"] == "eml"
    assert res["auth"]["spf"] == "fail"
    assert res["auth"]["dmarc"] == "fail"
    assert res["headers"]["from_vs_return_path_mismatch"] is True
    assert "198.51.100.42" in res["relays"]["public_ips"]
    assert "https://evil-login.test/verify" in res["urls"]
    assert len(res["attachments"]) == 1
    assert res["attachments"][0]["filename"] == "faktura.pdf"


def test_parse_msg_mocked(tmp_path):
    fake_msg = MagicMock()
    fake_msg.sender = "alert@bank-fake.com"
    fake_msg.to = "user@pw.edu.pl"
    fake_msg.subject = "Weryfikacja konta"
    fake_msg.date = "2026-12-01"
    fake_msg.header = None
    fake_msg.body = "Zaloguj sie: https://bank-fake.com/login"
    fake_msg.htmlBody = None

    fake_att = MagicMock()
    fake_att.data = b"dummy-payload"
    fake_att.longFilename = "doc.pdf"
    fake_att.mimetype = "application/pdf"
    fake_msg.attachments = [fake_att]

    msg_file = tmp_path / "sample.msg"
    msg_file.write_bytes(b"placeholder")

    with patch.object(p2.extract_msg, "openMsg", return_value=fake_msg), \
         patch.object(p2, "OUT_ATT_DIR", tmp_path / "att"):
        res = p2.parse_message(msg_file, label="phishing")

    assert res["format"] == "msg"
    assert "https://bank-fake.com/login" in res["urls"]
    assert res["attachments"][0]["filename"] == "doc.pdf"
    fake_msg.close.assert_called_once()
