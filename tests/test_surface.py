"""Unit tests for attack-surface extraction — focus on the email plausibility
filter that strips decompiler/obfuscation noise (identifier@<digits>.<ident>)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import surface


def test_plausible_email_rejects_obfuscation_junk():
    junk = [
        "from_growablelist@0150898.filled",   # all-digit host label
        "generate_list@0150898.hj",
        "rze_zo@16069316.djc",
        "ggd_ywa@35339836.ggd",
        "j.jnjt@k.tal",                        # bogus TLD
        "nlcappro@openssl.orgj",               # bogus TLD (orgj)
        "sqc_db@0150898.afc",
    ]
    for v in junk:
        assert surface._plausible_email(v) is False, v


def test_plausible_email_keeps_real_addresses():
    real = ["support@mobily.com.sa", "john.doe@gmail.com", "a@b.co",
            "info@mobily.com", "security@some-vendor.io"]
    for v in real:
        assert surface._plausible_email(v) is True, v


def test_scan_filters_junk_emails_end_to_end():
    blob = (b"from_growablelist@0150898.filled_growablelist@0150898."
            b"generate_list@0150898.hj_list@0150898 contact support@mobily.com please")
    out = {}
    surface.scan(blob, out)
    emails = out.get("emails", set())
    assert "support@mobily.com" in emails
    assert not any(e for e in emails if e.split("@")[-1].split(".")[0].isdigit())


def test_openssl_boilerplate_filtered():
    out = {}
    surface.scan(b"report bugs to rt@openssl.org for details", out)
    assert not any("openssl.org" in e for e in out.get("emails", set()))
