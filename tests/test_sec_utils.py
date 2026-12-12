
import pytest
from datetime import datetime
import sec_utils


def test_parse_syslog_single_digit_day():
    result = sec_utils.parse_syslog_ts("Nov  8 02:10:03", 2026)
    assert result == datetime(2026, 11, 8, 2, 10, 3)


def test_parse_syslog_two_digit_day():
    result = sec_utils.parse_syslog_ts("Nov 18 02:10:03", 2026)
    assert result == datetime(2026, 11, 18, 2, 10, 3)

def test_is_private_ip():
    assert sec_utils.is_private_ip("10.20.0.31") is True
    assert sec_utils.is_private_ip("172.31.5.1") is True
    assert sec_utils.is_private_ip("192.168.1.1") is True
    assert sec_utils.is_private_ip("100.64.0.1") is False
    assert sec_utils.is_private_ip("110.1.1.1") is False
    assert sec_utils.is_private_ip("172.32.0.1") is False
    assert sec_utils.is_private_ip("203.0.113.45") is False

def test_is_private_ip_rejects_carrier_grade_nat():
    assert sec_utils.is_private_ip("100.64.0.1") is False
    assert sec_utils.is_private_ip("110.1.1.1") is False

def test_defang():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"
    assert sec_utils.defang("203.0.113.45") == "203[.]0[.]113[.]45"
    assert sec_utils.defang("example.com") == "example[.]com"

def test_shannon_entropy():
    assert sec_utils.shannon_entropy("aaaa") == 0.0
    assert sec_utils.shannon_entropy("ab") == 1.0
    assert sec_utils.shannon_entropy("abcd") == 2.0
    assert sec_utils.shannon_entropy("") == 0.0

def test_roundup():
    assert sec_utils.roundup(4.02) == 4.1
    assert sec_utils.roundup(4.0) == 4.0
    assert sec_utils.roundup(7.51) == 7.6
    assert sec_utils.roundup(4.000000001) == 4.0
def test_cvss_severity():
    assert sec_utils.cvss_severity(0.0) == "None"
    assert sec_utils.cvss_severity(3.9) == "Low"
    assert sec_utils.cvss_severity(4.0) == "Medium"
    assert sec_utils.cvss_severity(6.9) == "Medium"
    assert sec_utils.cvss_severity(7.0) == "High"
    assert sec_utils.cvss_severity(8.9) == "High"
    assert sec_utils.cvss_severity(9.0) == "Critical"
    assert sec_utils.cvss_severity(10.0) == "Critical"
def test_defang_https():
    assert sec_utils.defang("https://secure.example.com") == "hxxps://secure[.]example[.]com"
def test_defang_replaces_every_dot():
    assert sec_utils.defang("a.b.c.example") == "a[.]b[.]c[.]example"