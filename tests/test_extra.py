import pytest
import sec_utils


def test_invalid_ip_returns_false():
    assert sec_utils.is_private_ip("invalid-ip") is False


def test_defang_with_empty_string():
    assert sec_utils.defang("") == ""


def test_tmp_path_file_creation(tmp_path):
    test_file = tmp_path / "sample.txt"
    test_file.write_text("Cybersecurity assessment")
    assert test_file.read_text() == "Cybersecurity assessment"


def test_parse_syslog_invalid_input():
    with pytest.raises(ValueError):
        sec_utils.parse_syslog_ts("invalid timestamp", 2026)