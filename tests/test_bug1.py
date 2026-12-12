from datetime import datetime
import sec_utils


def test_parse_syslog_single_digit_day():
    assert sec_utils.parse_syslog_ts(
        "Nov  8 02:10:03", 2026
    ) == datetime(2026, 11, 8, 2, 10, 3)