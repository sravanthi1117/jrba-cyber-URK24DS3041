import sec_utils

def test_cvss_roundup():
    assert sec_utils.roundup(4.02) == 4.1
    assert sec_utils.roundup(4.0) == 4.0
    assert sec_utils.roundup(7.51) == 7.6
    assert sec_utils.roundup(4.000000001) == 4.0
