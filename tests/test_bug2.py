import sec_utils

def test_is_private_ip_rejects_carrier_grade_nat():
    assert sec_utils.is_private_ip("100.64.0.1") is False
    assert sec_utils.is_private_ip("110.1.1.1") is False
    assert sec_utils.is_private_ip("172.31.5.1") is True