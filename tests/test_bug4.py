import sec_utils

def test_shannon_entropy_uses_base_two():
    assert sec_utils.shannon_entropy("ab") == 1.0
    assert sec_utils.shannon_entropy("abcd") == 2.0