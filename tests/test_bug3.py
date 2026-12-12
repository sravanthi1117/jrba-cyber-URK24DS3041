import sec_utils

def test_defang_replaces_every_dot():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"