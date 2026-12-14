import spf_syntax


def test_duplicate_exp_or_redirect_is_a_syntax_error():
    assert spf_syntax.record_errors("v=spf1 exp=b.test exp=c.test -all")
    assert spf_syntax.record_errors("v=spf1 redirect=b.test redirect=c.test")


def test_single_and_unknown_repeated_modifiers_pass():
    assert not spf_syntax.record_errors("v=spf1 exp=b.test -all")
    assert not spf_syntax.record_errors("v=spf1 foo=a foo=b -all")
