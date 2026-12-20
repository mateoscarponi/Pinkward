import pytest

from core.templatetags.numbers import share_below


@pytest.mark.parametrize(
    ("percentile", "expected"),
    [
        (0.85, "85"),
        (0.9996, "99.9"),
        (1.0, "99.9"),
        (0.12345, "12.3"),
        (0, "0"),
        (None, ""),
        ("not a number", ""),
        (float("nan"), ""),
    ],
)
def test_share_below_never_reads_one_hundred(percentile, expected):
    assert share_below(percentile) == expected
