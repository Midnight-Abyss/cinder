import pytest

from scanner.recursive_scanner import RecursiveScanner


@pytest.mark.parametrize("kwargs", [
    {"max_workers": 0},
    {"max_workers": -1},
    {"max_workers": True},
    {"max_file_size": 0},
    {"max_file_size": True},
    {"timeout_per_file": 0},
    {"timeout_per_file": float("nan")},
    {"timeout_per_file": float("inf")},
])
def test_scanner_rejects_invalid_resource_limits(kwargs):
    with pytest.raises(ValueError):
        RecursiveScanner(**kwargs)


def test_scanner_accepts_bounded_positive_resource_limits():
    scanner = RecursiveScanner(max_workers=2, max_file_size=4096, timeout_per_file=2.5)
    assert scanner.max_workers == 2
    assert scanner.max_file_size == 4096
    assert scanner.timeout_per_file == 2.5
