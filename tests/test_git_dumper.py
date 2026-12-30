import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from git_dumper import RequestBudget, normalize_base_url


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com/repo", "https://example.com/repo"),
        ("https://example.com/repo/", "https://example.com/repo"),
        ("https://example.com/repo/.git", "https://example.com/repo"),
        ("https://example.com/repo/.git/", "https://example.com/repo"),
        ("https://example.com/repo/.git/HEAD", "https://example.com/repo"),
        ("https://example.com/repo/HEAD", "https://example.com/repo"),
        # A path segment that merely ends in the letters HEAD is a
        # repository root, not a HEAD file.
        ("https://example.com/myHEAD", "https://example.com/myHEAD"),
        ("https://example.com/myHEAD/.git", "https://example.com/myHEAD"),
    ],
)
def test_normalize_base_url(url, expected):
    assert normalize_base_url(url) == expected


def test_request_budget_zero_is_unlimited():
    budget = RequestBudget(0)
    assert all(budget.admit() for _ in range(5))
    assert not budget.exhausted
