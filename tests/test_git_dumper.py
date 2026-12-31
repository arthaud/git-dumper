import sys

import pytest

import git_dumper


@pytest.mark.parametrize(
    "argv",
    [
        ["-H", "=value"],
        ["-H", "Bad Name=value"],
        ["--proxy", "127.0.0.1:99999"],
        ["--proxy", "127.0.0.1:0"],
        ["--proxy", ":1080"],
    ],
)
def test_invalid_header_and_proxy_are_cli_errors(argv, tmp_path, monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["git-dumper", *argv, "https://example.com", str(tmp_path)],
    )
    with pytest.raises(SystemExit) as excinfo:
        git_dumper.main()
    assert excinfo.value.code == 2
