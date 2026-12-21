import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import git_dumper


class FakeResponse:
    def __init__(self, chunks, headers=None, status_code=200):
        self._chunks = chunks
        self.headers = headers or {}
        self.status_code = status_code
        self.encoding = "utf-8"

    def iter_content(self, _size):
        yield from self._chunks


class VerifyResponseTest(unittest.TestCase):
    def test_malformed_content_length_is_rejected_not_raised(self):
        for value in ("not-a-number", "-1", "1.5", ""):
            response = FakeResponse([], {"Content-Length": value})
            self.assertEqual(
                git_dumper.verify_response(response),
                "responded with an invalid Content-Length",
            )

    def test_declared_length_over_limit_is_rejected(self):
        response = FakeResponse([], {"Content-Length": "11"})
        self.assertIn(
            "larger than the 10-byte limit",
            git_dumper.verify_response(response, max_response_bytes=10),
        )

    def test_declared_length_at_limit_is_accepted(self):
        response = FakeResponse([], {"Content-Length": "10"})
        self.assertIsNone(
            git_dumper.verify_response(response, max_response_bytes=10)
        )


class CappedReadWriteTest(unittest.TestCase):
    def test_read_at_limit(self):
        response = FakeResponse([b"12345", b"67890"])
        self.assertEqual(
            git_dumper.read_response_capped(response, 10), b"1234567890"
        )

    def test_read_over_limit_without_content_length(self):
        # Chunked/endless bodies carry no Content-Length to check upfront.
        response = FakeResponse([b"12345", b"678901"])
        self.assertIsNone(git_dumper.read_response_capped(response, 10))

    def test_read_unlimited(self):
        response = FakeResponse([b"x" * 100])
        self.assertEqual(
            git_dumper.read_response_capped(response, 0), b"x" * 100
        )

    def test_write_over_limit_removes_partial_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "pack.pack"
            response = FakeResponse([b"12345", b"678901"])
            self.assertFalse(
                git_dumper.write_response_capped(response, target, 10)
            )
            self.assertFalse(target.exists())

    def test_write_at_limit_keeps_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "pack.pack"
            response = FakeResponse([b"12345", b"67890"])
            self.assertTrue(
                git_dumper.write_response_capped(response, target, 10)
            )
            self.assertEqual(target.read_bytes(), b"1234567890")


if __name__ == "__main__":
    unittest.main()
