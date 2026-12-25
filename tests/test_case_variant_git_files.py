"""Case-variant config/hooks must be neutralized like the canonical names.

On a case-insensitive filesystem (the macOS and Windows defaults) a
downloaded ``.git/CONFIG`` *is* ``.git/config`` as far as git is
concerned, and ``.git/Hooks/pre-commit`` is a live hook. Windows also
strips trailing dots and spaces, so ``config.`` names the same file.
"""

import struct
import subprocess
import tempfile
import unittest
from hashlib import sha1
from pathlib import Path

import git_dumper


def make_index(names: list[str]) -> bytes:
    out = b"DIRC" + struct.pack(">LL", 2, len(names))
    for name in names:
        name_b = name.encode()
        entry = struct.pack(">LLLLLLLLLL", 0, 0, 0, 0, 0, 0, 0o100644, 0, 0, 0)
        entry += bytes(20)
        entry += struct.pack(">H", min(len(name_b), 0xFFF))
        entry += name_b + b"\x00"
        while len(entry) % 8:
            entry += b"\x00"
        out += entry
    return out + sha1(out).digest()


class DisableUnsafeGitFilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.git_dir = Path(self.tmp.name) / ".git"
        self.git_dir.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write(self, relative: str) -> Path:
        path = self.git_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("attacker-controlled")
        return path

    def test_case_variant_config_is_disabled(self) -> None:
        for name in (
            "CONFIG",
            "Config",
            "config.",
            "config ",
            "config.worktree",
        ):
            with self.subTest(name=name):
                path = self.write(name)
                git_dumper.disable_unsafe_git_files(self.git_dir)
                self.assertFalse(path.exists(), name)
                self.assertTrue(path.with_name(name + ".disabled").exists())

    def test_case_variant_hooks_dir_is_disabled(self) -> None:
        hook = self.write("Hooks/pre-commit")
        git_dumper.disable_unsafe_git_files(self.git_dir)
        self.assertFalse(hook.exists())
        self.assertTrue(hook.with_name("pre-commit.disabled").exists())

    def test_nested_case_variant_config_is_disabled(self) -> None:
        config = self.write("modules/sub/CONFIG")
        git_dumper.disable_unsafe_git_files(self.git_dir)
        self.assertFalse(config.exists())

    def test_sample_hooks_are_left_alone(self) -> None:
        sample = self.write("hooks/pre-commit.sample")
        git_dumper.disable_unsafe_git_files(self.git_dir)
        self.assertTrue(sample.exists())

    def test_ordinary_files_are_left_alone(self) -> None:
        head = self.write("HEAD")
        git_dumper.disable_unsafe_git_files(self.git_dir)
        self.assertTrue(head.exists())


class UnsafeIndexPathsTest(unittest.TestCase):
    def test_case_variant_git_dir_component_is_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.check_call(["git", "init", "-q"], cwd=root)
            (root / ".git" / "index").write_bytes(
                make_index([".GIT/config", "src/main.py"])
            )
            # unsafe_index_paths reads .git/index relative to the cwd.
            import os

            cwd = os.getcwd()
            os.chdir(root)
            try:
                unsafe = git_dumper.unsafe_index_paths(Path("."))
            finally:
                os.chdir(cwd)
            self.assertEqual(unsafe, [".GIT/config"])


class IsSafePathTest(unittest.TestCase):
    def test_dotdot_with_trailing_space_is_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(git_dumper.is_safe_path("../evil", Path(tmp)))
            self.assertFalse(git_dumper.is_safe_path(".. /evil", Path(tmp)))
            self.assertTrue(
                git_dumper.is_safe_path("objects/ab/cdef", Path(tmp))
            )


if __name__ == "__main__":
    unittest.main()
