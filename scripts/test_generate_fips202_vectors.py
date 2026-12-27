"""Portable, inert regression tests for the fixture checker's file handling."""

from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import generate_fips202_vectors as vectors


class FixtureCheckerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.file = self.root / "fixture.kat"
        self.expected = b"abc\n123\n"

    def check(self, data, expected, message=None):
        self.file.write_bytes(data)
        before = self.file.stat()
        errors = StringIO()
        with redirect_stderr(errors):
            self.assertEqual(vectors.check_fixture(self.file, expected), message is None)
        if message is None:
            self.assertEqual(errors.getvalue(), "")
        else:
            self.assertIn("fixture.kat differ at byte " + message, errors.getvalue())
        self.assertEqual(self.file.read_bytes(), data)
        after = self.file.stat()
        self.assertEqual(before.st_mtime_ns, after.st_mtime_ns)

    def test_exact_bytes(self):
        self.check(self.expected, self.expected)
        self.check(b"", b"")

    def test_reports_first_changed_byte_at_each_position(self):
        for i in range(len(self.expected)):
            changed = bytearray(self.expected)
            changed[i] ^= 0x80
            # More than one difference still reports the earliest one.
            changed[-1] ^= 0x01
            self.check(bytes(changed), self.expected, f"{i} (different byte)")
        self.check(b"abc\r\n123\r\n", self.expected, "3 (different byte)")

    def test_reports_truncation_and_trailing_content_at_exact_offset(self):
        for i in range(len(self.expected)):
            self.check(self.expected[:i], self.expected, f"{i} (file ended early)")
        for extra in (b"\n", b"\0", b"extra", b"a"*65537):
            self.check(self.expected+extra, self.expected,
                       f"{len(self.expected)} (unexpected trailing content)")
        self.check(b"\0", b"", "0 (unexpected trailing content)")

    def test_reads_at_most_expected_length_plus_one(self):
        self.file.write_bytes(self.expected)
        with self.file.open("ab") as stream:
            stream.truncate(16 * 1024 * 1024)
        original_open = Path.open
        reads = []

        class Spy:
            def __init__(self, stream):
                self.stream = stream

            def __enter__(self):
                self.stream.__enter__()
                return self

            def __exit__(self, *exc):
                return self.stream.__exit__(*exc)

            def read(self, n):
                reads.append(n)
                return self.stream.read(n)

        def open_spy(path, *args, **kwargs):
            return Spy(original_open(path, *args, **kwargs))

        errors = StringIO()
        with patch.object(Path, "open", open_spy), redirect_stderr(errors):
            self.assertFalse(vectors.check_fixture(self.file, self.expected))
        self.assertEqual(reads, [len(self.expected)+1])
        self.assertEqual(self.file.stat().st_size, 16 * 1024 * 1024)

    def test_all_failures_reported_without_rewriting(self):
        missing = self.root / "missing.kat"
        directory = self.root / "directory.kat"
        directory.mkdir()
        self.file.write_bytes(b"bad")
        errors = StringIO()
        with redirect_stderr(errors):
            self.assertFalse(vectors.check_fixtures((
                (self.file,self.expected),(missing,b"x"),(directory,b"y"),
            )))
        lines = errors.getvalue().splitlines()
        self.assertEqual(len(lines),3)
        self.assertIn("fixture.kat differ at byte 0",lines[0])
        self.assertIn("Cannot read FIPS 202 fixtures missing.kat:",lines[1])
        self.assertIn("directory.kat: not a regular file",lines[2])
        self.assertEqual(self.file.read_bytes(),b"bad")
        self.assertFalse(missing.exists())
        self.assertTrue(directory.is_dir())

    def test_cli_from_unrelated_directory_and_two_independent_failures(self):
        repo=self.root/"repo"; scripts=repo/"scripts"; data=repo/"tests"/"data"
        scripts.mkdir(parents=True);data.mkdir(parents=True)
        script=scripts/"generate_fips202_vectors.py"
        shutil.copyfile(vectors.__file__,script)
        boundary=data/vectors.FIXTURES.name
        long=data/vectors.LONG_FIXTURES.name
        shutil.copyfile(vectors.FIXTURES,boundary)
        shutil.copyfile(vectors.LONG_FIXTURES,long)
        def run(*args):
            return subprocess.run([sys.executable,str(script),*args],cwd=self.root,
                                  capture_output=True,check=False)
        success=run("--check")
        self.assertEqual(success.returncode,0,success.stderr)
        self.assertIn(b"56 boundary and 8 long-stream",success.stdout)
        self.assertEqual(run().stdout,boundary.read_bytes())
        self.assertEqual(run("--long").stdout,long.read_bytes())
        saved=boundary.read_bytes()
        boundary.write_bytes(saved+b"\n")
        long.unlink()
        failure=run("--check")
        self.assertEqual(failure.returncode,1)
        self.assertEqual(failure.stdout,b"")
        self.assertIn(f"{boundary.name} differ at byte {len(saved)}".encode(),failure.stderr)
        self.assertIn(f"Cannot read FIPS 202 fixtures {long.name}:".encode(),failure.stderr)
        self.assertEqual(boundary.read_bytes(),saved+b"\n")
        self.assertFalse(long.exists())


if __name__ == "__main__":
    unittest.main()
