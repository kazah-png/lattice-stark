"""Portable, inert regression tests for the fixture checker's file handling."""

from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import shutil
import json
import hashlib
import os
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
        original_read = os.read
        reads = []

        def read_spy(fd, n):
            reads.append(n)
            return original_read(fd, n)

        errors = StringIO()
        with patch.object(os, "read", read_spy), redirect_stderr(errors):
            self.assertFalse(vectors.check_fixture(self.file, self.expected))
        self.assertEqual(reads, [len(self.expected)+1])
        self.assertEqual(self.file.stat().st_size, 16 * 1024 * 1024)

    def test_short_reads_are_assembled_with_one_extra_byte_limit(self):
        for suffix in (b"", b"x"):
            self.file.write_bytes(self.expected+suffix)
            reads = []
            original_read = os.read

            def read_short(fd, n):
                data = original_read(fd, min(n, 2))
                reads.append((n, len(data)))
                return data

            errors = StringIO()
            with patch.object(os, "read", read_short), redirect_stderr(errors):
                self.assertEqual(vectors.check_fixture(self.file, self.expected), not suffix)
            self.assertLessEqual(sum(count for _, count in reads),len(self.expected)+1)
            self.assertEqual([n for n,_ in reads],[9,7,5,3,1])
            self.assertEqual(self.file.read_bytes(),self.expected+suffix)

    def test_never_reads_final_symlinks_or_special_entries(self):
        target = self.root / "target.kat"
        target.write_bytes(self.expected)
        for link_target in (target, self.root / "absent.kat"):
            try:
                self.file.symlink_to(link_target)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation unavailable")
            errors=StringIO()
            with patch.object(os,"open",side_effect=AssertionError("unexpected open")), redirect_stderr(errors):
                self.assertFalse(vectors.check_fixture(self.file,self.expected))
            self.assertIn("not a regular file",errors.getvalue())
            self.file.unlink()
        self.assertEqual(target.read_bytes(),self.expected)
        if hasattr(os,"mkfifo"):
            os.mkfifo(self.file)
            with patch.object(os,"open",side_effect=AssertionError("unexpected open")), redirect_stderr(StringIO()):
                self.assertFalse(vectors.check_fixture(self.file,self.expected))

    def test_replacement_before_open_detected_without_read(self):
        self.file.write_bytes(self.expected)
        replacement = self.root / "replacement.kat"
        replacement.write_bytes(self.expected)
        actual_open=os.open
        def replaced(path, flags):
            os.replace(replacement,path)
            return actual_open(path,flags)
        errors=StringIO()
        with patch.object(os,"open",replaced), patch.object(os,"read",side_effect=AssertionError("unexpected read")), redirect_stderr(errors):
            self.assertFalse(vectors.check_fixture(self.file,self.expected))
        self.assertIn("fixture changed before reading",errors.getvalue())
        self.assertEqual(self.file.read_bytes(),self.expected)

    @unittest.skipUnless(hasattr(os,"mkfifo") and hasattr(os,"O_NONBLOCK"),"nonblocking FIFO unavailable")
    def test_fifo_replacement_before_open_does_not_wait(self):
        self.file.write_bytes(self.expected)
        fifo=self.root / "replacement"
        os.mkfifo(fifo)
        actual_open=os.open
        def replaced(path, flags):
            self.assertTrue(flags & os.O_NONBLOCK)
            os.replace(fifo,path)
            return actual_open(path,flags)
        errors=StringIO()
        with patch.object(os,"open",replaced), patch.object(os,"read",side_effect=AssertionError("unexpected read")), redirect_stderr(errors):
            self.assertFalse(vectors.check_fixture(self.file,self.expected))
        self.assertIn("fixture changed before reading",errors.getvalue())

    def test_changes_during_read_rejected_and_descriptor_closed(self):
        for kind in ("append","replace","remove"):
            with self.subTest(kind=kind):
                self.file.write_bytes(self.expected)
                replacement=self.root / "replacement"
                replacement.write_bytes(self.expected)
                actual_read=os.read
                actual_close=os.close
                descriptor=[]
                def changed(fd,n):
                    data=actual_read(fd,n)
                    if kind=="append":
                        with self.file.open("ab") as stream:stream.write(b"x")
                    elif kind=="replace":
                        os.replace(replacement,self.file)
                    else:
                        self.file.unlink()
                    return data
                def closed(fd):
                    descriptor.append(fd)
                    actual_close(fd)
                errors=StringIO()
                with patch.object(os,"read",changed), patch.object(os,"close",closed), redirect_stderr(errors):
                    self.assertFalse(vectors.check_fixture(self.file,self.expected))
                self.assertIn("Cannot read FIPS 202 fixtures",errors.getvalue())
                self.assertEqual(len(descriptor),1)
                with self.assertRaises(OSError):
                    os.fstat(descriptor[0])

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

    def test_inventory_accepts_one_shot_iterable_without_writes(self):
        second=self.root/"second.kat"
        self.file.write_bytes(self.expected);second.write_bytes(b"other")
        before=[vectors._fixture_metadata(path) for path in (self.file,second)]
        errors=StringIO()
        with redirect_stderr(errors):
            self.assertTrue(vectors.check_fixtures(
                (entry for entry in ((self.file,self.expected),(second,b"other")))))
        self.assertEqual(errors.getvalue(),"")
        self.assertEqual(before,[vectors._fixture_metadata(path) for path in (self.file,second)])
        self.assertEqual((self.file.read_bytes(),second.read_bytes()),(self.expected,b"other"))

    def test_later_entry_replaced_before_its_own_open(self):
        second=self.root/"second.kat";replacement=self.root/"replacement"
        self.file.write_bytes(self.expected);second.write_bytes(b"other")
        replacement.write_bytes(b"other")
        original=vectors._read_fixture
        def read(path,limit,**kwargs):
            result=original(path,limit,**kwargs)
            if path==self.file:os.replace(replacement,second)
            return result
        errors=StringIO()
        with patch.object(vectors,"_read_fixture",read),redirect_stderr(errors):
            self.assertFalse(vectors.check_fixtures(((self.file,self.expected),(second,b"other"))))
        self.assertIn("second.kat: fixture changed before reading",errors.getvalue())
        self.assertEqual(second.read_bytes(),b"other")

    def test_earlier_match_replaced_removed_or_extended_during_later_read(self):
        second=self.root/"second.kat"
        second.write_bytes(b"other")
        for kind in ("replace","remove","extend"):
            with self.subTest(kind=kind):
                self.file.write_bytes(self.expected)
                replacement=self.root/"replacement"
                replacement.write_bytes(self.expected)
                original=vectors._read_fixture
                def read(path,limit,**kwargs):
                    result=original(path,limit,**kwargs)
                    if path==second:
                        if kind=="replace":os.replace(replacement,self.file)
                        elif kind=="remove":self.file.unlink()
                        else:self.file.write_bytes(self.expected+b"x")
                    return result
                errors=StringIO()
                with patch.object(vectors,"_read_fixture",read),redirect_stderr(errors):
                    self.assertFalse(vectors.check_fixtures(((self.file,self.expected),(second,b"other"))))
                self.assertIn("Cannot read FIPS 202 fixtures fixture.kat:",errors.getvalue())
                self.assertNotIn("second.kat",errors.getvalue())
                self.assertEqual(second.read_bytes(),b"other")

    def test_initially_missing_entry_not_accepted_if_created_later(self):
        second=self.root/"second.kat"
        self.file.write_bytes(self.expected)
        original=vectors._read_fixture;observed=[]
        def read(path,limit,**kwargs):
            observed.append(path)
            result=original(path,limit,**kwargs)
            if path==self.file:second.write_bytes(b"other")
            return result
        errors=StringIO()
        with patch.object(vectors,"_read_fixture",read),redirect_stderr(errors):
            self.assertFalse(vectors.check_fixtures(((self.file,self.expected),(second,b"other"))))
        self.assertEqual(observed,[self.file])
        self.assertIn("Cannot read FIPS 202 fixtures second.kat:",errors.getvalue())

    def test_final_recheck_and_initial_mismatch_both_reported(self):
        second=self.root/"second.kat";third=self.root/"third.kat"
        self.file.write_bytes(self.expected);second.write_bytes(b"bad")
        third.write_bytes(b"third")
        original=vectors._read_fixture
        def read(path,limit,**kwargs):
            result=original(path,limit,**kwargs)
            if path==third:
                self.file.write_bytes(self.expected+b"x")
            return result
        errors=StringIO()
        with patch.object(vectors,"_read_fixture",read),redirect_stderr(errors):
            self.assertFalse(vectors.check_fixtures(((self.file,self.expected),(second,b"good"),
                                                     (third,b"third"))))
        lines=errors.getvalue().splitlines()
        self.assertEqual(len(lines),2)
        self.assertIn("second.kat differ at byte 0",lines[0])
        self.assertIn("fixture.kat: fixture changed during inventory check",lines[1])
        self.assertEqual(third.read_bytes(),b"third")

    def test_report_exact_order_and_failure_codes(self):
        cases = (("same.kat", b"abc", "match", None),
                 ("different.kat", b"axc", "different_byte", 1),
                 ("short.kat", b"ab", "truncated", 2),
                 ("long.kat", b"abcd", "trailing", 3),
                 ("missing.kat", None, "read_error", None))
        paths = []
        for name, data, _, _ in cases:
            path = self.root / name
            paths.append(path)
            if data is not None:
                path.write_bytes(data)
        errors = []
        result = vectors.fixture_report(((path, b"abc") for path in paths),
                                        diagnostic=errors.append)
        self.assertEqual(result, {"schema_version": 1, "matched": False,
            "entries": [{"file": name, "expected_bytes": 3, "status": status,
                         "first_difference": offset}
                        for name, _, status, offset in cases]})
        self.assertEqual(len(errors), 4)
        self.assertNotIn(str(self.root), json.dumps(result))
        self.assertEqual([p.read_bytes() if p.exists() else None for p in paths],
                         [data for _, data, _, _ in cases])

    def test_report_final_inventory_change_replaces_match_in_place(self):
        second = self.root / "second.kat"
        self.file.write_bytes(self.expected)
        second.write_bytes(b"other")
        original = vectors._read_fixture
        def read(path, limit, **kwargs):
            result = original(path, limit, **kwargs)
            if path == second:
                self.file.write_bytes(self.expected + b"x")
            return result
        errors = []
        with patch.object(vectors, "_read_fixture", read):
            report = vectors.fixture_report(((self.file,self.expected), (second,b"other")),
                                            diagnostic=errors.append)
        self.assertEqual(report, {"schema_version": 1, "matched": False,
            "entries": [{"file": self.file.name, "expected_bytes": len(self.expected),
                         "status": "inventory_changed", "first_difference": None},
                        {"file": second.name, "expected_bytes": 5,
                         "status": "match", "first_difference": None}]})
        self.assertEqual(len(errors), 1)
        self.assertIn("fixture changed during inventory check", errors[0])

    def test_report_read_failure_and_matching_entry_without_missing_rows(self):
        self.file.write_bytes(self.expected)
        second = self.root / "second.kat"
        second.write_bytes(b"other")
        original = vectors._read_fixture
        def read(path, limit, **kwargs):
            if path == self.file:
                raise OSError("inert read failure")
            return original(path, limit, **kwargs)
        diagnostics = []
        with patch.object(vectors, "_read_fixture", read):
            report = vectors.fixture_report(((self.file, self.expected), (second, b"other")),
                                            diagnostic=diagnostics.append)
        self.assertFalse(report["matched"])
        self.assertEqual([row["status"] for row in report["entries"]], ["read_error", "match"])
        self.assertEqual([row["first_difference"] for row in report["entries"]], [None,None])
        self.assertEqual(len(diagnostics), 1)
        self.assertNotIn("inert read failure", json.dumps(report))

    def test_fingerprints_are_optional_and_cover_only_exact_matches(self):
        cases = ((b"", b"", "match"), (b"abc", b"abc", "match"),
                 (b"axc", b"abc", "different_byte"),
                 (b"ab", b"abc", "truncated"),
                 (b"abcd", b"abc", "trailing"),
                 (None, b"abc", "read_error"))
        fixtures = []
        for i, (actual, expected, _) in enumerate(cases):
            path = self.root / f"{i}.kat"
            if actual is not None:
                path.write_bytes(actual)
            fixtures.append((path, expected))
        diagnostics = []
        plain = vectors.fixture_report(fixtures, diagnostic=diagnostics.append)
        structured = vectors.fixture_report(fixtures, diagnostic=lambda _: None,
                                            fingerprint=True)
        for baseline, row, (actual, expected, status) in zip(
                plain["entries"], structured["entries"], cases):
            digest = hashlib.sha256(expected).hexdigest()
            self.assertEqual(row, {**baseline, "expected_sha256": digest,
                "matched_sha256": digest if status == "match" else None})
            self.assertEqual(row["status"], status)
        self.assertEqual([path.read_bytes() if path.exists() else None
                          for path, _ in fixtures],
                         [actual for actual, _, _ in cases])

    def test_fingerprint_cleared_after_final_inventory_recheck(self):
        second = self.root / "second.kat"
        self.file.write_bytes(self.expected)
        second.write_bytes(b"other")
        original = vectors._read_fixture
        reads = []
        def read(path, limit, **kwargs):
            reads.append((path, limit))
            result = original(path, limit, **kwargs)
            if path == second:
                self.file.write_bytes(self.expected + b"x")
            return result
        with patch.object(vectors, "_read_fixture", read):
            report = vectors.fixture_report(
                ((self.file, self.expected), (second, b"other")),
                diagnostic=lambda _: None, fingerprint=True)
        first, last = report["entries"]
        self.assertFalse(report["matched"])
        self.assertEqual(first["status"], "inventory_changed")
        self.assertEqual(first["expected_sha256"],
                         hashlib.sha256(self.expected).hexdigest())
        self.assertIsNone(first["matched_sha256"])
        self.assertEqual(last["matched_sha256"], hashlib.sha256(b"other").hexdigest())
        self.assertEqual(reads, [(self.file, len(self.expected)+1), (second, 6)])

    def test_fingerprint_cli_requires_check_and_json(self):
        script = str(Path(vectors.__file__).resolve())
        for args in (("--fingerprint",), ("--check", "--fingerprint"),
                     ("--long", "--fingerprint"), ("--json", "--fingerprint")):
            result = subprocess.run([sys.executable, script, *args],
                                    cwd=self.root, capture_output=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
        result = subprocess.run([sys.executable, script, "--check", "--fingerprint", "--json"],
                                cwd=self.root, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        report = json.loads(result.stdout)
        self.assertTrue(report["matched"])
        for row, path in zip(report["entries"], (vectors.FIXTURES, vectors.LONG_FIXTURES)):
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(row["expected_sha256"], digest)
            self.assertEqual(row["matched_sha256"], digest)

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
        structured=run("--check","--json")
        self.assertEqual(structured.returncode,0,structured.stderr)
        self.assertEqual(structured.stderr,b"")
        self.assertEqual(json.loads(structured.stdout),{"schema_version":1,"matched":True,
            "entries":[{"file": p.name,"expected_bytes":p.stat().st_size,"status":"match",
                        "first_difference":None} for p in (boundary,long)]})
        for args in (("--json",),("--long","--json")):
            invalid=run(*args)
            self.assertEqual(invalid.returncode,2)
            self.assertEqual(invalid.stdout,b"")
            self.assertIn(b"--json requires --check",invalid.stderr)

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
        structured=run("--check","--json")
        self.assertEqual(structured.returncode,1)
        self.assertEqual(structured.stderr,failure.stderr)
        self.assertEqual(json.loads(structured.stdout),{"schema_version":1,"matched":False,
            "entries":[{"file":boundary.name,"expected_bytes":len(saved),"status":"trailing",
                        "first_difference":len(saved)},
                       {"file":long.name,"expected_bytes":len(vectors.generate_long()),
                        "status":"read_error","first_difference":None}]})

        fingerprints=run("--check","--json","--fingerprint")
        self.assertEqual(fingerprints.returncode,1)
        self.assertEqual(fingerprints.stderr,failure.stderr)
        enriched=json.loads(fingerprints.stdout)
        self.assertEqual([row["matched_sha256"] for row in enriched["entries"]],
                         [None,None])
        self.assertEqual([row["expected_sha256"] for row in enriched["entries"]],
                         [hashlib.sha256(saved).hexdigest(),
                          hashlib.sha256(vectors.generate_long()).hexdigest()])
        self.assertEqual(boundary.read_bytes(),saved+b"\n")
        self.assertFalse(long.exists())


if __name__ == "__main__":
    unittest.main()
