"""Synthetic-only CLI contract checks; never use real builder or game files."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import host_metadata

CLI = Path(host_metadata.__file__).resolve()
MAX = 2147483647
SOURCE_ERROR = "invalid or unreadable source metadata\n"
REQUEST_ERROR = "invalid requested code\n"


class HostMetadataCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="metadata-cli-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "synthetic-private-path"
        self.desktop = self.root / "installer/gos_setup/__init__.py"
        self.android = self.root / "android-builder/app/build.gradle.kts"
        self.desktop.parent.mkdir(parents=True)
        self.android.parent.mkdir(parents=True)
        self.write_metadata()

    def write_metadata(self, desktop="1.1.10", android="1.1.10", code=120):
        self.desktop.write_text(f'__version__ = "{desktop}"\n', encoding="utf-8")
        self.android.write_text(
            f'versionName = "{android}"\nversionCode = {code}\n', encoding="utf-8"
        )

    def invoke(self, *args, repo=None):
        p = subprocess.run(
            [sys.executable, "-B", str(CLI), "--repo", str(repo or self.root), *args],
            cwd=self.temp.name,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        # Paths and exceptions must not appear in any tested metadata response.
        for output in (p.stdout, p.stderr):
            self.assertNotIn(str(self.root), output)
            self.assertNotIn("synthetic-private-path", output)
            self.assertNotIn("Traceback", output)
        return p

    def assert_report(self, p, *, requested=120, base=120, android="1.1.10", matches=True):
        expected = {
            "desktop_builder": "1.1.10",
            "android_builder": android,
            "matches": matches,
            "source_builder_code": base,
            "requested_source_code": requested,
            "metadata_only": True,
        }
        self.assertEqual(p.returncode, 0 if matches else 1)
        self.assertEqual(p.stderr, "")
        self.assertEqual(p.stdout, json.dumps(expected, sort_keys=True) + "\n")

    def assert_rejected(self, p, message):
        self.assertEqual(p.returncode, 2)
        self.assertEqual(p.stdout, "")
        self.assertEqual(p.stderr, message)

    def snapshot(self):
        return {str(p.relative_to(self.root)): p.read_bytes()
                for p in self.root.rglob("*") if p.is_file()}

    def test_default_exact_advance_and_max_preserve_sources(self):
        before = self.snapshot()
        self.assert_report(self.invoke())
        for code in (120, 121, MAX):
            with self.subTest(code=code):
                self.assert_report(
                    self.invoke(f"--requested-version-code={code}"), requested=code
                )
        self.assertEqual(before, self.snapshot())

    def test_maximum_base_and_equal_request(self):
        self.write_metadata(code=MAX)
        self.assert_report(self.invoke(), requested=MAX, base=MAX)
        self.assert_report(
            self.invoke(f"--requested-version-code={MAX}"), requested=MAX, base=MAX
        )
        for code in (MAX - 1, MAX + 1):
            with self.subTest(code=code):
                self.assert_rejected(
                    self.invoke(f"--requested-version-code={code}"), REQUEST_ERROR
                )

    def test_source_version_mismatch_keeps_json_and_status_one(self):
        self.write_metadata(android="1.1.9")
        self.assert_report(self.invoke(), android="1.1.9", matches=False)

    def test_invalid_requests_status_two_without_echoing_value(self):
        before = self.snapshot()
        values = (
            "119", "0", "-1", "+120", "0120", "120.0", "not-an-integer", "",
            str(MAX + 1), "9" * 5000, str(self.root / "not-a-code"),
        )
        for index, value in enumerate(values):
            with self.subTest(case=index):
                self.assert_rejected(
                    self.invoke(f"--requested-version-code={value}"), REQUEST_ERROR
                )
        self.assertEqual(before, self.snapshot())

    def test_ambiguous_or_invalid_source_status_two(self):
        valid_desktop = '__version__ = "1.1.10"\n'
        valid_android = 'versionName = "1.1.10"\nversionCode = 120\n'
        cases = (
            (valid_desktop * 2, valid_android),
            (valid_desktop, valid_android + 'versionName = "1.1.10"\n'),
            (valid_desktop, valid_android + 'versionCode = 120\n'),
            (valid_desktop, 'versionName = "1.1.10"\n'),
            ('__version__ = "1.01.10"\n', valid_android),
            ('__version__ = "1.1.18446744073709551616"\n', valid_android),
            (valid_desktop, 'versionName = "1.1.10"\nversionCode = 0\n'),
            (valid_desktop, 'versionName = "1.1.10"\nversionCode = 2147483648\n'),
            (valid_desktop, 'versionName = "1.1.10"\nversionCode = 0120\n'),
        )
        for index, (desktop, android) in enumerate(cases):
            with self.subTest(case=index):
                self.desktop.write_text(desktop, encoding="utf-8")
                self.android.write_text(android, encoding="utf-8")
                before = self.snapshot()
                self.assert_rejected(self.invoke(), SOURCE_ERROR)
                self.assertEqual(before, self.snapshot())

    def test_missing_invalid_utf8_and_oversize_source(self):
        self.desktop.unlink()
        self.assert_rejected(self.invoke(), SOURCE_ERROR)
        self.desktop.write_bytes(b"\xff")
        self.assert_rejected(self.invoke(), SOURCE_ERROR)
        self.desktop.write_bytes(b"#" * 131073)
        self.assert_rejected(self.invoke(), SOURCE_ERROR)

    def test_linked_source_is_rejected(self):
        original = self.root / "synthetic-copy.txt"
        original.write_bytes(self.desktop.read_bytes())
        self.desktop.unlink()
        try:
            self.desktop.symlink_to(original)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation not supported here")
        self.assert_rejected(self.invoke(), SOURCE_ERROR)

    def test_root_symlink_loop_has_fixed_diagnostic(self):
        loop = self.root / "synthetic-loop"
        try:
            loop.symlink_to(loop.name, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation not supported here")
        p = self.invoke(repo=loop)
        self.assert_rejected(p, SOURCE_ERROR)

    def test_permission_error_does_not_echo_os_exception_or_path(self):
        # A deterministic synthetic permission failure, even on machines with
        # privileges that allow reading mode-000 files.
        secret = str(self.root / "not-readable")
        with mock.patch.object(host_metadata, "read_metadata",
                               side_effect=PermissionError(secret)):
            with mock.patch.object(sys, "argv", [str(CLI), "--repo", str(self.root)]):
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as caught:
                        host_metadata.main()
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), SOURCE_ERROR)
        self.assertNotIn(secret, stderr.getvalue())

    def test_existing_typed_rule_is_unchanged(self):
        self.assertEqual(host_metadata.strict_code(120, None), 120)
        self.assertEqual(host_metadata.strict_code(120, 120), 120)
        self.assertEqual(host_metadata.strict_code(120, MAX), MAX)
        for base, requested in ((True, None), (120.0, None), ("120", None),
                                (0, None), (MAX + 1, None), (120, True),
                                (120, 120.0), (120, "120"), (120, 119),
                                (120, MAX + 1)):
            with self.subTest(base=base, requested=requested):
                with self.assertRaises(ValueError):
                    host_metadata.strict_code(base, requested)


if __name__ == "__main__":
    unittest.main()
