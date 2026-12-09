import errno
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import unittest

from scanner import classify_error


SCANNER = Path(__file__).with_name("scanner.py").resolve()


def run_scanner(*args):
    with tempfile.TemporaryDirectory() as working_dir:
        return subprocess.run(
            [sys.executable, "-B", str(SCANNER), *map(str, args)],
            cwd=working_dir,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            capture_output=True,
            encoding="utf-8",
            timeout=30,
        )


class ScannerTests(unittest.TestCase):
    def test_open_loopback_port_in_terminal(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            port = listener.getsockname()[1]
            row = rf"^\s*\|?\s*{port}\b[^\n]*\bTCP\b[^\n]*\bоткрыт\b"
            for selection in (str(port), f"{port}-{port}"):
                with self.subTest(selection=selection):
                    result = run_scanner("127.0.0.1", "--ports", selection)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertRegex(
                        result.stdout, re.compile(row, re.IGNORECASE | re.MULTILINE)
                    )

    def test_closed_loopback_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
            result = run_scanner("127.0.0.1", "--ports", port, "--timeout", "5")

        self.assertEqual(result.returncode, 0, result.stderr)
        row = rf"^\s*\|?\s*{port}\b[^\n]*\bTCP\b[^\n]*\bзакрыт\b"
        self.assertRegex(result.stdout, re.compile(row, re.IGNORECASE | re.MULTILINE))

    def test_demo_writes_report(self):
        with tempfile.TemporaryDirectory() as working_dir:
            report_path = Path(working_dir) / "Отчёт по портам.txt"
            result = run_scanner("--demo", "--output", report_path)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = report_path.read_text(encoding="utf-8").lower()

        for field in ("порт", "протокол", "статус", "служба"):
            self.assertIn(field, report)
        for status in ("открыт", "закрыт"):
            self.assertRegex(report, rf"(?m)^\s*\|?\s*\d+\b[^\n]*\b{status}\b")

    def test_invalid_ranges_and_timeout(self):
        cases = [
            ("--ports", "0"),
            ("--ports", "65536"),
            ("--ports", "13-12"),
            ("--ports", "abc"),
            ("--ports", "1234", "--timeout", "0"),
        ]
        for args in cases:
            with self.subTest(args=args):
                result = run_scanner("127.0.0.1", *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr.strip())
                self.assertNotIn("Traceback", result.stderr)

    def test_connection_errors(self):
        cases = [
            (ConnectionRefusedError(errno.ECONNREFUSED, "refused"), "закрыт"),
            (socket.timeout("timed out"), "нет ответа"),
            (OSError(errno.ENETUNREACH, "unreachable"), "ошибка сети"),
        ]
        for error, expected in cases:
            with self.subTest(error=error):
                self.assertEqual(classify_error(error), expected)


if __name__ == "__main__":
    unittest.main()
