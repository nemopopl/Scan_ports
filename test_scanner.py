from contextlib import ExitStack, redirect_stderr, redirect_stdout
import errno
from io import StringIO
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scanner import CLOSED, NETWORK_ERROR, NO_REPLY, OPEN, classify_error, main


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

def run_main(*args):
    stdout, stderr = StringIO(), StringIO()
    with patch.object(sys, "argv", ["scanner.py", *args]), redirect_stdout(stdout), redirect_stderr(stderr):
        code = main()
    return code, stdout.getvalue(), stderr.getvalue()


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
            ("--ports", "1234", "--max-time", "0"),
            ("--ports", "1234", "--max-time", "nan"),
            ("--ports", "1234", "--max-time", "inf"),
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

    def test_address_selection(self):
        v4 = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 0))
        v6 = (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("::1", 0, 0, 0))
        with patch("scanner.socket.getaddrinfo") as resolve, patch("scanner.check_port", return_value=OPEN) as check:
            resolve.return_value = [v6, v4]
            code, _, error = run_main("localhost", "--ports", "443")
            self.assertEqual(code, 1)
            self.assertIn("::1", error)
            self.assertIn("127.0.0.1", error)
            check.assert_not_called()
            for record in (v4, v6):
                with self.subTest(address=record[4][0]):
                    resolve.return_value = [record, record]
                    code, report, error = run_main(record[4][0], "--ports", "443")
                    self.assertEqual(code, 0, error)
                    self.assertIn("IP  " + record[4][0], report)
                    self.assertIn("Служба (по номеру порта)", report)
                    self.assertIn("HTTPS", report)
                    self.assertEqual(check.call_args.args[:3], (record[0], record[4], 443))

    def test_partial_report_at_deadline(self):
        record = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 0))
        with tempfile.TemporaryDirectory() as working_dir, ExitStack() as stack:
            path = Path(working_dir) / "Отчёт.txt"
            stack.enter_context(patch("scanner.socket.getaddrinfo", return_value=[record]))
            stack.enter_context(patch("scanner.time.monotonic", side_effect=[0, 0, 4, 5]))
            check = stack.enter_context(patch("scanner.check_port", side_effect=[OPEN, NO_REPLY]))
            code, report, error = run_main("127.0.0.1", "--ports", "8000-8002", "--max-time", "5", "--output", str(path))
            self.assertEqual(code, 1)
            self.assertIn("частично", error)
            self.assertEqual(check.call_args_list[-1].args[-1], 1)
            self.assertEqual(report, path.read_text(encoding="utf-8"))
            self.assertIn("Проверено портов  1", report)
            self.assertIn("Портов без результата  2", report)
            self.assertIn("Без ответа  0", report)

    def test_exit_status_when_all_ports_have_network_errors(self):
        records = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 0))]
        cases = (
            ((NETWORK_ERROR, NETWORK_ERROR), 1),
            ((NETWORK_ERROR, OPEN), 0),
            ((CLOSED, CLOSED), 0),
            ((NO_REPLY, NO_REPLY), 0),
        )
        for statuses, expected_exit in cases:
            with self.subTest(statuses=statuses), tempfile.TemporaryDirectory() as working_dir:
                path = Path(working_dir) / "Отчёт.txt"
                args = ["scanner.py", "127.0.0.1", "--ports", "8000-8001", "--output", str(path)]
                stdout = StringIO()
                stderr = StringIO()
                with ExitStack() as stack:
                    stack.enter_context(patch.object(sys, "argv", args))
                    stack.enter_context(patch("scanner.socket.getaddrinfo", return_value=records))
                    stack.enter_context(patch("scanner.check_port", side_effect=statuses))
                    stack.enter_context(redirect_stdout(stdout))
                    stack.enter_context(redirect_stderr(stderr))
                    self.assertEqual(main(), expected_exit)
                report = path.read_text(encoding="utf-8")
                self.assertEqual(report, stdout.getvalue())
                self.assertIn(f"Ошибки сети  {statuses.count(NETWORK_ERROR)}", report)
                if expected_exit:
                    self.assertIn("из-за ошибок сети", stderr.getvalue())
                else:
                    self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
