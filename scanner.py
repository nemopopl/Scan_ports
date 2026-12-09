"""Мини-сканер TCP-портов с текстовым отчётом."""

import argparse
from collections import Counter
from contextlib import ExitStack
from datetime import datetime
import errno
import math
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import time


OPEN = "открыт"
CLOSED = "закрыт"
NO_REPLY = "нет ответа"
NETWORK_ERROR = "ошибка сети"
COMMON_SERVICES = {22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 3389: "RDP"}


def parse_ports(value):
    match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", value)
    if not match:
        raise argparse.ArgumentTypeError("укажите один порт или диапазон, например 8000-8002")
    first = int(match[1])
    last = int(match[2] or first)
    if not 1 <= first <= last <= 65535:
        raise argparse.ArgumentTypeError("границы должны возрастать и лежать в пределах 1–65535")
    return range(first, last + 1)


def parse_args():
    parser = argparse.ArgumentParser(description="Проверка TCP-портов своего или согласованного узла.")
    parser.add_argument("target", metavar="ЦЕЛЬ", nargs="?", help="IP-адрес или имя одного узла")
    parser.add_argument("--ports", metavar="ПОРТЫ", type=parse_ports, help="один порт или диапазон включительно")
    parser.add_argument("--timeout", metavar="СЕК", type=float, default=4.0, help="ожидание ответа на порт, по умолчанию 4 секунды")
    parser.add_argument("--max-time", metavar="СЕК", type=float, default=60.0, help="общее время на TCP-подключения, по умолчанию 60 секунд")
    parser.add_argument("--output", metavar="ФАЙЛ", type=Path, help="сохранить копию отчёта в UTF-8")
    parser.add_argument("--demo", action="store_true", help="проверить два контрольных порта на этом компьютере")
    args = parser.parse_args()
    if args.demo and (args.target is not None or args.ports is not None):
        parser.error("режим --demo сам выбирает цель и порты")
    if not args.demo and (not args.target or args.ports is None):
        parser.error("укажите цель и --ports либо запустите --demo")
    if not 0 < args.timeout <= 300:
        parser.error("--timeout должен быть больше нуля и не превышать 300 секунд")
    if not math.isfinite(args.max_time) or args.max_time <= 0:
        parser.error("--max-time должен быть конечным положительным числом")
    return args


def classify_error(exc):
    code = getattr(exc, "winerror", None) or exc.errno
    if isinstance(exc, ConnectionRefusedError) or code in (errno.ECONNREFUSED, 10061):
        return CLOSED
    if isinstance(exc, socket.timeout) or code in (errno.ETIMEDOUT, 10060):
        return NO_REPLY
    return NETWORK_ERROR


def check_port(family, address, port, timeout):
    try:
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            # У IPv6 после номера порта могут идти метка потока и индекс интерфейса.
            client.connect((address[0], port, *address[2:]))
    except OSError as exc:
        return classify_error(exc)
    return OPEN


def service_name(port):
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "—"


def demo_ports(stack):
    expected = {}
    for status in (OPEN, CLOSED):
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        sock.bind(("127.0.0.1", 0))
        # Второй порт зарезервирован, но соединения на нём никто не принимает.
        if status == OPEN:
            sock.listen(1)
        expected[sock.getsockname()[1]] = status
    return expected


def build_report(target, ip, results, timeout, expected, started, remaining_ports=0):
    counts = Counter(results.values())
    lines = [
        "Мини-сканер открытых портов | Отчёт",
        datetime.now().astimezone().strftime("%d.%m.%Y %H:%M:%S %z"),
        f"Цель  {target}    IP  {ip}    Тайм-аут на порт  {timeout:g} с",
        "",
        f"{'Порт':<7} {'Протокол':<10} {'Статус':<13} Служба (по номеру порта)",
        "-" * 48,
    ]
    for port, status in results.items():
        service = service_name(port) if status == OPEN else "—"
        lines.append(f"{port:<7} {'TCP':<10} {status:<13} {service}")
    lines.extend([
        "",
        f"Проверено портов  {len(results)}",
        f"Открыты  {counts[OPEN]}    Закрыты  {counts[CLOSED]}    Без ответа  {counts[NO_REPLY]}    Ошибки сети  {counts[NETWORK_ERROR]}",
        "Служба указана по обычному назначению номера порта. Прочерк означает отсутствие данных.",
    ])
    if counts[NO_REPLY]:
        lines.append("Ответ за отведённое время не получен. Возможны фильтрация или задержка сети.")
    if counts[NETWORK_ERROR]:
        lines.append("Ошибка сети означает, что определить состояние порта не удалось.")
    if remaining_ports:
        lines.append(f"Истёк общий лимит времени. Портов без результата  {remaining_ports}")
    if expected:
        matches = sum(results.get(port) == status for port, status in expected.items())
        controls = ", ".join(f"{port} — {status}" for port, status in expected.items())
        lines.extend([
            "",
            f"Контрольные состояния на локальном стенде  {controls}",
            f"Совпадения с ожидаемым результатом  {matches} из {len(expected)} ({matches / len(expected):.0%})",
        ])
    lines.append(f"Время до подготовки отчёта  {time.perf_counter() - started:.3f} с")
    return "\n".join(lines) + "\n"


def save_report(path, report):
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as out:
            temporary_path = Path(out.name)
            out.write(report)
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main():
    started = time.perf_counter()
    args = parse_args()
    target = "127.0.0.1" if args.demo else args.target
    try:
        with ExitStack() as stack:
            expected = demo_ports(stack) if args.demo else {}
            ports = sorted(expected) if args.demo else args.ports
            try:
                records = socket.getaddrinfo(target, 0, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
            except (socket.gaierror, UnicodeError) as exc:
                print(f"Не удалось определить IP-адрес для {target!r}. {exc}", file=sys.stderr)
                return 1
            numeric = socket.NI_NUMERICHOST | socket.NI_NUMERICSERV
            addresses = dict.fromkeys(
                socket.getnameinfo(record[4], numeric)[0] for record in records
            )
            if not addresses:
                print("У цели нет доступных TCP-адресов.", file=sys.stderr)
                return 1
            if len(addresses) > 1:
                print(f"У {target!r} несколько IP. Укажите один из адресов явно: {', '.join(addresses)}", file=sys.stderr)
                return 1
            family, _, _, _, address = records[0]
            deadline = time.monotonic() + args.max_time
            results = {}
            for port in ports:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                status = check_port(family, address, port, min(args.timeout, remaining))
                # Для этого порта не хватило времени на полный тайм-аут.
                if status == NO_REPLY and remaining < args.timeout and time.monotonic() >= deadline:
                    break
                results[port] = status
        remaining_ports = len(ports) - len(results)
        report = build_report(target, next(iter(addresses)), results, args.timeout, expected, started, remaining_ports)
        print(report, end="")
        if args.output is not None:
            try:
                save_report(args.output, report)
            except OSError as exc:
                print(f"Не удалось сохранить отчёт в {args.output}. {exc}", file=sys.stderr)
                return 1
    except OSError as exc:
        print(f"Ошибка при выполнении проверки. {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Проверка прервана.", file=sys.stderr)
        return 130
    if remaining_ports:
        print("Проверка завершена частично по лимиту времени.", file=sys.stderr)
        return 1
    if all(status == NETWORK_ERROR for status in results.values()):
        print("Не удалось определить состояние портов из-за ошибок сети.", file=sys.stderr)
        return 1
    if expected and results != expected:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
