#!/usr/bin/env python3
"""MasonEye - консольная утилита для аудита HTTP-заголовков безопасности.

MasonEye делает один GET-запрос к сайту и проверяет шесть защитных заголовков:
Strict-Transport-Security (HSTS), Content-Security-Policy (CSP), X-Frame-Options,
X-Content-Type-Options, Referrer-Policy и Permissions-Policy.

Для каждого заголовка выводится статус:
    OK       (зелёный)  - заголовок есть и настроен корректно;
    WARNING  (жёлтый)   - заголовок есть, но настроен слабо или неверно;
    MISSING  (красный)  - заголовок отсутствует.

Примеры:
    python masoneye.py -u https://example.com
    python masoneye.py -f urls.txt -t 15

Коды возврата: 0 - все цели проверены, 1 - при проверке были ошибки,
2 - неверные аргументы командной строки.
"""

import argparse
import math
import os
import re
import sys
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Mapping, Optional
from urllib.parse import urlparse

import requests
from colorama import Fore, Style
from colorama import init as colorama_init

__version__ = "1.0.0"

BANNER = r"""
 __  __                            _____
|  \/  |  __ _  ___   ___   _ __  | ____| _   _   ___
| |\/| | / _` |/ __| / _ \ | '_ \ |  _|  | | | | / _ \
| |  | || (_| |\__ \| (_) || | | || |___ | |_| ||  __/
|_|  |_| \__,_||___/ \___/ |_| |_||_____| \__, | \___|
                                          |___/
""".strip("\n")

USER_AGENT = f"MasonEye/{__version__}"
DEFAULT_TIMEOUT = 10.0

HSTS_MIN_AGE = 15_552_000          # 180 дней - минимально приемлемый срок
HSTS_RECOMMENDED_AGE = 31_536_000  # 1 год - рекомендуемый срок

SAFE_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
ALL_REFERRER_POLICIES = SAFE_REFERRER_POLICIES | {
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "unsafe-url",
}

NAME_WIDTH = 27   # ширина колонки с именем заголовка
LABEL_WIDTH = 9   # ширина колонки со статусом: "[WARNING]"
RULE_WIDTH = 72   # длина разделительной линии


class Status(Enum):
    """Результат проверки одного заголовка."""

    OK = "OK"
    WARNING = "WARNING"
    MISSING = "MISSING"


STATUS_COLORS = {
    Status.OK: Fore.GREEN,
    Status.WARNING: Fore.YELLOW,
    Status.MISSING: Fore.RED,
}


class MasonEyeError(Exception):
    """Ошибка, понятная пользователю: неверный URL, таймаут, сайт недоступен."""


@dataclass(frozen=True)
class CheckResult:
    """Итог проверки одного заголовка."""

    header: str
    status: Status
    message: str
    value: Optional[str] = None


@dataclass(frozen=True)
class FetchResult:
    """Ответ сайта: итоговый URL (после редиректов), код ответа и заголовки."""

    final_url: str
    status_code: int
    headers: Mapping[str, str]


# --------------------------------------------------------------------------- #
# Работа с URL и входными данными
# --------------------------------------------------------------------------- #

def normalize_url(raw: str) -> str:
    """Проверяет URL и добавляет схему https://, если она не указана.

    Raises:
        MasonEyeError: если адрес пустой, содержит пробелы или не является
            корректным http/https URL.
    """
    url = raw.strip()
    if not url or any(ch.isspace() for ch in url):
        raise MasonEyeError(f"Неверный URL: {raw!r}")
    if "://" not in url:
        url = "https://" + url
    try:
        parsed = urlparse(url)
        _ = parsed.port  # вызывает ValueError при некорректном порте
    except ValueError:
        raise MasonEyeError(f"Неверный URL: {raw!r}") from None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise MasonEyeError(
            f"Неверный URL: {raw!r} (ожидается адрес вида https://example.com)"
        )
    return url


def load_urls(path: str) -> List[str]:
    """Читает список URL из файла: по одному в строке, '#' - комментарий.

    Пустые строки пропускаются, дубликаты удаляются с сохранением порядка.

    Raises:
        MasonEyeError: если файл не найден, не читается или не содержит URL.
    """
    try:
        with open(path, encoding="utf-8-sig") as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        raise MasonEyeError(f"Файл не найден: {path}") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise MasonEyeError(f"Не удалось прочитать файл {path}: {exc}") from exc

    urls = [line.strip() for line in lines]
    urls = [line for line in urls if line and not line.startswith("#")]
    urls = list(dict.fromkeys(urls))
    if not urls:
        raise MasonEyeError(f"В файле {path} не найдено ни одного URL")
    return urls


# --------------------------------------------------------------------------- #
# Сетевой запрос
# --------------------------------------------------------------------------- #

def fetch_headers(url: str, timeout: float) -> FetchResult:
    """Выполняет GET-запрос (с редиректами) и возвращает заголовки ответа.

    Тело ответа не скачивается: соединение закрывается сразу после заголовков.
    Таймаут применяется к установке соединения и к ожиданию данных от сервера.

    Raises:
        MasonEyeError: при таймауте, ошибке SSL/TLS, недоступности сайта,
            бесконечных редиректах или неверном URL.
    """
    try:
        with requests.get(
            url,
            headers={"User-Agent": USER_AGENT},
            timeout=timeout,
            allow_redirects=True,
            stream=True,
        ) as response:
            return FetchResult(response.url, response.status_code, response.headers)
    except requests.exceptions.SSLError as exc:
        raise MasonEyeError(
            f"Ошибка SSL/TLS при подключении к {url} (проверьте сертификат сайта)"
        ) from exc
    except requests.exceptions.Timeout as exc:
        raise MasonEyeError(f"Таймаут: {url} не ответил за {timeout:g} с") from exc
    except requests.exceptions.ConnectionError as exc:
        raise MasonEyeError(
            f"Сайт недоступен: {url} (не удалось подключиться, проверьте адрес "
            f"и интернет-соединение)"
        ) from exc
    except requests.exceptions.TooManyRedirects as exc:
        raise MasonEyeError(f"Слишком много редиректов: {url}") from exc
    except (
        requests.exceptions.InvalidURL,
        requests.exceptions.MissingSchema,
        requests.exceptions.InvalidSchema,
        ValueError,
    ) as exc:
        raise MasonEyeError(f"Неверный URL: {url}") from exc
    except requests.exceptions.RequestException as exc:
        raise MasonEyeError(f"Ошибка запроса к {url}: {exc}") from exc


# --------------------------------------------------------------------------- #
# Проверки заголовков
# --------------------------------------------------------------------------- #

def _get_header(headers: Mapping[str, str], name: str) -> Optional[str]:
    """Возвращает значение заголовка без пробелов или None, если он пуст/отсутствует."""
    value = headers.get(name)
    if value is None:
        return None
    return value.strip() or None


def _parse_csp(value: str) -> Dict[str, List[str]]:
    """Разбирает CSP на директивы: {'script-src': ["'self'", ...], ...}."""
    directives: Dict[str, List[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            # По спецификации учитывается только первое вхождение директивы.
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def _csp_script_problems(sources: List[str]) -> List[str]:
    """Ищет небезопасные источники в script-src (или default-src)."""
    problems = []
    has_nonce_or_hash = any(
        src.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
        or src == "'strict-dynamic'"
        for src in sources
    )
    # 'unsafe-inline' игнорируется браузером, если заданы nonce/hash/strict-dynamic.
    if "'unsafe-inline'" in sources and not has_nonce_or_hash:
        problems.append("'unsafe-inline'")
    if "'unsafe-eval'" in sources:
        problems.append("'unsafe-eval'")
    for risky in ("*", "http:", "data:"):
        if risky in sources:
            problems.append(risky)
    return problems


def check_hsts(headers: Mapping[str, str], is_https: bool) -> CheckResult:
    """Проверяет Strict-Transport-Security: наличие и достаточный max-age."""
    name = "Strict-Transport-Security"
    value = _get_header(headers, name)
    if value is None:
        return CheckResult(
            name, Status.MISSING, "заголовок отсутствует: возможны downgrade-атаки"
        )
    if not is_https:
        return CheckResult(
            name, Status.WARNING, "HSTS, полученный по HTTP, браузеры игнорируют", value
        )
    match = re.search(r'max-age\s*=\s*"?(\d+)"?', value, re.IGNORECASE)
    if not match:
        return CheckResult(name, Status.WARNING, "нет директивы max-age", value)
    max_age = int(match.group(1))
    if max_age == 0:
        return CheckResult(name, Status.WARNING, "max-age=0 отключает HSTS", value)
    if max_age < HSTS_MIN_AGE:
        return CheckResult(
            name,
            Status.WARNING,
            f"max-age={max_age} слишком мал, рекомендуется {HSTS_RECOMMENDED_AGE}",
            value,
        )
    message = f"срок действия {max_age // 86400} дн."
    if "includesubdomains" in value.lower():
        message += ", includeSubDomains"
    return CheckResult(name, Status.OK, message, value)


def check_csp(headers: Mapping[str, str]) -> CheckResult:
    """Проверяет Content-Security-Policy: наличие и небезопасные источники скриптов."""
    name = "Content-Security-Policy"
    value = _get_header(headers, name)
    if value is None:
        report_only = _get_header(headers, "Content-Security-Policy-Report-Only")
        if report_only:
            return CheckResult(
                name,
                Status.WARNING,
                "есть только Report-Only: политика не применяется",
                report_only,
            )
        return CheckResult(
            name, Status.MISSING, "заголовок отсутствует: нет защиты от XSS и инъекций"
        )
    directives = _parse_csp(value)
    sources = directives.get("script-src", directives.get("default-src"))
    if sources is None:
        return CheckResult(
            name, Status.WARNING, "нет script-src и default-src: скрипты не ограничены", value
        )
    problems = _csp_script_problems(sources)
    if problems:
        return CheckResult(
            name, Status.WARNING, "небезопасные источники скриптов: " + ", ".join(problems), value
        )
    return CheckResult(
        name, Status.OK, "политика задана, небезопасных источников скриптов нет", value
    )


def check_x_frame_options(headers: Mapping[str, str]) -> CheckResult:
    """Проверяет X-Frame-Options (или CSP frame-ancestors) на защиту от clickjacking."""
    name = "X-Frame-Options"
    value = _get_header(headers, name)
    if value is None:
        csp = _get_header(headers, "Content-Security-Policy")
        if csp and "frame-ancestors" in _parse_csp(csp):
            return CheckResult(name, Status.OK, "защита задана через CSP frame-ancestors")
        return CheckResult(
            name, Status.MISSING, "заголовок отсутствует: возможен clickjacking"
        )
    values = {item.strip().upper() for item in value.split(",") if item.strip()}
    if len(values) > 1:
        return CheckResult(
            name, Status.WARNING, "несколько разных значений: заголовок может быть проигнорирован", value
        )
    directive = values.pop() if values else ""
    if directive in ("DENY", "SAMEORIGIN"):
        return CheckResult(name, Status.OK, "встраивание в чужие фреймы ограничено", value)
    if directive.startswith("ALLOW-FROM"):
        return CheckResult(
            name, Status.WARNING, "ALLOW-FROM устарел, используйте CSP frame-ancestors", value
        )
    return CheckResult(name, Status.WARNING, "ожидается DENY или SAMEORIGIN", value)


def check_x_content_type_options(headers: Mapping[str, str]) -> CheckResult:
    """Проверяет X-Content-Type-Options: должно быть значение nosniff."""
    name = "X-Content-Type-Options"
    value = _get_header(headers, name)
    if value is None:
        return CheckResult(
            name, Status.MISSING, "заголовок отсутствует: возможен MIME-sniffing"
        )
    tokens = {item.strip().lower() for item in value.split(",") if item.strip()}
    if tokens == {"nosniff"}:
        return CheckResult(name, Status.OK, "MIME-sniffing отключён", value)
    return CheckResult(name, Status.WARNING, "ожидается значение nosniff", value)


def check_referrer_policy(headers: Mapping[str, str]) -> CheckResult:
    """Проверяет Referrer-Policy: политика не должна раскрывать лишнего в Referer."""
    name = "Referrer-Policy"
    value = _get_header(headers, name)
    if value is None:
        return CheckResult(
            name, Status.MISSING, "заголовок отсутствует: URL может утекать на сторонние сайты"
        )
    tokens = [item.strip().lower() for item in value.split(",") if item.strip()]
    effective = tokens[-1] if tokens else ""  # браузер берёт последнее известное значение
    if effective in SAFE_REFERRER_POLICIES:
        return CheckResult(name, Status.OK, f"используется {effective}", value)
    if effective not in ALL_REFERRER_POLICIES:
        return CheckResult(name, Status.WARNING, "неизвестное значение политики", value)
    return CheckResult(
        name, Status.WARNING, f"{effective} раскрывает слишком много данных", value
    )


def check_permissions_policy(headers: Mapping[str, str]) -> CheckResult:
    """Проверяет Permissions-Policy: ограничение камеры, микрофона, геолокации и т.д."""
    name = "Permissions-Policy"
    value = _get_header(headers, name)
    if value is None:
        legacy = _get_header(headers, "Feature-Policy")
        if legacy:
            return CheckResult(
                name,
                Status.WARNING,
                "используется устаревший Feature-Policy, перейдите на Permissions-Policy",
                legacy,
            )
        return CheckResult(
            name, Status.MISSING, "заголовок отсутствует: функции браузера не ограничены"
        )
    return CheckResult(name, Status.OK, "политика задана", value)


def audit_headers(headers: Mapping[str, str], is_https: bool) -> List[CheckResult]:
    """Запускает все проверки и возвращает результаты в порядке отображения."""
    return [
        check_hsts(headers, is_https),
        check_csp(headers),
        check_x_frame_options(headers),
        check_x_content_type_options(headers),
        check_referrer_policy(headers),
        check_permissions_policy(headers),
    ]


# --------------------------------------------------------------------------- #
# Вывод
# --------------------------------------------------------------------------- #

def shorten(value: str, limit: int = 60) -> str:
    """Схлопывает пробелы и обрезает длинное значение заголовка до limit символов."""
    value = " ".join(value.split())
    return value if len(value) <= limit else value[: limit - 3] + "..."


def print_banner() -> None:
    """Печатает ASCII-баннер MasonEye."""
    print(Fore.CYAN + Style.BRIGHT + BANNER + Style.RESET_ALL)
    print(
        f"{Style.BRIGHT}MasonEye v{__version__}{Style.RESET_ALL}"
        " - аудит HTTP-заголовков безопасности\n"
    )


def print_error(message: str) -> None:
    """Печатает сообщение об ошибке в stderr."""
    print(f"{Fore.RED}{Style.BRIGHT}[ERROR]{Style.RESET_ALL} {message}", file=sys.stderr)


def print_field(label: str, value: str) -> None:
    """Печатает строку шапки отчёта: «Метка:  значение»."""
    print(f"{Style.BRIGHT}{label:<14}{Style.RESET_ALL}{value}")


def print_result(result: CheckResult) -> None:
    """Печатает результат одной проверки (и значение заголовка, если оно есть)."""
    color = STATUS_COLORS[result.status]
    label = f"[{result.status.value}]"
    print(
        f"{color}{Style.BRIGHT}{label:<{LABEL_WIDTH}}{Style.RESET_ALL} "
        f"{result.header:<{NAME_WIDTH}} {result.message}"
    )
    if result.value:
        indent = " " * (LABEL_WIDTH + 1)
        print(f"{indent}{Style.DIM}значение: {shorten(result.value)}{Style.RESET_ALL}")


def print_summary(results: List[CheckResult]) -> None:
    """Печатает итоговую строку со счётчиками OK / WARNING / MISSING."""
    parts = []
    for status in Status:
        count = sum(1 for item in results if item.status is status)
        parts.append(f"{STATUS_COLORS[status]}{status.value}: {count}{Style.RESET_ALL}")
    print("Итог:  " + "   ".join(parts))


def print_report(url: str, fetched: FetchResult, results: List[CheckResult]) -> None:
    """Печатает полный отчёт по одному сайту."""
    print_field("Цель:", url)
    if fetched.final_url.rstrip("/") != url.rstrip("/"):
        print_field("Редирект на:", fetched.final_url)
    print_field("HTTP-статус:", str(fetched.status_code))
    print("-" * RULE_WIDTH)
    for result in results:
        print_result(result)
    print("-" * RULE_WIDTH)
    print_summary(results)


# --------------------------------------------------------------------------- #
# Точка входа
# --------------------------------------------------------------------------- #

def positive_float(text: str) -> float:
    """Тип аргумента argparse: положительное конечное число."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} - не число") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("таймаут должен быть положительным числом")
    return value


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Разбирает аргументы командной строки."""
    parser = argparse.ArgumentParser(
        description="MasonEye - аудит HTTP-заголовков безопасности сайта.",
        epilog=(
            "примеры:\n"
            "  python masoneye.py -u https://example.com\n"
            "  python masoneye.py -f urls.txt -t 15"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("-u", "--url", help="URL сайта, например https://example.com")
    source.add_argument(
        "-f", "--file", help="файл со списком URL (по одному в строке, # - комментарий)"
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=positive_float,
        default=DEFAULT_TIMEOUT,
        help=f"таймаут запроса в секундах (по умолчанию: {DEFAULT_TIMEOUT:g})",
    )
    return parser.parse_args(argv)


def scan(raw_url: str, timeout: float) -> bool:
    """Проверяет один сайт и печатает отчёт. Возвращает False при ошибке."""
    try:
        url = normalize_url(raw_url)
        fetched = fetch_headers(url, timeout)
    except MasonEyeError as exc:
        print_error(str(exc))
        return False
    is_https = fetched.final_url.lower().startswith("https://")
    print_report(url, fetched, audit_headers(fetched.headers, is_https))
    return True


def main(argv: Optional[List[str]] = None) -> int:
    """Запускает MasonEye и возвращает код завершения процесса."""
    args = parse_args(argv)
    colorama_init(autoreset=True, strip=True if os.environ.get("NO_COLOR") else None)
    print_banner()

    try:
        targets = [args.url] if args.url is not None else load_urls(args.file)
    except MasonEyeError as exc:
        print_error(str(exc))
        return 1

    failures = 0
    for index, target in enumerate(targets, start=1):
        if len(targets) > 1:
            print(f"{Style.BRIGHT}=== [{index}/{len(targets)}] ==={Style.RESET_ALL}")
        if not scan(target, args.timeout):
            failures += 1
        print()

    if len(targets) > 1:
        print(f"Проверено сайтов: {len(targets) - failures} из {len(targets)}")
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nПрервано пользователем.", file=sys.stderr)
        sys.exit(130)
