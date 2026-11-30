# MasonEye

[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**MasonEye** — консольная утилита для аудита HTTP-заголовков безопасности. «Глаз», который следит за защитой вашего сайта: делает один запрос и показывает, какие защитные заголовки настроены правильно, какие слабые, а каких не хватает.

## Возможности

- Проверка шести заголовков безопасности:
  - `Strict-Transport-Security` (HSTS) — наличие и достаточный `max-age`;
  - `Content-Security-Policy` (CSP) — наличие, поиск `'unsafe-inline'`, `'unsafe-eval'`, `*`;
  - `X-Frame-Options` — защита от clickjacking (учитывается и CSP `frame-ancestors`);
  - `X-Content-Type-Options` — значение `nosniff`;
  - `Referrer-Policy` — безопасная политика передачи `Referer`;
  - `Permissions-Policy` — ограничение функций браузера.
- Цветные статусы: **OK** (зелёный), **WARNING** (жёлтый), **MISSING** (красный).
- Проверка одного сайта (`-u`) или списка сайтов из файла (`-f`).
- Понятные сообщения об ошибках: таймаут, неверный URL, недоступный сайт, ошибка SSL.
- Работает на Windows, Linux и macOS.

## Установка

Требуется Python 3.9 или новее.

```bash
git clone https://github.com/<ВАШ_ЛОГИН>/MasonEye.git
cd MasonEye
python -m venv venv
```

Активируйте виртуальное окружение:

```bash
# Linux / macOS
source venv/bin/activate

# Windows (PowerShell)
venv\Scripts\Activate.ps1

# Windows (cmd)
venv\Scripts\activate.bat
```

Установите зависимости:

```bash
pip install -r requirements.txt
```

## Использование

```text
python masoneye.py (-u URL | -f FILE) [-t TIMEOUT]
```

| Аргумент | Описание |
|----------|----------|
| `-u`, `--url` | URL сайта. Если схема не указана, используется `https://` |
| `-f`, `--file` | Файл со списком URL: по одному в строке, строки с `#` игнорируются |
| `-t`, `--timeout` | Таймаут запроса в секундах (по умолчанию `10`) |

Аргументы `-u` и `-f` взаимоисключающие: укажите один из них.

### Примеры запуска

Проверить один сайт:

```bash
python masoneye.py -u https://example.com
```

Адрес можно писать без схемы:

```bash
python masoneye.py -u example.com
```

Проверить список сайтов с таймаутом 15 секунд:

```bash
python masoneye.py -f urls.txt -t 15
```

Пример файла `urls.txt`:

```text
# Мои сайты
https://example.com
https://example.org
```

### Коды возврата

| Код | Значение |
|-----|----------|
| `0` | все сайты проверены |
| `1` | при проверке были ошибки (недоступен сайт, неверный URL и т. д.) |
| `2` | неверные аргументы командной строки |

Чтобы отключить цвета, задайте переменную окружения `NO_COLOR=1`.

## Пример вывода

Результат для условного сайта (значения зависят от настроек конкретного сервера):

```text
 __  __                            _____
|  \/  |  __ _  ___   ___   _ __  | ____| _   _   ___
| |\/| | / _` |/ __| / _ \ | '_ \ |  _|  | | | | / _ \
| |  | || (_| |\__ \| (_) || | | || |___ | |_| ||  __/
|_|  |_| \__,_||___/ \___/ |_| |_||_____| \__, | \___|
                                          |___/
MasonEye v1.0.0 - аудит HTTP-заголовков безопасности

Цель:         https://my-site.example
Редирект на:  https://www.my-site.example/
HTTP-статус:  200
------------------------------------------------------------------------
[OK]      Strict-Transport-Security   срок действия 365 дн., includeSubDomains
          значение: max-age=31536000; includeSubDomains; preload
[WARNING] Content-Security-Policy     небезопасные источники скриптов: 'unsafe-inline'
          значение: default-src 'self'; script-src 'self' 'unsafe-inline' htt...
[OK]      X-Frame-Options             встраивание в чужие фреймы ограничено
          значение: SAMEORIGIN
[OK]      X-Content-Type-Options      MIME-sniffing отключён
          значение: nosniff
[MISSING] Referrer-Policy             заголовок отсутствует: URL может утекать на сторонние сайты
[MISSING] Permissions-Policy          заголовок отсутствует: функции браузера не ограничены
------------------------------------------------------------------------
Итог:  OK: 3   WARNING: 1   MISSING: 2
```

В терминале статусы подсвечиваются: `OK` — зелёным, `WARNING` — жёлтым, `MISSING` — красным.

## Как это работает

MasonEye отправляет один `GET`-запрос (с переходом по редиректам), читает только заголовки ответа и закрывает соединение, не скачивая тело страницы. Оценка основана на общепринятых рекомендациях (OWASP Secure Headers Project, MDN) и носит справочный характер: она не заменяет полноценный аудит безопасности.

## Ответственное использование

Проверяйте только свои сайты или сайты, на проверку которых у вас есть разрешение. Утилита выполняет обычный HTTP-запрос и не проводит атак, но ответственность за её использование лежит на вас.

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
