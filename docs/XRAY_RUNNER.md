# Xray-core runner: VLESS и Trojan

## Что реализовано

- Только VLESS и Trojan направляются в Xray-core. Hysteria2 остаётся задачей отдельного sing-box runner.
- Генерация конфигурации Xray по актуальной схеме: VLESS с `address`/`port`/`id`/`encryption`, Trojan с `address`/`port`/`password`, транспорт через `streamSettings.method`. Локальный SOCKS5 inbound привязан только к `127.0.0.1` и закрыт случайными username/password credentials на каждую сессию.
- Поддержанные методы `streamSettings.method`: `raw` (URI `type=tcp`), `websocket`, `grpc` и `httpupgrade`. REALITY разрешён только с `raw` и gRPC.
- Поддержаны TLS и ограниченный набор REALITY-параметров. Для REALITY используется поле клиента `password` (старое `publicKey` переименовано в актуальной схеме). Проверка TLS-сертификата всегда включена; `allowInsecure=true` отклоняется.
- Неизвестные и неподдерживаемые URI-параметры отклоняются, а не игнорируются.
- Перед запуском вызывается `xray run -test -c <config>`.
- Для каждого узла создаётся отдельная временная директория с правами `0700`; JSON-файл с credentials создаётся с правами `0600`. При штатном завершении сессии каталог удаляется.
- Бинарник Xray должен быть задан абсолютным путём, быть исполняемым regular file, принадлежать root или пользователю analyzer и не иметь group/world-write или setuid/setgid битов.
- Xray не запускается от root. Запуск идёт без shell, с очищенным окружением, в отдельной process group.
- Child-launcher перед `execve()` включает `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE` и `RLIMIT_CORE=0`. Для Go runtime задаётся мягкий предел `GOMEMLIMIT`, а `GOMAXPROCS=1`.
- DNS-ответы адреса узла и HTTP probe проверяются: каждый ответ должен быть публичным. В конфигурацию Xray подставляется выбранный числовой IP, чтобы не выполнять повторное DNS-разрешение адреса узла внутри Xray.
- После старта проверяется локальный SOCKS5 username/password handshake. Затем `probe()` выполняет SOCKS CONNECT, проверенный TLS handshake до HTTPS probe endpoint и HTTP GET через туннель.

## Использование

```python
from vpn_analyzer.ingestion.uri_parser import parse_node_uri
from vpn_analyzer.runners.xray import XrayCoreRunner

node = parse_node_uri(
    "vless://UUID@vpn.example.net:443?type=tcp&security=reality"
    "&sni=www.example.net&pbk=BASE64URL_PUBLIC_KEY&sid=0123456789abcdef&fp=chrome"
)

runner = XrayCoreRunner(binary_path="/usr/local/bin/xray")

with runner.session(node) as session:
    result = session.probe("https://www.example.com/")
    print(result)
```

`XrayProbeResult` содержит отдельные поля:

- `tunnel_handshake_ok`: локальный SOCKS5 username/password handshake и команда CONNECT были приняты Xray. Сам по себе этот флаг не доказывает передачу HTTP-данных до внешней цели.
- `tls_handshake_ok`: TLS-соединение с HTTPS probe endpoint успешно согласовано и сертификат endpoint проверен. Это именно TLS HTTPS-цели, а не отдельный флаг TLS/REALITY транспорта узла.
- `http_ok` и `http_status`: получен HTTP-ответ 2xx через туннель.
- `latency_ms`: время от начала проверки до получения HTTP-заголовков.
- `error_code`: безопасный машинный код ошибки, без URL, ключей или паролей.

Только успешные SOCKS CONNECT, TLS к внешней HTTPS-цели и HTTP 2xx вместе дают end-to-end подтверждение прохождения данных через VLESS/Trojan туннель. Один TCP connect или один SOCKS CONNECT не считается успешной диагностикой. HTTP redirect (3xx) не считается успешным probe: runner не следует по redirect.

## Ограничения изоляции

Это **усиленный запуск отдельного процесса, но не полноценный OS sandbox**. В этой версии нет отдельного user/network namespace, seccomp-фильтра, cgroups, read-only filesystem jail и egress allowlist. Xray имеет права того системного пользователя, от которого запущен analyzer, и может обращаться к доступным этому пользователю файлам и сетевым ресурсам.

Для сервиса рекомендуется:

1. Создать отдельного системного пользователя без shell и без доступа к пользовательским данным.
2. Выделить analyzer собственные каталоги состояния и временных файлов.
3. Настроить systemd unit с `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `RestrictSUIDSGID=true`, `MemoryMax=` и ограниченным `TasksMax=`.
4. Применить сетевой egress policy на уровне ОС/гипервизора, разрешая только необходимые направления.

`GOMEMLIMIT` — мягкий лимит Go runtime, а не жёсткая граница памяти процесса. Жёсткий memory cap должен обеспечиваться cgroups/systemd на уровне сервиса. `RLIMIT_AS` намеренно не применяется: жёсткое ограничение виртуального адресного пространства способно мешать Go runtime резервировать адресное пространство и ломать запуск Xray.

## Консервативная политика параметров

Runner намеренно отклоняет:

- неизвестные query-параметры;
- `security=none` для публичных узлов;
- TLS с отключённой проверкой сертификата;
- неподдерживаемые комбинации transport/security;
- XHTTP, mKCP, VLESS Encryption, legacy TCP header obfuscation;
- REALITY без корректного 32-байтового public key и корректного short ID;
- DNS-имена, имеющие хотя бы один непубличный ответ, а также private, loopback, link-local, multicast и зарезервированные IP.

В текущем этапе HTTP probe ограничен HTTPS/443. DNS probe через сам туннель, DNS leak test, измерение скорости, IPv4/IPv6 fallback matrix, стабильность длительных сессий и отдельная оценка качества ещё не реализованы.

## Проверка

Добавлены unit tests построителя конфигураций, валидации входных URI, ограничений адресации, параметров запуска и SOCKS5 handshake с тестовым локальным сервером. Эти тесты ещё не запускались в реальном окружении Debian 13 в рамках текущей сессии.

Формат адаптирован под текущую документацию Xray-core: VLESS simplified outbound settings, актуальное поле `streamSettings.method` и REALITY client field `password`. См. [VLESS outbound](https://github.com/XTLS/Xray-docs-next/blob/main/docs/en/config/outbounds/vless.md), [transport](https://github.com/XTLS/Xray-docs-next/blob/main/docs/en/config/transport.md) и [REALITY](https://github.com/XTLS/Xray-docs-next/blob/main/docs/en/config/transports/reality.md).

Перед использованием нужно проверить:

- `xray run -test` на установленной версии Xray-core;
- TLS и REALITY совместимость используемого билда Xray;
- VLESS TLS, VLESS REALITY, Trojan TLS на контролируемых тестовых серверах;
- работу DNS pinning и IPv4/IPv6 маршрутов на реальной сети Debian 13;
- права временных файлов и systemd sandbox policy.

## Интеграция с SQLite и общий диагностический сервис

Узлы, добавленные через `Repository.add_node_secret()`, теперь сохраняют в SQLite не только зашифрованный credential, но и строковые URI-параметры (`type`, `security`, `sni`, `flow`, `pbk`, `sid`, транспортные параметры). Credential остаётся Fernet ciphertext; при диагностике он расшифровывается только в памяти.

Сервис `vpn_analyzer.services.diagnostics.DiagnosticService` принимает `node_id`, загружает узел через `Repository.load_node_secret()`, выбирает движок по протоколу, запускает проверку и сохраняет единый результат в `probe_results` и `scan_runs`.

CLI:

```bash
vpn-analyzer nodes
vpn-analyzer check-node 17
```

Узнать ID можно командой `vpn-analyzer nodes`. Выходной JSON включает state, protocol, credential-free endpoint, runner, флаги SOCKS/TLS/HTTP, HTTP status, latency, IP family и безопасную категорию ошибки. Credential, SOCKS password, полный URI и временный конфиг в результат не включаются.

Локальный API:

```http
POST /nodes/17/diagnostics
```

Endpoint требует одновременно loopback-клиента и заголовок `Authorization: Bearer <VPN_ANALYZER_API_TOKEN>`. Без настроенного `VPN_ANALYZER_API_TOKEN` API-проверка отключена. Токен должен быть случайным (не менее 32 байт энтропии) и храниться в `.env` с правами `0600`. Не публикуйте его через внешний reverse proxy или публичный ingress. Системный unit слушает только `127.0.0.1`.

Единые состояния:

- `passed`: SOCKS CONNECT, TLS HTTPS probe и HTTP 2xx успешны.
- `blocked`: конфигурация или адрес отклонены security policy.
- `failed`: движок/проверка завершились ошибкой.
- `partial`: для протокола ещё нет реализованного runner. Сейчас это относится к Hysteria2/sing-box.

## Миграция хранилища

Версия SQLite schema увеличена с 1 до 2. Миграция добавляет `nodes.parameters_json` и диагностические поля (`runner`, `latency_ms`, handshake flags, `http_ok`, `ip_family`). Существующие записи сохраняются. У старых node rows URI-параметры ранее не сохранялись, поэтому при миграции им назначается пустой объект `{}`. Для старых VLESS узлов нужно повторно импортировать подписку, чтобы восстановить TLS/REALITY/transport параметры.

Миграция не меняет и не расшифровывает существующий credential ciphertext. Перед обновлением всё равно рекомендуется сделать копию SQLite и файла ключа шифрования.