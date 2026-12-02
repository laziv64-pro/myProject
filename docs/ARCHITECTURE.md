# Архитектура

## Компоненты

1. **Ingestion** — принимает subscription URL, загружает документ с ограничением размера и времени, разбирает URI. Допустимы только `vless://`, `trojan://`, `hysteria2://` и `hy2://`.
2. **Normalization** — приводит URI к внутренней модели, удаляет секреты из диагностических сообщений, присваивает стабильный идентификатор.
3. **Scheduler** — формирует очередь повторного сканирования с интервалом 3600 секунд. Обработка идёт последовательно партиями максимум по 50 элементов; concurrency внутри партии ограничена отдельной настройкой.
4. **Diagnostic service** — загружает node record из SQLite, восстанавливает URI-параметры и расшифровывает credential только в памяти; направляет VLESS/Trojan в Xray-core. Hysteria2 возвращается как `partial` до реализации sing-box runner.
5. **Probe runner** — запускает Xray-core во временном рабочем каталоге и под непривилегированным пользователем. Проверка считается end-to-end успешной только после SOCKS CONNECT, TLS к HTTPS probe endpoint и HTTP 2xx через локальный SOCKS5.
6. **Scoring** — в следующих итерациях будет хранить раздельно доступность, задержку, пропускную способность, стабильность и конфигурационные риски. Не выводит общий «безопасный» рейтинг из одной скорости.
7. **Storage** — SQLite для источников, узлов, запусков проверок, метрик и аудита.
8. **API/UI + CLI** — CLI `nodes`/`check-node` и `POST /nodes/{id}/diagnostics`, закрытый одновременно loopback-проверкой и Bearer token; Web UI и просмотр истории будут следующим этапом. Внешняя публикация/изменение 3x-ui не выполняется автоматически.

## Предлагаемая структура

```text
src/vpn_analyzer/
  __init__.py
  cli.py
  config.py
  domain/
    models.py
    protocols.py
  ingestion/
    subscription.py
    uri_parser.py
  security/
    url_policy.py
    process_limits.py
  runners/
    xray.py
  services/
    diagnostics.py
    factory.py
  storage/
    database.py
    repository.py
  scheduler/
    service.py
  api/
    app.py
    routes.py
tests/
docs/
deploy/
```

## Статусы проверки

- `queued` — ожидает проверки.
- `partial` — полный runner для протокола ещё не реализован; нельзя показывать как работающий VPN. Сейчас так отмечается Hysteria2 до интеграции sing-box.
- `passed` — клиент запущен, протокольный handshake успешен и HTTP probe завершён через прокси.
- `failed` — проверка завершилась ошибкой.
- `blocked` — конфигурация/адрес отклонены политикой безопасности.

## Защитные границы

Конфигурации подписок считаются недоверенными данными. Запрещено исполнять произвольные команды или принимать пути к исполняемым файлам из подписки. Генерируемые конфиги должны проходить строгую схему-валидацию. Временные файлы имеют права 0600, рабочие каталоги — 0700 и удаляются после завершения. Процесс запускается без root, с отдельным UID, лимитами CPU/RAM/PIDs/времени и ограниченным сетевым доступом.

## SSRF и DNS rebinding

Проверка URL должна:
- разрешать только ожидаемые схемы (HTTPS предпочтительно; HTTP — только при явном разрешении);
- ограничивать размер ответа, redirects (по умолчанию отключены), connect/read timeout;
- проверять все A/AAAA адреса и запрещать loopback, private, link-local, multicast, unspecified и cloud metadata ranges;
- повторять проверку после каждого DNS resolution и перед соединением;
- не следовать redirect на другой host/IP без полного повторного применения политики;
- учитывать IPv4-mapped IPv6 и нестандартные числовые представления IP;
- не считать предварительную проверку DNS достаточной, если HTTP-клиент затем самостоятельно разрешает имя повторно.

Allowlist для внутренних сетей должна быть явной административной настройкой, а не параметром из subscription.

## Схема хранения (план)

- `sources`: URL в зашифрованном/защищённом виде, label, enabled, timestamps.
- `nodes`: protocol, normalized endpoint, encrypted credential, non-secret `parameters_json`, source id, fingerprint.
- `scan_runs`: start/end, state, version metadata.
- `probe_results`: runner, tunnel/TLS/HTTP flags, HTTP status, IPv4/IPv6 family, latency, error category. Старые поля DNS/TCP/throughput пока остаются зарезервированы под дальнейшие этапы.
- `audit_events`: actor, action, timestamp, redacted details.

Credential не хранится в открытом виде и не включается в API/CLI diagnostic response. URI-параметры сохраняются в `parameters_json` отдельно от Fernet ciphertext. SQLite schema v2 автоматически мигрирует schema v1; существующие node rows получают пустые параметры и требуют повторного импорта, если были сохранены до schema v2.
