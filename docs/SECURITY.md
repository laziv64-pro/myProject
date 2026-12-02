# Защита секретов и загрузка подписок

## Шифрование

- Подписочные URL и credentials узлов должны шифроваться через `SecretCipher` до передачи в SQLite.
- Используется Fernet (AES-128-CBC + HMAC-SHA256 с проверкой целостности).
- Ключ генерируется командой `vpn-analyzer keygen`, задаётся в `VPN_ANALYZER_ENCRYPTION_KEY` и хранится вне БД.
- Файл окружения должен иметь права `0600`; ключ необходимо хранить в резервной копии отдельно от БД.
- Потеря ключа означает невозможность расшифровать сохранённые секреты. Ротация ключей пока не реализована.
- Нельзя логировать исходный URL, credential, ключ или ciphertext без необходимости.

Пример:

```bash
vpn-analyzer keygen
sudo install -m 0600 /dev/null /etc/vpn-analyzer/vpn-analyzer.env
sudoedit /etc/vpn-analyzer/vpn-analyzer.env
```

## Безопасная загрузка

`fetch_subscription`:
- по умолчанию принимает только HTTPS;
- допускает HTTP только при явном `FetchPolicy(allow_http=True)`;
- блокирует URL userinfo, fragment, нестандартные порты и IP назначения не из global unicast;
- разрешает DNS внутри aiohttp resolver и проверяет каждый полученный A/AAAA адрес;
- передаёт aiohttp уже проверенные IP-адреса, сохраняя исходный hostname для TLS SNI и проверки сертификата (DNS pinning);
- отключает системные HTTP(S) proxy, redirects и сжатые ответы;
- ограничивает timeout и размер тела, включая потоковую проверку фактического числа байт.

DNS ответы с private, loopback, link-local, reserved, multicast и unspecified адресами приводят к отказу целиком, даже если среди них есть публичный адрес. Это fail-closed поведение.

## Ограничения

- Встроенный загрузчик не поддерживает redirect. Ссылки сокращателей/redirect необходимо сначала заменить на конечный HTTPS URL вручную.
- Допускаются только порты 443 для HTTPS и 80 для явно разрешённого HTTP; изменение allowlist требует административного изменения кода/политики.
- Список глобальных адресов определяется библиотекой ipaddress и таблицами адресов установленной версии Python.
- Загрузчик не решает проблему компрометации доверенного публичного сервера подписки и не проверяет безопасность самих VPN-конфигураций.
- Нужны дополнительные тесты на Debian 13, проверка поведения IPv6 в реальной сети, fuzzing и security review перед production.

## Диагностический процесс

- Node credential загружается из `credential_ciphertext` через `Repository.load_node_secret()` и расшифровывается только в памяти.
- URI-параметры транспорта и security записываются в `parameters_json`; этот объект не содержит UUID/password credential, но может содержать параметры протокольного обмена и должен считаться конфигурационными данными.
- Диагностический результат содержит только `safe_endpoint`, статус, HTTP-код, latency, IP family и безопасный `error_category`. Полный URI, credentials, временная конфигурация Xray и SOCKS username/password не возвращаются и не логируются.
- API `POST /nodes/{id}/diagnostics` принимает запросы только с loopback address и валидным `Authorization: Bearer ...`. Без `VPN_ANALYZER_API_TOKEN` endpoint отключён. Используйте случайный токен и храните его в `.env` с правами `0600`. Не публиковать endpoint наружу через reverse proxy.
- Schema v1 → v2 migration добавляет параметры узлов и поля результатов. Старые записи не могут восстановить ранее не сохранявшиеся TLS/REALITY параметрические значения; старые VLESS subscriptions необходимо импортировать повторно.