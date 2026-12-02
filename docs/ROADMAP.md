# План реализации

- [x] Репозиторий, русская документация, Python package и CLI scaffold.
- [x] Базовые типы и первичный разбор VLESS/Trojan/Hysteria2 URI.
- [x] Декодирование текстовой/base64 подписки с лимитом размера.
- [x] Первичные unit tests для парсера и подписки.
- [x] Fernet encryption helper для секретов и CLI keygen.
- [x] HTTPS subscription fetcher: проверка URL, DNS pinning, запрет redirects, timeout и body size limit.
- [x] Начальные unit tests для encryption и SSRF/DNS rebinding policy.
- [x] SQLite schema и repository scaffold (секреты передаются уже зашифрованными).
- [x] Шифрование credential на repository boundary и загрузка узла с расшифровкой только в памяти диагностического сервиса.
- [ ] Безопасная ротация encryption keys.
- [ ] SSRF hardening: fuzzing URL parser, тесты на Debian 13 и реальная IPv4/IPv6 проверка resolver pinning.
- [x] Xray-core runner: временный config, проверка `xray run -test`, loopback SOCKS5 с auth, SOCKS CONNECT и HTTP probe.
- [x] Общий DiagnosticService для SQLite: выбор Xray по протоколу, унифицированный результат, запись scan_runs/probe_results, CLI и loopback-only API.
- [ ] Полноценная OS sandbox policy для Xray: namespaces, seccomp, per-process cgroups и egress restrictions.
- [ ] sing-box runner для Hysteria2 с теми же гарантиями.
- [ ] Измерения DNS, IPv4/IPv6, latency, throughput и стабильности.
- [ ] Scheduler с 60-минутным циклом и batch size <= 50.
- [ ] Web UI, auth, CSRF protection и аудит.
- [ ] Установщик Debian 13, systemd deployment, backup/restore и uninstall.
- [ ] Версионный read-only 3x-ui adapter; затем только после тестирования preview/write flow.
- [ ] End-to-end испытания на Debian 13 с настоящим Xray и контролируемыми VLESS/Trojan серверами; security review.

Пункты не отмечаются выполненными только по наличию файла-заглушки. Production-ready статус возможен после прохождения тестов и проверки ограничений безопасности на целевой Debian 13.
