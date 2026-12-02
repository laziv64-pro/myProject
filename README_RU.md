# VPN Subscription Analyzer

Анализатор VPN-подписок и узлов для Debian 13 с веб-интерфейсом и CLI.

> Статус: ранняя версия разработки. Перед эксплуатацией необходимо заполнить конфигурацию, установить Xray-core и sing-box, а также выполнить тесты на целевой системе. Приложение не должно автоматически публиковать найденные узлы в 3x-ui.

## Возможности и границы первой версии

- Импорт subscription URL и разбор URI только для VLESS, Trojan и Hysteria2.
- Шифрование subscription URL и credentials узлов Fernet-ключом, хранящимся вне SQLite.
- Безопасная загрузка HTTPS подписок с DNS pinning, запретом redirects и ограничением размера.
- Хранение источников, узлов, результатов проверок и истории в SQLite.
- Xray runner для VLESS/Trojan: временный конфиг, проверка `xray run -test`, локальный SOCKS5, SOCKS CONNECT, TLS и HTTP GET через туннель.
- Общий диагностический сервис читает узлы из SQLite, расшифровывает credential только в памяти, сохраняет унифицированный результат и вызывается через CLI или локальный loopback API. Hysteria2/sing-box, scheduler, Web UI и 3x-ui adapter остаются следующими этапами.
- Разделение оценки доступности/качества и оценки конфигурационных рисков.
- Подготовка preview перед любым изменением конфигурации 3x-ui.

Обычный TCP connect не считается доказательством работоспособности VPN. Для текущего Xray runner положительный результат подтверждает удалённый SOCKS CONNECT, TLS handshake HTTPS endpoint и HTTP 2xx через туннель.

## Ключ шифрования

После установки зависимостей сгенерируйте ключ:

```bash
vpn-analyzer keygen
```

Поместите значение `VPN_ANALYZER_ENCRYPTION_KEY` в защищённый файл окружения с правами `0600`. Храните резервную копию ключа отдельно от SQLite: потеря ключа означает потерю доступа к сохранённым секретам. Не добавляйте ключ в Git, issue или логи. Подробнее: `docs/SECURITY.md`.

## Безопасная загрузка

По умолчанию разрешён только HTTPS на порту 443. HTTP доступен только при явном включении. Приватные/служебные IP, DNS ответы с непубличными адресами, redirects, системные proxy и сжатые ответы блокируются. Подробнее: `docs/SECURITY.md`.

## Поддерживаемые протоколы

| Протокол | Движок |
|---|---|
| VLESS | Xray-core |
| Trojan | Xray-core |
| Hysteria2 (hy2) | sing-box |

Другие схемы URI пропускаются с записью причины. Не вставляйте реальные ключи, пароли или subscription URL в issue, логи и публичные сообщения.

## Xray runner

Реализация VLESS/Trojan runner и ограничения параметров описаны в [docs/XRAY_RUNNER.md](docs/XRAY_RUNNER.md). Runner создаёт закрытую временную конфигурацию в текущей схеме Xray-core (`method` для транспорта), проверяет её через `xray run -test`, запускает движок без root с resource limits, а локальный SOCKS5 защищён случайными паролем и логином на каждую сессию; затем выполняется HTTPS GET через туннель. Это не полноценный OS sandbox: сервис должен работать от отдельного системного пользователя и быть ограничен systemd/cgroups.

## Требования

- Debian 13 (рекомендуемая целевая ОС).
- Python 3.11+.
- Xray-core для VLESS/Trojan и sing-box для Hysteria2 — для end-to-end проверок.
- Отдельный непривилегированный системный пользователь.
- Исходящий доступ к адресам проверяемых узлов и к выбранному HTTPS probe endpoint.

## Быстрый старт (разработка)

```bash
git clone https://github.com/laziv64-pro/myProject.git
cd myProject
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env
chmod 600 .env
vpn-analyzer --help
```

## Диагностика узла из SQLite

Список узлов:

```bash
vpn-analyzer nodes
```

Полная проверка одного VLESS/Trojan узла:

```bash
vpn-analyzer check-node 17
```

Команда выводит JSON с единым результатом и завершает работу с кодом 2, если статус не `passed`. HTTPS probe endpoint и binary path настраиваются в `.env`. Локальный API предоставляет `POST /nodes/{id}/diagnostics` только loopback-клиентам с Bearer token `VPN_ANALYZER_API_TOKEN`; без токена endpoint отключён. Не публикуйте его через публичный reverse proxy.

Hysteria2 пока получает статус `partial` (`runner_not_implemented`) до добавления sing-box runner. При миграции SQLite v1 → v2 старые узлы сохраняются, но у них нет URI-параметров, не записывавшихся прежней версией; старые VLESS узлы нужно повторно импортировать из подписки для восстановления TLS/REALITY и transport-параметров.

## Проверка

```bash
pytest
```

Проверки GitHub Actions охватывают unit/integration tests с тестовыми runner-объектами. На текущем этапе не подтверждены runtime-проверка Xray на Debian 13 и живые подключения к реальным VLESS/Trojan серверам. См. `docs/XRAY_RUNNER.md`, `docs/SECURITY.md`, `docs/ARCHITECTURE.md` и `docs/3X_UI_INTEGRATION.md`.

## Лицензия

Пока не выбрана. Не считать этот репозиторий готовым к распространению как open-source продукт до добавления лицензии и проверки лицензий внешних бинарных компонентов.
