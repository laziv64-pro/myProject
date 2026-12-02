"""Command-line entry point."""
import argparse
import json

from vpn_analyzer import __version__
from vpn_analyzer.security.secrets import SecretCipher
from vpn_analyzer.services.factory import (
    create_diagnostic_service,
    database_path_from_url,
)
from vpn_analyzer.storage.database import connect, initialize_database
from vpn_analyzer.storage.repository import Repository


def _load_settings():
    from vpn_analyzer.config import Settings

    return Settings()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="vpn-analyzer",
        description="Локальный анализатор VLESS, Trojan и Hysteria2 подписок.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"vpn-subscription-analyzer {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("status", help="Показать состояние приложения")
    subparsers.add_parser("keygen", help="Сгенерировать ключ шифрования секретов")
    nodes_parser = subparsers.add_parser("nodes", help="Показать узлы из SQLite")
    nodes_parser.add_argument("--limit", type=int, default=100, choices=range(1, 1001))
    check_parser = subparsers.add_parser(
        "check-node", help="Проверить узел из SQLite через соответствующий runner"
    )
    check_parser.add_argument("node_id", type=int, help="ID узла в SQLite")
    check_parser.add_argument(
        "--probe-url", help="HTTPS URL для end-to-end проверки (по умолчанию из .env)"
    )
    args = parser.parse_args()

    if args.command == "keygen":
        print("Добавьте эту строку в защищённый .env (права 0600):")
        print(f"VPN_ANALYZER_ENCRYPTION_KEY={SecretCipher.generate_key()}")
        return
    if args.command == "status":
        print("CLI доступен. Для проверки узлов используйте: vpn-analyzer nodes")
        return

    if args.command not in {"nodes", "check-node"}:
        parser.print_help()
        return

    settings = _load_settings()
    database_path = database_path_from_url(settings.database_url)
    initialize_database(database_path)

    if args.command == "nodes":
        connection = connect(database_path)
        try:
            repository = Repository(connection)
            rows = repository.list_nodes(limit=args.limit)
            def safe_endpoint(row):
                host = f'[{row["host"]}]' if ":" in row["host"] else row["host"]
                return f'{row["protocol"]}://{host}:{row["port"]}'

            print(json.dumps(
                [
                    {
                        "id": row["id"],
                        "protocol": row["protocol"],
                        "endpoint": safe_endpoint(row),
                        "name": row["name"],
                        "fingerprint": row["fingerprint"],
                    }
                    for row in rows
                ],
                ensure_ascii=False,
                indent=2,
            ))
        finally:
            connection.close()
        return

    if args.command == "check-node":
        if args.probe_url:
            settings.http_probe_url = args.probe_url
        service = create_diagnostic_service(settings)
        result = service.diagnose_node(args.node_id)
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        if result.state != "passed":
            raise SystemExit(2)
        return

    parser.print_help()


if __name__ == "__main__":
    main()
