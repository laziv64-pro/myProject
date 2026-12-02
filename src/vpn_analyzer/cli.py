"""Command-line entry point."""
import argparse

from vpn_analyzer import __version__
from vpn_analyzer.security.secrets import SecretCipher


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="vpn-analyzer",
        description="Локальный анализатор VLESS, Trojan и Hysteria2 подписок.",
    )
    parser.add_argument("--version", action="version", version=f"vpn-subscription-analyzer {__version__}")
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("status", help="Показать состояние приложения")
    subparsers.add_parser("keygen", help="Сгенерировать ключ шифрования секретов")
    args = parser.parse_args()
    if args.command == "keygen":
        print("Добавьте эту строку в защищённый .env (права 0600):")
        print(f"VPN_ANALYZER_ENCRYPTION_KEY={SecretCipher.generate_key()}")
    elif args.command == "status":
        print("Каркас установлен. Проверяющие адаптеры ещё не активированы.")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
