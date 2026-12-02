"""Command-line entry point."""

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="vpn-analyzer",
        description="Локальный анализатор VLESS, Trojan и Hysteria2 подписок.",
    )
    parser.add_argument(
        "--version", action="version", version="vpn-subscription-analyzer 0.1.0"
    )
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("status", help="Показать состояние приложения")
    args = parser.parse_args()
    if args.command == "status":
        print("Каркас установлен. Проверяющие адаптеры ещё не активированы.")
    elif args.command is None:
        parser.print_help()


if __name__ == "__main__":
    main()
