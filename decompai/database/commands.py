"""The db init, import, status and update subcommands."""
from pathlib import Path

from .connection import configuration, connect, setup
from .imports import import_data


def add_commands(commands):
    parser = commands.add_parser("db", help="Настроить PostgreSQL и импортировать индикаторы")
    sub = parser.add_subparsers(dest="db_command", required=True)
    init = sub.add_parser("init", help="Создать базу и сохранить локальное подключение")
    init.add_argument("--host", default="127.0.0.1")
    init.add_argument("--port", type=int, default=5432)
    init.add_argument("--user", default="postgres")
    init.add_argument("--name", default="decompai")
    imp = sub.add_parser("import", help="Потоковый импорт данных")
    imp.add_argument("--hashes", type=Path)
    imp.add_argument("--certificates", type=Path)
    imp.add_argument("--rules", type=Path)
    sub.add_parser("status", help="Количество записей и ошибки компиляции")
    from .. import feeds
    feeds.add_command(sub)


def command(args):
    if args.db_command == "init":
        import getpass
        config_file = setup(dict(host=args.host, port=args.port, user=args.user, dbname=args.name,
                   password=getpass.getpass("Пароль PostgreSQL: ")))
        return {"database": args.name, "config": str(config_file)}
    config = configuration()
    if config is None:
        raise ValueError("Сначала выполните decompai db init.")
    if args.db_command == "update":
        from .. import feeds
        return feeds.update(config, args.only, args.config, args.hours, args.force)
    if args.db_command == "import":
        if not any((args.hashes, args.certificates, args.rules)):
            raise ValueError("Укажите --hashes, --certificates или --rules.")
        return import_data(config, args.hashes, args.certificates, args.rules)
    with connect(config) as conn:
        counts = {}
        for name in ("known_hashes", "certificate_blocklist", "yara_sources", "samples", "analysis_runs", "family_observations"):
            from psycopg import sql
            counts[name] = conn.execute(sql.SQL("SELECT count(*) AS n FROM {}").format(sql.Identifier(name))).fetchone()["n"]
        counts["rule_errors"] = conn.execute("SELECT path,error FROM yara_sources WHERE error IS NOT NULL").fetchall()
        if conn.execute("SELECT to_regclass('indicator_updates') AS name").fetchone()["name"]:
            counts["updates"] = conn.execute(
                "SELECT source,updated_at::text,details FROM indicator_updates ORDER BY source").fetchall()
    return counts
