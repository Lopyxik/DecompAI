"""Sandbox integration point. Execution is currently unavailable."""


def sandbox_status(route, static_only):
    if route == "needs_sandbox":
        reason = "Выбран --static-only." if static_only else "Ожидается подключение песочницы."
    else:
        reason = "Запуск не требуется по решению статического этапа."
    return dict(status="skipped", reason=reason)
