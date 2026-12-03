"""Exceptions shared by the indicator update service and its storage backend."""


class UpdateError(ValueError):
    """An actionable error without credentials or server response bodies."""
