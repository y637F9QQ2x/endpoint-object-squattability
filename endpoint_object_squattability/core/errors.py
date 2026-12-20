"""Exceptions the core raises on purpose."""

from __future__ import annotations

from typing import Optional

__all__ = ("EndpointObjectSquattabilityError", "LimitError", "ParseError")


class EndpointObjectSquattabilityError(Exception):
    """Base class of every error this plugin raises on purpose."""


class ParseError(EndpointObjectSquattabilityError, ValueError):
    """Malformed squattability facts.

    This is the only exception the parsers (:func:`~.regsites.parse_registrations`,
    :func:`~.objsites.parse_objects` and :func:`~.report.analyze`) raise for bad
    input; malformed data never surfaces as ``KeyError``, ``IndexError`` or a bare
    ``TypeError``/``ValueError``.  ``where`` names the part of the input the problem
    was found in, when known.
    """

    def __init__(self, message: str, where: Optional[str] = None) -> None:
        super().__init__(message if where is None else f"{where}: {message}")
        self.reason = message
        self.where = where


class LimitError(ParseError):
    """A hard cap on a count was exceeded in a way that cannot be recovered from."""
