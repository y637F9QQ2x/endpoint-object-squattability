"""Binary Ninja registration for the Endpoint And Named-Object Squattability Map.

One view command, **Map Squattability**, gathers the endpoint-registration and
named-object creation facts of the current binary view (see :mod:`.bn_adapter`), runs the
pure core classifier and shows the map.  :func:`register` is idempotent; the package entry
point calls it once.
"""

from __future__ import annotations

import functools
import json
import traceback
from typing import Any, Callable

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import ParseError
from .core.report import analyze, markdown_report, text_report

__all__ = [
    "COMMANDS",
    "MENU",
    "SETTINGS",
    "SETTINGS_GROUP",
    "TITLE",
    "map_squattability",
    "register",
    "start_map_squattability",
]

TITLE = "Endpoint Object Squattability"
MENU = "Endpoint Object Squattability\\"
SETTINGS_GROUP = "endpoint_object_squattability"

_IGNORED_SCOPES = ["SettingsProjectScope", "SettingsResourceScope"]
SETTINGS: tuple = (
    (
        "endpoint_object_squattability.showReport",
        {
            "title": "Show Report",
            "type": "boolean",
            "default": True,
            "description": "Show a Markdown report after a scan. With it off, the map only goes to the log.",
            "ignore": _IGNORED_SCOPES,
        },
    ),
)

_REGISTERED = False


def _ui() -> bool:
    return adapter.ui_enabled()


def _setting_bool(key: str, default: bool) -> bool:
    try:
        settings = bn.Settings()
        if not settings.contains(key):
            return default
        return bool(settings.get_bool(key))
    except Exception:
        return default


def _message(title: str, text: str, error: bool = False) -> None:
    adapter.log("error" if error else "info", text)
    if _ui():
        icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon

        def show() -> None:
            try:
                bn.show_message_box(f"{TITLE}: {title}", text, bn.MessageBoxButtonSet.OKButtonSet, icon)
            except Exception:
                adapter.log("error", f"could not show a message box:\n{traceback.format_exc()}")

        adapter.on_main_thread(show)


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            if _ui():
                _message("Scan failed", "The command failed; the details are in the log.", error=True)
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    try:
        return bv is not None and hasattr(bv, "functions")
    except Exception:
        return False


class _ScanTask(bn.BackgroundTaskThread):
    """Runs :func:`map_squattability` off the UI thread, with progress and cancellation."""

    def __init__(self, bv: Any) -> None:
        super().__init__(f"{TITLE}: mapping squattability", True)
        self.bv = bv
        self.report: Any = None

    def _progress(self, text: str) -> None:
        self.progress = f"{TITLE}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        try:
            self.report = map_squattability(self.bv, self)
        except adapter.ScanCancelled as exc:
            adapter.log("warn", f"{adapter.view_name(self.bv)}: scan {exc}")
        except Exception:
            adapter.log("error", f"map_squattability failed:\n{traceback.format_exc()}")
            if _ui():
                _message("Scan failed", "The command failed; the details are in the log.", error=True)


def start_map_squattability(bv: Any) -> None:
    """Command: map the view's squattability in a cancellable background task."""
    _ScanTask(bv).start()


def map_squattability(bv: Any, task: Any = None) -> Any:
    """Map the binary view's endpoint and named-object squattability and show the map.

    The command runs this inside a :class:`_ScanTask`; ``task`` then receives progress and
    is polled for cancellation.  Called without a task (from a script), it runs inline.
    """
    name = adapter.view_name(bv)
    if task is None:
        facts = adapter.build_facts(bv)
    else:
        facts = adapter.build_facts(bv, progress=task._progress, cancelled=task._cancelled)
    try:
        report = analyze(facts)
    except ParseError as exc:
        _message("Scan", f"Could not analyze {name}: {exc}", error=True)
        return None
    title = TITLE
    for note in report.truncated:
        adapter.log("warn", f"{name}: {note}")
    functions = adapter.site_functions(bv, (row.addr for row in report.rows))
    if not _setting_bool("endpoint_object_squattability.showReport", True):
        summary = (
            f"{name}: {len(report.rows)} squattability row(s) over "
            f"{report.registration_count} registration and {report.object_count} object site(s)"
        )
        adapter.log("info", summary)
        adapter.log("info", text_report(report, title, functions))
        return report
    adapter.show_report(bv, title, markdown_report(report, title, functions), text_report(report, title, functions))
    return report


COMMANDS: tuple = (
    (
        "view",
        MENU + "Map Squattability",
        "Map first-writer squattability across the RPC endpoint-registration and named-object "
        "creation sites of this binary",
        start_map_squattability,
        _valid_view,
    ),
)

_REGISTRARS = {"view": "register", "function": "register_for_function"}


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register the setting {key}")


def register() -> bool:
    """Register the settings and command once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"settings unavailable, using defaults: {exc}")
    for kind, name, description, action, is_valid in COMMANDS:
        getattr(bn.PluginCommand, _REGISTRARS[kind])(name, description, _safe(action), _guard(is_valid))
    return True


def _guard(predicate: Callable[..., bool]) -> Callable[..., bool]:
    @functools.wraps(predicate)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(predicate(*args))
        except Exception:
            return False

    return wrapper
