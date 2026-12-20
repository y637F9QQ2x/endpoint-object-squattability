"""The plugin command: registration, the scan flow and the report."""

from __future__ import annotations

import binaryninja as bn
import pytest

from endpoint_object_squattability import bn_adapter as adapter
from endpoint_object_squattability import plugin


@pytest.fixture(autouse=True)
def _reset_registration():
    """The plugin module is imported once, but the fake API is reset per test; re-register each time."""
    plugin._REGISTERED = False
    yield
    plugin._REGISTERED = False


def _const(value, addr=0):
    return bn.HighLevelILConst(constant=value, address=addr)


def _call(view, name, site_addr, target_addr, params=None):
    view.define_symbol(target_addr, name)
    dest = bn.HighLevelILConstPtr(constant=target_addr, address=site_addr)
    return bn.HighLevelILCall(dest, list(params or []), address=site_addr)


def _view_with_issues():
    view = bn.BinaryView()
    pipe_params = [_const(0x400) for _ in range(8)]  # dwOpenMode without FILE_FLAG_FIRST_PIPE_INSTANCE
    pipe_params[0] = bn.HighLevelILConstPtr(constant=0x5000)  # a (named) pipe name pointer
    root = bn.HighLevelILBlock(
        [
            _call(view, "RpcServerUseProtseq", 0x10, 0x900),
            _call(view, "RpcEpRegister", 0x14, 0x901),
            _call(view, "CreateNamedPipeW", 0x20, 0x902, pipe_params),
        ]
    )
    func = view.add_function(0x1000, "ServerMain", bn.HighLevelILFunction(root=root))
    return view, func


def test_valid_view_guard():
    view = bn.BinaryView()
    assert plugin._valid_view(view) is True
    assert plugin._valid_view(None) is False
    assert plugin._valid_view(object()) is False


def test_scan_logs_report_without_ui():
    plugin.register()
    view, _ = _view_with_issues()
    report = plugin.map_squattability(view)
    assert report is not None and not report.clean
    categories = {row.category for row in report.rows}
    assert "pipe-without-FIRST_PIPE_INSTANCE" in categories
    assert "EPM-dynamic-first-writer" in categories
    assert bn.logs("info")  # the plaintext report went to the log
    assert view.reports == []  # no UI, no markdown report shown


def test_scan_shows_markdown_report_with_ui():
    plugin.register()
    bn.UI_ENABLED = True
    view, _ = _view_with_issues()
    plugin.map_squattability(view)
    assert view.reports and "Squattability" in view.reports[0][0]
    assert "Pipe without FIRST_PIPE_INSTANCE" in view.reports[0][1]


def test_scan_logs_summary_when_report_off():
    plugin.register()
    bn.Settings.values["endpoint_object_squattability.showReport"] = False
    view, _ = _view_with_issues()
    report = plugin.map_squattability(view)
    assert report is not None
    assert view.reports == []
    assert any("squattability row(s)" in text for text in bn.logs("info"))


def test_scan_handles_parse_error(monkeypatch):
    plugin.register()
    monkeypatch.setattr(adapter, "build_facts", lambda bv: {"registrations": "broken"})
    view, _ = _view_with_issues()
    assert plugin.map_squattability(view) is None
    assert bn.logs("error")


def test_safe_wrapper_reports_and_never_raises(monkeypatch):
    plugin.register()
    command = bn.PluginCommand.find("Endpoint Object Squattability\\Map Squattability")
    assert command is not None

    def _boom(bv):
        raise RuntimeError("core unavailable")

    monkeypatch.setattr(adapter, "build_facts", _boom)
    view, _ = _view_with_issues()
    assert command.action(view) is None  # the exception is reported, not raised
    assert bn.logs("error")


def test_unclassified_calls_are_clean():
    plugin.register()
    view = bn.BinaryView()
    root = bn.HighLevelILBlock([_call(view, "printf", 0x10, 0x900), _call(view, "memcpy", 0x20, 0x901)])
    view.add_function(0x1000, "plain", bn.HighLevelILFunction(root=root))
    report = plugin.map_squattability(view)
    assert report.clean is True
