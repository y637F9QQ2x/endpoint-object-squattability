"""Assembly and rendering of the squattability map."""

from __future__ import annotations

import pytest

from endpoint_object_squattability.core import objsites, regsites, report as report_mod
from endpoint_object_squattability.core.errors import ParseError
from endpoint_object_squattability.core.model import (
    CATEGORY_EPM,
    CATEGORY_OBJECT,
    EP_DYNAMIC,
    SD_NULL,
    SURFACE_OBJECT,
    SquatRow,
    WorkBudget,
)
from endpoint_object_squattability.core.report import (
    analyze,
    map_squattability,
    markdown_report,
    text_report,
    to_rows,
    to_summary,
)
from endpoint_object_squattability.core.flags import FILE_FLAG_FIRST_PIPE_INSTANCE


_FACTS = {
    "registrations": [
        {"api": "RpcServerUseProtseq", "addr": 0x8},
        {"api": "RpcEpRegister", "addr": 0x10},
    ],
    "objects": [
        {"api": "CreateNamedPipeW", "addr": 0x20, "flags": 0, "name": "\\\\.\\pipe\\p"},
        {"api": "CreateEventW", "addr": 0x24, "kind": "event", "security": SD_NULL, "name": "Global\\E"},
    ],
}


def test_analyze_empty_is_clean():
    report = analyze({})
    assert report.clean is True and report.rows == ()
    assert report.registration_count == 0 and report.object_count == 0


def test_analyze_mixed_facts():
    report = analyze(_FACTS)
    assert not report.clean
    categories = {row.category for row in report.rows}
    assert CATEGORY_EPM in categories and CATEGORY_OBJECT in categories
    assert report.registration_count == 2 and report.object_count == 2
    assert report.dynamic_endpoint_count == 1
    # most severe first
    severities = [row.severity for row in report.rows]
    assert severities == sorted(severities, key=("high", "medium", "low").index)


def test_analyze_rejects_bad_top_level():
    with pytest.raises(ParseError):
        analyze("notadict")
    with pytest.raises(ParseError):
        analyze({"bogus": []})


def test_clean_pipe_is_clean():
    report = analyze({"objects": [{"api": "CreateNamedPipeW", "addr": 0x10, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE}]})
    assert report.clean is True


def test_to_rows_and_summary():
    report = analyze(_FACTS)
    rows = to_rows(report)
    assert rows and set(rows[0]) == {"category", "severity", "surface", "message", "addr", "api", "kind"}
    summary = to_summary(report)
    assert summary["counts"]["registrations"] == 2
    assert sum(summary["by_category"].values()) == len(report.rows)
    assert sum(summary["by_severity"].values()) == len(report.rows)
    assert summary["clean"] is False


def test_map_squattability_returns_summary():
    summary = map_squattability(_FACTS)
    assert summary["clean"] is False and "rows" in summary


def test_markdown_and_text_well_formed():
    report = analyze(_FACTS)
    md = markdown_report(report)
    assert md.startswith("# Endpoint And Named-Object Squattability Map") and md.endswith("\n")
    assert "| Severity | Surface | Address | API | Kind | Detail |" in md
    txt = text_report(report)
    assert txt.endswith("\n") and "endpoint-registration site(s)" in txt


def test_clean_rendering():
    report = analyze({})
    assert "No squattability rows were found." in markdown_report(report)
    assert "No squattability rows were found." in text_report(report)


def test_cell_escapes_pipes_and_backslashes():
    assert report_mod._cell("x|y") == "x\\|y"
    assert report_mod._cell("x\\y") == "x\\\\y"
    # backslash is escaped before the pipe, so both are escaped exactly once
    assert report_mod._cell("a|b\\c") == "a\\|b\\\\c"


def test_truncation_note_from_parse(monkeypatch):
    monkeypatch.setattr(regsites, "MAX_SITES", 1)
    monkeypatch.setattr(objsites, "MAX_SITES", 1)
    report = analyze(
        {
            "registrations": [{"api": "RpcServerUseProtseqEpW", "addr": 0x8}, {"api": "RpcServerUseProtseqEpW", "addr": 0x9}],
            "objects": [{"api": "CreateEventW", "addr": 0x10, "security": SD_NULL}, {"api": "CreateEventW", "addr": 0x11}],
        }
    )
    notes = " ".join(report.truncated)
    assert "registrations (at least 2" in notes and "objects (at least 2" in notes


def test_truncation_clean_report_renders_note(monkeypatch):
    monkeypatch.setattr(regsites, "MAX_SITES", 1)
    report = analyze(
        {"registrations": [{"api": "RpcServerUseProtseqEpW", "addr": 0x8}, {"api": "RpcServerUseProtseqEpW", "addr": 0x9}]}
    )
    assert report.clean is True
    assert "> Note:" in markdown_report(report)
    assert "Note:" in text_report(report)


def test_budget_exhaustion_note():
    report = analyze(_FACTS, budget=WorkBudget(1))
    assert any("work budget reached" in note for note in report.truncated)


def test_row_cap_keeps_most_severe(monkeypatch):
    monkeypatch.setattr(report_mod, "MAX_ROWS", 2)
    report = analyze(
        {
            "registrations": [{"api": "RpcEpRegister", "addr": 0x10, "endpoint_posture": EP_DYNAMIC}],
            "objects": [
                {"api": "CreateNamedPipeW", "addr": 0x20, "flags": 0},
                {"api": "CreateEventW", "addr": 0x24, "kind": "event", "security": SD_NULL, "name": "Global\\E"},
            ],
        }
    )
    assert len(report.rows) == 2
    assert all(row.severity == "high" for row in report.rows)
    assert any("at least 3" in note for note in report.truncated)


def test_collector_displaces_weaker_rows():
    monkeypatch_rows = [
        SquatRow(category=CATEGORY_OBJECT, severity="low", surface=SURFACE_OBJECT, message="low1", addr=0x1),
        SquatRow(category=CATEGORY_OBJECT, severity="low", surface=SURFACE_OBJECT, message="low2", addr=0x2),
        SquatRow(category=CATEGORY_OBJECT, severity="high", surface=SURFACE_OBJECT, message="high", addr=0x3),
    ]
    import endpoint_object_squattability.core.report as rp

    original = rp.MAX_ROWS
    rp.MAX_ROWS = 2
    try:
        collector = rp._Collector()
        for row in monkeypatch_rows:
            collector.add(row)
        final = collector.finalize()
    finally:
        rp.MAX_ROWS = original
    assert collector.dropped == 1
    assert any(row.severity == "high" for row in final) and len(final) == 2
