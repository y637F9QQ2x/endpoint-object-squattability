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


def test_counts_print_at_least_when_sites_were_capped(monkeypatch):
    """A capped surface prints its counts as 'at least N' in every rendering (A-A4)."""
    monkeypatch.setattr(regsites, "MAX_SITES", 1)
    monkeypatch.setattr(objsites, "MAX_SITES", 1)
    report = analyze(
        {
            "registrations": [{"api": "RpcServerUseProtseqW", "addr": 0x8}, {"api": "RpcEpRegister", "addr": 0x9}],
            "objects": [
                {"api": "CreateNamedPipeW", "addr": 0x10, "flags": 0},
                {"api": "CreateNamedPipeW", "addr": 0x11, "flags": 0},
            ],
        }
    )
    assert report.registrations_lower_bound and report.objects_lower_bound and report.endpoints_lower_bound
    text = text_report(report)
    assert "at least 1 endpoint-registration site(s) (at least 0 fixed, at least 1 dynamic" in text
    assert "at least 1 named-object creation site(s)" in text
    markdown = markdown_report(report)
    assert "## Pipe without FIRST_PIPE_INSTANCE (at least 1)" in markdown
    summary = to_summary(report)
    assert summary["complete"] is False
    assert summary["lower_bound"] == {"registrations": True, "objects": True, "endpoints": True, "rows": True}


def test_counts_are_exact_when_nothing_was_truncated():
    report = analyze(_FACTS)
    assert report.complete is True
    assert "at least" not in text_report(report) and "at least" not in markdown_report(report)
    summary = to_summary(report)
    assert summary["complete"] is True and not any(summary["lower_bound"].values())


def test_budget_stop_marks_endpoint_counts_and_reports_the_classified_count():
    """A budget that stops the witness count makes the protseq counts lower bounds (A-A4)."""
    report = analyze(_FACTS, budget=WorkBudget(1))
    assert report.endpoints_lower_bound is True
    assert report.registrations_lower_bound is False  # every site was parsed
    (note,) = [n for n in report.truncated if "work budget reached" in n]
    assert "after classifying 0 of 4 site(s) (0 of 2 registration, 0 of 2 object)" in note
    assert "at least 0 fixed, at least 1 dynamic" in text_report(report)


def test_budget_note_counts_the_sites_classified_before_it_ran_out():
    # 2 registrations: 2 witness units + 2 classification units; then 1 of 2 objects.
    report = analyze(_FACTS, budget=WorkBudget(5))
    (note,) = [n for n in report.truncated if "work budget reached" in n]
    assert "after classifying 3 of 4 site(s) (2 of 2 registration, 1 of 2 object)" in note
    assert report.endpoints_lower_bound is False
    # an exact budget is not exhausted (A-A7)
    assert analyze(_FACTS, budget=WorkBudget(6)).complete is True


def test_clean_but_truncated_report_is_not_complete(monkeypatch):
    """No rows in a truncated map is not an all-clear (A-A6)."""
    monkeypatch.setattr(regsites, "MAX_SITES", 1)
    report = analyze(
        {"registrations": [{"api": "RpcServerUseProtseqEpW", "addr": 0x8}, {"api": "RpcEpRegister", "addr": 0x9}]}
    )
    assert report.rows == () and report.complete is False
    assert to_summary(report)["complete"] is False
    for rendered in (text_report(report), markdown_report(report)):
        assert "No squattability rows were found in the analyzed portion." in rendered
    budget_report = analyze(_FACTS, budget=WorkBudget(0))
    assert budget_report.rows == () and budget_report.complete is False
    assert "in the analyzed portion" in text_report(budget_report)


def test_gatherer_truncation_notes_make_every_count_a_lower_bound():
    """The fact gatherer's own notes (B-B3) reach the report and mark the counts."""
    raw = dict(_FACTS)
    raw["truncated"] = ["node budget reached; 3 of 9 function(s) were not fully scanned"]
    report = analyze(raw)
    assert report.truncated[0].startswith("node budget reached")
    assert report.registrations_lower_bound and report.objects_lower_bound and report.endpoints_lower_bound
    assert "at least 2 endpoint-registration site(s)" in text_report(report)
    assert analyze({"truncated": []}).complete is True


@pytest.mark.parametrize(
    "notes",
    ["one note", [5], [""], ["a\nb"], ["x" * 5000], ["n"] * (report_mod.MAX_GATHERER_NOTES + 1)],
)
def test_malformed_gatherer_notes_raise_parse_error(notes):
    with pytest.raises(ParseError):
        analyze({"truncated": notes})


def test_capped_analysis_wall_clock_is_opt_in():
    """Times analyze() over capped synthetic input; the clock is compared only when opted in."""
    import os
    import time

    facts = {
        "registrations": [{"api": "RpcEpRegister", "addr": a} for a in range(4096)],
        "objects": [{"api": "CreateNamedPipeW", "addr": a, "flags": 0} for a in range(4096)],
    }
    started = time.perf_counter()
    report = analyze(facts)
    elapsed = time.perf_counter() - started
    assert len(report.rows) == 8192  # the functional bound always runs
    if os.environ.get("ENDPOINT_OBJECT_SQUATTABILITY_PERF"):
        assert elapsed < 10.0, elapsed


# --------------------------------------------------------------------------- containing function names


def test_function_names_are_shown_in_both_renderings():
    report = analyze(_FACTS)
    names = {0x20: "ServerMain", 0x24: "Init|Events"}
    text = text_report(report, functions=names)
    assert "(object 0x20 in ServerMain)" in text and "(object 0x24 in Init|Events)" in text
    markdown = markdown_report(report, functions=names)
    assert "| 0x20 in ServerMain |" in markdown
    assert "| 0x24 in Init\\|Events |" in markdown  # a pipe in a name cannot split the row
    assert "0x10 in" not in text  # an address without a name stays bare


def test_function_names_do_not_change_the_default_rendering_or_the_summary():
    report = analyze(_FACTS)
    assert text_report(report) == text_report(report, functions={})
    assert markdown_report(report) == markdown_report(report, functions=None)
    before = to_summary(report)
    text_report(report, functions={0x20: "ServerMain"})
    assert to_summary(report) == before and "ServerMain" not in str(before)


def test_bad_or_long_function_names_are_guarded():
    report = analyze(_FACTS)
    text = text_report(report, functions={0x20: "a\nb", 0x24: "x" * 1000})
    assert "0x20 in" not in text
    assert "0x24 in " + "x" * 253 + "..." in text
    assert "x" * 254 not in text
    assert report_mod._site(None, {0: "f"}) == "-"
    assert report_mod._site(0x10, {0x10: 5}) == "0x10"


# --------------------------------------------------------------------------- display sanitizing


def test_function_names_have_non_printable_characters_escaped():
    report = analyze(_FACTS)
    names = {0x20: "a\x1b[31mred\u2028b\u200e\U000e0001c", 0x24: "plain"}
    text = text_report(report, functions=names)
    markdown = markdown_report(report, functions=names)
    for rendered in (text, markdown):
        assert "\x1b" not in rendered and "\u2028" not in rendered and "\u200e" not in rendered
        assert "\U000e0001" not in rendered
    assert "0x20 in a\\x1b[31mred\\u2028b\\u200e\\U000e0001c" in text
    assert report_mod._escape_unprintable("ok name") == "ok name"


def test_escaped_function_names_are_still_capped():
    shown = report_mod._site(0x10, {0x10: "\x1b" * 200})
    # 63 whole four-character escapes fit in MAX_LABEL - 3; the cap never splits one.
    assert shown == "0x10 in " + "\\x1b" * 63 + "..."
    assert len(shown) <= len("0x10 in ") + report_mod.MAX_LABEL


def test_cap_never_cuts_an_escape_in_half():
    cap = report_mod.MAX_LABEL
    name = "a" * (cap - 4) + "\x1b" + "b" * 10
    shown = report_mod._site(0x10, {0x10: name})
    assert shown == "0x10 in " + "a" * (cap - 4) + "..."
    assert "\\x1..." not in shown and "\\x..." not in shown
    # Every possible cut point keeps escapes whole.
    for pad in range(cap - 8, cap + 2):
        label = report_mod._site(0x10, {0x10: "a" * pad + "\U000e0001" * 3})[len("0x10 in ") :]
        assert len(label) <= cap
        body = label[:-3] if label.endswith("...") else label
        assert body.count("\\U") * 10 == len(body) - body.count("a")


def test_literal_backslash_is_not_mistaken_for_an_escape():
    real = report_mod._site(0x10, {0x10: "a\\x1bb"})
    escaped = report_mod._site(0x10, {0x10: "a\x1bb"})
    assert real == "0x10 in a\\\\x1bb"
    assert escaped == "0x10 in a\\x1bb"
    assert real != escaped
    assert report_mod._escape_unprintable("dir\\name") == "dir\\\\name"
    # A long backslash run is still capped on whole pieces.
    shown = report_mod._site(0x10, {0x10: "\\" * 300})
    assert shown == "0x10 in " + "\\\\" * 126 + "..."


def test_cell_escapes_html_and_code_span_characters():
    assert report_mod._cell("<int>") == "\\<int\\>"
    assert report_mod._cell("a`b") == "a\\`b"
    report = analyze(_FACTS)
    markdown = markdown_report(report, functions={0x20: "operator<<int>`x"})
    assert "0x20 in operator\\<\\<int\\>\\`x" in markdown
    assert "<int>" not in markdown
