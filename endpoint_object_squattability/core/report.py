"""Assemble and render the squattability map.

:func:`analyze` is the one-call entry the adapter and the orchestrator use: it parses the
caller-supplied endpoint-registration and object-creation facts, classifies both surfaces
and returns a :class:`~.model.Report`.  :func:`map_squattability` returns the same result
as a JSON-ready structure.  The rendering helpers show the map as Markdown or plain text.
All of them raise only :class:`~.errors.ParseError` on bad input.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional

from .errors import ParseError
from .model import (
    CATEGORIES,
    MAX_ROWS,
    MAX_WORK,
    SEVERITIES,
    Report,
    SquatRow,
    WorkBudget,
)
from .objsites import classify_objects, parse_objects
from .regsites import classify_registrations, parse_registrations

__all__ = (
    "analyze",
    "map_squattability",
    "markdown_report",
    "text_report",
    "to_rows",
    "to_summary",
)

DEFAULT_TITLE = "Endpoint And Named-Object Squattability Map"

_CATEGORY_TITLES: Mapping[str, str] = MappingProxyType(
    {
        "EPM-dynamic-first-writer": "EPM dynamic first-writer",
        "pipe-without-FIRST_PIPE_INSTANCE": "Pipe without FIRST_PIPE_INSTANCE",
        "port/object-without-SD": "Port or object without a security descriptor",
    }
)

_TOP_FIELDS = frozenset({"registrations", "objects"})


class _Collector:
    """Gathers rows up to :data:`~.model.MAX_ROWS`, keeping the most severe ones.

    Truncation is by severity, not arrival order: once the cap is reached a new row of a
    higher severity displaces a kept row of the weakest severity, so a ``high`` finding
    offered after many ``low`` ones is never silently lost.  The dropped count feeds the
    report's 'at least N' note.
    """

    def __init__(self) -> None:
        self._buckets: Mapping[str, List[SquatRow]] = {severity: [] for severity in SEVERITIES}
        self.dropped = 0
        self._total = 0

    def add(self, row: SquatRow) -> None:
        if self._total < MAX_ROWS:
            self._buckets[row.severity].append(row)
            self._total += 1
            return
        weakest = self._weakest()
        if weakest is not None and SEVERITIES.index(row.severity) < SEVERITIES.index(weakest):
            self._buckets[weakest].pop()
            self._buckets[row.severity].append(row)
        self.dropped += 1

    def _weakest(self) -> Optional[str]:
        for severity in reversed(SEVERITIES):
            if self._buckets[severity]:
                return severity
        return None

    def finalize(self) -> List[SquatRow]:
        rows: List[SquatRow] = []
        for severity in SEVERITIES:
            rows.extend(self._buckets[severity])
        rows.sort(key=SquatRow.sort_key)
        return rows


def _require_mapping(value: object) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ParseError(f"must be an object, not {type(value).__name__}", "facts")
    unknown = set(value) - _TOP_FIELDS
    if unknown:
        raise ParseError(f"unknown field(s) {', '.join(sorted(unknown))}", "facts")
    return value


def analyze(raw: object, budget: Optional[WorkBudget] = None) -> Report:
    """Parse the supplied facts and return the squattability :class:`~.model.Report`.

    ``raw`` is ``{"registrations": [...], "objects": [...]}``; either list may be absent
    (treated as empty).  Raises :class:`~.errors.ParseError` on malformed input.  Passing a
    :class:`~.model.WorkBudget` lets a caller (or a test) set a tighter ceiling.
    """
    data = _require_mapping(raw)
    if budget is None:
        budget = WorkBudget(MAX_WORK)
    truncated: List[str] = []

    reg_sites, reg_note = parse_registrations(data.get("registrations", []))
    if reg_note:
        truncated.append(reg_note)
    obj_sites, obj_note = parse_objects(data.get("objects", []))
    if obj_note:
        truncated.append(obj_note)

    reg_rows, fixed, dynamic = classify_registrations(reg_sites, budget)
    obj_rows = classify_objects(obj_sites, budget)

    collector = _Collector()
    for row in reg_rows:
        collector.add(row)
    for row in obj_rows:
        collector.add(row)
    rows = collector.finalize()

    if budget.exhausted:
        truncated.append(
            "analysis work budget reached; the squattability map is a lower bound and may miss some rows"
        )
    if collector.dropped:
        total = len(rows) + collector.dropped
        truncated.append(f"squattability rows (at least {total}, reported {len(rows)})")

    try:
        return Report(
            rows=tuple(rows),
            registration_count=len(reg_sites),
            object_count=len(obj_sites),
            fixed_endpoint_count=fixed,
            dynamic_endpoint_count=dynamic,
            truncated=tuple(truncated),
            clean=not rows,
        )
    except (TypeError, ValueError) as exc:  # pragma: no cover - parts were validated above
        raise ParseError(str(exc), "report") from exc


def map_squattability(raw: object) -> Dict[str, Any]:
    """Analyze ``raw`` and return the JSON-ready summary (the orchestrator tool result)."""
    return to_summary(analyze(raw))


def to_rows(report: Report) -> List[Dict[str, Any]]:
    """The squattability rows as plain dictionaries."""
    return [
        {
            "category": row.category,
            "severity": row.severity,
            "surface": row.surface,
            "message": row.message,
            "addr": row.addr,
            "api": row.api,
            "kind": row.kind,
        }
        for row in report.rows
    ]


def to_summary(report: Report) -> Dict[str, Any]:
    """A compact JSON-ready summary: counts, per-category and per-severity totals, rows."""
    by_category = report.by_category()
    by_severity = report.by_severity()
    return {
        "clean": report.clean,
        "counts": {
            "registrations": report.registration_count,
            "objects": report.object_count,
            "fixed_endpoints": report.fixed_endpoint_count,
            "dynamic_endpoints": report.dynamic_endpoint_count,
        },
        "by_category": {category: by_category[category] for category in CATEGORIES},
        "by_severity": {severity: by_severity[severity] for severity in SEVERITIES},
        "rows": to_rows(report),
        "truncated": list(report.truncated),
    }


def _addr(value: Optional[int]) -> str:
    return f"{value:#x}" if value is not None else "-"


def _cell(text: str) -> str:
    """Escape a value for a Markdown table cell so a pipe cannot split the row."""
    return text.replace("\\", "\\\\").replace("|", "\\|")


def _counts_line(report: Report) -> str:
    return (
        f"{report.registration_count} endpoint-registration site(s) "
        f"({report.fixed_endpoint_count} fixed, {report.dynamic_endpoint_count} dynamic protocol sequence(s)) "
        f"and {report.object_count} named-object creation site(s)."
    )


def _row_line(row: SquatRow) -> str:
    return f"[{row.severity}] {row.category} ({row.surface} {_addr(row.addr)}): {row.message}"


def text_report(report: Report, title: str = DEFAULT_TITLE) -> str:
    """A plain-text report (also used as the plaintext body of the Markdown report)."""
    lines = [title, "=" * len(title), "", _counts_line(report), ""]
    if report.clean:
        lines.append("No squattability rows were found.")
    else:
        for row in report.rows:
            lines.append(_row_line(row))
    for note in report.truncated:
        lines.append(f"Note: {note}.")
    return "\n".join(lines).rstrip() + "\n"


def markdown_report(report: Report, title: str = DEFAULT_TITLE) -> str:
    """A Markdown report grouping the rows by category, most severe first."""
    lines = [f"# {title}", "", _counts_line(report), ""]
    if report.clean:
        lines.append("No squattability rows were found.")
        for note in report.truncated:
            lines.append("")
            lines.append(f"> Note: {note}.")
        return "\n".join(lines).rstrip() + "\n"
    by_category = report.by_category()
    for category in CATEGORIES:
        if not by_category[category]:
            continue
        lines.append(f"## {_CATEGORY_TITLES[category]} ({by_category[category]})")
        lines.append("")
        lines.append("| Severity | Surface | Address | API | Kind | Detail |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for row in report.rows:
            if row.category != category:
                continue
            lines.append(
                f"| {row.severity} | {row.surface} | {_addr(row.addr)} | {_cell(row.api)} | "
                f"{_cell(row.kind)} | {_cell(row.message)} |"
            )
        lines.append("")
    for note in report.truncated:
        lines.append(f"> Note: {note}.")
    return "\n".join(lines).rstrip() + "\n"
