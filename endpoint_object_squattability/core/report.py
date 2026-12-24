"""Assemble and render the squattability map.

:func:`analyze` is the one-call entry for the adapter and for any caller outside Binary
Ninja that supplies the same facts as a dict: it parses the endpoint-registration and
object-creation facts, classifies both surfaces and returns a :class:`~.model.Report`.
:func:`map_squattability` returns the same result as a JSON-ready structure.  The
rendering helpers show the map as Markdown or plain text.  All of them raise only
:class:`~.errors.ParseError` on bad input.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional

from .errors import ParseError
from .model import (
    CATEGORIES,
    MAX_LABEL,
    MAX_MESSAGE,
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

_TOP_FIELDS = frozenset({"registrations", "objects", "truncated"})

#: Most truncation notes a fact gatherer may pass in the top-level ``truncated`` list.
MAX_GATHERER_NOTES = 64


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
        raise ParseError(f"unknown field(s) {', '.join(sorted(repr(key) for key in unknown))}", "facts")
    return value


def _gatherer_notes(raw: object) -> List[str]:
    """The fact gatherer's own truncation notes (the optional top-level ``truncated`` list)."""
    where = "facts.truncated"
    if not isinstance(raw, (list, tuple)):
        raise ParseError(f"must be a list, not {type(raw).__name__}", where)
    if len(raw) > MAX_GATHERER_NOTES:
        raise ParseError(f"must hold at most {MAX_GATHERER_NOTES} notes", where)
    notes: List[str] = []
    for index, note in enumerate(raw):
        if not isinstance(note, str):
            raise ParseError("must be a str", f"{where}[{index}]")
        if not note or len(note) > MAX_MESSAGE or any(ch in note for ch in "\x00\r\n"):
            raise ParseError(f"must be a single line of 1 to {MAX_MESSAGE} characters", f"{where}[{index}]")
        notes.append(note)
    return notes


def analyze(raw: object, budget: Optional[WorkBudget] = None) -> Report:
    """Parse the supplied facts and return the squattability :class:`~.model.Report`.

    ``raw`` is ``{"registrations": [...], "objects": [...]}``; either list may be absent
    (treated as empty).  An optional ``"truncated"`` list carries the fact gatherer's own
    truncation notes (for example a node budget that left functions unscanned); any such
    note makes every count a lower bound.  Raises :class:`~.errors.ParseError` on malformed
    input.  Passing a :class:`~.model.WorkBudget` lets a caller (or a test) set a tighter
    ceiling.
    """
    data = _require_mapping(raw)
    if budget is None:
        budget = WorkBudget(MAX_WORK)
    truncated: List[str] = _gatherer_notes(data.get("truncated", []))
    gatherer_partial = bool(truncated)

    reg_sites, reg_note = parse_registrations(data.get("registrations", []))
    if reg_note:
        truncated.append(reg_note)
    obj_sites, obj_note = parse_objects(data.get("objects", []))
    if obj_note:
        truncated.append(obj_note)

    # Each registration site costs one budget unit in the protocol-sequence witness count
    # and one in classification; each object site costs one unit.
    before = budget.remaining
    reg_rows, fixed, dynamic = classify_registrations(reg_sites, budget, inventory_complete=reg_note is None)
    reg_units = before - budget.remaining
    endpoints_counted = reg_units >= len(reg_sites)
    reg_classified = max(0, reg_units - len(reg_sites))
    before = budget.remaining
    obj_rows = classify_objects(obj_sites, budget)
    obj_classified = before - budget.remaining

    collector = _Collector()
    for row in reg_rows:
        collector.add(row)
    for row in obj_rows:
        collector.add(row)
    rows = collector.finalize()

    if budget.exhausted:
        classified = reg_classified + obj_classified
        truncated.append(
            f"analysis work budget reached after classifying {classified} of "
            f"{len(reg_sites) + len(obj_sites)} site(s) ({reg_classified} of {len(reg_sites)} registration, "
            f"{obj_classified} of {len(obj_sites)} object); the squattability map is a lower bound and "
            "may miss some rows"
        )
    if collector.dropped:
        total = len(rows) + collector.dropped
        truncated.append(f"squattability rows (at least {total}, reported {len(rows)})")

    registrations_lower_bound = gatherer_partial or reg_note is not None
    try:
        return Report(
            rows=tuple(rows),
            registration_count=len(reg_sites),
            object_count=len(obj_sites),
            fixed_endpoint_count=fixed,
            dynamic_endpoint_count=dynamic,
            truncated=tuple(truncated),
            clean=not rows,
            registrations_lower_bound=registrations_lower_bound,
            objects_lower_bound=gatherer_partial or obj_note is not None,
            endpoints_lower_bound=registrations_lower_bound or not endpoints_counted,
        )
    except (TypeError, ValueError) as exc:  # pragma: no cover - parts were validated above
        raise ParseError(str(exc), "report") from exc


def map_squattability(raw: object) -> Dict[str, Any]:
    """Analyze ``raw`` and return its JSON-ready summary (:func:`to_summary` of the report)."""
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
    """A compact JSON-ready summary: counts, per-category and per-severity totals, rows.

    ``complete`` is false when anything was truncated; ``lower_bound`` then says which
    counts are lower bounds (``rows`` covers ``by_category``, ``by_severity`` and ``rows``).
    """
    by_category = report.by_category()
    by_severity = report.by_severity()
    return {
        "clean": report.clean,
        "complete": report.complete,
        "lower_bound": {
            "registrations": report.registrations_lower_bound,
            "objects": report.objects_lower_bound,
            "endpoints": report.endpoints_lower_bound,
            "rows": not report.complete,
        },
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


def _escaped_pieces(text: str) -> List[str]:
    """One display piece per character of ``text``: the character itself or its escape.

    A non-printable character becomes a ``\\x``/``\\u``/``\\U`` escape and a literal
    backslash becomes ``\\\\``, so an escape in the output is never ambiguous with the same
    text in the original name.
    """
    parts = []
    for ch in text:
        if ch == "\\":
            parts.append("\\\\")
            continue
        if ch.isprintable():
            parts.append(ch)
            continue
        code = ord(ch)
        if code <= 0xFF:
            parts.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(f"\\U{code:08x}")
    return parts


def _escape_unprintable(text: str) -> str:
    """``text`` with every non-printable character shown as a ``\\x``/``\\u``/``\\U`` escape.

    Control characters (ESC and the other C0/C1 codes), line and paragraph separators,
    format characters and unassigned code points can rewrite a terminal or split a log
    line, so a name taken from the binary is never written raw.  A literal backslash is
    shown doubled so it cannot be mistaken for an escape.
    """
    if text.isprintable() and "\\" not in text:
        return text
    return "".join(_escaped_pieces(text))


def _capped_label(text: str) -> str:
    """``text`` escaped and shortened to :data:`MAX_LABEL` characters on whole escapes."""
    pieces = _escaped_pieces(text)
    if sum(len(piece) for piece in pieces) <= MAX_LABEL:
        return "".join(pieces)
    kept = []
    used = 0
    for piece in pieces:
        if used + len(piece) > MAX_LABEL - 3:
            break
        kept.append(piece)
        used += len(piece)
    return "".join(kept) + "..."


def _site(value: Optional[int], functions: Optional[Mapping[int, str]]) -> str:
    """A row address, followed by its containing function name when the caller supplied one.

    The name is display-only: it is never part of a row or the JSON summary.  A name that
    is not a single line is ignored; any other non-printable character is shown escaped,
    and a long name is shortened to :data:`MAX_LABEL` characters.
    """
    text = _addr(value)
    if value is None or not functions:
        return text
    name = functions.get(value)
    if not isinstance(name, str) or not name or any(ch in name for ch in "\x00\r\n"):
        return text
    return f"{text} in {_capped_label(name)}"


def _cell(text: str) -> str:
    """Escape a value for a Markdown table cell.

    A pipe cannot split the row, and ``<``, ``>`` and a backtick are backslash-escaped so a
    Markdown or HTML renderer shows a name such as ``<int>`` as text instead of reading it
    as a tag or a code span.
    """
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("<", "\\<")
        .replace(">", "\\>")
        .replace("`", "\\`")
    )


def _count(value: int, lower_bound: bool) -> str:
    """A count as text, prefixed with 'at least' when it is a lower bound."""
    return f"at least {value}" if lower_bound else str(value)


def _counts_line(report: Report) -> str:
    endpoints = report.endpoints_lower_bound
    return (
        f"{_count(report.registration_count, report.registrations_lower_bound)} endpoint-registration site(s) "
        f"({_count(report.fixed_endpoint_count, endpoints)} fixed, "
        f"{_count(report.dynamic_endpoint_count, endpoints)} dynamic protocol sequence(s)) "
        f"and {_count(report.object_count, report.objects_lower_bound)} named-object creation site(s)."
    )


def _no_rows_line(report: Report) -> str:
    if report.complete:
        return "No squattability rows were found."
    return "No squattability rows were found in the analyzed portion."


def _row_line(row: SquatRow, functions: Optional[Mapping[int, str]] = None) -> str:
    return f"[{row.severity}] {row.category} ({row.surface} {_site(row.addr, functions)}): {row.message}"


def text_report(
    report: Report, title: str = DEFAULT_TITLE, functions: Optional[Mapping[int, str]] = None
) -> str:
    """A plain-text report (also used as the plaintext body of the Markdown report).

    ``functions`` optionally maps a site address to the name of the function containing
    it; each row then shows that name after its address.
    """
    lines = [title, "=" * len(title), "", _counts_line(report), ""]
    if report.clean:
        lines.append(_no_rows_line(report))
    else:
        for row in report.rows:
            lines.append(_row_line(row, functions))
    for note in report.truncated:
        lines.append(f"Note: {note}.")
    return "\n".join(lines).rstrip() + "\n"


def markdown_report(
    report: Report, title: str = DEFAULT_TITLE, functions: Optional[Mapping[int, str]] = None
) -> str:
    """A Markdown report grouping the rows by category, most severe first.

    ``functions`` is the optional address-to-function-name map :func:`text_report` takes;
    the name is shown in the Address cell.
    """
    lines = [f"# {title}", "", _counts_line(report), ""]
    if report.clean:
        lines.append(_no_rows_line(report))
        for note in report.truncated:
            lines.append("")
            lines.append(f"> Note: {note}.")
        return "\n".join(lines).rstrip() + "\n"
    by_category = report.by_category()
    for category in CATEGORIES:
        if not by_category[category]:
            continue
        lines.append(f"## {_CATEGORY_TITLES[category]} ({_count(by_category[category], not report.complete)})")
        lines.append("")
        lines.append("| Severity | Surface | Address | API | Kind | Detail |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for row in report.rows:
            if row.category != category:
                continue
            lines.append(
                f"| {row.severity} | {row.surface} | {_cell(_site(row.addr, functions))} | {_cell(row.api)} | "
                f"{_cell(row.kind)} | {_cell(row.message)} |"
            )
        lines.append("")
    for note in report.truncated:
        lines.append(f"> Note: {note}.")
    return "\n".join(lines).rstrip() + "\n"
