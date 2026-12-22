"""Seeded fuzzing of the core.

Each test runs at least 2000 iterations from a fixed seed, so failures are reproducible.
Malformed input may only raise the core's own :class:`ParseError`; valid facts always
analyze, and every squattability row satisfies the stated invariants.
"""

from __future__ import annotations

import random

from endpoint_object_squattability.core import model
from endpoint_object_squattability.core.errors import ParseError
from endpoint_object_squattability.core.objsites import parse_objects
from endpoint_object_squattability.core.regsites import parse_registrations
from endpoint_object_squattability.core.report import analyze, markdown_report, text_report, to_summary

ITERATIONS = 2000
SEED = 20261221
_ADDRS = (0, 1, 7, 0x10, 0x20, 0x1000, (1 << 64) - 1)
_REG_APIS = (
    "RpcEpRegister",
    "RpcEpRegisterNoReplace",
    "RpcServerUseProtseq",
    "RpcServerUseProtseqEpW",
    "RpcServerUseAllProtseqs",
    "SomethingElse",
)
_OBJ_APIS = ("CreateNamedPipeW", "CreateEventW", "NtAlpcCreatePort", "CreateMutexW", "CreateFileMappingW", "weird")
#: Includes escape-heavy and maximal-length names: repr expansion of these must never push a
#: row message past MAX_MESSAGE (finding 1), so valid facts still always analyze.
_NAMES = (
    "Global\\X",
    "Local\\Y",
    "Session\\1\\Z",
    "plain",
    "",
    "\\\\.\\pipe\\p",
    "\x01" * 1024,
    "\U0001f600" * 1024,
    "\x7f\x80\x9f" * 300,
)
#: Resolved endpoints, including an escape-heavy maximal value (finding 2).
_ENDPOINTS = ("", "ncacn_ip_tcp", "\\pipe\\srv", "\x01" * 1024, "\U0001f600" * 1024)
_JUNK = (None, 0, 1, -1, True, "x", 2.5, [], {}, (1 << 64), [1, 2], {"api": "x"})


def _random_reg(r: random.Random) -> dict:
    site = {"api": r.choice(_REG_APIS), "addr": r.choice(_ADDRS)}
    if r.random() < 0.6:
        site["endpoint_posture"] = r.choice(model.EP_POSTURES)
    if r.random() < 0.3:
        site["endpoint"] = r.choice(_ENDPOINTS)
    return site


def _random_obj(r: random.Random) -> dict:
    site = {"api": r.choice(_OBJ_APIS), "addr": r.choice(_ADDRS)}
    if r.random() < 0.4:
        site["kind"] = r.choice(model.OBJECT_KINDS)
    if r.random() < 0.6:
        site["flags"] = r.choice((0, 0x3, 0x40000003, model.MAX_FLAGS, 0x80000 | 0x3))
    if r.random() < 0.7:
        site["security"] = r.choice(model.SD_POSTURES)
    if r.random() < 0.5:
        site["name"] = r.choice(_NAMES)
    if r.random() < 0.3:
        site["anonymous"] = r.choice((True, False))
    return site


def _random_facts(r: random.Random) -> dict:
    return {
        "registrations": [_random_reg(r) for _ in range(r.randrange(0, 6))],
        "objects": [_random_obj(r) for _ in range(r.randrange(0, 6))],
    }


def test_fuzz_valid_facts_always_analyze():
    r = random.Random(SEED)
    saw_rows = False
    known_addr_seen = False
    for _ in range(ITERATIONS):
        raw = _random_facts(r)
        report = analyze(raw)
        reg_addrs = {site["addr"] for site in raw["registrations"]}
        obj_addrs = {site["addr"] for site in raw["objects"]}
        all_addrs = reg_addrs | obj_addrs
        assert report.clean == (len(report.rows) == 0)
        for row in report.rows:
            saw_rows = True
            assert row.category in model.CATEGORIES
            assert row.severity in model.SEVERITIES
            assert row.surface == model.surface_of(row.category)
            assert row.message and "\n" not in row.message and "\r" not in row.message
            if row.addr is not None:
                known_addr_seen = True
                assert row.addr in all_addrs
        assert markdown_report(report).endswith("\n")
        assert text_report(report).endswith("\n")
        summary = to_summary(report)
        assert sum(summary["by_category"].values()) == len(report.rows)
        assert sum(summary["by_severity"].values()) == len(report.rows)
    assert saw_rows and known_addr_seen


def test_fuzz_malformed_facts_raise_only_parse_error():
    r = random.Random(SEED + 1)
    accepted = rejected = 0
    base = _random_facts(r)
    for _ in range(ITERATIONS):
        raw = dict(base)
        choice = r.randrange(5)
        if choice == 0:
            raw = r.choice(_JUNK)
        elif choice == 1:
            raw = {"registrations": r.choice(_JUNK)}
        elif choice == 2:
            raw = {"objects": r.choice(_JUNK)}
        elif choice == 3:
            site = dict(_random_reg(r))
            site[r.choice(("api", "addr", "endpoint_posture", "bogus"))] = r.choice(_JUNK)
            raw = {"registrations": [site]}
        else:
            site = dict(_random_obj(r))
            site[r.choice(("api", "addr", "kind", "security", "flags", "bogus"))] = r.choice(_JUNK)
            raw = {"objects": [site]}
        try:
            analyze(raw)
        except ParseError:
            rejected += 1
            continue
        accepted += 1
    assert rejected > 100 and accepted > 50


def test_fuzz_registration_parser_only_parse_error():
    r = random.Random(SEED + 2)
    rejected = 0
    for _ in range(ITERATIONS):
        site = dict(_random_reg(r))
        site[r.choice(("api", "addr", "endpoint_posture", "endpoint", "bogus"))] = r.choice(_JUNK)
        try:
            parse_registrations([site])
        except ParseError:
            rejected += 1
    assert rejected > 100


def test_fuzz_object_parser_only_parse_error():
    r = random.Random(SEED + 3)
    rejected = 0
    for _ in range(ITERATIONS):
        site = dict(_random_obj(r))
        site[r.choice(("api", "addr", "kind", "security", "flags", "name", "anonymous", "bogus"))] = r.choice(_JUNK)
        try:
            parse_objects([site])
        except ParseError:
            rejected += 1
    assert rejected > 100


#: Non-str dictionary keys (A-A1): rendering them must never raise TypeError.
_ODD_KEYS = (5, -1, (1, 2), None, 2.5, frozenset({1}), b"k", True)


def test_fuzz_non_str_keys_raise_only_parse_error():
    """Int, tuple, None and mixed keys at the top level and in a site raise only ParseError (A-A1)."""
    r = random.Random(SEED + 4)
    rejected = 0
    for _ in range(ITERATIONS):
        extra = {r.choice(_ODD_KEYS): 0 for _ in range(r.randrange(1, 4))}
        if r.random() < 0.5:
            extra["bogus"] = 1  # mixed str and non-str unknown keys: sorted() alone would raise
        where = r.randrange(3)
        if where == 0:
            raw = dict(_random_facts(r))
            raw.update(extra)
        elif where == 1:
            site = _random_reg(r)
            site.update(extra)
            raw = {"registrations": [site]}
        else:
            site = _random_obj(r)
            site.update(extra)
            raw = {"objects": [site]}
        try:
            analyze(raw)
        except ParseError as exc:
            assert "unknown field(s)" in str(exc)
            rejected += 1
    assert rejected == ITERATIONS


def _nested(depth: int) -> list:
    value: list = []
    for _ in range(depth):
        value = [value]
    return value


def test_non_str_object_api_is_rejected_before_normalization():
    """A non-str api never reaches str(): no bare ValueError, RecursionError or huge repr (A-A2)."""
    huge_int = 10 ** 5000  # str() of this raises ValueError past the int-to-str limit
    deep = _nested(100_000)  # repr of this raises RecursionError
    wide = [0] * 2_000_000  # repr of this is a multi-megabyte string
    for api in (huge_int, deep, wide, 5, None, b"CreateEventW", ("CreateEventW",)):
        try:
            parse_objects([{"api": api, "addr": 0}])
        except ParseError as exc:
            assert "api must be a str" in str(exc)
        else:  # pragma: no cover - the parser must reject it
            raise AssertionError(f"accepted api of type {type(api).__name__}")
    # also with an explicit kind, which skips the obj_kind lookup
    try:
        parse_objects([{"api": huge_int, "addr": 0, "kind": "event"}])
    except ParseError:
        pass
    else:  # pragma: no cover
        raise AssertionError("accepted a non-str api with an explicit kind")


_PIPE_NAMES = ("\\\\.\\pipe\\a", "\\\\.\\PIPE\\A", "//./pipe/a", "\\\\.\\pipe\\b", "")


def test_fuzz_pipe_correlation_never_drops_or_invents_rows():
    """Every unguarded, non-anonymous pipe keeps exactly one pipe row (correlation only lowers
    its severity), and only a permissive pipe adds a port/object-without-SD row."""
    from endpoint_object_squattability.core.flags import has_first_pipe_instance
    from endpoint_object_squattability.core.objsites import classify_objects

    r = random.Random(SEED + 7)
    for _ in range(ITERATIONS):
        raw = []
        for _ in range(r.randrange(0, 7)):
            site = {"api": r.choice(("CreateNamedPipeW", "NtCreateNamedPipeFile")), "addr": r.choice(_ADDRS)}
            if r.random() < 0.8:
                site["flags"] = r.choice((0, 0x3, 0x80000, 0x80003))
            if r.random() < 0.6:
                site["security"] = r.choice(model.SD_POSTURES)
            name = r.choice(_PIPE_NAMES)
            if name:
                site["name"] = name
            if r.random() < 0.2:
                site["anonymous"] = r.choice((True, False))
            raw.append(site)
        sites, _ = parse_objects(raw)
        rows = classify_objects(sites, model.WorkBudget())
        live = [site for site in sites if site.anonymous is not True]
        pipe_rows = [row for row in rows if row.category == model.CATEGORY_PIPE]
        object_rows = [row for row in rows if row.category == model.CATEGORY_OBJECT]
        assert len(pipe_rows) == sum(1 for site in live if has_first_pipe_instance(site.flags) is not True)
        assert len(object_rows) == sum(1 for site in live if site.security == model.SD_PERMISSIVE)
        for row in pipe_rows:
            if "first instance guarded at" in row.message:
                assert row.severity == "low"
