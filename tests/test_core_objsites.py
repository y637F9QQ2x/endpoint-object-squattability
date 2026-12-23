"""The named-object creation inventory and first-writer classifier."""

from __future__ import annotations

import pytest

from endpoint_object_squattability.core.errors import ParseError
from endpoint_object_squattability.core.flags import FILE_FLAG_FIRST_PIPE_INSTANCE
from endpoint_object_squattability.core.model import (
    CATEGORY_OBJECT,
    CATEGORY_PIPE,
    OBJ_EVENT,
    OBJ_OTHER,
    OBJ_PIPE,
    OBJ_PORT,
    SD_NULL,
    SD_PERMISSIVE,
    SD_PRESENT,
    SD_UNKNOWN,
    WorkBudget,
)
from endpoint_object_squattability.core import objsites
from endpoint_object_squattability.core.objsites import classify_objects, obj_kind, parse_objects


def test_obj_kind():
    assert obj_kind("CreateNamedPipeW") == OBJ_PIPE
    assert obj_kind("NtAlpcCreatePort") == OBJ_PORT
    assert obj_kind("CreateEventExW") == OBJ_EVENT
    assert obj_kind("printf") is None


def test_parse_valid_and_kind_derivation():
    sites, note = parse_objects(
        [
            {"api": "CreateNamedPipeW", "addr": 0x10, "flags": 0},
            {"api": "mysterycreate", "addr": 0x14, "kind": OBJ_EVENT},
            {"api": "NtCreateSection", "addr": 0x18},
        ]
    )
    assert note is None
    assert sites[0].kind == OBJ_PIPE
    assert sites[1].kind == OBJ_EVENT  # explicit override
    assert sites[2].kind == "section"


def test_parse_errors():
    with pytest.raises(ParseError):
        parse_objects("notalist")
    with pytest.raises(ParseError):
        parse_objects([5])
    with pytest.raises(ParseError):
        parse_objects([{"api": "x", "addr": 0, "bogus": 1}])
    with pytest.raises(ParseError):
        parse_objects([{"addr": 0}])
    with pytest.raises(ParseError):
        parse_objects([{"api": "x"}])
    with pytest.raises(ParseError):
        parse_objects([{"api": "x", "addr": 0, "kind": "bogus"}])
    with pytest.raises(ParseError):
        parse_objects([{"api": "x", "addr": -1}])


def _classify(raw):
    sites, _ = parse_objects(raw)
    return classify_objects(sites, WorkBudget())


def test_pipe_without_first_instance_is_high():
    rows = _classify([{"api": "CreateNamedPipeW", "addr": 0x10, "flags": 0x40000003, "name": "\\\\.\\pipe\\x"}])
    assert len(rows) == 1 and rows[0].category == CATEGORY_PIPE and rows[0].severity == "high"


def test_pipe_with_first_instance_is_clean():
    rows = _classify([{"api": "CreateNamedPipeW", "addr": 0x10, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE}])
    assert rows == []


def test_pipe_unknown_flags_is_low_review():
    rows = _classify([{"api": "CreateNamedPipeW", "addr": 0x10}])
    assert len(rows) == 1 and rows[0].severity == "low"


def test_object_permissive_is_high():
    rows = _classify([{"api": "CreateEventW", "addr": 0x10, "kind": OBJ_EVENT, "security": SD_PERMISSIVE, "name": "Global\\E"}])
    assert rows[0].category == CATEGORY_OBJECT and rows[0].severity == "high"
    assert "NULL DACL" in rows[0].message


def test_object_null_is_medium():
    rows = _classify([{"api": "CreateEventW", "addr": 0x10, "kind": OBJ_EVENT, "security": SD_NULL, "name": "Global\\E"}])
    assert rows[0].severity == "medium"


def test_object_present_is_clean():
    rows = _classify([{"api": "CreateEventW", "addr": 0x10, "kind": OBJ_EVENT, "security": SD_PRESENT}])
    assert rows == []


def test_known_object_unknown_sd_is_low_review():
    rows = _classify([{"api": "CreateEventW", "addr": 0x10, "kind": OBJ_EVENT, "security": SD_UNKNOWN}])
    assert len(rows) == 1 and rows[0].severity == "low"


def test_other_kind_unknown_sd_is_quiet_but_null_reports():
    assert _classify([{"api": "weird", "addr": 0x10, "kind": OBJ_OTHER, "security": SD_UNKNOWN}]) == []
    rows = _classify([{"api": "weird", "addr": 0x10, "kind": OBJ_OTHER, "security": SD_NULL}])
    assert len(rows) == 1 and rows[0].category == CATEGORY_OBJECT


def test_anonymous_object_is_skipped():
    assert _classify([{"api": "CreateEventW", "addr": 0x10, "kind": OBJ_EVENT, "security": SD_NULL, "anonymous": True}]) == []


def test_local_namespace_downgrades_non_shared_object():
    rows = _classify([{"api": "CreateEventW", "addr": 0x10, "kind": OBJ_EVENT, "security": SD_NULL, "name": "Local\\E"}])
    assert rows[0].severity == "low"  # medium downgraded one step


def test_port_in_local_name_is_not_downgraded():
    rows = _classify([{"api": "NtAlpcCreatePort", "addr": 0x10, "kind": OBJ_PORT, "security": SD_NULL, "name": "Local\\P"}])
    assert rows[0].severity == "medium"  # ports are shared regardless of name


def test_name_phrase_variants():
    named = _classify([{"api": "CreateEventW", "addr": 0x10, "kind": OBJ_EVENT, "security": SD_NULL, "name": "Global\\N"}])
    assert "name 'Global\\\\N'" in named[0].message
    unresolved = _classify([{"api": "CreateEventW", "addr": 0x10, "kind": OBJ_EVENT, "security": SD_NULL, "anonymous": False}])
    assert "an unresolved name" in unresolved[0].message
    default = _classify([{"api": "CreateEventW", "addr": 0x10, "kind": OBJ_EVENT, "security": SD_NULL}])
    assert "a name" in default[0].message


def test_downgrade_helper_floor():
    assert objsites._downgrade("high") == "medium"
    assert objsites._downgrade("medium") == "low"
    assert objsites._downgrade("low") == "low"


def test_budget_exhaustion_stops_early():
    sites, _ = parse_objects([{"api": "CreateEventW", "addr": a, "kind": OBJ_EVENT, "security": SD_NULL} for a in range(1, 6)])
    rows = classify_objects(sites, WorkBudget(1))
    assert len(rows) <= 5


@pytest.mark.parametrize("name", ["\x01" * 1024, "\U0001f600" * 1024, "\x7f\x80" * 512])
def test_long_control_char_name_classifies_without_overflowing_the_message(name):
    """A valid but escape-heavy name must classify, not raise a bare ValueError (finding 1)."""
    from endpoint_object_squattability.core.model import MAX_MESSAGE

    rows = _classify([{"api": "CreateFileMappingW", "addr": 0x1000, "security": SD_NULL, "name": name}])
    assert len(rows) == 1
    assert 0 < len(rows[0].message) <= MAX_MESSAGE
    # Also exercised through the pipe branch, which interpolates the same rendered name.
    pipe = _classify([{"api": "CreateNamedPipeW", "addr": 0x1000, "flags": 0, "name": name}])
    assert len(pipe) == 1 and len(pipe[0].message) <= MAX_MESSAGE


def test_bounded_truncation_reports_full_count_for_a_tuple(monkeypatch):
    """The cap slices rather than copying the whole sequence, and still reports 'at least N' (finding 5)."""
    monkeypatch.setattr(objsites, "MAX_SITES", 2)
    raw = tuple({"api": "CreateEventW", "addr": a} for a in range(5))
    sites, note = parse_objects(raw)
    assert len(sites) == 2
    assert "at least 5, analyzed 2" in note


def test_oversized_api_is_rejected_quickly_as_parse_error():
    """A pathological imp_ callee must be rejected as ParseError, not drive a quadratic hang (finding 4)."""
    with pytest.raises(ParseError):
        parse_objects([{"api": "imp_" * 400_000, "addr": 0}])
    # A long but tracked-prefix string with no 'kind' is still bounded before obj_kind runs.
    with pytest.raises(ParseError):
        parse_objects([{"api": "x" * (256 + 1), "addr": 0}])


# --------------------------------------------------------------------------- additional creation calls


@pytest.mark.parametrize(
    "api, kind",
    [
        ("NtCreateNamedPipeFile", OBJ_PIPE),
        ("ZwCreateNamedPipeFile", OBJ_PIPE),
        ("CreateMailslotA", OBJ_OTHER),
        ("CreateMailslotW", OBJ_OTHER),
        ("NtCreateMailslotFile", OBJ_OTHER),
        ("ZwCreateMailslotFile", OBJ_OTHER),
        ("CreateSemaphoreExA", "semaphore"),
        ("CreateWaitableTimerExA", "timer"),
        ("CreateFileMappingNumaA", "section"),
        ("CreateFileMappingFromApp", "section"),
        ("CreateFileMapping2", "section"),
        ("NtCreateTimer2", "timer"),
        ("ZwCreateTimer2", "timer"),
        ("NtCreateKeyedEvent", OBJ_OTHER),
        ("NtCreateSymbolicLinkObject", OBJ_OTHER),
        ("ZwCreateSymbolicLinkObject", OBJ_OTHER),
        ("NtCreateDirectoryObject", OBJ_OTHER),
        ("NtCreateDirectoryObjectEx", OBJ_OTHER),
        ("ZwAlpcCreatePort", OBJ_PORT),
        ("ZwCreatePort", OBJ_PORT),
        ("ZwCreateWaitablePort", OBJ_PORT),
        ("ZwCreateEvent", OBJ_EVENT),
        ("ZwCreateMutant", "mutex"),
        ("ZwCreateSection", "section"),
        ("ZwCreateSectionEx", "section"),
        ("ZwCreateSemaphore", "semaphore"),
        ("ZwCreateTimer", "timer"),
        ("ZwCreateJobObject", "job"),
    ],
)
def test_obj_kind_covers_the_additional_creation_calls(api, kind):
    assert obj_kind(api) == kind


def test_every_native_call_has_both_spellings_and_an_existing_kind():
    from endpoint_object_squattability.core.model import OBJECT_KINDS

    for stem, kind in objsites.NATIVE_KINDS:
        assert kind in OBJECT_KINDS
        assert obj_kind("Nt" + stem) == kind and obj_kind("Zw" + stem) == kind


def test_existing_native_names_keep_their_kinds():
    assert obj_kind("NtAlpcCreatePort") == OBJ_PORT
    assert obj_kind("AlpcCreatePort") == OBJ_PORT
    assert obj_kind("NtCreatePort") == OBJ_PORT
    assert obj_kind("NtCreateWaitablePort") == OBJ_PORT
    assert obj_kind("NtCreateMutant") == "mutex"
    assert obj_kind("NtCreateJobObject") == "job"


def test_native_pipe_with_unresolved_flags_is_a_low_review_row():
    (row,) = _classify([{"api": "NtCreateNamedPipeFile", "addr": 0x10}])
    assert row.category == CATEGORY_PIPE and row.severity == "low"


def test_mailslot_with_null_sd_reports_and_unknown_sd_stays_quiet():
    rows = _classify(
        [
            {"api": "CreateMailslotW", "addr": 0x10, "security": SD_NULL, "name": "\\\\.\\mailslot\\m"},
            {"api": "NtCreateMailslotFile", "addr": 0x14},
        ]
    )
    assert len(rows) == 1 and rows[0].addr == 0x10 and rows[0].severity == "medium"


# --------------------------------------------------------------------------- pipe instance correlation

_PIPE = "\\\\.\\pipe\\srv"


def test_later_unguarded_instance_of_a_guarded_pipe_is_low():
    rows = _classify(
        [
            {"api": "CreateNamedPipeW", "addr": 0x20, "flags": 0x3, "name": _PIPE},
            {"api": "CreateNamedPipeW", "addr": 0x10, "flags": 0x3 | FILE_FLAG_FIRST_PIPE_INSTANCE, "name": _PIPE},
        ]
    )
    (row,) = rows
    assert row.category == CATEGORY_PIPE and row.addr == 0x20 and row.severity == "low"
    assert "first instance guarded at 0x10" in row.message


def test_correlation_ignores_case_and_slash_direction_and_picks_the_lowest_guard():
    rows = _classify(
        [
            {"api": "CreateNamedPipeW", "addr": 0x30, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE, "name": "//./PIPE/Srv"},
            {"api": "CreateNamedPipeW", "addr": 0x10, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE, "name": _PIPE},
            {"api": "CreateNamedPipeA", "addr": 0x20, "flags": 0, "name": "\\\\.\\Pipe\\SRV"},
        ]
    )
    (row,) = rows
    assert row.addr == 0x20 and row.severity == "low" and "guarded at 0x10" in row.message


def test_unguarded_pipe_with_a_different_name_stays_high():
    rows = _classify(
        [
            {"api": "CreateNamedPipeW", "addr": 0x10, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE, "name": _PIPE},
            {"api": "CreateNamedPipeW", "addr": 0x20, "flags": 0, "name": "\\\\.\\pipe\\other"},
        ]
    )
    (row,) = rows
    assert row.addr == 0x20 and row.severity == "high"


def test_unresolved_names_are_never_correlated():
    rows = _classify(
        [
            {"api": "CreateNamedPipeW", "addr": 0x10, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE, "anonymous": False},
            {"api": "CreateNamedPipeW", "addr": 0x20, "flags": 0, "anonymous": False},
        ]
    )
    (row,) = rows
    assert row.addr == 0x20 and row.severity == "high"


def test_unresolved_flags_with_a_guarded_twin_stay_a_low_review_row():
    rows = _classify(
        [
            {"api": "CreateNamedPipeW", "addr": 0x10, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE, "name": _PIPE},
            {"api": "CreateNamedPipeW", "addr": 0x20, "name": _PIPE},
        ]
    )
    (row,) = rows
    assert row.severity == "low" and "unresolved dwOpenMode" in row.message


def test_an_anonymous_guarded_site_does_not_vouch_for_others():
    rows = _classify(
        [
            {"api": "CreateNamedPipeW", "addr": 0x10, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE, "name": _PIPE,
             "anonymous": True},
            {"api": "CreateNamedPipeW", "addr": 0x20, "flags": 0, "name": _PIPE},
        ]
    )
    (row,) = rows
    assert row.addr == 0x20 and row.severity == "high"


# --------------------------------------------------------------------------- permissive pipe DACL


def test_permissive_pipe_dacl_reports_instance_squatting_even_when_guarded():
    rows = _classify(
        [{"api": "CreateNamedPipeW", "addr": 0x10, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE, "name": _PIPE,
          "security": SD_PERMISSIVE}]
    )
    (row,) = rows
    assert row.category == CATEGORY_OBJECT and row.kind == OBJ_PIPE and row.severity == "high"
    assert "FILE_CREATE_PIPE_INSTANCE" in row.message


def test_permissive_unguarded_pipe_reports_both_rows():
    rows = _classify(
        [{"api": "CreateNamedPipeW", "addr": 0x10, "flags": 0, "name": _PIPE, "security": SD_PERMISSIVE}]
    )
    assert sorted(row.category for row in rows) == sorted([CATEGORY_PIPE, CATEGORY_OBJECT])


@pytest.mark.parametrize("security", [SD_NULL, SD_PRESENT, SD_UNKNOWN])
def test_non_permissive_pipe_security_adds_no_object_row(security):
    rows = _classify(
        [{"api": "CreateNamedPipeW", "addr": 0x10, "flags": FILE_FLAG_FIRST_PIPE_INSTANCE, "name": _PIPE,
          "security": security}]
    )
    assert rows == []


def test_anonymous_permissive_pipe_is_skipped():
    rows = _classify(
        [{"api": "CreateNamedPipeW", "addr": 0x10, "flags": 0, "security": SD_PERMISSIVE, "anonymous": True}]
    )
    assert rows == []


# --------------------------------------------------------------------------- review fixes


def test_mailslot_row_names_the_global_namespace():
    (row,) = _classify([{"api": "CreateMailslotW", "addr": 0x10, "security": SD_NULL, "name": "\\\\.\\mailslot\\m"}])
    assert "global namespace" in row.message and "session namespace" not in row.message


def _permissive_pipe(**extra):
    site = {"api": "CreateNamedPipeW", "addr": 0x10, "security": SD_PERMISSIVE, "name": "\\\\.\\pipe\\p",
            "flags": FILE_FLAG_FIRST_PIPE_INSTANCE}
    site.update(extra)
    return [row for row in _classify([site]) if row.category == CATEGORY_OBJECT]


def test_permissive_single_instance_pipe_claims_no_instance_addition():
    (row,) = _permissive_pipe(max_instances=1)
    assert row.severity == "medium"
    assert "FILE_CREATE_PIPE_INSTANCE" not in row.message and "add its own instance" not in row.message
    assert "open and connect" in row.message and "nMaxInstances is 1" in row.message


@pytest.mark.parametrize("extra", [{}, {"max_instances": None}, {"max_instances": 2}, {"max_instances": 255}])
def test_permissive_pipe_with_spare_or_unknown_instances_keeps_the_high_row(extra):
    (row,) = _permissive_pipe(**extra)
    assert row.severity == "high" and "add its own instance" in row.message


@pytest.mark.parametrize("bad", [-1, 1 << 32, True, "1", 1.0])
def test_max_instances_is_validated(bad):
    with pytest.raises(ParseError):
        parse_objects([{"api": "CreateNamedPipeW", "addr": 0x10, "max_instances": bad}])
