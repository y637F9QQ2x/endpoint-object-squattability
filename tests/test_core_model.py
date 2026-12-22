"""The data model: validators, the work budget and the dataclasses."""

from __future__ import annotations

import pytest

from endpoint_object_squattability.core import model
from endpoint_object_squattability.core.model import (
    CATEGORY_EPM,
    CATEGORY_OBJECT,
    CATEGORY_PIPE,
    EP_DYNAMIC,
    MAX_ADDRESS,
    MAX_FLAGS,
    MAX_MESSAGE,
    MAX_NAME,
    MAX_RENDERED_NAME,
    OBJ_EVENT,
    OBJ_PIPE,
    SD_NULL,
    SURFACE_ENDPOINT,
    SURFACE_OBJECT,
    ObjSite,
    RegSite,
    Report,
    SquatRow,
    WorkBudget,
    is_address,
    is_bool,
    is_int,
    normalize_callee,
    render_name,
    surface_of,
)


def test_type_predicates():
    assert is_int(5) and not is_int(True) and not is_int("5")
    assert is_bool(True) and not is_bool(1)
    assert is_address(0) and is_address(MAX_ADDRESS)
    assert not is_address(-1) and not is_address(MAX_ADDRESS + 1) and not is_address(True)


def test_surface_of():
    assert surface_of(CATEGORY_EPM) == SURFACE_ENDPOINT
    assert surface_of(CATEGORY_PIPE) == SURFACE_OBJECT
    assert surface_of(CATEGORY_OBJECT) == SURFACE_OBJECT


def test_normalize_callee_reduces_decoration():
    assert normalize_callee("__imp_RpcEpRegister") == "rpcepregister"
    assert normalize_callee("combase.dll!RpcEpRegister") == "rpcepregister"
    assert normalize_callee("Ns::CreateNamedPipeW") == "createnamedpipew"
    assert normalize_callee("imp_hint_imp_foo") == "foo"
    assert normalize_callee("hint_bar") == "bar"
    assert normalize_callee(None) == "" and normalize_callee(0) == ""


def test_normalize_callee_is_linear_on_thunk_prefixes():
    """A pathological imp_ prefix run must not drive super-linear work (finding 4)."""
    big = "imp_" * 400_000
    assert normalize_callee(big) == ""
    assert normalize_callee(big + "createeventw") == "createeventw"


def test_render_name_short_values_match_repr():
    for value in ("", "Global\\N", "ncacn_ip_tcp", "a b c", "\x01\x02"):
        assert render_name(value) == repr(value)


def test_render_name_caps_long_values_under_the_message_limit():
    worst = "\U0001f600" * MAX_NAME  # astral: repr expands tenfold
    rendered = render_name(worst)
    assert rendered.startswith(repr("\U0001f600" * MAX_RENDERED_NAME))
    assert f"truncated from {MAX_NAME} characters" in rendered
    # The rendering plus a full message template must stay well under MAX_MESSAGE.
    assert len(rendered) < MAX_MESSAGE - 1024
    control = "\x01" * MAX_NAME
    assert "truncated from" in render_name(control) and len(render_name(control)) < MAX_MESSAGE - 1024


def test_work_budget():
    budget = WorkBudget(2)
    assert budget.spend() is True
    assert budget.spend() is True  # a budget of N permits exactly N operations (A-A7)
    assert budget.exhausted is False and budget.remaining == 0
    assert budget.spend() is False
    assert budget.exhausted is True
    assert budget.spend() is False  # stays exhausted
    assert WorkBudget(0).exhausted is True
    assert WorkBudget(5).spend(10) is False


def test_regsite_valid_and_invalid():
    site = RegSite(api="RpcEpRegister", addr=0x10, endpoint="\\pipe\\x", endpoint_posture=EP_DYNAMIC)
    assert site.endpoint == "\\pipe\\x" and site.endpoint_posture == EP_DYNAMIC
    with pytest.raises(ValueError):
        RegSite(api="", addr=0x10)
    with pytest.raises(TypeError):
        RegSite(api=5, addr=0x10)
    with pytest.raises(ValueError):
        RegSite(api="x", addr=-1)
    with pytest.raises(ValueError):
        RegSite(api="x", addr=0x10, endpoint_posture="nonsense")
    with pytest.raises(ValueError):
        RegSite(api="x", addr=0x10, endpoint="a\nb")


def test_objsite_valid_and_invalid():
    site = ObjSite(api="CreateNamedPipeW", addr=0x10, kind=OBJ_PIPE, flags=0x80000, security=SD_NULL, name="Global\\x")
    assert site.flags == 0x80000 and site.kind == OBJ_PIPE
    assert ObjSite(api="x", addr=0, kind=OBJ_EVENT).flags is None
    with pytest.raises(ValueError):
        ObjSite(api="x", addr=0, kind="bogus")
    with pytest.raises(ValueError):
        ObjSite(api="x", addr=0, flags=MAX_FLAGS + 1)
    with pytest.raises(ValueError):
        ObjSite(api="x", addr=0, flags=-1)
    with pytest.raises(ValueError):
        ObjSite(api="x", addr=0, security="bogus")
    with pytest.raises(TypeError):
        ObjSite(api="x", addr=0, anonymous="yes")
    with pytest.raises(ValueError):
        ObjSite(api="x", addr=0, name="a" * 2000)


def test_squatrow_valid_and_invalid():
    row = SquatRow(category=CATEGORY_PIPE, severity="high", surface=SURFACE_OBJECT, message="m", addr=0x10, api="a", kind="pipe")
    assert row.sort_key()[0] == 0  # high is first
    with pytest.raises(ValueError):
        SquatRow(category="bogus", severity="high", surface=SURFACE_OBJECT, message="m")
    with pytest.raises(ValueError):
        SquatRow(category=CATEGORY_PIPE, severity="severe", surface=SURFACE_OBJECT, message="m")
    with pytest.raises(ValueError):
        SquatRow(category=CATEGORY_PIPE, severity="high", surface="nope", message="m")
    with pytest.raises(ValueError):  # surface does not match category
        SquatRow(category=CATEGORY_PIPE, severity="high", surface=SURFACE_ENDPOINT, message="m")
    with pytest.raises(ValueError):
        SquatRow(category=CATEGORY_EPM, severity="high", surface=SURFACE_ENDPOINT, message="")
    with pytest.raises(ValueError):
        SquatRow(category=CATEGORY_EPM, severity="high", surface=SURFACE_ENDPOINT, message="x" * (MAX_MESSAGE + 1))
    with pytest.raises(ValueError):
        SquatRow(category=CATEGORY_EPM, severity="high", surface=SURFACE_ENDPOINT, message="line\nbreak")
    with pytest.raises(TypeError):
        SquatRow(category=CATEGORY_EPM, severity="high", surface=SURFACE_ENDPOINT, message=5)
    with pytest.raises(ValueError):
        SquatRow(category=CATEGORY_EPM, severity="high", surface=SURFACE_ENDPOINT, message="m", addr=-1)


def test_squatrow_sort_key_orders_by_severity_then_category():
    high = SquatRow(category=CATEGORY_EPM, severity="high", surface=SURFACE_ENDPOINT, message="m", addr=0x10)
    low = SquatRow(category=CATEGORY_OBJECT, severity="low", surface=SURFACE_OBJECT, message="m", addr=0x5)
    assert sorted([low, high], key=SquatRow.sort_key)[0] is high


def test_report_valid_and_invalid():
    row = SquatRow(category=CATEGORY_PIPE, severity="high", surface=SURFACE_OBJECT, message="m")
    report = Report(rows=(row,), registration_count=1, object_count=2, fixed_endpoint_count=0, dynamic_endpoint_count=1)
    assert report.by_category()[CATEGORY_PIPE] == 1
    assert report.by_category()[CATEGORY_EPM] == 0
    assert report.by_severity()["high"] == 1 and report.by_severity()["low"] == 0
    with pytest.raises(TypeError):
        Report(rows=[row])
    with pytest.raises(TypeError):
        Report(rows=(1,))
    with pytest.raises(ValueError):
        Report(registration_count=-1)
    with pytest.raises(TypeError):
        Report(truncated=("ok", 5))
    with pytest.raises(TypeError):
        Report(clean="yes")


def test_constants_are_disjoint_and_ordered():
    assert set(model.CATEGORIES) == {CATEGORY_EPM, CATEGORY_PIPE, CATEGORY_OBJECT}
    assert model.SEVERITIES == ("high", "medium", "low")
    assert set(model.SURFACES) == {SURFACE_ENDPOINT, SURFACE_OBJECT}


@pytest.mark.parametrize(
    "label, expected",
    [
        ("_CreateNamedPipeW@32", "createnamedpipew"),
        ("__imp__RpcEpRegisterW@16", "rpcepregisterw"),
        ("__imp__RpcServerUseProtseqEpW@16", "rpcserveruseprotseqepw"),
        ("@CreateEventW@16", "createeventw"),
        ("rpcrt4.dll!_RpcServerUseProtseqW@12", "rpcserveruseprotseqw"),
        ("__imp_CreateMutexW", "createmutexw"),
        ("Ns::CreateNamedPipeW", "createnamedpipew"),
    ],
)
def test_normalize_callee_strips_stdcall_and_fastcall_decoration(label, expected):
    """An x86 '@<bytes>' suffix is removed, not kept as the identifier (A-A3)."""
    assert model.normalize_callee(label) == expected


def test_decorated_x86_names_are_classified():
    from endpoint_object_squattability.core.objsites import obj_kind
    from endpoint_object_squattability.core.regsites import reg_api_kind

    assert obj_kind("_CreateNamedPipeW@32") == OBJ_PIPE
    assert reg_api_kind("__imp__RpcServerUseProtseqEpW@16") == "use_protseq_ep"
    assert reg_api_kind("_RpcEpRegisterNoReplace@16") == "ep_register_no_replace"
    assert model.normalize_callee("@8") == "8"  # no identifier before the suffix: left as is


def test_work_budget_permits_exactly_n_operations():
    """WorkBudget(N) runs N unit operations, not N - 1 (A-A7)."""
    for limit in (1, 2, 7):
        budget = WorkBudget(limit)
        assert [budget.spend() for _ in range(limit + 2)] == [True] * limit + [False, False]
        assert budget.exhausted is True
    budget = WorkBudget(5)
    assert budget.spend(5) is True and budget.exhausted is False
    assert budget.spend(1) is False and budget.exhausted is True


def test_report_lower_bound_flags_are_validated():
    with pytest.raises(TypeError):
        Report(registrations_lower_bound="yes")
    with pytest.raises(TypeError):
        Report(endpoints_lower_bound=1)
    assert Report().complete is True
    assert Report(truncated=("x",)).complete is False
