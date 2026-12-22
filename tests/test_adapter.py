"""The Binary Ninja adapter: name classification and fact gathering from the High Level IL."""

from __future__ import annotations

import binaryninja as bn

from endpoint_object_squattability import bn_adapter as adapter
from endpoint_object_squattability.core.model import SD_NULL, SD_PRESENT, SD_UNKNOWN


def _const(value, addr=0):
    return bn.HighLevelILConst(constant=value, address=addr)


def _ptr(value, addr=0):
    return bn.HighLevelILConstPtr(constant=value, address=addr)


def _call(view, name, site_addr, target_addr, params=None):
    view.define_symbol(target_addr, name)
    dest = _ptr(target_addr, site_addr)
    return bn.HighLevelILCall(dest, list(params or []), address=site_addr)


def _facts(view, *calls):
    root = bn.HighLevelILBlock(list(calls))
    view.add_function(0x1000, "f", bn.HighLevelILFunction(root=root))
    return adapter.build_facts(view)


def test_normalize_strips_decoration():
    assert adapter._normalize("__imp_RpcEpRegister") == "rpcepregister"
    assert adapter._normalize("rpcrt4.dll!RpcServerUseProtseq") == "rpcserveruseprotseq"
    assert adapter._normalize("Ns::CreateNamedPipeW") == "createnamedpipew"


def test_callee_name_direct_and_indirect():
    view = bn.BinaryView()
    direct = _call(view, "CreateMutexW", 0x10, 0x900)
    assert adapter.callee_name(view, direct) == "CreateMutexW"
    indirect = bn.HighLevelILCall(bn.HighLevelILVar(bn.Variable(bn.VariableSourceType.StackVariableSourceType, 0, 0)), [])
    assert adapter.callee_name(view, indirect) is None


def test_build_facts_registrations_and_objects():
    view = bn.BinaryView()
    facts = _facts(
        view,
        _call(view, "RpcServerUseAllProtseqs", 0x10, 0x900),
        _call(view, "RpcEpRegisterNoReplace", 0x14, 0x901),
    )
    assert [r["api"] for r in facts["registrations"]] == ["RpcServerUseAllProtseqs", "RpcEpRegisterNoReplace"]
    assert all(r["endpoint_posture"] == "unknown" for r in facts["registrations"])
    assert facts["objects"] == []


def test_build_facts_pipe_flags_and_name():
    view = bn.BinaryView()
    params = [_const(0x40000003) for _ in range(8)]  # dwOpenMode, no FIRST_PIPE_INSTANCE (0x80000)
    params[0] = _ptr(0x5000)  # named pipe
    facts = _facts(view, _call(view, "CreateNamedPipeW", 0x20, 0x902, params))
    (obj,) = facts["objects"]
    assert obj["kind"] == "pipe" and obj["flags"] == 0x40000003
    assert obj.get("anonymous") is False


def test_build_facts_security_null_present_unknown():
    view = bn.BinaryView()
    null_sa = [_const(0), _const(0), _const(0), _const(0)]  # CreateEventW: sd at index 0 is NULL
    present_sa = [_ptr(0x7000), _const(0), _const(0), _ptr(0x8000)]  # sd present, name present
    facts = _facts(
        view,
        _call(view, "CreateEventW", 0x30, 0x903, null_sa),
        _call(view, "CreateEventW", 0x34, 0x904, present_sa),
        _call(view, "NtCreateEvent", 0x38, 0x905),  # no fixed layout -> unknown
    )
    by_addr = {o["addr"]: o for o in facts["objects"]}
    assert by_addr[0x30]["security"] == SD_NULL
    assert by_addr[0x30].get("anonymous") is True  # NULL name
    assert by_addr[0x34]["security"] == SD_PRESENT
    assert by_addr[0x38]["security"] == SD_UNKNOWN


def test_build_facts_semaphore_ex_name_operand_index():
    """CreateSemaphoreEx(W) carries the name at param 3, after the two counts (finding 9).

    Reading it at param 1 would misread the (zero) initial-count as a NULL name and wrongly
    mark the semaphore anonymous, suppressing the finding.
    """
    view = bn.BinaryView()
    # CreateSemaphoreExW(lpAttributes=NULL, lInitialCount=0, lMaximumCount=10, lpName=ptr,
    # dwFlags=0, dwDesiredAccess=0)
    params = [_const(0), _const(0), _const(10), _ptr(0x5000), _const(0), _const(0)]
    facts = _facts(view, _call(view, "CreateSemaphoreExW", 0x40, 0x910, params))
    (obj,) = facts["objects"]
    assert obj["kind"] == "semaphore"
    assert obj["security"] == SD_NULL  # security attributes at param 0 is NULL
    assert obj.get("anonymous") is False  # the name at param 3 is a (non-NULL) pointer


def test_build_facts_dedupes_by_address_and_skips_indirect():
    view = bn.BinaryView()
    root = bn.HighLevelILBlock(
        [
            _call(view, "RpcEpRegister", 0x40, 0x900),
            _call(view, "RpcEpRegister", 0x40, 0x900),  # same address: one fact
            bn.HighLevelILCall(bn.HighLevelILVar(bn.Variable(bn.VariableSourceType.StackVariableSourceType, 1, 1)), [], address=0x44),
        ]
    )
    view.add_function(0x1000, "f", bn.HighLevelILFunction(root=root))
    facts = adapter.build_facts(view)
    assert len(facts["registrations"]) == 1


def test_const_int_rejects_non_constants():
    assert adapter._const_int(_const(5)) == 5
    assert adapter._const_int(_ptr(0x1000)) == 0x1000
    assert adapter._const_int(bn.HighLevelILVar(bn.Variable(bn.VariableSourceType.StackVariableSourceType, 0, 0))) is None
    assert adapter._const_int(None) is None


def test_read_string_guards_bad_values():
    view = bn.BinaryView()
    assert adapter._read_string(view, 0x1000) == ""  # the fake view has no strings


def test_node_budget_stops_the_walk():
    budget = adapter._NodeBudget(2)
    assert budget.tick() is True
    assert budget.tick() is False


def test_view_name_falls_back():
    assert adapter.view_name(object()) == "binary view"


def test_show_report_logs_without_ui():
    view = bn.BinaryView()
    adapter.show_report(view, "T", "# md", "plain")
    assert view.reports == []
    assert any("plain" in text for text in bn.logs("info"))


def _var(index=0):
    return bn.Variable(bn.VariableSourceType.StackVariableSourceType, index, index)


def test_fake_instructions_are_statement_level_like_the_real_api():
    """The fake must not flatten sub-expressions, or nested calls would pass by accident (B-B1)."""
    view = bn.BinaryView()
    call = _call(view, "CreateEventW", 0x10, 0x900)
    init = bn.HighLevelILVarInit(_var(), call, address=0x10)
    hlil = bn.HighLevelILFunction(root=bn.HighLevelILBlock([init]))
    assert hlil.instructions == [init]


def test_build_facts_finds_assigned_conditional_and_nested_calls():
    """Calls that are an initializer, an assignment source, an if condition or another call's
    argument are all mapped (B-B1)."""
    view = bn.BinaryView()
    pipe_params = [_const(3) for _ in range(8)]
    pipe_params[0] = _ptr(0x5000)
    nested_pipe = _call(view, "CreateNamedPipeW", 0x40, 0x903, pipe_params)
    root = bn.HighLevelILBlock(
        [
            bn.HighLevelILVarInit(_var(0), _call(view, "CreateEventW", 0x10, 0x900, [_const(0)] * 4), address=0x10),
            bn.HighLevelILAssign(bn.HighLevelILVar(_var(1)), _call(view, "RpcServerUseProtseqW", 0x20, 0x901), address=0x20),
            bn.HighLevelILIf(
                bn.HighLevelILCmpE(_call(view, "RpcEpRegister", 0x30, 0x902), _const(0)),
                bn.HighLevelILBlock([_call(view, "CreateMutexW", 0x34, 0x904, [_const(0)] * 3)]),
                address=0x30,
            ),
            _call(view, "CloseHandle", 0x40, 0x905, [nested_pipe]),
        ]
    )
    view.add_function(0x1000, "f", bn.HighLevelILFunction(root=root))
    facts = adapter.build_facts(view)
    assert sorted(r["api"] for r in facts["registrations"]) == ["RpcEpRegister", "RpcServerUseProtseqW"]
    objects = {o["api"]: o for o in facts["objects"]}
    assert set(objects) == {"CreateEventW", "CreateMutexW", "CreateNamedPipeW"}
    assert objects["CreateNamedPipeW"]["flags"] == 3
    assert "truncated" not in facts


def test_node_budget_exhaustion_is_reported_not_silent(monkeypatch):
    """Functions left unscanned by the node cap produce a truncation note (B-B3)."""
    monkeypatch.setattr(adapter, "MAX_NODES", 4)
    view = bn.BinaryView()
    for index in range(3):
        root = bn.HighLevelILBlock([_call(view, "CreateMutexW", 0x10 + index, 0x900 + index, [_const(0)] * 3)])
        view.add_function(0x1000 + index * 0x100, f"f{index}", bn.HighLevelILFunction(root=root))
    facts = adapter.build_facts(view)
    (note,) = facts["truncated"]
    assert "node budget" in note and "of 3 function(s) were not fully scanned" in note
    from endpoint_object_squattability.core.report import analyze, text_report

    report = analyze(facts)
    assert report.complete is False and report.objects_lower_bound is True
    assert "at least" in text_report(report)


def test_build_facts_reports_progress_and_honours_cancellation():
    view = bn.BinaryView()
    for index in range(adapter.PROGRESS_EVERY + 1):
        view.add_function(0x1000 + index, f"f{index}")
    lines = []
    adapter.build_facts(view, progress=lines.append, cancelled=lambda: False)
    assert lines and lines[0].startswith("scanning function 1 of")
    import pytest

    with pytest.raises(adapter.ScanCancelled):
        adapter.build_facts(view, progress=lines.append, cancelled=lambda: True)


def test_show_report_logs_and_shows_with_ui_on_the_main_thread():
    """The map is written to the log in the UI too (D-D1); the report goes via the main thread (B-B2)."""
    bn.UI_ENABLED = True
    view = bn.BinaryView()
    adapter.show_report(view, "T", "# md", "plain")
    assert view.reports == [("T", "# md", "plain")]
    assert any("plain" in text for text in bn.logs("info"))
    assert bn.MAIN_THREAD_CALLS
