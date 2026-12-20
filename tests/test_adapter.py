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
