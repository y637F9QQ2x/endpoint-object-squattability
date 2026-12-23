"""The Binary Ninja adapter: name classification and fact gathering from the High Level IL."""

from __future__ import annotations

import binaryninja as bn
import pytest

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
    # the SECURITY_ATTRIBUTES at 0x7000 carries a non-NULL lpSecurityDescriptor (offset 8)
    view.map_data(0x7000, (24).to_bytes(8, "little") + (0x9000).to_bytes(8, "little") + bytes(8))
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


# --------------------------------------------------------------------------- additional layouts


def _sa(descriptor, size=8):
    """A SECURITY_ATTRIBUTES image: nLength, lpSecurityDescriptor at pointer alignment, bInheritHandle."""
    return (3 * size).to_bytes(size, "little") + descriptor.to_bytes(size, "little") + (1).to_bytes(size, "little")


def test_build_facts_reads_the_documented_layouts_of_the_added_calls():
    view = bn.BinaryView()
    mailslot = [_ptr(0x5000), _const(0), _const(0), _const(0)]  # CreateMailslotW(name, ..., lpSA=NULL)
    from_app = [_const(0), _const(0), _const(4), _const(0x1000), _const(0)]  # FromApp: SA 1, name 4 (NULL)
    mapping2 = [_const(0), _var_param(), _const(0), _const(4), _const(0), _const(0), _ptr(0x5100), _const(0), _const(0)]
    sem_a = [_const(0), _const(0), _const(1), _ptr(0x5200), _const(0), _const(0)]
    facts = _facts(
        view,
        _call(view, "CreateMailslotW", 0x10, 0x900, mailslot),
        _call(view, "CreateFileMappingFromApp", 0x14, 0x901, from_app),
        _call(view, "CreateFileMapping2", 0x18, 0x902, mapping2),
        _call(view, "CreateSemaphoreExA", 0x1C, 0x903, sem_a),
    )
    by_addr = {o["addr"]: o for o in facts["objects"]}
    assert by_addr[0x10]["kind"] == "other" and by_addr[0x10]["security"] == SD_NULL
    assert by_addr[0x10]["anonymous"] is False
    assert by_addr[0x14]["kind"] == "section" and by_addr[0x14]["anonymous"] is True
    assert by_addr[0x14]["security"] == SD_NULL
    assert by_addr[0x18]["security"] == SD_UNKNOWN and by_addr[0x18]["anonymous"] is False
    assert by_addr[0x1C]["kind"] == "semaphore" and by_addr[0x1C]["anonymous"] is False


def _var_param(index=7):
    return bn.HighLevelILVar(_var(index))


def test_layout_table_covers_every_a_and_w_twin_it_lists():
    for name in adapter.OBJECT_PARAM_LAYOUT:
        if name.endswith("w") and name[:-1] + "a" in adapter.OBJECT_PARAM_LAYOUT:
            assert adapter.OBJECT_PARAM_LAYOUT[name] == adapter.OBJECT_PARAM_LAYOUT[name[:-1] + "a"]
    for name in ("createsemaphoreexa", "createwaitabletimerexa", "createfilemappingnumaa", "createmailslota"):
        assert name in adapter.OBJECT_PARAM_LAYOUT


# --------------------------------------------------------------------------- SECURITY_ATTRIBUTES resolution


def _event_with_sa(view, sa_addr, site=0x30, target=0x903):
    return _call(view, "CreateEventW", site, target, [_ptr(sa_addr), _const(0), _const(0), _ptr(0x8000)])


def test_constant_sa_with_null_descriptor_in_read_only_data_is_null():
    view = bn.BinaryView()
    view.map_data(0x7000, _sa(0), writable=False)
    (obj,) = _facts(view, _event_with_sa(view, 0x7000))["objects"]
    assert obj["security"] == SD_NULL


def test_constant_sa_with_null_descriptor_in_writable_data_is_unknown():
    view = bn.BinaryView()
    view.map_data(0x7000, _sa(0), writable=True)
    (obj,) = _facts(view, _event_with_sa(view, 0x7000))["objects"]
    assert obj["security"] == SD_UNKNOWN


def test_constant_sa_with_a_descriptor_is_present_even_in_writable_data():
    view = bn.BinaryView()
    view.map_data(0x7000, _sa(0x9000), writable=True)
    (obj,) = _facts(view, _event_with_sa(view, 0x7000))["objects"]
    assert obj["security"] == SD_PRESENT


def test_constant_sa_on_a_32_bit_view_reads_offset_4():
    view = bn.BinaryView(address_size=4)
    view.map_data(0x7000, _sa(0, size=4), writable=False)
    view.map_data(0x7100, _sa(0x9000, size=4), writable=False)
    facts = _facts(view, _event_with_sa(view, 0x7000), _event_with_sa(view, 0x7100, site=0x34, target=0x904))
    by_addr = {o["addr"]: o for o in facts["objects"]}
    assert by_addr[0x30]["security"] == SD_NULL and by_addr[0x34]["security"] == SD_PRESENT


def test_unreadable_or_short_sa_is_unknown():
    view = bn.BinaryView()
    view.map_data(0x7100, bytes(12))  # the descriptor field is cut short
    facts = _facts(view, _event_with_sa(view, 0x7000), _event_with_sa(view, 0x7100, site=0x34, target=0x904))
    assert {o["security"] for o in facts["objects"]} == {SD_UNKNOWN}


class _OddView:
    """A view whose memory accessors misbehave, to prove the SA read never raises."""

    def __init__(self, address_size=8, readable=True, data=bytes(8), writable=None, endianness=None):
        self._address_size = address_size
        self._readable = readable
        self._data = data
        self._writable = writable
        if endianness is not None:
            self.endianness = endianness

    @property
    def address_size(self):
        if isinstance(self._address_size, Exception):
            raise self._address_size
        return self._address_size

    def is_offset_readable(self, addr):
        if isinstance(self._readable, Exception):
            raise self._readable
        return self._readable

    def read(self, addr, length):
        if length == 4:  # the nLength header (the 64-bit field reads are 8 bytes): a valid size
            order = "big" if getattr(getattr(self, "endianness", None), "name", "") == "BigEndian" else "little"
            return (24).to_bytes(4, order)
        return self._data

    def is_offset_writable(self, addr):
        if self._writable is None:
            raise RuntimeError("no segment")
        return self._writable


def test_sa_read_failures_fall_back_to_unknown():
    assert adapter._attributes_posture(_OddView(address_size=RuntimeError("x")), 0x10) == SD_UNKNOWN
    assert adapter._attributes_posture(_OddView(address_size=2), 0x10) == SD_UNKNOWN
    assert adapter._attributes_posture(_OddView(readable=RuntimeError("x")), 0x10) == SD_UNKNOWN
    assert adapter._attributes_posture(_OddView(readable=False), 0x10) == SD_UNKNOWN
    assert adapter._attributes_posture(_OddView(data="notbytes"), 0x10) == SD_UNKNOWN
    assert adapter._attributes_posture(_OddView(writable=None), 0x10) == SD_UNKNOWN
    assert adapter._attributes_posture(_OddView(writable=False), 0x10) == SD_NULL
    view = bn.BinaryView()
    view.map_data(0x7000, _sa(0))
    view.fail_reads = True
    assert adapter._attributes_posture(view, 0x7000) == SD_UNKNOWN


def test_sa_read_honours_a_big_endian_view():
    class _Big:
        name = "BigEndian"

    data = (0x9000).to_bytes(8, "big")
    assert adapter._attributes_posture(_OddView(data=data, writable=False, endianness=_Big()), 0) == SD_PRESENT
    little = (1 << 56).to_bytes(8, "big")  # zero in its low bytes only when read big-endian
    assert adapter._attributes_posture(_OddView(data=little, writable=False), 0) == SD_PRESENT


# --------------------------------------------------------------------------- native ObjectAttributes


def test_native_call_with_null_object_attributes_is_anonymous():
    view = bn.BinaryView()
    facts = _facts(
        view,
        _call(view, "NtCreateEvent", 0x10, 0x900, [_var_param(1), _const(0x1F0003), _const(0), _const(0), _const(0)]),
        _call(view, "ZwAlpcCreatePort", 0x14, 0x901, [_var_param(2), _const(0), _var_param(3)]),
        _call(view, "NtCreateSection", 0x18, 0x902, [_var_param(4), _const(0xF001F), _var_param(5)]),
        _call(view, "NtCreateMutant", 0x1C, 0x903, [_var_param(6), _const(0x1F0001)]),  # OA operand missing
        _call(view, "NtAlpcCreatePort", 0x20, 0x904, [_var_param(7), _ptr(0x6000), _const(0)]),
    )
    by_addr = {o["addr"]: o for o in facts["objects"]}
    assert by_addr[0x10]["anonymous"] is True and by_addr[0x14]["anonymous"] is True
    for addr in (0x18, 0x1C, 0x20):
        assert "anonymous" not in by_addr[addr] and by_addr[addr]["security"] == SD_UNKNOWN
    from endpoint_object_squattability.core.report import analyze

    rows = analyze(facts).rows
    assert {row.addr for row in rows} == {0x18, 0x1C, 0x20}  # the anonymous objects are not reported


def test_native_object_attributes_index_table():
    assert adapter.NATIVE_OA_INDEX["ntalpccreateport"] == 1
    assert adapter.NATIVE_OA_INDEX["zwcreateport"] == 1
    assert adapter.NATIVE_OA_INDEX["ntcreateevent"] == 2
    assert adapter.NATIVE_OA_INDEX["zwcreatetimer2"] == 2
    assert adapter.NATIVE_OA_INDEX["ntcreatenamedpipefile"] == 2
    assert "alpccreateport" not in adapter.NATIVE_OA_INDEX


# --------------------------------------------------------------------------- reference-driven scan


def _mixed_view():
    view = bn.BinaryView()
    pipe = [_ptr(0x5000)] + [_const(3)] * 7
    callers = [
        bn.HighLevelILBlock([_call(view, "CreateNamedPipeW", 0x10, 0x900, pipe)]),
        bn.HighLevelILBlock([_call(view, "printf", 0x20, 0x901)]),
        bn.HighLevelILBlock(
            [bn.HighLevelILVarInit(_var(0), _call(view, "RpcEpRegisterW", 0x30, 0x902), address=0x30)]
        ),
        bn.HighLevelILBlock([_call(view, "CreateEventW", 0x40, 0x903, [_const(0)] * 4)]),
        bn.HighLevelILBlock([_call(view, "strlen", 0x50, 0x904)]),
    ]
    for index, root in enumerate(callers):
        view.add_function(0x1000 + index * 0x100, f"f{index}", bn.HighLevelILFunction(root=root))
    return view


def test_reference_driven_scan_matches_the_full_walk(monkeypatch):
    view = _mixed_view()
    driven = adapter.build_facts(view)
    monkeypatch.setattr(adapter, "_referencing_starts", lambda bv, *args: None)
    full = adapter.build_facts(view)
    assert driven == full
    assert sorted(o["addr"] for o in driven["objects"]) == [0x10, 0x40]
    assert [r["api"] for r in driven["registrations"]] == ["RpcEpRegisterW"]


def test_reference_driven_scan_walks_only_referencing_functions(monkeypatch):
    view = _mixed_view()
    walked = []
    original = adapter._call_instructions

    def _record(func, budget):
        walked.append(func.name)
        return original(func, budget)

    monkeypatch.setattr(adapter, "_call_instructions", _record)
    adapter.build_facts(view)
    assert walked == ["f0", "f2", "f3"]
    assert sorted(view.code_ref_calls) == [0x900, 0x902, 0x903]


def test_a_tracked_name_on_a_second_symbol_still_selects_its_callers():
    view = bn.BinaryView()
    view.define_extra_symbol(0x900, "CreateMutexW")  # get_symbol_at returns the untracked first name
    root = bn.HighLevelILBlock([_call(view, "CreateEventW", 0x10, 0x901, [_const(0)] * 4)])
    view.add_function(0x1000, "f", bn.HighLevelILFunction(root=root))
    view.define_symbol(0x900, "j_thunk")
    assert adapter._referencing_starts(view) == {0x1000}


@pytest.mark.parametrize("failure", ["fail_symbols", "fail_code_refs"])
def test_reference_lookup_failure_falls_back_to_the_full_walk(failure, monkeypatch):
    view = _mixed_view()
    setattr(view, failure, True)
    assert adapter._referencing_starts(view) is None
    walked = []
    original = adapter._call_instructions
    monkeypatch.setattr(adapter, "_call_instructions", lambda func, budget: walked.append(func.name) or original(func, budget))
    facts = adapter.build_facts(view)
    assert len(walked) == 5 and sorted(o["addr"] for o in facts["objects"]) == [0x10, 0x40]


def test_no_tracked_symbol_walks_every_function():
    view = bn.BinaryView()
    view.add_function(0x1000, "a")
    view.add_function(0x2000, "b")
    assert adapter._referencing_starts(view) is None
    assert [f.name for f in adapter._scan_functions(view)] == ["a", "b"]


def test_a_function_whose_start_cannot_be_read_is_kept(monkeypatch):
    class _NoStart:
        name = "nostart"
        hlil = None

        @property
        def start(self):
            return None

    view = _mixed_view()
    monkeypatch.setattr(adapter, "_functions", lambda bv: [_NoStart()] + list(bv.functions))
    names = [f.name for f in adapter._scan_functions(view)]
    assert names == ["nostart", "f0", "f2", "f3"]



# --------------------------------------------------------------------------- containing function names


def test_site_functions_names_the_containing_function():
    view = _mixed_view()
    names = adapter.site_functions(view, [0x10, 0x40, 0x40, None, 0x9999])
    assert names == {0x10: "f0", 0x40: "f3"}


def test_site_functions_tolerates_a_failing_lookup():
    class _Broken:
        def get_functions_containing(self, addr):
            raise RuntimeError("no analysis")

    assert adapter.site_functions(_Broken(), [0x10]) == {}


# --------------------------------------------------------------------------- review fixes


def _tracked_view(count):
    """``count`` functions, each calling its own tracked import (one symbol per function)."""
    view = bn.BinaryView()
    for index in range(count):
        root = bn.HighLevelILBlock([_call(view, "CreateEventW", 0x10 + index, 0x900 + index, [_const(0)] * 4)])
        view.add_function(0x1000 + index * 0x100, f"f{index}", bn.HighLevelILFunction(root=root))
    return view


def test_reference_pre_pass_honours_cancellation_before_any_code_reference():
    view = _tracked_view(3)
    with pytest.raises(adapter.ScanCancelled):
        adapter.build_facts(view, progress=lambda text: None, cancelled=lambda: True)
    assert view.code_ref_calls == []  # nothing of the pre-pass ran after the cancellation


def test_reference_pre_pass_is_cancellable_between_tracked_symbols():
    view = _tracked_view(adapter.PROGRESS_EVERY + 2)
    def cancelled():
        return len(view.code_ref_calls) >= adapter.PROGRESS_EVERY

    with pytest.raises(adapter.ScanCancelled, match="tracked symbol"):
        adapter.build_facts(view, cancelled=cancelled)
    assert len(view.code_ref_calls) == adapter.PROGRESS_EVERY  # stopped before the next target


def test_reference_pre_pass_reports_progress():
    view = _tracked_view(adapter.PROGRESS_EVERY + 1)
    lines = []
    adapter.build_facts(view, progress=lines.append, cancelled=lambda: False)
    total = adapter.PROGRESS_EVERY + 1
    assert f"reading symbol 1 of {total}" in lines
    assert f"reading symbol {adapter.PROGRESS_EVERY + 1} of {total}" in lines
    assert f"finding references to tracked symbol 1 of {total}" in lines
    assert lines.index(f"reading symbol 1 of {total}") < lines.index(f"scanning function 1 of {total}")


def test_zeroed_or_wrong_length_sa_bytes_are_unknown():
    """Read-only bytes that are not a SECURITY_ATTRIBUTES (nLength != 3 pointer widths) prove nothing."""
    view = bn.BinaryView()
    view.map_data(0x7000, bytes(24))  # all zero: nLength 0
    view.map_data(0x7100, (12).to_bytes(8, "little") + bytes(16))  # the 32-bit size on a 64-bit view
    view.map_data(0x7200, (0x41414141).to_bytes(8, "little") + (0x9000).to_bytes(8, "little") + bytes(8))
    facts = _facts(
        view,
        _event_with_sa(view, 0x7000),
        _event_with_sa(view, 0x7100, site=0x34, target=0x904),
        _event_with_sa(view, 0x7200, site=0x38, target=0x905),
    )
    assert {o["addr"]: o["security"] for o in facts["objects"]} == {0x30: SD_UNKNOWN, 0x34: SD_UNKNOWN, 0x38: SD_UNKNOWN}


def test_sa_with_the_right_length_on_each_width_is_judged():
    view32 = bn.BinaryView(address_size=4)
    view32.map_data(0x7000, (12).to_bytes(4, "little") + bytes(8))
    assert adapter._attributes_posture(view32, 0x7000) == SD_NULL
    view32.map_data(0x7100, (24).to_bytes(4, "little") + bytes(8))  # the 64-bit size on a 32-bit view
    assert adapter._attributes_posture(view32, 0x7100) == SD_UNKNOWN
    view = bn.BinaryView()
    view.map_data(0x7000, bytes(2))  # nLength cut short
    assert adapter._attributes_posture(view, 0x7000) == SD_UNKNOWN


def test_pipe_max_instances_is_read_from_the_fourth_operand():
    view = bn.BinaryView()
    single = [_ptr(0x5000), _const(3), _const(0), _const(1)] + [_const(0)] * 4
    computed = [_ptr(0x5000), _const(3), _const(0), _var_param(2)] + [_const(0)] * 4
    oversized = [_ptr(0x5000), _const(3), _const(0), _const(1 << 40)] + [_const(0)] * 4
    facts = _facts(
        view,
        _call(view, "CreateNamedPipeW", 0x10, 0x900, single),
        _call(view, "CreateNamedPipeA", 0x14, 0x901, computed),
        _call(view, "CreateNamedPipeW", 0x18, 0x902, oversized),
        _call(view, "CreateEventW", 0x1C, 0x903, [_const(0), _const(0), _const(0), _const(1)]),
    )
    by_addr = {o["addr"]: o for o in facts["objects"]}
    assert by_addr[0x10]["max_instances"] == 1
    for addr in (0x14, 0x18, 0x1C):
        assert "max_instances" not in by_addr[addr]
    from endpoint_object_squattability.core.report import analyze

    analyze(facts)  # the new fact is accepted by the core
