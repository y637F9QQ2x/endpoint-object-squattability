"""Binary Ninja glue: gather the endpoint-registration and named-object creation facts of a
binary view and hand them to the pure core, which makes every squattability decision.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.  Everything
here only *collects* facts from Binary Ninja objects (each function's High Level IL, the
callee names resolved from the symbol at a direct call's target, and the constant operands
of the tracked creation calls) and passes them to the core.  The core never sees a Binary
Ninja object or a byte.

The collection is deliberately conservative: a flag or security-descriptor operand is read
only when it resolves to a constant at the call site; anything computed through a variable
is left unresolved (``None`` flags, ``unknown`` security) so the core reports a low-severity
review row.  A constant ``SECURITY_ATTRIBUTES`` pointer is followed into the view to read
its ``lpSecurityDescriptor`` field.  Only the functions that reference a tracked callee
(found through the symbols and their code references) have their High Level IL walked;
when no tracked symbol exists the whole view is walked.  A caller that resolves the
operands with its own dataflow analysis (for example a backward slice or a value-set
analysis) can pass the same facts with more operands resolved.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

import binaryninja as bn

from .core.model import EP_UNKNOWN, MAX_INSTANCES, OBJ_PORT, SD_NULL, SD_PRESENT, SD_UNKNOWN, normalize_callee
from .core.objsites import NATIVE_KINDS, obj_kind
from .core.regsites import reg_api_kind

__all__ = [
    "LOGGER_NAME",
    "NATIVE_OA_INDEX",
    "OBJECT_PARAM_LAYOUT",
    "PIPE_MAX_INSTANCES_INDEX",
    "ScanCancelled",
    "build_facts",
    "callee_name",
    "function_name",
    "log",
    "show_report",
    "site_functions",
    "ui_enabled",
]

LOGGER_NAME = "Endpoint Object Squattability"
#: Hard cap on the High Level IL nodes walked across the whole view in one command.
MAX_NODES = 1 << 20

#: Parameter positions (0-based) of the (name, flags, security descriptor) operands for the
#: Win32 creation callees whose layout is fixed and documented.  ``None`` means the operand
#: is absent or is not resolvable at the call site (for example the Nt*/Alpc* calls that
#: carry it inside an OBJECT_ATTRIBUTES structure); the core then reports a review row.
OBJECT_PARAM_LAYOUT: Dict[str, Tuple[Optional[int], Optional[int], Optional[int]]] = {
    # api (normalized): (name_index, flags_index, security_descriptor_index)
    "createnamedpipe": (0, 1, 7),
    "createnamedpipea": (0, 1, 7),
    "createnamedpipew": (0, 1, 7),
    "createevent": (3, None, 0),
    "createeventa": (3, None, 0),
    "createeventw": (3, None, 0),
    "createeventex": (1, None, 0),
    "createeventexa": (1, None, 0),
    "createeventexw": (1, None, 0),
    "createmutex": (2, None, 0),
    "createmutexa": (2, None, 0),
    "createmutexw": (2, None, 0),
    "createmutexex": (1, None, 0),
    "createmutexexa": (1, None, 0),
    "createmutexexw": (1, None, 0),
    "createsemaphore": (3, None, 0),
    "createsemaphorea": (3, None, 0),
    "createsemaphorew": (3, None, 0),
    # CreateSemaphoreEx(lpAttributes, lInitialCount, lMaximumCount, lpName, dwFlags,
    # dwDesiredAccess): the name is the 4th parameter (index 3), after the two count
    # arguments, not the 2nd as in CreateEventEx/CreateMutexEx.
    "createsemaphoreex": (3, None, 0),
    "createsemaphoreexa": (3, None, 0),
    "createsemaphoreexw": (3, None, 0),
    "createwaitabletimer": (2, None, 0),
    "createwaitabletimera": (2, None, 0),
    "createwaitabletimerw": (2, None, 0),
    "createwaitabletimerex": (1, None, 0),
    "createwaitabletimerexa": (1, None, 0),
    "createwaitabletimerexw": (1, None, 0),
    "createfilemapping": (5, None, 1),
    "createfilemappinga": (5, None, 1),
    "createfilemappingw": (5, None, 1),
    "createfilemappingnumaa": (5, None, 1),
    "createfilemappingnumaw": (5, None, 1),
    # CreateFileMappingFromApp(hFile, SecurityAttributes, PageProtection, MaximumSize, Name)
    "createfilemappingfromapp": (4, None, 1),
    # CreateFileMapping2(File, SecurityAttributes, DesiredAccess, PageProtection,
    # AllocationAttributes, MaximumSize, Name, ExtendedParameters, ParameterCount)
    "createfilemapping2": (6, None, 1),
    # CreateMailslot(lpName, nMaxMessageSize, lReadTimeout, lpSecurityAttributes)
    "createmailslot": (0, None, 3),
    "createmailslota": (0, None, 3),
    "createmailslotw": (0, None, 3),
    "createjobobject": (1, None, 0),
    "createjobobjecta": (1, None, 0),
    "createjobobjectw": (1, None, 0),
}

#: Parameter position (0-based) of the ``nMaxInstances`` operand of the Win32 named-pipe
#: creation callees: ``CreateNamedPipe(lpName, dwOpenMode, dwPipeMode, nMaxInstances, ...)``.
PIPE_MAX_INSTANCES_INDEX: Dict[str, int] = {"createnamedpipe": 3, "createnamedpipea": 3, "createnamedpipew": 3}

#: Parameter position (0-based) of the ``POBJECT_ATTRIBUTES`` operand of the native creation
#: calls, for both the ``Nt*`` and the ``Zw*`` spelling.  The port calls take it second
#: (``NtAlpcCreatePort(PortHandle, ObjectAttributes, PortAttributes)``); every other call
#: takes it third, after the handle and the access mask (``NtCreateTimer2`` after its
#: reserved pointer).  Only a NULL constant is read from it: a NULL ObjectAttributes creates
#: an unnamed, private object.  Any other value leaves the name and descriptor unresolved.
NATIVE_OA_INDEX: Dict[str, int] = {
    prefix + stem: (1 if kind == OBJ_PORT else 2)
    for stem, kind in NATIVE_KINDS
    for prefix in ("nt", "zw")
}

_CALL_OPS = ("HLIL_CALL", "HLIL_TAILCALL")


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}.get(
        level, bn.log_info
    )
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:  # a UI probe must never break a command
        return False


def _normalize(name: object) -> str:
    """Reduce a callee label to its bare identifier via the shared core normalizer."""
    return normalize_callee(name)


def _op_name(node: Any) -> str:
    try:
        return node.operation.name
    except Exception:
        return ""


def _address(node: Any) -> Optional[int]:
    addr = getattr(node, "address", None)
    return addr if isinstance(addr, int) and not isinstance(addr, bool) and addr >= 0 else None


def callee_name(bv: Any, node: Any) -> Optional[str]:
    """The name of the function a direct call targets, or None for an indirect call."""
    dest = getattr(node, "dest", None)
    constant = getattr(dest, "constant", None)
    if not (isinstance(constant, int) and not isinstance(constant, bool)):
        return None
    try:
        symbol = bv.get_symbol_at(constant)
    except Exception:
        return None
    if symbol is None:
        return None
    return str(getattr(symbol, "short_name", None) or getattr(symbol, "name", "") or "") or None


def _params(node: Any) -> List[Any]:
    params = getattr(node, "params", None)
    if isinstance(params, list):
        return params
    for role, value, _type in _detailed_operands(node):
        if role == "params" and isinstance(value, list):
            return value
    return []


def _detailed_operands(node: Any) -> Tuple[Tuple[str, Any, str], ...]:
    try:
        return tuple(node.detailed_operands)
    except Exception:
        return ()


def _const_int(param: Any) -> Optional[int]:
    """The constant integer a parameter resolves to, or None when it is not a constant."""
    if param is None:
        return None
    if _op_name(param) not in ("HLIL_CONST", "HLIL_CONST_PTR"):
        return None
    value = getattr(param, "constant", None)
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _param_at(params: List[Any], index: Optional[int]) -> Any:
    if index is None or not (0 <= index < len(params)):
        return None
    return params[index]


def _attributes_posture(bv: Any, sa_addr: int) -> str:
    """The posture of a constant ``SECURITY_ATTRIBUTES`` pointer, read from the view.

    ``lpSecurityDescriptor`` follows the 32-bit ``nLength`` at pointer alignment (offset 8
    on 64-bit, 4 on 32-bit).  The bytes are judged only when ``nLength`` holds the
    structure size (three pointer widths: 24 on 64-bit, 12 on 32-bit); anything else is not
    recognizably a ``SECURITY_ATTRIBUTES`` and is :data:`SD_UNKNOWN`.  A non-NULL field is an
    explicit descriptor
    (:data:`SD_PRESENT`).  A NULL field in read-only data is :data:`SD_NULL` (the token
    default DACL).  A NULL field in writable data may be filled in at run time, and an
    unreadable field cannot be judged; both are :data:`SD_UNKNOWN`.  Never raises.
    """
    try:
        size = int(bv.address_size)
    except Exception:
        return SD_UNKNOWN
    if size not in (4, 8):
        return SD_UNKNOWN
    field = sa_addr + size
    try:
        if not bv.is_offset_readable(sa_addr) or not bv.is_offset_readable(field):
            return SD_UNKNOWN
        header = bv.read(sa_addr, 4)
        data = bv.read(field, size)
    except Exception:
        return SD_UNKNOWN
    if not isinstance(header, (bytes, bytearray)) or len(header) != 4:
        return SD_UNKNOWN
    if not isinstance(data, (bytes, bytearray)) or len(data) != size:
        return SD_UNKNOWN
    endianness = getattr(getattr(bv, "endianness", None), "name", "")
    order = "big" if endianness == "BigEndian" else "little"
    if int.from_bytes(bytes(header), order) != 3 * size:
        return SD_UNKNOWN  # nLength is not sizeof(SECURITY_ATTRIBUTES): not one
    value = int.from_bytes(bytes(data), order)
    if value != 0:
        return SD_PRESENT
    try:
        writable = bool(bv.is_offset_writable(field))
    except Exception:
        return SD_UNKNOWN
    return SD_UNKNOWN if writable else SD_NULL


def _security_posture(bv: Any, params: List[Any], index: Optional[int]) -> str:
    """Classify a ``SECURITY_ATTRIBUTES`` operand into a core posture.

    A NULL constant is :data:`SD_NULL`; a non-NULL constant pointer is read from the view
    (see :func:`_attributes_posture`); anything computed through a variable, and an absent
    operand position, is :data:`SD_UNKNOWN`.
    """
    if index is None:
        return SD_UNKNOWN
    param = _param_at(params, index)
    if param is None:
        return SD_UNKNOWN
    value = _const_int(param)
    if value is None:
        return SD_UNKNOWN
    return SD_NULL if value == 0 else _attributes_posture(bv, value)


def _read_string(bv: Any, addr: int) -> str:
    try:
        reference = bv.get_string_at(addr)
    except Exception:
        return ""
    value = getattr(reference, "value", None)
    if isinstance(value, str) and "\x00" not in value and "\r" not in value and "\n" not in value:
        return value[:1024]
    return ""


def _name_fact(bv: Any, params: List[Any], index: Optional[int]) -> Tuple[str, Optional[bool]]:
    """``(name, anonymous)`` for a name operand: NULL constant means anonymous."""
    if index is None:
        return "", None
    param = _param_at(params, index)
    if param is None:
        return "", None
    value = _const_int(param)
    if value is None:
        return "", None  # a computed name: unknown
    if value == 0:
        return "", True  # NULL name: an unnamed, private object
    return _read_string(bv, value), False


def _object_fact(bv: Any, name: str, kind: str, node: Any, addr: int) -> Dict[str, Any]:
    normalized = _normalize(name)
    layout = OBJECT_PARAM_LAYOUT.get(normalized)
    fact: Dict[str, Any] = {"api": name, "addr": addr, "kind": kind}
    if layout is None:
        fact["security"] = SD_UNKNOWN
        oa_index = NATIVE_OA_INDEX.get(normalized)
        if oa_index is not None and _const_int(_param_at(_params(node), oa_index)) == 0:
            fact["anonymous"] = True  # NULL ObjectAttributes: an unnamed, private object
        return fact
    name_index, flags_index, sd_index = layout
    params = _params(node)
    flags = _const_int(_param_at(params, flags_index))
    if flags is not None:
        fact["flags"] = flags
    max_instances = _const_int(_param_at(params, PIPE_MAX_INSTANCES_INDEX.get(normalized)))
    if max_instances is not None and max_instances <= MAX_INSTANCES:
        fact["max_instances"] = max_instances
    fact["security"] = _security_posture(bv, params, sd_index)
    object_name, anonymous = _name_fact(bv, params, name_index)
    if object_name:
        fact["name"] = object_name
    if anonymous is not None:
        fact["anonymous"] = anonymous
    return fact


class _NodeBudget:
    __slots__ = ("remaining",)

    def __init__(self, limit: int) -> None:
        self.remaining = limit

    def tick(self) -> bool:
        self.remaining -= 1
        return self.remaining > 0


def _functions(bv: Any) -> List[Any]:
    try:
        return list(bv.functions)
    except Exception:
        return []


#: Operands that hold nested statement bodies rather than sub-expressions.  The
#: statement-level ``instructions`` generator yields those nested statements on its own, so
#: the expression walk skips them (the same set ``HighLevelILInstruction.traverse`` skips
#: in its shallow mode).
_BODY_OPERANDS = frozenset({"true", "false", "body", "cases", "default"})
#: Functions scanned between two progress updates and cancellation polls.
PROGRESS_EVERY = 32


class ScanCancelled(Exception):
    """The user cancelled the scan; no partial map is reported."""


def _sub_expressions(node: Any) -> List[Any]:
    children: List[Any] = []
    for role, value, _type in _detailed_operands(node):
        if role in _BODY_OPERANDS:
            continue
        items = value if isinstance(value, list) else [value]
        for item in items:
            if isinstance(item, bn.HighLevelILInstruction):
                children.append(item)
    return children


def _call_instructions(func: Any, budget: _NodeBudget) -> Iterator[Any]:
    """Every call expression of ``func``: top-level and nested in a statement.

    ``HighLevelILFunction.instructions`` yields statement-level instructions only, so a
    call that is the source of an assignment or variable initialization, the condition of
    an ``if`` or the argument of another call is reached only by walking each statement's
    sub-expressions.  The walk is iterative (no recursion limit) and every visited node
    spends one unit of the node budget.
    """
    hlil = getattr(func, "hlil", None)
    if hlil is None:
        return
    try:
        instructions = list(hlil.instructions)
    except Exception:
        return
    for statement in instructions:
        stack = [statement]
        while stack:
            node = stack.pop()
            if not budget.tick():
                return
            if _op_name(node) in _CALL_OPS:
                yield node
            stack.extend(reversed(_sub_expressions(node)))


def _is_tracked(name: object) -> bool:
    return bool(name) and (reg_api_kind(name) is not None or obj_kind(name) is not None)


def _poll(
    index: int,
    total: int,
    what: str,
    progress: Optional[Callable[[str], None]],
    cancelled: Optional[Callable[[], bool]],
) -> None:
    """Every :data:`PROGRESS_EVERY` items: honour a cancellation, then report progress.

    ``what`` names the item (``"function"``, ``"symbol"``, ...).  A cancellation raises
    :class:`ScanCancelled`.
    """
    if index % PROGRESS_EVERY:
        return
    if cancelled is not None and cancelled():
        raise ScanCancelled(f"cancelled after {index} of {total} {what}(s)")
    if progress is not None:
        progress(f"{_PROGRESS_VERBS.get(what, 'scanning')} {what} {index + 1} of {total}")


_PROGRESS_VERBS = {"function": "scanning", "symbol": "reading", "tracked symbol": "finding references to"}


def _referencing_starts(
    bv: Any,
    progress: Optional[Callable[[str], None]] = None,
    cancelled: Optional[Callable[[], bool]] = None,
) -> Optional[set]:
    """The start addresses of the functions that reference a tracked callee symbol.

    Every symbol (import, import-address slot or function, thunks included) whose name is a
    tracked registration or creation callee is looked up, and the functions holding its
    code references are collected.  A tracked call resolves its callee from the symbol at
    the call target, so its function always references that symbol.  Returns ``None`` when
    no tracked symbol exists or the symbols or references cannot be read; the caller then
    walks every function.  ``progress`` and ``cancelled`` are served every
    :data:`PROGRESS_EVERY` symbols and tracked symbols, as in :func:`build_facts`.
    """
    if cancelled is not None and cancelled():
        raise ScanCancelled("cancelled before the symbols were read")
    try:
        symbols = list(bv.get_symbols())
    except Exception:
        return None
    targets = set()
    for index, symbol in enumerate(symbols):
        _poll(index, len(symbols), "symbol", progress, cancelled)
        names = (getattr(symbol, "short_name", None), getattr(symbol, "name", None))
        address = getattr(symbol, "address", None)
        if isinstance(address, int) and any(_is_tracked(str(name)) for name in names if name):
            targets.add(address)
    if not targets:
        return None
    starts = set()
    ordered = sorted(targets)
    for index, address in enumerate(ordered):
        _poll(index, len(ordered), "tracked symbol", progress, cancelled)
        try:
            references = list(bv.get_code_refs(address))
        except Exception:
            return None  # a partial reference set could miss sites: walk everything
        for reference in references:
            start = getattr(getattr(reference, "function", None), "start", None)
            if isinstance(start, int):
                starts.add(start)
    return starts


def _scan_functions(
    bv: Any,
    progress: Optional[Callable[[str], None]] = None,
    cancelled: Optional[Callable[[], bool]] = None,
) -> List[Any]:
    """The functions whose High Level IL the scan walks, in the view's function order.

    The symbol and code-reference pre-pass reports progress and honours a cancellation
    (:class:`ScanCancelled`) just like the walk itself.
    """
    functions = _functions(bv)
    starts = _referencing_starts(bv, progress, cancelled)
    if starts is None:
        return functions
    selected = []
    for func in functions:
        start = getattr(func, "start", None)
        if not isinstance(start, int) or start in starts:
            selected.append(func)  # a function whose start cannot be read is kept
    return selected


def build_facts(
    bv: Any,
    progress: Optional[Callable[[str], None]] = None,
    cancelled: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Gather the squattability facts of ``bv`` as the core's input dict.

    Only the functions that reference a tracked callee symbol are walked (every function
    when the view has no tracked symbol), so the High Level IL of unrelated functions is
    never generated.

    Returns ``{"registrations": [...], "objects": [...]}`` with one entry per distinct
    tracked call site (endpoint registration / protocol-sequence calls, and named-object
    creation calls), each carrying the operands resolved at the call site.  When the node
    budget runs out before every function is scanned, a ``"truncated"`` list carries a note
    saying how many functions were not fully scanned, so the report prints its counts as
    lower bounds.  ``progress`` receives a status line and ``cancelled`` is polled every
    :data:`PROGRESS_EVERY` functions, and as often during the symbol and code-reference
    pre-pass that selects them; a cancellation raises :class:`ScanCancelled`.
    """
    registrations: Dict[int, Dict[str, Any]] = {}
    objects: Dict[int, Dict[str, Any]] = {}
    budget = _NodeBudget(MAX_NODES)
    functions = _scan_functions(bv, progress, cancelled)
    total = len(functions)
    unscanned = 0
    for index, func in enumerate(functions):
        _poll(index, total, "function", progress, cancelled)
        for node in _call_instructions(func, budget):
            addr = _address(node)
            if addr is None:
                continue
            name = callee_name(bv, node)
            if not name:
                continue
            if reg_api_kind(name) is not None:
                registrations.setdefault(addr, {"api": name, "addr": addr, "endpoint_posture": EP_UNKNOWN})
                continue
            kind = obj_kind(name)
            if kind is not None:
                objects.setdefault(addr, _object_fact(bv, name, kind, node, addr))
        if budget.remaining <= 0:
            unscanned = total - index  # this function's walk may have been cut short too
            break
    facts: Dict[str, Any] = {"registrations": list(registrations.values()), "objects": list(objects.values())}
    if unscanned:
        facts["truncated"] = [
            f"High Level IL node budget ({MAX_NODES} nodes) reached; {unscanned} of {total} "
            "function(s) were not fully scanned, so sites may be missing"
        ]
    return facts


def site_functions(bv: Any, addresses: Iterable[Optional[int]]) -> Dict[int, str]:
    """The name of the function containing each site address, for the report.

    Addresses no function contains, and any lookup that fails, are left out, so the report
    shows the bare address for them.
    """
    names: Dict[int, str] = {}
    for addr in addresses:
        if not isinstance(addr, int) or addr in names:
            continue
        try:
            functions = list(bv.get_functions_containing(addr))
        except Exception:
            continue
        if functions:
            names[addr] = function_name(functions[0])
    return names


def function_name(func: Any) -> str:
    try:
        return str(func.name)
    except Exception:
        return "function"


def view_name(bv: Any) -> str:
    try:
        name = getattr(getattr(bv, "file", None), "filename", None)
        return str(name) if name else "binary view"
    except Exception:
        return "binary view"


def on_main_thread(action: Callable[[], Any]) -> None:
    """Run a UI call on the main thread (the scan runs in a background task)."""
    bn.execute_on_main_thread(action)


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """Write the plain-text map to the log and, when the UI is up, show the Markdown report."""
    log("info", plaintext)
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower) and ui_enabled():
        on_main_thread(lambda: shower(title, markdown, plaintext))
