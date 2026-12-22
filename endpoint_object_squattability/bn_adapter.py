"""Binary Ninja glue: gather the endpoint-registration and named-object creation facts of a
binary view and hand them to the pure core, which makes every squattability decision.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.  Everything
here only *collects* facts from Binary Ninja objects (each function's High Level IL, the
callee names resolved from the symbol at a direct call's target, and the constant operands
of the tracked creation calls) and passes them to the core.  The core never sees a Binary
Ninja object or a byte.

The collection is deliberately conservative: a flag or security-descriptor operand is read
only when it resolves to a constant at the call site; anything computed through a variable
is left unresolved (``None`` flags, ``unknown`` security) so the core reports a review row
rather than a false positive.  An analysis orchestrator that runs the research project's
backward-slice and value-set verbs supplies the same facts with richer resolution.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import binaryninja as bn

from .core.model import EP_UNKNOWN, SD_NULL, SD_PRESENT, SD_UNKNOWN, normalize_callee
from .core.objsites import obj_kind
from .core.regsites import reg_api_kind

__all__ = [
    "LOGGER_NAME",
    "OBJECT_PARAM_LAYOUT",
    "ScanCancelled",
    "build_facts",
    "callee_name",
    "function_name",
    "log",
    "show_report",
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
    "createsemaphoreexw": (3, None, 0),
    "createwaitabletimer": (2, None, 0),
    "createwaitabletimera": (2, None, 0),
    "createwaitabletimerw": (2, None, 0),
    "createwaitabletimerex": (1, None, 0),
    "createwaitabletimerexw": (1, None, 0),
    "createfilemapping": (5, None, 1),
    "createfilemappinga": (5, None, 1),
    "createfilemappingw": (5, None, 1),
    "createfilemappingnumaw": (5, None, 1),
    "createjobobject": (1, None, 0),
    "createjobobjecta": (1, None, 0),
    "createjobobjectw": (1, None, 0),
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


def _security_posture(params: List[Any], index: Optional[int]) -> str:
    """Classify a security-descriptor operand into a core posture.

    A NULL constant is :data:`SD_NULL`; a non-NULL constant pointer is :data:`SD_PRESENT`
    (an explicit descriptor was supplied); anything computed through a variable, and an
    absent operand position, is :data:`SD_UNKNOWN`.
    """
    if index is None:
        return SD_UNKNOWN
    param = _param_at(params, index)
    if param is None:
        return SD_UNKNOWN
    value = _const_int(param)
    if value is None:
        return SD_UNKNOWN
    return SD_NULL if value == 0 else SD_PRESENT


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
    layout = OBJECT_PARAM_LAYOUT.get(_normalize(name))
    fact: Dict[str, Any] = {"api": name, "addr": addr, "kind": kind}
    if layout is None:
        fact["security"] = SD_UNKNOWN
        return fact
    name_index, flags_index, sd_index = layout
    params = _params(node)
    flags = _const_int(_param_at(params, flags_index))
    if flags is not None:
        fact["flags"] = flags
    fact["security"] = _security_posture(params, sd_index)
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


def build_facts(
    bv: Any,
    progress: Optional[Callable[[str], None]] = None,
    cancelled: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Gather the squattability facts of ``bv`` as the core's input dict.

    Returns ``{"registrations": [...], "objects": [...]}`` with one entry per distinct
    tracked call site (endpoint registration / protocol-sequence calls, and named-object
    creation calls), each carrying the operands resolved at the call site.  When the node
    budget runs out before every function is scanned, a ``"truncated"`` list carries a note
    saying how many functions were not fully scanned, so the report prints its counts as
    lower bounds.  ``progress`` receives a status line and ``cancelled`` is polled every
    :data:`PROGRESS_EVERY` functions; a cancellation raises :class:`ScanCancelled`.
    """
    registrations: Dict[int, Dict[str, Any]] = {}
    objects: Dict[int, Dict[str, Any]] = {}
    budget = _NodeBudget(MAX_NODES)
    functions = _functions(bv)
    total = len(functions)
    unscanned = 0
    for index, func in enumerate(functions):
        if index % PROGRESS_EVERY == 0:
            if cancelled is not None and cancelled():
                raise ScanCancelled(f"cancelled after {index} of {total} function(s)")
            if progress is not None:
                progress(f"scanning function {index + 1} of {total}")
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
