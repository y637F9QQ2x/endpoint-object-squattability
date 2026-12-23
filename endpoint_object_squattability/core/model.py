"""Plain data the core works on: the two kinds of call site, a squattability row and the map.

The adapter turns Binary Ninja's High Level IL and dataflow into these classes; every
other core module reads only this module, so the whole pipeline runs, and is tested,
without Binary Ninja.

Each class validates its fields on construction: a value of the wrong type raises
``TypeError`` and one out of range raises ``ValueError``.  The parsers in
:mod:`.regsites` and :mod:`.objsites` wrap both as :class:`~.errors.ParseError` so that
parsing untrusted input raises only that one error type.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping, Optional, Tuple

__all__ = (
    "CATEGORIES",
    "CATEGORY_EPM",
    "CATEGORY_OBJECT",
    "CATEGORY_PIPE",
    "EP_DYNAMIC",
    "EP_FIXED",
    "EP_POSTURES",
    "EP_UNKNOWN",
    "MAX_ADDRESS",
    "MAX_FLAGS",
    "MAX_INSTANCES",
    "MAX_LABEL",
    "MAX_MESSAGE",
    "MAX_NAME",
    "MAX_RENDERED_NAME",
    "MAX_ROWS",
    "MAX_SITES",
    "MAX_WORK",
    "OBJECT_KINDS",
    "OBJ_EVENT",
    "OBJ_JOB",
    "OBJ_MUTEX",
    "OBJ_OTHER",
    "OBJ_PIPE",
    "OBJ_PORT",
    "OBJ_SECTION",
    "OBJ_SEMAPHORE",
    "OBJ_TIMER",
    "SD_NULL",
    "SD_PERMISSIVE",
    "SD_POSTURES",
    "SD_PRESENT",
    "SD_UNKNOWN",
    "SEVERITIES",
    "SURFACES",
    "SURFACE_ENDPOINT",
    "SURFACE_OBJECT",
    "ObjSite",
    "RegSite",
    "Report",
    "SquatRow",
    "WorkBudget",
    "is_address",
    "is_bool",
    "is_int",
    "normalize_callee",
    "render_name",
)

# --------------------------------------------------------------------------- surfaces

SURFACE_ENDPOINT = "endpoint"
"""The RPC endpoint-registration surface (RpcEpRegister, RpcServerUseProtseq[Ep])."""
SURFACE_OBJECT = "object"
"""The named-object creation surface (named pipe, ALPC port, event, section, ...)."""
SURFACES: Tuple[str, ...] = (SURFACE_ENDPOINT, SURFACE_OBJECT)

# --------------------------------------------------------------------------- endpoint posture

EP_FIXED = "fixed"
"""The endpoint is a fixed, well-known string (RpcServerUseProtseqEp with an endpoint)."""
EP_DYNAMIC = "dynamic"
"""The endpoint is assigned dynamically by the endpoint mapper (no fixed endpoint)."""
EP_UNKNOWN = "unknown"
"""The endpoint posture of this site could not be resolved from the operand."""
EP_POSTURES: Tuple[str, ...] = (EP_FIXED, EP_DYNAMIC, EP_UNKNOWN)

# --------------------------------------------------------------------------- security descriptor

SD_NULL = "null"
"""A NULL SECURITY_ATTRIBUTES / security descriptor: the object gets the token default DACL."""
SD_PERMISSIVE = "permissive"
"""An explicit NULL DACL (a present-but-empty DACL): every principal is granted access."""
SD_PRESENT = "present"
"""An explicit, non-empty security descriptor is supplied at creation."""
SD_UNKNOWN = "unknown"
"""The security-descriptor operand could not be resolved."""
SD_POSTURES: Tuple[str, ...] = (SD_NULL, SD_PERMISSIVE, SD_PRESENT, SD_UNKNOWN)

# --------------------------------------------------------------------------- object kinds

OBJ_PIPE = "pipe"
OBJ_PORT = "port"
OBJ_EVENT = "event"
OBJ_MUTEX = "mutex"
OBJ_SECTION = "section"
OBJ_SEMAPHORE = "semaphore"
OBJ_TIMER = "timer"
OBJ_JOB = "job"
OBJ_OTHER = "other"
OBJECT_KINDS: Tuple[str, ...] = (
    OBJ_PIPE,
    OBJ_PORT,
    OBJ_EVENT,
    OBJ_MUTEX,
    OBJ_SECTION,
    OBJ_SEMAPHORE,
    OBJ_TIMER,
    OBJ_JOB,
    OBJ_OTHER,
)

# --------------------------------------------------------------------------- verdict categories

CATEGORY_EPM = "EPM-dynamic-first-writer"
"""A dynamic RPC endpoint registered with no fixed endpoint: the EPM hands clients the
first registrant, so a process that registers the interface first wins the endpoint."""
CATEGORY_PIPE = "pipe-without-FIRST_PIPE_INSTANCE"
"""A named pipe server created without FILE_FLAG_FIRST_PIPE_INSTANCE: a process that
pre-creates the pipe keeps the instance and its DACL, and the server joins it."""
CATEGORY_OBJECT = "port/object-without-SD"
"""An ALPC port or named event, section, mutex, semaphore or timer created with a NULL or
permissive security descriptor in a shared namespace: a lower-privileged process can
pre-create or open the name."""
CATEGORIES: Tuple[str, ...] = (CATEGORY_EPM, CATEGORY_PIPE, CATEGORY_OBJECT)

SEVERITIES: Tuple[str, ...] = ("high", "medium", "low")

_SURFACE_OF_CATEGORY: Mapping[str, str] = MappingProxyType(
    {CATEGORY_EPM: SURFACE_ENDPOINT, CATEGORY_PIPE: SURFACE_OBJECT, CATEGORY_OBJECT: SURFACE_OBJECT}
)

# --------------------------------------------------------------------------- limits

MAX_ADDRESS = (1 << 64) - 1
"""Addresses are 64-bit unsigned."""
MAX_FLAGS = (1 << 64) - 1
"""Creation-flag operands are at most 64-bit unsigned."""
MAX_INSTANCES = (1 << 32) - 1
"""A pipe's ``nMaxInstances`` operand is a DWORD."""
MAX_SITES = 1 << 16
"""Most sites read from one binary per surface; beyond this the report says 'at least N'."""
MAX_ROWS = 1 << 16
"""Most squattability rows one map holds; beyond this it says 'at least N'."""
MAX_LABEL = 256
"""Longest callee label accepted from outside."""
MAX_NAME = 1024
"""Longest resolved object or endpoint name accepted from outside."""
MAX_MESSAGE = 4096
"""Longest squattability-row message."""
MAX_RENDERED_NAME = 256
"""Longest original-name length rendered verbatim inside a row message.

A resolved object or endpoint name may be up to :data:`MAX_NAME` characters and may hold
control characters that :func:`repr` expands severalfold (up to tenfold for an astral code
point).  :func:`render_name` caps the rendered form here so a row message can never exceed
:data:`MAX_MESSAGE`; a longer value is shown truncated with its full length, which shortens
only the display string and never drops a row.
"""
MAX_WORK = 1 << 21
"""Ceiling on the classification operations one analysis performs.

The per-surface site caps bound each input list; within those caps every classifier is
linear in the number of sites (endpoint classification counts the fixed- and
dynamic-endpoint witnesses once, then spends one budget unit per site).  This is the
functional per-input work bound: the classifiers spend from a :class:`WorkBudget` and stop
once it is exhausted, recording that the map is a lower bound rather than running long or
exhausting memory.
"""


class WorkBudget:
    """A mutable per-analysis cap on expensive operations, shared by the surface classifiers
    so one binary within the input caps cannot drive quadratic work.

    :meth:`spend` debits the budget and returns ``False`` once it is exhausted; callers stop
    iterating and the report notes that the map is a lower bound.  A budget is created per
    analysis, never at module scope, so the core keeps no mutable global state.
    """

    __slots__ = ("remaining", "exhausted")

    def __init__(self, limit: int = MAX_WORK) -> None:
        self.remaining = int(limit)
        self.exhausted = self.remaining <= 0

    def spend(self, amount: int = 1) -> bool:
        """Debit ``amount`` units; return whether that work may run.

        A budget of ``N`` permits exactly ``N`` unit operations: the debit that would take
        the budget below zero is refused (``False``) and marks the budget exhausted.
        """
        if self.exhausted:
            return False
        if self.remaining < amount:
            self.exhausted = True
            return False
        self.remaining -= amount
        return True


def is_int(value: object) -> bool:
    """True for ``int`` values that are not ``bool``."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_bool(value: object) -> bool:
    return isinstance(value, bool)


def is_address(value: object) -> bool:
    return is_int(value) and 0 <= value <= MAX_ADDRESS  # type: ignore[operator]


def normalize_callee(name: object) -> str:
    """A callee label reduced to its bare identifier, lowercased.

    ``combase.dll!RpcEpRegister``, ``Ns::RpcEpRegister`` and ``__imp_RpcEpRegister`` all
    reduce to ``rpcepregister``.  An x86 stdcall or fastcall decoration is removed first, so
    ``_CreateNamedPipeW@32``, ``@Name@8`` and ``__imp__RpcEpRegisterW@16`` keep their
    identifier instead of reducing to the argument byte count.  The work is linear in the
    length of ``name``: the leading ``imp_``/``hint_`` thunk prefixes (and the underscores
    that follow them) are skipped with a moving offset rather than by repeatedly copying the
    tail, so a pathological ``imp_imp_...`` label cannot drive super-linear work.
    """
    text = str(name or "").strip()
    head, sep, tail = text.rpartition("@")
    if sep and head and tail.isascii() and tail.isdigit():
        text = head  # a trailing stdcall/fastcall "@<bytes>" suffix
    for sep in ("::", "@", "!"):
        text = text.rpartition(sep)[2]
    text = text.strip().lstrip("_")
    index = 0
    while text.startswith("imp_", index) or text.startswith("hint_", index):
        index = text.index("_", index) + 1
        while index < len(text) and text[index] == "_":
            index += 1
    return text[index:].lower()


def render_name(value: str) -> str:
    """A bounded ``repr`` of a resolved name or endpoint for a row message.

    Returns ``repr(value)`` unchanged for values up to :data:`MAX_RENDERED_NAME`
    characters; a longer value is rendered truncated with its full length noted, so that a
    row message built by interpolating the rendering can never exceed :data:`MAX_MESSAGE`,
    even for a maximal control-character name.  Only the display string is shortened; the
    finding row itself is never dropped.
    """
    if len(value) <= MAX_RENDERED_NAME:
        return repr(value)
    shown = repr(value[:MAX_RENDERED_NAME])
    return f"{shown} (truncated from {len(value)} characters)"


def surface_of(category: str) -> str:
    """The surface a verdict category belongs to."""
    return _SURFACE_OF_CATEGORY[category]


def _check_address(value: object, what: str) -> int:
    if not is_address(value):
        raise ValueError(f"{what} must be an integer address from 0 to {MAX_ADDRESS}")
    return int(value)  # type: ignore[arg-type]


def _check_text(value: object, what: str, limit: int) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{what} must be a str")
    if len(value) > limit or any(ch in value for ch in "\x00\r\n"):
        raise ValueError(f"{what} must be a single line of at most {limit} characters")
    return value


def _check_optional_bool(value: object, what: str) -> Optional[bool]:
    if value is not None and not is_bool(value):
        raise TypeError(f"{what} must be a bool or None")
    return value


# --------------------------------------------------------------------------- endpoint sites


@dataclass(frozen=True)
class RegSite:
    """One RPC endpoint-registration or protocol-sequence call site.

    ``api`` is the callee label (for example ``RpcEpRegister`` or
    ``RpcServerUseProtseqEp``).  ``endpoint`` is the resolved endpoint string when known,
    otherwise an empty string.  ``endpoint_posture`` records whether the endpoint is
    :data:`EP_FIXED`, :data:`EP_DYNAMIC` or :data:`EP_UNKNOWN`, as resolved by the caller
    from a value-set over the endpoint operand.
    """

    api: str
    addr: int
    endpoint: str = ""
    endpoint_posture: str = EP_UNKNOWN

    def __post_init__(self) -> None:
        object.__setattr__(self, "api", _check_text(self.api, "api", MAX_LABEL))
        if not self.api:
            raise ValueError("api must not be empty")
        object.__setattr__(self, "addr", _check_address(self.addr, "addr"))
        object.__setattr__(self, "endpoint", _check_text(self.endpoint, "endpoint", MAX_NAME))
        if self.endpoint_posture not in EP_POSTURES:
            raise ValueError(f"endpoint_posture must be one of {', '.join(EP_POSTURES)}")


# --------------------------------------------------------------------------- object sites


@dataclass(frozen=True)
class ObjSite:
    """One named-object creation call site.

    ``kind`` is one of :data:`OBJECT_KINDS`.  ``flags`` is the resolved creation-flag
    operand (the ``dwOpenMode`` of a named pipe), or ``None`` when it could not be
    resolved.  ``security`` is the security-descriptor posture (:data:`SD_POSTURES`).
    ``name`` is the resolved object name when known.  ``anonymous`` is ``True`` when the
    object is definitely unnamed (and so not squattable), ``False`` when it is definitely
    named, and ``None`` when it is unknown.  ``max_instances`` is the resolved
    ``nMaxInstances`` operand of a named pipe, or ``None`` when it could not be resolved.
    """

    api: str
    addr: int
    kind: str = OBJ_OTHER
    flags: Optional[int] = None
    security: str = SD_UNKNOWN
    name: str = ""
    anonymous: Optional[bool] = None
    max_instances: Optional[int] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "api", _check_text(self.api, "api", MAX_LABEL))
        if not self.api:
            raise ValueError("api must not be empty")
        object.__setattr__(self, "addr", _check_address(self.addr, "addr"))
        if self.kind not in OBJECT_KINDS:
            raise ValueError(f"kind must be one of {', '.join(OBJECT_KINDS)}")
        if self.flags is not None:
            if not is_int(self.flags) or not 0 <= self.flags <= MAX_FLAGS:
                raise ValueError(f"flags must be None or an integer from 0 to {MAX_FLAGS}")
        if self.security not in SD_POSTURES:
            raise ValueError(f"security must be one of {', '.join(SD_POSTURES)}")
        object.__setattr__(self, "name", _check_text(self.name, "name", MAX_NAME))
        _check_optional_bool(self.anonymous, "anonymous")
        if self.max_instances is not None:
            if not is_int(self.max_instances) or not 0 <= self.max_instances <= MAX_INSTANCES:
                raise ValueError(f"max_instances must be None or an integer from 0 to {MAX_INSTANCES}")


# --------------------------------------------------------------------------- the squattability row


@dataclass(frozen=True)
class SquatRow:
    """One squattability finding, naming the site it relates.

    ``category`` is one of :data:`CATEGORIES`; ``surface`` is the surface it belongs to.
    ``addr`` is the site address, ``api`` its callee label and ``kind`` the object kind or
    registration API.  ``message`` is a single-line explanation.
    """

    category: str
    severity: str
    surface: str
    message: str
    addr: Optional[int] = None
    api: str = ""
    kind: str = ""

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES:
            raise ValueError(f"category must be one of {', '.join(CATEGORIES)}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
        if self.surface not in SURFACES:
            raise ValueError(f"surface must be one of {', '.join(SURFACES)}")
        if self.surface != surface_of(self.category):
            raise ValueError(f"surface {self.surface} does not match category {self.category}")
        if not isinstance(self.message, str):
            raise TypeError("message must be a str")
        if not self.message or len(self.message) > MAX_MESSAGE or any(ch in self.message for ch in "\x00\r\n"):
            raise ValueError(f"message must be a single line of 1 to {MAX_MESSAGE} characters")
        if self.addr is not None and not is_address(self.addr):
            raise ValueError("addr must be None or an address")
        object.__setattr__(self, "api", _check_text(self.api, "api", MAX_LABEL))
        object.__setattr__(self, "kind", _check_text(self.kind, "kind", MAX_LABEL))

    def sort_key(self) -> Tuple[int, int, int, int]:
        """Order rows by severity (high first), then category, then surface, then address."""
        return (
            SEVERITIES.index(self.severity),
            CATEGORIES.index(self.category),
            SURFACES.index(self.surface),
            self.addr if self.addr is not None else -1,
        )


# --------------------------------------------------------------------------- the report


@dataclass(frozen=True)
class Report:
    """The squattability rows for a binary plus the inventory counts and truncation notes.

    ``clean`` is true when no row was produced.  :attr:`complete` is true only when nothing
    was truncated; when it is false every row count is a lower bound.  The
    ``*_lower_bound`` flags mark the inventory counts that are lower bounds because a cap,
    the work budget or the fact gatherer cut the input short: ``registrations_lower_bound``
    for :attr:`registration_count`, ``objects_lower_bound`` for :attr:`object_count` and
    ``endpoints_lower_bound`` for the fixed and dynamic protocol-sequence counts.
    """

    rows: Tuple[SquatRow, ...] = ()
    registration_count: int = 0
    object_count: int = 0
    fixed_endpoint_count: int = 0
    dynamic_endpoint_count: int = 0
    truncated: Tuple[str, ...] = ()
    clean: bool = False
    registrations_lower_bound: bool = False
    objects_lower_bound: bool = False
    endpoints_lower_bound: bool = False

    @property
    def complete(self) -> bool:
        """True when nothing was truncated, so the rows and counts are exact."""
        return not self.truncated

    def __post_init__(self) -> None:
        for name in ("registrations_lower_bound", "objects_lower_bound", "endpoints_lower_bound"):
            if not is_bool(getattr(self, name)):
                raise TypeError(f"{name} must be a bool")
        if not isinstance(self.rows, tuple) or not all(isinstance(r, SquatRow) for r in self.rows):
            raise TypeError("rows must be a tuple of SquatRow")
        for name in ("registration_count", "object_count", "fixed_endpoint_count", "dynamic_endpoint_count"):
            value = getattr(self, name)
            if not is_int(value) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.truncated, tuple) or not all(isinstance(t, str) for t in self.truncated):
            raise TypeError("truncated must be a tuple of str")
        if not is_bool(self.clean):
            raise TypeError("clean must be a bool")

    def by_category(self) -> Mapping[str, int]:
        """How many rows each category has (every category present, even at zero)."""
        counts = dict.fromkeys(CATEGORIES, 0)
        for row in self.rows:
            counts[row.category] += 1
        return MappingProxyType(counts)

    def by_severity(self) -> Mapping[str, int]:
        """How many rows each severity has (every severity present, even at zero)."""
        counts = dict.fromkeys(SEVERITIES, 0)
        for row in self.rows:
            counts[row.severity] += 1
        return MappingProxyType(counts)
