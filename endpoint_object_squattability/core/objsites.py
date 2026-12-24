"""The named-object creation inventory and its first-writer classifier.

This module reads the ``objects`` surface: the named-pipe, ALPC/LPC port, event, mutex,
section, semaphore, timer and job creation call sites.  It parses the caller-supplied
facts into :class:`~.model.ObjSite` values and classifies each site for the
``pipe-without-FIRST_PIPE_INSTANCE`` and ``port/object-without-SD`` postures, from the
resolved creation-flag and security-descriptor operands and the object namespace.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .errors import ParseError
from .flags import (
    NS_GLOBAL,
    NS_LOCAL,
    NS_SHARED_KINDS,
    has_first_pipe_instance,
    namespace_of,
    sd_posture_severity,
)
from .model import (
    CATEGORY_OBJECT,
    CATEGORY_PIPE,
    MAX_LABEL,
    MAX_SITES,
    OBJ_EVENT,
    OBJ_JOB,
    OBJ_MUTEX,
    OBJ_OTHER,
    OBJ_PIPE,
    OBJ_PORT,
    OBJ_SECTION,
    OBJ_SEMAPHORE,
    OBJ_TIMER,
    OBJECT_KINDS,
    SD_PERMISSIVE,
    SD_UNKNOWN,
    SEVERITIES,
    SURFACE_OBJECT,
    ObjSite,
    SquatRow,
    WorkBudget,
    normalize_callee,
    render_name,
)

__all__ = (
    "API_KINDS",
    "NATIVE_KINDS",
    "classify_objects",
    "obj_kind",
    "parse_objects",
)

#: Native creation calls (``Nt*``) mapped to the object kind they produce.  ntdll exports
#: each one under a ``Zw*`` alias too (the form drivers call), added below.
NATIVE_KINDS: Tuple[Tuple[str, str], ...] = (
    ("alpccreateport", OBJ_PORT),
    ("createport", OBJ_PORT),
    ("createwaitableport", OBJ_PORT),
    ("createnamedpipefile", OBJ_PIPE),
    ("createmailslotfile", OBJ_OTHER),
    ("createevent", OBJ_EVENT),
    ("createkeyedevent", OBJ_OTHER),
    ("createmutant", OBJ_MUTEX),
    ("createsection", OBJ_SECTION),
    ("createsectionex", OBJ_SECTION),
    ("createsemaphore", OBJ_SEMAPHORE),
    ("createtimer", OBJ_TIMER),
    ("createtimer2", OBJ_TIMER),
    ("createjobobject", OBJ_JOB),
    ("createsymboliclinkobject", OBJ_OTHER),
    ("createdirectoryobject", OBJ_OTHER),
    ("createdirectoryobjectex", OBJ_OTHER),
)

#: Creation callees mapped to the object kind they produce (names normalized lowercased).
API_KINDS: Mapping[str, str] = MappingProxyType({
    "createnamedpipe": OBJ_PIPE,
    "createnamedpipea": OBJ_PIPE,
    "createnamedpipew": OBJ_PIPE,
    "alpccreateport": OBJ_PORT,
    "createmailslot": OBJ_OTHER,
    "createmailslota": OBJ_OTHER,
    "createmailslotw": OBJ_OTHER,
    "createevent": OBJ_EVENT,
    "createeventa": OBJ_EVENT,
    "createeventw": OBJ_EVENT,
    "createeventex": OBJ_EVENT,
    "createeventexa": OBJ_EVENT,
    "createeventexw": OBJ_EVENT,
    "createmutex": OBJ_MUTEX,
    "createmutexa": OBJ_MUTEX,
    "createmutexw": OBJ_MUTEX,
    "createmutexex": OBJ_MUTEX,
    "createmutexexa": OBJ_MUTEX,
    "createmutexexw": OBJ_MUTEX,
    "createfilemapping": OBJ_SECTION,
    "createfilemappinga": OBJ_SECTION,
    "createfilemappingw": OBJ_SECTION,
    "createfilemappingnumaa": OBJ_SECTION,
    "createfilemappingnumaw": OBJ_SECTION,
    "createfilemappingfromapp": OBJ_SECTION,
    "createfilemapping2": OBJ_SECTION,
    "createsemaphore": OBJ_SEMAPHORE,
    "createsemaphorea": OBJ_SEMAPHORE,
    "createsemaphorew": OBJ_SEMAPHORE,
    "createsemaphoreex": OBJ_SEMAPHORE,
    "createsemaphoreexa": OBJ_SEMAPHORE,
    "createsemaphoreexw": OBJ_SEMAPHORE,
    "createwaitabletimer": OBJ_TIMER,
    "createwaitabletimera": OBJ_TIMER,
    "createwaitabletimerw": OBJ_TIMER,
    "createwaitabletimerex": OBJ_TIMER,
    "createwaitabletimerexa": OBJ_TIMER,
    "createwaitabletimerexw": OBJ_TIMER,
    "createjobobject": OBJ_JOB,
    "createjobobjecta": OBJ_JOB,
    "createjobobjectw": OBJ_JOB,
    **{prefix + stem: kind for stem, kind in NATIVE_KINDS for prefix in ("nt", "zw")},
})

_OBJ_FIELDS = frozenset({"api", "addr", "kind", "flags", "security", "name", "anonymous", "max_instances"})

#: Known shared named-object kinds (everything but the pipe, classified by its flag, and
#: the catch-all other kind, classified only when the descriptor is squattable).
_KNOWN_SHARED = frozenset({OBJ_PORT, OBJ_EVENT, OBJ_MUTEX, OBJ_SECTION, OBJ_SEMAPHORE, OBJ_TIMER, OBJ_JOB})


def obj_kind(api: object) -> Optional[str]:
    """The object kind a creation callee produces, or ``None`` when it is not tracked."""
    return API_KINDS.get(normalize_callee(api))


def _require_mapping(value: object, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ParseError(f"must be an object, not {type(value).__name__}", where)
    return value


def _kind_of(data: Mapping[str, Any], where: str) -> str:
    if "kind" in data:
        kind = data["kind"]
        if kind not in OBJECT_KINDS:
            raise ParseError(f"kind must be one of {', '.join(OBJECT_KINDS)}", where)
        return kind
    return obj_kind(data.get("api")) or OBJ_OTHER


def _parse_site(raw: object, where: str) -> ObjSite:
    data = _require_mapping(raw, where)
    unknown = set(data) - _OBJ_FIELDS
    if unknown:
        raise ParseError(f"unknown field(s) {', '.join(sorted(repr(key) for key in unknown))}", where)
    if "api" not in data:
        raise ParseError("missing 'api'", where)
    if "addr" not in data:
        raise ParseError("missing 'addr'", where)
    api = data["api"]
    # Reject a non-str api before _kind_of passes it to obj_kind/normalize_callee, whose
    # str() conversion could raise a bare ValueError or RecursionError or do unbounded work.
    if not isinstance(api, str):
        raise ParseError("api must be a str", where)
    # Bound the callee label before it reaches obj_kind/normalize_callee: ObjSite enforces
    # MAX_LABEL, but only after _kind_of runs, so reject an oversized api here so no amount
    # of normalization work is spent on it first.
    if isinstance(api, str) and len(api) > MAX_LABEL:
        raise ParseError(f"api must be a single line of at most {MAX_LABEL} characters", where)
    kwargs: Dict[str, Any] = {"api": api, "addr": data["addr"], "kind": _kind_of(data, where)}
    for name in ("flags", "security", "name", "anonymous", "max_instances"):
        if name in data:
            kwargs[name] = data[name]
    try:
        return ObjSite(**kwargs)
    except (TypeError, ValueError) as exc:
        raise ParseError(str(exc), where) from exc


def _bounded(items: object, cap: int, where: str) -> Tuple[list, Optional[str]]:
    if not isinstance(items, (list, tuple)):
        raise ParseError(f"must be a list, not {type(items).__name__}", where)
    total = len(items)
    if total > cap:
        note = f"{where} (at least {total}, analyzed {cap})"
        return list(items[:cap]), note
    return list(items), None


def parse_objects(raw: object, where: str = "objects") -> Tuple[Tuple[ObjSite, ...], Optional[str]]:
    """Validate the object-creation facts into a tuple of :class:`~.model.ObjSite`.

    Returns the sites and an optional truncation note; truncated input always produces a note.
    Raises :class:`~.errors.ParseError` on any malformed entry.
    """
    bounded, note = _bounded(raw, MAX_SITES, where)
    sites = tuple(_parse_site(item, f"{where}[{index}]") for index, item in enumerate(bounded))
    return sites, note


def _downgrade(severity: str) -> str:
    """One severity step milder (high to medium to low; low stays low)."""
    index = SEVERITIES.index(severity)
    return SEVERITIES[min(index + 1, len(SEVERITIES) - 1)]


def _effective_namespace(site: ObjSite) -> str:
    """The namespace to reason about: pipes and ports are machine-global by nature."""
    if site.kind in NS_SHARED_KINDS:
        return NS_GLOBAL
    return namespace_of(site.name)


def _name_phrase(site: ObjSite) -> str:
    if site.name:
        return f"name {render_name(site.name)}"
    if site.anonymous is False:
        return "an unresolved name"
    return "a name"


def _pipe_key(name: str) -> str:
    """A resolved pipe name in the form pipe names compare in (case-insensitive, either slash)."""
    return name.replace("/", "\\").lower()


def _guarded_pipes(sites: Tuple[ObjSite, ...]) -> Dict[str, int]:
    """The resolved pipe names some site creates with FILE_FLAG_FIRST_PIPE_INSTANCE.

    Maps each such name to the lowest guarded site address.  Only resolved names take part:
    an unresolved name can never be matched to another site.  The pass is linear in the
    already capped site list and does no classification, so it spends no work budget.
    """
    guarded: Dict[str, int] = {}
    for site in sites:
        if site.kind != OBJ_PIPE or not site.name or site.anonymous is True:
            continue
        if has_first_pipe_instance(site.flags) is not True:
            continue
        key = _pipe_key(site.name)
        if key not in guarded or site.addr < guarded[key]:
            guarded[key] = site.addr
    return guarded


def _pipe_rows(site: ObjSite, guarded: Optional[Mapping[str, int]] = None) -> List[SquatRow]:
    first = has_first_pipe_instance(site.flags)
    if first is True:
        return []
    where = f"{site.api} at {site.addr:#x}"
    guard_addr = guarded.get(_pipe_key(site.name)) if (guarded and site.name) else None
    if first is False and guard_addr is not None:
        # The multi-instance server pattern: the first instance is created with the flag,
        # later instances (the accept loop) without it, once the name is already owned.
        message = (
            f"the named pipe created by {where} ({_name_phrase(site)}) sets no "
            "FILE_FLAG_FIRST_PIPE_INSTANCE, but another site creates the same pipe name with it "
            f"(first instance guarded at {guard_addr:#x}), so this is likely a later instance; "
            "review that the guarded site always runs first"
        )
        severity = "low"
    elif first is False:
        message = (
            f"the named pipe created by {where} ({_name_phrase(site)}) sets no "
            "FILE_FLAG_FIRST_PIPE_INSTANCE, so a process that pre-creates this pipe keeps the first "
            "instance and its DACL and the server joins the squatter's pipe"
        )
        severity = "high"
    else:
        message = (
            f"the named pipe created by {where} ({_name_phrase(site)}) has an unresolved dwOpenMode "
            "operand; review whether FILE_FLAG_FIRST_PIPE_INSTANCE guards it against pre-creation"
        )
        severity = "low"
    return [
        SquatRow(
            category=CATEGORY_PIPE,
            severity=severity,
            surface=SURFACE_OBJECT,
            message=message,
            addr=site.addr,
            api=site.api,
            kind=site.kind,
        )
    ]


def _pipe_dacl_row(site: ObjSite) -> SquatRow:
    """The row for a pipe whose explicit NULL DACL lets anyone add an instance or connect.

    A permissive DACL grants FILE_CREATE_PIPE_INSTANCE to every principal, so a
    lower-privileged process can create its own instance of the pipe and receive client
    connections even when FILE_FLAG_FIRST_PIPE_INSTANCE guards the first instance.  That
    needs a free instance slot: with ``nMaxInstances`` resolved to 1 a further
    CreateNamedPipe fails with ERROR_PIPE_BUSY, so the row then states only the client-access
    risk (anyone may open and connect to the pipe) at medium severity.  An unresolved
    ``nMaxInstances`` keeps the instance-addition row.
    """
    where = f"{site.api} at {site.addr:#x}"
    if site.max_instances == 1:
        severity = "medium"
        message = (
            f"the named pipe created by {where} ({_name_phrase(site)}) is given an explicit NULL DACL, "
            "which grants every principal access, so a lower-privileged process can open and connect to "
            "the pipe; nMaxInstances is 1, so no other process can add an instance of it"
        )
    else:
        severity = "high"
        message = (
            f"the named pipe created by {where} ({_name_phrase(site)}) is given an explicit NULL DACL, "
            "which grants FILE_CREATE_PIPE_INSTANCE to every principal, so a lower-privileged process can "
            "add its own instance of the pipe and receive client connections even when "
            "FILE_FLAG_FIRST_PIPE_INSTANCE is set"
        )
    return SquatRow(
        category=CATEGORY_OBJECT,
        severity=severity,
        surface=SURFACE_OBJECT,
        message=message,
        addr=site.addr,
        api=site.api,
        kind=site.kind,
    )


def _object_rows(site: ObjSite) -> List[SquatRow]:
    severity = sd_posture_severity(site.security)
    if severity is None:  # an explicit present descriptor: clean
        return []
    # the catch-all kind is only reported when the descriptor is actively squattable,
    # never as an unresolved-descriptor review row, to keep unrecognized APIs quiet.
    if site.kind == OBJ_OTHER and site.security == SD_UNKNOWN:
        return []
    namespace = _effective_namespace(site)
    if namespace == NS_LOCAL and site.kind not in NS_SHARED_KINDS:
        severity = _downgrade(severity)
    where = f"{site.api} at {site.addr:#x}"
    if site.security == "permissive":
        message = (
            f"the {site.kind} created by {where} ({_name_phrase(site)}, {namespace} namespace) is given "
            "an explicit NULL DACL, granting every principal access, so a lower-privileged process can "
            "open or pre-create the name"
        )
    elif site.security == "null":
        message = (
            f"the {site.kind} created by {where} ({_name_phrase(site)}, {namespace} namespace) is given a "
            "NULL security descriptor (the creator token default DACL), so a lower-privileged process may "
            "pre-create or open the name"
        )
    else:
        message = (
            f"the {site.kind} created by {where} ({_name_phrase(site)}, {namespace} namespace) has an "
            "unresolved security-descriptor operand; review whether a restrictive descriptor is applied"
        )
    return [
        SquatRow(
            category=CATEGORY_OBJECT,
            severity=severity,
            surface=SURFACE_OBJECT,
            message=message,
            addr=site.addr,
            api=site.api,
            kind=site.kind,
        )
    ]


def classify_objects(sites: Tuple[ObjSite, ...], budget: WorkBudget) -> List[SquatRow]:
    """The ``pipe-without-FIRST_PIPE_INSTANCE`` and ``port/object-without-SD`` rows.

    A definitely-unnamed object (``anonymous`` true) is private and never reported.  Pipes
    are classified by their FIRST_PIPE_INSTANCE flag (an unguarded site whose resolved name
    another site creates with the flag is a later instance and only a low review row), plus
    a ``port/object-without-SD`` row when the pipe's DACL is permissive; every other named
    object by its security-descriptor posture and namespace.
    """
    rows: List[SquatRow] = []
    guarded = _guarded_pipes(sites)
    for site in sites:
        if not budget.spend():
            break
        if site.anonymous is True:
            continue
        if site.kind == OBJ_PIPE:
            rows.extend(_pipe_rows(site, guarded))
            if site.security == SD_PERMISSIVE:
                rows.append(_pipe_dacl_row(site))
        else:
            rows.extend(_object_rows(site))
    return rows
