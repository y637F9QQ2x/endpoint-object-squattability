"""The RPC endpoint-registration inventory and its first-writer classifier.

This module reads the ``registrations`` surface: the ``RpcEpRegister`` /
``RpcEpRegisterNoReplace`` endpoint-mapper registrations and the
``RpcServerUseProtseqEp`` / ``RpcServerUseProtseqIf`` / ``RpcServerUseAllProtseqsIf``
(fixed-endpoint) versus ``RpcServerUseProtseq`` / ``RpcServerUseAllProtseqs``
(dynamic-endpoint) protocol-sequence calls.  It parses the
caller-supplied facts into :class:`~.model.RegSite` values and classifies each
endpoint-mapper registration for the ``EPM-dynamic-first-writer`` posture, correlating the
registration with the binary-wide protocol-sequence inventory (an unresolved endpoint is
inferred dynamic when the binary binds only dynamic protocol sequences).
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from .errors import ParseError
from .model import (
    CATEGORY_EPM,
    EP_DYNAMIC,
    EP_FIXED,
    EP_POSTURES,
    EP_UNKNOWN,
    MAX_SITES,
    SURFACE_ENDPOINT,
    RegSite,
    SquatRow,
    WorkBudget,
    normalize_callee,
    render_name,
)

__all__ = (
    "REG_EP_NAMES",
    "REG_EP_NOREPLACE_NAMES",
    "REG_USE_ALL_NAMES",
    "REG_USE_PROTSEQ_EP_NAMES",
    "REG_USE_PROTSEQ_NAMES",
    "classify_registrations",
    "normalize_api",
    "parse_registrations",
    "reg_api_kind",
)

#: rpcrt4.dll exports the endpoint-mapper registrations only in their ANSI and Unicode
#: forms (``RpcEpRegisterA``/``RpcEpRegisterW`` and the ``NoReplace`` pair), and the callee
#: normalizer keeps that suffix, so every spelling is listed.
REG_EP_NAMES = frozenset({"rpcepregister", "rpcepregistera", "rpcepregisterw", "i_rpcepregister"})
REG_EP_NOREPLACE_NAMES = frozenset(
    {
        "rpcepregisternoreplace",
        "rpcepregisternoreplacea",
        "rpcepregisternoreplacew",
        "i_rpcepregisternoreplace",
    }
)
#: Fixed-endpoint protocol-sequence calls: the ``Ep`` forms take an explicit endpoint, and
#: the ``If`` forms (``RpcServerUseProtseqIf`` and ``RpcServerUseAllProtseqsIf``, each also
#: as ``Ex``) use the endpoints in the interface specification (the IDL ``endpoint``
#: attribute), which are fixed as well.
REG_USE_PROTSEQ_EP_NAMES = frozenset(
    {
        "rpcserveruseprotseqep",
        "rpcserveruseprotseqepa",
        "rpcserveruseprotseqepw",
        "rpcserveruseprotseqepex",
        "rpcserveruseprotseqepexa",
        "rpcserveruseprotseqepexw",
        "rpcserveruseprotseqif",
        "rpcserveruseprotseqifa",
        "rpcserveruseprotseqifw",
        "rpcserveruseprotseqifex",
        "rpcserveruseprotseqifexa",
        "rpcserveruseprotseqifexw",
        "rpcserveruseallprotseqsif",
        "rpcserveruseallprotseqsifex",
    }
)
REG_USE_PROTSEQ_NAMES = frozenset(
    {
        "rpcserveruseprotseq",
        "rpcserveruseprotseqa",
        "rpcserveruseprotseqw",
        "rpcserveruseprotseqex",
        "rpcserveruseprotseqexa",
        "rpcserveruseprotseqexw",
    }
)
#: Dynamic-endpoint calls that bind every protocol sequence.  They take no string operand,
#: so rpcrt4.dll exports them without an ``A``/``W`` suffix.
REG_USE_ALL_NAMES = frozenset(
    {
        "rpcserveruseallprotseqs",
        "rpcserveruseallprotseqsex",
    }
)

_REG_FIELDS = frozenset({"api", "addr", "endpoint", "endpoint_posture"})

# reg_api_kind results
_KIND_EP = "ep_register"
_KIND_EP_NOREPLACE = "ep_register_no_replace"
_KIND_PROTSEQ_EP = "use_protseq_ep"
_KIND_PROTSEQ = "use_protseq"
_KIND_ALL = "use_all_protseqs"


def normalize_api(name: object) -> str:
    """A callee name reduced to its bare identifier, lowercased.

    ``combase.dll!RpcEpRegister``, ``Ns::RpcEpRegister`` and ``__imp_RpcEpRegister`` all
    reduce to ``rpcepregister``.  Thin wrapper over :func:`~.model.normalize_callee`, the
    one implementation shared with the object surface and the adapter.
    """
    return normalize_callee(name)


def reg_api_kind(api: object) -> Optional[str]:
    """Classify a registration callee into its role, or ``None`` when it is not tracked."""
    bare = normalize_api(api)
    if bare in REG_EP_NOREPLACE_NAMES:
        return _KIND_EP_NOREPLACE
    if bare in REG_EP_NAMES:
        return _KIND_EP
    if bare in REG_USE_PROTSEQ_EP_NAMES:
        return _KIND_PROTSEQ_EP
    if bare in REG_USE_PROTSEQ_NAMES:
        return _KIND_PROTSEQ
    if bare in REG_USE_ALL_NAMES:
        return _KIND_ALL
    return None


def _require_mapping(value: object, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ParseError(f"must be an object, not {type(value).__name__}", where)
    return value


def _parse_site(raw: object, where: str) -> RegSite:
    data = _require_mapping(raw, where)
    unknown = set(data) - _REG_FIELDS
    if unknown:
        raise ParseError(f"unknown field(s) {', '.join(sorted(repr(key) for key in unknown))}", where)
    if "api" not in data:
        raise ParseError("missing 'api'", where)
    if "addr" not in data:
        raise ParseError("missing 'addr'", where)
    posture = data.get("endpoint_posture", EP_UNKNOWN)
    if posture not in EP_POSTURES:
        raise ParseError(f"endpoint_posture must be one of {', '.join(EP_POSTURES)}", where)
    kwargs: Dict[str, Any] = {"api": data["api"], "addr": data["addr"], "endpoint_posture": posture}
    if "endpoint" in data:
        kwargs["endpoint"] = data["endpoint"]
    try:
        return RegSite(**kwargs)
    except (TypeError, ValueError) as exc:
        raise ParseError(str(exc), where) from exc


def _bounded(items: object, cap: int, where: str) -> Tuple[list, Optional[str]]:
    """``items`` as a list truncated to ``cap``, with a note when it was longer (never silent)."""
    if not isinstance(items, (list, tuple)):
        raise ParseError(f"must be a list, not {type(items).__name__}", where)
    total = len(items)
    if total > cap:
        note = f"{where} (at least {total}, analyzed {cap})"
        return list(items[:cap]), note
    return list(items), None


def parse_registrations(raw: object, where: str = "registrations") -> Tuple[Tuple[RegSite, ...], Optional[str]]:
    """Validate the registration facts into a tuple of :class:`~.model.RegSite`.

    Returns the sites and an optional truncation note; truncated input always produces a
    note.  Raises :class:`~.errors.ParseError` on any malformed entry.
    """
    bounded, note = _bounded(raw, MAX_SITES, where)
    sites = tuple(_parse_site(item, f"{where}[{index}]") for index, item in enumerate(bounded))
    return sites, note


def _endpoint_label(site: RegSite) -> str:
    base = f"{site.api} at {site.addr:#x}"
    return f"{base} (endpoint {render_name(site.endpoint)})" if site.endpoint else base


def _protseq_posture(sites: Tuple[RegSite, ...], budget: WorkBudget) -> Tuple[int, int, bool]:
    """Count the fixed-endpoint and dynamic-endpoint protocol-sequence sites.

    Scanning the whole inventory per registration would be quadratic; this computes the two
    witnesses once and spends one budget unit per site so the whole pass stays bounded.
    The third value is ``False`` when the budget stopped the pass before every site was
    counted (the two counts are then lower bounds).
    """
    fixed = 0
    dynamic = 0
    for site in sites:
        if not budget.spend():
            return fixed, dynamic, False
        kind = reg_api_kind(site.api)
        if kind == _KIND_PROTSEQ_EP:
            fixed += 1
        elif kind in (_KIND_PROTSEQ, _KIND_ALL):
            dynamic += 1
    return fixed, dynamic, True


def _effective_posture(site: RegSite, has_fixed: bool, has_dynamic: bool) -> Tuple[str, str]:
    """The effective endpoint posture of an endpoint-mapper registration and its severity.

    An explicit per-site posture wins.  When the site posture is unknown, the binary-wide
    protocol-sequence inventory decides: only-dynamic binding implies a dynamic endpoint
    (inferred, so medium severity), only-fixed implies a fixed endpoint, and an ambiguous or
    empty inventory stays unknown (a low-severity review row).
    """
    if site.endpoint_posture == EP_FIXED:
        return EP_FIXED, "low"
    if site.endpoint_posture == EP_DYNAMIC:
        return EP_DYNAMIC, "high"
    # unknown per-site posture: infer from the binary-wide protocol-sequence posture
    if has_dynamic and not has_fixed:
        return EP_DYNAMIC, "medium"
    if has_fixed and not has_dynamic:
        return EP_FIXED, "low"
    return EP_UNKNOWN, "low"


def _epm_message(site: RegSite, kind: str, posture: str, inferred: bool) -> str:
    where = _endpoint_label(site)
    no_replace = kind == _KIND_EP_NOREPLACE
    if posture == EP_DYNAMIC and not inferred:
        core = (
            f"{where} advertises a dynamic endpoint with no fixed endpoint; the endpoint mapper "
            "hands clients the first registrant, so a process that registers this interface first "
            "wins the endpoint"
        )
    elif posture == EP_DYNAMIC and inferred:
        core = (
            f"{where} could not be resolved to a fixed endpoint, and the server binds only dynamic "
            "protocol sequences (no RpcServerUseProtseqEp), so the registered endpoint is dynamic "
            "and first-writer-squattable at the endpoint mapper"
        )
    else:
        core = (
            f"{where} registers an endpoint whose posture could not be resolved and whose "
            "protocol-sequence binding is ambiguous; review whether the endpoint is dynamic"
        )
    if no_replace:
        core += "; RpcEpRegisterNoReplace does not evict an existing entry, so a pre-registered squatter is kept"
    return core


def classify_registrations(
    sites: Tuple[RegSite, ...], budget: WorkBudget, inventory_complete: bool = True
) -> Tuple[List[SquatRow], int, int]:
    """The ``EPM-dynamic-first-writer`` rows for the registration inventory.

    Returns the rows plus the fixed-endpoint and dynamic-endpoint protocol-sequence counts.
    Only endpoint-mapper registrations (``RpcEpRegister`` / ``RpcEpRegisterNoReplace``)
    produce a row; a registration judged to carry a fixed, well-known endpoint is clean.

    ``inventory_complete`` is ``False`` when ``sites`` is a truncated prefix of the binary's
    registrations.  The binary-wide protocol-sequence posture is then ambiguous (a witness
    may lie past the cap), as it is when the budget stops the witness count early, so an
    unknown per-site posture stays unknown instead of being inferred from a partial inventory.
    """
    fixed, dynamic, counted = _protseq_posture(sites, budget)
    if inventory_complete and counted:
        has_fixed = fixed > 0
        has_dynamic = dynamic > 0
    else:
        has_fixed = has_dynamic = False  # partial inventory: no binary-wide inference
    rows: List[SquatRow] = []
    for site in sites:
        if not budget.spend():
            break
        kind = reg_api_kind(site.api)
        if kind not in (_KIND_EP, _KIND_EP_NOREPLACE):
            continue
        posture, severity = _effective_posture(site, has_fixed, has_dynamic)
        if posture == EP_FIXED:
            continue
        inferred = site.endpoint_posture == EP_UNKNOWN and posture == EP_DYNAMIC
        rows.append(
            SquatRow(
                category=CATEGORY_EPM,
                severity=severity,
                surface=SURFACE_ENDPOINT,
                message=_epm_message(site, kind, posture, inferred),
                addr=site.addr,
                api=site.api,
                kind=kind,
            )
        )
    return rows, fixed, dynamic
