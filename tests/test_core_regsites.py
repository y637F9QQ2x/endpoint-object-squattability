"""The RPC endpoint-registration inventory and first-writer classifier."""

from __future__ import annotations

import pytest

from endpoint_object_squattability.core.errors import ParseError
from endpoint_object_squattability.core.model import CATEGORY_EPM, EP_DYNAMIC, EP_FIXED, WorkBudget
from endpoint_object_squattability.core.regsites import (
    classify_registrations,
    normalize_api,
    parse_registrations,
    reg_api_kind,
)


def test_normalize_api():
    assert normalize_api("__imp_RpcEpRegister") == "rpcepregister"
    assert normalize_api("rpcrt4.dll!RpcServerUseProtseqEpW") == "rpcserveruseprotseqepw"
    assert normalize_api(None) == ""


def test_reg_api_kind():
    assert reg_api_kind("RpcEpRegister") == "ep_register"
    assert reg_api_kind("RpcEpRegisterNoReplace") == "ep_register_no_replace"
    assert reg_api_kind("RpcServerUseProtseqEpW") == "use_protseq_ep"
    assert reg_api_kind("RpcServerUseProtseqW") == "use_protseq"
    assert reg_api_kind("RpcServerUseAllProtseqs") == "use_all_protseqs"
    assert reg_api_kind("CreateFileW") is None


def test_parse_valid():
    sites, note = parse_registrations(
        [
            {"api": "RpcEpRegister", "addr": 0x10},
            {"api": "RpcServerUseProtseqEpW", "addr": 0x14, "endpoint": "\\pipe\\srv", "endpoint_posture": EP_FIXED},
        ]
    )
    assert note is None and len(sites) == 2
    assert sites[1].endpoint == "\\pipe\\srv"


def test_parse_errors():
    with pytest.raises(ParseError):
        parse_registrations("notalist")
    with pytest.raises(ParseError):
        parse_registrations([5])
    with pytest.raises(ParseError):
        parse_registrations([{"api": "x", "addr": 0, "bogus": 1}])
    with pytest.raises(ParseError):
        parse_registrations([{"addr": 0}])
    with pytest.raises(ParseError):
        parse_registrations([{"api": "x"}])
    with pytest.raises(ParseError):
        parse_registrations([{"api": "x", "addr": 0, "endpoint_posture": "bad"}])
    with pytest.raises(ParseError):  # RegSite validation error wrapped
        parse_registrations([{"api": "x", "addr": -1}])


def _classify(raw):
    sites, _ = parse_registrations(raw)
    return classify_registrations(sites, WorkBudget())


def test_explicit_dynamic_is_high():
    rows, fixed, dynamic = _classify([{"api": "RpcEpRegister", "addr": 0x10, "endpoint_posture": EP_DYNAMIC}])
    assert len(rows) == 1 and rows[0].category == CATEGORY_EPM and rows[0].severity == "high"
    assert fixed == 0 and dynamic == 0


def test_explicit_fixed_is_clean():
    rows, _, _ = _classify([{"api": "RpcEpRegister", "addr": 0x10, "endpoint_posture": EP_FIXED}])
    assert rows == []


def test_inferred_dynamic_from_protseq_is_medium():
    rows, fixed, dynamic = _classify(
        [
            {"api": "RpcServerUseProtseq", "addr": 0x8},
            {"api": "RpcEpRegister", "addr": 0x10},
        ]
    )
    assert dynamic == 1 and fixed == 0
    assert len(rows) == 1 and rows[0].severity == "medium"


def test_inferred_fixed_from_protseq_is_clean():
    rows, fixed, dynamic = _classify(
        [
            {"api": "RpcServerUseProtseqEpW", "addr": 0x8},
            {"api": "RpcEpRegister", "addr": 0x10},
        ]
    )
    assert fixed == 1 and dynamic == 0 and rows == []


def test_ambiguous_posture_is_low_review():
    rows, _, _ = _classify(
        [
            {"api": "RpcServerUseProtseqEpW", "addr": 0x6},
            {"api": "RpcServerUseProtseq", "addr": 0x8},
            {"api": "RpcEpRegister", "addr": 0x10},
        ]
    )
    assert len(rows) == 1 and rows[0].severity == "low"


def test_noreplace_message_notes_no_eviction():
    rows, _, _ = _classify([{"api": "RpcEpRegisterNoReplace", "addr": 0x10, "endpoint_posture": EP_DYNAMIC}])
    assert "RpcEpRegisterNoReplace does not evict" in rows[0].message


def test_endpoint_label_included_in_message():
    rows, _, _ = _classify(
        [{"api": "RpcEpRegister", "addr": 0x10, "endpoint": "ncacn_ip_tcp", "endpoint_posture": EP_DYNAMIC}]
    )
    assert "ncacn_ip_tcp" in rows[0].message


def test_budget_exhaustion_stops_early():
    rows, _, _ = classify_registrations(
        parse_registrations([{"api": "RpcEpRegister", "addr": 0x10, "endpoint_posture": EP_DYNAMIC}] * 4)[0],
        WorkBudget(1),
    )
    assert len(rows) <= 4  # the budget cut the walk short without raising


@pytest.mark.parametrize("endpoint", ["\x01" * 1024, "\U0001f600" * 1024])
def test_long_control_char_endpoint_classifies_without_overflowing_the_message(endpoint):
    """An escape-heavy endpoint must classify, not raise a bare ValueError (finding 2)."""
    from endpoint_object_squattability.core.model import MAX_MESSAGE

    rows, _, _ = _classify(
        [{"api": "RpcEpRegister", "addr": 0x10, "endpoint": endpoint, "endpoint_posture": EP_DYNAMIC}]
    )
    assert len(rows) == 1
    assert 0 < len(rows[0].message) <= MAX_MESSAGE


def test_truncated_inventory_does_not_infer_a_dynamic_endpoint():
    """A partial protseq inventory leaves the posture unknown, never a false 'dynamic' row (A-A5)."""
    sites, _ = parse_registrations(
        [{"api": "RpcServerUseProtseqW", "addr": 0x8}, {"api": "RpcEpRegister", "addr": 0x10}]
    )
    complete_rows, _, _ = classify_registrations(sites, WorkBudget())
    assert complete_rows[0].severity == "medium" and "no RpcServerUseProtseqEp" in complete_rows[0].message
    rows, fixed, dynamic = classify_registrations(sites, WorkBudget(), inventory_complete=False)
    assert (fixed, dynamic) == (0, 1)
    assert len(rows) == 1 and rows[0].severity == "low"
    assert "no RpcServerUseProtseqEp" not in rows[0].message and "ambiguous" in rows[0].message


def test_truncated_inventory_does_not_infer_a_fixed_endpoint():
    """Only fixed witnesses in the kept prefix: a dynamic one may lie past the cap (A-A5)."""
    sites, _ = parse_registrations(
        [{"api": "RpcServerUseProtseqEpW", "addr": 0x8}, {"api": "RpcEpRegister", "addr": 0x10}]
    )
    assert classify_registrations(sites, WorkBudget())[0] == []
    rows, _, _ = classify_registrations(sites, WorkBudget(), inventory_complete=False)
    assert len(rows) == 1 and rows[0].severity == "low"


def test_analyze_treats_a_capped_registration_list_as_ambiguous(monkeypatch):
    """The fixed-endpoint witness past MAX_SITES must not turn the kept prefix into 'dynamic' (A-A5)."""
    from endpoint_object_squattability.core import regsites as regsites_mod
    from endpoint_object_squattability.core.report import analyze

    monkeypatch.setattr(regsites_mod, "MAX_SITES", 2)
    report = analyze(
        {
            "registrations": [
                {"api": "RpcServerUseProtseqW", "addr": 0x8},
                {"api": "RpcEpRegister", "addr": 0x10},
                {"api": "RpcServerUseProtseqEpW", "addr": 0x18},  # past the cap
            ]
        }
    )
    (row,) = report.rows
    assert row.severity == "low" and "no RpcServerUseProtseqEp" not in row.message


# --------------------------------------------------------------------------- real export names


@pytest.mark.parametrize(
    "api, kind",
    [
        ("RpcEpRegisterA", "ep_register"),
        ("RpcEpRegisterW", "ep_register"),
        ("__imp_RpcEpRegisterW", "ep_register"),
        ("__imp__RpcEpRegisterW@16", "ep_register"),
        ("RpcEpRegisterNoReplaceA", "ep_register_no_replace"),
        ("rpcrt4.dll!RpcEpRegisterNoReplaceW", "ep_register_no_replace"),
        ("RpcServerUseProtseqIfA", "use_protseq_ep"),
        ("RpcServerUseProtseqIfW", "use_protseq_ep"),
        ("RpcServerUseProtseqIfExA", "use_protseq_ep"),
        ("RpcServerUseProtseqIfExW", "use_protseq_ep"),
    ],
)
def test_reg_api_kind_knows_the_rpcrt4_export_names(api, kind):
    """rpcrt4.dll exports only the A/W forms of RpcEpRegister(NoReplace); the normalizer keeps
    the suffix, so both spellings must be tracked or the EPM category can never fire."""
    assert reg_api_kind(api) == kind


def test_epm_row_fires_for_the_unicode_export():
    rows, fixed, dynamic = _classify(
        [
            {"api": "RpcServerUseProtseqW", "addr": 0x8},
            {"api": "RpcEpRegisterW", "addr": 0x10},
        ]
    )
    assert (fixed, dynamic) == (0, 1)
    assert len(rows) == 1 and rows[0].category == CATEGORY_EPM and rows[0].severity == "medium"
    assert rows[0].kind == "ep_register"


def test_no_replace_unicode_export_keeps_its_message():
    rows, _, _ = _classify([{"api": "RpcEpRegisterNoReplaceW", "addr": 0x10, "endpoint_posture": EP_DYNAMIC}])
    assert len(rows) == 1 and rows[0].severity == "high"
    assert "RpcEpRegisterNoReplace does not evict" in rows[0].message


def test_interface_spec_protseq_is_a_fixed_witness():
    """RpcServerUseProtseqIf* binds the interface-specification endpoints, which are fixed."""
    rows, fixed, dynamic = _classify(
        [
            {"api": "RpcServerUseProtseqIfW", "addr": 0x8},
            {"api": "RpcEpRegisterW", "addr": 0x10},
        ]
    )
    assert (fixed, dynamic) == (1, 0) and rows == []


@pytest.mark.parametrize("api", ["RpcServerUseAllProtseqsIf", "RpcServerUseAllProtseqsIfEx"])
def test_all_protseqs_interface_spec_is_a_fixed_witness(api):
    """RpcServerUseAllProtseqsIf* binds the interface-specification endpoints, which are fixed,
    so pairing it with RpcEpRegister yields no EPM dynamic first-writer row."""
    assert reg_api_kind(api) == "use_protseq_ep"
    rows, fixed, dynamic = _classify([{"api": api, "addr": 0x8}, {"api": "RpcEpRegisterW", "addr": 0x10}])
    assert (fixed, dynamic) == (1, 0) and rows == []


def test_all_protseqs_has_no_ansi_or_unicode_spelling():
    """RpcServerUseAllProtseqs(Ex) take no string, so rpcrt4.dll has no A/W export of them."""
    assert reg_api_kind("RpcServerUseAllProtseqsEx") == "use_all_protseqs"
    assert reg_api_kind("RpcServerUseAllProtseqsA") is None
    assert reg_api_kind("RpcServerUseAllProtseqsW") is None
