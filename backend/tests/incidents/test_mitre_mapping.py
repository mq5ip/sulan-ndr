from __future__ import annotations

import pytest

from app.domains.incidents.mitre import (
    canonical_tactic,
    complete_mitre,
    infer_mitre,
    merge_mitre_tactics,
    resolve_alert_mitre,
    tactic_for_technique,
)


@pytest.mark.parametrize(
    ("alert_type", "expected"),
    [
        ("sql_injection", ("TA0001", "T1190")),
        ("xss", ("TA0002", "T1059.007")),
        ("scan", ("TA0007", "T1046")),
        ("port_scan", ("TA0007", "T1046")),
        ("brute_force", ("TA0006", "T1110")),
        ("c2", ("TA0011", "T1071")),
        ("command_and_control", ("TA0011", "T1071")),
        ("dns_tunnel", ("TA0011", "T1071.004")),
        ("dga_domain", ("TA0011", "T1568.002")),
        ("icmp_tunnel", ("TA0011", "T1572")),
        ("data_exfiltration", ("TA0010", "T1041")),
        ("lateral_movement", ("TA0008", "T1021")),
        ("ransomware", ("TA0040", "T1486")),
        ("coin_mining", ("TA0040", "T1496")),
        ("credential_dump", ("TA0006", "T1003")),
        ("webshell", ("TA0003", "T1505.003")),
        ("powershell", ("TA0002", "T1059.001")),
    ],
)
def test_infer_mitre_from_known_alert_types(alert_type: str, expected: tuple[str, str]) -> None:
    assert infer_mitre(alert_type=alert_type) == expected


def test_infer_mitre_from_tags_titles_category_and_evidence() -> None:
    assert infer_mitre(
        alert_type="manual", title="Ransomware note from analyst"
    ) == ("TA0040", "T1486")
    assert infer_mitre(alert_type="malware", tags=["webshell_php"]) == (
        "TA0003", "T1505.003",
    )
    assert infer_mitre(alert_type="av", tags=["coinminer"]) == ("TA0040", "T1496")
    assert infer_mitre(alert_type="malware", tags=["credentialdump"]) == (
        "TA0006", "T1003",
    )
    assert infer_mitre(tags=["powershell_stager"]) == ("TA0002", "T1059.001")
    assert infer_mitre(category="brute_force") == ("TA0006", "T1110")
    assert infer_mitre(evidence={"category": "port_scan"}) == ("TA0007", "T1046")


def test_infer_mitre_uses_kill_chain_only_as_fallback_and_keeps_unknown_empty() -> None:
    assert infer_mitre(kill_chain_phase="collection") == ("TA0009", None)
    assert infer_mitre(alert_type="mystery", title="odd thing") == (None, None)
    assert infer_mitre(alert_type="malware", tags=["suspicious_filename"]) == (None, None)
    assert infer_mitre() == (None, None)


def test_complete_mitre_preserves_explicit_values_and_only_pairs_matching_tactics() -> None:
    assert complete_mitre(
        "Custom Tactic", "T9999", alert_type="ransomware",
    ) == ("Custom Tactic", "T9999")
    assert complete_mitre(
        "Initial Access", None, alert_type="sql_injection",
    ) == ("Initial Access", "T1190")
    assert complete_mitre("TA0040", None, alert_type="sql_injection") == ("TA0040", None)
    assert complete_mitre(None, "T1046", alert_type="sql_injection") == ("TA0007", "T1046")
    assert complete_mitre(None, "t1046") == ("TA0007", "t1046")


def test_resolve_alert_mitre_reads_orm_or_dict_fields_without_erasing_existing() -> None:
    assert resolve_alert_mitre({"alert_type": "xss"}) == ("TA0002", "T1059.007")
    assert resolve_alert_mitre({"mitre_tactic": "TA0011"}) == ("TA0011", None)
    assert resolve_alert_mitre(
        {"mitre_tactic": "TA0006", "mitre_technique": "T1110", "alert_type": "sql_injection"}
    ) == ("TA0006", "T1110")
    assert resolve_alert_mitre({}) == (None, None)


def test_merge_mitre_tactics_dedupes_by_canonical_key_in_original_order() -> None:
    assert merge_mitre_tactics(
        ["Initial Access", "TA0001", "自定义"], ["initial_access", "TA0011"],
    ) == ["Initial Access", "自定义", "TA0011"]
    assert merge_mitre_tactics(["初始访问", "TA0001"]) == ["初始访问"]
    assert merge_mitre_tactics(None, [], [None, ""]) == []


def test_tactic_aliases_and_technique_parent_mapping() -> None:
    assert canonical_tactic("initial_access") == "TA0001"
    assert canonical_tactic("TA0001") == "TA0001"
    assert canonical_tactic("not-a-tactic") is None
    assert tactic_for_technique("T1071.004") == "TA0011"
    assert tactic_for_technique("T1486") == "TA0040"
    assert tactic_for_technique("T9999") is None
