"""Tests: the checks are well formed, the evaluator is correct, the sample scores are honest,
a fixed account is clean, and the generated files are up to date.
"""
import json
from pathlib import Path

from cloudguard.checks import SEVERITIES, evaluate, problems
from cloudguard.checks import load as load_checks
from cloudguard.docs import build
from cloudguard.model import Resource
from cloudguard.remediate import plan
from cloudguard.report import render
from cloudguard.scan import scan_file

ROOT = Path(__file__).resolve().parent.parent
CHECKS = load_checks()
INSECURE = scan_file(ROOT / "samples" / "insecure.json")
HARDENED = scan_file(ROOT / "samples" / "hardened.json")


def test_checks_are_valid():
    assert problems(CHECKS) == []


def test_enough_checks_all_severities_real():
    assert len(CHECKS) >= 15
    assert all(c.severity in SEVERITIES for c in CHECKS)


# ------------------------------------------------------------------ the matcher
def test_leaf_operators():
    assert evaluate({"path": "a.b", "equals": 1}, {"a": {"b": 1}})
    assert evaluate({"path": "a", "missing": True}, {})
    assert evaluate({"path": "a", "in": [1, 2]}, {"a": 2})
    assert not evaluate({"path": "a", "equals": True}, {"a": False})


def test_covers_port_and_internet():
    nsg = {"rules": [{"p": {"access": "Allow", "dir": "Inbound", "src": "Internet", "port": "3000-4000"}}]}
    match = {"for_any": {"path": "rules", "match": {"all": [
        {"path": "p.access", "equals": "Allow"},
        {"path": "p.src", "internet": True},
        {"path": "p.port", "covers_port": 3389},
    ]}}}
    assert evaluate(match, nsg)
    nsg["rules"][0]["p"]["src"] = "10.0.0.0/24"
    assert not evaluate(match, nsg)


def test_rdp_check_fires_only_on_an_open_rule():
    rdp = next(c for c in CHECKS if c.id == "AZ-NSG-001")
    open_nsg = Resource("Microsoft.Network/networkSecurityGroups", "n", "", raw={
        "type": "Microsoft.Network/networkSecurityGroups", "properties": {"securityRules": [
            {"properties": {"access": "Allow", "direction": "Inbound",
                            "sourceAddressPrefix": "Internet", "destinationPortRange": "3389"}}]}})
    safe_nsg = Resource("Microsoft.Network/networkSecurityGroups", "n", "", raw={
        "type": "Microsoft.Network/networkSecurityGroups", "properties": {"securityRules": [
            {"properties": {"access": "Allow", "direction": "Inbound",
                            "sourceAddressPrefix": "10.0.0.0/24", "destinationPortRange": "3389"}}]}})
    assert rdp.hits(open_nsg)
    assert not rdp.hits(safe_nsg)


# ------------------------------------------------------------------ the scans
def test_insecure_scan_is_the_published_number():
    assert INSECURE.counts() == {"critical": 2, "high": 7, "medium": 7, "low": 1}
    assert len(INSECURE.findings) == 17
    assert INSECURE.score == 0 and INSECURE.grade == "F"


def test_clean_resource_has_no_finding():
    assert all(f.resource.name != "vm-jumpbox" for f in INSECURE.findings)


def test_hardened_scan_is_clean():
    assert HARDENED.findings == ()
    assert HARDENED.score == 100 and HARDENED.grade == "A"


def test_every_finding_offers_a_fix():
    for f in INSECURE.findings:
        assert f.check.fix.get("terraform") or f.check.fix.get("cli")


def test_remediation_text():
    assert "to fix" in plan(INSECURE)
    assert "Nothing to fix" in plan(HARDENED)


def test_report_renders():
    assert "Cloud-Guard report" in render(INSECURE, "insecure.json")
    assert "Clean" in render(HARDENED, "hardened.json")


def test_generated_files_up_to_date():
    assert build() == [], "run: python -m cloudguard build"


def test_sample_scan_json_matches():
    data = json.loads((ROOT / "samples" / "insecure.scan.json").read_text(encoding="utf-8"))
    assert data["score"] == INSECURE.score
    assert len(data["findings"]) == len(INSECURE.findings)
