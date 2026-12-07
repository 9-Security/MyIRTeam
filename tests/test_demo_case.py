"""Checks for the synthetic demo case under examples/demo-case.

1. Every report ingests through ir-collect's report path without 9SEC_EvidW.exe,
   and the case's key facts are present (rules, shared hash, graph).
2. Safety: the case contains only private or documentation IP addresses and
   reserved domain names, so no real infrastructure can be implied.
3. The example report uses every section of the report template, and every
   rule ID, host, SHA1, and evidence digest it cites exists in the evidence.
4. The deep-analysis workflow reaches report ingestion when the engine check
   fails, which is the path the demo exercises.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CASE_DIR = ROOT / "examples" / "demo-case"
EVIDENCE_DIR = CASE_DIR / "evidence"
EXAMPLE_REPORT = CASE_DIR / "example-report.md"
TEMPLATE = ROOT / "templates" / "report-template.md"
sys.path.insert(0, str(ROOT / "ir-collect-mcp"))
sys.path.insert(0, str(ROOT))

from ir_collect.config import Config  # noqa: E402
from ir_collect.shaping import ingest_analysis_report_impl  # noqa: E402

REPORTS = {
    "WKSTN-DEMO-01.summary.json": "summary_v3",
    "SRV-DEMO-02.summary.json": "summary_v3",
    "correlation.json": "correlation_v1",
    "graph-updsvc-hash.json": "graph_v1",
}
DEMO_SHA1 = "5df7e547af1609c6abf134cb4429c7c9cf822b15"
DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network(cidr) for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
RESERVED_DOMAIN_SUFFIXES = (".invalid", ".example", ".test", ".localhost", "example.com", "example.org", "example.net")


def case_text_files() -> list[Path]:
    return sorted(path for path in CASE_DIR.rglob("*") if path.is_file() and path.suffix in {".json", ".md"})


def test_reports_ingest_without_engine() -> None:
    config = Config(exe_path=ROOT / "does-not-exist" / "9SEC_EvidW.exe", evidence_roots=(EVIDENCE_DIR.resolve(),))
    assert sorted(path.name for path in EVIDENCE_DIR.iterdir()) == sorted(REPORTS)
    results = {}
    for name, schema in REPORTS.items():
        result = ingest_analysis_report_impl(config, str(EVIDENCE_DIR / name))
        assert "error" not in result, (name, result)
        assert result["provenance"]["report_claims"]["export_schema"] == schema
        assert result["provenance"]["ingested"] is True
        results[name] = result

    workstation = results["WKSTN-DEMO-01.summary.json"]
    rule_ids = {rule["id"] for rule in workstation["guided_hunt"]["rule_matches"]}
    assert rule_ids == {
        "GH-OFFICE-CHILD-001", "GH-PS-ENC-001", "GH-EXEC-SUSPATH-001", "GH-TASK-001", "GH-CRED-EXPLICIT-001",
    }
    assert all(rule["assessment_status"] == "UNCONFIRMED" for rule in workstation["guided_hunt"]["rule_matches"])
    assert workstation["coverage_reporting"]["fact_source_counts"] == "AVAILABLE"
    assert workstation["load_warnings"], "the SRUM limitation is part of the exercise"
    server = results["SRV-DEMO-02.summary.json"]
    assert {rule["id"] for rule in server["guided_hunt"]["rule_matches"]} == {"GH-LOGON-NET-001", "GH-SVC-001"}

    # Counts must be internally consistent: each fact has exactly one source.
    for name in ("WKSTN-DEMO-01.summary.json", "SRV-DEMO-02.summary.json"):
        summary = results[name]
        assert summary["fact_count"] == sum(summary["fact_source_counts"].values()), name

    correlation = results["correlation.json"]
    host_facts = {host["host"]: host["fact_count"] for host in correlation["hosts"]}
    assert host_facts == {
        "WKSTN-DEMO-01": workstation["fact_count"],
        "SRV-DEMO-02": server["fact_count"],
    }, host_facts
    shared = {(item["entity_type"], item["value"]): item for item in correlation["shared_entities"]}
    assert shared[("Hash", DEMO_SHA1)]["host_count"] == 2
    graph = results["graph-updsvc-hash.json"]
    assert graph["seed_value"] == DEMO_SHA1 and graph["truncated"] is False
    assert {"type": "ServiceName", "value": "NetSyncSvc"}.items() <= next(
        node for node in graph["nodes"] if node["type"] == "ServiceName"
    ).items()
    assert graph["node_count"] == len(graph["nodes"]) and graph["edge_count"] == len(graph["edges"])


def test_only_reserved_network_values() -> None:
    for path in case_text_files():
        text = path.read_text(encoding="utf-8").replace("[.]", ".")
        for match in re.finditer(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", text):
            address = ipaddress.ip_address(match.group(1))
            allowed = address.is_private or any(address in network for network in DOCUMENTATION_NETWORKS)
            assert allowed, f"{path.name}: non-reserved IP address {address}"
        for match in re.finditer(r"(?:hxxps?|https?)://([^/\s'\"`]+)", text):
            host = match.group(1).lower()
            assert host.endswith(RESERVED_DOMAIN_SUFFIXES), f"{path.name}: non-reserved host {host}"
        # Defanged host names (IoC notation) must use reserved names too.
        raw = path.read_text(encoding="utf-8")
        for match in re.finditer(r"\b((?:[A-Za-z0-9-]+\[\.\])+[A-Za-z]{2,})\b", raw):
            host = match.group(1).replace("[.]", ".").lower()
            assert host.endswith(RESERVED_DOMAIN_SUFFIXES), f"{path.name}: non-reserved defanged host {host}"


def section_headings(text: str) -> list[str]:
    return re.findall(r"^## (\d+\. .+)$", text, flags=re.MULTILINE)


def test_example_report_matches_template_and_evidence() -> None:
    report = EXAMPLE_REPORT.read_text(encoding="utf-8")
    assert section_headings(report) == section_headings(TEMPLATE.read_text(encoding="utf-8"))
    evidence_text = "\n".join(path.read_text(encoding="utf-8") for path in EVIDENCE_DIR.iterdir())
    for rule_id in set(re.findall(r"GH-[A-Z-]+-\d{3}", report)):
        assert rule_id in evidence_text, f"report cites unknown rule {rule_id}"
    for host in set(re.findall(r"\b[A-Z]+-DEMO-\d{2}\b", report)):
        assert host in evidence_text, f"report cites unknown host {host}"
    for sha1 in set(re.findall(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", report)):
        assert sha1 in evidence_text, f"report cites unknown SHA1 {sha1}"
    for name in ("WKSTN-DEMO-01", "SRV-DEMO-02"):
        digest = json.loads((EVIDENCE_DIR / f"{name}.summary.json").read_text(encoding="utf-8"))["evidence_digest"]
        assert digest in report, f"report must cite the {name} evidence_digest"
    for state in ("CONFIRMED", "LIKELY", "UNCONFIRMED", "CONTRADICTED"):
        assert f"`{state}`" in report, state


def reachable_from(states: dict[str, dict[str, Any]], start: str) -> set[str]:
    seen: set[str] = set()
    pending = [start]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(states[current].get("transitions", {}).values())
    return seen


def test_workflow_report_only_path() -> None:
    workflow = json.loads((ROOT / "workflows" / "deep-analysis.json").read_text(encoding="utf-8"))
    states = {state["id"]: state for state in workflow["states"]}
    assert states["engine-preflight"]["transitions"]["failed"] == "engine-unavailable-decision"

    router = "input-layout-decision"
    assert states["engine-unavailable-decision"]["transitions"]["without_zip"] == router
    assert states[router]["transitions"]["ingest_report"] == "report-ingest"
    ingest = states["report-ingest"]
    assert ingest["tool"] == "ir-collect/ingest_analysis_report"
    assert ingest["transitions"]["success"] == router
    assert states[router]["transitions"]["all_inputs_routed_without_engine"] == "causal-analysis"

    current = "engine-unavailable-decision"
    path = ("without_zip", "ingest_report", "success", "all_inputs_routed_without_engine")
    for transition in path:
        current = states[current]["transitions"][transition]
    assert current == "causal-analysis"
    assert "dialog-report" in reachable_from(states, "causal-analysis")


def main() -> None:
    test_reports_ingest_without_engine()
    test_only_reserved_network_values()
    test_example_report_matches_template_and_evidence()
    test_workflow_report_only_path()
    print("demo case tests passed (4 cases).")


if __name__ == "__main__":
    main()
