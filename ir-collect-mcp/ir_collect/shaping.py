"""Bounded shaping of IR_Collect summary, correlation, and graph output, and report ingest."""

from __future__ import annotations

from typing import Any

from ir_collect.bounded import clip_value, fit_to_budget
from ir_collect.common import read_json_file, utc_now
from ir_collect.config import Config
from ir_collect.limits import (
    MAX_EDGES,
    MAX_EVIDENCE_PER_RULE,
    MAX_INGESTED_REPORT_BYTES,
    MAX_NODES,
    MAX_NOTES,
    MAX_SHARED_ENTITIES,
    MAX_TEMPORAL,
    SERVER_SCHEMA_VERSION,
    SUPPORTED_SCHEMAS,
)
from ir_collect.workspace import validate_evidence_file


REPORT_CLAIM_KEYS = ("tool_name", "tool_version", "export_schema", "generated_at", "evidence_digest")


def _provenance(data: dict[str, Any], measured: dict[str, Any]) -> dict[str, Any]:
    """Provenance with what the report says about itself kept apart.

    For an ingested report every field is the file's own claim, so tool name,
    version and digest go under ``report_claims`` instead of standing next to
    the server's measured values. Engine output keeps them at the top, since
    the verified engine wrote them.
    """
    claims = {key: data.get(key) for key in REPORT_CLAIM_KEYS if data.get(key) is not None}
    if measured.get("ingested"):
        return {**measured, "report_claims": claims}
    return {**claims, **measured}


def _nonzero(counts: Any) -> dict[str, Any]:
    if not isinstance(counts, dict):
        return {}
    return {k: v for k, v in counts.items() if v}


def shape_summary(data: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Trim a raw summary_v3 payload to a capped, caller-friendly structure."""
    gh = data.get("guided_hunt") or {}
    rule_matches = []
    for m in (gh.get("rule_matches") or []):
        if not isinstance(m, dict):
            continue
        rule_matches.append({
            "id": m.get("id"),
            "title": m.get("title"),
            "severity": m.get("severity"),
            "attack_tactic": m.get("attack_tactic"),
            "attack_technique_id": m.get("attack_technique_id"),
            "attack_technique_name": m.get("attack_technique_name"),
            "summary": m.get("summary"),
            "evidence": (m.get("evidence") or [])[:MAX_EVIDENCE_PER_RULE],
            "fact_id_count": len(m.get("fact_ids") or []),
            "suggested_hypothesis_id": m.get("suggested_hypothesis_id"),
            "assessment_status": "UNCONFIRMED",
            "requires_correlation": True,
        })
    hypotheses = []
    for h in (gh.get("hypothesis_templates") or []):
        if isinstance(h, dict):
            hypotheses.append({k: h.get(k) for k in ("id", "title", "question", "why")})

    evidence = data.get("evidence") or []
    fact_source_counts = _nonzero(data.get("fact_source_counts"))
    entity_type_counts = _nonzero(data.get("entity_type_counts"))
    fact_count = data.get("fact_count")
    if fact_source_counts:
        fact_source_status = "AVAILABLE"
    elif isinstance(fact_count, int) and fact_count == 0:
        fact_source_status = "EMPTY_ANALYSIS"
    else:
        fact_source_status = "UNAVAILABLE"
    if entity_type_counts:
        entity_type_status = "AVAILABLE"
    elif isinstance(fact_count, int) and fact_count == 0:
        entity_type_status = "EMPTY_ANALYSIS"
    else:
        entity_type_status = "UNAVAILABLE"
    result = {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "provenance": _provenance(data, provenance),
        "host": data.get("host"),
        "analysis_mode": data.get("analysis_mode"),
        "fact_count": fact_count,
        "fact_source_counts": fact_source_counts,
        "entity_type_counts": entity_type_counts,
        "coverage_reporting": {
            "fact_source_counts": fact_source_status,
            "entity_type_counts": entity_type_status,
            "artifact_coverage": "NOT_PROVIDED_BY_SUMMARY_SCHEMA",
            "note": (
                "UNAVAILABLE means the summary omitted usable counts; it does not mean the "
                "artifact type was absent. Use artifact-forensic inventory for raw ZIP coverage."
            ),
        },
        "guided_hunt": {"rule_matches": rule_matches, "hypothesis_templates": hypotheses},
        "parser_notes": (data.get("parser_notes") or [])[:MAX_NOTES],
        "load_warnings": (data.get("load_warnings") or [])[:MAX_NOTES],
        "evidence_manifest_count": len(evidence) if isinstance(evidence, list) else 0,
        "disclaimer": "Guided Hunt rule matches are explainable leads derived from facts, not verdicts.",
    }
    return fit_to_budget(
        clip_value(result),
        [("guided_hunt", "rule_matches"), ("guided_hunt", "hypothesis_templates"),
         ("parser_notes",), ("load_warnings",)],
    )


def shape_correlation(data: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Trim a raw correlation_v1 payload (cross-host shared entities + temporal)."""
    raw_shared = data.get("shared_entities")
    shared: list[Any] = raw_shared if isinstance(raw_shared, list) else []
    raw_temporal = data.get("temporal_correlations")
    temporal: list[Any] = raw_temporal if isinstance(raw_temporal, list) else []
    hosts = [h for h in (data.get("hosts") or []) if isinstance(h, dict)]
    result = {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "provenance": _provenance(data, provenance),
        "host_count": data.get("host_count"),
        "ready_hosts": data.get("ready_hosts"),
        "skipped_hosts": data.get("skipped_hosts"),
        "bucket_minutes": data.get("bucket_minutes"),
        "entity_types": data.get("entity_types"),
        "hosts": [{k: h.get(k) for k in ("host", "case_id", "fact_count", "evidence_digest")} for h in hosts][:MAX_NOTES],
        "shared_entity_count": len(shared),
        "shared_entities": shared[:MAX_SHARED_ENTITIES],
        "temporal_correlation_count": len(temporal),
        "temporal_correlations": temporal[:MAX_TEMPORAL],
        "truncated": len(shared) > MAX_SHARED_ENTITIES or len(temporal) > MAX_TEMPORAL,
        "disclaimer": "Shared entities are factual cross-host pivots, not verdicts.",
    }
    return fit_to_budget(
        clip_value(result),
        [("shared_entities",), ("temporal_correlations",), ("hosts",)],
    )


def shape_graph(data: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Trim a raw graph_v1 payload (multi-hop investigation graph)."""
    raw_nodes = data.get("nodes")
    nodes: list[Any] = raw_nodes if isinstance(raw_nodes, list) else []
    raw_edges = data.get("edges")
    edges: list[Any] = raw_edges if isinstance(raw_edges, list) else []
    result = {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "provenance": _provenance(data, provenance),
        "seed_type": data.get("seed_type"),
        "seed_value": data.get("seed_value"),
        "max_depth": data.get("max_depth"),
        "per_hop_fanout": data.get("per_hop_fanout"),
        "host_count": data.get("host_count"),
        "node_count": data.get("node_count"),
        "edge_count": data.get("edge_count"),
        "nodes": nodes[:MAX_NODES],
        "edges": edges[:MAX_EDGES],
        "truncated": len(nodes) > MAX_NODES or len(edges) > MAX_EDGES,
        "disclaimer": "Graph nodes/edges are factual entity relationships, not verdicts.",
    }
    return fit_to_budget(clip_value(result), [("edges",), ("nodes",)])


SHAPERS = {"summary_v3": shape_summary, "correlation_v1": shape_correlation, "graph_v1": shape_graph}


def ingest_analysis_report_impl(cfg: Config, report_path: str) -> dict[str, Any]:
    try:
        p = validate_evidence_file(report_path, cfg)
    except ValueError as exc:
        return {"error": str(exc)}
    try:
        data = read_json_file(p, MAX_INGESTED_REPORT_BYTES)
    except (ValueError, OSError) as exc:
        return {"error": f"could not read/parse JSON report: {exc}"}
    if not isinstance(data, dict):
        return {"error": "report is not a JSON object."}
    schema = data.get("export_schema")
    # A non-string schema (e.g. a JSON list) is unhashable and simply unsupported.
    shaper = SHAPERS.get(schema) if isinstance(schema, str) else None
    if shaper is None:
        return {"error": f"unrecognized or missing export_schema: {schema!r}. Supported: {list(SUPPORTED_SCHEMAS)}"}
    return shaper(data, {"ingested": True, "source_report": str(p)})
