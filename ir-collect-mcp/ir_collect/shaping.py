"""Bounded shaping of IR_Collect summary, correlation, and graph output, and report ingest."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from ir_collect.bounded import clip_text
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
    claims = {
        key: _claim(data.get(key)) for key in REPORT_CLAIM_KEYS if data.get(key) is not None
    }
    if measured.get("ingested"):
        return {**measured, "report_claims": claims}
    return {**claims, **measured}


MAX_CLAIM_CHARS = 128
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "info": 4}


def _claim(value: Any) -> Any:
    """A report's claim about itself: a short scalar, or a note of its type."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return clip_text(value, MAX_CLAIM_CHARS)
    return f"[non-scalar {type(value).__name__}]"


class _Checks:
    """What shaping could not use or left out, reported with the result."""

    def __init__(self) -> None:
        self.warnings: list[str] = []
        self.limits: dict[str, int] = {}

    def typed(self, value: Any, kind: type, path: str) -> Any:
        """``value`` if it has the expected type; absent is empty, anything else is reported."""
        if value is None:
            return kind()
        if isinstance(value, kind):
            return value
        warning = f"{path}: expected {kind.__name__}, got {type(value).__name__}; ignored"
        if warning not in self.warnings and len(self.warnings) < 50:
            self.warnings.append(warning)
        return kind()

    def first(self, items: list[Any], limit: int, path: str) -> list[Any]:
        if len(items) > limit:
            self.limits[path] = self.limits.get(path, 0) + len(items) - limit
        return items[:limit]

    def objects(self, items: list[Any], path: str) -> list[dict[str, Any]]:
        """The JSON objects in ``items``; anything else is reported, not silently dropped."""
        kept = []
        for item in items:
            if isinstance(item, dict):
                kept.append(item)
            else:
                self.reject(f"{path}[]", type(item).__name__)
        return kept

    def reject_value(self, path: str, expected: str, value: Any) -> None:
        warning = f"{path}: expected {expected}, got {type(value).__name__}; ignored"
        if warning not in self.warnings and len(self.warnings) < 50:
            self.warnings.append(warning)

    def reject(self, path: str, found: str) -> None:
        warning = f"{path}: expected dict, got {found}; ignored"
        if warning not in self.warnings and len(self.warnings) < 50:
            self.warnings.append(warning)

    def attach(self, result: dict[str, Any]) -> dict[str, Any]:
        if "truncated" in result and self.limits:
            result["truncated"] = True
        if self.warnings:
            result["shape_warnings"] = self.warnings
        if self.limits:
            result["shaping_limits"] = self.limits
        return result


def _severity_rank(match: dict[str, Any]) -> int:
    return SEVERITY_ORDER.get(str(match.get("severity") or "").strip().lower(), 5)


def _nonzero(counts: Any) -> dict[str, Any]:
    if not isinstance(counts, dict):
        return {}
    return {k: v for k, v in counts.items() if v}


def _pairs_to_dict(value: Any) -> Any:
    """A .NET DataContract dictionary as a dict.

    The engine's summary serializer writes ``Dictionary<string, int>`` as a list
    of ``{"Key": ..., "Value": ...}`` objects. Such a list becomes a dict; any
    other value, including a list with another shape or a repeated key, is
    returned unchanged so the caller reports it.
    """
    if not isinstance(value, list):
        return value
    result: dict[Any, Any] = {}
    for item in value:
        if not isinstance(item, dict) or set(item) != {"Key", "Value"} or not isinstance(item["Key"], str):
            return value
        if item["Key"] in result:
            return value
        result[item["Key"]] = item["Value"]
    return result


def _counts(checks: _Checks, data: dict[str, Any], key: str, fact_count: Any) -> tuple[dict[str, Any], str]:
    """Non-zero counts and their coverage status; a malformed field is UNAVAILABLE, never empty."""
    raw = _pairs_to_dict(data.get(key))
    typed = checks.typed(raw, dict, key)
    valid = True
    for name, value in typed.items():
        if not _is_count(value):
            checks.reject_value(f"{key}.{name}"[:120], "a non-negative integer", value)
            valid = False
    counts = {name: value for name, value in typed.items() if _is_count(value) and value}
    if counts:
        return counts, "AVAILABLE"
    if valid and (raw is None or isinstance(raw, dict)) and fact_count == 0:
        return counts, "EMPTY_ANALYSIS"
    return counts, "UNAVAILABLE"


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


UAC_TEXT_FIELDS = (
    "version",
    "operating_system",
    "architecture",
    "hostname",
    "profile",
    "collection_started",
    "collection_completed",
    "source_format",
)
UAC_COUNT_FIELDS = (
    "evidence_file_count",
    "evidence_bytes",
    "normalized_source_count",
    "parser_eligible_count",
    "raw_only_count",
)
# What the pinned engine (v0.27) indexes from a UAC collection without parsing
# its content. Update with each engine bump that adds a parser.
UAC_NOT_PARSED = (
    "systemd journal entries outside the allowlisted identifiers (sshd, sudo, su, login, "
    "account, cron, and polkit tools) and emerg..err priorities, and compressed journal "
    "field values (counted, not decoded)",
    "binary lastlog files (lastlog is read only from its text output)",
    "macOS unified logs (tracev3), FSEvents, TCC, and KnowledgeC databases",
    "browser history and other collected files outside the parsed categories",
)


# Control, format (bidi, zero-width), line and paragraph separator, private-use and
# unassigned characters. Combining marks and variation selectors are kept.
HIDDEN_CATEGORIES = ("Cc", "Cf", "Zl", "Zp", "Co", "Cn")


def _visible(value: str) -> str:
    """``value`` with hidden characters (see HIDDEN_CATEGORIES) replaced by U+FFFD."""
    return "".join("\ufffd" if unicodedata.category(ch) in HIDDEN_CATEGORIES else ch for ch in value)


def _claim_text(value: str) -> str:
    """A text claim cut to MAX_CLAIM_CHARS first, so a huge string is never walked whole."""
    return _visible(clip_text(value, MAX_CLAIM_CHARS))


UAC_BASIS = (
    "Read by the engine from the collection's uac.log, which was written on the collected "
    "host: the collection's own claims, not verified facts."
)
UAC_INGESTED_BASIS = (
    "Taken from an ingested report, which anyone could have written; nothing in this session "
    "read the collection's uac.log: the report's own claims, not verified facts."
)


def _uac(checks: _Checks, data: dict[str, Any], ingested: bool) -> dict[str, Any] | None:
    """The engine's UAC metadata and parse coverage, or None when no UAC was detected."""
    raw = checks.typed(data.get("uac"), dict, "uac")
    detected = raw.get("detected")
    if detected is not None and not isinstance(detected, bool):
        checks.reject_value("uac.detected", "a boolean", detected)
    if detected is not True:
        return None
    claims = {}
    for name in UAC_TEXT_FIELDS:
        value = raw.get(name)
        if value is None or value == "":
            continue
        if isinstance(value, str):
            if len(value) > MAX_CLAIM_CHARS:
                checks.limits[f"uac.{name}"] = len(value) - MAX_CLAIM_CHARS
            claims[name] = _claim_text(value)
        else:
            checks.reject_value(f"uac.{name}", "a string", value)
    counts = {}
    for name in UAC_COUNT_FIELDS:
        value = raw.get(name)
        if _is_count(value):
            counts[name] = value
        elif value is not None:
            checks.reject_value(f"uac.{name}", "a non-negative integer", value)
    # The label comes before the claims: a response cut to its size budget
    # keeps the label if it keeps any claim.
    return {
        "detected": True,
        "collection_claims_basis": UAC_INGESTED_BASIS if ingested else UAC_BASIS,
        "not_parsed_by_engine": list(UAC_NOT_PARSED),
        "collection_claims": claims,
        "parse_coverage": counts,
        "parse_coverage_note": (
            "normalized_source_count: files whose content became engine facts (including "
            "acquisition metadata). parser_eligible_count: files of a type an engine parser reads, "
            "without per-file confirmation that it produced facts. raw_only_count: files indexed "
            "by name, size, and hash only; their content was not analyzed and needs review with "
            "other tools. Absence of findings in raw-only files is not evidence of absence."
        ),
    }


WINDOWS_HOST_TEXT_FIELDS = (
    "computer_name",
    "product_name",
    "display_version",
    "edition_id",
    "installation_type",
    "current_build",
    "install_time_utc",
    "architecture",
    "time_zone",
    "last_shutdown_utc",
)
# Integer claims and the ranges the engine itself enforces (checked again here).
WINDOWS_HOST_INT_FIELDS = {
    "ubr": (0, 1_000_000),
    "active_time_bias_minutes": (-1440, 1440),
}
MAX_WINDOWS_HOST_NOTES = 16
# Each basis says first that claims and notes are unverified, so a cut label still says it.
WINDOWS_HOST_BASIS = {
    "tree_registry": (
        "Unverified claims and notes of the host, not facts: read by the engine from the SOFTWARE "
        "and SYSTEM registry hives in the analyzed folder or archive, which whoever controlled "
        "the host or the evidence could have written."
    ),
    "live_registry": (
        "Unverified claims and notes of the host, not facts: written into system_info.txt by the "
        "IR_Collect collector from the host's registry at collection time; the file travels with "
        "the evidence and could have been changed since."
    ),
}
WINDOWS_HOST_INGESTED_BASIS = (
    "Unverified claims and notes of an ingested report, not facts: anyone could have written "
    "the report, and nothing in this session read a registry; its source value is the report's "
    "own claim too."
)
# Values the engine writes only in these shapes; anything else is rejected.
WINDOWS_HOST_FORMATS = {
    "current_build": re.compile(r"[0-9]{1,6}"),
    "install_time_utc": re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"),
    "last_shutdown_utc": re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"),
}


def _windows_host(checks: _Checks, data: dict[str, Any], ingested: bool) -> dict[str, Any] | None:
    """The engine's Windows OS claims (summary metadata, not facts), or None when absent."""
    raw = checks.typed(data.get("windows_host"), dict, "windows_host")
    if not raw:
        return None
    source = raw.get("source")
    if not isinstance(source, str) or source not in WINDOWS_HOST_BASIS:
        checks.reject_value("windows_host.source", "tree_registry or live_registry", source)
        return None
    claims: dict[str, Any] = {}
    for name in WINDOWS_HOST_TEXT_FIELDS:
        value = raw.get(name)
        if value is None or value == "":
            continue
        pattern = WINDOWS_HOST_FORMATS.get(name)
        if not isinstance(value, str):
            checks.reject_value(f"windows_host.{name}", "a string", value)
        elif pattern is not None and not pattern.fullmatch(value):
            checks.reject_value(f"windows_host.{name}", "the engine's format", value)
        else:
            if len(value) > MAX_CLAIM_CHARS:
                checks.limits[f"windows_host.{name}"] = len(value) - MAX_CLAIM_CHARS
            claims[name] = _claim_text(value)
    for name, (low, high) in WINDOWS_HOST_INT_FIELDS.items():
        value = raw.get(name)
        if value is None:
            continue
        if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high:
            claims[name] = value
        else:
            checks.reject_value(f"windows_host.{name}", f"an integer in {low}..{high}", value)
    notes = []
    for note in checks.first(
        checks.typed(raw.get("notes"), list, "windows_host.notes"), MAX_WINDOWS_HOST_NOTES, "windows_host.notes"
    ):
        if isinstance(note, str):
            notes.append(_claim_text(note))
        else:
            checks.reject_value("windows_host.notes[]", "a string", note)
    # The label comes first: a response cut to its size budget keeps the label
    # if it keeps the source, any claim, or any note.
    return {
        "claims_basis": WINDOWS_HOST_INGESTED_BASIS if ingested else WINDOWS_HOST_BASIS[source],
        "source": source,
        "claims": claims,
        "notes": notes,
    }


def shape_summary(data: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Trim a raw summary_v3 payload to a capped, caller-friendly structure."""
    checks = _Checks()
    # An ingested report is not engine output: its labels must not say the engine read it.
    ingested = bool(provenance.get("ingested"))
    gh = checks.typed(data.get("guided_hunt"), dict, "guided_hunt")
    rule_matches = []
    for m in checks.objects(
        checks.typed(gh.get("rule_matches"), list, "guided_hunt.rule_matches"), "guided_hunt.rule_matches"
    ):
        rule_evidence = checks.typed(m.get("evidence"), list, "guided_hunt.rule_matches[].evidence")
        rule_matches.append({
            "id": m.get("id"),
            "title": m.get("title"),
            "severity": m.get("severity"),
            "attack_tactic": m.get("attack_tactic"),
            "attack_technique_id": m.get("attack_technique_id"),
            "attack_technique_name": m.get("attack_technique_name"),
            "summary": m.get("summary"),
            "evidence": checks.first(rule_evidence, MAX_EVIDENCE_PER_RULE, "guided_hunt.rule_matches[].evidence"),
            "evidence_count": len(rule_evidence),
            "fact_id_count": len(checks.typed(m.get("fact_ids"), list, "guided_hunt.rule_matches[].fact_ids")),
            "suggested_hypothesis_id": m.get("suggested_hypothesis_id"),
            "assessment_status": "UNCONFIRMED",
            "requires_correlation": True,
        })
    # The most severe matches first, so a response cut to its size budget keeps them.
    rule_matches.sort(key=_severity_rank)
    hypotheses = []
    for h in checks.objects(
        checks.typed(gh.get("hypothesis_templates"), list, "guided_hunt.hypothesis_templates"),
        "guided_hunt.hypothesis_templates",
    ):
        if isinstance(h, dict):
            hypotheses.append({k: h.get(k) for k in ("id", "title", "question", "why")})

    evidence = checks.typed(data.get("evidence"), list, "evidence")
    fact_count = data.get("fact_count")
    if fact_count is not None and not _is_count(fact_count):
        checks.reject_value("fact_count", "a non-negative integer", fact_count)
        fact_count = None
    fact_source_counts, fact_source_status = _counts(checks, data, "fact_source_counts", fact_count)
    entity_type_counts, entity_type_status = _counts(checks, data, "entity_type_counts", fact_count)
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
        "uac": _uac(checks, data, ingested),
        "windows_host": _windows_host(checks, data, ingested),
        "parser_notes": checks.first(
            checks.typed(data.get("parser_notes"), list, "parser_notes"), MAX_NOTES, "parser_notes"
        ),
        "load_warnings": checks.first(
            checks.typed(data.get("load_warnings"), list, "load_warnings"), MAX_NOTES, "load_warnings"
        ),
        "evidence_manifest_count": len(evidence),
        "disclaimer": "Guided Hunt rule matches are explainable leads derived from facts, not verdicts.",
    }
    return checks.attach(result)


def shape_correlation(data: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Trim a raw correlation_v1 payload (cross-host shared entities + temporal)."""
    checks = _Checks()
    shared: list[Any] = checks.typed(data.get("shared_entities"), list, "shared_entities")
    temporal: list[Any] = checks.typed(data.get("temporal_correlations"), list, "temporal_correlations")
    hosts = checks.objects(checks.typed(data.get("hosts"), list, "hosts"), "hosts")
    result = {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "provenance": _provenance(data, provenance),
        "host_count": data.get("host_count"),
        "ready_hosts": data.get("ready_hosts"),
        "skipped_hosts": data.get("skipped_hosts"),
        "bucket_minutes": data.get("bucket_minutes"),
        "entity_types": data.get("entity_types"),
        "hosts": checks.first(
            [{k: h.get(k) for k in ("host", "case_id", "fact_count", "evidence_digest")} for h in hosts],
            MAX_NOTES,
            "hosts",
        ),
        "shared_entity_count": len(shared),
        "shared_entities": checks.first(shared, MAX_SHARED_ENTITIES, "shared_entities"),
        "temporal_correlation_count": len(temporal),
        "temporal_correlations": checks.first(temporal, MAX_TEMPORAL, "temporal_correlations"),
        "truncated": False,
        "disclaimer": "Shared entities are factual cross-host pivots, not verdicts.",
    }
    return checks.attach(result)


def shape_graph(data: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Trim a raw graph_v1 payload (multi-hop investigation graph)."""
    checks = _Checks()
    nodes: list[Any] = checks.typed(data.get("nodes"), list, "nodes")
    edges: list[Any] = checks.typed(data.get("edges"), list, "edges")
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
        "nodes": checks.first(nodes, MAX_NODES, "nodes"),
        "edges": checks.first(edges, MAX_EDGES, "edges"),
        "truncated": False,
        "disclaimer": "Graph nodes/edges are factual entity relationships, not verdicts.",
    }
    return checks.attach(result)


SHAPERS = {"summary_v3": shape_summary, "correlation_v1": shape_correlation, "graph_v1": shape_graph}


def shape_checked(shaper: Any, data: Any, provenance: dict[str, Any]) -> dict[str, Any]:
    """Run a shaper on engine output or a report, turning a malformed root or field into an error."""
    if not isinstance(data, dict):
        return {"error": "the JSON root is not an object; it was not analyzed."}
    try:
        result: dict[str, Any] = shaper(data, provenance)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        return {"error": f"report fields have unexpected types ({type(exc).__name__}); the report was not analyzed."}
    return result


def ingest_analysis_report_impl(cfg: Config, report_path: str) -> dict[str, Any]:
    try:
        p = validate_evidence_file(report_path, cfg)
    except ValueError as exc:
        return {"error": str(exc)}
    try:
        data = read_json_file(p, MAX_INGESTED_REPORT_BYTES)
    except (ValueError, OSError) as exc:
        return {"error": f"could not read/parse JSON report: {clip_text(exc, 500)}"}
    if not isinstance(data, dict):
        return {"error": "report is not a JSON object."}
    schema = data.get("export_schema")
    # A non-string schema (e.g. a JSON list) is unhashable and simply unsupported.
    shaper = SHAPERS.get(schema) if isinstance(schema, str) else None
    if shaper is None:
        shown = clip_text(repr(schema), 64)
        return {"error": f"unrecognized or missing export_schema: {shown}. Supported: {list(SUPPORTED_SCHEMAS)}"}
    return shape_checked(shaper, data, {"ingested": True, "source_report": str(p)})
