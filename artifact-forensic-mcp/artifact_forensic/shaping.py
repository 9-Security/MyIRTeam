"""Bounded shaping of capa and YARA-X JSON documents into leads."""

from __future__ import annotations

from typing import Any

from artifact_forensic.common import _bounded_list, _bounded_metadata, _bounded_text, _match_count


def shape_capa_document(document: dict[str, Any], max_capabilities: int) -> dict[str, Any]:
    rules = document.get("rules")
    if not isinstance(rules, dict):
        raise ValueError("capa JSON result has no rules object.")
    capabilities: list[dict[str, Any]] = []
    for rule_key, value in rules.items():
        if not isinstance(value, dict):
            continue
        raw_meta = value.get("meta")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        capabilities.append(
            {
                "name": _bounded_text(meta.get("name") or rule_key),
                "namespace": _bounded_text(meta.get("namespace")),
                "scope": _bounded_text(meta.get("scope")),
                "description": _bounded_text(meta.get("description")),
                "authors": _bounded_list(meta.get("authors") or meta.get("author"), 20),
                "attack": _bounded_list(meta.get("att&ck") or meta.get("attack"), 50),
                "mbc": _bounded_list(meta.get("mbc"), 50),
                "references": _bounded_list(meta.get("references"), 20),
                "library_rule": bool(meta.get("lib")),
                "match_count": _match_count(value.get("matches")),
            }
        )
    capabilities.sort(key=lambda row: str(row.get("name") or "").lower())
    raw_metadata = document.get("meta")
    metadata: dict[str, Any] = raw_metadata if isinstance(raw_metadata, dict) else {}
    raw_sample = metadata.get("sample")
    sample: dict[str, Any] = raw_sample if isinstance(raw_sample, dict) else {}
    raw_analysis = metadata.get("analysis")
    analysis: dict[str, Any] = raw_analysis if isinstance(raw_analysis, dict) else {}
    return {
        "capability_count": len(capabilities),
        "returned_capability_count": min(len(capabilities), max_capabilities),
        "capabilities": capabilities[:max_capabilities],
        "truncated": len(capabilities) > max_capabilities,
        "capa_result_meta": {
            "version": _bounded_text(metadata.get("version")),
            "timestamp": _bounded_text(metadata.get("timestamp")),
            "sample_hashes": sample.get("hashes") if isinstance(sample.get("hashes"), dict) else {},
            "format": _bounded_text(analysis.get("format")),
            "os": _bounded_text(analysis.get("os")),
            "arch": _bounded_text(analysis.get("arch")),
            "extractor": _bounded_text(analysis.get("extractor")),
        },
    }


def shape_yarax_document(document: Any, max_matches: int) -> dict[str, Any]:
    documents = document if isinstance(document, list) else [document]
    normalized: list[dict[str, Any]] = []
    for item in documents:
        if not isinstance(item, dict):
            continue
        rules: list[Any] = []
        if isinstance(item.get("matches"), list):
            rules.extend(item["matches"])
        if isinstance(item.get("rules"), list):
            rules.extend(item["rules"])
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            metadata = rule.get("metadata")
            if not isinstance(metadata, (dict, list)):
                metadata = rule.get("meta") if isinstance(rule.get("meta"), (dict, list)) else None
            normalized.append(
                {
                    "identifier": _bounded_text(rule.get("identifier") or rule.get("rule")),
                    "namespace": _bounded_text(rule.get("namespace")),
                    "file": _bounded_text(rule.get("file") or item.get("path")),
                    "tags": _bounded_list(rule.get("tags"), 50),
                    "metadata": _bounded_metadata(metadata),
                }
            )
    return {
        "match_count": len(normalized),
        "returned_match_count": min(len(normalized), max_matches),
        "matches": normalized[:max_matches],
        "truncated": len(normalized) > max_matches,
    }
