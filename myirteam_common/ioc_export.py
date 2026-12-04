"""Convert analyst-assessed indicators of compromise into STIX 2.1 or CSV.

This module does no analysis. The calling agent decides which indicators are
supported by evidence and states each one's assessment; this module validates
and normalizes the values, applies the export policy, and serializes them.

Policy (safe defaults):

- Only ``CONFIRMED`` and ``LIKELY`` indicators are exported. ``UNCONFIRMED``
  needs ``include_unconfirmed=True``. ``CONTRADICTED`` and ``NOT_OBSERVED`` are
  never exported: they are not indicators.
- Every indicator must cite at least one evidence ID, so an exported indicator
  stays traceable to the MCP evidence it came from.
- Defanged input (``hxxp``, ``[.]``) is refanged: exported values are live and
  machine-usable. Values echoed back in ``skipped`` are defanged again.
- Output carries a TLP 2.0 marking (default ``amber+strict``). Marking
  definitions are referenced by their well-known STIX IDs and not embedded.
- Every export creates new STIX objects. IDs are UUIDv5 values derived from
  the export time and the exported content, so the same call is reproducible,
  but a later export never reuses an ID with a different ``created`` time,
  which STIX 2.1 versioning forbids. Platforms that import the same indicator
  twice should deduplicate it by its pattern.

Standard library only, so it runs where the MCP SDK is not installed.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit
import uuid

EXPORT_FORMATS = ("stix2.1", "csv")
ASSESSMENT_STATES = ("CONFIRMED", "LIKELY", "UNCONFIRMED", "CONTRADICTED", "NOT_OBSERVED")
EXPORTABLE_STATES = ("CONFIRMED", "LIKELY")
NEVER_EXPORTED_STATES = ("CONTRADICTED", "NOT_OBSERVED")
MAX_INDICATORS = 1000
MAX_VALUE_LENGTH = 2048
MAX_TEXT_LENGTH = 4000
MAX_EVIDENCE_IDS = 50
MAX_ID_LENGTH = 200

# TLP 2.0 marking definitions (OASIS STIX common objects, TLP 2.0 extension).
TLP_MARKINGS = {
    "clear": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "green": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "amber": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "amber+strict": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "red": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}
DEFAULT_TLP = "amber+strict"

# Confidence on the STIX 0-100 scale; a coarse, documented mapping of the
# assessment states, not a calculated probability.
STATE_CONFIDENCE = {"CONFIRMED": 85, "LIKELY": 60, "UNCONFIRMED": 30}
STATE_INDICATOR_TYPES = {
    "CONFIRMED": ["malicious-activity"],
    "LIKELY": ["malicious-activity"],
    "UNCONFIRMED": ["anomalous-activity"],
}

# Fixed namespace for MyIRTeam STIX identifiers (UUIDv5).
ID_NAMESPACE = uuid.UUID("6f1b1c55-6d0e-5a7e-9c4e-0b5e7f3a2d11")

INDICATOR_TYPES = (
    "ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "file_name", "registry_key",
)
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
STIX_HASH_KEYS = {"md5": "MD5", "sha1": "'SHA-1'", "sha256": "'SHA-256'"}
REGISTRY_HIVES = {
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKCU": "HKEY_CURRENT_USER",
    "HKU": "HKEY_USERS",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKCC": "HKEY_CURRENT_CONFIG",
}
# Reserved (RFC 2606, RFC 6761) and internal names: the name itself or any subdomain.
RESERVED_DOMAINS = (
    "invalid", "example", "test", "localhost", "local",
    "example.com", "example.net", "example.org",
)
URL_SCHEMES = ("http", "https", "ftp")
CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
DOMAIN_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
EMAIL_LOCAL_PART = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")
TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
CSV_COLUMNS = (
    "type", "value", "assessment", "confidence", "tlp", "first_seen", "last_seen",
    "mitre_techniques", "evidence_ids", "description",
)
SPREADSHEET_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class IndicatorError(ValueError):
    """An indicator that cannot be exported; the message says why."""


def utc_timestamp(value: datetime | None = None) -> str:
    """STIX timestamp: UTC, millisecond precision, ``Z`` suffix."""
    moment = (value or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def parse_timestamp(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IndicatorError(f"{field} must be an ISO 8601 timestamp string")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        raise IndicatorError(f"{field} is not an ISO 8601 timestamp: {value!r}") from exc
    if moment.tzinfo is None:
        raise IndicatorError(f"{field} must include a time zone (use UTC, for example 2026-01-01T00:00:00Z)")
    return utc_timestamp(moment)


NETWORK_TYPES = ("ipv4", "ipv6", "domain", "url", "email")
DEFANGED_SCHEME = re.compile(r"^(hxxp|hxxps|fxp)(\[:\]|:)//", re.IGNORECASE)


def refang(value: str, indicator_type: str = "url") -> str:
    """Undo common defanging notations in network indicators.

    File names, registry keys, and hashes are returned unchanged (apart from
    surrounding whitespace): text such as "fxp" or "[.]" may be part of them.
    """
    text = value.strip()
    if indicator_type not in NETWORK_TYPES:
        return text
    text = DEFANGED_SCHEME.sub(
        lambda match: {"hxxp": "http", "hxxps": "https", "fxp": "ftp"}[match.group(1).lower()] + "://", text
    )
    for pattern, replacement in (
        (r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", "."),
        (r"\[:\]", ":"),
        (r"\[@\]|\[at\]", "@"),
        (r"\[/\]", "/"),
    ):
        text = re.sub(pattern, replacement, text, flags=re.IGNORECASE)
    return text


def defang(value: str) -> str:
    """Defang a value for display in chat; never used for exported content."""
    text = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    text = re.sub(r"^ftp", "fxp", text, flags=re.IGNORECASE)
    return text.replace(".", "[.]").replace("@", "[@]")


def is_reserved_domain(domain: str) -> bool:
    return any(domain == reserved or domain.endswith("." + reserved) for reserved in RESERVED_DOMAINS)


def internal_address_warning(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[str]:
    if address.is_global:
        return []
    return ["internal, reserved, or documentation address: sharing it may expose internal topology"]


def normalize_domain(value: str) -> str:
    domain = value.lower().rstrip(".")
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise IndicatorError(f"not a valid domain name: {exc}") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or len(ascii_domain) > 253:
        raise IndicatorError("a domain needs at least two labels and at most 253 characters")
    if not all(DOMAIN_LABEL.match(label) for label in labels):
        raise IndicatorError("domain labels may contain only letters, digits, and inner hyphens")
    if not (labels[-1].isalpha() or labels[-1].startswith("xn--")):
        raise IndicatorError("the top-level domain must be alphabetic")
    return ascii_domain


def normalize_value(indicator_type: str, raw: str) -> tuple[str, list[str]]:
    """Return the normalized value and warnings, or raise IndicatorError."""
    value = refang(raw, indicator_type)
    warnings: list[str] = []
    if not value:
        raise IndicatorError("value is empty")
    if CONTROL_CHARACTERS.search(value):
        raise IndicatorError("value contains control characters")

    if indicator_type in ("ipv4", "ipv6"):
        try:
            network = ipaddress.ip_network(value, strict=True) if "/" in value else None
            address = network.network_address if network else ipaddress.ip_address(value)
        except ValueError as exc:
            raise IndicatorError(f"not a valid IP address or network: {exc}") from exc
        if (address.version == 4) != (indicator_type == "ipv4"):
            raise IndicatorError(f"value is an IPv{address.version} address, not {indicator_type}")
        normalized = str(network) if network else str(address)
        warnings.extend(internal_address_warning(address))
        return normalized, warnings

    if indicator_type == "domain":
        normalized = normalize_domain(value)
        if is_reserved_domain(normalized):
            warnings.append("reserved or internal domain: not a public indicator")
        return normalized, warnings

    if indicator_type == "url":
        parts = urlsplit(value)
        if parts.scheme.lower() not in URL_SCHEMES or not parts.hostname:
            raise IndicatorError(f"a URL needs a scheme ({', '.join(URL_SCHEMES)}) and a host")
        host = parts.hostname
        try:
            host_address = ipaddress.ip_address(host)
        except ValueError:
            if is_reserved_domain(normalize_domain(host)):
                warnings.append("reserved or internal domain in URL: not a public indicator")
        else:
            warnings.extend(f"{warning} (URL host)" for warning in internal_address_warning(host_address))
        try:
            parts.port  # noqa: B018 - raises ValueError for an invalid port
        except ValueError as exc:
            raise IndicatorError(f"invalid URL port: {exc}") from exc
        # Keep user info, path, and query exactly; the scheme and host are case-insensitive.
        userinfo, at, host_port = parts.netloc.rpartition("@")
        netloc = f"{userinfo}{at}{host_port.lower()}"
        normalized = f"{parts.scheme.lower()}://{netloc}{parts.path}"
        if parts.query:
            normalized += f"?{parts.query}"
        if parts.fragment:
            normalized += f"#{parts.fragment}"
        return normalized, warnings

    if indicator_type == "email":
        local, separator, domain = value.rpartition("@")
        if not separator or not EMAIL_LOCAL_PART.match(local):
            raise IndicatorError("not a valid email address")
        normalized_domain = normalize_domain(domain)
        if is_reserved_domain(normalized_domain):
            warnings.append("reserved or internal email domain: not a public indicator")
        return f"{local}@{normalized_domain}", warnings

    if indicator_type in HASH_LENGTHS:
        normalized = value.lower()
        if len(normalized) != HASH_LENGTHS[indicator_type] or not re.fullmatch(r"[0-9a-f]+", normalized):
            raise IndicatorError(f"{indicator_type} must be {HASH_LENGTHS[indicator_type]} hexadecimal characters")
        return normalized, warnings

    if indicator_type == "file_name":
        if "/" in value or "\\" in value:
            raise IndicatorError("file_name must be a base name without a directory")
        return value, warnings

    if indicator_type == "registry_key":
        hive, _, rest = value.partition("\\")
        full_hive = REGISTRY_HIVES.get(hive.upper(), hive.upper())
        if full_hive not in REGISTRY_HIVES.values():
            raise IndicatorError("registry_key must start with a hive such as HKLM or HKEY_LOCAL_MACHINE")
        return f"{full_hive}\\{rest}" if rest else full_hive, warnings

    raise IndicatorError(f"unsupported type; use one of: {', '.join(INDICATOR_TYPES)}")


def stix_string(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def stix_pattern(indicator_type: str, value: str) -> str:
    if indicator_type in HASH_LENGTHS:
        return f"[file:hashes.{STIX_HASH_KEYS[indicator_type]} = {stix_string(value)}]"
    if indicator_type in ("ipv4", "ipv6"):
        operator = "ISSUBSET" if "/" in value else "="
        return f"[{indicator_type}-addr:value {operator} {stix_string(value)}]"
    object_path = {
        "domain": "domain-name:value",
        "url": "url:value",
        "email": "email-addr:value",
        "file_name": "file:name",
        "registry_key": "windows-registry-key:key",
    }[indicator_type]
    return f"[{object_path} = {stix_string(value)}]"


def text_field(item: dict[str, Any], name: str) -> str:
    value = item.get(name)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise IndicatorError(f"{name} must be a string")
    if len(value) > MAX_TEXT_LENGTH:
        raise IndicatorError(f"{name} is longer than {MAX_TEXT_LENGTH} characters")
    return value.strip()


def string_list(item: dict[str, Any], name: str, required: bool) -> list[str]:
    values = item.get(name)
    if values is None and not required:
        return []
    if not isinstance(values, list) or (required and not values):
        raise IndicatorError(f"{name} must be a {'non-empty ' if required else ''}list of strings")
    if len(values) > MAX_EVIDENCE_IDS:
        raise IndicatorError(f"{name} has more than {MAX_EVIDENCE_IDS} entries")
    result: list[str] = []
    for entry in values:
        if not isinstance(entry, str) or not entry.strip() or len(entry) > MAX_ID_LENGTH:
            raise IndicatorError(f"each {name} entry must be a non-empty string of at most {MAX_ID_LENGTH} characters")
        if CONTROL_CHARACTERS.search(entry):
            raise IndicatorError(f"{name} entries must not contain control characters")
        if entry.strip() not in result:
            result.append(entry.strip())
    return result


def validate_indicator(item: Any, include_unconfirmed: bool) -> dict[str, Any]:
    """Validate one caller-supplied indicator; raise IndicatorError to skip it."""
    if not isinstance(item, dict):
        raise IndicatorError("each indicator must be an object")
    indicator_type = item.get("type")
    if indicator_type not in INDICATOR_TYPES:
        raise IndicatorError(f"type must be one of: {', '.join(INDICATOR_TYPES)}")
    raw_value = item.get("value")
    if not isinstance(raw_value, str) or len(raw_value) > MAX_VALUE_LENGTH:
        raise IndicatorError(f"value must be a string of at most {MAX_VALUE_LENGTH} characters")
    assessment = item.get("assessment")
    if assessment not in ASSESSMENT_STATES:
        raise IndicatorError(f"assessment must be one of: {', '.join(ASSESSMENT_STATES)}")
    if assessment in NEVER_EXPORTED_STATES:
        raise IndicatorError(f"{assessment} indicators are never exported")
    if assessment == "UNCONFIRMED" and not include_unconfirmed:
        raise IndicatorError("UNCONFIRMED indicators are exported only with include_unconfirmed=true")
    value, warnings = normalize_value(indicator_type, raw_value)
    techniques = string_list(item, "mitre_techniques", required=False)
    for technique in techniques:
        if not TECHNIQUE_ID.match(technique):
            raise IndicatorError(f"mitre_techniques entry {technique!r} is not an ATT&CK technique ID such as T1105")
    first_seen = parse_timestamp(item["first_seen"], "first_seen") if item.get("first_seen") else ""
    last_seen = parse_timestamp(item["last_seen"], "last_seen") if item.get("last_seen") else ""
    if first_seen and last_seen and last_seen < first_seen:
        raise IndicatorError("last_seen is earlier than first_seen")
    return {
        "type": indicator_type,
        "value": value,
        "assessment": assessment,
        "evidence_ids": string_list(item, "evidence_ids", required=True),
        "description": text_field(item, "description"),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "mitre_techniques": techniques,
        "warnings": warnings,
    }


def skipped_entry(index: int, item: Any, reason: str) -> dict[str, Any]:
    entry: dict[str, Any] = {"index": index, "reason": reason}
    if isinstance(item, dict):
        if isinstance(item.get("type"), str):
            entry["type"] = item["type"][:64]
        if isinstance(item.get("value"), str):
            entry["value_defanged"] = defang(refang(item["value"][:MAX_VALUE_LENGTH], str(item.get("type"))))
    return entry


def select_indicators(
    iocs: list[Any], include_unconfirmed: bool
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Validate, deduplicate, and apply the export policy."""
    accepted: dict[tuple[str, str], dict[str, Any]] = {}
    first_index: dict[tuple[str, str], int] = {}
    conflicting: set[tuple[str, str]] = set()
    skipped: list[dict[str, Any]] = []
    warnings: list[str] = []
    for index, item in enumerate(iocs):
        try:
            indicator = validate_indicator(item, include_unconfirmed)
        except IndicatorError as exc:
            skipped.append(skipped_entry(index, item, str(exc)))
            continue
        key = (indicator["type"], canonical_key(indicator["type"], indicator["value"]))
        for warning in indicator.pop("warnings"):
            warnings.append(f"indicator {index} ({defang(indicator['value'])}): {warning}")
        if key in conflicting:
            skipped.append(skipped_entry(index, item, "conflicting assessments for the same indicator"))
            continue
        existing = accepted.get(key)
        if existing is None:
            accepted[key] = indicator
            first_index[key] = index
            continue
        if existing["assessment"] != indicator["assessment"]:
            # Do not pick one: the analyst must resolve the contradiction.
            conflicting.add(key)
            del accepted[key]
            reason = (
                f"conflicting assessments for the same indicator "
                f"({existing['assessment']} at index {first_index[key]}, {indicator['assessment']} here)"
            )
            skipped.append(skipped_entry(first_index[key], iocs[first_index[key]], reason))
            skipped.append(skipped_entry(index, item, reason))
            continue
        for field in ("evidence_ids", "mitre_techniques"):
            existing[field] += [entry for entry in indicator[field] if entry not in existing[field]]
        if indicator["description"] and indicator["description"] not in existing["description"]:
            existing["description"] = "\n".join(part for part in (existing["description"], indicator["description"]) if part)
        # The merged window spans every timestamp of both sightings, so last_seen
        # never falls before first_seen. A bound is set only if some sighting
        # gave that bound: neither is invented from the other.
        times = [
            value
            for value in (existing["first_seen"], existing["last_seen"], indicator["first_seen"], indicator["last_seen"])
            if value
        ]
        had_first_seen = bool(existing["first_seen"] or indicator["first_seen"])
        had_last_seen = bool(existing["last_seen"] or indicator["last_seen"])
        existing["first_seen"] = min(times) if had_first_seen else ""
        existing["last_seen"] = max(times) if had_last_seen else ""
        warnings.append(f"indicator {index} duplicates indicator {first_index[key]}; merged")
    skipped.sort(key=lambda entry: entry["index"])
    return list(accepted.values()), skipped, warnings


def canonical_key(indicator_type: str, value: str) -> str:
    """Identity of an indicator.

    URL paths and email local parts may be case-sensitive; host names, hashes,
    Windows file names, and registry keys are not.
    """
    if indicator_type == "url":
        return value
    if indicator_type == "email":
        local, _, domain = value.rpartition("@")
        return f"{local}@{domain.lower()}"
    return value.lower()


def stix_id(object_type: str, *parts: str) -> str:
    return f"{object_type}--{uuid.uuid5(ID_NAMESPACE, '|'.join((object_type, *parts)))}"


def stix_bundle(
    indicators: list[dict[str, Any]], tlp: str, case_id: str, generated_at: str
) -> dict[str, Any]:
    marking = [TLP_MARKINGS[tlp]]
    objects: list[dict[str, Any]] = []
    for indicator in indicators:
        description_parts = [indicator["description"]] if indicator["description"] else []
        description_parts.append(f"MyIRTeam assessment: {indicator['assessment']}.")
        stix_object: dict[str, Any] = {
            "type": "indicator",
            "spec_version": "2.1",
            # Exported value (not the case-folded key) and export time: one ID never
            # carries two patterns or two creation times.
            "id": stix_id("indicator", generated_at, indicator["type"], indicator["value"]),
            "created": generated_at,
            "modified": generated_at,
            "name": f"{indicator['type']}: {indicator['value']}"[:250],
            "description": " ".join(description_parts),
            "indicator_types": STATE_INDICATOR_TYPES[indicator["assessment"]],
            "pattern": stix_pattern(indicator["type"], indicator["value"]),
            "pattern_type": "stix",
            "valid_from": indicator["first_seen"] or generated_at,
            "confidence": STATE_CONFIDENCE[indicator["assessment"]],
            "labels": [f"myirteam-assessment-{indicator['assessment'].lower().replace('_', '-')}"],
            "object_marking_refs": marking,
            "x_myirteam_assessment": indicator["assessment"],
            "x_myirteam_evidence_ids": indicator["evidence_ids"],
        }
        if indicator["last_seen"] and indicator["last_seen"] > stix_object["valid_from"]:
            stix_object["valid_until"] = indicator["last_seen"]
        if indicator["mitre_techniques"]:
            stix_object["external_references"] = [
                {
                    "source_name": "mitre-attack",
                    "external_id": technique,
                    "url": "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/",
                }
                for technique in indicator["mitre_techniques"]
            ]
        objects.append(stix_object)
    if case_id and objects:
        objects.append(
            {
                "type": "report",
                "spec_version": "2.1",
                # Each export is its own report snapshot: a fixed ID with a new
                # `created` and different object_refs would break STIX versioning.
                "id": stix_id("report", generated_at, case_id),
                "created": generated_at,
                "modified": generated_at,
                "name": f"MyIRTeam indicators for case {case_id}"[:250],
                "description": "Indicators exported from a MyIRTeam investigation report.",
                "report_types": ["indicator"],
                "published": generated_at,
                "object_refs": [stix_object["id"] for stix_object in objects],
                "object_marking_refs": marking,
                "x_myirteam_case_id": case_id,
            }
        )
    bundle_id = stix_id("bundle", case_id, generated_at, *(stix_object["id"] for stix_object in objects))
    return {"type": "bundle", "id": bundle_id, "objects": objects}


def spreadsheet_safe_cell(value: str) -> tuple[str, bool]:
    if value.startswith(SPREADSHEET_FORMULA_PREFIXES):
        return "'" + value, True
    return value, False


def csv_document(
    indicators: list[dict[str, Any]], tlp: str, spreadsheet_safe: bool
) -> tuple[str, list[str]]:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    altered: list[str] = []
    for indicator in indicators:
        row = {
            "type": indicator["type"],
            "value": indicator["value"],
            "assessment": indicator["assessment"],
            "confidence": str(STATE_CONFIDENCE[indicator["assessment"]]),
            "tlp": f"TLP:{tlp.upper()}",
            "first_seen": indicator["first_seen"],
            "last_seen": indicator["last_seen"],
            "mitre_techniques": ";".join(indicator["mitre_techniques"]),
            "evidence_ids": ";".join(indicator["evidence_ids"]),
            "description": indicator["description"],
        }
        if spreadsheet_safe:
            for column in CSV_COLUMNS:
                row[column], changed = spreadsheet_safe_cell(row[column])
                if changed and column == "value":
                    altered.append(defang(indicator["value"]))
        writer.writerow([row[column] for column in CSV_COLUMNS])
    warnings = [
        f"value {value} starts with a spreadsheet formula character and was prefixed with ' "
        "(set spreadsheet_safe=false for machine import)"
        for value in altered
    ]
    return buffer.getvalue(), warnings


def export_iocs(
    iocs: Any,
    export_format: str = "stix2.1",
    tlp: str = DEFAULT_TLP,
    case_id: str | None = None,
    include_unconfirmed: bool = False,
    spreadsheet_safe: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate the indicators and serialize them.

    Returns a dict with ``status`` (SUCCESS, DEGRADED when some indicators were
    skipped, FAILED when none could be exported or the arguments are invalid),
    ``content`` (the serialized document), ``skipped``, and ``warnings``. Raises
    ValueError for invalid arguments.
    """
    if export_format not in EXPORT_FORMATS:
        raise ValueError(f"format must be one of: {', '.join(EXPORT_FORMATS)}")
    tlp_key = tlp.strip().lower() if isinstance(tlp, str) else ""
    tlp_key = tlp_key.removeprefix("tlp:")
    if tlp_key not in TLP_MARKINGS:
        raise ValueError(f"tlp must be one of: {', '.join(TLP_MARKINGS)}")
    if not isinstance(iocs, list) or not iocs:
        raise ValueError("iocs must be a non-empty list of indicator objects")
    if len(iocs) > MAX_INDICATORS:
        raise ValueError(f"at most {MAX_INDICATORS} indicators per export")
    case = (case_id or "").strip()
    if len(case) > MAX_ID_LENGTH or CONTROL_CHARACTERS.search(case):
        raise ValueError(f"case_id must be at most {MAX_ID_LENGTH} characters without control characters")

    indicators, skipped, warnings = select_indicators(iocs, include_unconfirmed)
    generated_at = utc_timestamp(now)
    if export_format == "stix2.1":
        content = json.dumps(stix_bundle(indicators, tlp_key, case, generated_at), indent=2, ensure_ascii=False)
        media_type = "application/stix+json;version=2.1"
    else:
        content, csv_warnings = csv_document(indicators, tlp_key, spreadsheet_safe)
        warnings.extend(csv_warnings)
        media_type = "text/csv"
    status = "FAILED" if not indicators else ("DEGRADED" if skipped else "SUCCESS")
    return {
        "status": status,
        "format": export_format,
        "media_type": media_type,
        "tlp": f"TLP:{tlp_key.upper()}",
        "generated_at_utc": generated_at,
        "exported_count": len(indicators),
        "skipped_count": len(skipped),
        "skipped": skipped,
        "warnings": warnings,
        "content": content if indicators else "",
    }
