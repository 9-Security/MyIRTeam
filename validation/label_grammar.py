"""Filename labels and metric helpers (stdlib only)."""

from __future__ import annotations

import re
from typing import Literal

LabelSource = Literal["filename", "override", "none"]
Category = Literal["tactic", "antivirus", "apt_multi_step"]

TA_RE = re.compile(r"^(TA\d{4})-", re.I)
TECHNIQUE_RE = re.compile(r"^(T\d{4})(?:\.\S+)?-", re.I)
ID_TOKEN_RE = re.compile(r"^[0-9]+x?$", re.I)
_PREFIX_ID_RE = re.compile(r"^[0-9]+x$", re.I)

LEVEL_ALIASES: dict[str, str] = {
    "info": "info",
    "informational": "info",
    "low": "low",
    "med": "medium",
    "medium": "medium",
    "high": "high",
    "crit": "critical",
    "critical": "critical",
}

LEVEL_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def normalize_technique_id(folder_name: str) -> str | None:
    match = TECHNIQUE_RE.match(folder_name)
    if not match:
        return None
    return match.group(1).upper()


def parse_tactic_from_parts(parts: tuple[str, ...]) -> tuple[str | None, str | None]:
    for part in parts:
        match = TA_RE.match(part)
        if match:
            tactic_id = match.group(1).upper()
            name = part[match.end() :].strip() or None
            return tactic_id, name
    return None, None


def classify_category(parts: tuple[str, ...]) -> Category:
    if parts and parts[0] == "Antivirus":
        return "antivirus"
    if parts and parts[0] == "EVTX_full_APT_attack_steps":
        return "apt_multi_step"
    return "tactic"


def _numeric_part(token: str) -> str:
    return token.lower().rstrip("x")


def token_is_short_for_review(token: str) -> bool:
    return len(_numeric_part(token)) < 3


_LEADING_ID_TOKEN_RE = re.compile(r"([0-9]+[xX]?)(?=[,\s\-]|$)[,\s\-]*")


def parse_expected_event_ids_from_stem(stem: str) -> tuple[list[str], str, LabelSource]:
    """Extract expected event ID tokens from an EVTX filename stem.

    Prefix patterns: a token matching ``[0-9]+x`` (case-insensitive ``x``) matches any
    EvtxECmd Event ID whose decimal string starts with the digits before ``x``
    (for example ``47x`` matches 4700, 4724, and 4799).
    """
    work = stem.strip()
    if not work:
        return [], "", "none"

    label_source: LabelSource = "filename"
    if work.upper().startswith("ID"):
        work = work[2:].lstrip(" -")
    elif not work[0].isdigit():
        return [], stem, "none"

    if not work:
        return [], stem, "none"

    # Consume numeric tokens (optionally ending in a single prefix ``x``) only when each is
    # followed by a delimiter or the end, so "ID4688-7zip execution" keeps "7zip execution".
    ids: list[str] = []
    pos = 0
    while pos < len(work):
        token = _LEADING_ID_TOKEN_RE.match(work, pos)
        if not token:
            break
        ids.append(token.group(1).lower())
        pos = token.end()
    consumed_chars = pos

    if not ids:
        return [], stem, "none"

    description = work[consumed_chars:].lstrip(" -,")
    if not description:
        description = stem

    deduped: list[str] = []
    seen: set[str] = set()
    for item in ids:
        if item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped, description, label_source


def expected_id_matches_event(event_id: str | int | None, expected: str) -> bool:
    if event_id is None:
        return False
    eid = str(event_id).strip()
    if not eid:
        return False
    exp = expected.strip().lower()
    if exp.endswith("x"):
        prefix = exp[:-1]
        if not prefix or not prefix.isdigit() or exp.count("x") != 1:
            return False
        return eid.isdigit() and eid.startswith(prefix)
    if not eid.isdigit() or not exp.replace("x", "").isdigit():
        return eid == exp
    return int(eid) == int(exp.split("x")[0]) if "x" not in exp else eid.startswith(exp[:-1])


def all_expected_ids_seen(event_ids: set[str], expected: list[str]) -> bool:
    if not expected:
        return False
    for token in expected:
        if not any(expected_id_matches_event(eid, token) for eid in event_ids):
            return False
    return True


def normalize_alert_level(raw: str | None) -> str | None:
    if raw is None:
        return None
    key = str(raw).strip().lower()
    if not key:
        return None
    return LEVEL_ALIASES.get(key)


def level_at_least(level: str | None, minimum: str) -> bool:
    normalized = normalize_alert_level(level)
    if normalized is None:
        return False
    min_rank = LEVEL_RANK[minimum]
    return LEVEL_RANK[normalized] >= min_rank


def summarize_rule_titles(records: list[dict[str, object]]) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Return per-alert events and aggregated rule title counts from Hayabusa JSONL rows."""
    from collections import Counter

    alert_events: list[dict[str, object]] = []
    title_counter: Counter[tuple[str, str | None]] = Counter()
    for row in records:
        if not isinstance(row, dict):
            continue
        title = row.get("RuleTitle") or row.get("rule_title") or row.get("Rule Title")
        level_raw = row.get("Level") or row.get("level")
        level = normalize_alert_level(str(level_raw) if level_raw is not None else None)
        event_id = row.get("EventID")
        if event_id is None:
            event_id = row.get("EventId")
        if event_id is None:
            event_id = row.get("Event ID")
        if title is not None and str(title).strip():
            title_key = str(title)
            title_counter[(title_key, level)] += 1
        alert_events.append(
            {
                "level": level,
                "event_id": str(event_id).strip() if event_id is not None else None,
                "rule_title": str(title) if title else None,
            }
        )
    aggregates: list[dict[str, object]] = [
        {"rule_title": title, "level": level, "count": count}
        for (title, level), count in title_counter.most_common()
    ]
    return alert_events, aggregates
