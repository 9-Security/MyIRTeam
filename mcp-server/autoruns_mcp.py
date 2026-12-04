from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

from mcp.server.fastmcp import FastMCP


SERVER_INSTRUCTIONS = (
    "MyIRTeam local-forensic provides bounded live-host evidence, not verdicts. "
    "Use it only after myirteam-core resolves a workflow. Evidence Envelope v1 is "
    "the default. Never replace a failed call with Shell, PowerShell, Python, or "
    "a direct forensic CLI."
)
mcp = FastMCP("ForensicToolbox", instructions=SERVER_INSTRUCTIONS)

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from myirteam_common.evidence import EVIDENCE_RESPONSE_FORMAT, format_tool_response
from myirteam_common.annotations import LIVE_READ_ONLY_ANNOTATIONS
from myirteam_common.ledger import EvidenceLedger, audited
from myirteam_common import autoruns as autoruns_view

LEDGER = EvidenceLedger("local-forensic")
AUTORUNS_SNAPSHOTS = autoruns_view.AutorunsSnapshotStore()
AUTORUNS_VIEWS = ("full", "summary")


TOOLS_DIR = BASE_DIR / "Sysinternals Suite"
TOOL_NAMES = ("autorunsc.exe", "sigcheck.exe", "tcpvcon.exe", "handle.exe")
AUTORUN_CATEGORIES = set("bcdeghiklmnoprstw")
MAX_BATCH_FILES = 32
MAX_IDENTIFIER_COUNT = 64
MAX_EVENT_IDS = 64
MAX_EVENT_COUNT = 1000
MAX_TASK_COUNT = 500
MAX_HANDLE_TARGET_LENGTH = 520


def current_host_identifier() -> str:
    return os.environ.get("COMPUTERNAME", "CURRENT_HOST") or "CURRENT_HOST"


def local_response(
    response_format: str,
    tool_name: str,
    data: Any,
    target_type: str = "live_host",
    target_identifier: str = "",
    snapshot_id: str | None = None,
) -> Any:
    return format_tool_response(
        response_format,
        tool=f"local-forensic/{tool_name}",
        target_type=target_type,
        target_identifier=target_identifier or current_host_identifier(),
        data=data,
        snapshot_id=snapshot_id,
    )

ALLOWED_EVENT_CHANNELS = {
    "security": "Security",
    "system": "System",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "rdp_connection": "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "rdp_session": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "wmi": "Microsoft-Windows-WMI-Activity/Operational",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def decode_output(output: bytes) -> str:
    """Decode text produced by Windows and Sysinternals tools."""
    if not output:
        return ""

    if output.startswith((b"\xff\xfe", b"\xfe\xff")):
        return output.decode("utf-16", errors="replace").lstrip("\ufeff")

    sample = output[:512]
    if sample and sample.count(b"\x00") / len(sample) > 0.20:
        return output.decode("utf-16-le", errors="replace").lstrip("\ufeff")

    for encoding in ("utf-8-sig", "utf-8", "cp950", "cp1252"):
        try:
            return output.decode(encoding)
        except UnicodeError:
            continue

    return output.decode("utf-8", errors="replace")


def safe_tool_path(tool_name: str) -> Path:
    if tool_name not in TOOL_NAMES:
        raise ValueError(f"Unsupported bundled tool: {tool_name}")
    return (TOOLS_DIR / tool_name).resolve()


def run_sysinternals_tool(
    tool_name: str,
    args: list[str],
    timeout_seconds: int = 180,
) -> str:
    """Run a bundled Sysinternals tool and return its text output."""
    try:
        tool_path = safe_tool_path(tool_name)
    except ValueError as exc:
        return f"Error: {exc}"

    if not tool_path.is_file():
        return f"Error: required tool not found: {tool_path}"

    cmd = [str(tool_path), "-accepteula", *args]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
            creationflags=creationflags,
        )
    except subprocess.TimeoutExpired:
        return f"Error: {tool_name} timed out after {timeout_seconds} seconds."
    except OSError as exc:
        return f"Error executing {tool_name} (Path: {tool_path}): {exc}"

    stdout = decode_output(result.stdout)
    stderr = decode_output(result.stderr)
    output = stdout if stdout.strip() else stderr

    if result.returncode != 0:
        details = output.strip() or "No tool output was returned."
        return f"Error: {tool_name} exited with code {result.returncode}.\n{details}"

    # Preserve the primary tool stream. A non-zero exit code is handled above;
    # stderr on a successful Sysinternals run is commonly banner text.
    return output


def find_powershell() -> str | None:
    for candidate in ("pwsh.exe", "powershell.exe", "pwsh", "powershell"):
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    return None


def run_powershell_json(
    script: str,
    env_overrides: dict[str, str] | None = None,
    timeout_seconds: int = 120,
) -> Any:
    """Run a fixed PowerShell script and parse its JSON output."""
    executable = find_powershell()
    if not executable:
        return {"error": "PowerShell executable was not found."}

    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        result = subprocess.run(
            [executable, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
            env=env,
            creationflags=creationflags,
        )
    except subprocess.TimeoutExpired:
        return {"error": f"PowerShell command timed out after {timeout_seconds} seconds."}
    except OSError as exc:
        return {"error": f"Unable to start PowerShell: {exc}"}

    if result.returncode != 0:
        return {
            "error": "PowerShell command failed.",
            "details": result.stderr.strip() or result.stdout.strip(),
        }

    raw = result.stdout.strip().lstrip("\ufeff")
    if not raw:
        return []

    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"error": "PowerShell returned invalid JSON.", "raw_output": raw}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_file_path(file_path: str) -> Path:
    value = file_path.strip().strip('"')
    if not value:
        raise ValueError("file_path is required.")
    expanded = os.path.expandvars(os.path.expanduser(value))
    return Path(expanded).resolve(strict=False)


def validate_autorun_category(category: str) -> str:
    normalized = category.strip().lower() or "*"
    if normalized == "*":
        return normalized
    if not normalized or any(char not in AUTORUN_CATEGORIES for char in normalized):
        allowed = "* or any combination of bcdeghiklmnoprstw"
        raise ValueError(f"Invalid Autoruns category. Expected {allowed}.")
    return "".join(dict.fromkeys(normalized))


def normalize_iso_time(value: str, field_name: str) -> str:
    normalized = value.strip()
    if not normalized:
        return ""
    candidate = normalized.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be ISO-8601.") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} must include a timezone offset or Z.")
    return parsed.astimezone(timezone.utc).isoformat()


def normalize_event_ids(event_ids: list[int] | None) -> list[int]:
    if not event_ids:
        return []
    cleaned: list[int] = []
    for value in event_ids:
        try:
            event_id = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("event_ids must contain integers.") from exc
        if event_id < 0 or event_id > 65535:
            raise ValueError("event_ids must be between 0 and 65535.")
        if event_id not in cleaned:
            cleaned.append(event_id)
    if len(cleaned) > MAX_EVENT_IDS:
        raise ValueError(f"At most {MAX_EVENT_IDS} event IDs are allowed.")
    return cleaned


def validate_limit(value: int, maximum: int, field_name: str) -> int:
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer.") from exc
    if normalized < 1 or normalized > maximum:
        raise ValueError(f"{field_name} must be between 1 and {maximum}.")
    return normalized


def normalize_simple_names(values: list[str] | None, maximum: int = MAX_IDENTIFIER_COUNT) -> list[str]:
    if not values:
        return []
    cleaned: list[str] = []
    for value in values:
        item = str(value).strip().strip('"')
        if not item:
            continue
        if len(item) > 260 or any(char in item for char in "\r\n\x00"):
            raise ValueError("Names must be single-line values no longer than 260 characters.")
        if item not in cleaned:
            cleaned.append(item)
    if len(cleaned) > maximum:
        raise ValueError(f"At most {maximum} names are allowed.")
    return cleaned


def collect_event_log_internal(
    channel: str,
    event_ids: list[int] | None,
    start_time_utc: str,
    end_time_utc: str,
    max_events: int,
) -> dict[str, Any]:
    normalized_channel = channel.strip().lower()
    if normalized_channel not in ALLOWED_EVENT_CHANNELS:
        return {
            "error": "Unsupported event channel.",
            "allowed_channels": sorted(ALLOWED_EVENT_CHANNELS),
        }
    try:
        ids = normalize_event_ids(event_ids)
        start = normalize_iso_time(start_time_utc, "start_time_utc")
        end = normalize_iso_time(end_time_utc, "end_time_utc")
        limit = validate_limit(max_events, MAX_EVENT_COUNT, "max_events")
    except ValueError as exc:
        return {"error": str(exc)}

    if start and end and datetime.fromisoformat(start) >= datetime.fromisoformat(end):
        return {"error": "start_time_utc must be earlier than end_time_utc."}

    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$channel = $env:FORENSIC_EVENT_CHANNEL
$ids = @(ConvertFrom-Json $env:FORENSIC_EVENT_IDS_JSON)
$startRaw = $env:FORENSIC_START_TIME_UTC
$endRaw = $env:FORENSIC_END_TIME_UTC
$maxEvents = [int]$env:FORENSIC_MAX_EVENTS

try {
    $filter = @{ LogName = $channel }
    if ($ids.Count -gt 0) { $filter.Id = @($ids | ForEach-Object { [int]$_ }) }
    if ($startRaw) { $filter.StartTime = [DateTimeOffset]::Parse($startRaw).UtcDateTime }
    else { $filter.StartTime = (Get-Date).ToUniversalTime().AddHours(-24) }
    if ($endRaw) { $filter.EndTime = [DateTimeOffset]::Parse($endRaw).UtcDateTime }

    $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $maxEvents -ErrorAction Stop)
    $rows = foreach ($event in ($events | Sort-Object TimeCreated)) {
        $message = $null
        try { $message = $event.FormatDescription() } catch { $message = $event.Message }
        if ($message -and $message.Length -gt 12000) { $message = $message.Substring(0, 12000) + "...[TRUNCATED]" }
        $properties = @($event.Properties | ForEach-Object { $_.Value })
        [PSCustomObject]@{
            record_id = $event.RecordId
            time_created_utc = if ($event.TimeCreated) { $event.TimeCreated.ToUniversalTime().ToString('o') } else { $null }
            event_id = $event.Id
            level = $event.LevelDisplayName
            provider = $event.ProviderName
            machine_name = $event.MachineName
            message = $message
            properties = $properties
        }
    }
    [PSCustomObject]@{
        status = "SUCCESS"
        channel = $channel
        count = $rows.Count
        events = @($rows)
    } | ConvertTo-Json -Compress -Depth 7
} catch {
    $message = $_.Exception.Message
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $message -match 'No events were found') {
        [PSCustomObject]@{
            status = "SUCCESS"
            channel = $channel
            count = 0
            events = @()
            note = "No matching events were observed in the requested scope."
        } | ConvertTo-Json -Compress -Depth 4
    } else {
        [PSCustomObject]@{
            status = "FAILED"
            channel = $channel
            error = $message
            events = @()
        } | ConvertTo-Json -Compress -Depth 4
    }
}
'''
    result = run_powershell_json(
        script,
        {
            "FORENSIC_EVENT_CHANNEL": ALLOWED_EVENT_CHANNELS[normalized_channel],
            "FORENSIC_EVENT_IDS_JSON": json.dumps(ids),
            "FORENSIC_START_TIME_UTC": start,
            "FORENSIC_END_TIME_UTC": end,
            "FORENSIC_MAX_EVENTS": str(limit),
        },
        timeout_seconds=180,
    )
    return {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "requested_channel": normalized_channel,
        "resolved_channel": ALLOWED_EVENT_CHANNELS[normalized_channel],
        "event_ids": ids,
        "start_time_utc": start or "DEFAULT_LAST_24_HOURS",
        "end_time_utc": end or None,
        "max_events": limit,
        "result": result,
        "note": "A failed query is an evidence limitation and must not be interpreted as no events.",
    }


def normalize_identifiers(values: list[str] | None) -> list[str]:
    if not values:
        return []
    cleaned: list[str] = []
    for value in values:
        item = str(value).strip().strip('"')
        if item and item not in cleaned:
            cleaned.append(item)
    if len(cleaned) > MAX_IDENTIFIER_COUNT:
        raise ValueError(f"At most {MAX_IDENTIFIER_COUNT} process identifiers are allowed.")
    return cleaned


def normalize_tool_version_rows(value: Any) -> list[dict[str, Any]]:
    """Normalize PowerShell 5.1/7 JSON cardinality without trusting row shape."""
    if isinstance(value, dict) and isinstance(value.get("tools"), list):
        candidates = value["tools"]
    elif isinstance(value, dict) and "path" in value:
        candidates = [value]
    elif isinstance(value, list):
        candidates = value
    else:
        return []

    rows: list[dict[str, Any]] = []
    for candidate in candidates:
        nested = candidate if isinstance(candidate, list) else [candidate]
        for row in nested:
            if not isinstance(row, dict):
                continue
            path = row.get("path")
            if isinstance(path, str) and path:
                rows.append(row)
    return rows


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def get_forensic_context(response_format: str = EVIDENCE_RESPONSE_FORMAT) -> Any:
    """Return host, privilege, timezone, and bundled-tool inventory metadata.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    host_script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$tz = Get-TimeZone -ErrorAction SilentlyContinue
[PSCustomObject]@{
    collected_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    hostname = $env:COMPUTERNAME
    user_name = [Environment]::UserName
    user_domain = $env:USERDOMAIN
    is_administrator = $isAdmin
    os_caption = $os.Caption
    os_version = $os.Version
    os_build = $os.BuildNumber
    architecture = $env:PROCESSOR_ARCHITECTURE
    timezone_id = $tz.Id
} | ConvertTo-Json -Compress
'''
    host = run_powershell_json(host_script)

    tool_paths = [str((TOOLS_DIR / name).resolve()) for name in TOOL_NAMES]
    version_script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$paths = @(ConvertFrom-Json $env:FORENSIC_TOOL_PATHS_JSON | ForEach-Object { [string]$_ })
$rows = @()
foreach ($path in $paths) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $item = Get-Item -LiteralPath $path
        $rows += [PSCustomObject]@{
            path = $path
            file_version = $item.VersionInfo.FileVersion
            product_version = $item.VersionInfo.ProductVersion
        }
    }
}
[PSCustomObject]@{ tools = @($rows) } | ConvertTo-Json -Compress -Depth 4
'''
    versions = run_powershell_json(
        version_script,
        {"FORENSIC_TOOL_PATHS_JSON": json.dumps(tool_paths)},
    )
    version_map = {
        row["path"].lower(): row
        for row in normalize_tool_version_rows(versions)
    }

    inventory: list[dict[str, Any]] = []
    for name in TOOL_NAMES:
        path = (TOOLS_DIR / name).resolve()
        row: dict[str, Any] = {
            "name": name,
            "path": str(path),
            "exists": path.is_file(),
        }
        if path.is_file():
            stat = path.stat()
            row.update(
                {
                    "size_bytes": stat.st_size,
                    "sha256": sha256_file(path),
                    "file_version": version_map.get(str(path).lower(), {}).get("file_version"),
                    "product_version": version_map.get(str(path).lower(), {}).get("product_version"),
                }
            )
        inventory.append(row)

    result = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "host": host,
        "bundled_tools": inventory,
    }
    return local_response(response_format, "get_forensic_context", result)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def collect_autoruns(
    category: str = "*",
    view: str = "full",
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Collect Autorunsc persistence entries for all or selected categories.

    view='full' returns the raw tab-delimited Autorunsc output (historical
    behaviour). view='summary' returns a bounded summary instead: row and
    per-category counts, factual attribute flags (not verdicts), up to 200
    flagged rows, the SHA-256 of the decoded output text, and an autoruns_snapshot_id.
    Page any rows of that same snapshot with read_autoruns_snapshot; do not
    re-collect to page. Investigation workflows use view='summary'.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    try:
        selector = validate_autorun_category(category)
    except ValueError as exc:
        return local_response(response_format, "collect_autoruns", f"Error: {exc}")
    normalized_view = str(view or "full").strip().lower()
    if normalized_view not in AUTORUNS_VIEWS:
        return local_response(
            response_format,
            "collect_autoruns",
            f"Error: Unsupported view {view!r}. Expected one of {list(AUTORUNS_VIEWS)}.",
        )

    collected_at = utc_now()
    result = run_sysinternals_tool(
        "autorunsc.exe",
        ["-a", selector, "-ct", "-nobanner"],
        timeout_seconds=300,
    )
    if normalized_view == "full" or result.strip().lower().startswith("error"):
        return local_response(response_format, "collect_autoruns", result)

    snapshot_id = autoruns_view.new_snapshot_id()
    parsed = autoruns_view.parse_autoruns_tsv(result)
    summary = autoruns_view.build_summary(
        parsed,
        snapshot_id=snapshot_id,
        raw=result,
        category_selector=selector,
        collected_at_utc=collected_at,
    )
    if not parsed["columns"]:
        # DEGRADED, not FAILED: the collection ran, only the summary view is
        # unavailable, and the workflow falls back to view='full'.
        snapshot_id = None
        summary["autoruns_snapshot_id"] = None
        summary["drilldown"] = None
        summary["summary_available"] = False
        summary["fallback"] = {"tool": "local-forensic/collect_autoruns", "view": "full"}
        summary["status"] = "DEGRADED"
        summary["message"] = (
            "Autoruns output had no recognizable header; the summary is unavailable and no "
            "snapshot was stored. Re-run collect_autoruns with view='full'."
        )
    else:
        AUTORUNS_SNAPSHOTS.put(
            {
                "snapshot_id": snapshot_id,
                "collected_at_utc": collected_at,
                "category_selector": selector,
                "output_text_sha256": summary["output_text_sha256"],
                "parsed": parsed,
            }
        )
        if parsed["parse_errors"]:
            summary["status"] = "DEGRADED"
            summary["message"] = (
                f"{len(parsed['parse_errors'])} Autoruns line(s) did not match the header; "
                "see parse_errors."
            )
    return local_response(
        response_format,
        "collect_autoruns",
        summary,
        snapshot_id=snapshot_id,
    )


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def read_autoruns_snapshot(
    snapshot_id: str,
    offset: int = 0,
    limit: int = autoruns_view.DEFAULT_PAGE_LIMIT,
    category: str = "",
    flagged_only: bool = False,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Page rows of an Autoruns snapshot previously collected with
    collect_autoruns(view='summary'). Does NOT run Autorunsc again: every page
    belongs to the same point-in-time snapshot and carries its original
    collection time. Filter by Category substring (case-insensitive) and/or
    flagged_only. limit is 1-500. Snapshots are kept in this server process only
    (the 8 most recent, at most 100,000 rows in total); if one is gone, collect
    a new summary. Set
    response_format='evidence_v1' for the common Evidence Envelope."""
    normalized_id = str(snapshot_id or "").strip()
    if not autoruns_view.SNAPSHOT_ID_RE.fullmatch(normalized_id):
        return local_response(
            response_format,
            "read_autoruns_snapshot",
            "Error: snapshot_id must be an autoruns_snapshot_id returned by collect_autoruns.",
        )
    if not isinstance(offset, int) or offset < 0:
        return local_response(response_format, "read_autoruns_snapshot", "Error: offset must be >= 0.")
    if not isinstance(limit, int) or not 1 <= limit <= autoruns_view.MAX_PAGE_LIMIT:
        return local_response(
            response_format,
            "read_autoruns_snapshot",
            f"Error: limit must be between 1 and {autoruns_view.MAX_PAGE_LIMIT}.",
        )
    snapshot = AUTORUNS_SNAPSHOTS.get(normalized_id)
    if snapshot is None:
        return local_response(
            response_format,
            "read_autoruns_snapshot",
            {
                "error": (
                    f"Autoruns snapshot {normalized_id} is not available in this server "
                    "process (expired, evicted, or the server restarted). Collect a new "
                    "summary; do not mix rows from different snapshots."
                ),
                "code": "AUTORUNS_SNAPSHOT_NOT_FOUND",
            },
            snapshot_id=normalized_id,
        )
    page = autoruns_view.build_page(
        snapshot,
        offset=offset,
        limit=limit,
        category=str(category or "")[:128],
        flagged_only=bool(flagged_only),
    )
    return local_response(
        response_format,
        "read_autoruns_snapshot",
        page,
        snapshot_id=normalized_id,
    )


def run_sigcheck(file_path: str) -> str:
    try:
        normalized_path = normalize_file_path(file_path)
    except ValueError as exc:
        return f"Error: {exc}"

    if not normalized_path.is_file():
        return f"File not found: {normalized_path}"

    return run_sysinternals_tool(
        "sigcheck.exe",
        ["-a", "-h", "-i", "-ct", "-nobanner", str(normalized_path)],
    )


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def check_file_signatures(file_path: str, response_format: str = EVIDENCE_RESPONSE_FORMAT) -> Any:
    """Return raw Sigcheck signature, publisher, version, and hash output.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    result = run_sigcheck(file_path)
    return local_response(response_format, "check_file_signatures", result, "live_file", file_path)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def check_file_signatures_batch(
    file_paths: list[str],
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Run Sigcheck for a bounded list of explicit file paths.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    unique_paths = list(dict.fromkeys(str(path) for path in file_paths if str(path).strip()))
    if not unique_paths:
        result = {"error": "file_paths must contain at least one path."}
        return local_response(response_format, "check_file_signatures_batch", result)
    if len(unique_paths) > MAX_BATCH_FILES:
        result = {"error": f"At most {MAX_BATCH_FILES} files are allowed per call."}
        return local_response(response_format, "check_file_signatures_batch", result)

    results = []
    for value in unique_paths:
        results.append({"requested_path": value, "result": run_sigcheck(value)})

    result = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "requested_count": len(unique_paths),
        "results": results,
    }
    return local_response(response_format, "check_file_signatures_batch", result)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def list_running_processes(
    process_identifiers: list[str] | None = None,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return processes, optionally filtered by PID, name, or executable path.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    try:
        identifiers = normalize_identifiers(process_identifiers)
    except ValueError as exc:
        return local_response(response_format, "list_running_processes", {"error": str(exc)})

    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$filters = @(ConvertFrom-Json $env:FORENSIC_PROCESS_FILTERS_JSON)
$rows = @(Get-CimInstance Win32_Process | Select-Object `
    ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate, SessionId)

if ($filters.Count -gt 0) {
    $rows = @($rows | Where-Object {
        $row = $_
        foreach ($filter in $filters) {
            if (($filter -match '^\d+$' -and $row.ProcessId -eq [int]$filter) -or
                ($row.Name -and $row.Name -ieq $filter) -or
                ($row.ExecutablePath -and $row.ExecutablePath -ieq $filter)) {
                return $true
            }
        }
        return $false
    })
}

@($rows) | ConvertTo-Json -Compress -Depth 4
'''
    rows = run_powershell_json(
        script,
        {"FORENSIC_PROCESS_FILTERS_JSON": json.dumps(identifiers)},
    )
    if isinstance(rows, dict) and "error" in rows:
        return local_response(response_format, "list_running_processes", rows)
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        rows = []

    result = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "filters": identifiers,
        "matched_processes": len(rows),
        "processes": rows,
        "note": "Null paths or command lines are evidence limitations, not proof of absence.",
    }
    target = ",".join(identifiers) if identifiers else current_host_identifier()
    return local_response(response_format, "list_running_processes", result, "live_process", target)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def list_network_connections(
    process_identifier: str = "",
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return raw Tcpvcon CSV, optionally filtered by one process name or PID.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    identifier = process_identifier.strip().strip('"')
    if identifier and not re.fullmatch(r"[A-Za-z0-9_.-]{1,260}", identifier):
        result = "Error: process_identifier must be a PID or simple process name."
        return local_response(response_format, "list_network_connections", result, "live_process", identifier)

    args = ["-a", "-c", "-n"]
    if identifier:
        args.append(identifier)
    result = run_sysinternals_tool("tcpvcon.exe", args)
    target = identifier or current_host_identifier()
    target_type = "live_process" if identifier else "live_host"
    return local_response(response_format, "list_network_connections", result, target_type, target)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def list_loaded_dlls(
    process_identifier: str,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return loaded modules for a process name or PID using a fixed PowerShell query.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    identifier = process_identifier.strip().strip('"')
    if not identifier:
        return local_response(
            response_format,
            "list_loaded_dlls",
            {"error": "process_identifier is required."},
            "live_process",
            "unspecified",
        )
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,260}", identifier):
        return local_response(
            response_format,
            "list_loaded_dlls",
            {"error": "process_identifier must be a PID or simple process name."},
            "live_process",
            identifier,
        )

    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$identifier = $env:FORENSIC_PROCESS_IDENTIFIER
try {
    if ($identifier -match '^\d+$') {
        $processes = @(Get-Process -Id ([int]$identifier) -ErrorAction Stop)
    } else {
        $name = [System.IO.Path]::GetFileNameWithoutExtension($identifier)
        $processes = @(Get-Process -Name $name -ErrorAction Stop)
    }

    $results = foreach ($process in $processes) {
        $modules = @()
        $moduleError = $null
        try {
            $modules = @($process.Modules | ForEach-Object {
                [PSCustomObject]@{
                    module_name = $_.ModuleName
                    file_name = $_.FileName
                    file_version = $_.FileVersionInfo.FileVersion
                    company_name = $_.FileVersionInfo.CompanyName
                    product_name = $_.FileVersionInfo.ProductName
                }
            })
        } catch {
            $moduleError = $_.Exception.Message
        }

        [PSCustomObject]@{
            process_name = $process.ProcessName
            process_id = $process.Id
            path = $process.Path
            module_error = $moduleError
            modules = $modules
        }
    }
    @($results) | ConvertTo-Json -Compress -Depth 6
} catch {
    [PSCustomObject]@{
        error = $_.Exception.Message
        process_identifier = $identifier
    } | ConvertTo-Json -Compress
}
'''

    result = run_powershell_json(
        script,
        {"FORENSIC_PROCESS_IDENTIFIER": identifier},
    )
    if isinstance(result, dict) and "error" in result:
        return local_response(response_format, "list_loaded_dlls", result, "live_process", identifier)
    if isinstance(result, dict):
        result = [result]

    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "process_identifier": identifier,
        "results": result if isinstance(result, list) else [],
        "note": "Module enumeration may require elevation; failure is an evidence limitation.",
    }
    return local_response(response_format, "list_loaded_dlls", response, "live_process", identifier)

@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def collect_event_log_events(
    channel: str,
    event_ids: list[int] | None = None,
    start_time_utc: str = "",
    end_time_utc: str = "",
    max_events: int = 200,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Collect bounded events from an allowlisted Windows Event Log channel.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    result = collect_event_log_internal(
        channel,
        event_ids,
        start_time_utc,
        end_time_utc,
        max_events,
    )
    return local_response(response_format, "collect_event_log_events", result, "live_event_log", channel)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def collect_ir_event_bundle(
    start_time_utc: str = "",
    end_time_utc: str = "",
    max_events_per_channel: int = 200,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Collect a bounded, read-only Windows IR event bundle from high-value channels.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    try:
        limit = validate_limit(
            max_events_per_channel,
            MAX_EVENT_COUNT,
            "max_events_per_channel",
        )
        start = normalize_iso_time(start_time_utc, "start_time_utc")
        end = normalize_iso_time(end_time_utc, "end_time_utc")
    except ValueError as exc:
        return local_response(
            response_format,
            "collect_ir_event_bundle",
            {"error": str(exc)},
            "live_event_log",
            "IR_EVENT_BUNDLE",
        )

    queries = [
        ("security", [4624, 4625, 4672, 4688, 4697, 4698, 4702, 4720, 4722, 4728, 4732, 4756, 1102]),
        ("system", [104, 7045]),
        ("powershell", [4103, 4104]),
        ("defender", [1116, 1117, 5007]),
        ("taskscheduler", [106, 129, 140, 141, 200, 201]),
        ("rdp_connection", [1149]),
        ("rdp_session", [21, 24, 25]),
        ("wmi", [5857, 5858, 5859, 5860, 5861]),
    ]
    results = [
        collect_event_log_internal(channel, ids, start, end, limit)
        for channel, ids in queries
    ]

    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "start_time_utc": start or "DEFAULT_LAST_24_HOURS",
        "end_time_utc": end or None,
        "max_events_per_channel": limit,
        "queries": results,
        "note": "Event presence and detections require analyst correlation; missing channels are evidence limitations.",
    }
    return local_response(
        response_format,
        "collect_ir_event_bundle",
        response,
        "live_event_log",
        "IR_EVENT_BUNDLE",
    )


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def build_process_tree_snapshot(
    process_identifiers: list[str] | None = None,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return a same-snapshot process list with observable parent metadata.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    process_result = list_running_processes(None)
    if "error" in process_result:
        return local_response(response_format, "build_process_tree_snapshot", process_result, "live_process")

    try:
        identifiers = normalize_identifiers(process_identifiers)
    except ValueError as exc:
        return local_response(
            response_format,
            "build_process_tree_snapshot",
            {"error": str(exc)},
            "live_process",
        )

    rows = process_result.get("processes", [])
    by_pid = {
        int(row.get("ProcessId")): row
        for row in rows
        if isinstance(row, dict) and row.get("ProcessId") is not None
    }
    selected = rows
    if identifiers:
        normalized = {item.lower() for item in identifiers}
        selected = []
        for row in rows:
            pid = str(row.get("ProcessId", ""))
            name = str(row.get("Name") or "").lower()
            path = str(row.get("ExecutablePath") or "").lower()
            if pid in normalized or name in normalized or path in normalized:
                selected.append(row)

    tree_rows = []
    for row in selected:
        parent = by_pid.get(int(row.get("ParentProcessId") or -1))
        tree_rows.append(
            {
                **row,
                "ParentObserved": parent is not None,
                "ParentName": parent.get("Name") if parent else None,
                "ParentExecutablePath": parent.get("ExecutablePath") if parent else None,
                "ParentCommandLine": parent.get("CommandLine") if parent else None,
            }
        )

    response = {
        "schema_version": "1.0",
        "collected_at_utc": process_result.get("collected_at_utc", utc_now()),
        "filters": identifiers,
        "process_count": len(tree_rows),
        "processes": tree_rows,
        "note": "This is a point-in-time snapshot. A missing parent is not proof of orphaning or malicious activity.",
    }
    target = ",".join(identifiers) if identifiers else current_host_identifier()
    return local_response(response_format, "build_process_tree_snapshot", response, "live_process", target)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def list_services(
    service_names: list[str] | None = None,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return bounded Windows service metadata, optionally filtered by service name.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    try:
        names = normalize_simple_names(service_names)
    except ValueError as exc:
        return local_response(response_format, "list_services", {"error": str(exc)})

    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$filters = @(ConvertFrom-Json $env:FORENSIC_SERVICE_FILTERS_JSON)
$rows = @(Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId, ServiceType)
if ($filters.Count -gt 0) {
    $rows = @($rows | Where-Object {
        $row = $_
        foreach ($filter in $filters) {
            if ($row.Name -ieq $filter -or $row.DisplayName -ieq $filter) { return $true }
        }
        return $false
    })
}
@($rows | Select-Object -First 500) | ConvertTo-Json -Compress -Depth 4
'''
    rows = run_powershell_json(
        script,
        {"FORENSIC_SERVICE_FILTERS_JSON": json.dumps(names)},
    )
    if isinstance(rows, dict) and "error" in rows:
        return local_response(response_format, "list_services", rows)
    if isinstance(rows, dict):
        rows = [rows]
    rows = rows if isinstance(rows, list) else []
    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "filters": names,
        "service_count": len(rows),
        "services": rows,
    }
    return local_response(response_format, "list_services", response)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def list_scheduled_tasks(
    task_names: list[str] | None = None,
    max_tasks: int = 300,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return bounded Scheduled Task metadata, optionally filtered by name or path.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    try:
        names = normalize_simple_names(task_names)
        limit = validate_limit(max_tasks, MAX_TASK_COUNT, "max_tasks")
    except ValueError as exc:
        return local_response(response_format, "list_scheduled_tasks", {"error": str(exc)})

    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$filters = @(ConvertFrom-Json $env:FORENSIC_TASK_FILTERS_JSON)
$maxTasks = [int]$env:FORENSIC_MAX_TASKS
try {
    $tasks = @(Get-ScheduledTask -ErrorAction Stop)
    if ($filters.Count -gt 0) {
        $tasks = @($tasks | Where-Object {
            $task = $_
            foreach ($filter in $filters) {
                if ($task.TaskName -ieq $filter -or (($task.TaskPath + $task.TaskName) -ieq $filter)) { return $true }
            }
            return $false
        })
    }
    $rows = foreach ($task in ($tasks | Select-Object -First $maxTasks)) {
        $info = $null
        try { $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop } catch {}
        [PSCustomObject]@{
            task_name = $task.TaskName
            task_path = $task.TaskPath
            state = [string]$task.State
            author = $task.Author
            description = $task.Description
            principal_user_id = $task.Principal.UserId
            principal_logon_type = [string]$task.Principal.LogonType
            run_level = [string]$task.Principal.RunLevel
            actions = @($task.Actions | ForEach-Object {
                [PSCustomObject]@{ execute = $_.Execute; arguments = $_.Arguments; working_directory = $_.WorkingDirectory }
            })
            triggers = @($task.Triggers | ForEach-Object {
                [PSCustomObject]@{ trigger_type = $_.CimClass.CimClassName; enabled = $_.Enabled; start_boundary = $_.StartBoundary; end_boundary = $_.EndBoundary }
            })
            last_run_time_utc = if ($info -and $info.LastRunTime) { $info.LastRunTime.ToUniversalTime().ToString('o') } else { $null }
            next_run_time_utc = if ($info -and $info.NextRunTime) { $info.NextRunTime.ToUniversalTime().ToString('o') } else { $null }
            last_task_result = if ($info) { $info.LastTaskResult } else { $null }
        }
    }
    @($rows) | ConvertTo-Json -Compress -Depth 8
} catch {
    [PSCustomObject]@{ error = $_.Exception.Message } | ConvertTo-Json -Compress
}
'''
    rows = run_powershell_json(
        script,
        {
            "FORENSIC_TASK_FILTERS_JSON": json.dumps(names),
            "FORENSIC_MAX_TASKS": str(limit),
        },
        timeout_seconds=180,
    )
    if isinstance(rows, dict) and "error" in rows:
        return local_response(response_format, "list_scheduled_tasks", rows)
    if isinstance(rows, dict):
        rows = [rows]
    rows = rows if isinstance(rows, list) else []
    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "filters": names,
        "task_count": len(rows),
        "tasks": rows,
    }
    return local_response(response_format, "list_scheduled_tasks", response)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def list_wmi_subscriptions(response_format: str = EVIDENCE_RESPONSE_FORMAT) -> Any:
    """Return permanent WMI event filters, consumers, and bindings.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try {
    $filters = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop | Select-Object Name, Query, QueryLanguage, EventNamespace)
    $commandConsumers = @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue | Select-Object Name, CommandLineTemplate, ExecutablePath, WorkingDirectory)
    $scriptConsumers = @(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue | Select-Object Name, ScriptingEngine, ScriptFileName, ScriptText)
    $bindings = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | Select-Object Filter, Consumer)
    [PSCustomObject]@{
        filters = $filters
        command_line_consumers = $commandConsumers
        active_script_consumers = $scriptConsumers
        bindings = $bindings
    } | ConvertTo-Json -Compress -Depth 7
} catch {
    [PSCustomObject]@{ error = $_.Exception.Message } | ConvertTo-Json -Compress
}
'''
    result = run_powershell_json(script)
    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "result": result,
        "note": "The presence of a WMI subscription is not inherently malicious.",
    }
    return local_response(response_format, "list_wmi_subscriptions", response)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def collect_defender_context(
    max_detections: int = 100,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return read-only Microsoft Defender status, exclusions, and recent detections.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    try:
        limit = validate_limit(max_detections, 500, "max_detections")
    except ValueError as exc:
        return local_response(response_format, "collect_defender_context", {"error": str(exc)})

    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$maxDetections = [int]$env:FORENSIC_MAX_DETECTIONS
$status = $null; $preference = $null; $detections = @(); $errors = @()
try { $status = Get-MpComputerStatus -ErrorAction Stop } catch { $errors += "Get-MpComputerStatus: $($_.Exception.Message)" }
try { $preference = Get-MpPreference -ErrorAction Stop } catch { $errors += "Get-MpPreference: $($_.Exception.Message)" }
try { $detections = @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First $maxDetections) } catch { $errors += "Get-MpThreatDetection: $($_.Exception.Message)" }
[PSCustomObject]@{
    status = if ($status) { [PSCustomObject]@{
        am_service_enabled = $status.AMServiceEnabled
        antivirus_enabled = $status.AntivirusEnabled
        antispyware_enabled = $status.AntispywareEnabled
        behavior_monitor_enabled = $status.BehaviorMonitorEnabled
        real_time_protection_enabled = $status.RealTimeProtectionEnabled
        ioav_protection_enabled = $status.IoavProtectionEnabled
        nise_enabled = $status.NISEnabled
        tamper_protection_source = $status.TamperProtectionSource
        antivirus_signature_version = $status.AntivirusSignatureVersion
        antivirus_signature_last_updated_utc = if ($status.AntivirusSignatureLastUpdated) { $status.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } else { $null }
        full_scan_age = $status.FullScanAge
        quick_scan_age = $status.QuickScanAge
    }} else { $null }
    exclusions = if ($preference) { [PSCustomObject]@{
        paths = @($preference.ExclusionPath)
        processes = @($preference.ExclusionProcess)
        extensions = @($preference.ExclusionExtension)
        ip_addresses = @($preference.ExclusionIpAddress)
    }} else { $null }
    detections = @($detections | ForEach-Object {
        [PSCustomObject]@{
            threat_id = $_.ThreatID
            threat_name = $_.ThreatName
            action_success = $_.ActionSuccess
            initial_detection_time_utc = if ($_.InitialDetectionTime) { $_.InitialDetectionTime.ToUniversalTime().ToString('o') } else { $null }
            resources = @($_.Resources)
            process_name = $_.ProcessName
            domain_user = $_.DomainUser
            threat_status_id = $_.ThreatStatusID
        }
    })
    errors = $errors
} | ConvertTo-Json -Compress -Depth 8
'''
    result = run_powershell_json(
        script,
        {"FORENSIC_MAX_DETECTIONS": str(limit)},
        timeout_seconds=180,
    )
    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "result": result,
        "note": "Defender exclusions and detections require context; unavailable cmdlets are evidence limitations.",
    }
    return local_response(response_format, "collect_defender_context", response)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def list_local_users_and_admins(response_format: str = EVIDENCE_RESPONSE_FORMAT) -> Any:
    """Return local users and local Administrators group membership when available.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$errors = @(); $users = @(); $admins = @()
try { $users = @(Get-LocalUser -ErrorAction Stop | Select-Object Name, Enabled, LastLogon, PasswordRequired, PasswordExpires, UserMayChangePassword, SID, Description) } catch { $errors += "Get-LocalUser: $($_.Exception.Message)" }
try {
    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $admins = @(Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop | Select-Object Name, ObjectClass, PrincipalSource, SID)
} catch { $errors += "Get-LocalGroupMember: $($_.Exception.Message)" }
[PSCustomObject]@{ users = $users; administrators = $admins; errors = $errors } | ConvertTo-Json -Compress -Depth 6
'''
    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "result": run_powershell_json(script),
    }
    return local_response(response_format, "list_local_users_and_admins", response)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def collect_network_context(
    max_entries: int = 200,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return bounded current DNS cache, routes, neighbors, and proxy context.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    try:
        limit = validate_limit(max_entries, 1000, "max_entries")
    except ValueError as exc:
        return local_response(response_format, "collect_network_context", {"error": str(exc)})

    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$maxEntries = [int]$env:FORENSIC_MAX_ENTRIES
$errors = @(); $dns = @(); $routes = @(); $neighbors = @(); $proxy = $null
try { $dns = @(Get-DnsClientCache -ErrorAction Stop | Select-Object -First $maxEntries Entry, Name, Data, Type, Status, TimeToLive) } catch { $errors += "Get-DnsClientCache: $($_.Exception.Message)" }
try { $routes = @(Get-NetRoute -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First $maxEntries DestinationPrefix, NextHop, InterfaceAlias, RouteMetric, State, Protocol) } catch { $errors += "Get-NetRoute: $($_.Exception.Message)" }
try { $neighbors = @(Get-NetNeighbor -ErrorAction Stop | Select-Object -First $maxEntries IPAddress, LinkLayerAddress, State, InterfaceAlias) } catch { $errors += "Get-NetNeighbor: $($_.Exception.Message)" }
try {
    $proxyKey = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    $proxy = [PSCustomObject]@{ proxy_enable = $proxyKey.ProxyEnable; proxy_server = $proxyKey.ProxyServer; auto_config_url = $proxyKey.AutoConfigURL }
} catch { $errors += "ProxyContext: $($_.Exception.Message)" }
[PSCustomObject]@{ dns_cache = $dns; routes = $routes; neighbors = $neighbors; proxy = $proxy; errors = $errors } | ConvertTo-Json -Compress -Depth 7
'''
    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "result": run_powershell_json(
            script,
            {"FORENSIC_MAX_ENTRIES": str(limit)},
            timeout_seconds=180,
        ),
        "note": "This is current-state evidence and does not establish historical network activity.",
    }
    return local_response(response_format, "collect_network_context", response)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def get_file_metadata(
    file_path: str,
    include_hashes: bool = True,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return explicit-file metadata, version data, ADS, and optional hashes.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    try:
        path = normalize_file_path(file_path)
    except ValueError as exc:
        return local_response(
            response_format,
            "get_file_metadata",
            {"error": str(exc)},
            "live_file",
            file_path,
        )

    script = r'''
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$path = $env:FORENSIC_FILE_PATH
$includeHashes = $env:FORENSIC_INCLUDE_HASHES -eq '1'
try {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        [PSCustomObject]@{ exists = $false; path = $path } | ConvertTo-Json -Compress
        exit 0
    }
    $item = Get-Item -LiteralPath $path -Force
    $streams = @()
    try { $streams = @(Get-Item -LiteralPath $path -Stream * -ErrorAction Stop | Select-Object Stream, Length) } catch {}
    $hashes = $null
    if ($includeHashes) {
        $hashes = [PSCustomObject]@{
            sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            sha1 = (Get-FileHash -LiteralPath $path -Algorithm SHA1).Hash
            md5 = (Get-FileHash -LiteralPath $path -Algorithm MD5).Hash
        }
    }
    [PSCustomObject]@{
        exists = $true
        path = $item.FullName
        length = $item.Length
        attributes = [string]$item.Attributes
        creation_time_utc = $item.CreationTimeUtc.ToString('o')
        last_write_time_utc = $item.LastWriteTimeUtc.ToString('o')
        last_access_time_utc = $item.LastAccessTimeUtc.ToString('o')
        version = [PSCustomObject]@{
            file_description = $item.VersionInfo.FileDescription
            company_name = $item.VersionInfo.CompanyName
            product_name = $item.VersionInfo.ProductName
            file_version = $item.VersionInfo.FileVersion
            product_version = $item.VersionInfo.ProductVersion
            original_filename = $item.VersionInfo.OriginalFilename
            internal_name = $item.VersionInfo.InternalName
        }
        hashes = $hashes
        alternate_data_streams = $streams
    } | ConvertTo-Json -Compress -Depth 6
} catch {
    [PSCustomObject]@{ error = $_.Exception.Message; path = $path } | ConvertTo-Json -Compress
}
'''
    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "requested_path": file_path,
        "result": run_powershell_json(
            script,
            {
                "FORENSIC_FILE_PATH": str(path),
                "FORENSIC_INCLUDE_HASHES": "1" if include_hashes else "0",
            },
            timeout_seconds=300,
        ),
        "note": "Filesystem timestamps require cross-artifact validation.",
    }
    return local_response(response_format, "get_file_metadata", response, "live_file", str(path))


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def list_open_handles(
    target: str,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return raw Handle output for one explicit PID, process name, or path substring.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    value = target.strip().strip('"')
    if not value:
        return local_response(response_format, "list_open_handles", "Error: target is required.")
    if len(value) > MAX_HANDLE_TARGET_LENGTH or any(char in value for char in "\r\n\x00"):
        result = "Error: target contains unsupported characters or is too long."
        return local_response(response_format, "list_open_handles", result)
    args = ["-nobanner", "-p", value] if value.isdigit() else ["-nobanner", value]
    result = run_sysinternals_tool("handle.exe", args, timeout_seconds=180)
    target_type = "live_process" if value.isdigit() else "live_host"
    return local_response(response_format, "list_open_handles", result, target_type, value)


@mcp.tool(annotations=LIVE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def get_external_tool_inventory(
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Return presence and SHA-256 for manually installed external tools.
    Set response_format='evidence_v1' for the common Evidence Envelope."""
    manifest_path = BASE_DIR / "External Tools" / "external_tools_manifest.json"
    if not manifest_path.is_file():
        result = {
            "schema_version": "1.0",
            "collected_at_utc": utc_now(),
            "status": "MANIFEST_NOT_FOUND",
            "manifest_path": str(manifest_path),
            "tools": [],
        }
        return local_response(
            response_format,
            "get_external_tool_inventory",
            result,
            "project_contract",
            "External Tools/external_tools_manifest.json",
        )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result = {"error": f"Unable to read external tool manifest: {exc}"}
        return local_response(
            response_format,
            "get_external_tool_inventory",
            result,
            "project_contract",
            "External Tools/external_tools_manifest.json",
        )

    inventory = []
    for entry in manifest.get("tools", []):
        relative = str(entry.get("stable_relative_path", "")).replace("/", os.sep)
        path = (BASE_DIR / relative).resolve(strict=False)
        row = {
            "id": entry.get("id"),
            "purpose": entry.get("purpose"),
            "risk": entry.get("risk"),
            "path": str(path),
            "exists": path.is_file(),
            "expected_sha256": entry.get("sha256"),
        }
        if path.is_file():
            row["size_bytes"] = path.stat().st_size
            row["sha256"] = sha256_file(path)
            expected = str(entry.get("sha256") or "").lower()
            row["sha256_matches_manifest"] = bool(expected) and row["sha256"].lower() == expected
        inventory.append(row)

    response = {
        "schema_version": "1.0",
        "collected_at_utc": utc_now(),
        "manifest_path": str(manifest_path),
        "tools": inventory,
        "note": "The MCP server never downloads or updates external tools.",
    }
    return local_response(
        response_format,
        "get_external_tool_inventory",
        response,
        "project_contract",
        "External Tools/external_tools_manifest.json",
    )


if __name__ == "__main__":
    mcp.run()
