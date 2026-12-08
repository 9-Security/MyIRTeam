"""Input limits, Autoruns category/view selectors, and allowed event channels."""

from __future__ import annotations

AUTORUNS_VIEWS = ("full", "summary")
AUTORUN_CATEGORIES = set("bcdeghiklmnoprstw")
MAX_BATCH_FILES = 32
MAX_IDENTIFIER_COUNT = 64
MAX_EVENT_IDS = 64
MAX_EVENT_COUNT = 1000
MAX_TASK_COUNT = 500
MAX_HANDLE_TARGET_LENGTH = 520
# autorunsc -x output kept in memory: per selector run, and for all runs together.
MAX_AUTORUNS_XML_BYTES = 64 * 1024 * 1024
MAX_AUTORUNS_TOTAL_XML_BYTES = 256 * 1024 * 1024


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
