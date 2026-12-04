"""Behaviour tests for myirteam_common.ioc_export and the core export_iocs tool.

Standard library only. Strict STIX 2.1 validation with the OASIS stix2 library
is in tests/test_ioc_export_stix2.py.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from myirteam_common import ioc_export  # noqa: E402

NOW = datetime(2026, 3, 14, 9, 30, 0, 123456, tzinfo=timezone.utc)
DEMO_SHA1 = "5df7e547af1609c6abf134cb4429c7c9cf822b15"


def sample_iocs() -> list[dict]:
    """Indicators of the synthetic demo case, as a report would state them."""
    return [
        {
            "type": "sha1", "value": DEMO_SHA1.upper(), "assessment": "CONFIRMED",
            "evidence_ids": ["ev-wkstn-amcache", "ev-srv-amcache"],
            "description": "updsvc.exe on both hosts", "first_seen": "2026-03-02T01:14:07Z",
            "mitre_techniques": ["T1543.003"],
        },
        {
            "type": "url", "value": "hxxp://cdn-update[.]invalid/Payload/updsvc.exe", "assessment": "LIKELY",
            "evidence_ids": ["ev-wkstn-ps"], "mitre_techniques": ["T1105"],
        },
        {"type": "domain", "value": "CDN-Update[.]invalid", "assessment": "LIKELY", "evidence_ids": ["ev-wkstn-ps"]},
        {"type": "ipv4", "value": "10.20.30.41", "assessment": "CONFIRMED", "evidence_ids": ["ev-srv-logon"]},
        {"type": "file_name", "value": "Teams.exe", "assessment": "CONTRADICTED", "evidence_ids": ["ev-wkstn-teams"]},
        {"type": "email", "value": "billing@invoices[.]invalid", "assessment": "UNCONFIRMED", "evidence_ids": ["ev-x"]},
    ]


def test_policy_and_normalization() -> None:
    result = ioc_export.export_iocs(sample_iocs(), "stix2.1", now=NOW)
    assert result["status"] == "DEGRADED", result
    assert result["exported_count"] == 4 and result["skipped_count"] == 2
    reasons = {entry["index"]: entry["reason"] for entry in result["skipped"]}
    assert "never exported" in reasons[4] and "include_unconfirmed" in reasons[5]
    # Skipped values are echoed defanged, never live.
    assert result["skipped"][1]["value_defanged"] == "billing[@]invoices[.]invalid"
    assert result["tlp"] == "TLP:AMBER+STRICT"
    bundle = json.loads(result["content"])
    assert bundle["type"] == "bundle" and bundle["id"].startswith("bundle--")
    patterns = {obj["pattern"] for obj in bundle["objects"]}
    assert patterns == {
        f"[file:hashes.'SHA-1' = '{DEMO_SHA1}']",
        "[url:value = 'http://cdn-update.invalid/Payload/updsvc.exe']",
        "[domain-name:value = 'cdn-update.invalid']",
        "[ipv4-addr:value = '10.20.30.41']",
    }, patterns
    sha1 = next(obj for obj in bundle["objects"] if "SHA-1" in obj["pattern"])
    assert sha1["created"] == "2026-03-14T09:30:00.123Z"
    assert sha1["valid_from"] == "2026-03-02T01:14:07.000Z"
    assert sha1["confidence"] == 85 and sha1["indicator_types"] == ["malicious-activity"]
    assert sha1["x_myirteam_evidence_ids"] == ["ev-wkstn-amcache", "ev-srv-amcache"]
    assert sha1["object_marking_refs"] == [ioc_export.TLP_MARKINGS["amber+strict"]]
    assert sha1["external_references"][0]["url"] == "https://attack.mitre.org/techniques/T1543/003/"
    # Reserved names and internal addresses are exported with a warning.
    assert any("internal" in warning and "10[.]20[.]30[.]41" in warning for warning in result["warnings"])
    assert any("reserved" in warning for warning in result["warnings"])

    with_unconfirmed = ioc_export.export_iocs(sample_iocs(), "stix2.1", include_unconfirmed=True, now=NOW)
    email = next(obj for obj in json.loads(with_unconfirmed["content"])["objects"] if "email" in obj["pattern"])
    assert email["indicator_types"] == ["anomalous-activity"] and email["confidence"] == 30


def test_ids_and_report() -> None:
    first = json.loads(ioc_export.export_iocs(sample_iocs()[:2], now=NOW, case_id="DEMO-2026-001")["content"])
    repeat = json.loads(ioc_export.export_iocs(sample_iocs()[:2], now=NOW, case_id="DEMO-2026-001")["content"])
    assert first == repeat, "the same call at the same time is reproducible"
    report = first["objects"][-1]
    assert report["type"] == "report" and report["x_myirteam_case_id"] == "DEMO-2026-001"
    assert report["object_refs"] == [obj["id"] for obj in first["objects"][:-1]]
    # A later export creates new objects: no ID is reused with another `created` time.
    later = datetime(2026, 4, 1, tzinfo=timezone.utc)
    again = json.loads(ioc_export.export_iocs(sample_iocs()[:2], now=later, case_id="DEMO-2026-001")["content"])
    assert not {obj["id"] for obj in again["objects"]} & {obj["id"] for obj in first["objects"]}
    # One ID never carries two patterns: case variants of a Windows file name are
    # merged into one indicator, and its ID follows the exported value.
    names = ioc_export.export_iocs([
        {"type": "file_name", "value": "UpdSvc.exe", "assessment": "LIKELY", "evidence_ids": ["e1"]},
        {"type": "file_name", "value": "updsvc.EXE", "assessment": "LIKELY", "evidence_ids": ["e2"]},
    ], now=NOW)
    name_object = json.loads(names["content"])["objects"][0]
    assert names["exported_count"] == 1 and name_object["pattern"] == "[file:name = 'UpdSvc.exe']"
    assert name_object["id"] == ioc_export.stix_id("indicator", name_object["created"], "file_name", "UpdSvc.exe")
    # URL paths are case-sensitive; the scheme and host are not.
    urls = ioc_export.export_iocs([
        {"type": "url", "value": "http://a.example/X", "assessment": "LIKELY", "evidence_ids": ["e"]},
        {"type": "url", "value": "HTTP://A.EXAMPLE/x", "assessment": "LIKELY", "evidence_ids": ["e"]},
        {"type": "url", "value": "http://A.example/x", "assessment": "LIKELY", "evidence_ids": ["e"]},
    ], now=NOW)
    url_patterns = [obj["pattern"] for obj in json.loads(urls["content"])["objects"]]
    assert url_patterns == ["[url:value = 'http://a.example/X']", "[url:value = 'http://a.example/x']"]


def test_validation_and_duplicates() -> None:
    def single(**fields: object) -> dict:
        item: dict = {"assessment": "CONFIRMED", "evidence_ids": ["e1"]}
        item.update(fields)
        return ioc_export.export_iocs([item], now=NOW)

    invalid: list[tuple[dict[str, object], str]] = [
        ({"type": "ipv4", "value": "300.1.1.1"}, "not a valid IP"),
        ({"type": "ipv4", "value": "2001:db8::1"}, "IPv6"),
        ({"type": "sha256", "value": DEMO_SHA1}, "64 hexadecimal"),
        ({"type": "domain", "value": "localhost"}, "two labels"),
        ({"type": "url", "value": "javascript:alert(1)"}, "scheme"),
        ({"type": "url", "value": "http://a.example:99999/"}, "port"),
        ({"type": "file_name", "value": "C:\\Temp\\a.exe"}, "base name"),
        ({"type": "registry_key", "value": "SOFTWARE\\Run"}, "hive"),
        ({"type": "mutex", "value": "x"}, "type must be"),
        ({"type": "domain", "value": "a.example", "evidence_ids": []}, "evidence_ids"),
        ({"type": "domain", "value": "a.example", "assessment": "PROBABLE"}, "assessment"),
        ({"type": "domain", "value": "a.example", "first_seen": "2026-01-01T00:00:00"}, "time zone"),
        ({"type": "domain", "value": "a.example", "mitre_techniques": ["Persistence"]}, "technique"),
        ({"type": "domain", "value": "bad\x00.example"}, "control"),
    ]
    for fields, expected in invalid:
        result = single(**fields)
        assert result["status"] == "FAILED" and result["content"] == "", fields
        assert expected in result["skipped"][0]["reason"], (fields, result["skipped"])

    def pattern(result: dict) -> str:
        return json.loads(result["content"])["objects"][0]["pattern"]

    key = single(type="registry_key", value="hklm\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Upd")
    assert pattern(key) == (
        "[windows-registry-key:key = 'HKEY_LOCAL_MACHINE\\\\Software\\\\Microsoft\\\\Windows"
        "\\\\CurrentVersion\\\\Run\\\\Upd']"
    ), pattern(key)
    quoted = single(type="file_name", value="o'brien.exe")
    assert pattern(quoted) == "[file:name = 'o\\'brien.exe']", pattern(quoted)
    network = single(type="ipv4", value="203.0.113.0/24")
    assert pattern(network) == "[ipv4-addr:value ISSUBSET '203.0.113.0/24']"

    # Defanging notation is undone only for network indicators.
    defang_cases: list[tuple[dict[str, object], str]] = [
        ({"type": "file_name", "value": "fxpsetup[.]exe"}, "[file:name = 'fxpsetup[.]exe']"),
        ({"type": "domain", "value": "hxxpress[.]example"}, "[domain-name:value = 'hxxpress.example']"),
        ({"type": "url", "value": "fxp[:]//files[.]example/a"}, "[url:value = 'ftp://files.example/a']"),
        ({"type": "url", "value": "HXXPS://a[.]example/"}, "[url:value = 'https://a.example/']"),
    ]
    for case_fields, expected_pattern in defang_cases:
        actual = pattern(single(**case_fields))
        assert actual == expected_pattern, (case_fields, actual)
    senders = ioc_export.export_iocs([
        {"type": "email", "value": "Billing@X.example", "assessment": "CONFIRMED", "evidence_ids": ["e1"]},
        {"type": "email", "value": "billing@x.example", "assessment": "LIKELY", "evidence_ids": ["e2"]},
        {"type": "email", "value": "Billing@x.EXAMPLE", "assessment": "CONFIRMED", "evidence_ids": ["e3"]},
    ], now=NOW)
    assert senders["status"] == "SUCCESS" and senders["exported_count"] == 2, senders

    # Reserved names match whole labels only; private URL hosts warn like bare IPs.
    public = single(type="domain", value="myexample.com")
    assert public["warnings"] == [], public["warnings"]
    reserved = single(type="domain", value="cdn.example.com")
    assert any("reserved" in warning for warning in reserved["warnings"])
    private_url = single(type="url", value="http://192.168.1.10/a")
    assert any("internal" in warning and "URL host" in warning for warning in private_url["warnings"])
    v6_url = single(type="url", value="http://[fe80::1]/a")
    assert any("internal" in warning for warning in v6_url["warnings"])
    assert single(type="url", value="http://8.8.8.8/a")["warnings"] == []

    # A merged sighting window never inverts.
    window = ioc_export.export_iocs([
        {"type": "domain", "value": "w.example", "assessment": "LIKELY", "evidence_ids": ["e1"],
         "first_seen": "2026-02-10T00:00:00Z"},
        {"type": "domain", "value": "w.example", "assessment": "LIKELY", "evidence_ids": ["e2"],
         "last_seen": "2026-02-01T00:00:00Z"},
    ], "csv", now=NOW)
    row = list(csv.DictReader(io.StringIO(window["content"])))[0]
    assert row["first_seen"] == "2026-02-01T00:00:00.000Z" and row["last_seen"] == "2026-02-10T00:00:00.000Z", row
    # Neither bound is invented from the other.
    only_last = ioc_export.export_iocs([
        {"type": "domain", "value": "l.example", "assessment": "LIKELY", "evidence_ids": ["e1"],
         "last_seen": "2026-02-01T00:00:00Z"},
        {"type": "domain", "value": "l.example", "assessment": "LIKELY", "evidence_ids": ["e2"],
         "last_seen": "2026-02-05T00:00:00Z"},
    ], now=NOW)
    only_last_object = json.loads(only_last["content"])["objects"][0]
    assert only_last_object["valid_from"] == only_last_object["created"], only_last_object
    # last_seen (Feb 5) is before valid_from (the export time), so no valid_until.
    assert "valid_until" not in only_last_object, only_last_object
    only_first = ioc_export.export_iocs([
        {"type": "domain", "value": "f.example", "assessment": "LIKELY", "evidence_ids": ["e1"],
         "first_seen": "2026-02-01T00:00:00Z"},
        {"type": "domain", "value": "f.example", "assessment": "LIKELY", "evidence_ids": ["e2"],
         "first_seen": "2026-02-05T00:00:00Z"},
    ], "csv", now=NOW)
    first_row = list(csv.DictReader(io.StringIO(only_first["content"])))[0]
    assert first_row["first_seen"] == "2026-02-01T00:00:00.000Z" and first_row["last_seen"] == "", first_row
    only_last_csv = ioc_export.export_iocs([
        {"type": "domain", "value": "l.example", "assessment": "LIKELY", "evidence_ids": ["e1"],
         "last_seen": "2026-02-01T00:00:00Z"},
        {"type": "domain", "value": "l.example", "assessment": "LIKELY", "evidence_ids": ["e2"],
         "last_seen": "2026-02-05T00:00:00Z"},
    ], "csv", now=NOW)
    last_row = list(csv.DictReader(io.StringIO(only_last_csv["content"])))[0]
    assert last_row["first_seen"] == "" and last_row["last_seen"] == "2026-02-05T00:00:00.000Z", last_row

    merged = ioc_export.export_iocs([
        {"type": "domain", "value": "a.example", "assessment": "LIKELY", "evidence_ids": ["e1"],
         "first_seen": "2026-01-02T00:00:00Z"},
        {"type": "domain", "value": "A[.]example", "assessment": "LIKELY", "evidence_ids": ["e2", "e1"],
         "first_seen": "2026-01-01T00:00:00Z"},
    ], now=NOW)
    assert merged["status"] == "SUCCESS" and merged["exported_count"] == 1
    merged_object = json.loads(merged["content"])["objects"][0]
    assert merged_object["x_myirteam_evidence_ids"] == ["e1", "e2"]
    assert merged_object["valid_from"] == "2026-01-01T00:00:00.000Z"

    conflict = ioc_export.export_iocs([
        {"type": "domain", "value": "a.example", "assessment": "LIKELY", "evidence_ids": ["e1"]},
        {"type": "domain", "value": "b.example", "assessment": "LIKELY", "evidence_ids": ["e1"]},
        {"type": "domain", "value": "a.example", "assessment": "CONFIRMED", "evidence_ids": ["e2"]},
        {"type": "domain", "value": "a.example", "assessment": "CONFIRMED", "evidence_ids": ["e3"]},
    ], now=NOW)
    assert conflict["status"] == "DEGRADED" and conflict["exported_count"] == 1
    assert [entry["index"] for entry in conflict["skipped"]] == [0, 2, 3]
    assert all("conflicting" in entry["reason"] for entry in conflict["skipped"])

    for kwargs, message in (
        ({"iocs": []}, "non-empty"),
        ({"iocs": [{}] * (ioc_export.MAX_INDICATORS + 1)}, "at most"),
        ({"iocs": [{}], "export_format": "misp"}, "format"),
        ({"iocs": [{}], "tlp": "white"}, "tlp"),
    ):
        try:
            ioc_export.export_iocs(**kwargs)
        except ValueError as exc:
            assert message in str(exc), (kwargs, exc)
        else:
            raise AssertionError(f"expected ValueError for {kwargs}")
    assert ioc_export.export_iocs(sample_iocs()[:1], tlp="TLP:GREEN", now=NOW)["tlp"] == "TLP:GREEN"


def test_csv_export() -> None:
    items = sample_iocs()[:2] + [
        {"type": "file_name", "value": "-update.exe", "assessment": "CONFIRMED", "evidence_ids": ["e9"],
         "description": "=HYPERLINK(\"http://x.example\")"},
    ]
    result = ioc_export.export_iocs(items, "csv", tlp="green", now=NOW)
    assert result["status"] == "SUCCESS" and result["media_type"] == "text/csv"
    rows = list(csv.DictReader(io.StringIO(result["content"])))
    assert tuple(rows[0]) == ioc_export.CSV_COLUMNS
    assert rows[0]["value"] == DEMO_SHA1 and rows[0]["tlp"] == "TLP:GREEN"
    assert rows[0]["evidence_ids"] == "ev-wkstn-amcache;ev-srv-amcache" and rows[0]["mitre_techniques"] == "T1543.003"
    assert rows[1]["value"] == "http://cdn-update.invalid/Payload/updsvc.exe"
    assert rows[2]["value"] == "'-update.exe" and rows[2]["description"].startswith("'=")
    assert any("spreadsheet formula" in warning for warning in result["warnings"])
    raw = ioc_export.export_iocs(items, "csv", spreadsheet_safe=False, now=NOW)
    assert list(csv.DictReader(io.StringIO(raw["content"])))[2]["value"] == "-update.exe"


def test_core_tool_wrapper() -> None:
    sys.path.insert(0, str(ROOT / "core-mcp" / "tests"))
    from test_core_helpers import load_module

    core = load_module()
    response = core.export_iocs(sample_iocs(), "csv")
    assert response["status"] == "DEGRADED" and response["core_version"] == core.CORE_VERSION
    assert "defanged" in response["note"] and "TLP:AMBER+STRICT" in response["note"]
    failed = core.export_iocs([sample_iocs()[4]])
    assert failed["status"] == "FAILED" and failed["error"]["code"] == "IOC_EXPORT_NOTHING_EXPORTED"
    invalid = core.export_iocs([], "stix2.1")
    assert invalid["status"] == "FAILED" and invalid["error"]["code"] == "IOC_EXPORT_INVALID_ARGUMENT"


def main() -> None:
    test_policy_and_normalization()
    test_ids_and_report()
    test_validation_and_duplicates()
    test_csv_export()
    test_core_tool_wrapper()
    print("IoC export tests passed (5 cases).")


if __name__ == "__main__":
    main()
