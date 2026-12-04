"""Validate export_iocs STIX output with the OASIS stix2 library.

stix2 checks required properties, timestamp formats, identifier formats,
vocabulary use, and STIX pattern syntax. Without stix2 installed this script
prints SKIP and exits 0, like the other dependency-backed tests.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from myirteam_common import ioc_export  # noqa: E402


def main() -> None:
    try:
        import stix2
        from stix2patterns.validator import run_validator
    except ImportError:
        print("SKIP: stix2 is not installed; STIX 2.1 validation not run.")
        return
    from test_ioc_export import sample_iocs

    items = sample_iocs() + [
        {"type": "ipv6", "value": "2001:db8::1", "assessment": "LIKELY", "evidence_ids": ["e"]},
        {"type": "ipv4", "value": "198.51.100.0/24", "assessment": "LIKELY", "evidence_ids": ["e"]},
        {"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e", "assessment": "LIKELY", "evidence_ids": ["e"]},
        {"type": "sha256", "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "assessment": "LIKELY", "evidence_ids": ["e"], "last_seen": "2026-03-20T00:00:00Z",
         "first_seen": "2026-03-01T00:00:00+08:00"},
        {"type": "file_name", "value": "a'b_c.exe", "assessment": "LIKELY", "evidence_ids": ["e"]},
        {"type": "registry_key", "value": "HKCU\\Software\\Demo's Key", "assessment": "LIKELY", "evidence_ids": ["e"]},
    ]
    result = ioc_export.export_iocs(
        items, "stix2.1", case_id="DEMO-2026-001", include_unconfirmed=True,
        now=datetime(2026, 3, 14, tzinfo=timezone.utc),
    )
    assert result["exported_count"] == 11, result
    bundle = stix2.parse(result["content"], allow_custom=True, version="2.1")
    assert len(bundle.objects) == 12
    for stix_object in bundle.objects:
        if stix_object.type == "indicator":
            errors = run_validator(stix_object.pattern, stix_version="2.1")
            assert not errors, (stix_object.pattern, errors)
            assert stix_object.object_marking_refs == [ioc_export.TLP_MARKINGS["amber+strict"]]
    print("IoC export STIX 2.1 validation passed (12 objects).")


if __name__ == "__main__":
    main()
