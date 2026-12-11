"""Synthetic-only Phase C tests; no engine or dataset access."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from validation.cam_lds_to_uac import repackage, safe_part
from validation.run_uac_level import host_metrics, main as run_main
from validation.score_uac_level import build_uac_summary


class UacTests(unittest.TestCase):
    def test_runner_with_fake_server(self) -> None:
        calls = []

        def analyze(config: object, path: str) -> dict:
            calls.append((config, path))
            if Path(path).name == "broken":
                raise OSError("attacker text")
            return {"input_layout": {"kind": "uac"}, "fact_count": 0, "uac": {"parse_coverage": {}}, "guided_hunt": {"rule_matches": []}}

        config = object()
        module = SimpleNamespace(CONFIG=config, analyze_artifact_folder_impl=analyze,
                                 ircollect_info_impl=lambda cfg: {"exe": {"path": "D:/tools/engine.exe", "sha256": "abc", "file_version": "1.0"}})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / "key.json"
            key.write_text(json.dumps({"hosts": {"s/ok": {}, "s/broken": {}}}))
            results = root / "results"
            with patch("validation.run_uac_level.load_server_module", return_value=module), patch("validation.run_uac_level.git_revision", return_value={"commit": "test", "dirty": False}), patch("validation.run_uac_level.manifest_sha256", return_value="manifest"), patch("validation.run_uac_level.load_agent_core_version", return_value="core"), patch("validation.run_uac_level.dataset_meta", return_value={"archives": []}), patch.object(sys, "argv", ["run_uac_level", "--uac-root", str(root), "--key", str(key), "--results-dir", str(results)]):
                run_main()
            rows = json.loads((results / "per_host.json").read_text())
            manifest = json.loads((results / "run_manifest.json").read_text())
            self.assertEqual(len(calls), 2)
            self.assertTrue(all(cfg is config for cfg, _ in calls))
            self.assertEqual({Path(path).name for _, path in calls}, {"ok", "broken"})
            self.assertEqual(rows[0]["error"], "analysis_failed")
            self.assertIsNone(rows[1]["error"])
            self.assertNotIn("attacker text", json.dumps(rows))
            self.assertEqual(manifest["engine"], {"path_name": "engine.exe", "sha256": "abc", "version": "1.0"})

    def test_scoring(self) -> None:
        def step(name: str, rule: str, covered: bool = True) -> dict:
            return {"id": name, "rules": [rule], "covered": covered, "gap": "not_collected"}
        key = {"hosts": {
            "s/target": {"role": "target", "steps": [step("found", "GH-UNIX-A"), step("missed", "GH-UNIX-B"), step("gap", "GH-UNIX-C", False)]},
            "s/error": {"role": "target", "steps": [step("error", "GH-UNIX-A")]},
            "s/missing": {"role": "target", "steps": [step("missing", "GH-UNIX-A")]},
            "s/bystander": {"role": "bystander", "steps": []},
        }}
        def match(rule: str) -> dict:
            return {"id": rule, "severity": "high"}
        rows = [
            {"host": "s/target", "error": None, "rule_matches": [match(r) for r in ["GH-UNIX-A", "GH-UNIX-C", "GH-UNIX-X", "GH-WIN-A"]]},
            {"host": "s/error", "error": "failed", "rule_matches": []},
            {"host": "s/bystander", "error": None, "rule_matches": [match("GH-UNIX-A")]},
        ]
        summary = build_uac_summary(key, rows)
        covered = summary["covered_steps"]
        self.assertEqual((covered["found"], covered["total"]), (1, 2))
        self.assertEqual({s["id"]: s["outcome"] for s in covered["steps"]}, {"found": "found", "missed": "missed", "error": "host_error", "missing": "host_error"})
        self.assertEqual(summary["uncovered_steps"], {"not_collected": ["gap"]})
        self.assertEqual(summary["review_leads_by_severity"], {"high": 2})
        self.assertEqual({(r["host"], r["id"]) for r in summary["leads_to_review"]}, {("s/target", "GH-UNIX-X"), ("s/bystander", "GH-UNIX-A")})
        self.assertEqual(summary["non_unix_rule_matches"], 1)
        self.assertEqual((summary["hosts_analyzed"], summary["hosts_with_errors"]), (2, 2))
        self.assertLess(covered["wilson95"][0], 0.5)
        self.assertGreater(covered["wilson95"][1], 0.5)
        empty = build_uac_summary(key, [])["covered_steps"]
        self.assertEqual(empty["total"], 0)
        self.assertIsNone(empty["wilson95"])

    def test_projection(self) -> None:
        result = {"fact_count": 2, "input_layout": {"kind": "uac"}, "uac": {"parse_coverage": {"logs": 2}}, "guided_hunt": {"rule_matches": [{"id": "GH-UNIX-A", "severity": "high", "title": "title", "evidence": "SECRET"}]}, "error": "SECRET"}
        row = host_metrics("s/h", result)
        self.assertNotIn("SECRET", json.dumps(row))
        self.assertEqual(row["parse_coverage"], {"logs": 2})
        self.assertEqual(set(row["rule_matches"][0]), {"id", "severity", "title"})

    def test_repackage(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("scenario/host/configs/etc/passwd", "account")
            archive.writestr("scenario/host/logs/log/auth.log", "event")
            archive.writestr("scenario/attacker/logs/attackmate.json", "{}")
            archive.writestr("scenario/wazuh/configs/etc/ignored", "ignored")
            for name in ["scenario/host/configs/etc/../../escape", "/scenario/host/configs/etc/absolute", "C:/scenario/host/configs/etc/drive", "scenario/host/configs/etc/C:drive", "scenario/../configs/etc/escape", "scenario/host/configs/etc/..\\escape"]:
                archive.writestr(name, "bad")
            link = zipfile.ZipInfo("scenario/host/configs/etc/link")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, "outside")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zip_path = root / "scenario.zip"
            zip_path.write_bytes(buffer.getvalue())
            registry = root / "registry.json"
            registry.write_text(json.dumps({"datasets": [{"id": "cam-lds", "archives": [{"name": zip_path.name, "sha256": hashlib.sha256(buffer.getvalue()).hexdigest()}]}]}))
            out = root / "out"
            self.assertEqual(repackage(zip_path, out, registry=registry), {"host": 2, "attacker": 1})
            files = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}
            self.assertEqual(files, {"scenario/attackmate.json", "scenario/host/uac.log", "scenario/host/[root]/etc/passwd", "scenario/host/[root]/var/log/auth.log"})
            self.assertEqual((out / "scenario/host/uac.log").read_text(), "2026-12-11 00:00:00 +0000 INF Unix-like Artifacts Collector 3.1.0\nUAC version: 3.1.0\nOperating system: linux\nHostname: host\nNote: repackaged from CAM-LDS scenario (CC BY 4.0, zenodo 18861762)\n")
            with self.assertRaisesRegex(ValueError, "non-empty"):
                repackage(zip_path, out, registry=registry)
            repackage(zip_path, out, registry=registry, force=True)
            for cap in ("MAX_MEMBER", "MAX_TOTAL", "MAX_MEMBERS"):
                with patch("validation.cam_lds_to_uac." + cap, 1), self.assertRaisesRegex(ValueError, "cap"):
                    repackage(zip_path, root / cap, registry=registry)
            unknown = root / "unknown.zip"
            unknown.write_bytes(buffer.getvalue())
            with self.assertRaisesRegex(ValueError, "unknown"):
                repackage(unknown, root / "unknown", registry=registry)
            zip_path.write_bytes(buffer.getvalue() + b"changed")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                repackage(zip_path, root / "mismatch", registry=registry)
            self.assertFalse((root / "mismatch").exists())

    def _registry_zip(self, root: Path, members: dict[str, str]) -> tuple[Path, Path]:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        zip_path = root / "scenario.zip"
        zip_path.write_bytes(buffer.getvalue())
        registry = root / "registry.json"
        registry.write_text(json.dumps({"datasets": [{"id": "cam-lds", "archives": [{"name": zip_path.name, "sha256": hashlib.sha256(buffer.getvalue()).hexdigest()}]}]}))
        return zip_path, registry

    def test_repackage_rejects_colliding_names(self) -> None:
        for pair in (("a?b", "a%3Fb"), ("foo.", "foo"), ("Passwd", "passwd")):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                zip_path, registry = self._registry_zip(root, {f"scenario/host/configs/etc/{n}": n for n in pair})
                with self.assertRaisesRegex(ValueError, "same destination"):
                    repackage(zip_path, root / "out", registry=registry)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            same = {"scenario/host/configs/etc/Mail": "x", "scenario/host/configs/etc/mail": "x"}
            zip_path, registry = self._registry_zip(root, same)
            self.assertEqual(repackage(zip_path, root / "out", registry=registry), {"host": 1})

    def test_repackage_does_not_write_through_hard_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zip_path, registry = self._registry_zip(root, {"scenario/host/configs/etc/passwd": "new"})
            out = root / "out"
            repackage(zip_path, out, registry=registry)
            outside = root / "outside.txt"
            outside.write_text("keep")
            for rel in ("scenario/host/[root]/etc/passwd", "scenario/host/uac.log"):
                target = out / rel
                target.unlink()
                os.link(outside, target)
            repackage(zip_path, out, registry=registry, force=True)
            self.assertEqual(outside.read_text(), "keep")
            self.assertEqual((out / "scenario/host/[root]/etc/passwd").read_text(), "new")

    def test_reserved_names_are_escaped(self) -> None:
        for name in ("CON", "nul.txt", "COM\u00b9", "LPT\u00b2.txt", "CONIN$"):
            self.assertTrue(safe_part(name).startswith("%"), name)
        self.assertEqual(safe_part("console"), "console")


if __name__ == "__main__":
    unittest.main()
