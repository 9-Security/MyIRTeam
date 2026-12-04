"""Real end-to-end test: drive the actual 9SEC_EvidW.exe through the ir-collect
server tools over an optional synthetic sample-case fixture.

No live host, no elevation, no real evidence. Asserts the documented Guided Hunt
rule IDs so this integration and IR_Collect's own drift-guard test stay aligned.

Override paths via env IRCOLLECT_EXE / IRCOLLECT_SAMPLE_CASE if your layout differs.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import types
import zipfile

ROOT = Path(__file__).resolve().parent.parent
PROJECT_ROOT = ROOT.parent
MODULE_PATH = ROOT / "server.py"

DEFAULT_EXE = PROJECT_ROOT / "External Tools" / "IR_Collect" / "9SEC_EvidW.exe"
DEFAULT_SAMPLE = ROOT / "tests" / "fixtures" / "sample-case"

EXPECTED = {
    "WKSTN-07": {"GH-EXEC-SUSPATH-001", "GH-AUTORUN-001", "GH-SMB-001", "GH-LOGCLEAR-001"},
    "FILE-SRV01": {"GH-EXEC-SUSPATH-001", "GH-LOGCLEAR-001"},
}


class FakeFastMCP:
    def __init__(self, _name: str, **kwargs) -> None:
        self.instructions = kwargs.get("instructions")

    def tool(self, **_kwargs):
        def decorator(function):
            return function
        return decorator

    def run(self) -> None:
        pass


def _load_module():
    mcp_pkg = types.ModuleType("mcp")
    mcp_server = types.ModuleType("mcp.server")
    mcp_fastmcp = types.ModuleType("mcp.server.fastmcp")
    os.environ.setdefault("MYIRTEAM_LEDGER", "off")
    mcp_fastmcp.FastMCP = FakeFastMCP
    mcp_fastmcp.Context = type("Context", (), {})
    sys.modules.setdefault("mcp", mcp_pkg)
    sys.modules.setdefault("mcp.server", mcp_server)
    sys.modules.setdefault("mcp.server.fastmcp", mcp_fastmcp)
    spec = importlib.util.spec_from_file_location("ir_collect_server_e2e", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclass resolves __module__ via sys.modules
    spec.loader.exec_module(module)
    return module


def _rule_ids(result: dict) -> set[str]:
    if "error" in result:
        raise AssertionError(f"analysis returned error: {result['error']} | {result.get('stderr', '')}")
    return {m.get("id") for m in result["guided_hunt"]["rule_matches"]}


def _pin(m, exe: Path) -> str | None:
    """Mirror load_config: the operator's pin, else the built-in one for the default path only."""
    pin = os.environ.get("IRCOLLECT_EXPECTED_SHA256", "").strip().lower()
    if pin:
        return pin
    return m.BUNDLED_IRCOLLECT_SHA256 if exe.resolve() == m.DEFAULT_IRCOLLECT_EXE.resolve() else None


def _check_foreign_layout(m, case_root: Path) -> None:
    """A KAPE-style raw collection gets no engine facts and an unrecognized layout,
    which is the signal deep-analysis uses to route it to artifact-forensic."""
    kape = case_root / "KAPE-STYLE"
    for relative in (
        "C/Windows/System32/winevt/Logs/Security.evtx",
        "C/Windows/System32/config/SYSTEM",
        "C/Windows/prefetch/CMD.EXE-12345678.pf",
    ):
        target = kape / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"synthetic placeholder, not real evidence")
    result = m.analyze_artifact_folder_impl(m.CONFIG, str(kape))
    # The bytes are placeholders: an engine error is acceptable, a missing layout is not.
    assert result["input_layout"]["kind"] == "unrecognized", result
    outcome = f"engine error ({result['error']})" if "error" in result else f"engine facts={result['fact_count']}"
    assert "error" in result or result["fact_count"] == 0, result.get("fact_count")
    print(f"[layout] KAPE-style folder: input_layout=unrecognized, {outcome} -> raw-artifact route")


def _run_minimal_smoke(m, exe: Path) -> int:
    """Exercise the real engine when the richer upstream drift fixture is absent."""
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_root = Path(temp_dir).resolve()
        case_root = temp_root / "synthetic-case"
        host = case_root / "ANON-ENDPOINT"
        host.mkdir(parents=True)
        (host / "system_info.txt").write_text(
            "Hostname: ANON-ENDPOINT\nOS: Synthetic Windows fixture\n",
            encoding="utf-8",
        )
        reports = temp_root / "reports"
        reports.mkdir()
        m.CONFIG = m.Config(
            exe_path=exe.resolve(),
            expected_sha256=_pin(m, exe),
            evidence_roots=(case_root, reports),
            work_dir=temp_root / "work",
        )
        info = m.ircollect_info_impl(m.CONFIG)
        assert info["exe"]["exists"], info
        analyzed = m.analyze_artifact_folder_impl(m.CONFIG, str(host))
        assert "error" not in analyzed, analyzed
        assert analyzed["provenance"]["export_schema"] == "summary_v3", analyzed
        assert analyzed["provenance"]["analyzed_copy"] is True
        assert analyzed["input_layout"]["kind"] == "ir_collect", analyzed["input_layout"]

        triage_zip = reports / "ANON-ENDPOINT.zip"
        with zipfile.ZipFile(triage_zip, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(host / "system_info.txt", "ANON-ENDPOINT/system_info.txt")
        zip_result = m.analyze_triage_zip_impl(m.CONFIG, str(triage_zip))
        assert "error" not in zip_result, zip_result
        provenance = zip_result["provenance"]
        assert provenance["source_zip_sha256_before"] == provenance["source_zip_sha256_after"]
        assert zip_result["archive_extraction"]["extracted_file_count"] == 1
        assert zip_result["input_layout"]["kind"] == "ir_collect", zip_result["input_layout"]
        _check_foreign_layout(m, case_root)
    print(
        "ir-collect minimal end-to-end smoke passed (real 9SEC_EvidW.exe over an "
        "anonymous synthetic folder and ZIP); richer correlation/graph drift assertions "
        "remain conditional on tests/fixtures/sample-case."
    )
    return 0


def main() -> int:
    m = _load_module()

    exe = Path(os.environ.get("IRCOLLECT_EXE", DEFAULT_EXE))
    sample = Path(os.environ.get("IRCOLLECT_SAMPLE_CASE", DEFAULT_SAMPLE)).resolve()
    if not exe.is_file():
        print(f"SKIP: 9SEC_EvidW.exe not found at {exe} (set IRCOLLECT_EXE).")
        return 0
    integrity = m.ircollect_integrity_status(m.Config(exe_path=exe.resolve(), expected_sha256=_pin(m, exe)))
    if integrity["status"] != "SUCCESS":
        print(f"FAIL: {integrity['code']}: {integrity['error']}")
        return 1
    if not sample.is_dir():
        return _run_minimal_smoke(m, exe)

    with tempfile.TemporaryDirectory() as work:
        m.CONFIG = m.Config(
            exe_path=exe.resolve(), expected_sha256=_pin(m, exe), evidence_roots=(sample,), work_dir=Path(work)
        )

        # 1) get_ircollect_info
        info = m.ircollect_info_impl(m.CONFIG)
        assert info["exe"]["exists"], info
        print(f"[info] exe          : {info['exe']['path']}")
        print(f"[info] file_version : {info['exe'].get('file_version')}")
        print(f"[info] sha256       : {info['exe'].get('sha256')}")
        print(f"[info] schemas      : {info['supported_schemas']}")

        # 2) path allowlist must reject a path outside the evidence roots
        outside = m.analyze_artifact_folder_impl(m.CONFIG, str(exe.parent))
        assert "error" in outside and "evidence roots" in outside["error"], outside
        print("[guard] outside-root path rejected: OK")

        # 3) analyze each host and assert the documented Guided Hunt rule IDs
        failures = []
        for host, expected in EXPECTED.items():
            res = m.analyze_artifact_folder_impl(m.CONFIG, str(sample / host))
            assert res["input_layout"]["kind"] == "ir_collect", (host, res["input_layout"])
            got = _rule_ids(res)
            prov = res.get("provenance", {})
            print(
                f"\n[analyze] {host}: host={res.get('host')} facts={res.get('fact_count')} "
                f"tool={prov.get('tool_name')} v{prov.get('tool_version')} copy={prov.get('analyzed_copy')}"
            )
            for rm in res["guided_hunt"]["rule_matches"]:
                print(f"    {rm['id']:<22} [{rm['severity']}] {rm['attack_technique_id']} - {rm['title']}")
            missing = expected - got
            if missing:
                failures.append(f"{host}: missing rules {sorted(missing)} (got {sorted(got)})")

        if failures:
            print("\nFAIL:\n  " + "\n  ".join(failures))
            return 1

        # 4) correlate_hosts: the shared malicious-binary SHA-1 must tie both hosts
        shared_hash = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
        corr = m.correlate_hosts_impl(m.CONFIG, [str(sample / "WKSTN-07"), str(sample / "FILE-SRV01")])
        assert "error" not in corr, corr
        hashes = {s.get("value"): s for s in corr["shared_entities"] if s.get("entity_type") == "Hash"}
        print(f"\n[correlate] host_count={corr['host_count']} shared_entities={corr['shared_entity_count']}")
        for s in corr["shared_entities"]:
            print(f"    {s.get('entity_type')}={s.get('value')} hosts={s.get('hosts')} facts={s.get('fact_count')}")
        assert shared_hash in hashes, f"shared Hash {shared_hash} not found"
        assert hashes[shared_hash].get("host_count") == 2

        # 5) expand_investigation_graph: seed on that hash reaches both hosts
        graph = m.expand_investigation_graph_impl(m.CONFIG, "Hash", shared_hash, 2,
                                                  [str(sample / "WKSTN-07"), str(sample / "FILE-SRV01")])
        assert "error" not in graph, graph
        print(f"\n[graph] seed={graph['seed_type']}:{graph['seed_value'][:12]}... "
              f"nodes={graph['node_count']} edges={graph['edge_count']} hosts={graph['host_count']}")
        assert graph["node_count"] and graph["node_count"] > 1
        assert any(n.get("type") == "FileName" and n.get("value") == "invoice_update.exe" for n in graph["nodes"])

        # 6) ingest_analysis_report: produce a real report, then read it back (exe-free path)
        reports = Path(work) / "reports"
        reports.mkdir()
        m.CONFIG = m.Config(
            exe_path=exe.resolve(),
            expected_sha256=_pin(m, exe),
            evidence_roots=(sample, reports.resolve()),
            work_dir=Path(work),
        )
        wk_copy = reports / "wk_input"          # analyze a COPY so the fixture is never mutated
        import shutil as _sh
        _sh.copytree(sample / "WKSTN-07", wk_copy)
        rc, _o, _e = m.run_ircollect(m.CONFIG, ["-analyze", str(wk_copy), str(reports / "summary.json")])
        ing = m.ingest_analysis_report_impl(m.CONFIG, str(reports / "summary.json"))
        assert "error" not in ing, ing
        ing_rules = {r["id"] for r in ing["guided_hunt"]["rule_matches"]}
        print(f"\n[ingest] export_schema={ing['provenance']['export_schema']} "
              f"ingested={ing['provenance']['ingested']} rules={sorted(ing_rules)}")
        assert ing["provenance"]["export_schema"] == "summary_v3"
        assert EXPECTED["WKSTN-07"].issubset(ing_rules)

        # 7) analyze_triage_zip: zip up a host folder (as the USB kit would) and analyze the ZIP e2e
        triage_zip = reports / "WKSTN-07-triage.zip"
        base = sample / "WKSTN-07"
        with zipfile.ZipFile(triage_zip, "w", zipfile.ZIP_DEFLATED) as z:
            for f in base.rglob("*"):
                if f.is_file():
                    z.write(f, f.relative_to(base.parent))   # keep the WKSTN-07/ prefix
        zres = m.analyze_triage_zip_impl(m.CONFIG, str(triage_zip))
        assert "error" not in zres, zres
        zrules = {r["id"] for r in zres["guided_hunt"]["rule_matches"]}
        print(f"\n[triage-zip] host={zres.get('host')} source_zip={Path(zres['provenance']['source_zip']).name} "
              f"rules={sorted(zrules)}")
        assert EXPECTED["WKSTN-07"].issubset(zrules)

    print("\nir-collect end-to-end test passed (real 9SEC_EvidW.exe over sample-case): "
          "info + analyze + correlate + graph + ingest + triage-zip.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
