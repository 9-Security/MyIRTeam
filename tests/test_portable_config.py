"""Tests for project-root path handling and portable MCP config generation."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> None:
    launcher = load_module("portable_mcp_test", ROOT / "portable_mcp.py")
    setup = load_module("portable_setup_test", ROOT / "portable_setup.py")
    manifest = json.loads((ROOT / "agent-manifest.json").read_text(encoding="utf-8"))
    assert setup.CLIENT_OUTPUTS == manifest["portable"]["generated_configs"]
    default_args = setup.parse_args([])
    assert default_args.client == "all"
    assert default_args.python_command is None

    assert launcher.PROJECT_ROOT == ROOT
    for server_id, relative in launcher.SERVER_ENTRYPOINTS.items():
        assert launcher.resolve_server_entrypoint(server_id) == (ROOT / relative).resolve()
    try:
        launcher.resolve_server_entrypoint("../../arbitrary.py")
    except ValueError:
        pass
    else:
        raise AssertionError("portable launcher accepted an arbitrary entrypoint")

    assert setup.resolve_portable_path(ROOT, "evidence") == (ROOT / "evidence").resolve()
    absolute = ROOT / "absolute-case"
    assert setup.resolve_portable_path(ROOT / "ignored", absolute) == absolute.resolve()

    config = setup.build_mcp_config(ROOT, ["evidence"], ["yara-rules"])
    servers = config["mcpServers"]
    assert set(servers) == set(setup.SERVER_IDS)
    for server_id, server in servers.items():
        assert server["command"] == sys.executable
        assert server["args"] == [str((ROOT / "portable_mcp.py").resolve()), server_id]
        assert server["env"]["MYIRTEAM_ROOT"] == str(ROOT)

    ir_env = servers["ir-collect"]["env"]
    artifact_env = servers["artifact-forensic"]["env"]
    assert ir_env["IRCOLLECT_EVIDENCE_ROOTS"] == str((ROOT / "evidence").resolve())
    assert artifact_env["ARTIFACT_EVIDENCE_ROOTS"] == str((ROOT / "evidence").resolve())
    assert artifact_env["YARA_RULE_ROOTS"] == str((ROOT / "yara-rules").resolve())
    external = json.loads(
        (ROOT / "External Tools" / "external_tools_manifest.json").read_text(encoding="utf-8")
    )
    expected_pins = {
        tool["mcp_env_pin"]["env"]: (tool["mcp_env_pin"]["server"], tool["sha256"].lower())
        for tool in external["tools"]
        if "mcp_env_pin" in tool
    }
    assert len(expected_pins) == 9, sorted(expected_pins)
    for env_name, (server_id, digest) in expected_pins.items():
        assert servers[server_id]["env"][env_name] == digest, env_name

    # Committed reference configs are generated from the same manifest.
    assert setup.check_reference_configs(ROOT) == []
    reference = setup.build_reference_config(ROOT)
    assert reference["mcpServers"]["ir-collect"]["args"] == ["portable_mcp.py", "ir-collect"]
    with tempfile.TemporaryDirectory() as temp_dir:
        fake_root = Path(temp_dir)
        (fake_root / "External Tools").mkdir()
        tampered = json.loads(json.dumps(external))
        for tool in tampered["tools"]:
            if tool["id"] == "capa":
                tool["sha256"] = "0" * 64
        (fake_root / "External Tools" / "external_tools_manifest.json").write_text(
            json.dumps(tampered), encoding="utf-8"
        )
        (fake_root / "mcp-config.example.json").write_text(
            (ROOT / "mcp-config.example.json").read_text(encoding="utf-8"), encoding="utf-8"
        )
        drift = setup.check_reference_configs(fake_root)
        assert len(drift) == 1 and "out of date" in drift[0], drift
        for tool in tampered["tools"]:
            if tool["id"] == "capa":
                tool["sha256"] = "not-a-hash"
        (fake_root / "External Tools" / "external_tools_manifest.json").write_text(
            json.dumps(tampered), encoding="utf-8"
        )
        try:
            setup.load_tool_pins(fake_root)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid SHA-256 pins must be rejected")

    # A missing manifest is a clear error (exit 2), not a traceback.
    original_root = setup.PROJECT_ROOT
    with tempfile.TemporaryDirectory() as temp_dir:
        empty_root = Path(temp_dir)
        shutil.copy2(ROOT / "portable_mcp.py", empty_root / "portable_mcp.py")
        setup.PROJECT_ROOT = empty_root
        try:
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                assert setup.main(["--stdout"]) == 2
            assert "external_tools_manifest.json" in stderr.getvalue()
        finally:
            setup.PROJECT_ROOT = original_root

    for bad in (["--write-reference", "--stdout"], ["--check-reference", "--client", "claude"]):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                setup.parse_args(bad)
        except SystemExit as exc:
            assert exc.code == 2, bad
        else:
            raise AssertionError(f"reference flags must reject {bad}")

    rendered = json.dumps(config)
    for variable in ("IRCOLLECT_EXE", "HAYABUSA_EXE", "CAPA_EXE", "YARA_EXE", "YARAX_EXE"):
        assert variable not in rendered

    with tempfile.TemporaryDirectory() as temp_dir:
        output = Path(temp_dir) / "generated.json"
        setup.write_json_atomic(output, config)
        assert json.loads(output.read_text(encoding="utf-8")) == config
        assert not list(output.parent.glob("*.tmp"))

        codex_output = Path(temp_dir) / "generated.toml"
        codex_toml = setup.render_client_config("codex", config)
        setup.write_text_atomic(codex_output, codex_toml)
        assert '[mcp_servers."myirteam-core"]' in codex_toml
        assert f"command = {json.dumps(sys.executable)}" in codex_toml
        assert "IRCOLLECT_EXPECTED_SHA256" in codex_toml
        assert not list(codex_output.parent.glob("*.tmp"))

    for client in setup.CLIENT_OUTPUTS:
        rendered_client = setup.render_client_config(client, config)
        if client == "codex":
            assert rendered_client.startswith("# Generated by MyIRTeam")
        else:
            assert json.loads(rendered_client) == config

    print("Portable config tests passed.")


if __name__ == "__main__":
    main()
