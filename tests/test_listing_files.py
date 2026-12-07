"""Checks for the directory listing files: server.json, glama.json, Dockerfile.

1. server.json (official MCP Registry) carries the release version, a description the
   registry accepts (at most 100 characters), and the repository's namespace.
2. glama.json names the maintainer account.
3. Every path the Dockerfile copies exists, is let through by .dockerignore, and none
   of them is an evidence, case, report or tool directory.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = ("evidence", "cases", "collections", "reports", "External Tools", "Sysinternals Suite")


def check_server_json() -> None:
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    manifest = json.loads((ROOT / "agent-manifest.json").read_text(encoding="utf-8"))
    assert server["version"] == version == manifest["project"]["core_version"], (
        "server.json version must match the release version"
    )
    assert 0 < len(server["description"]) <= 100, len(server["description"])
    assert server["name"] == "io.github.9-Security/myirteam"
    assert server["repository"]["url"] == "https://github.com/9-Security/MyIRTeam"


def check_glama_json() -> None:
    glama = json.loads((ROOT / "glama.json").read_text(encoding="utf-8"))
    assert glama["maintainers"] == ["9-Security"]


def dockerfile_sources() -> list[str]:
    sources: list[str] = []
    for line in (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines():
        match = re.match(r"COPY\s+(.+?)\s+\S+$", line.strip())
        if match:
            sources.extend(match.group(1).split())
    return sources


def check_dockerfile() -> None:
    sources = dockerfile_sources()
    assert sources, "no COPY lines found"
    allowed = [
        line[1:].rstrip("/")
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.startswith("!")
    ]
    for source in sources:
        path = source.rstrip("/")
        assert (ROOT / path).exists(), f"Dockerfile copies a missing path: {source}"
        assert not any(path == item or path.startswith(item + "/") for item in FORBIDDEN), source
        assert any(path == item or path.startswith(item + "/") for item in allowed), (
            f".dockerignore excludes {source}"
        )


def main() -> None:
    check_server_json()
    check_glama_json()
    check_dockerfile()
    print("listing file checks passed.")


if __name__ == "__main__":
    main()
