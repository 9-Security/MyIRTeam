"""Checks for the community and release files.

1. The project version agrees in pyproject.toml, agent-manifest.json, and
   core-mcp/server.py, and CHANGELOG.md has a heading for it. Changes not yet
   in a version go under one `## Unreleased` heading above every version.
2. Every issue form warns against real evidence and requires the evidence
   safety acknowledgement; blank issues are disabled.
3. Relative links in the community documents and the READMEs resolve.

Runs without third-party packages, so YAML is checked as text.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
ISSUE_TEMPLATE_DIR = ROOT / ".github" / "ISSUE_TEMPLATE"
LINKED_DOCUMENTS = (
    "README.md",
    "README.zh-TW.md",
    "README.ja.md",
    "AI_AGENT_GUIDE.md",
    "AI_AGENT_GUIDE.zh-TW.md",
    "AGENTS.md",
    "AGENTS.zh-TW.md",
    "DEPLOYMENT_CHECKLIST.md",
    "DEPLOYMENT_CHECKLIST.zh-TW.md",
    "PORTABLE.md",
    "PORTABLE.zh-TW.md",
    "VALIDATION.md",
    "VALIDATION.zh-TW.md",
    "examples/evtx-demo/README.md",
    "examples/evtx-demo/README.zh-TW.md",
    "usb-collect/MANUAL.md",
    "usb-collect/MANUAL.zh-TW.md",
    "usb-collect/README.md",
    "usb-collect/README.zh-TW.md",
    "usb-collect/FIELD_SOP.md",
    "usb-collect/FIELD_SOP.zh-TW.md",
    "ir-collect-mcp/DESIGN.md",
    "ir-collect-mcp/DESIGN.zh-TW.md",
    "mcp-server/README.md",
    "mcp-server/README.zh-TW.md",
    "artifact-forensic-mcp/README.md",
    "artifact-forensic-mcp/README.zh-TW.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    "SECURITY.md",
    ".github/pull_request_template.md",
) + tuple(
    sorted(
        path.relative_to(ROOT).as_posix()
        for directory in (".agents", "docs")
        for path in (ROOT / directory).rglob("*.md")
    )
)
CHANGELOG_HEADING = re.compile(r"^## (\d+\.\d+\.\d+) — (unreleased|\d{4}-\d{2}-\d{2})$", re.MULTILINE)
UNRELEASED_HEADING = re.compile(r"^## Unreleased$", re.MULTILINE)
EVIDENCE_ACK = "contains no real incident evidence"


def project_versions() -> dict[str, str]:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    manifest = json.loads((ROOT / "agent-manifest.json").read_text(encoding="utf-8"))
    server = (ROOT / "core-mcp" / "server.py").read_text(encoding="utf-8")
    match = re.search(r'^CORE_VERSION = "([^"]+)"$', server, flags=re.MULTILINE)
    assert match, "core-mcp/server.py must define CORE_VERSION"
    return {
        "pyproject.toml": pyproject["project"]["version"],
        "agent-manifest.json": manifest["project"]["core_version"],
        "core-mcp/server.py": match.group(1),
    }


def test_versions_agree_with_changelog() -> None:
    versions = project_versions()
    assert len(set(versions.values())) == 1, versions
    version = next(iter(versions.values()))
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    headings = CHANGELOG_HEADING.findall(changelog)
    assert headings, "CHANGELOG.md needs '## X.Y.Z — unreleased|YYYY-MM-DD' headings"
    pending = [match.start() for match in UNRELEASED_HEADING.finditer(changelog)]
    first_version = CHANGELOG_HEADING.search(changelog)
    assert first_version is not None
    assert len(pending) <= 1 and all(start < first_version.start() for start in pending), (
        "CHANGELOG.md may have one '## Unreleased' heading, above every version"
    )
    assert headings[0][0] == version, f"newest CHANGELOG entry {headings[0][0]} != project version {version}"
    unreleased = [number for number, date in headings if date == "unreleased"]
    assert unreleased in ([], [version]), f"only the newest version may be unreleased: {unreleased}"
    numbers = [tuple(int(part) for part in number.split(".")) for number, _ in headings]
    assert numbers == sorted(numbers, reverse=True) and len(set(numbers)) == len(numbers), "versions must descend"


def test_issue_forms() -> None:
    config = (ISSUE_TEMPLATE_DIR / "config.yml").read_text(encoding="utf-8")
    assert re.search(r"^blank_issues_enabled: false$", config, flags=re.MULTILINE)
    assert "/security/policy" in config
    forms = sorted(ISSUE_TEMPLATE_DIR.glob("*.yml"))
    forms = [path for path in forms if path.name != "config.yml"]
    assert len(forms) >= 2, forms
    for path in forms:
        text = path.read_text(encoding="utf-8")
        assert "\t" not in text, f"{path.name}: YAML must not contain tabs"
        for key in ("name:", "description:", "body:"):
            assert re.search(rf"^{key}", text, flags=re.MULTILINE), f"{path.name}: missing top-level {key}"
        assert "Do not attach real evidence" in text or "Do not paste real" in text, path.name
        ack = text.split(EVIDENCE_ACK, 1)
        assert len(ack) == 2, f"{path.name}: missing the evidence safety checkbox"
        assert re.match(r"[^\n]*\n\s+required: true", ack[1]), f"{path.name}: evidence checkbox must be required"
        ids = re.findall(r"^\s+id: (\S+)$", text, flags=re.MULTILINE)
        assert len(ids) == len(set(ids)), f"{path.name}: duplicate ids {ids}"
    feedback = (ISSUE_TEMPLATE_DIR / "workflow_feedback.yml").read_text(encoding="utf-8")
    for workflow in sorted((ROOT / "workflows").glob("*.json")):
        assert f"        - {workflow.stem}\n" in feedback, f"workflow_feedback.yml must list {workflow.stem}"
    translation = (ISSUE_TEMPLATE_DIR / "translation_fix.yml").read_text(encoding="utf-8")
    # Every language a document is translated into must be selectable.
    languages = {"*.zh-TW.md": "Traditional Chinese", "*.ja.md": "Japanese"}
    for pattern, language in languages.items():
        translated = (
            path for path in ROOT.rglob(pattern)
            if not any(part.startswith(".") for part in path.relative_to(ROOT).parts)
        )
        if any(translated):
            assert f"        - {language} (" in translation, f"translation_fix.yml must list {language}"
    assert "CONTRIBUTING.md#translations" in translation, "translation_fix.yml must link the translation guide"


FENCED_BLOCK = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
INLINE_CODE = re.compile(r"``.+?``|`[^`\n]+`")
MARKDOWN_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")


def relative_links(text: str) -> list[str]:
    # Text inside fenced blocks or inline code spans is an example, not a link.
    prose = INLINE_CODE.sub("", FENCED_BLOCK.sub("", text))
    links = re.findall(r"\]\(([^)\s]+)\)", prose)
    return [link for link in links if not re.match(r"[a-z]+:", link)]


def heading_anchors(path: Path) -> set[str]:
    """Anchors as GitHub generates them, including -1, -2 for repeated headings."""
    anchors: set[str] = set()
    seen: dict[str, int] = {}
    text = FENCED_BLOCK.sub("", path.read_text(encoding="utf-8"))
    for heading in re.findall(r"^#{1,6} (.+)$", text, flags=re.MULTILINE):
        plain = MARKDOWN_LINK.sub(r"\1", heading.strip())
        slug = re.sub(r"[^\w\- ]", "", plain.lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(slug if count == 0 else f"{slug}-{count}")
    return anchors


def test_relative_links_resolve() -> None:
    for name in LINKED_DOCUMENTS:
        source = ROOT / name
        for link in relative_links(source.read_text(encoding="utf-8")):
            target, _, anchor = link.partition("#")
            # "#anchor" alone points into the same document.
            resolved = (source.parent / unquote(target)).resolve() if target else source
            assert resolved.exists(), f"{name}: broken link {link}"
            if anchor and resolved.suffix == ".md":
                assert anchor in heading_anchors(resolved), f"{name}: missing anchor {link}"
    for name in ("README.md", "README.zh-TW.md", "README.ja.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for document in ("CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "CHANGELOG.md"):
            assert f"]({document})" in text, f"{name} must link {document}"


def main() -> None:
    test_versions_agree_with_changelog()
    test_issue_forms()
    test_relative_links_resolve()
    print("community file tests passed (3 cases).")


if __name__ == "__main__":
    main()
