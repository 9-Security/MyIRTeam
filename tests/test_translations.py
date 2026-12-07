"""Keep translated contract documents in step with their authoritative version.

A translation may word things differently, but it must not change the contract.
For each pair this checks that both versions have:

1. the same numbered sections and the same code-named subsections, in order;
2. the same fenced code blocks, in order and identical, except that a ```text
   diagram whose translation contains translated (non-ASCII) text only needs
   the same number of lines; ASCII-only ```text blocks such as commands or
   settings must still be identical;
3. the same inline code spans, each the same number of times (tool names,
   arguments, states, paths);
4. the same link targets, each the same number of times, apart from the links
   to each other;
5. the same number of table rows, numbered list items, and bullet items, so a
   dropped workflow step or rule is caught even if it has no code span.

A translation may point at another translated document instead of its
authoritative version, so in the translation `X.zh-TW.md` counts as `X.md` in
links and code spans; the authoritative version must name `X.md` itself.

The AGY adapter is the exception to the `X.zh-TW.md` naming: AGY loads every
Markdown file under `.agents/skills/` and `.agents/workflows/`, so each file
under `.agents/` is paired with the file at the same relative path under
`docs/zh-TW/agents/`, and the two trees must hold the same Markdown files.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import posixpath
import re

ROOT = Path(__file__).resolve().parent.parent
# (authoritative, translation)
PAIRS = (
    ("AI_AGENT_GUIDE.md", "AI_AGENT_GUIDE.zh-TW.md"),
    ("AGENTS.md", "AGENTS.zh-TW.md"),
    ("PRIVACY.md", "PRIVACY.zh-TW.md"),
    ("DEPLOYMENT_CHECKLIST.md", "DEPLOYMENT_CHECKLIST.zh-TW.md"),
    ("PORTABLE.md", "PORTABLE.zh-TW.md"),
    ("VALIDATION.md", "VALIDATION.zh-TW.md"),
    ("examples/evtx-demo/README.md", "examples/evtx-demo/README.zh-TW.md"),
    ("mcp-server/README.md", "mcp-server/README.zh-TW.md"),
    ("artifact-forensic-mcp/README.md", "artifact-forensic-mcp/README.zh-TW.md"),
    ("usb-collect/README.md", "usb-collect/README.zh-TW.md"),
    ("usb-collect/FIELD_SOP.md", "usb-collect/FIELD_SOP.zh-TW.md"),
    ("usb-collect/MANUAL.md", "usb-collect/MANUAL.zh-TW.md"),
    ("ir-collect-mcp/DESIGN.md", "ir-collect-mcp/DESIGN.zh-TW.md"),
)
# The AGY adapter loads every Markdown file under .agents/skills and
# .agents/workflows, so its translations live under docs/zh-TW/agents/ with the
# same relative paths instead of beside the authoritative files.
AGY_DIR = ".agents"
AGY_TRANSLATION_DIR = "docs/zh-TW/agents"


def agy_documents(directory: str) -> list[str]:
    return sorted(path.relative_to(ROOT / directory).as_posix() for path in (ROOT / directory).rglob("*.md"))


AGY_PAIRS = tuple(
    (f"{AGY_DIR}/{name}", f"{AGY_TRANSLATION_DIR}/{name}") for name in agy_documents(AGY_DIR)
)
FENCED_BLOCK = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
TRANSLATED_SUFFIX = re.compile(r"\.zh-TW\.md(?=$|#)")


def authoritative_name(reference: str) -> str:
    """Map a reference to a translated document onto its authoritative name."""
    return TRANSLATED_SUFFIX.sub(".md", reference)


def relative_link(name: str, target: str) -> str:
    """Return how the document `name` links `target` (both relative to ROOT)."""
    return posixpath.relpath(target, posixpath.dirname(name) or ".")


def structure(name: str, counterpart: str, translated: bool) -> dict[str, object]:
    text = (ROOT / name).read_text(encoding="utf-8")
    normalize = authoritative_name if translated else str
    prose = FENCED_BLOCK.sub("", text)
    counterpart_link = relative_link(name, counterpart)
    links = Counter(
        normalize(target) for target in re.findall(r"\]\(([^)\s]+)\)", prose)
        if target.partition("#")[0] != counterpart_link
    )
    blocks = FENCED_BLOCK.findall(text)
    return {
        "numbered sections": re.findall(r"^## (\d+)\.", prose, flags=re.MULTILINE),
        "code subsections": re.findall(r"^### (`[^`]+`)", prose, flags=re.MULTILINE),
        "fenced blocks": blocks,
        "code spans": Counter(normalize(span) for span in re.findall(r"`([^`\n]+)`", prose)),
        "links": links,
        "table rows": sum(1 for line in prose.splitlines() if line.startswith("|")),
        "numbered items": len(re.findall(r"^\s*\d+\. ", prose, flags=re.MULTILINE)),
        "bullet items": len(re.findall(r"^\s*- ", prose, flags=re.MULTILINE)),
        "headings": Counter(level for level in re.findall(r"^(#{1,6}) ", prose, flags=re.MULTILINE)),
    }


def is_translated_diagram(source_block: str, translated_block: str) -> bool:
    """A ```text diagram may be reworded only where the translation translated it."""
    return (
        source_block.startswith("```text\n")
        and translated_block.startswith("```text\n")
        and not translated_block.isascii()
        and source_block.count("\n") == translated_block.count("\n")
    )


def blocks_agree(source_blocks: list[str], translated_blocks: list[str]) -> bool:
    return len(source_blocks) == len(translated_blocks) and all(
        source == translated or is_translated_diagram(source, translated)
        for source, translated in zip(source_blocks, translated_blocks, strict=True)
    )


def test_agy_translations_match() -> None:
    assert AGY_PAIRS, f"{AGY_DIR} has no Markdown documents"
    assert agy_documents(AGY_DIR) == agy_documents(AGY_TRANSLATION_DIR), (
        f"{AGY_TRANSLATION_DIR} must translate exactly the Markdown documents in {AGY_DIR}"
    )


def test_pairs_agree() -> None:
    for source, translation in PAIRS + AGY_PAIRS:
        expected = structure(source, translation, translated=False)
        actual = structure(translation, source, translated=True)
        for key, value in expected.items():
            other = actual[key]
            if key == "fenced blocks":
                assert isinstance(value, list) and isinstance(other, list)
                assert blocks_agree(value, other), (
                    f"{translation} vs {source}: fenced blocks differ: {other!r} != {value!r}"
                )
            elif isinstance(value, Counter) and isinstance(other, Counter):
                assert value == other, (
                    f"{translation} vs {source}: {key} differ; more in {source}: {dict(value - other)}; "
                    f"more in {translation}: {dict(other - value)}"
                )
            else:
                assert value == other, f"{translation} vs {source}: {key} differ: {other!r} != {value!r}"
        text = (ROOT / translation).read_text(encoding="utf-8")
        assert f"]({relative_link(translation, source)})" in text, (
            f"{translation} must link its authoritative version {source}"
        )


def main() -> None:
    test_agy_translations_match()
    test_pairs_agree()
    print(f"translation tests passed ({len(PAIRS) + len(AGY_PAIRS)} document pairs).")


if __name__ == "__main__":
    main()
