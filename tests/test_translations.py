"""Keep translated contract documents in step with their authoritative version.

A translation may word things differently, but it must not change the contract.
For each pair this checks that both versions have:

1. the same numbered sections and the same code-named subsections, in order;
2. identical fenced code blocks, except that ```text blocks (diagrams written
   in the document's language) are only counted;
3. the same inline code spans, each the same number of times (tool names,
   arguments, states, paths);
4. the same link targets, each the same number of times, apart from the links
   to each other;
5. the same number of table rows, numbered list items, and bullet items, so a
   dropped workflow step or rule is caught even if it has no code span.

A translation may point at another translated document instead of its
authoritative version, so in the translation `X.zh-TW.md` counts as `X.md` in
links and code spans; the authoritative version must name `X.md` itself.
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
    ("DEPLOYMENT_CHECKLIST.md", "DEPLOYMENT_CHECKLIST.zh-TW.md"),
    ("PORTABLE.md", "PORTABLE.zh-TW.md"),
    ("mcp-server/README.md", "mcp-server/README.zh-TW.md"),
    ("artifact-forensic-mcp/README.md", "artifact-forensic-mcp/README.zh-TW.md"),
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
        "fenced blocks": [block for block in blocks if not block.startswith("```text\n")],
        "text diagrams": sum(1 for block in blocks if block.startswith("```text\n")),
        "code spans": Counter(normalize(span) for span in re.findall(r"`([^`\n]+)`", prose)),
        "links": links,
        "table rows": sum(1 for line in prose.splitlines() if line.startswith("|")),
        "numbered items": len(re.findall(r"^\s*\d+\. ", prose, flags=re.MULTILINE)),
        "bullet items": len(re.findall(r"^\s*- ", prose, flags=re.MULTILINE)),
        "headings": Counter(level for level in re.findall(r"^(#{1,6}) ", prose, flags=re.MULTILINE)),
    }


def test_pairs_agree() -> None:
    for source, translation in PAIRS:
        expected = structure(source, translation, translated=False)
        actual = structure(translation, source, translated=True)
        for key, value in expected.items():
            other = actual[key]
            if isinstance(value, Counter) and isinstance(other, Counter):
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
    test_pairs_agree()
    print(f"translation tests passed ({len(PAIRS)} document pairs).")


if __name__ == "__main__":
    main()
