"""Keep translated contract documents in step with their authoritative version.

A translation may word things differently, but it must not change the contract.
For each pair this checks that both versions have:

1. the same numbered sections and the same code-named subsections, in order;
2. identical fenced code blocks;
3. the same inline code spans, each the same number of times (tool names,
   arguments, states, paths);
4. the same link targets, apart from the link to each other;
5. the same number of table rows, numbered list items, and bullet items, so a
   dropped workflow step or rule is caught even if it has no code span.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
# (authoritative, translation)
PAIRS = (
    ("AI_AGENT_GUIDE.md", "AI_AGENT_GUIDE.zh-TW.md"),
    ("AGENTS.md", "AGENTS.zh-TW.md"),
)
FENCED_BLOCK = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)


def structure(name: str, counterpart: str) -> dict[str, object]:
    text = (ROOT / name).read_text(encoding="utf-8")
    prose = FENCED_BLOCK.sub("", text)
    links = {
        target for target in re.findall(r"\]\(([^)\s]+)\)", prose)
        if target.partition("#")[0] != counterpart
    }
    return {
        "numbered sections": re.findall(r"^## (\d+)\.", prose, flags=re.MULTILINE),
        "code subsections": re.findall(r"^### (`[^`]+`)", prose, flags=re.MULTILINE),
        "fenced blocks": FENCED_BLOCK.findall(text),
        "code spans": Counter(re.findall(r"`([^`\n]+)`", prose)),
        "links": links,
        "table rows": sum(1 for line in prose.splitlines() if line.startswith("|")),
        "numbered items": len(re.findall(r"^\s*\d+\. ", prose, flags=re.MULTILINE)),
        "bullet items": len(re.findall(r"^\s*- ", prose, flags=re.MULTILINE)),
        "headings": Counter(level for level in re.findall(r"^(#{1,6}) ", prose, flags=re.MULTILINE)),
    }


def test_pairs_agree() -> None:
    for source, translation in PAIRS:
        expected = structure(source, translation)
        actual = structure(translation, source)
        for key, value in expected.items():
            other = actual[key]
            if isinstance(value, Counter) and isinstance(other, Counter):
                assert value == other, (
                    f"{translation} vs {source}: {key} differ; more in {source}: {dict(value - other)}; "
                    f"more in {translation}: {dict(other - value)}"
                )
            elif isinstance(value, set) and isinstance(other, set):
                assert value == other, (
                    f"{translation} vs {source}: {key} differ; only in {source}: {sorted(value - other)}; "
                    f"only in {translation}: {sorted(other - value)}"
                )
            else:
                assert value == other, f"{translation} vs {source}: {key} differ: {other!r} != {value!r}"
        text = (ROOT / translation).read_text(encoding="utf-8")
        assert f"]({source})" in text, f"{translation} must link its authoritative version {source}"


def main() -> None:
    test_pairs_agree()
    print(f"translation tests passed ({len(PAIRS)} document pairs).")


if __name__ == "__main__":
    main()
