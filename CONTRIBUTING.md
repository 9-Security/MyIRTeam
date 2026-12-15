# Contributing to MyIRTeam

Thank you for helping incident responders work faster and more safely. This
guide covers how to propose changes, the rules that keep evidence safe, and how
to run the checks CI runs.

Contributions in English, Traditional Chinese, or Japanese are welcome. Code,
comments, commit messages, and machine-readable files are in English.

## Ground rules

These follow from the project's [core principles](README.md#core-principles)
and are not negotiable in a review:

1. **Never commit real evidence.** No event logs, memory images, triage
   packages, registry hives, reports, hostnames, user names, IP addresses, or
   hashes from a real system, even in a private fork. Prefer synthetic data;
   an anonymized fixture is accepted only if every identifier was replaced and
   the pull request says how (see [SECURITY.md](SECURITY.md)). Use reserved
   values (`.invalid`/`.example` domains, private or `192.0.2.0/24`,
   `198.51.100.0/24`, `203.0.113.0/24` addresses), like
   [`examples/demo-case`](examples/demo-case/README.md).
2. **No third-party binaries.** Executables, rule packs, and maps stay out of
   the repository; pin them in
   [`External Tools/external_tools_manifest.json`](External%20Tools/external_tools_manifest.json).
3. **MCP tools return evidence, not verdicts.** A tool may report facts,
   provenance, limitations, and leads. It must not decide that something is
   malicious; the calling agent does that with assessment states.
4. **Read-only by default.** A tool that changes a host must be gated, off by
   default, and declared in `gated_tools`; it is never added to a default
   workflow.
5. **Security boundaries need tests.** Changes to evidence allowlists,
   SHA-256 checks, the ledger, gated collection, or the Claude Code guard need
   focused tests and an explicit note in the pull request.

Security vulnerabilities are reported privately; see [SECURITY.md](SECURITY.md).

## Good first contributions

- Run the [demo case](examples/demo-case/README.md) with your agent and report
  where the workflow or the report template was unclear.
- Review a Traditional Chinese translation against its English source, or
  translate an English document (see [Translations](#translations)).
- Add a synthetic regression fixture for a parser edge case.
- Improve a workflow's wording where agents misread it, with a test.

For larger changes (a new tool, server, workflow, or schema change), open a
feature request first so the design can be agreed before you write code.

## Development setup

Python 3.11 or later.

```bash
python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock.txt
```

Dependencies are hash-locked: `requirements.lock.txt` (the MCP servers),
`requirements-dev.lock.txt` (tests and CI) and `requirements-test.lock.txt` (CI jobs
without the MCP SDK: pytest and the ledger package's build backend) pin every package, including transitive ones,
to one version and the SHA-256 of each published file. The `requirements.txt` files and
`requirements-dev.txt` and `requirements-test.txt` only state supported ranges. Install
with `--only-binary=:all:` too: pip checks a source archive's hash, but not the build
dependencies it would fetch to build one. After changing one of them, or to take
dependency updates, run `python -B packages/requirements_lock.py update` (needs `uv` and
network access), review the version changes in the diff, and commit the locks. `update` replaces
the locks only when all of them resolve and pass the check. CI runs
`python -B packages/requirements_lock.py check`, which fails when an input changed without
a new lock.

The core also runs without the MCP SDK (the `source-only` CI job checks that);
SDK-dependent tests are skipped there.

## Checks (the same as CI)

```bash
python -m pytest -q -rs                           # every test script (tests/suite/test_scripts.py)
python -m ruff check .
python -m mypy
python -B portable_setup.py --check-reference     # committed MCP configs match the tool pins
python -B packages/vendor_lock.py check           # vendored packages match the lock
```

Coverage must stay at or above the floor in `pyproject.toml`
(`[tool.coverage.report] fail_under`); see the README's *Validation and
development* section for the coverage commands.

Tests are standalone scripts so they also run on a field Windows host without
pytest. A new test script must be registered in
[`tests/suite/test_scripts.py`](tests/suite/test_scripts.py), or the suite
fails. Run Python with `-B` so no `__pycache__` is written into the tree.

## Changing contracts

| You change | Also update |
|---|---|
| A tool (add, rename, arguments) | `agent-manifest.json` tool lists and annotations, the server `instructions` if needed, workflows that use it, tests, and the tool list in the READMEs |
| A workflow | `workflows/<id>.json` (validated against `schemas/workflow-v1.schema.json`), `AI_AGENT_GUIDE.md` and its translation `AI_AGENT_GUIDE.zh-TW.md` (`tests/test_translations.py` checks they agree), and the AGY adapter under `.agents/` with its translation under `docs/zh-TW/agents/` (see [Adding an AGY skill or workflow](#adding-an-agy-skill-or-workflow)) |
| The Evidence Envelope | `schemas/evidence-envelope-v1.schema.json` and `tests/test_contract_schemas.py`; keep existing fields compatible |
| The report template | `templates/report-template.md` (bump its version marker for breaking changes) and `examples/demo-case/example-report.md` |
| The ledger package | upstream first (`packages/mcp-evidence-ledger`), then `python -B packages/vendor_lock.py update mcp-evidence-ledger` |
| An external tool version | only `External Tools/external_tools_manifest.json`, then `python -B portable_setup.py --write-reference` |

`tests/static_validate.py` enforces most of these relationships.

## Translations

Every document has an English version, and the English version is
authoritative; a document contributed in another language gets an English
version before it is merged. A translation must say the same thing; it may word it
differently, but it must not add, drop, or change a rule.

- **Where it goes.** A translation sits beside its source as `X.zh-TW.md`
  (the README also has `README.ja.md`). The AGY adapter is the exception:
  AGY loads every Markdown file under `.agents/skills/` and `.agents/workflows/`, so its Traditional
  Chinese translation lives under `docs/zh-TW/agents/` at the same relative
  path (for example `.agents/skills/autoruns.md` and
  `docs/zh-TW/agents/skills/autoruns.md`).
- **The language line.** Under the title, the source has
  `English | [繁體中文](X.zh-TW.md)` and the translation has
  `[English](X.md) | 繁體中文`, so readers can switch either way.
- **Registration.** Add a new pair to `PAIRS` in
  [`tests/test_translations.py`](tests/test_translations.py). AGY files are
  paired automatically by path, and the test fails if `.agents/` and
  `docs/zh-TW/agents/` do not hold the same Markdown files.
- **What the test compares.** Numbered sections, code-named subsections,
  fenced code blocks, inline code spans, link targets, table rows, numbered
  and bullet items, and heading levels. Keep code spans, commands, tool names,
  arguments, states, and paths identical, and keep the list and table
  structure the same. A `` ```text `` diagram may be translated if it keeps
  the same number of lines; any other fenced block must be identical. In a
  translation, a link to `Y.zh-TW.md` counts as a link to `Y.md`.
- **Change both together.** A pull request that changes an English document
  that has a translation updates the translation in the same pull request.
  If you cannot write the other language, keep the structure in step (the
  test still has to pass) and ask for help with the wording in the pull
  request.
- **Reporting a problem.** If you find a translation that is wrong or out of
  date but do not want to fix it yourself, open a
  [translation fix](https://github.com/9-Security/MyIRTeam/issues/new?template=translation_fix.yml)
  issue.
- **Labels the agent shows to users** (conclusion levels, questions, start
  messages) are plain text, not code spans, so each language can word them
  in its own way. The agent writes the dialog and the report in the language
  the user asked in.

## Adding an AGY skill or workflow

The AGY adapter under `.agents/` is optional; the agent-neutral contract in
`workflows/*.json` and `AI_AGENT_GUIDE.md` comes first. Change the adapter
after the core workflow, and keep the two in step.

1. **Skill.** Create `.agents/skills/<name>.md` with front matter:

   ```markdown
   ---
   name: <name>
   description: One sentence on what the skill collects or decides.
   ---
   ```

   Use the same `<name>` as the file name, in lower case with hyphens. Name
   the exact MCP tools it may call, the rules it follows, its output contract,
   and its completion state. A skill returns evidence or an assessment state,
   never a verdict that a tool made.
2. **Workflow.** Create `.agents/workflows/<id>.md` with a `description:`
   front matter line. Use the same `<id>` as the agent-neutral workflow in
   `workflows/<id>.json` when there is one. Invoke a skill as
   "Run `<name>`" (or "The evidence collector runs `<name>`");
   `tests/static_validate_adapters.py` finds the skill references by that
   wording and fails if a referenced skill does not exist.
3. **Roles.** List a new skill under the role that uses it in
   `.agents/agents.md`, as `` - `<name>` ``; the same check verifies the list.
4. **Translation.** Add the Traditional Chinese version at the same path
   under `docs/zh-TW/agents/`, with the language lines described above.
5. **Keep the boundaries.** Do not weaken the rules the adapter shares with
   `AGENTS.md` and `CLAUDE.md`: no shell, ad-hoc scripts, or self-repair
   during an investigation, no report file without an explicit request, and
   no `collect_triage_package` in a default flow.
   `tests/static_validate_adapters.py` only checks that `.agents/agents.md`
   still mentions ad-hoc or scratch scripts, repair, and report files, so
   review any change to these rules by hand.
6. **Check.**

   ```bash
   python -B tests/static_validate_adapters.py
   python -B tests/test_translations.py
   python -B tests/test_community_files.py   # links, including the language lines
   ```

## Pull requests

- Keep a pull request to one topic. Describe what changed, why, and how you
  tested it; the pull request template lists the checks.
- Add an entry under `## Unreleased` at the top of [CHANGELOG.md](CHANGELOG.md)
  for user-visible changes (create the heading if it is not there).
- Write commit messages in the imperative mood ("Add ...", "Fix ...") with a
  body that explains why.
- By contributing, you agree that your contribution is licensed under the
  project's [MIT License](LICENSE).

## Releases (maintainers)

### Choosing the version number

MyIRTeam follows [Semantic Versioning](https://semver.org/). The kind of change
decides which part of `X.Y.Z` goes up:

| Change | Part | Example |
|---|---|---|
| A security fix or a bug fix that keeps every tool, workflow, and schema field compatible | patch (`Z`) | 1.8.4 → 1.8.5 |
| A new tool, workflow, input kind, schema field, or supported evidence format | minor (`Y`) | 1.8.5 → 1.9.0 |
| A removed or renamed tool, workflow, or schema field, or any other change an existing client must adapt to | major (`X`) | 1.9.0 → 2.0.0 |

- Release security fixes on their own as patch releases, so users can take them
  without new features. Do not hold a security fix for the next minor release.
- A patch release may add an output field only when the field exists to deliver a
  security fix and an existing client can ignore it (for example a flag that says
  more paging is required). Any other new field is a minor change.
- A release that mixes kinds takes the highest part: a feature with a bug fix is
  a minor release.
- A renamed tool that keeps its old name as an alias is a minor change; removing
  the alias later is a major change.
- Changes to documentation, tests, or CI alone do not need a release.
- Collect other changes and release at most once a week. Only a security fix or a
  bug that gives wrong or missing evidence is released sooner.

### Release steps

1. Set the version in `pyproject.toml`, `agent-manifest.json`
   (`project.core_version`), `core-mcp/server.py` (`CORE_VERSION`), and
   `server.json` (`version`), and rename `## Unreleased` in `CHANGELOG.md` to the
   version's dated heading. `tests/test_community_files.py` and
   `tests/test_listing_files.py` check that they agree.
2. On a real Windows host, call every `local-forensic` tool over MCP, once as a normal
   user and once as administrator, and check that the lists have rows. The other
   validation uses offline evidence and does not cover live triage.
3. Check that every CI job passed, on Windows and on Linux.
4. Merge to `main`, then tag the merge commit `vX.Y.Z` and create a GitHub
   release with the changelog section as notes.
5. Publish the new `server.json` to the MCP Registry with `mcp-publisher publish`
   (after `mcp-publisher login github`).

## Code of conduct

Everyone taking part is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).
