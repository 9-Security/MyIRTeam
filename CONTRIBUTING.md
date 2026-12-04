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
- Translate a document that exists only in Traditional Chinese (see the
  language note in the [README](README.md)).
- Add a synthetic regression fixture for a parser edge case.
- Improve a workflow's wording where agents misread it, with a test.

For larger changes (a new tool, server, workflow, or schema change), open a
feature request first so the design can be agreed before you write code.

## Development setup

Python 3.11 or later.

```bash
python -m pip install -r requirements-dev.txt     # or: uv sync --extra dev
```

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
| A workflow | `workflows/<id>.json` (validated against `schemas/workflow-v1.schema.json`), `AI_AGENT_GUIDE.md` and its translation `AI_AGENT_GUIDE.zh-TW.md` (`tests/test_translations.py` checks they agree), and the AGY adapter under `.agents/` |
| The Evidence Envelope | `schemas/evidence-envelope-v1.schema.json` and `tests/test_contract_schemas.py`; keep existing fields compatible |
| The report template | `templates/report-template.md` (bump its version marker for breaking changes) and `examples/demo-case/example-report.md` |
| The ledger package | upstream first (`packages/mcp-evidence-ledger`), then `python -B packages/vendor_lock.py update mcp-evidence-ledger` |
| An external tool version | only `External Tools/external_tools_manifest.json`, then `python -B portable_setup.py --write-reference` |

`tests/static_validate.py` enforces most of these relationships.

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

1. Set the version in `pyproject.toml`, `agent-manifest.json`
   (`project.core_version`), and `core-mcp/server.py` (`CORE_VERSION`), and
   rename `## Unreleased` in `CHANGELOG.md` to the version's dated heading.
   `tests/test_community_files.py` checks that they agree.
2. Merge to `main`, then tag the merge commit `vX.Y.Z` and create a GitHub
   release with the changelog section as notes.

## Code of conduct

Everyone taking part is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).
