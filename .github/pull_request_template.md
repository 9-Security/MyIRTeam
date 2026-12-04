## Summary

<!-- What changes and why. Link the issue it resolves, if any. -->

## How it was tested

<!-- Commands run and their result, plus any manual check (agent, OS, client). -->

## Checklist

- [ ] `python -m pytest -q -rs`, `python -m ruff check .`, and `python -m mypy` pass
- [ ] `python -B portable_setup.py --check-reference` and `python -B packages/vendor_lock.py check` pass, if configs, tool pins, or `packages/` changed
- [ ] New test scripts are registered in `tests/suite/test_scripts.py`
- [ ] No real incident evidence, customer data, credentials, personal information, or third-party binaries; fixtures are synthetic and use reserved names and addresses
- [ ] Tools still return evidence, not verdicts; nothing new changes a host by default
- [ ] Contracts kept in step (manifest, workflows, schemas, adapters, report template), as listed in CONTRIBUTING.md
- [ ] User-visible changes have an entry under the unreleased version in `CHANGELOG.md`
- [ ] Documentation updated (English README and, where they exist, the Traditional Chinese and Japanese versions)

## Security boundaries

<!-- Required if this touches evidence allowlists, SHA-256 checks, the ledger,
gated collection, or the Claude Code guard: what changes and which tests cover it.
Otherwise write "None". -->
