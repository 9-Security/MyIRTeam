# mcp-evidence-ledger

A hash-chained, externally anchorable audit ledger for MCP servers and other AI
agent tools. Every audited tool call becomes one JSON line that records the
tool, bounded arguments, timing, a status, and the SHA-256 of the exact
response the caller received. Records are chained by hash, and each response can
carry the chain head so that a rewritten ledger is detectable later.

- Standard library only; Python 3.11+.
- Response-format agnostic: plug in your own adapter.
- Works with sync and async tools.
- Offline verification with a CLI.

The record format, anchor semantics, and threat model are specified in
[SPEC.md](SPEC.md).

## Install

From a checkout of this repository:

```bash
pip install .
```

From the first release on, from a release tag (pin a tag or a commit, never a
branch):

```bash
pip install "mcp-evidence-ledger @ git+https://github.com/9-Security/mcp-evidence-ledger@v0.1.0"
```

The package is not yet published to PyPI, and no release has been tagged yet.
The release workflow attaches the sdist, wheel, and `SHA256SUMS` to each
GitHub release, so released artifacts can be installed with
`pip install --require-hashes`. The package has no dependencies, so a
project can also vendor `src/mcp_evidence_ledger` unchanged.

## Use

```python
from pathlib import Path
from mcp_evidence_ledger import Ledger, audited


class DictAdapter:
    """Attach the ledger reference to dict responses."""

    def attach_ref(self, response, ref):
        if isinstance(response, dict):
            response["ledger_ref"] = ref
            return True
        return False

    def detach_ref(self, response):
        if isinstance(response, dict):
            response.pop("ledger_ref", None)

    def describe(self, response):
        status = response.get("status", "UNKNOWN") if isinstance(response, dict) else "UNKNOWN"
        return {"status": status, "evidence_id": None, "snapshot_id": None}

    def mark_failure(self, response, message):
        if isinstance(response, dict):
            response["ledger_error"] = message
        return response


ledger = Ledger("my-server", "1.0.0", root=Path("audit"), adapter=DictAdapter())


@mcp.tool()          # your framework's decorator goes on top
@audited(ledger)
def lookup(host: str) -> dict:
    return {"status": "SUCCESS", "host": host}
```

Optional hooks on `audited`:

- `before_call(ledger, tool_name, arguments)`: return a response to refuse the
  call before the tool runs (the refusal is recorded), or `None` to proceed.
- `wrap_result(response)`: convert the recorded response for your transport,
  for example into an MCP `CallToolResult`. The digest covers the response
  before wrapping.

Without an adapter, `PlainResponseAdapter` records a status and leaves
responses unchanged (no ledger reference, so no anchors).

## Verify

```bash
mcp-ledger verify audit/my-server/20260101/<file>.jsonl
mcp-ledger verify <file>.jsonl --anchor 7:<prev_record_hash>
```

`python -m mcp_evidence_ledger verify ...` works the same way. Keep the
`seq` and `prev_record_hash` of the responses you rely on outside the host
(ticket, SIEM, case system): an anchor detects a ledger rewritten even with
recomputed hashes, which the chain alone cannot.

## Limits

A writer with access to the ledger file can rewrite it with a recomputed chain;
only anchored records are protected, and the last record of a session has no
later anchor. Restrict write access to the ledger directory with
operating-system permissions. See SPEC.md section 9.

## Development

```bash
python -B tests/test_ledger.py          # standard library only
python -m pytest tests                  # same tests under pytest
python -m ruff check . && python -m mypy
```

`MCP_LEDGER_EXPECT_INSTALLED=1` makes the tests use the installed package
instead of `src/`. Releases: update `version` in `pyproject.toml`,
`__version__`, and give the version a dated `CHANGELOG.md` heading
(`## X.Y.Z — YYYY-MM-DD`), then push a tag `vX.Y.Z`; the release
workflow builds, tests, and attaches the artifacts. PyPI publishing is
opt-in (repository variable `PYPI_PUBLISH=true` plus trusted publishing).

## License

MIT. See [LICENSE](LICENSE).
