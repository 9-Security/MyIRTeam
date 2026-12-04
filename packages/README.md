# Vendored packages

MyIRTeam runs from a plain folder or a USB drive without installing anything,
so the packages it depends on are vendored here instead of installed with pip.

| Directory | Upstream | Used by |
|---|---|---|
| `mcp-evidence-ledger/` | `https://github.com/9-Security/mcp-evidence-ledger` (see `vendor-lock.json` for the pinned ref) | `myirteam_common/ledger.py` (hash-chained evidence ledger) |

`vendor-lock.json` records each package's version, upstream ref, and the
SHA-256 of every file. `tests/test_vendor_lock.py` fails when a vendored file
was changed, added, or removed without updating the lock.

Changes to a vendored package belong upstream first. To take a new upstream
release:

```bash
# Replace the directory with the release's files (for example from a clone
# checked out at the tag), then re-record it:
python -B packages/vendor_lock.py update mcp-evidence-ledger --upstream-ref v0.1.1
python -B packages/vendor_lock.py check
```

Until the upstream repository holds the code, `mcp-evidence-ledger/` is the
source of truth and `upstream_ref` stays `null`. The directory is laid out as
the upstream repository root, so it can be split out with its history:

```bash
git subtree split --prefix=packages/mcp-evidence-ledger -b mcp-evidence-ledger-split
git push https://github.com/9-Security/mcp-evidence-ledger.git mcp-evidence-ledger-split:main
```
