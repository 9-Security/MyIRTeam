# Before the Hayabusa `-A` fix

This run used the validation harness with `analyze_evtx_with_hayabusa` as it was at
commit 1b6722e, before it passed `-A` (`--enable-all-rules`). The manifest records
`git.dirty: true` because the harness itself was not yet committed; the server code
the run loaded had no `-A`. `evtx_header` values were recomputed afterwards with the
current header reader (empty chunks count as 0 records; chunks written past the header's
chunk count that continue the record numbers are counted) and the summary was re-scored
with the current scorer from the same per-file tool output.

The parent folder holds the run after the fix, on a committed tree.
