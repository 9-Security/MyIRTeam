# Before the Hayabusa `-A` fix

This run used the validation harness with `analyze_evtx_with_hayabusa` as it was at
commit 1b6722e, before it passed `-A` (`--enable-all-rules`). The manifest records
`git.dirty: true` because the harness itself was not yet committed; the server code
the run loaded had no `-A`. `evtx_header` values were recomputed afterwards with the
fixed header reader (empty chunks no longer count as 2^64-1 records) and the summary
was re-scored from the same per-file tool output.

The parent folder holds the run after the fix, on a committed tree.
