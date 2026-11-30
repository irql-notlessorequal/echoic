# hickory-resolver local fixes

This directory contains the crates.io `hickory-resolver` 0.26.3 source with two
local fixes.

## CNAME negative responses

The recursor previously discarded the accumulated CNAME answers when the target
lookup returned a negative `RecursorError`. The result was a NODATA or NXDOMAIN
response with no CNAME and an unrelated SOA, which Android rejects as
`UnknownHostException`.

## Parallel authoritative server lookups

`recursor_opts` hard-coded `num_concurrent_reqs = 1`, so one unresponsive
authoritative server could consume the entire upstream timeout and fail a query
even when another server for the same zone was healthy. The recursor now queries
four servers in parallel. Hickory's name server pool cancels the remaining
requests once one answers and orders servers by their response statistics for
later lookups. Each parallel message still passes through Echoic's upstream
pacer and consumes its own budget.

Changed files:

- `src/recursor/handle.rs`: `resolve_cnames` merges the accumulated CNAME
  answers with the negative authorities and SOA, and sets the response code to
  NXDOMAIN or NOERROR. `recursor_opts` sets `num_concurrent_reqs` to
  `NUM_CONCURRENT_UPSTREAM_REQUESTS` instead of one.
- `src/recursor/mod.rs`: the validating recursor returns NXDOMAIN responses
  with CNAME answers instead of converting them to an error that cannot carry
  answers.

No upstream fix was identified for the CNAME issue. Remove this directory and
the `[patch.crates-io]` entry in `Cargo.toml` once upstream releases include the
fixes and are pinned.

This folder is licensed under the Apache License 2.0 or MIT license.
