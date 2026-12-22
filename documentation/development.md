# Development

## Layout

```
include/ghoti.io/http/   Public headers
src/core/                Result strings, limits default, the allocator
src/http/                Headers, request and response, parser, writer, shared checks
tests/unit/              Unit tests (gtest)
tests/fuzz/              libFuzzer harnesses and seed corpus
tools/check-defects.sh   The planted-defect gate (check-defects-selftest.sh shows it fail)
examples/echo.c          A request parsed three bytes at a time, answered by the writer
```

## One predicate, written once

What counts as a token, a legal field value or target, how a header list frames
a body, and whether a head is acceptable are decided once, in
`src/http/util.c`, and used by the parser and the writer alike
(`ghttp_request_validate`, `ghttp_response_validate`,
`ghttp_framing_from_headers`). The writer applies the parser's head checks by asking the same functions, not
because two lists agree today. It does not consult `GHTTP_Limits` or check that a
body matches its framing headers.

## The parser does not look at how input is split

A head or trailer section is gathered one byte at a time, judged byte by byte
(bare LF, bare CR, NUL, line length, total size) and parsed whole once its empty
line arrives. A chunk-size line is a state machine over single bytes. A body is
passed through as slices of the caller's input. Nothing consults the length of a
call, which is why `tests/unit/test_split.cpp` can cut every fixture at every
byte boundary and expect one answer.

## Gates

- `check-defects` copies the tree, plants one defect per run by an exact textual
  edit (checked to have changed the file), and requires the tests named for it
  to fail. A control run of the unpatched copy must pass first. Add a defect by
  adding a `plant` call; run only the one executable that holds its test.
  Plants run side by side, each in a copy of its own: `GHOTI_PLANT_WORKERS` sets
  how many, by default half the CPUs, or fewer where memory does not hold
  `GHOTI_PLANT_WORKER_MIB` (1024) for each; the script gives the rule in full. A
  plant whose worker is lost, or whose result never arrives, counts as not run
  and fails the gate. A test that fails from load alone would "catch" whatever
  was planted, so each test program named by a plant also runs once with nothing
  planted, among the plants, and must pass. Results are printed in the order the
  plants are listed. `GHOTI_PLANT_ONLY` runs a few by name, for trying new ones.
- `check-defects-selftest` drives that script with a stand-in for `make` and
  requires it to turn red for a plant that passes, fails elsewhere, hangs or does
  not apply, for a lost worker or result, and for a control that fails under load.
- Two harnesses fuzz the HTTP/1.1 parser: `fuzz_parse` (split independence,
  limits, allocation failure) and `fuzz_roundtrip` (parse, write, parse). Both
  also tell the parser which request a response answers, and hold the framing of
  a response to HEAD or CONNECT to it. The other harnesses in `tests/fuzz` are
  for HTTP/2, HPACK and WebSocket, each described at its top.
