# Design: what a server needs from the codecs

**Status:** describes what shipped.

The codecs here are bytes in and bytes out; a server or a client built on them
owns the sockets, the clock and the policy. This page records the decisions
taken so that such a runtime can meet the RFCs' requirements without reaching
inside a codec: each section says what the runtime needs, what the codec
provides, and why it is shaped that way. `development.md` describes the
codecs' internals; the rule-by-rule statements are `rfc9112.md`,
`rfc9113.md` and `rfc6455.md`.

## Which limit, and where (HTTP/1.1)

**Need.** RFC 9112 section 3 says a server that receives a request-target
longer than it will parse MUST answer 414, and one that receives a method
longer than any it implements SHOULD answer 501. RFC 9110 section 5.4 asks a
4xx for a field section larger than the server will process, RFC 9112 section
7.1.1 a 4xx for chunk extensions over the server's bound, and RFC 9110 section
15.5.14 defines 413 for content larger than the server will take. A single
`GHTTP_ERR_LIMIT` cannot be turned into any of those.

**Provided.** After `ghttp_parser_feed()` returns `GHTTP_ERR_LIMIT`,
`ghttp_parser_limit_part()` names the part of the message
(`GHTTP_LimitPart`: method, target, the rest of the start line, field
section, body, chunk size, chunk extension, trailer section) and
`ghttp_parser_limit_cap()` the `GHTTP_Limits` member that was broken
(`GHTTP_LimitCap`). Both are `NONE` for every other outcome. `rfc9112.md`,
"Limits", maps each part to the status the RFCs point to.

**Decisions.**

- *Part and cap are separate answers.* The status follows the part, not the
  cap: a target that runs past `max_head_bytes` is as much a 414 as one past
  `max_line_length`. The cap is reported as well so that a log can say which
  setting to raise.
- *The part is the refused byte's.* A cap is checked as each byte arrives (the
  parser's results never depend on how input is split), so the part is decided
  by the byte that broke the cap and is the same for every split. The fuzz
  harness's transcript includes it, so a split-dependent part is a finding.
- *A delimiter counts with the element it ends.* The space after the method is
  the method's and the space after the target is the target's, so a method
  that alone fills the line is reported as the method (501), never as a target
  that had not begun; the `;` that ends a chunk size is the size's.
- *A chunk over both caps is the body's.* When one chunk's declared size would
  carry the body past `max_body_bytes` and is also over `max_chunk_size`, the
  part is `BODY`: the message is too large, which is what 413 says. A chunk
  within the body cap but over the chunk cap is `CHUNK_SIZE`.
- *Two cases without a member of their own.* A Content-Length or a chunk size
  too large for 64 bits is past every cap; they are reported as
  `max_body_bytes` (part `BODY`) and `max_chunk_size` (part `CHUNK_SIZE`).
- *Every limit says where, by construction.* Each `GHTTP_ERR_LIMIT` in the
  parser is made by one function that records the part and the cap; a limit
  that reached `ghttp_parser_feed()` without them would be returned as
  `GHTTP_ERR_INTERNAL`, which the tests and the fuzzers treat as a failure.
- *The parser chooses no status.* Statuses are a server's policy (whether a
  long status line from an upstream is a 502, whether a trailer section is a
  431 or a 400); the parser reports facts a status can be chosen from.
