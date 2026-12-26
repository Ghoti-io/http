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
- *A size beyond 64 bits is the body's, wherever it is declared.* A
  Content-Length or a chunk size too large for 64 bits is past every cap, the
  body's included, so both are `max_body_bytes` (part `BODY`, 413), the same
  answer as a chunk over both caps. Classifying the two declarations
  differently would make one oversized message a 413 or a 400 depending on how
  it was framed.
- *Validity before size.* Content-Length members that disagree are corrupt
  (400), and that is decided before any member's size: members are compared as
  digit strings without their leading zeros, so a disagreement in which one
  member overflows is still corrupt, in either order.
- *A length that frames nothing is no limit.* A response to HEAD, a 1xx, 204
  or 304 ends with its head whatever its Content-Length says (RFC 9112 section
  6.3), so a value too large to count is checked for its syntax and accepted.
  Only the parser knows a response answers HEAD, so the head validation's
  overflow is decided by the parser once it knows whether the length frames a
  body. `ghttp_response_validate()` on its own, which does not know the
  request, still reports it.
- *The first space ends the method.* After it everything is the target until
  a space that follows a target byte, so a long target after two spaces is
  still a 414; a request line that begins with a space has no method and is
  `START_LINE`, never a target.
- *Every limit says where, by construction.* Each `GHTTP_ERR_LIMIT` in the
  parser is made by one function that records the part and the cap; a limit
  that reached `ghttp_parser_feed()` without them would be returned as
  `GHTTP_ERR_INTERNAL`, which the tests and the fuzzers treat as a failure.
- *`max_trailer_bytes` below 2 is documented, not refused.* The cap counts
  the trailer section's final empty line, which every chunked body ends with,
  so 0 and 1 refuse every chunked message. Refusing those values when the
  parser is created would make one member an exception to the rule all of
  `GHTTP_Limits` keeps (a cap of zero allows none of its quantity, and no
  value means "default" or "unlimited"), so `core.h` and `rfc9112.md` say what
  they do instead.
- *Every site is planted.* Each place the parser makes a limit has a planted
  defect in `check-defects` that reports it as another part (or reorders the
  body and chunk checks), and a bare `GHTTP_ERR_LIMIT` that bypasses the
  recording function is planted too and turns the tests red.
- *The parser chooses no status.* Statuses are a server's policy (whether a
  long status line from an upstream is a 502, whether a trailer section is a
  431 or a 400); the parser reports facts a status can be chosen from.

## A graceful HTTP/2 shutdown in two steps

**Need.** RFC 9113 section 6.8: "A server that is attempting to gracefully
shut down a connection SHOULD send an initial GOAWAY frame with the last
stream identifier set to 2^31-1 and a NO_ERROR code", then, after at least
one round-trip time, "another GOAWAY frame with an updated last stream
identifier". A single GOAWAY naming the highest stream accepted so far loses
any request the client sent before the frame reached it.

**Provided.** `ghttp_h2_conn_announce_shutdown()` sends the first frame and
refuses nothing. `ghttp_h2_conn_shutdown()` is the second: it names the
highest stream actually accepted, and streams above it are refused with
REFUSED_STREAM, so the client may retry them elsewhere.

**Decisions.**

- *The codec takes the two steps; the caller times them.* The codec has no
  clock. The round trip is the caller's to measure, with a PING sent after the
  announcement (`ghttp_h2_conn_ping()`); its acknowledgement arrives as
  `GHTTP_H2_EVENT_PING_ACK`. A caller should also bound the wait, since a peer
  need not answer promptly.
- *The id never rises, so nothing new was needed for the second step.* The
  rule `ghttp_h2_conn_shutdown()` already kept (a GOAWAY never names more than
  the one before) gives the real last stream after an announcement of
  2^31-1, and a connection error in between sends the real id too.
- *Refused where it cannot mean what it says.* After any GOAWAY the
  announcement would raise the last stream id, which section 6.8 forbids, so
  it is `GHTTP_ERR_INVALID`. At a client too: the section describes it for a
  server, and a client here has no streams of the peer's to wait for, since
  push is never enabled.
- *The debug data of both frames fits the peer's frame size.* A frame over
  the peer's SETTINGS_MAX_FRAME_SIZE is an error to it (section 4.2), which
  would turn a graceful close into an abrupt one, so longer debug data is
  refused rather than sent, by the announcement and by
  `ghttp_h2_conn_shutdown()` alike.
- *Debug data is bounded by the output limit; the GOAWAY is not.* A peer may
  allow frames of 2^24-1 octets, so debug data within its frame size can
  still be far more than `max_buffered_bytes`. A GOAWAY whose debug data would
  carry the queued output past that limit is refused with `GHTTP_ERR_LIMIT`
  and nothing is sent, as a header block the caller asks for is. It is not
  the peer-provoked output check, which ends the connection with
  ENHANCE_YOUR_CALM: the size is the caller's own argument, and ending the
  connection for it would send a second GOAWAY blaming the peer. A GOAWAY
  without debug data is always sent, whatever is queued: ending a connection
  is never refused for want of room.
- *Streams refused past the GOAWAY are not resets the client provoked.*
  Section 6.8 lets a server discard streams above the last id it named. They
  are still answered with REFUSED_STREAM, so the client knows to retry them,
  but they do not count toward `max_rst_per_interval`: a client whose requests
  were in flight when the second GOAWAY went out has done nothing abusive, and
  counting them would end the connection with ENHANCE_YOUR_CALM while the
  accepted streams are still finishing. The answers are still bounded, by the
  output limit.
- *Credit is returned only for a stream that existed.* The consume calls took
  any id they did not find as a stream that had closed, and returned OK, so a
  caller passing the wrong id (stream 0, a typo, an id it never received) was
  told the credit went back when nothing did. Stream 0 and an idle stream are
  now `GHTTP_ERR_INVALID`; a stream that existed and closed is still OK and
  returns nothing, since its connection credit went back when it closed.
  Even ids need no check of their own: push is never enabled, so an even id
  is always idle here.

## Connection credit and stream credit, returned apart (HTTP/2)

**Need.** HTTP/2 flow control is "used for both individual streams and the
connection as a whole" (RFC 9113 section 5.2), and when a receiver sends
WINDOW_UPDATE is its own choice (section 5.2.1). A server that returns credit
only when the application reads a body lets one slow reader hold the
connection window, and so stall every other stream on the connection. Section
5.2.2 names that case: flow control exists so a receiver "unable to process
data on one stream yet wants to continue to process other streams".

**Provided.** With `manual_flow_control`, `ghttp_h2_conn_consume_connection()`
returns a stream's octets to the connection window and
`ghttp_h2_conn_consume_stream()` to the stream's window.
`ghttp_h2_conn_consume()` does both, as it always did. A server returns
connection credit as it buffers a body and stream credit as the application
reads it; the unread body then holds only its own stream's window.

**Decisions.**

- *Two counts, independent.* Each stream keeps the octets whose connection
  credit, and whose stream credit, are still held. Each call is bounded by its
  own count, neither requires the other first, and `ghttp_h2_conn_consume()`
  needs both and changes nothing when either is short, so a refused call
  never returns half its credit.
- *The buffer is the caller's to bound.* Returning connection credit on
  buffering lets the peer send more on other streams, and a stream whose
  connection credit went back can still send up to its own window: the memory
  held for unread bodies is the caller's to cap, per stream and in all. The
  codec does not buffer bodies and cannot know the caller's budget.
- *A closed stream returns what it still held, and only that.* When a stream
  closes (ended, reset, refused), the connection credit it still held goes
  back, so the connection window never leaks; credit already returned is not
  returned twice.
- *Batched as before.* Credit still goes out as WINDOW_UPDATE frames batched
  until at least half a window is owed, separately for the connection and for
  each stream, and none is sent for a stream the peer has ended.
- *The fuzzer holds credit, and checks the books after every event.* The h2
  harness returns credit by a policy chosen from each stream's id: both at
  once in one call or two, the connection's at once and the stream's across
  the next event, or both held until the stream ends or the run does, so
  credit is held across later DATA, a SETTINGS acknowledgment that moves the
  windows, END_STREAM, RST_STREAM and the stream's close. After every event it
  checks that window, credit not yet sent and credit held add up to what was
  configured, at the connection and at each stream the peer has not ended,
  and that the stream credit the codec holds is what the application holds.
  The counts are read through an internal accessor, not the public API.
- *The committed corpora are replayed by `make test`.* `fuzz-replay` builds
  every harness with the ordinary compiler and warning flags, against the
  archive, with a small standalone driver in place of libFuzzer, and feeds
  each committed corpus file through it once; a corpus with no files fails.
  So a harness's invariants run under the compiler that decides, every
  commit, and an input a fuzzer once found stays a test. The instrumented
  libFuzzer build (`make fuzz`, clang) stays the tool for campaigns.

## A header section that is too large (HTTP/2)

**Need.** A server advertises SETTINGS_MAX_HEADER_LIST_SIZE, which is only
advisory (RFC 9113 section 10.5.1): an honest client may exceed it, with one
request, on a connection that carries many others. Ending the connection for it
loses them all.

**Provided.** The decoder goes on to the end of the block and keeps its table
exact. In a response or a trailer section the connection reports a stream error
ENHANCE_YOUR_CALM. A server's request is different: the stream is opened and
reported with `header_list_too_large` set, nothing of the request is kept
(`ghttp_h2_conn_request()` returns NULL), and the caller answers it with a 431
(RFC 9110 section 5.4) and resets the stream if the request is not complete.
What the caller answers it counts, as it counts any refusal.

**Decisions.**

- *Cookie crumbs have a count of their own.* Browsers send one `cookie` field
  per cookie (RFC 9113 section 8.2.3), so counting them as fields refuses
  honest requests to a site with many cookies, and not counting them leaves the
  number of fields unbounded but for the list size. `max_cookie_fields` is
  256; the octets count in the list either way.
- *The field count is treated as the list size is.* Both measure what the
  application would have been handed; neither affects the compression state.
- *What ends the connection is what would have to be buffered or decoded
  without bound:* one field, the encoded block and the number of frames it is
  in.
- *The peer pays for each one.* Decoding to the end of a block costs more than
  stopping, so every oversize block counts toward the per-interval reset
  budget, including one on a stream that is already closed.

## What the peer has not finished (HTTP/2)

**Need.** A server bounds how long the preface, the first SETTINGS, a header
block and a frame may take to arrive. The codec holds a partial frame itself,
and no event reports it.

**Provided.** `ghttp_h2_conn_pending()` names what is incomplete, its stream,
and the octets of it received.

**Decisions.**

- *The connection still has no clock.* It says what is pending; the caller
  says for how long it may be.
- *The offset in the input identifies it.* A caller that looks after each read
  would otherwise take a busy peer, whose every read ends inside a frame, for
  one frame that never ends.
- *The octets of a partial DATA frame are counted,* so that a rate bound on a
  request body sees a slow 16 KiB frame advancing.

## Refusals the application makes (HTTP/2)

**Need.** The rapid-reset limit counts resets. A peer can also make a server
reset streams, or answer requests it will not serve, by sending requests past
the server's own bounds or by letting them stall (CVE-2025-8671). Only the
application knows which of its resets the peer provoked.

**Provided.** `ghttp_h2_conn_refuse_stream()` resets and counts,
`ghttp_h2_conn_count_refusal()` counts a refusal made some other way, and
`ghttp_h2_conn_reset_stream()` stays uncounted.

**Decisions.**

- *One count.* The peer's resets, the connection's own and the application's
  share `max_rst_per_interval`, so no mix of them gets more than the limit.

## Nothing received is left outside the allocator

**Need.** Credentials and messages must not stay in memory. An allocator that
overwrites what it frees reaches every block, and
nothing on a thread's stack: the WebSocket codec unmasks through a 512-octet
piece there and inflates through one of 8 KiB, and the last of each stayed until
some later call happened to write over it.

**Provided.** The contract in `allocator.h`: what was received, what was decoded
from it and what is given to be sent is in the allocator's blocks and nowhere
else once a call has returned.

**Decisions.**

- *Every way out, by having one.* The function that owns a piece passes it to
  the one that does the work and overwrites it when that returns, so an error
  cannot go around it.
- *What was used, not the array.* The work reports the most octets it ever put
  in the piece, and that many are overwritten, once a call. A 20-octet message
  pays for 20. The decompressor may write a few octets past what it reports,
  because it copies in whole words; 64 more are covered for that, and on an
  error, everything it was given.
- *An unmasked payload is not copied.* A client reads the server's frames where
  the caller has them, so there is no piece.
- *What is sent counts too*: the piece a client masks through (its key goes in
  the same frame, so masked is not hidden), the compressor's, a Close's reason,
  and a field name lowered for HTTP/2.
- *An HTTP/2 frame points into the input*, which is the allocator's; only the 8
  octets of a PING are copied, and that copy is overwritten when the frame has
  been dealt with.
- *`gsec_wipe()`* does the overwriting; the compiler cannot remove it.
- *The default allocator overwrites* (cutil's `gcu_allocator_wiping()`), so an
  application is covered without asking. It costs a size held before each block,
  a copy every time a block grows, and a write over each block freed. An
  application that does not want that passes `gcu_allocator_default()`.
- *Reused storage is not cleared between messages.* The allocator sees the block
  when it grows, is trimmed or is destroyed, and an application that wants a
  message gone sooner ends the connection. Clearing every buffer on reuse would
  charge every message of every application for it.

The test puts a secret through each codec on a stack of the test's own and then
searches the whole process's memory for it. It found one more place: with lazy
binding, the first call of a function in another library has the dynamic linker
save the vector registers on the stack, and what a copy had left in them with
it. So this library is linked `-z now`, as compress and security are, and
`check-harden` reads the built library to see that it is. The flag is one
object's: a program's own calls, and a library linked otherwise, are still bound
late, and `allocator.h` says so.

## Reference containers

The container engine, not the gate, owns a running reference, so a gate that is
killed would leave it running. Each container therefore runs with `--init`,
its command under `timeout --signal=KILL`, and `tools/oracle/lifetime.py`
removes by name the ones a gate registered when it exits or gets SIGTERM or
SIGINT. `make test` checks without an engine that the two safeguards' plants
still apply; `make check-container-lifetime` kills a harness holding a
container, requires the container to go, and removes each safeguard in turn to
see that control fail.
