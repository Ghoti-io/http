/**
 * @file
 *
 * Every GHTTP_Limits field: the input at the bound is accepted, one past it
 * is GHTTP_ERR_LIMIT, nothing is truncated, and the answer is the same
 * however the input is split.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

using namespace ghttptest;

namespace {

/** Run whole and byte by byte; the two must agree, and the result is returned. */
Outcome both(const std::string & s, const Options & o) {
  Outcome whole = run(s, o);
  Outcome bytes = run(by_bytes(s), o);
  EXPECT_EQ(whole, bytes) << "split-dependent result for a limit";
  return whole;
}

Options with(void (*set)(GHTTP_Limits &, size_t), size_t v) {
  Options o;
  set(o.limits, v);
  return o;
}

std::string post(const std::string & body_headers, const std::string & body) {
  return crlf("POST / HTTP/1.1\nHost: h\n" + body_headers + "\n\n") + body;
}

} // namespace

TEST(Limits, HeadBytesCountsEverythingThroughTheFinalEmptyLine) {
  std::string s = get();
  Options at = with([](GHTTP_Limits & l, size_t v) { l.max_head_bytes = v; }, s.size());
  Outcome ok = both(s, at);
  EXPECT_EQ(ok.result, GHTTP_OK);
  EXPECT_EQ(ok.msgs.size(), 1u);
  Options under = with([](GHTTP_Limits & l, size_t v) { l.max_head_bytes = v; }, s.size() - 1);
  Outcome over = both(s, under);
  EXPECT_EQ(over.result, GHTTP_ERR_LIMIT);
  EXPECT_TRUE(over.msgs.empty()) << "no head is reported past the cap";
}

TEST(Limits, HeadBytesAlsoCountsEmptyLinesBeforeTheRequestLine) {
  std::string s = "\r\n\r\n" + get();
  Options at = with([](GHTTP_Limits & l, size_t v) { l.max_head_bytes = v; }, s.size());
  EXPECT_EQ(both(s, at).result, GHTTP_OK);
  Options under = with([](GHTTP_Limits & l, size_t v) { l.max_head_bytes = v; }, s.size() - 1);
  EXPECT_EQ(both(s, under).result, GHTTP_ERR_LIMIT);
  // An endless run of empty lines is bounded, not a way to hold a connection.
  std::string empties;
  for (int i = 0; i < 200; i++) {
    empties += "\r\n";
  }
  Options small = with([](GHTTP_Limits & l, size_t v) { l.max_head_bytes = v; }, 100);
  EXPECT_EQ(both(empties, small).result, GHTTP_ERR_LIMIT);
}

TEST(Limits, LineLengthBoundsTheStartLineAndEachFieldLine) {
  // Start line "GET /<pad> HTTP/1.1".
  for (size_t pad : {0u, 1u, 50u}) {
    std::string target = "/" + std::string(pad, 'a');
    std::string line = "GET " + target + " HTTP/1.1";
    std::string s = line + "\r\nHost: h\r\n\r\n";
    Options at = with([](GHTTP_Limits & l, size_t v) { l.max_line_length = v; }, line.size());
    EXPECT_EQ(both(s, at).result, GHTTP_OK) << pad;
    Options under = with([](GHTTP_Limits & l, size_t v) { l.max_line_length = v; }, line.size() - 1);
    EXPECT_EQ(both(s, under).result, GHTTP_ERR_LIMIT) << pad;
  }
  std::string field = "X: " + std::string(40, 'v');
  std::string s = "GET / HTTP/1.1\r\nHost: h\r\n" + field + "\r\n\r\n";
  Options at = with([](GHTTP_Limits & l, size_t v) { l.max_line_length = v; }, field.size());
  EXPECT_EQ(both(s, at).result, GHTTP_OK);
  Options under = with([](GHTTP_Limits & l, size_t v) { l.max_line_length = v; }, field.size() - 1);
  EXPECT_EQ(both(s, under).result, GHTTP_ERR_LIMIT);
}

TEST(Limits, LineLengthIsCheckedBeforeTheLineEnds) {
  // A line that never ends must stop at the cap, not at the end of input.
  Options o = with([](GHTTP_Limits & l, size_t v) { l.max_line_length = v; }, 16);
  Outcome r = both("GET /" + std::string(1000, 'a'), o);
  EXPECT_EQ(r.result, GHTTP_ERR_LIMIT);
}

TEST(Limits, HeaderCountBoundsTheFieldsAndNotTheStartLine) {
  std::string s = "GET / HTTP/1.1\r\nHost: h\r\nA: 1\r\nB: 2\r\n\r\n";
  Options at = with([](GHTTP_Limits & l, size_t v) { l.max_header_count = v; }, 3);
  EXPECT_EQ(both(s, at).result, GHTTP_OK);
  Options under = with([](GHTTP_Limits & l, size_t v) { l.max_header_count = v; }, 2);
  EXPECT_EQ(both(s, under).result, GHTTP_ERR_LIMIT);
  Options none = with([](GHTTP_Limits & l, size_t v) { l.max_header_count = v; }, 0);
  EXPECT_EQ(both("GET / HTTP/1.0\r\n\r\n", none).result, GHTTP_OK);
  EXPECT_EQ(both("GET / HTTP/1.0\r\nA: 1\r\n\r\n", none).result, GHTTP_ERR_LIMIT);
}

TEST(Limits, ContentLengthOverTheBodyCapIsRefusedAtTheHead) {
  Options o = with([](GHTTP_Limits & l, size_t v) { l.max_body_bytes = v; }, 5);
  Outcome ok = both(post("Content-Length: 5", "hello"), o);
  EXPECT_EQ(ok.result, GHTTP_OK);
  EXPECT_EQ(ok.msgs[0].body, "hello");
  Outcome over = both(post("Content-Length: 6", "hello!"), o);
  EXPECT_EQ(over.result, GHTTP_ERR_LIMIT);
  EXPECT_TRUE(over.msgs.empty()) << "refused before the head is reported";
}

TEST(Limits, BodyCapDoesNotApplyToAHeadResponsesAdvertisedLength) {
  Options o = responses();
  o.limits.max_body_bytes = 5;
  o.methods = {"HEAD"};
  EXPECT_EQ(both(crlf("HTTP/1.1 200 OK\nContent-Length: 1000000\n\n"), o).result,
      GHTTP_OK);
}

TEST(Limits, ChunkedBodyTotalIsCappedAndNeverTruncated) {
  Options o = with([](GHTTP_Limits & l, size_t v) { l.max_body_bytes = v; }, 6);
  std::string h = "Transfer-Encoding: chunked";
  Outcome ok = both(post(h, "3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"), o);
  EXPECT_EQ(ok.result, GHTTP_OK);
  EXPECT_EQ(ok.msgs[0].body, "abcdef");
  Outcome over = both(post(h, "3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n"), o);
  EXPECT_EQ(over.result, GHTTP_ERR_LIMIT);
  ASSERT_EQ(over.msgs.size(), 1u);
  EXPECT_FALSE(over.msgs[0].ended);
  EXPECT_EQ(over.msgs[0].body, "abc")
      << "bytes delivered before the refusal are exactly those before the chunk";
}

TEST(Limits, ChunkSizeIsCappedByTheDeclaredSizeBeforeAnyOfItIsRead) {
  Options o = with([](GHTTP_Limits & l, size_t v) { l.max_chunk_size = v; }, 4);
  std::string h = "Transfer-Encoding: chunked";
  EXPECT_EQ(both(post(h, "4\r\nabcd\r\n0\r\n\r\n"), o).result, GHTTP_OK);
  Outcome over = both(post(h, "5\r\n"), o);
  EXPECT_EQ(over.result, GHTTP_ERR_LIMIT);
  EXPECT_EQ(both(post(h, "ffffffffffffffff\r\n"), o).result, GHTTP_ERR_LIMIT);
  EXPECT_EQ(both(post(h, "10000000000000000\r\n"), o).result, GHTTP_ERR_LIMIT)
      << "a size beyond 64 bits does not wrap to something small";
  EXPECT_EQ(both(post(h, "00000000000000000000000000000004\r\nabcd\r\n0\r\n\r\n"),
                Options())
                .result,
      GHTTP_OK)
      << "leading zeros are not a size";
}

TEST(Limits, ChunkSizeLineLengthCountsTheExtensions) {
  Options o = with([](GHTTP_Limits & l, size_t v) { l.max_line_length = v; }, 10);
  std::string h = "Transfer-Encoding: chunked";
  Options wide;
  wide.limits.max_line_length = 4000;
  std::string ext(3000, 'e');
  EXPECT_EQ(both(post(h, "1;" + ext + "\r\nx\r\n0\r\n\r\n"), wide).result, GHTTP_OK);
  wide.limits.max_line_length = 2999;
  EXPECT_EQ(both(post(h, "1;" + ext + "\r\nx\r\n0\r\n\r\n"), wide).result,
      GHTTP_ERR_LIMIT);
  wide.limits.max_line_length = 3002;
  EXPECT_EQ(both(post(h, "1;" + ext + "\r\nx\r\n0\r\n\r\n"), wide).result, GHTTP_OK);
  wide.limits.max_line_length = 3001;
  EXPECT_EQ(both(post(h, "1;" + ext + "\r\nx\r\n0\r\n\r\n"), wide).result,
      GHTTP_ERR_LIMIT);
}

TEST(Limits, TrailerBytesAndCountAreCappedSeparatelyFromTheHead) {
  std::string h = "Transfer-Encoding: chunked";
  std::string trailers = "T1: a\r\nT2: b\r\n\r\n";
  std::string s = post(h, "0\r\n" + trailers);
  Options at;
  at.limits.max_trailer_bytes = trailers.size();
  EXPECT_EQ(both(s, at).result, GHTTP_OK);
  at.limits.max_trailer_bytes = trailers.size() - 1;
  EXPECT_EQ(both(s, at).result, GHTTP_ERR_LIMIT);
  Options count;
  count.limits.max_trailer_count = 2;
  EXPECT_EQ(both(s, count).result, GHTTP_OK);
  count.limits.max_trailer_count = 1;
  EXPECT_EQ(both(s, count).result, GHTTP_ERR_LIMIT);
  Options zero;
  zero.limits.max_trailer_count = 0;
  zero.limits.max_trailer_bytes = 2;
  EXPECT_EQ(both(post(h, "0\r\n\r\n"), zero).result, GHTTP_OK);
  // The final empty line counts, so below 2 no chunked message passes, even
  // one without trailers (core.h says so; zero allows none, as everywhere).
  for (size_t n : {0u, 1u}) {
    zero.limits.max_trailer_bytes = n;
    Outcome r = both(post(h, "0\r\n\r\n"), zero);
    EXPECT_EQ(r.result, GHTTP_ERR_LIMIT) << n;
    EXPECT_EQ(r.part, GHTTP_LIMIT_PART_TRAILER_SECTION) << n;
    EXPECT_EQ(r.cap, GHTTP_LIMIT_MAX_TRAILER_BYTES) << n;
  }
}

TEST(Limits, ACloseDelimitedBodyIsCappedAndDeliveredUpToTheCapOnly) {
  Options o = responses();
  o.limits.max_body_bytes = 8;
  Outcome ok = both(crlf("HTTP/1.1 200 OK\n\n") + "12345678", o);
  EXPECT_EQ(ok.result, GHTTP_OK);
  EXPECT_EQ(ok.msgs[0].body, "12345678");
  Outcome over = both(crlf("HTTP/1.1 200 OK\n\n") + "123456789", o);
  EXPECT_EQ(over.result, GHTTP_ERR_LIMIT);
  ASSERT_EQ(over.msgs.size(), 1u);
  EXPECT_EQ(over.msgs[0].body, "12345678")
      << "the body stops at the bound however the input was split";
}

TEST(Limits, ALimitErrorIsStickyAndNothingFurtherIsReported) {
  GHTTP_Parser * p = nullptr;
  GHTTP_Limits l;
  ghttp_limits_default(&l);
  l.max_header_count = 0;
  ASSERT_EQ(ghttp_parser_create(GHTTP_PARSE_REQUEST, &l, nullptr, &p), GHTTP_OK);
  std::string bad = "GET / HTTP/1.0\r\nA: 1\r\n\r\n";
  size_t used;
  GHTTP_Event ev;
  EXPECT_EQ(ghttp_parser_feed(p, bad.data(), bad.size(), &used, &ev),
      GHTTP_ERR_LIMIT);
  std::string good = "GET / HTTP/1.0\r\n\r\n";
  EXPECT_EQ(ghttp_parser_feed(p, good.data(), good.size(), &used, &ev),
      GHTTP_ERR_LIMIT);
  ghttp_parser_destroy(p);
}

TEST(Limits, EveryZeroLimitRefusesItsQuantityAndNothingElse) {
  std::string s = get() + post("Content-Length: 1", "x");
  Options o;
  o.limits.max_body_bytes = 0;
  Outcome r = both(s, o);
  EXPECT_EQ(r.result, GHTTP_ERR_LIMIT);
  ASSERT_EQ(r.msgs.size(), 1u) << "the first request has no body and is fine";
}

TEST(Limits, SmallLimitsNeverMakeTheResultDependOnTheSplit) {
  // Sweep each cap from zero through a little past what a fixture needs.
  std::string s = crlf("POST /p HTTP/1.1\nHost: h\nTransfer-Encoding: chunked\n\n")
      + "3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nT: v\r\n\r\n";
  for (size_t v = 0; v < 120; v++) {
    for (int field = 0; field < 7; field++) {
      Options o;
      GHTTP_Limits & l = o.limits;
      switch (field) {
        case 0: l.max_head_bytes = v; break;
        case 1: l.max_line_length = v; break;
        case 2: l.max_header_count = v; break;
        case 3: l.max_trailer_bytes = v; break;
        case 4: l.max_trailer_count = v; break;
        case 5: l.max_body_bytes = v; break;
        case 6: l.max_chunk_size = v; break;
      }
      Outcome whole = run(s, o);
      for (size_t cut = 1; cut < s.size(); cut++) {
        Outcome split = run(split_at(s, cut), o);
        ASSERT_EQ(whole, split) << "field " << field << " limit " << v << " cut " << cut;
      }
      ASSERT_EQ(whole, run(by_bytes(s), o)) << "field " << field << " limit " << v;
    }
  }
}

// ---------------------------------------------------------------------------
// Which limit and where (ghttp_parser_limit_part, ghttp_parser_limit_cap).
// RFC 9112 section 3 asks 414 for a long target and 501 for a long method;
// RFC 9110 section 5.4 a 4xx for a field section; RFC 9112 section 7.1.1 a
// 4xx for chunk extensions; RFC 9110 section 15.5.14 413 for a body. A server
// can only answer each with its status if the parser says which part it was.
// ---------------------------------------------------------------------------

namespace {

Options line(size_t v) {
  return with([](GHTTP_Limits & l, size_t n) { l.max_line_length = n; }, v);
}

Options head(size_t v) {
  return with([](GHTTP_Limits & l, size_t n) { l.max_head_bytes = n; }, v);
}

/** Refused as a limit, at @p part, for @p cap, whole and byte by byte alike. */
void expect_part(const std::string & s, const Options & o, GHTTP_LimitPart part,
    GHTTP_LimitCap cap) {
  Outcome r = both(s, o);
  EXPECT_EQ(r.result, GHTTP_ERR_LIMIT) << s;
  EXPECT_EQ(r.part, part) << s;
  EXPECT_EQ(r.cap, cap) << s;
}

const std::string chunked = "Transfer-Encoding: chunked";

} // namespace

TEST(LimitPart, ALongMethodIsTheMethod_Rfc9112_3) {
  // "ABCDEFGHI" alone passes a line of 8.
  expect_part("ABCDEFGHI / HTTP/1.1\r\nHost: h\r\n\r\n", line(8),
      GHTTP_LIMIT_PART_METHOD, GHTTP_LIMIT_MAX_LINE_LENGTH);
  // A method with no space at all, cut at the cap before the line ends.
  expect_part(std::string(100, 'M'), line(16), GHTTP_LIMIT_PART_METHOD,
      GHTTP_LIMIT_MAX_LINE_LENGTH);
  // The method fills the line and its space is one past: still the method's.
  expect_part("ABCDEFGH / HTTP/1.1\r\nHost: h\r\n\r\n", line(8),
      GHTTP_LIMIT_PART_METHOD, GHTTP_LIMIT_MAX_LINE_LENGTH);
  // The head cap reached inside the method is reported there too.
  expect_part("ABCDEFGHI / HTTP/1.1\r\nHost: h\r\n\r\n", head(5),
      GHTTP_LIMIT_PART_METHOD, GHTTP_LIMIT_MAX_HEAD_BYTES);
}

TEST(LimitPart, ALongTargetIsTheTarget_Rfc9112_3) {
  std::string s = "GET /" + std::string(40, 'a') + " HTTP/1.1\r\nHost: h\r\n\r\n";
  expect_part(s, line(20), GHTTP_LIMIT_PART_TARGET, GHTTP_LIMIT_MAX_LINE_LENGTH);
  expect_part(s, head(20), GHTTP_LIMIT_PART_TARGET, GHTTP_LIMIT_MAX_HEAD_BYTES);
  // The first byte past the method's space is the target's.
  expect_part("GET /x HTTP/1.1\r\nHost: h\r\n\r\n", line(4),
      GHTTP_LIMIT_PART_TARGET, GHTTP_LIMIT_MAX_LINE_LENGTH);
  // "GET /aaaaa" is ten: the space after it is the target's.
  expect_part("GET /aaaaa HTTP/1.1\r\nHost: h\r\n\r\n", line(10),
      GHTTP_LIMIT_PART_TARGET, GHTTP_LIMIT_MAX_LINE_LENGTH);
  // One more and the target fits with its space: the version is over.
  expect_part("GET /aaaaa HTTP/1.1\r\nHost: h\r\n\r\n", line(11),
      GHTTP_LIMIT_PART_START_LINE, GHTTP_LIMIT_MAX_LINE_LENGTH);
}

// The method ends at the first SP and the target begins after it: SPs before
// any target byte are the (empty) target's, so a long target after two SPs
// is still a 414. A line that begins with SP has no method; it is never a
// target.
TEST(LimitPart, TheFirstSpEndsTheMethodAndALineBeginningWithSpIsTheStartLine) {
  std::string two = "GET  /" + std::string(30, 'a') + " HTTP/1.1\r\nHost: h\r\n\r\n";
  expect_part(two, line(20), GHTTP_LIMIT_PART_TARGET, GHTTP_LIMIT_MAX_LINE_LENGTH);
  expect_part(two, head(20), GHTTP_LIMIT_PART_TARGET, GHTTP_LIMIT_MAX_HEAD_BYTES);
  // Only SPs after the method: still the target.
  expect_part("GET" + std::string(30, ' '), line(20), GHTTP_LIMIT_PART_TARGET,
      GHTTP_LIMIT_MAX_LINE_LENGTH);
  // The SP after a non-empty target ends it; the version is the start line.
  expect_part("GET  /x HTTP/1.1\r\n", line(10), GHTTP_LIMIT_PART_START_LINE,
      GHTTP_LIMIT_MAX_LINE_LENGTH);
  // A leading SP: every byte of the line, the would-be method included.
  std::string lead = " GET /" + std::string(30, 'a') + " HTTP/1.1\r\n";
  for (size_t n : {0u, 1u, 3u, 4u, 5u, 20u}) {
    expect_part(lead, line(n), GHTTP_LIMIT_PART_START_LINE,
        GHTTP_LIMIT_MAX_LINE_LENGTH);
  }
  expect_part(lead, head(3), GHTTP_LIMIT_PART_START_LINE,
      GHTTP_LIMIT_MAX_HEAD_BYTES);
  // Without a limit both are malformed request lines.
  EXPECT_EQ(both("GET  /x HTTP/1.1\r\nHost: h\r\n\r\n", Options()).result,
      GHTTP_ERR_CORRUPT);
  EXPECT_EQ(both(" GET / HTTP/1.1\r\nHost: h\r\n\r\n", Options()).result,
      GHTTP_ERR_CORRUPT);
}

TEST(LimitPart, TheVersionEmptyLinesBeforeAndAStatusLineAreTheStartLine) {
  std::string req = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  expect_part(req, line(13), GHTTP_LIMIT_PART_START_LINE,
      GHTTP_LIMIT_MAX_LINE_LENGTH);
  // The CRLF that ends the request line, under the head cap.
  expect_part(req, head(15), GHTTP_LIMIT_PART_START_LINE,
      GHTTP_LIMIT_MAX_HEAD_BYTES);
  // Empty lines a server skips before the request line (RFC 9112 section 2.2).
  expect_part("\r\n\r\n\r\n" + req, head(5), GHTTP_LIMIT_PART_START_LINE,
      GHTTP_LIMIT_MAX_HEAD_BYTES);
  Options r = responses();
  r.limits.max_line_length = 10;
  expect_part(crlf("HTTP/1.1 200 OK\n\n"), r, GHTTP_LIMIT_PART_START_LINE,
      GHTTP_LIMIT_MAX_LINE_LENGTH);
}

TEST(LimitPart, AFieldLineTheCountAndTheFinalEmptyLineAreTheFieldSection_Rfc9110_5_4) {
  std::string s = "GET / HTTP/1.1\r\nHost: h\r\nX: " + std::string(40, 'v')
      + "\r\n\r\n";
  expect_part(s, line(30), GHTTP_LIMIT_PART_FIELD_SECTION,
      GHTTP_LIMIT_MAX_LINE_LENGTH);
  Options count = with(
      [](GHTTP_Limits & l, size_t n) { l.max_header_count = n; }, 1);
  expect_part(s, count, GHTTP_LIMIT_PART_FIELD_SECTION,
      GHTTP_LIMIT_MAX_HEADER_COUNT);
  // Everything but the last byte fits: the final empty line is the section's.
  expect_part(s, head(s.size() - 1), GHTTP_LIMIT_PART_FIELD_SECTION,
      GHTTP_LIMIT_MAX_HEAD_BYTES);
  // The first byte of the first field line.
  expect_part(s, head(16), GHTTP_LIMIT_PART_FIELD_SECTION,
      GHTTP_LIMIT_MAX_HEAD_BYTES);
}

TEST(LimitPart, AContentLengthAChunkAndACloseDelimitedBodyAreTheBody_Rfc9110_15_5_14) {
  Options o = with([](GHTTP_Limits & l, size_t n) { l.max_body_bytes = n; }, 5);
  expect_part(post("Content-Length: 6", "hello!"), o, GHTTP_LIMIT_PART_BODY,
      GHTTP_LIMIT_MAX_BODY_BYTES);
  // Too large for 64 bits: past any cap, reported as the body cap.
  expect_part(post("Content-Length: 99999999999999999999", ""), Options(),
      GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  expect_part(post(chunked, "3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"), o,
      GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  // A chunk over the chunk cap and the body cap both is the body's (413).
  Options both_caps = o;
  both_caps.limits.max_chunk_size = 4;
  expect_part(post(chunked, "6\r\nabcdef\r\n0\r\n\r\n"), both_caps,
      GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  Options r = responses();
  r.limits.max_body_bytes = 5;
  expect_part(crlf("HTTP/1.1 200 OK\n\n") + "123456", r, GHTTP_LIMIT_PART_BODY,
      GHTTP_LIMIT_MAX_BODY_BYTES);
}

TEST(LimitPart, TheSizeOfAChunkIsTheChunkSize) {
  Options o = with([](GHTTP_Limits & l, size_t n) { l.max_chunk_size = n; }, 4);
  expect_part(post(chunked, "5\r\nabcde\r\n0\r\n\r\n"), o,
      GHTTP_LIMIT_PART_CHUNK_SIZE, GHTTP_LIMIT_MAX_CHUNK_SIZE);
  // Lines of 30 hold every line of the head ("Transfer-Encoding: chunked" is
  // the longest), so only the chunk-size line can break them.
  // Leading zeros longer than a line.
  expect_part(post(chunked, std::string(40, '0') + "1\r\nx\r\n0\r\n\r\n"),
      line(30), GHTTP_LIMIT_PART_CHUNK_SIZE, GHTTP_LIMIT_MAX_LINE_LENGTH);
  // Thirty digits fill the line; the ";" that ends them is the size's.
  expect_part(post(chunked, std::string(29, '0') + "1;e\r\nx\r\n0\r\n\r\n"),
      line(30), GHTTP_LIMIT_PART_CHUNK_SIZE, GHTTP_LIMIT_MAX_LINE_LENGTH);
}

// A declared size too large for 64 bits is past every cap, the body's
// included, so it is the body's limit (413) wherever it is declared: as a
// chunk over both caps is, and as a Content-Length is.
TEST(LimitPart, ASizeBeyond64BitsIsTheBodyInAChunkAndInAContentLength) {
  Options none = Options();
  none.limits.max_body_bytes = UINT64_MAX;
  none.limits.max_chunk_size = UINT64_MAX;
  // Seventeen hex digits: refused at the seventeenth, before the line ends.
  expect_part(post(chunked, "10000000000000000\r\n"), none,
      GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  expect_part(post(chunked, "1\r\nx\r\nfffffffffffffffff\r\n"), none,
      GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  // 2^64, and 2^64 - 1 which fits but is past every body cap but the last.
  expect_part(post("Content-Length: 18446744073709551616", ""), none,
      GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  expect_part(post("Content-Length: 18446744073709551615", ""), Options(),
      GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  // Sixteen digits fit in 64 bits: then it is the ordinary chunk cap.
  Options small = Options();
  small.limits.max_body_bytes = UINT64_MAX;
  expect_part(post(chunked, "ffffffffffffffff\r\n"), small,
      GHTTP_LIMIT_PART_CHUNK_SIZE, GHTTP_LIMIT_MAX_CHUNK_SIZE);
}

// RFC 9110 section 8.6: Content-Length members that disagree are an invalid
// field (400). That is decided before any member's size is: a disagreement
// in which one member is too large to count is still corrupt, in either
// order and across field lines, and never a 413.
TEST(ContentLength, MembersThatDisagreeAreCorruptEvenWhenOneOverflows_Rfc9110_8_6) {
  const std::string big = "18446744073709551616";
  for (const std::string & h : {
           "Content-Length: 5, " + big,
           "Content-Length: " + big + ", 5",
           "Content-Length: 0, " + big,
           "Content-Length: " + big + ", 0",
           "Content-Length: " + big + ", " + big + "0",
           "Content-Length: 5\nContent-Length: " + big,
           "Content-Length: " + big + "\nContent-Length: 5"}) {
    Outcome r = both(post(h, ""), Options());
    EXPECT_EQ(r.result, GHTTP_ERR_CORRUPT) << h;
    EXPECT_EQ(r.part, GHTTP_LIMIT_PART_NONE) << h;
  }
  // Members that agree are one value, however large and however written.
  expect_part(post("Content-Length: " + big + ", 0" + big, ""), Options(),
      GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  expect_part(post("Content-Length: " + big + "\nContent-Length: " + big, ""),
      Options(), GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  Outcome same = both(post("Content-Length: 007, 7, 0007", "abcdefg"), Options());
  EXPECT_EQ(same.result, GHTTP_OK);
  ASSERT_EQ(same.msgs.size(), 1u);
  Outcome zeros = both(post("Content-Length: 0, 000", ""), Options());
  EXPECT_EQ(zeros.result, GHTTP_OK);
}

// RFC 9112 section 6.3: a response to HEAD, a 1xx, 204 or 304 ends with its
// head whatever its Content-Length says, so a length too large to count
// frames nothing and is no limit. Its syntax is still checked.
TEST(ContentLength, ALengthThatFramesNoBodyIsNotALimit_Rfc9112_6_3) {
  for (const char * status : {"204 No Content", "304 Not Modified"}) {
    for (const char * cl : {"18446744073709551616", "18446744073709551615",
             "99999999999999999999999999"}) {
      std::string s = crlf(std::string("HTTP/1.1 ") + status
          + "\nContent-Length: " + cl + "\n\n");
      Outcome r = both(s, responses());
      EXPECT_EQ(r.result, GHTTP_OK) << s;
      EXPECT_EQ(r.msgs.size(), 1u) << s;
    }
    std::string bad = crlf(std::string("HTTP/1.1 ") + status
        + "\nContent-Length: 1x\n\n");
    EXPECT_EQ(both(bad, responses()).result, GHTTP_ERR_CORRUPT) << bad;
    std::string split = crlf(std::string("HTTP/1.1 ") + status
        + "\nContent-Length: 5, 18446744073709551616\n\n");
    EXPECT_EQ(both(split, responses()).result, GHTTP_ERR_CORRUPT) << split;
  }
  Options head = responses();
  head.methods = {"HEAD"};
  std::string s = crlf("HTTP/1.1 200 OK\nContent-Length: 18446744073709551616\n\n");
  Outcome r = both(s, head);
  EXPECT_EQ(r.result, GHTTP_OK);
  EXPECT_EQ(r.msgs.size(), 1u);
  // The same response to a GET is framed by it, and past every cap.
  Options get = responses();
  get.methods = {"GET"};
  expect_part(s, get, GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
}

TEST(LimitPart, ChunkExtensionsAreTheChunkExtension_Rfc9112_7_1_1) {
  // Lines of 30 hold every line of the head, as above.
  std::string ext = ";" + std::string(40, 'e');
  expect_part(post(chunked, "1" + ext + "\r\nx\r\n0\r\n\r\n"), line(30),
      GHTTP_LIMIT_PART_CHUNK_EXTENSION, GHTTP_LIMIT_MAX_LINE_LENGTH);
  // On the last chunk as well.
  expect_part(post(chunked, "1\r\nx\r\n0" + ext + "\r\n\r\n"), line(30),
      GHTTP_LIMIT_PART_CHUNK_EXTENSION, GHTTP_LIMIT_MAX_LINE_LENGTH);
  // The first extension byte after the ";".
  expect_part(post(chunked, std::string(28, '0') + "1;e\r\nx\r\n0\r\n\r\n"),
      line(30), GHTTP_LIMIT_PART_CHUNK_EXTENSION, GHTTP_LIMIT_MAX_LINE_LENGTH);
}

TEST(LimitPart, TrailerBytesCountAndLinesAreTheTrailerSection) {
  std::string trailers = "T1: a\r\nT2: " + std::string(30, 'b') + "\r\n\r\n";
  std::string s = post(chunked, "0\r\n" + trailers);
  Options bytes;
  bytes.limits.max_trailer_bytes = trailers.size() - 1;
  expect_part(s, bytes, GHTTP_LIMIT_PART_TRAILER_SECTION,
      GHTTP_LIMIT_MAX_TRAILER_BYTES);
  Options count;
  count.limits.max_trailer_count = 1;
  expect_part(s, count, GHTTP_LIMIT_PART_TRAILER_SECTION,
      GHTTP_LIMIT_MAX_TRAILER_COUNT);
  Options l;
  l.limits.max_line_length = 30;  // "Transfer-Encoding: chunked" fits
  expect_part(s, l, GHTTP_LIMIT_PART_TRAILER_SECTION,
      GHTTP_LIMIT_MAX_LINE_LENGTH);
}

TEST(LimitPart, NothingIsReportedWithoutALimitErrorAndItStaysWithTheError) {
  GHTTP_Parser * p = nullptr;
  EXPECT_EQ(ghttp_parser_limit_part(nullptr), GHTTP_LIMIT_PART_NONE);
  EXPECT_EQ(ghttp_parser_limit_cap(nullptr), GHTTP_LIMIT_NONE);
  GHTTP_Limits l;
  ghttp_limits_default(&l);
  l.max_line_length = 8;
  ASSERT_EQ(ghttp_parser_create(GHTTP_PARSE_REQUEST, &l, nullptr, &p), GHTTP_OK);
  EXPECT_EQ(ghttp_parser_limit_part(p), GHTTP_LIMIT_PART_NONE);
  size_t used;
  GHTTP_Event ev;
  std::string ok = "GET / HTTP/1.0\r\n\r\n";
  // A message that passes leaves nothing behind.
  GHTTP_Parser * q = nullptr;
  ASSERT_EQ(ghttp_parser_create(GHTTP_PARSE_REQUEST, nullptr, nullptr, &q), GHTTP_OK);
  EXPECT_EQ(ghttp_parser_feed(q, ok.data(), ok.size(), &used, &ev), GHTTP_OK);
  EXPECT_EQ(ghttp_parser_limit_part(q), GHTTP_LIMIT_PART_NONE);
  EXPECT_EQ(ghttp_parser_limit_cap(q), GHTTP_LIMIT_NONE);
  ghttp_parser_destroy(q);
  // A CORRUPT is not a limit.
  EXPECT_EQ(both("GET / HTTP/1.1\nHost: h\n\n", Options()).part,
      GHTTP_LIMIT_PART_NONE);
  // The part stays while the error does.
  std::string bad = "GET /abcdefgh HTTP/1.1\r\n";
  EXPECT_EQ(ghttp_parser_feed(p, bad.data(), bad.size(), &used, &ev),
      GHTTP_ERR_LIMIT);
  EXPECT_EQ(ghttp_parser_limit_part(p), GHTTP_LIMIT_PART_TARGET);
  EXPECT_EQ(ghttp_parser_feed(p, ok.data(), ok.size(), &used, &ev),
      GHTTP_ERR_LIMIT);
  EXPECT_EQ(ghttp_parser_limit_part(p), GHTTP_LIMIT_PART_TARGET);
  EXPECT_EQ(ghttp_parser_limit_cap(p), GHTTP_LIMIT_MAX_LINE_LENGTH);
  ghttp_parser_destroy(p);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
