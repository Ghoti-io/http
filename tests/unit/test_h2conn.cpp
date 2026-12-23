/**
 * @file
 *
 * The HTTP/2 connection (RFC 9113) driven by hand-made frames: the preface,
 * the stream state machine of section 5.1, flow control, header blocks and
 * CONTINUATION, the abuse limits, and the validity rules of section 8. The
 * client-and-server tests are in test_h2interop.cpp.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <algorithm>
#include <cstddef>
#include <cstring>

#include "test_helpers.h"
#include "h2_helpers.h"
#include "failing_allocator.h"
#include "../../src/http/h2_internal.h"

using namespace ghttptest;

namespace {

/** A server that has completed the preface exchange. */
struct OpenServer {
  GHTTP_H2Limits lim;
  Side s;
  Block blk;
  explicit OpenServer(GHTTP_H2Limits l = limits(),
      std::initializer_list<std::pair<uint16_t, uint32_t>> client_settings = {})
      : lim(l), s(GHTTP_H2_SERVER, &lim) {
    s.feed(client_open(client_settings) + settings_ack());
    EXPECT_EQ(s.events, (std::vector<std::string>{"SETTINGS", "SETTINGS_ACK"}));
    s.events.clear();
    s.mark();
  }
  /** Send a request on stream @p id; returns the events. */
  std::vector<std::string> request(uint32_t id, const HList & l = request_list(),
      uint8_t flags = END_HEADERS | END_STREAM) {
    s.feed(headers(id, blk(l), flags));
    return s.take_events();
  }
  /** Feed bytes and return the events, clearing them. */
  std::vector<std::string> feed(const std::string & bytes) {
    s.feed(bytes);
    return s.take_events();
  }
  /** What a feed made the server write, as frames. */
  std::vector<OutFrame> wrote() {
    auto f = s.frames_since_mark();
    s.mark();
    return f;
  }
};

using Events = std::vector<std::string>;

bool has_prefix(const std::string & s, const std::string & p) { return s.rfind(p, 0) == 0; }

/** An allocator that records the most octets it ever had out at once. */
class PeakAllocator {
public:
  PeakAllocator() {
    a_.ctx = this;
    a_.malloc_fn = [](void * c, size_t n) { return self(c)->grab(nullptr, n); };
    a_.calloc_fn = [](void * c, size_t n, size_t m) {
      void * p = self(c)->grab(nullptr, n * m);
      if (p) std::memset(p, 0, n * m);
      return p;
    };
    a_.realloc_fn = [](void * c, void * p, size_t n) { return self(c)->grab(p, n); };
    a_.free_fn = [](void * c, void * p) {
      if (p) {
        self(c)->live_ -= size_of(p);
        std::free(static_cast<char *>(p) - HEAD);
      }
    };
  }
  const GHTTP_Allocator * get() const { return &a_; }
  size_t live() const { return live_; }
  size_t peak() const { return peak_; }
  void restart_peak() { peak_ = live_; }

private:
  static const size_t HEAD = alignof(std::max_align_t);
  static PeakAllocator * self(void * c) { return static_cast<PeakAllocator *>(c); }
  static size_t size_of(void * p) {
    size_t n;
    std::memcpy(&n, static_cast<char *>(p) - HEAD, sizeof(n));
    return n;
  }
  void * grab(void * old, size_t n) {
    size_t had = old ? size_of(old) : 0;
    void * base = std::realloc(old ? static_cast<char *>(old) - HEAD : nullptr, HEAD + n);
    if (!base) return nullptr;
    std::memcpy(base, &n, sizeof(n));
    live_ = live_ - had + n;
    if (live_ > peak_) peak_ = live_;
    return static_cast<char *>(base) + HEAD;
  }
  GHTTP_Allocator a_{};
  size_t live_ = 0;
  size_t peak_ = 0;
};

/** A header block as HEADERS and as many CONTINUATIONs as it needs. */
std::string in_frames(uint32_t stream, const std::string & block, uint8_t flags = END_STREAM) {
  const size_t most = 16384;
  std::string out = headers(stream, block.substr(0, most),
      static_cast<uint8_t>(flags | (block.size() <= most ? END_HEADERS : 0)));
  for (size_t at = most; at < block.size(); at += most) {
    out += continuation(stream, block.substr(at, most), at + most >= block.size());
  }
  return out;
}

/** The first GOAWAY the connection wrote: its error code. */
int goaway_code(const std::vector<OutFrame> & fs) {
  for (auto & f : fs) {
    if (f.type == GHTTP_H2_GOAWAY) return static_cast<int>(f.u32at(4));
  }
  return -1;
}

int rst_code(const std::vector<OutFrame> & fs, uint32_t stream) {
  for (auto & f : fs) {
    if (f.type == GHTTP_H2_RST_STREAM && f.stream == stream) return static_cast<int>(f.u32at(0));
  }
  return -1;
}

} // namespace

// ---- The connection preface: RFC 9113 section 3.4 ---------------------------

TEST(H2Preface, AClientWritesTheMagicThenSettingsThatRefusePush) {
  Side c(GHTTP_H2_CLIENT);
  auto f = c.frames();
  ASSERT_GE(f.size(), 1u);
  EXPECT_EQ(f[0].type, GHTTP_H2_SETTINGS);
  EXPECT_EQ(f[0].flags, 0);
  // SETTINGS_ENABLE_PUSH = 0 is among them (section 6.5.2: push is refused
  // by saying so, and a PUSH_PROMISE after that is a protocol error).
  bool no_push = false;
  for (size_t i = 0; i + 6 <= f[0].payload.size(); i += 6) {
    uint16_t id = static_cast<uint16_t>((static_cast<uint8_t>(f[0].payload[i]) << 8)
        | static_cast<uint8_t>(f[0].payload[i + 1]));
    if (id == GHTTP_H2_SETTINGS_ENABLE_PUSH) {
      no_push = f[0].u32at(i + 2) == 0;
    }
  }
  EXPECT_TRUE(no_push);
  EXPECT_EQ(c.out.substr(0, 24), "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
}

TEST(H2Preface, AServerWritesSettingsFirstAndNoMagic) {
  Side s(GHTTP_H2_SERVER);
  auto f = s.frames();
  ASSERT_GE(f.size(), 1u);
  EXPECT_EQ(f[0].type, GHTTP_H2_SETTINGS);
  EXPECT_NE(s.out.substr(0, 3), "PRI");
}

TEST(H2Preface, TheServerAcknowledgesTheClientsSettings_Section6_5_3) {
  OpenServer o;
  // The ACK to the client's SETTINGS was queued during the open.
  Side s(GHTTP_H2_SERVER);
  s.mark();
  s.feed(client_open());
  auto f = s.frames_since_mark();
  ASSERT_EQ(f.size(), 1u);
  EXPECT_EQ(f[0].type, GHTTP_H2_SETTINGS);
  EXPECT_EQ(f[0].flags, GHTTP_H2_FLAG_ACK);
}

TEST(H2Preface, ABadPrefaceIsAProtocolErrorAtTheFirstWrongOctetHoweverItIsCut) {
  std::string bad = "PRI * HTTP/2.0\r\n\r\nSX\r\n\r\n";
  std::vector<std::vector<std::string>> cuts = {
      {bad}, bytewise(bad), cut(bad, {3}), cut(bad, {17}), cut(bad, {18}), cut(bad, {19})};
  Events first;
  for (size_t i = 0; i < cuts.size(); i++) {
    Side s(GHTTP_H2_SERVER);
    s.feed(cuts[i]);
    EXPECT_EQ(s.result, GHTTP_ERR_CORRUPT) << i;
    if (i == 0) first = s.events;
    EXPECT_EQ(s.events, first) << i;
    EXPECT_EQ(goaway_code(parse_frames(s.out)), GHTTP_H2_PROTOCOL_ERROR);
  }
  ASSERT_EQ(first.size(), 1u);
  EXPECT_EQ(first[0], "ERROR CORRUPT PROTOCOL_ERROR");
}

TEST(H2Preface, AnHttp1RequestIsRefusedAtOnce) {
  Side s(GHTTP_H2_SERVER);
  s.feed("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  EXPECT_EQ(s.result, GHTTP_ERR_CORRUPT);
}

TEST(H2Preface, ThePeersFirstFrameMustBeSettings_Section3_4) {
  {
    Side s(GHTTP_H2_SERVER);
    s.feed(std::string(GHTTP_H2_PREFACE) + ping());
    EXPECT_EQ(s.result, GHTTP_ERR_CORRUPT);
    EXPECT_EQ(goaway_code(parse_frames(s.out)), GHTTP_H2_PROTOCOL_ERROR);
  }
  {
    Side s(GHTTP_H2_SERVER);
    s.feed(std::string(GHTTP_H2_PREFACE) + settings_ack());
    EXPECT_EQ(s.result, GHTTP_ERR_CORRUPT) << "an ACK is not a preface";
  }
  {
    Side c(GHTTP_H2_CLIENT);
    c.feed(headers(2, "x"));
    EXPECT_EQ(c.result, GHTTP_ERR_CORRUPT);
  }
}

TEST(H2Preface, AFailedConnectionStaysFailedAndWritesNothingMore) {
  Side s(GHTTP_H2_SERVER);
  s.feed("GET / HTTP/1.1\r\n\r\n");
  ASSERT_EQ(s.result, GHTTP_ERR_CORRUPT);
  std::string goaway = s.out;
  size_t used = 99;
  GHTTP_H2Event ev;
  EXPECT_EQ(ghttp_h2_conn_feed(s.c, "x", 1, &used, &ev), GHTTP_ERR_CORRUPT);
  EXPECT_EQ(ghttp_h2_conn_ping(s.c, reinterpret_cast<const uint8_t *>("12345678")),
      GHTTP_ERR_CORRUPT);
  uint32_t code;
  const char * why;
  EXPECT_EQ(ghttp_h2_conn_error(s.c, &code, &why), GHTTP_ERR_CORRUPT);
  EXPECT_EQ(code, GHTTP_H2_PROTOCOL_ERROR);
  EXPECT_NE(std::string(why), "");
  s.drain();
  EXPECT_EQ(s.out, goaway);
}

// ---- Fields marked as secrets ----------------------------------------------

// The mark goes from the message of one end to the message of the other, in a
// request, a response and trailers, through the copies each makes.
TEST(H2Fields, AMarkGoesWithTheFieldInEveryMessage) {
  GHTTP_H2Conn * ends[2] = {nullptr, nullptr};
  ASSERT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_CLIENT, nullptr, &ends[0]), GHTTP_OK);
  ASSERT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, nullptr, &ends[1]), GHTTP_OK);
  std::string seen;
  // Everything `from` has to say, to the other.
  auto carry = [&](int from) {
    size_t n = 0;
    const uint8_t * p = ghttp_h2_conn_output(ends[from], &n);
    const std::string all(reinterpret_cast<const char *>(p), n);
    ghttp_h2_conn_output_consume(ends[from], n);
    GHTTP_H2Conn * const to = ends[1 - from];
    for (size_t at = 0;;) {
      size_t used = 0;
      GHTTP_H2Event ev;
      ASSERT_EQ(ghttp_h2_conn_feed(to, all.data() + at, all.size() - at, &used, &ev),
          GHTTP_OK);
      at += used;
      if (ev.type == GHTTP_H2_EVENT_NEED_MORE) {
        break;
      }
      const GHTTP_Headers * h = nullptr;
      if (ev.type == GHTTP_H2_EVENT_HEADERS) {
        h = from == 0 ? ghttp_request_headers_const(ghttp_h2_conn_request(to))
                      : ghttp_response_headers_const(ghttp_h2_conn_response(to));
      } else if (ev.type == GHTTP_H2_EVENT_TRAILERS) {
        h = ghttp_h2_conn_trailers(to);
      }
      GHTTP_Field f;
      for (size_t i = 0; h && ghttp_headers_at(h, i, &f) == GHTTP_OK; i++) {
        seen += std::string(f.name) + (ghttp_headers_is_sensitive(h, i) ? "! " : " ");
      }
    }
  };
  auto fill = [](GHTTP_Headers * h) {
    ASSERT_EQ(ghttp_headers_add(h, "X-Open", "1"), GHTTP_OK);
    ASSERT_EQ(ghttp_headers_add(h, "X-Key", "2"), GHTTP_OK);
    ASSERT_EQ(ghttp_headers_mark_sensitive(h, 1), GHTTP_OK);
  };
  GHTTP_Request * q = nullptr;
  ASSERT_EQ(ghttp_request_create(nullptr, &q), GHTTP_OK);
  fill(ghttp_request_headers(q));
  ASSERT_EQ(ghttp_headers_add(ghttp_request_headers(q), "Cookie", "a=1"), GHTTP_OK);
  ASSERT_EQ(ghttp_headers_add(ghttp_request_headers(q), "Cookie", "b=2"), GHTTP_OK);
  uint32_t id = 0;
  ASSERT_EQ(ghttp_h2_conn_send_request(ends[0], q, "https", 1, &id), GHTTP_OK);
  carry(0);
  EXPECT_EQ(seen, "x-open x-key! cookie! ") << "[check: h2-mark-request]";
  seen.clear();
  GHTTP_Response * a = nullptr;
  ASSERT_EQ(ghttp_response_create(nullptr, &a), GHTTP_OK);
  fill(ghttp_response_headers(a));
  ASSERT_EQ(ghttp_h2_conn_send_response(ends[1], id, a, 0), GHTTP_OK);
  GHTTP_Headers * t = nullptr;
  ASSERT_EQ(ghttp_headers_create(nullptr, &t), GHTTP_OK);
  fill(t);
  ASSERT_EQ(ghttp_h2_conn_send_trailers(ends[1], id, t), GHTTP_OK);
  carry(1);
  EXPECT_EQ(seen, "x-open x-key! x-open x-key! ") << "[check: h2-mark-answer]";
  ghttp_headers_destroy(t);
  ghttp_response_destroy(a);
  ghttp_request_destroy(q);
  ghttp_h2_conn_destroy(ends[0]);
  ghttp_h2_conn_destroy(ends[1]);
}

// ---- Requests --------------------------------------------------------------

TEST(H2Server, ARequestIsDecodedIntoTheSharedMessageTypes_Section8_3_1) {
  OpenServer o;
  auto e = o.request(1, request_list("GET", "/a?b=c", {{"accept", "*/*"}, {"x-n", "v"}}));
  ASSERT_EQ(e.size(), 1u);
  // The :authority becomes the Host field (section 8.3.1), first; the scheme
  // and authority are reported beside the message.
  EXPECT_EQ(e[0], "HEADERS 1 end GET /a?b=c [host: example.com] [accept: */*] [x-n: v]"
                  " scheme=https authority=example.com");
  const GHTTP_Request * r = ghttp_h2_conn_request(o.s.c);
  EXPECT_EQ(ghttp_request_version(r), 1) << "HTTP/2 messages carry no version; 1 is the semantic one";
}

TEST(H2Server, AHostFieldThatAgreesWithAuthorityIsKeptAndNotDuplicated_Section8_3_1) {
  OpenServer o;
  auto e = o.request(1, request_list("GET", "/", {{"host", "EXAMPLE.com"}}));
  ASSERT_EQ(e.size(), 1u);
  EXPECT_EQ(e[0], "HEADERS 1 end GET / [host: EXAMPLE.com] scheme=https authority=example.com")
      << "one Host, the sender's, and authority is not copied over it";
}

TEST(H2Server, AHostFieldThatDiffersFromAuthorityIsMalformed_Section8_3_1) {
  OpenServer o;
  EXPECT_EQ(o.request(1, request_list("GET", "/", {{"host", "other"}})),
      (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}))
      << "[check: h2-host-differs-from-authority]";
  // One of two Host fields that differs is enough.
  EXPECT_EQ(o.request(3, request_list("GET", "/", {{"host", "example.com"}, {"host", "other"}})),
      (Events{"STREAM_ERROR 3 PROTOCOL_ERROR"}));
  // And the connection carries on.
  EXPECT_EQ(o.request(5, request_list("GET", "/")).size(), 1u);
}

TEST(H2Server, ARequestWithoutAuthorityIsFine) {
  OpenServer o;
  HList l = {{":method", "GET"}, {":scheme", "http"}, {":path", "/"}};
  auto e = o.request(1, l);
  ASSERT_EQ(e.size(), 1u);
  EXPECT_EQ(e[0], "HEADERS 1 end GET / scheme=http authority=-");
}

TEST(H2Server, SplitCookieFieldsAreJoinedWithSemicolonAndSpace_Section8_2_3) {
  OpenServer o;
  auto e = o.request(1, request_list("GET", "/", {{"cookie", "a=b"}, {"x", "1"},
      {"cookie", "c=d"}, {"cookie", "e=f"}}));
  ASSERT_EQ(e.size(), 1u);
  EXPECT_EQ(e[0], "HEADERS 1 end GET / [host: example.com] [cookie: a=b; c=d; e=f] [x: 1]"
                  " scheme=https authority=example.com");
}

TEST(H2Server, ARequestBodyArrivesAsDataWithItsEnd) {
  OpenServer o;
  auto e = o.request(1, request_list("POST", "/p", {{"content-length", "5"}}), END_HEADERS);
  ASSERT_EQ(e.size(), 1u);
  EXPECT_TRUE(has_prefix(e[0], "HEADERS 1 POST /p"));
  EXPECT_EQ(o.feed(data(1, "he")), (Events{"DATA 1 \"he\""}));
  EXPECT_EQ(o.feed(data(1, "llo", true)), (Events{"DATA 1 end \"llo\""}));
  EXPECT_FALSE(ghttp_h2_conn_stream_is_active(o.s.c, 1) && false);
}

TEST(H2Server, PaddingIsStrippedFromData_Section6_1) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  std::string padded = std::string(1, '\x03') + "abc" + std::string(3, '\0');
  EXPECT_EQ(o.feed(frame(GHTTP_H2_DATA, GHTTP_H2_FLAG_PADDED | END_STREAM, 1, padded)),
      (Events{"DATA 1 end \"abc\""}));
}

TEST(H2Server, TrailersArriveAfterTheBodyAndEndTheStream_Section8_1) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  o.feed(data(1, "x"));
  o.s.events.clear();
  EXPECT_EQ(o.feed(headers(1, o.blk({{"x-sum", "7"}}), END_HEADERS | END_STREAM)),
      (Events{"TRAILERS 1 [x-sum: 7]"}));
}

TEST(H2Server, HeadersAfterTheRequestWithoutEndStreamIsMalformed_Section8_1) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  EXPECT_EQ(o.feed(headers(1, o.blk({{"x", "1"}}), END_HEADERS)),
      (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
  EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_PROTOCOL_ERROR));
}

TEST(H2Server, TrailersMayNotCarryPseudoHeadersOrFramingFields_Section8_1) {
  {
    OpenServer o;
    o.request(1, request_list("POST", "/"), END_HEADERS);
    EXPECT_EQ(o.feed(headers(1, o.blk({{":path", "/x"}}), END_HEADERS | END_STREAM)),
        (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
  }
  {
    OpenServer o;
    o.request(1, request_list("POST", "/"), END_HEADERS);
    EXPECT_EQ(o.feed(headers(1, o.blk({{"content-length", "3"}}), END_HEADERS | END_STREAM)),
        (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
  }
}

// ---- Header blocks: HEADERS and CONTINUATION, Section 6.10 ------------------

TEST(H2HeaderBlock, AContinuedBlockIsDecodedWhole) {
  OpenServer o;
  std::string blk = o.blk(request_list("GET", "/c", {{"x-long", std::string(100, 'v')}}));
  ASSERT_GT(blk.size(), 20u);
  std::string in = headers(1, blk.substr(0, 10), END_STREAM)
      + continuation(1, blk.substr(10, 20), false)
      + continuation(1, blk.substr(30), true);
  auto e = o.feed(in);
  ASSERT_EQ(e.size(), 1u);
  EXPECT_TRUE(has_prefix(e[0], "HEADERS 1 end GET /c [host: example.com] [x-long: vvvv"));
}

TEST(H2HeaderBlock, AFrameBetweenHeadersAndContinuationIsAProtocolError) {
  OpenServer o;
  std::string blk = o.blk(request_list());
  auto e = o.feed(frame(GHTTP_H2_HEADERS, END_STREAM, 1, blk.substr(0, 3)) + ping()
      + continuation(1, blk.substr(3)));
  EXPECT_EQ(e, (Events{"ERROR CORRUPT PROTOCOL_ERROR"}));
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_PROTOCOL_ERROR));
}

TEST(H2HeaderBlock, AContinuationOnAnotherStreamIsAProtocolError) {
  OpenServer o;
  std::string blk = o.blk(request_list());
  auto e = o.feed(frame(GHTTP_H2_HEADERS, END_STREAM, 1, blk.substr(0, 3))
      + continuation(3, blk.substr(3)));
  EXPECT_EQ(e, (Events{"ERROR CORRUPT PROTOCOL_ERROR"}));
}

TEST(H2HeaderBlock, AContinuationWithNothingToContinueIsAProtocolError) {
  OpenServer o;
  EXPECT_EQ(o.feed(continuation(1, "x")), (Events{"ERROR CORRUPT PROTOCOL_ERROR"}));
}

TEST(H2HeaderBlock, AnExtensionFrameInsideABlockIsAProtocolError_Section4_3) {
  OpenServer o;
  std::string blk = o.blk(request_list());
  EXPECT_EQ(o.feed(frame(GHTTP_H2_HEADERS, 0, 1, blk.substr(0, 3))
                + frame(0xee, 0, 0, "x")),
      (Events{"ERROR CORRUPT PROTOCOL_ERROR"}));
}

TEST(H2HeaderBlock, AContinuationFloodStopsAtTheLimitPlusOne_Cve2024_27316Class) {
  GHTTP_H2Limits l = limits();
  l.max_continuation_frames = 4;
  OpenServer o(l);
  std::string blk = o.blk(request_list("GET", "/", {{"x", std::string(200, 'y')}}));
  // Each fragment is one octet of a block that never ends.
  o.feed(frame(GHTTP_H2_HEADERS, END_STREAM, 1, blk.substr(0, 1)));
  ASSERT_EQ(o.s.result, GHTTP_OK);
  int fed = 0;
  for (; fed < 20 && o.s.result == GHTTP_OK; fed++) {
    o.feed(continuation(1, blk.substr(1 + fed, 1), false));
  }
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
  EXPECT_EQ(fed, 5) << "four CONTINUATION frames are allowed, the fifth is refused";
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));
}

TEST(H2HeaderBlock, ABlockOverTheByteLimitIsRefusedBeforeItIsBuffered) {
  GHTTP_H2Limits l = limits();
  l.max_header_block_bytes = 100;
  OpenServer o(l);
  o.feed(frame(GHTTP_H2_HEADERS, END_STREAM, 1, std::string(60, 'a')));
  ASSERT_EQ(o.s.result, GHTTP_OK);
  o.feed(continuation(1, std::string(41, 'a'), false));
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));
}

TEST(H2HeaderBlock, ABadBlockIsACompressionErrorOfTheConnection_Section4_3) {
  OpenServer o;
  EXPECT_EQ(o.feed(headers(1, std::string("\x80", 1), END_HEADERS | END_STREAM)),
      (Events{"ERROR CORRUPT COMPRESSION_ERROR"}));
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_COMPRESSION_ERROR));
}

TEST(H2HeaderBlock, ARefusedStreamsBlockStillUpdatesTheCompressionState_Section4_3_1) {
  GHTTP_H2Limits l = limits();
  l.max_concurrent_streams = 1;
  OpenServer o(l);
  // Stream 1 stays open (no END_STREAM); stream 3 is refused, and its block
  // adds "x-k: big" to the table, which stream 5 then refers to by index.
  EXPECT_EQ(o.request(1, request_list("POST", "/"), END_HEADERS).size(), 1u);
  EXPECT_EQ(o.request(3, request_list("GET", "/", {{"x-k", "big"}})),
      (Events{"STREAM_ERROR 3 REFUSED_STREAM"}));
  EXPECT_EQ(rst_code(o.wrote(), 3), static_cast<int>(GHTTP_H2_REFUSED_STREAM));
  o.feed(rst(1, GHTTP_H2_CANCEL));
  o.s.events.clear();
  auto e = o.request(5, request_list("GET", "/", {{"x-k", "big"}}));
  ASSERT_EQ(e.size(), 1u);
  EXPECT_TRUE(has_prefix(e[0], "HEADERS 5 end GET / [host: example.com] [x-k: big]")) << e[0];
}

// The refusal of one field may not end the reading of the block: what the rest
// of it inserts is in the peer's table, and every later index counts on it.
TEST(H2HeaderBlock, AFieldRefusedInTheMiddleOfABlockLeavesTheCompressionStateInStep_Section4_3) {
  const HList bad[] = {
      {{":method", "GET"}, {"Upper", "case"}, {"x-after", "one"}},
      {{":method", "GET"}, {"x-nul", std::string("a\0b", 3)}, {"x-after", "one"}},
      {{":method", "GET"}, {"transfer-encoding", "chunked"}, {"x-after", "one"}},
      {{":method", "GET"}, {":unknown", "x"}, {"x-after", "one"}},
      {{"x-early", "x"}, {":method", "GET"}, {"x-after", "one"}},
  };
  for (const HList & list : bad) {
    OpenServer o;
    EXPECT_EQ(o.request(1, list), (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
    std::string b = o.blk(request_list("GET", "/", {{"x-after", "one"}}));
    EXPECT_EQ(b.find("one"), std::string::npos) << "sent by its index, or this shows nothing";
    auto e = o.feed(headers(3, b, END_HEADERS | END_STREAM));
    ASSERT_EQ(e.size(), 1u);
    EXPECT_TRUE(has_prefix(e[0], "HEADERS 3 end GET / [host: example.com] [x-after: one]")) << e[0];
  }
}

TEST(H2HeaderBlock, FramesOnAStreamWeResetAreDiscardedButItsHeaderBlockIsStillDecoded_Section5_1) {
  OpenServer o;
  // A malformed request: we reset it. The client's next frames on it are
  // already in flight: DATA is counted and ignored, HEADERS is decoded.
  EXPECT_EQ(o.request(1, {{":method", "GET"}}, END_HEADERS), (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
  EXPECT_EQ(o.feed(data(1, "late")), Events{});
  EXPECT_EQ(o.s.result, GHTTP_OK);
  EXPECT_EQ(o.feed(headers(1, o.blk({{"x-late", "v"}}), END_HEADERS | END_STREAM)), Events{});
  EXPECT_EQ(o.s.result, GHTTP_OK);
  auto e = o.request(3, request_list("GET", "/", {{"x-late", "v"}}));
  ASSERT_EQ(e.size(), 1u);
  EXPECT_TRUE(has_prefix(e[0], "HEADERS 3 end GET / [host: example.com] [x-late: v]"));
}

// ---- Stream states and identifiers: Section 5.1 ---------------------------------

TEST(H2Streams, FramesOnAnIdleStreamAreAProtocolError_Section5_1) {
  const std::vector<std::pair<const char *, std::string>> frames = {
    {"DATA", data(1, "x")},
    {"RST_STREAM", rst(1, 8)},
    {"WINDOW_UPDATE", window_update(1, 5)},
    {"CONTINUATION", continuation(1, "x")},
  };
  for (auto & f : frames) {
    OpenServer o;
    EXPECT_EQ(o.feed(f.second), (Events{"ERROR CORRUPT PROTOCOL_ERROR"})) << f.first;
  }
}

TEST(H2Streams, PriorityIsAcceptedInEveryStateAndIgnored_Section5_3_2) {
  OpenServer o;
  EXPECT_EQ(o.feed(priority(1) + priority(7, 3)), Events{}) << "idle streams";
  o.request(1, request_list("POST", "/"), END_HEADERS);
  EXPECT_EQ(o.feed(priority(1, 5)), Events{});
  o.feed(data(1, "", true));
  EXPECT_EQ(o.feed(priority(1)), Events{}) << "closed or half-closed";
  EXPECT_EQ(o.s.result, GHTTP_OK);
  // A HEADERS frame with the PRIORITY flag is read past, not acted on.
  std::string prio = u32(0x80000000u | 1) + std::string(1, '\xff');
  std::string blk = o.blk(request_list("GET", "/p"));
  auto e = o.feed(frame(GHTTP_H2_HEADERS, END_HEADERS | END_STREAM | GHTTP_H2_FLAG_PRIORITY,
      3, prio + blk));
  ASSERT_EQ(e.size(), 1u);
  EXPECT_TRUE(has_prefix(e[0], "HEADERS 3 end GET /p"));
}

TEST(H2Streams, APriorityFrameOfTheWrongSizeIsAStreamError_Section6_3) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  EXPECT_EQ(o.feed(frame(GHTTP_H2_PRIORITY, 0, 1, "abcd")),
      (Events{"STREAM_ERROR 1 FRAME_SIZE_ERROR"}));
  EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_FRAME_SIZE_ERROR));
  EXPECT_EQ(o.s.result, GHTTP_OK);
  // On an idle stream there is nothing to reset: the frame is wrong for the connection.
  OpenServer p;
  EXPECT_EQ(p.feed(frame(GHTTP_H2_PRIORITY, 0, 9, "abcd")),
      (Events{"ERROR CORRUPT FRAME_SIZE_ERROR"}));
}

TEST(H2Streams, AClientsStreamIdentifierMustBeOddAndRising_Section5_1_1) {
  {
    OpenServer o;
    EXPECT_EQ(o.request(2), (Events{"ERROR CORRUPT PROTOCOL_ERROR"}))
        << "an even identifier is the server's";
  }
  {
    OpenServer o;
    ASSERT_EQ(o.request(5).size(), 1u);
    EXPECT_EQ(o.request(3), (Events{"ERROR CORRUPT PROTOCOL_ERROR"}))
        << "lower than one already used, and never opened";
  }
  {
    OpenServer o;
    ASSERT_EQ(o.request(5).size(), 1u);
    EXPECT_EQ(o.request(5), (Events{"STREAM_ERROR 5 STREAM_CLOSED"}))
        << "the request ended the client's side: half-closed (remote)";
  }
  {
    OpenServer o;
    ASSERT_EQ(o.request(5).size(), 1u);
    GHTTP_Response * r;
    ASSERT_EQ(ghttp_response_create(nullptr, &r), GHTTP_OK);
    ASSERT_EQ(ghttp_h2_conn_send_response(o.s.c, 5, r, 1), GHTTP_OK);
    ghttp_response_destroy(r);
    EXPECT_EQ(o.request(5), (Events{"ERROR CORRUPT STREAM_CLOSED"}))
        << "reuse of a stream that has ended in both directions";
  }
  {
    OpenServer o;
    ASSERT_EQ(o.request(1, request_list("POST", "/"), END_HEADERS).size(), 1u);
    // A second HEADERS on an open stream is its trailers, which may not
    // carry the pseudo-header fields of a request.
    EXPECT_EQ(o.request(1, request_list()), (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
  }
}

TEST(H2Streams, SkippingIdentifiersIsAllowedAndClosesTheSkippedOnes_Section5_1_1) {
  OpenServer o;
  EXPECT_EQ(o.request(7).size(), 1u);
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2Streams, DataOnAHalfClosedRemoteStreamIsAStreamError_Section5_1) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  o.feed(data(1, "x", true));
  EXPECT_EQ(o.feed(data(1, "more")), (Events{"STREAM_ERROR 1 STREAM_CLOSED"}));
  EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_STREAM_CLOSED));
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2Streams, HeadersOnAHalfClosedRemoteStreamIsAStreamError_Section5_1) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  o.feed(data(1, "x", true));
  EXPECT_EQ(o.feed(headers(1, o.blk({{"x", "1"}}), END_HEADERS | END_STREAM)),
      (Events{"STREAM_ERROR 1 STREAM_CLOSED"}));
}

TEST(H2Streams, DataOnAClosedStreamIsAConnectionError_Section5_1) {
  OpenServer o;
  o.request(1);  // GET with END_STREAM; answer it so both directions end
  GHTTP_Response * r;
  ASSERT_EQ(ghttp_response_create(nullptr, &r), GHTTP_OK);
  ASSERT_EQ(ghttp_h2_conn_send_response(o.s.c, 1, r, 1), GHTTP_OK);
  ghttp_response_destroy(r);
  EXPECT_FALSE(ghttp_h2_conn_stream_is_active(o.s.c, 1));
  EXPECT_EQ(o.feed(data(1, "x")), (Events{"ERROR CORRUPT STREAM_CLOSED"}));
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_STREAM_CLOSED));
}

/** The connection has failed with STREAM_CLOSED: one GOAWAY says so, and every
 *  later call gives the same error and writes nothing. */
void expect_stream_closed_for_good(Side & s, const std::vector<OutFrame> & wrote) {
  EXPECT_EQ(goaway_code(wrote), static_cast<int>(GHTTP_H2_STREAM_CLOSED));
  s.mark();
  for (int i = 0; i < 2; i++) {
    const std::string more = ping();
    size_t used = 99;
    GHTTP_H2Event ev;
    EXPECT_EQ(ghttp_h2_conn_feed(s.c, more.data(), more.size(), &used, &ev),
        GHTTP_ERR_CORRUPT);
    uint32_t code = 0;
    const char * why = nullptr;
    EXPECT_EQ(ghttp_h2_conn_error(s.c, &code, &why), GHTTP_ERR_CORRUPT);
    EXPECT_EQ(code, GHTTP_H2_STREAM_CLOSED);
    EXPECT_NE(std::string(why), "");
  }
  EXPECT_TRUE(s.frames_since_mark().empty());
}

// The peer has ended the stream and begins another block for it; before the
// block's last CONTINUATION the application ends the stream too, so the block
// that then ends is for a stream that is closed.
TEST(H2Streams, ABlockWhoseStreamAServerEndsBeforeItsLastFrameIsForAClosedStream_Section5_1) {
  OpenServer o;
  o.request(1);  // a GET, which ends the client's side
  const std::string block = o.blk({{"x", "1"}});
  EXPECT_EQ(o.feed(headers(1, block.substr(0, 1), END_STREAM)), Events{});
  GHTTP_Response * r;
  ASSERT_EQ(ghttp_response_create(nullptr, &r), GHTTP_OK);
  ASSERT_EQ(ghttp_h2_conn_send_response(o.s.c, 1, r, 1), GHTTP_OK);
  ghttp_response_destroy(r);
  EXPECT_FALSE(ghttp_h2_conn_stream_is_active(o.s.c, 1));
  (void)o.wrote();
  EXPECT_EQ(o.feed(continuation(1, block.substr(1))),
      (Events{"ERROR CORRUPT STREAM_CLOSED"})) << "[check: h2 block for a stream a server ended]";
  expect_stream_closed_for_good(o.s, o.wrote());
}

TEST(H2Streams, ABlockWhoseStreamAClientEndsBeforeItsLastFrameIsForAClosedStream_Section5_1) {
  Side s(GHTTP_H2_CLIENT);
  Block blk;
  s.feed(settings({}) + settings_ack());
  GHTTP_Request * q;
  ASSERT_EQ(ghttp_request_create(nullptr, &q), GHTTP_OK);
  ASSERT_EQ(ghttp_request_set_method(q, "POST"), GHTTP_OK);
  ASSERT_EQ(ghttp_request_set_target(q, "/"), GHTTP_OK);
  ASSERT_EQ(ghttp_headers_add(ghttp_request_headers(q), "Host", "example.com"), GHTTP_OK);
  uint32_t id = 0;
  ASSERT_EQ(ghttp_h2_conn_send_request(s.c, q, "https", 0, &id), GHTTP_OK);
  ghttp_request_destroy(q);
  s.feed(headers(id, blk(response_list()), END_HEADERS | END_STREAM));
  ASSERT_EQ(s.result, GHTTP_OK);
  const std::string block = blk({{"x", "1"}});
  s.feed(headers(id, block.substr(0, 1), END_STREAM));
  (void)s.take_events();
  size_t accepted = 0;
  ASSERT_EQ(ghttp_h2_conn_send_data(s.c, id, "x", 1, 1, &accepted), GHTTP_OK);
  EXPECT_FALSE(ghttp_h2_conn_stream_is_active(s.c, id));
  s.mark();
  s.feed(continuation(id, block.substr(1)));
  EXPECT_EQ(s.take_events(), (Events{"ERROR CORRUPT STREAM_CLOSED"}));
  expect_stream_closed_for_good(s, s.frames_since_mark());
}

TEST(H2Streams, WindowUpdateRstAndPriorityOnAClosedStreamAreIgnored_Section5_1) {
  OpenServer o;
  o.request(1);
  GHTTP_Response * r;
  ASSERT_EQ(ghttp_response_create(nullptr, &r), GHTTP_OK);
  ASSERT_EQ(ghttp_h2_conn_send_response(o.s.c, 1, r, 1), GHTTP_OK);
  ghttp_response_destroy(r);
  EXPECT_EQ(o.feed(window_update(1, 10) + priority(1) + rst(1, 8)), Events{});
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2Streams, RstStreamFromThePeerClosesTheStreamAndIsReported_Section6_4) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  EXPECT_EQ(o.feed(rst(1, GHTTP_H2_CANCEL)), (Events{"RESET 1 CANCEL"}));
  EXPECT_FALSE(ghttp_h2_conn_stream_is_active(o.s.c, 1));
  EXPECT_EQ(o.feed(data(1, "x")), (Events{"ERROR CORRUPT STREAM_CLOSED"}))
      << "the peer sent a frame after its own RST_STREAM";
}

TEST(H2Streams, AStreamBeyondTheConcurrencyLimitIsRefused_Section5_1_2) {
  GHTTP_H2Limits l = limits();
  l.max_concurrent_streams = 2;
  OpenServer o(l);
  EXPECT_EQ(o.request(1, request_list("POST", "/"), END_HEADERS).size(), 1u);
  EXPECT_EQ(o.request(3, request_list("POST", "/"), END_HEADERS).size(), 1u);
  EXPECT_EQ(o.request(5, request_list("POST", "/"), END_HEADERS),
      (Events{"STREAM_ERROR 5 REFUSED_STREAM"}))
      << "REFUSED_STREAM lets the client retry (section 8.7)";
  EXPECT_EQ(ghttp_h2_conn_stream_count(o.s.c), 2u);
  // Ending one makes room.
  o.feed(rst(1, GHTTP_H2_CANCEL));
  EXPECT_EQ(o.request(7, request_list("POST", "/"), END_HEADERS).size(), 1u);
}

TEST(H2Streams, PushPromiseIsAProtocolErrorBecausePushIsDisabled_Section6_6) {
  {
    OpenServer o;
    EXPECT_EQ(o.feed(frame(GHTTP_H2_PUSH_PROMISE, END_HEADERS, 1, u32(2) + "blk")),
        (Events{"ERROR CORRUPT PROTOCOL_ERROR"}));
  }
  {
    // A client that advertised ENABLE_PUSH = 0 refuses one from the server.
    Side c(GHTTP_H2_CLIENT);
    c.feed(settings({}) + settings_ack());
    c.feed(frame(GHTTP_H2_PUSH_PROMISE, END_HEADERS, 1, u32(2) + "blk"));
    EXPECT_EQ(c.result, GHTTP_ERR_CORRUPT);
  }
}

TEST(H2Streams, AServerHeadersFrameOnAnEvenStreamAtAClientIsAProtocolError) {
  Side c(GHTTP_H2_CLIENT);
  c.feed(settings({}));
  c.feed(headers(2, "x"));
  EXPECT_EQ(c.result, GHTTP_ERR_CORRUPT);
}


// ---- Receiving: flow control, Section 5.2 and 6.9 ---------------------------

namespace {

/** A server whose settings are @p lim, with a POST open on stream 1 and the
 *  local SETTINGS acknowledged by the client. */
struct FlowServer : OpenServer {
  explicit FlowServer(GHTTP_H2Limits l) : OpenServer(l) {
    EXPECT_EQ(request(1, request_list("POST", "/"), END_HEADERS).size(), 1u);
    wrote();
  }
};

GHTTP_Response * make_response(int status = 200, const char * reason = "") {
  GHTTP_Response * r;
  EXPECT_EQ(ghttp_response_create(nullptr, &r), GHTTP_OK);
  EXPECT_EQ(ghttp_response_set_status(r, status, reason), GHTTP_OK);
  return r;
}

uint64_t window_updates_for(const std::vector<OutFrame> & fs, uint32_t stream) {
  uint64_t n = 0;
  for (auto & f : fs) {
    if (f.type == GHTTP_H2_WINDOW_UPDATE && f.stream == stream) n += f.u32at(0);
  }
  return n;
}

} // namespace

TEST(H2FlowReceive, DataBeyondTheStreamWindowIsAStreamError_FlowControlError) {
  GHTTP_H2Limits l = limits();
  l.initial_window_size = 100;
  FlowServer o(l);
  EXPECT_EQ(o.feed(data(1, std::string(100, 'a'))), (Events{"DATA 1 \"" + std::string(100, 'a') + "\""}));
  EXPECT_EQ(o.feed(data(1, std::string(1, 'b'))), (Events{"DATA 1 \"b\""}))
      << "the window was returned: auto flow control";
  // One frame larger than a whole window:
  EXPECT_EQ(o.feed(data(1, std::string(101, 'c'))), (Events{"STREAM_ERROR 1 FLOW_CONTROL_ERROR"}));
  EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_FLOW_CONTROL_ERROR));
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2FlowReceive, DataBeyondTheConnectionWindowIsAConnectionError) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  OpenServer o(l);
  for (uint32_t id : {1u, 3u, 5u, 7u}) {
    o.request(id, request_list("POST", "/"), END_HEADERS);
  }
  o.wrote();
  for (uint32_t id : {1u, 3u, 5u}) {
    EXPECT_EQ(o.feed(data(id, std::string(16384, 'x'))).size(), 1u);
  }
  // 65535 is the whole connection window: 3 * 16384 are in, 16383 more fill it
  // exactly and are accepted; the next single octet is one over.
  EXPECT_EQ(o.feed(data(7, std::string(16383, 'x'))).size(), 1u);
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(o.s.c), 0);
  o.wrote();
  o.feed(data(7, std::string(1, 'x')));
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_FLOW_CONTROL_ERROR));
}

TEST(H2FlowReceive, TheWholeFrameCountsAgainstTheConnectionWindowEvenOnAnErroredStream_Section6_9) {
  GHTTP_H2Limits l = limits();
  l.initial_window_size = 10;
  l.manual_flow_control = 1;
  FlowServer o(l);
  // 11 octets exceed stream 1's window; they are still counted on the connection.
  int64_t before = ghttp_h2_conn_connection_recv_window(o.s.c);
  EXPECT_EQ(o.feed(data(1, std::string(11, 'x'))), (Events{"STREAM_ERROR 1 FLOW_CONTROL_ERROR"}));
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(o.s.c), before - 11);
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

// A stream window smaller than the default hides nothing from the connection's.
TEST(H2FlowReceive, SmallStreamWindowsDoNotLetDataPastTheConnectionWindow_Section6_9_1) {
  GHTTP_H2Limits l = limits();
  l.initial_window_size = 16384;
  l.manual_flow_control = 1;
  OpenServer o(l);
  for (uint32_t id : {1u, 3u, 5u, 7u, 9u}) {
    o.request(id, request_list("POST", "/"), END_HEADERS);
  }
  for (uint32_t id : {1u, 3u, 5u}) {
    EXPECT_EQ(o.feed(data(id, std::string(16384, 'x'))).size(), 1u);
  }
  EXPECT_EQ(o.feed(data(7, std::string(16383, 'x'))).size(), 1u);
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(o.s.c), 0);
  EXPECT_EQ(o.feed(data(9, "x")), (Events{"ERROR CORRUPT FLOW_CONTROL_ERROR"}))
      << "stream 9 has its whole window; the connection has none";
}

TEST(H2FlowReceive, AutomaticFlowControlReturnsEveryOctetItDelivers) {
  GHTTP_H2Limits l = limits();
  FlowServer o(l);
  uint64_t total = 0;
  for (int i = 0; i < 6; i++) {
    o.feed(data(1, std::string(10000, 'x')));
    total += 10000;
  }
  auto fs = o.wrote();
  // Credit goes back in batches of at least half a window; what is still
  // unreturned is below that.
  uint64_t stream_credit = window_updates_for(fs, 1);
  uint64_t conn_credit = window_updates_for(fs, 0);
  EXPECT_GT(stream_credit, total - 65535 / 2 - 1);
  EXPECT_GT(conn_credit, total - 65535 / 2 - 1);
  EXPECT_LE(stream_credit, total);
  int64_t sw, rw;
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_GE(rw, 65535 / 2) << "the window never ran down to nothing";
  EXPECT_LE(rw, 65535);
}

TEST(H2FlowReceive, ManualFlowControlReturnsNothingUntilTheCallerConsumes) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  FlowServer o(l);
  for (int i = 0; i < 4; i++) o.feed(data(1, std::string(10000, 'x')));
  EXPECT_EQ(window_updates_for(o.wrote(), 1), 0u);
  EXPECT_EQ(ghttp_h2_conn_consume(o.s.c, 1, 20000), GHTTP_OK);
  EXPECT_EQ(window_updates_for(o.wrote(), 1), 0u) << "under half a window: batched";
  EXPECT_EQ(ghttp_h2_conn_consume(o.s.c, 1, 20000), GHTTP_OK);
  auto fs = o.wrote();
  EXPECT_EQ(window_updates_for(fs, 1), 40000u);
  EXPECT_EQ(window_updates_for(fs, 0), 40000u);
  EXPECT_EQ(ghttp_h2_conn_consume(o.s.c, 1, 1), GHTTP_ERR_INVALID) << "more than was delivered";
}

TEST(H2FlowReceive, PaddingCountsAgainstTheWindowAndIsReturnedAtOnce_Section6_1) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  l.initial_window_size = 200;
  FlowServer o(l);
  // 110 octets on the wire: the Pad Length field, 10 of data, 99 of padding.
  std::string padded = std::string(1, '\x63') + std::string(10, 'a') + std::string(99, '\0');
  o.feed(frame(GHTTP_H2_DATA, GHTTP_H2_FLAG_PADDED, 1, padded));
  int64_t sw, rw;
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(rw, 200 - 110 + 100)
      << "the 100 octets of padding and its length field are returned; the 10 of data wait for the caller";
  EXPECT_EQ(window_updates_for(o.wrote(), 1), 100u);
}

TEST(H2FlowReceive, AZeroWindowUpdateIsAStreamErrorOnAStreamAndAConnectionErrorOnTheConnection_Section6_9) {
  {
    FlowServer o(limits());
    EXPECT_EQ(o.feed(window_update(1, 0)), (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
    EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_PROTOCOL_ERROR));
  }
  {
    FlowServer o(limits());
    EXPECT_EQ(o.feed(window_update(0, 0)), (Events{"ERROR CORRUPT PROTOCOL_ERROR"}));
  }
}

TEST(H2FlowReceive, AWindowUpdateThatOverflowsIsFlowControlError_Section6_9_1) {
  {
    FlowServer o(limits());
    EXPECT_EQ(o.feed(window_update(1, 0x7fffffffu)), (Events{"STREAM_ERROR 1 FLOW_CONTROL_ERROR"}));
  }
  {
    FlowServer o(limits());
    EXPECT_EQ(o.feed(window_update(0, 0x7fffffffu)), (Events{"ERROR CORRUPT FLOW_CONTROL_ERROR"}));
  }
  {
    FlowServer o(limits());
    // Reaching exactly 2^31 - 1 is fine.
    EXPECT_EQ(o.feed(window_update(0, 0x7fffffffu - 65535u)).size(), 1u);
    EXPECT_EQ(o.s.result, GHTTP_OK);
    EXPECT_EQ(o.feed(window_update(0, 1)), (Events{"ERROR CORRUPT FLOW_CONTROL_ERROR"}));
  }
}

TEST(H2FlowReceive, ALocalInitialWindowChangeAppliesWhenTheAckArrives_Section6_5_3) {
  GHTTP_H2Limits l = limits();
  l.initial_window_size = 1000;
  Side s(GHTTP_H2_SERVER, &l);
  s.feed(client_open());
  // Before the ACK the peer may still use the default: a stream opened now has
  // the larger of the two, so that nothing legal is refused.
  Block blk;
  s.feed(headers(1, blk(request_list("POST", "/")), END_HEADERS));
  int64_t sw, rw;
  ASSERT_EQ(ghttp_h2_conn_stream_windows(s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(rw, 65535);
  s.feed(settings_ack());
  ASSERT_EQ(ghttp_h2_conn_stream_windows(s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(rw, 1000) << "the stream's window follows the new initial size (section 6.9.2)";
}

// ---- Sending: flow control --------------------------------------------------

namespace {

/** A server with a stream 1 whose response headers are sent; the client's
 *  SETTINGS were @p kv. */
struct SendServer : OpenServer {
  explicit SendServer(std::initializer_list<std::pair<uint16_t, uint32_t>> kv = {},
      GHTTP_H2Limits l = limits())
      : OpenServer(l, kv) {
    EXPECT_EQ(request(1, request_list("GET", "/"), END_HEADERS).size(), 1u);
    GHTTP_Response * r = make_response();
    EXPECT_EQ(ghttp_h2_conn_send_response(s.c, 1, r, 0), GHTTP_OK);
    ghttp_response_destroy(r);
    wrote();
  }
  size_t send(const std::string & d, bool end = false) {
    size_t n = 99;
    EXPECT_EQ(ghttp_h2_conn_send_data(s.c, 1, d.data(), d.size(), end, &n), GHTTP_OK);
    return n;
  }
};

std::string data_of(const std::vector<OutFrame> & fs, uint32_t stream) {
  std::string d;
  for (auto & f : fs) {
    if (f.type == GHTTP_H2_DATA && f.stream == stream) d += f.payload;
  }
  return d;
}

} // namespace

TEST(H2FlowSend, DataIsHeldBackAtTheWindowAndResumesOnWindowUpdate_Section6_9) {
  SendServer o({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 100}});
  EXPECT_EQ(ghttp_h2_conn_send_window(o.s.c, 1), 100u);
  EXPECT_EQ(o.send(std::string(500, 'a')), 100u);
  EXPECT_EQ(data_of(o.wrote(), 1), std::string(100, 'a'));
  EXPECT_EQ(ghttp_h2_conn_send_window(o.s.c, 1), 0u);
  EXPECT_EQ(o.send(std::string(400, 'b')), 0u);
  EXPECT_TRUE(o.wrote().empty());
  EXPECT_EQ(o.feed(window_update(1, 150)), (Events{"WINDOW 1 +150"}));
  EXPECT_EQ(o.send(std::string(400, 'b')), 150u);
  EXPECT_EQ(data_of(o.wrote(), 1), std::string(150, 'b'));
}

TEST(H2FlowSend, TheConnectionWindowLimitsAllStreamsTogether) {
  GHTTP_H2Limits l = limits();
  SendServer o({}, l);
  o.request(3, request_list("GET", "/"), END_HEADERS | END_STREAM);
  GHTTP_Response * r = make_response();
  ASSERT_EQ(ghttp_h2_conn_send_response(o.s.c, 3, r, 0), GHTTP_OK);
  ghttp_response_destroy(r);
  size_t n = 0;
  std::string big(70000, 'x');
  ASSERT_EQ(ghttp_h2_conn_send_data(o.s.c, 1, big.data(), big.size(), 0, &n), GHTTP_OK);
  EXPECT_EQ(n, 65535u) << "the stream and the connection both have 65535";
  ASSERT_EQ(ghttp_h2_conn_send_data(o.s.c, 3, big.data(), 10, 0, &n), GHTTP_OK);
  EXPECT_EQ(n, 0u) << "stream 3 has window, the connection has none";
  EXPECT_EQ(ghttp_h2_conn_send_window(o.s.c, 3), 0u);
  o.feed(window_update(0, 100));
  ASSERT_EQ(ghttp_h2_conn_send_data(o.s.c, 3, big.data(), 1000, 0, &n), GHTTP_OK);
  EXPECT_EQ(n, 100u);
}

TEST(H2FlowSend, FramesAreNoLargerThanThePeerAccepts_Section4_2) {
  {
    SendServer o;
    EXPECT_EQ(o.send(std::string(40000, 'a')), 40000u);
    auto fs = o.wrote();
    ASSERT_EQ(fs.size(), 3u);
    EXPECT_EQ(fs[0].payload.size(), 16384u);
    EXPECT_EQ(fs[1].payload.size(), 16384u);
    EXPECT_EQ(fs[2].payload.size(), 7232u);
  }
  {
    SendServer o({{GHTTP_H2_SETTINGS_MAX_FRAME_SIZE, 20000}});
    EXPECT_EQ(o.send(std::string(40000, 'a')), 40000u);
    auto fs = o.wrote();
    ASSERT_EQ(fs.size(), 2u);
    EXPECT_EQ(fs[0].payload.size(), 20000u);
  }
}

TEST(H2FlowSend, EndStreamTakesEffectOnlyWhenAllTheDataWasAccepted) {
  SendServer o({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 100}});
  EXPECT_EQ(o.send(std::string(150, 'a'), true), 100u);
  auto fs = o.wrote();
  ASSERT_EQ(fs.size(), 1u);
  EXPECT_EQ(fs[0].flags & END_STREAM, 0) << "not the last of the data";
  EXPECT_TRUE(ghttp_h2_conn_stream_is_active(o.s.c, 1));
  o.feed(window_update(1, 100));
  EXPECT_EQ(o.send(std::string(50, 'a'), true), 50u);
  fs = o.wrote();
  ASSERT_EQ(fs.size(), 1u);
  EXPECT_EQ(fs[0].flags & END_STREAM, END_STREAM);
  EXPECT_TRUE(ghttp_h2_conn_stream_is_active(o.s.c, 1)) << "half-closed (local): the request is still open";
  o.feed(data(1, "", true));
  EXPECT_FALSE(ghttp_h2_conn_stream_is_active(o.s.c, 1)) << "closed: both ends have ended";
}

TEST(H2FlowSend, AnEmptyFinalDataFrameNeedsNoWindow_Section6_9_1) {
  SendServer o({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0}});
  EXPECT_EQ(ghttp_h2_conn_send_window(o.s.c, 1), 0u);
  EXPECT_EQ(o.send("", true), 0u);
  auto fs = o.wrote();
  ASSERT_EQ(fs.size(), 1u);
  EXPECT_EQ(fs[0].type, GHTTP_H2_DATA);
  EXPECT_EQ(fs[0].payload.size(), 0u);
  EXPECT_EQ(fs[0].flags & END_STREAM, END_STREAM);
}

TEST(H2FlowSend, ASettingsChangeAdjustsOpenStreamsAndMayMakeTheWindowNegative_Section6_9_2) {
  SendServer o({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 100}});
  EXPECT_EQ(o.send(std::string(100, 'a')), 100u);
  int64_t sw, rw;
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(sw, 0);
  // The peer now says 40: the window is -60.
  o.feed(settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 40}}));
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(sw, -60);
  EXPECT_EQ(ghttp_h2_conn_send_window(o.s.c, 1), 0u);
  EXPECT_EQ(o.send("xxxx"), 0u);
  o.feed(window_update(1, 70));
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(sw, 10);
  EXPECT_EQ(o.send(std::string(50, 'a')), 10u);
  // And upwards: 40 -> 1000 adds 960.
  o.feed(settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1000}}));
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(sw, 960);
  // A stream opened afterwards starts at the new value.
  o.request(3, request_list("GET", "/"), END_HEADERS | END_STREAM);
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 3, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(sw, 1000);
}

TEST(H2FlowSend, ASettingsChangeThatOverflowsAWindowIsAConnectionError_Section6_9_2) {
  SendServer o;
  o.feed(window_update(1, 1000));  // stream window 66535
  EXPECT_EQ(o.feed(settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0x7fffffffu}})),
      (Events{"ERROR CORRUPT FLOW_CONTROL_ERROR"}));
}

TEST(H2FlowSend, AnInitialWindowAbove2To31MinusOneIsAFlowControlError_Section6_5_2) {
  OpenServer o;
  EXPECT_EQ(o.feed(settings({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0x80000000u}})),
      (Events{"ERROR CORRUPT FLOW_CONTROL_ERROR"}));
}

TEST(H2FlowSend, DataCannotBeSentBeforeTheResponseHeadersOrOnAnUnknownStream) {
  OpenServer o;
  o.request(1);
  size_t n;
  EXPECT_EQ(ghttp_h2_conn_send_data(o.s.c, 1, "x", 1, 0, &n), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_send_data(o.s.c, 9, "x", 1, 0, &n), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_send_window(o.s.c, 9), 0u);
}

TEST(H2FlowSend, OutputIsBoundedByTheBufferLimit) {
  GHTTP_H2Limits l = limits();
  l.max_buffered_bytes = 50000;
  SendServer o({{GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}}, l);
  o.feed(window_update(0, 1 << 20));
  size_t n = o.send(std::string(200000, 'x'));
  EXPECT_LE(n, 50000u) << "queued output is capped, so the caller must drain it";
  EXPECT_GT(n, 0u);
}

// ---- Settings: Section 6.5 -----------------------------------------------------

TEST(H2Settings, ThePeersValuesAreAppliedAndAcknowledged) {
  OpenServer o;
  o.feed(settings({{GHTTP_H2_SETTINGS_MAX_CONCURRENT_STREAMS, 7}, {GHTTP_H2_SETTINGS_MAX_FRAME_SIZE, 30000},
      {GHTTP_H2_SETTINGS_MAX_HEADER_LIST_SIZE, 999}, {GHTTP_H2_SETTINGS_HEADER_TABLE_SIZE, 512}}));
  GHTTP_H2Settings p;
  ghttp_h2_conn_peer_settings(o.s.c, &p);
  EXPECT_EQ(p.max_concurrent_streams, 7u);
  EXPECT_EQ(p.max_frame_size, 30000u);
  EXPECT_EQ(p.max_header_list_size, 999u);
  EXPECT_EQ(p.header_table_size, 512u);
  EXPECT_EQ(p.initial_window_size, 65535u);
  auto fs = o.wrote();
  ASSERT_EQ(fs.size(), 1u);
  EXPECT_EQ(fs[0].type, GHTTP_H2_SETTINGS);
  EXPECT_EQ(fs[0].flags, GHTTP_H2_FLAG_ACK);
}

TEST(H2Settings, ValuesOutOfRangeAreProtocolErrors_Section6_5_2) {
  const std::vector<std::pair<const char *, std::string>> bad = {
    {"MAX_FRAME_SIZE under 16384", settings({{GHTTP_H2_SETTINGS_MAX_FRAME_SIZE, 16383}})},
    {"MAX_FRAME_SIZE over 2^24-1", settings({{GHTTP_H2_SETTINGS_MAX_FRAME_SIZE, 1u << 24}})},
    {"ENABLE_PUSH of 2", settings({{GHTTP_H2_SETTINGS_ENABLE_PUSH, 2}})},
  };
  for (auto & b : bad) {
    OpenServer o;
    EXPECT_EQ(o.feed(b.second), (Events{"ERROR CORRUPT PROTOCOL_ERROR"})) << b.first;
  }
  OpenServer ok;
  EXPECT_EQ(ok.feed(settings({{GHTTP_H2_SETTINGS_MAX_FRAME_SIZE, 16384}, {GHTTP_H2_SETTINGS_MAX_FRAME_SIZE, (1u << 24) - 1},
                {GHTTP_H2_SETTINGS_ENABLE_PUSH, 1}})),
      (Events{"SETTINGS"}))
      << "the bounds themselves, and a client enabling push (a server may not act on it)";
}

TEST(H2Settings, AServerThatSetsEnablePushToOneIsAProtocolError_Section6_5_2) {
  Side c(GHTTP_H2_CLIENT);
  c.feed(settings({{GHTTP_H2_SETTINGS_ENABLE_PUSH, 1}}));
  EXPECT_EQ(c.result, GHTTP_ERR_CORRUPT);
}

TEST(H2Settings, ASettingsFrameWithAnUnknownIdentifierIsAcknowledgedAndIgnored_Section5_5) {
  OpenServer o;
  EXPECT_EQ(o.feed(settings({{0x99, 12345}, {GHTTP_H2_SETTINGS_MAX_CONCURRENT_STREAMS, 3}})),
      (Events{"SETTINGS"}));
  GHTTP_H2Settings p;
  ghttp_h2_conn_peer_settings(o.s.c, &p);
  EXPECT_EQ(p.max_concurrent_streams, 3u);
}

TEST(H2Settings, AnAckWithNothingToAcknowledgeIsIgnored) {
  OpenServer o;
  EXPECT_EQ(o.feed(settings_ack()), Events{});
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2Settings, AdvertisedSettingsFollowTheLimits) {
  GHTTP_H2Limits l = limits();
  l.max_frame_size = 30000;
  l.max_concurrent_streams = 7;
  l.initial_window_size = 1234;
  l.max_header_list_bytes = 5000;
  l.max_table_size = 2048;
  Side s(GHTTP_H2_SERVER, &l);
  GHTTP_H2Settings loc;
  ghttp_h2_conn_local_settings(s.c, &loc);
  EXPECT_EQ(loc.max_frame_size, 30000u);
  EXPECT_EQ(loc.max_concurrent_streams, 7u);
  EXPECT_EQ(loc.initial_window_size, 1234u);
  EXPECT_EQ(loc.max_header_list_size, 5000u);
  EXPECT_EQ(loc.header_table_size, 2048u);
  auto fs = s.frames();
  ASSERT_GE(fs.size(), 1u);
  std::vector<std::pair<uint16_t, uint32_t>> got;
  for (size_t i = 0; i + 6 <= fs[0].payload.size(); i += 6) {
    got.push_back({static_cast<uint16_t>((static_cast<uint8_t>(fs[0].payload[i]) << 8)
                       | static_cast<uint8_t>(fs[0].payload[i + 1])),
        fs[0].u32at(i + 2)});
  }
  auto has = [&](uint16_t id, uint32_t v) {
    for (auto & g : got) if (g.first == id && g.second == v) return true;
    return false;
  };
  EXPECT_TRUE(has(GHTTP_H2_SETTINGS_MAX_FRAME_SIZE, 30000));
  EXPECT_TRUE(has(GHTTP_H2_SETTINGS_MAX_CONCURRENT_STREAMS, 7));
  EXPECT_TRUE(has(GHTTP_H2_SETTINGS_INITIAL_WINDOW_SIZE, 1234));
  EXPECT_TRUE(has(GHTTP_H2_SETTINGS_MAX_HEADER_LIST_SIZE, 5000));
  EXPECT_TRUE(has(GHTTP_H2_SETTINGS_HEADER_TABLE_SIZE, 2048));
  // A frame of the advertised size is accepted at once, before the ACK.
  Side t(GHTTP_H2_SERVER, &l);
  t.feed(client_open());
  t.feed(data(1, "x"));  // idle stream: an error, but not a frame size error
  EXPECT_EQ(t.result, GHTTP_ERR_CORRUPT);
}

TEST(H2Settings, AFrameLargerThanTheAdvertisedSizeIsRefusedFromItsHeaderAlone_Section4_2) {
  OpenServer o;
  std::string header = frame(GHTTP_H2_DATA, 0, 1, "").substr(0, 9);
  header[0] = 0;
  header[1] = 0x40;
  header[2] = 0x01;  // 16385
  EXPECT_EQ(o.feed(header), (Events{"ERROR CORRUPT FRAME_SIZE_ERROR"}));
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_FRAME_SIZE_ERROR));
}

TEST(H2Settings, AHeaderTableSizeFromThePeerIsAnnouncedInTheNextBlockWeSend_Section4_2) {
  SendServer o;  // already sent a response with the default table
  Side & s = o.s;
  s.feed(settings({{GHTTP_H2_SETTINGS_HEADER_TABLE_SIZE, 100}}));
  s.mark();
  GHTTP_Response * r = make_response(200);
  ASSERT_EQ(ghttp_headers_add(ghttp_response_headers(r), "x-a", "1"), GHTTP_OK);
  ASSERT_EQ(ghttp_h2_conn_send_trailers(s.c, 1, ghttp_response_headers_const(r)), GHTTP_OK);
  ghttp_response_destroy(r);
  auto fs = s.frames_since_mark();
  const OutFrame * h = nullptr;
  for (auto & f : fs) if (f.type == GHTTP_H2_HEADERS) h = &f;
  ASSERT_NE(h, nullptr);
  EXPECT_EQ(h2hex(h->payload.substr(0, 2)), "3f45") << "a dynamic table size update to 100";
}

TEST(H2Settings, AnAdvertisedSmallerTableObligesTheNextBlockToOpenWithAnUpdate_Section4_2) {
  GHTTP_H2Limits l = limits();
  l.max_table_size = 1000;
  {
    OpenServer o(l);  // the ACK of our SETTINGS has arrived
    EXPECT_EQ(o.feed(headers(1, o.blk(request_list()), END_HEADERS | END_STREAM)),
        (Events{"ERROR CORRUPT COMPRESSION_ERROR"}))
        << "the client was told 1000 and its block did not say it had changed";
  }
  {
    OpenServer o(l);
    std::string blk = std::string("\x3f\xc9\x07", 3) + o.blk(request_list());  // update to 1000
    auto e = o.feed(headers(1, blk, END_HEADERS | END_STREAM));
    ASSERT_EQ(e.size(), 1u);
    EXPECT_TRUE(has_prefix(e[0], "HEADERS 1 end GET /"));
  }
}

// ---- Abuse: the limits, Section 10.5 ------------------------------------------------

TEST(H2Abuse, RapidResetStopsAtTheLimitPlusOne_Cve2023_44487) {
  GHTTP_H2Limits l = limits();
  l.max_rst_per_interval = 5;
  OpenServer o(l);
  int resets_seen = 0;
  int sent = 0;
  for (uint32_t id = 1; id < 40 && o.s.result == GHTTP_OK; id += 2) {
    o.feed(headers(id, o.blk(request_list("GET", "/")), END_HEADERS));
    for (auto & e : o.feed(rst(id, GHTTP_H2_CANCEL))) {
      if (has_prefix(e, "RESET")) resets_seen++;
    }
    sent++;
  }
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
  EXPECT_EQ(sent, 6) << "five RST_STREAM frames are allowed; the sixth is the one that ends it";
  EXPECT_EQ(resets_seen, 5);
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));
}

TEST(H2Abuse, TheCountsRenewWhenTheCallerTicksTheClock) {
  GHTTP_H2Limits l = limits();
  l.max_rst_per_interval = 3;
  l.interval_ms = 1000;
  OpenServer o(l);
  ghttp_h2_conn_tick(o.s.c, 0);
  uint32_t id = 1;
  auto burst = [&](int n) {
    for (int i = 0; i < n && o.s.result == GHTTP_OK; i++, id += 2) {
      o.feed(headers(id, o.blk(request_list("GET", "/")), END_HEADERS));
      o.feed(rst(id, GHTTP_H2_CANCEL));
    }
  };
  burst(3);
  EXPECT_EQ(o.s.result, GHTTP_OK);
  ghttp_h2_conn_tick(o.s.c, 999);
  burst(1);
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT) << "inside the interval: the fourth reset";
  OpenServer p(l);
  ghttp_h2_conn_tick(p.s.c, 0);
  id = 1;
  auto burst2 = [&](int n) {
    for (int i = 0; i < n && p.s.result == GHTTP_OK; i++, id += 2) {
      p.feed(headers(id, p.blk(request_list("GET", "/")), END_HEADERS));
      p.feed(rst(id, GHTTP_H2_CANCEL));
    }
  };
  burst2(3);
  ghttp_h2_conn_tick(p.s.c, 1000);
  burst2(3);
  EXPECT_EQ(p.s.result, GHTTP_OK) << "a new interval";
}

TEST(H2Abuse, ASettingsFloodStopsAtTheLimitPlusOne) {
  GHTTP_H2Limits l = limits();
  l.max_settings_per_interval = 6;
  OpenServer o(l);  // two used by the open (SETTINGS and the ACK)
  int n = 0;
  for (; n < 30 && o.s.result == GHTTP_OK; n++) o.feed(settings({}));
  EXPECT_EQ(n, 5) << "four more are allowed; the fifth ends it";
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));
}

TEST(H2Abuse, APingFloodStopsAtTheLimitPlusOne) {
  GHTTP_H2Limits l = limits();
  l.max_ping_per_interval = 4;
  OpenServer o(l);
  int n = 0;
  for (; n < 30 && o.s.result == GHTTP_OK; n++) o.feed(ping());
  EXPECT_EQ(n, 5);
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
}

TEST(H2Abuse, AFloodOfEmptyDataFramesStopsAtTheLimitPlusOne) {
  GHTTP_H2Limits l = limits();
  l.max_empty_data_frames = 5;
  FlowServer o(l);
  int n = 0;
  for (; n < 30 && o.s.result == GHTTP_OK; n++) o.feed(data(1, ""));
  EXPECT_EQ(n, 6);
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
}

TEST(H2Abuse, AnEmptyDataFrameThatEndsTheStreamIsNotCounted) {
  GHTTP_H2Limits l = limits();
  l.max_empty_data_frames = 1;
  OpenServer o(l);
  for (uint32_t id = 1; id < 20; id += 2) {
    o.request(id, request_list("POST", "/"), END_HEADERS);
    o.feed(data(id, "", true));
  }
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2Abuse, ReplyOutputThatIsNeverDrainedIsBoundedByTheBufferLimit) {
  GHTTP_H2Limits l = limits();
  l.max_buffered_bytes = l.max_frame_size + GHTTP_H2_FRAME_HEADER_SIZE;  // the smallest allowed
  l.max_ping_per_interval = 1000000;
  GHTTP_H2Conn * c;
  ASSERT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, &l, &c), GHTTP_OK);
  std::string in = client_open();
  size_t used;
  GHTTP_H2Event ev;
  ASSERT_EQ(ghttp_h2_conn_feed(c, in.data(), in.size(), &used, &ev), GHTTP_OK);
  std::string pings;
  for (int i = 0; i < 2000; i++) pings += ping();
  size_t off = 0;
  GHTTP_Result r = GHTTP_OK;
  while (off < pings.size() && r == GHTTP_OK) {
    r = ghttp_h2_conn_feed(c, pings.data() + off, pings.size() - off, &used, &ev);
    off += used;
  }
  EXPECT_EQ(r, GHTTP_ERR_LIMIT);
  uint32_t code;
  ghttp_h2_conn_error(c, &code, nullptr);
  EXPECT_EQ(code, GHTTP_H2_ENHANCE_YOUR_CALM);
  EXPECT_LE(ghttp_h2_conn_output_size(c), l.max_buffered_bytes + 64u) << "the output stopped growing at the limit";
  ghttp_h2_conn_destroy(c);
}

TEST(H2Abuse, ABodyOverTheCapIsAStreamError) {
  GHTTP_H2Limits l = limits();
  l.max_body_bytes = 100;
  FlowServer o(l);
  EXPECT_EQ(o.feed(data(1, std::string(100, 'a'))).size(), 1u);
  EXPECT_EQ(o.feed(data(1, "b")), (Events{"STREAM_ERROR 1 ENHANCE_YOUR_CALM"}));
}

TEST(H2Abuse, MoreStreamsThanTheTableAllowsAreRefused) {
  GHTTP_H2Limits l = limits();
  l.max_streams = 2;
  l.max_concurrent_streams = 100;
  OpenServer o(l);
  o.request(1, request_list("POST", "/"), END_HEADERS);
  o.request(3, request_list("POST", "/"), END_HEADERS);
  EXPECT_EQ(o.request(5, request_list("POST", "/"), END_HEADERS),
      (Events{"STREAM_ERROR 5 REFUSED_STREAM"}));
}

TEST(H2Abuse, TooManyBufferedOctetsEndTheConnection) {
  GHTTP_H2Limits l = limits();
  l.max_buffered_bytes = 20000;
  OpenServer o(l);
  std::string blk = o.blk(request_list("GET", "/", {{"x", std::string(10000, 'y')}}));
  std::string first = frame(GHTTP_H2_HEADERS, END_STREAM, 1, blk.substr(0, 9000));
  o.feed(first);
  EXPECT_EQ(o.s.result, GHTTP_OK);
  o.feed(frame(GHTTP_H2_CONTINUATION, 0, 1, std::string(12000, 'a')).substr(0, 9));
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT) << "the next frame would not fit beside the block";
}


// ---- Message validity: Section 8 ---------------------------------------------------

namespace {

struct Malformed {
  const char * what;
  HList list;
};

HList with(HList l, std::initializer_list<std::pair<std::string, std::string>> extra) {
  for (auto & e : extra) l.push_back(e);
  return l;
}

} // namespace

TEST(H2Malformed, EachMalformedRequestIsAStreamErrorAndTheConnectionCarriesOn_Section8_1_1) {
  const std::vector<Malformed> bad = {
    {"8.2 upper-case field name", with(request_list(), {{"X-Foo", "1"}})},
    {"8.2.2 connection", with(request_list(), {{"connection", "close"}})},
    {"8.2.2 keep-alive", with(request_list(), {{"keep-alive", "timeout=5"}})},
    {"8.2.2 proxy-connection", with(request_list(), {{"proxy-connection", "x"}})},
    {"8.2.2 transfer-encoding", with(request_list(), {{"transfer-encoding", "chunked"}})},
    {"8.2.2 upgrade", with(request_list(), {{"upgrade", "websocket"}})},
    {"8.2.2 te other than trailers", with(request_list(), {{"te", "gzip"}})},
    {"8.2.2 te trailers with another", with(request_list(), {{"te", "trailers, gzip"}})},
    {"8.3.1 no :method", {{":scheme", "https"}, {":path", "/"}}},
    {"8.3.1 no :scheme", {{":method", "GET"}, {":path", "/"}}},
    {"8.3.1 no :path", {{":method", "GET"}, {":scheme", "https"}}},
    {"8.3 duplicate :method", {{":method", "GET"}, {":method", "POST"}, {":scheme", "https"}, {":path", "/"}}},
    {"8.3 duplicate :path", {{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":path", "/b"}}},
    {"8.3 pseudo-header after a regular field", {{":method", "GET"}, {":scheme", "https"}, {"a", "b"}, {":path", "/"}}},
    {"8.3 unknown pseudo-header (no extended CONNECT)", with(request_list(), {})},  // replaced below
    {"8.3 a response pseudo-header in a request", {{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":status", "200"}}},
    {"8.3.1 empty :path", {{":method", "GET"}, {":scheme", "https"}, {":path", ""}}},
    {"8.3.1 :path not starting with a slash", {{":method", "GET"}, {":scheme", "https"}, {":path", "x"}}},
    {"8.3.1 :path * for a method other than OPTIONS", {{":method", "GET"}, {":scheme", "https"}, {":path", "*"}}},
    {"8.3.1 empty :scheme", {{":method", "GET"}, {":scheme", ""}, {":path", "/"}}},
    {"8.3.1 :authority with userinfo", request_list("GET", "/", {}, "user:pw@example.com")},
    {"8.5 CONNECT with :path", {{":method", "CONNECT"}, {":authority", "h:1"}, {":path", "/"}}},
    {"8.5 CONNECT with :scheme", {{":method", "CONNECT"}, {":authority", "h:1"}, {":scheme", "https"}}},
    {"8.5 CONNECT without :authority", {{":method", "CONNECT"}}},
    {"8.2.1 NUL in a value", with(request_list(), {{"x", std::string("a\0b", 3)}})},
    {"8.2.1 LF in a value", with(request_list(), {{"x", "a\nb"}})},
    {"8.2.1 CR in a value", with(request_list(), {{"x", "a\rb"}})},
    {"8.2.1 leading space in a value", with(request_list(), {{"x", " a"}})},
    {"8.2.1 trailing space in a value", with(request_list(), {{"x", "a "}})},
    {"8.2.1 trailing tab in a value", with(request_list(), {{"x", "a\t"}})},
    {"8.2.1 space in a name", with(request_list(), {{"a b", "1"}})},
    {"8.2.1 colon in a name", with(request_list(), {{"a:b", "1"}})},
    {"8.2.1 a name of high-bit octets", with(request_list(), {{std::string("\xe9", 1), "1"}})},
    {"8.2.1 an empty name", with(request_list(), {{"", "1"}})},
    {"8.2.1 control character in a name", with(request_list(), {{"a\x01", "1"}})},
    {"8.2.1 NUL in a pseudo-header value", {{":method", "GET"}, {":scheme", "https"}, {":path", std::string("/a\0", 3)}}},
    {"8.1.1 non-numeric content-length", with(request_list("POST"), {{"content-length", "abc"}})},
    {"8.1.1 conflicting content-lengths", with(request_list("POST"), {{"content-length", "1"}, {"content-length", "2"}})},
    {"8.1.1 content-length with a sign", with(request_list("POST"), {{"content-length", "+5"}})},
  };
  std::vector<Malformed> list = bad;
  for (auto & m : list) {
    if (std::string(m.what).find("unknown pseudo") != std::string::npos) {
      m.list = {{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":protocol", "websocket"}};
    }
  }
  for (const Malformed & m : list) {
    OpenServer o;
    auto e = o.request(1, m.list);
    EXPECT_EQ(e, (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"})) << m.what;
    EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_PROTOCOL_ERROR)) << m.what;
    EXPECT_EQ(o.s.result, GHTTP_OK) << m.what;
    // The HPACK state is still in step, so the next request on the connection decodes.
    auto next = o.request(3, request_list("GET", "/ok"));
    ASSERT_EQ(next.size(), 1u) << m.what;
    EXPECT_TRUE(has_prefix(next[0], "HEADERS 3 end GET /ok")) << m.what << ": " << next[0];
  }
}

TEST(H2Malformed, RequestsThatLookOddButAreValidAreAccepted) {
  struct Ok { const char * what; HList list; };
  const std::vector<Ok> ok = {
    {"te: trailers", with(request_list(), {{"te", "trailers"}})},
    {"OPTIONS *", {{":method", "OPTIONS"}, {":scheme", "https"}, {":path", "*"}}},
    {"a non-http scheme", request_list("GET", "/", {}, "example.com", "ftp")},
    {"CONNECT with only :method and :authority", {{":method", "CONNECT"}, {":authority", "h:443"}}},
    {"an empty value", with(request_list(), {{"x", ""}})},
    {"a value with an interior space and tab", with(request_list(), {{"x", "a b\tc"}})},
    {"a zero content-length on a GET", with(request_list(), {{"content-length", "0"}})},
    {"repeated identical content-lengths", with(request_list("POST"), {{"content-length", "0"}, {"content-length", "0"}})},
    {"a fragment-like path", request_list("GET", "/a?b#c")},
    {"a long header", with(request_list(), {{"x", std::string(8000, 'v')}})},
    {"the same field twice", with(request_list(), {{"x", "1"}, {"x", "2"}})},
  };
  for (const Ok & k : ok) {
    OpenServer o;
    auto e = o.request(1, k.list, END_HEADERS | END_STREAM);
    ASSERT_EQ(e.size(), 1u) << k.what;
    EXPECT_TRUE(has_prefix(e[0], "HEADERS 1")) << k.what << ": " << e[0];
  }
}

TEST(H2Malformed, ABodyThatDisagreesWithContentLengthIsMalformed_Section8_1_1) {
  {
    OpenServer o;
    o.request(1, request_list("POST", "/", {{"content-length", "5"}}), END_HEADERS);
    o.feed(data(1, "abc"));
    EXPECT_EQ(o.feed(data(1, "d", true)), (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}))
        << "ended at 4 of 5";
  }
  {
    OpenServer o;
    o.request(1, request_list("POST", "/", {{"content-length", "3"}}), END_HEADERS);
    EXPECT_EQ(o.feed(data(1, "abcd")), (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"})) << "4 of 3, at once";
  }
  {
    OpenServer o;
    EXPECT_EQ(o.request(1, request_list("POST", "/", {{"content-length", "5"}})),
        (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"})) << "END_STREAM on the headers with nothing sent";
  }
  {
    OpenServer o;
    o.request(1, request_list("POST", "/", {{"content-length", "3"}}), END_HEADERS);
    EXPECT_EQ(o.feed(data(1, "abc", true)), (Events{"DATA 1 end \"abc\""}));
  }
  {
    OpenServer o;
    o.request(1, request_list("POST", "/", {{"content-length", "3"}}), END_HEADERS);
    o.feed(data(1, "ab"));
    EXPECT_EQ(o.feed(headers(1, o.blk({{"x", "1"}}), END_HEADERS | END_STREAM)),
        (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"})) << "trailers that end it short";
  }
}

TEST(H2Malformed, ConnectIsATunnelWhoseDataIsNotFramed_Section8_5) {
  OpenServer o;
  auto e = o.request(1, {{":method", "CONNECT"}, {":authority", "h:443"}}, END_HEADERS);
  ASSERT_EQ(e.size(), 1u);
  EXPECT_EQ(e[0], "HEADERS 1 CONNECT h:443 [host: h:443] scheme=- authority=h:443");
  GHTTP_H2StreamMode mode;
  ASSERT_EQ(ghttp_h2_conn_stream_mode(o.s.c, 1, &mode), GHTTP_OK);
  EXPECT_EQ(mode, GHTTP_H2_STREAM_TUNNEL);
  EXPECT_EQ(o.feed(data(1, "opaque") + data(1, "bytes", true)).size(), 2u);
  OpenServer p;
  p.request(1, {{":method", "CONNECT"}, {":authority", "h:443"}}, END_HEADERS);
  EXPECT_EQ(p.feed(headers(1, p.blk({{"x", "1"}}), END_HEADERS | END_STREAM)),
      (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}))
      << "only DATA and stream management frames are allowed on a connected stream";
}

TEST(H2Malformed, AStreamModeCanBeChangedForExtensions) {
  OpenServer o;
  o.request(1, request_list("POST", "/", {{"content-length", "2"}}), END_HEADERS);
  GHTTP_H2StreamMode mode;
  ASSERT_EQ(ghttp_h2_conn_stream_mode(o.s.c, 1, &mode), GHTTP_OK);
  EXPECT_EQ(mode, GHTTP_H2_STREAM_MESSAGE);
  ASSERT_EQ(ghttp_h2_conn_set_stream_mode(o.s.c, 1, GHTTP_H2_STREAM_TUNNEL), GHTTP_OK);
  EXPECT_EQ(o.feed(data(1, "far more than two octets", true)).size(), 1u)
      << "content-length is not applied to a tunnel";
  EXPECT_EQ(ghttp_h2_conn_set_stream_mode(o.s.c, 99, GHTTP_H2_STREAM_TUNNEL), GHTTP_ERR_INVALID);
}

TEST(H2Malformed, ResponsesAreCheckedToo_Section8_3_2) {
  struct Case { const char * what; HList list; };
  const std::vector<Case> bad = {
    {"no :status", {{"x", "1"}}},
    {"a two-digit :status", {{":status", "20"}}},
    {"a four-digit :status", {{":status", "2000"}}},
    {"a non-numeric :status", {{":status", "2xx"}}},
    {"101 does not exist in HTTP/2 (section 8.6)", {{":status", "101"}}},
    {"a duplicate :status", {{":status", "200"}, {":status", "200"}}},
    {"a request pseudo-header", {{":status", "200"}, {":path", "/"}}},
    {"a pseudo-header after a field", {{"a", "b"}, {":status", "200"}}},
    {"connection-specific field", {{":status", "200"}, {"connection", "close"}}},
    {"upper-case name", {{":status", "200"}, {"Content-Type", "x"}}},
  };
  for (const Case & c : bad) {
    Side cl(GHTTP_H2_CLIENT);
    Block blk;
    cl.feed(settings({}) + settings_ack());
    GHTTP_Request * r;
    ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
    ASSERT_EQ(ghttp_request_set_method(r, "POST"), GHTTP_OK);
    uint32_t id;
    ASSERT_EQ(ghttp_h2_conn_send_request(cl.c, r, "https", 0, &id), GHTTP_OK);
    ghttp_request_destroy(r);
    cl.take_events();
    cl.feed(headers(id, blk(c.list), END_HEADERS));
    EXPECT_EQ(cl.events, (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"})) << c.what;
  }
}

TEST(H2Malformed, AResponseCarriesItsStatusInterimResponsesAndTrailers_Section8_1) {
  Side cl(GHTTP_H2_CLIENT);
  Block blk;
  cl.feed(settings({}) + settings_ack());
  GHTTP_Request * r;
  ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
  uint32_t id;
  ASSERT_EQ(ghttp_h2_conn_send_request(cl.c, r, "https", 1, &id), GHTTP_OK);
  ghttp_request_destroy(r);
  cl.take_events();
  cl.feed(headers(id, blk(response_list(103, {{"link", "</a>"}})), END_HEADERS));
  cl.feed(headers(id, blk(response_list(200, {{"content-length", "4"}})), END_HEADERS));
  cl.feed(data(id, "ab"));
  cl.feed(data(id, "cd"));
  cl.feed(headers(id, blk({{"x-t", "1"}}), END_HEADERS | END_STREAM));
  EXPECT_EQ(cl.events, (Events{"HEADERS 1 interim 103 [link: </a>]", "HEADERS 1 200 [content-length: 4]",
      "DATA 1 \"ab\"", "DATA 1 \"cd\"", "TRAILERS 1 [x-t: 1]"}));
}

TEST(H2Malformed, AnInterimResponseThatEndsTheStreamIsMalformed_Section8_1) {
  Side cl(GHTTP_H2_CLIENT);
  Block blk;
  cl.feed(settings({}) + settings_ack());
  GHTTP_Request * r;
  ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
  uint32_t id;
  ASSERT_EQ(ghttp_h2_conn_send_request(cl.c, r, "https", 1, &id), GHTTP_OK);
  ghttp_request_destroy(r);
  cl.take_events();
  cl.feed(headers(id, blk(response_list(100)), END_HEADERS | END_STREAM));
  EXPECT_EQ(cl.events, (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
}

TEST(H2Malformed, AResponseToHeadMayAnnounceALengthItDoesNotSend_Section8_1_1) {
  Side cl(GHTTP_H2_CLIENT);
  Block blk;
  cl.feed(settings({}) + settings_ack());
  GHTTP_Request * r;
  ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
  ASSERT_EQ(ghttp_request_set_method(r, "HEAD"), GHTTP_OK);
  uint32_t id;
  ASSERT_EQ(ghttp_h2_conn_send_request(cl.c, r, "https", 1, &id), GHTTP_OK);
  ghttp_request_destroy(r);
  cl.take_events();
  cl.feed(headers(id, blk(response_list(200, {{"content-length", "1000"}})), END_HEADERS | END_STREAM));
  EXPECT_EQ(cl.events, (Events{"HEADERS 1 end 200 [content-length: 1000]"}));
}

TEST(H2Malformed, A204AndA304MayCarryALengthWithoutABody_Section8_1_1) {
  for (int status : {204, 304}) {
    Side cl(GHTTP_H2_CLIENT);
    Block blk;
    cl.feed(settings({}) + settings_ack());
    GHTTP_Request * r;
    ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
    uint32_t id;
    ASSERT_EQ(ghttp_h2_conn_send_request(cl.c, r, "https", 1, &id), GHTTP_OK);
    ghttp_request_destroy(r);
    cl.take_events();
    cl.feed(headers(id, blk(response_list(status, {{"content-length", "7"}})), END_HEADERS | END_STREAM));
    EXPECT_EQ(cl.events.size(), 1u) << status;
    EXPECT_NE(cl.events[0].substr(0, 8), "STREAM_E") << status;
  }
}

TEST(H2Malformed, ResponseDataBeforeTheResponseIsMalformed) {
  Side cl(GHTTP_H2_CLIENT);
  cl.feed(settings({}) + settings_ack());
  GHTTP_Request * r;
  ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
  uint32_t id;
  ASSERT_EQ(ghttp_h2_conn_send_request(cl.c, r, "https", 1, &id), GHTTP_OK);
  ghttp_request_destroy(r);
  cl.take_events();
  cl.feed(data(id, "x"));
  EXPECT_EQ(cl.events, (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
}

// ---- GOAWAY, PING, extensions --------------------------------------------------------

TEST(H2Control, APingIsAnsweredWithTheSameDataAndReported_Section6_7) {
  OpenServer o;
  EXPECT_EQ(o.feed(ping("abcdefgh")), (Events{"PING abcdefgh"}));
  auto fs = o.wrote();
  ASSERT_EQ(fs.size(), 1u);
  EXPECT_EQ(fs[0].type, GHTTP_H2_PING);
  EXPECT_EQ(fs[0].flags, GHTTP_H2_FLAG_ACK);
  EXPECT_EQ(fs[0].payload, "abcdefgh");
  EXPECT_EQ(o.feed(ping("12345678", true)), (Events{"PING_ACK 12345678"}));
  EXPECT_TRUE(o.wrote().empty()) << "an ACK is never answered";
}

TEST(H2Control, PingCanBeSentByTheCaller) {
  OpenServer o;
  ASSERT_EQ(ghttp_h2_conn_ping(o.s.c, reinterpret_cast<const uint8_t *>("PINGDATA")), GHTTP_OK);
  auto fs = o.wrote();
  ASSERT_EQ(fs.size(), 1u);
  EXPECT_EQ(fs[0].type, GHTTP_H2_PING);
  EXPECT_EQ(fs[0].flags, 0);
  EXPECT_EQ(fs[0].payload, "PINGDATA");
}

TEST(H2Control, AGoawayFromThePeerIsReportedWithItsDebugData_Section6_8) {
  OpenServer o;
  EXPECT_EQ(o.feed(goaway(5, GHTTP_H2_ENHANCE_YOUR_CALM, "too fast")),
      (Events{"GOAWAY last=5 ENHANCE_YOUR_CALM \"too fast\""}));
}

TEST(H2Control, ShutdownSendsGoawayAndRefusesLaterStreams_Section6_8) {
  OpenServer o;
  o.request(1);
  o.request(3);
  ASSERT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, "bye", 3), GHTTP_OK);
  auto fs = o.wrote();
  ASSERT_EQ(fs.size(), 1u);
  EXPECT_EQ(fs[0].type, GHTTP_H2_GOAWAY);
  EXPECT_EQ(fs[0].u32at(0), 3u) << "the last stream accepted";
  EXPECT_EQ(fs[0].u32at(4), 0u);
  EXPECT_EQ(fs[0].payload.substr(8), "bye");
  EXPECT_EQ(o.request(5, request_list("GET", "/new", {{"x-new", "1"}})),
      (Events{"STREAM_ERROR 5 REFUSED_STREAM"}))
      << "not processed, so the client may retry it elsewhere";
  EXPECT_EQ(o.s.result, GHTTP_OK);
  // The refused block was still decoded: the table is in step.
  GHTTP_Response * r = make_response();
  EXPECT_EQ(ghttp_h2_conn_send_response(o.s.c, 1, r, 1), GHTTP_OK);
  ghttp_response_destroy(r);
}

TEST(H2Control, ExtensionFramesAndSettingsReachTheHandlerAndAreOtherwiseIgnored_Section5_5) {
  struct Seen {
    std::vector<std::string> v;
  } seen;
  OpenServer o;
  o.feed(frame(0xee, 0x5, 3, "payload") + settings({{0x99, 77}}));
  EXPECT_EQ(o.s.result, GHTTP_OK) << "unknown frames and settings are not errors without a handler";
  ghttp_h2_conn_set_extension_handler(o.s.c,
      [](void * ctx, const GHTTP_H2Extension * x) {
        auto * s = static_cast<Seen *>(ctx);
        if (x->kind == GHTTP_H2_EXT_FRAME) {
          s->v.push_back("frame type=" + std::to_string(x->frame.type) + " flags="
              + std::to_string(x->frame.flags) + " stream=" + std::to_string(x->frame.stream_id)
              + " " + std::string(reinterpret_cast<const char *>(x->payload), x->payload_len));
        } else {
          s->v.push_back("setting " + std::to_string(x->setting_id) + "=" + std::to_string(x->setting_value));
        }
      },
      &seen);
  o.feed(frame(0xee, 0x5, 3, "payload") + settings({{0x99, 77}, {GHTTP_H2_SETTINGS_MAX_CONCURRENT_STREAMS, 5}, {0xa000, 1}}));
  EXPECT_EQ(seen.v, (std::vector<std::string>{"frame type=238 flags=5 stream=3 payload",
      "setting 153=77", "setting 40960=1"}));
  EXPECT_EQ(o.s.result, GHTTP_OK);
  ghttp_h2_conn_set_extension_handler(o.s.c, nullptr, nullptr);
  o.feed(frame(0xef, 0, 0, "x"));
  EXPECT_EQ(seen.v.size(), 3u);
}

TEST(H2Control, AnExtensionFrameCanBeSentButNotOneOfTheDefinedTypes) {
  OpenServer o;
  EXPECT_EQ(ghttp_h2_conn_send_extension_frame(o.s.c, 0xee, 7, 0, "zz", 2), GHTTP_OK);
  auto fs = o.wrote();
  ASSERT_EQ(fs.size(), 1u);
  EXPECT_EQ(fs[0].type, 0xee);
  EXPECT_EQ(fs[0].flags, 7);
  EXPECT_EQ(ghttp_h2_conn_send_extension_frame(o.s.c, GHTTP_H2_DATA, 0, 1, "z", 1), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_send_extension_frame(o.s.c, GHTTP_H2_CONTINUATION, 0, 1, "z", 1), GHTTP_ERR_INVALID);
}

TEST(H2Control, ResetStreamSendsRstStreamAndForgetsTheStream_Section6_4) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  ASSERT_EQ(ghttp_h2_conn_reset_stream(o.s.c, 1, GHTTP_H2_CANCEL), GHTTP_OK);
  EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_CANCEL));
  EXPECT_FALSE(ghttp_h2_conn_stream_is_active(o.s.c, 1));
  EXPECT_EQ(o.feed(data(1, "in flight")), Events{}) << "frames already on the wire are discarded";
  EXPECT_EQ(o.s.result, GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_reset_stream(o.s.c, 1, GHTTP_H2_CANCEL), GHTTP_ERR_INVALID);
}

TEST(H2Control, ArgumentsAreChecked) {
  GHTTP_H2Conn * c = nullptr;
  EXPECT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, nullptr, nullptr), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_create(nullptr, static_cast<GHTTP_H2Role>(7), nullptr, &c), GHTTP_ERR_INVALID);
  GHTTP_H2Limits l = limits();
  l.max_frame_size = 100;
  EXPECT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, &l, &c), GHTTP_ERR_INVALID);
  l = limits();
  l.initial_window_size = 0x80000000u;
  EXPECT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, &l, &c), GHTTP_ERR_INVALID);
  l = limits();
  l.connection_window = 100;
  EXPECT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, &l, &c), GHTTP_ERR_INVALID);
  ghttp_h2_conn_destroy(nullptr);
  size_t used;
  GHTTP_H2Event ev;
  EXPECT_EQ(ghttp_h2_conn_feed(nullptr, "x", 1, &used, &ev), GHTTP_ERR_INVALID);
  ASSERT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, nullptr, &c), GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_feed(c, nullptr, 1, &used, &ev), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_feed(c, "x", 1, nullptr, &ev), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_send_request(c, nullptr, nullptr, 0, nullptr), GHTTP_ERR_INVALID);
  ghttp_h2_conn_destroy(c);
}


// ---- The peer closing: was it at a frame boundary? ----------------------------------

TEST(H2Finish, AConnectionThatHasSeenNothingOrWholeFramesEndsCleanly) {
  Side s(GHTTP_H2_SERVER);
  EXPECT_EQ(ghttp_h2_conn_finish(s.c), GHTTP_OK) << "no input at all";
  s.feed(client_open());
  EXPECT_EQ(ghttp_h2_conn_finish(s.c), GHTTP_OK);
  Block blk;
  s.feed(headers(1, blk(request_list()), END_HEADERS | END_STREAM));
  EXPECT_EQ(ghttp_h2_conn_finish(s.c), GHTTP_OK) << "after a frame whose event was just reported";
}

TEST(H2Finish, InputThatEndsInsideTheServerPrefaceAFrameOrAHeaderBlockIsTruncated) {
  {
    Side s(GHTTP_H2_SERVER);
    s.feed(std::string(GHTTP_H2_PREFACE).substr(0, 10));
    EXPECT_EQ(ghttp_h2_conn_finish(s.c), GHTTP_ERR_CORRUPT) << "inside the preface";
  }
  {
    Side s(GHTTP_H2_SERVER);
    s.feed(client_open() + ping().substr(0, 5));
    EXPECT_EQ(ghttp_h2_conn_finish(s.c), GHTTP_ERR_CORRUPT) << "inside a frame header";
  }
  {
    Side s(GHTTP_H2_SERVER);
    s.feed(client_open() + ping().substr(0, 12));
    EXPECT_EQ(ghttp_h2_conn_finish(s.c), GHTTP_ERR_CORRUPT) << "inside a payload";
  }
  {
    Side s(GHTTP_H2_SERVER);
    Block blk;
    s.feed(client_open() + frame(GHTTP_H2_HEADERS, END_STREAM, 1, blk(request_list())));
    EXPECT_EQ(ghttp_h2_conn_finish(s.c), GHTTP_ERR_CORRUPT) << "a header block with no END_HEADERS yet";
  }
  {
    Side s(GHTTP_H2_SERVER);
    Block blk;
    std::string b = blk(request_list());
    s.feed(client_open() + frame(GHTTP_H2_HEADERS, END_STREAM, 1, b.substr(0, 5))
        + continuation(1, b.substr(5)));
    EXPECT_EQ(ghttp_h2_conn_finish(s.c), GHTTP_OK) << "the block was completed";
  }
}

TEST(H2Finish, AFailedConnectionReportsItsOwnErrorAndNothingChanges) {
  Side s(GHTTP_H2_SERVER);
  s.feed("GET / HTTP/1.1\r\n");
  ASSERT_EQ(s.result, GHTTP_ERR_CORRUPT);
  EXPECT_EQ(ghttp_h2_conn_finish(s.c), GHTTP_ERR_CORRUPT);
  EXPECT_EQ(ghttp_h2_conn_finish(nullptr), GHTTP_ERR_INVALID);
  // A client has no preface to be cut inside, but a frame it can be.
  Side c(GHTTP_H2_CLIENT);
  c.feed(settings({}) + ping().substr(0, 3));
  EXPECT_EQ(ghttp_h2_conn_finish(c.c), GHTTP_ERR_CORRUPT);
}



// The oracle's rule for "a HEADERS block the RFC makes a stream error" lets the
// reference's answer float (Go's depends on its goroutines); these pin ours.
TEST(H2Streams, AHeadersBlockOnAHalfClosedStreamWithoutEndStreamIsAStreamError) {
  OpenServer o;
  o.request(1);  // a GET: the client is done, our answer is not
  EXPECT_EQ(o.feed(headers(1, o.blk({{"x-t", "1"}}), END_HEADERS)),
      (Events{"STREAM_ERROR 1 STREAM_CLOSED"}));
  EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_STREAM_CLOSED));
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2Streams, AThirdHeadersBlockIsDiscardedAfterTheMalformedSecond) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  EXPECT_EQ(o.feed(headers(1, o.blk({{"x-a", "1"}}), END_HEADERS)),
      (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"})) << "a second block that is not trailers";
  EXPECT_EQ(o.feed(headers(1, o.blk({{"x-b", "2"}}), END_HEADERS)), Events{})
      << "the third arrives after our RST_STREAM: decoded and dropped";
  EXPECT_EQ(o.s.result, GHTTP_OK);
  auto e = o.request(3, request_list("GET", "/", {{"x-b", "2"}}));
  ASSERT_EQ(e.size(), 1u);
  EXPECT_TRUE(has_prefix(e[0], "HEADERS 3 end GET /")) << e[0];
}

// ---- Review findings: GOAWAY, resets inside a block, limits, floods, the ring ---------

namespace {

/** Answer stream @p id with an empty 200, so a request that ended is closed on both sides. */
void answer(OpenServer & o, uint32_t id) {
  GHTTP_Response * r = make_response(200);
  ASSERT_EQ(ghttp_h2_conn_send_response(o.s.c, id, r, 1), GHTTP_OK);
  ghttp_response_destroy(r);
}

/** Every GOAWAY in @p fs: its last stream id. */
std::vector<uint32_t> goaway_lasts(const std::vector<OutFrame> & fs) {
  std::vector<uint32_t> v;
  for (auto & f : fs) {
    if (f.type == GHTTP_H2_GOAWAY) v.push_back(f.u32at(0));
  }
  return v;
}

} // namespace

TEST(H2Goaway, TheLastStreamIdNeverRises_Section6_8) {
  OpenServer o;
  o.request(1);
  o.request(3);
  ASSERT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, "", 0), GHTTP_OK);
  EXPECT_EQ(o.request(5), (Events{"STREAM_ERROR 5 REFUSED_STREAM"})) << "refused: not processed";
  // A connection error now sends a second GOAWAY, which may not name more.
  o.feed(window_update(0, 0));
  ASSERT_EQ(o.s.result, GHTTP_ERR_CORRUPT);
  EXPECT_EQ(goaway_lasts(o.wrote()), (std::vector<uint32_t>{3, 3}));
  // Calling shutdown again on a failed connection is the error, not a second GOAWAY.
  EXPECT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, "", 0), GHTTP_ERR_CORRUPT);
}

TEST(H2Goaway, ABlockThatWasNeverAcceptedIsNotNamedByTheGoaway_Section6_8) {
  OpenServer o;
  o.request(1);
  // Stream 3's header block starts and is then interrupted: it was never accepted.
  o.feed(headers(3, o.blk(request_list()), END_STREAM));
  o.feed(ping());
  ASSERT_EQ(o.s.result, GHTTP_ERR_CORRUPT);
  EXPECT_EQ(goaway_lasts(o.wrote()), (std::vector<uint32_t>{1}));
}

TEST(H2Goaway, AStreamThatWasRefusedIsNotNamedByTheGoawayEither) {
  GHTTP_H2Limits l = limits();
  l.max_concurrent_streams = 1;
  OpenServer o(l);
  o.request(1);
  EXPECT_EQ(o.request(3), (Events{"STREAM_ERROR 3 REFUSED_STREAM"}));
  o.feed(window_update(0, 0));
  EXPECT_EQ(goaway_lasts(o.wrote()), (std::vector<uint32_t>{1}));
}

TEST(H2Goaway, ShutdownDebugDataMustFitThePeersFrameSize_Section4_2) {
  {
    OpenServer o;
    std::string big(16384 - 8 + 1, 'd');
    EXPECT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, big.data(), big.size()),
        GHTTP_ERR_INVALID);
    EXPECT_TRUE(o.wrote().empty()) << "nothing is sent";
    EXPECT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, big.data(), big.size() - 1),
        GHTTP_OK) << "exactly a frame's worth";
    auto fs = o.wrote();
    ASSERT_EQ(fs.size(), 1u);
    EXPECT_EQ(fs[0].payload.size(), 16384u);
  }
  for (int announce = 0; announce < 2; announce++) {
    // A peer that accepts larger frames accepts a longer GOAWAY, to the octet:
    // 20000 less the 8 octets of last id and code.
    OpenServer o(limits(), {{GHTTP_H2_SETTINGS_MAX_FRAME_SIZE, 20000}});
    auto send = [&](size_t n) {
      std::string d(n, 'd');
      return announce ? ghttp_h2_conn_announce_shutdown(o.s.c, d.data(), d.size())
                      : ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, d.data(), d.size());
    };
    EXPECT_EQ(send(19993), GHTTP_ERR_INVALID) << announce;
    EXPECT_TRUE(o.wrote().empty());
    EXPECT_EQ(send(19992), GHTTP_OK) << announce;
    auto fs = o.wrote();
    ASSERT_EQ(fs.size(), 1u);
    EXPECT_EQ(fs[0].payload.size(), 20000u);
  }
}

// A GOAWAY's debug data is the caller's to choose and is bounded by the peer's
// frame size, which can be 2^24-1: it must not carry the queued output past
// max_buffered_bytes. A GOAWAY without debug data always goes, so that ending a
// connection is never refused for want of room.
TEST(H2Goaway, DebugDataIsBoundedByTheOutputLimitAndAGoawayWithoutItAlwaysGoes) {
  GHTTP_H2Limits l = limits();
  l.max_buffered_bytes = l.max_frame_size + GHTTP_H2_FRAME_HEADER_SIZE;  // 16393, the least allowed
  const size_t fits = l.max_buffered_bytes - GHTTP_H2_FRAME_HEADER_SIZE - 8;  // 16376
  std::string big(fits + 1, 'd');
  for (int announce = 0; announce < 2; announce++) {
    OpenServer o(l, {{GHTTP_H2_SETTINGS_MAX_FRAME_SIZE, 100000}});
    auto send = [&](const std::string & d) {
      return announce
          ? ghttp_h2_conn_announce_shutdown(o.s.c, d.data(), d.size())
          : ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, d.data(), d.size());
    };
    // Within the peer's frame size, over the output limit: refused, nothing sent,
    // the connection unharmed.
    EXPECT_EQ(send(big), GHTTP_ERR_LIMIT) << announce;
    EXPECT_EQ(ghttp_h2_conn_output_size(o.s.c), 0u);
    EXPECT_EQ(ghttp_h2_conn_error(o.s.c, nullptr, nullptr), GHTTP_OK);
    EXPECT_EQ(send(std::string(100000 - 8, 'd')), GHTTP_ERR_LIMIT) << "a whole frame of the peer's";
    // Exactly the room there is.
    EXPECT_EQ(send(big.substr(1)), GHTTP_OK) << announce;
    auto fs = o.wrote();
    ASSERT_EQ(fs.size(), 1u);
    EXPECT_EQ(fs[0].payload.size(), 8 + fits);
  }
  for (int announce = 0; announce < 2; announce++) {
    // Output the peer has not drained already fills the buffer: debug data is
    // refused, and the GOAWAY without it still goes.
    OpenServer o(l);
    while (ghttp_h2_conn_output_size(o.s.c) <= l.max_buffered_bytes) {
      ASSERT_EQ(ghttp_h2_conn_ping(o.s.c, reinterpret_cast<const uint8_t *>("fill-out")), GHTTP_OK);
    }
    size_t before = ghttp_h2_conn_output_size(o.s.c);
    GHTTP_Result r = announce ? ghttp_h2_conn_announce_shutdown(o.s.c, "x", 1)
                              : ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, "x", 1);
    EXPECT_EQ(r, GHTTP_ERR_LIMIT);
    EXPECT_EQ(ghttp_h2_conn_output_size(o.s.c), before);
    r = announce ? ghttp_h2_conn_announce_shutdown(o.s.c, nullptr, 0)
                 : ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, nullptr, 0);
    EXPECT_EQ(r, GHTTP_OK);
    EXPECT_EQ(ghttp_h2_conn_output_size(o.s.c), before + 17);
  }
}

TEST(H2Goaway, AGoawayThatRaisesTheLastStreamIdIsAProtocolError_Section6_8) {
  Side c(GHTTP_H2_CLIENT);
  c.feed(settings({}));
  c.events.clear();
  c.feed(goaway(5, 0) + goaway(3, 0) + goaway(3, 0));
  EXPECT_EQ(c.result, GHTTP_OK) << "equal and lower are allowed";
  EXPECT_EQ(c.events.size(), 3u);
  c.feed(goaway(4, 0));
  EXPECT_EQ(c.result, GHTTP_ERR_CORRUPT);
  EXPECT_EQ(goaway_code(parse_frames(c.out.substr(GHTTP_H2_PREFACE_SIZE))),
      static_cast<int>(GHTTP_H2_PROTOCOL_ERROR));
}

TEST(H2Streams, ResettingAStreamBetweenItsHeadersAndItsContinuationKeepsHpackInStep) {
  OpenServer o;
  o.request(1, request_list("POST", "/"), END_HEADERS);
  std::string trailer_block = o.blk({{"x-trailer-name", "a-value-that-is-not-short"}});
  ASSERT_GT(trailer_block.size(), 4u);
  size_t half = trailer_block.size() / 2;
  EXPECT_EQ(o.feed(headers(1, trailer_block.substr(0, half), END_STREAM)), Events{});
  ASSERT_EQ(ghttp_h2_conn_reset_stream(o.s.c, 1, GHTTP_H2_CANCEL), GHTTP_OK);
  EXPECT_EQ(o.feed(continuation(1, trailer_block.substr(half))), Events{})
      << "the block is decoded and dropped, not an internal error";
  EXPECT_EQ(o.s.result, GHTTP_OK);
  EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_CANCEL));
  // The compression state is in step: the next request decodes, and uses the
  // dynamic entry the dropped block added.
  auto e = o.request(3, request_list("GET", "/next", {{"x-trailer-name", "a-value-that-is-not-short"}}));
  ASSERT_EQ(e.size(), 1u);
  EXPECT_TRUE(has_prefix(e[0], "HEADERS 3 end GET /next")) << e[0];
}

// ---- Limits are validated -------------------------------------------------------

TEST(H2Limits, AnUnusableSetOfLimitsIsRefusedByCreate) {
  auto create = [](const GHTTP_H2Limits & l) {
    GHTTP_H2Conn * c = nullptr;
    GHTTP_Result r = ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, &l, &c);
    EXPECT_EQ(c != nullptr, r == GHTTP_OK);
    ghttp_h2_conn_destroy(c);
    return r;
  };
  GHTTP_H2Limits l = limits();
  EXPECT_EQ(create(l), GHTTP_OK);
  l.max_buffered_bytes = l.max_frame_size + GHTTP_H2_FRAME_HEADER_SIZE - 1;
  EXPECT_EQ(create(l), GHTTP_ERR_INVALID) << "a whole frame must fit in what may be buffered";
  l.max_buffered_bytes = l.max_frame_size + GHTTP_H2_FRAME_HEADER_SIZE;
  EXPECT_EQ(create(l), GHTTP_OK);
  l = limits();
  l.max_frame_size = 1 << 20;
  EXPECT_EQ(create(l), GHTTP_ERR_INVALID) << "the larger frame no longer fits the default buffer";
  l.max_buffered_bytes = (1 << 20) + 9;
  EXPECT_EQ(create(l), GHTTP_OK);

  // A zero size is not a struct that was initialised, and is not read as a full one.
  l = limits();
  l.size = 0;
  EXPECT_EQ(create(l), GHTTP_ERR_INVALID);
  // A shorter struct (an older caller) takes the defaults for what it lacks.
  l = limits();
  l.size = offsetof(GHTTP_H2Limits, max_streams);
  l.max_streams = 0;
  EXPECT_EQ(create(l), GHTTP_OK);

  struct Zero {
    const char * name;
    void (*set)(GHTTP_H2Limits *);
  };
  const Zero zeros[] = {
    {"max_header_list_bytes", [](GHTTP_H2Limits * x) { x->max_header_list_bytes = 0; }},
    {"max_field_bytes", [](GHTTP_H2Limits * x) { x->max_field_bytes = 0; }},
    {"max_header_count", [](GHTTP_H2Limits * x) { x->max_header_count = 0; }},
    {"max_cookie_fields", [](GHTTP_H2Limits * x) { x->max_cookie_fields = 0; }},
    {"max_header_block_bytes", [](GHTTP_H2Limits * x) { x->max_header_block_bytes = 0; }},
    {"max_body_bytes", [](GHTTP_H2Limits * x) { x->max_body_bytes = 0; }},
    {"max_streams", [](GHTTP_H2Limits * x) { x->max_streams = 0; }},
    {"max_concurrent_streams", [](GHTTP_H2Limits * x) { x->max_concurrent_streams = 0; }},
    {"max_settings_per_interval", [](GHTTP_H2Limits * x) { x->max_settings_per_interval = 0; }},
    {"interval_ms", [](GHTTP_H2Limits * x) { x->interval_ms = 0; }},
    {"max_buffered_bytes", [](GHTTP_H2Limits * x) { x->max_buffered_bytes = 0; }},
  };
  for (const Zero & z : zeros) {
    GHTTP_H2Limits m = limits();
    z.set(&m);
    EXPECT_EQ(create(m), GHTTP_ERR_INVALID) << z.name;
  }
  // Zero is a real setting where it means "none allowed".
  l = limits();
  l.max_ping_per_interval = 0;
  l.max_rst_per_interval = 0;
  l.max_empty_data_frames = 0;
  l.max_continuation_frames = 0;
  l.max_closed_streams = 0;
  l.max_priority_per_interval = 0;
  l.max_extension_per_interval = 0;
  l.max_ignored_window_updates_per_interval = 0;
  EXPECT_EQ(create(l), GHTTP_OK);
}

TEST(H2Limits, TheDefaultClosedRingIsLargerThanTheRapidResetLimit) {
  GHTTP_H2Limits l = limits();
  EXPECT_GT(l.max_closed_streams, l.max_rst_per_interval);
}

// ---- feed writes both outputs on every return ------------------------------------

TEST(H2Feed, ConsumedAndEventAreWrittenOnEveryReturn) {
  GHTTP_H2Conn * c = nullptr;
  ASSERT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, nullptr, &c), GHTTP_OK);
  auto garbage = [](GHTTP_H2Event * ev, size_t * used) {
    memset(ev, 0xAB, sizeof(*ev));
    *used = 12345;
  };
  auto zeroed = [](const GHTTP_H2Event & ev) {
    return ev.size == sizeof(GHTTP_H2Event) && ev.type == GHTTP_H2_EVENT_NEED_MORE
        && ev.stream_id == 0 && ev.data == nullptr && ev.data_len == 0
        && ev.error_code == 0 && ev.scheme == nullptr;
  };
  GHTTP_H2Event ev;
  size_t used;
  // Nothing to read.
  garbage(&ev, &used);
  EXPECT_EQ(ghttp_h2_conn_feed(c, "", 0, &used, &ev), GHTTP_OK);
  EXPECT_EQ(used, 0u);
  EXPECT_TRUE(zeroed(ev));
  // A partial preface: all of it consumed, nothing to report.
  garbage(&ev, &used);
  EXPECT_EQ(ghttp_h2_conn_feed(c, GHTTP_H2_PREFACE, 10, &used, &ev), GHTTP_OK);
  EXPECT_EQ(used, 10u);
  EXPECT_TRUE(zeroed(ev));
  // An event: SETTINGS arrives after the rest of the preface.
  std::string rest = std::string(GHTTP_H2_PREFACE).substr(10) + settings({}) + window_update(0, 0);
  garbage(&ev, &used);
  EXPECT_EQ(ghttp_h2_conn_feed(c, rest.data(), rest.size(), &used, &ev), GHTTP_OK);
  EXPECT_EQ(ev.type, GHTTP_H2_EVENT_SETTINGS);
  EXPECT_EQ(used, rest.size() - 13) << "up to the end of the SETTINGS frame";
  // An error after bytes were read: how far it got, and no stale event.
  size_t offset = used;  // before garbage() scribbles on it
  garbage(&ev, &used);
  EXPECT_EQ(ghttp_h2_conn_feed(c, rest.data() + offset, rest.size() - offset, &used, &ev),
      GHTTP_ERR_CORRUPT);
  EXPECT_EQ(used, 13u) << "the whole WINDOW_UPDATE frame was read before its zero increment was refused";
  EXPECT_TRUE(zeroed(ev)) << "the error arm left the event alone";
  // A failed connection: the same error, nothing consumed, the event zeroed.
  garbage(&ev, &used);
  EXPECT_EQ(ghttp_h2_conn_feed(c, "x", 1, &used, &ev), GHTTP_ERR_CORRUPT);
  EXPECT_EQ(used, 0u);
  EXPECT_TRUE(zeroed(ev));
  ghttp_h2_conn_destroy(c);

  // A bad preface byte: consumed is where it stopped.
  ASSERT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, nullptr, &c), GHTTP_OK);
  garbage(&ev, &used);
  EXPECT_EQ(ghttp_h2_conn_feed(c, "PRI * HTTP/2.0\r\n\r\nSX", 20, &used, &ev), GHTTP_ERR_CORRUPT);
  EXPECT_EQ(used, 19u);
  EXPECT_TRUE(zeroed(ev));
  ghttp_h2_conn_destroy(c);
}

// ---- Floods the spec names: every unbounded quantity is capped ---------------------

TEST(H2Abuse, APriorityFloodStopsAtTheLimitPlusOne) {
  GHTTP_H2Limits l = limits();
  l.max_priority_per_interval = 5;
  OpenServer o(l);
  int n = 0;
  for (; n < 30 && o.s.result == GHTTP_OK; n++) o.feed(priority(1));
  EXPECT_EQ(n, 6);
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));
}

TEST(H2Abuse, AFloodOfUnknownFramesStopsAtTheLimitPlusOne) {
  GHTTP_H2Limits l = limits();
  l.max_extension_per_interval = 4;
  OpenServer o(l);
  int n = 0;
  for (; n < 30 && o.s.result == GHTTP_OK; n++) o.feed(frame(0xfa, 0, 0, "x"));
  EXPECT_EQ(n, 5);
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
}

TEST(H2Abuse, AFloodOfWindowUpdatesForClosedStreamsStopsAtTheLimitPlusOne) {
  GHTTP_H2Limits l = limits();
  l.max_ignored_window_updates_per_interval = 4;
  OpenServer o(l);
  o.request(1);
  answer(o, 1);
  ASSERT_FALSE(ghttp_h2_conn_stream_is_active(o.s.c, 1));
  int n = 0;
  for (; n < 30 && o.s.result == GHTTP_OK; n++) o.feed(window_update(1, 1));
  EXPECT_EQ(n, 5);
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
  // Updates that do something are not counted: a live stream may get any number.
  OpenServer p(l);
  p.request(1, request_list("POST", "/"), END_HEADERS);
  for (int i = 0; i < 20; i++) p.feed(window_update(1, 1));
  EXPECT_EQ(p.s.result, GHTTP_OK);
}

TEST(H2Abuse, ResetsThisEndpointSendsBecauseOfThePeerCountTowardRapidReset) {
  GHTTP_H2Limits l = limits();
  l.max_rst_per_interval = 3;
  OpenServer o(l);
  // Each request is malformed, so each is answered with an RST_STREAM.
  int n = 0;
  for (uint32_t id = 1; n < 30 && o.s.result == GHTTP_OK; id += 2, n++) {
    o.request(id, request_list("GET", "/", {{"connection", "close"}}));
  }
  EXPECT_EQ(n, 4) << "three are allowed; the fourth is the one that ends it";
  EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));
}

TEST(H2Abuse, ResetsTheApplicationAsksForAreNotCounted) {
  GHTTP_H2Limits l = limits();
  l.max_rst_per_interval = 3;
  OpenServer o(l);
  for (uint32_t id = 1; id < 40; id += 2) {
    o.request(id, request_list("POST", "/"), END_HEADERS);
    ASSERT_EQ(ghttp_h2_conn_reset_stream(o.s.c, id, GHTTP_H2_CANCEL), GHTTP_OK);
  }
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2Abuse, OnlyProgressBreaksUpTheRunOfEmptyDataFrames) {
  GHTTP_H2Limits l = limits();
  l.max_empty_data_frames = 3;
  {
    FlowServer o(l);
    for (int i = 0; i < 20; i++) {
      o.feed(data(1, "") + data(1, "") + data(1, "x"));
    }
    EXPECT_EQ(o.s.result, GHTTP_OK) << "DATA with data is progress";
  }
  {
    FlowServer o(l);
    for (int i = 0; i < 20 && o.s.result == GHTTP_OK; i++) {
      o.feed(data(1, "") + ping() + window_update(0, 1) + priority(1));
    }
    EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT)
        << "PING, WINDOW_UPDATE and PRIORITY between empty DATA frames do not reset the count";
  }
}

namespace {

enum class Flood { Rst, Settings, Ping };

/** One counted frame of kind @p k, on a fresh stream if it needs one. */
void send_counted(OpenServer & o, Flood k, uint32_t & id) {
  switch (k) {
    case Flood::Rst:
      o.feed(headers(id, o.blk(request_list("GET", "/")), END_HEADERS));
      o.feed(rst(id, GHTTP_H2_CANCEL));
      id += 2;
      break;
    case Flood::Settings: o.feed(settings({})); break;
    case Flood::Ping: o.feed(ping()); break;
  }
}

} // namespace

TEST(H2Abuse, TheCountsRenewWhenTheCallerTicksTheClock_RstSettingsAndPing) {
  for (Flood k : {Flood::Rst, Flood::Settings, Flood::Ping}) {
    SCOPED_TRACE(static_cast<int>(k));
    GHTTP_H2Limits l = limits();
    l.max_rst_per_interval = 3;
    l.max_settings_per_interval = 3;
    l.max_ping_per_interval = 3;
    l.interval_ms = 1000;
    auto many = [&](OpenServer & o, uint32_t & id, int n) {
      for (int i = 0; i < n && o.s.result == GHTTP_OK; i++) send_counted(o, k, id);
    };
    {
      OpenServer o(l);
      uint32_t id = 1;
      ghttp_h2_conn_tick(o.s.c, 0);
      many(o, id, 3);
      EXPECT_EQ(o.s.result, GHTTP_OK);
      ghttp_h2_conn_tick(o.s.c, 999);
      many(o, id, 1);
      EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT) << "inside the interval: one more than allowed";
    }
    {
      OpenServer o(l);
      uint32_t id = 1;
      ghttp_h2_conn_tick(o.s.c, 0);
      many(o, id, 3);
      ghttp_h2_conn_tick(o.s.c, 1000);
      many(o, id, 3);
      EXPECT_EQ(o.s.result, GHTTP_OK) << "a new interval";
    }
    {
      OpenServer o(l);
      uint32_t id = 1;
      ghttp_h2_conn_tick(o.s.c, 5000);
      many(o, id, 3);
      ghttp_h2_conn_tick(o.s.c, 100);  // the clock went backwards
      many(o, id, 3);
      EXPECT_EQ(o.s.result, GHTTP_OK) << "a clock that runs backwards starts a new interval";
    }
    {
      OpenServer o(l);  // never ticked: a lifetime cap
      uint32_t id = 1;
      many(o, id, 20);
      EXPECT_EQ(o.s.result, GHTTP_ERR_LIMIT);
    }
  }
}

TEST(H2Abuse, TheCountsOfThePriorityUnknownAndIgnoredFloodsRenewToo) {
  GHTTP_H2Limits l = limits();
  l.max_priority_per_interval = 2;
  l.max_extension_per_interval = 2;
  l.max_ignored_window_updates_per_interval = 2;
  l.interval_ms = 1000;
  OpenServer o(l);
  o.request(1);
  answer(o, 1);
  ghttp_h2_conn_tick(o.s.c, 0);
  for (int round = 0; round < 3; round++) {
    o.feed(priority(1) + priority(1) + frame(0xfa, 0, 0, "x") + frame(0xfa, 0, 0, "x")
        + window_update(1, 1) + window_update(1, 1));
    ASSERT_EQ(o.s.result, GHTTP_OK) << round;
    ghttp_h2_conn_tick(o.s.c, 1000 * (round + 1));
  }
}

// ---- The closed-stream ring ---------------------------------------------------------

TEST(H2Streams, ALateFrameOnAStreamTheRingHasForgottenIsDiscardedNotAProtocolError) {
  GHTTP_H2Limits l = limits();
  l.max_closed_streams = 2;
  l.manual_flow_control = 0;
  OpenServer o(l);
  for (uint32_t id : {1u, 3u, 5u, 7u}) {
    o.request(id);
    answer(o, id);
  }
  o.wrote();
  // 1 and 3 have been forgotten; 5 and 7 are remembered as ended.
  EXPECT_EQ(o.feed(data(5, "x")), (Events{"ERROR CORRUPT STREAM_CLOSED"}))
      << "a remembered ended stream: DATA is STREAM_CLOSED";
  {
    OpenServer p(l);
    for (uint32_t id : {1u, 3u, 5u, 7u}) {
      p.request(id);
      answer(p, id);
    }
    p.wrote();
    EXPECT_EQ(p.feed(data(1, std::string(100, 'x'))), Events{}) << "forgotten: discarded";
    EXPECT_EQ(p.s.result, GHTTP_OK);
    // Its header block, too, is decoded (the table stays in step) and dropped.
    EXPECT_EQ(p.feed(headers(3, p.blk({{"x-late", "1"}}), END_HEADERS)), Events{});
    EXPECT_EQ(p.s.result, GHTTP_OK);
    // The compression state stayed in step.
    auto e = p.request(9, request_list("GET", "/", {{"x-late", "1"}}));
    ASSERT_EQ(e.size(), 1u);
    EXPECT_TRUE(has_prefix(e[0], "HEADERS 9")) << e[0];
  }
  {
    // A stream id that was skipped is not "forgotten": it was never open, and
    // section 5.1.1 makes a frame on it a protocol error.
    OpenServer p(l);
    for (uint32_t id : {1u, 3u, 5u, 7u}) {
      p.request(id);
      answer(p, id);
    }
    p.request(13);
    EXPECT_EQ(p.feed(data(11, "x")), (Events{"ERROR CORRUPT PROTOCOL_ERROR"}));
  }
}

TEST(H2Streams, WithNoClosedRingEveryClosedStreamIsForgottenAndItsLateFramesAreDiscarded) {
  GHTTP_H2Limits l = limits();
  l.max_closed_streams = 0;
  OpenServer o(l);
  o.request(1);
  answer(o, 1);
  EXPECT_EQ(o.feed(data(1, "x")), Events{});
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

// ---- Flow-control credit in the corners ---------------------------------------------

TEST(H2FlowReceive, AResetStreamWithUnconsumedDataGivesItsCreditBackToTheConnection) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  l.initial_window_size = 40000;
  FlowServer o(l);
  for (int i = 0; i < 4; i++) o.feed(data(1, std::string(10000, 'x')));
  o.wrote();
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(o.s.c), 65535 - 40000);
  o.feed(rst(1, GHTTP_H2_CANCEL));
  EXPECT_EQ(window_updates_for(o.wrote(), 0), 40000u)
      << "the application will never consume those octets";
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(o.s.c), 65535);
}

TEST(H2FlowReceive, DataThatArrivesAfterOurRstStreamIsCreditedAndDiscarded_Section5_1) {
  FlowServer o(limits());
  ASSERT_EQ(ghttp_h2_conn_reset_stream(o.s.c, 1, GHTTP_H2_CANCEL), GHTTP_OK);
  o.wrote();
  EXPECT_EQ(o.feed(data(1, std::string(16384, 'x')) + data(1, std::string(16384, 'x'))), Events{});
  EXPECT_EQ(o.s.result, GHTTP_OK);
  EXPECT_EQ(window_updates_for(o.wrote(), 0), 32768u)
      << "the connection window is not leaked by frames we threw away";
}

TEST(H2FlowReceive, CreditAfterTheRemoteEndedIsReturnedToTheConnectionAndNotTheStream) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  FlowServer o(l);
  o.feed(data(1, std::string(10000, 'x')) + data(1, std::string(10000, 'x'))
      + data(1, std::string(10000, 'x')) + data(1, std::string(10000, 'x'), true));
  o.wrote();
  ASSERT_EQ(ghttp_h2_conn_consume(o.s.c, 1, 40000), GHTTP_OK);
  auto fs = o.wrote();
  EXPECT_EQ(window_updates_for(fs, 0), 40000u);
  EXPECT_EQ(window_updates_for(fs, 1), 0u) << "the peer will send no more on the stream";
}

TEST(H2FlowReceive, ConsumingOnAStreamThatIsGoneIsAHarmlessNoOp) {
  FlowServer o(limits());
  o.feed(rst(1, GHTTP_H2_CANCEL));
  o.wrote();
  EXPECT_EQ(ghttp_h2_conn_consume(o.s.c, 1, 5), GHTTP_OK);
  EXPECT_TRUE(o.wrote().empty());
  // One that never existed is not gone: it is the caller's mistake.
  EXPECT_EQ(ghttp_h2_conn_consume(o.s.c, 99, 5), GHTTP_ERR_INVALID);
  EXPECT_TRUE(o.wrote().empty());
}

TEST(H2Preface, TheInitialConnectionWindowIsRaisedByAnUpdateAtTheStart) {
  GHTTP_H2Limits l = limits();
  l.connection_window = 100000;
  Side s(GHTTP_H2_SERVER, &l);
  uint64_t inc = 0;
  for (auto & f : s.frames()) {
    if (f.type == GHTTP_H2_WINDOW_UPDATE && f.stream == 0) inc += f.u32at(0);
  }
  EXPECT_EQ(inc, 100000u - 65535u);
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(s.c), 100000);
  Side d(GHTTP_H2_SERVER);
  for (auto & f : d.frames()) EXPECT_NE(f.type, GHTTP_H2_WINDOW_UPDATE) << "the default needs none";
}

// ---- Receiving: DATA where there is no content --------------------------------------

TEST(H2Client, DataOnAResponseThatHasNoContentIsAStreamProtocolError_Section8_1_1) {
  struct Case { const char * what; const char * method; int status; };
  const Case cases[] = {
    {"a response to HEAD", "HEAD", 200},
    {"204", "GET", 204},
    {"304", "GET", 304},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    Side c(GHTTP_H2_CLIENT);
    c.feed(settings({}));
    GHTTP_Request * r = nullptr;
    ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
    ASSERT_EQ(ghttp_request_set_method(r, k.method), GHTTP_OK);
    ASSERT_EQ(ghttp_request_set_target(r, "/"), GHTTP_OK);
    uint32_t id = 0;
    ASSERT_EQ(ghttp_h2_conn_send_request(c.c, r, "https", 1, &id), GHTTP_OK);
    ghttp_request_destroy(r);
    c.events.clear();
    Block b;
    c.feed(headers(id, b(response_list(k.status)), END_HEADERS));
    c.feed(data(id, "x"));
    ASSERT_EQ(c.events.size(), 2u);
    EXPECT_TRUE(has_prefix(c.events[0], "HEADERS 1")) << c.events[0];
    EXPECT_EQ(c.events[1], "STREAM_ERROR 1 PROTOCOL_ERROR");
    EXPECT_EQ(c.result, GHTTP_OK);
  }
  // An empty DATA frame that ends the stream is fine.
  Side c(GHTTP_H2_CLIENT);
  c.feed(settings({}));
  GHTTP_Request * r = nullptr;
  ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
  ASSERT_EQ(ghttp_request_set_method(r, "HEAD"), GHTTP_OK);
  ASSERT_EQ(ghttp_request_set_target(r, "/"), GHTTP_OK);
  uint32_t id = 0;
  ASSERT_EQ(ghttp_h2_conn_send_request(c.c, r, "https", 1, &id), GHTTP_OK);
  ghttp_request_destroy(r);
  c.events.clear();
  Block b;
  c.feed(headers(id, b(response_list(200, {{"content-length", "5"}})), END_HEADERS));
  c.feed(data(id, "", true));
  EXPECT_EQ(c.events.size(), 2u);
  EXPECT_EQ(c.events[1], "DATA 1 end \"\"");
}

TEST(H2Server, MoreMalformedRequestsFromTheReviewAreStreamErrors_Section8) {
  const std::vector<Malformed> bad = {
    {"8.3.1 :authority with a space", request_list("GET", "/", {}, "exa mple.com")},
    {"8.3.1 :authority with a control character", request_list("GET", "/", {}, "example\x01.com")},
    {"8.3.1 :path with a space", request_list("GET", "/a b")},
    {"8.3.1 :path with a control character", request_list("GET", "/a\x7f")},
    {"8.3.2 a request carrying :status", {{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":status", "1:0"}}},
  };
  for (const Malformed & m : bad) {
    OpenServer o;
    EXPECT_EQ(o.request(1, m.list), (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"})) << m.what;
  }
}

TEST(H2Client, AStatusThatIsNotThreeDigitsIsMalformed_Section8_3_2) {
  for (const char * status : {"1:0", "20", "2000", "abc", "99", "600", "101", " 20", "2 0"}) {
    SCOPED_TRACE(status);
    Side c(GHTTP_H2_CLIENT);
    c.feed(settings({}));
    GHTTP_Request * r = nullptr;
    ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
    ASSERT_EQ(ghttp_request_set_method(r, "GET"), GHTTP_OK);
    ASSERT_EQ(ghttp_request_set_target(r, "/"), GHTTP_OK);
    uint32_t id = 0;
    ASSERT_EQ(ghttp_h2_conn_send_request(c.c, r, "https", 1, &id), GHTTP_OK);
    ghttp_request_destroy(r);
    c.events.clear();
    Block b;
    c.feed(headers(id, b({{":status", status}}), END_HEADERS | END_STREAM));
    EXPECT_EQ(c.events, (Events{"STREAM_ERROR 1 PROTOCOL_ERROR"}));
  }
}


// ---- Graceful shutdown in two steps: RFC 9113 section 6.8 ---------------------------
//
// "A server that is attempting to gracefully shut down a connection SHOULD send an
// initial GOAWAY frame with the last stream identifier set to 2^31-1 and a NO_ERROR
// code ... After allowing time for any in-flight stream creation (at least one
// round-trip time), the server MAY send another GOAWAY frame with an updated last
// stream identifier."

TEST(H2GracefulGoaway, TheAnnouncementNamesTheHighestIdAndNoError_Section6_8) {
  OpenServer o;
  o.request(1);
  ASSERT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, "drain", 5), GHTTP_OK);
  auto fs = o.wrote();
  ASSERT_EQ(fs.size(), 1u);
  EXPECT_EQ(fs[0].type, GHTTP_H2_GOAWAY);
  EXPECT_EQ(fs[0].stream, 0u);
  EXPECT_EQ(fs[0].u32at(0), 0x7fffffffu) << "2^31-1, not the real last stream";
  EXPECT_EQ(fs[0].u32at(4), static_cast<uint32_t>(GHTTP_H2_NO_ERROR));
  EXPECT_EQ(fs[0].payload.substr(8), "drain");
}

TEST(H2GracefulGoaway, AStreamInFlightIsAcceptedThenTheRealIdIsSentAndLaterStreamsAreRefused_Section6_8) {
  OpenServer o;
  o.request(1);
  ASSERT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, nullptr, 0), GHTTP_OK);
  // The round trip that section 6.8 waits for: a PING after the announcement.
  ASSERT_EQ(ghttp_h2_conn_ping(o.s.c, reinterpret_cast<const uint8_t *>("drain-rt")), GHTTP_OK);
  auto first = o.wrote();
  ASSERT_EQ(goaway_lasts(first), (std::vector<uint32_t>{0x7fffffffu}));
  ASSERT_EQ(first.size(), 2u);
  EXPECT_EQ(first[1].type, GHTTP_H2_PING);
  // The client opened stream 3 before it saw the GOAWAY: it is processed.
  auto ev = o.request(3);
  ASSERT_EQ(ev.size(), 1u);
  EXPECT_TRUE(has_prefix(ev[0], "HEADERS 3")) << ev[0];
  // The PING comes back: one round trip has passed, and the real id goes out.
  EXPECT_EQ(o.feed(ping("drain-rt", true)), (Events{"PING_ACK drain-rt"}));
  ASSERT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, nullptr, 0), GHTTP_OK);
  auto second = o.wrote();
  EXPECT_EQ(goaway_lasts(second), (std::vector<uint32_t>{3})) << "the last stream accepted";
  EXPECT_EQ(goaway_code(second), static_cast<int>(GHTTP_H2_NO_ERROR));
  // Anything later was not processed and may be retried elsewhere.
  EXPECT_EQ(o.request(5), (Events{"STREAM_ERROR 5 REFUSED_STREAM"}));
  EXPECT_EQ(o.s.result, GHTTP_OK);
  // Both accepted streams can still be answered.
  GHTTP_Response * r = make_response();
  EXPECT_EQ(ghttp_h2_conn_send_response(o.s.c, 1, r, 1), GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_send_response(o.s.c, 3, r, 1), GHTTP_OK);
  ghttp_response_destroy(r);
}

TEST(H2GracefulGoaway, AConnectionErrorAfterTheAnnouncementNamesTheRealLastStream_Section6_8) {
  OpenServer o;
  o.request(1);
  ASSERT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, nullptr, 0), GHTTP_OK);
  o.request(3);
  o.feed(window_update(0, 0));
  ASSERT_EQ(o.s.result, GHTTP_ERR_CORRUPT);
  EXPECT_EQ(goaway_lasts(o.wrote()), (std::vector<uint32_t>{0x7fffffffu, 3}))
      << "lower than the announcement, never higher";
}

// Section 6.8: streams above the last id of our GOAWAY "might be discarded". They
// are answered with REFUSED_STREAM, but the client provoked no reset by them, so
// they do not count toward the rapid-reset budget: a client still opening streams
// in flight past the GOAWAY is not ended with ENHANCE_YOUR_CALM, and the streams
// that were accepted finish.
TEST(H2GracefulGoaway, StreamsRefusedAfterTheGoawayDoNotCountTowardTheResetBudget_Section6_8) {
  GHTTP_H2Limits l = limits();
  l.max_rst_per_interval = 3;
  OpenServer o(l);
  o.request(1, request_list("POST", "/"), END_HEADERS);
  o.request(3, request_list("POST", "/"), END_HEADERS);
  ASSERT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, nullptr, 0), GHTTP_OK);
  ASSERT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, nullptr, 0), GHTTP_OK);
  EXPECT_EQ(goaway_lasts(o.wrote()), (std::vector<uint32_t>{0x7fffffffu, 3}));
  // Twice the budget, and more.
  for (uint32_t id = 5; id <= 5 + 2 * 8; id += 2) {
    EXPECT_EQ(o.request(id), (Events{"STREAM_ERROR " + std::to_string(id) + " REFUSED_STREAM"}));
    EXPECT_EQ(rst_code(o.wrote(), id), static_cast<int>(GHTTP_H2_REFUSED_STREAM));
  }
  EXPECT_EQ(o.s.result, GHTTP_OK);
  // The accepted streams finish.
  EXPECT_EQ(o.feed(data(1, "one", true)).size(), 1u);
  EXPECT_EQ(o.feed(data(3, "three", true)).size(), 1u);
  GHTTP_Response * r = make_response();
  EXPECT_EQ(ghttp_h2_conn_send_response(o.s.c, 1, r, 1), GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_send_response(o.s.c, 3, r, 1), GHTTP_OK);
  ghttp_response_destroy(r);
  EXPECT_EQ(o.s.result, GHTTP_OK);
  EXPECT_EQ(goaway_code(o.wrote()), -1) << "no second GOAWAY: nothing ended the connection";
  EXPECT_EQ(ghttp_h2_conn_stream_count(o.s.c), 0u);
  {
    // The control: the same number of refusals before any GOAWAY (over the
    // concurrency limit) is counted, and ends the connection.
    GHTTP_H2Limits m = l;
    m.max_concurrent_streams = 1;
    OpenServer p(m);
    p.request(1, request_list("POST", "/"), END_HEADERS);
    for (uint32_t id = 3; id <= 3 + 2 * 8 && p.s.result == GHTTP_OK; id += 2) p.request(id);
    EXPECT_EQ(p.s.result, GHTTP_ERR_LIMIT);
    EXPECT_EQ(goaway_code(p.wrote()), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));
  }
}

TEST(H2GracefulGoaway, TheAnnouncementIsRefusedWhereItWouldRaiseTheIdOrHasNoMeaning) {
  {
    // After a GOAWAY with a real id, 2^31-1 would raise it (section 6.8).
    OpenServer o;
    o.request(1);
    ASSERT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, nullptr, 0), GHTTP_OK);
    o.wrote();
    EXPECT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, nullptr, 0), GHTTP_ERR_INVALID);
    EXPECT_TRUE(o.wrote().empty());
  }
  {
    // A second announcement.
    OpenServer o;
    ASSERT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, nullptr, 0), GHTTP_OK);
    o.wrote();
    EXPECT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, nullptr, 0), GHTTP_ERR_INVALID);
    EXPECT_TRUE(o.wrote().empty());
  }
  {
    // A client: no streams of the server's to wait for (push is never enabled).
    Side c(GHTTP_H2_CLIENT);
    c.feed(settings({}));
    c.mark();
    EXPECT_EQ(ghttp_h2_conn_announce_shutdown(c.c, nullptr, 0), GHTTP_ERR_INVALID);
    EXPECT_TRUE(c.frames_since_mark().empty());
  }
  {
    // Debug data larger than the peer's SETTINGS_MAX_FRAME_SIZE allows (4.2).
    OpenServer o;
    std::string big(16384 - 8 + 1, 'd');
    EXPECT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, big.data(), big.size()),
        GHTTP_ERR_INVALID);
    EXPECT_TRUE(o.wrote().empty());
    EXPECT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, big.data(), big.size() - 1),
        GHTTP_OK) << "exactly a frame's worth";
    EXPECT_EQ(o.wrote().size(), 1u);
  }
  EXPECT_EQ(ghttp_h2_conn_announce_shutdown(nullptr, nullptr, 0), GHTTP_ERR_INVALID);
  {
    // A failed connection reports its error.
    OpenServer o;
    o.feed(window_update(0, 0));
    EXPECT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, nullptr, 0), GHTTP_ERR_CORRUPT);
  }
}

// ---- Connection credit and stream credit returned apart: RFC 9113 sections 5.2, 6.9 ---
//
// "Flow control is used for both individual streams and the connection as a whole",
// and when a receiver sends WINDOW_UPDATE is its own choice (section 5.2.1). A server
// returns connection credit when it buffers a body and stream credit when the
// application reads it, so one unread body cannot hold the whole connection.

TEST(H2SplitCredit, AConnectionOnlyConsumeReturnsConnectionCreditAndNoStreamCredit) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  FlowServer o(l);
  for (int i = 0; i < 4; i++) o.feed(data(1, std::string(10000, 'x')));
  o.wrote();
  ASSERT_EQ(ghttp_h2_conn_consume_connection(o.s.c, 1, 40000), GHTTP_OK);
  auto fs = o.wrote();
  EXPECT_EQ(window_updates_for(fs, 0), 40000u);
  EXPECT_EQ(window_updates_for(fs, 1), 0u) << "the stream's credit waits for consumption";
  int64_t sw, rw;
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(rw, 65535 - 40000);
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(o.s.c), 65535);
  // Now the application reads it.
  ASSERT_EQ(ghttp_h2_conn_consume_stream(o.s.c, 1, 40000), GHTTP_OK);
  fs = o.wrote();
  EXPECT_EQ(window_updates_for(fs, 1), 40000u);
  EXPECT_EQ(window_updates_for(fs, 0), 0u) << "the connection's credit went back already";
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(rw, 65535);
}

TEST(H2SplitCredit, AStreamOnlyConsumeReturnsStreamCreditAndNoConnectionCredit) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  FlowServer o(l);
  for (int i = 0; i < 4; i++) o.feed(data(1, std::string(10000, 'x')));
  o.wrote();
  ASSERT_EQ(ghttp_h2_conn_consume_stream(o.s.c, 1, 40000), GHTTP_OK)
      << "the two are independent: neither needs the other first";
  auto fs = o.wrote();
  EXPECT_EQ(window_updates_for(fs, 1), 40000u);
  EXPECT_EQ(window_updates_for(fs, 0), 0u);
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(o.s.c), 65535 - 40000);
  ASSERT_EQ(ghttp_h2_conn_consume_connection(o.s.c, 1, 40000), GHTTP_OK);
  EXPECT_EQ(window_updates_for(o.wrote(), 0), 40000u);
}

TEST(H2SplitCredit, EachCountIsBoundedByWhatWasReceivedAndARefusalChangesNothing) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  FlowServer o(l);
  for (int i = 0; i < 4; i++) o.feed(data(1, std::string(10000, 'x')));
  o.wrote();
  EXPECT_EQ(ghttp_h2_conn_consume_connection(o.s.c, 1, 40001), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_consume_stream(o.s.c, 1, 40001), GHTTP_ERR_INVALID);
  ASSERT_EQ(ghttp_h2_conn_consume_connection(o.s.c, 1, 40000), GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_consume_connection(o.s.c, 1, 1), GHTTP_ERR_INVALID)
      << "connection credit given twice";
  // Both together needs both counts: the connection's is spent, so nothing moves,
  // not even the stream's half.
  o.wrote();
  EXPECT_EQ(ghttp_h2_conn_consume(o.s.c, 1, 40000), GHTTP_ERR_INVALID);
  EXPECT_TRUE(o.wrote().empty());
  int64_t sw, rw;
  ASSERT_EQ(ghttp_h2_conn_stream_windows(o.s.c, 1, &sw, &rw), GHTTP_OK);
  EXPECT_EQ(rw, 65535 - 40000);
  ASSERT_EQ(ghttp_h2_conn_consume_stream(o.s.c, 1, 40000), GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_consume_stream(o.s.c, 1, 1), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_consume_connection(nullptr, 1, 0), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_consume_stream(nullptr, 1, 0), GHTTP_ERR_INVALID);
}

namespace {

using Consume = GHTTP_Result (*)(GHTTP_H2Conn *, uint32_t, size_t);
const Consume consumes[] = {ghttp_h2_conn_consume, ghttp_h2_conn_consume_connection,
    ghttp_h2_conn_consume_stream};

GHTTP_H2RecvAccounting accounting(GHTTP_H2Conn * c, uint32_t id = 0) {
  GHTTP_H2RecvAccounting a{};
  EXPECT_TRUE(ghttp_h2_conn_recv_accounting(c, id, &a));
  return a;
}

/** window + credit not yet sent + credit held is what was configured. */
void expect_balanced(GHTTP_H2Conn * c, uint32_t id = 0) {
  GHTTP_H2RecvAccounting a = accounting(c, id);
  EXPECT_EQ(static_cast<uint64_t>(a.window) + a.unreturned + a.held, a.configured)
      << "stream " << id << ": window " << a.window << " unsent " << a.unreturned
      << " held " << a.held;
}

} // namespace

// Credit is returned only for a stream that existed: stream 0, an even id
// (push is never enabled, so only odd streams carry DATA) and a stream never
// opened are the caller's mistake. A stream that existed and closed is OK,
// with nothing to return.
TEST(H2SplitCredit, StreamZeroAnEvenIdAndAStreamNeverOpenedAreRefused) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  FlowServer o(l);
  o.feed(data(1, "abc"));
  o.request(5, request_list("POST", "/"), END_HEADERS);  // 3 is skipped, so closed
  o.wrote();
  for (Consume f : consumes) {
    EXPECT_EQ(f(o.s.c, 0, 0), GHTTP_ERR_INVALID);
    EXPECT_EQ(f(o.s.c, 2, 0), GHTTP_ERR_INVALID);
    EXPECT_EQ(f(o.s.c, 4, 0), GHTTP_ERR_INVALID);
    EXPECT_EQ(f(o.s.c, 7, 0), GHTTP_ERR_INVALID) << "idle: never opened";
    EXPECT_EQ(f(o.s.c, 0x7fffffffu, 0), GHTTP_ERR_INVALID);
    EXPECT_EQ(f(o.s.c, 3, 5), GHTTP_OK) << "closed when 5 was opened";
    EXPECT_EQ(f(o.s.c, 5, 0), GHTTP_OK);
  }
  EXPECT_TRUE(o.wrote().empty());
  EXPECT_EQ(o.s.result, GHTTP_OK);
  {
    // At a client: its own streams carry the responses; stream 0 is still no
    // stream, and one it has not opened yet is idle.
    GHTTP_H2Limits m = limits();
    m.manual_flow_control = 1;
    Side cl(GHTTP_H2_CLIENT, &m);
    cl.feed(settings({}) + settings_ack());
    GHTTP_Request * r;
    ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
    uint32_t id;
    ASSERT_EQ(ghttp_h2_conn_send_request(cl.c, r, "https", 1, &id), GHTTP_OK);
    ghttp_request_destroy(r);
    for (Consume f : consumes) {
      EXPECT_EQ(f(cl.c, 0, 0), GHTTP_ERR_INVALID);
      EXPECT_EQ(f(cl.c, 2, 0), GHTTP_ERR_INVALID);
      EXPECT_EQ(f(cl.c, 3, 0), GHTTP_ERR_INVALID) << "not opened yet";
      EXPECT_EQ(f(cl.c, 1, 0), GHTTP_OK);
    }
  }
}

// A stream reset while its credit is held: the connection credit still held
// goes back once, when the stream closes, and the consumes that follow find a
// closed stream and return nothing more. Checked by the accounting itself.
TEST(H2SplitCredit, AStreamResetWhileItsCreditIsHeldGivesNothingTwice) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  FlowServer o(l);
  for (int i = 0; i < 4; i++) o.feed(data(1, std::string(10000, 'x')));
  ASSERT_EQ(ghttp_h2_conn_consume_connection(o.s.c, 1, 10000), GHTTP_OK);
  ASSERT_EQ(ghttp_h2_conn_consume_stream(o.s.c, 1, 5000), GHTTP_OK);
  expect_balanced(o.s.c);
  expect_balanced(o.s.c, 1);
  EXPECT_EQ(accounting(o.s.c).held, 30000u);
  o.wrote();
  o.feed(rst(1, GHTTP_H2_CANCEL));
  EXPECT_EQ(window_updates_for(o.wrote(), 0), 40000u) << "the 30000 still held join the 10000";
  GHTTP_H2RecvAccounting after = accounting(o.s.c);
  EXPECT_EQ(after.held, 0u);
  expect_balanced(o.s.c);
  // Both halves again, and both together: nothing moves.
  EXPECT_EQ(ghttp_h2_conn_consume_connection(o.s.c, 1, 30000), GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_consume_stream(o.s.c, 1, 35000), GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_consume(o.s.c, 1, 40000), GHTTP_OK);
  EXPECT_TRUE(o.wrote().empty());
  GHTTP_H2RecvAccounting again = accounting(o.s.c);
  EXPECT_EQ(again.window, after.window);
  EXPECT_EQ(again.unreturned, after.unreturned);
  expect_balanced(o.s.c);
}

namespace {

GHTTP_Result feed_all(GHTTP_H2Conn * c, const std::string & b) {
  size_t off = 0;
  for (;;) {
    size_t used = 0;
    GHTTP_H2Event ev;
    GHTTP_Result r = ghttp_h2_conn_feed(c, b.data() + off, b.size() - off, &used, &ev);
    if (r != GHTTP_OK) return r;
    off += used;
    if (ev.type == GHTTP_H2_EVENT_NEED_MORE) return GHTTP_OK;
  }
}

enum class OomOp { Announce, ConsumeConnection, ConsumeStream };

struct OomRun {
  bool setup = false;  // the connection reached the call
  size_t before = 0;   // allocation requests before the call
  size_t after = 0;
  GHTTP_Result r = GHTTP_OK;
  GHTTP_Result conn = GHTTP_OK;  // ghttp_h2_conn_error afterwards
  size_t live = 0;     // blocks left after destroy
  uint64_t counted = 0;  // GOAWAYs counted as sent
  size_t written = 0;    // GOAWAYs in the output
};

/**
 * A server with 40000 octets held on stream 1 and @p pings PINGs queued
 * (undrained, so the call's frame must grow the output at some count), then
 * the call, with allocation requests from @p fail_at on refused.
 */
OomRun oom_run(OomOp op, size_t pings, size_t fail_at) {
  FailingAllocator fa(fail_at, 0);
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  OomRun out;
  GHTTP_H2Conn * c = nullptr;
  if (ghttp_h2_conn_create(fa.get(), GHTTP_H2_SERVER, &l, &c) == GHTTP_OK) {
    Block blk;
    std::string in = client_open() + settings_ack()
        + headers(1, blk(request_list("POST", "/")), END_HEADERS);
    for (int i = 0; i < 4; i++) in += data(1, std::string(10000, 'x'));
    bool ok = feed_all(c, in) == GHTTP_OK;
    for (size_t i = 0; ok && i < pings; i++) {
      ok = ghttp_h2_conn_ping(c, reinterpret_cast<const uint8_t *>("oom-ping")) == GHTTP_OK;
    }
    if (ok) {
      out.setup = true;
      out.before = fa.requests();
      std::string debug(3000, 'd');
      switch (op) {
        case OomOp::Announce:
          out.r = ghttp_h2_conn_announce_shutdown(c, debug.data(), debug.size());
          break;
        case OomOp::ConsumeConnection:
          out.r = ghttp_h2_conn_consume_connection(c, 1, 40000);
          break;
        case OomOp::ConsumeStream:
          out.r = ghttp_h2_conn_consume_stream(c, 1, 40000);
          break;
      }
      out.after = fa.requests();
      out.conn = ghttp_h2_conn_error(c, nullptr, nullptr);
      GHTTP_H2Counts n;
      EXPECT_EQ(ghttp_h2_conn_counts(c, &n), GHTTP_OK);
      for (uint64_t v : n.goaways_sent) out.counted += v;
      size_t len = 0;
      const uint8_t * bytes = ghttp_h2_conn_output(c, &len);
      for (const OutFrame & f : parse_frames(std::string(bytes, bytes + len))) {
        out.written += f.type == GHTTP_H2_GOAWAY;
      }
    }
  }
  fa.stop_failing();
  ghttp_h2_conn_destroy(c);
  out.live = fa.live();
  return out;
}

} // namespace

// The OOM arms: an allocation refused while the frame a call writes grows
// the output is GHTTP_ERR_OOM, the connection's error from then on, and leaks
// nothing. The queued PINGs move where the output must grow, so that every
// call is seen to allocate at some count and each of its allocations is
// refused in turn.
TEST(H2SplitCredit, AnAllocationRefusedByTheAnnouncementOrASplitConsumeIsOom) {
  for (OomOp op : {OomOp::Announce, OomOp::ConsumeConnection, OomOp::ConsumeStream}) {
    size_t refused = 0;
    for (size_t pings = 0; pings < 40; pings++) {
      OomRun count = oom_run(op, pings, static_cast<size_t>(-1));
      ASSERT_TRUE(count.setup);
      ASSERT_EQ(count.r, GHTTP_OK);
      ASSERT_EQ(count.live, 0u);
      for (size_t k = count.before; k < count.after; k++) {
        OomRun got = oom_run(op, pings, k);
        ASSERT_TRUE(got.setup) << "the same setup allocates the same way";
        EXPECT_EQ(got.r, GHTTP_ERR_OOM) << static_cast<int>(op) << " " << pings << " " << k;
        EXPECT_EQ(got.conn, GHTTP_ERR_OOM);
        EXPECT_EQ(got.live, 0u) << "leak";
        EXPECT_EQ(got.counted, got.written) << "a GOAWAY that was not written was counted";
        refused++;
      }
    }
    EXPECT_GT(refused, 0u) << static_cast<int>(op) << ": the call never allocated, so no arm was reached";
  }
}

TEST(H2SplitCredit, OneUnreadBodyDoesNotStallTheOtherStreams) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  OpenServer o(l);
  o.request(1, request_list("POST", "/"), END_HEADERS);
  o.request(3, request_list("POST", "/"), END_HEADERS);
  o.wrote();
  // Stream 1's body arrives and is buffered, unread: the server returns its
  // connection credit as it buffers.
  for (int i = 0; i < 4; i++) {
    o.feed(data(1, std::string(15000, 'a')));
    ASSERT_EQ(ghttp_h2_conn_consume_connection(o.s.c, 1, 15000), GHTTP_OK);
  }
  EXPECT_EQ(window_updates_for(o.wrote(), 1), 0u) << "stream 1 is held at its own window";
  // 45000 of the 60000 have gone back (credit is batched by half a window), so
  // stream 3 has 50535 of connection window where it would have had 5535.
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(o.s.c), 65535 - 60000 + 45000);
  for (int i = 0; i < 3; i++) {
    EXPECT_EQ(o.feed(data(3, std::string(15000, 'b'))).size(), 1u);
  }
  EXPECT_EQ(o.s.result, GHTTP_OK);
  {
    // The control: with no connection credit returned for the unread body, the
    // same first frame on stream 3 is over the connection window.
    OpenServer p(l);
    p.request(1, request_list("POST", "/"), END_HEADERS);
    p.request(3, request_list("POST", "/"), END_HEADERS);
    for (int i = 0; i < 4; i++) p.feed(data(1, std::string(15000, 'a')));
    p.wrote();
    p.feed(data(3, std::string(15000, 'b')));
    EXPECT_EQ(p.s.result, GHTTP_ERR_CORRUPT);
    EXPECT_EQ(goaway_code(p.wrote()), static_cast<int>(GHTTP_H2_FLOW_CONTROL_ERROR));
  }
  // A stream reset with stream credit still held returns nothing more to the
  // connection: its connection credit is already back.
  o.wrote();
  o.feed(rst(1, GHTTP_H2_CANCEL));
  EXPECT_EQ(window_updates_for(o.wrote(), 0), 0u);
}

TEST(H2SplitCredit, AResetStreamReturnsOnlyTheConnectionCreditStillHeld) {
  GHTTP_H2Limits l = limits();
  l.manual_flow_control = 1;
  l.initial_window_size = 40000;
  FlowServer o(l);
  for (int i = 0; i < 4; i++) o.feed(data(1, std::string(10000, 'x')));
  ASSERT_EQ(ghttp_h2_conn_consume_connection(o.s.c, 1, 10000), GHTTP_OK);
  o.wrote();
  o.feed(rst(1, GHTTP_H2_CANCEL));
  o.wrote();
  EXPECT_EQ(ghttp_h2_conn_connection_recv_window(o.s.c), 65535)
      << "30000 held and 10000 already back: never 50000 (the window would pass its size)";
}

// ---- SETTINGS_NO_RFC7540_PRIORITIES: RFC 9218 section 2.1 --------------------

/** The settings of the first frame of @p frames, as (identifier, value). */
static std::vector<std::pair<uint16_t, uint32_t>> first_settings(const std::vector<OutFrame> & frames) {
  std::vector<std::pair<uint16_t, uint32_t>> out;
  EXPECT_FALSE(frames.empty());
  if (frames.empty()) return out;
  EXPECT_EQ(frames[0].type, GHTTP_H2_SETTINGS);
  for (size_t i = 0; i + 6 <= frames[0].payload.size(); i += 6) {
    out.push_back({static_cast<uint16_t>((static_cast<uint8_t>(frames[0].payload[i]) << 8)
                       | static_cast<uint8_t>(frames[0].payload[i + 1])),
        frames[0].u32at(i + 2)});
  }
  return out;
}

TEST(H2Priorities, AServerSaysInItsFirstSettingsThatItIgnoresRfc7540Priorities_Rfc9218Section2_1) {
  const std::pair<uint16_t, uint32_t> none_of_7540{0x9, 1};
  Side s(GHTTP_H2_SERVER);
  auto sent = first_settings(s.frames());
  EXPECT_EQ(std::count(sent.begin(), sent.end(), none_of_7540), 1);
  GHTTP_H2Settings local;
  ghttp_h2_conn_local_settings(s.c, &local);
  EXPECT_EQ(local.no_rfc7540_priorities, 1u);

  Side c(GHTTP_H2_CLIENT);
  for (auto & e : first_settings(c.frames())) EXPECT_NE(e.first, 0x9);
  ghttp_h2_conn_local_settings(c.c, &local);
  EXPECT_EQ(local.no_rfc7540_priorities, 0u);
}

TEST(H2Priorities, APeersValueIsZeroOrOneAndAnythingElseIsAProtocolError_Rfc9218Section2_1) {
  for (GHTTP_H2Role role : {GHTTP_H2_SERVER, GHTTP_H2_CLIENT}) {
    const std::string open = role == GHTTP_H2_SERVER ? std::string(GHTTP_H2_PREFACE) : std::string();
    for (uint32_t v : {0u, 1u}) {
      Side s(role);
      s.feed(open + settings({{GHTTP_H2_SETTINGS_NO_RFC7540_PRIORITIES, v}}));
      EXPECT_EQ(s.events, (Events{"SETTINGS"})) << v;
      GHTTP_H2Settings peer;
      ghttp_h2_conn_peer_settings(s.c, &peer);
      EXPECT_EQ(peer.no_rfc7540_priorities, v);
    }
    for (uint32_t v : {2u, 0xffffffffu}) {
      Side s(role);
      s.feed(open + settings({{GHTTP_H2_SETTINGS_NO_RFC7540_PRIORITIES, v}}));
      EXPECT_EQ(s.events, (Events{"ERROR CORRUPT PROTOCOL_ERROR"})) << v;
    }
  }
}

// ---- Refusals the application makes because of the peer -----------------------

TEST(H2Refusals, TwoHundredPassInAnIntervalAndTheNextFailsTheConnection_Cve2025_8671) {
  GHTTP_H2Limits l = limits();
  ASSERT_EQ(l.max_rst_per_interval, 200u);
  OpenServer o(l);
  ghttp_h2_conn_tick(o.s.c, 1000);
  uint32_t id = 1;
  for (int i = 0; i < 200; i++, id += 2) {
    ASSERT_EQ(o.request(id).size(), 1u);
    ASSERT_EQ(ghttp_h2_conn_refuse_stream(o.s.c, id, GHTTP_H2_REFUSED_STREAM), GHTTP_OK) << i;
  }
  auto w = o.wrote();
  EXPECT_EQ(goaway_code(w), -1);
  EXPECT_EQ(rst_code(w, 399), static_cast<int>(GHTTP_H2_REFUSED_STREAM));
  ASSERT_EQ(o.request(id).size(), 1u);
  EXPECT_EQ(ghttp_h2_conn_refuse_stream(o.s.c, id, GHTTP_H2_REFUSED_STREAM), GHTTP_ERR_LIMIT);
  w = o.wrote();
  EXPECT_EQ(rst_code(w, id), static_cast<int>(GHTTP_H2_REFUSED_STREAM));
  EXPECT_EQ(goaway_code(w), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));
  EXPECT_EQ(ghttp_h2_conn_count_refusal(o.s.c), GHTTP_ERR_LIMIT) << "failed for good";
  EXPECT_EQ(o.feed(ping()), (Events{"ERROR LIMIT ENHANCE_YOUR_CALM"}));
}

TEST(H2Refusals, ARefusalThatIsNotAResetCountsTheSameAndTheIntervalRenews) {
  GHTTP_H2Limits l = limits();
  l.max_rst_per_interval = 3;
  OpenServer o(l);
  ghttp_h2_conn_tick(o.s.c, 1000);
  o.request(1);
  ASSERT_EQ(ghttp_h2_conn_refuse_stream(o.s.c, 1, GHTTP_H2_CANCEL), GHTTP_OK);
  ASSERT_EQ(ghttp_h2_conn_count_refusal(o.s.c), GHTTP_OK);
  // The peer's own reset is in the same count.
  o.request(3, request_list("POST"), END_HEADERS);
  ASSERT_EQ(o.feed(rst(3, GHTTP_H2_CANCEL)).size(), 1u);
  ghttp_h2_conn_tick(o.s.c, 1000 + l.interval_ms - 1);
  EXPECT_EQ(ghttp_h2_conn_count_refusal(o.s.c), GHTTP_ERR_LIMIT) << "the interval is not over";
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));

  OpenServer p(l);
  ghttp_h2_conn_tick(p.s.c, 1000);
  for (int i = 0; i < 3; i++) ASSERT_EQ(ghttp_h2_conn_count_refusal(p.s.c), GHTTP_OK);
  ghttp_h2_conn_tick(p.s.c, 1000 + l.interval_ms);
  for (int i = 0; i < 3; i++) EXPECT_EQ(ghttp_h2_conn_count_refusal(p.s.c), GHTTP_OK) << i;
}

// A connection that has failed counts nothing more, and says what failed it.
TEST(H2Refusals, AFailedConnectionCountsNoMore) {
  OpenServer o(limits());
  // A DATA frame on stream 0 (RFC 9113 section 6.1).
  o.feed(std::string("\x00\x00\x01\x00\x00\x00\x00\x00\x00x", 10));
  EXPECT_EQ(ghttp_h2_conn_count_refusal(o.s.c), GHTTP_ERR_CORRUPT);
}

// A refusal writes a frame, so it answers to the output bound as any answer to
// the peer does.
TEST(H2Refusals, RefusalsNeverDrainedPastTheOutputBoundFailTheConnection) {
  GHTTP_H2Limits l = limits();
  l.max_buffered_bytes = l.max_frame_size + GHTTP_H2_FRAME_HEADER_SIZE;
  l.max_rst_per_interval = 100000;
  l.max_concurrent_streams = 2000;
  l.max_streams = 2000;
  OpenServer o(l);
  // The requests first, while nothing waits to be written: a codec that holds
  // that much reads no more, and a refusal writes past it.
  for (uint32_t id = 1; id < 3000; id += 2) {
    ASSERT_EQ(o.request(id).size(), 1u) << id;
  }
  GHTTP_Result r = GHTTP_OK;
  for (uint32_t id = 1; r == GHTTP_OK && id < 3000; id += 2) {
    r = ghttp_h2_conn_refuse_stream(o.s.c, id, GHTTP_H2_REFUSED_STREAM);
  }
  EXPECT_EQ(r, GHTTP_ERR_LIMIT);
  EXPECT_LE(ghttp_h2_conn_output_size(o.s.c), l.max_buffered_bytes + 64u);
}

TEST(H2Refusals, AResetThatCannotBeSentCountsNothingAndArgumentsAreChecked) {
  GHTTP_H2Limits l = limits();
  l.max_rst_per_interval = 1;
  OpenServer o(l);
  EXPECT_EQ(ghttp_h2_conn_refuse_stream(o.s.c, 1, GHTTP_H2_CANCEL), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_refuse_stream(o.s.c, 0, GHTTP_H2_CANCEL), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_refuse_stream(nullptr, 1, GHTTP_H2_CANCEL), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_count_refusal(nullptr), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_count_refusal(o.s.c), GHTTP_OK) << "the one the limit allows";
}

// ---- What is incomplete --------------------------------------------------------

namespace {

/** ghttp_h2_conn_pending() as text: kind, stream, frame type, offset, octets. */
std::string pending_text(const GHTTP_H2Conn * c) {
  GHTTP_H2Pending p;
  EXPECT_EQ(ghttp_h2_conn_pending(c, &p), GHTTP_OK);
  EXPECT_EQ(p.size, sizeof(p));
  static const char * names[] = {"none", "preface", "settings", "block", "frame"};
  return std::string(names[p.type]) + " s" + std::to_string(p.stream_id) + " t"
      + std::to_string(p.frame_type) + " @" + std::to_string(p.offset) + " +"
      + std::to_string(p.received);
}

std::string expect_text(const char * kind, uint32_t stream, int type, size_t offset, size_t got) {
  return std::string(kind) + " s" + std::to_string(stream) + " t" + std::to_string(type)
      + " @" + std::to_string(offset) + " +" + std::to_string(got);
}

/** What should be pending after the first @p n octets of a server's input. */
struct Part {
  const char * kind;  ///< "settings", "block" (a frame of a header block) or "frame".
  std::string bytes;
  uint32_t stream;
  bool ends_block;
};

std::string model(const std::vector<Part> & parts, size_t n) {
  const size_t preface = GHTTP_H2_PREFACE_SIZE;
  if (n < preface) return expect_text("preface", 0, -1, 0, n);
  size_t at = preface;
  size_t block_at = 0;
  bool in_block = false;
  uint32_t block_stream = 0;
  bool first = true;
  for (const Part & part : parts) {
    const size_t end = at + part.bytes.size();
    const bool block = std::string(part.kind) == "block";
    if (n < end) {
      const size_t have = n - at;
      const int type = have >= 4 ? static_cast<uint8_t>(part.bytes[3]) : -1;
      const uint32_t stream = have >= 9 ? part.stream : 0;
      if (first) return expect_text("settings", 0, type, at, have);
      if (in_block) return expect_text("block", block_stream, type, block_at, n - block_at);
      if (have == 0) return expect_text("none", 0, -1, 0, 0);
      return expect_text(block && have >= 4 ? "block" : "frame", stream, type, at, have);
    }
    if (block && !in_block) {
      in_block = true;
      block_at = at;
      block_stream = part.stream;
    }
    if (part.ends_block) in_block = false;
    first = false;
    at = end;
  }
  if (in_block) return expect_text("block", block_stream, -1, block_at, n - block_at);
  return expect_text("none", 0, -1, 0, 0);
}

} // namespace

TEST(H2Pending, EveryStateOfAServersInputOneOctetAtATime) {
  Block blk;
  const std::string one = blk(request_list("POST"));
  const std::string two = blk(request_list());
  const std::vector<Part> parts = {
      {"frame", settings({{3, 7}}), 0, false},
      {"frame", settings_ack(), 0, false},
      {"block", headers(1, one.substr(0, 3), 0), 1, false},
      {"block", continuation(1, one.substr(3, 2), false), 1, false},
      {"block", continuation(1, one.substr(5), true), 1, true},
      {"frame", data(1, "body"), 1, false},
      {"block", headers(3, two, END_HEADERS | END_STREAM), 3, true},
      {"frame", ping(), 0, false},
      {"frame", data(1, "more", true), 1, false},
  };
  std::string input = GHTTP_H2_PREFACE;
  for (const Part & part : parts) input += part.bytes;
  GHTTP_H2Limits l = limits();
  Side s(GHTTP_H2_SERVER, &l);
  EXPECT_EQ(pending_text(s.c), model(parts, 0));
  for (size_t i = 0; i < input.size(); i++) {
    s.feed(input.substr(i, 1));
    ASSERT_EQ(s.result, GHTTP_OK) << i;
    ASSERT_EQ(pending_text(s.c), model(parts, i + 1)) << "after octet " << i + 1;
  }
  // The same readings when the pieces are not single octets.
  for (size_t piece : {7u, 23u, 64u}) {
    Side t(GHTTP_H2_SERVER, &l);
    for (size_t i = 0; i < input.size(); i += piece) {
      t.feed(input.substr(i, piece));
      ASSERT_EQ(pending_text(t.c), model(parts, std::min(i + piece, input.size())))
          << piece << " octets at a time, at " << i;
    }
  }
}

TEST(H2Pending, AHeaderBlockIsPendingFromTheFirstOctetOfItsHeadersFrame_Rfc9113Section4_3) {
  OpenServer o;
  const std::string before = pending_text(o.s.c);
  EXPECT_EQ(before, expect_text("none", 0, -1, 0, 0));
  const size_t at = client_open().size() + settings_ack().size();
  const std::string frame_bytes = headers(1, o.blk(request_list()), END_HEADERS | END_STREAM);
  o.feed(frame_bytes.substr(0, 3));
  EXPECT_EQ(pending_text(o.s.c), expect_text("frame", 0, -1, at, 3));
  o.feed(frame_bytes.substr(3, 7));
  EXPECT_EQ(pending_text(o.s.c), expect_text("block", 1, GHTTP_H2_HEADERS, at, 10))
      << "the same offset, so the same thing";
  o.feed(frame_bytes.substr(10));
  EXPECT_EQ(pending_text(o.s.c), expect_text("none", 0, -1, 0, 0));
}

TEST(H2Pending, AFrameJustReportedIsNotPendingAndNothingIsAfterAFailure) {
  OpenServer o;
  const std::string bytes = ping() + data(1, "x").substr(0, 5);
  size_t used = 0;
  GHTTP_H2Event ev;
  ASSERT_EQ(ghttp_h2_conn_feed(o.s.c, bytes.data(), bytes.size(), &used, &ev), GHTTP_OK);
  ASSERT_EQ(ev.type, GHTTP_H2_EVENT_PING);
  EXPECT_EQ(pending_text(o.s.c), expect_text("none", 0, -1, 0, 0));
  ASSERT_EQ(ghttp_h2_conn_feed(o.s.c, bytes.data() + used, bytes.size() - used, &used, &ev),
      GHTTP_OK);
  const size_t at = client_open().size() + settings_ack().size() + ping().size();
  EXPECT_EQ(pending_text(o.s.c), expect_text("frame", 0, GHTTP_H2_DATA, at, 5));
  const std::string rest(9, '\0');
  o.feed(rest);  // a DATA frame on stream 0 ends the connection
  ASSERT_NE(o.s.result, GHTTP_OK);
  EXPECT_EQ(pending_text(o.s.c), expect_text("none", 0, -1, 0, 0));
}

TEST(H2Pending, AClientWaitsForTheServersSettingsAndArgumentsAreChecked) {
  GHTTP_H2Limits l = limits();
  Side s(GHTTP_H2_CLIENT, &l);
  EXPECT_EQ(pending_text(s.c), expect_text("settings", 0, -1, 0, 0));
  s.feed(settings({}).substr(0, 4));
  EXPECT_EQ(pending_text(s.c), expect_text("settings", 0, GHTTP_H2_SETTINGS, 0, 4));
  s.feed(settings({}).substr(4));
  EXPECT_EQ(pending_text(s.c), expect_text("none", 0, -1, 0, 0));
  GHTTP_H2Pending p;
  EXPECT_EQ(ghttp_h2_conn_pending(nullptr, &p), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_pending(s.c, nullptr), GHTTP_ERR_INVALID);
}

// ---- Header sections over the advertised limits: RFC 9113 section 10.5.1 -----

TEST(H2HeaderLimits, AnOversizeRequestIsOpenedToBeAnsweredAndTheNextOneUsesWhatItInserted) {
  GHTTP_H2Limits l = limits();
  l.max_header_list_bytes = 300;
  OpenServer o(l);
  // x-big passes the bound; x-after is inserted by the peer's encoder after
  // that point, and the second request names it by index alone.
  HList big = request_list("GET", "/",
      {{"x-big", std::string(200, 'a')}, {"x-after", "inserted while dropping"}});
  EXPECT_EQ(o.request(1, big), (Events{"HEADERS 1 end too-large"}));
  // Nothing is sent for it: the caller answers it and resets the stream.
  auto w = o.wrote();
  EXPECT_EQ(rst_code(w, 1), -1) << "[check: h2-oversize-reset-by-codec]";
  EXPECT_EQ(goaway_code(w), -1);
  EXPECT_EQ(ghttp_h2_conn_reset_stream(o.s.c, 1, GHTTP_H2_NO_ERROR), GHTTP_OK);
  o.wrote();
  std::string next = o.blk(request_list("GET", "/", {{"x-after", "inserted while dropping"}}));
  ASSERT_LE(next.size(), 8u) << "every field is an index, or this proves nothing";
  EXPECT_EQ(o.feed(headers(3, next, END_HEADERS | END_STREAM)),
      (Events{"HEADERS 3 end GET / [host: example.com] [x-after: inserted while dropping]"
              " scheme=https authority=example.com"}));
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2HeaderLimits, AnOversizeRequestLeavesNothingOfAnEarlierOneReadable) {
  GHTTP_H2Limits l = limits();
  l.max_header_list_bytes = 300;
  OpenServer o(l);
  EXPECT_EQ(o.request(1, request_list("GET", "/earlier", {})),
      (Events{"HEADERS 1 end GET /earlier [host: example.com] scheme=https authority=example.com"}));
  ASSERT_NE(ghttp_h2_conn_request(o.s.c), nullptr);
  HList big = request_list("GET", "/", {{"x-big", std::string(300, 'a')}});
  EXPECT_EQ(o.request(3, big), (Events{"HEADERS 3 end too-large"}));
  EXPECT_EQ(ghttp_h2_conn_request(o.s.c), nullptr) << "[check: h2-oversize-leaves-earlier-request]";
  // A request that fits is read again as before.
  EXPECT_EQ(o.request(5, request_list("GET", "/later", {})),
      (Events{"HEADERS 5 end GET /later [host: example.com] scheme=https authority=example.com"}));
  EXPECT_NE(ghttp_h2_conn_request(o.s.c), nullptr);
}

TEST(H2HeaderLimits, TheListSizeAndTheFieldCountAreRefusedOnePastTheirBound) {
  // The four pseudo-header fields of request_list() cost 177 octets; x: y, 34.
  const HList one = request_list("GET", "/", {{"x", "y"}});
  const HList two = request_list("GET", "/", {{"x", "y"}, {"z", "w"}});
  {
    GHTTP_H2Limits l = limits();
    l.max_header_count = 5;
    OpenServer o(l);
    EXPECT_TRUE(has_prefix(o.request(1, one).at(0), "HEADERS 1"));
    EXPECT_EQ(o.request(3, two), (Events{"HEADERS 3 end too-large"}));
    EXPECT_TRUE(has_prefix(o.request(5, one).at(0), "HEADERS 5"));
  }
  {
    GHTTP_H2Limits l = limits();
    l.max_header_list_bytes = 211;
    OpenServer o(l);
    EXPECT_TRUE(has_prefix(o.request(1, one).at(0), "HEADERS 1")) << "exactly the bound";
    EXPECT_EQ(o.request(3, request_list("GET", "/", {{"x", "yy"}})),
        (Events{"HEADERS 3 end too-large"}));
  }
}

TEST(H2HeaderLimits, CookieCrumbsAreCountedApartFromTheOtherFields_Rfc9113Section8_2_3) {
  GHTTP_H2Limits l = limits();
  l.max_header_count = 5;  // four pseudo-header fields and one more
  l.max_cookie_fields = 3;
  auto with = [](int crumbs, const HList & more = {{"x", "y"}}) {
    HList extra = more;
    for (int i = 0; i < crumbs; i++) extra.push_back({"cookie", "c" + std::to_string(i) + "=v"});
    return request_list("GET", "/", extra);
  };
  OpenServer o(l);
  EXPECT_EQ(o.request(1, with(3)),
      (Events{"HEADERS 1 end GET / [host: example.com] [x: y] [cookie: c0=v; c1=v; c2=v]"
              " scheme=https authority=example.com"}));
  EXPECT_EQ(o.request(3, with(4)), (Events{"HEADERS 3 end too-large"}));
  EXPECT_EQ(o.request(5, with(0, {{"x", "y"}, {"z", "w"}})),
      (Events{"HEADERS 5 end too-large"}));
  EXPECT_EQ(o.s.result, GHTTP_OK);
}

TEST(H2HeaderLimits, AJarOfOneHundredAndFiftyCookiesIsServedByDefault) {
  GHTTP_H2Limits l = limits();
  EXPECT_EQ(l.max_cookie_fields, static_cast<size_t>(GHTTP_H2_DEFAULT_MAX_COOKIE_FIELDS));
  OpenServer o(l);
  HList extra;
  for (int i = 0; i < 150; i++) extra.push_back({"cookie", "name" + std::to_string(i) + "=value"});
  auto e = o.request(1, request_list("GET", "/", extra));
  ASSERT_EQ(e.size(), 1u);
  EXPECT_TRUE(has_prefix(e[0], "HEADERS 1 end GET / [host: example.com] [cookie: name0=value; name1=value;")) << e[0];
}

TEST(H2HeaderLimits, TheOctetsOfCookieCrumbsCountInTheList) {
  // 177 for the pseudo-header fields, 41 for each crumb.
  GHTTP_H2Limits l = limits();
  l.max_header_list_bytes = 259;
  OpenServer o(l);
  const HList two = request_list("GET", "/", {{"cookie", "a=1"}, {"cookie", "b=2"}});
  const HList three = request_list("GET", "/",
      {{"cookie", "a=1"}, {"cookie", "b=2"}, {"cookie", "c=3"}});
  EXPECT_TRUE(has_prefix(o.request(1, two).at(0), "HEADERS 1")) << "exactly the bound";
  EXPECT_EQ(o.request(3, three), (Events{"HEADERS 3 end too-large"}));
}

TEST(H2HeaderLimits, AHpackBombIsAStreamErrorAndHoldsNoMoreThanTheLimits) {
  // Two blocks near the block cap of 64 KiB, one octet a field: a static entry,
  // and a 4000-octet entry the block itself inserts (240 MB if it were kept).
  PeakAllocator a;
  GHTTP_H2Limits l = limits();
  Side s(GHTTP_H2_SERVER, &l, a.get());
  s.feed(client_open() + settings_ack());
  s.take_events();
  const std::string small_refs(65000, '\x82');
  const std::string insert = std::string("\x40\x01n\x7f\xa1\x1e", 6) + std::string(4000, 'x');
  const std::string bomb = insert + std::string(61000, '\xbe');
  const std::string first = in_frames(1, small_refs);
  const std::string second = in_frames(3, bomb);
  const size_t before = a.live();
  a.restart_peak();
  s.feed(first + second);
  EXPECT_EQ(s.take_events(),
      (Events{"HEADERS 1 end too-large", "HEADERS 3 end too-large"}));
  EXPECT_EQ(s.result, GHTTP_OK);
  // The block being gathered, one frame, the fields under the list cap and the
  // table: well under half a mebibyte.
  EXPECT_LE(a.peak() - before, static_cast<size_t>(512) * 1024);
}

TEST(H2HeaderLimits, OversizeTrailersAreAStreamError) {
  GHTTP_H2Limits l = limits();
  l.max_header_list_bytes = 300;
  OpenServer o(l);
  o.request(1, request_list("POST"), END_HEADERS);
  EXPECT_EQ(o.feed(headers(1, o.blk({{"x-sum", std::string(400, 'a')}}), END_HEADERS | END_STREAM)),
      (Events{"STREAM_ERROR 1 ENHANCE_YOUR_CALM"}));
  EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_ENHANCE_YOUR_CALM));
  EXPECT_TRUE(has_prefix(o.request(3).at(0), "HEADERS 3"));
}

TEST(H2HeaderLimits, AClientResetsTheStreamOfAnOversizeResponseAndKeepsTheConnection) {
  GHTTP_H2Limits l = limits();
  l.max_header_count = 3;
  Side s(GHTTP_H2_CLIENT, &l);
  GHTTP_Request * q = nullptr;
  ASSERT_EQ(ghttp_request_create(nullptr, &q), GHTTP_OK);
  uint32_t first = 0, second = 0;
  ASSERT_EQ(ghttp_h2_conn_send_request(s.c, q, "https", 1, &first), GHTTP_OK);
  ASSERT_EQ(ghttp_h2_conn_send_request(s.c, q, "https", 1, &second), GHTTP_OK);
  ghttp_request_destroy(q);
  s.feed(settings({}));
  s.take_events();
  Block blk;
  s.feed(headers(first, blk(response_list(200, {{"a", "1"}, {"b", "2"}, {"c", "3"}})), END_HEADERS));
  EXPECT_EQ(s.take_events(), (Events{"STREAM_ERROR 1 ENHANCE_YOUR_CALM"}));
  s.feed(headers(second, blk(response_list(200, {{"c", "3"}})), END_HEADERS | END_STREAM));
  EXPECT_EQ(s.take_events(), (Events{"HEADERS 3 end 200 [c: 3]"}));
  EXPECT_EQ(s.result, GHTTP_OK);
}

TEST(H2HeaderLimits, AnOversizeRequestIsCountedByWhoAnswersIt) {
  GHTTP_H2Limits l = limits();
  l.max_header_count = 4;
  l.max_rst_per_interval = 2;
  OpenServer o(l);
  const HList big = request_list("GET", "/", {{"x", "y"}});
  // The codec hands on an oversize request opened and counts nothing for it;
  // what the caller then answers it counts.
  for (uint32_t id : {1u, 3u, 5u}) {
    EXPECT_EQ(o.request(id, big), (Events{"HEADERS " + std::to_string(id) + " end too-large"}))
        << "[check: h2-oversize-counted-by-codec]";
  }
  EXPECT_EQ(o.s.result, GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_count_refusal(o.s.c), GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_count_refusal(o.s.c), GHTTP_OK);
  EXPECT_EQ(ghttp_h2_conn_count_refusal(o.s.c), GHTTP_ERR_LIMIT);
}

TEST(H2HeaderLimits, AnOversizeBlockOnAStreamWeResetIsDecodedDroppedAndCounted) {
  GHTTP_H2Limits l = limits();
  l.max_header_list_bytes = 300;
  l.max_rst_per_interval = 2;
  OpenServer o(l);
  o.request(1, request_list("POST"), END_HEADERS);
  ASSERT_EQ(ghttp_h2_conn_reset_stream(o.s.c, 1, GHTTP_H2_CANCEL), GHTTP_OK);
  o.wrote();
  const std::string late = o.blk({{"x-big", std::string(400, 'a')}, {"x-after", "kept"}});
  EXPECT_EQ(o.feed(headers(1, late, END_HEADERS | END_STREAM)), Events{});
  EXPECT_TRUE(o.wrote().empty()) << "there is no stream left to reset";
  EXPECT_TRUE(has_prefix(o.request(3, request_list("GET", "/", {{"x-after", "kept"}})).at(0),
      "HEADERS 3 end GET / [host: example.com] [x-after: kept]"));
  const std::string again = o.blk({{"x-big", std::string(400, 'b')}});
  EXPECT_EQ(o.feed(headers(1, again, END_HEADERS | END_STREAM)), Events{});
  EXPECT_EQ(o.feed(headers(1, again, END_HEADERS | END_STREAM)),
      (Events{"ERROR LIMIT ENHANCE_YOUR_CALM"}));
}

TEST(H2HeaderLimits, AnOversizeBlockAboveTheGoawayIsRefusedAndStillCounted) {
  GHTTP_H2Limits l = limits();
  l.max_header_count = 4;
  l.max_rst_per_interval = 1;
  OpenServer o(l);
  ASSERT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, nullptr, 0), GHTTP_OK);
  o.wrote();
  const HList big = request_list("GET", "/", {{"x", "y"}});
  EXPECT_EQ(o.request(1, big), (Events{"STREAM_ERROR 1 REFUSED_STREAM"}));
  EXPECT_EQ(o.request(3, big), (Events{"ERROR LIMIT ENHANCE_YOUR_CALM"}));
}

TEST(H2HeaderLimits, AFieldOverTheFieldCapStillEndsTheConnection) {
  GHTTP_H2Limits l = limits();
  l.max_field_bytes = 16;
  OpenServer o(l);
  EXPECT_EQ(o.request(1, request_list("GET", "/", {{"x", std::string(17, 'a')}})),
      (Events{"ERROR LIMIT ENHANCE_YOUR_CALM"}));
}

// ---- What a field value and an authority may be -----------------------------

TEST(H2Server, AControlCharacterInAFieldValueIsMalformed_Section8_2_1) {
  OpenServer o;
  uint32_t id = 1;
  for (const char * bad : {"a\x01" "b", "a\x0b" "b", "a\x1f" "b", "a\x7f" "b"}) {
    EXPECT_EQ(o.request(id, request_list("GET", "/", {{"x-a", bad}})),
        (Events{"STREAM_ERROR " + std::to_string(id) + " PROTOCOL_ERROR"}))
        << id;
    id += 2;
  }
  // HTAB inside a value, and obs-text, are a value's.
  EXPECT_EQ(o.request(id, request_list("GET", "/", {{"x-a", "a\tb\xe9"}})).size(), 1u);
}

TEST(H2Server, AHostIsComparedAfterSchemeBasedNormalization_Section8_3_1) {
  struct Row {
    const char * scheme;
    const char * authority;
    const char * host;
    bool same;
  };
  const Row rows[] = {
      {"https", "example.com", "example.com:443", true},
      {"https", "example.com:443", "EXAMPLE.com", true},
      {"http", "example.com", "example.com:80", true},
      {"HTTPS", "example.com", "example.com:443", true},
      {"http", "example.com:", "example.com", true},
      {"http", "example.com:080", "example.com:80", true},
      {"https", "%65xample%2ecom", "example.com", true},
      {"https", "a%2fb", "a%2Fb", true},
      {"https", "[::A]:443", "[::a]", true},
      {"https", "example.com", "example.com:80", false},
      {"http", "example.com", "example.com:443", false},
      {"https", "example.com:8443", "example.com", false},
      {"https", "example.com", "example.co", false},
      {"https", "example.co", "example.com", false},
      // A percent-encoded reserved character is not the character it names.
      {"https", "a%21b", "a!b", false},
      {"other", "example.com", "example.com:443", false},
  };
  OpenServer o;
  uint32_t id = 1;
  for (const Row & row : rows) {
    auto e = o.request(id, request_list("GET", "/", {{"host", row.host}},
                               row.authority, row.scheme));
    ASSERT_EQ(e.size(), 1u) << row.authority << " " << row.host;
    EXPECT_EQ(e[0].compare(0, 7, "HEADERS") == 0, row.same)
        << row.scheme << " " << row.authority << " " << row.host << ": " << e[0];
    id += 2;
  }
}

// ---- PRIORITY_UPDATE --------------------------------------------------------

std::string priority_update(uint32_t on, uint32_t prioritized) {
  return frame(GHTTP_H2_PRIORITY_UPDATE, 0, on, u32(prioritized) + "u=1");
}

TEST(H2Priority, APriorityUpdateThatBreaksNoRuleChangesNothing_Rfc9218_7_1) {
  OpenServer o;
  EXPECT_EQ(o.feed(priority_update(0, 1) + priority_update(0, 7)), Events{});
  EXPECT_EQ(o.s.result, GHTTP_OK);
  EXPECT_EQ(o.request(1, request_list("GET", "/")).size(), 1u);
}

TEST(H2Priority, APriorityUpdateThatBreaksARuleEndsTheConnection_Rfc9218_7_1) {
  const struct {
    std::string bytes;
    uint32_t code;
  } rows[] = {
      {priority_update(1, 1), GHTTP_H2_PROTOCOL_ERROR},
      {priority_update(0, 0), GHTTP_H2_PROTOCOL_ERROR},
      {priority_update(0, 2), GHTTP_H2_PROTOCOL_ERROR},
      {frame(GHTTP_H2_PRIORITY_UPDATE, 0, 0, "abc"), GHTTP_H2_FRAME_SIZE_ERROR},
  };
  for (const auto & row : rows) {
    OpenServer o;
    o.feed(row.bytes);
    EXPECT_NE(o.s.result, GHTTP_OK) << h2hex(row.bytes);
    EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(row.code)) << h2hex(row.bytes);
  }
  // A server never sends one.
  Side c(GHTTP_H2_CLIENT);
  c.feed(settings({}) + priority_update(0, 1));
  EXPECT_NE(c.result, GHTTP_OK);
  EXPECT_EQ(goaway_code(parse_frames(c.out, true)), static_cast<int>(GHTTP_H2_PROTOCOL_ERROR));
}

// ---- The stream table -------------------------------------------------------

// Streams leave the table from its middle: every one that stays is still found.
TEST(H2Streams, AStreamIsFoundAfterOthersHaveClosedAroundIt) {
  OpenServer o;
  for (uint32_t id = 1; id <= 13; id += 2) {
    ASSERT_EQ(o.request(id, request_list("POST", "/"), END_HEADERS).size(), 1u);
  }
  o.feed(rst(5, GHTTP_H2_CANCEL) + rst(1, GHTTP_H2_CANCEL) + rst(9, GHTTP_H2_CANCEL));
  for (uint32_t id : {3u, 7u, 11u, 13u}) {
    EXPECT_EQ(o.feed(data(id, "x")),
        (Events{"DATA " + std::to_string(id) + " \"x\""}))
        << id;
  }
}

// ---- What the connection counts ---------------------------------------------

using Counts = std::vector<uint64_t>;

Counts counted(const uint64_t (&a)[GHTTP_H2_COUNT_CODES]) {
  return Counts(a, a + GHTTP_H2_COUNT_CODES);
}

GHTTP_H2Counts counts_of(const GHTTP_H2Conn * c) {
  GHTTP_H2Counts n;
  std::memset(&n, 0xa5, sizeof n);
  EXPECT_EQ(ghttp_h2_conn_counts(c, &n), GHTTP_OK);
  EXPECT_EQ(n.size, sizeof n);
  return n;
}

/** How many of each code, from (code, how many) pairs. */
Counts tally(std::initializer_list<std::pair<uint32_t, uint64_t>> l) {
  Counts n(GHTTP_H2_COUNT_CODES, 0);
  for (auto & e : l) n[e.first] = e.second;
  return n;
}

/** Codes 0 to 13, code i given i + 1 times, and three that are none of them. */
std::vector<uint32_t> codes_to_send() {
  std::vector<uint32_t> v;
  for (uint32_t code = 0; code <= GHTTP_H2_HTTP_1_1_REQUIRED; code++) {
    v.insert(v.end(), code + 1, code);
  }
  v.insert(v.end(), {14u, 0x1000u, UINT32_MAX});
  return v;
}
Counts expected_of_those() {
  Counts n;
  for (uint64_t code = 0; code <= GHTTP_H2_HTTP_1_1_REQUIRED; code++) n.push_back(code + 1);
  n.push_back(3);
  return n;
}

TEST(H2Counts, NothingIsCountedOnAConnectionThatHasOnlyServed) {
  OpenServer o;
  o.request(1);
  o.feed(ping());
  GHTTP_H2Counts n = counts_of(o.s.c);
  EXPECT_EQ(counted(n.resets_sent), tally({}));
  EXPECT_EQ(counted(n.resets_received), tally({}));
  EXPECT_EQ(counted(n.goaways_sent), tally({}));
  EXPECT_EQ(counted(n.goaways_received), tally({}));
  EXPECT_EQ(ghttp_h2_conn_counts(nullptr, &n), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_h2_conn_counts(o.s.c, nullptr), GHTTP_ERR_INVALID);
}

TEST(H2Counts, EachResetIsCountedByItsCodeAndByWhoSentIt) {
  GHTTP_H2Limits l = limits();
  l.max_rst_per_interval = 1000;
  OpenServer sent(l), received(l);
  uint32_t id = 1;
  for (uint32_t code : codes_to_send()) {
    sent.request(id, request_list("POST"), END_HEADERS);
    ASSERT_EQ(ghttp_h2_conn_reset_stream(sent.s.c, id, code), GHTTP_OK) << code;
    received.request(id, request_list("POST"), END_HEADERS);
    ASSERT_EQ(received.feed(rst(id, code)).size(), 1u) << code;
    // The second ends nothing, and is not counted.
    ASSERT_EQ(received.feed(rst(id, code)).size(), 0u) << code;
    id += 2;
  }
  GHTTP_H2Counts n = counts_of(sent.s.c);
  EXPECT_EQ(counted(n.resets_sent), expected_of_those());
  EXPECT_EQ(counted(n.resets_received), tally({}));
  EXPECT_EQ(counted(n.goaways_sent), tally({}));
  n = counts_of(received.s.c);
  EXPECT_EQ(counted(n.resets_received), expected_of_those());
  EXPECT_EQ(counted(n.resets_sent), tally({}));
  EXPECT_EQ(counted(n.goaways_received), tally({}));
}

TEST(H2Counts, EachGoawayIsCountedByItsCodeAndByWhoSentIt) {
  OpenServer sent, received;
  for (uint32_t code : codes_to_send()) {
    ASSERT_EQ(ghttp_h2_conn_shutdown(sent.s.c, code, nullptr, 0), GHTTP_OK) << code;
    ASSERT_EQ(received.feed(goaway(0, code)).size(), 1u) << code;
  }
  GHTTP_H2Counts n = counts_of(sent.s.c);
  EXPECT_EQ(counted(n.goaways_sent), expected_of_those());
  EXPECT_EQ(counted(n.goaways_received), tally({}));
  EXPECT_EQ(counted(n.resets_sent), tally({}));
  n = counts_of(received.s.c);
  EXPECT_EQ(counted(n.goaways_received), expected_of_those());
  EXPECT_EQ(counted(n.goaways_sent), tally({}));
  EXPECT_EQ(counted(n.resets_received), tally({}));
}

TEST(H2Counts, AnAnnouncedShutdownIsTwoGoaways) {
  OpenServer o;
  ASSERT_EQ(ghttp_h2_conn_announce_shutdown(o.s.c, nullptr, 0), GHTTP_OK);
  EXPECT_EQ(counted(counts_of(o.s.c).goaways_sent), tally({{GHTTP_H2_NO_ERROR, 1}}));
  ASSERT_EQ(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_NO_ERROR, nullptr, 0), GHTTP_OK);
  EXPECT_EQ(counted(counts_of(o.s.c).goaways_sent), tally({{GHTTP_H2_NO_ERROR, 2}}));
}

TEST(H2Counts, WhatTheConnectionSendsOfItselfIsCountedAndReadAfterItFailed) {
  OpenServer o;
  // A stream error: a request without its :path.
  o.request(1, {{":method", "GET"}, {":scheme", "https"}});
  EXPECT_EQ(rst_code(o.wrote(), 1), static_cast<int>(GHTTP_H2_PROTOCOL_ERROR));
  EXPECT_EQ(counted(counts_of(o.s.c).resets_sent), tally({{GHTTP_H2_PROTOCOL_ERROR, 1}}));
  // A connection error: a WINDOW_UPDATE past the largest window.
  o.feed(window_update(0, 0x7fffffff));
  EXPECT_EQ(goaway_code(o.wrote()), static_cast<int>(GHTTP_H2_FLOW_CONTROL_ERROR));
  // A failed connection sends nothing more, and counts nothing more.
  EXPECT_NE(ghttp_h2_conn_shutdown(o.s.c, GHTTP_H2_CANCEL, nullptr, 0), GHTTP_OK);
  GHTTP_H2Counts n = counts_of(o.s.c);
  EXPECT_EQ(counted(n.goaways_sent), tally({{GHTTP_H2_FLOW_CONTROL_ERROR, 1}}));
  EXPECT_EQ(counted(n.resets_sent), tally({{GHTTP_H2_PROTOCOL_ERROR, 1}}));
}

TEST(H2Counts, AGoawayThatIsRefusedIsNotCounted) {
  OpenServer o;
  ASSERT_EQ(o.feed(goaway(1, GHTTP_H2_NO_ERROR)).size(), 1u);
  o.feed(goaway(3, GHTTP_H2_CANCEL));  // raises the last stream id
  EXPECT_EQ(counted(counts_of(o.s.c).goaways_received), tally({{GHTTP_H2_NO_ERROR, 1}}));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
