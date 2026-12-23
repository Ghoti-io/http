/**
 * @file
 *
 * The WebSocket session where a hostile peer or an application at the edge of
 * its bounds meets it (RFC 6455 sections 5.5 and 7): the queue's margin, the
 * closing handshake with a delivery held, grace for late output, text offered
 * again, the sums of the limits, and what follows the peer's Close.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../ws_session_rig.h"

using namespace wssession;

namespace {

const uint8_t * U(const std::string & s) {
  return reinterpret_cast<const uint8_t *>(s.data());
}

/** What a client codec reads of the session's output: the messages, joined. */
struct Reader {
  GHTTP_WsConn * c = nullptr;
  std::vector<std::string> messages;
  std::string acc;
  Reader() { EXPECT_EQ(ghttp_ws_conn_create(nullptr, GHTTP_WS_CLIENT, nullptr, nullptr, &c), GHTTP_OK); }
  explicit Reader(const GHTTP_WsNegotiated * neg) {
    GHTTP_WsLimits l;
    ghttp_ws_limits_default(&l);
    l.max_message_bytes = l.max_frame_payload = 8u << 20;
    EXPECT_EQ(ghttp_ws_conn_create(nullptr, GHTTP_WS_CLIENT, &l, neg, &c), GHTTP_OK);
  }
  ~Reader() { ghttp_ws_conn_destroy(c); }
  void Read(const std::string & wire) {
    size_t off = 0;
    while (off < wire.size()) {
      GHTTP_WsEvent ev;
      size_t used = 0;
      ASSERT_EQ(ghttp_ws_conn_feed(c, wire.data() + off, wire.size() - off, &used, &ev), GHTTP_OK);
      off += used;
      if (ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY) {
        messages.emplace_back(reinterpret_cast<const char *>(ev.data), ev.data_len);
      }
      if (used == 0 && ev.type == GHTTP_WS_EVENT_NEED_MORE) {
        break;
      }
    }
    size_t n = 0;
    ghttp_ws_conn_output(c, &n);
    ghttp_ws_conn_output_consume(c, n);
  }
};

}  // namespace

// ---- A compressed frame is never refused for the queue's room ------------------

TEST(WsSessionReview, ACompressedSendNeverFailsForBackpressure) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  // Data that compresses by a few percent: a frame lands near the bound.
  std::string m(900 * 1024, '\0');
  uint32_t x = 7;
  for (char & ch : m) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(48 + (x >> 24) % 200 % 64);
  }
  Reader peer(&r.neg);
  size_t off = 0;
  for (int guard = 0; guard < 10000 && off < m.size(); guard++) {
    size_t accepted = 0;
    GHTTP_Result res = ghttp_ws_session_send(r.ws, r.now, 1, U(m) + off, m.size() - off, 1, &accepted);
    ASSERT_EQ(res, GHTTP_OK) << "off " << off;
    off += accepted;
    r.Flush();
  }
  ASSERT_EQ(off, m.size());
  peer.Read(r.out);
  ASSERT_EQ(peer.messages.size(), 1u);
  EXPECT_EQ(peer.messages[0], m);
}

TEST(WsSessionReview, ACompressedFrameIsAdmittedWhenTheQueueIsJustUnderItsBound) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string a(r.config.output_max_bytes - 5000, '\0');
  uint32_t x = 11;
  for (char & ch : a) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(x >> 24);
  }
  size_t accepted = 0;
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U(a), a.size(), 1, &accepted), GHTTP_OK);
  ASSERT_LT(ghttp_ws_session_output_size(r.ws), r.config.output_max_bytes);
  std::string b(GHTTP_WS_SESSION_QUANTUM_MAX, '\0');
  for (char & ch : b) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(x >> 24);
  }
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U(b), b.size(), 1, &accepted), GHTTP_OK)
      << "[check: send-compressed-admit]";
  EXPECT_EQ(accepted, b.size());
}

TEST(WsSessionReview, TheQueueStaysWithinItsStatedBoundWithTheConsumerStalled) {
  Rig r;
  r.neg = deflate_negotiated(true, true);
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string m(400 * 1024, 'x');
  uint32_t x = 3;
  for (char & ch : m) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(x >> 24);  // incompressible: the worst case of a frame
  }
  size_t bound = r.config.output_max_bytes + kFrameWorst(GHTTP_WS_SESSION_QUANTUM_MAX)
      + kControlSlack;
  size_t accepted = 0;
  for (int i = 0; i < 4; i++) {
    ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U(m), m.size(), 1, &accepted), GHTTP_OK);
    r.Flush();
  }
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U(m), m.size(), 0, &accepted), GHTTP_OK);
  EXPECT_LE(ghttp_ws_session_output_size(r.ws), bound);
}

// ---- Close and Ping have room of their own ------------------------------------

namespace {

/** Fill the queue with Pings the way an application that pings in a loop does. */
size_t FillWithPings(Rig & r, bool down_to_empty = false) {
  std::string body(125, 'p');
  size_t n = 0;
  for (bool empty = false;;) {
    GHTTP_Result res = empty ? ghttp_ws_session_ping(r.ws, r.now, nullptr, 0)
                             : ghttp_ws_session_ping(r.ws, r.now, U(body), body.size());
    if (res == GHTTP_ERR_LIMIT && !empty && down_to_empty) {
      empty = true;  // what is left may hold the smaller ones
      continue;
    }
    if (res != GHTTP_OK) {
      EXPECT_EQ(res, GHTTP_ERR_LIMIT);
      return n;
    }
    n++;
    if (n > 100000) {
      ADD_FAILURE() << "pings were never refused";
      return n;
    }
  }
}

}  // namespace

TEST(WsSessionReview, AnApplicationThatPingsInALoopIsRefusedBeforeTheRoomOfTheCloseAndThePongIsUsed) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  size_t pings = FillWithPings(r);
  EXPECT_GE(pings, 2u);
  size_t have = ghttp_ws_session_output_size(r.ws);
  size_t bound = r.config.output_max_bytes + kFrameWorst(GHTTP_WS_SESSION_QUANTUM_MAX)
      + kControlSlack;
  // What is left holds a Pong and a Close.
  EXPECT_GE(bound - have, 2 * (2 + GHTTP_WS_MAX_CONTROL_PAYLOAD)) << "[check: ping-unreserved]";
  // The peer's Ping is answered, not failed for want of room.
  r.reading = true;
  r.Feed(ping(std::string(125, 'q')));
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_OPEN) << "[check: pong-room]";
  for (const Delivery & d : r.got) {
    EXPECT_NE(d.type, GHTTP_WS_DELIVERY_CLOSE);
  }
}

TEST(WsSessionReview, ACloseIsQueuedWithTheQueueFullOfPings) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  FillWithPings(r);
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, nullptr, 0), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_CLOSING);
}

TEST(WsSessionReview, AStopSendsItsCloseWithTheQueueFullOfPings) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  FillWithPings(r);
  ghttp_ws_session_shutdown(r.ws, r.now, r.now + 20000, 0);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_CLOSING) << "[check: drain-full-queue]";
  r.write_out = true;
  r.Flush();
  std::vector<Frame> f = r.Frames();
  ASSERT_FALSE(f.empty());
  EXPECT_EQ(f.back().code(), 1001);
}

TEST(WsSessionReview, TheIdleCloseIsQueuedWithTheQueueFullAndNoDeadlineIsLeftInThePast) {
  Rig r;
  r.write_out = false;
  r.config.owns_transport = 0;  // the arrangement of HTTP/2: the carrier has the write clocks
  ASSERT_EQ(r.Make(), GHTTP_OK);
  FillWithPings(r, true);
  uint64_t t = r.now + 130000;
  r.At(t);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_CLOSING) << "[check: idle-full-queue]";
  uint64_t d = ghttp_ws_session_next_deadline(r.ws);
  EXPECT_TRUE(d == GHTTP_NO_DEADLINE || d > t) << d;
}

TEST(WsSessionReview, APingThatCannotBeQueuedStillMovesItsClock) {
  Rig r;
  r.write_out = false;
  r.config.owns_transport = 0;
  r.config.idle_ms = 3600000;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  FillWithPings(r, true);
  for (int i = 1; i <= 12; i++) {
    uint64_t t = r.now + 30000u * i;
    r.At(t);
    uint64_t d = ghttp_ws_session_next_deadline(r.ws);
    ASSERT_TRUE(d == GHTTP_NO_DEADLINE || d > t) << "after tick " << i << " [check: ping-clock-stuck]";
  }
}

// ---- The write grace is given each time output begins to wait ------------------

TEST(WsSessionReview, TheWriteGraceAppliesToOutputThatBeginsLongAfterTheLast) {
  Rig r;
  r.config.owns_transport = 1;
  r.write_out = false;
  r.config.write_pace.grace_ms = 10000;
  r.config.write_pace.window_ms = 1000;
  r.config.write_pace.min_bytes_per_second = 1000;
  r.config.write_pace.stall_ms = 600000;
  r.config.ping_ms = 3600000;
  r.config.idle_ms = 7200000;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.At(r.now + 1000000);
  size_t accepted = 0;
  std::string m(4000, 'w');
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U(m), m.size(), 1, &accepted), GHTTP_OK);
  uint64_t t = r.now;
  // One octet every half second: far below the floor, but inside the grace.
  for (int i = 1; i <= 15; i++) {
    r.now = t + 500u * i;
    ghttp_ws_session_output_consume(r.ws, r.now, 1);
    ghttp_ws_session_tick(r.ws, r.now);
  }
  EXPECT_NE(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_ABORTED) << "[check: write-grace-per-output]";
  // Past the grace the floor applies.
  for (int i = 16; i <= 40 && ghttp_ws_session_phase(r.ws) != GHTTP_WS_SESSION_ABORTED; i++) {
    r.now = t + 500u * i;
    ghttp_ws_session_output_consume(r.ws, r.now, 1);
    ghttp_ws_session_tick(r.ws, r.now);
  }
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_ABORTED);
}

// ---- A Close sent while a delivery is held -----------------------------------------

TEST(WsSessionReview, ACloseSentWhileAMessageIsHeldIsAnsweredAndTheCloseTimerDoesNotRunOut) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  size_t used = 0;
  std::string in = text("one") + text("two") + close_frame(1000, "bye");
  ASSERT_EQ(ghttp_ws_session_feed(r.ws, r.now, U(in), in.size(), &used), GHTTP_OK);
  ASSERT_TRUE(ghttp_ws_session_has_delivery(r.ws));
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 1001, nullptr, 0), GHTTP_OK);
  r.Flush();
  // The held message is dropped with the application's word that it is done,
  // and reading goes on to the peer's Close.
  EXPECT_TRUE(ghttp_ws_session_wants_read(r.ws)) << "[check: close-while-held]";
  r.reading = true;
  r.Feed(in.substr(used));
  r.At(r.now + 4999);
  r.Settle();
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_DONE);
  std::vector<Delivery> d = r.Joined();
  ASSERT_EQ(d.size(), 1u) << "[check: closing-discards]";
  EXPECT_EQ(d[0].type, GHTTP_WS_DELIVERY_CLOSE);
  EXPECT_EQ(d[0].code, 1000);
  EXPECT_TRUE(d[0].clean);
}

TEST(WsSessionReview, AStopWhileAMessageIsHeldEndsWithThePeersCloseNotAnAbort) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  size_t used = 0;
  std::string in = text("held");
  ASSERT_EQ(ghttp_ws_session_feed(r.ws, r.now, U(in), in.size(), &used), GHTTP_OK);
  ghttp_ws_session_shutdown(r.ws, r.now, r.now + 60000, 0);
  r.Flush();
  r.reading = true;
  r.Feed(close_frame(1001));
  r.At(r.now + 6000);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_DONE);
  std::vector<Delivery> d = r.Joined();
  ASSERT_EQ(d.size(), 1u);
  EXPECT_TRUE(d[0].clean);
}

// ---- Text offered again is checked again -------------------------------------------

TEST(WsSessionReview, TheRemainderOfATextMessageIsCheckedWhateverWasOfferedBefore) {
  Rig r;
  r.write_out = false;
  r.config.output_max_bytes = 4096;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string big(200000, 'a');
  size_t accepted = 0;
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 0, U(big), big.size(), 1, &accepted), GHTTP_OK);
  ASSERT_LT(accepted, big.size());
  r.Flush();
  // The same length again, with a byte in it that is not UTF-8: nothing of it is queued.
  std::string rest(big.size() - accepted, 'b');
  rest[rest.size() / 2] = static_cast<char>(0xff);
  size_t before = ghttp_ws_session_output_size(r.ws);
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 0, U(rest), rest.size(), 1, &accepted), GHTTP_ERR_INVALID)
      << "[check: reoffer-validated]";
  EXPECT_EQ(ghttp_ws_session_output_size(r.ws), before);
}

// ---- Limits that make a part and a bound --------------------------------------------

TEST(WsSessionReview, APartIsNeverLargerThanTheFrameItIsCutFromWhateverTheChunkSays) {
  Rig r;
  r.config.limits.max_frame_payload = 100;
  r.config.limits.max_message_bytes = 1000;
  r.config.part_bytes = 65536;  // the default, above the frame cap
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string m(300, 'a');
  r.Feed(frame(2, m.substr(0, 100), false) + frame(0, m.substr(100, 100), false) + frame(0, m.substr(200), true));
  size_t total = 0;
  for (const Delivery & d : r.got) {
    EXPECT_LE(d.data.size(), 100u) << "[check: chunk-lowered-to-frame]";
    total += d.data.size();
  }
  EXPECT_EQ(total, 300u);
}

TEST(WsSessionReview, AnOutputBoundThatTheMarginWouldWrapIsRefusedAtCreation) {
  Rig r;
  r.config.output_max_bytes = SIZE_MAX - 100;
  EXPECT_EQ(r.Make(), GHTTP_ERR_INVALID) << "[check: output-wrap-create]";
}

// ---- After the peer's Close ---------------------------------------------------------

TEST(WsSessionReview, OctetsAfterThePeersCloseAreNotReadAndNotAnError) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string in = close_frame(1000) + text("after");
  size_t used = 0;
  ASSERT_EQ(ghttp_ws_session_feed(r.ws, r.now, U(in), in.size(), &used), GHTTP_OK);
  EXPECT_EQ(used, close_frame(1000).size());
  r.reading = true;
  r.Settle();
  size_t more = 0;
  ASSERT_EQ(ghttp_ws_session_feed(r.ws, r.now, U(in) + used, in.size() - used, &more), GHTTP_OK);
  EXPECT_EQ(more, 0u);
  EXPECT_EQ(ghttp_ws_session_wants_read(r.ws), 0) << "[check: after-close-unread]";
  // RFC 6455 section 5.5.1: after a Close "a peer discards any further data
  // received". The WebSocket ended cleanly, with the one Close.
  std::vector<Delivery> d = r.Joined();
  ASSERT_EQ(d.size(), 1u);
  EXPECT_TRUE(d[0].clean);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_DONE);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
