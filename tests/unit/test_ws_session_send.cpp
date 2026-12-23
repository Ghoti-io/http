/**
 * @file
 *
 * The WebSocket session's send side (src/http/ws_session.c; RFC 6455 sections 5.4,
 * 5.5 and 7): framing, the bound on the queue, what is refused and what is
 * queued first, and Ping.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../ws_session_rig.h"

using namespace wssession;

namespace {

const uint8_t * U(const std::string & s) {
  return reinterpret_cast<const uint8_t *>(s.data());
}

/** Send all of @p data, offering the rest again as the output is consumed; the frames come out as they would. */
GHTTP_Result SendAll(Rig & r, bool binary, const std::string & data, bool end = true,
    size_t * calls = nullptr) {
  size_t off = 0;
  for (int guard = 0; guard < 100000; guard++) {
    size_t accepted = 0;
    GHTTP_Result res = ghttp_ws_session_send(r.ws, r.now, binary, U(data) + off, data.size() - off, end, &accepted);
    if (calls) {
      (*calls)++;
    }
    if (res != GHTTP_OK) {
      return res;
    }
    off += accepted;
    if (off == data.size()) {
      return GHTTP_OK;
    }
    r.Flush();
  }
  return GHTTP_ERR_INTERNAL;
}

}  // namespace

TEST(WsSessionSend, AMessageThatFitsIsOneFrame) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  size_t accepted = 99;
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U("hello"), 5, 1, &accepted), GHTTP_OK);
  EXPECT_EQ(accepted, 5u);
  r.Flush();
  std::vector<Frame> f = r.Frames();
  ASSERT_EQ(f.size(), 1u);
  EXPECT_EQ(f[0].opcode, 2);
  EXPECT_TRUE(f[0].fin);
  EXPECT_EQ(f[0].payload, "hello");
}

TEST(WsSessionSend, ALargeMessageIsFramedInTheQuantumAndOnlyTheLastFrameEndsIt) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string data(200000, 'x');
  ASSERT_EQ(SendAll(r, true, data), GHTTP_OK);
  r.Flush();
  std::vector<Frame> f = r.Frames();
  ASSERT_GE(f.size(), 4u);
  size_t total = 0;
  for (size_t i = 0; i < f.size(); i++) {
    EXPECT_LE(f[i].payload.size(), GHTTP_WS_SESSION_QUANTUM_MAX);
    EXPECT_EQ(f[i].opcode, i == 0 ? 2 : 0);
    EXPECT_EQ(f[i].fin, i + 1 == f.size());
    total += f[i].payload.size();
  }
  EXPECT_EQ(total, data.size());
}

TEST(WsSessionSend, TheQueueIsBoundedAndASendTakesWhatFitsAndSucceeds) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string data(100000, 'x');
  size_t accepted = 0;
  GHTTP_Result res = ghttp_ws_session_send(r.ws, r.now, 1, U(data), data.size(), 1, &accepted);
  EXPECT_EQ(res, GHTTP_OK) << "[check: send-backpressure]";
  EXPECT_LT(accepted, data.size()) << "[check: send-unbounded]";
  EXPECT_EQ(accepted, 65536u) << "one frame fills the queue to its bound";
  EXPECT_LE(ghttp_ws_session_output_size(r.ws), r.config.output_max_bytes + GHTTP_WS_SESSION_QUANTUM_MAX + 16);
  EXPECT_FALSE(ghttp_ws_session_room(r.ws));
  // Once consumed, there is room, and the rest goes.
  r.Flush();
  EXPECT_TRUE(ghttp_ws_session_room(r.ws));
}

TEST(WsSessionSend, TheBytesSentAreTheBytesGivenWhateverTheOutputPace) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string data;
  for (int i = 0; i < 300000; i++) {
    data.push_back(static_cast<char>('a' + (i * 7) % 26));
  }
  ASSERT_EQ(SendAll(r, true, data), GHTTP_OK);
  r.Flush();
  std::string joined;
  for (const Frame & f : r.Frames()) {
    joined += f.payload;
  }
  EXPECT_EQ(joined, data);
}

TEST(WsSessionSend, ACallOverTheMessageCapQueuesNothing) {
  Rig r;
  r.config.limits.max_message_bytes = 100000;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  size_t accepted = 0;
  std::string over(150000, 'a');
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U(over), over.size(), 1, &accepted), GHTTP_ERR_LIMIT);
  EXPECT_EQ(ghttp_ws_session_output_size(r.ws), 0u) << "[check: send-call-cap]";
  // Over several calls the total is the message, and the call that passes it
  // is refused before any of its frames is queued.
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U("0123456789"), 10, 0, &accepted), GHTTP_OK);
  size_t queued = ghttp_ws_session_output_size(r.ws);
  std::string most(100000, 'b');
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U(most), most.size(), 1, &accepted), GHTTP_ERR_LIMIT);
  EXPECT_EQ(ghttp_ws_session_output_size(r.ws), queued) << "[check: send-total-cap]";
}

TEST(WsSessionSend, TextThatIsNotUtf8IsRefusedBeforeAnyOfItIsQueued) {
  Rig r;
  r.config.output_max_bytes = 1u << 20;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string bad(150000, 'a');
  bad.push_back('\xff');  // the second frame has the defect
  size_t accepted = 0;
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 0, U(bad), bad.size(), 1, &accepted), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_output_size(r.ws), 0u) << "[check: send-utf8-unchecked]";
  EXPECT_EQ(accepted, 0u);
}

TEST(WsSessionSend, ACharacterMayBeSplitAcrossCallsButNotLeftOpenAtTheEnd) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  size_t accepted = 0;
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 0, U("a\xc3"), 2, 0, &accepted), GHTTP_OK);
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 0, U("\xa9z"), 2, 1, &accepted), GHTTP_OK);
  r.Flush();
  std::string joined;
  for (const Frame & f : r.Frames()) {
    joined += f.payload;
  }
  EXPECT_EQ(joined, "a\xc3\xa9z");
  Rig q;
  ASSERT_EQ(q.Make(), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_session_send(q.ws, q.now, 0, U("a\xc3"), 2, 1, &accepted), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_output_size(q.ws), 0u);
}

TEST(WsSessionSend, TheKindIsTheSameForEveryCallOfAMessage) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  size_t accepted = 0;
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U("ab"), 2, 0, &accepted), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 0, U("cd"), 2, 1, &accepted), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U("cd"), 2, 1, &accepted), GHTTP_OK);
  // And the next message may be of the other kind.
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 0, U("ef"), 2, 1, &accepted), GHTTP_OK);
}

TEST(WsSessionSend, AnEmptyMessageIsAnEmptyFrame) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  size_t accepted = 0;
  ASSERT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, nullptr, 0, 1, &accepted), GHTTP_OK);
  r.Flush();
  ASSERT_EQ(r.Frames().size(), 1u);
  EXPECT_TRUE(r.Frames()[0].payload.empty());
  EXPECT_TRUE(r.Frames()[0].fin);
}

TEST(WsSessionSend, AfterOurCloseAndAfterTheEndASendIsInvalid) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  ASSERT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, nullptr, 0), GHTTP_OK);
  r.Settle();
  size_t accepted = 0;
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U("x"), 1, 1, &accepted), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_ping(r.ws, r.now, U("p"), 1), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, nullptr, 0), GHTTP_ERR_INVALID);
  r.Feed(close_frame(1000));
  // The peer's Close was answered and delivered: the end.
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U("x"), 1, 1, &accepted), GHTTP_ERR_INVALID) << "[check: send-after-end]";
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, nullptr, 0), GHTTP_ERR_INVALID);
}

TEST(WsSessionSend, AfterThePeersCloseIsAnsweredASendIsInvalid) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  size_t used = 0;
  std::string in = close_frame(1000);
  ghttp_ws_session_feed(r.ws, r.now, U(in), in.size(), &used);
  size_t accepted = 0;
  EXPECT_EQ(ghttp_ws_session_send(r.ws, r.now, 1, U("x"), 1, 1, &accepted), GHTTP_ERR_INVALID);
}

TEST(WsSessionSend, AnApplicationPingIsAFrameAndItsPongIsNotDelivered) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  ASSERT_EQ(ghttp_ws_session_ping(r.ws, r.now, U("are you there"), 13), GHTTP_OK);
  r.Settle();
  ASSERT_EQ(r.Frames().size(), 1u);
  EXPECT_EQ(r.Frames()[0].opcode, 9);
  EXPECT_EQ(r.Frames()[0].payload, "are you there");
  r.Feed(pong("are you there"));
  EXPECT_TRUE(r.got.empty());
  EXPECT_EQ(ghttp_ws_session_ping(r.ws, r.now, U(std::string(126, 'p')), 126), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_ping(r.ws, r.now, U(std::string(125, 'p')), 125), GHTTP_OK);
}

TEST(WsSessionSend, TheClosingCodeAndReasonAreValidatedBeforeAnythingIsQueued) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 1005, nullptr, 0), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 999, nullptr, 0), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, U(std::string(124, 'r')), 124), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, U("\xff"), 1), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_session_output_size(r.ws), 0u);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_OPEN);
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 4000, U(std::string(123, 'r')), 123), GHTTP_OK);
}

TEST(WsSessionSend, APeerThatPingsAndNeverReadsHoldsOnePong) {
  Rig r;
  r.write_out = false;
  r.config.limits.max_control_per_interval = 1000000;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  std::string in;
  for (int i = 0; i < 100000; i++) {
    in += ping("flood");
  }
  r.Feed(in);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_OPEN);
  EXPECT_LE(ghttp_ws_session_output_size(r.ws), 2u + 5u) << "one Pong, whatever the number of Pings";
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
