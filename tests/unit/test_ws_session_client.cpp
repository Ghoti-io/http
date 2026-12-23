/**
 * @file
 *
 * A WebSocket session in the client's role (src/http/ws_session.c; RFC 6455 sections 5.1,
 * 5.5.1 and 7.1.1): it masks what it writes and takes nothing masked, keeps room for
 * control frames that are longer by the key, and leaves it to the server to close a
 * transport of its own.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../ws_session_rig.h"

using namespace wssession;

namespace {

const uint8_t * U(const std::string & s) { return reinterpret_cast<const uint8_t *>(s.data()); }

/** A frame as a server sends it. */
std::string FromServer(int opcode, const std::string & payload, bool fin = true) {
  return frame(opcode, payload, fin, false);
}

std::string ServerClose(uint16_t code) {
  std::string body;
  body.push_back(static_cast<char>(code >> 8));
  body.push_back(static_cast<char>(code));
  return FromServer(8, body);
}

struct ClientRig : Rig {
  ClientRig() {
    config.role = GHTTP_WS_CLIENT;
    config.owns_transport = 1;
  }
};

/** Carry what one end wrote to the other, both ways, until nothing moves. */
void Exchange(Rig & a, Rig & b) {
  for (int guard = 0; guard < 1000; guard++) {
    a.Settle();
    b.Settle();
    std::string to_b;
    std::string to_a;
    to_b.swap(a.out);
    to_a.swap(b.out);
    if (to_a.empty() && to_b.empty()) {
      return;
    }
    EXPECT_EQ(b.Feed(to_b), to_b.size());
    EXPECT_EQ(a.Feed(to_a), to_a.size());
  }
  FAIL() << "the two ends never settled";
}

GHTTP_Result Send(Rig & r, const std::string & s, int is_binary = 1) {
  size_t accepted = 0;
  GHTTP_Result res = ghttp_ws_session_send(r.ws, r.now, is_binary, U(s), s.size(), 1, &accepted);
  EXPECT_EQ(accepted, res == GHTTP_OK ? s.size() : 0u);
  return res;
}

}  // namespace

TEST(WsSessionClient, ItMasksWhatItWritesAndTakesNothingMasked) {
  ClientRig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  ASSERT_EQ(Send(r, "hello", 0), GHTTP_OK);
  r.Feed(FromServer(1, "world") + FromServer(9, "p"));
  EXPECT_TRUE(r.reports.empty()) << "[check: client-role]";
  std::vector<Frame> f = r.Frames();
  ASSERT_EQ(f.size(), 2u);
  EXPECT_EQ(f[0].payload, "hello");
  EXPECT_EQ(f[1].opcode, 10);
  EXPECT_EQ(f[1].payload, "p");
  ASSERT_EQ(r.got.size(), 1u);
  EXPECT_EQ(r.got[0].data, "world");
  r.Feed(text("masked"));
  EXPECT_EQ(r.got.back().code, 1002);
  EXPECT_EQ(r.Frames().back().code(), 1002);
}

TEST(WsSessionClient, AfterTheHandshakeItWaitsForTheServerToClose) {
  ClientRig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  ASSERT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, nullptr, 0), GHTTP_OK);
  r.Feed(ServerClose(1000));
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_LINGERING) << "[check: client-lingers]";
  ASSERT_EQ(r.got.size(), 1u) << "the end is told at once";
  EXPECT_TRUE(r.got[0].clean);
  EXPECT_EQ(ghttp_ws_session_ended(r.ws), 1);
  EXPECT_EQ(ghttp_ws_session_wants_read(r.ws), 0);
  EXPECT_EQ(Send(r, "late"), GHTTP_ERR_INVALID);
  ghttp_ws_session_input_ended(r.ws, r.now + 10);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_DONE) << "[check: client-peer-closed]";
  EXPECT_EQ(ghttp_ws_session_next_deadline(r.ws), GHTTP_NO_DEADLINE);
  EXPECT_TRUE(r.reports.empty());
}

TEST(WsSessionClient, TheAnswerToTheServersCloseIsWrittenWhileItWaits) {
  ClientRig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(ServerClose(1001));
  ASSERT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_LINGERING);
  r.Flush();
  ASSERT_EQ(r.Frames().size(), 1u);
  EXPECT_EQ(r.Frames()[0].code(), 1001);
}

TEST(WsSessionClient, AServerThatDoesNotCloseIsWaitedForNoLongerThanTheCloseTime) {
  ClientRig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(ServerClose(1000));
  const uint64_t t = r.now;
  EXPECT_EQ(ghttp_ws_session_next_deadline(r.ws), t + 5000);
  r.At(t + 4999);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_LINGERING);
  r.At(t + 5000);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_DONE) << "[check: client-linger-time]";
  EXPECT_TRUE(r.reports.empty()) << "nothing went wrong";
  EXPECT_EQ(r.got.size(), 1u);
}

TEST(WsSessionClient, AStopEndsTheWait) {
  ClientRig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(ServerClose(1000));
  ghttp_ws_session_shutdown(r.ws, r.now, r.now + 60000, 0);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_DONE) << "[check: client-stop-lingering]";
}

TEST(WsSessionClient, OnAStreamOfASharedTransportThereIsNothingToWaitFor) {
  ClientRig r;
  r.config.owns_transport = 0;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(ServerClose(1000));
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_DONE) << "[check: client-h2-lingers]";
}

// How much waits when no Ping fits any more, the last octets having gone to empty ones.
template <typename Of> size_t FullOfPings(Of & r) {
  const std::string full(125, 'p');
  for (int i = 0; i < 1000 &&
       ghttp_ws_session_ping(r.ws, r.now, U(full), full.size()) == GHTTP_OK; i++) {
  }
  for (int i = 0; i < 1000 && ghttp_ws_session_ping(r.ws, r.now, nullptr, 0) == GHTTP_OK; i++) {
  }
  EXPECT_EQ(ghttp_ws_session_ping(r.ws, r.now, nullptr, 0), GHTTP_ERR_LIMIT);
  return ghttp_ws_session_output_size(r.ws);
}

TEST(WsSessionClient, PingsInALoopLeaveRoomForAMaskedPongAndClose) {
  ClientRig r;
  r.config.output_max_bytes = 1024;
  r.config.limits.max_frame_payload = 1024;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  Rig s;
  s.config.output_max_bytes = 1024;
  s.config.limits.max_frame_payload = 1024;
  s.write_out = false;
  ASSERT_EQ(s.Make(), GHTTP_OK);
  // It keeps the 8 octets of two masking keys more than a server does, which stops within
  // an octet of its own bound.
  EXPECT_LE(FullOfPings(r) + 7, FullOfPings(s)) << "[check: client-control-room]";
  r.Feed(FromServer(9, std::string(125, 'p')));
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_OPEN);
  const std::string why(123, 'w');
  EXPECT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, U(why), why.size()), GHTTP_OK);
}

TEST(WsSessionClient, TheTwoEndsTalkAndCloseInOrder) {
  for (int deflate = 0; deflate < 2; deflate++) {
    ClientRig c;
    Rig s;
    s.config.owns_transport = 1;
    if (deflate) {
      c.neg = s.neg = deflate_negotiated(false, false);
    }
    ASSERT_EQ(c.Make(), GHTTP_OK);
    ASSERT_EQ(s.Make(), GHTTP_OK);
    const std::string big(300000, 'b');
    ASSERT_EQ(Send(c, "to the server", 0), GHTTP_OK);
    size_t off = 0;
    while (off < big.size()) {
      size_t accepted = 0;
      ASSERT_EQ(ghttp_ws_session_send(s.ws, s.now, 1, U(big) + off, big.size() - off, 1, &accepted), GHTTP_OK);
      ASSERT_GT(accepted, 0u);
      off += accepted;
      Exchange(c, s);
    }
    Exchange(c, s);
    ASSERT_EQ(s.got.size(), 1u);
    EXPECT_EQ(s.got[0].data, "to the server");
    EXPECT_EQ(s.got[0].compressed, deflate != 0);
    ASSERT_EQ(c.got.size(), 1u);
    EXPECT_EQ(c.got[0].data, big);
    ASSERT_EQ(ghttp_ws_session_close(s.ws, s.now, 1000, nullptr, 0), GHTTP_OK);
    Exchange(c, s);
    EXPECT_EQ(ghttp_ws_session_phase(s.ws), GHTTP_WS_SESSION_DONE) << "the server closes";
    EXPECT_EQ(ghttp_ws_session_phase(c.ws), GHTTP_WS_SESSION_LINGERING) << "and the client waits";
    EXPECT_TRUE(s.got.back().clean);
    EXPECT_TRUE(c.got.back().clean);
    EXPECT_TRUE(c.reports.empty());
    EXPECT_TRUE(s.reports.empty());
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
