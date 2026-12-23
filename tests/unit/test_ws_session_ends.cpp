/**
 * @file
 *
 * What a WebSocket session tells its owner (src/http/ws_session.c): each report, once
 * and before the phase changes; the code of its end; the room to send; and the hold of a
 * message whose reader has not returned.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../counting_allocator.h"
#include "../ws_session_rig.h"

using namespace wssession;

namespace {

const uint8_t * U(const std::string & s) { return reinterpret_cast<const uint8_t *>(s.data()); }

using Reports = std::vector<std::pair<GHTTP_WsSessionReport, int>>;

Reports One(GHTTP_WsSessionReport what, int detail = 0) { return {{what, detail}}; }

GHTTP_Result Send(Rig & r, const std::string & s) {
  size_t accepted = 0;
  return ghttp_ws_session_send(r.ws, r.now, 1, U(s), s.size(), 1, &accepted);
}

}  // namespace

// ---- The reports ---------------------------------------------------------------

TEST(WsSessionReports, APingThatWasDueAndASilentPeerAreToldApart) {
  Rig r;
  r.config.ping_ms = 1000;
  r.config.idle_ms = 1500;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.At(r.now + 1000);
  EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_PING)) << "[check: report-ping]";
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_OPEN);
  r.At(r.now + 500);
  ASSERT_EQ(r.reports.size(), 2u) << "[check: report-idle]";
  EXPECT_EQ(r.reports[1].first, GHTTP_WS_REPORT_IDLE);
}

TEST(WsSessionReports, APeerThatDoesNotAnswerTheClose) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  ASSERT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, nullptr, 0), GHTTP_OK);
  r.Settle();
  r.At(r.now + 5000);
  EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_NO_CLOSE)) << "[check: report-no-close]";
}

TEST(WsSessionReports, AFrameThatTakesTooLong) {
  Rig r;
  r.config.frame_pace.min_bytes_per_second = 0;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(text("hello").substr(0, 4));
  r.At(r.now + 30000);
  EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_SLOW_FRAME)) << "[check: report-slow-frame]";
}

TEST(WsSessionReports, OutputThePeerDoesNotTake) {
  Rig r;
  r.config.owns_transport = 1;
  r.config.write_pace.min_bytes_per_second = 0;
  r.config.ping_ms = 0;
  r.config.idle_ms = 0;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  ASSERT_EQ(Send(r, "x"), GHTTP_OK);
  r.At(r.now + 30000);
  EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_SLOW_WRITE)) << "[check: report-slow-write]";
}

TEST(WsSessionReports, AStopThatRanOutGivesBackTheReasonOfTheDeadlineThatHeld) {
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  const uint64_t t = r.now;
  ghttp_ws_session_shutdown(r.ws, t, t + 2000, 7);
  ghttp_ws_session_shutdown(r.ws, t, t + 3000, 8);  // later, so it changes nothing
  r.Settle();
  r.At(t + 2000);
  EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_STOPPED, 7)) << "[check: report-stopped]";
}

TEST(WsSessionReports, WhatThePeerDidWrongIsToldByItsKind) {
  {
    Rig r;
    r.config.limits.max_message_bytes = 10;
    ASSERT_EQ(r.Make(), GHTTP_OK);
    r.Feed(binary("12345678901"));
    EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_TOO_BIG, GHTTP_WS_SIZE_MESSAGE))
        << "[check: report-too-big]";
  }
  {
    Rig r;
    r.config.limits.max_frame_payload = 10;
    ASSERT_EQ(r.Make(), GHTTP_OK);
    r.Feed(binary("12345678901"));
    EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_TOO_BIG, GHTTP_WS_SIZE_FRAME))
        << "[check: report-frame-too-big]";
  }
  {
    Rig r;
    r.config.limits.max_fragments = 1;
    ASSERT_EQ(r.Make(), GHTTP_OK);
    r.Feed(frame(GHTTP_WS_OP_BINARY, "1", false) + frame(GHTTP_WS_OP_CONTINUATION, "2"));
    EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_TOO_BIG, GHTTP_WS_SIZE_FRAGMENTS))
        << "[check: report-fragments]";
  }
  {
    Rig r;
    r.config.limits.max_control_per_interval = 2;
    ASSERT_EQ(r.Make(), GHTTP_OK);
    r.Feed(ping() + ping() + ping());
    EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_TOO_MANY)) << "[check: report-too-many]";
  }
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(frame(3, "x"));
  EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_PROTOCOL)) << "[check: report-protocol]";
}

TEST(WsSessionReports, ATransportThatEndedWithNoCloseIsToldAndOneThatEndedAfterItIsNot) {
  {
    Rig r;
    ASSERT_EQ(r.Make(), GHTTP_OK);
    ghttp_ws_session_input_ended(r.ws, r.now);
    EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_PEER_ENDED)) << "[check: report-input-ended]";
  }
  {
    Rig r;
    ASSERT_EQ(r.Make(), GHTTP_OK);
    ghttp_ws_session_peer_half_closed(r.ws, r.now);
    EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_PEER_ENDED)) << "[check: report-half-closed]";
  }
  Rig r;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(close_frame(1000));
  ghttp_ws_session_input_ended(r.ws, r.now);
  EXPECT_TRUE(r.reports.empty());
}

TEST(WsSessionReports, MemoryThatRanOutIsToldAsThat) {
  {
    Rig r;
    ASSERT_EQ(r.Make(), GHTTP_OK);
    ghttp_ws_session_out_of_memory(r.ws, r.now);
    EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_OUT_OF_MEMORY)) << "[check: report-carrier-memory]";
  }
  counting_allocator::Counting alloc;
  Rig r;
  r.allocator = &alloc.allocator;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  alloc.fail_at = static_cast<long>(alloc.allocations.load());
  alloc.sticky = true;
  r.Feed(binary(std::string(100000, 'm')));
  EXPECT_EQ(r.reports, One(GHTTP_WS_REPORT_OUT_OF_MEMORY)) << "[check: report-codec-memory]";
}

TEST(WsSessionReports, TheReportComesBeforeThePhaseChanges) {
  struct Seen {
    GHTTP_WsSession * ws = nullptr;
    GHTTP_WsSessionPhase phase = GHTTP_WS_SESSION_DONE;
  } seen;
  GHTTP_WsSessionConfig config = default_config();
  config.report = [](void * ctx, GHTTP_WsSessionReport, int) {
    Seen * s = static_cast<Seen *>(ctx);
    s->phase = ghttp_ws_session_phase(s->ws);
  };
  config.report_ctx = &seen;
  ASSERT_EQ(ghttp_ws_session_create(&config, 0, &seen.ws), GHTTP_OK);
  ghttp_ws_session_input_ended(seen.ws, 1);
  EXPECT_EQ(seen.phase, GHTTP_WS_SESSION_OPEN);
  ghttp_ws_session_destroy(seen.ws);
}

// ---- Its end -------------------------------------------------------------------

TEST(WsSessionEnds, TheFirstThingThatEndedItIsItsCode) {
  Rig r;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_session_end_code(r.ws), 1006) << "nothing has";
  EXPECT_EQ(ghttp_ws_session_ended(r.ws), 0);
  r.Feed(close_frame(3001));
  ghttp_ws_session_abort(r.ws, r.now);
  EXPECT_EQ(ghttp_ws_session_end_code(r.ws), 3001) << "[check: end-code-first]";
  EXPECT_EQ(ghttp_ws_session_ended(r.ws), 1);
}

TEST(WsSessionEnds, ACloseWhoseAnswerNeverLeftIsNotClean) {
  Rig r;
  r.write_out = false;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(close_frame(1000));
  ghttp_ws_session_abort(r.ws, r.now);
  ASSERT_TRUE(r.TakeOne());
  EXPECT_EQ(r.got[0].code, 1000);
  EXPECT_FALSE(r.got[0].clean) << "[check: session-unsent-answer]";
}

TEST(WsSessionEnds, NoClockRunsWhenNoneIsAskedFor) {
  Rig r;
  r.config.ping_ms = 0;
  r.config.idle_ms = 0;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_session_next_deadline(r.ws), GHTTP_NO_DEADLINE) << "[check: zero-clock]";
  r.Feed(text("a"));
  EXPECT_EQ(ghttp_ws_session_next_deadline(r.ws), GHTTP_NO_DEADLINE);
  r.At(r.now + (UINT64_C(1) << 40));
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_OPEN);
  EXPECT_TRUE(r.out.empty());
}

TEST(WsSessionEnds, SettingsThatCannotWorkAreRefused) {
  const auto refused = [](auto change) {
    Rig r;
    r.config.owns_transport = 1;
    change(r.config);
    return r.Make() == GHTTP_ERR_INVALID && r.ws == nullptr;
  };
  EXPECT_FALSE(refused([](GHTTP_WsSessionConfig &) {}));
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.close_ms = 0; })) << "[check: config-close]";
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.frame_pace.stall_ms = 0; }));
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.write_pace.window_ms = 0; }));
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.output_max_bytes = 0; }));
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.limits.max_message_bytes = 0; }));
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.limits.max_frame_payload = 0; }));
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.limits.max_fragments = 0; }));
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.limits.max_control_per_interval = 0; }));
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.limits.interval_ms = 0; }));
  EXPECT_TRUE(refused([](GHTTP_WsSessionConfig & c) { c.role = static_cast<GHTTP_WsRole>(9); }));
  EXPECT_FALSE(refused([](GHTTP_WsSessionConfig & c) {
    c.owns_transport = 0;
    c.write_pace.window_ms = 0;  // read by nobody
  }));
}

// ---- Room, and a reader that has not returned -------------------------------------

TEST(WsSessionEnds, ThereIsRoomUntilTheOutputBoundIsReached) {
  Rig r;
  r.config.output_max_bytes = 100;
  r.write_out = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_session_room(r.ws), 1);
  ASSERT_EQ(Send(r, std::string(200, 'x')), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_session_room(r.ws), 0) << "[check: room-bound]";
  r.Flush();
  EXPECT_EQ(ghttp_ws_session_room(r.ws), 1);
}

TEST(WsSessionHold, NothingIsDecodedWhileTheReaderIsAway) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(text("a"));
  ASSERT_TRUE(r.TakeOne());
  ghttp_ws_session_hold(r.ws);
  EXPECT_EQ(ghttp_ws_session_wants_read(r.ws), 0) << "[check: hold-reads-on]";
  EXPECT_EQ(ghttp_ws_session_waiting(r.ws), 1);
  const std::string bad = frame(3, "x");
  size_t used = 9;
  ASSERT_EQ(ghttp_ws_session_feed(r.ws, r.now, U(bad), bad.size(), &used), GHTTP_OK);
  EXPECT_EQ(used, 0u);
  EXPECT_EQ(Send(r, "answer"), GHTTP_OK) << "the bad frame has ended nothing yet";
  ghttp_ws_session_release(r.ws, r.now);
  EXPECT_EQ(ghttp_ws_session_wants_read(r.ws), 1);
}

TEST(WsSessionHold, ThePeersClocksWaitForTheReader) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(text("a"));
  ASSERT_TRUE(r.TakeOne());
  ghttp_ws_session_hold(r.ws);
  r.At(r.now + 500000);
  EXPECT_EQ(ghttp_ws_session_phase(r.ws), GHTTP_WS_SESSION_OPEN) << "[check: hold-stops-clocks]";
  EXPECT_TRUE(r.reports.empty());
  ghttp_ws_session_release(r.ws, r.now);
  EXPECT_EQ(ghttp_ws_session_next_deadline(r.ws), r.now + 30000);
}

TEST(WsSessionHold, ACloseSentMeanwhileLetsThePeersAnswerIn) {
  Rig r;
  r.reading = false;
  ASSERT_EQ(r.Make(), GHTTP_OK);
  r.Feed(text("a"));
  ASSERT_TRUE(r.TakeOne());
  ghttp_ws_session_hold(r.ws);
  ASSERT_EQ(ghttp_ws_session_close(r.ws, r.now, 1000, nullptr, 0), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_session_wants_read(r.ws), 1) << "[check: hold-keeps-close-out]";
  r.Feed(text("dropped") + close_frame(1000));
  ASSERT_TRUE(r.TakeOne());
  EXPECT_EQ(r.got.back().type, GHTTP_WS_DELIVERY_CLOSE);
  EXPECT_TRUE(r.got.back().clean);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
