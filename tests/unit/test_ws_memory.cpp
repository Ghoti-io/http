/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP.
 *
 * Ghoti.io HTTP is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
/**
 * @file
 *
 * What a WebSocket connection allocates, and when: memory follows the octets
 * that have arrived and never the size a frame header declares, a delivered
 * message's storage is given back, and a direction of compression that agreed
 * no context takeover holds nothing between messages.
 */

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <ghoti.io/http/http.h>

#include "tracking_allocator.h"
#include "ws_helpers.h"

using namespace ghttptest;

namespace {

GHTTP_WsLimits big_limits() {
  GHTTP_WsLimits l;
  ghttp_ws_limits_default(&l);
  l.max_message_bytes = UINT64_C(1) << 26;
  l.max_frame_payload = UINT64_C(1) << 26;
  return l;
}

/** A frame header that declares @p claimed octets, with the masking key and @p have of its payload. */
std::string declare(int opcode, uint64_t claimed, size_t have, bool fin = true, int rsv = 0) {
  std::string s = wsf_header_only(opcode, claimed, fin, true, rsv);
  s.append(have, 'a');
  return s;
}

} // namespace

// ---- Allocation follows arrival -----------------------------------------------------------------------

TEST(WsMemory, AHeaderThatDeclaresALotHoldsNothingNearIt) {
  GHTTP_WsLimits lim = big_limits();
  const uint64_t declared[] = {1000, 65535, 65536, 1u << 20, 1u << 24, UINT64_C(1) << 26};
  for (uint64_t d : declared) {
    TrackingAllocator a;
    WsSide s(GHTTP_WS_SERVER, &lim, nullptr, a.get());
    ASSERT_EQ(s.created(), GHTTP_OK);
    a.reset_peak();
    size_t before = a.live_bytes();
    WsRun r = s.feed(declare(1, d, 10));
    EXPECT_EQ(r.result, GHTTP_OK) << d;
    // Ten octets arrived: what is held is a few kibibytes whatever was declared.
    EXPECT_LT(a.peak_bytes() - before, 4096u) << "declared " << d << "[check: ws-alloc-by-header]";
  }
}

TEST(WsMemory, ADeclaredSizeBeyondTheLimitIsRefusedAtTheHeaderAndHoldsNothing) {
  GHTTP_WsLimits lim = big_limits();
  const uint64_t declared[] = {(UINT64_C(1) << 26) + 1, UINT64_C(1) << 32, UINT64_C(1) << 40,
      UINT64_C(1) << 60, (UINT64_C(1) << 63) - 1};
  for (uint64_t d : declared) {
    TrackingAllocator a;
    WsSide s(GHTTP_WS_SERVER, &lim, nullptr, a.get());
    a.reset_peak();
    size_t before = a.live_bytes();
    WsRun r = s.feed(declare(2, d, 0));
    EXPECT_EQ(r.result, GHTTP_ERR_LIMIT) << d;
    EXPECT_EQ(r.code, 1009) << d;
    EXPECT_LT(a.peak_bytes() - before, 4096u) << d;
  }
}

TEST(WsMemory, ACompressedFrameThatDeclaresALotHoldsNothingNearItEither) {
  GHTTP_WsLimits lim = big_limits();
  GHTTP_WsNegotiated neg = ws_deflate_negotiated(true, true);
  const uint64_t declared[] = {1000, 1u << 20, 1u << 24};
  for (uint64_t d : declared) {
    TrackingAllocator a;
    WsSide s(GHTTP_WS_SERVER, &lim, &neg, a.get());
    a.reset_peak();
    size_t before = a.live_bytes();
    // Ten octets of what may be deflate: the decompressor may refuse them, and
    // either way nothing is sized from the header.
    WsRun r = s.feed(declare(2, d, 10, true, 4));
    (void)r;
    // The decompressor's own state is the one allocation a compressed message
    // is owed; it is not a function of the declared size.
    EXPECT_LT(a.peak_bytes() - before, 2u << 20) << "declared " << d;
  }
}

TEST(WsMemory, WhatIsHeldGrowsWithTheOctetsThatArrivedAndNoFaster) {
  GHTTP_WsLimits lim = big_limits();
  TrackingAllocator a;
  WsSide s(GHTTP_WS_SERVER, &lim, nullptr, a.get());
  size_t before = a.live_bytes();
  std::string head = wsf_header_only(2, 1u << 24, true, true);
  ASSERT_EQ(s.feed(head).result, GHTTP_OK);
  size_t arrived = 0;
  for (size_t step : {1000u, 10000u, 100000u, 1000000u}) {
    ASSERT_EQ(s.feed(std::string(step, 'z')).result, GHTTP_OK);
    arrived += step;
    EXPECT_LE(a.live_bytes() - before, 2 * arrived + 4096) << arrived;
    EXPECT_GE(a.live_bytes() - before, arrived) << arrived;
  }
}

TEST(WsMemory, ADeliveredMessagesStorageIsGivenBackWhenTheNextFeedBegins) {
  GHTTP_WsLimits lim = big_limits();
  TrackingAllocator a;
  WsSide s(GHTTP_WS_SERVER, &lim, nullptr, a.get());
  size_t before = a.live_bytes();
  std::string in = binary(std::string(1u << 20, 'x'));
  size_t used = 0;
  GHTTP_WsEvent e;
  ASSERT_EQ(ghttp_ws_conn_feed(s.get(), in.data(), in.size(), &used, &e), GHTTP_OK);
  ASSERT_EQ(e.type, GHTTP_WS_EVENT_BINARY);
  ASSERT_EQ(e.data_len, 1u << 20);
  EXPECT_GE(a.live_bytes() - before, 1u << 20);
  // The next feed, even of nothing, is where the lent message is let go.
  ASSERT_EQ(ghttp_ws_conn_feed(s.get(), nullptr, 0, &used, &e), GHTTP_OK);
  EXPECT_LT(a.live_bytes() - before, 70000u) << "[check: ws-message-storage-kept]";
}

TEST(WsMemory, ASmallMessagesStorageIsKeptForTheNext) {
  TrackingAllocator a;
  WsSide s(GHTTP_WS_SERVER, nullptr, nullptr, a.get());
  ASSERT_EQ(s.feed(binary(std::string(1000, 'x'))).events.size(), 1u);
  ASSERT_EQ(s.feed(ping("p")).result, GHTTP_OK);
  size_t held = a.live_bytes();
  for (int i = 0; i < 20; i++) {
    ASSERT_EQ(s.feed(binary(std::string(1000, 'y'))).events.size(), 1u);
    ASSERT_EQ(s.feed(ping("p")).result, GHTTP_OK);
  }
  EXPECT_EQ(a.live_bytes(), held);
}

TEST(WsMemory, TheOutputQueueGivesBackWhatALargeSendNeededOnceItIsWritten) {
  GHTTP_WsLimits lim = big_limits();
  lim.max_buffered_bytes = 4u << 20;
  TrackingAllocator a;
  WsSide s(GHTTP_WS_SERVER, &lim, nullptr, a.get());
  size_t before = a.live_bytes();
  std::string big(1u << 20, 'q');
  ASSERT_EQ(ghttp_ws_conn_send_message(s.get(), GHTTP_WS_MESSAGE_BINARY, big.data(), big.size()), GHTTP_OK);
  EXPECT_GE(a.live_bytes() - before, 1u << 20);
  (void)s.take_output();
  EXPECT_LT(a.live_bytes() - before, 70000u) << "[check: ws-output-storage-kept]";
}

TEST(WsMemory, TheCompressorsStagingStorageIsGivenBackAfterALargeSend) {
  GHTTP_WsLimits lim = big_limits();
  lim.max_buffered_bytes = 4u << 20;
  // Takeover, so the compressor itself stays: what differs between the two
  // connections is only what the large message needed to stage its output.
  GHTTP_WsNegotiated neg = ws_deflate_negotiated(false, false);
  std::string noise(1u << 20, '\0');
  uint32_t x = 99;
  for (auto & ch : noise) {
    x = x * 1664525u + 1013904223u;
    ch = static_cast<char>(x >> 24);
  }
  auto held_after = [&](const std::string & message) {
    TrackingAllocator a;
    WsSide s(GHTTP_WS_SERVER, &lim, &neg, a.get());
    EXPECT_EQ(ghttp_ws_conn_send_message(s.get(), GHTTP_WS_MESSAGE_BINARY, message.data(), message.size()), GHTTP_OK);
    (void)s.take_output();
    return a.live_bytes();
  };
  size_t small = held_after("hello");
  size_t large = held_after(noise);
  EXPECT_LT(large, small + 70000u) << "[check: ws-staging-storage-kept]";
}

// ---- Compression state is held for a message, or for the connection --------------------------------------

namespace {

/** A compressible message a client could send. */
std::string prose(size_t n) {
  std::string s;
  const char * w[] = {"the ", "quick ", "brown ", "fox ", "jumps ", "over ", "lazy ", "dogs "};
  uint32_t x = 7;
  while (s.size() < n) {
    x = x * 1664525u + 1013904223u;
    s += w[(x >> 24) & 7];
  }
  s.resize(n);
  return s;
}

/** What a client in @p neg puts on the wire for one compressed text message. */
std::string client_sends(const GHTTP_WsNegotiated & neg, const std::string & message, int times = 1) {
  WsSide client(GHTTP_WS_CLIENT, nullptr, &neg);
  std::string wire;
  for (int i = 0; i < times; i++) {
    EXPECT_EQ(ghttp_ws_conn_send_message(client.get(), GHTTP_WS_MESSAGE_TEXT, message.data(), message.size()), GHTTP_OK);
    wire += client.take_output();
  }
  return wire;
}

/** Bytes a server holds beyond an unused connection's, after sending @p times messages. */
size_t held_after_sending(const GHTTP_WsNegotiated & neg, int times) {
  TrackingAllocator a;
  WsSide s(GHTTP_WS_SERVER, nullptr, &neg, a.get());
  size_t base = a.live_bytes();
  std::string m = prose(2000);
  for (int i = 0; i < times; i++) {
    EXPECT_EQ(ghttp_ws_conn_send_message(s.get(), GHTTP_WS_MESSAGE_TEXT, m.data(), m.size()), GHTTP_OK);
    (void)s.take_output();
  }
  return a.live_bytes() - base;
}

/** Bytes a server holds beyond an unused connection's, after receiving @p times messages. */
size_t held_after_receiving(const GHTTP_WsNegotiated & neg, int times) {
  std::string wire = client_sends(neg, prose(2000), times);
  TrackingAllocator a;
  WsSide s(GHTTP_WS_SERVER, nullptr, &neg, a.get());
  size_t base = a.live_bytes();
  WsRun r = s.feed(wire);
  EXPECT_EQ(r.events.size(), static_cast<size_t>(times));
  // The delivered message is lent until the next feed.
  EXPECT_EQ(s.feed("").result, GHTTP_OK);
  return a.live_bytes() - base;
}

constexpr size_t kIdleBound = 16 * 1024;  // what an idle connection may hold: its buffers, and nothing of a compressor

}  // namespace

TEST(WsMemoryDeflate, AConnectionThatAgreedNoContextTakeoverHoldsNoCompressionStateBetweenMessages) {
  GHTTP_WsNegotiated neg = ws_deflate_negotiated(true, true);
  for (int times : {1, 2, 5}) {
    EXPECT_LT(held_after_sending(neg, times), kIdleBound) << "sent " << times << "[check: ws-deflate-kept]";
    EXPECT_LT(held_after_receiving(neg, times), kIdleBound) << "received " << times << "[check: ws-inflate-state-kept]";
  }
}

TEST(WsMemoryDeflate, AConnectionThatTakesContextOverKeepsItForTheConnectionsLife) {
  GHTTP_WsNegotiated neg = ws_deflate_negotiated(false, false);
  EXPECT_GT(held_after_sending(neg, 1), 2 * kIdleBound);
  EXPECT_GT(held_after_receiving(neg, 1), 2 * kIdleBound);
  // And what it keeps is the same after many messages as after one.
  EXPECT_LT(held_after_sending(neg, 6), held_after_sending(neg, 1) + kIdleBound);
}

TEST(WsMemoryDeflate, EachDirectionIsFreedByItsOwnAgreement) {
  // server_no_context_takeover governs what the server sends,
  // client_no_context_takeover what it receives.
  {
    GHTTP_WsNegotiated neg = ws_deflate_negotiated(true, false);
    EXPECT_LT(held_after_sending(neg, 3), kIdleBound);
    EXPECT_GT(held_after_receiving(neg, 3), 2 * kIdleBound);
  }
  {
    GHTTP_WsNegotiated neg = ws_deflate_negotiated(false, true);
    EXPECT_GT(held_after_sending(neg, 3), 2 * kIdleBound);
    EXPECT_LT(held_after_receiving(neg, 3), kIdleBound);
  }
}

TEST(WsMemoryDeflate, MessagesStillRoundTripWhenTheStateIsMadeAgainForEach) {
  GHTTP_WsNegotiated neg = ws_deflate_negotiated(true, true);
  std::string m = prose(5000);
  WsSide server(GHTTP_WS_SERVER, nullptr, &neg);
  WsRun r = server.feed(client_sends(neg, m, 4));
  ASSERT_EQ(r.events.size(), 4u);
  for (auto & e : r.events) {
    EXPECT_EQ(e.data, m);
    EXPECT_TRUE(e.compressed);
  }
}

TEST(WsMemoryDeflate, TheStateOfAMessageInProgressIsHeldUntilItsLastFrame) {
  GHTTP_WsNegotiated neg = ws_deflate_negotiated(true, true);
  TrackingAllocator a;
  WsSide s(GHTTP_WS_SERVER, nullptr, &neg, a.get());
  size_t base = a.live_bytes();
  std::string part = prose(1000);
  ASSERT_EQ(ghttp_ws_conn_send_fragment(s.get(), GHTTP_WS_MESSAGE_TEXT, part.data(), part.size(), 0), GHTTP_OK);
  (void)s.take_output();
  EXPECT_GT(a.live_bytes() - base, 2 * kIdleBound);
  ASSERT_EQ(ghttp_ws_conn_send_fragment(s.get(), GHTTP_WS_MESSAGE_TEXT, part.data(), part.size(), 1), GHTTP_OK);
  (void)s.take_output();
  EXPECT_LT(a.live_bytes() - base, kIdleBound);
}

TEST(WsMemoryDeflate, TheBytesHeldPerWindowSizeAreBoundedAndGrowWithTheWindow) {
  // The table design documents: what one connection holds for the compressor
  // it sends with, and for the decompressor it receives with (whose window is
  // 15 bits whatever was agreed), after a message, for each window size.
  size_t previous = 0;
  for (int bits = 8; bits <= 15; bits++) {
    GHTTP_WsNegotiated keep = ws_deflate_negotiated(false, false, bits, bits);
    size_t send_held = held_after_sending(keep, 1);
    size_t recv_held = held_after_receiving(keep, 1);
    std::printf("memory-table: window_bits=%d takeover send=%zu receive=%zu\n", bits, send_held, recv_held);
    EXPECT_GE(send_held, previous) << bits;
    previous = send_held;
    EXPECT_LT(send_held, 2u << 20) << bits;
    EXPECT_LT(recv_held, 2u << 20) << bits;
    GHTTP_WsNegotiated drop = ws_deflate_negotiated(true, true, bits, bits);
    EXPECT_LT(held_after_sending(drop, 1), kIdleBound) << bits;
    EXPECT_LT(held_after_receiving(drop, 1), kIdleBound) << bits;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
