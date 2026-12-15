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
    EXPECT_LT(a.peak_bytes() - before, 4096u) << "declared " << d;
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
  EXPECT_LT(a.live_bytes() - before, 70000u);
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
  EXPECT_LT(a.live_bytes() - before, 70000u);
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
  EXPECT_LT(large, small + 70000u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
