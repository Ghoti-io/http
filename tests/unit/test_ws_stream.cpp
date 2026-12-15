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
 * Streaming delivery (ghttp_ws_conn_set_streaming()): where the parts of a
 * message end, that they end the same way however the input was cut, that a
 * text part ends at a character, that what is held is a part and not the
 * message, and that every limit and every error is the whole message's.
 */

#include <cstdio>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <ghoti.io/http/http.h>

#include "tracking_allocator.h"
#include "ws_helpers.h"

using namespace ghttptest;

namespace {

/** What a message comes to in parts of @p n, by the rule in ghttp_ws_conn_set_streaming(): written from the rule, not from the code. */
std::vector<WsEv> model_parts(const std::string & message, size_t n, bool is_text,
    uint32_t fragments, bool compressed) {
  std::vector<WsEv> parts;
  std::string buf;
  auto make = [&](const std::string & d, bool more) {
    WsEv e = ev(is_text ? GHTTP_WS_EVENT_TEXT : GHTTP_WS_EVENT_BINARY, d);
    e.more = more;
    e.fragments = more ? 0 : fragments;
    e.compressed = compressed;
    return e;
  };
  for (char b : message) {
    buf.push_back(b);
    if (buf.size() == n + 1) {
      size_t k = n;
      if (is_text) {
        while (k > 0 && (static_cast<uint8_t>(buf[k]) & 0xC0) == 0x80) k--;
      }
      parts.push_back(make(buf.substr(0, k), true));
      buf.erase(0, k);
    }
  }
  parts.push_back(make(buf, false));
  return parts;
}

/** Text with characters of every length, so that a part's end can fall inside one. */
std::string mixed_text(size_t chars, uint32_t seed = 3) {
  static const char * pieces[] = {"a", "bc", "\xc3\xa9", "\xe2\x82\xac", "\xf0\x9f\x98\x80", "z", "\xd0\x96"};
  std::string s;
  uint32_t x = seed;
  for (size_t i = 0; i < chars; i++) {
    x = x * 1103515245u + 12345u;
    s += pieces[(x >> 16) % 7];
  }
  return s;
}

GHTTP_WsLimits big_limits() {
  GHTTP_WsLimits l;
  ghttp_ws_limits_default(&l);
  l.max_message_bytes = 64u << 20;
  l.max_frame_payload = 64u << 20;
  l.max_buffered_bytes = 64u << 20;  // a send is judged against the queue by its uncompressed size
  return l;
}

/** A server that receives in parts of @p n. */
struct Streamer {
  Streamer(size_t n, const GHTTP_WsNegotiated * neg = nullptr, const GHTTP_WsLimits * lim = nullptr,
      const GHTTP_Allocator * a = nullptr)
      : side(GHTTP_WS_SERVER, lim, neg, a) {
    EXPECT_EQ(side.created(), GHTTP_OK);
    EXPECT_EQ(ghttp_ws_conn_set_streaming(side.get(), n), GHTTP_OK);
  }
  WsSide side;
};

/** What a client in @p neg puts on the wire for one message. */
std::string wire_of(const GHTTP_WsNegotiated * neg, GHTTP_WsMessageType type, const std::string & m,
    const GHTTP_WsLimits * lim = nullptr) {
  WsSide client(GHTTP_WS_CLIENT, lim, neg);
  EXPECT_EQ(ghttp_ws_conn_send_message(client.get(), type, m.data(), m.size()), GHTTP_OK);
  return client.take_output();
}

}  // namespace

TEST(WsStream, APartIsTheFirstNOctetsOnceTheNextOneHasArrivedAndTheLastIsWhatRemains) {
  for (size_t n : {4u, 5u, 7u, 16u}) {
    for (size_t size = 0; size <= 3 * n + 3; size++) {
      std::string m = ws_random_bytes(size, static_cast<uint32_t>(size + n));
      Streamer s(n);
      WsRun r = s.side.feed(binary(m));
      ASSERT_EQ(r.result, GHTTP_OK);
      EXPECT_EQ(r.events, model_parts(m, n, false, 1, false)) << "part " << n << " size " << size;
    }
  }
}

TEST(WsStream, ATextPartEndsAtACharacterAndTheOctetsOfTheNextStayForIt) {
  for (size_t n : {4u, 5u, 6u, 7u, 9u, 16u}) {
    std::string m = mixed_text(60, static_cast<uint32_t>(n));
    Streamer s(n);
    WsRun r = s.side.feed(text(m));
    ASSERT_EQ(r.result, GHTTP_OK);
    EXPECT_EQ(r.events, model_parts(m, n, true, 1, false)) << "part " << n;
    std::string joined;
    for (auto & e : r.events) {
      EXPECT_LE(e.data.size(), n);
      EXPECT_EQ(e.type, GHTTP_WS_EVENT_TEXT);
      // Each part is text on its own.
      GHTTP_WsUtf8 v;
      ghttp_ws_utf8_init(&v);
      EXPECT_EQ(ghttp_ws_utf8_feed(&v, reinterpret_cast<const uint8_t *>(e.data.data()), e.data.size()), GHTTP_OK);
      EXPECT_NE(ghttp_ws_utf8_complete(&v), 0) << "a part ends inside a character" << "[check: ws-part-splits-codepoint]";
      joined += e.data;
    }
    EXPECT_EQ(joined, m) << "[check: ws-stream-lent-clears-all]";
  }
}

TEST(WsStream, EveryPartButTheLastIsNonemptyAndNoneIsLargerThanAsked) {
  std::string m = mixed_text(400, 9);
  for (size_t n : {4u, 5u, 11u, 64u}) {
    Streamer s(n);
    WsRun r = s.side.feed(text(m));
    ASSERT_EQ(r.result, GHTTP_OK);
    ASSERT_GE(r.events.size(), 2u);
    for (size_t i = 0; i < r.events.size(); i++) {
      EXPECT_LE(r.events[i].data.size(), n) << i << "[check: ws-part-larger-than-asked]";
      if (i + 1 < r.events.size()) {
        EXPECT_TRUE(r.events[i].more);
        EXPECT_FALSE(r.events[i].data.empty()) << "a part with nothing in it, " << i;
      } else {
        EXPECT_FALSE(r.events[i].more);
        EXPECT_FALSE(r.events[i].data.empty());
      }
    }
  }
}

TEST(WsStream, ASmallMessageIsOneEventWithNoMoreAndAnEmptyOneIsOneEmptyEvent) {
  Streamer s(8);
  WsRun r = s.side.feed(text("hello") + binary("") + text("12345678"));
  ASSERT_EQ(r.events.size(), 3u);
  EXPECT_EQ(r.events[0], ev_text("hello"));
  EXPECT_EQ(r.events[1], ev_binary(""));
  EXPECT_EQ(r.events[2], ev_text("12345678"));
  for (auto & e : r.events) EXPECT_FALSE(e.more);
}

TEST(WsStream, TheFramesAMessageArrivedInAreCountedOnTheLastPartOnly) {
  std::string m = ws_random_bytes(40);
  Streamer s(6);
  WsRun r = s.side.feed(wsf(2, m.substr(0, 17), false) + wsf(0, m.substr(17, 5), false)
      + wsf(0, m.substr(22), true));
  ASSERT_EQ(r.result, GHTTP_OK);
  EXPECT_EQ(r.events, model_parts(m, 6, false, 3, false));
  for (size_t i = 0; i + 1 < r.events.size(); i++) EXPECT_EQ(r.events[i].fragments, 0u) << i << "[check: ws-stream-fragments-every-part]";
  EXPECT_EQ(r.events.back().fragments, 3u);
}

TEST(WsStream, AFrameThatEndsExactlyWhereAPartDoesIsStillEnded) {
  // A part is ready when the octet after it arrives, so a frame whose last
  // octet is that one has its end to handle after the part has gone.
  for (size_t n : {4u, 5u, 8u}) {
    std::string m = ws_random_bytes(n + 1);
    Streamer s(n);
    WsRun r = s.side.feed(binary(m));
    ASSERT_EQ(r.result, GHTTP_OK);
    EXPECT_EQ(r.events, model_parts(m, n, false, 1, false)) << n;
    // And in the middle of a message, with the next frame's header after it.
    Streamer t(n);
    std::string m2 = ws_random_bytes(2 * n);
    WsRun q = t.side.feed(wsf(2, m2.substr(0, n + 1), false) + wsf(0, m2.substr(n + 1), true) + text("after"));
    ASSERT_EQ(q.result, GHTTP_OK);
    std::vector<WsEv> want = model_parts(m2, n, false, 2, false);
    for (auto & e : model_parts("after", n, true, 1, false)) want.push_back(e);
    EXPECT_EQ(q.events, want) << n << "[check: ws-stream-pending-end-lost]";
  }
}

namespace {

/** A stream of the kinds of thing a message can be, with control frames between frames. */
std::string mixed_stream(const GHTTP_WsNegotiated * neg) {
  std::string s;
  s += wire_of(neg, GHTTP_WS_MESSAGE_TEXT, mixed_text(30, 1));
  s += ping("p1");
  s += wsf(2, ws_random_bytes(20, 2), false) + ping("mid") + wsf(0, ws_random_bytes(9, 3), false)
      + pong("q") + wsf(0, ws_random_bytes(11, 4), true);
  s += wire_of(neg, GHTTP_WS_MESSAGE_BINARY, ws_lorem(300, 5));
  s += text("short");
  s += wire_of(neg, GHTTP_WS_MESSAGE_TEXT, std::string(0, 'x'));
  s += close_frame(1000, "bye");
  return s;
}

}  // namespace

TEST(WsStream, WhereThePartsEndDoesNotDependOnHowTheInputWasCut) {
  for (bool deflate : {false, true}) {
    GHTTP_WsNegotiated neg = ws_deflate_negotiated(false, false);
    const GHTTP_WsNegotiated * np = deflate ? &neg : nullptr;
    std::string stream = mixed_stream(np);
    for (size_t n : {4u, 5u, 9u, 33u}) {
      Streamer whole(n, np);
      WsRun expected = whole.side.feed(stream);
      ASSERT_EQ(expected.result, GHTTP_OK);
      ASSERT_GE(expected.events.size(), 10u);
      for (size_t piece : {1u, 2u, 3u, 7u, 64u}) {
        Streamer s(n, np);
        EXPECT_EQ(s.side.feed(stream, piece), expected) << "deflate " << deflate << " part " << n << " piece " << piece;
      }
      // And every two-way split, at the places a frame or a part ends and next to them.
      for (size_t cut = 1; cut < stream.size(); cut += (cut < 200 ? 1 : 13)) {
        Streamer s(n, np);
        WsRun a = s.side.feed(stream.substr(0, cut));
        ASSERT_EQ(a.result, GHTTP_OK);
        WsRun b = s.side.feed(stream.substr(cut));
        WsRun joined = a;
        joined.events.insert(joined.events.end(), b.events.begin(), b.events.end());
        joined.output += b.output;
        joined.result = b.result;
        EXPECT_EQ(joined, expected) << "deflate " << deflate << " part " << n << " cut " << cut;
      }
    }
  }
}

TEST(WsStream, ACompressedMessageIsDeliveredInTheSamePartsAsItWouldBeUncompressed) {
  for (bool nct : {false, true}) {
    GHTTP_WsNegotiated neg = ws_deflate_negotiated(nct, nct);
    for (size_t size : {0u, 1u, 4u, 5u, 6u, 100u, 5000u, 70000u}) {
      std::string m = ws_lorem(size, static_cast<uint32_t>(size) + 1);
      for (size_t n : {4u, 7u, 1000u}) {
        Streamer s(n, &neg);
        WsRun r = s.side.feed(wire_of(&neg, GHTTP_WS_MESSAGE_TEXT, m));
        ASSERT_EQ(r.result, GHTTP_OK) << size << " " << n;
        EXPECT_EQ(r.events, model_parts(m, n, true, 1, true)) << "size " << size << " part " << n;
      }
    }
  }
}

TEST(WsStream, ContextTakeoverSurvivesAMessageDeliveredInParts) {
  GHTTP_WsNegotiated neg = ws_deflate_negotiated(false, false);
  WsSide client(GHTTP_WS_CLIENT, nullptr, &neg);
  std::string wire;
  std::vector<std::string> messages;
  for (int i = 0; i < 4; i++) {
    messages.push_back(ws_lorem(3000 + 100 * i, 11));  // the same words each time: later ones refer back
    ASSERT_EQ(ghttp_ws_conn_send_message(client.get(), GHTTP_WS_MESSAGE_TEXT, messages.back().data(),
                  messages.back().size()), GHTTP_OK);
    wire += client.take_output();
  }
  Streamer s(256, &neg);
  WsRun r = s.side.feed(wire, 5);
  ASSERT_EQ(r.result, GHTTP_OK);
  std::vector<WsEv> want;
  for (auto & m : messages) {
    auto p = model_parts(m, 256, true, 1, true);
    want.insert(want.end(), p.begin(), p.end());
  }
  EXPECT_EQ(r.events, want);
}

TEST(WsStream, WhatIsHeldIsAPartAndNotTheMessage) {
  GHTTP_WsLimits lim = big_limits();
  const size_t kMessage = 4u << 20;
  std::string m = ws_random_bytes(kMessage, 5);
  std::string wire = binary(m);
  size_t whole_peak = 0;
  {
    TrackingAllocator a;
    WsSide s(GHTTP_WS_SERVER, &lim, nullptr, a.get());
    size_t base = a.live_bytes();
    a.reset_peak();
    WsRun r = s.feed(wire, 4096);
    ASSERT_EQ(r.events.size(), 1u);
    whole_peak = a.peak_bytes() - base;
  }
  EXPECT_GT(whole_peak, kMessage);  // the instrument sees what a whole message holds
  {
    TrackingAllocator a;
    Streamer s(1024, nullptr, &lim, a.get());
    size_t base = a.live_bytes();
    a.reset_peak();
    WsRun r = s.side.feed(wire, 4096);
    ASSERT_EQ(r.result, GHTTP_OK);
    size_t joined = 0;
    for (auto & e : r.events) joined += e.data.size();
    EXPECT_EQ(joined, kMessage);
    EXPECT_LT(a.peak_bytes() - base, 64u << 10) << "held while streaming";
  }
}

TEST(WsStream, ACompressedMessageThatInflatesHugelyIsHeldAPartAtATime) {
  GHTTP_WsLimits lim = big_limits();
  GHTTP_WsNegotiated neg = ws_deflate_negotiated(true, true);
  std::string m(4u << 20, 'a');
  std::string wire = wire_of(&neg, GHTTP_WS_MESSAGE_BINARY, m, &lim);
  ASSERT_LT(wire.size(), 64u << 10);
  size_t whole_peak = 0;
  {
    TrackingAllocator a;
    WsSide s(GHTTP_WS_SERVER, &lim, &neg, a.get());
    size_t base = a.live_bytes();
    a.reset_peak();
    WsRun r = s.feed(wire);
    ASSERT_EQ(r.events.size(), 1u);
    whole_peak = a.peak_bytes() - base;
  }
  EXPECT_GT(whole_peak, 4u << 20);
  {
    TrackingAllocator a;
    Streamer s(1024, &neg, &lim, a.get());
    size_t base = a.live_bytes();
    a.reset_peak();
    WsRun r = s.side.feed(wire);
    ASSERT_EQ(r.result, GHTTP_OK);
    size_t joined = 0;
    for (auto & e : r.events) joined += e.data.size();
    EXPECT_EQ(joined, m.size());
    // The decompressor's own state, a window and tables, is what there is besides a part.
    EXPECT_LT(a.peak_bytes() - base, 512u << 10) << "held while streaming" << "[check: ws-stream-compressed-unbounded]";
  }
}

TEST(WsStream, TheMessageLimitIsTheWholeMessagesAndNotAParts) {
  GHTTP_WsLimits lim;
  ghttp_ws_limits_default(&lim);
  lim.max_message_bytes = 100;
  lim.max_frame_payload = 100;
  {
    Streamer s(8, nullptr, &lim);
    WsRun r = s.side.feed(binary(ws_random_bytes(100)));
    EXPECT_EQ(r.result, GHTTP_OK);
  }
  {
    // Three frames, each within the frame limit, that together pass the message limit.
    Streamer s(8, nullptr, &lim);
    WsRun r = s.side.feed(wsf(2, ws_random_bytes(60), false) + wsf(0, ws_random_bytes(60), true));
    EXPECT_EQ(r.result, GHTTP_ERR_LIMIT) << "[check: ws-stream-total-from-buffer]";
    EXPECT_EQ(r.code, GHTTP_WS_CLOSE_MESSAGE_TOO_BIG);
  }
  {
    GHTTP_WsNegotiated neg = ws_deflate_negotiated(true, true);
    Streamer s(8, &neg, &lim);
    WsRun r = s.side.feed(wire_of(&neg, GHTTP_WS_MESSAGE_BINARY, std::string(5000, 'a')));
    EXPECT_EQ(r.result, GHTTP_ERR_LIMIT);
    EXPECT_EQ(r.code, GHTTP_WS_CLOSE_MESSAGE_TOO_BIG);
  }
}

TEST(WsStream, TheExpansionRatioIsTheSameWhenStreamingAsWhole) {
  GHTTP_WsNegotiated neg = ws_deflate_negotiated(true, true);
  GHTTP_WsLimits big = big_limits();
  for (uint64_t ratio : {1u, 5u, 20u, 100u, 1032u}) {
    for (size_t size : {2000u, 30000u, 400000u}) {
      std::string wire = wire_of(&neg, GHTTP_WS_MESSAGE_BINARY, std::string(size, 'a'), &big);
      GHTTP_WsLimits lim = big;
      lim.max_expansion_ratio = ratio;
      WsSide whole(GHTTP_WS_SERVER, &lim, &neg);
      WsRun w = whole.feed(wire);
      for (size_t n : {4u, 100u, 4096u}) {
        Streamer s(n, &neg, &lim);
        WsRun r = s.side.feed(wire);
        EXPECT_EQ(r.result, w.result) << "ratio " << ratio << " size " << size << " part " << n << "[check: ws-stream-input-recounted]";
        EXPECT_EQ(r.code, w.code) << "ratio " << ratio << " size " << size << " part " << n;
      }
    }
  }
}

TEST(WsStream, TextThatIsNotValidIsRefusedAtTheOctetWhateverHasGoneBefore) {
  std::string good = mixed_text(20, 4);
  std::string bad = good + "\xff" + "trailing";
  Streamer whole(5);
  WsRun expected = whole.side.feed(text(bad));
  EXPECT_EQ(expected.result, GHTTP_ERR_CORRUPT);
  EXPECT_EQ(expected.code, GHTTP_WS_CLOSE_INVALID_PAYLOAD);
  std::string joined;
  for (auto & e : expected.events) joined += e.data;
  EXPECT_EQ(joined.compare(0, joined.size(), good, 0, joined.size()), 0) << "parts are a prefix of what was valid";
  EXPECT_GT(joined.size(), 0u);
  for (size_t piece : {1u, 3u, 8u}) {
    Streamer s(5);
    EXPECT_EQ(s.side.feed(text(bad), piece), expected) << piece;
  }
  // A message that ends inside a character is refused after the parts that preceded it.
  std::string cut = good + "\xe2\x82";
  Streamer t(5);
  WsRun r = t.side.feed(text(cut));
  EXPECT_EQ(r.result, GHTTP_ERR_CORRUPT);
  EXPECT_EQ(r.code, GHTTP_WS_CLOSE_INVALID_PAYLOAD);
}

TEST(WsStream, ACloseInsideAMessageEndsItWithNoLastPart) {
  Streamer s(4);
  std::string m = ws_random_bytes(30);
  WsRun r = s.side.feed(wsf(2, m, false) + close_frame(1001, "bye"));
  ASSERT_EQ(r.result, GHTTP_OK);
  ASSERT_GE(r.events.size(), 2u);
  for (size_t i = 0; i + 1 < r.events.size(); i++) {
    EXPECT_EQ(r.events[i].type, GHTTP_WS_EVENT_BINARY);
    EXPECT_TRUE(r.events[i].more);
  }
  EXPECT_EQ(r.events.back(), ev_close(1001, "bye"));
}

TEST(WsStream, ASizeOfOneToThreeIsRefusedAndSoIsOneChosenInTheMiddleOfAMessage) {
  WsSide s(GHTTP_WS_SERVER);
  EXPECT_EQ(ghttp_ws_conn_set_streaming(nullptr, 8), GHTTP_ERR_INVALID);
  for (size_t bad : {1u, 2u, 3u}) EXPECT_EQ(ghttp_ws_conn_set_streaming(s.get(), bad), GHTTP_ERR_INVALID) << bad << "[check: ws-stream-small-size-allowed]";
  EXPECT_EQ(ghttp_ws_conn_set_streaming(s.get(), SIZE_MAX), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_ws_conn_set_streaming(s.get(), 4), GHTTP_OK);
  EXPECT_EQ(ghttp_ws_conn_set_streaming(s.get(), 0), GHTTP_OK);
  // Mid message: the first frame of a fragmented message has been read.
  s.feed(wsf(2, "abc", false));
  EXPECT_EQ(ghttp_ws_conn_set_streaming(s.get(), 8), GHTTP_ERR_INVALID) << "[check: ws-stream-midmessage-allowed]";
  // Whole messages stay whole when the setting was never made, and after it is set back to 0.
  WsSide t(GHTTP_WS_SERVER);
  ASSERT_EQ(ghttp_ws_conn_set_streaming(t.get(), 4), GHTTP_OK);
  ASSERT_EQ(ghttp_ws_conn_set_streaming(t.get(), 0), GHTTP_OK);
  WsRun r = t.feed(binary(ws_random_bytes(50)));
  ASSERT_EQ(r.events.size(), 1u);
  EXPECT_FALSE(r.events[0].more);
}

TEST(WsStream, TheCodecIsInAFrameUntilItsLastOctetHasBeenTaken) {
  // Nine octets in parts of four: the last octet is the one that makes the
  // second part ready, so that call reports a part with the frame's end
  // still to be handled. The peer has sent all of the frame, and the codec
  // is not waiting for more of it.
  Streamer s(4);
  std::string wire = binary(ws_random_bytes(9));
  size_t pos = 0;
  GHTTP_WsEvent e;
  while (pos < wire.size() - 1) {
    size_t used = 0;
    ASSERT_EQ(ghttp_ws_conn_feed(s.side.get(), wire.data() + pos, wire.size() - 1 - pos, &used, &e), GHTTP_OK);
    pos += used;
    EXPECT_EQ(ghttp_ws_conn_in_frame(s.side.get()), 1) << pos;
  }
  size_t used = 0;
  ASSERT_EQ(ghttp_ws_conn_feed(s.side.get(), wire.data() + pos, 1, &used, &e), GHTTP_OK);
  ASSERT_EQ(used, 1u);
  ASSERT_EQ(e.type, GHTTP_WS_EVENT_BINARY);
  ASSERT_EQ(e.more, 1);
  EXPECT_EQ(ghttp_ws_conn_in_frame(s.side.get()), 0) << "[check: ws-stream-in-frame-at-end]";
  size_t u2 = 0;
  ASSERT_EQ(ghttp_ws_conn_feed(s.side.get(), nullptr, 0, &u2, &e), GHTTP_OK);
  EXPECT_EQ(e.type, GHTTP_WS_EVENT_BINARY);
  EXPECT_EQ(e.more, 0);
  EXPECT_EQ(ghttp_ws_conn_in_frame(s.side.get()), 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
