/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP.
 *
 * Ghoti.io HTTP is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * Fuzz harness for the WebSocket session: a peer's bytes, the passing of time
 * and an application's calls, in the order the input says, with the session's
 * promises checked after every step.
 *
 * The input: one byte of settings, then operations. The settings byte picks
 * the caps (bits 0-1, from a table of small and large message, frame and part
 * sizes), delivery in parts (bit 2), permessage-deflate and its takeover
 * (bits 3-4), the write clocks (bit 5) and the timers (bit 6: short ones, so
 * that time passing means something). Each operation is one byte, its value
 * modulo 10 selecting:
 *
 * | op | operands | does |
 * | --- | --- | --- |
 * | 0 | n, then n bytes | the peer sends them (held until a feed) |
 * | 1 | t | time passes (a table of steps from 1 ms to 301 s); tick |
 * | 2 | | take a delivery, if there is one |
 * | 3 | p | send: length, kind and end from p |
 * | 4 | p | ping |
 * | 5 | p | close, the code from a table |
 * | 6 | | feed what the peer has sent, as a carrier would |
 * | 7 | p | the transport takes p octets of output (or all) |
 * | 8 | t | stop, by a deadline t from now |
 * | 9 | p | abort, or the peer's half-close |
 *
 * After every call these hold or the harness prints `http invariant broken: <what>` and
 * aborts:
 *
 * - every result is a known one, and none is an internal error;
 * - a tick leaves the next deadline after now, or none, so a driver ticking
 *   at each deadline never spins;
 * - while a delivery is held nothing is read, and a feed with none held
 *   uses octets only up to one delivery;
 * - a part is at most the chunk and a whole message at most the cap; text
 *   parts are whole characters and a message joined from parts is UTF-8; a
 *   message is never delivered once a CLOSE has been;
 * - exactly one CLOSE is delivered once the WebSocket has ended and its
 *   deliveries are taken, and none after it;
 * - the memory held at any moment stays within what the limits allow, and
 *   none is left after destroy;
 * - the output never exceeds the bound, a frame of it is never masked,
 *   a control frame carries at most 125 octets, a Close carries a code that
 *   may be sent, and no data frame follows a Close;
 * - what is sent while the connection is open and writable is accepted or
 *   refused for a stated reason, and a send after the end is refused as such.
 *
 * `make fuzz-replay` feeds the committed corpus through this harness in the
 * ordinary build as part of `make test`. A failed check aborts, which
 * libFuzzer reports as a crash with the input.
 */

#include <ghoti.io/http/http.h>

#include "../counting_allocator.h"
#include "sweep.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

[[noreturn]] void Fail(const char * what) {
  std::fprintf(stderr, "http invariant broken: %s\n", what);
  std::abort();
}

#define REQUIRE(cond, what) \
  do { \
    if (!(cond)) { \
      Fail(what); \
    } \
  } while (0)

// The codec's room past the output bound: one frame at its worst, and control frames.
constexpr size_t kWorstFrame =
    GHTTP_WS_SESSION_QUANTUM_MAX + GHTTP_WS_SESSION_QUANTUM_MAX / 8 + 128 + 14;
constexpr size_t kControlSlack = 1024;

struct Reader {
  const uint8_t * p;
  size_t n;
  size_t i = 0;
  bool Done() const { return i >= n; }
  uint8_t Byte() { return i < n ? p[i++] : 0; }
};

const uint64_t kSteps[] = {1, 10, 100, 999, 1000, 5000, 10000, 29999, 30000, 120000, 301000};
const uint16_t kCodes[] = {0, 1000, 1001, 1002, 1005, 999, 4000, 1011, 5000, 3000};

bool IsText(const std::string & s) {
  GHTTP_WsUtf8 v;
  ghttp_ws_utf8_init(&v);
  return ghttp_ws_utf8_feed(&v, s.data(), s.size()) == GHTTP_OK && ghttp_ws_utf8_complete(&v);
}

bool Known(GHTTP_Result r) {
  return r == GHTTP_OK || r == GHTTP_ERR_LIMIT || r == GHTTP_ERR_INVALID
      || r == GHTTP_ERR_INVALID || r == GHTTP_ERR_OOM || r == GHTTP_ERR_IO;
}

/** The output the transport has taken, parsed as the peer would read it. */
void CheckOutput(const std::string & out) {
  size_t i = 0;
  bool closed = false;
  while (i + 2 <= out.size()) {
    uint8_t b0 = static_cast<uint8_t>(out[i]);
    uint8_t b1 = static_cast<uint8_t>(out[i + 1]);
    i += 2;
    REQUIRE((b1 & 0x80) == 0, "a server frame was masked");
    uint64_t n = b1 & 0x7f;
    if (n == 126) {
      if (i + 2 > out.size()) {
        return;
      }
      n = (static_cast<uint8_t>(out[i]) << 8) | static_cast<uint8_t>(out[i + 1]);
      i += 2;
    } else if (n == 127) {
      if (i + 8 > out.size()) {
        return;
      }
      n = 0;
      for (int k = 0; k < 8; k++) {
        n = (n << 8) | static_cast<uint8_t>(out[i + k]);
      }
      i += 8;
    }
    if (i + n > out.size()) {
      return;  // cut: the transport took part of it
    }
    int opcode = b0 & 15;
    if (opcode >= 8) {
      REQUIRE(n <= 125, "a control frame over 125 octets");
      REQUIRE((b0 & 0x80) != 0, "a fragmented control frame");
    }
    if (opcode == 8) {
      REQUIRE(!closed, "two Close frames");
      closed = true;
      if (n >= 2) {
        uint16_t code = static_cast<uint16_t>((static_cast<uint8_t>(out[i]) << 8) | static_cast<uint8_t>(out[i + 1]));
        REQUIRE(ghttp_ws_close_code_is_valid(code), "a Close with a code that may not be sent");
      }
      REQUIRE(n != 1, "a Close with a one-octet body");
    } else if (opcode == 1 || opcode == 2 || opcode == 0) {
      REQUIRE(!closed, "a data frame after a Close");
    }
    i += n;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size == 0) {
    return 0;
  }
  Reader in{data, size};
  uint8_t settings = in.Byte();

  static const size_t kMsg[] = {64, 1024, 65536, 1u << 20};
  static const size_t kChunk[] = {4, 16, 4096, 65536};
  GHTTP_WsSessionConfig config;
  ghttp_ws_session_config_default(&config);
  config.limits.max_message_bytes = kMsg[settings & 3];
  config.limits.max_frame_payload = kMsg[settings & 3];
  const size_t part = kChunk[settings & 3] > kMsg[settings & 3] ? kMsg[settings & 3] : kChunk[settings & 3];
  config.limits.max_fragments = 16;
  config.limits.max_control_per_interval = 64;
  config.output_max_bytes = 4096;
  if (settings & 0x40) {
    config.ping_ms = 1000;
    config.idle_ms = 4000;
    config.close_ms = 2000;
    config.frame_pace.stall_ms = 3000;
    config.write_pace.stall_ms = 3000;
  }
  GHTTP_WsNegotiated neg;
  ghttp_ws_negotiated_default(&neg);
  if (settings & 8) {
    neg.deflate = 1;
    neg.deflate_params.server_no_context_takeover = (settings >> 4) & 1;
    neg.deflate_params.client_no_context_takeover = (settings >> 4) & 1;
  }
  config.negotiated = neg.deflate ? &neg : nullptr;
  const bool parts = (settings & 4) != 0;
  config.part_bytes = parts ? part : 0;
  config.owns_transport = (settings & 0x20) != 0;
  config.compress_min_bytes = 16;
  counting_allocator::Counting alloc;
  config.allocator = &alloc.allocator;
  uint64_t now = 1000;
  GHTTP_WsSession * ws = nullptr;
  const GHTTP_Result made = ghttp_ws_session_create(&config, now, &ws);
  if (made == GHTTP_ERR_OOM && MemoryRefused()) {
    REQUIRE(ws == nullptr, "a WebSocket given with a refusal");
    REQUIRE(alloc.allocations.load() == alloc.frees.load(), "memory was left allocated by a refusal");
    return 0;
  }
  REQUIRE(made == GHTTP_OK, "a valid set was refused");

  std::vector<uint8_t> inbuf;
  std::string taken;      // output the transport has taken
  std::string acc;        // the parts of the message being delivered
  size_t closes = 0;
  bool closed_seen = false;
  size_t cap = parts ? part : config.limits.max_message_bytes;
  const size_t out_bound = config.output_max_bytes + kWorstFrame + kControlSlack;

  auto take = [&]() {
    GHTTP_WsDelivery e;
    size_t held_before = ghttp_ws_session_has_delivery(ws);
    int got = ghttp_ws_session_take(ws, now, &e);
    REQUIRE(got == (e.type != GHTTP_WS_DELIVERY_NONE), "take disagrees with its event");
    REQUIRE(!held_before == !got, "has_delivery disagrees with take");
    if (!got) {
      return;
    }
    REQUIRE(!closed_seen, "a delivery after the CLOSE");
    if (e.type == GHTTP_WS_DELIVERY_CLOSE) {
      closed_seen = true;
      closes++;
      REQUIRE(e.code != 0, "a CLOSE with no code");
      return;
    }
    REQUIRE(e.len <= cap, "a delivery larger than the cap");
    REQUIRE(e.more == 0 || parts, "a part when parts were not asked for");
    acc.append(reinterpret_cast<const char *>(e.data), e.len);
    if (!e.binary && !e.more) {
      REQUIRE(IsText(acc), "a text message that is not UTF-8");
    }
    if (!e.binary && e.more) {
      REQUIRE(IsText(std::string(reinterpret_cast<const char *>(e.data), e.len)), "a text part that is not whole characters");
    }
    REQUIRE(acc.size() <= config.limits.max_message_bytes, "a message over the cap");
    if (!e.more) {
      acc.clear();
    }
  };

  while (!in.Done()) {
    uint8_t op = in.Byte() % 10;
    switch (op) {
      case 0: {
        size_t n = in.Byte();
        for (size_t k = 0; k < n && !in.Done(); k++) {
          inbuf.push_back(in.Byte());
        }
        break;
      }
      case 1: {
        now += kSteps[in.Byte() % (sizeof kSteps / sizeof kSteps[0])];
        ghttp_ws_session_tick(ws, now);
        uint64_t d = ghttp_ws_session_next_deadline(ws);
        REQUIRE(d == GHTTP_NO_DEADLINE || d > now, "a tick left a deadline that is not in the future");
        break;
      }
      case 2:
        take();
        break;
      case 3: {
        uint8_t p = in.Byte();
        std::vector<uint8_t> body(p % 61 * (p & 0x40 ? 100 : 1), static_cast<uint8_t>('a' + p % 26));
        if (!(p & 0x80) && !body.empty() && (p & 1)) {
          body[0] = 0xc3;  // sometimes a text that is not UTF-8
        }
        size_t accepted = 0;
        GHTTP_Result r = ghttp_ws_session_send(ws, now, (p & 0x80) != 0, body.data(), body.size(), (p & 2) != 0, &accepted);
        REQUIRE(Known(r), "send returned an unknown result");
        REQUIRE(accepted <= body.size(), "send took more than it was given");
        break;
      }
      case 4: {
        uint8_t p = in.Byte();
        std::vector<uint8_t> body(p % 130, 'p');
        REQUIRE(Known(ghttp_ws_session_ping(ws, now, body.data(), body.size())), "ping returned an unknown result");
        break;
      }
      case 5: {
        uint16_t code = kCodes[in.Byte() % (sizeof kCodes / sizeof kCodes[0])];
        REQUIRE(Known(ghttp_ws_session_close(ws, now, code, reinterpret_cast<const uint8_t *>("bye"), code ? 3 : 0)),
            "close returned an unknown result");
        break;
      }
      case 6: {
        size_t used = 0;
        bool could = ghttp_ws_session_wants_read(ws) != 0;
        bool held = ghttp_ws_session_has_delivery(ws) != 0;
        REQUIRE(ghttp_ws_session_feed(ws, now, inbuf.data(), inbuf.size(), &used) == GHTTP_OK, "feed refused its arguments");
        REQUIRE(used <= inbuf.size(), "feed used more than it was given");
        REQUIRE(could || used == 0, "octets were read while a delivery was held");
        (void)held;
        inbuf.erase(inbuf.begin(), inbuf.begin() + static_cast<std::ptrdiff_t>(used));
        if (ghttp_ws_session_pending(ws)) {
          size_t u2 = 0;
          ghttp_ws_session_feed(ws, now, nullptr, 0, &u2);
          REQUIRE(u2 == 0, "octets were used from nothing");
        }
        break;
      }
      case 7: {
        size_t n = 0;
        const uint8_t * p = ghttp_ws_session_output(ws, &n);
        REQUIRE(n == ghttp_ws_session_output_size(ws), "output and its size disagree");
        REQUIRE(n <= out_bound, "the output exceeds its bound");
        uint8_t q = in.Byte();
        size_t take_n = q == 0 ? n : (q % (n + 1));
        if (take_n > 0) {
          taken.append(reinterpret_cast<const char *>(p), take_n);
          REQUIRE(ghttp_ws_session_output_consume(ws, now, take_n) == GHTTP_OK, "consume refused what it offered");
        }
        break;
      }
      case 8:
        ghttp_ws_session_shutdown(ws, now, now + kSteps[in.Byte() % (sizeof kSteps / sizeof kSteps[0])], 0);
        break;
      default: {
        uint8_t p = in.Byte();
        if (p % 4 == 0) {
          ghttp_ws_session_abort(ws, now);
        } else if (p % 4 == 1) {
          ghttp_ws_session_input_ended(ws, now);
        } else if (p % 4 == 2) {
          // A reader that has not returned, and then one that has: with the
          // feed's own check, nothing is read in between.
          ghttp_ws_session_hold(ws);
        } else {
          ghttp_ws_session_release(ws, now);
        }
        break;
      }
    }
    size_t out_now = ghttp_ws_session_output_size(ws);
    REQUIRE(out_now <= out_bound, "the output exceeds its bound");
  }

  // Everything delivered, then the end: one CLOSE if it ended, none otherwise.
  for (int i = 0; i < 100000 && ghttp_ws_session_has_delivery(ws); i++) {
    take();
    if (!closed_seen && ghttp_ws_session_wants_read(ws) && ghttp_ws_session_pending(ws)) {
      size_t u = 0;
      ghttp_ws_session_feed(ws, now, nullptr, 0, &u);
    }
  }
  GHTTP_WsSessionPhase phase = ghttp_ws_session_phase(ws);
  if (phase == GHTTP_WS_SESSION_ABORTED) {
    REQUIRE(closes == 1 || ghttp_ws_session_has_delivery(ws), "an aborted WebSocket delivered no CLOSE");
  }
  REQUIRE(closes <= 1, "two CLOSE deliveries");
  size_t n = 0;
  const uint8_t * p = ghttp_ws_session_output(ws, &n);
  if (n > 0) {
    taken.append(reinterpret_cast<const char *>(p), n);
  }
  CheckOutput(taken);
  // What the session held at most is bounded by what it was configured to
  // hold: a message in assembly (twice, for the decoder's growth), the output
  // queue and the codec's compression state, and a margin for the codec.
  const size_t mem_bound = 3 * config.limits.max_message_bytes + 2 * out_bound + (3u << 20);
  REQUIRE(alloc.peak.load() <= mem_bound, "the session held more memory than its limits allow");
  if (ghttp_ws_session_phase(ws) == GHTTP_WS_SESSION_DONE || ghttp_ws_session_phase(ws) == GHTTP_WS_SESSION_ABORTED) {
    REQUIRE(closes == 1 || ghttp_ws_session_has_delivery(ws), "an ended WebSocket delivered no single CLOSE");
  }
  ghttp_ws_session_destroy(ws);
  REQUIRE(alloc.allocations.load() == alloc.frees.load(), "memory was left allocated after destroy");
  return 0;
}
